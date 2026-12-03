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

#include "base_bundle_installer.h"

#include <algorithm>
#include <fcntl.h>
#include <fstream>
#include <set>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sstream>
#include <unistd.h>

#include "access_token_error.h"
#include "accesstoken_kit.h"
#include "account_helper.h"
#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
#include "aging/bundle_aging_mgr.h"
#endif
#include "aot/aot_handler.h"
#include "app_control_constants.h"
#include "app_mgr_client.h"
#include "asset_dl_wrapper.h"
#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
#include "default_app_mgr.h"
#endif
#ifdef BUNDLE_FRAMEWORK_QUICK_FIX
#include "quick_fix/app_quick_fix.h"
#include "quick_fix/inner_app_quick_fix.h"
#include "quick_fix/quick_fix_data_mgr.h"
#include "quick_fix/quick_fix_switcher.h"
#include "quick_fix/quick_fix_deleter.h"
#endif
#include "ability_manager_helper.h"
#include "app_log_tag_wrapper.h"
#include "app_provision_info_manager.h"
#include "app_clone_preference_data_mgr.h"
#include "bms_extension_data_mgr.h"
#include "bms_update_selinux_mgr.h"
#include "bundle_cli_sandbox_installer.h"
#include "bundle_clone_installer.h"
#include "bundle_dedup_so_helper.h"
#include "bundle_permission_mgr.h"
#include "bundle_resource_helper.h"
#include "bundle_parser.h"
#include "bundle_util.h"
#include "bundle_verify_mgr.h"
#include "code_protect_bundle_info.h"
#include "datetime_ex.h"
#include "driver_installer.h"
#include "dual_mode_helper.h"
#include "hitrace_meter.h"
#include "bundle_service_constants.h"
#include "installd_client.h"
#include "reconcile_cache_helper.h"
#include "ipc/hap_module_extract_param.h"
#include "install_exception_mgr.h"
#include "ipc/install_hnp_param.h"
#include "ipc/verify_bin_param.h"
#include "new_bundle_data_dir_mgr.h"
#include "on_demand_install_data_mgr.h"
#include "parameter.h"
#include "parameters.h"
#include "perf_profile.h"
#include "permission_bitmap_helper.h"
#include "pre_compress_handler.h"
#include "share_file_helper.h"
#include "scope_guard.h"
#include "skills_installer/skills_description_manager.h"
#include "skills_installer/skills_installer_util.h"
#include "utd_handler.h"
#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
#include "bundle_overlay_data_manager.h"
#include "bundle_overlay_install_checker.h"
#endif
#ifdef WEBVIEW_ENABLE
#include "app_fwk_update_client.h"
#endif

#ifdef STORAGE_SERVICE_ENABLE
#include "storage_manager_proxy.h"
#endif
#include "iservice_registry.h"
#include "ipc_skeleton.h"
#include "inner_bundle_clone_common.h"
#include "inner_patch_info.h"
#include "sandbox_app/bundle_sandbox_app_helper.h"
#include "patch_data_mgr.h"

namespace OHOS {
namespace AppExecFwk {
using namespace OHOS::Security;
namespace {
constexpr const char* DATA_PRELOAD_APP = "/data/preload/app/";
constexpr const char* COMPILE_SDK_TYPE_OPEN_HARMONY = "OpenHarmony";
constexpr int32_t MIN_DEVELOPER_ID_API_VERSION = 10;
constexpr const char* LOG = "log";
constexpr const char* HSP_VERSION_PREFIX = "v";
constexpr const char* PRE_INSTALL_HSP_PATH = "/shared_bundles/";
using ServiceConstants::APP_INSTALL_PATH;
constexpr const char* BMS_SERVICE_PATH = "/data/service";
constexpr const char* APP_INSTALL_SANDBOX_PATH = "/data/bms_app_install/";
constexpr const char* APP_INSTALL_ABSOLUTE_PATH = "/data/service/el1/public/";
constexpr const char* BACKUP_BUNDLES = "/backup/bundles/";
const int64_t FIVE_MB = 1024 * 1024 * 5; // 5MB
constexpr const char* DEBUG_APP_IDENTIFIER = "DEBUG_LIB_ID";
constexpr const char* SKILL_URI_SCHEME_HTTPS = "https";
constexpr const char* LIBS_TMP = "libs+tmp";
constexpr const char* PRIVILEGE_ALLOW_HDC_INSTALL = "AllowHdcInstall";
constexpr const char* KEY_STORAGE_SIZE = "storageSize";
constexpr int32_t KEEP_DATA_PRELOAD_ENABLED = 1;

bool IsValidDeviceModeDistributionPolicy(DeviceModeDistributionPolicy policy)
{
    int32_t value = static_cast<int32_t>(policy);
    return value >= static_cast<int32_t>(DeviceModeDistributionPolicy::UNSPECIFIED) &&
        value <= static_cast<int32_t>(DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE);
}

bool GetPathRelativeToRoot(
    const std::string &path, const std::string &root, std::string &relativePath)
{
    const std::string rootPrefix = root + ServiceConstants::PATH_SEPARATOR;
    if (path.size() <= rootPrefix.size() || path.compare(0, rootPrefix.size(), rootPrefix) != 0) {
        return false;
    }
    relativePath = path.substr(rootPrefix.size());
    return true;
}

// Aggregated counters for one bitmap fill pass: permission names fed in
// total, how many of them could not be encoded, and the first such name
// for the aggregated warning.
struct BitmapFillStats {
    size_t total = 0;
    uint32_t skipped = 0;
    std::string firstSkippedPermission;
};

// Count one more permission that could not be encoded and remember the
// first such name so the aggregated warning can cite it.
void RecordSkippedPermission(BitmapFillStats &stats, const std::string &name)
{
    ++stats.skipped;
    if (stats.firstSkippedPermission.empty()) {
        stats.firstSkippedPermission = name;
    }
}

// Encode the permission names into the fixed-size opcode bitmap shared with
// the hnp installer and BSS. Permissions that cannot be transferred to an
// opcode (e.g. app-defined permissions unknown to the access token service)
// and opcodes beyond the bitmap capacity are skipped without failing the
// install; the bitmap is idempotent per permission, so callers may feed the
// permissions of several modules in sequence. Skips are counted in stats so
// the caller can log them once per install instead of once per module.
void FillPermissionBitmap(const std::vector<RequestPermission> &permissions,
    uint32_t (&bitmap)[BMS_PERMISSION_BITMAP_WORD_NUM], BitmapFillStats &stats)
{
    for (const auto &permission : permissions) {
        uint32_t opcode = 0;
        if (!Security::AccessToken::AccessTokenKit::TransferPermissionToOpcode(permission.name, opcode)) {
            RecordSkippedPermission(stats, permission.name);
            continue;
        }
        if (!AddPermissionToBitmap(opcode, bitmap)) {
            RecordSkippedPermission(stats, permission.name);
        }
    }
    stats.total += permissions.size();
}

// Emit one aggregated log line for a whole fill pass. Logging per module
// instead would flood the installer log for apps with many modules.
void LogPermissionBitmapFill(const std::string &bundleName, const BitmapFillStats &stats,
    const uint32_t (&bitmap)[BMS_PERMISSION_BITMAP_WORD_NUM])
{
    if (stats.total == 0) {
        return;
    }
    LOG_I(BMS_TAG_INSTALLER, "fill permission bitmap -n %{public}s: %{public}zu permissions, "
        "%{public}u skipped, %{public}u valid words",
        bundleName.c_str(), stats.total, stats.skipped, GetPermissionBitmapValidWords(bitmap));
    if (stats.skipped != 0) {
        LOG_W(BMS_TAG_INSTALLER, "permissions skipped in bitmap -n %{public}s: %{public}u of %{public}zu, "
            "first skipped: %{public}s (unknown to access token service or opcode beyond bitmap capacity)",
            bundleName.c_str(), stats.skipped, stats.total, stats.firstSkippedPermission.c_str());
    }
}

// Collect the module names an install batch covers; those modules' old
// versions are replaced in the app's terminal state.
void CollectCoveredModuleNames(const InnerBundleInfo &info, std::set<std::string> &coveredModules)
{
    for (const auto &infoPair : info.GetInnerModuleInfos()) {
        coveredModules.insert(infoPair.first);
    }
}

// Fill the bitmap with the retained modules' requested permissions: every
// oldInfo module except the ones replaced by this batch (and except modules
// marked needDelete, mirroring GetAllRequestPermissions). Keeping only the
// retained modules makes the bitmap the app's terminal state, so a module
// update that drops permissions does not leave them behind as stale bits.
void FillRetainedPermissionBitmap(const InnerBundleInfo &oldInfo,
    const std::set<std::string> &coveredModules, uint32_t (&bitmap)[BMS_PERMISSION_BITMAP_WORD_NUM],
    BitmapFillStats &stats)
{
    for (const auto &infoPair : oldInfo.GetInnerModuleInfos()) {
        if (infoPair.second.needDelete ||
            coveredModules.find(infoPair.first) != coveredModules.end()) {
            continue;
        }
        auto modulePermissions = ToRequestPermissions(
            infoPair.second.bundlePermissions, infoPair.second.moduleName);
        FillPermissionBitmap(modulePermissions, bitmap, stats);
    }
}

bool IsSupportedAppSkillBundleType(BundleType bundleType)
{
    return bundleType == BundleType::APP || bundleType == BundleType::ATOMIC_SERVICE;
}

bool IsSupportedAppSkillModuleType(const InnerModuleInfo &moduleInfo)
{
    return moduleInfo.distro.moduleType == Profile::MODULE_TYPE_ENTRY ||
        moduleInfo.distro.moduleType == Profile::MODULE_TYPE_FEATURE ||
        moduleInfo.distro.moduleType == Profile::MODULE_TYPE_SHARED;
}

std::string BuildSkillChangedItem(const std::string &moduleName, const std::string &skillName)
{
    return moduleName + ServiceConstants::PATH_SEPARATOR + skillName;
}

void CollectSkillChangedItems(const InnerModuleInfo &moduleInfo, std::vector<std::string> &skillItems)
{
    for (const auto &skillProfile : moduleInfo.skillProfiles) {
        if (skillProfile.name.empty()) {
            continue;
        }
        std::string skillItem = BuildSkillChangedItem(moduleInfo.moduleName, skillProfile.name);
        if (std::find(skillItems.begin(), skillItems.end(), skillItem) == skillItems.end()) {
            skillItems.emplace_back(skillItem);
        }
    }
}

bool CollectAppSkillChangedItems(const InnerBundleInfo &info, std::vector<std::string> &skillItems)
{
    for (const auto &moduleInfo : info.GetInnerModuleInfos()) {
        CollectSkillChangedItems(moduleInfo.second, skillItems);
    }
    return !skillItems.empty();
}

bool HasExecutableBinaryPaths(const InnerBundleInfo &info)
{
    const auto &modules = info.GetInnerModuleInfos();
    return std::any_of(modules.begin(), modules.end(), [](const auto &modulePair) {
        return !modulePair.second.executableBinaryPaths.empty();
    });
}

void BuildAppSkillChangedLists(
    const std::vector<std::string> &oldSkills, const std::vector<std::string> &newSkills,
    std::vector<std::string> &addedSkills, std::vector<std::string> &changedSkills,
    std::vector<std::string> &removedSkills)
{
    for (const auto &newSkill : newSkills) {
        if (std::find(oldSkills.begin(), oldSkills.end(), newSkill) == oldSkills.end()) {
            addedSkills.emplace_back(newSkill);
        } else {
            changedSkills.emplace_back(newSkill);
        }
    }
    for (const auto &oldSkill : oldSkills) {
        if (std::find(newSkills.begin(), newSkills.end(), oldSkill) == newSkills.end()) {
            removedSkills.emplace_back(oldSkill);
        }
    }
}

#ifdef STORAGE_SERVICE_ENABLE
#ifdef QUOTA_PARAM_SET_ENABLE
constexpr const char* SYSTEM_PARAM_ATOMICSERVICE_DATASIZE_THRESHOLD =
    "persist.sys.bms.aging.policy.atomicservice.datasize.threshold";
constexpr int32_t THRESHOLD_VAL_LEN = 20;
#endif // QUOTA_PARAM_SET_ENABLE
constexpr int32_t STORAGE_MANAGER_MANAGER_ID = 5003;
#endif // STORAGE_SERVICE_ENABLE
constexpr int16_t ATOMIC_SERVICE_DATASIZE_THRESHOLD_MB_PRESET = 1024;
constexpr int8_t SINGLE_HSP_VERSION = 1;
constexpr int8_t USER_MODE = 0;
constexpr const char* BMS_KEY_SHELL_UID = "const.product.shell.uid";
constexpr const char* IS_ROOT_MODE_PARAM = "const.debuggable";
constexpr const char* BMS_ACTIVATION_LOCK = "persist.bms.activation-lock";
constexpr const char* APPSPAWN_PRELOAD_ARKWEB_ENGINE = "const.startup.appspawn.preload.arkwebEngine";
constexpr const char* BMS_TRUE = "true";
constexpr const char* BMS_FALSE = "false";
constexpr int8_t BMS_ACTIVATION_LOCK_VAL_LEN = 20;
const char* INSTALL_SOURCE_UNKNOWN = "unknown";
const char* ARK_WEB_BUNDLE_NAME_PARAM = "persist.arkwebcore.package_name";
const char* OLD_ARK_WEB_BUNDLE_NAME = "com.ohos.nweb";
const char* NEW_ARK_WEB_BUNDLE_NAME = "com.ohos.arkwebcore";
constexpr const char* DEDUPLICATEHAR_NOTE =
    "App contains HSP that supports har deduplication, requires entry module to run properly";
// module.json: hnpPackages type only allows [public, private]
constexpr const char* TYPE_PUBLIC = "public";
constexpr const char* TYPE_PRIVATE = "private";
constexpr const char* USER_DATA_DIR = "/data";
constexpr double MIN_FREE_INODE_PERCENT = 0.005; // 0.5%
constexpr const char* MODULE_NAME_IS_LIBS = "libs";
constexpr const char* MODULE_DIR_IS_LIBS = "/libs";

std::string GetHapPath(const InnerBundleInfo &info, const std::string &moduleName)
{
    std::string fileSuffix = ServiceConstants::INSTALL_FILE_SUFFIX;
    auto moduleInfo = info.GetInnerModuleInfoByModuleName(moduleName);
    if (moduleInfo && moduleInfo->distro.moduleType == Profile::MODULE_TYPE_SHARED) {
        LOG_D(BMS_TAG_INSTALLER, "The module(%{public}s) is shared", moduleName.c_str());
        fileSuffix = ServiceConstants::HSP_FILE_SUFFIX;
    }

    return info.GetAppCodePath() + ServiceConstants::PATH_SEPARATOR + moduleName + fileSuffix;
}

std::string GetHapPath(const InnerBundleInfo &info)
{
    return GetHapPath(info, info.GetModuleName(info.GetCurrentModulePackage()));
}

std::string BuildTempNativeLibraryPath(const std::string &nativeLibraryPath)
{
    auto position = nativeLibraryPath.find(ServiceConstants::PATH_SEPARATOR);
    if (position == std::string::npos) {
        return nativeLibraryPath;
    }

    auto prefixPath = nativeLibraryPath.substr(0, position);
    auto suffixPath = nativeLibraryPath.substr(position);
    return prefixPath + ServiceConstants::TMP_SUFFIX + suffixPath;
}

bool CheckSystemInodeSatisfied(const std::string &bundleName)
{
    std::string appGalleryName = OHOS::system::GetParameter(ServiceConstants::CLOUD_SHADER_OWNER, "");
    if (appGalleryName.empty() || appGalleryName != bundleName) {
        return true;
    }
    struct statfs stat;
    if (statfs(USER_DATA_DIR, &stat) != 0) {
        LOG_E(BMS_TAG_INSTALLER, "statfs failed for %{public}s, error %{public}d",
            USER_DATA_DIR, errno);
        return false;
    }
    uint32_t minFreeInodeNum = static_cast<uint32_t>(stat.f_files * MIN_FREE_INODE_PERCENT);
    if (stat.f_ffree < minFreeInodeNum) {
        LOG_E(BMS_TAG_INSTALLER, "free inodes not satisfied");
        return false;
    }
    LOG_D(BMS_TAG_INSTALLER, "total inodes: %{public}llu, free inodes: %{public}llu",
        static_cast<unsigned long long>(stat.f_files), static_cast<unsigned long long>(stat.f_ffree));
    return BundleUtil::CheckOrphanNodeUseRateIsSufficient();
}
} // namespace

BaseBundleInstaller::BaseBundleInstaller()
    : bundleInstallChecker_(std::make_unique<BundleInstallChecker>()) {}

BaseBundleInstaller::~BaseBundleInstaller()
{
    bundlePaths_.clear();
    BundleUtil::DeleteTempDirs(toDeleteTempHapPath_);
    toDeleteTempHapPath_.clear();
    signatureFileTmpMap_.clear();
}

ErrCode BaseBundleInstaller::InstallBundle(
    const std::string &bundlePath, const InstallParam &installParam, const Constants::AppType appType)
{
    std::vector<std::string> bundlePaths { bundlePath };
    return InstallBundle(bundlePaths, installParam, appType);
}

void BaseBundleInstaller::SendStartInstallNotify(const InstallParam &installParam,
    const std::unordered_map<std::string, InnerBundleInfo> &infos)
{
    if (!installParam.needSendEvent) {
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "SendStartInstallNotify needSendEvent is false");
        return;
    }
    if (bundleName_.empty()) {
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "SendStartInstallNotify bundleName is empty");
        return;
    }
    bool isAppExist = false;
    if (InitDataMgr()) {
        isAppExist = dataMgr_->HasUserInstallInBundle(bundleName_, userId_);
    }
    for (const auto &item : infos) {
        LOG_D(BMS_TAG_INSTALLER, "SendStartInstallNotify %{public}s  %{public}s %{public}s %{public}s",
            bundleName_.c_str(), item.second.GetCurModuleName().c_str(),
            item.second.GetAppId().c_str(), item.second.GetAppIdentifier().c_str());
        NotifyBundleEvents installRes = {
            .isAppUpdate = isAppExist,
            .type = NotifyType::START_INSTALL,
            .bundleName = bundleName_,
            .modulePackage = item.second.GetCurModuleName(),
            .appId = item.second.GetAppId(),
            .appIdentifier = item.second.GetAppIdentifier()
        };
        if (NotifyBundleStatus(installRes) != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER, "notify status failed for start install");
        }
    }
}

ErrCode BaseBundleInstaller::InstallBundle(
    const std::vector<std::string> &bundlePaths, const InstallParam &installParam, const Constants::AppType appType)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "begin to process bundle install");
    InstallParam newInstallParam = installParam;
    // Callers that omit installFlag pass NORMAL. Treat NORMAL as REPLACE_EXISTING here so that a
    // same-version install by path replaces the module (the hap may carry new content) instead of
    // returning ERR_APPEXECFWK_INSTALL_ALREADY_EXIST or only refreshing the user info. Installs by
    // bundle name (for example the pre-install when creating a user) and the Recover entries call
    // ProcessBundleInstall directly, they do not pass through here and keep the flag from the caller.
    if (newInstallParam.installFlag == InstallFlag::NORMAL) {
        LOG_D(BMS_TAG_INSTALLER, "installFlag NORMAL is changed to REPLACE_EXISTING");
        newInstallParam.installFlag = InstallFlag::REPLACE_EXISTING;
    }
    AddInstallingBundleName(newInstallParam);
    PerfProfile::GetInstance().SetBundleInstallStartTime(GetTickCount());
    sysEventInfo_.startTime = BundleUtil::GetCurrentTimeMs();
    int32_t uid = Constants::INVALID_UID;
    ErrCode result = ProcessBundleInstall(bundlePaths, newInstallParam, appType, uid, false);
    // SPM ON: on-demand recovery when the access token service lost the identity of
    // this bundle (OTA migration gap) or kept a leftover one (crashed session).
    if (result == Security::AccessToken::AccessTokenError::ERR_UID_NOT_EXIST &&
        BundleSpmManager::TryRecoverUidError(bundleName_, dataMgr_.get())) {
        LOG_I(BMS_TAG_INSTALLER, "spm uid error recovered, retry install, bundleName:%{public}s",
            bundleName_.c_str());
        // The checker is reused across the retry: reset its per-install state
        // (isContainEntry_), otherwise an entry-hap package fails the retry with
        // a false "more than one entry hap".
        bundleInstallChecker_->ResetProperties();
        result = ProcessBundleInstall(bundlePaths, newInstallParam, appType, uid, false);
    }
    if (result == Security::AccessToken::AccessTokenError::ERR_BUNDLE_ALREADY_EXIST &&
        BundleSpmManager::TryRecoverAlreadyExistError(bundleName_)) {
        LOG_I(BMS_TAG_INSTALLER, "spm leftover identity cleaned, retry install, bundleName:%{public}s",
            bundleName_.c_str());
        // Same checker reset as the uid-recovery retry above.
        bundleInstallChecker_->ResetProperties();
        result = ProcessBundleInstall(bundlePaths, newInstallParam, appType, uid, false);
    }
    // Recovery codes that survived the retries (recovery failed or the retry failed
    // again) are wrapped back here so callers always get a registered BMS error code.
    result = BundleSpmManager::WrapRecoverableSpmErrorCode(result);
    if (result != ERR_APPEXECFWK_INSTALL_ZERO_USER_WITH_NO_SINGLETON && result != ERR_OK &&
        newInstallParam.isDataPreloadHap && GetUserId(newInstallParam.userId) == Constants::DEFAULT_USERID) {
        LOG_E(BMS_TAG_INSTALLER, "set parameter BMS_DATA_PRELOAD false");
        OHOS::system::SetParameter(ServiceConstants::BMS_DATA_PRELOAD, BMS_FALSE);
    }
    CheckPreBundleRecoverResult(result);
    std::map<std::string, std::string> tokenIdMetadataInfos;
    tokenIdMetadataInfos[ServiceConstants::META_KEEP_TOKEN_ID_KEY] = isKeepTokenId_ ? BMS_TRUE : BMS_FALSE;

    bool bundleEnableState = true;
    bool hasEnableState = newInstallParam.GetBundleEnableState(bundleEnableState);
    if (hasEnableState && result == ERR_OK && dataMgr_ != nullptr) {
        bool stateChanged = false;
        auto ret = dataMgr_->SetApplicationEnabled(
            bundleName_, Constants::INITIAL_APP_INDEX, bundleEnableState, "installParam", userId_, stateChanged);
        if (ret != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER, "SetApplicationEnabled failed, ret=%{public}d", ret);
            auto queryRet = dataMgr_->IsApplicationEnabled(
                bundleName_, Constants::INITIAL_APP_INDEX, bundleEnableState, userId_);
            if (queryRet != ERR_OK) {
                LOG_W(BMS_TAG_INSTALLER, "IsApplicationEnabled fallback failed, ret=%{public}d", queryRet);
                bundleEnableState = true;
            }
        }
    }

    bool shouldSendEvent = newInstallParam.needSendEvent && !newInstallParam.IsDisableInstallEventReport();
    if (shouldSendEvent && dataMgr_ && !bundleName_.empty()) {
        if (!hasEnableState && result == ERR_OK) {
            auto queryRet = dataMgr_->IsApplicationEnabled(
                bundleName_, Constants::INITIAL_APP_INDEX, bundleEnableState, userId_);
            if (queryRet != ERR_OK) {
                LOG_W(BMS_TAG_INSTALLER, "IsApplicationEnabled failed, ret=%{public}d", queryRet);
                bundleEnableState = true;
            }
        }
        NotifyBundleEvents installRes = {
            .isModuleUpdate = isModuleUpdate_,
            .type = GetNotifyType(),
            .resultCode = result,
            .accessTokenId = accessTokenId_,
            .uid = uid,
            .bundleType = static_cast<int32_t>(bundleType_),
            .atomicServiceModuleUpgrade = atomicServiceModuleUpgrade_,
            .bundleName = bundleName_,
            .modulePackage = moduleName_,
            .abilityName = mainAbility_,
            .appIdentifier = bundleAppIdentifier_,
            .appDistributionType = appDistributionType_,
            .crossAppSharedConfig = isBundleCrossAppSharedConfig_,
            .installBundleEnabled = bundleEnableState,
            .includeEnabledInEvent = true,
        };
        FillDualModeEventFields(newInstallParam, installRes);
        installRes.SetMetadataConfigInfos(tokenIdMetadataInfos);
        if (newInstallParam.allUser || IsDriverForAllUser(bundleName_) ||
            IsEnterpriseForAllUser(newInstallParam, bundleName_)) {
            AddBundleStatus(installRes);
        } else if (NotifyBundleStatus(installRes) != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER, "notify status failed for installation");
        }
        if (result == ERR_OK) {
            (void)NotifyAppSkillStatus(appSkillNotifyBundleName_, oldAppSkillNotifyItems_, newAppSkillNotifyItems_,
                appSkillNotifyUserId_);
        }
    }
    if (result == ERR_OK) {
        OnSingletonChange(newInstallParam.GetKillProcess());
        NotifyHapInstalledToExtension(dataMgr_, bundleName_, bundleType_, userId_);
    } else {
        RestoreHaps(bundlePaths, newInstallParam);
    }
    if (!bundlePaths.empty()) {
        SendBundleSystemEvent(
            bundleName_.empty() ? bundlePaths[0] : bundleName_,
            ((isAppExist_ && hasInstalledInUser_) ? BundleEventType::UPDATE : BundleEventType::INSTALL),
            newInstallParam, sysEventInfo_.preBundleScene, result);
    }
    PerfProfile::GetInstance().SetBundleInstallEndTime(GetTickCount());
    DeleteInstallingBundleName(newInstallParam);
    NotifyBundleCallback(isAppExist_ ? NotifyType::UPDATE : NotifyType::INSTALL, uid);
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "InstallBundle finished -n %{public}s -u %{public}d",
        bundleName_.c_str(), newInstallParam.userId);
    return result;
}

ErrCode BaseBundleInstaller::InstallExistedBundleByBundleName(const std::string &bundleName, int32_t userId)
{
    LOG_I(BMS_TAG_INSTALLER, "InstallExistedBundleByBundleName -n %{public}s -u %{public}d", bundleName.c_str(), userId);
    if (bundleName.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "install existed bundle by bundle name failed due to empty bundleName");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    if (userId == Constants::ALL_USERID || userId == Constants::ANY_USERID || userId == Constants::UNSPECIFIED_USERID) {
        LOG_E(BMS_TAG_INSTALLER, "install existed bundle by bundle name failed due to invalid userId");
        return ERR_APPEXECFWK_USER_NOT_EXIST;
    }
    if (!InitDataMgr() || dataMgr_ == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "install existed bundle by bundle name failed due to dataMgr is nullptr");
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    ErrCode userCheck = CheckUserId(userId);
    if (userCheck != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "install existed bundle by bundle name failed due to invalid userId");
        return userCheck;
    }

    InnerBundleInfo info;
    if (!dataMgr_->FetchInnerBundleInfo(bundleName, info)) {
        LOG_E(BMS_TAG_INSTALLER, "install existed bundle by bundle name failed due to bundle not exist");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleUserInfo userInfo;
    if (!info.GetInnerBundleUserInfo(userId, userInfo)) {
        LOG_E(BMS_TAG_INSTALLER,
            "install existed bundle by bundle name failed due to bundle not installed for target userId");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    BundleType bundleType = info.GetApplicationBundleType();
    if (bundleType != BundleType::APP && bundleType != BundleType::ATOMIC_SERVICE) {
        LOG_E(BMS_TAG_INSTALLER, "install existed bundle by bundle name failed due to invalid bundle type");
        return ERR_APPEXECFWK_INSTALL_PARAM_ERROR;
    }

    std::vector<std::string> hapPaths;
    for (const auto &path : info.GetAllHapPaths()) {
        if (path.empty()) {
            continue;
        }
        if (access(path.c_str(), F_OK) != 0) {
            LOG_E(BMS_TAG_INSTALLER, "hap file not found, path: %{public}s", path.c_str());
            return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
        }
        hapPaths.emplace_back(path);
    }
    if (hapPaths.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "install existed bundle by bundle name failed due to empty hapPaths");
        return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
    }

    InstallParam installParam;
    installParam.userId = userId;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.withCopyHaps = true;
    installParam.deviceModeDistributionPolicy = info.GetDeviceModeDistributionPolicy();
    installParam.isEscapeReinstall = true;
    installParam.needSendEvent = true;

    LOG_I(BMS_TAG_INSTALLER,
        "InstallExistedBundleByBundleName param: bundleName=%{public}s, userId=%{public}d, bundleType=%{public}d, "
        "hapCount=%{public}zu, policy=%{public}d, isPreInstall=%{public}d, withCopyHaps=%{public}d, "
        "copyHapToInstallPath=%{public}d, isDualModeClone=%{public}d, forceDualModeCloneInstall=%{public}d, "
        "dualModeDevice=%{public}d, secondaryMode=%{public}d",
        bundleName.c_str(), userId, static_cast<int32_t>(bundleType), hapPaths.size(),
        static_cast<int32_t>(installParam.deviceModeDistributionPolicy), installParam.isPreInstallApp,
        installParam.withCopyHaps, installParam.copyHapToInstallPath, info.IsDualModeCloneApp(),
        installParam.forceDualModeCloneInstall, DualModeHelper::IsDualModeDevice(), DualModeHelper::IsSecondaryMode());

    Constants::AppType appType = info.IsSystemApp() ? Constants::AppType::SYSTEM_APP : Constants::AppType::THIRD_PARTY_APP;
    return InstallBundle(hapPaths, installParam, appType);
}

ErrCode BaseBundleInstaller::InstallBundleByBundleName(
    const std::string &bundleName, const InstallParam &installParam)
{
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "InstallBundleByBundleName -n %{public}s", bundleName.c_str());
    PerfProfile::GetInstance().SetBundleInstallStartTime(GetTickCount());
    sysEventInfo_.startTime = BundleUtil::GetCurrentTimeMs();

    int32_t uid = Constants::INVALID_UID;
    ErrCode result = ProcessInstallBundleByBundleName(bundleName, installParam, uid);
    std::string originalName = bundleName;
    if (DualModeHelper::IsDualModeDevice()) {
        originalName = DualModeHelper::GetOriginalBundleName(bundleName);
    }
    std::map<std::string, std::string> tokenIdMetadataInfos;
    tokenIdMetadataInfos[ServiceConstants::META_KEEP_TOKEN_ID_KEY] = isKeepTokenId_ ? BMS_TRUE : BMS_FALSE;
    if (installParam.needSendEvent && dataMgr_ && !originalName.empty()) {
        NotifyBundleEvents installRes = {
            .type = NotifyType::INSTALL,
            .resultCode = result,
            .accessTokenId = accessTokenId_,
            .uid = uid,
            .bundleType = static_cast<int32_t>(bundleType_),
            .atomicServiceModuleUpgrade = atomicServiceModuleUpgrade_,
            .userId = userId_,
            .bundleName = originalName,
            .modulePackage = moduleName_,
            .appIdentifier = bundleAppIdentifier_,
            .appDistributionType = appDistributionType_,
            .crossAppSharedConfig = isBundleCrossAppSharedConfig_,
            .isInstallByBundleName = true,
        };
        FillDualModeEventFields(installParam, installRes);
        installRes.SetMetadataConfigInfos(tokenIdMetadataInfos);
        if (installParam.concentrateSendEvent) {
            AddNotifyBundleEvents(installRes);
        } else if (IsDriverForAllUser(bundleName) || IsEnterpriseForAllUser(installParam, bundleName)) {
            AddBundleStatus(installRes);
        } else if (NotifyBundleStatus(installRes) != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER, "notify status failed for installation");
        }
        if (result == ERR_OK) {
            (void)NotifyAppSkillStatus(appSkillNotifyBundleName_, oldAppSkillNotifyItems_, newAppSkillNotifyItems_,
                appSkillNotifyUserId_);
        }
    }

    if (result == ERR_OK) {
        NotifyHapInstalledToExtension(dataMgr_, originalName, bundleType_, userId_);
    }

    SendBundleSystemEvent(
        bundleName,
        BundleEventType::INSTALL,
        installParam,
        installParam.isPreInstallApp ? InstallScene::CREATE_USER : InstallScene::NORMAL,
        result);
    PerfProfile::GetInstance().SetBundleInstallEndTime(GetTickCount());
    LOG_I(BMS_TAG_INSTALLER, "finish install %{public}s resultCode: %{public}d", bundleName.c_str(), result);
    return result;
}

ErrCode BaseBundleInstaller::Recover(
    const std::string &bundleName, const InstallParam &installParam)
{
    LOG_I(BMS_TAG_INSTALLER, "begin to process bundle recover by bundleName, which is %{public}s", bundleName.c_str());
    PerfProfile::GetInstance().SetBundleInstallStartTime(GetTickCount());
    sysEventInfo_.startTime = BundleUtil::GetCurrentTimeMs();
    int32_t userId = GetUserId(installParam.userId);
    ErrCode result = CheckAppBlackList(bundleName, userId);
    if (result != ERR_OK) {
        return result;
    }
    int32_t uid = Constants::INVALID_UID;
    result = ProcessRecover(bundleName, installParam, uid);
    std::map<std::string, std::string> tokenIdMetadataInfos;
    tokenIdMetadataInfos[ServiceConstants::META_KEEP_TOKEN_ID_KEY] = isKeepTokenId_ ? BMS_TRUE : BMS_FALSE;
    if (installParam.needSendEvent && dataMgr_) {
        NotifyBundleEvents installRes = {
            .type = NotifyType::INSTALL,
            .resultCode = result,
            .accessTokenId = accessTokenId_,
            .uid = uid,
            .bundleType = static_cast<int32_t>(bundleType_),
            .bundleName = bundleName,
            .modulePackage = moduleName_,
            .appIdentifier = bundleAppIdentifier_,
            .appDistributionType = appDistributionType_,
            .crossAppSharedConfig = isBundleCrossAppSharedConfig_,
            .isRecover = true,
        };
        FillDualModeEventFields(installParam, installRes);
        installRes.SetMetadataConfigInfos(tokenIdMetadataInfos);
        if (NotifyBundleStatus(installRes) != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER, "notify status failed for installation");
        }
        if (result == ERR_OK) {
            (void)NotifyAppSkillStatus(appSkillNotifyBundleName_, oldAppSkillNotifyItems_, newAppSkillNotifyItems_,
                appSkillNotifyUserId_);
        }
    }

    if (result == ERR_OK) {
        NotifyHapInstalledToExtension(dataMgr_, bundleName, bundleType_, userId_);
    }

    auto recoverInstallParam = installParam;
    recoverInstallParam.isPreInstallApp = true;
    SendBundleSystemEvent(
        bundleName,
        BundleEventType::RECOVER,
        recoverInstallParam,
        sysEventInfo_.preBundleScene,
        result);
    PerfProfile::GetInstance().SetBundleInstallEndTime(GetTickCount());
    LOG_D(BMS_TAG_INSTALLER, "finish to process %{public}s bundle recover", bundleName.c_str());
    return result;
}

ErrCode BaseBundleInstaller::UninstallBundle(const std::string &bundleName, const InstallParam &installParam)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    CheckSystemFreeSizeAndClean();
    LOG_I(BMS_TAG_INSTALLER, "begin to process %{public}s bundle uninstall", bundleName.c_str());
    PerfProfile::GetInstance().SetBundleUninstallStartTime(GetTickCount());
    sysEventInfo_.startTime = BundleUtil::GetCurrentTimeMs();
    // Reset event fields because internal batch uninstalls reuse this installer instance.
    uninstallDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::UNSPECIFIED;
    uninstallAppSandboxPolicy_ = AppSandboxPolicy::SHARED_SANDBOX;
    uninstallAppIndex_ = Constants::DEFAULT_APP_INDEX;
    uninstallBundleOldAppIds_.clear();
    uninstallBundleAppId_.clear();
    appIdentifier_.clear();

    std::string developerId = GetDeveloperId(bundleName);
    std::string assetAccessGroups = GetAssetAccessGroups(bundleName);

    // uninstall all sandbox app before
    UninstallAllSandboxApps(bundleName, installParam.userId);

    int32_t uid = Constants::INVALID_UID;
    bool isUninstalledFromBmsExtension = false;
    ErrCode result = ProcessBundleUninstall(bundleName, installParam, uid);
    if (result == ERR_APPEXECFWK_UNINSTALL_STATE_NOT_ALLOW) {
        CheckBundleNameAndStratAbility(bundleName, appIdentifier_);
    }
    if (result == ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE) {
        ErrCode bmsExtensionResult = UninstallBundleFromBmsExtension(bundleName);
        if (bmsExtensionResult == ERR_OK) {
            isUninstalledFromBmsExtension = true;
            result = ERR_OK;
        } else if (bmsExtensionResult == ERR_APPEXECFWK_UNINSTALL_DISPOSED_RULE_FAILED) {
            result = ERR_APPEXECFWK_UNINSTALL_DISPOSED_RULE_FAILED;
        }
    }
    if (!installParam.isKeepData && (result == ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE ||
        result == ERR_APPEXECFWK_USER_NOT_INSTALL_HAP) &&
        DeleteUninstallBundleInfoFromDb(bundleName)) {
        DelayedSingleton<BmsUpdateSelinuxMgr>::GetInstance()->DeleteBundle(bundleName, userId_, 0);
        LOG_I(BMS_TAG_INSTALLER, "del uninstalled bundle %{public}s dir and info", bundleName.c_str());
        SendBundleSystemEvent(bundleName, BundleEventType::UNINSTALL, installParam,
            sysEventInfo_.preBundleScene, ERR_OK);
        return ERR_OK;
    }

    if (result == ERR_OK) {
        if (!isUninstalledFromBmsExtension) {
            NotifyHapUninstalledToExtension(bundleName, userId_);
        }
        UtdHandler::UninstallUtdAsync(bundleName, userId_);
#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
        if (!installParam.isRemoveUser) {
            DefaultAppMgr::GetInstance().HandleUninstallBundle(userId_, bundleName, 0);
        }
#endif
    }

    std::map<std::string, std::string> tokenIdMetadataInfos;
    tokenIdMetadataInfos[ServiceConstants::META_KEEP_TOKEN_ID_KEY] = isKeepTokenId_ ? BMS_TRUE : BMS_FALSE;
    if (installParam.needSendEvent && dataMgr_) {
        NotifyBundleEvents installRes = {
            .isAgingUninstall = installParam.isAgingUninstall,
            .isBmsExtensionUninstalled = isUninstalledFromBmsExtension,
            .type = NotifyType::UNINSTALL_BUNDLE,
            .resultCode = result,
            .accessTokenId = accessTokenId_,
            .uid = uid,
            .bundleType = static_cast<int32_t>(bundleType_),
            .bundleName = bundleName,
            .appId = uninstallBundleAppId_,
            .appIdentifier = appIdentifier_,
            .oldAppIds = uninstallBundleOldAppIds_,
            .appDistributionType = appDistributionType_,
            .developerId = developerId,
            .assetAccessGroups = assetAccessGroups,
            .keepData = installParam.isKeepData,
            .crossAppSharedConfig = isBundleCrossAppSharedConfig_,
            .allowListenBundles = allowListenBundles_,
        };
        FillDualModeUninstallEventFields(installRes);
        installRes.SetMetadataConfigInfos(tokenIdMetadataInfos);

        if (installParam.concentrateSendEvent) {
            AddNotifyBundleEvents(installRes);
        } else if (NotifyBundleStatus(installRes) != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER, "notify status failed for installation");
        }
        if (result == ERR_OK) {
            (void)NotifyAppSkillStatus(appSkillNotifyBundleName_, oldAppSkillNotifyItems_, newAppSkillNotifyItems_,
                appSkillNotifyUserId_);
        }
    }
    if (result != ERR_OK) {
        // Reconcile cache (v10, R-15): the uninstall failed and the DB record
        // was restored — rebuild the cache from the restored record (fan-out
        // over its user set) so the terminal state stays consistent. The
        // success-path removals are carried by the pre-DB delete points
        // (RemoveBundle / RemoveBundleUserData). Best-effort (INV-3).
        HandleReconcileCache();
    }
    NotifyBundleCallback(NotifyType::UNINSTALL_BUNDLE, uid);
    SendBundleSystemEvent(bundleName, BundleEventType::UNINSTALL, installParam, sysEventInfo_.preBundleScene, result);
    PerfProfile::GetInstance().SetBundleUninstallEndTime(GetTickCount());
    LOG_D(BMS_TAG_INSTALLER, "finish to process %{public}s bundle uninstall", bundleName.c_str());
    return result;
}

bool BaseBundleInstaller::IsAllowEnterPrise()
{
    if (!OHOS::system::GetBoolParameter(ServiceConstants::ALLOW_ENTERPRISE_BUNDLE, false) &&
        !OHOS::system::GetBoolParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, false)) {
        LOG_E(BMS_TAG_INSTALLER, "not enterprise device or developer mode is off");
        return false;
    }
    return true;
}

void BaseBundleInstaller::MarkIsForceUninstall(const std::string &bundleName, bool isForceUninstalled)
{
    if (!dataMgr_) {
        LOG_E(BMS_TAG_INSTALLER, "dataMgr is nullptr");
        return;
    }
 
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(bundleName);
    if (!dataMgr_->GetPreInstallBundleInfo(bundleName, preInstallBundleInfo)) {
        LOG_D(BMS_TAG_INSTALLER, "No PreInstallBundleInfo(%{public}s) in db", bundleName.c_str());
        return;
    }
    if (isForceUninstalled) {
        preInstallBundleInfo.AddForceUnisntalledUser(userId_);
        dataMgr_->SavePreInstallBundleInfo(bundleName, preInstallBundleInfo);
    }
    return;
}

bool BaseBundleInstaller::CheckCanInstallPreBundle(const std::string &bundleName, const int32_t userId)
{
    if (!InitDataMgr()) {
        LOG_E(BMS_TAG_INSTALLER, "DataMgr null");
        return false;
    }
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(bundleName);
    dataMgr_->GetPreInstallBundleInfo(bundleName, preInstallBundleInfo);
    if (!preInstallBundleInfo.HasForceUninstalledUser(userId)) {
        LOG_D(BMS_TAG_INSTALLER, "GetBundleNameForUid %{public}s is not forceuninstalled in  %{public}d",
            bundleName.c_str(), userId);
        return true;
    }
    return false;
}

ErrCode BaseBundleInstaller::CheckUninstallInnerBundleInfo(const InnerBundleInfo &info, const std::string &bundleName)
{
    if (!info.IsRemovable()) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLER, "uninstall system app");
        return ERR_APPEXECFWK_UNINSTALL_SYSTEM_APP_ERROR;
    }
    if (!info.GetUninstallState()) {
        LOG_E(BMS_TAG_INSTALLER, "bundle : %{public}s can not be uninstalled, isRemovable : %{public}d, "
            "uninstallState : %{public}d", bundleName.c_str(), info.IsRemovable(), info.GetUninstallState());
        return ERR_APPEXECFWK_UNINSTALL_STATE_NOT_ALLOW;
    }
    if (info.GetApplicationBundleType() != BundleType::SHARED) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall bundle is not shared library");
        return ERR_APPEXECFWK_UNINSTALL_SHARE_APP_LIBRARY_IS_NOT_EXIST;
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::UninstallBundleByUninstallParam(const UninstallParam &uninstallParam)
{
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "begin to process cross-app %{public}s uninstall",
        uninstallParam.bundleName.c_str());
    const std::string &bundleName = uninstallParam.bundleName;
    int32_t versionCode = uninstallParam.versionCode;
    versionCode_ = versionCode;
    if (bundleName.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall bundle name or module name empty");
        return ERR_APPEXECFWK_UNINSTALL_SHARE_APP_LIBRARY_IS_NOT_EXIST;
    }
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR;
    }
    auto &mtx = dataMgr_->GetBundleMutex(bundleName);
    std::lock_guard lock {mtx};
    bool isAppExist = false;
    InnerBundleInfo info;
    if (!InitTempBundleFromCache(info, isAppExist, bundleName) || !isAppExist) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall bundle info missing");
        return ERR_APPEXECFWK_UNINSTALL_SHARE_APP_LIBRARY_IS_NOT_EXIST;
    }
    ScopeGuard enableGuard([&] { dataMgr_->EnableBundle(bundleName); });
    ErrCode ret = CheckUninstallInnerBundleInfo(info, bundleName);
    if (ret != ERR_OK) {
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "CheckUninstallInnerBundleInfo failed, errcode: %{public}d", ret);
        return ret;
    }
    if (dataMgr_->CheckHspVersionIsRelied(versionCode, info)) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall shared library is relied");
        return ERR_APPEXECFWK_UNINSTALL_SHARE_APP_LIBRARY_IS_RELIED;
    }
    // if uninstallParam do not contain versionCode, versionCode is ALL_VERSIONCODE
    std::vector<uint32_t> versionCodes = info.GetAllHspVersion();
    if (versionCode != Constants::ALL_VERSIONCODE &&
        std::find(versionCodes.begin(), versionCodes.end(), versionCode) == versionCodes.end()) {
        LOG_E(BMS_TAG_INSTALLER, "input versionCode is not exist");
        return ERR_APPEXECFWK_UNINSTALL_SHARE_APP_LIBRARY_IS_NOT_EXIST;
    }
    std::string uninstallDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName;
    ret = UninstallHspAndBundle(info, versionCode, uninstallDir);
    if (ret == ERR_OK && isBundleExist_) {
        // Reconcile cache (v10, ADR-13): single-version uninstall keeps the
        // record alive with the remaining versions — rebuild from the
        // post-removal state. The whole-package removal is carried by the
        // pre-DB delete inside UninstallHspBundle. This chain is HSP-only
        // (CheckUninstallInnerBundleInfo gates on BundleType::SHARED); the
        // SHARED record carries the empty user set (v14 — no user
        // dimension). Best-effort (INV-3).
        InitDualModeBundleName(info);
        userId_ = Constants::DEFAULT_USERID;
        HandleReconcileCache();
    }
    return ret;
}

ErrCode BaseBundleInstaller::UninstallHspBundle(std::string &uninstallDir, const std::string &bundleName)
{
    LOG_D(BMS_TAG_INSTALLER, "begin to process hsp bundle %{public}s uninstall", bundleName.c_str());
    // remove bundle dir first, then delete data in bundle data manager
    ErrCode errCode;
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
     // delete bundle bunlde in data
    if (!dataMgr_->UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_START)) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall start failed");
        return ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR;
    }
    if ((errCode = InstalldClient::GetInstance()->RemoveDir(
        uninstallDir, BundleDirScene::REMOVE_BUNDLE_CODE_DIR, bundleName)) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "delete dir %{public}s failed", uninstallDir.c_str());
        return errCode;
    }
    // Reconcile cache (v10, ADR-13/R-15): whole-HSP uninstall — drop the cache
    // BEFORE the DB record removal below. This chain is HSP-only
    // (BundleType::SHARED): the record is a single shared copy under the
    // public cache directory (v11, no user dimension). Best-effort (INV-3).
    ReconcileCacheHelper::RemoveCache(bundleName);
    if (!dataMgr_->UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_SUCCESS)) {
        LOG_E(BMS_TAG_INSTALLER, "update uninstall success failed");
        return ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR;
    }
    AOTHandler::DeleteHostPrivateSharedHspAOT(bundleName);
    // delete router map for hsp
    if (!dataMgr_->DeleteRouterInfo(bundleName)) {
        LOG_W(BMS_TAG_INSTALLER, "bundleName: %{public}s delete router map failed", bundleName.c_str());
    }
    if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo(bundleName)) {
        LOG_W(BMS_TAG_INSTALLER, "bundleName: %{public}s delete appProvisionInfo failed", bundleName.c_str());
    }
    userId_ = Constants::ALL_USERID;
    PerfProfile::GetInstance().SetBundleUninstallEndTime(GetTickCount());
    /* remove sign profile from code signature for cross-app hsp */
    RemoveProfileFromCodeSign(bundleName);
    return ERR_OK;
}

ErrCode BaseBundleInstaller::UninstallHspVersion(std::string &uninstallDir, int32_t versionCode, InnerBundleInfo &info)
{
    LOG_D(BMS_TAG_INSTALLER, "begin to process hsp bundle %{public}s uninstall", info.GetBundleName().c_str());
    // remove bundle dir first, then delete data in innerBundleInfo
    ErrCode errCode;
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    if (!dataMgr_->UpdateBundleInstallState(GetEffectiveBundleName(info), InstallState::UNINSTALL_START)) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall start failed");
        return ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR;
    }
    if ((errCode = InstalldClient::GetInstance()->RemoveDir(
        uninstallDir, BundleDirScene::REMOVE_BUNDLE_CODE_DIR, info.GetBundleName())) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "delete dir %{public}s failed", uninstallDir.c_str());
        return errCode;
    }
    if (static_cast<uint32_t>(versionCode) == info.GetVersionCode()) {
        info.ResetAOTFlags();
        AOTHandler::DeleteHostPrivateSharedHspAOT(info.GetBundleName());
    } else {
        AOTHandler::DeleteHostPrivateSharedHspAOT(info.GetBundleName(), static_cast<uint32_t>(versionCode));
    }
    // Reconcile cache (v10, ADR-13/R-15): single-version uninstall keeps the
    // record alive with the remaining versions — drop the cache BEFORE the
    // module-level DB removal below; the wrapper tail rebuilds from the
    // post-removal state. HSP-only chain: single shared copy under the
    // public cache directory (v11, no user dimension). Best-effort (INV-3).
    ReconcileCacheHelper::RemoveCache(GetEffectiveBundleName(info));
    if (!dataMgr_->RemoveHspModuleByVersionCode(versionCode, info)) {
        LOG_E(BMS_TAG_INSTALLER, "remove hsp module by versionCode failed");
        return ERR_APPEXECFWK_RMV_HSP_BY_VERSION_ERROR;
    }
    if (!dataMgr_->UpdateBundleInstallState(GetEffectiveBundleName(info), InstallState::INSTALL_SUCCESS)) {
        LOG_E(BMS_TAG_INSTALLER, "update install success failed");
        return ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR;
    }

    userId_ = Constants::ALL_USERID;
    PerfProfile::GetInstance().SetBundleUninstallEndTime(GetTickCount());
    return ERR_OK;
}

ErrCode BaseBundleInstaller::UninstallHspAndBundle(InnerBundleInfo &info, int32_t &versionCode,
    std::string &uninstallDir)
{
    sysEventInfo_.startTime = BundleUtil::GetCurrentTimeMs();
    std::vector<uint32_t> versionCodes = info.GetAllHspVersion();
    InstallParam installParam;
    ErrCode ret = ERR_OK;
    if ((versionCodes.size() > SINGLE_HSP_VERSION && versionCode == Constants::ALL_VERSIONCODE) ||
        versionCodes.size() == SINGLE_HSP_VERSION) {
        ErrCode ret = UninstallHspBundle(uninstallDir, info.GetBundleName());
        if (ret == ERR_OK) {
            // Whole-package uninstall removed the bundle record: the F-01 cache
            // hook reads this state to remove the reconcile cache (ADR-9).
            isBundleExist_ = false;
        }
        SendBundleSystemEvent(info.GetBundleName(), BundleEventType::UNINSTALL, installParam,
            sysEventInfo_.preBundleScene, ret);
        return ret;
    }
    uninstallDir += std::string(ServiceConstants::PATH_SEPARATOR) +
        HSP_VERSION_PREFIX + std::to_string(versionCode);
    ret = UninstallHspVersion(uninstallDir, versionCode, info);
    if (ret == ERR_OK) {
        // Single-version uninstall keeps the record alive with the remaining
        // versions: the F-01 cache hook rebuilds from the post-removal state (ADR-9).
        isBundleExist_ = true;
    }
    SendBundleSystemEvent(info.GetBundleName(), BundleEventType::UNINSTALL, installParam,
        sysEventInfo_.preBundleScene, ret);
    return ret;
}

ErrCode BaseBundleInstaller::UninstallBundle(
    const std::string &bundleName, const std::string &modulePackage, const InstallParam &installParam)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    CheckSystemFreeSizeAndClean();
    LOG_I(BMS_TAG_INSTALLER, "begin to process %{public}s module in %{public}s uninstall",
        modulePackage.c_str(), bundleName.c_str());
    PerfProfile::GetInstance().SetBundleUninstallStartTime(GetTickCount());
    sysEventInfo_.startTime = BundleUtil::GetCurrentTimeMs();
    // Reset event fields because internal batch uninstalls reuse this installer instance.
    uninstallDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::UNSPECIFIED;
    uninstallAppSandboxPolicy_ = AppSandboxPolicy::SHARED_SANDBOX;
    uninstallAppIndex_ = Constants::DEFAULT_APP_INDEX;
    uninstallBundleOldAppIds_.clear();
    uninstallBundleAppId_.clear();
    appIdentifier_.clear();

    std::string developerId;
    std::string assetAccessGroups;
    std::vector<std::string> moduleNames;
    GetModuleNames(bundleName, moduleNames);
    if (moduleNames.size() == 1) {
        developerId = GetDeveloperId(bundleName);
        assetAccessGroups = GetAssetAccessGroups(bundleName);
    }
    // uninstall all sandbox app before
    UninstallAllSandboxApps(bundleName, installParam.userId);

    int32_t uid = Constants::INVALID_UID;
    bool isUninstalledFromBmsExtension = false;
    ErrCode result = ProcessBundleUninstall(bundleName, modulePackage, installParam, uid);
    if (result == ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE) {
        ErrCode bmsExtensionResult = UninstallBundleFromBmsExtension(bundleName);
        if (bmsExtensionResult == ERR_OK) {
            isUninstalledFromBmsExtension = true;
            result = ERR_OK;
        } else if (bmsExtensionResult == ERR_APPEXECFWK_UNINSTALL_DISPOSED_RULE_FAILED) {
            result = ERR_APPEXECFWK_UNINSTALL_DISPOSED_RULE_FAILED;
        }
    }
    std::map<std::string, std::string> tokenIdMetadataInfos;
    tokenIdMetadataInfos[ServiceConstants::META_KEEP_TOKEN_ID_KEY] = isKeepTokenId_ ? BMS_TRUE : BMS_FALSE;
    if (installParam.needSendEvent && dataMgr_) {
        NotifyBundleEvents installRes = {
            .isAgingUninstall = installParam.isAgingUninstall,
            .isBmsExtensionUninstalled = isUninstalledFromBmsExtension,
            .type = NotifyType::UNINSTALL_MODULE,
            .resultCode = result,
            .accessTokenId = accessTokenId_,
            .uid = uid,
            .bundleType = static_cast<int32_t>(bundleType_),
            .bundleName = bundleName,
            .modulePackage = modulePackage,
            .appId = uninstallBundleAppId_,
            .appIdentifier = appIdentifier_,
            .oldAppIds = uninstallBundleOldAppIds_,
            .appDistributionType = appDistributionType_,
            .developerId = developerId,
            .assetAccessGroups = assetAccessGroups,
            .keepData = installParam.isKeepData,
            .isBundleExist = isBundleExist_,
            .crossAppSharedConfig = isBundleCrossAppSharedConfig_,
            .allowListenBundles = allowListenBundles_,
        };
        FillDualModeUninstallEventFields(installRes);
        installRes.SetMetadataConfigInfos(tokenIdMetadataInfos);
        if (NotifyBundleStatus(installRes) != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER, "notify status failed for installation");
        }
        if (result == ERR_OK) {
            (void)NotifyAppSkillStatus(appSkillNotifyBundleName_, oldAppSkillNotifyItems_, newAppSkillNotifyItems_,
                appSkillNotifyUserId_);
        }
    }
    if (result == ERR_OK && isBundleExist_) {
        // Reconcile cache (v10, ADR-13): module uninstall keeps the record
        // alive with the remaining modules — rebuild from the post-removal
        // state (fan-out over the record's user set, R-16). The whole-record
        // removal (last module / only user) is carried by the pre-DB deletes
        // inside RemoveBundle / RemoveBundleUserData. Best-effort (INV-3).
        HandleReconcileCache();
    }

    // Notify when the module uninstall removed the application (fully or for this user).
    if (result == ERR_OK && !isUninstalledFromBmsExtension && InitDataMgr()) {
        InnerBundleInfo info;
        bool bundleExists = dataMgr_->QueryInnerBundleInfo(bundleName, info);
        if (!bundleExists || !info.HasInnerBundleUserInfo(userId_)) {
            NotifyHapUninstalledToExtension(bundleName, userId_);
        }
    }

    SendBundleSystemEvent(bundleName, BundleEventType::UNINSTALL, installParam, sysEventInfo_.preBundleScene, result);
    PerfProfile::GetInstance().SetBundleUninstallEndTime(GetTickCount());
    LOG_D(BMS_TAG_INSTALLER, "finish uninstall %{public}s in %{public}s", modulePackage.c_str(), bundleName.c_str());
    return result;
}

bool BaseBundleInstaller::UninstallAppControl(
    const std::string &appId, const std::string &appIdentifier, int32_t userId)
{
#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
    std::vector<std::string> appIds;
    ErrCode ret = DelayedSingleton<AppControlManager>::GetInstance()->GetAppInstallControlRule(
        AppControlConstants::EDM_CALLING, AppControlConstants::APP_DISALLOWED_UNINSTALL, userId, appIds);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "GetAppInstallControlRule failed code:%{public}d", ret);
        return true;
    }
    if (!appIdentifier.empty() && std::find(appIds.begin(), appIds.end(), appIdentifier) != appIds.end()) {
        LOG_W(BMS_TAG_INSTALLER, "appIdentifier :%{private}s is not removable", appIdentifier.c_str());
        return false;
    }
    if (std::find(appIds.begin(), appIds.end(), appId) != appIds.end()) {
        LOG_W(BMS_TAG_INSTALLER, "appId :%{public}s is not removable", appId.c_str());
        return false;
    }
    return true;
#else
    LOG_W(BMS_TAG_INSTALLER, "appId is not removable");
    return true;
#endif
}

ErrCode BaseBundleInstaller::InstallNormalAppControl(
    const std::string &installAppId,
    const std::string &appIdentifier,
    int32_t userId,
    bool isPreInstallApp)
{
    LOG_D(BMS_TAG_INSTALLER, "InstallNormalAppControl start ");
#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
    if (isPreInstallApp) {
        LOG_D(BMS_TAG_INSTALLER, "the preInstalled app does not support app control feature");
        return ERR_OK;
    }
    std::vector<std::string> allowedAppIds;
    ErrCode ret = DelayedSingleton<AppControlManager>::GetInstance()->GetAppInstallControlRule(
        AppControlConstants::EDM_CALLING, AppControlConstants::APP_ALLOWED_INSTALL, userId, allowedAppIds);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "GetAppInstallControlRule allowedInstall failed code:%{public}d", ret);
        return ret;
    }

    std::vector<std::string> disallowedAppIds;
    ret = DelayedSingleton<AppControlManager>::GetInstance()->GetAppInstallControlRule(
        AppControlConstants::EDM_CALLING, AppControlConstants::APP_DISALLOWED_INSTALL, userId, disallowedAppIds);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "GetAppInstallControlRule disallowedInstall failed code:%{public}d", ret);
        return ret;
    }

    // disallowed list and allowed list all empty.
    if (disallowedAppIds.empty() && allowedAppIds.empty()) {
        return ERR_OK;
    }

    return CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);
#else
    LOG_W(BMS_TAG_INSTALLER, "app control is disable");
    return ERR_OK;
#endif
}

#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
ErrCode BaseBundleInstaller::CheckInstallPermission(
    const std::string &appId,
    const std::string &appIdentifier,
    const std::vector<std::string> &allowedAppIds,
    const std::vector<std::string> &disallowedAppIds)
{
    LOG_D(BMS_TAG_INSTALLER, "CheckInstallPermission start ");
    std::string targetId = appIdentifier.empty() ? appId : appIdentifier;
    // only allowed list empty.
    if (allowedAppIds.empty()) {
        if (std::find(disallowedAppIds.begin(), disallowedAppIds.end(), targetId) != disallowedAppIds.end()) {
            LOG_E(BMS_TAG_INSTALLER, "disallowedAppIds:%{public}s is disallow install", targetId.c_str());
            return ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL;
        }
        if (!appIdentifier.empty() &&
            std::find(disallowedAppIds.begin(), disallowedAppIds.end(), appId) != disallowedAppIds.end()) {
            LOG_E(BMS_TAG_INSTALLER, "disallowedAppIds:%{public}s is disallow install", appId.c_str());
            return ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL;
        }
        return ERR_OK;
    }

    // only disallowed list empty.
    if (disallowedAppIds.empty()) {
        if (std::find(allowedAppIds.begin(), allowedAppIds.end(), targetId) != allowedAppIds.end()) {
            return ERR_OK;
        }
        if (!appIdentifier.empty() &&
            std::find(allowedAppIds.begin(), allowedAppIds.end(), appId) != allowedAppIds.end()) {
            return ERR_OK;
        }
        LOG_E(BMS_TAG_INSTALLER, "allowedAppIds:%{public}s is disallow install", targetId.c_str());
        return ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL;
    }

    // disallowed list and allowed list all not empty.
    bool inDisallowed = std::find(disallowedAppIds.begin(), disallowedAppIds.end(), targetId) != disallowedAppIds.end();
    bool inAllowed = std::find(allowedAppIds.begin(), allowedAppIds.end(), targetId) != allowedAppIds.end();
    if (!appIdentifier.empty()) {
        if (!inAllowed || inDisallowed) {
            LOG_E(BMS_TAG_INSTALLER, "%{public}s is disallow install", targetId.c_str());
            return ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL;
        }
        return ERR_OK;
    }
    inDisallowed = std::find(disallowedAppIds.begin(), disallowedAppIds.end(), appId) != disallowedAppIds.end();
    inAllowed = std::find(allowedAppIds.begin(), allowedAppIds.end(), appId) != allowedAppIds.end();
    if (!inAllowed || inDisallowed) {
        LOG_E(BMS_TAG_INSTALLER, "%{public}s is disallow install", targetId.c_str());
        return ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL;
    }
    return ERR_OK;
}
#endif

void BaseBundleInstaller::UpdateInstallerState(const InstallerState state)
{
    LOG_D(BMS_TAG_INSTALLER, "UpdateInstallerState in BaseBundleInstaller state %{public}d",
        static_cast<int32_t>(state));
    SetInstallerState(state);
}

void BaseBundleInstaller::SaveOldRemovableInfo(
    InnerModuleInfo &newModuleInfo, InnerBundleInfo &oldInfo, bool existModule)
{
    if (existModule) {
        // save old module useId isRemovable info to new module
        auto oldModule = oldInfo.FetchInnerModuleInfos().find(newModuleInfo.modulePackage);
        if (oldModule == oldInfo.FetchInnerModuleInfos().end()) {
            LOG_E(BMS_TAG_INSTALLER, "can not find module %{public}s in oldInfo", newModuleInfo.modulePackage.c_str());
            return;
        }
        newModuleInfo.isRemovableSet = oldModule->second.isRemovableSet;
        for (const auto &remove : oldModule->second.isRemovable) {
            auto result = newModuleInfo.isRemovable.try_emplace(remove.first, remove.second);
            if (!result.second) {
                LOG_E(BMS_TAG_INSTALLER, "%{public}s removable add %{public}s from old:%{public}d failed",
                    newModuleInfo.modulePackage.c_str(), remove.first.c_str(), remove.second);
            }
            LOG_D(BMS_TAG_INSTALLER, "%{public}s removable add %{public}s from old:%{public}d",
                newModuleInfo.modulePackage.c_str(), remove.first.c_str(), remove.second);
        }
    }
}

void BaseBundleInstaller::CheckEnableRemovable(std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    InnerBundleInfo &oldInfo, int32_t &userId, bool isFreeInstallFlag, bool isAppExist)
{
    for (auto &item : newInfos) {
        std::map<std::string, InnerModuleInfo> &moduleInfo = item.second.FetchInnerModuleInfos();
        bool hasInstalledInUser = oldInfo.HasInnerBundleUserInfo(userId);
        // now there are three cases for set haps isRemovable true:
        // 1. FREE_INSTALL flag
        // 2. bundle not exist in current user
        // 3. bundle exist, hap not exist
        // 4. hap exist not in current userId
        for (auto &iter : moduleInfo) {
            LOG_D(BMS_TAG_INSTALLER, "%{public}s, %{public}d, %{public}d, %{public}d",
                iter.second.modulePackage.c_str(), userId, isFreeInstallFlag, isAppExist);
            bool existModule = oldInfo.FindModule(iter.second.modulePackage);
            bool hasModuleInUser = item.second.IsUserExistModule(iter.second.moduleName, userId);
            LOG_D(BMS_TAG_INSTALLER, "%{public}d, (%{public}d), (%{public}d)",
                hasInstalledInUser, existModule, hasModuleInUser);
            if (isFreeInstallFlag && (!isAppExist || !hasInstalledInUser || !existModule || !hasModuleInUser)) {
                LOG_D(BMS_TAG_INSTALLER, "%{public}d, %{public}d (%{public}d)",
                    hasInstalledInUser, isAppExist, existModule);
                item.second.SetModuleRemovable(iter.second.moduleName, true, userId);
                SaveOldRemovableInfo(iter.second, oldInfo, existModule);
            }
        }
    }
}

bool BaseBundleInstaller::CheckDuplicateProxyData(const InnerBundleInfo &newInfo,
    const InnerBundleInfo &oldInfo)
{
    std::vector<ProxyData> proxyDatas;
    oldInfo.GetAllProxyDataInfos(proxyDatas);
    newInfo.GetAllProxyDataInfos(proxyDatas);
    return CheckDuplicateProxyData(proxyDatas);
}

bool BaseBundleInstaller::CheckDuplicateProxyData(const std::unordered_map<std::string, InnerBundleInfo> &newInfos)
{
    std::vector<ProxyData> proxyDatas;
    for (const auto &innerBundleInfo : newInfos) {
        innerBundleInfo.second.GetAllProxyDataInfos(proxyDatas);
    }
    return CheckDuplicateProxyData(proxyDatas);
}

bool BaseBundleInstaller::CheckDuplicateProxyData(const std::vector<ProxyData> &proxyDatas)
{
    std::set<std::string> uriSet;
    for (const auto &proxyData : proxyDatas) {
        if (!uriSet.insert(proxyData.uri).second) {
            LOG_E(BMS_TAG_INSTALLER, "uri %{public}s in proxyData is duplicated", proxyData.uri.c_str());
            return false;
        }
    }
    return true;
}

static ErrCode CheckRetainedPcModules(const std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    const InnerBundleInfo &oldInfo)
{
    std::set<std::string> incomingModules;
    for (const auto &entry : newInfos) {
        incomingModules.emplace(entry.second.GetCurrentModulePackage());
    }
    for (const auto &entry : oldInfo.GetInnerModuleInfos()) {
        if (incomingModules.count(entry.first) == 0 && !BundleInstallChecker::IsPcModule(entry.second.deviceTypes)) {
            return ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE;
        }
    }
    return ERR_OK;
}

static ErrCode CheckCloneUpdatePackageSize(const std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    const InnerBundleInfo &oldInfo, bool replaceModules)
{
    if (oldInfo.GetCloneBundleAppIndexes().empty()) {
        return ERR_OK;
    }
    std::vector<std::string> hapPaths;
    std::set<std::string> incomingModules;
    for (const auto &item : newInfos) {
        hapPaths.emplace_back(item.first);
        incomingModules.emplace(item.second.GetCurrentModulePackage());
    }
    if (!replaceModules) {
        for (const auto &[modulePackage, moduleInfo] : oldInfo.GetInnerModuleInfos()) {
            if (incomingModules.count(modulePackage) == 0) {
                hapPaths.emplace_back(moduleInfo.hapPath);
            }
        }
    }
    return BundleUtil::CheckAppInstancePackageSize(hapPaths);
}

ErrCode BaseBundleInstaller::InnerProcessBundleInstall(std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    InnerBundleInfo &oldInfo, const InstallParam &installParam, int32_t &uid)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_NOFUNC_I(BMS_TAG_INSTALLER,
        "InnerProcessBundleInstall -n %{public}s -u %{public}d -f %{public}hhd isAppExist:%{public}d",
        bundleName_.c_str(), userId_, installParam.installFlag, isAppExist_);
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    SetOldAppIsEncrypted(oldInfo);

    // DUAL_MODE: different-package <-> non-different-package transitions are not allowed on update.
    CHECK_RESULT(CheckDualModeCategoryConsistency(oldInfo, installParam),
        "Dual mode category consistency check failed %{public}d");
    // DUAL_MODE: cross-mode consistency — when installing in a different mode, if the same bundleName
    // exists in tempBundleInfos_, its deviceModeDistributionPolicy must agree with the current install on different-package-ness.
    CHECK_RESULT(CheckDualModeCategoryConsistencyInTemp(installParam),
        "Dual mode cross-map (tempBundleInfos_) category consistency check failed %{public}d");

    KillRelatedProcessIfArkWeb(installParam.isOTA);
    ErrCode result = ERR_OK;
    result = CheckAppService(newInfos.begin()->second, oldInfo, isAppExist_);
    CHECK_RESULT(result, "Check appService failed %{public}d");
    bool u1Enable = false;
    result = bundleInstallChecker_->CheckU1EnableSameInHaps(newInfos, bundleName_, u1Enable);
    CHECK_RESULT(result, "Check u1Enable in haps same failed %{public}d");

    if (installParam.needSavePreInstallInfo) {
        // Dual-mode: the storage key is the effective name (clone-prefixed for the secondary pass) so
        // the primary and secondary PreInstallBundleInfo are two independent entries; but the value's
        // bundleName is the app's ORIGINAL name (the hap's real bundleName), mirroring InnerBundleInfo.
        const std::string &effectiveName = GetEffectiveBundleName();
        PreInstallBundleInfo preInstallBundleInfo;
        dataMgr_->GetPreInstallBundleInfo(effectiveName, preInstallBundleInfo);
        preInstallBundleInfo.SetBundleName(bundleName_);
        preInstallBundleInfo.SetAppType(newInfos.begin()->second.GetAppType());
        preInstallBundleInfo.SetVersionCode(bundleInstallChecker_->GetVersionCode(newInfos));
        preInstallBundleInfo.SetIsUninstalled(false);
        preInstallBundleInfo.DeleteForceUnisntalledUser(userId_);
        // Dual-mode: mark the secondary (clone) variant; same value the InnerBundleInfo carries
        // (set by SetDualModeAppInfo). Primary pass is false, secondary pass is true.
        preInstallBundleInfo.SetIsDualModeCloneApp(newInfos.begin()->second.IsDualModeCloneApp());
        // Persist the resolved policy so the user-100 install path can decide cross-mode storage
        // (MAIN_ONLY/SUB_ONLY/different-package) without re-querying ERMS.
        preInstallBundleInfo.SetDeviceModeDistributionPolicy(GetEffectiveDualModePolicy(installParam));
        for (const auto &item : newInfos) {
            preInstallBundleInfo.AddBundlePath(GetOriginalSourcePath(item.first));
        }
        preInstallBundleInfo.SetCompressed(installParam.compressedPreload);
#ifdef USE_PRE_BUNDLE_PROFILE
        preInstallBundleInfo.SetRemovable(installParam.removable);
#else
        preInstallBundleInfo.SetRemovable(newInfos.begin()->second.IsRemovable());
#endif
        for (const auto &innerBundleInfo : newInfos) {
            auto applicationInfo = innerBundleInfo.second.GetBaseApplicationInfo();
            if (innerBundleInfo.second.HasEntry() || preInstallBundleInfo.GetModuleName().empty()) {
                innerBundleInfo.second.AdaptMainLauncherResourceInfo(applicationInfo, true);
                preInstallBundleInfo.SetLabelId(applicationInfo.labelResource.id);
                preInstallBundleInfo.SetIconId(applicationInfo.iconResource.id);
                preInstallBundleInfo.SetDescriptionId(applicationInfo.descriptionId);
                preInstallBundleInfo.SetModuleName(applicationInfo.labelResource.moduleName);
            }
            preInstallBundleInfo.SetSystemApp(applicationInfo.isSystemApp);
            auto moduleMap = innerBundleInfo.second.GetInnerModuleInfos();
            if (innerBundleInfo.second.GetIsNewVersion()) {
                preInstallBundleInfo.SetBundleType(innerBundleInfo.second.GetApplicationBundleType());
            } else if (!moduleMap.empty() && moduleMap.begin()->second.distro.installationFree) {
                preInstallBundleInfo.SetBundleType(BundleType::ATOMIC_SERVICE);
            }
            if (!moduleMap.empty() && moduleMap.begin()->second.distro.moduleType == Profile::MODULE_TYPE_ENTRY) {
                break;
            }
        }
        preInstallBundleInfo.SetU1Enable(u1Enable);
        dataMgr_->SavePreInstallBundleInfo(effectiveName, preInstallBundleInfo);
    } else {
        // remove userid record in preinstallbundleinfo
        const std::string &effectiveName = GetEffectiveBundleName();
        PreInstallBundleInfo preInstallBundleInfo;
        preInstallBundleInfo.SetBundleName(bundleName_);
        if (dataMgr_->GetPreInstallBundleInfo(effectiveName, preInstallBundleInfo)) {
            preInstallBundleInfo.DeleteForceUnisntalledUser(userId_);
            if (!dataMgr_->SavePreInstallBundleInfo(effectiveName, preInstallBundleInfo)) {
                LOG_NOFUNC_E(BMS_TAG_DEFAULT, "update preinstall DB fail -n %{public}s", effectiveName.c_str());
            }
        }
    }

    result = CheckSingleton(newInfos.begin()->second, userId_);
    CHECK_RESULT(result, "Check singleton failed %{public}d");

    result = CheckU1Enable(newInfos.begin()->second, userId_);
    CHECK_RESULT(result, "Check u1Enable failed %{public}d");

    bool isFreeInstallFlag = (installParam.installFlag == InstallFlag::FREE_INSTALL);
    CheckEnableRemovable(newInfos, oldInfo, userId_, isFreeInstallFlag, isAppExist_);
    // check MDM self update
    result = CheckMDMUpdateBundleForSelf(installParam, oldInfo, newInfos, isAppExist_);
    CHECK_RESULT(result, "update MDM app failed %{public}d");

    if (isAppExist_ && !newInfos.empty()) {
        result = CheckDistributionTypeTransition(oldInfo, newInfos.begin()->second);
        CHECK_RESULT(result, "distribution type transition not allowed %{public}d");
    }

    GetExtensionDirsChange(newInfos, oldInfo);

    if (isAppExist_) {
        (void)InstalldClient::GetInstance()->RemoveDir(ServiceConstants::HAP_ARK_CACHE_PATH + oldInfo.GetBundleName(),
            BundleDirScene::REMOVE_AOT_ARK_CACHE_DIR, oldInfo.GetBundleName());
        SetAtomicServiceModuleUpgrade(oldInfo);
        if (oldInfo.GetApplicationBundleType() == BundleType::SHARED) {
            LOG_E(BMS_TAG_INSTALLER, "old bundle info is shared package");
            return ERR_APPEXECFWK_INSTALL_COMPATIBLE_POLICY_NOT_SAME;
        }

        result = CheckInstallationFree(oldInfo, newInfos);
        CHECK_RESULT(result, "CheckInstallationFree failed %{public}d");
        // to guarantee that the hap version can be compatible.
        result = CheckVersionCompatibility(oldInfo);
        CheckInstallAllowDowngrade(installParam, oldInfo, result);
        CHECK_RESULT(result, "The app has been installed and update lower version bundle %{public}d");
        if (!installParam.isPreInstallApp && !installParam.isOTA && !otaInstall_) {
            result = CheckCloneUpdatePackageSize(newInfos, oldInfo, isFeatureNeedUninstall_);
            CHECK_RESULT(result, "clone update package size check failed %{public}d");
        }
        // to check native file between oldInfo and newInfos.
        result = CheckNativeFileWithOldInfo(oldInfo, newInfos);
        CHECK_RESULT(result, "Check native so between oldInfo and newInfos failed %{public}d");

        for (auto &info : newInfos) {
            std::string packageName = info.second.GetCurrentModulePackage();
            if (oldInfo.FindModule(packageName)) {
                installedModules_[packageName] = true;
            }
        }
        isKeepTokenId_ = oldInfo.HasKeepTokenIdMetadata();
        // SPM ON: the permission pre-check must cover the WHOLE update flow — the
        // AT session requires CheckHapPermissionInfo before UpdateHapPolicy and
        // before the final FinishInstall (Commit). A same-user update skips the
        // new-user block below, so the check has to run before that split.
        // Install type by version code: an update at the SAME version code is an
        // incremental module merge (the haps of this call extend the installed
        // set, so the AT package info must keep the old modules); a version
        // change is a full-package update and replaces the whole module set.
        // isFeatureNeedUninstall_ is settled by the version compatibility checks
        // just above: true on any version change (upgrade or allowed downgrade,
        // rejected downgrades never reach this point), false on equal versions.
        // DUAL_MODE: the mode is decided HERE, not at the sign-check session
        // creation — by now the install's identity is settled: a non-empty
        // dualModeBundleName_ (set by InitDualModeBundleName before this flow)
        // means the haps are installed under the dual-mode clone name, i.e. the
        // SUB-mode identity on the AT side; an empty one (original name /
        // non-dual-mode flows) uses the default/main mode.
        Security::AccessToken::MultipleMode spmMode = dualModeBundleName_.empty()
            ? Security::AccessToken::MultipleMode::DEFAULT_OR_MAIN_MODE
            : Security::AccessToken::MultipleMode::SUB_MODE;
        Security::AccessToken::HapInfoCheckResult spmCheckResult;
        int32_t spmRet = spmSession_.CheckPermissionInfo(
            isFeatureNeedUninstall_
                ? Security::AccessToken::InstallTypeEnum::TYPE_REPLACE
                : Security::AccessToken::InstallTypeEnum::TYPE_MERGE,
            spmCheckResult, spmMode);
        if (spmRet != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "spm check permission failed, bundleName:%{public}s errCode:%{public}d",
                bundleName_.c_str(), spmRet);
            SetVerifyPermissionResult(spmCheckResult);
            return spmRet;
        }
        hasInstalledInUser_ = oldInfo.HasInnerBundleUserInfo(userId_);
        if (!hasInstalledInUser_) {
            if (AccountHelper::CheckOsAccountConstraintEnabled(userId_, ServiceConstants::CONSTRAINT_APPS_INSTALL)) {
                APP_LOGE("user %{public}d is not allowed to install app", userId_);
                return ERR_APPEXECFWK_INSTALL_FAILED_ACCOUNT_CONSTRAINT;
            }
            if (!CheckInstallOnKeepData(GetEffectiveBundleName(), installParam.isOTA, newInfos)) {
                LOG_E(BMS_TAG_INSTALLER, "check failed");
                return ERR_APPEXECFWK_INSTALL_FAILED_INCONSISTENT_SIGNATURE;
            }
            LOG_D(BMS_TAG_INSTALLER, "new userInfo with bundleName %{public}s and userId %{public}d",
                bundleName_.c_str(), userId_);
            InnerBundleUserInfo newInnerBundleUserInfo;
            newInnerBundleUserInfo.bundleUserInfo.userId = userId_;
            newInnerBundleUserInfo.bundleName = bundleName_;
            oldInfo.AddInnerBundleUserInfo(newInnerBundleUserInfo);
            ScopeGuard userGuard([&] {
                if (!dataMgr_->GetUninstallBundleInfoWithUserAndAppIndex(GetEffectiveBundleName(), userId_,
                    Constants::INITIAL_APP_INDEX)) {
                    InstallParam installParam;
                    RemoveBundleUserData(oldInfo, installParam);
                }
            });
            Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
            Security::AccessToken::HapInfoCheckResult checkResult;
            bool tokenRecovered = RecoverHapToken(GetEffectiveBundleName(), userId_, accessTokenIdEx,
                oldInfo, false);
            if (!tokenRecovered) {
                accessTokenIdEx.tokenIDEx = 0;  // discard partial writes from the failed recovery
            }
            // SPM ON: the permission pre-check has already run for the whole update
            // flow (before the hasInstalledInUser_ split above).
            int32_t tokenRet = ERR_OK;
            if (!tokenRecovered
                && (tokenRet = spmSession_.InitToken(oldInfo, userId_, 0, accessTokenIdEx, checkResult,
                verifyRes_.GetProvisionInfo().appServiceCapabilities, dataMgr_.get(), false)) != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "bundleName:%{public}s InitHapToken failed", bundleName_.c_str());
                SetVerifyPermissionResult(checkResult);
                if (BundleSpmManager::IsRecoverableSpmError(tokenRet)) {
                    // Bubble the raw AT code up so InstallBundle can run the
                    // on-demand recovery (uid migration gap) and retry.
                    return tokenRet;
                }
                return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
            }
            accessTokenId_ = accessTokenIdEx.tokenIdExStruct.tokenID;
            oldInfo.SetAccessTokenIdEx(accessTokenIdEx, userId_);
            result = CreateBundleUserData(oldInfo);
            CHECK_RESULT(result, "CreateBundleUserData failed %{public}d");

            if (!isFeatureNeedUninstall_) {
                // extract ap file in old haps
                result = ExtractAllArkProfileFile(oldInfo, true);
                CHECK_RESULT(result, "ExtractAllArkProfileFile failed %{public}d");
            }

            userGuard.Dismiss();
        }
         if (hasInstalledInUser_ && BundleSpmManager::IsEnabled() &&
             !BundleSpmManager::HasAtIdentity(userId_, GetEffectiveBundleName(),
                 Constants::INITIAL_APP_INDEX)) {
            // SPM ON split state S3 (interrupted install/update): the BMS side has
            // the user data but the AT side lost this user's identity. Re-prepare
            // it here (fresh allocation adopts the desired uid — the BMS-recorded
            // uid of this user — so the data directories stay consistent); the
            // UpdateHapToken loop below then skips this fresh identity via the
            // accessTokenId_ match and the session Commit persists its policy.
            Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
            accessTokenIdEx.tokenIDEx = 0; // force fresh allocation
            Security::AccessToken::HapInfoCheckResult checkResult;
            int32_t identityUid = 0;
            // Snapshot the pre-prepare uid BEFORE InitToken: its Prepare path
            // unconditionally adopts the (possibly AT-reallocated) identity
            // uid into oldInfo's user info before returning, so a post-call
            // read of oldInfo always equals identityUid — without this
            // snapshot the dir-migration check below would be dead code.
            int32_t uidBeforeInit = Constants::INVALID_UID;
            InnerBundleUserInfo userInfoBeforeInit;
            if (oldInfo.GetInnerBundleUserInfo(userId_, userInfoBeforeInit)) {
                uidBeforeInit = userInfoBeforeInit.uid;
            }
            int32_t tokenRet = spmSession_.InitToken(oldInfo, userId_, 0, accessTokenIdEx,
                checkResult, verifyRes_.GetProvisionInfo().appServiceCapabilities, dataMgr_.get(),
                false, &identityUid);
            if (tokenRet != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "spm re-prepare missing identity failed, "
                    "bundleName:%{public}s userId:%{public}d", bundleName_.c_str(), userId_);
                SetVerifyPermissionResult(checkResult);
                if (BundleSpmManager::IsRecoverableSpmError(tokenRet)) {
                    // Bubble the raw AT code up so InstallBundle can run the
                    // on-demand recovery and retry.
                    return tokenRet;
                }
                return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
            }
            accessTokenId_ = accessTokenIdEx.tokenIdExStruct.tokenID;
            oldInfo.SetAccessTokenIdEx(accessTokenIdEx, userId_);
            // Sync the fresh token id into the temp info: the UpdateHapToken
            // loop below skips this identity via the accessTokenId_ match —
            // the temp info still carries the DEAD pre-prepare id, so without
            // this sync the skip never matches and UpdateToken fails with
            // ERR_TOKENID_NOT_EXIST (every sibling path syncs the same way:
            // the new-user flow through CreateBundleUserData, the fresh
            // install through ProcessBundleInstallStatus).
            InnerBundleInfo tempBundleInfo;
            if (GetTempBundleInfo(tempBundleInfo)) {
                tempBundleInfo.SetAccessTokenIdEx(accessTokenIdEx, userId_);
                // Carry the adopted user info into the temp info as well: the
                // module loop below rebuilds the user infos from the TEMP info,
                // so a uid left behind here (the AT side reallocated one) means
                // MarkInstallFinish persists the OLD uid while the AT token and
                // the fs config already carry the reallocated one.
                InnerBundleUserInfo refreshedUserInfo;
                if (oldInfo.GetInnerBundleUserInfo(userId_, refreshedUserInfo)) {
                    tempBundleInfo.AddInnerBundleUserInfo(refreshedUserInfo);
                }
                if (!tempInfo_.SetTempBundleInfo(tempBundleInfo)) {
                    LOG_E(BMS_TAG_INSTALLER, "save re-prepared token id failed, bundleName:%{public}s "
                        "userId:%{public}d", bundleName_.c_str(), userId_);
                    return ERR_APPEXECFWK_SET_INSTALL_TEMP_BUNDLE_ERROR;
                }
            }
            // InitToken already handled the uid mismatch internally (AT uid is
            // authoritative; the user info uid is adopted there and the fs config
            // + reverse-lookup are staged); the caller-side concerns are the temp
            // info (synced above — the module loop rebuilds the user infos from
            // it) and the data directories: when AT reallocated a DIFFERENT uid
            // (uidBeforeInit != identityUid), migrate the tree. The snapshot
            // comparison is required because InitToken already overwrote
            // oldInfo's uid with the identity uid before returning.
            if (identityUid > 0 && uidBeforeInit != Constants::INVALID_UID &&
                uidBeforeInit != identityUid) {
                LOG_W(BMS_TAG_INSTALLER,
                    "spm re-prepare uid changed, refreshing dirs, bundleName:%{public}s "
                    "userId:%{public}d oldUid:%{public}d newUid:%{public}d",
                    bundleName_.c_str(), userId_, uidBeforeInit, identityUid);
                RefreshBundleDirsAfterUidChange(oldInfo, userId_,
                    Constants::INITIAL_APP_INDEX, identityUid);
            }
            LOG_I(BMS_TAG_INSTALLER, "spm re-prepared missing identity, bundleName:%{public}s "
                "userId:%{public}d tokenId:%{public}u", bundleName_.c_str(), userId_, accessTokenId_);
         }
        ErrCode res = CleanShaderCache(oldInfo, bundleName_, userId_);
        if (res != ERR_OK) {
            LOG_NOFUNC_I(BMS_TAG_INSTALLER, "%{public}s clean shader fail %{public}d", bundleName_.c_str(), res);
        }
        res = CleanArkStartupCache(bundleName_);
        if (res != ERR_OK) {
            LOG_NOFUNC_I(BMS_TAG_INSTALLER, "%{public}s clean ark startup cache fail %{public}d, try again",
                bundleName_.c_str(), res);
            res = CleanArkStartupCache(bundleName_);
            if (res != ERR_OK && installParam.isPatch) {
                CHECK_RESULT(res, "CleanArkStartupCache failed %{public}d");
            }
            if (res != ERR_OK) {
                LOG_NOFUNC_E(BMS_TAG_INSTALLER, "%{public}s clean ark startup cache fail %{public}d",
                    bundleName_.c_str(), res);
            }
        }
    }
    bool isDebugGrant = CheckIsDebugGrant(installParam, newInfos.begin()->second.GetAppProvisionType());
    auto it = newInfos.begin();
    if (!isAppExist_) {
        if (AccountHelper::CheckOsAccountConstraintEnabled(userId_, ServiceConstants::CONSTRAINT_APPS_INSTALL)) {
            APP_LOGE("user %{public}d is not allowed to install app", userId_);
            return ERR_APPEXECFWK_INSTALL_FAILED_ACCOUNT_CONSTRAINT;
        }
        if (!CheckInstallOnKeepData(GetEffectiveBundleName(), installParam.isOTA, newInfos)) {
            LOG_E(BMS_TAG_INSTALLER, "check failed");
            return ERR_APPEXECFWK_INSTALL_FAILED_INCONSISTENT_SIGNATURE;
        }
        InnerBundleInfo &newInfo = it->second;
        modulePath_ = it->first;
        InnerBundleUserInfo newInnerBundleUserInfo;
        newInnerBundleUserInfo.bundleUserInfo.userId = userId_;
        newInnerBundleUserInfo.bundleName = bundleName_;
        newInfo.AddInnerBundleUserInfo(newInnerBundleUserInfo);
        newInfo.SetIsFreeInstallApp(InstallFlag::FREE_INSTALL == installParam.installFlag);
        SetApplicationFlagsAndInstallSource(newInfos, installParam);
        result = ProcessBundleInstallStatus(newInfo, uid, isDebugGrant);
        CHECK_RESULT(result, "ProcessBundleInstallStatus failed %{public}d");

        it++;
        hasInstalledInUser_ = true;
    }

    InnerBundleInfo bundleInfo;
    if (!GetTempBundleInfo(bundleInfo)) {
        return ERR_APPEXECFWK_GET_INSTALL_TEMP_BUNDLE_ERROR;
    }
    bool isOldSystemApp = bundleInfo.IsSystemApp();

    InnerBundleUserInfo innerBundleUserInfo;
    if (!bundleInfo.GetInnerBundleUserInfo(userId_, innerBundleUserInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "oldInfo do not have user");
        return ERR_APPEXECFWK_USER_NOT_EXIST;
    }
    CreateExtensionDataDir(bundleInfo);
    // update selinux apl for old extension dirs
    std::vector<std::string> updateSelinuxAplExtensionDirs = oldInfo.GetAllExtensionDirs();
    std::unordered_set<std::string> toRemove(removeExtensionDirs_.begin(), removeExtensionDirs_.end());
    updateSelinuxAplExtensionDirs.erase(
        std::remove_if(updateSelinuxAplExtensionDirs.begin(), updateSelinuxAplExtensionDirs.end(),
            [&toRemove](std::string x) {
                return toRemove.find(x) != toRemove.end();
            }),
        updateSelinuxAplExtensionDirs.end()
    );
    UpdateExtensionDirsApl(updateSelinuxAplExtensionDirs, oldInfo);
    ScopeGuard userGuard([&] {
        if ((!hasInstalledInUser_ || (!isAppExist_)) &&
            !dataMgr_->GetUninstallBundleInfoWithUserAndAppIndex(GetEffectiveBundleName(), userId_,
                Constants::INITIAL_APP_INDEX)) {
            InstallParam installParam;
            RemoveBundleUserData(oldInfo, installParam);
        }
    });
    (void)InnerProcessCodePathCreateNewDir(GetEffectiveBundleName(), isFeatureNeedUninstall_);

    // update haps
    for (; it != newInfos.end(); ++it) {
        // install entry module firstly
        LOG_D(BMS_TAG_INSTALLER, "update module %{public}s, entry module packageName is %{public}s",
            it->second.GetCurrentModulePackage().c_str(), entryModuleName_.c_str());
        if ((result = InstallEntryMoudleFirst(newInfos, bundleInfo, innerBundleUserInfo,
            installParam)) != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "install entry module failed due to error %{public}d", result);
            break;
        }
        if (it->second.GetCurrentModulePackage().compare(entryModuleName_) == 0) {
            LOG_D(BMS_TAG_INSTALLER, "enrty has been installed");
            continue;
        }
        modulePath_ = it->first;
        InnerBundleInfo &newInfo = it->second;
        newInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
        bool isReplace = (installParam.installFlag == InstallFlag::REPLACE_EXISTING ||
            installParam.installFlag == InstallFlag::FREE_INSTALL);
        // app exist, but module may not
        if ((result = ProcessBundleUpdateStatus(
            bundleInfo, newInfo, isReplace, installParam.GetKillProcess())) != ERR_OK) {
            break;
        }
    }

    if (result == ERR_OK) {
        // Token refresh for every user and clone after an update. Runs under both
        // SPM states now: aligned with the AT side, multiple UpdateHapPolicy
        // (spmSession_.UpdateToken) calls INSIDE one live install session are
        // supported and do not invalidate the session — this is what carries the
        // new policy to the OTHER users' and clones' tokens (the session's
        // Check/Commit alone only covers the identity of the current install).
        // The session stays open here: MarkInstallFinish commits it afterwards.
        result = InnerProcessUpdateHapToken(isOldSystemApp, isDebugGrant);
        CHECK_RESULT(result, "InnerProcessUpdateHapToken failed %{public}d");
    }

    for (const auto &item : newInfos) {
        ExtractNPAPIPluginFiles(item.first);
    }

    if (result == ERR_OK) {
        userGuard.Dismiss();
    }

    uid = bundleInfo.GetUid(userId_);
    if (bundleInfo.GetApplicationBundleType() == BundleType::ATOMIC_SERVICE) {
        std::string bundleDataDir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[0]
            + ServiceConstants::PATH_SEPARATOR + std::to_string(userId_) + ServiceConstants::BASE +
            bundleInfo.GetBundleName();
        PrepareBundleDirQuota(bundleInfo.GetBundleName(), uid, bundleDataDir,
            ATOMIC_SERVICE_DATASIZE_THRESHOLD_MB_PRESET);
        VerifyDelayedAging(bundleInfo, uid);
        tempInfo_.SetTempBundleInfo(bundleInfo);
    }
    mainAbility_ = bundleInfo.GetMainAbility();
    return result;
}

void BaseBundleInstaller::VerifyDelayedAging(InnerBundleInfo &bundleInfo, int32_t uid)
{
    LOG_D(BMS_TAG_INSTALLER, "Start verifying if there is a delay in aging");
    bool isDelayedAging = false;
    // SPM ON: verify against the session's cached policy — the mid-install
    // legacy lookup (GetHapTokenID + VerifyAccessToken) sees no committed
    // token for a fresh install and denies what the session actually grants.
    if (spmSession_.VerifyPermission(bundleInfo.GetBundleName(),
        ServiceConstants::PERMISSION_MANAGE_AGING,
        uid / Constants::BASE_USER_RANGE) != Security::AccessToken::PermissionState::PERMISSION_GRANTED) {
        APP_LOGD("no permission to delay aging %{public}s", bundleInfo.GetBundleName().c_str());
        bundleInfo.SetDelayedAging(isDelayedAging);
        return;
    } else {
        isDelayedAging = true;
        bundleInfo.SetDelayedAging(isDelayedAging);
    }
    LOG_D(BMS_TAG_INSTALLER, "Verification of delayed aging permissions successful");
    return;
}

void BaseBundleInstaller::ProcessUpdateShortcut()
{
    if (!isAppExist_ || !InitDataMgr()) {
        return;
    }
    dataMgr_->UpdateShortcutInfos(bundleName_);
}

ErrCode BaseBundleInstaller::InnerProcessUpdateHapToken(const bool isOldSystemApp, const bool isDebugGrant)
{
    InnerBundleInfo newBundleInfo;
    if (!GetTempBundleInfo(newBundleInfo)) {
        APP_LOGE("bundleName:%{public}s not exist", bundleName_.c_str());
        return ERR_APPEXECFWK_GET_INSTALL_TEMP_BUNDLE_ERROR;
    }
    std::vector<std::string> moduleVec = newBundleInfo.GetModuleNameVec();
    if (!isAppExist_ && (moduleVec.size() == 1)) {
        APP_LOGD("bundleName:%{public}s only has one module, no need update", bundleName_.c_str());
        return ERR_OK;
    }

    if (!uninstallModuleVec_.empty()) {
        for (const auto &package : moduleVec) {
            if (std::find(uninstallModuleVec_.begin(), uninstallModuleVec_.end(), package)
                == uninstallModuleVec_.end()) {
                newBundleInfo.SetInnerModuleNeedDelete(package, true);
            }
        }
    }
    ErrCode result = UpdateHapToken(isOldSystemApp != newBundleInfo.IsSystemApp(), newBundleInfo, isDebugGrant);
    if (result != ERR_OK) {
        APP_LOGE("bundleName:%{public}s update hapToken failed, errCode:%{public}d", bundleName_.c_str(), result);
        return result;
    }
    if (isAppExist_ && isModuleUpdate_) {
        result = SetDirApl(newBundleInfo);
        if (result != ERR_OK) {
            APP_LOGE("bundleName:%{public}s setDirApl failed:%{public}d", bundleName_.c_str(), result);
            return result;
        }
    }
    return ERR_OK;
}

void BaseBundleInstaller::SetAtomicServiceModuleUpgrade(const InnerBundleInfo &oldInfo)
{
    std::vector<std::string> moduleNames;
    oldInfo.GetModuleNames(moduleNames);
    for (const std::string &moduleName : moduleNames) {
        int32_t flag = static_cast<int32_t>(oldInfo.GetModuleUpgradeFlag(moduleName));
        if (flag) {
            atomicServiceModuleUpgrade_ = flag;
            return;
        }
    }
}

bool BaseBundleInstaller::IsArkWeb(const std::string &bundleName) const
{
    std::string arkWebName = OHOS::system::GetParameter(ARK_WEB_BUNDLE_NAME_PARAM, "");
    if (!arkWebName.empty()) {
        if (bundleName != arkWebName) {
            LOG_D(BMS_TAG_INSTALLER, "Bundle(%{public}s) is not arkweb", bundleName.c_str());
            return false;
        }
    } else {
        if (bundleName != NEW_ARK_WEB_BUNDLE_NAME && bundleName != OLD_ARK_WEB_BUNDLE_NAME) {
            LOG_I(BMS_TAG_INSTALLER, "Failed to get arkweb name and bundle name is %{public}s",
                bundleName.c_str());
            return false;
        }
    }
    LOG_I(BMS_TAG_INSTALLER, "%{public}s is arkweb", bundleName.c_str());
    return true;
}

bool BaseBundleInstaller::IsShellOrDevAssistant() const
{
    return sysEventInfo_.callingUid == ServiceConstants::SHELL_UID ||
        sysEventInfo_.callingUid == Constants::DEV_ASSISTANT_UID;
}

#ifdef WEBVIEW_ENABLE
ErrCode BaseBundleInstaller::VerifyArkWebInstall()
{
    if (!IsArkWeb(bundleName_)) {
        return ERR_OK;
    }
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    InnerBundleInfo info;
    if (!GetTempBundleInfo(info)) {
        LOG_W(BMS_TAG_INSTALLER, "bundle info missing");
        return ERR_APPEXECFWK_GET_INSTALL_TEMP_BUNDLE_ERROR;
    }
    std::string hapPath = info.GetModuleHapPath(info.GetEntryModuleName());
    LOG_I(BMS_TAG_INSTALLER, "arkweb hapPath is %{public}s", hapPath.c_str());
    if (NWeb::AppFwkUpdateClient::GetInstance().VerifyPackageInstall(bundleName_, hapPath) != ERR_OK) {
        return ERR_APPEXECFWK_VERIFY_PKG_INSTALL_ERROR;
    }
    return ERR_OK;
}

void BaseBundleInstaller::RestoreconForArkweb()
{
    if (!OHOS::system::GetBoolParameter(APPSPAWN_PRELOAD_ARKWEB_ENGINE, false)) {
        LOG_D(BMS_TAG_INSTALLER, "APPSPAWN_PRELOAD_ARKWEB_ENGINE is false");
        return;
    }

    if (!IsArkWeb(bundleName_)) {
        return;
    }
    const std::string arkWebLibPath = std::string(APP_INSTALL_PATH) + "/public/" + bundleName_ + "/libs/arm64/";
    LOG_I(BMS_TAG_INSTALLER, "RestoreconPath, arkWebLibPath: %{public}s", arkWebLibPath.c_str());
    ErrCode result = InstalldClient::GetInstance()->RestoreconPath(
        arkWebLibPath, bundleName_, BundleDirScene::RESTORECON_ARK_WEB_LIB_PATH);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "Failed to restorecon arkweb dir, error code: %{public}d", result);
    }
    NWeb::AppFwkUpdateClient::GetInstance().NotifyArkWebInstallSuccess();
}
#endif

void BaseBundleInstaller::KillRelatedProcessIfArkWeb(bool isOta)
{
    if (!isAppExist_ || isOta || !IsArkWeb(bundleName_)) {
        return;
    }
    auto appMgrClient = DelayedSingleton<AppMgrClient>::GetInstance();
    if (appMgrClient == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "AppMgrClient is nullptr, kill ark web process failed");
        return;
    }
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "KillRelatedProcessIfArkWeb begin");
    appMgrClient->KillProcessDependedOnWeb();
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "KillRelatedProcessIfArkWeb end");
}

ErrCode BaseBundleInstaller::CheckAppService(
    const InnerBundleInfo &newInfo, const InnerBundleInfo &oldInfo, bool isAppExist)
{
    if ((newInfo.GetApplicationBundleType() == BundleType::APP_SERVICE_FWK) && !isAppExist) {
        LOG_W(BMS_TAG_INSTALLER, "Not alloweded instal appService hap(%{public}s) due to the hsp does not exist",
            newInfo.GetBundleName().c_str());
        return ERR_APP_SERVICE_FWK_INSTALL_TYPE_FAILED;
    }

    if (isAppExist) {
        isAppService_ = oldInfo.GetApplicationBundleType() == BundleType::APP_SERVICE_FWK;
        if (isAppService_ && oldInfo.GetApplicationBundleType() != newInfo.GetApplicationBundleType()) {
            LOG_W(BMS_TAG_INSTALLER, "Bundle(%{public}s) type is not same", newInfo.GetBundleName().c_str());
            return ERR_APPEXECFWK_BUNDLE_TYPE_NOT_SAME;
        }
        if (isAppService_ && (oldInfo.GetVersionCode() < newInfo.GetVersionCode())) {
            LOG_W(BMS_TAG_INSTALLER, "upgrade must first upgrade the hsp, cannot upgrade hap first");
            return ERR_APP_SERVICE_FWK_INSTALL_TYPE_FAILED;
        }
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckSingleton(const InnerBundleInfo &info, const int32_t userId)
{
    if (isAppService_) {
        if (userId != Constants::DEFAULT_USERID) {
            LOG_NOFUNC_W(BMS_TAG_INSTALLER, "appService(%{public}s) only install U0", info.GetBundleName().c_str());
            return ERR_APPEXECFWK_INSTALL_ZERO_USER_WITH_NO_SINGLETON;
        }

        return ERR_OK;
    }
    // singleton app can only be installed in U0 and U0 can only install singleton app.
    bool isSingleton = info.IsSingleton();
    if ((isSingleton && (userId != Constants::DEFAULT_USERID)) ||
        (!isSingleton && (userId == Constants::DEFAULT_USERID))) {
        LOG_D(BMS_TAG_INSTALLER, "singleton(%{public}d) app(%{public}s) and user(%{public}d) are not matched",
            isSingleton, info.GetBundleName().c_str(), userId);
        return ERR_APPEXECFWK_INSTALL_ZERO_USER_WITH_NO_SINGLETON;
    }

    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckU1Enable(const InnerBundleInfo &info,
    const int32_t userId)
{
    LOG_D(BMS_TAG_INSTALLER, "start for -n %{public}s -u %{public}d",
        info.GetBundleName().c_str(), userId);
    std::string bundleName = info.GetBundleName();
    bool u1Enable = info.IsU1Enable();
    bool isU1 = (userId == Constants::U1);
    if ((u1Enable && !isU1) || (!u1Enable && isU1)) {
        LOG_E(BMS_TAG_INSTALLER, "u1Enable:%{public}d and userId:%{public}d not matched for %{public}s",
            u1Enable, userId, bundleName.c_str());
        return ERR_APPEXECFWK_INSTALL_U1ENABLE_CAN_ONLY_INSTALL_IN_U1_WITH_NOT_SINGLETON;
    }

    std::vector<int32_t> currentBundleUserIds = dataMgr_->GetUserIds(bundleName);
    bool onlyInstallInU1 = currentBundleUserIds.size() == 1 && currentBundleUserIds[0] == Constants::U1;
    if (u1Enable && isU1) {
        if (isAppExist_ && !onlyInstallInU1) {
            LOG_E(BMS_TAG_INSTALLER, "%{public}s existed in other users, but not u1", bundleName.c_str());
            return ERR_APPEXECFWK_INSTALL_BUNDLE_CAN_NOT_BOTH_EXISTED_IN_U1_AND_OTHER_USERS;
        }
    } else {
        // u1Enable is false and userid is not u1
        if (isAppExist_ && onlyInstallInU1) {
            LOG_E(BMS_TAG_INSTALLER, "%{public}s existed in u1, but u1Enable is false and userId is not u1",
                bundleName.c_str());
            return ERR_APPEXECFWK_INSTALL_BUNDLE_CAN_NOT_BOTH_EXISTED_IN_U1_AND_OTHER_USERS;
        }
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckEnterpriseResign(const InnerBundleInfo &oldInfo)
{
    if (oldInfo.GetAppSignType() != Constants::APP_SIGN_TYPE_ENTERPRISE_RE_SIGN) {
        return ERR_OK;
    }
    const std::vector<std::string> hapPaths = oldInfo.GetAllHapPaths();
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    if (bundleInstallChecker_->CheckMultipleHapsSignInfo(hapPaths, hapVerifyRes, true, userId_) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "Check multiple haps sign info failed");
        return ERR_APPEXECFWK_INSTALL_FAILED_VERIFY_ENTERPRISE_RESIGN_FAIL;
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::ProcessBundleInstall(const std::vector<std::string> &inBundlePaths,
    const InstallParam &installParam, const Constants::AppType appType, int32_t &uid, bool isRecover)
{
    LOG_D(BMS_TAG_INSTALLER, "ProcessBundleInstall bundlePath install paths=%{private}s, hspPaths=%{private}s",
        GetJsonStrFromInfo(inBundlePaths).c_str(), GetJsonStrFromInfo(installParam.sharedBundleDirPaths).c_str());
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR;
    }

    SharedBundleInstaller sharedBundleInstaller(installParam, appType);
    std::vector<std::string> bundlePaths;
    bool isLargeInstall = false;
    ErrCode result = PrepareInstallPackages(
        inBundlePaths, installParam, sharedBundleInstaller, bundlePaths, isLargeInstall);
    CHECK_RESULT(result, "prepare install packages failed %{public}d");

    if (inBundlePaths.empty() && sharedBundleInstaller.NeedToInstall()) {
        result = sharedBundleInstaller.Install(sysEventInfo_);
        bundleType_ = BundleType::SHARED;
        LOG_I(BMS_TAG_INSTALLER, "install cross-app shared bundles only, result : %{public}d", result);
        return result;
    }

    UpdateInstallerState(InstallerState::INSTALL_BUNDLE_CHECKED);                  // ---- 5%

    // copy the haps to the dir which cannot be accessed from caller
    result = CopyHapsToSecurityDir(installParam, bundlePaths, isLargeInstall);
    CHECK_RESULT(result, "copy file failed %{public}d");

    // check syscap
    ErrCode checkSysCapRes = CheckSysCap(bundlePaths);
    if (checkSysCapRes != ERR_OK) {
        APP_LOGI_NOFUNC("check syscap failed %{public}d", result);
    }
    UpdateInstallerState(InstallerState::INSTALL_SYSCAP_CHECKED);                  // ---- 10%

    // verify signature info for all haps
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    result = CheckMultipleHapsSignInfo(bundlePaths, installParam, hapVerifyResults);
    CHECK_RESULT(result, "hap files check signature info failed %{public}d");

    result = CheckSideloadSignTimeValidity(bundlePaths, hapVerifyResults);
    CHECK_RESULT(result, "check sideload sign time validity failed %{public}d");

    UpdateInstallerState(InstallerState::INSTALL_SIGNATURE_CHECKED);               // ---- 15%

    result = CheckShellInstall(hapVerifyResults);
    CHECK_RESULT(result, "check shell install failed %{public}d");

    result = CheckPreAppAllowHdcInstall(installParam, hapVerifyResults);
    CHECK_RESULT(result, "not allowed install os_integration bundle, %{public}d");

    result = CheckInstallGrantPermission(installParam, hapVerifyResults);
    CHECK_RESULT(result, "check grantPermission install failed %{public}d");

    // === DUAL_MODE: query ERMS for the distribution policy + per-mode hap split, then filter the hap
    // list to the current mode before ParseHapFiles (cross-mode modules of a different-package app
    // cannot be parsed together). No-op for non-dual-mode devices / non-preinstall / secondary pass.
    if (installParam.isPreInstallApp && !installParam.isOTA) {
        ResolveDualModePolicy(inBundlePaths, bundlePaths, installParam, hapVerifyResults);
    }
    if (installParam.forceCrossModeOTAInstall) {
        ResolveCrossModeInstall(installParam);
    }

    // parse the bundle infos for all haps
    // key is bundlePath , value is innerBundleInfo
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    result = ParseHapFiles(bundlePaths, installParam, appType, hapVerifyResults, newInfos, isLargeInstall);
    CHECK_RESULT(result, "parse haps file failed %{public}d");

    // BOPD mode blocks third-party app install/update; pre-install apps and system apps are allowed.
    // Gate on the parsed app type (not the caller-supplied type) and the pre-install flag.
    // Order cheap field checks before the BOPD system-parameter read so allowed installs (pre-install /
    // system apps) short-circuit without reading ohos.boot.bopd.mode.
    if (!newInfos.empty() && !installParam.isPreInstallApp &&
        newInfos.begin()->second.GetAppType() == Constants::AppType::THIRD_PARTY_APP &&
        dataMgr_->IsBopdModeEnabled()) {
        LOG_E(BMS_TAG_INSTALLER, "install bundle %{public}s is not allowed in bopd mode",
            newInfos.begin()->second.GetBundleName().c_str());
        return ERR_APPEXECFWK_INSTALL_BOPD_MODE_DISABLED;
    }

    if (!(installParam.isOTA || otaInstall_) && !newInfos.empty() &&
        !CheckSystemInodeSatisfied(newInfos.begin()->second.GetBundleName())) {
        return ERR_APPEXECFWK_INSTALL_DISK_MEM_INSUFFICIENT;
    }
    result = CheckArkTSMode(newInfos);
    CHECK_RESULT(result, "check arkTS mode failed %{public}d");

    bool onDemandInstall = OnDemandInstallDataMgr::GetInstance().IsOnDemandInstall(installParam);
    if (!onDemandInstall) {
        if (userId_ == Constants::DEFAULT_USERID && installParam.isDataPreloadHap &&
            installParam.appIdentifier != appIdentifier_) {
            result = ERR_APPEXECFWK_INSTALL_VERIFICATION_FAILED;
        }
    } else {
        if (installParam.isDataPreloadHap &&
            OnDemandInstallDataMgr::GetInstance().GetAppidentifier(inBundlePaths[0]) != appIdentifier_) {
            result = ERR_APPEXECFWK_INSTALL_VERIFICATION_FAILED;
        }
    }
    CHECK_RESULT(result, "check DataPreloadHap appIdentifier failed %{public}d");
    // washing machine judge
    if (!installParam.isPreInstallApp && !newInfos.empty()) {
        auto &firstBundleInfo = newInfos.begin()->second;
        if (!firstBundleInfo.IsSystemApp()) {
            bool isBundleExist = dataMgr_->IsBundleExist(firstBundleInfo.GetBundleName());
            if (!isBundleExist && !VerifyActivationLock()) {
                result = ERR_APPEXECFWK_INSTALL_FAILED_CONTROLLED;
            }
        }
    }
    CHECK_RESULT(result, "check install verifyActivation failed %{public}d");
    // plugin judge
    if (!newInfos.empty()) {
        BundleType type = newInfos.begin()->second.GetApplicationBundleType();
        if (type == BundleType::APP_PLUGIN) {
            result = ERR_APPEXECFWK_PLUGIN_INSTALL_NOT_ALLOW;
            CHECK_RESULT(result, "plugin install not allow %{public}d");
        }
        if (type == BundleType::SKILL) {
            result = ERR_SKILLS_INSTALL_NOT_ALLOW;
            CHECK_RESULT(result, "skills install not allow %{public}d");
        }
    }
    result = CheckShellCanInstallPreApp(newInfos);
    CHECK_RESULT(result, "check shell can install pre app failed %{public}d");
    CheckPreBundle(newInfos, installParam, isRecover);
    if (!isSideloadApp_) {
        result = CheckInstallPermission(installParam, hapVerifyResults);
        CHECK_RESULT(result, "check install permission failed %{public}d");
    } else {
        result = bundleInstallChecker_->CheckDeveloperIdBundle(installParam);
        CHECK_RESULT(result, "check developer_id bundle failed %{public}d");
    }
    result = CheckInstallCondition(hapVerifyResults, newInfos, checkSysCapRes);
    CHECK_RESULT(result, "check install condition failed %{public}d");
    result = CheckHapBinInstallCondition(newInfos);
    CHECK_RESULT(result, "check hap bin install condition failed %{public}d");
    // check the dependencies whether or not exists
    result = CheckDependency(newInfos, sharedBundleInstaller);
    CHECK_RESULT(result, "check dependency failed %{public}d");
    // hapVerifyResults at here will not be empty
    verifyRes_ = hapVerifyResults[0];

    result = CheckDriverIsolation(verifyRes_, userId_, newInfos);
    CHECK_RESULT(result, "check debug scaner driver failed %{public}d");

    UpdateInstallerState(InstallerState::INSTALL_PARSED);                          // ---- 20%

    userId_ = GetConfirmUserId(userId_, newInfos);
    result = CheckUserId(userId_);
    CHECK_RESULT(result, "userId check failed %{public}d");

    // DUAL_MODE: different-package apps only support the current active user; cross-user install is blocked
    if (DualModeHelper::IsDualModeDevice() && !installParam.isPreInstallApp &&
        DualModeHelper::IsDiffPackageCategory(installParam.deviceModeDistributionPolicy)) {
        int32_t currentUserId = AccountHelper::GetCurrentActiveUserId();
        if (userId_ != currentUserId) {
            APP_LOGE("Dual mode: different-package app can only be installed for the current user, "
                "userId=%{public}d, current=%{public}d", userId_, currentUserId);
            return ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT;
        }
    }

    if (!installParam.isPreInstallApp) {
        result = CheckAppBlackList((newInfos.begin()->second).GetBundleName(), userId_);
        if (result != ERR_OK) {
            CHECK_RESULT(result, "app is in block list %{public}d");
        }
    }
    // check hap hash param
    result = CheckHapHashParams(newInfos, installParam.hashParams);
    CHECK_RESULT(result, "check hap hash param failed %{public}d");
    UpdateInstallerState(InstallerState::INSTALL_HAP_HASH_PARAM_CHECKED);         // ---- 25%

    // check overlay installation
    result = CheckOverlayInstallation(newInfos, userId_);
    CHECK_RESULT(result, "overlay hap check failed %{public}d");
    UpdateInstallerState(InstallerState::INSTALL_OVERLAY_CHECKED);                // ---- 30%

    // check app props in the configuration file
    result = CheckAppLabelInfo(newInfos);
    CHECK_RESULT(result, "verisoncode or bundleName is different in all haps %{public}d");
    UpdateInstallerState(InstallerState::INSTALL_VERSION_AND_BUNDLENAME_CHECKED);  // ---- 35%

    // === DUAL_MODE: set bundle name prefix for secondary mode different-package apps ===
    InitDualModeBundleName(installParam);

    // dual-mode: deliver sign profile after the dual-mode prefix is set so secondary-mode clone apps
    // deliver under the effective (prefixed) bundle name (DeliveryProfileToCodeSign reads dualModeBundleName_).
    result = DeliveryProfileToCodeSign();
    CHECK_RESULT(result, "delivery profile failed %{public}d");

    result = CheckSpaceIsolation(installParam, newInfos);
    CHECK_RESULT(result, "check space isolation failed:%{public}d");
    AddInstallingBundleName(installParam);
    ScopeGuard beforeInstallBundleNameGuard([&] {
        DeleteInstallingBundleName(installParam);
    });
    // to send notify of start install application
    SendStartInstallNotify(installParam, newInfos);

    // check if bundle exists in extension
    result = CheckBundleInBmsExtension(bundleName_, userId_);
    CHECK_RESULT(result, "bundle is already existed in bms extension %{public}d");

    // check native file
    result = CheckMultiNativeFile(newInfos);
    CHECK_RESULT(result, "native so is incompatible in all haps %{public}d");
    UpdateInstallerState(InstallerState::INSTALL_NATIVE_SO_CHECKED);               // ---- 40%

    // check proxy data
    result = CheckProxyDatas(newInfos);
    CHECK_RESULT(result, "proxy data check failed %{public}d");
    UpdateInstallerState(InstallerState::INSTALL_PROXY_DATA_CHECKED);              // ---- 45%

    // check hap is allow install by app control
    result = InstallNormalAppControl((newInfos.begin()->second).GetAppId(),
        (newInfos.begin()->second).GetAppIdentifier(), userId_, installParam.isPreInstallApp);
    CHECK_RESULT(result, "install app control failed %{public}d");

    auto &mtx = dataMgr_->GetBundleMutex(bundleName_);
    std::lock_guard lock {mtx};
    // add installing name, when parameters not set installingBundleName
    AddInstallingBundleName(installParam);
    ScopeGuard installBundleNameGuard([&] {
        DeleteInstallingBundleName(installParam);
    });
    beforeInstallBundleNameGuard.Dismiss();
    // this state should always be set when return
    // DUAL_MODE: adoptedHiddenSingleModeInfo is hoisted above this guard on purpose — on an
    // adopted failure exit the adoption guard (declared later, destructed FIRST) has already
    // moved the record back to tempBundleInfos_, so EnableBundle would only miss in
    // bundleInfos_ and log noise; the adopted record is re-enabled on the temp side instead.
    bool adoptedHiddenSingleModeInfo = false;
    ScopeGuard stateGuard([&] {
        dataMgr_->UpdateBundleInstallState(GetEffectiveBundleName(), InstallState::INSTALL_SUCCESS);
        if (!adoptedHiddenSingleModeInfo) {
            dataMgr_->EnableBundle(bundleName_);
        }
    });

    InnerBundleInfo oldInfo;
    verifyCodeParams_ = installParam.verifyCodeParams;
    pgoParams_ = installParam.pgoParams;
    copyHapToInstallPath_ = installParam.copyHapToInstallPath;
    ScopeGuard extensionDirGuard([&] { RemoveCreatedExtensionDirsForException(); });
    // try to get the bundle info to decide use install or update. Always keep other exceptions below this line.
    if (!InitTempBundleFromCache(oldInfo, isAppExist_)) {
        return ERR_APPEXECFWK_INIT_INSTALL_TEMP_BUNDLE_ERROR;
    }
    // The entry snapshot may be stale after a concurrent uninstall. Recheck under the bundle mutex
    // before adopting hidden records or allowing REPLACE_EXISTING to fall back to a new installation.
    result = CheckReinstallTarget(oldInfo, installParam);
    CHECK_RESULT(result, "escape reinstall target is no longer installed, result %{public}d");
    // === DUAL_MODE: same-name update of a hidden single-mode app ===
    // The same-name MAIN_ONLY/SUB_ONLY app is not in bundleInfos_ when the current mode is the
    // one it does not belong to (it lives hidden in tempBundleInfos_). Adopt it as the old info
    // so this install takes the normal update path (e.g. the app market updating the app to a
    // universal identical-package version usable in both modes); without the adoption the install
    // would fall into the fresh-install path, skipping the version/signature checks against the
    // installed app and duplicating the same-name records across bundleInfos_/tempBundleInfos_
    // (a later mode switch would then swap the stale old record back into view).
    adoptedHiddenSingleModeInfo = AdoptHiddenSingleModeInfo(oldInfo, installParam);
    // A failed install must leave the hidden record where it was (tempBundleInfos_). The commit
    // point is MarkInstallFinish: past it the guard is dismissed and the updated record (with the
    // new policy, visible in both modes) stays in bundleInfos_.
    ScopeGuard adoptedHiddenSingleModeGuard([&] {
        if (adoptedHiddenSingleModeInfo) {
            RestoreAdoptedHiddenRecord();
        }
    });
    if (isAppExist_ && !oldInfo.GetCloneBundleAppIndexes().empty()) {
        result = CheckVersionCompatibility(oldInfo);
        CheckInstallAllowDowngrade(installParam, oldInfo, result);
        CHECK_RESULT(result, "The app has been installed and update lower version bundle %{public}d");
        if (!installParam.isPreInstallApp && !installParam.isOTA && !otaInstall_) {
            result = CheckCloneUpdatePackageSize(newInfos, oldInfo, isFeatureNeedUninstall_);
            CHECK_RESULT(result, "clone update package size check failed %{public}d");
        }
    }
    if (isLargeInstall) {
        if (isAppExist_ && versionCode_ == oldInfo.GetVersionCode()) {
            result = CheckRetainedPcModules(newInfos, oldInfo);
            CHECK_RESULT(result, "large update requires retained modules to be PC-only, err=%{public}d");
        }
    }
    UninstallAllSandboxApps(bundleName_);
    UpdateInstallerState(InstallerState::INSTALL_REMOVE_SANDBOX_APP);
    // Record the pre-update appId: it differs from the newly parsed one when the app is
    // re-signed on update, and app_control rows keyed by it need to be migrated afterwards.
    std::string oldAppId = oldInfo.GetAppId();
    bool oldIsCompressedPreload = oldInfo.IsCompressedPreload();
    // === DUAL_MODE: capture pre-update sandbox/policy for the before-value broadcast (Sync-27) ===
    // On update (app exists) read the prior values so the event can report before vs. current and so the
    // sticky-isolation rule can see whether the app was already isolated. Fresh install leaves defaults.
    if (isAppExist_) {
        beforeDeviceModeDistributionPolicy_ = oldInfo.GetDeviceModeDistributionPolicy();
        beforeAppSandboxPolicy_ = oldInfo.GetAppSandboxPolicy();
    }
    // === DUAL_MODE END ===
    UpdateDeveloperIdAndOdid(newInfos, hapVerifyResults);
    sysEventInfo_.oldAppProvisionType = oldInfo.GetAppProvisionType();
    bool oldAppHasKey = oldInfo.GetApplicationReservedFlag() &
        static_cast<uint32_t>(ApplicationReservedFlag::ENCRYPTED_KEY_EXISTED);
    ScopeGuard encrytedKeyGuard([&] { dataMgr_->UpdateAppEncryptedStatus(bundleName_, oldAppHasKey, 0, false); });
    dataMgr_->UpdateAppEncryptedStatus(bundleName_, false, 0, false);
    // check AppDistributionType
    result = CheckAppDistributionType();
    CHECK_RESULT(result, "check app distribution type info failed %{public}d");

    // when bundle update start, bms need set disposed rule to forbidden app running.
    (void)SetDisposedRuleWhenBundleUpdateStart(newInfos, oldInfo, installParam.isPreInstallApp);
    // when bundle update end, bms need delete disposed rule.
    ScopeGuard deleteDisposedRuleGuard([&] { (void)DeleteDisposedRuleWhenBundleUpdateEnd(oldInfo); });
    ScopeGuard codePathGuard([&] { RollbackCodePath(GetEffectiveBundleName(), isFeatureNeedUninstall_); });
    result = InnerProcessBundleInstall(newInfos, oldInfo, installParam, uid);
    CHECK_RESULT_WITH_ROLLBACK(result, "internal processing failed with result %{public}d", newInfos, oldInfo);
    UpdateInstallerState(InstallerState::INSTALL_INFO_SAVED);                      // ---- 80%

#ifdef BMS_ACCESSCONTROL_SANDBOX_MANAGER
    result = ProcessBundleShareFiles(newInfos, oldInfo);
    CHECK_RESULT_WITH_ROLLBACK(result, "process shareFiles json failed with result %{public}d", newInfos, oldInfo);
#endif

#ifdef WEBVIEW_ENABLE
    result = VerifyArkWebInstall();
    CHECK_RESULT_WITH_ROLLBACK(result, "web verify failed %{public}d", newInfos, oldInfo);
#endif
    // copy hap to app_tmp path
    (void)AddAppGalleryHapToTempPath(installParam.isPreInstallApp, newInfos);

    // Roolback is unavailable below this line
    // copy hap or hsp to real install dir
    SaveHapPathToRecords(installParam.isPreInstallApp && !copyHapToInstallPath_, newInfos);
    if (installParam.copyHapToInstallPath) {
        LOG_D(BMS_TAG_INSTALLER, "begin to copy hap to install path");
        result = SaveHapToInstallPath(newInfos, oldInfo);
        CHECK_RESULT_WITH_ROLLBACK(result, "copy hap to install path failed %{public}d", newInfos, oldInfo);
    } else {
        if ((result = CheckHapEncryption(newInfos, oldInfo, false)) != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "check encryption of pre-hap failed %{public}d", result);
        }
    }

    if (installParam.isDataPreloadHap) {
        // Verify Code Signature For Data Preload Hap
        for (const auto &preinstalledAppPath : bundlePaths) {
            VerifyCodeSignatureForHap(newInfos, preinstalledAppPath, preinstalledAppPath);
        }
    }
    result = ProcessBundleCodePath(newInfos, oldInfo, GetEffectiveBundleName(),
        isFeatureNeedUninstall_, installParam.copyHapToInstallPath);
    CHECK_RESULT_WITH_ROLLBACK(result, "final process code path failed %{public}d", newInfos, oldInfo);

    UpdateInstallerState(InstallerState::INSTALL_RENAMED);                         // ---- 90%

    // delete low-version hap or hsp when higher-version hap or hsp installed
    if (!uninstallModuleVec_.empty()) {
        UninstallLowerVersionFeature(uninstallModuleVec_, installParam.GetKillProcess());
    }

    // create Screen Lock File Protection Dir
    CreateScreenLockProtectionDir(true);
    ScopeGuard ScreenLockFileProtectionDirGuard([&] {
        if (!isAppExist_ && !dataMgr_->GetUninstallBundleInfoWithUserAndAppIndex(GetEffectiveBundleName(), userId_,
            Constants::INITIAL_APP_INDEX)) {
            DeleteScreenLockProtectionDir(GetEffectiveBundleName());
        }
    });

    // update: soft-uninstall BSS first; on later rollback restore old registration
    bool restoreBssOnFail = false;
    if (isAppExist_ && HasExecutableBinaryPaths(oldInfo)) {
        ProcessBinUninstall();
        restoreBssOnFail = true;
    }
    ScopeGuard bssRestoreGuard([&] {
        if (!restoreBssOnFail) {
            return;
        }
        (void)ProcessBinFiles({{oldInfo.GetBundleName(), oldInfo}});
    });
    // process bin file permission (new install and update); on update the
    // retained modules' permission bits are unioned in via oldInfo
    result = ProcessBinFiles(newInfos, isAppExist_ ? &oldInfo : nullptr);
    CHECK_RESULT_WITH_ROLLBACK(result, "process bin files failed %{public}d", newInfos, oldInfo);

    // install cross-app hsp which has rollback operation in sharedBundleInstaller when some one failure occurs
    result = sharedBundleInstaller.Install(sysEventInfo_);
    CHECK_RESULT_WITH_ROLLBACK(result, "install cross-app shared bundles failed %{public}d", newInfos, oldInfo);

    std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
    result = driverInstaller->CopyAllDriverFile(newInfos, oldInfo);
    CHECK_RESULT_WITH_ROLLBACK(result, "copy driver files failed due to error %{public}d", newInfos, oldInfo);

    restoreBssOnFail = false;
    UpdateInstallerState(InstallerState::INSTALL_SUCCESS);                         // ---- 100%
#ifdef WEBVIEW_ENABLE
    RestoreconForArkweb();
#endif
    LOG_D(BMS_TAG_INSTALLER, "finish ProcessBundleInstall bundlePath install touch off aging");
    moduleName_ = GetModuleNames(newInfos);
    isBundleCrossAppSharedConfig_ = IsBundleCrossAppSharedConfig(newInfos);
#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
    if (installParam.installFlag == InstallFlag::FREE_INSTALL) {
        DelayedSingleton<BundleMgrService>::GetInstance()->GetAgingMgr()->Start(
            BundleAgingMgr::AgingTriggertype::FREE_INSTALL);
    }
#endif
    InnerBundleInfo cacheInfo;
    tempInfo_.GetTempBundleInfo(cacheInfo);
#ifdef BUNDLE_FRAMEWORK_QUICK_FIX
    if (needDeleteQuickFixInfo_) {
        LOG_D(BMS_TAG_INSTALLER, "module update, quick fix old patch need to delete:%{public}s", bundleName_.c_str());
        if (!oldInfo.GetAppQuickFix().deployedAppqfInfo.hqfInfos.empty()) {
            LOG_D(BMS_TAG_INSTALLER, "quickFixInfo need disable, bundleName:%{public}s", bundleName_.c_str());
            auto quickFixSwitcher = std::make_unique<QuickFixSwitcher>(bundleName_, false);
            quickFixSwitcher->DisableQuickFix(cacheInfo);
        }
        auto quickFixDeleter = std::make_unique<QuickFixDeleter>(bundleName_);
        quickFixDeleter->DeleteQuickFix(cacheInfo);
        tempInfo_.SetTempBundleInfo(cacheInfo);
    }
#endif
    InnerBundleUserInfo newInnerBundleUserInfo;
    cacheInfo.GetInnerBundleUserInfo(userId_, newInnerBundleUserInfo);
    UpdateEncryptedStatus(oldInfo);
    GetInstallEventInfo(cacheInfo, sysEventInfo_);
    AddAppProvisionInfo(GetEffectiveBundleName(), hapVerifyResults[0].GetProvisionInfo(), installParam);
    UpdateRouterInfo();
    ProcessOldNativeLibraryPath(newInfos, oldInfo.GetVersionCode(), oldInfo.GetNativeLibraryPath());
    RemoveOldHapIfOTA(installParam, newInfos, oldInfo);
    UpdateAppInstallControlled(userId_);
    extensionDirGuard.Dismiss();
    ScreenLockFileProtectionDirGuard.Dismiss();
    if (isAppExist_ && isModuleUpdate_ && (versionCode_ != oldInfo.GetVersionCode())) {
        LOG_NOFUNC_I(BMS_TAG_INSTALLER, "need to remove data/preload/app hap files for bundle:%{public}s",
            bundleName_.c_str());
        RemoveDataPreloadHapFiles(bundleName_);
    }
    RemoveOldExtensionDirs();
    /* process quick fix when install new moudle */
    ProcessQuickFixWhenInstallNewModule(installParam, newInfos);
    UpdateDynamicSkills();
    VerifyDomain();
    PatchDataMgr::GetInstance().ProcessPatchInfo(bundleName_, inBundlePaths,
        versionCode_, AppPatchType::INTERNAL, installParam.isPatch);
    UpdateHasCloudkitConfig();
    auto pendingMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetOobePreloadUninstallMgr();
    if (pendingMgr != nullptr) {
        pendingMgr->RemovePendingBundle(bundleName_, userId_);
    }
    // check mark install finish
    // SPM ON: the session commit requires the source hap path -> installed path
    // mapping of every hap in the session: the AT side writes its package info
    // table from this map and fails FinishInstall with ERR_PARAM_INVALID when a
    // session path is missing from it.
    std::map<std::string, std::string> modulePathMap;
    for (const auto &infoItem : newInfos) {
        modulePathMap[infoItem.first] =
            infoItem.second.GetModuleHapPath(infoItem.second.GetCurrentModulePackage());
    }
    // ipc groups are prepared on the install temp copy (no DB write and no uid yet); MarkInstallFinish
    // commits them together with the bundle info, where BundleDataMgr allocates the uid atomically.
    ErrCode ipcGroupRet = PrepareIpcGroupInfos(hapVerifyResults);
    if (ipcGroupRet != ERR_OK) {
        // Soft failure: a broken ipc group must not fail the install itself.
        LOG_W(BMS_TAG_INSTALLER, "prepare ipc group infos failed, ret:%{public}d", ipcGroupRet);
    }
    result = MarkInstallFinish(modulePathMap);
    if (result != ERR_OK) {
        PatchDataMgr::GetInstance().DeleteInnerPatchInfo(bundleName_);
    }
    CHECK_RESULT_WITH_ROLLBACK(result, "mark install finish failed %{public}d", newInfos, oldInfo);
    // DUAL_MODE: the update is durably committed; the adopted record stays in bundleInfos_.
    adoptedHiddenSingleModeGuard.Dismiss();
    // appId may change when the app is updated and re-signed; migrate app_control rows
    // keyed by the old appId after the update is durably committed.
    UpdateAppControlAppIdWhenBundleUpdate(oldInfo, oldAppId, (newInfos.begin()->second).GetAppId());
    // appId may change when the app is updated and re-signed; notify the asset service
    // to migrate data keyed by the old appIds after the update is durably committed.
    NotifyAssetAppIdUpdate(oldInfo, oldAppId, (newInfos.begin()->second).GetAppId());
    // delete app_tmp
    (void)DeleteAppGalleryHapFromTempPath();
    DeleteUninstallBundleInfo(GetEffectiveBundleName());
    codePathGuard.Dismiss();
    ProcessOldCodePath(GetEffectiveBundleName(), isFeatureNeedUninstall_);
    ProcessAgConfigFile(installParam, oldIsCompressedPreload, cacheInfo.IsCompressedPreload());
    // create data group dir
    CreateDataGroupDirs(hapVerifyResults, oldInfo);
    // process ark startup cache
    if (result == ERR_OK) {
        InnerBundleUserInfo newInnerBundleUserInfo;
        cacheInfo.GetInnerBundleUserInfo(userId_, newInnerBundleUserInfo);
        ArkStartupCache createArk = CreateArkStartupCacheParameter(bundleName_, userId_,
            oldInfo.GetApplicationBundleType(), newInnerBundleUserInfo.uid);
        CreateArkStartupCache(createArk);
    }
    ProcessUpdateShortcut();
    BundleResourceHelper::AddResourceInfoByBundleName(bundleName_, userId_,
        (isAppExist_ && hasInstalledInUser_) ? ADD_RESOURCE_TYPE::UPDATE_BUNDLE : ADD_RESOURCE_TYPE::INSTALL_BUNDLE,
        !isAppExist_, crossModeFetchTruth_);
    if (isAppExist_) {
        BundleResourceHelper::UpdateAlternateResourceInfoByBundleName(bundleName_);
    }
    if (!ProcessExtProfile(installParam)) {
        LOG_W(BMS_TAG_INSTALLER, "ProcessExtProfile failed");
    }
    SetHybridSpawn();
#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
    DefaultAppMgr::GetInstance().HandleInstallBundle(userId_, bundleName_);
#endif
    // set api and sdk version to systemevent
    SetAPIAndSdkVersions(cacheInfo.GetBaseApplicationInfo().apiTargetVersion,
        cacheInfo.GetBaseApplicationInfo().apiCompatibleVersion,
        cacheInfo.GetBaseApplicationInfo().compileSdkVersion);
    SetUid(uid);
    SetIsAbcCompressed();
    InnerProcessNewBundleDataDir(installParam.isOTA || otaInstall_, oldInfo, cacheInfo);
    LOG_I(BMS_TAG_INSTALLER, "finish install %{public}s", bundleName_.c_str());
    if (sysEventInfo_.isSoFakeDecompression || sysEventInfo_.isResourceFileFakeDecompression) {
        BundleUtil::BundleInstallFinished(bundleName_);
    }
    UtdHandler::InstallUtdAsync(bundleName_, userId_);
    if (installParam.needSendEvent) {
        if (isAppExist_ && !hasInstalledInUser_) {
            PrepareAppSkillStatus(InnerBundleInfo(), cacheInfo);
        } else {
            PrepareAppSkillStatus(oldInfo, cacheInfo);
        }
    }
    CheckAddResultMsg(cacheInfo, isContainEntry_);
    ProcessAOT(installParam);
    return result;
}

void BaseBundleInstaller::RollBack(const std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    InnerBundleInfo &oldInfo)
{
    LOG_D(BMS_TAG_INSTALLER, "start rollback due to install failed");

    // Rollback shareFiles
    RollbackShareFiles(oldInfo);

    if (!isAppExist_) {
        if (!newInfos.empty() && newInfos.begin()->second.IsPreInstallApp() &&
            !BundleUtil::CheckSystemFreeSize(APP_INSTALL_PATH, FIVE_MB)) {
            LOG_I(BMS_TAG_INSTALLER, "pre bundleName:%{public}s no need rollback due to no space",
                newInfos.begin()->second.GetBundleName().c_str());
            return;
        }
        if (newInfos.begin()->second.GetApplicationBundleType() == BundleType::ATOMIC_SERVICE) {
            int32_t uid = newInfos.begin()->second.GetUid(userId_);
            if (uid != Constants::INVALID_UID) {
                LOG_I(BMS_TAG_INSTALLER, "uninstall atomic service need delete quota, bundleName:%{public}s",
                    newInfos.begin()->second.GetBundleName().c_str());
                std::string bundleDataDir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[1]
                    + ServiceConstants::PATH_SEPARATOR + std::to_string(userId_) + ServiceConstants::BASE +
                    newInfos.begin()->second.GetBundleName();
                PrepareBundleDirQuota(newInfos.begin()->second.GetBundleName(), uid, bundleDataDir, 0);
            }
        }
        if (!InitDataMgr()) {
            return;
        }
        bool isKeepData = dataMgr_->GetUninstallBundleInfoWithUserAndAppIndex(GetEffectiveBundleName(), userId_,
            Constants::INITIAL_APP_INDEX);
        // Reconcile cache (v10, R-15): drop the cache this attempt pre-wrote
        // (MarkInstallFinish) BEFORE the DB rollback below removes the fresh
        // record — install-failure rollback is delete-then-rollback, no
        // rebuild. Single shared copy (v11); best-effort (INV-3).
        ReconcileCacheHelper::RemoveCache(GetEffectiveBundleName());
        RemoveBundleAndDataDir(newInfos.begin()->second, isKeepData);
        isKeepTokenId_ = oldInfo.HasKeepTokenIdMetadata();
        if (!isKeepData) {
            // SPM ON: the first-install identity was created inside this install
            // session. While the session is not committed the token is never
            // persisted — the session rollback (FinishHapInstall false) discards
            // it, so no DeleteIdentity call is needed. A committed session's
            // identity was persisted and is still deleted here (a late failure
            // after Commit + DB write must undo the installed token).
            if (spmIdentityUndone_) {
                // The explicit post-commit undo (UndoCommittedSpmIdentity) already
                // deleted the identity — do not issue a second DeleteIdentity.
                LOG_I(BMS_TAG_INSTALLER, "skip delete accessToken, identity already undone, "
                    "bundleName:%{public}s", bundleName_.c_str());
            } else if (BundleSpmManager::IsEnabled() && !spmSession_.IsCommitted()) {
                LOG_I(BMS_TAG_INSTALLER, "skip delete accessToken on uncommitted spm session, "
                    "bundleName:%{public}s", bundleName_.c_str());
            } else {
                // delete accessTokenId
                LOG_NOFUNC_I(BMS_TAG_INSTALLER, "DeleteAccessTokenId keepTokenParam=%{public}d", isKeepTokenId_);
                if (BundleSpmManager::DeleteToken(newInfos.begin()->second.GetAccessTokenId(userId_),
                    newInfos.begin()->second.GetBundleName(),
                    isKeepTokenId_ ? BundleSpmManager::TokenDeleteType::RESERVED_IDENTITY
                        : BundleSpmManager::TokenDeleteType::NONE) !=
                    AccessToken::AccessTokenKitRet::RET_SUCCESS) {
                    LOG_E(BMS_TAG_INSTALLER, "delete accessToken failed, tokenId:%{public}u bundleName:%{public}s",
                        newInfos.begin()->second.GetAccessTokenId(userId_), bundleName_.c_str());
                }
            }
        } else {
            // SPM ON: a keep-data reinstall failure on an uncommitted session
            // needs no DeleteIdentity — the AT session rollback restores the
            // reserved identity automatically. After a successful Commit (DB
            // write failure) the identity was persisted in the active state, so
            // it is explicitly moved back to the reserved state for the next
            // re-install.
            if (BundleSpmManager::IsEnabled() && !spmSession_.IsCommitted()) {
                LOG_I(BMS_TAG_INSTALLER, "skip reserve accessToken on uncommitted spm session, "
                    "bundleName:%{public}s", bundleName_.c_str());
            } else {
                int32_t reserveRet = BundleSpmManager::DeleteToken(
                    newInfos.begin()->second.GetAccessTokenId(userId_),
                    newInfos.begin()->second.GetBundleName(),
                    BundleSpmManager::TokenDeleteType::RESERVED_DATA);
                if (reserveRet != ERR_OK) {
                    LOG_E(BMS_TAG_INSTALLER, "reserve identity failed on rollback, -n:%{public}s errCode:%{public}d",
                        bundleName_.c_str(), reserveRet);
                }
            }
        }
        // remove driver file
        std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
        for (const auto &info : newInfos) {
            driverInstaller->RemoveDriverSoFile(info.second, "", false);
        }
        // remove profile from code signature
        RemoveProfileFromCodeSign(GetEffectiveBundleName());
        // remove innerBundleInfo
        RemoveInfo(GetEffectiveBundleName(), "");
        if (isHnpInstalled_) {
            RollbackHnpInstall(GetEffectiveBundleName(), { userId_ });
        }
        RemoveNPAPIPluginDir();
        return;
    }
    InnerBundleInfo preInfo;
    bool isExist = false;
    if (!FetchInnerBundleInfo(preInfo, isExist) || !isExist) {
        LOG_I(BMS_TAG_INSTALLER, "finish rollback due to install failed");
        return;
    }
    for (const auto &info : newInfos) {
        RollBack(info.second, oldInfo);
    }
    // need delete definePermissions and requestPermissions
    // SPM ON: keep skipping this rollback-path refresh. Although the AT side now
    // supports multiple UpdateHapPolicy calls inside one live session, this path
    // runs while the session is heading into its rollback: any old-policy write
    // would be reverted by the AT-side RollbackAll anyway (a no-op at best) and
    // could trigger the rollback early.
    if (!BundleSpmManager::IsEnabled()) {
        UpdateHapToken(preInfo.GetAppType() != oldInfo.GetAppType(), oldInfo);
    }
    // SPM ON: a uid refresh during the update rewrote the content-keyed fs config
    // file with the new uid BEFORE the failure — re-stamp it from the restored
    // old info so the file matches the rolled-back identity (idempotent for the
    // non-refresh case; the boot restore rewrites it as well).
    if (BundleSpmManager::IsEnabled()) {
        for (const auto &userItem : oldInfo.GetInnerBundleUserInfos()) {
            const auto &userInfo = userItem.second;
            if (userInfo.uid <= 0) {
                continue;
            }
            int32_t userId = userInfo.bundleUserInfo.userId;
            int32_t bundleId = userInfo.uid - userId * Constants::BASE_USER_RANGE;
            if (bundleId < Constants::BASE_APP_UID || bundleId >= Constants::MAX_APP_UID) {
                continue;
            }
            std::string restoreName = oldInfo.IsDualModeCloneApp()
                ? DualModeHelper::GetDualModeBundleName(userInfo.bundleName) : userInfo.bundleName;
            BundleUtil::MakeFsConfig(restoreName, bundleId, ServiceConstants::HMDFS_CONFIG_PATH);
            BundleUtil::MakeFsConfig(restoreName, bundleId, ServiceConstants::SHAREFS_CONFIG_PATH);
        }
    }
    if (isHnpInstalled_) {
        RollbackHnpInstall(GetEffectiveBundleName(), oldInfo.GetUsers());
    }
    LOG_D(BMS_TAG_INSTALLER, "finish rollback due to install failed");
}

void BaseBundleInstaller::RollBack(const InnerBundleInfo &info, InnerBundleInfo &oldInfo)
{
    // Reconcile cache (v12, R-15): update-failure rollback — restore the
    // bundle's single shared cache record from the pre-update info BEFORE
    // the DB rollback below restores the old record (INV-8: the cache-side
    // action precedes the DB-side action; the atomic same-name replace is
    // the rollback mirror of the pre-commit write). A failed restore falls
    // back to removal so the terminal state stays reconcile-repairable — a
    // stale record of the failed update must not survive. Best-effort
    // (INV-3). Fresh installs never reach this branch (the map-level
    // RollBack deletes the record there: nothing older exists to restore).
    ReconcileCacheHelper::RestoreCache(oldInfo);
    // rollback hap installed
    std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
    auto modulePackage = info.GetCurrentModulePackage();
    if (installedModules_[modulePackage]) {
        std::string createModulePath = info.GetAppCodePath() + ServiceConstants::PATH_SEPARATOR +
            modulePackage + ServiceConstants::TMP_SUFFIX;
        RemoveModuleDir(createModulePath, info.GetBundleName());
        oldInfo.SetCurrentModulePackage(modulePackage);
        RollBackModuleInfo(GetEffectiveBundleName(), oldInfo);
        // remove driver file of installed module
        driverInstaller->RemoveDriverSoFile(info, info.GetModuleName(modulePackage), true);
    } else {
        RemoveModuleDir(info.GetModuleDir(modulePackage), info.GetBundleName());
        // remove driver file
        driverInstaller->RemoveDriverSoFile(info, info.GetModuleName(modulePackage), false);
        // remove module info
        RemoveInfo(GetEffectiveBundleName(), modulePackage);
    }
}

ErrCode BaseBundleInstaller::CheckSpaceIsolation(
    const InstallParam &installParam, const std::unordered_map<std::string, InnerBundleInfo> &newInfos) const
{
    if (installParam.isPreInstallApp || installParam.isOTA || otaInstall_ ||
        installParam.isPatch || installParam.allUser || installParam.IsEnterpriseForAllUser()) {
        return ERR_OK;
    }

    if (newInfos.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "newInfos is empty");
        return ERR_APPEXECFWK_INSTALL_FAILED_CONTROLLED;
    }
    const InnerBundleInfo &newInfo = newInfos.begin()->second;

    if (!BundleInstallChecker::CheckSpaceIsolation(userId_, newInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "check space isolation failed");
        return ERR_APPEXECFWK_INSTALL_FAILED_CONTROLLED;
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckDriverIsolation(const Security::Verify::HapVerifyResult &hapVerifyResult,
    const int32_t userId, const std::unordered_map<std::string, InnerBundleInfo> &newInfos) const
{
    if (!BundleInstallChecker::CheckSaneDriverIsolation(hapVerifyResult, userId, newInfos)) {
        return ERR_APPEXECFWK_INSTALL_FAILED_CONTROLLED;
    }
    return ERR_OK;
}

void BaseBundleInstaller::RemoveInfo(const std::string &bundleName, const std::string &packageName)
{
    LOG_D(BMS_TAG_INSTALLER, "remove innerBundleInfo due to rollback");
    if (!InitDataMgr()) {
        return;
    }
    if (packageName.empty()) {
        dataMgr_->UpdateBundleInstallState(bundleName, InstallState::UPDATING_FAIL);
    } else {
        InnerBundleInfo innerBundleInfo;
        bool isExist = false;
        if (!FetchInnerBundleInfo(innerBundleInfo, isExist) || !isExist) {
            LOG_I(BMS_TAG_INSTALLER, "finish rollback due to install failed");
            return;
        }
        dataMgr_->UpdateBundleInstallState(bundleName, InstallState::ROLL_BACK);
        dataMgr_->RemoveModuleInfo(bundleName_, packageName, innerBundleInfo);
    }
    LOG_D(BMS_TAG_INSTALLER, "finish to remove innerBundleInfo due to rollback");
}

void BaseBundleInstaller::RollBackModuleInfo(const std::string &bundleName, InnerBundleInfo &oldInfo)
{
    LOG_D(BMS_TAG_INSTALLER, "rollBackMoudleInfo due to rollback");
    if (!InitDataMgr()) {
        return;
    }
    InnerBundleInfo innerBundleInfo;
    bool isExist = false;
    if (!FetchInnerBundleInfo(innerBundleInfo, isExist) || !isExist) {
        return;
    }
    dataMgr_->UpdateBundleInstallState(bundleName, InstallState::ROLL_BACK);
    dataMgr_->UpdateInnerBundleInfo(bundleName_, oldInfo, innerBundleInfo);
    LOG_D(BMS_TAG_INSTALLER, "finsih rollBackMoudleInfo due to rollback");
}

ErrCode BaseBundleInstaller::ProcessBundleUninstall(
    const std::string &bundleName, const InstallParam &installParam, int32_t &uid)
{
    LOG_D(BMS_TAG_INSTALLER, "start to process %{public}s bundle uninstall", bundleName.c_str());
    if (bundleName.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall bundle name empty");
        return ERR_APPEXECFWK_UNINSTALL_INVALID_NAME;
    }

    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR;
    }

    userId_ = GetUserId(installParam.userId);
    if (userId_ == Constants::INVALID_USERID) {
        return ERR_APPEXECFWK_INSTALL_PARAM_ERROR;
    }

    if (!dataMgr_->HasUserId(userId_)) {
        LOG_E(BMS_TAG_INSTALLER, "The user %{public}d does not exist when uninstall", userId_);
        return ERR_APPEXECFWK_USER_NOT_EXIST;
    }

    auto &mtx = dataMgr_->GetBundleMutex(bundleName);
    std::lock_guard lock {mtx};
    InnerBundleInfo oldInfo;
    ScopeGuard enableGuard([&] { dataMgr_->EnableBundle(bundleName); });
    bool isAppExist = false;
    if (!InitTempBundleFromCache(oldInfo, isAppExist, bundleName) || !isAppExist) {
        LOG_W(BMS_TAG_INSTALLER, "uninstall bundle info missing");
        return ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE;
    }
    SaveDualModeUninstallEventFields(oldInfo);
    InitDualModeBundleName(oldInfo);
    const std::string effectiveBundleName = GetEffectiveBundleName(oldInfo);
    if (installParam.GetIsUninstallAndRecover()) {
        PreInstallBundleInfo preInstallBundleInfo;
        if (!dataMgr_->GetPreInstallBundleInfo(effectiveBundleName, preInstallBundleInfo)) {
            LOG_E(BMS_TAG_INSTALLER, "UninstallAndRecover %{public}s is not pre-install app", bundleName.c_str());
            return ERR_APPEXECFWK_UNINSTALL_AND_RECOVER_NOT_PREINSTALLED_BUNDLE;
        }
    }
    oldApplicationReservedFlag_ = oldInfo.GetApplicationReservedFlag();
    bundleType_ = oldInfo.GetApplicationBundleType();
    uninstallBundleAppId_ = oldInfo.GetAppId();
    uninstallBundleOldAppIds_ = oldInfo.GetOldAppIds();
    versionCode_ = oldInfo.GetVersionCode();
    appIdentifier_ = oldInfo.GetAppIdentifier();
    appDistributionType_ = oldInfo.GetAppDistributionType();
    isBundleCrossAppSharedConfig_ = oldInfo.IsBundleCrossAppSharedConfig();
    if (appDistributionType_ == Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE) {
        allowListenBundles_ = dataMgr_->GetAllowListenBundleNames(bundleName);
    }
    if (oldInfo.GetApplicationBundleType() == BundleType::SHARED) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall bundle is shared library");
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_IS_SHARED_LIBRARY;
    }
    if (oldInfo.GetApplicationBundleType() == BundleType::SKILL) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall bundle %{public}s is skill type", bundleName.c_str());
        return ERR_APPEXECFWK_UNINSTALL_SYSTEM_APP_ERROR;
    }
    UninstallBundleInfo uninstallBundleInfo;
    GetUninstallBundleInfo(installParam.isKeepData, userId_, oldInfo, uninstallBundleInfo);

    InnerBundleUserInfo curInnerBundleUserInfo;
    if (!oldInfo.GetInnerBundleUserInfo(userId_, curInnerBundleUserInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "bundle(%{public}s) get user(%{public}d) failed when uninstall",
            oldInfo.GetBundleName().c_str(), userId_);
        return ERR_APPEXECFWK_USER_NOT_INSTALL_HAP;
    }

    uid = curInnerBundleUserInfo.uid;
    bool isForcedUninstall = installParam.IsForcedUninstall() && IsAllowEnterPrise();
    if (!installParam.GetForceExecuted() &&
        !oldInfo.IsRemovable() && installParam.GetKillProcess() && !installParam.GetIsUninstallAndRecover()) {
        if (!isForcedUninstall) {
            LOG_E(BMS_TAG_INSTALLER, "uninstall system app");
            return ERR_APPEXECFWK_UNINSTALL_SYSTEM_APP_ERROR;
        }
    }

    if (!installParam.GetForceExecuted() &&
        (!oldInfo.GetUninstallState() || !curInnerBundleUserInfo.canUninstall) && installParam.GetKillProcess() &&
        !installParam.GetIsUninstallAndRecover()) {
        if (!isForcedUninstall) {
            LOG_E(BMS_TAG_INSTALLER, "bundle : %{public}s can not be uninstalled, userId : %{public}d, "
                "uninstallState : %{public}d, canUninstall : %{public}d, forceExecuted : %{public}d, "
                "killProcess : %{public}d, isUninstallAndRecover : %{public}d, isForcedUninstall : %{public}d",
                bundleName.c_str(), userId_, oldInfo.GetUninstallState(), curInnerBundleUserInfo.canUninstall,
                installParam.GetForceExecuted(), installParam.GetKillProcess(),
                installParam.GetIsUninstallAndRecover(), isForcedUninstall);
            return ERR_APPEXECFWK_UNINSTALL_STATE_NOT_ALLOW;
        }
    }

    if (!UninstallAppControl(oldInfo.GetAppId(), oldInfo.GetAppIdentifier(), userId_)) {
        if (!isForcedUninstall && !installParam.GetForceExecuted()) {
            LOG_E(BMS_TAG_INSTALLER, "bundleName: %{public}s is not allow uninstall", bundleName.c_str());
            return ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_UNINSTALL;
        }
    }

    if (!CheckWhetherCanBeUninstalled(bundleName, appIdentifier_)) {
        return ERR_APPEXECFWK_UNINSTALL_CONTROLLED;
    }
    bool isMultiUser = oldInfo.GetInnerBundleUserInfos().size() > 1;
    // when bundle uninstall start, bms need set disposed rule to forbidden app running.
    (void)SetDisposedRuleWhenBundleUninstallStart(bundleName, uninstallBundleAppId_, isMultiUser);
    // when bundle uninstall end, bms need delete disposed rule.
    ScopeGuard deleteDisposedRuleGuard([bundleName, isMultiUser, this] {
        (void)DeleteDisposedRuleWhenBundleUninstallEnd(bundleName, uninstallBundleAppId_, isMultiUser);
    });

    // reboot scan case will not kill the bundle
    if (installParam.GetKillProcess()) {
        // kill the bundle process during uninstall.
        if (!AbilityManagerHelper::UninstallApplicationProcesses(oldInfo.GetApplicationName(), uid)) {
            LOG_E(BMS_TAG_INSTALLER, "can not kill process, uid : %{public}d", uid);
            return ERR_APPEXECFWK_UNINSTALL_KILLING_APP_ERROR;
        }
    }

    std::shared_ptr<BundleCloneInstaller> cloneInstaller = std::make_shared<BundleCloneInstaller>();
    cloneInstaller->UninstallAllCloneApps(bundleName, installParam.isRemoveUser, installParam.isKeepData,
        installParam.userId);
    // Uninstall all CLI sandbox apps
    auto cliSandboxInstaller = std::make_shared<BundleCliSandboxInstaller>();
    cliSandboxInstaller->DestroyAllCliSandboxApps(bundleName, userId_);

    RemoveAppClonePreference(bundleName, userId_);

#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
    std::shared_ptr<AppControlManager> appControlMgr = DelayedSingleton<AppControlManager>::GetInstance();
    if (appControlMgr != nullptr) {
        LOG_D(BMS_TAG_INSTALLER, "Delete disposed rule when bundleName :%{public}s uninstall", bundleName.c_str());
        appControlMgr->DeleteAllDisposedRuleByBundle(oldInfo, Constants::MAIN_APP_INDEX, userId_);
    }
#endif

    // Dual-mode: the uninstalled variant may be the hidden one stored in tempBundleInfos_;
    // crossModeFetchTruth_ is the map the variant was actually fetched from (InitTempBundleFromCache),
    // immune to a mid-uninstall mode param flip.
    auto res = RemoveDataGroupDirs(oldInfo.GetBundleName(), userId_, installParam.isKeepData,
        crossModeFetchTruth_);
    if (res != ERR_OK) {
        APP_LOGW("remove group dir failed for %{public}s", oldInfo.GetBundleName().c_str());
    }

    if (!installParam.isRemoveUser &&
        !SaveFirstInstallBundleInfo(bundleName, userId_, oldInfo.IsPreInstallApp(), curInnerBundleUserInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "save first install bundle info failed");
    }

    if (DeleteEl1ShaderAndArkStartupCache(oldInfo, bundleName, userId_) != ERR_OK) {
        APP_LOGW("remove el1 shader cache dir failed for %{public}s", bundleName.c_str());
    }

#ifdef BMS_ACCESSCONTROL_SANDBOX_MANAGER
    ErrCode ret = ProcessUninstallShareFiles(oldInfo, userId_);
    if (ret != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER, "process uninstall shareFiles failed for bundle=%{public}s, result=%{public}d",
            bundleName.c_str(), ret);
    }
#endif

    if (isMultiUser) {
        LOG_D(BMS_TAG_INSTALLER, "only delete userinfo %{public}d", userId_);
        if (oldInfo.IsPreInstallApp() && isForcedUninstall) {
            LOG_I(BMS_TAG_INSTALLER, "Pre-installed app %{public}s detected, Marking as force uninstalled",
                bundleName.c_str());
            MarkIsForceUninstall(effectiveBundleName, isForcedUninstall);
        }
        RemovePluginOnlyInCurrentUser(oldInfo);
        ErrCode ret = ProcessBundleUnInstallNative(oldInfo, userId_, bundleName);
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "rm hnp failed");
        }
        RemoveNPAPIPluginDir();
        auto res = RemoveBundleUserData(oldInfo, installParam, !installParam.isRemoveUser);
        if (res != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "remove bundle user data failed");
            return res;
        }
        DeleteEncryptionKeyId(effectiveBundleName, oldInfo.NeedCreateEl5Dir(), installParam.isKeepData);
        SaveUninstallBundleInfo(effectiveBundleName, installParam.isKeepData, uninstallBundleInfo);
        if (installParam.isKeepData) {
            BundleResourceHelper::AddUninstallBundleResource(oldInfo, userId_, 0);
        } else {
            DelayedSingleton<BmsUpdateSelinuxMgr>::GetInstance()->DeleteBundle(bundleName, userId_, 0);
        }
        UninstallDebugAppSandbox(bundleName, uid, oldInfo);
        if (dataMgr_->DeleteShortcutVisibleInfo(bundleName, userId_, 0) != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER,
                "DeleteShortcutVisibleInfo failed, bundleName: %{public}s, userId: %{public}d, appIndex: 0",
                bundleName.c_str(), userId_);
        }
        BundleResourceHelper::DeleteBundleResourceInfo(oldInfo, userId_, true);
        bool isDriverForAllUser = OHOS::system::GetBoolParameter(ServiceConstants::IS_DRIVER_FOR_ALL_USERS, true);
        bool isEntSpaceEnable = OHOS::system::GetBoolParameter(ServiceConstants::ENTERPRISE_SPACE_ENABLE, false);
        if (!isDriverForAllUser && isEntSpaceEnable) {
            // remove drive so file for single user
            std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
            driverInstaller->RemoveDriverSoFile(oldInfo, "", false);
        }
        if (installParam.needSendEvent) {
            PrepareAppSkillStatus(oldInfo, InnerBundleInfo());
        }
        // unregister BSS bins only after this user's uninstall is committed
        if (HasExecutableBinaryPaths(oldInfo)) {
            ProcessBinUninstall();
        }
        return ERR_OK;
    }
    dataMgr_->DisableBundle(bundleName);

    if (!dataMgr_->UpdateBundleInstallState(effectiveBundleName, InstallState::UNINSTALL_START)) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall already start");
        return ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR;
    }

    std::string packageName;
    oldInfo.SetInstallMark(effectiveBundleName, packageName, InstallExceptionStatus::UNINSTALL_BUNDLE_START);
    if (!dataMgr_->SaveInnerBundleInfo(oldInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "save install mark failed");
        return ERR_APPEXECFWK_UPDATE_BUNDLE_ERROR;
    }

    SaveUninstallBundleInfo(effectiveBundleName, installParam.isKeepData, uninstallBundleInfo);
    if (installParam.isKeepData) {
        BundleResourceHelper::AddUninstallBundleResource(oldInfo, userId_, 0);
    }

    RemoveNPAPIPluginDir();

    ErrCode result = RemoveBundle(oldInfo, installParam, !installParam.isRemoveUser);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "remove whole bundle failed");
        return result;
    }
    DeleteEncryptionKeyId(effectiveBundleName, oldInfo.NeedCreateEl5Dir(), installParam.isKeepData);
    // Delete bundle state for current user when removing user data
    if (dataMgr_->DeleteBundleStateByUserId(effectiveBundleName, userId_) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "DeleteBundleStateByUserId failed, -n %{public}s -u %{public}d",
            bundleName.c_str(), userId_);
    }

    result = ProcessBundleUnInstallNative(oldInfo, userId_, bundleName);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "rm hnp failed");
    }

    result = DeleteOldArkNativeFile(oldInfo);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "delete old arkNativeFile failed");
    }

    result = DeleteArkProfile(effectiveBundleName, userId_);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "fail to removeArkProfile, error is %{public}d", result);
    }

    DeleteUseLessSharefilesForDefaultUser(effectiveBundleName, userId_);

    result = CleanAsanDirectory(oldInfo);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "fail to remove asan log path, error is %{public}d", result);
    }

    enableGuard.Dismiss();
#ifdef BUNDLE_FRAMEWORK_QUICK_FIX
    std::shared_ptr<QuickFixDataMgr> quickFixDataMgr = DelayedSingleton<QuickFixDataMgr>::GetInstance();
    if (quickFixDataMgr != nullptr) {
        LOG_D(BMS_TAG_INSTALLER, "DeleteInnerAppQuickFix when bundleName :%{public}s uninstall", bundleName.c_str());
        quickFixDataMgr->DeleteInnerAppQuickFix(bundleName);
    }
#endif
    if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo(effectiveBundleName)) {
        LOG_W(BMS_TAG_INSTALLER, "bundleName: %{public}s delete appProvisionInfo failed", bundleName.c_str());
    }
    LOG_D(BMS_TAG_INSTALLER, "finish to process %{public}s bundle uninstall", bundleName.c_str());
    RemoveDataPreloadHapFiles(effectiveBundleName);

    // remove drive so file
    std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
    driverInstaller->RemoveDriverSoFile(oldInfo, "", false);
    BundleResourceHelper::DeleteBundleResourceInfo(oldInfo, userId_, false);
    DeleteRouterInfo(oldInfo);
    // remove profile from code signature
    RemoveProfileFromCodeSign(effectiveBundleName);
    DeleteEncryptedStatus(bundleName, uid);
    ClearDomainVerifyStatus(oldInfo.GetAppIdentifier(), bundleName);
    if (oldInfo.IsPreInstallApp() && (oldInfo.IsRemovable() || isForcedUninstall)) {
        MarkPreInstallState(effectiveBundleName, true);
        if (isForcedUninstall) {
            LOG_I(BMS_TAG_INSTALLER, "Pre-installed app %{public}s detected, Marking as force uninstalled",
                bundleName.c_str());
            MarkIsForceUninstall(effectiveBundleName, isForcedUninstall);
        }
    }

    UninstallDebugAppSandbox(bundleName, uid, oldInfo);
    if (!PatchDataMgr::GetInstance().DeleteInnerPatchInfo(bundleName)) {
        LOG_E(BMS_TAG_INSTALLER, "DeleteInnerPatchInfo failed, bundleName: %{public}s", bundleName.c_str());
    }
    DeleteCloudShader(bundleName);
    if (dataMgr_->DeleteShortcutVisibleInfo(bundleName, userId_, 0) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER,
            "DeleteShortcutVisibleInfo failed, bundleName: %{public}s, userId: %{public}d, appIndex: 0",
            bundleName.c_str(), userId_);
    }
    if (!installParam.isKeepData) {
        StopRelable(oldInfo);
    }
    // unregister BSS bins only after uninstall is committed, so a failed uninstall keeps its registration
    if (HasExecutableBinaryPaths(oldInfo)) {
        ProcessBinUninstall();
    }
    return ERR_OK;
}

void BaseBundleInstaller::UninstallDebugAppSandbox(const std::string &bundleName, const int32_t uid,
    const InnerBundleInfo& innerBundleInfo)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_INSTALLER, "call UninstallDebugAppSandbox start");
    bool isDeveloperMode = OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false);
    bool isDebugApp = innerBundleInfo.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
    if (isDeveloperMode && isDebugApp) {
        int32_t flagIndex = 0;
        AppSpawnRemoveSandboxDirMsg removeSandboxDirMsg;
        removeSandboxDirMsg.code = MSG_UNINSTALL_DEBUG_HAP;
        removeSandboxDirMsg.bundleName = bundleName;
        removeSandboxDirMsg.bundleIndex = innerBundleInfo.GetAppIndex();
        removeSandboxDirMsg.uid = uid;
        if (innerBundleInfo.GetApplicationBundleType() == BundleType::ATOMIC_SERVICE) {
            removeSandboxDirMsg.flags = APP_FLAGS_ATOMIC_SERVICE;
        } else {
            removeSandboxDirMsg.flags = static_cast<AppFlagsIndex>(flagIndex);
        }
        if (BundleAppSpawnClient::GetInstance().RemoveSandboxDir(removeSandboxDirMsg) != 0) {
            LOG_E(BMS_TAG_INSTALLER, "removeSandboxDir failed");
        }
    }
    LOG_D(BMS_TAG_INSTALLER, "call UninstallDebugAppSandbox end");
}

void BaseBundleInstaller::DeleteRouterInfo(const InnerBundleInfo &info, const std::string &moduleName)
{
    if (!InitDataMgr()) {
        LOG_E(BMS_TAG_INSTALLER, "init failed");
        return;
    }
    if (moduleName.empty()) {
        DeleteRouterInfoForPlugin(info);
        dataMgr_->DeleteRouterInfo(GetEffectiveBundleName(info));
    } else {
        dataMgr_->DeleteRouterInfo(GetEffectiveBundleName(info), moduleName);
    }
}

void BaseBundleInstaller::DeleteRouterInfoForPlugin(const InnerBundleInfo &info)
{
    if (!InitDataMgr()) {
        return;
    }
    auto pluginBundleInfos = info.GetAllPluginBundleInfo();
    for (const auto &item : pluginBundleInfos) {
        dataMgr_->DeleteRouterInfoForPlugin(info.GetBundleName(), item.second);
    }
}

ErrCode BaseBundleInstaller::ProcessBundleUninstall(
    const std::string &bundleName, const std::string &modulePackage, const InstallParam &installParam, int32_t &uid)
{
    LOG_D(BMS_TAG_INSTALLER, "process %{public}s in %{public}s uninstall", bundleName.c_str(), modulePackage.c_str());
    if (bundleName.empty() || modulePackage.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall bundle name or module name empty");
        return ERR_APPEXECFWK_UNINSTALL_INVALID_NAME;
    }
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR;
    }

    userId_ = GetUserId(installParam.userId);
    if (userId_ == Constants::INVALID_USERID) {
        return ERR_APPEXECFWK_INSTALL_PARAM_ERROR;
    }

    if (!dataMgr_->HasUserId(userId_)) {
        LOG_E(BMS_TAG_INSTALLER, "The user %{public}d does not exist when uninstall", userId_);
        return ERR_APPEXECFWK_USER_NOT_EXIST;
    }

    auto &mtx = dataMgr_->GetBundleMutex(bundleName);
    std::lock_guard lock {mtx};
    InnerBundleInfo oldInfo;
    bool isAppExist = false;
    if (!InitTempBundleFromCache(oldInfo, isAppExist, bundleName) || !isAppExist) {
        LOG_W(BMS_TAG_INSTALLER, "uninstall bundle info missing");
        return ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE;
    }
    SaveDualModeUninstallEventFields(oldInfo);
    // Resolve physical resources from the persisted clone flag. The active-memory lookup above intentionally
    // keeps the original name, while the install state and dual-mode storage keys use the effective name.
    InitDualModeBundleName(oldInfo);
    const std::string effectiveBundleName = GetEffectiveBundleName(oldInfo);
    bundleType_ = oldInfo.GetApplicationBundleType();
    uninstallBundleAppId_ = oldInfo.GetAppId();
    uninstallBundleOldAppIds_ = oldInfo.GetOldAppIds();
    versionCode_ = oldInfo.GetVersionCode();
    appDistributionType_ = oldInfo.GetAppDistributionType();
    appIdentifier_ = oldInfo.GetAppIdentifier();
    if (appDistributionType_ == Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE) {
        allowListenBundles_ = dataMgr_->GetAllowListenBundleNames(bundleName);
    }
    ScopeGuard enableGuard([&] { dataMgr_->EnableBundle(bundleName); });
    if (oldInfo.GetApplicationBundleType() == BundleType::SHARED) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall bundle is shared library");
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_IS_SHARED_LIBRARY;
    }
    if (oldInfo.GetApplicationBundleType() == BundleType::SKILL) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall bundle %{public}s is skill type", bundleName.c_str());
        return ERR_APPEXECFWK_UNINSTALL_SYSTEM_APP_ERROR;
    }

    InnerBundleUserInfo curInnerBundleUserInfo;
    if (!oldInfo.GetInnerBundleUserInfo(userId_, curInnerBundleUserInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "bundle(%{public}s) get user(%{public}d) failed when uninstall",
            oldInfo.GetBundleName().c_str(), userId_);
        return ERR_APPEXECFWK_USER_NOT_INSTALL_HAP;
    }

    uid = curInnerBundleUserInfo.uid;
    if (!installParam.GetForceExecuted()
        && !oldInfo.IsRemovable() && installParam.GetKillProcess()) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall system app");
        return ERR_APPEXECFWK_UNINSTALL_SYSTEM_APP_ERROR;
    }

    if (!installParam.GetForceExecuted() &&
        !oldInfo.GetUninstallState() && installParam.GetKillProcess() && !installParam.GetIsUninstallAndRecover()) {
        LOG_E(BMS_TAG_INSTALLER, "bundle : %{public}s can not be uninstalled, userId : %{public}d, "
            "uninstallState : %{public}d, forceExecuted : %{public}d, killProcess : %{public}d, "
            "isUninstallAndRecover : %{public}d",
            bundleName.c_str(), userId_, oldInfo.GetUninstallState(), installParam.GetForceExecuted(),
            installParam.GetKillProcess(), installParam.GetIsUninstallAndRecover());
        return ERR_APPEXECFWK_UNINSTALL_STATE_NOT_ALLOW;
    }

    bool isModuleExist = oldInfo.FindModule(modulePackage);
    if (!isModuleExist) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall bundle info missing");
        return ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_MODULE;
    }
    isBundleCrossAppSharedConfig_ = oldInfo.IsBundleCrossAppSharedConfig();

    if (!UninstallAppControl(oldInfo.GetAppId(), oldInfo.GetAppIdentifier(), userId_)) {
        LOG_D(BMS_TAG_INSTALLER, "bundleName: %{public}s is not allow uninstall", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_UNINSTALL;
    }

    if (!dataMgr_->UpdateBundleInstallState(effectiveBundleName, InstallState::UNINSTALL_START)) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall already start");
        return ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR;
    }

    ScopeGuard stateGuard([&] {
        dataMgr_->UpdateBundleInstallState(effectiveBundleName, InstallState::INSTALL_SUCCESS);
    });

    // reboot scan case will not kill the bundle
    if (installParam.GetKillProcess()) {
        // kill the bundle process during uninstall.
        if (!AbilityManagerHelper::UninstallApplicationProcesses(oldInfo.GetApplicationName(), uid)) {
            LOG_E(BMS_TAG_INSTALLER, "can not kill process, uid : %{public}d", uid);
            return ERR_APPEXECFWK_UNINSTALL_KILLING_APP_ERROR;
        }
    }

    oldInfo.SetInstallMark(effectiveBundleName, modulePackage, InstallExceptionStatus::UNINSTALL_PACKAGE_START);
    if (!dataMgr_->SaveInnerBundleInfo(oldInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "save install mark failed");
        return ERR_APPEXECFWK_UPDATE_BUNDLE_ERROR;
    }
    UninstallBundleInfo uninstallBundleInfo;
    GetUninstallBundleInfo(installParam.isKeepData, userId_, oldInfo, uninstallBundleInfo);

#ifdef BMS_ACCESSCONTROL_SANDBOX_MANAGER
    if (oldInfo.IsEntryModule(modulePackage)) {
        ErrCode ret = ProcessUninstallShareFiles(oldInfo, userId_);
        if (ret != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER,
                "process uninstall shareFiles failed for bundle=%{public}s, module=%{public}s, result=%{public}d",
                bundleName.c_str(), modulePackage.c_str(), ret);
        }
    }
#endif

    bool onlyInstallInUser = oldInfo.GetInnerBundleUserInfos().size() == 1;
    ErrCode result = ERR_OK;
    // if it is the only module in the bundle
    if (oldInfo.IsOnlyModule(modulePackage)) {
        LOG_I(BMS_TAG_INSTALLER, "%{public}s is only module", modulePackage.c_str());
        enableGuard.Dismiss();
        stateGuard.Dismiss();
#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
        std::shared_ptr<AppControlManager> appControlMgr = DelayedSingleton<AppControlManager>::GetInstance();
        if (appControlMgr != nullptr) {
            LOG_D(BMS_TAG_INSTALLER, "Delete disposed rule when bundleName :%{public}s uninstall", bundleName.c_str());
            appControlMgr->DeleteAllDisposedRuleByBundle(oldInfo, Constants::MAIN_APP_INDEX, userId_);
        }
#endif
        if (!installParam.isRemoveUser &&
            !SaveFirstInstallBundleInfo(bundleName, userId_, oldInfo.IsPreInstallApp(), curInnerBundleUserInfo)) {
            LOG_E(BMS_TAG_INSTALLER, "save first install bundle info failed");
            return ERR_APPEXECFWK_SAVE_FIRST_INSTALL_BUNDLE_ERROR;
        }
        result = ProcessBundleUnInstallNative(oldInfo, userId_, bundleName, modulePackage);
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "rm hnp failed");
            return result;
        }
        if (!installParam.isKeepData) {
            DelayedSingleton<BmsUpdateSelinuxMgr>::GetInstance()->DeleteBundle(bundleName, userId_, 0);
        }
        if (onlyInstallInUser) {
            result = RemoveBundle(oldInfo, installParam);
            if (result != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "remove bundle failed");
                return result;
            }
            SaveUninstallBundleInfo(effectiveBundleName, installParam.isKeepData, uninstallBundleInfo);
            if (installParam.isKeepData) {
                BundleResourceHelper::AddUninstallBundleResource(oldInfo, userId_, 0);
            }
            // remove profile from code signature
            RemoveProfileFromCodeSign(effectiveBundleName);

            ClearDomainVerifyStatus(oldInfo.GetAppIdentifier(), bundleName);

            result = DeleteOldArkNativeFile(oldInfo);
            if (result != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "delete old arkNativeFile failed");
                return result;
            }

            result = DeleteArkProfile(effectiveBundleName, userId_);
            if (result != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "fail to removeArkProfile, error is %{public}d", result);
                return result;
            }

            if ((result = CleanAsanDirectory(oldInfo)) != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "fail to remove asan log path, error is %{public}d", result);
                return result;
            }

            RemoveDataPreloadHapFiles(effectiveBundleName);
            if (oldInfo.IsPreInstallApp() && oldInfo.IsRemovable()) {
                LOG_I(BMS_TAG_INSTALLER, "%{public}s detected, Marking as uninstalled", bundleName.c_str());
                MarkPreInstallState(effectiveBundleName, true);
            }
            DeleteRouterInfo(oldInfo);
            UninstallDebugAppSandbox(bundleName, uid, oldInfo);
            BundleResourceHelper::DeleteBundleResourceInfo(oldInfo, userId_, false);
            return ERR_OK;
        }
        auto removeRes = RemoveBundleUserData(oldInfo, installParam);
        if (removeRes != ERR_OK) {
            return removeRes;
        }
        SaveUninstallBundleInfo(effectiveBundleName, installParam.isKeepData, uninstallBundleInfo);
        UninstallDebugAppSandbox(bundleName, uid, oldInfo);
        if (!PatchDataMgr::GetInstance().DeleteInnerPatchInfo(bundleName)) {
            LOG_E(BMS_TAG_INSTALLER, "DeleteInnerPatchInfo failed, bundleName: %{public}s", bundleName.c_str());
        }
        BundleResourceHelper::DeleteBundleResourceInfo(oldInfo, userId_, true);
        if (installParam.needSendEvent) {
            PrepareAppSkillStatus(oldInfo, InnerBundleInfo());
        }
        return ERR_OK;
    }
    result = ProcessBundleUnInstallNative(oldInfo, oldInfo.GetUsers(), bundleName, modulePackage);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "rm hnp failed");
        return result;
    }
    if (onlyInstallInUser) {
        LOG_I(BMS_TAG_INSTALLER, "%{public}s is only install at the userId %{public}d", bundleName.c_str(), userId_);
        result = RemoveModuleAndDataDir(oldInfo, modulePackage, userId_, installParam.isKeepData);
        DeleteRouterInfo(oldInfo, modulePackage);
    }
    if (result == ERR_OK && installParam.needSendEvent) {
        InnerBundleInfo newInfo = oldInfo;
        newInfo.FetchInnerModuleInfos().erase(modulePackage);
        PrepareAppSkillStatus(oldInfo, newInfo, userId_);
    }

    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "remove module dir failed");
        return result;
    }

    oldInfo.ResetAOTFlags();
    (void)DeleteOldArkNativeFile(oldInfo);
    oldInfo.SetInstallMark(effectiveBundleName, modulePackage, InstallExceptionStatus::INSTALL_FINISH);
    LOG_D(BMS_TAG_INSTALLER, "remove module %{public}s in %{public}s ", modulePackage.c_str(), bundleName.c_str());
    // Reconcile cache (v10, ADR-13/R-15): drop the bundle's single shared
    // cache record BEFORE the module record removal below — the wrapper tail
    // rebuilds from the post-removal state. Best-effort (INV-3).
    ReconcileCacheHelper::RemoveCache(effectiveBundleName);
    if (!dataMgr_->RemoveModuleInfo(bundleName, modulePackage, oldInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "RemoveModuleInfo failed");
        return ERR_APPEXECFWK_RMV_MODULE_ERROR;
    }
    std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
    driverInstaller->RemoveDriverSoFile(oldInfo, oldInfo.GetModuleName(modulePackage), false);
    isBundleExist_ = true;
    LOG_D(BMS_TAG_INSTALLER, "finish %{public}s in %{public}s uninstall", bundleName.c_str(), modulePackage.c_str());
    // SPM ON: refresh the app permissions for the remaining modules in a standalone
    // session; the result does not block the uninstall flow.
    (void)BundleSpmManager::OnModuleUninstalled(oldInfo, userId_);
    return ERR_OK;
}

void BaseBundleInstaller::MarkPreInstallState(const std::string &bundleName, bool isUninstalled)
{
    LOG_I(BMS_TAG_INSTALLER, "bundle: %{public}s isUninstalled: %{public}d", bundleName.c_str(), isUninstalled);
    if (!dataMgr_) {
        LOG_E(BMS_TAG_INSTALLER, "dataMgr is nullptr");
        return;
    }

    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(bundleName);
    if (!dataMgr_->GetPreInstallBundleInfo(bundleName, preInstallBundleInfo)) {
        LOG_I(BMS_TAG_INSTALLER, "No PreInstallBundleInfo(%{public}s) in db", bundleName.c_str());
        return;
    }

    preInstallBundleInfo.SetIsUninstalled(isUninstalled);
    dataMgr_->SavePreInstallBundleInfo(bundleName, preInstallBundleInfo);
}

void BaseBundleInstaller::UpdateRouterInfo()
{
    InnerBundleInfo bundle;
    if (tempInfo_.GetTempBundleInfo(bundle)) {
        dataMgr_->UpdateRouterInfo(bundle);
    }
}

ErrCode BaseBundleInstaller::ProcessInstallBundleByBundleName(
    const std::string &bundleName, const InstallParam &installParam, int32_t &uid)
{
    LOG_D(BMS_TAG_INSTALLER, "Process Install Bundle(%{public}s) start", bundleName.c_str());
    return InnerProcessInstallByPreInstallInfo(bundleName, installParam, uid);
}

ErrCode BaseBundleInstaller::ProcessRecover(
    const std::string &bundleName, const InstallParam &installParam, int32_t &uid)
{
    LOG_D(BMS_TAG_INSTALLER, "Process Recover Bundle(%{public}s) start", bundleName.c_str());
    int32_t userId = GetUserId(installParam.userId);
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR;
    }
    // Dual-mode: recovery only targets the app visible in the current mode. In secondary mode
    // a recover request by the original name (the JS recover API carries no distribution policy)
    // must be routed to the clone record, so the secondary package is installed and the
    // force-uninstall marker recorded under the effective (clone) name is honored. Callers that
    // already carry a different-package policy (UninstallAndRecover) or pass the clone key
    // themselves (user-100 flow) keep their own routing and are left untouched.
    std::string recoverBundleName = bundleName;
    if (DualModeHelper::IsDualModeDevice() && DualModeHelper::IsSecondaryMode() &&
        !DualModeHelper::IsDualModeCloneKey(bundleName) &&
        !DualModeHelper::IsDiffPackageCategory(installParam.deviceModeDistributionPolicy) &&
        IsPreInstallDiffPackage(bundleName)) {
        recoverBundleName = DualModeHelper::GetDualModeBundleName(bundleName);
        LOG_I(BMS_TAG_INSTALLER, "Dual mode recover: route %{public}s to clone record %{public}s",
            bundleName.c_str(), recoverBundleName.c_str());
    }
    if (!CheckCanInstallPreBundle(recoverBundleName, userId)) {
        LOG_E(BMS_TAG_INSTALLER, "Bundle(%{public}s) was force uninstalled before, not allow recover",
            recoverBundleName.c_str());
        return ERR_APPEXECFWK_INSTALL_FORCE_UNINSTALLED_BUNDLE_NOT_ALLOW_RECOVER;
    }
    if (AccountHelper::CheckOsAccountConstraintEnabled(userId, ServiceConstants::CONSTRAINT_APPS_INSTALL)) {
        LOG_E(BMS_TAG_INSTALLER, "user %{public}d is not allowed to recover %{public}s",
            userId, recoverBundleName.c_str());
        return ERR_APPEXECFWK_INSTALL_FAILED_ACCOUNT_CONSTRAINT;
    }
    ErrCode result = InnerProcessInstallByPreInstallInfo(recoverBundleName, installParam, uid);
    return result;
}

ErrCode BaseBundleInstaller::InnerProcessInstallByPreInstallInfo(
    const std::string &bundleName, const InstallParam &installParam, int32_t &uid)
{
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR;
    }

    userId_ = GetUserId(installParam.userId);
    if (userId_ == Constants::INVALID_USERID) {
        return ERR_APPEXECFWK_INSTALL_PARAM_ERROR;
    }

    if (!dataMgr_->HasUserId(userId_)) {
        LOG_E(BMS_TAG_INSTALLER, "The user %{public}d does not exist", userId_);
        return ERR_APPEXECFWK_USER_NOT_EXIST;
    }

    {
        // F-001: the per-bundle mutex must key on the canonical (original) name. The
        // parameter can arrive as a dual-mode clone key (routed by ProcessRecover or passed
        // by the user-100 flow), but the bundleInfos_ entry this branch read-modify-writes is
        // keyed by the original name — and so is the mutex key of every other writer of that
        // entry (the install-by-path upgrade locks on the original bundleName_ in
        // ProcessBundleInstall; the uninstall paths lock on the original name). Locking on
        // the clone key would let the isAppExist_ update below race with a same-name upgrade
        // and lose InnerBundleUserInfo updates. Only the mutex key is normalized: the clone
        // key still addresses the preinstall record and the user info below.
        std::string mutexKey = bundleName;
        if (DualModeHelper::IsDualModeCloneKey(bundleName)) {
            DualModeHelper::ParseDualModeBundleName(bundleName, mutexKey);
        }
        auto &mtx = dataMgr_->GetBundleMutex(mutexKey);
        std::lock_guard lock {mtx};
        InnerBundleInfo oldInfo;
        InitTempBundleFromCache(oldInfo, isAppExist_, bundleName);
        // Preset primary variant (original name) in secondary mode: a generic lookup hits the
        // clone variant in bundleInfos_, but the primary is actually in tempBundleInfos_.
        // Re-fetch the primary (the clone key was already routed by InitTempBundleFromCache).
        if (isAppExist_ && DualModeHelper::IsSecondaryMode()
            && !DualModeHelper::IsDualModeCloneKey(bundleName)
            && oldInfo.IsDualModeCloneApp()) {
            InnerBundleInfo primaryInfo;
            if (dataMgr_->FetchTempBundleInfo(bundleName, primaryInfo)) {
                oldInfo = primaryInfo;
                tempInfo_.SetTempBundleInfo(oldInfo);
                // The re-fetched primary variant lives in tempBundleInfos_; keep the captured
                // routing truth consistent with the variant actually being processed.
                crossModeFetchTruth_ = true;
            } else {
                // Primary variant is absent (first-boot primary failed but clone succeeded):
                // treat as a fresh install so the !isAppExist_ branch re-installs the primary
                // instead of silently misrouting user-data creation to the clone.
                LOG_W(BMS_TAG_INSTALLER, "primary variant absent for %{public}s, fallback to fresh install",
                    bundleName.c_str());
                isAppExist_ = false;
            }
        }
        if (isAppExist_) {
            if (oldInfo.GetApplicationBundleType() == BundleType::SHARED) {
                LOG_D(BMS_TAG_INSTALLER, "shared bundle (%{public}s) is irrelevant to user", bundleName.c_str());
                bundleType_ = BundleType::SHARED;
                return ERR_OK;
            }

            versionCode_ = oldInfo.GetVersionCode();
            bundleAppIdentifier_ = oldInfo.GetAppIdentifier();
            appDistributionType_ = oldInfo.GetAppDistributionType();
            moduleName_ = oldInfo.GetEventModuleName();
            if (oldInfo.GetApplicationBundleType() == BundleType::APP_SERVICE_FWK) {
                LOG_D(BMS_TAG_INSTALLER, "Appservice (%{public}s) only install in U0", bundleName.c_str());
                bundleType_ = BundleType::APP_SERVICE_FWK;
                return ERR_OK;
            }

            if (oldInfo.HasInnerBundleUserInfo(userId_)) {
                LOG_E(BMS_TAG_INSTALLER, "App is exist in user(%{public}d)", userId_);
                return ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME;
            }
            const std::string effectiveBundleName = GetEffectiveBundleName(oldInfo);

            // The pre-install exemption must follow the persisted record, not only the
            // caller-supplied flag: the recover API carries isPreInstallApp=false, so a
            // pre-install app uninstalled by this user but still installed for other users
            // would be intercepted by app control rules, diverging from the reinstall
            // branch (InnerProcessInstallByPreInstallInfo !isAppExist_ path) which forces
            // isPreInstallApp=true for pre-install bundles.
            ErrCode ret = InstallNormalAppControl(
                oldInfo.GetAppId(), oldInfo.GetAppIdentifier(), userId_,
                installParam.isPreInstallApp || oldInfo.IsPreInstallApp());
            if (ret != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "%{private}s check install app control failed", oldInfo.GetAppId().c_str());
                return ret;
            }

            ret = CheckSingleton(oldInfo, userId_);
            CHECK_RESULT(ret, "Check singleton failed %{public}d");

            ret = CheckU1Enable(oldInfo, userId_);
            CHECK_RESULT(ret, "CheckU1Enable failed %{public}d");

            ret = CheckEnterpriseResign(oldInfo);
            CHECK_RESULT(ret, "Check enterprise resign failed %{public}d");

            InnerBundleUserInfo curInnerBundleUserInfo;
            curInnerBundleUserInfo.bundleUserInfo.userId = userId_;
            curInnerBundleUserInfo.bundleName = bundleName;
            oldInfo.AddInnerBundleUserInfo(curInnerBundleUserInfo);
            ScopeGuard userGuard([&] {
                if (!dataMgr_->GetUninstallBundleInfoWithUserAndAppIndex(effectiveBundleName, userId_,
                    Constants::INITIAL_APP_INDEX)) {
                    InstallParam installParam;
                    RemoveBundleUserData(oldInfo, installParam);
                }
            });
            Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
            Security::AccessToken::HapInfoCheckResult checkResult;
            isKeepTokenId_ = oldInfo.HasKeepTokenIdMetadata();
            bool tokenRecovered = RecoverHapToken(effectiveBundleName, userId_, accessTokenIdEx, oldInfo);
            if (!tokenRecovered) {
                accessTokenIdEx.tokenIDEx = 0;  // discard partial writes from the failed recovery
            }
            // SPM ON: the isAppExist_ flow skips CheckSignAndInitSession and
            // CheckPermissionInfo (the haps are already verified at the original
            // install); InitToken's PrepareHapIdentity(sessionId=0) makes the AT
            // side auto-create the session.
            if (!tokenRecovered
                && spmSession_.InitToken(oldInfo, userId_, 0, accessTokenIdEx, checkResult,
                    verifyRes_.GetProvisionInfo().appServiceCapabilities, dataMgr_.get(), false) != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "bundleName:%{public}s InitHapToken failed", bundleName_.c_str());
                SetVerifyPermissionResult(checkResult);
                return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
            }
            accessTokenId_ = accessTokenIdEx.tokenIdExStruct.tokenID;
            oldInfo.SetAccessTokenIdEx(accessTokenIdEx, userId_);

            auto result = CreateBundleUserData(oldInfo);
            if (result != ERR_OK) {
                return result;
            }
            std::vector<std::string> extensionDirs = oldInfo.GetAllExtensionDirs();
            createExtensionDirs_.assign(extensionDirs.begin(), extensionDirs.end());
            CreateExtensionDataDir(oldInfo);
            bundleName_ = bundleName;
            CreateScreenLockProtectionDir();
            // extract ap file
            result = ExtractAllArkProfileFile(oldInfo);
            if (result != ERR_OK) {
                LOG_W(BMS_TAG_INSTALLER, "ExtractAllArkProfileFile failed -n %{public}s", bundleName_.c_str());
            }

            // SPM ON: commit the session BEFORE the bundle info is persisted — on
            // failure the still-armed user guard cleans the data directories and
            // the session destructor rolls the identity back, so both sides stay
            // consistent. The session carries no bundleInfos (no CheckSignAndInitSession),
            // so the empty modulePathMap skips the package-info write.
            if (BundleSpmManager::IsEnabled()) {
                int32_t spmCommitRet = spmSession_.Commit({});
                if (spmCommitRet != ERR_OK) {
                    LOG_E(BMS_TAG_INSTALLER, "spm session commit failed, -n:%{public}s errCode:%{public}d",
                        bundleName_.c_str(), spmCommitRet);
                    return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
                }
            }

            uid = oldInfo.GetUid(userId_);
            oldInfo.SetBundleCheckBySpm(true);
            GetInstallEventInfo(oldInfo, sysEventInfo_);
            // Dual-mode: reuse the routing truth captured at fetch so the new user's bundle info
            // and data group infos are written to the map the variant actually lives in.
            bool toTempBundle = crossModeFetchTruth_;
            // Reconcile cache (v10, ADR-13/INV-8): write the cache BEFORE the
            // record-level DB commit below persists the record with this user
            // added — the record content is bundle-level, so the single
            // shared copy (v11) already matches the committed record for
            // every user. Best-effort (INV-3): a write failure only logs.
            ReconcileCacheHelper::CreateCache(oldInfo);
            if (!dataMgr_->UpdateInnerBundleInfo(oldInfo, true, toTempBundle)) {
                if (!dataMgr_->UpdateInnerBundleInfo(oldInfo, true, toTempBundle)) {
                    LOG_W(BMS_TAG_INSTALLER, "save mark failed, -n:%{public}s", bundleName_.c_str());
                    // SPM ON: the session was already committed; undo the freshly
                    // created AT identity so the failed install leaves both sides
                    // clean. The still-armed user guard removes the data dirs (the
                    // user is not in the DB yet). A keep-data reserved identity
                    // predates this flow and belongs to the keep-data reservation
                    // lifecycle, so it is not deleted here.
                    bool keepDataReinstall = false;
                    if (BundleSpmManager::IsEnabled()) {
                        // Match the userGuard granularity (user + appIndex): a
                        // bundle-level record lookup would treat a record left
                        // by ANOTHER user's keep-data uninstall as this user's
                        // reservation and skip the identity undo, leaking the
                        // freshly created identity.
                        keepDataReinstall = dataMgr_->GetUninstallBundleInfoWithUserAndAppIndex(
                            effectiveBundleName, userId_, Constants::INITIAL_APP_INDEX);
                    }
                    if (BundleSpmManager::IsEnabled() && !keepDataReinstall) {
                        // Same keepTokenId semantics as UndoCommittedSpmIdentity:
                        // a keepTokenId app reserves the identity instead of the
                        // hard delete, so the reservation survives the rollback.
                        int32_t delRet = BundleSpmManager::DeleteToken(
                            accessTokenIdEx.tokenIdExStruct.tokenID, bundleName,
                            isKeepTokenId_ ? BundleSpmManager::TokenDeleteType::RESERVED_IDENTITY
                                : BundleSpmManager::TokenDeleteType::NONE);
                        if (delRet != ERR_OK) {
                            LOG_E(BMS_TAG_INSTALLER, "undo spm identity failed, -n:%{public}s errCode:%{public}d",
                                bundleName_.c_str(), delRet);
                        } else {
                            // The undo succeeded: suppress the userGuard-driven
                            // second delete (a failed undo keeps it retrying).
                            spmIdentityUndone_ = true;
                        }
                    }
                    return ERR_APPEXECFWK_UPDATE_BUNDLE_ERROR;
                }
            }
            userGuard.Dismiss();
            SetHybridSpawn();
#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
            DefaultAppMgr::GetInstance().HandleInstallBundle(userId_, bundleName_);
#endif
            UtdHandler::InstallUtdAsync(bundleName, userId_);
            GenerateNewUserDataGroupInfos(oldInfo, toTempBundle);
            isBundleCrossAppSharedConfig_ = oldInfo.IsBundleCrossAppSharedConfig();
            // remove userid record in preInstallBundleInfo
            PreInstallBundleInfo preInstallBundleInfo;
            preInstallBundleInfo.SetBundleName(bundleName);
            if (dataMgr_->GetPreInstallBundleInfo(bundleName, preInstallBundleInfo)) {
                preInstallBundleInfo.DeleteForceUnisntalledUser(userId_);
                dataMgr_->SavePreInstallBundleInfo(bundleName, preInstallBundleInfo);
            }
            UninstallBundleInfo uninstallBundleInfo;
            if (dataMgr_->GetUninstallBundleInfo(effectiveBundleName, uninstallBundleInfo)) {
                existBeforeKeepDataApp_ = true;
                DeleteUninstallBundleInfo(effectiveBundleName);
            }
            // process resource
            BundleResourceHelper::AddResourceInfoByBundleName(bundleName, userId_,
                ADD_RESOURCE_TYPE::CREATE_USER, true, toTempBundle);
            SetAPIAndSdkVersions(oldInfo.GetBaseApplicationInfo().apiTargetVersion,
                oldInfo.GetBaseApplicationInfo().apiCompatibleVersion,
                oldInfo.GetBaseApplicationInfo().compileSdkVersion);
            SetUid(uid);
            if (installParam.needSendEvent) {
                PrepareAppSkillStatus(InnerBundleInfo(), oldInfo);
            }
            auto pendingMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetOobePreloadUninstallMgr();
            if (pendingMgr != nullptr) {
                pendingMgr->RemovePendingBundle(bundleName_, userId_);
            }
            return ERR_OK;
        }
    }
    bool onDemandInstall = OnDemandInstallDataMgr::GetInstance().IsOnDemandInstall(installParam);
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(bundleName);
    if (onDemandInstall) {
        return RecoverOnDemandInstallBundle(bundleName, installParam, uid);
    }
    std::string effectiveBundleName = bundleName;
    if (!DualModeHelper::IsDualModeCloneKey(bundleName) && DualModeHelper::IsDualModeDevice() &&
        DualModeHelper::IsSecondaryMode() &&
        DualModeHelper::IsDiffPackageCategory(installParam.deviceModeDistributionPolicy)) {
        effectiveBundleName = DualModeHelper::GetDualModeBundleName(bundleName);
    }
    if (!dataMgr_->GetPreInstallBundleInfo(effectiveBundleName, preInstallBundleInfo)
        || preInstallBundleInfo.GetBundlePaths().empty()) {
        LOG_E(BMS_TAG_INSTALLER, "Get PreInstallBundleInfo failed, bundleName: %{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME;
    }
    LOG_D(BMS_TAG_INSTALLER, "Get preInstall bundlePath success");
    std::vector<std::string> pathVec;
    auto innerInstallParam = installParam;
    bool isSharedBundle = preInstallBundleInfo.GetBundlePaths().front().find(PRE_INSTALL_HSP_PATH) != std::string::npos;
    if (isSharedBundle) {
        innerInstallParam.sharedBundleDirPaths = preInstallBundleInfo.GetBundlePaths();
    } else {
        pathVec = preInstallBundleInfo.GetBundlePaths();
    }
    innerInstallParam.isPreInstallApp = true;
    innerInstallParam.removable = preInstallBundleInfo.IsRemovable();
    innerInstallParam.compressedPreload = preInstallBundleInfo.IsCompressed();
    innerInstallParam.copyHapToInstallPath = innerInstallParam.compressedPreload;
    innerInstallParam.isDataPreloadHap = IsDataPreloadHap(pathVec.empty() ? "" : pathVec.front());
    // Dual-mode: carry the stored distribution policy so the nested ProcessBundleInstall can decide
    // cross-mode storage (tempBundleInfos_ vs bundleInfos_) and sandbox without re-querying ERMS.
    // - isDualModeCloneApp (different-package secondary): force the clone path (role=SECONDARY).
    // - MAIN_ONLY/SUB_ONLY: cross-mode is decided via the policy in IsCrossModeInstall (no clone).
    innerInstallParam.deviceModeDistributionPolicy = preInstallBundleInfo.GetDeviceModeDistributionPolicy();
    if (preInstallBundleInfo.IsDualModeCloneApp()) {
        innerInstallParam.forceDualModeCloneInstall = true;
    }
    ErrCode resultCode = ProcessBundleInstall(pathVec, innerInstallParam, preInstallBundleInfo.GetAppType(), uid, true);
    // This entry (preinstall / install-by-bundle-name / recover) has no on-demand
    // recovery chain: keep the raw AT recovery codes away from the IPC callers.
    resultCode = BundleSpmManager::WrapRecoverableSpmErrorCode(resultCode);
    if (resultCode != ERR_OK && innerInstallParam.isDataPreloadHap) {
        LOG_E(BMS_TAG_INSTALLER, "set parameter BMS_DATA_PRELOAD false");
        OHOS::system::SetParameter(ServiceConstants::BMS_DATA_PRELOAD, BMS_FALSE);
    }
    return resultCode;
}

ErrCode BaseBundleInstaller::RemoveBundle(InnerBundleInfo &info, const InstallParam &installParam, const bool async)
{
    const std::string effectiveBundleName = GetEffectiveBundleName(info);
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    // Reconcile cache (v10, ADR-13/R-15): whole-record uninstall — drop the
    // bundle's single shared cache record BEFORE the DB record removal below
    // deletes it (a crash in between leaves the repairable side: DB record
    // alive, cache missing). Best-effort (INV-3).
    ReconcileCacheHelper::RemoveCache(effectiveBundleName);
    if (!dataMgr_->UpdateBundleInstallState(effectiveBundleName,
        InstallState::UNINSTALL_SUCCESS, installParam.isKeepData)) {
        LOG_E(BMS_TAG_INSTALLER, "delete inner info failed");
        return ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR;
    }
    if (info.GetApplicationBundleType() == BundleType::ATOMIC_SERVICE) {
        int32_t uid = info.GetUid(userId_);
        if (uid != Constants::INVALID_UID) {
            LOG_I(BMS_TAG_INSTALLER, "uninstall atomic service need delete quota, bundleName:%{public}s",
                info.GetBundleName().c_str());
            std::string bundleDataDir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[1] +
                ServiceConstants::PATH_SEPARATOR + std::to_string(userId_) + ServiceConstants::BASE +
                effectiveBundleName;
            PrepareBundleDirQuota(effectiveBundleName, uid, bundleDataDir, 0);
        }
    }
    ErrCode result = RemoveBundleAndDataDir(info, installParam.isKeepData, async);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "remove bundle dir failed");
    }
    auto manager = SkillsDescriptionManager::GetInstance();
    if (manager != nullptr) {
        result = manager->DeleteSkillDescriptions(effectiveBundleName);
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "delete app skills descriptions failed, bundle=%{public}s, ret=%{public}d",
                info.GetBundleName().c_str(), result);
        }
    }
    if (installParam.needSendEvent) {
        PrepareAppSkillStatus(info, InnerBundleInfo());
    }

    accessTokenId_ = info.GetAccessTokenId(userId_);
    isKeepTokenId_ = info.HasKeepTokenIdMetadata();
    if (!installParam.isKeepData) {
        bool keepTokenParam = isKeepTokenId_ && !installParam.isRemoveUser;
        LOG_NOFUNC_I(BMS_TAG_INSTALLER, "DeleteAccessTokenId keepTokenParam=%{public}d", keepTokenParam);
        if (BundleSpmManager::DeleteToken(accessTokenId_, info.GetBundleName(),
            keepTokenParam ? BundleSpmManager::TokenDeleteType::RESERVED_IDENTITY
                : BundleSpmManager::TokenDeleteType::NONE) !=
            AccessToken::AccessTokenKitRet::RET_SUCCESS) {
            LOG_E(BMS_TAG_INSTALLER, "delete accessToken failed, tokenId:%{public}u bundleName:%{public}s",
                accessTokenId_, info.GetBundleName().c_str());
        }
        DelayedSingleton<BmsUpdateSelinuxMgr>::GetInstance()->DeleteBundle(info.GetBundleName(), userId_, 0);
    } else {
        // SPM ON: reserve the identity and provision in the access token service so a
        // re-install recovers them via PrepareHapIdentity.
        int32_t reserveRet = BundleSpmManager::DeleteToken(accessTokenId_, info.GetBundleName(),
            BundleSpmManager::TokenDeleteType::RESERVED_DATA);
        if (reserveRet != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "reserve identity failed, bundle:%{public}s errCode:%{public}d",
                info.GetBundleName().c_str(), reserveRet);
        }
    }

    return ERR_OK;
}

void BaseBundleInstaller::FillHnpPermissionBitmap(const InnerBundleInfo &info,
    InstallHnpParam &installHnpParam) const
{
    // HNP is entry-only: the parser drops hnpPackages of non-entry modules
    // and ProcessBundleInstallNative is a no-op for feature modules. The fill
    // is current-module scoped (GetRequestPermissions only reads the module
    // named by currentPackage_), so the bitmap carries exactly the installing
    // entry module's requested permissions: nothing is merged across modules
    // even if a caller ever passes an app-level info — a permission dropped
    // by the update disappears from the bitmap in the same batch, and
    // feature modules' permissions never leak into the HNP channel.
    BitmapFillStats stats;
    FillPermissionBitmap(info.GetRequestPermissions(), installHnpParam.permissionBitmap, stats);
    LogPermissionBitmapFill(info.GetBundleName(), stats, installHnpParam.permissionBitmap);
    installHnpParam.permissionBitmapLen =
        GetPermissionBitmapValidWords(installHnpParam.permissionBitmap);
}

ErrCode BaseBundleInstaller::ProcessBundleInstallNative(const InnerBundleInfo &info, int32_t userId, bool removeDir)
{
    auto hnpPackages = info.GetInnerModuleInfoHnpInfo(info.GetCurModuleName()).value_or(std::vector<HnpPackage>{});
    if (!hnpPackages.empty()) {
        // dual-mode: HNP is not supported for the secondary-mode variant of a different-package app.
        if (!dualModeBundleName_.empty()) {
            LOG_E(BMS_TAG_INSTALLER, "hnp not supported for secondary-mode different-package app, "
                "bundle: %{public}s, module: %{public}s, userId: %{public}d",
                info.GetBundleName().c_str(), info.GetCurModuleName().c_str(), userId);
            return ERR_APPEXECFWK_INSTALL_DUAL_MODE_POLICY_NOT_SUPPORTED;
        }
        LOG_I(BMS_TAG_INSTALLER, "hnp install: %{public}s, %{public}d", info.GetCurModuleName().c_str(), userId);
        sysEventInfo_.hasHnp = true;
        std::string moduleHnpsPath = info.GetInnerModuleInfoHnpPath(info.GetCurModuleName());
        InstallHnpParam installHnpParam;
        installHnpParam.userId = std::to_string(userId);
        installHnpParam.hnpRootPath = moduleHnpsPath;
        installHnpParam.hapPath = modulePath_;
        installHnpParam.cpuAbi = info.GetCpuAbi();
        installHnpParam.packageName = info.GetBundleName();
        installHnpParam.appIdentifier = appIdentifier_;
        for (auto &hnpPackage : hnpPackages) {
            if (hnpPackage.independentSign) {
                installHnpParam.hnpPaths.emplace_back(hnpPackage.type + ServiceConstants::PATH_SEPARATOR
                    + hnpPackage.package);
            }
        }
        spmSession_.FillInstallHnpParam(installHnpParam);
        installHnpParam.isSideloadApp = info.GetApplicationBundleType() == BundleType::APP &&
            info.GetAppDistributionType() == Constants::APP_DISTRIBUTION_TYPE_DEVELOPER;
        FillHnpPermissionBitmap(info, installHnpParam);
        ErrCode ret = InstalldClient::GetInstance()->ProcessBundleInstallNative(installHnpParam);
        isHnpInstalled_ = true;
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "installing the native package failed. error code: %{public}d", ret);
            return ret;
        }
        if (removeDir) {
            if ((InstalldClient::GetInstance()->RemoveDir(
                moduleHnpsPath, BundleDirScene::REMOVE_BUNDLE_HNP_DIR, info.GetBundleName())) != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "delete dir %{public}s failed", moduleHnpsPath.c_str());
            }
        }
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::ProcessBundleInstallNative(const InnerBundleInfo &info,
    const std::unordered_set<int32_t> &userIds)
{
    for (int32_t userId : userIds) {
        ErrCode ret = ProcessBundleInstallNative(info, userId, false);
        if (ret != ERR_OK) {
            return ret;
        }
    }
    std::string moduleHnpsPath = info.GetInnerModuleInfoHnpPath(info.GetCurModuleName());
    if ((InstalldClient::GetInstance()->RemoveDir(
        moduleHnpsPath, BundleDirScene::REMOVE_BUNDLE_HNP_DIR, info.GetBundleName())) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "delete dir %{public}s failed", moduleHnpsPath.c_str());
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::ProcessBundleUnInstallNative(const InnerBundleInfo &info,
    int32_t userId, const std::string &bundleName, const std::string &moduleName)
{
    if (info.GetInnerModuleInfoHnpInfo(moduleName)) {
        LOG_I(BMS_TAG_INSTALLER, "hnp uninstall: %{public}s, %{public}d", moduleName.c_str(), userId);
        ErrCode ret = InstalldClient::GetInstance()->ProcessBundleUnInstallNative(
            std::to_string(userId).c_str(), bundleName.c_str());
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "uninstalling the native package failed. error code: %{public}d", ret);
            return ret;
        }
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::ProcessBundleUnInstallNative(const InnerBundleInfo &info,
    const std::unordered_set<int32_t> &userIds, const std::string &bundleName, const std::string &moduleName)
{
    for (int32_t userId : userIds) {
        ErrCode ret = ProcessBundleUnInstallNative(info, userId, bundleName, moduleName);
        if (ret != ERR_OK) {
            return ret;
        }
    }
    return ERR_OK;
}

void BaseBundleInstaller::RollbackHnpInstall(const std::string &bundleName, const std::unordered_set<int32_t> &userIds)
{
    for (int32_t userId : userIds) {
        ErrCode ret = InstalldClient::GetInstance()->ProcessBundleUnInstallNative(
            std::to_string(userId).c_str(), bundleName.c_str());
        LOG_I(BMS_TAG_INSTALLER, "hnp rollback: %{public}s, %{public}d, ret: %{public}d",
            bundleName.c_str(), userId, ret);
    }
}

ErrCode BaseBundleInstaller::ProcessBundleInstallStatus(InnerBundleInfo &info, int32_t &uid, const bool isDebugGrant)
{
    modulePackage_ = info.GetCurrentModulePackage();
    LOG_D(BMS_TAG_INSTALLER, "ProcessBundleInstallStatus with bundleName %{public}s and packageName %{public}s",
        bundleName_.c_str(), modulePackage_.c_str());
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    if (!dataMgr_->UpdateBundleInstallState(GetEffectiveBundleName(), InstallState::INSTALL_START)) {
        LOG_E(BMS_TAG_INSTALLER, "install already start");
        return ERR_APPEXECFWK_INSTALL_STATE_ERROR;
    }
    // Covers the token stages as well: a failure before the install mark (e.g.
    // InitToken/CheckPermissionInfo) must leave INSTALL_FAIL, otherwise the SPM
    // recovery retry in InstallBundle cannot legally re-enter INSTALL_START.
    ScopeGuard stateGuard([&] {
        dataMgr_->UpdateBundleInstallState(GetEffectiveBundleName(), InstallState::INSTALL_FAIL);
    });

    // SPM ON: an interrupted install (crash on either side) can leave an
    // AT-side live token without BMS data (S2 split state), and a keep-data
    // reinstall reaches here with the AT-side active data absent as well.
    // Both shapes REUSE the existing identity (InitToken takes the UpdateToken
    // branch internally: policy refreshed, token id and uid carried over —
    // the keep-data shape relies on the AT side restoring the reserved
    // identity on the update interface, tracked separately). Reuse has
    // "update" semantics, so the permission pre-check must NOT use
    // TYPE_INSTALL — the AT-side CheckInstallType rejects an install over
    // existing installed paths. TYPE_REPLACE is the matching install type.
    BundleSpmManager::FreshInstallIdentityPlan identityPlan =
        BundleSpmManager::CheckNewInstallIdentity(userId_, GetEffectiveBundleName(),
            Constants::INITIAL_APP_INDEX, dataMgr_.get());
    Security::AccessToken::InstallTypeEnum checkType = (identityPlan.reuseTokenId != 0)
        ? Security::AccessToken::InstallTypeEnum::TYPE_REPLACE
        : Security::AccessToken::InstallTypeEnum::TYPE_INSTALL;

    Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
    Security::AccessToken::HapInfoCheckResult checkResult;
    isKeepTokenId_ = info.HasKeepTokenIdMetadata();
    bool tokenRecovered = RecoverHapToken(GetEffectiveBundleName(), userId_, accessTokenIdEx, info,
        isDebugGrant);
    if (!tokenRecovered) {
        accessTokenIdEx.tokenIDEx = 0;  // discard partial writes from the failed recovery
    }
    // SPM ON: the permission pre-check must run first — the AT session requires
    // CheckHapPermissionInfo before PrepareHapIdentity/UpdateHapPolicy/FinishInstall.
    // TYPE_INSTALL is always correct here: ProcessBundleInstallStatus runs for
    // new installs only (the AT side has no prior record), and keep-data
    // reinstalls go through InnerProcessBundleInstall's update branch instead.
    // DUAL_MODE: same as the update branch — the mode is decided here from the
    // install's identity: dualModeBundleName_ was settled by InitDualModeBundleName
    // before InnerProcessBundleInstall, so a non-empty value (install running
    // under the dual-mode clone name) checks the permissions against the
    // SUB-mode identity on the AT side; an empty one uses the default/main mode.
    Security::AccessToken::MultipleMode spmMode = dualModeBundleName_.empty()
        ? Security::AccessToken::MultipleMode::DEFAULT_OR_MAIN_MODE
        : Security::AccessToken::MultipleMode::SUB_MODE;
    Security::AccessToken::HapInfoCheckResult spmCheckResult;
    int32_t spmRet = spmSession_.CheckPermissionInfo(
        checkType, spmCheckResult, spmMode);
    if (spmRet == Security::AccessToken::AccessTokenError::ERR_BUNDLE_ALREADY_EXIST
        && checkType == Security::AccessToken::InstallTypeEnum::TYPE_INSTALL) {
        // The plan said TYPE_INSTALL but the AT side holds a leftover identity
        // (S2 residue or keep-data reservation not visible to the plan): degrade
        // to TYPE_REPLACE and retry — the subsequent token stage (Prepare or
        // Update) handles the identity shape.
        LOG_W(BMS_TAG_INSTALLER,
            "TYPE_INSTALL rejected with ALREADY_EXIST, retry TYPE_REPLACE, bundleName:%{public}s",
            bundleName_.c_str());
        checkType = Security::AccessToken::InstallTypeEnum::TYPE_REPLACE;
        spmRet = spmSession_.CheckPermissionInfo(checkType, spmCheckResult);
    }
    if (spmRet != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "spm check permission failed, bundleName:%{public}s errCode:%{public}d",
            bundleName_.c_str(), spmRet);
        SetVerifyPermissionResult(spmCheckResult);
        return spmRet;
    }
    int32_t tokenRet = ERR_OK;
    if (!tokenRecovered
        && (tokenRet = spmSession_.InitToken(info, userId_, 0, accessTokenIdEx, checkResult,
            verifyRes_.GetProvisionInfo().appServiceCapabilities, dataMgr_.get(), isDebugGrant)) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "bundleName:%{public}s InitHapToken failed", bundleName_.c_str());
        SetVerifyPermissionResult(checkResult);
        if (BundleSpmManager::IsRecoverableSpmError(tokenRet)) {
            // Bubble the raw AT code up so InstallBundle can run the
            // on-demand recovery (uid migration gap) and retry.
            return tokenRet;
        }
        return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
    }
    accessTokenId_ = accessTokenIdEx.tokenIdExStruct.tokenID;
    info.SetAccessTokenIdEx(accessTokenIdEx, userId_);

    info.SetInstallMark(GetEffectiveBundleName(), modulePackage_, InstallExceptionStatus::INSTALL_START);
    ErrCode result = CreateBundleAndDataDir(info);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "create bundle and data dir failed");
        return result;
    }

    ScopeGuard bundleGuard([&] {
        RemoveBundleAndDataDir(info, dataMgr_->GetUninstallBundleInfoWithUserAndAppIndex(
            GetEffectiveBundleName(), userId_, Constants::INITIAL_APP_INDEX));
        // dual-mode: skills dir uses the effective (prefixed) name for secondary-mode clone apps.
        RemoveAppSkillsDir(GetEffectiveBundleName(info));
    });
    std::string modulePath = info.GetAppCodePath() + ServiceConstants::PATH_SEPARATOR + modulePackage_;
    result = ExtractModule(info, modulePath);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "extract module failed");
        return result;
    }

    result = ProcessBundleInstallNative(info, userId_);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "Install Native failed");
        return result;
    }

    uid = info.GetUid(userId_);
    int64_t currentTime = BundleUtil::GetCurrentTimeMs();
    info.SetBundleInstallTime(currentTime, userId_);
    SetFirstInstallTime(bundleName_, currentTime, info);
    tempInfo_.SetTempBundleInfo(info);
    stateGuard.Dismiss();
    bundleGuard.Dismiss();

    LOG_D(BMS_TAG_INSTALLER, "finish to call processBundleInstallStatus");
    return ERR_OK;
}

bool BaseBundleInstaller::AllowSingletonChange(const std::string &bundleName)
{
    return ServiceConstants::SINGLETON_WHITE_LIST.find(bundleName) != ServiceConstants::SINGLETON_WHITE_LIST.end();
}

ErrCode BaseBundleInstaller::ProcessBundleUpdateStatus(
    InnerBundleInfo &oldInfo, InnerBundleInfo &newInfo, bool isReplace, bool killProcess)
{
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_INSTALL_STATE_ERROR;
    }
    sysEventInfo_.newAppProvisionType = newInfo.GetAppProvisionType();
    modulePackage_ = newInfo.GetCurrentModulePackage();
    if (modulePackage_.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "get current package failed");
        return ERR_APPEXECFWK_INSTALL_PARAM_ERROR;
    }

    if (isFeatureNeedUninstall_) {
        uninstallModuleVec_.emplace_back(modulePackage_);
    }

    if (oldInfo.IsSingleton() != newInfo.IsSingleton()) {
        if (!newInfo.IsSingleton() && newInfo.IsPreInstallApp() &&
            AllowSingletonChange(newInfo.GetBundleName())) {
            singletonState_ = SingletonState::SINGLETON_TO_NON;
        } else if (newInfo.IsSingleton() && newInfo.IsPreInstallApp() &&
            AllowSingletonChange(newInfo.GetBundleName())) {
            singletonState_ = SingletonState::NON_TO_SINGLETON;
        } else {
            LOG_E(BMS_TAG_INSTALLER, "Singleton not allow changed");
            return ERR_APPEXECFWK_INSTALL_SINGLETON_INCOMPATIBLE;
        }
        LOG_I(BMS_TAG_INSTALLER, "Singleton %{public}s changed", newInfo.GetBundleName().c_str());
    }

    auto result = CheckOverlayUpdate(oldInfo, newInfo, userId_);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "CheckOverlayUpdate failed due to %{public}d", result);
        return result;
    }

    LOG_D(BMS_TAG_INSTALLER, "%{public}s, %{public}s", newInfo.GetBundleName().c_str(), modulePackage_.c_str());
    if (!dataMgr_->UpdateBundleInstallState(GetEffectiveBundleName(), InstallState::UPDATING_START)) {
        LOG_E(BMS_TAG_INSTALLER, "update already start");
        return ERR_APPEXECFWK_INSTALL_STATE_ERROR;
    }

    if (!CheckAppIdentifier(oldInfo.GetAppIdentifier(), newInfo.GetAppIdentifier(),
        oldInfo.GetProvisionId(), newInfo.GetProvisionId())) {
        return ERR_APPEXECFWK_INSTALL_FAILED_INCONSISTENT_SIGNATURE;
    }
    LOG_D(BMS_TAG_INSTALLER, "ProcessBundleUpdateStatus killProcess = %{public}d", killProcess);
    // now there are two cases for updating:
    // 1. bundle exist, hap exist, update hap
    // 2. bundle exist, install new hap
    bool isModuleExist = oldInfo.FindModule(modulePackage_);
    if (isModuleExist) {
        isModuleUpdate_ = true;
    }
    newInfo.RestoreFromOldInfo(oldInfo);
    result = isModuleExist ? ProcessModuleUpdate(newInfo, oldInfo,
        isReplace, killProcess) : ProcessNewModuleInstall(newInfo, oldInfo);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "install module failed %{public}d", result);
        return result;
    }
    CreatePrintServiceDirForUpdate(newInfo);
    LOG_D(BMS_TAG_INSTALLER, "finish to call ProcessBundleUpdateStatus");
    return ERR_OK;
}

void BaseBundleInstaller::CreatePrintServiceDirForUpdate(const InnerBundleInfo &info) const
{
    if (!info.HasDriverExtension()) {
        return;
    }
    for (const auto &userItem : info.GetInnerBundleUserInfos()) {
        int32_t userId = userItem.second.bundleUserInfo.userId;
        int32_t uid = userItem.second.uid;
        ErrCode result = InstalldClient::GetInstance()->CreatePrintServiceDir(
            info.GetBundleName(), userId, Constants::MAIN_APP_INDEX, uid);
        if (result != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER, "CreatePrintServiceDir for update failed, bundle: %{public}s, "
                "userId: %{public}d, error is %{public}d", info.GetBundleName().c_str(), userId, result);
        }
        for (const auto &cloneItem : userItem.second.cloneInfos) {
            int32_t cloneAppIndex = cloneItem.second.appIndex;
            int32_t cloneUid = cloneItem.second.uid;
            ErrCode cloneResult = InstalldClient::GetInstance()->CreatePrintServiceDir(
                info.GetBundleName(), userId, cloneAppIndex, cloneUid);
            if (cloneResult != ERR_OK) {
                LOG_W(BMS_TAG_INSTALLER, "CreatePrintServiceDir for clone update failed, bundle: %{public}s, "
                    "userId: %{public}d, appIndex: %{public}d, error is %{public}d",
                    info.GetBundleName().c_str(), userId, cloneAppIndex, cloneResult);
            }
        }
    }
}

bool BaseBundleInstaller::CheckAppIdentifier(const std::string &oldAppIdentifier, const std::string &newAppIdentifier,
    const std::string &oldAppId, const std::string &newAppId)
{
    // for versionCode update
    if (!oldAppIdentifier.empty() &&
        !newAppIdentifier.empty() &&
        oldAppIdentifier == newAppIdentifier) {
        return true;
    }
    if (oldAppId == newAppId) {
        return true;
    }
    LOG_E(BMS_TAG_INSTALLER, "the appIdentifier or appId of the new bundle is not the same as old one");
    return false;
}

ErrCode BaseBundleInstaller::ProcessNewModuleInstall(InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo)
{
    LOG_D(BMS_TAG_INSTALLER, "ProcessNewModuleInstall %{public}s, userId: %{public}d",
        newInfo.GetBundleName().c_str(), userId_);
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    if ((!isFeatureNeedUninstall_ && !otaInstall_) && (newInfo.HasEntry() && oldInfo.HasEntry())) {
        LOG_E(BMS_TAG_INSTALLER, "install more than one entry module");
        return ERR_APPEXECFWK_INSTALL_ENTRY_ALREADY_EXIST;
    }

    if ((!isFeatureNeedUninstall_ && !otaInstall_) &&
        bundleInstallChecker_->IsContainModuleName(newInfo, oldInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "moduleName is already existed");
        return ERR_APPEXECFWK_INSTALL_NOT_UNIQUE_DISTRO_MODULE_NAME;
    }

    // need to check when adding new module in same version update
    ErrCode result = ERR_OK;
    if (!otaInstall_ && isAppExist_ && !isFeatureNeedUninstall_) {
        result = CheckAppLabel(oldInfo, newInfo);
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "CheckAppLabel failed %{public}d", result);
            return result;
        }
        if (!CheckDuplicateProxyData(newInfo, oldInfo)) {
            LOG_E(BMS_TAG_INSTALLER, "CheckDuplicateProxyData with old info failed");
            return ERR_APPEXECFWK_INSTALL_CHECK_PROXY_DATA_URI_FAILED;
        }
    }
    if (isAppExist_) {
        oldInfo.SetInstallMark(GetEffectiveBundleName(), modulePackage_, InstallExceptionStatus::UPDATING_NEW_START);
    }
    std::string modulePath = GetModulePath(newInfo, isFeatureNeedUninstall_, false);
    result = ExtractModule(newInfo, modulePath, isFeatureNeedUninstall_, false);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "extract module and rename failed");
        return result;
    }

    // HNP is entry-only: the bitmap carries the installing entry module's own
    // requested permissions, so no old-module state is merged in here.
    result = ProcessBundleInstallNative(newInfo, userId_);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "Install Native failed");
        return result;
    }

    ScopeGuard moduleGuard([&] { RemoveModuleDir(modulePath, newInfo.GetBundleName()); });
    // dual-mode: skills dir uses the effective (prefixed) name for secondary-mode clone apps.
    ScopeGuard skillGuard([&] {
        RemoveAppSkillsDir(GetEffectiveBundleName(newInfo), newInfo.GetCurModuleName());
    });
    if (!dataMgr_->UpdateBundleInstallState(GetEffectiveBundleName(), InstallState::UPDATING_SUCCESS)) {
        LOG_E(BMS_TAG_INSTALLER, "new moduleupdate state failed");
        return ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR;
    }

    oldInfo.SetBundleUpdateTimeForAllUser(BundleUtil::GetCurrentTimeMs());
    if ((result = ProcessAsanDirectory(newInfo)) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "process asan log directory failed");
        return result;
    }
    if (!dataMgr_->AddNewModuleInfo(newInfo, oldInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "add module %{public}s to innerBundleInfo %{public}s failed",
            modulePackage_.c_str(), bundleName_.c_str());
        return ERR_APPEXECFWK_ADD_MODULE_ERROR;
    }
    tempInfo_.SetTempBundleInfo(oldInfo);
    moduleGuard.Dismiss();
    skillGuard.Dismiss();
    return ERR_OK;
}

ErrCode BaseBundleInstaller::ProcessModuleUpdate(InnerBundleInfo &newInfo,
    InnerBundleInfo &oldInfo, bool isReplace, bool killProcess)
{
    LOG_D(BMS_TAG_INSTALLER, "bundleName :%{public}s, moduleName: %{public}s, userId: %{public}d",
        newInfo.GetBundleName().c_str(), newInfo.GetCurrentModulePackage().c_str(), userId_);
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    // update module type is forbidden
    if ((!isFeatureNeedUninstall_ && !otaInstall_) && (newInfo.HasEntry() && oldInfo.HasEntry())) {
        if (!oldInfo.IsEntryModule(modulePackage_)) {
            LOG_E(BMS_TAG_INSTALLER, "install more than one entry module");
            return ERR_APPEXECFWK_INSTALL_ENTRY_ALREADY_EXIST;
        }
    }

    if ((!isFeatureNeedUninstall_ && !otaInstall_) &&
        !bundleInstallChecker_->IsExistedDistroModule(newInfo, oldInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "moduleName is inconsistent in the updating hap");
        return ERR_APPEXECFWK_INSTALL_INCONSISTENT_MODULE_NAME;
    }

    ErrCode result = ERR_OK;
    if (!otaInstall_ && (versionCode_ == oldInfo.GetVersionCode())) {
        if (((result = CheckAppLabel(oldInfo, newInfo)) != ERR_OK)) {
            LOG_E(BMS_TAG_INSTALLER, "CheckAppLabel failed %{public}d", result);
            return result;
        }

        if (!isReplace) {
            if (hasInstalledInUser_) {
                LOG_E(BMS_TAG_INSTALLER, "fail to install already existing bundle using normal flag");
                return ERR_APPEXECFWK_INSTALL_ALREADY_EXIST;
            }

            // app versionCode equals to the old and do not need to update module
            // and only need to update userInfo
            newInfo.SetOnlyCreateBundleUser(true);
            if (!dataMgr_->UpdateBundleInstallState(GetEffectiveBundleName(), InstallState::UPDATING_SUCCESS)) {
                LOG_E(BMS_TAG_INSTALLER, "update state failed");
                return ERR_APPEXECFWK_INSTALL_STATE_ERROR;
            }
            return ERR_OK;
        }
    }
#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
    result = OverlayDataMgr::GetInstance()->UpdateOverlayModule(newInfo, oldInfo);
    CHECK_RESULT(result, "UpdateOverlayModule failed %{public}d");
#endif

    LOG_D(BMS_TAG_INSTALLER, "ProcessModuleUpdate killProcess = %{public}d", killProcess);
    // reboot scan case will not kill the bundle
    if (killProcess) {
        UpdateKillApplicationProcess(oldInfo);
    }

    oldInfo.SetInstallMark(GetEffectiveBundleName(), modulePackage_, InstallExceptionStatus::UPDATING_EXISTED_START);
    result = CheckArkProfileDir(newInfo, oldInfo);
    CHECK_RESULT(result, "CheckArkProfileDir failed %{public}d");
    auto hnpPackageOldInfos = oldInfo.GetInnerModuleInfoHnpInfo(newInfo.GetCurModuleName());
    if (hnpPackageOldInfos) {
        ErrCode ret = ProcessBundleUnInstallNative(oldInfo, oldInfo.GetUsers(), bundleName_,
            newInfo.GetCurModuleName());
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "remove nativeBundle failed");
            return ret;
        }
    }
    result = ProcessAsanDirectory(newInfo);
    CHECK_RESULT(result, "process asan log directory failed %{public}d");

    result = ExtractModule(newInfo, GetModulePath(newInfo, isFeatureNeedUninstall_, true),
        isFeatureNeedUninstall_, true);
    CHECK_RESULT(result, "extract module and rename failed %{public}d");

    // HNP is entry-only: the bitmap carries the installing entry module's own
    // requested permissions, so no old-module state is merged in here.
    result = ProcessBundleInstallNative(newInfo, oldInfo.GetUsers());
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "Install Native failed");
        return result;
    }
    // dual-mode: skills dir uses the effective (prefixed) name for secondary-mode clone apps.
    ScopeGuard skillGuard([&] {
        RemoveAppSkillsDir(GetEffectiveBundleName(newInfo), newInfo.GetCurModuleName(), true);
    });

    result = FinalizeAppSkills(newInfo);
    CHECK_RESULT(result, "finalize app skills failed %{public}d");

    if (!dataMgr_->UpdateBundleInstallState(GetEffectiveBundleName(), InstallState::UPDATING_SUCCESS)) {
        LOG_E(BMS_TAG_INSTALLER, "old module update state failed");
        return ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR;
    }

    newInfo.RestoreModuleInfo(oldInfo);
    oldInfo.SetInstallMark(GetEffectiveBundleName(), modulePackage_, InstallExceptionStatus::UPDATING_FINISH);
    oldInfo.SetBundleUpdateTimeForAllUser(BundleUtil::GetCurrentTimeMs());
    if (!dataMgr_->UpdateInnerBundleInfo(newInfo, oldInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "update innerBundleInfo %{public}s failed", bundleName_.c_str());
        return ERR_APPEXECFWK_UPDATE_BUNDLE_ERROR;
    }
    tempInfo_.SetTempBundleInfo(oldInfo);
    needDeleteQuickFixInfo_ = true;
    skillGuard.Dismiss();
    return ERR_OK;
}

void BaseBundleInstaller::ProcessQuickFixWhenInstallNewModule(const InstallParam &installParam,
    const std::unordered_map<std::string, InnerBundleInfo> &newInfos)
{
#ifdef BUNDLE_FRAMEWORK_QUICK_FIX
    // hqf extract diff file or apply diff patch failed does not affect the hap installation
    InnerBundleInfo bundleInfo;
    if (!GetTempBundleInfo(bundleInfo)) {
        return;
    }
    for (auto &info : newInfos) {
        modulePackage_ = info.second.GetCurrentModulePackage();
        if (!installedModules_[modulePackage_]) {
            modulePath_ = info.first;
            if (bundleInfo.IsEncryptedMoudle(modulePackage_) && installParam.copyHapToInstallPath) {
                modulePath_ = GetHapPath(info.second);
            }
            ProcessHqfInfo(bundleInfo, info.second);
        }
    }
#endif
}

void BaseBundleInstaller::ProcessHqfInfo(
    const InnerBundleInfo &oldInfo, const InnerBundleInfo &newInfo)
{
#ifdef BUNDLE_FRAMEWORK_QUICK_FIX
    LOG_D(BMS_TAG_INSTALLER, "bundleName: %{public}s, moduleName: %{public}s", bundleName_.c_str(),
        modulePackage_.c_str());
    std::string cpuAbi;
    std::string nativeLibraryPath;
    if (!newInfo.FetchNativeSoAttrs(modulePackage_, cpuAbi, nativeLibraryPath)) {
        LOG_I(BMS_TAG_INSTALLER, "No native so, bundleName: %{public}s, moduleName: %{public}s", bundleName_.c_str(),
            modulePackage_.c_str());
        return;
    }
    auto pos = nativeLibraryPath.rfind(ServiceConstants::LIBS);
    if (pos != std::string::npos) {
        nativeLibraryPath = nativeLibraryPath.substr(pos, nativeLibraryPath.length() - pos);
    }

    ErrCode ret = ProcessDeployedHqfInfo(
        nativeLibraryPath, cpuAbi, newInfo, oldInfo.GetAppQuickFix());
    if (ret != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER, "ProcessDeployedHqfInfo failed, errcode: %{public}d", ret);
        return;
    }

    ret = ProcessDeployingHqfInfo(nativeLibraryPath, cpuAbi, newInfo);
    if (ret != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER, "ProcessDeployingHqfInfo failed, errcode: %{public}d", ret);
        return;
    }

    LOG_D(BMS_TAG_INSTALLER, "ProcessHqfInfo end");
#endif
}

ErrCode BaseBundleInstaller::ProcessDeployedHqfInfo(const std::string &nativeLibraryPath,
    const std::string &cpuAbi, const InnerBundleInfo &newInfo, const AppQuickFix &oldAppQuickFix)
{
#ifdef BUNDLE_FRAMEWORK_QUICK_FIX
    LOG_D(BMS_TAG_INSTALLER, "ProcessDeployedHqfInfo");
    if (dataMgr_ == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "dataMgr_ is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    auto appQuickFix = oldAppQuickFix;
    AppqfInfo &appQfInfo = appQuickFix.deployedAppqfInfo;
    if (isFeatureNeedUninstall_ || appQfInfo.hqfInfos.empty()) {
        LOG_D(BMS_TAG_INSTALLER, "No need ProcessDeployedHqfInfo");
        return ERR_OK;
    }

    ErrCode ret = ProcessDiffFiles(appQfInfo, nativeLibraryPath, cpuAbi);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "ProcessDeployedHqfInfo failed, errcode: %{public}d", ret);
        return ret;
    }

    std::string newSoPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName_ +
        ServiceConstants::PATH_SEPARATOR + ServiceConstants::PATCH_PATH +
        std::to_string(appQfInfo.versionCode) + ServiceConstants::PATH_SEPARATOR + nativeLibraryPath;
    if (!BundleUtil::IsExistDirNoLog(newSoPath)) {
        LOG_E(BMS_TAG_INSTALLER, "Patch no diff file");
        return ERR_OK;
    }

    ret = UpdateLibAttrs(newInfo, cpuAbi, nativeLibraryPath, appQfInfo);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "UpdateModuleLib failed, errcode: %{public}d", ret);
        return ret;
    }

    InnerBundleInfo innerBundleInfo;
    if (!GetTempBundleInfo(innerBundleInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "Fetch bundleInfo(%{public}s) failed", bundleName_.c_str());
        return ERR_APPEXECFWK_GET_INSTALL_TEMP_BUNDLE_ERROR;
    }

    innerBundleInfo.SetAppQuickFix(appQuickFix);
    if (!tempInfo_.SetTempBundleInfo(innerBundleInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "update quickfix innerbundleInfo failed");
        return ERR_BUNDLEMANAGER_QUICK_FIX_INTERNAL_ERROR;
    }
#endif
    return ERR_OK;
}

ErrCode BaseBundleInstaller::ProcessDeployingHqfInfo(
    const std::string &nativeLibraryPath, const std::string &cpuAbi, const InnerBundleInfo &newInfo) const
{
#ifdef BUNDLE_FRAMEWORK_QUICK_FIX
    LOG_D(BMS_TAG_INSTALLER, "ProcessDeployingHqfInfo");
    std::shared_ptr<QuickFixDataMgr> quickFixDataMgr = DelayedSingleton<QuickFixDataMgr>::GetInstance();
    if (quickFixDataMgr == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "quick fix data mgr is nullptr");
        return ERR_BUNDLEMANAGER_QUICK_FIX_INTERNAL_ERROR;
    }

    InnerAppQuickFix innerAppQuickFix;
    if (!quickFixDataMgr->QueryInnerAppQuickFix(bundleName_, innerAppQuickFix)) {
        return ERR_OK;
    }

    auto appQuickFix = innerAppQuickFix.GetAppQuickFix();
    AppqfInfo &appQfInfo = appQuickFix.deployingAppqfInfo;
    ErrCode ret = ProcessDiffFiles(appQfInfo, nativeLibraryPath, cpuAbi);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "failed errcode: %{public}d path: %{public}s", ret, nativeLibraryPath.c_str());
        return ret;
    }

    std::string newSoPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName_ +
        ServiceConstants::PATH_SEPARATOR + ServiceConstants::PATCH_PATH +
        std::to_string(appQfInfo.versionCode) + ServiceConstants::PATH_SEPARATOR + nativeLibraryPath;
    if (!BundleUtil::IsExistDirNoLog(newSoPath)) {
        LOG_E(BMS_TAG_INSTALLER, "Patch no diff file");
        return ERR_OK;
    }

    ret = UpdateLibAttrs(newInfo, cpuAbi, nativeLibraryPath, appQfInfo);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "UpdateModuleLib failed, errcode: %{public}d", ret);
        return ret;
    }

    innerAppQuickFix.SetAppQuickFix(appQuickFix);
    if (!quickFixDataMgr->SaveInnerAppQuickFix(innerAppQuickFix)) {
        LOG_E(BMS_TAG_INSTALLER, "bundleName: %{public}s, inner app quick fix save failed", bundleName_.c_str());
        return ERR_BUNDLEMANAGER_QUICK_FIX_SAVE_APP_QUICK_FIX_FAILED;
    }
#endif
    return ERR_OK;
}

ErrCode BaseBundleInstaller::UpdateLibAttrs(const InnerBundleInfo &newInfo,
    const std::string &cpuAbi, const std::string &nativeLibraryPath, AppqfInfo &appQfInfo) const
{
#ifdef BUNDLE_FRAMEWORK_QUICK_FIX
    auto newNativeLibraryPath = ServiceConstants::PATCH_PATH +
        std::to_string(appQfInfo.versionCode) + ServiceConstants::PATH_SEPARATOR + nativeLibraryPath;
    auto moduleName = newInfo.GetCurModuleName();
    bool isLibIsolated = newInfo.IsLibIsolated(moduleName);
    if (!isLibIsolated) {
        appQfInfo.nativeLibraryPath = newNativeLibraryPath;
        appQfInfo.cpuAbi = cpuAbi;
        return ERR_OK;
    }

    for (auto &hqfInfo : appQfInfo.hqfInfos) {
        if (hqfInfo.moduleName != moduleName) {
            continue;
        }

        hqfInfo.nativeLibraryPath = newNativeLibraryPath;
        hqfInfo.cpuAbi = cpuAbi;
        if (!BundleUtil::StartWith(appQfInfo.nativeLibraryPath, ServiceConstants::PATCH_PATH)) {
            appQfInfo.nativeLibraryPath.clear();
        }

        return ERR_OK;
    }

    return ERR_BUNDLEMANAGER_QUICK_FIX_MODULE_NAME_NOT_EXIST;
#else
    return ERR_OK;
#endif
}

bool BaseBundleInstaller::CheckHapLibsWithPatchLibs(
    const std::string &nativeLibraryPath, const std::string &hqfLibraryPath) const
{
#ifdef BUNDLE_FRAMEWORK_QUICK_FIX
    if (!hqfLibraryPath.empty()) {
        auto position = hqfLibraryPath.find(ServiceConstants::PATH_SEPARATOR);
        if (position == std::string::npos) {
            return false;
        }

        auto newHqfLibraryPath = hqfLibraryPath.substr(position);
        if (!BundleUtil::EndWith(nativeLibraryPath, newHqfLibraryPath)) {
            LOG_E(BMS_TAG_INSTALLER, "error: nativeLibraryPath not same, newInfo: %{public}s, hqf: %{public}s",
                nativeLibraryPath.c_str(), newHqfLibraryPath.c_str());
            return false;
        }
    }
#endif
    return true;
}

bool BaseBundleInstaller::ExtractSoFiles(const std::string &cpuAbi) const
{
    // targetPath sunk in installd: HAP_COPY_PATH/{bundleName}_tmp/libs (appendModuleName=false)
    if (InstalldClient::GetInstance()->ExtractSoFiles(bundleName_, modulePackage_, modulePath_, cpuAbi,
        false, false, false) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "bundleName: %{public}s moduleName: %{public}s extract so failed", bundleName_.c_str(),
            modulePackage_.c_str());
        return false;
    }
    return true;
}


bool BaseBundleInstaller::ExtractEncryptedSoFiles(const InnerBundleInfo &info,
    const std::string &tmpSoPath, int32_t uid) const
{
    LOG_D(BMS_TAG_INSTALLER, "start to extract decoded so files to tmp path");
    std::string cpuAbi = "";
    std::string nativeLibraryPath = "";
    bool isSoExisted = info.FetchNativeSoAttrs(info.GetCurrentModulePackage(), cpuAbi, nativeLibraryPath);
    if (!isSoExisted) {
        LOG_D(BMS_TAG_INSTALLER, "so is not existed");
        return true;
    }
    std::string realSoFilesPath;
    if (info.IsCompressNativeLibs(info.GetCurModuleName())) {
        realSoFilesPath.append(Constants::BUNDLE_CODE_DIR).append(ServiceConstants::PATH_SEPARATOR)
            .append(bundleName_).append(ServiceConstants::PATH_SEPARATOR).append(nativeLibraryPath);
        if (realSoFilesPath.back() != ServiceConstants::PATH_SEPARATOR[0]) {
            realSoFilesPath += ServiceConstants::PATH_SEPARATOR;
        }
    }
    LOG_D(BMS_TAG_INSTALLER, "real path %{public}s tmpPath %{public}s", realSoFilesPath.c_str(), tmpSoPath.c_str());
    return InstalldClient::GetInstance()->ExtractEncryptedSoFiles(modulePath_, realSoFilesPath, cpuAbi,
        tmpSoPath, uid) == ERR_OK;
}

ErrCode BaseBundleInstaller::ProcessDiffFiles(const AppqfInfo &appQfInfo, const std::string &nativeLibraryPath,
    const std::string &cpuAbi) const
{
#ifdef BUNDLE_FRAMEWORK_QUICK_FIX
    const std::string moduleName = modulePackage_;
    auto iter = find_if(appQfInfo.hqfInfos.begin(), appQfInfo.hqfInfos.end(),
        [&moduleName](const auto &hqfInfo) {
        return hqfInfo.moduleName == moduleName;
    });
    if (iter != appQfInfo.hqfInfos.end()) {
        std::string oldSoPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
            bundleName_ + ServiceConstants::TMP_SUFFIX + ServiceConstants::LIBS;
        ScopeGuard guardRemoveOldSoPath([oldSoPath, this] {
            InstalldClient::GetInstance()->RemoveDir(oldSoPath, BundleDirScene::REMOVE_BMS_BUNDLE_LIB_DIR, bundleName_);
        });

        InnerBundleInfo innerBundleInfo;
        if (!GetTempBundleInfo(innerBundleInfo)) {
            LOG_E(BMS_TAG_INSTALLER, "Fetch bundleInfo(%{public}s) failed", bundleName_.c_str());
            return ERR_BUNDLEMANAGER_QUICK_FIX_BUNDLE_NAME_NOT_EXIST;
        }

        int32_t bundleUid = Constants::INVALID_UID;
        if (innerBundleInfo.IsEncryptedMoudle(modulePackage_)) {
            InnerBundleUserInfo innerBundleUserInfo;
            if (!innerBundleInfo.GetInnerBundleUserInfo(Constants::ALL_USERID, innerBundleUserInfo)) {
                LOG_E(BMS_TAG_INSTALLER, "no user info of bundle %{public}s", bundleName_.c_str());
                return ERR_BUNDLEMANAGER_QUICK_FIX_BUNDLE_NAME_NOT_EXIST;
            }
            bundleUid = innerBundleUserInfo.uid;
            if (!ExtractEncryptedSoFiles(innerBundleInfo, oldSoPath, bundleUid)) {
                LOG_W(BMS_TAG_INSTALLER, "module:%{public}s has no so file", moduleName.c_str());
                return ERR_BUNDLEMANAGER_QUICK_FIX_EXTRACT_DIFF_FILES_FAILED;
            }
        } else {
            if (!ExtractSoFiles(cpuAbi)) {
                return ERR_BUNDLEMANAGER_QUICK_FIX_EXTRACT_DIFF_FILES_FAILED;
            }
        }

        const std::string tempDiffPath = std::string(ServiceConstants::HAP_COPY_PATH) +
            ServiceConstants::PATH_SEPARATOR +
            bundleName_ + ServiceConstants::TMP_SUFFIX;
        ScopeGuard removeDiffPath([tempDiffPath, this] {
            InstalldClient::GetInstance()->RemoveDir(
                tempDiffPath, BundleDirScene::REMOVE_BMS_BUNDLE_TEMP_DIR, bundleName_);
        });
        ErrCode ret = InstalldClient::GetInstance()->ExtractDiffFiles(iter->hqfFilePath, tempDiffPath, cpuAbi);
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "error: ExtractDiffFiles failed errcode :%{public}d", ret);
            return ERR_BUNDLEMANAGER_QUICK_FIX_EXTRACT_DIFF_FILES_FAILED;
        }

        std::string newSoPath = std::string(Constants::BUNDLE_CODE_DIR) +
            ServiceConstants::PATH_SEPARATOR + bundleName_ +
            ServiceConstants::PATH_SEPARATOR + ServiceConstants::PATCH_PATH +
            std::to_string(appQfInfo.versionCode) + ServiceConstants::PATH_SEPARATOR + nativeLibraryPath;
        ret = InstalldClient::GetInstance()->ApplyDiffPatch(oldSoPath, tempDiffPath, newSoPath, bundleUid);
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "error: ApplyDiffPatch failed errcode :%{public}d", ret);
            return ERR_BUNDLEMANAGER_QUICK_FIX_APPLY_DIFF_PATCH_FAILED;
        }
    }
#endif
    return ERR_OK;
}

ErrCode BaseBundleInstaller::SetDirApl(const InnerBundleInfo &info)
{
    auto& bundleUserInfos = info.GetInnerBundleUserInfos();
    CreateDirParam createDirParam;
    createDirParam.bundleName = info.GetBundleName();
    createDirParam.apl = info.GetAppPrivilegeLevel();
    createDirParam.isPreInstallApp = info.IsPreInstallApp();
    createDirParam.debug = info.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
    for (const auto &userInfoPair : bundleUserInfos) {
        auto &userInfo = userInfoPair.second;
        const std::map<std::string, InnerBundleCloneInfo> &cloneInfos = userInfo.cloneInfos;
        auto userId = userInfo.bundleUserInfo.userId;
        createDirParam.userId = userId;
        createDirParam.uid = userInfo.uid;
        std::string effectiveBundleName = GetEffectiveBundleName(info);
        ErrCode userRet = SetDirApl(createDirParam, effectiveBundleName);
        if (userRet != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER,
                "fail to SetDirApl bundle dir, userId %{public}d, error is %{public}d", userId, userRet);
            return userRet;
        }
        for (const auto &cloneInfoPair : cloneInfos) {
            std::string cloneBundleName = BundleCloneCommonHelper::GetCloneDataDir(
                info.GetBundleName(), cloneInfoPair.second.appIndex);
            createDirParam.uid = cloneInfoPair.second.uid;
            ErrCode cloneRet = this->SetDirApl(createDirParam, cloneBundleName);
            if (cloneRet != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "fail to SetDirApl clone bundle dir, error is %{public}d", cloneRet);
                return cloneRet;
            }
        }
        const auto &cliSandboxInfos = userInfo.sandboxInfos;
        for (const auto &cliInfoPair : cliSandboxInfos) {
            std::string cliBundleName = BundleCloneCommonHelper::GetCloneDataDir(
                info.GetBundleName(), cliInfoPair.second.appIndex);
            createDirParam.uid = cliInfoPair.second.uid;
            ErrCode ret = this->SetDirApl(createDirParam, cliBundleName);
            if (ret != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "fail to SetDirApl cli sandbox dir, error is %{public}d", ret);
                return ret;
            }
        }
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::SetDirApl(const CreateDirParam &createDirParam, const std::string &CloneBundleName)
{
    for (const auto &el : ServiceConstants::BUNDLE_EL) {
        std::string baseBundleDataDir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR +
                                        el +
                                        ServiceConstants::PATH_SEPARATOR +
                                        std::to_string(createDirParam.userId);
        std::string baseDataDir = baseBundleDataDir + ServiceConstants::BASE + CloneBundleName;
        std::string databaseDataDir = baseBundleDataDir + ServiceConstants::DATABASE + CloneBundleName;
        bool isBaseExist = true;
        bool isDatabaseExist = true;
        ErrCode result = InstalldClient::GetInstance()->IsExistDir(baseDataDir, isBaseExist);
        ErrCode dataResult = InstalldClient::GetInstance()->IsExistDir(databaseDataDir, isDatabaseExist);
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "IsExistDir error is %{public}d", result);
            return result;
        }
        if (dataResult != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "IsExistDataDir error is %{public}d", dataResult);
            return dataResult;
        }
        if (!isBaseExist || !isDatabaseExist) {
            LOG_D(BMS_TAG_INSTALLER, "base %{public}s or data %{public}s is not exist", baseDataDir.c_str(),
                databaseDataDir.c_str());
            continue;
        }
        result = InstalldClient::GetInstance()->SetDirApl(
            baseDataDir, createDirParam.bundleName, createDirParam.apl, createDirParam.isPreInstallApp,
            createDirParam.debug, createDirParam.uid);
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "fail to SetDirApl baseDir dir, error is %{public}d", result);
            return result;
        }
        result = InstalldClient::GetInstance()->SetDirApl(
            databaseDataDir, createDirParam.bundleName, createDirParam.apl, createDirParam.isPreInstallApp,
            createDirParam.debug, createDirParam.uid);
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "fail to SetDirApl databaseDir dir, error is %{public}d", result);
            return result;
        }
        if (el == ServiceConstants::DIR_EL1 || el == ServiceConstants::DIR_EL2) {
            std::string backupDir = std::string(BMS_SERVICE_PATH) + ServiceConstants::PATH_SEPARATOR + el +
                ServiceConstants::PATH_SEPARATOR + std::to_string(createDirParam.userId) + BACKUP_BUNDLES +
                CloneBundleName;
            (void)InstalldClient::GetInstance()->SetDirApl(backupDir, createDirParam.bundleName, createDirParam.apl,
                createDirParam.isPreInstallApp, createDirParam.debug, createDirParam.uid);
        }
    }
    std::string sharefilesDir = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) +
        ServiceConstants::PATH_SEPARATOR + ServiceConstants::DIR_EL2 + ServiceConstants::PATH_SEPARATOR +
        std::to_string(createDirParam.userId) + ServiceConstants::SHAREFILES + CloneBundleName;
    (void)InstalldClient::GetInstance()->SetDirApl(sharefilesDir, createDirParam.bundleName, createDirParam.apl,
        createDirParam.isPreInstallApp, createDirParam.debug, createDirParam.uid);
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CreateBundleAndDataDir(InnerBundleInfo &info) const
{
    ErrCode result = CreateBundleCodeDir(info);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "fail to create bundle code dir, error is %{public}d", result);
        return result;
    }
    ScopeGuard codePathGuard([&] {
        InstalldClient::GetInstance()->RemoveDir(
            info.GetAppCodePath(), BundleDirScene::REMOVE_BUNDLE_CODE_DIR, info.GetBundleName());
    });
    result = CreateBundleDataDir(info);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "fail to create bundle data dir, error is %{public}d", result);
        return result;
    }
    codePathGuard.Dismiss();
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CreateBundleCodeDir(InnerBundleInfo &info) const
{
    std::string effectiveBundleName = GetEffectiveBundleName(info);
    auto appCodePath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + effectiveBundleName;
    LOG_D(BMS_TAG_INSTALLER, "create bundle dir %{public}s", appCodePath.c_str());
    ErrCode result =
        InstalldClient::GetInstance()->CreateBundleDir(effectiveBundleName, BundleDirScene::BUNDLE_CODE_DIR,
            appCodePath);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "fail to create bundle dir, error is %{public}d", result);
        return result;
    }

    info.SetAppCodePath(appCodePath);
    return ERR_OK;
}

static void SendToStorageQuota(const std::string &bundleName, const int uid,
    const std::string &bundleDataDirPath, const int limitSizeMb)
{
#ifdef STORAGE_SERVICE_ENABLE
    auto systemAbilityManager = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (!systemAbilityManager) {
        LOG_W(BMS_TAG_INSTALLER, "SendToStorageQuota, systemAbilityManager error");
        return;
    }

    auto remote = systemAbilityManager->CheckSystemAbility(STORAGE_MANAGER_MANAGER_ID);
    if (!remote) {
        LOG_W(BMS_TAG_INSTALLER, "SendToStorageQuota, CheckSystemAbility error");
        return;
    }

    auto proxy = iface_cast<StorageManager::IStorageManager>(remote);
    if (!proxy) {
        LOG_W(BMS_TAG_INSTALLER, "SendToStorageQuotactl, proxy get error");
        return;
    }

    int err = proxy->SetBundleQuota(bundleName, uid, bundleDataDirPath, limitSizeMb);
    if (err != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER, "SendToStorageQuota, SetBundleQuota error, err=%{public}d, uid=%{public}d", err, uid);
    }
#endif // STORAGE_SERVICE_ENABLE
}

void BaseBundleInstaller::PrepareBundleDirQuota(const std::string &bundleName, const int32_t uid,
    const std::string &bundleDataDirPath, const int32_t limitSize) const
{
    if (limitSize == 0) {
        SendToStorageQuota(bundleName, uid, bundleDataDirPath, 0);
        return;
    }
    int32_t atomicserviceDatasizeThreshold = limitSize;
#ifdef STORAGE_SERVICE_ENABLE
#ifdef QUOTA_PARAM_SET_ENABLE
    char szAtomicDatasizeThresholdMb[THRESHOLD_VAL_LEN] = {0};
    int32_t ret = GetParameter(SYSTEM_PARAM_ATOMICSERVICE_DATASIZE_THRESHOLD, "",
        szAtomicDatasizeThresholdMb, THRESHOLD_VAL_LEN);
    if (ret <= 0) {
        LOG_I(BMS_TAG_INSTALLER, "GetParameter failed");
    } else if (strcmp(szAtomicDatasizeThresholdMb, "") != 0) {
        atomicserviceDatasizeThreshold = atoi(szAtomicDatasizeThresholdMb);
        LOG_I(BMS_TAG_INSTALLER, "InstalldQuotaUtils init atomicserviceDataThreshold mb success");
    }
    if (atomicserviceDatasizeThreshold <= 0) {
        LOG_W(BMS_TAG_INSTALLER, "no need to prepare quota");
        return;
    }
#endif // QUOTA_PARAM_SET_ENABLE
#endif // STORAGE_SERVICE_ENABLE
    ParseSizeFromProvision(bundleName, uid, atomicserviceDatasizeThreshold);
    SendToStorageQuota(bundleName, uid, bundleDataDirPath, atomicserviceDatasizeThreshold);
}

void BaseBundleInstaller::ParseSizeFromProvision(
    const std::string &bundleName, const int32_t uid, int32_t &sizeMb) const
{
    std::string appServiceCapabilities = verifyRes_.GetProvisionInfo().appServiceCapabilities;
    if (appServiceCapabilities.empty()) {
        return;
    }
    auto appServiceCapabilityMap = BundleUtil::ParseMapFromJson(appServiceCapabilities);
    for (auto &item : appServiceCapabilityMap) {
        if (item.first != ServiceConstants::PERMISSION_MANAGE_STORAGE) {
            continue;
        }
        // SPM ON: verify against the session's cached policy — same mid-install
        // reasoning as VerifyDelayedAging above.
        if (spmSession_.VerifyPermission(bundleName, ServiceConstants::PERMISSION_MANAGE_STORAGE,
            uid / Constants::BASE_USER_RANGE) != Security::AccessToken::PermissionState::PERMISSION_GRANTED) {
            APP_LOGW("no manage storage permission for %{public}s", bundleName.c_str());
            return;
        }
        std::unordered_map<std::string, std::string> storageMap = BundleUtil::ParseMapFromJson(item.second);
        auto it = storageMap.find(KEY_STORAGE_SIZE);
        if (it == storageMap.end()) {
            LOG_W(BMS_TAG_INSTALLER, "storageSize not found");
            return;
        }
        int32_t tempSize = atoi(it->second.c_str());
        if (tempSize >= sizeMb) {
            sizeMb = tempSize;
            LOG_I(BMS_TAG_INSTALLER, "set %{public}s quota to %{public}d", bundleName_.c_str(), sizeMb);
        } else {
            LOG_W(BMS_TAG_INSTALLER, "%{public}s storageSize %{public}d is not valid", bundleName_.c_str(), tempSize);
        }
        return;
    }
}

ErrCode BaseBundleInstaller::CreateBundleDataDir(InnerBundleInfo &info) const
{
    if (dataMgr_ == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "dataMgr_ is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    InnerBundleUserInfo newInnerBundleUserInfo;
    if (!info.GetInnerBundleUserInfo(userId_, newInnerBundleUserInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "bundle(%{public}s) get user(%{public}d) failed",
            info.GetBundleName().c_str(), userId_);
        return ERR_APPEXECFWK_USER_NOT_EXIST;
    }
    // dual-mode: compute the effective (prefixed) bundle name once and reuse it below for uid
    // generation, fs config, directory creation, quota, ark profile and database dir.
    std::string effectiveBundleName = GetEffectiveBundleName(info);
    // === DUAL_MODE: secondary-mode apps derive an independent uid from the prefixed name
    // (a distinct bundleId in bundleIdMap_). Restore the original bundleName afterwards so the
    // prefixed name is NOT persisted into userInfo (only the uid is). effectiveBundleName equals
    // the original name in primary mode, so the assignment is a no-op there.
    std::string originalBundleName = newInnerBundleUserInfo.bundleName;
    newInnerBundleUserInfo.bundleName = effectiveBundleName;
    ErrCode ret = dataMgr_->GenerateUidAndGid(newInnerBundleUserInfo);
    newInnerBundleUserInfo.bundleName = originalBundleName;
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "fail to generate uid and gid");
        return ret;
    }
    BundleUtil::MakeFsConfig(effectiveBundleName, ServiceConstants::HMDFS_CONFIG_PATH,
        info.GetAppProvisionType(), Constants::APP_PROVISION_TYPE_FILE_NAME);
    CreateDirParam createDirParam;
    createDirParam.bundleName = effectiveBundleName;  // dual-mode: use prefixed name for directories
    createDirParam.userId = userId_;
    createDirParam.uid = newInnerBundleUserInfo.uid;
    createDirParam.gid = newInnerBundleUserInfo.uid;
    createDirParam.apl = info.GetAppPrivilegeLevel();
    createDirParam.isPreInstallApp = info.IsPreInstallApp();
    createDirParam.debug = info.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
    createDirParam.hasDriverExtension = info.HasDriverExtension();
    spmSession_.FillCreateDirParam(createDirParam);

    auto result = InstalldClient::GetInstance()->CreateBundleDataDir(createDirParam);
    if (result != ERR_OK) {
        // if user is not activated, access el2-el4 may return ok but dir cannot be created
        if (AccountHelper::IsOsAccountVerified(userId_)) {
            LOG_E(BMS_TAG_INSTALLER, "fail to create bundle data dir, error is %{public}d", result);
            return result;
        } else {
            LOG_W(BMS_TAG_INSTALLER, "user %{public}d is not activated", userId_);
        }
    }
    std::string bundleDataDir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[1] +
        ServiceConstants::PATH_SEPARATOR + std::to_string(userId_) + ServiceConstants::BASE + effectiveBundleName;
    if (info.GetApplicationBundleType() == BundleType::ATOMIC_SERVICE) {
        PrepareBundleDirQuota(effectiveBundleName, newInnerBundleUserInfo.uid, bundleDataDir,
            ATOMIC_SERVICE_DATASIZE_THRESHOLD_MB_PRESET);
    } else {
        PrepareBundleDirQuota(effectiveBundleName, newInnerBundleUserInfo.uid, bundleDataDir, 0);
    }
    if (info.GetIsNewVersion()) {
        int32_t gid = (info.GetAppProvisionType() == Constants::APP_PROVISION_TYPE_DEBUG) ?
            GetIntParameter(BMS_KEY_SHELL_UID, ServiceConstants::SHELL_UID) :
            newInnerBundleUserInfo.uid;
        result = CreateArkProfile(
            effectiveBundleName, userId_, newInnerBundleUserInfo.uid, gid);
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "fail to create ark profile, error is %{public}d", result);
            return result;
        }
    }

    // create asan log directory when asanEnabled is true
    // In update condition, delete asan log directory when asanEnabled is false if directory is exist
    if ((result = ProcessAsanDirectory(info)) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "process asan log directory failed");
        return result;
    }

    std::string dataBaseDir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[1] +
        ServiceConstants::DATABASE + effectiveBundleName;
    info.SetAppDataBaseDir(dataBaseDir);
    info.AddInnerBundleUserInfo(newInnerBundleUserInfo);
    return ERR_OK;
}

void BaseBundleInstaller::RefreshBundleDirsAfterUidChange(const InnerBundleInfo &info,
    int32_t userId, int32_t appIndex, int32_t newUid) const
{
    if (newUid <= 0) {
        LOG_E(BMS_TAG_INSTALLER, "invalid newUid %{public}d, bundleName:%{public}s",
            newUid, info.GetBundleName().c_str());
        return;
    }
    // SPM uid refresh: ONE installd call replays the bundle data dirs with the
    // new uid through CreateBundleDataDir and refreshes the el5 screen-lock
    // trees (isContainsEl5Dir, same permission gate as the unlock refresh) —
    // the same dir set as UpdateAppDataMgr::UpdateAppDataDirSelinuxLabel.
    CreateDirParam createDirParam;
    // The installd side derives the clone (decorated) dir names from appIndex
    // itself, so the ORIGINAL bundle name is passed here.
    createDirParam.bundleName = info.GetBundleName();
    createDirParam.userId = userId;
    createDirParam.uid = newUid;
    createDirParam.gid = newUid;
    createDirParam.appIndex = appIndex;
    createDirParam.apl = info.GetAppPrivilegeLevel();
    createDirParam.isPreInstallApp = info.IsPreInstallApp();
    createDirParam.debug = info.GetBaseApplicationInfo().appProvisionType ==
        Constants::APP_PROVISION_TYPE_DEBUG;
    createDirParam.hasDriverExtension = info.HasDriverExtension();
    // Regular clones never carry extension sandbox dirs (CreateCloneDataDir
    // passes none); only the main identity and dual-mode clones do, aligned
    // with the unlock refresh.
    if (appIndex <= 0 || appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) {
        createDirParam.extensionDirs = info.GetAllExtensionDirs();
    }
    createDirParam.isContainsEl5Dir = info.NeedCreateEl5Dir();
    spmSession_.FillCreateDirParam(createDirParam);
    ErrCode ret = InstalldClient::GetInstance()->MigrateBundleDirsOwner(createDirParam);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "refresh bundle dirs with new uid failed, bundleName:%{public}s "
            "userId:%{public}d appIndex:%{public}d newUid:%{public}d ret:%{public}d",
            info.GetBundleName().c_str(), userId, appIndex, newUid, ret);
    }
}

ErrCode BaseBundleInstaller::CreateDataGroupDirs(
    const std::vector<Security::Verify::HapVerifyResult> &hapVerifyResults, const InnerBundleInfo &oldInfo)
{
    if (dataMgr_ == nullptr) {
        LOG_W(BMS_TAG_INSTALLER, "dataMgr_ null");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    if (hapVerifyResults.empty()) {
        LOG_W(BMS_TAG_INSTALLER, "hapVerifyResults empty");
        return ERR_APPEXECFWK_HAP_VERIFY_RES_EMPTY;
    }
    std::unordered_set<std::string> groupIds;
    GetDataGroupIds(hapVerifyResults, groupIds);
    // Dual-mode: crossModeFetchTruth_ is captured at fetch and shared with MarkInstallFinish, so
    // the data group infos are generated on the variant just installed (hidden cross-mode
    // variants live in tempBundleInfos_), never diverging from the bundle-info commit.
    dataMgr_->GenerateDataGroupInfos(bundleName_, groupIds, userId_, true, crossModeFetchTruth_);
    return ERR_OK;
}

void BaseBundleInstaller::GetIpcGroupIds(const std::vector<Security::Verify::HapVerifyResult> &hapVerifyRes,
    std::unordered_set<std::string> &ipcGroupIds)
{
    for (uint32_t i = 0; i < hapVerifyRes.size(); ++i) {
        Security::Verify::ProvisionInfo provisionInfo = hapVerifyRes[i].GetProvisionInfo();
        std::vector<std::string> parsedIds = BundleParser::ParseIpcGroupIds(provisionInfo.appServiceCapabilities);
        for (const std::string &id : parsedIds) {
            ipcGroupIds.insert(id);
        }
    }
}

ErrCode BaseBundleInstaller::PrepareIpcGroupInfos(
    const std::vector<Security::Verify::HapVerifyResult> &hapVerifyResults)
{
    if (dataMgr_ == nullptr) {
        LOG_W(BMS_TAG_INSTALLER, "dataMgr_ null");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    const bool ipcGroupEnabled = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_ACROSS_APP_IPC, false);
    LOG_I(BMS_TAG_INSTALLER, "PrepareIpcGroupInfos bundleName:%{public}s userId:%{public}d "
        "enable_across_app_ipc:%{public}d", bundleName_.c_str(), userId_, ipcGroupEnabled);
    std::unordered_set<std::string> validIds;
    if (ipcGroupEnabled) {
        std::unordered_set<std::string> declaredIds;
        GetIpcGroupIds(hapVerifyResults, declaredIds);
        for (const std::string &groupId : declaredIds) {
            BundleUtil::TryAddIpcGroupId(validIds, groupId);
        }
    } else {
        LOG_W(BMS_TAG_INSTALLER, "PrepareIpcGroupInfos bundleName:%{public}s userId:%{public}d "
            "cross app ipc disabled by system parameter, ipcGroupIds not parsed",
            bundleName_.c_str(), userId_);
    }
    InnerBundleInfo tempInfo;
    if (!GetTempBundleInfo(tempInfo)) {
        LOG_W(BMS_TAG_INSTALLER, "get temp bundle info failed");
        return ERR_APPEXECFWK_GET_INSTALL_TEMP_BUNDLE_ERROR;
    }
    // The declaration is app level: every installed user gets exactly the declared ids with uid 0.
    // BundleDataMgr assigns the uids at commit, reusing the index already allocated to each id.
    std::unordered_map<std::string, IpcGroupInfo> userInfos;
    for (const std::string &groupId : validIds) {
        IpcGroupInfo ipcGroupInfo;
        ipcGroupInfo.ipcGroupId = groupId;
        userInfos[groupId] = ipcGroupInfo;
    }
    for (int32_t userId : tempInfo.GetUsers()) {
        tempInfo.SetIpcGroupInfos(userId, userInfos);
    }
    tempInfo.SetIpcGroupsPrepared(true);
    if (!tempInfo_.SetTempBundleInfo(tempInfo)) {
        LOG_W(BMS_TAG_INSTALLER, "save temp bundle info failed");
        return ERR_APPEXECFWK_SET_INSTALL_TEMP_BUNDLE_ERROR;
    }
    return ERR_OK;
}

std::vector<std::string> BaseBundleInstaller::GenerateScreenLockProtectionDir(const std::string &bundleName) const
{
    std::vector<std::string> dirs;
    if (bundleName.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "bundleName is empty");
        return dirs;
    }
    dirs.emplace_back(std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) + ServiceConstants::PATH_SEPARATOR +
        std::to_string(userId_) + ServiceConstants::BASE + bundleName);
    dirs.emplace_back(std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) + ServiceConstants::PATH_SEPARATOR +
        std::to_string(userId_) + ServiceConstants::DATABASE + bundleName);
    return dirs;
}

void BaseBundleInstaller::CreateScreenLockProtectionDir(bool withOtherUsers)
{
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "CreateScreenLockProtectionDir start");
    InnerBundleInfo info;
    if (!GetTempBundleInfo(info)) {
        LOG_E(BMS_TAG_INSTALLER, "get failed");
        return;
    }

    std::vector<std::string> dirs = GenerateScreenLockProtectionDir(bundleName_);
    std::vector<RequestPermission> reqPermissions = info.GetAllRequestPermissions();
    auto it = std::find_if(reqPermissions.begin(), reqPermissions.end(), [](const RequestPermission& permission) {
        return permission.name == ServiceConstants::PERMISSION_PROTECT_SCREEN_LOCK_DATA;
    });
    if (it != reqPermissions.end()) {
        CreateEl5AndSetPolicy(info, withOtherUsers);
    }
}

void BaseBundleInstaller::CreateEl5AndSetPolicy(InnerBundleInfo &info, bool withOtherUsers)
{
    if (!InitDataMgr()) {
        LOG_E(BMS_TAG_INSTALLER, "init failed");
        return;
    }
    std::string effectiveName = GetEffectiveBundleName(info);
    if (!isAppExist_) {
        bool isKeepData = dataMgr_->GetUninstallBundleInfoWithUserAndAppIndex(
            effectiveName, userId_, Constants::MAIN_APP_INDEX);
        DeleteEncryptionKeyId(effectiveName, info.NeedCreateEl5Dir(), isKeepData);
    }
    std::vector<CreateDirParam> params;
    CreateDirParam el5Param;
    el5Param.bundleName = effectiveName;
    el5Param.userId = userId_;
    el5Param.uid = info.GetUid(userId_);
    el5Param.apl = info.GetAppPrivilegeLevel();
    el5Param.isPreInstallApp = info.IsPreInstallApp();
    el5Param.debug = info.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
    params.emplace_back(el5Param);
    if (withOtherUsers) {
        for (const auto &otherUserId : info.GetUsers()) {
            if (otherUserId == userId_) {
                continue;
            }
            el5Param.userId = otherUserId;
            el5Param.uid = info.GetUid(otherUserId);
            params.emplace_back(el5Param);
        }
    }
    InnerBundleUserInfo userInfo;
    if (!info.GetInnerBundleUserInfo(userId_, userInfo)) {
        APP_LOGE("get user info failed");
        return;
    }
    for (const auto &cloneInfo : userInfo.cloneInfos) {
        CreateDirParam cloneParam = el5Param;
        cloneParam.uid = cloneInfo.second.uid;
        cloneParam.gid = cloneInfo.second.uid;
        cloneParam.appIndex = cloneInfo.second.appIndex;
        params.emplace_back(cloneParam);
    }
    for (const auto &cliSandboxInfo : userInfo.sandboxInfos) {
        CreateDirParam cliParam = el5Param;
        cliParam.uid = cliSandboxInfo.second.uid;
        cliParam.gid = cliSandboxInfo.second.uid;
        cliParam.appIndex = cliSandboxInfo.second.appIndex;
        params.emplace_back(cliParam);
    }
    dataMgr_->CreateEl5DirNoCache(params, info);
    tempInfo_.SetTempBundleInfo(info);
}

void BaseBundleInstaller::GetUninstallBundleInfo(bool isKeepData, int32_t userId,
    const InnerBundleInfo &oldInfo, UninstallBundleInfo &uninstallBundleInfo)
{
    if (!isKeepData) {
        return;
    }
    uninstallBundleInfo.userInfos[std::to_string(userId)].uid = oldInfo.GetUid(userId);
    uninstallBundleInfo.userInfos[std::to_string(userId)].gids.emplace_back(oldInfo.GetGid(userId));
    uninstallBundleInfo.userInfos[std::to_string(userId)].accessTokenId = oldInfo.GetAccessTokenId(userId);
    uninstallBundleInfo.userInfos[std::to_string(userId)].accessTokenIdEx = oldInfo.GetAccessTokenIdEx(userId);
    uninstallBundleInfo.appId = oldInfo.GetAppId();
    uninstallBundleInfo.appIdentifier = oldInfo.GetAppIdentifier();
    uninstallBundleInfo.appProvisionType = oldInfo.GetAppProvisionType();
    uninstallBundleInfo.bundleType = oldInfo.GetApplicationBundleType();
    uninstallBundleInfo.checkBySpm = oldInfo.IsBundleCheckBySpm();
    LOG_I(BMS_TAG_INSTALLER, "propagate checkBySpm=%{public}d to uninstall info bundle:%{public}s",
        oldInfo.IsBundleCheckBySpm(), oldInfo.GetBundleName().c_str());
    uninstallBundleInfo.deviceModeDistributionPolicy = oldInfo.GetDeviceModeDistributionPolicy();
    uninstallBundleInfo.developerId = oldInfo.GetDeveloperId();
    uninstallBundleInfo.assetAccessGroups = oldInfo.GetAssetAccessGroups();
    oldInfo.GetModuleNames(uninstallBundleInfo.moduleNames);
}

void BaseBundleInstaller::SaveUninstallBundleInfo(const std::string bundleName, bool isKeepData,
    const UninstallBundleInfo &uninstallBundleInfo)
{
    if (!isKeepData) {
        return;
    }
    if (!dataMgr_->UpdateUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "update failed");
    }
}

void BaseBundleInstaller::DeleteUninstallBundleInfo(const std::string &bundleName)
{
    if (!InitDataMgr()) {
        LOG_E(BMS_TAG_INSTALLER, "init failed");
        return;
    }
    if (!existBeforeKeepDataApp_) {
        return;
    }
    if (!dataMgr_->DeleteUninstallBundleInfo(bundleName, userId_)) {
        LOG_E(BMS_TAG_INSTALLER, "delete failed");
    }
    BundleResourceHelper::DeleteUninstallBundleResource(bundleName, userId_, 0);
}

bool BaseBundleInstaller::GetUninstallBundleInfoByCurrentMode(const std::string &bundleName,
    std::string &targetBundleName, UninstallBundleInfo &uninstallBundleInfo) const
{
    const bool isSecondaryMode = DualModeHelper::IsDualModeDevice() && DualModeHelper::IsSecondaryMode();
    if (!isSecondaryMode) {
        if (!dataMgr_->GetUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
            return false;
        }
        if (!IsValidDeviceModeDistributionPolicy(uninstallBundleInfo.deviceModeDistributionPolicy)) {
            LOG_E(BMS_TAG_INSTALLER, "invalid keep-data policy for %{public}s", bundleName.c_str());
            return false;
        }
        targetBundleName = bundleName;
        return true;
    }

    const std::string effectiveBundleName = DualModeHelper::GetDualModeBundleName(bundleName);
    if (dataMgr_->GetUninstallBundleInfo(effectiveBundleName, uninstallBundleInfo)) {
        if (!IsValidDeviceModeDistributionPolicy(uninstallBundleInfo.deviceModeDistributionPolicy) ||
            !DualModeHelper::IsDiffPackageCategory(uninstallBundleInfo.deviceModeDistributionPolicy)) {
            LOG_E(BMS_TAG_INSTALLER, "invalid dual-mode keep-data record for %{public}s", bundleName.c_str());
            return false;
        }
        targetBundleName = effectiveBundleName;
        return true;
    }

    if (!dataMgr_->GetUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
        return false;
    }
    if (!IsValidDeviceModeDistributionPolicy(uninstallBundleInfo.deviceModeDistributionPolicy)) {
        LOG_E(BMS_TAG_INSTALLER, "invalid keep-data policy for %{public}s", bundleName.c_str());
        return false;
    }
    if (DualModeHelper::IsDiffPackageCategory(uninstallBundleInfo.deviceModeDistributionPolicy)) {
        LOG_I(BMS_TAG_INSTALLER, "keep-data record belongs to the other mode for %{public}s", bundleName.c_str());
        return false;
    }
    targetBundleName = bundleName;
    return true;
}

bool BaseBundleInstaller::DeleteUninstallBundleInfoFromDb(const std::string &bundleName)
{
    if (!InitDataMgr()) {
        LOG_E(BMS_TAG_INSTALLER, "init failed");
        return false;
    }
    std::string targetBundleName;
    UninstallBundleInfo uninstallBundleInfo;
    if (!GetUninstallBundleInfoByCurrentMode(bundleName, targetBundleName, uninstallBundleInfo)) {
        return false;
    }
    auto it = uninstallBundleInfo.userInfos.find(std::to_string(userId_));
    if (it == uninstallBundleInfo.userInfos.end()) {
        LOG_I(BMS_TAG_INSTALLER, "%{public}s has been uninstalled on user %{public}d without keepData",
            bundleName.c_str(), userId_);
        return false;
    }
    ErrCode result = InstalldClient::GetInstance()->RemoveBundleDataDir(targetBundleName, userId_,
        uninstallBundleInfo.bundleType == BundleType::ATOMIC_SERVICE, true);
    LOG_I(BMS_TAG_INSTALLER, "remove dirs res %{public}d", result);
    if (!uninstallBundleInfo.extensionDirs.empty()) {
        result = InstalldClient::GetInstance()->RemoveExtensionDir(userId_, uninstallBundleInfo.extensionDirs);
        LOG_I(BMS_TAG_INSTALLER, "remove extension dirs res %{public}d", result);
    }
    DeleteEncryptionKeyId(targetBundleName, true, false);
    BundleResourceHelper::DeleteUninstallBundleResource(targetBundleName, userId_, 0);
    if (!dataMgr_->DeleteUninstallBundleInfo(targetBundleName, userId_)) {
        LOG_E(BMS_TAG_INSTALLER, "failed %{public}s %{public}d", bundleName.c_str(), userId_);
        return false;
    }
    std::map<std::string, std::string> tokenIdMetadataInfos;
    tokenIdMetadataInfos[ServiceConstants::META_KEEP_TOKEN_ID_KEY] = isKeepTokenId_ ? BMS_TRUE : BMS_FALSE;
    NotifyBundleEvents installRes = {
        .resultCode = ERR_OK,
        .accessTokenId = it->second.accessTokenId,
        .uid = it->second.uid,
        .bundleType = static_cast<int32_t>(uninstallBundleInfo.bundleType),
        .appIndex = 0,
        .bundleName = bundleName,
        .appId = uninstallBundleInfo.appId,
        .appIdentifier = uninstallBundleInfo.appIdentifier,
        .keepData = false
    };
    installRes.SetMetadataConfigInfos(tokenIdMetadataInfos);
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    installRes.developerId = uninstallBundleInfo.developerId;
    installRes.SetAssetAccessGroups(uninstallBundleInfo.assetAccessGroups);
    commonEventMgr->NotifyUninstalledBundleCleared(installRes);
    return true;
}

void BaseBundleInstaller::SetFirstInstallTime(const std::string &bundleName, const int64_t &time,
    InnerBundleInfo &info)
{
    if (!InitDataMgr()) {
        LOG_E(BMS_TAG_INSTALLER, "init data manager failed");
        info.SetFirstInstallTime(time, userId_);
        return;
    }
    FirstInstallBundleInfo firstInstallBundleInfo;
    if (dataMgr_->GetFirstInstallBundleInfo(bundleName, userId_, firstInstallBundleInfo)) {
        info.SetFirstInstallTime(firstInstallBundleInfo.firstInstallTime, userId_);
        return;
    }
    info.SetFirstInstallTime(time, userId_);
}

bool BaseBundleInstaller::SaveFirstInstallBundleInfo(const std::string &bundleName, const int32_t userId,
    bool isPreInstallApp, const InnerBundleUserInfo &innerBundleUserInfo)
{
    if (!InitDataMgr()) {
        LOG_E(BMS_TAG_INSTALLER, "init data manager failed");
        return false;
    }
    FirstInstallBundleInfo firstInstallInfo;
    if (innerBundleUserInfo.firstInstallTime == ServiceConstants::DEFAULT_FIRST_INSTALL_TIME) {
        firstInstallInfo.firstInstallTime = isPreInstallApp ?
            ServiceConstants::PREINSTALL_FIRST_INSTALL_TIME : innerBundleUserInfo.installTime;
    } else {
        firstInstallInfo.firstInstallTime = innerBundleUserInfo.firstInstallTime;
    }
    if (!dataMgr_->AddFirstInstallBundleInfo(bundleName, userId, firstInstallInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "failed to add first install info for bundle %{public}s", bundleName.c_str());
        return false;
    }
    // Save odidResetCount and lastOdid from InnerBundleInfo
    InnerBundleInfo innerBundleInfo;
    FirstInstallBundleInfo odidCount;
    if (GetTempBundleInfo(innerBundleInfo)) {
        dataMgr_->GetFirstInstallBundleInfo(bundleName, Constants::ALL_USERID, odidCount);
        std::string currentOdid;
        innerBundleInfo.GetOdid(currentOdid);
        odidCount.lastOdid = currentOdid;
        LOG_I(BMS_TAG_INSTALLER, "save odidResetCount for %{public}s", bundleName.c_str());
    }
    if (!dataMgr_->AddFirstInstallBundleInfo(bundleName, Constants::ALL_USERID, odidCount)) {
        LOG_W(BMS_TAG_INSTALLER, "failed to add odidCount for bundle %{public}s", bundleName.c_str());
    }
    return true;
}

bool BaseBundleInstaller::CheckInstallOnKeepData(const std::string &bundleName, bool isOTA,
    const std::unordered_map<std::string, InnerBundleInfo> &infos)
{
    if (!InitDataMgr() || infos.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "init failed or empty infos");
        return true;
    }
    UninstallBundleInfo uninstallBundleInfo;
    if (!dataMgr_->GetUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
        return true;
    }
    existBeforeKeepDataApp_ = true;
    if (isOTA) {
        return true;
    }
    LOG_I(BMS_TAG_INSTALLER, "this app was uninstalled with keep data before");
    if (!CheckAppIdentifier(uninstallBundleInfo.appIdentifier, infos.begin()->second.GetAppIdentifier(),
        uninstallBundleInfo.appId, infos.begin()->second.GetAppId())) {
        LOG_E(BMS_TAG_INSTALLER,
            "%{public}s has been uninstalled with keep data, and the appIdentifier or appId is not the same",
            bundleName.c_str());
        return false;
    }
    return true;
}

void BaseBundleInstaller::DeleteEncryptionKeyId(const std::string &bundleName, bool existEl5Dir,
    bool isKeepData) const
{
    if (bundleName.empty()) {
        LOG_W(BMS_TAG_INSTALLER, "bundleName is empty");
        return;
    }
    if (isKeepData) {
        LOG_I(BMS_TAG_INSTALLER, "keep el5 dir -n %{public}s", bundleName.c_str());
        return;
    }
    LOG_D(BMS_TAG_INSTALLER, "delete el5 dir -n %{public}s", bundleName.c_str());
    std::vector<std::string> dirs = GenerateScreenLockProtectionDir(bundleName);
    for (const std::string &dir : dirs) {
        if (InstalldClient::GetInstance()->RemoveDir(dir, BundleDirScene::REMOVE_SCREEN_LOCK_DATA_DIR, bundleName) !=
            ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER, "remove Screen Lock Protection dir %{public}s failed", dir.c_str());
            return;
        }
    }

    if (!existEl5Dir) {
        return;
    }
    EncryptionParam encryptionParam(bundleName, "", 0, userId_, EncryptionDirType::APP);
    if (InstalldClient::GetInstance()->DeleteEncryptionKeyId(encryptionParam) != ERR_OK) {
        LOG_D(BMS_TAG_INSTALLER, "delete encryption key id failed");
    }
}

void BaseBundleInstaller::DeleteScreenLockProtectionDir(const std::string bundleName) const
{
    std::vector<std::string> dirs = GenerateScreenLockProtectionDir(bundleName);
    for (const std::string &dir : dirs) {
        auto result =
            InstalldClient::GetInstance()->RemoveDir(dir, BundleDirScene::REMOVE_SCREEN_LOCK_DATA_DIR, bundleName);
        if (result != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER, "remove Screen Lock Protection dir %{public}s failed", dir.c_str());
        }
    }
}

void BaseBundleInstaller::DeleteGroupDirsForException(const InnerBundleInfo &oldInfo) const
{
    if (dataMgr_ == nullptr) {
        LOG_W(BMS_TAG_INSTALLER, "dataMgr_ null");
        return;
    }
    dataMgr_->DeleteGroupDirsForException(oldInfo, userId_);
}

ErrCode BaseBundleInstaller::RemoveDataGroupDirs(const std::string &bundleName, int32_t userId,
    bool isKeepData, bool toTempBundle) const
{
    if (dataMgr_ == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "dataMgr_ is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    dataMgr_->DeleteUserDataGroupInfos(bundleName, userId, isKeepData, toTempBundle);
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CreateArkProfile(
    const std::string &bundleName, int32_t userId, int32_t uid, int32_t gid) const
{
    ErrCode result = DeleteArkProfile(bundleName, userId);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "fail to removeArkProfile, error is %{public}d", result);
        return result;
    }

    std::string arkProfilePath = AOTHandler::BuildArkProfilePath(userId, bundleName);
    LOG_D(BMS_TAG_INSTALLER, "CreateArkProfile %{public}s", arkProfilePath.c_str());
    int32_t mode = (uid == gid) ? S_IRWXU : (S_IRWXU | S_IRGRP | S_IXGRP);
    CreateDirParam createDirParam;
    createDirParam.bundleName = bundleName;
    createDirParam.bundleDirScene = BundleDirScene::EL1_ARK_PROFILE_DIR;
    return InstalldClient::GetInstance()->Mkdir(arkProfilePath, mode, uid, gid, createDirParam);
}

ErrCode BaseBundleInstaller::DeleteArkProfile(const std::string &bundleName, int32_t userId) const
{
    std::string arkProfilePath = AOTHandler::BuildArkProfilePath(userId, bundleName);
    LOG_D(BMS_TAG_INSTALLER, "DeleteArkProfile %{public}s", arkProfilePath.c_str());
    return InstalldClient::GetInstance()->RemoveDir(
        arkProfilePath, BundleDirScene::REMOVE_AOT_ARK_PROFILE_DIR, bundleName);
}

bool BaseBundleInstaller::RemoveDataPreloadHapFiles(const std::string &bundleName) const
{
    if (dataMgr_ == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "null dataMgr_");
        return false;
    }

    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(bundleName);
    if (!dataMgr_->GetPreInstallBundleInfo(bundleName, preInstallBundleInfo)) {
        LOG_I(BMS_TAG_INSTALLER, "no PreInstallBundleInfo(%{public}s) in db", bundleName.c_str());
        return true;
    }
    if (preInstallBundleInfo.GetBundlePaths().empty()) {
        LOG_W(BMS_TAG_INSTALLER, "path is empty , bundleName: %{public}s", bundleName.c_str());
        return false;
    }

    auto preinstalledAppPath = preInstallBundleInfo.GetBundlePaths().front();
    LOG_D(BMS_TAG_INSTALLER, "preinstalledAppPath %{public}s", preinstalledAppPath.c_str());
    if (IsDataPreloadHap(preinstalledAppPath)) {
        bool keepHap =
            OHOS::system::GetIntParameter<int32_t>(ServiceConstants::KEEP_DATA_PRELOAD_HAP, 0) == KEEP_DATA_PRELOAD_ENABLED;
        if (!keepHap) {
            std::filesystem::path apFilePath(preinstalledAppPath);
            std::string delDir = apFilePath.parent_path().string();
            if (InstalldClient::GetInstance()->RemoveDir(delDir, BundleDirScene::REMOVE_PRELOAD_APP_DIR) != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "removeDir failed :%{public}s", delDir.c_str());
            }
        } else {
            LOG_I(BMS_TAG_INSTALLER, "keep data preload hap for %{public}s", bundleName.c_str());
        }
        if (!dataMgr_->DeletePreInstallBundleInfo(bundleName, preInstallBundleInfo)) {
            LOG_E(BMS_TAG_INSTALLER, "deletePreInfoInDb bundle %{public}s failed", bundleName.c_str());
        }
    }
    return true;
}

bool BaseBundleInstaller::IsDataPreloadHap(const std::string &path) const
{
    return path.find(DATA_PRELOAD_APP) == 0;
}

ErrCode BaseBundleInstaller::ExtractModule(InnerBundleInfo &info, const std::string &modulePath,
    bool isBundleUpdate, bool isModuleUpdate)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    // need remove modulePath, make sure the directory is empty
    std::string effectiveBundleName = GetEffectiveBundleName(info);
    if (InstalldClient::GetInstance()->RemoveDir(modulePath, BundleDirScene::REMOVE_MODULE_DIR, effectiveBundleName) !=
        ERR_OK) {
        APP_LOGW("remove dir %{public}s failed", modulePath.c_str());
    }
    auto result = InnerProcessNativeLibs(info, modulePath);
    CHECK_RESULT(result, "fail to InnerProcessNativeLibs, error is %{public}d");

    result = ExtractArkNativeFile(info, modulePath);
    CHECK_RESULT(result, "fail to extractArkNativeFile, error is %{public}d");
    if (info.GetIsNewVersion()) {
        result = CopyPgoFileToArkProfileDir(modulePackage_, modulePath_, effectiveBundleName, userId_);
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "fail to CopyPgoFileToArkProfileDir, error is %{public}d", result);
            return result;
        }
    }

    bool useNewCodeDir = modulePath.find(ServiceConstants::BUNDLE_NEW_CODE_DIR) != std::string::npos;
    bool useModuleTmp = BundleUtil::EndWith(modulePath, ServiceConstants::TMP_SUFFIX);
    ExtractResourceFiles(info, useNewCodeDir, useModuleTmp);
    std::string resBuildHash;
    info.GetModuleBuildHash(info.GetCurModuleName(), resBuildHash);
    bool hasBuildHash = !resBuildHash.empty();
    auto needFakeDecompression =
        BundleUtil::IsResFileSupportFakeDecompression(info.GetBundleName(), info.GetIsKeepAlive(),
            modulePath_, hasBuildHash);
    auto isSystemApp = info.IsSystemApp();
    result = ExtractResFileDir(needFakeDecompression, isSystemApp, useNewCodeDir, useModuleTmp, hasBuildHash);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "fail to ExtractResFileDir, error is %{public}d", result);
        return result;
    }
    sysEventInfo_.isResourceFileFakeDecompression = sysEventInfo_.isResourceFileFakeDecompression ||
        needFakeDecompression;

    if (auto hnpPackageInfos = info.GetInnerModuleInfoHnpInfo(info.GetCurModuleName())) {
        std::map<std::string, std::string> hnpPackageInfoMap;
        std::stringstream hnpPackageInfoString;
        for (const auto &hnpPackageInfo : *hnpPackageInfos) {
            if (hnpPackageInfo.type != TYPE_PUBLIC && hnpPackageInfo.type != TYPE_PRIVATE) {
                LOG_E(BMS_TAG_INSTALLER, "hnp type err: %{public}s", hnpPackageInfo.type.c_str());
                continue;
            }
            if (hnpPackageInfo.package.find(ServiceConstants::RELATIVE_PATH_NAME) != std::string::npos) {
                LOG_E(BMS_TAG_INSTALLER, "hnp package err: %{public}s", hnpPackageInfo.package.c_str());
                continue;
            }
            hnpPackageInfoMap[hnpPackageInfo.package] = hnpPackageInfo.type;
        }
        std::string cpuAbi = info.GetCpuAbi();
        result = ExtractHnpFileDir(cpuAbi, hnpPackageInfoMap, isBundleUpdate, isModuleUpdate);
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "fail to ExtractHnpsFileDir, error is %{public}d", result);
            return result;
        }
    }

    if (info.IsPreInstallApp() && !copyHapToInstallPath_) {
        info.SetModuleHapPath(modulePath_);
    } else {
        info.SetModuleHapPath(GetHapPath(info));
    }

    auto moduleDir = info.GetAppCodePath() + ServiceConstants::PATH_SEPARATOR + info.GetCurrentModulePackage();
    info.AddModuleSrcDir(moduleDir);
    info.AddModuleResPath(moduleDir);
    info.AddModuleHnpsPath(modulePath);
    result = ProcessAppSkills(info);
    CHECK_RESULT(result, "fail to process app skills, error is %{public}d");
    return ERR_OK;
}

ErrCode BaseBundleInstaller::ProcessAppSkills(InnerBundleInfo &info)
{
    auto &innerModuleInfos = info.FetchInnerModuleInfos();
    auto moduleInfoIter = innerModuleInfos.find(info.GetCurrentModulePackage());
    if (moduleInfoIter == innerModuleInfos.end()) {
        LOG_W(BMS_TAG_INSTALLER, "module %{public}s not found when processing skills",
            info.GetCurrentModulePackage().c_str());
        return ERR_OK;
    }

    appSkillProcessedModulePackages_.emplace(info.GetCurrentModulePackage());
    moduleSkillInfoMap_.erase(info.GetCurrentModulePackage());
    auto &moduleInfo = moduleInfoIter->second;
    if (moduleInfo.skillProfiles.empty()) {
        return ERR_OK;
    }

    if (!IsSupportedAppSkillBundleType(info.GetApplicationBundleType()) ||
        !IsSupportedAppSkillModuleType(moduleInfo)) {
        LOG_W(BMS_TAG_INSTALLER, "skip unsupported app skills, bundleType=%{public}d, moduleType=%{public}s",
            static_cast<int32_t>(info.GetApplicationBundleType()), moduleInfo.distro.moduleType.c_str());
        moduleInfo.skillProfiles.clear();
        return ERR_OK;
    }

    std::vector<std::string> skillNameList;
    for (const auto &skillProfile : moduleInfo.skillProfiles) {
        if (skillProfile.name.empty() ||
            skillProfile.name.find(ServiceConstants::RELATIVE_PATH) != std::string::npos) {
            LOG_E(BMS_TAG_INSTALLER, "invalid app skill profile, bundle=%{public}s, module=%{public}s, "
                "skill=%{public}s", info.GetBundleName().c_str(), moduleInfo.moduleName.c_str(),
                skillProfile.name.c_str());
            return ERR_SKILLS_INVALID_APP_SKILL;
        }
        skillNameList.emplace_back(skillProfile.name);
    }
    std::string extractModuleName = moduleInfo.moduleName;
    if (isModuleUpdate_) {
        extractModuleName.append(ServiceConstants::TMP_SUFFIX);
    }
    // dual-mode: skills dir uses the effective (prefixed) name for both rollback removal and extract
    // landing, so secondary-mode skills land under the prefixed dir.
    std::string effectiveBundleName = GetEffectiveBundleName(info);
    ScopeGuard skillGuard([&] {
        RemoveAppSkillsDir(effectiveBundleName, moduleInfo.moduleName, isModuleUpdate_);
    });

    std::vector<SkillsPackageInfo> validSkillInfoList;
    ErrCode result = SkillsInstallerUtil::ExtractSkillsPackage(
        effectiveBundleName, moduleInfo.moduleName, extractModuleName, modulePath_, skillNameList, validSkillInfoList);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "extract app skills failed, bundle=%{public}s, module=%{public}s, ret=%{public}d",
            info.GetBundleName().c_str(), moduleInfo.moduleName.c_str(), result);
        return result;
    }

    std::set<std::string> validSkillNames;
    for (const auto &skillInfo : validSkillInfoList) {
        if (skillInfo.moduleName == moduleInfo.moduleName) {
            validSkillNames.insert(skillInfo.skillsName);
        }
    }
    for (const auto &skillProfile : moduleInfo.skillProfiles) {
        if (validSkillNames.find(skillProfile.name) == validSkillNames.end()) {
            LOG_E(BMS_TAG_INSTALLER, "invalid app skill package, bundle=%{public}s, module=%{public}s, "
                "skill=%{public}s", info.GetBundleName().c_str(), moduleInfo.moduleName.c_str(),
                skillProfile.name.c_str());
            return ERR_SKILLS_INVALID_APP_SKILL;
        }
    }

    moduleSkillInfoMap_[info.GetCurrentModulePackage()] = validSkillInfoList;
    skillGuard.Dismiss();
    return ERR_OK;
}

ErrCode BaseBundleInstaller::FinalizeAppSkills(const InnerBundleInfo &info)
{
    auto moduleInfoIter = info.GetInnerModuleInfos().find(info.GetCurrentModulePackage());
    if (moduleInfoIter == info.GetInnerModuleInfos().end()) {
        return ERR_OK;
    }

    const std::string &moduleName = moduleInfoIter->second.moduleName;
    if (!isModuleUpdate_) {
        return ERR_OK;
    }
    // dual-mode: skills dir uses the effective (prefixed) name for removal, temp->real rename, and the
    // RenameModuleDir identifier (must match the path segment for installd path validation).
    std::string effectiveBundleName = GetEffectiveBundleName(info);

    auto skillInfoIter = moduleSkillInfoMap_.find(info.GetCurrentModulePackage());
    const bool hasValidSkills = skillInfoIter != moduleSkillInfoMap_.end() && !skillInfoIter->second.empty();
    if (!hasValidSkills) {
        RemoveAppSkillsDir(effectiveBundleName, moduleName, true);
        RemoveAppSkillsDir(effectiveBundleName, moduleName);
        return ERR_OK;
    }

    std::string tempModuleDir = std::string(Constants::BASE_SKILL_DIR) + ServiceConstants::PATH_SEPARATOR +
        effectiveBundleName + ServiceConstants::PATH_SEPARATOR + moduleName + ServiceConstants::TMP_SUFFIX;
    std::string realModuleDir = std::string(Constants::BASE_SKILL_DIR) + ServiceConstants::PATH_SEPARATOR +
        effectiveBundleName + ServiceConstants::PATH_SEPARATOR + moduleName;
    return InstalldClient::GetInstance()->RenameModuleDir(
        tempModuleDir, realModuleDir, effectiveBundleName, BundleDirScene::BASE_SKILL_DIR);
}

ErrCode BaseBundleInstaller::CommitAppSkills(const InnerBundleInfo &info)
{
    auto manager = SkillsDescriptionManager::GetInstance();
    if (manager == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "skills description manager is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }

    if (appSkillProcessedModulePackages_.empty()) {
        return ERR_OK;
    }

    for (const auto &modulePackage : appSkillProcessedModulePackages_) {
        auto moduleInfoIter = info.GetInnerModuleInfos().find(modulePackage);
        if (moduleInfoIter == info.GetInnerModuleInfos().end()) {
            continue;
        }

        const std::string &moduleName = moduleInfoIter->second.moduleName;
        ErrCode result = manager->DeleteSkillDescriptions(GetEffectiveBundleName(info), moduleName);
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "delete old app skills description failed, bundle=%{public}s, "
                "module=%{public}s, ret=%{public}d", info.GetBundleName().c_str(), moduleName.c_str(), result);
            return result;
        }

        auto skillInfoIter = moduleSkillInfoMap_.find(modulePackage);
        if (skillInfoIter == moduleSkillInfoMap_.end() || skillInfoIter->second.empty()) {
            continue;
        }

        result = manager->AddSkillDescriptions(skillInfoIter->second);
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "add app skills description failed, bundle=%{public}s, module=%{public}s, "
                "ret=%{public}d", info.GetBundleName().c_str(), moduleName.c_str(), result);
            return result;
        }
    }
    return ERR_OK;
}

void BaseBundleInstaller::PrepareAppSkillStatus(
    const InnerBundleInfo &oldInfo, const InnerBundleInfo &newInfo, int32_t userId)
{
    appSkillNotifyBundleName_ = newInfo.GetBundleName().empty() ? oldInfo.GetBundleName() : newInfo.GetBundleName();
    oldAppSkillNotifyItems_.clear();
    newAppSkillNotifyItems_.clear();
    (void)CollectAppSkillChangedItems(oldInfo, oldAppSkillNotifyItems_);
    (void)CollectAppSkillChangedItems(newInfo, newAppSkillNotifyItems_);
    appSkillNotifyUserId_ = userId == Constants::INVALID_USERID ? userId_ : userId;
}

bool BaseBundleInstaller::NotifyAppSkillStatus(
    const std::string &bundleName, const std::vector<std::string> &oldSkills,
    const std::vector<std::string> &newSkills, int32_t userId) const
{
    std::vector<std::string> addedSkills;
    std::vector<std::string> changedSkills;
    std::vector<std::string> removedSkills;
    BuildAppSkillChangedLists(oldSkills, newSkills, addedSkills, changedSkills, removedSkills);
    if (addedSkills.empty() && changedSkills.empty() && removedSkills.empty()) {
        return false;
    }

    auto commonEventMgr = DelayedSingleton<BundleCommonEventMgr>::GetInstance();
    if (commonEventMgr == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "common event manager is nullptr");
        return false;
    }
    int32_t realUserId = userId == Constants::INVALID_USERID ? userId_ : userId;
    commonEventMgr->NotifySkillEvents(bundleName, realUserId, addedSkills, changedSkills, removedSkills);
    return true;
}

void BaseBundleInstaller::RemoveAppSkillsDir(const std::string &bundleName) const
{
    if (bundleName.empty()) {
        return;
    }
    std::string bundleDir = std::string(Constants::BASE_SKILL_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName;
    if (InstalldClient::GetInstance()->RemoveDir(bundleDir, BundleDirScene::REMOVE_SKILL_BUNDLE_DIR, bundleName) !=
        ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER, "remove bundle skills dir failed, path=%{public}s", bundleDir.c_str());
    }
}

void BaseBundleInstaller::RemoveAppSkillsDir(
    const std::string &bundleName, const std::string &moduleName, bool isTemp) const
{
    if (bundleName.empty() || moduleName.empty()) {
        return;
    }
    std::string realModuleName = moduleName;
    if (isTemp) {
        realModuleName.append(ServiceConstants::TMP_SUFFIX);
    }
    std::string moduleDir = std::string(Constants::BASE_SKILL_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName +
        ServiceConstants::PATH_SEPARATOR + realModuleName;
    if (InstalldClient::GetInstance()->RemoveDir(moduleDir, BundleDirScene::REMOVE_SKILL_MODULE_DIR, bundleName) !=\
        ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER, "remove module skills dir failed, path=%{public}s", moduleDir.c_str());
    }
}

void BaseBundleInstaller::ExtractResourceFiles(const InnerBundleInfo &info, bool useNewCodeDir,
    bool useModuleTmp) const
{
    LOG_D(BMS_TAG_INSTALLER, "ExtractResourceFiles begin");
    int32_t apiTargetVersion = info.GetBaseApplicationInfo().apiTargetVersion;
    if (info.IsPreInstallApp() || apiTargetVersion > ServiceConstants::API_VERSION_NINE) {
        LOG_D(BMS_TAG_INSTALLER, "no need to extract resource files");
        return;
    }
    LOG_D(BMS_TAG_INSTALLER, "apiTargetVersion is %{public}d, extract resource files", apiTargetVersion);
    ErrCode ret = InstalldClient::GetInstance()->ExtractResourceFiles(
        GetEffectiveBundleName(info), modulePackage_, modulePath_, false, useNewCodeDir, useModuleTmp);
    LOG_D(BMS_TAG_INSTALLER, "ExtractResourceFiles ret : %{public}d", ret);
}


void BaseBundleInstaller::ExtractNPAPIPluginFiles(const std::string &modulePath)
{
    LOG_D(BMS_TAG_INSTALLER, "ExtractNPAPIPluginFiles begin");
    // SPM ON: verify against the session's cached policy — same mid-install
    // reasoning as VerifyDelayedAging above.
    if (spmSession_.VerifyPermission(bundleName_,
        ServiceConstants::PERMISSION_SUPPORT_NP_PLUGIN_FOR_WEB, userId_) !=
        Security::AccessToken::PermissionState::PERMISSION_GRANTED) {
        LOG_D(BMS_TAG_INSTALLER, "no permission to extract npapi plugin files");
        npapiPluginStatus_ = NpapiPluginStatus::STATUS_NOT_APPLICABLE;
        return;
    }
    ErrCode ret = InstalldClient::GetInstance()->ExtractNPAPIPlugin(
        bundleName_, modulePackage_, modulePath, userId_);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "ExtractNPAPIPluginFiles failed, error is %{public}d", ret);
        npapiPluginStatus_ = NpapiPluginStatus::STATUS_EXTRACT_FAILED;
        return;
    }
    npapiPluginStatus_ = NpapiPluginStatus::STATUS_SUCCESS;
    LOG_D(BMS_TAG_INSTALLER, "ExtractNPAPIPluginFiles end successfully");
}

void BaseBundleInstaller::RemoveNPAPIPluginDir()
{
    std::string targetPath = ServiceConstants::NPAPI_PLUGIN_TARGET_BASE_PATH + std::to_string(userId_) +
        ServiceConstants::NPAPI_PLUGIN_TARGET_DIR + bundleName_;
    bool isExist = false;
    ErrCode ret = InstalldClient::GetInstance()->IsExistDir(targetPath, isExist);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "check plugin directory existence failed");
        npapiPluginStatus_ = NpapiPluginStatus::STATUS_REMOVE_FAILED;
        return;
    }
    if (!isExist) {
        LOG_D(BMS_TAG_INSTALLER, "plugin directory not exist, no need to remove");
        npapiPluginStatus_ = NpapiPluginStatus::STATUS_NOT_APPLICABLE;
        return;
    }
    ret = InstalldClient::GetInstance()->RemoveDir(targetPath, BundleDirScene::REMOVE_NPAPI_PLUGIN_DIR, bundleName_);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "remove plugin directory failed, error is %{public}d", ret);
        npapiPluginStatus_ = NpapiPluginStatus::STATUS_REMOVE_FAILED;
        return;
    }
    npapiPluginStatus_ = NpapiPluginStatus::STATUS_SUCCESS;
    LOG_D(BMS_TAG_INSTALLER, "RemoveNPAPIPluginDir end successfully for bundle %{public}s", bundleName_.c_str());
}

ErrCode BaseBundleInstaller::ExtractResFileDir(const bool needFakeDecompression, const bool isSystemApp,
    bool useNewCodeDir, bool useModuleTmp, const bool hasBuildHash) const
{
    LOG_D(BMS_TAG_INSTALLER, "ExtractResFileDir begin");
    ErrCode ret = InstalldClient::GetInstance()->ExtractResFileDir(
        GetEffectiveBundleName(), modulePackage_, modulePath_, needFakeDecompression, isSystemApp,
        useNewCodeDir, useModuleTmp, hasBuildHash);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "ExtractResFileDir ExtractFiles failed, error is %{public}d", ret);
        return ret;
    }
    LOG_D(BMS_TAG_INSTALLER, "ExtractResFileDir end");
    return ret;
}


ErrCode BaseBundleInstaller::ProcessBundleShareFiles(const std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    const InnerBundleInfo &oldInfo)
{
    LOG_D(BMS_TAG_INSTALLER, "ProcessBundleShareFiles begin");
    if (newInfos.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "newInfos is empty");
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    // Check if shareFiles processing is needed
    if (!ShouldProcessShareFiles(isAppExist_, newInfos, oldInfo)) {
        LOG_D(BMS_TAG_INSTALLER, "No shareFiles configured, skip processing");
        return ERR_OK;
    }
    // If this is an update scenario, save the old shareFile JSON configuration for rollback first
    if (isAppExist_) {
        hasOldShareFilesJsonSaved_ = false;
        oldShareFilesJson_.clear();
        ErrCode ret = SaveOldShareFilesForRollback(oldInfo);
        if (ret != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER, "Failed to save old shareFiles JSON for rollback, ret=%{public}d", ret);
            // Continue execution, save failure does not affect the update process
        }
    }
    // Iterate through all bundleInfos
    for (const auto &infoPair : newInfos) {
        const std::string &hapPath = infoPair.first;
        const InnerBundleInfo &bundleInfo = infoPair.second;
        const std::string &bundleName = bundleInfo.GetBundleName();

        LOG_D(BMS_TAG_INSTALLER, "Processing shareFiles for bundle=%{public}s, hapPath=%{public}s",
            bundleName.c_str(), hapPath.c_str());
        auto moduleInfos = bundleInfo.GetInnerModuleInfos();
        for (const auto &modulePair : moduleInfos) {
            const InnerModuleInfo &moduleInfo = modulePair.second;
            // Only process entry module
            if (!moduleInfo.isEntry) {
                LOG_D(BMS_TAG_INSTALLER, "skip non-entry module: %{public}s", moduleInfo.moduleName.c_str());
                continue;
            }
            ErrCode ret = ProcessModuleShareFiles(hapPath, moduleInfo, bundleName, oldInfo);
            if (ret != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "Failed to process shareFiles for bundle=%{public}s, ret=%{public}d",
                    bundleName.c_str(), ret);
                return ret;
            }
        }
    }
    LOG_D(BMS_TAG_INSTALLER, "ProcessBundleShareFiles end");
    return ERR_OK;
}

ErrCode BaseBundleInstaller::ProcessModuleShareFiles(const std::string &hapPath,
    const InnerModuleInfo &moduleInfo, const std::string &bundleName, const InnerBundleInfo &oldInfo)
{
    if (dataMgr_ == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "null dataMgr_");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    // Get shareFiles JSON content
    std::string shareFilesJson;
    ErrCode ret = dataMgr_->GetShareFilesJsonFromHap(hapPath, moduleInfo, shareFilesJson);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER,
            "Failed to get shareFiles json for bundle=%{public}s, module=%{public}s, ret=%{public}d",
            bundleName.c_str(), moduleInfo.moduleName.c_str(), ret);
        return ret;
    }
    if (isAppExist_) {
        // Update scenario: iterate through all installed instances
        return UpdateShareFileInfoForAllInstances(shareFilesJson, bundleName, oldInfo);
    } else {
        // New installation scenario: only set for current user
        int32_t result = ShareFileHelper::SetShareFileInfo(shareFilesJson, bundleName, userId_, accessTokenId_);
        if (result != 0) {
            LOG_W(BMS_TAG_INSTALLER,
                "SetShareFileInfo failed but continuing install, bundle=%{public}s, ret=%{public}d",
                bundleName.c_str(), result);
        }
        hasShareFilesProcessed_ = true;
        return ERR_OK;
    }
}

ErrCode BaseBundleInstaller::UpdateShareFileInfoForAllInstances(
    const std::string &shareFilesJson,
    const std::string &bundleName,
    const InnerBundleInfo &oldInfo)
{
    LOG_D(BMS_TAG_INSTALLER, "Update shareFileInfo for all instances of bundle=%{public}s",
        bundleName.c_str());
    int32_t failCount = 0;
    // Iterate through all users (multi-user + main app + clone apps)
    const auto &userInfos = oldInfo.GetInnerBundleUserInfos();
    for (const auto &[userIdKey, userInfo] : userInfos) {
        failCount += UpdateMultiUserInstances(shareFilesJson, bundleName, userInfo);
    }
    hasShareFilesProcessed_ = true;
    if (failCount > 0) {
        LOG_W(BMS_TAG_INSTALLER,
            "UpdateShareFileInfo completed with %{public}d failures but continuing update, bundle=%{public}s",
            failCount, bundleName.c_str());
    }
    return ERR_OK;
}

int32_t BaseBundleInstaller::UpdateMultiUserInstances(
    const std::string &shareFilesJson,
    const std::string &bundleName,
    const InnerBundleUserInfo &userInfo)
{
    int32_t failCount = 0;
    int32_t userId = userInfo.bundleUserInfo.userId;

    // 1. Update main app (appIndex = 0)
    uint32_t tokenId = userInfo.accessTokenId;
    int32_t ret = ShareFileHelper::UpdateShareFileInfo(
        shareFilesJson, bundleName, userId, tokenId);
    if (ret != 0) {
        LOG_E(BMS_TAG_INSTALLER,
            "Failed to update shareFiles for %{public}s, userId=%{public}d, ret=%{public}d",
            bundleName.c_str(), userId, ret);
        failCount++;
    }
    // 2. Iterate through the clone applications of this user (0 < appIndex <= 1000)
    for (const auto &[appIndexKey, cloneInfo] : userInfo.cloneInfos) {
        int32_t appIndex = cloneInfo.appIndex;
        uint32_t cloneTokenId = cloneInfo.accessTokenId;
        std::string cloneBundleName = BundleCloneCommonHelper::GetCloneBundleIdKey(bundleName, appIndex);

        ret = ShareFileHelper::UpdateShareFileInfo(
            shareFilesJson, cloneBundleName, userId, cloneTokenId);
        if (ret != 0) {
            LOG_E(BMS_TAG_INSTALLER,
                "Failed to update shareFiles for %{public}s, userId=%{public}d, ret=%{public}d",
                cloneBundleName.c_str(), userId, ret);
            failCount++;
        }
    }
    // 3. update cli sanbox shareFiles
    for (const auto &[appIndexKey, cliSandboxInfo] : userInfo.sandboxInfos) {
        int32_t appIndex = cliSandboxInfo.appIndex;
        uint32_t cliTokenId = cliSandboxInfo.accessTokenId;
        std::string cliBundleName = BundleCloneCommonHelper::GetCloneBundleIdKey(bundleName, appIndex);

        ret = ShareFileHelper::UpdateShareFileInfo(
            shareFilesJson, cliBundleName, userId, cliTokenId);
        if (ret != 0) {
            LOG_E(BMS_TAG_INSTALLER,
                "Failed to update shareFiles for %{public}s, userId=%{public}d, ret=%{public}d",
                cliBundleName.c_str(), userId, ret);
            failCount++;
        }
    }
    return failCount;
}

bool BaseBundleInstaller::HasEntryShareFiles(const InnerBundleInfo &bundleInfo)
{
    auto moduleInfos = bundleInfo.GetInnerModuleInfos();
    for (const auto &modulePair : moduleInfos) {
        const InnerModuleInfo &moduleInfo = modulePair.second;
        if (moduleInfo.isEntry && !moduleInfo.shareFiles.empty()) {
            return true;
        }
    }
    return false;
}

bool BaseBundleInstaller::ShouldProcessShareFiles(bool isAppExist,
    const std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    const InnerBundleInfo &oldInfo)
{
    // Check if any bundle in the new version has shareFiles configured
    bool newHasShareFiles = false;
    for (const auto &infoPair : newInfos) {
        if (HasEntryShareFiles(infoPair.second)) {
            newHasShareFiles = true;
            break;
        }
    }
    // New installation scenario: if the new version has no shareFiles configured, no processing is needed
    if (!isAppExist) {
        return newHasShareFiles;
    }
    // Update scenario: check if the old version has shareFiles configured
    bool oldHasShareFiles = HasEntryShareFiles(oldInfo);
    // If neither old nor new version has shareFiles configured, no processing is needed
    return newHasShareFiles || oldHasShareFiles;
}

ErrCode BaseBundleInstaller::SaveOldShareFilesForRollback(const InnerBundleInfo &oldBundleInfo)
{
    LOG_D(BMS_TAG_INSTALLER, "SaveOldShareFilesForRollback begin for bundle=%{public}s",
        oldBundleInfo.GetBundleName().c_str());
    // Iterate through modules of the installed app
    auto moduleInfos = oldBundleInfo.GetInnerModuleInfos();
    for (const auto &modulePair : moduleInfos) {
        const InnerModuleInfo &moduleInfo = modulePair.second;
        // Only process entry modules
        if (!moduleInfo.isEntry) {
            continue;
        }
        // Entry module has no shareFiles configured
        if (moduleInfo.shareFiles.empty()) {
            oldShareFilesJson_ = "";
            hasOldShareFilesJsonSaved_ = true;
            break;
        }
        // Read old JSON content from hapPath
        // The hap file has not been replaced yet, so old content can be read
        std::string oldJson;
        ErrCode ret = dataMgr_->GetShareFilesJsonFromHap(moduleInfo.hapPath, moduleInfo, oldJson);
        if (ret != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER,
                "Failed to get shareFiles JSON from hap for module=%{public}s, hapPath=%{public}s, ret=%{public}d",
                moduleInfo.moduleName.c_str(), moduleInfo.hapPath.c_str(), ret);
            return ret;
        }
        // Save old JSON configuration for rollback
        oldShareFilesJson_ = oldJson;
        hasOldShareFilesJsonSaved_ = true;
        LOG_D(BMS_TAG_INSTALLER,
            "Saved for rollback, module=%{public}s, hapPath=%{public}s, size=%{public}zu",
            moduleInfo.moduleName.c_str(), moduleInfo.hapPath.c_str(), oldJson.size());
        return ERR_OK;
    }
    LOG_D(BMS_TAG_INSTALLER, "SaveOldShareFilesForRollback end, no shareFiles config to save");
    return ERR_OK;
}

ErrCode BaseBundleInstaller::ProcessUninstallShareFiles(const InnerBundleInfo &info, int32_t userId)
{
    const std::string &bundleName = info.GetBundleName();
    auto moduleInfos = info.GetInnerModuleInfos();
    for (const auto &modulePair : moduleInfos) {
        const InnerModuleInfo &moduleInfo = modulePair.second;
        if (!moduleInfo.isEntry || moduleInfo.shareFiles.empty()) {
            continue;
        }
        // Clean up shareFiles for the current user's main app
        // No need to consider clones and sandbox here, as the pre-uninstall process will uninstall clones and sandbox
        const auto &userInfos = info.GetInnerBundleUserInfos();
        std::string userKey = bundleName + Constants::FILE_UNDERLINE + std::to_string(userId);
        auto it = userInfos.find(userKey);
        if (it != userInfos.end()) {
            const InnerBundleUserInfo &userInfo = it->second;
            int32_t ret = ShareFileHelper::UnsetShareFileInfo(
                userInfo.accessTokenId, bundleName, userId);
            if (ret != 0) {
                LOG_W(BMS_TAG_INSTALLER,
                    "UnsetShareFileInfo failed, bundle=%{public}s, userId=%{public}d, ret=%{public}d",
                    bundleName.c_str(), userId, ret);
            }
        } else {
            LOG_W(BMS_TAG_INSTALLER, "User %{public}d not found in bundle info", userId);
        }
        LOG_D(BMS_TAG_INSTALLER,
            "Successfully unset shareFiles for %{public}s, userId=%{public}d",
            bundleName.c_str(), userId);
        return ERR_OK;
    }
    // No entry module found
    LOG_D(BMS_TAG_INSTALLER,
        "unset shareFiles skip no-entry %{public}s, userId=%{public}d", bundleName.c_str(), userId);
    return ERR_OK;
}

void BaseBundleInstaller::RollbackShareFiles(const InnerBundleInfo &oldInfo)
{
    if (!hasShareFilesProcessed_) {
        LOG_D(BMS_TAG_INSTALLER, "shareFiles not processed, skip rollback");
        return;
    }
    int32_t failCount = 0;
    if (!isAppExist_) {
        // New installation failed: clean up shareFiles
        failCount = RollbackShareFilesForNewInstall();
    } else {
        // Update failed: restore old configuration
        failCount = RollbackShareFilesForUpdate(oldInfo);
    }
    if (failCount > 0) {
        LOG_W(BMS_TAG_INSTALLER,
            "Rollback: completed with %{public}d failures for bundle=%{public}s",
            failCount, bundleName_.c_str());
    }
    // Clear flags and saved old configuration
    hasOldShareFilesJsonSaved_ = false;
    hasShareFilesProcessed_ = false;
    oldShareFilesJson_.clear();
}

int32_t BaseBundleInstaller::RollbackShareFilesForNewInstall()
{
    LOG_I(BMS_TAG_INSTALLER, "Rollback: unset shareFileInfo for new install, bundle=%{public}s, userId=%{public}d",
        bundleName_.c_str(), userId_);
    int32_t ret = ShareFileHelper::UnsetShareFileInfo(accessTokenId_, bundleName_, userId_);
    if (ret != 0) {
        LOG_W(BMS_TAG_INSTALLER, "Rollback: failed to unset shareFileInfo, ret=%{public}d", ret);
        return 1;
    }
    LOG_I(BMS_TAG_INSTALLER, "Rollback: successfully unset shareFileInfo");
    return 0;
}

int32_t BaseBundleInstaller::RollbackShareFilesForUpdate(const InnerBundleInfo &oldInfo)
{
    if (!hasOldShareFilesJsonSaved_) {
        LOG_W(BMS_TAG_INSTALLER,
            "Rollback: no saved old shareFiles config to restore for bundle=%{public}s",
            bundleName_.c_str());
        return 0;
    }
    LOG_I(BMS_TAG_INSTALLER, "Rollback: restore old shareFileInfo for bundle=%{public}s",
        bundleName_.c_str());

    int32_t failCount = 0;
    // Iterate through all users' main apps and clone apps
    const auto &userInfos = oldInfo.GetInnerBundleUserInfos();
    for (const auto &[userIdKey, userInfo] : userInfos) {
        failCount += RollbackUserInstances(userInfo, oldInfo);
    }
    return failCount;
}

int32_t BaseBundleInstaller::RollbackUserInstances(const InnerBundleUserInfo &userInfo,
    const InnerBundleInfo &oldInfo)
{
    int32_t failCount = 0;
    int32_t userId = userInfo.bundleUserInfo.userId;
    // 1. Restore main app (appIndex = 0)
    uint32_t tokenId = userInfo.accessTokenId;
    int32_t ret = ShareFileHelper::UpdateShareFileInfo(
        oldShareFilesJson_, bundleName_, userId, tokenId);
    if (ret != 0) {
        LOG_W(BMS_TAG_INSTALLER,
            "Rollback: failed to restore for %{public}s userId=%{public}d, appIndex=0, ret=%{public}d",
            bundleName_.c_str(), userId, ret);
        failCount++;
    } else {
        LOG_I(BMS_TAG_INSTALLER,
            "Rollback: successfully restored for %{public}s userId=%{public}d, appIndex=0",
            bundleName_.c_str(), userId);
    }
    // 2. Restore clone apps (0 < appIndex <= 1000)
    for (const auto &[appIndexKey, cloneInfo] : userInfo.cloneInfos) {
        int32_t appIndex = cloneInfo.appIndex;
        uint32_t cloneTokenId = cloneInfo.accessTokenId;
        std::string cloneBundleName = BundleCloneCommonHelper::GetCloneBundleIdKey(bundleName_, appIndex);

        ret = ShareFileHelper::UpdateShareFileInfo(
            oldShareFilesJson_, cloneBundleName, userId, cloneTokenId);
        if (ret != 0) {
            LOG_W(BMS_TAG_INSTALLER,
                "Rollback: failed to restore for %{public}s userId=%{public}d, ret=%{public}d",
                cloneBundleName.c_str(), userId, ret);
            failCount++;
        } else {
            LOG_I(BMS_TAG_INSTALLER,
                "Rollback: successfully restored for %{public}s userId=%{public}d", cloneBundleName.c_str(), userId);
        }
    }
    // 3. update cli sanbox shareFiles
    for (const auto &[appIndexKey, cliSandboxInfo] : userInfo.sandboxInfos) {
        int32_t appIndex = cliSandboxInfo.appIndex;
        uint32_t cliTokenId = cliSandboxInfo.accessTokenId;
        std::string cliBundleName = BundleCloneCommonHelper::GetCloneBundleIdKey(bundleName_, appIndex);

        ret = ShareFileHelper::UpdateShareFileInfo(
            oldShareFilesJson_, cliBundleName, userId, cliTokenId);
        if (ret != 0) {
            LOG_W(BMS_TAG_INSTALLER,
                "Rollback: failed to restore shareFiles for %{public}s userId=%{public}d, ret=%{public}d",
                cliBundleName.c_str(), userId, ret);
            failCount++;
        } else {
            LOG_I(BMS_TAG_INSTALLER,
                "Rollback: restored shareFiles for %{public}s userId=%{public}d", cliBundleName.c_str(), userId);
        }
    }
    return failCount;
}

ErrCode BaseBundleInstaller::ExtractHnpFileDir(const std::string &cpuAbi,
    const std::map<std::string, std::string> &hnpPackageMap,
    bool isBundleUpdate, bool isModuleUpdate) const
{
    LOG_D(BMS_TAG_INSTALLER, "ExtractHnpFileDir begin");
    if (ServiceConstants::ABI_MAP.find(cpuAbi) == ServiceConstants::ABI_MAP.end()) {
        LOG_E(BMS_TAG_INSTALLER, "No support %{public}s abi", cpuAbi.c_str());
        return ERR_APPEXECFWK_NATIVE_HNP_EXTRACT_FAILED;
    }
    ExtractHnpFilesParam param;
    param.bundleName = GetEffectiveBundleName();
    param.moduleName = modulePackage_;
    param.srcPath = modulePath_;
    param.cpuAbi = cpuAbi;
    param.isBundleUpdate = isBundleUpdate;
    param.isModuleUpdate = isModuleUpdate;
    param.hnpPackageMap = hnpPackageMap;
    ErrCode ret = InstalldClient::GetInstance()->ExtractHnpFilesByScene(param);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "ExtractHnpFileDir ExtractHnpFilesByScene failed, error is %{public}d", ret);
        return ret;
    }
    LOG_D(BMS_TAG_INSTALLER, "ExtractHnpFileDir end");
    return ret;
}

// modulePath parameter unused; kept for ABI compatibility. Uses modulePath_ member instead.
ErrCode BaseBundleInstaller::ExtractArkNativeFile(InnerBundleInfo &info, const std::string &modulePath)
{
    if (!info.GetArkNativeFilePath().empty()) {
        LOG_D(BMS_TAG_INSTALLER, "Module %{public}s no need to extract an", modulePackage_.c_str());
        return ERR_OK;
    }

    std::string cpuAbi = info.GetArkNativeFileAbi();
    if (cpuAbi.empty()) {
        LOG_D(BMS_TAG_INSTALLER, "Module %{public}s no native file", modulePackage_.c_str());
        return ERR_OK;
    }

    if (ServiceConstants::ABI_MAP.find(cpuAbi) == ServiceConstants::ABI_MAP.end()) {
        LOG_E(BMS_TAG_INSTALLER, "No support %{public}s abi", cpuAbi.c_str());
        return ERR_APPEXECFWK_PARSE_AN_FAILED;
    }

    std::string arkNativeFilePath;
    arkNativeFilePath.append(ServiceConstants::ABI_MAP.at(cpuAbi)).append(ServiceConstants::PATH_SEPARATOR);
    LOG_D(BMS_TAG_INSTALLER, "Begin extract an modulePath: %{public}s cpuAbi: %{public}s",
        modulePath_.c_str(), cpuAbi.c_str());
    auto result = InstalldClient::GetInstance()->ExtractArkNative(
        info.GetBundleName(), modulePackage_, modulePath_, cpuAbi, false, false, userId_);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "extract files failed, error is %{public}d", result);
        return result;
    }

    info.SetArkNativeFilePath(arkNativeFilePath);
    return ERR_OK;
}

ErrCode BaseBundleInstaller::ExtractAllArkProfileFile(const InnerBundleInfo &oldInfo, bool checkRepeat)
{
    if (!oldInfo.GetIsNewVersion()) {
        return ERR_OK;
    }
    std::string bundleName = oldInfo.GetBundleName();
    LOG_I(BMS_TAG_INSTALLER, "Begin to ExtractAllArkProfileFile, bundleName : %{public}s", bundleName.c_str());
    const auto &innerModuleInfos = oldInfo.GetInnerModuleInfos();
    for (auto iter = innerModuleInfos.cbegin(); iter != innerModuleInfos.cend(); ++iter) {
        if (checkRepeat && installedModules_.find(iter->first) != installedModules_.end()) {
            continue;
        }

        ErrCode ret = CopyPgoFileToArkProfileDir(iter->second.name, iter->second.hapPath, bundleName, userId_);
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "fail to CopyPgoFileToArkProfileDir, error is %{public}d", ret);
            return ret;
        }
    }
    LOG_D(BMS_TAG_INSTALLER, "ExtractAllArkProfileFile succeed, bundleName : %{public}s", bundleName.c_str());
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CopyPgoFileToArkProfileDir(
    const std::string &moduleName,
    const std::string &modulePath,
    const std::string &bundleName,
    int32_t userId)
{
    ErrCode result = ERR_OK;
    auto it = pgoParams_.find(moduleName);
    if (it != pgoParams_.end()) {
        result = CopyPgoFile(moduleName, it->second, bundleName, userId);
    } else {
        result = ExtractArkProfileFile(modulePath, bundleName, moduleName, userId);
    }
    if (result != ERR_OK) {
        return result;
    }
    std::set<int32_t> userIds;
    if (!InitDataMgr() || !dataMgr_->GetInnerBundleInfoUsers(bundleName, userIds)) {
        LOG_W(BMS_TAG_INSTALLER, "get users failed");
        return ERR_OK;
    }
    for (const auto otherUserId : userIds) {
        if (otherUserId == userId) {
            continue;
        }
        if (it != pgoParams_.end()) {
            (void)CopyPgoFile(moduleName, it->second, bundleName, otherUserId);
        } else {
            (void)ExtractArkProfileFile(modulePath, bundleName, moduleName, otherUserId);
        }
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CopyPgoFile(
    const std::string &moduleName,
    const std::string &pgoPath,
    const std::string &bundleName,
    int32_t userId) const
{
    size_t lastSlash = pgoPath.find_last_of(ServiceConstants::PATH_SEPARATOR);
    if (lastSlash == std::string::npos || lastSlash == 0) {
        LOG_E(BMS_TAG_INSTALLER, "invalid pgoPath: %{public}s", pgoPath.c_str());
        return ERR_APPEXECFWK_INSTALL_COPY_HAP_FAILED;
    }
    std::string pgoFileName = pgoPath.substr(lastSlash + 1);
    size_t secondLastSlash = pgoPath.find_last_of(ServiceConstants::PATH_SEPARATOR, lastSlash - 1);
    if (secondLastSlash == std::string::npos) {
        LOG_E(BMS_TAG_INSTALLER, "invalid pgoPath format: %{public}s", pgoPath.c_str());
        return ERR_APPEXECFWK_INSTALL_COPY_HAP_FAILED;
    }
    std::string pgoFileDir = pgoPath.substr(secondLastSlash + 1, lastSlash - secondLastSlash - 1);
    if (pgoFileName.empty() || pgoFileDir.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "pgoFileName or pgoFileDir is empty, pgoPath: %{public}s", pgoPath.c_str());
        return ERR_APPEXECFWK_INSTALL_COPY_HAP_FAILED;
    }
    if (InstalldClient::GetInstance()->CopyPgoFile(
        bundleName, moduleName, pgoFileName, pgoFileDir, userId) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "copy pgo file failed, bundleName:%{public}s, moduleName:%{public}s",
            bundleName.c_str(), moduleName.c_str());
        return ERR_APPEXECFWK_INSTALL_COPY_HAP_FAILED;
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::ExtractArkProfileFile(
    const std::string &modulePath,
    const std::string &bundleName,
    const std::string &moduleName,
    int32_t userId) const
{
    LOG_D(BMS_TAG_INSTALLER, "Begin to extract ap file, modulePath : %{public}s",
        modulePath.c_str());
    auto result = InstalldClient::GetInstance()->ExtractArkProfile(bundleName, moduleName, modulePath, userId);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "extract ap files failed, error is %{public}d", result);
        return result;
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::DeleteOldArkNativeFile(const InnerBundleInfo &oldInfo)
{
    // TODO: Switch to effective name after the Ark Native/AOT cache creation and update cleanup paths
    // are consistently adapted for dual-mode isolation.
    const std::string &bundleName = oldInfo.GetBundleName();
    std::string targetPath;
    targetPath.append(ServiceConstants::HAP_ARK_CACHE_PATH).append(bundleName);
    auto result = InstalldClient::GetInstance()->RemoveDir(
        targetPath, BundleDirScene::REMOVE_AOT_ARK_CACHE_DIR, bundleName);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "fail to remove arkNativeFilePath %{public}s, error is %{public}d",
            targetPath.c_str(), result);
    }

    return result;
}

ErrCode BaseBundleInstaller::RemoveBundleAndDataDir(const InnerBundleInfo &info, bool isKeepData, const bool async)
{
    ErrCode result = ERR_OK;
    if (!isKeepData) {
        result = RemoveBundleDataDir(info, false, async);
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "fail to remove bundleData dir %{public}s, error is %{public}d",
                info.GetBundleName().c_str(), result);
            return result;
        }
    }
    // remove bundle dir
    result = RemoveBundleCodeDir(info, async);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "remove dir fail %{public}s error %{public}d", info.GetAppCodePath().c_str(), result);
        return result;
    }
    // dual-mode: skills dir uses the effective (prefixed) name; GetEffectiveBundleName(info) is info-driven
    // so it stays correct in the uninstall flow where dualModeBundleName_ is unset.
    RemoveAppSkillsDir(GetEffectiveBundleName(info));
    return result;
}

ErrCode BaseBundleInstaller::RemoveBundleCodeDir(const InnerBundleInfo &info, const bool async) const
{
    // process install exception mgr
    (void)DelayedSingleton<InstallExceptionMgr>::GetInstance()->HandleBundleExceptionInfo(
        GetEffectiveBundleName(info));
    auto result = InstalldClient::GetInstance()->RemoveDir(
        info.GetAppCodePath(), BundleDirScene::REMOVE_BUNDLE_CODE_DIR, GetEffectiveBundleName(info), async);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "fail to remove bundle code dir %{public}s, error is %{public}d",
            info.GetAppCodePath().c_str(), result);
    }
    return result;
}

ErrCode BaseBundleInstaller::RemoveBundleDataDir(
    const InnerBundleInfo &info, bool forException, const bool async)
{
    sysEventInfo_.startTime = BundleUtil::GetCurrentTimeMs();
    ErrCode result =
        InstalldClient::GetInstance()->RemoveBundleDataDir(GetEffectiveBundleName(info), userId_,
            info.GetApplicationBundleType() == BundleType::ATOMIC_SERVICE, async);
    InstallParam installParam;
    if (result >= APPEXECFWK_INSTALLD_ERR_OFFSET) {
        LOG_W(BMS_TAG_INSTALLER, "RemoveBundleDataDir failed %{public}d", result);
        SendBundleSystemEvent(
            info.GetBundleName(),
            BundleEventType::UNINSTALL,
            installParam,
            sysEventInfo_.preBundleScene,
            result);
    }

    if (forException) {
        result = InstalldClient::GetInstance()->RemoveExtensionDir(userId_, createExtensionDirs_);
    } else {
        auto extensionDirs = info.GetAllExtensionDirs();
        result = InstalldClient::GetInstance()->RemoveExtensionDir(userId_, extensionDirs);
    }
    if (result >= APPEXECFWK_INSTALLD_ERR_OFFSET) {
        LOG_E(BMS_TAG_INSTALLER, "fail to remove bundle extension dir, error is %{public}d", result);
        SendBundleSystemEvent(
            info.GetBundleName(),
            BundleEventType::UNINSTALL,
            installParam,
            sysEventInfo_.preBundleScene,
            result);
    }
    return ERR_OK;
}

void BaseBundleInstaller::RemoveEmptyDirs(const std::unordered_map<std::string, InnerBundleInfo> &infos,
    const bool isBundleUpdate) const
{
    for (const auto &item : infos) {
        const InnerBundleInfo &info = item.second;
        // dual-mode: code dir is created under the prefixed name (CreateBundleCodeDir), so empty-dir
        // cleanup must target the same prefixed path (and the +new- rotate dir inherits it too).
        std::string effectiveBundleName = GetEffectiveBundleName(info);
        std::string moduleDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR;
        if (isBundleUpdate) {
            moduleDir += ServiceConstants::BUNDLE_NEW_CODE_DIR;
        }
        moduleDir += effectiveBundleName + ServiceConstants::PATH_SEPARATOR + info.GetCurrentModulePackage();
        bool isDirEmpty = false;
        InstalldClient::GetInstance()->IsDirEmpty(moduleDir, isDirEmpty);
        if (isDirEmpty) {
            LOG_D(BMS_TAG_INSTALLER, "remove empty dir : %{public}s", moduleDir.c_str());
            InstalldClient::GetInstance()->RemoveDir(
                moduleDir, BundleDirScene::REMOVE_MODULE_DIR, effectiveBundleName);
        }
    }
}

std::string BaseBundleInstaller::GetModuleNames(const std::unordered_map<std::string, InnerBundleInfo> &infos) const
{
    if (infos.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "module info is empty");
        return Constants::EMPTY_STRING;
    }
    std::string moduleNames;
    for (const auto &item : infos) {
        moduleNames.append(item.second.GetCurrentModulePackage()).append(ServiceConstants::MODULE_NAME_SEPARATOR);
    }
    moduleNames.pop_back();
    LOG_D(BMS_TAG_INSTALLER, "moduleNames : %{public}s", moduleNames.c_str());
    return moduleNames;
}

ErrCode BaseBundleInstaller::RemoveModuleAndDataDir(
    const InnerBundleInfo &info, const std::string &modulePackage, int32_t userId, bool isKeepData) const
{
    LOG_D(BMS_TAG_INSTALLER, "RemoveModuleAndDataDir with package name %{public}s", modulePackage.c_str());
    // dual-mode: module/hap paths are already prefixed in info (CreateBundleCodeDir stores the prefixed
    // appCodePath), so align the bundleName identifier too. Use IsDualModeCloneApp() rather than
    // dualModeBundleName_ because this runs in both update (2740) and uninstall (6597) flows, where
    // the member may be unset on the uninstall installer instance.
    std::string effectiveBundleName = GetEffectiveBundleName(info);
    auto moduleDir = info.GetModuleDir(modulePackage);
    auto result = RemoveModuleDir(moduleDir, effectiveBundleName);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "fail to remove module dir, error is %{public}d", result);
        return result;
    }

    // remove hap
    result = RemoveModuleDir(GetHapPath(info, info.GetModuleName(modulePackage)), effectiveBundleName);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "fail to remove module hap, error is %{public}d", result);
        return result;
    }
    std::string moduleName = info.GetModuleName(modulePackage);
    // dual-mode: reuse the effectiveBundleName computed above for both the skills dir and the
    // DeleteSkillDescriptions key (data layer aligned to effective name).
    RemoveAppSkillsDir(effectiveBundleName, moduleName);
    auto manager = SkillsDescriptionManager::GetInstance();
    if (manager != nullptr) {
        result = manager->DeleteSkillDescriptions(effectiveBundleName, moduleName);
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "delete app skills descriptions failed, bundle=%{public}s, "
                "module=%{public}s, ret=%{public}d", info.GetBundleName().c_str(), moduleName.c_str(), result);
        }
    }
    LOG_D(BMS_TAG_INSTALLER, "RemoveModuleAndDataDir successfully");
    return ERR_OK;
}

ErrCode BaseBundleInstaller::RemoveModuleDir(const std::string &modulePath, const std::string &bundleName) const
{
    LOG_D(BMS_TAG_INSTALLER, "module dir %{public}s to be removed", modulePath.c_str());
    return InstalldClient::GetInstance()->RemoveDir(modulePath, BundleDirScene::REMOVE_MODULE_DIR, bundleName);
}

ErrCode BaseBundleInstaller::ExtractModuleFiles(const InnerBundleInfo &info,
    const std::string &modulePath, const std::string &nativeLibraryPath,
    const std::string &cpuAbi, int32_t installMode)
{
    LOG_D(BMS_TAG_INSTALLER, "extract module to %{public}s", modulePath.c_str());
    std::string moduleBuildHash;
    info.GetModuleBuildHash(info.GetCurModuleName(), moduleBuildHash);
    auto hasBuildHash = !moduleBuildHash.empty();
    auto needFakeDecompression = info.IsFakeDecompressionEnable() &&
                                 BundleUtil::IsSoSupportFakeDecompression(info.GetBundleName(), info.GetIsKeepAlive(),
                                     modulePath_, hasBuildHash);
    auto isSystemApp = info.IsSystemApp();

    LOG_D(BMS_TAG_INSTALLER,
        "ExtractModuleFiles, nativeLibraryPath:%{public}s modulePath:%{public}s installMode:%{public}d "
        "needFakeDecompression:%{public}d hasBuildHash:%{public}d",
        nativeLibraryPath.c_str(), modulePath.c_str(), installMode, needFakeDecompression, hasBuildHash);

    // Stream install: sink constructed src path as hapCopySubDir + hapFileName.
    // Pre-install/OTA: modulePath_ is an external hap path and cannot be inferred, keep as hapSrcPath.
    std::string hapCopySubDir;
    std::string hapFileName;
    std::string hapSrcPath;
    std::string prefixPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::SECURITY_STREAM_INSTALL_PATH + ServiceConstants::PATH_SEPARATOR;
    if (modulePath_.size() > prefixPath.size() &&
        modulePath_.compare(0, prefixPath.size(), prefixPath) == 0) {
        std::string suffix = modulePath_.substr(prefixPath.size());
        auto pos = suffix.rfind(ServiceConstants::PATH_SEPARATOR);
        if (pos != std::string::npos && pos + 1 < suffix.size()) {
            hapCopySubDir = suffix.substr(0, pos);
            hapFileName = suffix.substr(pos + 1);
        } else {
            hapSrcPath = modulePath_;
        }
    } else {
        hapSrcPath = modulePath_;
    }

    HapModuleExtractParam param;
    param.bundleName = GetEffectiveBundleName(info);
    param.moduleName = modulePackage_;
    param.hapCopySubDir = hapCopySubDir;
    param.hapFileName = hapFileName;
    param.nativeLibraryPath = nativeLibraryPath;
    param.cpuAbi = cpuAbi;
    param.installMode = installMode;
    param.needFakeDecompression = needFakeDecompression;
    param.isSystemApp = isSystemApp;
    param.hapSrcPath = hapSrcPath;
    param.hasBuildHash = hasBuildHash;

    auto result = InstalldClient::GetInstance()->ExtractHapModuleFiles(param);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "extract module files failed, error is %{public}d", result);
        return result;
    }
    sysEventInfo_.isSoFakeDecompression = sysEventInfo_.isSoFakeDecompression || needFakeDecompression;

    return ERR_OK;
}

ErrCode BaseBundleInstaller::RenameModuleDir(const InnerBundleInfo &info) const
{
    auto moduleDir = info.GetAppCodePath() + ServiceConstants::PATH_SEPARATOR + info.GetCurrentModulePackage();
    LOG_D(BMS_TAG_INSTALLER, "rename module to %{public}s", moduleDir.c_str());
    auto result = InstalldClient::GetInstance()->RenameModuleDir(
        moduleDir + ServiceConstants::TMP_SUFFIX, moduleDir, info.GetBundleName(), BundleDirScene::BUNDLE_CODE_DIR);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "rename module dir failed, error is %{public}d", result);
        return result;
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckSysCap(const std::vector<std::string> &bundlePaths)
{
    return bundleInstallChecker_->CheckSysCap(bundlePaths);
}

ErrCode BaseBundleInstaller::CheckMultipleHapsSignInfo(
    const std::vector<std::string> &bundlePaths,
    const InstallParam &installParam,
    std::vector<Security::Verify::HapVerifyResult>& hapVerifyRes)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    // The key is set only by BMS at the install IPC entry after the ATM permission check.
    bool skipResign = installParam.parameters.find(
        ServiceConstants::BMS_PARA_SKIP_ENTERPRISE_RESIGN_VERIFY) != installParam.parameters.end();
    ErrCode errCode = ERR_OK;
    spmSession_ = BundleSpmManager::InstallSession::CheckSignAndInitSession(
        userId_, bundlePaths, installParam.isPreInstallApp, *bundleInstallChecker_, errCode, true,
        skipResign);
    if (errCode != ERR_OK) {
        return errCode;
    }
    spmSession_.GetHapVerifyResults(hapVerifyRes);
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckSideloadSignTimeValidity(
    const std::vector<std::string> &bundlePaths,
    std::vector<Security::Verify::HapVerifyResult> &hapVerifyRes)
{
    // For sideload (developer_id) distribution apps, verify the HAP signing time
    // falls within the provision validity period [notBefore, notAfter]. A package
    // signed outside its profile validity window must be rejected; reuse the
    // signature-verification failure error code for the violation.
    for (size_t i = 0; i < hapVerifyRes.size() && i < bundlePaths.size(); i++) {
        Security::Verify::ProvisionInfo provisionInfo = hapVerifyRes[i].GetProvisionInfo();
        if (provisionInfo.distributionType != Security::Verify::AppDistType::DEVELOPER) {
            continue;
        }
        int64_t signTime = 0;
        ErrCode signTimeRet = BundleVerifyMgr::GetHapSignTime(bundlePaths[i], signTime);
        if (signTimeRet != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER,
                "get sideload hap sign time failed, bundlePath: %{public}s, ret: %{public}d",
                bundlePaths[i].c_str(), signTimeRet);
            return ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE;
        }
        const Security::Verify::Validity &validity = provisionInfo.validity;
        if (signTime < validity.notBefore || signTime > validity.notAfter) {
            LOG_E(BMS_TAG_INSTALLER,
                "sideload hap sign time not in validity period, signTime: %{public}lld, "
                "notBefore: %{public}lld, notAfter: %{public}lld, bundlePath: %{public}s",
                static_cast<long long>(signTime), static_cast<long long>(validity.notBefore),
                static_cast<long long>(validity.notAfter), bundlePaths[i].c_str());
            return ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE;
        }
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckShellInstall(std::vector<Security::Verify::HapVerifyResult> &hapVerifyRes)
{
#ifdef X86_EMULATOR_MODE
    return CheckShellInstallForEmulator(hapVerifyRes);
#else
    if (!IsShellOrDevAssistant() || hapVerifyRes.empty()) {
        return ERR_OK;
    }
    Security::Verify::ProvisionInfo provisionInfo = hapVerifyRes.begin()->GetProvisionInfo();
    if (provisionInfo.distributionType == Security::Verify::AppDistType::APP_GALLERY &&
        provisionInfo.type == Security::Verify::ProvisionType::RELEASE && !IsRdDevice()) {
        return ERR_APPEXECFWK_INSTALL_RELEASE_BUNDLE_NOT_ALLOWED_FOR_SHELL;
    }
    return ERR_OK;
#endif
}

#ifdef X86_EMULATOR_MODE
ErrCode BaseBundleInstaller::CheckShellInstallForEmulator(std::vector<Security::Verify::HapVerifyResult> &hapVerifyRes)
{
    if (hapVerifyRes.empty()) {
        return ERR_OK;
    }
    Security::Verify::ProvisionInfo provisionInfo = hapVerifyRes.begin()->GetProvisionInfo();
    if (provisionInfo.distributionType != Security::Verify::AppDistType::APP_GALLERY ||
        provisionInfo.type != Security::Verify::ProvisionType::RELEASE) {
        return ERR_OK;
    }
#ifdef BUILD_VARIANT_USER
    if (sysEventInfo_.callingUid == ServiceConstants::SHELL_UID ||
        sysEventInfo_.callingUid == Constants::ROOT_UID) {
        return ERR_APPEXECFWK_INSTALL_RELEASE_BUNDLE_NOT_ALLOWED_FOR_SHELL;
    }
#else
    if (sysEventInfo_.callingUid == ServiceConstants::SHELL_UID && !IsRdDevice()) {
        return ERR_APPEXECFWK_INSTALL_RELEASE_BUNDLE_NOT_ALLOWED_FOR_SHELL;
    }
#endif
    return ERR_OK;
}
#endif

ErrCode BaseBundleInstaller::ParseHapFiles(
    const std::vector<std::string> &bundlePaths,
    const InstallParam &installParam,
    const Constants::AppType appType,
    std::vector<Security::Verify::HapVerifyResult> &hapVerifyRes,
    std::unordered_map<std::string, InnerBundleInfo> &infos, bool isLargeInstall)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    InstallCheckParam checkParam;
    checkParam.isLargeInstall = isLargeInstall;
    checkParam.isPreInstallApp = installParam.isPreInstallApp;
    checkParam.crowdtestDeadline = installParam.crowdtestDeadline;
    checkParam.specifiedDistributionType = installParam.specifiedDistributionType;
    checkParam.appType = appType;
    checkParam.removable = installParam.removable;
    checkParam.isInstalledForAllUser = installParam.IsEnterpriseForAllUser();
    ErrCode ret = bundleInstallChecker_->ParseHapFiles(
        bundlePaths, checkParam, hapVerifyRes, infos);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "parse hap file failed due to errorCode : %{public}d", ret);
        return ret;
    }
    if (!infos.empty()) {
        bundleType_ = infos.begin()->second.GetApplicationBundleType();
    }
    isContainEntry_ = bundleInstallChecker_->IsContainEntry();
    /* At this place, hapVerifyRes cannot be empty and unnecessary to check it */
    isEnterpriseBundle_ = bundleInstallChecker_->CheckEnterpriseBundle(hapVerifyRes[0]);
    isInternaltestingBundle_ = bundleInstallChecker_->CheckInternaltestingBundle(hapVerifyRes[0]);
    appIdentifier_ = (hapVerifyRes[0].GetProvisionInfo().type == Security::Verify::ProvisionType::DEBUG) ?
        DEBUG_APP_IDENTIFIER : hapVerifyRes[0].GetProvisionInfo().bundleInfo.appIdentifier;
    bundleAppIdentifier_ = hapVerifyRes[0].GetProvisionInfo().bundleInfo.appIdentifier;
    SetAppDistributionType(infos);
    if (appDistributionType_ == Constants::APP_DISTRIBUTION_TYPE_DEVELOPER) {
        if (bundleType_ != BundleType::APP) {
            LOG_E(BMS_TAG_INSTALLER, "developer_id bundle type error");
            return ERR_APPEXECFWK_INSTALL_DEVELOPER_ID_BUNDLE_NOT_ALLOWED;
        }
        if (infos.empty()) {
            LOG_E(BMS_TAG_INSTALLER, "infos empty");
            return ERR_APPEXECFWK_INSTALL_DEVELOPER_ID_BUNDLE_NOT_ALLOWED;
        }
        auto appApiVersion = infos.begin()->second.GetBaseApplicationInfo()
            .apiTargetVersion % Constants::BASE_API_VERSION;
        auto systemApiVersion = GetSdkApiVersion();
        if (appApiVersion < MIN_DEVELOPER_ID_API_VERSION || systemApiVersion < MIN_DEVELOPER_ID_API_VERSION) {
            LOG_E(BMS_TAG_INSTALLER, "developer_id bundle api version %{public}d %{public}d lower than %{public}d",
               appApiVersion, systemApiVersion, MIN_DEVELOPER_ID_API_VERSION);
            return ERR_APPEXECFWK_INSTALL_DEVELOPER_ID_BUNDLE_NOT_ALLOWED;
        }
        isSideloadApp_ = true;
        if (installParam.parameters.find(Constants::NOTARIZATION_CREDENTIAL_STATUS_KEY)
            != installParam.parameters.end()) {
            int32_t notarizationCredentialStatus = installParam.GetNotarizationCredentialStatus();
            for (auto &info : infos) {
                info.second.SetNotarizationCredentialStatus(notarizationCredentialStatus);
            }
        }
    }
    for (auto &info : infos) {
        info.second.SetCompressedPreload(installParam.compressedPreload);
    }
    UpdateExtensionSandboxInfo(infos, hapVerifyRes);

    // Set deviceModeDistributionPolicy + isDualModeCloneApp from installParam to InnerBundleInfo for dual-mode devices.
    // Dual-mode different-package is restricted to system apps; non-system apps are rejected with a dedicated error.
    ret = SetDualModeAppInfo(installParam, infos);
    CHECK_RESULT(ret, "set dual mode app info failed %{public}d");

    return ret;
}

void BaseBundleInstaller::FillDualModeEventFields(const InstallParam &installParam,
    NotifyBundleEvents &installRes)
{
    // === DUAL_MODE: Fill extended event fields ===
    if (DualModeHelper::IsDualModeDevice()) {
        DeviceModeDistributionPolicy effectivePolicy = GetEffectiveDualModePolicy(installParam);
        installRes.deviceModeDistributionPolicy = effectivePolicy;
        installRes.currentMode = DualModeHelper::GetSysMode();
        installRes.appSandboxPolicy = ComputeCurrentAppSandboxPolicy(effectivePolicy);
        installRes.beforeDeviceModeDistributionPolicy = beforeDeviceModeDistributionPolicy_;
        installRes.beforeAppSandboxPolicy = beforeAppSandboxPolicy_;
        if (!dualModeBundleName_.empty()) {
            installRes.appIndex = ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
        }
    }
    // === DUAL_MODE END ===
}

void BaseBundleInstaller::FillDualModeSysEventFields(BundleEventType bundleEventType,
    const InstallParam &installParam)
{
    // === DUAL_MODE: Fill mode fields on the HiSysEvent info ===
    // Same contract as the common-event counterpart FillDualModeEventFields: non-dual-mode devices
    // reset the fields to the non-dual-mode defaults (currentMode=-1 marks the event as coming from
    // a non-dual-mode device; the policy resets to UNSPECIFIED(0), matching the EventInfo default)
    // so a reused installer instance never leaks a previous dual-mode report. On a dual-mode device
    // CURRENT_MODE (0=tablet/1=2in1) plus DEVICE_MODE_DISTRIBUTION_POLICY plus APP_INDEX
    // (DUAL_MODE_CLONE_APP_INDEX=10000 for the secondary clone variant, out of the clone-app range
    // 1~1000) distinguish the same-name-different-package app's primary/secondary package body.
    // Recover keeps the record-resolved policy filled by GetInstallEventInfo before this call.
    DeviceModeDistributionPolicy recordPolicy =
        static_cast<DeviceModeDistributionPolicy>(sysEventInfo_.deviceModeDistributionPolicy);
    sysEventInfo_.appIndex = Constants::INITIAL_APP_INDEX;
    sysEventInfo_.currentMode = -1;
    sysEventInfo_.deviceModeDistributionPolicy =
        static_cast<int32_t>(DeviceModeDistributionPolicy::UNSPECIFIED);
    if (!DualModeHelper::IsDualModeDevice()) {
        return;
    }
    sysEventInfo_.currentMode = DualModeHelper::GetSysMode();
    // Uninstall requests normally carry an UNSPECIFIED policy; use the value captured from
    // oldInfo by SaveDualModeUninstallEventFields instead of deriving it from InstallParam.
    // Recover requests normally carry one too; keep the record-resolved value instead (callers
    // that do carry a policy, e.g. UninstallAndRecover, still win).
    DeviceModeDistributionPolicy effectivePolicy = (bundleEventType == BundleEventType::UNINSTALL)
        ? uninstallDeviceModeDistributionPolicy_
        : GetEffectiveDualModePolicy(installParam);
    if (bundleEventType == BundleEventType::RECOVER &&
        effectivePolicy == DeviceModeDistributionPolicy::UNSPECIFIED) {
        effectivePolicy = recordPolicy;
    }
    sysEventInfo_.deviceModeDistributionPolicy = static_cast<int32_t>(effectivePolicy);
    if (!dualModeBundleName_.empty()) {
        sysEventInfo_.appIndex = ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
    }
    // === DUAL_MODE END ===
}

AppSandboxPolicy BaseBundleInstaller::ComputeCurrentAppSandboxPolicy(DeviceModeDistributionPolicy newPolicy) const
{
    // Sticky isolation (Sync-27): once an app is isolated, an update keeps it isolated regardless of the
    // new policy; otherwise (shared before, or fresh-install default SHARED) derive from the new policy.
    if (beforeAppSandboxPolicy_ == AppSandboxPolicy::ISOLATED_SANDBOX) {
        return AppSandboxPolicy::ISOLATED_SANDBOX;
    }
    return DualModeHelper::IsDiffPackageCategory(newPolicy)
        ? AppSandboxPolicy::ISOLATED_SANDBOX
        : AppSandboxPolicy::SHARED_SANDBOX;
}

DeviceModeDistributionPolicy BaseBundleInstaller::GetEffectiveDualModePolicy(
    const InstallParam &installParam) const
{
    // Caller-set policy (OTA / secondary fan-out pass) wins; otherwise use the value resolved by
    // ResolveDualModePolicy on this pass (UNSPECIFIED when not resolved / non-dual-mode).
    return (installParam.deviceModeDistributionPolicy == DeviceModeDistributionPolicy::UNSPECIFIED
        && installParam.isPreInstallApp)
        ? resolvedDeviceModeDistributionPolicy_
        : installParam.deviceModeDistributionPolicy;
}

bool BaseBundleInstaller::ShouldUseDualModeCloneName(const InstallParam &installParam) const
{
    if (!DualModeHelper::IsDualModeDevice()) {
        return false;
    }
    // Preinstall fan-out drives clone naming explicitly via dualModeInstallRole_, independent of the
    // current device mode (the primary pass always keeps the original name even in secondary mode).
    if (dualModeInstallRole_ == DualModeInstallRole::SECONDARY) {
        return true;
    }
    if (dualModeInstallRole_ == DualModeInstallRole::PRIMARY) {
        return false;
    }
    return DualModeHelper::NeedDualModeHandle(GetEffectiveDualModePolicy(installParam));
}

bool BaseBundleInstaller::IsCrossModeInstall() const
{
    // Cross-mode: the package being installed belongs to the mode that is NOT the current device mode,
    // so it must be stored hidden in tempBundleInfos_ (moved to bundleInfos_ on mode switch).
    if (!DualModeHelper::IsDualModeDevice()) {
        return false;
    }
    // Different-package fan-out: dualModeInstallRole_ identifies the package's mode (PRIMARY/SECONDARY).
    if (dualModeInstallRole_ != DualModeInstallRole::NONE) {
        bool packageSecondary = (dualModeInstallRole_ == DualModeInstallRole::SECONDARY);
        return packageSecondary != DualModeHelper::IsSecondaryMode();
    }
    // MAIN_ONLY / SUB_ONLY single-mode apps: cross-mode storage follows the current mode's
    // persisted policy set — the same source as the boot policy-driven classification
    // (ClassifyDualModeAppsByPolicyNoLock hides policies not in the set), so the install
    // placement survives the next reboot unchanged. The set displays this policy type ->
    // visible (bundleInfos_); otherwise -> hidden (tempBundleInfos_).
    // resolvedDeviceModeDistributionPolicy_ is set by ResolveDualModePolicy from ERMS.
    DeviceModeDistributionPolicy policy = resolvedDeviceModeDistributionPolicy_;
    if (policy == DeviceModeDistributionPolicy::MAIN_ONLY ||
        policy == DeviceModeDistributionPolicy::SUB_ONLY) {
        return !DualModeHelper::IsPolicyVisibleInCurrentMode(policy);
    }
    return false;
}

bool BaseBundleInstaller::AdoptHiddenSingleModeInfo(InnerBundleInfo &oldInfo,
    const InstallParam &installParam)
{
    // OTA installs re-apply the stored policy themselves after install (UpdateBundleInfoPolicy)
    // and carry their own cross-mode handling (forceCrossModeOTAInstall); keep them untouched.
    if (installParam.isOTA || otaInstall_) {
        return false;
    }
    // Only for a dual-mode device, when the bundle was not found in the current-mode map and this
    // pass is not itself a cross-mode install (crossModeFetchTruth_ captured at fetch).
    if (!DualModeHelper::IsDualModeDevice() || isAppExist_ || crossModeFetchTruth_ ||
        dataMgr_ == nullptr || bundleName_.empty()) {
        return false;
    }
    InnerBundleInfo hiddenInfo;
    if (!dataMgr_->FetchTempBundleInfo(bundleName_, hiddenInfo) ||
        !DualModeHelper::IsSingleModePolicy(hiddenInfo.GetDeviceModeDistributionPolicy())) {
        return false;
    }
    // Move the hidden record to bundleInfos_ first: the whole update path (MarkInstallFinish
    // commit, resource/data-group updates, rollback restores) addresses bundleInfos_ with
    // crossModeFetchTruth_ == false, exactly like a normal same-mode update. A non-clone record
    // shares the same DB key on both sides, so the commit overwrites the old row in place.
    if (!dataMgr_->MoveTempBundleInfoToCurrent(bundleName_)) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLER, "Dual mode: move hidden record of %{public}s to current map failed",
            bundleName_.c_str());
        return false;
    }
    oldInfo = hiddenInfo;
    isAppExist_ = true;
    tempInfo_.SetTempBundleInfo(oldInfo);
    LOG_I(BMS_TAG_INSTALLER, "Dual mode: adopt hidden single-mode record (policy %{public}d) of "
        "%{public}s as old info for same-name install",
        static_cast<int32_t>(hiddenInfo.GetDeviceModeDistributionPolicy()), bundleName_.c_str());
    return true;
}

void BaseBundleInstaller::RestoreAdoptedHiddenRecord()
{
    // Failure-path companion of AdoptHiddenSingleModeInfo: put the adopted record back to its
    // pre-install placement (tempBundleInfos_) and keep it ENABLED while hidden — EnableBundle
    // only addresses bundleInfos_, and stateGuard (destructs after this guard) skips its
    // EnableBundle call for the adopted case.
    if (dataMgr_ == nullptr || bundleName_.empty()) {
        return;
    }
    if (!dataMgr_->MoveBundleInfoToTemp(bundleName_)) {
        LOG_W(BMS_TAG_INSTALLER, "Dual mode: move %{public}s back to tempBundleInfos_ failed on "
            "install rollback", bundleName_.c_str());
        return;
    }
    dataMgr_->EnableTempBundleInfo(bundleName_);
}

bool BaseBundleInstaller::ComputeToTempBundle(const InnerBundleInfo &oldInfo)
{
    if (!DualModeHelper::IsDualModeDevice()) {
        return false;
    }
    DeviceModeDistributionPolicy oldPolicy = oldInfo.GetDeviceModeDistributionPolicy();
    if (DualModeHelper::IsDiffPackageCategory(oldPolicy)) {
        // Different-package: clone/primary variant routing (4-case truth table).
        return oldInfo.IsDualModeCloneApp()
            ? !DualModeHelper::IsSecondaryMode()
            : DualModeHelper::IsSecondaryMode();
    }
    if (oldPolicy == DeviceModeDistributionPolicy::MAIN_ONLY ||
        oldPolicy == DeviceModeDistributionPolicy::SUB_ONLY) {
        // Single-mode: to-temp follows the current mode's persisted policy set (the same
        // source as IsCrossModeInstall and the boot policy-driven classification), not the
        // raw mode shape: the set does not display this policy type -> hidden in temp.
        return !DualModeHelper::IsPolicyVisibleInCurrentMode(oldPolicy);
    }
    return false;
}

void BaseBundleInstaller::InitDualModeBundleName(const InstallParam &installParam)
{
    // === DUAL_MODE: Handle bundle name prefix for secondary mode different-package apps ===
    // Set dualModeBundleName_ early so that GetEffectiveBundleName() works correctly
    // in all subsequent operations (CreateBundleCodeDir, RenameModuleDir, etc.)
    // OTA/pre-install retry with forceDualModeCloneInstall: ResolveDualModePolicy is skipped for
    // OTA (isOTA gates its call), so set the role here to enable both clone naming
    // (ShouldUseDualModeCloneName) and cross-mode storage detection (IsCrossModeInstall).
    if (installParam.forceDualModeCloneInstall && dualModeInstallRole_ == DualModeInstallRole::NONE) {
        dualModeInstallRole_ = DualModeInstallRole::SECONDARY;
    }
    if (ShouldUseDualModeCloneName(installParam)) {
        dualModeBundleName_ = DualModeHelper::GetDualModeBundleName(bundleName_);
        LOG_I(BMS_TAG_INSTALLER, "Dual mode install: original=%{public}s -> prefixed=%{public}s "
            "policy=%{public}d isDiffPackage=%{public}d",
            bundleName_.c_str(), dualModeBundleName_.c_str(),
            static_cast<int32_t>(GetEffectiveDualModePolicy(installParam)),
            DualModeHelper::IsDiffPackageCategory(GetEffectiveDualModePolicy(installParam)));
    } else {
        dualModeBundleName_.clear();
    }
}

void BaseBundleInstaller::InitDualModeBundleName(const InnerBundleInfo &bundleInfo)
{
    bundleName_ = bundleInfo.GetBundleName();
    dualModeBundleName_ = bundleInfo.IsDualModeCloneApp()
        ? DualModeHelper::GetDualModeBundleName(bundleInfo.GetBundleName())
        : Constants::EMPTY_STRING;
    // Mirror the install-side log (InitDualModeBundleName(InstallParam)): make the
    // original-name -> clone-name routing visible for uninstall/recover flows, with the
    // policy and diff-package marker so logs show which modes the app displays in.
    if (!dualModeBundleName_.empty()) {
        LOG_I(BMS_TAG_INSTALLER, "Dual mode uninstall/recover: original=%{public}s -> prefixed=%{public}s "
            "policy=%{public}d isDiffPackage=%{public}d appIndex=%{public}d",
            bundleName_.c_str(), dualModeBundleName_.c_str(),
            static_cast<int32_t>(bundleInfo.GetDeviceModeDistributionPolicy()),
            DualModeHelper::IsDiffPackageCategory(bundleInfo.GetDeviceModeDistributionPolicy()),
            bundleInfo.GetAppIndex());
    }
}

void BaseBundleInstaller::SaveDualModeUninstallEventFields(const InnerBundleInfo &bundleInfo)
{
    uninstallDeviceModeDistributionPolicy_ = bundleInfo.GetDeviceModeDistributionPolicy();
    uninstallAppSandboxPolicy_ = bundleInfo.GetAppSandboxPolicy();
    uninstallAppIndex_ = bundleInfo.GetAppIndex();
}

void BaseBundleInstaller::FillDualModeUninstallEventFields(NotifyBundleEvents &uninstallRes) const
{
    if (DualModeHelper::IsDualModeDevice()) {
        uninstallRes.deviceModeDistributionPolicy = uninstallDeviceModeDistributionPolicy_;
        uninstallRes.currentMode = DualModeHelper::GetSysMode();
        uninstallRes.appSandboxPolicy = uninstallAppSandboxPolicy_;
        uninstallRes.appIndex = uninstallAppIndex_;
    }
}

ErrCode BaseBundleInstaller::SetDualModeAppInfo(const InstallParam &installParam,
    std::unordered_map<std::string, InnerBundleInfo> &infos)
{
    if (!DualModeHelper::IsDualModeDevice() || infos.empty()) {
        return ERR_OK;
    }
    DeviceModeDistributionPolicy effectivePolicy = GetEffectiveDualModePolicy(installParam);
    // Validate deviceModeDistributionPolicy is within valid enum range [0, 8] before persisting
    int32_t policyValue = static_cast<int32_t>(effectivePolicy);
    if (policyValue < static_cast<int32_t>(DeviceModeDistributionPolicy::UNSPECIFIED) ||
        policyValue > static_cast<int32_t>(DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE)) {
        APP_LOGE("Dual mode: invalid deviceModeDistributionPolicy value %{public}d", policyValue);
        return ERR_APPEXECFWK_INSTALL_PARAM_ERROR;
    }

    // MAIN_ONLY / SUB_ONLY are mode-exclusive policies: the app belongs to the "other" mode when
    // the current mode doesn't match. Normal installs reject this (the app wouldn't be visible after
    // install). Pre-install must install both modes' apps regardless of the current boot mode —
    // cross-mode storage (IsCrossModeInstall + tempBundleInfos_) handles hiding the other-mode
    // variant until a mode switch makes it visible.
    bool isSecondary = DualModeHelper::IsSecondaryMode();
    if (!installParam.isPreInstallApp &&
        ((policyValue == static_cast<int32_t>(DeviceModeDistributionPolicy::MAIN_ONLY) && isSecondary) ||
        (policyValue == static_cast<int32_t>(DeviceModeDistributionPolicy::SUB_ONLY) && !isSecondary))) {
        APP_LOGE("Dual mode: policy %{public}d is mode-exclusive and not supported in current mode "
            "(isSecondary=%{public}d)", policyValue, isSecondary);
        return ERR_APPEXECFWK_INSTALL_DUAL_MODE_POLICY_NOT_SUPPORTED;
    }

    bool isPreDiffPackage = false;
    std::string bundleName = (infos.begin()->second).GetBundleName();
    if (IsPreInstallDiffPackage(bundleName)) {
        isPreDiffPackage = true;
    }
    if (!installParam.isOTA && isSecondary && DualModeHelper::IsDiffPackageCategory(effectivePolicy) &&
        !isPreDiffPackage) {
        APP_LOGE("Dual mode: policy %{public}d is mode-exclusive and not supported second mode "
            "(isSecondary=%{public}d), bundle:%{public}s", effectivePolicy, isSecondary, bundleName.c_str());
        return ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT;
    }

    // OTA/pre-install retry with forceDualModeCloneInstall: ResolveDualModePolicy is skipped for
    // OTA (isOTA gates its call), and InitDualModeBundleName runs after ParseHapFiles. Set the
    // role here so ShouldUseDualModeCloneName returns true and IsDualModeCloneApp is set on the
    // info — without this, AddInnerBundleInfo would look up installStates_ by the original name
    // instead of the clone key and fail ("bundle is not installed").
    if (installParam.forceDualModeCloneInstall && dualModeInstallRole_ == DualModeInstallRole::NONE) {
        dualModeInstallRole_ = DualModeInstallRole::SECONDARY;
    }
    bool isCloneApp = ShouldUseDualModeCloneName(installParam);
    for (auto &infoPair : infos) {
        InnerBundleInfo &info = infoPair.second;
        info.SetDeviceModeDistributionPolicy(effectivePolicy);
        if (isCloneApp) {
            info.SetDualModeCloneApp(true);
            info.SetAppIndex(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
        }
        // Persist the current sandbox policy (sticky-isolation rule) so a later update can read it as the
        // before-value; same computation as FillDualModeEventFields broadcast (Sync-27).
        info.SetAppSandboxPolicy(ComputeCurrentAppSandboxPolicy(effectivePolicy));
        LOG_D(BMS_TAG_INSTALLER, "Dual mode: set deviceModeDistributionPolicy=%{public}d isCloneApp=%{public}d "
            "appSandboxPolicy=%{public}d for bundle=%{public}s",
            effectivePolicy, isCloneApp,
            static_cast<int32_t>(info.GetAppSandboxPolicy()), info.GetBundleName().c_str());
    }
    return ERR_OK;
}

void BaseBundleInstaller::ResolveDualModePolicy(const std::vector<std::string> &inBundlePaths,
    std::vector<std::string> &bundlePaths,
    const InstallParam &installParam,
    std::vector<Security::Verify::HapVerifyResult> &hapVerifyResults)
{
    // Reset per-pass dual-mode state so stale values from a previous pass do not leak.
    dualModeInstallRole_ = DualModeInstallRole::NONE;
    resolvedDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::UNSPECIFIED;
    dualModeErmsCache_ = DualModeErmsCache{};

    if (!DualModeHelper::IsDualModeDevice()) {
        return;
    }
    // Secondary fan-out pass: policy already set by SystemBundleInstaller, haps already pre-selected.
    if (installParam.forceDualModeCloneInstall) {
        dualModeInstallRole_ = DualModeInstallRole::SECONDARY;
        return;
    }
    // Caller pre-set the policy (e.g. user-100 install via the PreInstallBundleInfo's stored policy,
    // or MAIN_ONLY/SUB_ONLY re-install passing hap file paths): honor it so IsCrossModeInstall() can
    // decide cross-mode storage without re-querying ERMS. No role change (no clone naming) — MAIN_ONLY/
    // SUB_ONLY are single-package apps keyed by the original name.
    if (installParam.deviceModeDistributionPolicy != DeviceModeDistributionPolicy::UNSPECIFIED) {
        resolvedDeviceModeDistributionPolicy_ = installParam.deviceModeDistributionPolicy;
        return;
    }
    // ERMS split is a preinstall concern: the input is a preset directory containing both modes' haps.
    // OTA re-install passes explicit hap file paths (not a directory), so it skips ERMS and keeps the
    // original (non-dual-mode) install behavior.
    if (!installParam.isPreInstallApp || hapVerifyResults.empty() || inBundlePaths.empty()) {
        return;
    }
    struct stat st;
    if (stat(inBundlePaths[0].c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        return;
    }

    const Security::Verify::ProvisionInfo &provisionInfo = hapVerifyResults[0].GetProvisionInfo();
    const std::string &bundleName = provisionInfo.bundleInfo.bundleName;
    const std::string &bundleDir = inBundlePaths[0];
    std::string appDistributionType = Constants::APP_DISTRIBUTION_TYPE_NONE;
    auto typeIter = APP_DISTRIBUTION_TYPE_MAPS.find(provisionInfo.distributionType);
    if (typeIter != APP_DISTRIBUTION_TYPE_MAPS.end()) {
        appDistributionType = typeIter->second;
    }

    int32_t policy = static_cast<int32_t>(DeviceModeDistributionPolicy::UNSPECIFIED);
    std::map<std::string, std::vector<std::string>> modeHapMap;
    if (!DualModeHelper::GetDeviceModelDistributionPolicy(
            bundleName, bundleDir, appDistributionType, policy, modeHapMap)) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLER, "ERMS query failed, fallback to single-bundle install for %{public}s",
            bundleName.c_str());
        return;
    }
    DeviceModeDistributionPolicy distPolicy = static_cast<DeviceModeDistributionPolicy>(policy);
    resolvedDeviceModeDistributionPolicy_ = distPolicy;
    dualModeErmsCache_.policy = distPolicy;
    dualModeErmsCache_.bundleName = bundleName;

    if (!DualModeHelper::IsDiffPackageCategory(distPolicy) || modeHapMap.empty()) {
        // Same package or no per-mode split: install the whole directory as one bundle.
        return;
    }

    dualModeErmsCache_.isDifferentPackage = true;
    dualModeInstallRole_ = DualModeInstallRole::PRIMARY;
    // modeHapMap values are hap *file names* relative to the preset directory. Form absolute paths by
    // concatenating the parent directory (bundleDir) with each file name, then classify them into the
    // primary set (deviceType whose mode value equals the device main mode) and the secondary set.
    auto joinPath = [](const std::string &dir, const std::string &name) -> std::string {
        if (dir.empty() || dir.back() == '/') {
            return dir + name;
        }
        return dir + "/" + name;
    };
    int32_t mainmode = DualModeHelper::GetMainmode();
    std::vector<std::string> primaryAbsolutePaths;
    for (const auto &entry : modeHapMap) {
        bool isPrimary = (DualModeHelper::MapDeviceTypeToMode(entry.first) == mainmode);
        for (const auto &name : entry.second) {
            std::string absPath = joinPath(bundleDir, name);
            if (isPrimary) {
                primaryAbsolutePaths.push_back(absPath);
            } else {
                dualModeErmsCache_.secondaryHaps.push_back(absPath);
            }
        }
    }
    if (primaryAbsolutePaths.empty()) {
        // Could not identify the primary set; degrade to installing the whole directory.
        LOG_W(BMS_TAG_INSTALLER, "primary hap set not found, fallback to single-bundle install for %{public}s",
            bundleName.c_str());
        dualModeInstallRole_ = DualModeInstallRole::NONE;
        dualModeErmsCache_.isDifferentPackage = false;
        return;
    }
    // bundlePaths here is the CheckFilePath-expanded + :1665-verified hap list, and hapVerifyResults is
    // index-aligned with it. To install only the primary haps WITHOUT re-verifying, pick the primary
    // subset from this already-verified pair by matching the constructed absolute paths. The
    // secondary-mode absolute paths are already cached above for the SystemBundleInstaller fan-out.
    std::unordered_set<std::string> primaryAbsoluteSet(primaryAbsolutePaths.begin(),
        primaryAbsolutePaths.end());
    std::vector<std::string> primaryPaths;
    std::vector<Security::Verify::HapVerifyResult> primaryVerifyResults;
    for (size_t i = 0; i < bundlePaths.size() && i < hapVerifyResults.size(); ++i) {
        if (primaryAbsoluteSet.count(bundlePaths[i]) != 0) {
            primaryPaths.push_back(bundlePaths[i]);
            primaryVerifyResults.push_back(hapVerifyResults[i]);
        }
    }
    if (primaryPaths.empty()) {
        LOG_W(BMS_TAG_INSTALLER, "primary haps not matched in bundlePaths, fallback for %{public}s",
            bundleName.c_str());
        dualModeInstallRole_ = DualModeInstallRole::NONE;
        dualModeErmsCache_.isDifferentPackage = false;
        return;
    }
    bundlePaths = primaryPaths;
    hapVerifyResults = primaryVerifyResults;
    LOG_I(BMS_TAG_INSTALLER, "Dual mode different-package: primary=%{public}zu haps, secondary=%{public}zu haps "
        "for %{public}s", primaryPaths.size(), dualModeErmsCache_.secondaryHaps.size(), bundleName.c_str());
    return;
}

ErrCode BaseBundleInstaller::CheckDualModeCategoryConsistency(const InnerBundleInfo &oldInfo,
    const InstallParam &installParam)
{
    if (!DualModeHelper::IsDualModeDevice() || !isAppExist_) {
        return ERR_OK;
    }
    bool oldIsDiffPackage = DualModeHelper::IsDiffPackageCategory(oldInfo.GetDeviceModeDistributionPolicy());
    bool newIsDiffPackage = DualModeHelper::IsDiffPackageCategory(GetEffectiveDualModePolicy(installParam));
    if (installParam.isOTA && !oldIsDiffPackage) {
        return ERR_OK;
    }

    if (!installParam.isOTA && !DualModeHelper::IsSingleModePolicy(oldInfo.GetDeviceModeDistributionPolicy()) &&
        !DualModeHelper::IsSingleModePolicy(GetEffectiveDualModePolicy(installParam))) {
        if (IsPreInstallDiffPackage(bundleName_) && !newIsDiffPackage) {
            APP_LOGE("Dual mode: cannot change different-package to same-package apps "
                "(bundle=%{public}s, oldPolicy=%{public}d, newPolicy=%{public}d)",
                bundleName_.c_str(),
                static_cast<int32_t>(oldInfo.GetDeviceModeDistributionPolicy()),
                static_cast<int32_t>(GetEffectiveDualModePolicy(installParam)));
            return ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT;
        }
        return ERR_OK;
    }

    // Different-package <-> non-different-package transitions are not allowed
    if (oldIsDiffPackage != newIsDiffPackage) {
        APP_LOGE("Dual mode: cannot change between different-package and non-different-package apps");
        return ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT;
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckDualModeCategoryConsistencyInTemp(const InstallParam &installParam)
{
    if (!DualModeHelper::IsDualModeDevice() || isAppExist_) {
        return ERR_OK;
    }
    // Cross-mode consistency: tempBundleInfos_ holds the other-mode variant of the same bundleName
    // (only different-package apps are classified there). If it exists, its deviceModeDistributionPolicy
    // must agree with the current install on diff-package-ness; a diff-package <-> non-diff-package
    // mismatch is rejected. Complements
    // CheckDualModeCategoryConsistency (which checks the current-mode bundleInfos_ entry via oldInfo).
    InnerBundleInfo tempInfo;
    if (!dataMgr_->FetchTempBundleInfo(bundleName_, tempInfo)) {
        return ERR_OK;
    }
    if (installParam.isOTA) {
        return ERR_OK;
    }
    bool existingIsDiffPackage = DualModeHelper::IsDiffPackageCategory(tempInfo.GetDeviceModeDistributionPolicy());
    bool newIsDiffPackage = DualModeHelper::IsDiffPackageCategory(GetEffectiveDualModePolicy(installParam));
    if (existingIsDiffPackage != newIsDiffPackage) {
        APP_LOGE("Dual mode: cross-map category mismatch in tempBundleInfos_ for bundle %{public}s, "
                 "cannot change between different-package and non-different-package apps", bundleName_.c_str());
        return ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT;
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckArkTSMode(const std::unordered_map<std::string, InnerBundleInfo> &newInfos)
{
    if (newInfos.empty()) {
        LOG_W(BMS_TAG_INSTALLER, "newInfos is empty");
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    if (newInfos.begin()->second.GetApplicationBundleType() != BundleType::ATOMIC_SERVICE) {
        return ERR_OK;
    }
    auto needControl = std::any_of(newInfos.begin(), newInfos.end(),
        [](const auto &item) {
            return std::any_of(item.second.GetInnerModuleInfos().begin(),
                item.second.GetInnerModuleInfos().end(),
                [](const auto &moduleItem) {
                    return moduleItem.second.moduleArkTSMode != Constants::ARKTS_MODE_DYNAMIC;
                });
        });
    if (needControl) {
        LOG_W(BMS_TAG_INSTALLER, "atomicService is not dynamic -n:%{public}s",
            newInfos.begin()->second.GetBundleName().c_str());
        return ERR_APPEXECFWK_INSTALL_NOT_SUPPORT_STATIC_ATOMIC_SERVICE;
    }
    return ERR_OK;
}

void BaseBundleInstaller::UpdateExtensionSandboxInfo(std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    const std::vector<Security::Verify::HapVerifyResult> &hapVerifyRes)
{
    if (newInfos.empty() || hapVerifyRes.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "innerBundleInfo map or hapVerifyRes is empty");
        return;
    }
    Security::Verify::ProvisionInfo provisionInfo = hapVerifyRes.begin()->GetProvisionInfo();
    auto dataGroupGids = provisionInfo.bundleInfo.dataGroupIds;
    std::vector<std::string> typeList;
    ErrCode res = InstalldClient::GetInstance()->GetExtensionSandboxTypeList(typeList);
    if (res != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "GetExtensionSandboxTypeList failed %{public}d", res);
    }
    for (auto &item : newInfos) {
        item.second.UpdateExtensionSandboxInfo(typeList);
        auto innerBundleInfo = item.second;
        auto extensionInfoMap = innerBundleInfo.GetInnerExtensionInfos();
        for (auto iter = extensionInfoMap.begin(); iter != extensionInfoMap.end(); iter++) {
            if (!iter->second.needCreateSandbox) {
                continue;
            }
            std::string key = iter->second.bundleName + "." + iter->second.moduleName + "." +  iter->second.name;

            std::vector<std::string> validGroupIds;
            GetValidDataGroupIds(iter->second.dataGroupIds, dataGroupGids, validGroupIds);
            LOG_I(BMS_TAG_INSTALLER, "extension %{public}s need to create dir on user %{public}d",
                iter->second.name.c_str(), userId_);
            item.second.UpdateExtensionDataGroupInfo(key, validGroupIds);
        }
    }
}

void BaseBundleInstaller::GetValidDataGroupIds(const std::vector<std::string> &extensionDataGroupIds,
    const std::vector<std::string> &bundleDataGroupIds, std::vector<std::string> &validGroupIds) const
{
    for (const std::string &dataGroupId : extensionDataGroupIds) {
        if (std::find(bundleDataGroupIds.begin(), bundleDataGroupIds.end(), dataGroupId) != bundleDataGroupIds.end()) {
            validGroupIds.emplace_back(dataGroupId);
        }
        LOG_I(BMS_TAG_INSTALLER, "dataGroupId %{public}s is invalid", dataGroupId.c_str());
    }
}

void BaseBundleInstaller::GetExtensionDirsChange(std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    const InnerBundleInfo &oldInfo)
{
    GetCreateExtensionDirs(newInfos);
    GetRemoveExtensionDirs(newInfos, oldInfo);
}

void BaseBundleInstaller::CreateExtensionDataDir(InnerBundleInfo &info) const
{
    if (createExtensionDirs_.empty()) {
        return;
    }
    InnerBundleUserInfo newInnerBundleUserInfo;
    if (!info.GetInnerBundleUserInfo(userId_, newInnerBundleUserInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "bundle(%{public}s) get user(%{public}d) failed",
            info.GetBundleName().c_str(), userId_);
        return;
    }
    CreateDirParam createDirParam;
    createDirParam.bundleName = GetEffectiveBundleName(info);  // dual-mode: use prefixed name for directories
    createDirParam.userId = userId_;
    createDirParam.uid = newInnerBundleUserInfo.uid;
    createDirParam.gid = newInnerBundleUserInfo.uid;
    createDirParam.apl = info.GetAppPrivilegeLevel();
    createDirParam.isPreInstallApp = info.IsPreInstallApp();
    createDirParam.debug = info.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
    createDirParam.extensionDirs.assign(createExtensionDirs_.begin(), createExtensionDirs_.end());

    auto result = InstalldClient::GetInstance()->CreateExtensionDataDir(createDirParam);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "fail to create bundle extension data dir, error is %{public}d", result);
    }
}

bool BaseBundleInstaller::UpdateExtensionDirsApl(const std::vector<std::string> &updateExtensionDirs,
    const InnerBundleInfo &info) const
{
    if (updateExtensionDirs.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "bundle(%{public}s):no extensiondirs need to update selinux apl",
            info.GetBundleName().c_str());
        return false;
    }
    if (dataMgr_ == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "dataMgr_ is nullptr");
        return false;
    }
    bool res = true;
    std::set<int32_t> currentUserIds = dataMgr_->GetAllUser();
    for (int32_t user : currentUserIds) {
        InnerBundleUserInfo newInnerBundleUserInfo;
        if (!info.GetInnerBundleUserInfo(user, newInnerBundleUserInfo)) {
            continue;
        }

        CreateDirParam createDirParam;
        createDirParam.bundleName = info.GetBundleName();
        createDirParam.userId = user;
        createDirParam.uid = newInnerBundleUserInfo.uid;
        createDirParam.gid = newInnerBundleUserInfo.uid;
        createDirParam.apl = info.GetAppPrivilegeLevel();
        createDirParam.isPreInstallApp = info.IsPreInstallApp();
        createDirParam.debug = info.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
        createDirParam.extensionDirs.assign(updateExtensionDirs.begin(), updateExtensionDirs.end());
        auto result = InstalldClient::GetInstance()->SetDirsApl(createDirParam, true);
        if (result != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER, "fail for bundle(%{public}s) in user(%{public}d), error:%{public}d",
                info.GetBundleName().c_str(), user, result);
            res = false;
        }
    }
    return res;
}

void BaseBundleInstaller::GenerateNewUserDataGroupInfos(InnerBundleInfo &info, bool toTempBundle) const
{
    if (dataMgr_ == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "dataMgr_ is nullptr");
        return;
    }
    dataMgr_->GenerateNewUserDataGroupInfos(info.GetBundleName(), userId_, toTempBundle);
}

void BaseBundleInstaller::GetCreateExtensionDirs(std::unordered_map<std::string, InnerBundleInfo> &newInfos)
{
    for (auto &item : newInfos) {
        auto innerBundleInfo = item.second;
        auto moduleName = innerBundleInfo.GetCurModuleName();
        auto extensionDirSet = innerBundleInfo.GetAllExtensionDirsInSpecifiedModule(moduleName);
        for (const std::string &dir : extensionDirSet) {
            newExtensionDirs_.emplace_back(dir);
            bool dirExist = false;
            auto result = InstalldClient::GetInstance()->IsExistExtensionDir(userId_, dir, dirExist);
            if (result != ERR_OK || !dirExist) {
                LOG_I(BMS_TAG_INSTALLER, "dir: %{public}s need to be created", dir.c_str());
                createExtensionDirs_.emplace_back(dir);
            }
        }
    }
}

void BaseBundleInstaller::GetRemoveExtensionDirs(
    std::unordered_map<std::string, InnerBundleInfo> &newInfos, const InnerBundleInfo &oldInfo)
{
    if (newInfos.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "newInfos is empty");
        return;
    }
    if (!isAppExist_) {
        // Install it for the first time
        return;
    }
    std::vector<std::string> oldModuleNames;
    const auto &innerBundleInfo = newInfos.begin()->second;
    oldInfo.GetModuleNames(oldModuleNames);
    if (innerBundleInfo.GetVersionCode() != oldInfo.GetVersionCode()) {
        std::set<std::string> newModules;
        for (const auto &item : newInfos) {
            std::vector<std::string> curModules;
            item.second.GetModuleNames(curModules);
            newModules.insert(curModules.begin(), curModules.end());
        }
        for (const std::string &oldModuleName : oldModuleNames) {
            if (newModules.find(oldModuleName) == newModules.end()) {
                // module does not exist in the later version, so it's extension dir needs to be removed
                const auto oldExtensionDirs = oldInfo.GetAllExtensionDirsInSpecifiedModule(oldModuleName);
                LOG_I(BMS_TAG_INSTALLER, "Dirs size %{public}zu need to be removed", oldExtensionDirs.size());
                std::copy(oldExtensionDirs.begin(), oldExtensionDirs.end(), std::back_inserter(removeExtensionDirs_));
            }
        }
    }
    for (const auto& item : newInfos) {
        std::string modulePackage = item.second.GetCurModuleName();
        if (!oldInfo.FindModule(modulePackage)) {
            // install a new module
            continue;
        }
        // update a existed module
        auto oldDirList = oldInfo.GetAllExtensionDirsInSpecifiedModule(
            oldInfo.GetModuleNameByPackage(modulePackage));
        for (const std::string &oldDir : oldDirList) {
            if (std::find(newExtensionDirs_.begin(), newExtensionDirs_.end(), oldDir) == newExtensionDirs_.end()) {
                LOG_I(BMS_TAG_INSTALLER, "dir %{public}s need to be removed", oldDir.c_str());
                removeExtensionDirs_.emplace_back(oldDir);
            }
        }
    }
}

void BaseBundleInstaller::RemoveCreatedExtensionDirsForException() const
{
    if (createExtensionDirs_.empty()) {
        LOG_D(BMS_TAG_INSTALLER, "no need to remove extension sandbox dir");
        return;
    }
    if (InstalldClient::GetInstance()->RemoveExtensionDir(userId_, createExtensionDirs_) != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER, "remove created extension sandbox dir failed");
    }
}

void BaseBundleInstaller::RemoveOldExtensionDirs() const
{
    if (removeExtensionDirs_.empty()) {
        LOG_D(BMS_TAG_INSTALLER, "no need to remove old extension sandbox dir");
        return;
    }
    auto result = InstalldClient::GetInstance()->RemoveExtensionDir(userId_, removeExtensionDirs_);
    if (result != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER, "remove old extension sandbox dir failed");
    }
}

std::string BaseBundleInstaller::GetCloneInstallSource(
    const std::string &originalInstallSource, const std::string &callingBundleName) const
{
    if (originalInstallSource == ServiceConstants::INSTALL_SOURCE_PREINSTALL ||
        originalInstallSource == ServiceConstants::INSTALL_SOURCE_OTA ||
        originalInstallSource == ServiceConstants::INSTALL_SOURCE_RECOVERY ||
        originalInstallSource == INSTALL_SOURCE_UNKNOWN) {
        LOG_NOFUNC_I(BMS_TAG_INSTALLER, "clone install source: %{public}s -> %{public}s",
            callingBundleName.c_str(), originalInstallSource.c_str());
        return std::string(ServiceConstants::INSTALL_SOURCE_PREFIX) +
            callingBundleName + "+" + originalInstallSource;
    }

    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLER, "dataMgr is nullptr, return calling bundle name");
        return callingBundleName;
    }

    // Verify original install source bundle is installed
    InnerBundleInfo innerBundleInfo;
    if (!dataMgr->FetchInnerBundleInfo(originalInstallSource, innerBundleInfo)) {
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "original install source bundle not installed: %{public}s",
            originalInstallSource.c_str());
        return callingBundleName;
    }

    // Verify original install source bundle is a system app
    if (!innerBundleInfo.IsSystemApp()) {
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "original install source bundle is not system app: %{public}s",
            originalInstallSource.c_str());
        return callingBundleName;
    }

    // Format: +installSource:callingBundleName+originalInstallSource
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "clone install source: %{public}s -> %{public}s",
        callingBundleName.c_str(), originalInstallSource.c_str());
    return std::string(ServiceConstants::INSTALL_SOURCE_PREFIX) + callingBundleName + "+" + originalInstallSource;
}

std::string BaseBundleInstaller::GetInstallSource(const InstallParam &installParam) const
{
    if (installParam.isPreInstallApp) {
        switch (installParam.preinstallSourceFlag) {
            case ApplicationInfoFlag::FLAG_BOOT_INSTALLED:
                return ServiceConstants::INSTALL_SOURCE_PREINSTALL;
            case ApplicationInfoFlag::FLAG_OTA_INSTALLED:
                return ServiceConstants::INSTALL_SOURCE_OTA;
            case ApplicationInfoFlag::FLAG_RECOVER_INSTALLED:
                return ServiceConstants::INSTALL_SOURCE_RECOVERY;
            default:
                return ServiceConstants::INSTALL_SOURCE_PREINSTALL;
        }
    }
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_I(BMS_TAG_INSTALLER, "dataMgr is nullptr return unknown");
        return INSTALL_SOURCE_UNKNOWN;
    }
    std::string callingBundleName;
    ErrCode ret = dataMgr->GetNameForUid(sysEventInfo_.callingUid, callingBundleName);
    if (ret != ERR_OK) {
        LOG_I(BMS_TAG_INSTALLER, "get bundle name failed return unknown");
        return INSTALL_SOURCE_UNKNOWN;
    }

    auto item = installParam.parameters.find(ServiceConstants::BMS_PARA_ORIGINAL_INSTALL_SOURCE);
    if (item != installParam.parameters.end() && !item->second.empty()) {
        return GetCloneInstallSource(item->second, callingBundleName);
    }

    return callingBundleName;
}

void BaseBundleInstaller::SetApplicationFlagsAndInstallSource(
    std::unordered_map<std::string, InnerBundleInfo> &infos, const InstallParam &installParam) const
{
    std::string installSource = GetInstallSource(installParam);
    for (auto &info : infos) {
        info.second.SetApplicationFlags(installParam.preinstallSourceFlag);
        info.second.SetInstallSource(installSource);
    }
}

void BaseBundleInstaller::SetAppDistributionType(const std::unordered_map<std::string, InnerBundleInfo> &infos)
{
    if (infos.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "infos is empty");
        return;
    }
    appDistributionType_ = infos.begin()->second.GetAppDistributionType();
}

void BaseBundleInstaller::UpdateDeveloperIdAndOdid(
    std::unordered_map<std::string, InnerBundleInfo> &infos,
    const std::vector<Security::Verify::HapVerifyResult> &hapVerifyRes) const
{
    if (hapVerifyRes.size() < infos.size() || infos.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "hapVerifyRes size less than infos size or infos is empty");
        return;
    }
    std::shared_ptr<BundleDataMgr> dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "Get dataMgr shared_ptr nullptr");
        return;
    }

    std::string developerId = hapVerifyRes[0].GetProvisionInfo().bundleInfo.developerId;
    if (developerId.empty()) {
        developerId = hapVerifyRes[0].GetProvisionInfo().bundleInfo.bundleName;
    }

    if (!isAppExist_) {
        for (auto &item : infos) {	 
            item.second.UpdateDeveloperId(developerId);	 
        }
        return;
    }
    std::string odid;
    dataMgr->GenerateOdid(developerId, odid);
    for (auto &item : infos) {
        item.second.UpdateOdid(developerId, odid);
    }
}

void BaseBundleInstaller::GetDataGroupIds(const std::vector<Security::Verify::HapVerifyResult> &hapVerifyRes,
    std::unordered_set<std::string> &groupIds)
{
    for (uint32_t i = 0; i < hapVerifyRes.size(); ++i) {
        Security::Verify::ProvisionInfo provisionInfo = hapVerifyRes[i].GetProvisionInfo();
        auto dataGroupGids = provisionInfo.bundleInfo.dataGroupIds;
        if (dataGroupGids.empty()) {
            continue;
        }
        for (const std::string &id : dataGroupGids) {
            groupIds.insert(id);
        }
    }
}

ErrCode BaseBundleInstaller::CheckInstallCondition(
    std::vector<Security::Verify::HapVerifyResult> &hapVerifyRes,
    std::unordered_map<std::string, InnerBundleInfo> &infos, ErrCode checkSysCapRes)
{
    ErrCode ret;
    if (checkSysCapRes != ERR_OK) {
        ret = bundleInstallChecker_->CheckDeviceType(infos, checkSysCapRes);
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "CheckDeviceType failed due to errorCode : %{public}d", ret);
            return ERR_APPEXECFWK_INSTALL_SYSCAP_FAILED_AND_DEVICE_TYPE_ERROR;
        }
    }
    ret = bundleInstallChecker_->CheckIsolationMode(infos);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "CheckIsolationMode failed due to errorCode : %{public}d", ret);
        return ret;
    }
    ret = bundleInstallChecker_->CheckHspInstallCondition(hapVerifyRes, callerToken_);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "CheckInstallCondition failed due to errorCode : %{public}d", ret);
        return ret;
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckHapBinInstallCondition(const std::unordered_map<std::string,
    InnerBundleInfo> &infos) const
{
    for (const auto &infoPair : infos) {
        const InnerBundleInfo &info = infoPair.second;
        auto innerModuleInfos = info.GetInnerModuleInfos();
        for (const auto &modulePair : innerModuleInfos) {
            const InnerModuleInfo &moduleInfo = modulePair.second;
            if (moduleInfo.executableBinaryPaths.empty()) {
                continue;
            }
            if (!moduleInfo.compressNativeLibs || !OHOS::system::GetBoolParameter(
                ServiceConstants::HAP_BIN_INSTALL_ENABLE, false)) {
                LOG_E(BMS_TAG_INSTALLER, "hap bin install condition check failed for module %{public}s",
                    moduleInfo.name.c_str());
                return ERR_APPEXECFWK_INSTALL_FAILED_CHECK_BIN_FILE_FAILED;
            }
        }
    }
    return ERR_OK;
}

std::vector<std::pair<std::string, PermissionControlMode>> BaseBundleInstaller::GetBinFilePaths(
    const InnerBundleInfo &info, const std::string &nativeLibraryPath) const
{
    std::vector<std::pair<std::string, PermissionControlMode>> binFilePaths;
    if (nativeLibraryPath.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "nativeLibraryPath is empty");
        return binFilePaths;
    }
    std::string prefix = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        GetEffectiveBundleName() + ServiceConstants::PATH_SEPARATOR + nativeLibraryPath;
    if (prefix.back() != ServiceConstants::FILE_SEPARATOR_CHAR) {
        prefix += ServiceConstants::FILE_SEPARATOR_CHAR;
    }
    auto innerModuleInfos = info.GetInnerModuleInfos();
    std::string cpuAbi = info.GetCpuAbi();
    std::string libsPrefix = ServiceConstants::LIBS + cpuAbi + ServiceConstants::PATH_SEPARATOR;
    for (const auto &modulePair : innerModuleInfos) {
        const InnerModuleInfo &moduleInfo = modulePair.second;
        const auto &executableBinaryPaths = moduleInfo.executableBinaryPaths;
        for (const auto &executableBinaryPath : executableBinaryPaths) {
            if (executableBinaryPath.path.find("..") != std::string::npos) {
                continue;
            }
            std::string binPath = executableBinaryPath.path;
            if (binPath.find(libsPrefix) != 0) {
                continue;
            }
            binPath = binPath.substr(libsPrefix.length());
            std::string absolutePath = prefix + binPath;
            binFilePaths.emplace_back(absolutePath, executableBinaryPath.permissionControlMode);
            LOG_D(BMS_TAG_INSTALLER,
                "GetBinFilePaths path=%{private}s permissionControlMode=%{public}d",
                absolutePath.c_str(),
                static_cast<int32_t>(executableBinaryPath.permissionControlMode));
        }
    }
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "binFilePaths size: %{public}zu", binFilePaths.size());
    return binFilePaths;
}

ErrCode BaseBundleInstaller::ProcessBinFiles(
    const std::unordered_map<std::string, InnerBundleInfo> &infos,
    const InnerBundleInfo *oldInfo) const
{
    if (infos.empty()) {
        return ERR_OK;
    }
    std::vector<std::string> binFilePaths;
    std::vector<int32_t> permissionControlModes;
    for (const auto &infoPair : infos) {
        const InnerBundleInfo &info = infoPair.second;
        std::string cpuAbi;
        std::string nativeLibraryPath;
        info.FetchNativeSoAttrs(info.GetCurrentModulePackage(), cpuAbi, nativeLibraryPath);
        auto pathsWithMode = GetBinFilePaths(info, nativeLibraryPath);
        for (const auto &item : pathsWithMode) {
            binFilePaths.push_back(item.first);
            permissionControlModes.push_back(static_cast<int32_t>(item.second));
        }
    }
    if (binFilePaths.empty()) {
        LOG_D(BMS_TAG_INSTALLER, "binFilePaths is empty");
        return ERR_OK;
    }
    std::string bundleName = GetEffectiveBundleName();
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "ProcessBinFiles start -n %{public}s", bundleName.c_str());
    VerifyBinParam verifyBinParam;
    verifyBinParam.bundleName = bundleName;
    verifyBinParam.appIdentifier = appIdentifier_;
    verifyBinParam.userId = userId_;
    verifyBinParam.binFilePaths = binFilePaths;
    verifyBinParam.permissionControlModes = permissionControlModes;
    // The provision type of all input HAPs has been checked for consistency.
    verifyBinParam.isDebug = infos.begin()->second.GetAppProvisionType() == Constants::APP_PROVISION_TYPE_DEBUG;
    spmSession_.FillVerifyBinParam(verifyBinParam);
    // Terminal-state union: the bitmap is idempotent per permission, so
    // feeding each module's list in turn is enough. On module add/update
    // infos only covers the install batch, so union in the retained
    // modules' requested permissions from oldInfo first — excluding the
    // modules this batch replaces, so a shrinking module update does not
    // keep its removed permission bits. When the batch uninstalls old
    // feature modules (uninstallModuleVec_ is not empty),
    // UninstallLowerVersionFeature removes every old module not in the
    // batch, so the terminal state only holds the batch and the retained
    // union must stay empty: the pre-uninstall oldInfo snapshot would
    // otherwise resurrect the removed modules' permission bits.
    BitmapFillStats stats;
    if (oldInfo != nullptr && uninstallModuleVec_.empty()) {
        std::set<std::string> coveredModules;
        for (const auto &infoPair : infos) {
            CollectCoveredModuleNames(infoPair.second, coveredModules);
        }
        FillRetainedPermissionBitmap(*oldInfo, coveredModules, verifyBinParam.permMap, stats);
    }
    for (const auto &infoPair : infos) {
        FillPermissionBitmap(infoPair.second.GetAllRequestPermissions(), verifyBinParam.permMap, stats);
    }
    LogPermissionBitmapFill(bundleName, stats, verifyBinParam.permMap);

    return InstalldClient::GetInstance()->ProcessBinFiles(verifyBinParam);
}

void BaseBundleInstaller::ProcessBinUninstall() const
{
    VerifyBinParam verifyBinParam;
    verifyBinParam.bundleName = GetEffectiveBundleName();
    verifyBinParam.appIdentifier = appIdentifier_;
    verifyBinParam.userId = userId_;
    verifyBinParam.isUninstall = true;
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "ProcessBinUninstall start -n %{public}s -u %{public}d",
        verifyBinParam.bundleName.c_str(), verifyBinParam.userId);
    ErrCode ret = InstalldClient::GetInstance()->ProcessBinFiles(verifyBinParam);
    if (ret != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER, "ProcessBinUninstall fail %{public}d -n %{public}s",
            ret, verifyBinParam.bundleName.c_str());
    }
}

ErrCode BaseBundleInstaller::CheckInstallPermission(const InstallParam &installParam,
    std::vector<Security::Verify::HapVerifyResult> &hapVerifyRes)
{
    if ((installParam.installBundlePermissionStatus != PermissionStatus::NOT_VERIFIED_PERMISSION_STATUS ||
        installParam.installEnterpriseBundlePermissionStatus != PermissionStatus::NOT_VERIFIED_PERMISSION_STATUS ||
        installParam.installEtpNormalBundlePermissionStatus != PermissionStatus::NOT_VERIFIED_PERMISSION_STATUS ||
        installParam.installEtpMdmBundlePermissionStatus != PermissionStatus::NOT_VERIFIED_PERMISSION_STATUS ||
        installParam.installInternaltestingBundlePermissionStatus != PermissionStatus::NOT_VERIFIED_PERMISSION_STATUS ||
        installParam.installDebugBundlePermissionStatus != PermissionStatus::NOT_VERIFIED_PERMISSION_STATUS ||
        installParam.installUpdateSelfBundlePermissionStatus != PermissionStatus::NOT_VERIFIED_PERMISSION_STATUS)) {
        if (!bundleInstallChecker_->VaildInstallPermission(installParam, hapVerifyRes)) {
            // check third-party app install provision type
            if (installParam.isCheckDebugApp && bundleInstallChecker_->CheckIsDebugAppProvisionType(hapVerifyRes)) {
                LOG_I(BMS_TAG_INSTALLER, "check debug app provision type success");
                return ERR_OK;
            }
            // need vaild permission
            LOG_E(BMS_TAG_INSTALLER, "install permission denied");
            return ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED;
        }
    } else {
        // check third-party app install provision type
        if (installParam.isCheckDebugApp && !bundleInstallChecker_->CheckIsDebugAppProvisionType(hapVerifyRes)) {
            LOG_E(BMS_TAG_INSTALLER, "install permission denied");
            return ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED;
        }
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckDependency(std::unordered_map<std::string, InnerBundleInfo> &infos,
    const SharedBundleInstaller &sharedBundleInstaller)
{
    for (const auto &info : infos) {
        if (!sharedBundleInstaller.CheckDependency(info.second)) {
            LOG_E(BMS_TAG_INSTALLER, "cross-app dependency check failed");
            return ERR_APPEXECFWK_INSTALL_DEPENDENT_MODULE_NOT_EXIST;
        }
    }

    return bundleInstallChecker_->CheckDependency(infos);
}

ErrCode BaseBundleInstaller::CheckHapHashParams(
    std::unordered_map<std::string, InnerBundleInfo> &infos,
    std::map<std::string, std::string> hashParams)
{
    return bundleInstallChecker_->CheckHapHashParams(infos, hashParams);
}

ErrCode BaseBundleInstaller::CheckAppLabelInfo(const std::unordered_map<std::string, InnerBundleInfo> &infos)
{
    for (const auto &info : infos) {
        if (info.second.GetApplicationBundleType() == BundleType::SHARED) {
            LOG_E(BMS_TAG_INSTALLER, "installing cross-app shared library");
            return ERR_APPEXECFWK_INSTALL_FILE_IS_SHARED_LIBRARY;
        }
    }

    ErrCode ret = bundleInstallChecker_->CheckAppLabelInfo(infos);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "check app label info error");
        return ret;
    }

    if (!CheckApiInfo(infos)) {
        LOG_E(BMS_TAG_INSTALLER, "CheckApiInfo failed");
        return ERR_APPEXECFWK_INSTALL_SDK_INCOMPATIBLE;
    }

    bundleName_ = (infos.begin()->second).GetBundleName();
    versionCode_ = bundleInstallChecker_->GetVersionCode(infos);
    return ERR_OK;
}

bool BaseBundleInstaller::CheckApiInfo(const std::unordered_map<std::string, InnerBundleInfo> &infos)
{
    std::string compileSdkType = infos.begin()->second.GetBaseApplicationInfo().compileSdkType;
    auto bundleInfo = infos.begin()->second.GetBaseBundleInfo();
    auto systemApiVersion = std::make_tuple(
        static_cast<uint32_t>(GetSdkApiVersion()),
        static_cast<uint32_t>(GetSdkMinorApiVersion()),
        static_cast<uint32_t>(GetSdkPatchApiVersion()));
    auto compatibleVersion = std::make_tuple(
        bundleInfo.compatibleVersion, bundleInfo.compatibleMinorVersion, bundleInfo.compatiblePatchVersion);
    if (compileSdkType == COMPILE_SDK_TYPE_OPEN_HARMONY) {
        bool res = compatibleVersion <= systemApiVersion;
        if (!res) {
            auto [major, minor, patch] = systemApiVersion;
            LOG_E(BMS_TAG_INSTALLER, "CheckApiInfo failed with compatibleVersion: %{public}d.%{public}d.%{public}d, "
                "systemApiVersion: %{public}d.%{public}d.%{public}d",
                bundleInfo.compatibleVersion, bundleInfo.compatibleMinorVersion, bundleInfo.compatiblePatchVersion,
                major, minor, patch);
        }
        return res;
    }
    BmsExtensionDataMgr bmsExtensionDataMgr;
    return bmsExtensionDataMgr.CheckApiInfo(infos.begin()->second.GetBaseBundleInfo(), systemApiVersion);
}

ErrCode BaseBundleInstaller::CheckMultiNativeFile(
    std::unordered_map<std::string, InnerBundleInfo> &infos)
{
    return bundleInstallChecker_->CheckMultiNativeFile(infos);
}

ErrCode BaseBundleInstaller::CheckProxyDatas(
    const std::unordered_map<std::string, InnerBundleInfo> &infos)
{
    if (!CheckDuplicateProxyData(infos)) {
        LOG_E(BMS_TAG_INSTALLER, "duplicated uri in proxyDatas");
        return ERR_APPEXECFWK_INSTALL_CHECK_PROXY_DATA_URI_FAILED;
    }
    for (const auto &info : infos) {
        ErrCode ret = bundleInstallChecker_->CheckProxyDatas(info.second);
        if (ret != ERR_OK) {
            return ret;
        }
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckMDMUpdateBundleForSelf(const InstallParam &installParam,
    InnerBundleInfo &oldInfo, const std::unordered_map<std::string, InnerBundleInfo> &newInfos, bool isAppExist)
{
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    if (!installParam.isSelfUpdate) {
        return ERR_OK;
    }
    if (!OHOS::system::GetBoolParameter(ServiceConstants::ALLOW_ENTERPRISE_BUNDLE, false) &&
        !OHOS::system::GetBoolParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, false) &&
        !OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false)) {
        LOG_E(BMS_TAG_INSTALLER, "not enterprise device or developer mode is off");
        return ERR_APPEXECFWK_INSTALL_ENTERPRISE_BUNDLE_NOT_ALLOWED;
    }
    if (!isAppExist) {
        LOG_E(BMS_TAG_INSTALLER, "not self update");
        return ERR_APPEXECFWK_INSTALL_SELF_UPDATE_BUNDLENAME_NOT_SAME;
    }
    std::string appDistributionType = oldInfo.GetAppDistributionType();
    if (appDistributionType != Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE_MDM) {
        LOG_E(BMS_TAG_INSTALLER, "not mdm app");
        return ERR_APPEXECFWK_INSTALL_SELF_UPDATE_NOT_MDM;
    }
    std::string bundleName;
    if (!dataMgr_->GetBundleNameForUid(sysEventInfo_.callingUid, bundleName)) {
        bundleName = Constants::EMPTY_STRING;
    }
    for (const auto &info : newInfos) {
        if (bundleName != info.second.GetBundleName()) {
            LOG_E(BMS_TAG_INSTALLER, "callingBundleName %{public}s bundleName %{public}s not same",
                bundleName.c_str(), info.second.GetBundleName().c_str());
            return ERR_APPEXECFWK_INSTALL_SELF_UPDATE_BUNDLENAME_NOT_SAME;
        }
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckDistributionTypeTransition(
    const InnerBundleInfo &oldInfo, const InnerBundleInfo &newInfo)
{
    const auto &oldDistType = oldInfo.GetAppDistributionType();
    const auto &newDistType = newInfo.GetAppDistributionType();
    bool oldIsSideload = (oldDistType == Constants::APP_DISTRIBUTION_TYPE_DEVELOPER) &&
        (oldInfo.GetApplicationBundleType() == BundleType::APP);
    bool newIsSideload = (newDistType == Constants::APP_DISTRIBUTION_TYPE_DEVELOPER) &&
        (newInfo.GetApplicationBundleType() == BundleType::APP);
    bool oldIsAppGallery = (oldDistType == Constants::APP_DISTRIBUTION_TYPE_APP_GALLERY);
    bool newIsAppGallery = (newDistType == Constants::APP_DISTRIBUTION_TYPE_APP_GALLERY);
    bool isSideloadAppGalleryTransition = (oldIsSideload && newIsAppGallery) ||
        (newIsSideload && oldIsAppGallery);
    if (oldDistType != newDistType && (oldIsSideload || newIsSideload) &&
        !isSideloadAppGalleryTransition) {
        LOG_E(BMS_TAG_INSTALLER,
            "distribution type transition not allowed, need uninstall first, "
            "oldType: %{public}s, newType: %{public}s",
            oldDistType.c_str(), newDistType.c_str());
        return ERR_APPEXECFWK_INSTALL_DEVELOPER_ID_DISTRIBUTION_TYPE_CHANGED;
    }
    return ERR_OK;
}

bool BaseBundleInstaller::FetchInnerBundleInfo(InnerBundleInfo &info, bool &isAppExist)
{
    if (!InitDataMgr()) {
        return false;
    }
    isAppExist = dataMgr_->FetchInnerBundleInfo(bundleName_, info);
    return true;
}

bool BaseBundleInstaller::InitTempBundleFromCache(InnerBundleInfo &info, bool &isAppExist, std::string bundleName)
{
    if (!InitDataMgr()) {
        return false;
    }
    std::string cacheBundle = bundleName;
    if (cacheBundle.empty()) {
        cacheBundle = bundleName_;
    }
    // The storage key is always the ORIGINAL bundle name. A +clone-10000+X bundleName (from the
    // clone-named PreInstallBundleInfo, e.g. the user-100 install of the secondary) marks this as the
    // secondary package; parse out the original name for the lookup.
    std::string lookupKey = cacheBundle;
    bool isClonePackage = DualModeHelper::IsDualModeCloneKey(cacheBundle);
    if (isClonePackage) {
        DualModeHelper::ParseDualModeBundleName(cacheBundle, lookupKey);
    }
    // Cross-mode install (installing the other mode's variant) → the variant lives in
    // tempBundleInfos_; current-mode install → bundleInfos_. Both keyed by the original name.
    // - fan-out (dualModeInstallRole_ set by ResolveDualModePolicy): IsCrossModeInstall().
    // - user-100 path (no role): a clone-named bundleName is the secondary variant; cross when the
    //   device is NOT in secondary mode (secondary is the "other" mode in primary mode).
    // Non-dual-mode devices must skip this branch: IsSecondaryMode() is always false there, so
    // !IsSecondaryMode() would wrongly set crossMode=true and query an empty tempBundleInfos_
    // (a stray clone key from data residue must fall through to FetchInnerBundleInfo). The
    // IsDualModeDevice() guard mirrors the one inside IsCrossModeInstall().
    bool crossMode = IsCrossModeInstall();
    if (!crossMode && isClonePackage && DualModeHelper::IsDualModeDevice()) {
        crossMode = !DualModeHelper::IsSecondaryMode();
    }
    // Capture the routing truth for the whole task: all later routing decisions reuse it so a
    // mode param flip mid-task cannot make them disagree with the map the variant was fetched from.
    crossModeFetchTruth_ = crossMode;
    isAppExist = crossMode
        ? dataMgr_->FetchTempBundleInfo(lookupKey, info)
        : dataMgr_->FetchInnerBundleInfo(lookupKey, info);
    if (isAppExist) {
        tempInfo_.SetTempBundleInfo(info);
    }
    bundleName_ = lookupKey;
    return true;
}

ErrCode BaseBundleInstaller::CheckReinstallTarget(
    const InnerBundleInfo &oldInfo, const InstallParam &installParam) const
{
    if (installParam.isEscapeReinstall &&
        (!isAppExist_ || userId_ != installParam.userId || !oldInfo.HasInnerBundleUserInfo(userId_))) {
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    return ERR_OK;
}

bool BaseBundleInstaller::GetTempBundleInfo(InnerBundleInfo &info) const
{
    return tempInfo_.GetTempBundleInfo(info);
}

bool BaseBundleInstaller::InitDataMgr()
{
    if (dataMgr_ == nullptr) {
        dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
        if (dataMgr_ == nullptr) {
            LOG_E(BMS_TAG_INSTALLER, "Get dataMgr shared_ptr nullptr");
            return false;
        }
    }
    return true;
}

void BaseBundleInstaller::CheckInstallAllowDowngrade(
    const InstallParam &installParam, const InnerBundleInfo &oldBundleInfo, ErrCode &result)
{
    if (result != ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE) {
        return;
    }
    sysEventInfo_.isDowngrade = true;
    if (installParam.allowPatchDowngrade) {
        LOG_NOFUNC_I(BMS_TAG_INSTALLER, "-n %{public}s -v %{public}d  allow downgrade",
            bundleName_.c_str(), versionCode_);
        isFeatureNeedUninstall_ = true;
        result = ERR_OK;
        return;
    }
    if (oldBundleInfo.IsSystemApp()) {
        return;
    }
    if ((oldBundleInfo.GetAppDistributionType() != Constants::APP_DISTRIBUTION_TYPE_NONE) &&
        (oldBundleInfo.GetAppDistributionType() != Constants::APP_DISTRIBUTION_TYPE_APP_GALLERY)) {
        return;
    }
    auto item = installParam.parameters.find(ServiceConstants::BMS_PARA_INSTALL_ALLOW_DOWNGRADE);
    if ((item == installParam.parameters.end()) || (item->second != ServiceConstants::BMS_TRUE)) {
        return;
    }
    // check provision type
    auto provisionInfo = verifyRes_.GetProvisionInfo();
    // emulator support no signature
    if (provisionInfo.profileBlockLength != 0) {
        auto newProvisionType = (provisionInfo.type == Security::Verify::ProvisionType::DEBUG) ?
            Constants::APP_PROVISION_TYPE_DEBUG : Constants::APP_PROVISION_TYPE_RELEASE;
        if (oldBundleInfo.GetAppProvisionType() != newProvisionType) {
            LOG_E(BMS_TAG_INSTALLER, "%{public}s update from %{public}s to %{public}s denied", bundleName_.c_str(),
                oldBundleInfo.GetAppProvisionType().c_str(), newProvisionType);
            result = ERR_APPEXECFWK_INSTALL_APP_PROVISION_TYPE_NOT_SAME;
            return;
        }
    }
    if (!oldBundleInfo.GetEntryInstallationFree()) {
        if (oldBundleInfo.HasEntry() && !isContainEntry_) {
            LOG_E(BMS_TAG_INSTALLER, "-n %{public}s -v %{public}d only has lower version feature",
                bundleName_.c_str(), versionCode_);
            result = ERR_APPEXECFWK_INSTALL_VERSION_NOT_COMPATIBLE;
            return;
        }
    }
    LOG_I(BMS_TAG_INSTALLER, "-n %{public}s -v %{public}d lower than installed", bundleName_.c_str(), versionCode_);
    isFeatureNeedUninstall_ = true;
    result = ERR_OK;
}

ErrCode BaseBundleInstaller::CheckVersionCompatibility(const InnerBundleInfo &oldInfo)
{
    if (oldInfo.GetEntryInstallationFree()) {
        return CheckVersionCompatibilityForHmService(oldInfo);
    }
    return CheckVersionCompatibilityForApplication(oldInfo);
}

// In the process of hap updating, the version code of the entry hap which is about to be updated must not less the
// version code of the current entry haps in the device; if no-entry hap in the device, the updating haps should
// have same version code with the current version code; if the no-entry haps is to be updated, which should has the
// same version code with that of the entry hap in the device.
ErrCode BaseBundleInstaller::CheckVersionCompatibilityForApplication(const InnerBundleInfo &oldInfo)
{
    LOG_D(BMS_TAG_INSTALLER, "start to check version compatibility for application");
    if (oldInfo.HasEntry()) {
        if (isContainEntry_ && versionCode_ < oldInfo.GetVersionCode()) {
            LOG_E(BMS_TAG_INSTALLER, "fail to update lower version bundle");
            return ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
        }
        if (!isContainEntry_ && versionCode_ > oldInfo.GetVersionCode()) {
            LOG_E(BMS_TAG_INSTALLER, "version code is not compatible");
            return ERR_APPEXECFWK_INSTALL_VERSION_NOT_COMPATIBLE;
        }
        if (!isContainEntry_ && versionCode_ < oldInfo.GetVersionCode()) {
            LOG_E(BMS_TAG_INSTALLER, "version code is not compatible");
            return ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
        }
    } else {
        if (versionCode_ < oldInfo.GetVersionCode()) {
            LOG_E(BMS_TAG_INSTALLER, "fail to update lower version bundle");
            return ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
        }
    }

    if (versionCode_ != oldInfo.GetVersionCode()) {
        if (oldInfo.GetApplicationBundleType() == BundleType::APP_SERVICE_FWK) {
            LOG_E(BMS_TAG_INSTALLER, "Not alloweded instal appService hap(%{public}s) due to the hsp does not exist",
                oldInfo.GetBundleName().c_str());
            return ERR_APP_SERVICE_FWK_INSTALL_TYPE_FAILED;
        }
        LOG_D(BMS_TAG_INSTALLER, "need to uninstall lower version feature hap");
        isFeatureNeedUninstall_ = true;
    }
    LOG_D(BMS_TAG_INSTALLER, "finish to check version compatibility for application");
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckVersionCompatibilityForHmService(const InnerBundleInfo &oldInfo)
{
    LOG_D(BMS_TAG_INSTALLER, "start to check version compatibility for hm service");
    if (versionCode_ < oldInfo.GetVersionCode()) {
        LOG_E(BMS_TAG_INSTALLER, "fail to update lower version bundle");
        return ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    }
    if (versionCode_ > oldInfo.GetVersionCode()) {
        LOG_D(BMS_TAG_INSTALLER, "need to uninstall lower version hap");
        isFeatureNeedUninstall_ = true;
    }
    LOG_D(BMS_TAG_INSTALLER, "finish to check version compatibility for hm service");
    return ERR_OK;
}

ErrCode BaseBundleInstaller::UninstallLowerVersionFeature(const std::vector<std::string> &packageVec, bool killProcess)
{
    LOG_D(BMS_TAG_INSTALLER, "start to uninstall lower version feature hap");
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    InnerBundleInfo info;
    if (!GetTempBundleInfo(info)) {
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR;
    }

    if (!dataMgr_->UpdateBundleInstallState(GetEffectiveBundleName(), InstallState::UNINSTALL_START)) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall already start");
        return ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR;
    }

    // kill the bundle process during uninstall.
    if (killProcess) {
        if (!AbilityManagerHelper::UninstallApplicationProcesses(
            info.GetApplicationName(), info.GetUid(userId_), true)) {
            LOG_W(BMS_TAG_INSTALLER, "can not kill process");
        }
        InnerBundleUserInfo userInfo;
        if (!info.GetInnerBundleUserInfo(userId_, userInfo)) {
            LOG_W(BMS_TAG_INSTALLER, "the origin application is not installed at current user");
            return ERR_APPEXECFWK_GET_USERINFO_ERROR;
        }
        for (auto &cloneInfo : userInfo.cloneInfos) {
            if (!AbilityManagerHelper::UninstallApplicationProcesses(
                info.GetApplicationName(), cloneInfo.second.uid, true, atoi(cloneInfo.first.c_str()))) {
                LOG_W(BMS_TAG_INSTALLER, "fail to kill clone application");
            }
        }
        // kill cli sandbox
        for (auto &cliSandboxInfo : userInfo.sandboxInfos) {
            if (!AbilityManagerHelper::UninstallApplicationProcesses(
                info.GetApplicationName(), cliSandboxInfo.second.uid, true, atoi(cliSandboxInfo.first.c_str()))) {
                LOG_W(BMS_TAG_INSTALLER, "fail to kill cli sandbox, %{public}s %{public}s",
                    info.GetApplicationName().c_str(), cliSandboxInfo.first.c_str());
            }
        }
    }

    // Reconcile cache (v10, ADR-13/R-15): the lower-version module removal
    // below deletes module records from the DB — drop the bundle's single
    // shared cache record BEFORE the first delete; the flow then continues
    // to MarkInstallFinish, whose pre-DB write rebuilds the record from the
    // post-removal state. Best-effort (INV-3).
    ReconcileCacheHelper::RemoveCache(GetEffectiveBundleName());
    std::vector<std::string> moduleVec = info.GetModuleNameVec();
    for (const auto &package : moduleVec) {
        if (find(packageVec.begin(), packageVec.end(), package) == packageVec.end()) {
            LOG_D(BMS_TAG_INSTALLER, "uninstall package %{public}s", package.c_str());
            if (!isFeatureNeedUninstall_) {
                ErrCode result = RemoveModuleAndDataDir(info, package, Constants::UNSPECIFIED_USERID, true);
                CHECK_RESULT(result, "remove module dir failed %{public}d");
            }

            // remove driver file
            std::shared_ptr driverInstaller = std::make_shared<DriverInstaller>();
            driverInstaller->RemoveDriverSoFile(info, info.GetModuleName(package), false);

            if (!dataMgr_->RemoveModuleInfo(bundleName_, package, info, false)) {
                LOG_E(BMS_TAG_INSTALLER, "RemoveModuleInfo failed");
                return ERR_APPEXECFWK_RMV_MODULE_ERROR;
            }
        }
    }
    tempInfo_.SetTempBundleInfo(info);
    needDeleteQuickFixInfo_ = true;
    LOG_D(BMS_TAG_INSTALLER, "finish to uninstall lower version feature hap");
    return ERR_OK;
}

int32_t BaseBundleInstaller::GetConfirmUserId(
    const int32_t &userId, std::unordered_map<std::string, InnerBundleInfo> &newInfos)
{
    bool isSingleton = newInfos.begin()->second.IsSingleton();
    bool u1Enabled = newInfos.begin()->second.IsU1Enable();
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "userId is Unspecified, singleton(%{public}d), u1Enabled(%{public}d)",
        static_cast<int32_t>(isSingleton), static_cast<int32_t>(u1Enabled));
    if (!otaInstall_) {
        if (isSingleton) {
            return Constants::DEFAULT_USERID;
        }
        if (u1Enabled) {
            return Constants::U1;
        }
    }
    if (userId != Constants::UNSPECIFIED_USERID || newInfos.size() <= 0) {
        return userId;
    }
    int32_t currUserId = sysEventInfo_.callingUid / Constants::BASE_USER_RANGE;
    currUserId = currUserId < Constants::START_USERID ? AccountHelper::GetUserIdByCallerType() : currUserId;
    return currUserId;
}

ErrCode BaseBundleInstaller::CheckUserId(const int32_t &userId) const
{
    if (userId == Constants::UNSPECIFIED_USERID) {
        return ERR_OK;
    }

    if (dataMgr_ == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "dataMgr_ is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    if (!dataMgr_->HasUserId(userId)) {
        LOG_E(BMS_TAG_INSTALLER, "The user %{public}d does not exist when install", userId);
        return ERR_APPEXECFWK_USER_NOT_EXIST;
    }

    return ERR_OK;
}

int32_t BaseBundleInstaller::GetUserId(const int32_t &userId) const
{
    if (userId == Constants::UNSPECIFIED_USERID) {
        return userId;
    }

    if (userId < Constants::DEFAULT_USERID) {
        LOG_E(BMS_TAG_INSTALLER, "userId(%{public}d) is invalid", userId);
        return Constants::INVALID_USERID;
    }

    LOG_D(BMS_TAG_INSTALLER, "BundleInstaller GetUserId, now userId is %{public}d", userId);
    return userId;
}

ErrCode BaseBundleInstaller::CreateBundleUserData(InnerBundleInfo &innerBundleInfo)
{
    LOG_I(BMS_TAG_INSTALLER, "CreateNewUserData %{public}s userId: %{public}d",
        innerBundleInfo.GetBundleName().c_str(), userId_);
    if (!innerBundleInfo.HasInnerBundleUserInfo(userId_)) {
        return ERR_APPEXECFWK_USER_NOT_EXIST;
    }

    ErrCode result = CreateBundleDataDir(innerBundleInfo);
    if (result != ERR_OK) {
        RemoveBundleDataDir(innerBundleInfo, true);
        return result;
    }

    int64_t currentTime = BundleUtil::GetCurrentTimeMs();
    innerBundleInfo.SetBundleInstallTime(currentTime, userId_);
    SetFirstInstallTime(innerBundleInfo.GetBundleName(), currentTime, innerBundleInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    if (!innerBundleInfo.GetInnerBundleUserInfo(userId_, innerBundleUserInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "oldInfo do not have user");
        return ERR_APPEXECFWK_USER_NOT_EXIST;
    }

#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
    OverlayDataMgr::GetInstance()->AddOverlayModuleStates(innerBundleInfo, innerBundleUserInfo);
#endif
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    tempInfo_.SetTempBundleInfo(innerBundleInfo);
    return ERR_OK;
}

ErrCode BaseBundleInstaller::UninstallAllSandboxApps(const std::string &bundleName, int32_t userId)
{
    // All sandbox will be uninstalled when the original application is updated or uninstalled
    LOG_D(BMS_TAG_INSTALLER, "UninstallAllSandboxApps begin");
    if (bundleName.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "UninstallAllSandboxApps failed due to empty bundle name");
        return ERR_APPEXECFWK_INSTALL_PARAM_ERROR;
    }
    auto helper = DelayedSingleton<BundleSandboxAppHelper>::GetInstance();
    if (helper == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "UninstallAllSandboxApps failed due to helper nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    if (helper->UninstallAllSandboxApps(bundleName, userId) != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER, "UninstallAllSandboxApps failed");
        return ERR_APPEXECFWK_UNINSTALL_ALL_SANDBOX_BUNDLE_ERROR;
    }
    LOG_D(BMS_TAG_INSTALLER, "UninstallAllSandboxApps finish");
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckNativeFileWithOldInfo(
    const InnerBundleInfo &oldInfo, std::unordered_map<std::string, InnerBundleInfo> &newInfos)
{
    LOG_D(BMS_TAG_INSTALLER, "CheckNativeFileWithOldInfo begin");
    if (HasAllOldModuleUpdate(oldInfo, newInfos)) {
        LOG_D(BMS_TAG_INSTALLER, "All installed haps will be updated");
        return ERR_OK;
    }

    ErrCode result = CheckNativeSoWithOldInfo(oldInfo, newInfos);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "Check nativeSo with oldInfo failed, result: %{public}d", result);
        return result;
    }

    result = CheckArkNativeFileWithOldInfo(oldInfo, newInfos);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "Check arkNativeFile with oldInfo failed, result: %{public}d", result);
        return result;
    }

    LOG_D(BMS_TAG_INSTALLER, "CheckNativeFileWithOldInfo end");
    return ERR_OK;
}

bool BaseBundleInstaller::HasAllOldModuleUpdate(
    const InnerBundleInfo &oldInfo, const std::unordered_map<std::string, InnerBundleInfo> &newInfos)
{
    const auto &newInfo = newInfos.begin()->second;
    bool allOldModuleUpdate = true;
    if (newInfo.GetVersionCode() != oldInfo.GetVersionCode()) {
        LOG_D(BMS_TAG_INSTALLER, "All installed haps will be updated");
        DeleteOldArkNativeFile(oldInfo);
        return allOldModuleUpdate;
    }

    std::vector<std::string> installedModules = oldInfo.GetModuleNameVec();
    for (const auto &installedModule : installedModules) {
        auto updateModule = std::find_if(std::begin(newInfos), std::end(newInfos),
            [ &installedModule ] (const auto &item) { return item.second.FindModule(installedModule); });
        if (updateModule == newInfos.end()) {
            LOG_D(BMS_TAG_INSTALLER, "Some installed haps will not be updated");
            allOldModuleUpdate = false;
            break;
        }
    }
    return allOldModuleUpdate;
}

ErrCode BaseBundleInstaller::CheckArkNativeFileWithOldInfo(
    const InnerBundleInfo &oldInfo, std::unordered_map<std::string, InnerBundleInfo> &newInfos)
{
    LOG_D(BMS_TAG_INSTALLER, "CheckArkNativeFileWithOldInfo begin");
    std::string oldArkNativeFileAbi = oldInfo.GetArkNativeFileAbi();
    if (oldArkNativeFileAbi.empty()) {
        LOG_D(BMS_TAG_INSTALLER, "OldInfo no arkNativeFile");
        return ERR_OK;
    }

    if (newInfos.empty()) {
        LOG_D(BMS_TAG_INSTALLER, "newInfos is empty");
        return ERR_APPEXECFWK_INSTALL_AN_INCOMPATIBLE;
    }

    std::string arkNativeFileAbi = newInfos.begin()->second.GetArkNativeFileAbi();
    if (arkNativeFileAbi.empty()) {
        LOG_D(BMS_TAG_INSTALLER, "NewInfos no arkNativeFile");
        for (auto& item : newInfos) {
            item.second.SetArkNativeFileAbi(oldInfo.GetArkNativeFileAbi());
            item.second.SetArkNativeFilePath(oldInfo.GetArkNativeFilePath());
        }
    }

    LOG_D(BMS_TAG_INSTALLER, "CheckArkNativeFileWithOldInfo end");
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckNativeSoWithOldInfo(
    const InnerBundleInfo &oldInfo, std::unordered_map<std::string, InnerBundleInfo> &newInfos)
{
    LOG_D(BMS_TAG_INSTALLER, "CheckNativeSoWithOldInfo begin");
    if (oldInfo.GetNativeLibraryPath().empty()) {
        LOG_D(BMS_TAG_INSTALLER, "OldInfo does not has so");
        return ERR_OK;
    }

    const auto &newInfo = newInfos.begin()->second;
    bool newInfoHasSo = !newInfo.GetNativeLibraryPath().empty();
    //newInfo should be consistent with oldInfo
    if (!newInfoHasSo) {
        for (auto& item : newInfos) {
            item.second.SetNativeLibraryPath(oldInfo.GetNativeLibraryPath());
            item.second.SetCpuAbi(oldInfo.GetCpuAbi());
        }
    }

    LOG_D(BMS_TAG_INSTALLER, "CheckNativeSoWithOldInfo end");
    return ERR_OK;
}

void BaseBundleInstaller::SetOldAppIsEncrypted(const InnerBundleInfo &oldInfo)
{
    if (!isAppExist_) {
        return;
    }
    oldApplicationReservedFlag_ = oldInfo.GetApplicationReservedFlag();
}

bool BaseBundleInstaller::UpdateEncryptedStatus(const InnerBundleInfo &oldInfo)
{
    if (!InitDataMgr()) {
        LOG_E(BMS_TAG_INSTALLER, "init failed");
        return false;
    }
    InnerBundleInfo innerBundleInfo;
    if (!GetTempBundleInfo(innerBundleInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "get failed");
        return false;
    }
    CodeProtectBundleInfo info;
    info.bundleName = innerBundleInfo.GetBundleName();
    info.versionCode = innerBundleInfo.GetVersionCode();
    info.applicationReservedFlag = innerBundleInfo.GetApplicationReservedFlag();
    info.uid = innerBundleInfo.GetUid(userId_);
    info.appIdentifier = innerBundleInfo.GetAppIdentifier();
    std::vector<CodeProtectBundleInfo> infos { info };
    bool oldAppEncrypted = oldApplicationReservedFlag_ &
        static_cast<uint32_t>(ApplicationReservedFlag::ENCRYPTED_APPLICATION);
    bool newAppEncrypted = innerBundleInfo.GetApplicationReservedFlag() &
        static_cast<uint32_t>(ApplicationReservedFlag::ENCRYPTED_APPLICATION);
    BmsExtensionDataMgr bmsExtensionDataMgr;
    if (!isAppExist_ && newAppEncrypted) {
        // add a new encrypted app, need to add operation
        auto res = bmsExtensionDataMgr.KeyOperation(infos, CodeOperation::ADD);
        ProcessEncryptedKeyExisted(res, CodeOperation::ADD, infos);
        return res == ERR_OK;
    }
    if (isAppExist_ && oldAppEncrypted && !newAppEncrypted) {
        // new app is not a encrypted app, need to delete operation on main app & all clone app
        infos[0].versionCode = oldInfo.GetVersionCode();
        auto res = bmsExtensionDataMgr.KeyOperation(infos, CodeOperation::DELETE);
        ProcessEncryptedKeyExisted(res, CodeOperation::DELETE, infos);
        return res == ERR_OK;
    }
    if (isAppExist_ && newAppEncrypted) {
        // update a new encrypted app, need to update operation
        auto res = bmsExtensionDataMgr.KeyOperation(infos, CodeOperation::UPDATE);
        ProcessEncryptedKeyExisted(res, CodeOperation::UPDATE, infos);
        return res == ERR_OK;
    }
    return true;
}

void BaseBundleInstaller::ProcessEncryptedKeyExisted(int32_t res, uint32_t type,
    const std::vector<CodeProtectBundleInfo> &infos)
{
    if (infos.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "init failed or infos is empty");
        return;
    }
    std::string bundleName = infos.begin()->bundleName;
    if (type == CodeOperation::ADD) {
        if (res == ERR_OK) {
            UpdateAppEncryptedStatus(bundleName, true, 0);
        } else {
            UpdateAppEncryptedStatus(bundleName, false, 0);
        }
        return;
    } else if (type == CodeOperation::DELETE) {
        if (res == ERR_OK) {
            UpdateAppEncryptedStatus(bundleName, false, 0);
        } else {
            UpdateAppEncryptedStatus(bundleName, true, 0);
        }
        return;
    }
    // UPDATE
    if (res == ERR_OK) {
        UpdateAppEncryptedStatus(bundleName, true, 0);
        for (const auto &codeProtectBundleInfo : infos) {
            UpdateAppEncryptedStatus(bundleName, true, codeProtectBundleInfo.appIndex);
        }
    } else {
        UpdateAppEncryptedStatus(bundleName, false, 0);
        for (const auto &codeProtectBundleInfo : infos) {
            UpdateAppEncryptedStatus(bundleName, false, codeProtectBundleInfo.appIndex);
        }
    }
}

ErrCode BaseBundleInstaller::UpdateAppEncryptedStatus(const std::string &bundleName, bool isExisted, int32_t appIndex)
{
    InnerBundleInfo info;
    tempInfo_.GetTempBundleInfo(info);
    auto res = info.UpdateAppEncryptedStatus(bundleName, isExisted, appIndex);
    tempInfo_.SetTempBundleInfo(info);
    if (res != ERR_OK) {
        LOG_E(BMS_TAG_DEFAULT, "UpdateAppEncryptedStatus err %{public}s %{public}d", bundleName.c_str(), res);
        return res;
    }
    return ERR_OK;
}

bool BaseBundleInstaller::DeleteEncryptedStatus(const std::string &bundleName, int32_t uid)
{
    bool oldAppEncrypted = oldApplicationReservedFlag_ &
        static_cast<uint32_t>(ApplicationReservedFlag::ENCRYPTED_APPLICATION);
    if (!oldAppEncrypted) {
        return true;
    }
    CodeProtectBundleInfo info;
    info.bundleName = bundleName;
    info.applicationReservedFlag = oldApplicationReservedFlag_;
    info.versionCode = versionCode_;
    info.uid = uid;
    info.appIdentifier = appIdentifier_;
    std::vector<CodeProtectBundleInfo> infos { info };
    BmsExtensionDataMgr bmsExtensionDataMgr;
    return bmsExtensionDataMgr.KeyOperation(infos, CodeOperation::DELETE) == ERR_OK;
}

ErrCode BaseBundleInstaller::CheckAppLabel(const InnerBundleInfo &oldInfo, const InnerBundleInfo &newInfo) const
{
    // check app label for inheritance installation
    LOG_D(BMS_TAG_INSTALLER, "CheckAppLabel begin");
    if (!CheckReleaseTypeIsCompatible(oldInfo, newInfo)) {
        return ERR_APPEXECFWK_INSTALL_RELEASETYPE_NOT_SAME;
    }
    if (oldInfo.GetAppProvisionType() != newInfo.GetAppProvisionType()) {
        return ERR_APPEXECFWK_INSTALL_APP_PROVISION_TYPE_NOT_SAME;
    }
    if (oldInfo.GetAppFeature() != newInfo.GetAppFeature()) {
        return ERR_APPEXECFWK_INSTALL_APPTYPE_NOT_SAME;
    }
    if (oldInfo.GetIsNewVersion() != newInfo.GetIsNewVersion()) {
        LOG_E(BMS_TAG_INSTALLER, "same version update module condition, model type must be the same");
        return ERR_APPEXECFWK_INSTALL_STATE_ERROR;
    }
#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
    if (oldInfo.GetTargetBundleName() != newInfo.GetTargetBundleName()) {
        return ERR_BUNDLEMANAGER_OVERLAY_INSTALLATION_FAILED_TARGET_BUNDLE_NAME_NOT_SAME;
    }
    if (oldInfo.GetTargetPriority() != newInfo.GetTargetPriority()) {
        return ERR_BUNDLEMANAGER_OVERLAY_INSTALLATION_FAILED_TARGET_PRIORITY_NOT_SAME;
    }
#endif
    if (oldInfo.GetApplicationBundleType() != newInfo.GetApplicationBundleType()) {
        return ERR_APPEXECFWK_BUNDLE_TYPE_NOT_SAME;
    }

    LOG_D(BMS_TAG_INSTALLER, "CheckAppLabel end");
    return ERR_OK;
}

bool BaseBundleInstaller::CheckReleaseTypeIsCompatible(
    const InnerBundleInfo &oldInfo, const InnerBundleInfo &newInfo) const
{
    if (oldInfo.GetReleaseType() != newInfo.GetReleaseType()) {
        LOG_W(BMS_TAG_INSTALLER, "the releaseType not same: [%{public}s, %{public}s] vs [%{public}s, %{public}s]",
            oldInfo.GetCurModuleName().c_str(), oldInfo.GetReleaseType().c_str(),
            newInfo.GetCurModuleName().c_str(), newInfo.GetReleaseType().c_str());
    }
    return true;
}

ErrCode BaseBundleInstaller::RemoveBundleUserData(
    InnerBundleInfo &innerBundleInfo, const InstallParam &installParam, const bool async)
{
    const std::string effectiveBundleName = GetEffectiveBundleName(innerBundleInfo);
    auto bundleName = innerBundleInfo.GetBundleName();
    LOG_D(BMS_TAG_INSTALLER, "remove user(%{public}d) in bundle(%{public}s)", userId_, bundleName.c_str());
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    if (!innerBundleInfo.HasInnerBundleUserInfo(userId_)) {
        return ERR_APPEXECFWK_USER_NOT_EXIST;
    }

    // Cache the identity fields before the DB removal below deletes the user
    // info (both the in-memory copy and the persisted one): the AT-side token
    // handling AFTER the DB removal needs them.
    accessTokenId_ = innerBundleInfo.GetAccessTokenId(userId_);
    isKeepTokenId_ = innerBundleInfo.HasKeepTokenIdMetadata();
    int32_t uninstalledUid = innerBundleInfo.GetUid(userId_);

    // Reconcile cache (v13, R-17): collapse the record's user set BEFORE the
    // per-user DB record removal below (the multi-user uninstall path, the
    // user-deletion chain — it funnels through this same per-user removal —
    // and the bypass-#2 failure unwind share this point). Other users
    // remaining: same-name atomic rewrite with the collapsed set; last user
    // gone: drop the file — a record of a bundle no user has installed must
    // not survive. Best-effort (INV-3): a failure never changes the removal
    // result.
    ReconcileCacheHelper::UpdateCacheOnUserRemoval(innerBundleInfo, userId_);

    innerBundleInfo.RemoveInnerBundleUserInfo(userId_);
    if (!dataMgr_->RemoveInnerBundleUserInfo(bundleName, userId_)) {
        LOG_E(BMS_TAG_INSTALLER, "update bundle user info to db failed %{public}s when remove user",
            bundleName.c_str());
        // DB removal failed BEFORE any AT-side change: the identity is intact
        // and a retry is safe (agreed ordering: BMS database first, AT after).
        return ERR_APPEXECFWK_RMV_USERINFO_ERROR;
    }

    // The BMS-side info is removed: now finish the AT side (agreed ordering —
    // BMS database first, AT-side identity handling after).
    if (!installParam.isKeepData) {
        // SPM ON: when called from an install-failure unwind the freshly created
        // identity still lives in the active, uncommitted install session — it is
        // never persisted and the session rollback discards it, so no
        // DeleteIdentity is needed. Genuine uninstalls run with a deferred
        // (inactive) session and keep deleting the installed token; a committed
        // install session (late failure after Commit) is deleted as before.
        if (spmIdentityUndone_) {
            // The explicit post-commit undo already deleted the identity — do
            // not issue a second DeleteIdentity.
            LOG_I(BMS_TAG_INSTALLER, "skip delete accessToken, identity already undone, "
                "bundleName:%{public}s", bundleName.c_str());
        } else if (BundleSpmManager::IsEnabled() && spmSession_.IsActive() && !spmSession_.IsCommitted()) {
            LOG_I(BMS_TAG_INSTALLER, "skip delete accessToken on uncommitted spm session, "
                "bundleName:%{public}s", bundleName.c_str());
        } else {
            bool keepTokenParam = isKeepTokenId_ && !installParam.isRemoveUser;
            LOG_NOFUNC_I(BMS_TAG_INSTALLER, "DeleteAccessTokenId keepTokenParam=%{public}d", keepTokenParam);
            if (BundleSpmManager::DeleteToken(accessTokenId_, innerBundleInfo.GetBundleName(),
                keepTokenParam ? BundleSpmManager::TokenDeleteType::RESERVED_IDENTITY
                    : BundleSpmManager::TokenDeleteType::NONE) !=
                AccessToken::AccessTokenKitRet::RET_SUCCESS) {
                LOG_E(BMS_TAG_INSTALLER, "delete accessToken failed, tokenId:%{public}u bundleName:%{public}s",
                    accessTokenId_, innerBundleInfo.GetBundleName().c_str());
            }
        }
    } else {
        // SPM ON: when called from an install-failure unwind the freshly created
        // identity still lives in the active, uncommitted install session — the
        // session rollback discards it, so no reservation call is needed either
        // (same gate as the delete branch above; genuine uninstalls run with a
        // deferred session and keep reserving).
        if (BundleSpmManager::IsEnabled() && spmSession_.IsActive() && !spmSession_.IsCommitted()) {
            LOG_I(BMS_TAG_INSTALLER, "skip reserve accessToken on uncommitted spm session, "
                "bundleName:%{public}s", bundleName.c_str());
        } else {
            // SPM ON: reserve the identity and provision in the access token service so a
            // re-install recovers them via PrepareHapIdentity.
            int32_t reserveRet = BundleSpmManager::DeleteToken(accessTokenId_, innerBundleInfo.GetBundleName(),
                BundleSpmManager::TokenDeleteType::RESERVED_DATA);
            if (reserveRet != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "reserve identity failed, bundle:%{public}s errCode:%{public}d",
                    innerBundleInfo.GetBundleName().c_str(), reserveRet);
            }
        }
    }
    if (innerBundleInfo.GetApplicationBundleType() == BundleType::ATOMIC_SERVICE) {
        if (uninstalledUid != Constants::INVALID_UID) {
            LOG_I(BMS_TAG_INSTALLER, "uninstall atomic service need delete quota, bundleName:%{public}s",
                bundleName.c_str());
            std::string bundleDataDir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[1] +
                ServiceConstants::PATH_SEPARATOR + std::to_string(userId_) + ServiceConstants::BASE +
                effectiveBundleName;
            PrepareBundleDirQuota(effectiveBundleName, uninstalledUid, bundleDataDir, 0);
        }
    }

    ErrCode result = ERR_OK;
    if (!installParam.isKeepData) {
        result = RemoveBundleDataDir(innerBundleInfo, false, async);
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "remove user data directory failed");
        }
    }

    result = DeleteArkProfile(effectiveBundleName, userId_);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "fail to removeArkProfile, error is %{public}d", result);
    }

    if ((result = CleanAsanDirectory(innerBundleInfo)) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "fail to remove asan log path, error is %{public}d", result);
    }

    if (!installParam.isKeepData) {
        result = dataMgr_->DeleteDesktopShortcutInfo(bundleName, userId_, 0);
        if (result != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER, "fail to delete shortcut info");
        }
        EventReport::SendDesktopShortcutEvent(DesktopShortcutOperation::DELETE, userId_, bundleName,
            0, Constants::EMPTY_STRING, IPCSkeleton::GetCallingUid(), result);
    }

    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckInstallationFree(const InnerBundleInfo &innerBundleInfo,
    const std::unordered_map<std::string, InnerBundleInfo> &infos) const
{
    for (const auto &item : infos) {
        if (innerBundleInfo.GetEntryInstallationFree() != item.second.GetEntryInstallationFree()) {
            LOG_E(BMS_TAG_INSTALLER, "CheckInstallationFree cannot install application and hm service simultaneously");
            return ERR_APPEXECFWK_INSTALL_TYPE_ERROR;
        }
    }
    return ERR_OK;
}

void BaseBundleInstaller::SaveHapPathToRecords(
    bool isPreInstallApp, const std::unordered_map<std::string, InnerBundleInfo> &infos)
{
    if (isPreInstallApp) {
        LOG_D(BMS_TAG_INSTALLER, "PreInstallApp do not need to save hap path to record");
        return;
    }

    for (const auto &item : infos) {
        auto hapPathIter = hapPathRecords_.find(item.first);
        if (hapPathIter == hapPathRecords_.end()) {
            std::string tempDir = GetTempHapPath(item.second);
            if (tempDir.empty()) {
                LOG_W(BMS_TAG_INSTALLER, "get temp hap path failed");
                continue;
            }
            LOG_D(BMS_TAG_INSTALLER, "tempDir is %{public}s", tempDir.c_str());
            hapPathRecords_.emplace(item.first, tempDir);
        }

        std::string signatureFileDir = "";
        FindSignatureFileDir(item.second.GetCurModuleName(), signatureFileDir);
        auto signatureFileIter = signatureFileMap_.find(item.first);
        if (signatureFileIter == signatureFileMap_.end()) {
            signatureFileMap_.emplace(item.first, signatureFileDir);
        }
    }
}

void BaseBundleInstaller::BuildCopyHapToInstallPathParam(
    const std::unordered_map<std::string, InnerBundleInfo> &infos,
    const std::pair<std::string, std::string> &hapPathRecord,
    CopyHapToInstallPathParam &param)
{
    auto infoIter = infos.find(hapPathRecord.first);
    if (infoIter == infos.end()) {
        LOG_E(BMS_TAG_INSTALLER, "find inner bundle info of hapPath %{public}s failed",
            hapPathRecord.first.c_str());
        return;
    }
    const InnerBundleInfo &info = infoIter->second;
    param.bundleName = GetEffectiveBundleName(info);
    param.moduleName = info.GetCurrentModulePackage();
    std::string hapFileName = GetHapPath(info);
    auto posOfPathSep = hapFileName.rfind(ServiceConstants::PATH_SEPARATOR);
    if (posOfPathSep != std::string::npos) {
        hapFileName = hapFileName.substr(posOfPathSep + 1);
    }
    param.hapFileName = hapFileName;
    param.srcHapPath = hapPathRecord.first;
    param.isUpdate = installedModules_[info.GetCurrentModulePackage()];
    param.isFeatureNeedUninstall = isFeatureNeedUninstall_;
    std::string signatureFilePath = signatureFileMap_.at(hapPathRecord.first);
    std::string signatureFilePrefix = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::PATH_SEPARATOR + ServiceConstants::SECURITY_SIGNATURE_FILE_PATH +
        ServiceConstants::PATH_SEPARATOR;
    if (signatureFilePath.find(signatureFilePrefix) != 0) {
        LOG_E(BMS_TAG_INSTALLER, "invalid signature file path %{private}s", signatureFilePath.c_str());
        return;
    }
    std::string signatureFileSubPath = signatureFilePath.substr(signatureFilePrefix.size());
    auto posOfLastPathSep = signatureFileSubPath.rfind(ServiceConstants::PATH_SEPARATOR);
    if (posOfLastPathSep == std::string::npos) {
        LOG_E(BMS_TAG_INSTALLER, "invalid signature file path %{private}s", signatureFilePath.c_str());
        return;
    }
    param.signatureFileSubPath = signatureFileSubPath.substr(0, posOfLastPathSep);
    param.signatureFileName = signatureFileSubPath.substr(posOfLastPathSep + 1);
}

ErrCode BaseBundleInstaller::SaveHapToInstallPath(const std::unordered_map<std::string, InnerBundleInfo> &infos,
    const InnerBundleInfo &oldInfo)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    // size of code signature files should be same with the size of hap and hsp
    if (!signatureFileMap_.empty() && (signatureFileMap_.size() != hapPathRecords_.size())) {
        LOG_E(BMS_TAG_INSTALLER, "code signature file size not same with the size of hap and hsp");
        return ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_FILE_IS_INVALID;
    }
    // 1. copy hsp or hap file to temp installation dir
    ErrCode result = ERR_OK;
    LOG_I(BMS_TAG_INSTALLER, "codesign start");
    for (const auto &hapPathRecord : hapPathRecords_) {
        LOG_D(BMS_TAG_INSTALLER, "Save from %{public}s to %{public}s",
            hapPathRecord.first.c_str(), hapPathRecord.second.c_str());
        if ((signatureFileMap_.find(hapPathRecord.first) != signatureFileMap_.end()) &&
            (!signatureFileMap_.at(hapPathRecord.first).empty())) {
            CopyHapToInstallPathParam copyHapToInstallPathParam;
            BuildCopyHapToInstallPathParam(infos, hapPathRecord, copyHapToInstallPathParam);
            result = InstalldClient::GetInstance()->CopyHapToInstallPath(copyHapToInstallPathParam);
            CHECK_RESULT(result, "Copy hap to install path failed or code signature hap failed %{public}d");
        } else {
            result = InstalldClient::GetInstance()->MoveHapToCodeDir(hapPathRecord.first, hapPathRecord.second);
            if (result == ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID) {
                LOG_W(BMS_TAG_INSTALLER, "rename hap failed, due to hap not existed");
                return result;
            }
            if (result != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "Move hap to install path failed");
                return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
            }
            result = VerifyCodeSignatureForHap(infos, hapPathRecord.first, hapPathRecord.second);
            if (result != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "enable code signature failed: %{public}d", result);
                return result;
            }
        }
    }
    LOG_I(BMS_TAG_INSTALLER, "codesign end");

    // 2. check encryption of hap
    if ((result = CheckHapEncryption(infos, oldInfo)) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "check encryption of hap failed %{public}d", result);
        return result;
    }

    // move file from temp dir to real installation dir, see FinalProcessHapAndSoForBundleUpdate
    return ERR_OK;
}

void BaseBundleInstaller::ResetInstallProperties()
{
    bundleInstallChecker_->ResetProperties();
    // Reset the SPM facade session; the moved-from session is inert under SPM OFF.
    spmSession_ = BundleSpmManager::InstallSession::CreateDeferred();
    isContainEntry_ = false;
    isAppExist_ = false;
    hasInstalledInUser_ = false;
    isFeatureNeedUninstall_ = false;
    decompressedSourceMap_.clear();
    versionCode_ = 0;
    uninstallModuleVec_.clear();
    installedModules_.clear();
    state_ = InstallerState::INSTALL_START;
    hasShareFilesProcessed_ = false;
    hasOldShareFilesJsonSaved_ = false;
    oldShareFilesJson_.clear();
    singletonState_ = SingletonState::DEFAULT;
    accessTokenId_ = 0;
    spmIdentityUndone_ = false;
    sysEventInfo_.Reset();
    moduleName_.clear();
    verifyCodeParams_.clear();
    pgoParams_.clear();
    otaInstall_ = false;
    signatureFileMap_.clear();
    hapPathRecords_.clear();
    uninstallBundleAppId_.clear();
    uninstallBundleOldAppIds_.clear();
    dualModeBundleName_.clear();
    beforeDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::UNSPECIFIED;
    beforeAppSandboxPolicy_ = AppSandboxPolicy::SHARED_SANDBOX;
    dualModeInstallRole_ = DualModeInstallRole::NONE;
    resolvedDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::UNSPECIFIED;
    dualModeErmsCache_ = DualModeErmsCache{};
    crossModeFetchTruth_ = false;
    tempInfo_ = InstallerBundleTempInfo{};
    isModuleUpdate_ = false;
    isEntryInstalled_ = false;
    isHnpInstalled_ = false;
    entryModuleName_.clear();
    isEnterpriseBundle_ = false;
    isInternaltestingBundle_ = false;
    appIdentifier_.clear();
    bundleAppIdentifier_.clear();
    targetSoPathMap_.clear();
    isAppService_ = false;
    oldApplicationReservedFlag_ = 0;
    moduleSkillInfoMap_.clear();
    appSkillProcessedModulePackages_.clear();
    appSkillNotifyBundleName_.clear();
    oldAppSkillNotifyItems_.clear();
    newAppSkillNotifyItems_.clear();
    appSkillNotifyUserId_ = Constants::INVALID_USERID;
    newExtensionDirs_.clear();
    createExtensionDirs_.clear();
    removeExtensionDirs_.clear();
    existBeforeKeepDataApp_ = false;
    needSetDisposeRule_ = false;
    needDeleteAppTempPath_ = false;
    isPreBundleRecovered_ = false;
    callerToken_ = 0;
    isBundleExist_ = false;
    isBundleCrossAppSharedConfig_ = false;
    isKeepTokenId_ = false;
    appDistributionType_ = Constants::APP_DISTRIBUTION_TYPE_NONE;
    allowListenBundles_.clear();
}

void BaseBundleInstaller::OnSingletonChange(bool killProcess)
{
    if (singletonState_ == SingletonState::DEFAULT) {
        return;
    }
    if (!InitDataMgr()) {
        return;
    }
    // need enable bundle when return
    ScopeGuard enableGuard([&] {
        dataMgr_->EnableBundle(bundleName_);
    });

    InnerBundleInfo info;
    bool isExist = false;
    if (!FetchInnerBundleInfo(info, isExist) || !isExist) {
        LOG_E(BMS_TAG_INSTALLER, "Get innerBundleInfo failed when singleton changed");
        return;
    }
    dataMgr_->DisableBundle(bundleName_);
    InstallParam installParam;
    installParam.needSendEvent = false;
    installParam.SetForceExecuted(true);
    installParam.SetKillProcess(killProcess);
    if (singletonState_ == SingletonState::SINGLETON_TO_NON) {
        LOG_I(BMS_TAG_INSTALLER, "Bundle changes from singleton app to non singleton app");
        installParam.userId = Constants::DEFAULT_USERID;
        UninstallBundle(bundleName_, installParam);
        return;
    }

    if (singletonState_ == SingletonState::NON_TO_SINGLETON) {
        LOG_I(BMS_TAG_INSTALLER, "Bundle changes from non singleton app to singleton app");
        for (const auto &infoItem : info.GetInnerBundleUserInfos()) {
            int32_t installedUserId = infoItem.second.bundleUserInfo.userId;
            if (installedUserId == Constants::DEFAULT_USERID) {
                continue;
            }

            installParam.userId = installedUserId;
            UninstallBundle(bundleName_, installParam);
        }
    }
}

void BaseBundleInstaller::RestoreHaps(const std::vector<std::string> &bundlePaths, const InstallParam &installParam)
{
    if (!installParam.IsRenameInstall() || bundlePaths_.empty() || bundlePaths.empty()) {
        LOG_D(BMS_TAG_INSTALLER, "No need to restore haps");
        return;
    }
    const std::string newPrefix = std::string(ServiceConstants::BUNDLE_MANAGER_SERVICE_PATH) +
        ServiceConstants::GALLERY_DOWNLOAD_PATH + std::to_string(userId_);
    std::string targetDir = bundlePaths.front().substr(0, bundlePaths.front().find_last_of('/') + 1);
    if (bundlePaths.front().find(APP_INSTALL_SANDBOX_PATH) == 0) {
        targetDir = newPrefix + ServiceConstants::PATH_SEPARATOR +
            targetDir.substr(std::strlen(APP_INSTALL_SANDBOX_PATH));
    } else if (bundlePaths.front().find(ServiceConstants::APP_CLONE_SANDBOX_PATH) == 0) {
        targetDir = newPrefix + ServiceConstants::GALLERY_CLONE_PATH +
            targetDir.substr(std::strlen(ServiceConstants::APP_CLONE_SANDBOX_PATH));
    } else {
        LOG_W(BMS_TAG_INSTALLER, "Invalid bundle path: %{public}s", bundlePaths.front().c_str());
        return;
    }

    for (const auto &originPath : bundlePaths_) {
        std::string targetPath = targetDir + originPath.substr(originPath.find_last_of('/') + 1);
        LOG_I(BMS_TAG_INSTALLER, "Restore hap: %{public}s -> %{public}s", originPath.c_str(), targetPath.c_str());
        if (!BundleUtil::RenameFile(originPath, targetPath)) {
            LOG_W(BMS_TAG_INSTALLER, "failed: %{public}s -> %{public}s", originPath.c_str(), targetPath.c_str());
        }
    }
}

void BaseBundleInstaller::SendBundleSystemEvent(const std::string &bundleName, BundleEventType bundleEventType,
    const InstallParam &installParam, InstallScene preBundleScene, ErrCode errCode)
{
    if (std::find(ServiceConstants::EXPECTED_ERROR.begin(), ServiceConstants::EXPECTED_ERROR.end(), errCode) !=
        ServiceConstants::EXPECTED_ERROR.end()) {
        APP_LOGD("No need report for -e:%{public}d", errCode);
        return;
    }
    sysEventInfo_.bundleName = bundleName;
    FillDualModeSysEventFields(bundleEventType, installParam);
    sysEventInfo_.isPreInstallApp = installParam.isPreInstallApp;
    sysEventInfo_.errCode = errCode;
    sysEventInfo_.isFreeInstallMode = (installParam.installFlag == InstallFlag::FREE_INSTALL);
    sysEventInfo_.userId = userId_;
    sysEventInfo_.versionCode = versionCode_;
    sysEventInfo_.preBundleScene = preBundleScene;
    sysEventInfo_.isPatch = installParam.isPatch;
    sysEventInfo_.isKeepData = installParam.isKeepData;
    sysEventInfo_.endTime = BundleUtil::GetCurrentTimeMs();
    sysEventInfo_.npapiPluginStatus = static_cast<int32_t>(npapiPluginStatus_);
    if (bundleEventType == BundleEventType::UNINSTALL) {
        sysEventInfo_.skillCount = static_cast<int32_t>(oldAppSkillNotifyItems_.size());
    } else {
        sysEventInfo_.skillCount = static_cast<int32_t>(newAppSkillNotifyItems_.size());
    }
    GetCallingEventInfo(sysEventInfo_);
    if (InitDataMgr()) {
        dataMgr_->GetOdidByBundleName(bundleName, sysEventInfo_.odid);
        sysEventInfo_.applicationInfoSize = static_cast<int32_t>(dataMgr_->GetAllBundleName().size());
    }
    // Dual-mode observability: policy tells where the app shows (mode-exclusive /
    // diff-package categories), isDiffPackage marks same-name-different-package,
    // currentMode (0=tablet/1=2in1) and appIndex (=10000 for the secondary clone
    // variant) tell which package body is being operated on. Non-dual-mode devices
    // are skipped: the CURRENT_MODE=-1 marker in the sys event already covers them.
    if (DualModeHelper::IsDualModeDevice() &&
        (bundleEventType == BundleEventType::INSTALL || bundleEventType == BundleEventType::UPDATE ||
        bundleEventType == BundleEventType::UNINSTALL || bundleEventType == BundleEventType::RECOVER)) {
        LOG_I(BMS_TAG_INSTALLER,
            "bundle %{public}s eventType=%{public}d dual-mode: policy=%{public}d isDiffPackage=%{public}d "
            "currentMode=%{public}d appIndex=%{public}d",
            bundleName.c_str(), static_cast<int32_t>(bundleEventType),
            sysEventInfo_.deviceModeDistributionPolicy,
            DualModeHelper::IsDiffPackageCategory(static_cast<DeviceModeDistributionPolicy>(
                sysEventInfo_.deviceModeDistributionPolicy)),
            sysEventInfo_.currentMode, sysEventInfo_.appIndex);
    }
    EventReport::SendBundleSystemEvent(bundleEventType, sysEventInfo_);
}

void BaseBundleInstaller::GetCallingEventInfo(EventInfo &eventInfo)
{
    LOG_D(BMS_TAG_INSTALLER, "GetCallingEventInfo start, bundleName:%{public}s", eventInfo.callingBundleName.c_str());
    if (!InitDataMgr()) {
        LOG_E(BMS_TAG_INSTALLER, "Get dataMgr shared_ptr nullptr");
        return;
    }
    if (!dataMgr_->GetBundleNameForUid(eventInfo.callingUid, eventInfo.callingBundleName)) {
        LOG_D(BMS_TAG_INSTALLER, "CallingUid %{public}d is not hap, no bundleName", eventInfo.callingUid);
        eventInfo.callingBundleName = Constants::EMPTY_STRING;
        return;
    }
    BundleInfo bundleInfo;
    if (!dataMgr_->GetBundleInfo(eventInfo.callingBundleName, BundleFlag::GET_BUNDLE_DEFAULT, bundleInfo,
        eventInfo.callingUid / Constants::BASE_USER_RANGE)) {
        LOG_E(BMS_TAG_INSTALLER, "GetBundleInfo failed, bundleName: %{public}s", eventInfo.callingBundleName.c_str());
        return;
    }
    eventInfo.callingAppId = bundleInfo.appId;
}

void BaseBundleInstaller::GetInstallEventInfo(EventInfo &eventInfo)
{
    LOG_D(BMS_TAG_INSTALLER, "GetInstallEventInfo start, bundleName:%{public}s", bundleName_.c_str());
    if (!InitDataMgr()) {
        LOG_E(BMS_TAG_INSTALLER, "Get dataMgr shared_ptr nullptr");
        return;
    }
    InnerBundleInfo info;
    if (!dataMgr_->FetchInnerBundleInfo(bundleName_, info)) {
        LOG_E(BMS_TAG_INSTALLER, "Get innerBundleInfo failed, bundleName: %{public}s", bundleName_.c_str());
        return;
    }
    GetInstallEventInfo(info, eventInfo);
}

void BaseBundleInstaller::GetInstallEventInfo(const InnerBundleInfo &bundleInfo, EventInfo &eventInfo)
{
    LOG_D(BMS_TAG_INSTALLER, "GetInstallEventInfo start, bundleName:%{public}s", bundleInfo.GetBundleName().c_str());
    eventInfo.fingerprint = bundleInfo.GetCertificateFingerprint();
    eventInfo.appDistributionType = bundleInfo.GetAppDistributionType();
    eventInfo.deviceModeDistributionPolicy = static_cast<int32_t>(bundleInfo.GetDeviceModeDistributionPolicy());
    eventInfo.hideDesktopIcon = bundleInfo.IsHideDesktopIconForEvent();
    eventInfo.timeStamp = bundleInfo.GetBundleUpdateTime(userId_);
    // report hapPath and hashValue
    for (const auto &innerModuleInfo : bundleInfo.GetInnerModuleInfos()) {
        eventInfo.filePath.push_back(innerModuleInfo.second.hapPath);
        eventInfo.hashValue.push_back(innerModuleInfo.second.hashValue);
    }
}

void BaseBundleInstaller::SetCallingUid(int32_t callingUid)
{
    sysEventInfo_.callingUid = callingUid;
}

void BaseBundleInstaller::SetCallingTokenId(const Security::AccessToken::AccessTokenID callerToken)
{
    callerToken_ = callerToken;
}

ErrCode BaseBundleInstaller::NotifyBundleStatus(const NotifyBundleEvents &installRes)
{
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    commonEventMgr->NotifyBundleStatus(installRes, dataMgr_);
    return ERR_OK;
}

void BaseBundleInstaller::AddBundleStatus(const NotifyBundleEvents &installRes)
{
    bundleEvents_.emplace_back(installRes);
}

bool BaseBundleInstaller::NotifyAllBundleStatus()
{
    if (bundleEvents_.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "bundleEvents is empty");
        return false;
    }

    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (!dataMgr) {
        LOG_E(BMS_TAG_INSTALLER, "Get dataMgr shared_ptr nullptr");
        return false;
    }

    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    for (const auto &bundleEvent : bundleEvents_) {
        commonEventMgr->NotifyBundleStatus(bundleEvent, dataMgr);
    }
    return true;
}

void BaseBundleInstaller::AddNotifyBundleEvents(const NotifyBundleEvents &notifyBundleEvents)
{
    auto userMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetBundleUserMgr();
    if (userMgr == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "userMgr is null");
        return;
    }

    userMgr->AddNotifyBundleEvents(notifyBundleEvents);
}

ErrCode BaseBundleInstaller::CheckOverlayInstallation(std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    int32_t userId)
{
#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
    std::shared_ptr<BundleOverlayInstallChecker> overlayChecker = std::make_shared<BundleOverlayInstallChecker>();
    return overlayChecker->CheckOverlayInstallation(newInfos, userId, overlayType_);
#else
    LOG_D(BMS_TAG_INSTALLER, "overlay is not supported");
    return ERR_OK;
#endif
}

ErrCode BaseBundleInstaller::CheckOverlayUpdate(const InnerBundleInfo &oldInfo, const InnerBundleInfo &newInfo,
    int32_t userId) const
{
#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
    std::shared_ptr<BundleOverlayInstallChecker> overlayChecker = std::make_shared<BundleOverlayInstallChecker>();
    return overlayChecker->CheckOverlayUpdate(oldInfo, newInfo, userId);
#else
    LOG_D(BMS_TAG_INSTALLER, "overlay is not supported");
    return ERR_OK;
#endif
}

NotifyType BaseBundleInstaller::GetNotifyType()
{
    if (isAppExist_ && hasInstalledInUser_) {
        if (overlayType_ != NON_OVERLAY_TYPE) {
            return NotifyType::OVERLAY_UPDATE;
        }
        return NotifyType::UPDATE;
    }

    if (overlayType_ != NON_OVERLAY_TYPE) {
        return NotifyType::OVERLAY_INSTALL;
    }
    return NotifyType::INSTALL;
}

ErrCode BaseBundleInstaller::CheckArkProfileDir(const InnerBundleInfo &newInfo, const InnerBundleInfo &oldInfo) const
{
    if (newInfo.GetVersionCode() != oldInfo.GetVersionCode()) {
        const auto userInfos = oldInfo.GetInnerBundleUserInfos();
        for (auto iter = userInfos.begin(); iter != userInfos.end(); iter++) {
            int32_t userId = iter->second.bundleUserInfo.userId;
            int32_t gid = (newInfo.GetAppProvisionType() == Constants::APP_PROVISION_TYPE_DEBUG) ?
                GetIntParameter(BMS_KEY_SHELL_UID, ServiceConstants::SHELL_UID) :
                oldInfo.GetUid(userId);
            // Use effective bundle name (considering dual-mode prefix if applicable)
            const std::string &effectiveBundleName = GetEffectiveBundleName();
            ErrCode result = newInfo.GetIsNewVersion() ?
                CreateArkProfile(effectiveBundleName, userId, oldInfo.GetUid(userId), gid) :
                DeleteArkProfile(effectiveBundleName, userId);
            if (result != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "bundleName: %{public}s CheckArkProfileDir failed, result:%{public}d",
                    effectiveBundleName.c_str(), result);
                return result;
            }
        }
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::ProcessAsanDirectory(InnerBundleInfo &info) const
{
    if (dataMgr_ == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "dataMgr_ is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    std::string effectiveBundleName = GetEffectiveBundleName(info);
    const std::string asanLogDir = std::string(ServiceConstants::BUNDLE_ASAN_LOG_DIR) + ServiceConstants::PATH_SEPARATOR
        + std::to_string(userId_) + ServiceConstants::PATH_SEPARATOR + effectiveBundleName
        + ServiceConstants::PATH_SEPARATOR + LOG;
    bool dirExist = false;
    ErrCode errCode = InstalldClient::GetInstance()->IsExistDir(asanLogDir, dirExist);
    if (errCode != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "check asan log directory failed");
        return errCode;
    }
    bool asanEnabled = info.GetAsanEnabled();
    // create asan log directory if asanEnabled is true
    if (asanEnabled) {
        InnerBundleUserInfo newInnerBundleUserInfo;
        if (!info.GetInnerBundleUserInfo(userId_, newInnerBundleUserInfo)) {
            LOG_E(BMS_TAG_INSTALLER, "bundle(%{public}s) get user(%{public}d) failed",
                effectiveBundleName.c_str(), userId_);
            return ERR_APPEXECFWK_USER_NOT_EXIST;
        }
        newInnerBundleUserInfo.bundleName = effectiveBundleName;
        errCode = dataMgr_->GenerateUidAndGid(newInnerBundleUserInfo);
        if (errCode != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "fail to generate uid and gid");
            return errCode;
        }
        BundleUtil::MakeFsConfig(effectiveBundleName, ServiceConstants::HMDFS_CONFIG_PATH, info.GetAppProvisionType(),
            Constants::APP_PROVISION_TYPE_FILE_NAME);
        mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
        CreateDirParam createDirParam;
        createDirParam.bundleName = effectiveBundleName;
        createDirParam.bundleDirScene = BundleDirScene::ASAN_LOG_DIR;
        if ((errCode = InstalldClient::GetInstance()->Mkdir(asanLogDir, mode,
            newInnerBundleUserInfo.uid, newInnerBundleUserInfo.uid, createDirParam)) != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "create asan log directory failed");
            return errCode;
        }
        info.SetAsanLogPath(LOG);
    }
    // clean asan directory
    if (dirExist && !asanEnabled) {
        if ((errCode = CleanAsanDirectory(info)) != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "clean asan log directory failed");
            return errCode;
        }
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CleanAsanDirectory(InnerBundleInfo &info) const
{
    const std::string asanLogDir = std::string(ServiceConstants::BUNDLE_ASAN_LOG_DIR) + ServiceConstants::PATH_SEPARATOR
        + std::to_string(userId_) + ServiceConstants::PATH_SEPARATOR + GetEffectiveBundleName(info);
    ErrCode errCode =
        InstalldClient::GetInstance()->RemoveDir(asanLogDir, BundleDirScene::REMOVE_ASAN_LOG_DIR);
    if (errCode != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "clean asan log path failed");
        return errCode;
    }
    info.SetAsanLogPath("");
    return errCode;
}

void BaseBundleInstaller::AddAppProvisionInfo(const std::string &bundleName,
    const Security::Verify::ProvisionInfo &provisionInfo,
    const InstallParam &installParam) const
{
    AppProvisionInfo appProvisionInfo = bundleInstallChecker_->ConvertToAppProvisionInfo(provisionInfo);
    if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->AddAppProvisionInfo(
        bundleName, appProvisionInfo)) {
        LOG_W(BMS_TAG_INSTALLER, "bundleName: %{public}s add appProvisionInfo failed", bundleName.c_str());
    }
    if (!installParam.specifiedDistributionType.empty()) {
        if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->SetSpecifiedDistributionType(
            bundleName, installParam.specifiedDistributionType)) {
            LOG_W(BMS_TAG_INSTALLER, "bundleName: %{public}s SetSpecifiedDistributionType failed", bundleName.c_str());
        }
    }
    if (!installParam.additionalInfo.empty()) {
        if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->SetAdditionalInfo(
            bundleName, installParam.additionalInfo)) {
            LOG_W(BMS_TAG_INSTALLER, "bundleName: %{public}s SetAdditionalInfo failed", bundleName.c_str());
        }
    }
}

ErrCode BaseBundleInstaller::InnerProcessNativeLibs(InnerBundleInfo &info, const std::string &modulePath)
{
    std::string targetSoPath;
    std::string cpuAbi;
    std::string nativeLibraryPath;
    bool isCompressNativeLibrary = info.IsCompressNativeLibs(info.GetCurModuleName());
    if (info.FetchNativeSoAttrs(modulePackage_, cpuAbi, nativeLibraryPath)) {
        if (isCompressNativeLibrary) {
            InnerProcessTargetSoPath(
                info, isFeatureNeedUninstall_, modulePath, nativeLibraryPath, targetSoPath);
            // for code signature
            targetSoPathMap_.emplace(info.GetCurModuleName(), targetSoPath);
        }
    }

    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "extract module %{public}s targetSo %{public}s abi:%{public}s compress %{public}d",
        modulePath.c_str(), targetSoPath.c_str(), cpuAbi.c_str(), isCompressNativeLibrary);
    std::string signatureFileDir = "";
    auto ret = FindSignatureFileDir(info.GetCurModuleName(), signatureFileDir);
    if (ret != ERR_OK) {
        return ret;
    }
    if (isCompressNativeLibrary) {
        int32_t installMode = static_cast<int32_t>(HapExtractMode::NORMAL);
        if (isFeatureNeedUninstall_) {
            installMode = static_cast<int32_t>(HapExtractMode::BUNDLE_UPDATE);
        } else if (BundleUtil::EndWith(modulePath, ServiceConstants::TMP_SUFFIX)) {
            installMode = static_cast<int32_t>(HapExtractMode::MODULE_UPDATE);
        }
        auto result = ExtractModuleFiles(info, modulePath, nativeLibraryPath, cpuAbi, installMode);

        CHECK_RESULT(result, "fail to extract module dir, error is %{public}d");
        // verify hap or hsp code signature for compressed so files
        result = VerifyCodeSignatureForNativeFiles(info, cpuAbi, targetSoPath, signatureFileDir);
        CHECK_RESULT(result, "fail to VerifyCodeSignature, error is %{public}d");
        // check whether the hap or hsp is encrypted
        result = CheckSoEncryption(info, cpuAbi, targetSoPath);
        CHECK_RESULT(result, "fail to CheckSoEncryption, error is %{public}d");
    } else {
        auto result = InstalldClient::GetInstance()->CreateBundleDir(
            info.GetBundleName(), BundleDirScene::MODULE_DIR, modulePath);
        CHECK_RESULT(result, "fail to create temp bundle dir, error is %{public}d");
        std::vector<std::string> fileNames;
        result = InstalldClient::GetInstance()->GetNativeLibraryFileNames(modulePath_, cpuAbi, fileNames);
        CHECK_RESULT(result, "fail to GetNativeLibraryFileNames, error is %{public}d");
        info.SetNativeLibraryFileNames(modulePackage_, fileNames);
    }
    // dedup so: link the so files recorded in the HAP dedupfiles.json into the
    // extracted target so dir, still inside the staging transaction and before
    // the rename commit; a failure returns through the existing rollback. An
    // empty target so path (the parse-time abi derivation found no intersection)
    // is passed through on purpose: the helper fails closed inside. A manifest
    // with no entry matching the module abi is the trusted zero-match case:
    // the helper only WARNs and the install continues.
    auto result = DedupSoHelper::ProcessDedupSoFiles(modulePath_, info, targetSoPath, cpuAbi);
    // the helper already logged one ERROR with the bundle context for every
    // failure path; avoid a duplicate ERROR at this boundary
    if (result != ERR_OK) {
        LOG_D(BMS_TAG_INSTALLER, "fail to ProcessDedupSoFiles, error is %{public}d", result);
        return result;
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::VerifyCodeSignatureForNativeFiles(InnerBundleInfo &info, const std::string &cpuAbi,
    const std::string &targetSoPath, const std::string &signatureFileDir) const
{
    if (copyHapToInstallPath_) {
        LOG_D(BMS_TAG_INSTALLER, "hap will be copied to install path, verified code signature later");
        return ERR_OK;
    }
    LOG_D(BMS_TAG_INSTALLER, "begin to verify code signature for native files");
    const std::string compileSdkType = info.GetBaseApplicationInfo().compileSdkType;
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.bundleName = bundleName_;
    codeSignatureParam.modulePath = modulePath_;
    codeSignatureParam.cpuAbi = cpuAbi;
    codeSignatureParam.targetSoPath = targetSoPath;
    codeSignatureParam.signatureFileDir = signatureFileDir;
    codeSignatureParam.isEnterpriseBundle = isEnterpriseBundle_;
    codeSignatureParam.isInternaltestingBundle = isInternaltestingBundle_;
    codeSignatureParam.isSideloadApp = isSideloadApp_;
    codeSignatureParam.appIdentifier = appIdentifier_;
    codeSignatureParam.isPreInstalledBundle = IsDataPreloadHap(modulePath_) ? false : info.IsPreInstallApp();
    codeSignatureParam.isCompileSdkOpenHarmony = (compileSdkType == COMPILE_SDK_TYPE_OPEN_HARMONY);
    bundleInstallChecker_->ProcessCodeSignatureParam(verifyRes_, codeSignatureParam);
    spmSession_.FillCodeSignatureParam(verifyRes_, codeSignatureParam);
    return InstalldClient::GetInstance()->VerifyCodeSignature(codeSignatureParam);
}

ErrCode BaseBundleInstaller::VerifyCodeSignatureForHap(const std::unordered_map<std::string, InnerBundleInfo> &infos,
    const std::string &srcHapPath, const std::string &realHapPath)
{
    LOG_D(BMS_TAG_INSTALLER, "begin to verify code signature for hap or internal hsp");
    auto iter = infos.find(srcHapPath);
    if (iter == infos.end()) {
        return ERR_OK;
    }
    const auto &info = iter->second;
    std::string moduleName = info.GetCurModuleName();
    std::string cpuAbi;
    std::string nativeLibraryPath;
    info.FetchNativeSoAttrs(info.GetCurrentModulePackage(), cpuAbi, nativeLibraryPath);
    const std::string compileSdkType = info.GetBaseApplicationInfo().compileSdkType;
    std::string signatureFileDir = "";
    auto ret = FindSignatureFileDir(moduleName, signatureFileDir);
    if (ret != ERR_OK) {
        return ret;
    }
    auto targetSoPath = targetSoPathMap_.find(moduleName);
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.bundleName = info.GetBundleName();
    if (targetSoPath != targetSoPathMap_.end()) {
        codeSignatureParam.targetSoPath = targetSoPath->second;
    }
    codeSignatureParam.cpuAbi = cpuAbi;
    codeSignatureParam.modulePath = realHapPath;
    codeSignatureParam.signatureFileDir = signatureFileDir;
    codeSignatureParam.isEnterpriseBundle = isEnterpriseBundle_;
    codeSignatureParam.isInternaltestingBundle = isInternaltestingBundle_;
    codeSignatureParam.isSideloadApp = isSideloadApp_;
    codeSignatureParam.appIdentifier = appIdentifier_;
    codeSignatureParam.isCompileSdkOpenHarmony = (compileSdkType == COMPILE_SDK_TYPE_OPEN_HARMONY);
    codeSignatureParam.isPreInstalledBundle =
        (copyHapToInstallPath_ || IsDataPreloadHap(realHapPath)) ? false : info.IsPreInstallApp();
    codeSignatureParam.isCompressNativeLibrary = info.IsCompressNativeLibs(info.GetCurModuleName());
    bundleInstallChecker_->ProcessCodeSignatureParam(verifyRes_, codeSignatureParam);
    spmSession_.FillCodeSignatureParam(verifyRes_, codeSignatureParam);
    return InstalldClient::GetInstance()->VerifyCodeSignatureForHap(codeSignatureParam);
}

ErrCode BaseBundleInstaller::CheckSoEncryption(InnerBundleInfo &info, const std::string &cpuAbi,
    const std::string &targetSoPath)
{
    LOG_D(BMS_TAG_INSTALLER, "begin to check so encryption");
    CheckEncryptionParam param;
    param.bundleName = bundleName_;
    param.modulePath = modulePath_;
    param.cpuAbi = cpuAbi;
    param.targetSoPath = targetSoPath;
    int uid = info.GetUid(userId_);
    param.bundleId = uid - userId_ * Constants::BASE_USER_RANGE;
    param.isCompressNativeLibrary = info.IsCompressNativeLibs(info.GetCurModuleName());
    param.appIdentifier = info.GetAppIdentifier();
    param.versionCode = info.GetVersionCode();
    if (info.GetModuleTypeByPackage(modulePackage_) == Profile::MODULE_TYPE_SHARED) {
        param.installBundleType = InstallBundleType::INTER_APP_HSP;
    }
    bool isEncrypted = false;
    ErrCode result = InstalldClient::GetInstance()->CheckEncryption(param, isEncrypted);
    CHECK_RESULT(result, "fail to CheckSoEncryption, error is %{public}d");
    if ((info.GetBaseApplicationInfo().debug || (info.GetAppProvisionType() == Constants::APP_PROVISION_TYPE_DEBUG))
        && isEncrypted) {
        LOG_E(BMS_TAG_INSTALLER, "-n %{public}s debug encrypted bundle is not allowed to install",
            info.GetBundleName().c_str());
        return ERR_APPEXECFWK_INSTALL_DEBUG_ENCRYPTED_BUNDLE_FAILED;
    }
    if (isEncrypted && IsShellOrDevAssistant()) {
        LOG_E(BMS_TAG_INSTALLER, "-n %{public}s encrypted bundle is not allowed for shell",
            info.GetBundleName().c_str());
        return ERR_APPEXECFWK_INSTALL_ENCRYPTED_BUNDLE_NOT_ALLOWED_FOR_SHELL;
    }
    if (isEncrypted) {
        LOG_D(BMS_TAG_INSTALLER, "module %{public}s is encrypted", modulePath_.c_str());
        info.SetApplicationReservedFlag(static_cast<uint32_t>(ApplicationReservedFlag::ENCRYPTED_APPLICATION));
    }
    return ERR_OK;
}

void BaseBundleInstaller::ProcessOldNativeLibraryPath(const std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    uint32_t oldVersionCode, const std::string &oldNativeLibraryPath) const
{
    if (isFeatureNeedUninstall_) {
        return;
    }
    if (((oldVersionCode >= versionCode_) && !otaInstall_) || oldNativeLibraryPath.empty()) {
        return;
    }
    for (const auto &item : newInfos) {
        const auto &moduleInfos = item.second.GetInnerModuleInfos();
        for (const auto &moduleItem: moduleInfos) {
            if (moduleItem.second.compressNativeLibs) {
                // no need to delete library path
                return;
            }
        }
    }
    // dual-mode: old libs live under the prefixed code dir (CreateBundleCodeDir), so clean up the
    // prefixed path; GetEffectiveBundleName() equals bundleName_ in primary mode.
    const std::string &effectiveBundleName = GetEffectiveBundleName();
    std::string oldLibPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        effectiveBundleName + ServiceConstants::PATH_SEPARATOR + ServiceConstants::LIBS;
    if (InstalldClient::GetInstance()->RemoveDir(oldLibPath, BundleDirScene::REMOVE_BUNDLE_LIB_DIR,
        effectiveBundleName) != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER, "bundleNmae: %{public}s remove old libs dir failed", bundleName_.c_str());
    }
}

void BaseBundleInstaller::ProcessAOT(const InstallParam &installParam) const
{
    if (installParam.isFirstBootInstall) {
        LOG_D(BMS_TAG_INSTALLER, "is first boot install, no need to AOT");
        return;
    }
    if (installParam.isOTA || otaInstall_) {
        LOG_D(BMS_TAG_INSTALLER, "is OTA, no need to AOT");
        return;
    }
    if (installParam.isCreateUser) {
        LOG_D(BMS_TAG_INSTALLER, "is create user, no need to AOT");
        return;
    }
    AOTHandler::GetInstance().HandleHapInstallAOTAsync(bundleName_);
}

void BaseBundleInstaller::RemoveOldHapIfOTA(const InstallParam &installParam,
    const std::unordered_map<std::string, InnerBundleInfo> &newInfos, const InnerBundleInfo &oldInfo)
{
    if (!installParam.isOTA || installParam.copyHapToInstallPath) {
        return;
    }
    InnerBundleInfo newInfo;
    if (!GetTempBundleInfo(newInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "get failed for %{public}s", bundleName_.c_str());
        return;
    }
    for (const auto &info : newInfos) {
        std::string oldHapPath = oldInfo.GetModuleHapPath(info.second.GetCurrentModulePackage());
        std::string newHapPath = newInfo.GetModuleHapPath(info.second.GetCurrentModulePackage());
        if (oldHapPath == newHapPath || oldHapPath.find(Constants::BUNDLE_CODE_DIR) == std::string::npos) {
            continue;
        }
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "remove old hap %{public}s", oldHapPath.c_str());
        if (InstalldClient::GetInstance()->RemoveDir(
            oldHapPath, BundleDirScene::REMOVE_MODULE_DIR, oldInfo.GetBundleName()) != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLER, "remove old hap failed, errno: %{public}d", errno);
        }
    }
}

ErrCode BaseBundleInstaller::PrepareInstallPackages(const std::vector<std::string> &inBundlePaths,
    const InstallParam &installParam, SharedBundleInstaller &sharedBundleInstaller,
    std::vector<std::string> &bundlePaths, bool &isLargeInstall)
{
    const bool sharedOnly = inBundlePaths.empty() && !installParam.sharedBundleDirPaths.empty();
    if (!sharedOnly) {
        userId_ = GetUserId(installParam.userId);
        ErrCode result = CheckUserId(userId_);
        CHECK_RESULT(result, "userId check failed %{public}d");

        std::vector<std::string> parsedPaths;
        result = ParseHapPaths(installParam, inBundlePaths, parsedPaths);
        CHECK_RESULT(result, "hap file parse failed %{public}d");
        result = PrepareCompressedPreloadPaths(installParam, parsedPaths);
        CHECK_RESULT(result, "decompress preload archives failed %{public}d");
        const auto mode = installParam.isPreInstallApp ? PackageCheckMode::PREINSTALL : PackageCheckMode::INSTALL;
        result = BundleUtil::CheckFilePath(parsedPaths, bundlePaths, !installParam.isPreInstallApp, mode);
        CHECK_RESULT(result, "hap file check failed %{public}d");
    }
    int64_t totalSize = 0;
    if (!installParam.isPreInstallApp) {
        ErrCode result = BundleUtil::AccumulateInstallPackageSize(bundlePaths, totalSize);
        CHECK_RESULT(result, "get install package size failed %{public}d");
    }
    ErrCode result = sharedBundleInstaller.PrepareFiles(totalSize);
    CHECK_RESULT(result, "prepare cross-app shared bundles failed %{public}d");

    isLargeInstall = installParam.isLargeAppInstall || BundleUtil::IsLargeInstallPackage(totalSize);
    if (isLargeInstall && !installParam.isLargeAppInstall && !BundleUtil::CheckLargeInstallSpace(totalSize)) {
        LOG_E(BMS_TAG_INSTALLER, "insufficient disk space for large install");
        return ERR_APPEXECFWK_INSTALL_DISK_MEM_INSUFFICIENT;
    }
    return sharedBundleInstaller.ParseFiles(isLargeInstall);
}

ErrCode BaseBundleInstaller::CopyHapsToSecurityDir(const InstallParam &installParam,
    std::vector<std::string> &bundlePaths, bool isLargeInstall)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (!installParam.withCopyHaps) {
        LOG_D(BMS_TAG_INSTALLER, "no need to copy preInstallApp to secure dir");
        return ERR_OK;
    }
    for (size_t index = 0; index < bundlePaths.size(); ++index) {
        if (!isLargeInstall && !BundleUtil::CheckSystemSize(bundlePaths[index], APP_INSTALL_PATH)) {
            LOG_E(BMS_TAG_INSTALLER, "install %{private}s failed insufficient disk memory", bundlePaths[index].c_str());
            return ERR_APPEXECFWK_INSTALL_DISK_MEM_INSUFFICIENT;
        }
        auto destination = BundleUtil::CopyFileToSecurityDir(bundlePaths[index], DirType::STREAM_INSTALL_DIR,
            toDeleteTempHapPath_, installParam.IsRenameInstall());
        if (destination.empty()) {
            LOG_E(BMS_TAG_INSTALLER, "copy file %{private}s to security dir failed", bundlePaths[index].c_str());
            return ERR_APPEXECFWK_INSTALL_COPY_HAP_FAILED;
        }
        bundlePaths[index] = destination;
    }
    bundlePaths_ = bundlePaths;
    return ERR_OK;
}

ErrCode BaseBundleInstaller::PrepareCompressedPreloadPaths(const InstallParam &installParam,
    std::vector<std::string> &parsedPaths)
{
    if (!installParam.compressedPreload) {
        return ERR_OK;
    }
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    std::vector<std::string> outPaths;
    ErrCode result = PreCompressHandler::PrepareCompressedPaths(parsedPaths, outPaths,
        toDeleteTempHapPath_, decompressedSourceMap_);
    parsedPaths.swap(outPaths);
    return result;
}

std::string BaseBundleInstaller::GetOriginalSourcePath(const std::string &path) const
{
    auto iter = decompressedSourceMap_.find(path);
    return (iter == decompressedSourceMap_.end()) ? path : iter->second;
}

void BaseBundleInstaller::ProcessAgConfigFile(const InstallParam &installParam, bool oldIsCompressedPreload,
    bool newIsCompressedPreload)
{
    if (!oldIsCompressedPreload && !newIsCompressedPreload) {
        return;
    }
    if (newIsCompressedPreload && !installParam.compressedPreload) {
        return;
    }
    std::string stagedPath;
    if (PreCompressHandler::StageAgConfigFile(decompressedSourceMap_, stagedPath) != ERR_OK) {
        return;
    }
    std::string configPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        bundleName_ + ServiceConstants::PATH_SEPARATOR + ServiceConstants::AG_CONFIG_FILE;
    ErrCode result = stagedPath.empty() ?
        InstalldClient::GetInstance()->RemoveDir(configPath, BundleDirScene::REMOVE_MODULE_DIR, bundleName_) :
        InstalldClient::GetInstance()->MoveHapToCodeDir(stagedPath, configPath);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "process %{public}s failed %{public}d", configPath.c_str(), result);
    }
}

ErrCode BaseBundleInstaller::ParseHapPaths(const InstallParam &installParam,
    const std::vector<std::string> &inBundlePaths, std::vector<std::string> &parsedPaths)
{
    parsedPaths.reserve(inBundlePaths.size());
    if (!installParam.IsRenameInstall()) {
        parsedPaths.assign(inBundlePaths.begin(), inBundlePaths.end());
        return ERR_OK;
    }
    LOG_I(BMS_TAG_INSTALLER, "rename install");
    int32_t userId = sysEventInfo_.callingUid / Constants::BASE_USER_RANGE;
    const std::string newPrefix = std::string(ServiceConstants::BUNDLE_MANAGER_SERVICE_PATH) +
        ServiceConstants::GALLERY_DOWNLOAD_PATH + std::to_string(userId);

    for (const auto &bundlePath : inBundlePaths) {
        if (bundlePath.find("..") != std::string::npos) {
            LOG_E(BMS_TAG_INSTALLER, "path invalid: %{public}s", bundlePath.c_str());
            return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
        }
        if (bundlePath.find(APP_INSTALL_SANDBOX_PATH) == 0) {
            std::string newPath = newPrefix + ServiceConstants::PATH_SEPARATOR +
                bundlePath.substr(std::strlen(APP_INSTALL_SANDBOX_PATH));
            parsedPaths.push_back(newPath);
            LOG_D(BMS_TAG_INSTALLER, "parsed path: %{public}s", newPath.c_str());
        } else if (bundlePath.find(ServiceConstants::APP_CLONE_SANDBOX_PATH) == 0) {
            std::string newPath = newPrefix + ServiceConstants::GALLERY_CLONE_PATH +
                bundlePath.substr(std::strlen(ServiceConstants::APP_CLONE_SANDBOX_PATH));
            parsedPaths.push_back(newPath);
            LOG_D(BMS_TAG_INSTALLER, "parsed path: %{public}s", newPath.c_str());
        } else if (bundlePath.find(APP_INSTALL_ABSOLUTE_PATH) == 0) {
            parsedPaths.push_back(bundlePath);
            LOG_D(BMS_TAG_INSTALLER, "absolute path: %{public}s", bundlePath.c_str());
        } else {
            LOG_E(BMS_TAG_INSTALLER, "path invalid: %{public}s", bundlePath.c_str());
            return ERR_APPEXECFWK_INSTALL_RENAME_INSTALL_FILE_PATH_NOT_START_WITH_APP_INSTALL_SANDBOX;
        }
    }
    ChangeFileStatByParsedPaths(parsedPaths);
    return ERR_OK;
}

void BaseBundleInstaller::ChangeFileStatByParsedPaths(const std::vector<std::string> &parsedPaths)
{
    if (parsedPaths.empty()) {
        return;
    }
    std::filesystem::path hapPath(parsedPaths.front());
    std::string bundleNameDir = hapPath.parent_path().string();
    FileStat fileStat;
    ErrCode res =
        InstalldClient::GetInstance()->GetFileStat(bundleNameDir, BundleDirScene::GET_BMS_FILE_STAT, fileStat);
    int32_t sharedMode = S_IRWXU | S_IRWXG | S_ISGID;
    if (res == ERR_OK && ((static_cast<uint32_t>(fileStat.mode) & ServiceConstants::MODE_BASE) != sharedMode
        || fileStat.gid != ServiceConstants::APP_INSTALL_GID)) {
        LOG_W(BMS_TAG_INSTALLER, "shared dir mode is not correct %{public}d for %{public}s",
            fileStat.mode, bundleNameDir.c_str());
        fileStat.gid = ServiceConstants::APP_INSTALL_GID;
        fileStat.mode = sharedMode;
        InstalldClient::GetInstance()->ChangeFileStat(
            bundleNameDir, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
        fileStat.mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP | S_IROTH | S_IWOTH;
        for (const auto &path : parsedPaths) {
            InstalldClient::GetInstance()->ChangeFileStat(path, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
        }
    }
}

ErrCode BaseBundleInstaller::RenameAllTempDir(const std::unordered_map<std::string, InnerBundleInfo> &newInfos) const
{
    LOG_D(BMS_TAG_INSTALLER, "begin to rename all temp dir");
    ErrCode ret = ERR_OK;
    for (const auto &info : newInfos) {
        if (info.second.IsOnlyCreateBundleUser()) {
            continue;
        }
        if (info.second.GetCurModuleName() == MODULE_NAME_IS_LIBS) {
            LOG_W(BMS_TAG_INSTALLER, "no rename libs module dir again");
            continue;
        }
        if ((ret = RenameModuleDir(info.second)) != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "rename dir failed");
            break;
        }
    }
    RemoveEmptyDirs(newInfos);
    return ret;
}

ErrCode BaseBundleInstaller::FindSignatureFileDir(const std::string &moduleName, std::string &signatureFileDir)
{
    LOG_D(BMS_TAG_INSTALLER, "begin to find code signature file of moudle %{public}s", moduleName.c_str());
    if (verifyCodeParams_.empty()) {
        signatureFileDir = "";
        LOG_D(BMS_TAG_INSTALLER, "verifyCodeParams_ is empty and no need to verify code signature of module %{public}s",
            moduleName.c_str());
        return ERR_OK;
    }
    if (signatureFileTmpMap_.find(moduleName) != signatureFileTmpMap_.end()) {
        signatureFileDir = signatureFileTmpMap_.at(moduleName);
        LOG_D(BMS_TAG_INSTALLER, "signature file of %{public}s is existed in temp map", moduleName.c_str());
        return ERR_OK;
    }
    auto iterator = verifyCodeParams_.find(moduleName);
    if (iterator == verifyCodeParams_.end()) {
        LOG_E(BMS_TAG_INSTALLER, "no signature file dir exist of module %{public}s", moduleName.c_str());
        return ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_FAILED;
    }
    signatureFileDir = verifyCodeParams_.at(moduleName);

    // check validity of the signature file
    auto ret = bundleInstallChecker_->CheckSignatureFileDir(signatureFileDir);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "checkout signature file dir %{private}s failed", signatureFileDir.c_str());
        return ret;
    }

    // copy code signature file to security dir
    std::string destinationStr =
        BundleUtil::CopyFileToSecurityDir(signatureFileDir, DirType::SIG_FILE_DIR, toDeleteTempHapPath_);
    if (destinationStr.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "copy file %{private}s to security dir failed", signatureFileDir.c_str());
        return ERR_APPEXECFWK_INSTALL_COPY_HAP_FAILED;
    }
    if (signatureFileDir.find(ServiceConstants::SIGNATURE_FILE_PATH) != std::string::npos) {
        BundleUtil::DeleteDir(signatureFileDir);
    }
    signatureFileDir = destinationStr;
    signatureFileTmpMap_.emplace(moduleName, destinationStr);
    LOG_D(BMS_TAG_INSTALLER, "signatureFileDir is %{public}s", signatureFileDir.c_str());
    return ERR_OK;
}

std::string BaseBundleInstaller::GetTempHapPath(const InnerBundleInfo &info)
{
    std::string hapPath = GetHapPath(info);
    if (hapPath.empty() || (!BundleUtil::EndWith(hapPath, ServiceConstants::INSTALL_FILE_SUFFIX) &&
        !BundleUtil::EndWith(hapPath, ServiceConstants::HSP_FILE_SUFFIX))) {
        LOG_E(BMS_TAG_INSTALLER, "invalid hapPath %{public}s", hapPath.c_str());
        return "";
    }
    auto posOfPathSep = hapPath.rfind(ServiceConstants::PATH_SEPARATOR);
    if (posOfPathSep == std::string::npos) {
        return "";
    }

    if (isFeatureNeedUninstall_) {
        // dual-mode: +new- rotate dir is under the prefixed code dir, so use the effective name.
        // (hapPath itself is already prefixed via info.GetAppCodePath().)
        return std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
            std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) + GetEffectiveBundleName(info) +
            hapPath.substr(posOfPathSep);
    }
    std::string tempDir = hapPath.substr(0, posOfPathSep + 1) + info.GetCurrentModulePackage();
    if (installedModules_[info.GetCurrentModulePackage()]) {
        tempDir += ServiceConstants::TMP_SUFFIX;
    }

    return tempDir.append(hapPath.substr(posOfPathSep));
}

ErrCode BaseBundleInstaller::CheckHapEncryption(const std::unordered_map<std::string, InnerBundleInfo> &infos,
    const InnerBundleInfo &oldInfo, bool copyHapToInstallPath)
{
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "CheckHapEncryption begin");
    InnerBundleInfo newInfo;
    if (!GetTempBundleInfo(newInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "Get innerBundleInfo failed, bundleName: %{public}s", bundleName_.c_str());
        return ERR_APPEXECFWK_GET_INSTALL_TEMP_BUNDLE_ERROR;
    }
    for (const auto &info : infos) {
        std::string hapPath;
        if (!copyHapToInstallPath) {
            hapPath = info.first;
        } else {
            if (hapPathRecords_.find(info.first) == hapPathRecords_.end()) {
                LOG_E(BMS_TAG_INSTALLER, "path %{public}s cannot be found in hapPathRecord", info.first.c_str());
                return ERR_APPEXECFWK_HAP_ENCRYPTION_CHECK_ERROR;
            }
            hapPath = hapPathRecords_.at(info.first);
        }
        CheckEncryptionParam param;
        param.bundleName = info.second.GetBundleName();
        param.modulePath = hapPath;
        int uid = info.second.GetUid(userId_);
        param.bundleId = uid - userId_ * Constants::BASE_USER_RANGE;
        param.isCompressNativeLibrary = info.second.IsCompressNativeLibs(info.second.GetCurModuleName());
        param.appIdentifier = info.second.GetAppIdentifier();
        param.versionCode = versionCode_;
        if (info.second.GetModuleTypeByPackage(modulePackage_) == Profile::MODULE_TYPE_SHARED) {
            param.installBundleType = InstallBundleType::INTER_APP_HSP;
        }
        bool isEncrypted = false;
        ErrCode result = InstalldClient::GetInstance()->CheckEncryption(param, isEncrypted);
        if (copyHapToInstallPath) {
            CHECK_RESULT(result, "fail to CheckHapEncryption, error is %{public}d");
        }
        if ((info.second.GetBaseApplicationInfo().debug ||
            (info.second.GetAppProvisionType() == Constants::APP_PROVISION_TYPE_DEBUG)) && isEncrypted) {
            LOG_E(BMS_TAG_INSTALLER, "-n %{public}s debug encrypted bundle is not allowed to install",
                bundleName_.c_str());
            return ERR_APPEXECFWK_INSTALL_DEBUG_ENCRYPTED_BUNDLE_FAILED;
        }
        newInfo.SetMoudleIsEncrpted(info.second.GetCurrentModulePackage(), isEncrypted);
    }
    UpdateEncryptionStatus(infos, oldInfo, newInfo);
    if (!tempInfo_.SetTempBundleInfo(newInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "save UpdateInnerBundleInfo failed");
        return ERR_APPEXECFWK_SET_INSTALL_TEMP_BUNDLE_ERROR;
    }
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "CheckHapEncryption end");
    return ERR_OK;
}

void BaseBundleInstaller::UpdateEncryptionStatus(const std::unordered_map<std::string, InnerBundleInfo> &infos,
    const InnerBundleInfo &oldInfo, InnerBundleInfo &newInfo)
{
    if (IsBundleEncrypted(infos, oldInfo, newInfo)) {
        LOG_I(BMS_TAG_INSTALLER, "%{public}s is encrypted", newInfo.GetBundleName().c_str());
        newInfo.SetApplicationReservedFlag(static_cast<uint32_t>(ApplicationReservedFlag::ENCRYPTED_APPLICATION));
    } else {
        LOG_D(BMS_TAG_INSTALLER, "application does not contain encrypted module");
        newInfo.ClearApplicationReservedFlag(static_cast<uint32_t>(ApplicationReservedFlag::ENCRYPTED_APPLICATION));
    }
}

bool BaseBundleInstaller::IsBundleEncrypted(const std::unordered_map<std::string, InnerBundleInfo> &infos,
    const InnerBundleInfo &oldInfo, const InnerBundleInfo &newInfo)
{
    // any of the new module is entryped, then the bundle is entryped
    for (const auto &info : infos) {
        if (newInfo.IsEncryptedMoudle(info.second.GetCurrentModulePackage())) {
            LOG_D(BMS_TAG_INSTALLER, "new installed module is encrypted");
            return true;
        }
    }
    // infos does not contain encrypted module
    // if upgrade, no need to check old bundle
    if (infos.empty() || versionCode_ != oldInfo.GetVersionCode()) {
        return false;
    }
    // if not upgrade and old bundle is not encrypted, the new bundle is alse not encrypted
    if (!oldInfo.IsContainEncryptedModule()) {
        return false;
    }
    // if old bundle is encrypted, check whether all encrypted old modules are updated
    std::vector<std::string> encryptedModuleNames;
    oldInfo.GetAllEncryptedModuleNames(encryptedModuleNames);
    for (const auto &moduleName : encryptedModuleNames) {
        bool moduleUpdated = false;
        for (const auto &info : infos) {
            if (moduleName == info.second.GetModuleName(info.second.GetCurrentModulePackage())) {
                moduleUpdated = true;
                break;
            }
        }
        if (!moduleUpdated) {
            LOG_I(BMS_TAG_INSTALLER, "%{public}s is encrypted and not updated", moduleName.c_str());
            return true;
        }
    }
    return false;
}

ErrCode BaseBundleInstaller::MoveFileToRealInstallationDir(
    const std::unordered_map<std::string, InnerBundleInfo> &infos)
{
    LOG_D(BMS_TAG_INSTALLER, "start to move file to real installation dir");
    for (const auto &info : infos) {
        if (hapPathRecords_.find(info.first) == hapPathRecords_.end()) {
            LOG_E(BMS_TAG_INSTALLER, "path %{public}s cannot be found in hapPathRecord", info.first.c_str());
            return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
        }

        std::string realInstallationPath = GetHapPath(info.second);
        LOG_D(BMS_TAG_INSTALLER, "move hsp or hsp file from path %{public}s to path %{public}s",
            hapPathRecords_.at(info.first).c_str(), realInstallationPath.c_str());
        // 1. move hap or hsp to real installation dir
        auto result = InstalldClient::GetInstance()->MoveFile(hapPathRecords_.at(info.first), realInstallationPath,
            BundleDirScene::MOVE_HAP_TO_INSTALL_DIR, info.second.GetBundleName());
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "move file to real path failed %{public}d", result);
            return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
        }
        FILE *hapFp = fopen(realInstallationPath.c_str(), "r");
        if (hapFp == nullptr) {
            LOG_E(BMS_TAG_INSTALLER, "fopen %{public}s failed, errno: %{public}d", realInstallationPath.c_str(), errno);
            return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
        }
        int32_t hapFd = fileno(hapFp);
        if (hapFd < 0) {
            LOG_E(BMS_TAG_INSTALLER, "open %{public}s failed, errno: %{public}d", realInstallationPath.c_str(), errno);
            (void)fclose(hapFp);
            return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
        }
        if (fsync(hapFd) != 0) {
            LOG_E(BMS_TAG_INSTALLER, "fsync %{public}s failed, errno: %{public}d", realInstallationPath.c_str(), errno);
            (void)fclose(hapFp);
            return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
        }
        (void)fclose(hapFp);
    }
    return ERR_OK;
}

std::string BaseBundleInstaller::GetRealSoPath(const std::string &bundleName,
    const std::string &nativeLibraryPath, bool isNeedDeleteOldPath) const
{
    std::string realSoDir;
    if (isNeedDeleteOldPath) {
        realSoDir.append(Constants::BUNDLE_CODE_DIR).append(ServiceConstants::PATH_SEPARATOR)
            .append(bundleName).append(ServiceConstants::PATH_SEPARATOR)
            .append(LIBS_TMP);
    } else {
        realSoDir.append(Constants::BUNDLE_CODE_DIR).append(ServiceConstants::PATH_SEPARATOR)
            .append(bundleName).append(ServiceConstants::PATH_SEPARATOR)
            .append(nativeLibraryPath);
    }
    return realSoDir;
}

ErrCode BaseBundleInstaller::FinalProcessHapAndSoForBundleUpdate(
    const std::unordered_map<std::string, InnerBundleInfo> &infos,
    bool needCopyHapToInstallPath, bool needDeleteOldLibraryPath)
{
    if (infos.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "infos are empty");
        return ERR_OK;
    }
    // dual-mode: bundleName drives code-dir/so-dir paths and identifiers below; use the effective
    // (prefixed) name so libs/so dirs align with the prefixed code dir (CreateBundleCodeDir).
    std::string bundleName = GetEffectiveBundleName(infos.begin()->second);
    ErrCode result = ERR_OK;
    if (needCopyHapToInstallPath) {
        // move hap file from temp dir to real installation dir
        LOG_I(BMS_TAG_INSTALLER, "-n %{public}s start to move file", bundleName.c_str());
        result = MoveFileToRealInstallationDir(infos);
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "-n %{public}s move file failed %{public}d", bundleName.c_str(), result);
            return result;
        }
    }
    if (needDeleteOldLibraryPath) {
        // move so file from temp dir to real installation dir
        LOG_NOFUNC_I(BMS_TAG_INSTALLER, "-n %{public}s process so start", bundleName.c_str());
        std::string nativeLibraryPath = "";
        bool hasModuleNameIsLibs = false;
        for (const auto &info : infos) {
            if (info.second.GetCurModuleName() == MODULE_NAME_IS_LIBS) {
                hasModuleNameIsLibs = true;
            }
            if (info.second.GetNativeLibraryPath().empty() ||
                info.second.IsLibIsolated(info.second.GetCurModuleName()) ||
                !info.second.IsCompressNativeLibs(info.second.GetCurModuleName())) {
                continue;
            }
            // multi-hap application nativeLiraryPath is same, CheckMultiNativeSo
            nativeLibraryPath = info.second.GetNativeLibraryPath();
            break;
        }
        // delete old native library path
        DeleteOldNativeLibraryPath();
        // if has libs modulename, must rename module dir before rename so dir
        if (hasModuleNameIsLibs) {
            std::string libsModuleDir = std::string(Constants::BUNDLE_CODE_DIR) +
                ServiceConstants::PATH_SEPARATOR + bundleName + MODULE_DIR_IS_LIBS;
            std::string renameDir = libsModuleDir + ServiceConstants::TMP_SUFFIX;
            result = InstalldClient::GetInstance()->RenameModuleDir(renameDir, libsModuleDir,
                bundleName, BundleDirScene::BUNDLE_CODE_DIR);
            if (result != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "rename libs module dir failed, error is %{public}d", result);
                return result;
            }
        }
        if (!nativeLibraryPath.empty()) {
            std::string realSoDir = GetRealSoPath(bundleName, nativeLibraryPath, false);
            InstalldClient::GetInstance()->CreateBundleDir(bundleName, BundleDirScene::SO_DIR, realSoDir);
            std::string tempSoDir = GetRealSoPath(bundleName, nativeLibraryPath, true);
            result = InstalldClient::GetInstance()->RenameModuleDir(tempSoDir, realSoDir,
                bundleName, BundleDirScene::BUNDLE_CODE_DIR);
            if (result != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "-n %{public}s rename module dir failed, error is %{public}d",
                    bundleName.c_str(), result);
                return result;
            }
        }
        LOG_NOFUNC_I(BMS_TAG_INSTALLER, "-n %{public}s process so end", bundleName.c_str());
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::MoveSoFileToRealInstallationDir(
    const std::unordered_map<std::string, InnerBundleInfo> &infos, bool needDeleteOldLibraryPath,
    bool isBundleUpdate)
{
    LOG_D(BMS_TAG_INSTALLER, "start to move so file to real installation dir");
    if (infos.empty()) {
        LOG_NOFUNC_I(BMS_TAG_INSTALLER, "no hap info to process");
        return ERR_OK;
    }
    // dual-mode: bundleName/bundleCodePathName drive code-dir/so-dir paths below; use the effective
    // (prefixed) name to align with the prefixed code dir (CreateBundleCodeDir).
    std::string bundleName = GetEffectiveBundleName();
    std::string bundleCodePathName = isBundleUpdate ?
        (std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) + bundleName) : bundleName;
    if (needDeleteOldLibraryPath) {
        // first delete libs+tmp dir, make sure is empty
        std::string tempSoDir;
        tempSoDir.append(Constants::BUNDLE_CODE_DIR).append(ServiceConstants::PATH_SEPARATOR)
            .append(bundleCodePathName).append(ServiceConstants::PATH_SEPARATOR).append(LIBS_TMP);
        InstalldClient::GetInstance()->RemoveDir(tempSoDir, BundleDirScene::REMOVE_BUNDLE_LIB_DIR, bundleName);
    }
    for (const auto &info : infos) {
        if (info.second.IsLibIsolated(info.second.GetCurModuleName()) ||
            !info.second.IsCompressNativeLibs(info.second.GetCurModuleName())) {
            LOG_NOFUNC_I(BMS_TAG_INSTALLER, "-n %{public}s so isolated or decompressed no necessary to move",
                bundleName.c_str());
            continue;
        }
        std::string cpuAbi = "";
        std::string nativeLibraryPath = "";
        bool isSoExisted = info.second.FetchNativeSoAttrs(info.second.GetCurrentModulePackage(), cpuAbi,
            nativeLibraryPath);
        if (isSoExisted) {
            std::string tempSoDir;
            tempSoDir.append(Constants::BUNDLE_CODE_DIR).append(ServiceConstants::PATH_SEPARATOR)
                .append(bundleCodePathName).append(ServiceConstants::PATH_SEPARATOR)
                .append(info.second.GetCurrentModulePackage())
                .append(ServiceConstants::TMP_SUFFIX).append(ServiceConstants::PATH_SEPARATOR)
                .append(nativeLibraryPath);
            bool isDirExisted = BundleUtil::IsExistDirNoLog(tempSoDir);
            if (!isDirExisted) {
                LOG_NOFUNC_W(BMS_TAG_INSTALLER, "%{public}s not existed not need move", tempSoDir.c_str());
                continue;
            }
            std::string realSoDir = GetRealSoPath(bundleCodePathName, nativeLibraryPath, needDeleteOldLibraryPath);
            LOG_D(BMS_TAG_INSTALLER, "move file from %{public}s to %{public}s", tempSoDir.c_str(), realSoDir.c_str());
            isDirExisted = BundleUtil::IsExistDirNoLog(realSoDir);
            if (!isDirExisted) {
                LOG_NOFUNC_W(BMS_TAG_INSTALLER, "%{public}s not existed", realSoDir.c_str());
                InstalldClient::GetInstance()->CreateBundleDir(bundleName, BundleDirScene::SO_DIR, realSoDir);
            }
            auto result = InstalldClient::GetInstance()->MoveFiles(
                tempSoDir, realSoDir, bundleName, BundleDirScene::MOVE_SO_TO_REAL_PATH);
            if (result != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "move file to real path failed %{public}d", result);
                return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
            }
            RemoveTempSoDir(tempSoDir, bundleName);
            if (!installedModules_[info.second.GetCurrentModulePackage()]) {
                RemoveTempPathOnlyUsedForSo(info.second);
            }
        }
    }
    return ERR_OK;
}

void BaseBundleInstaller::UpdateAppInstallControlled(int32_t userId)
{
#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
    if (!DelayedSingleton<AppControlManager>::GetInstance()->IsAppInstallControlEnabled()) {
        LOG_D(BMS_TAG_INSTALLER, "app control feature is disabled");
        return;
    }

    if (bundleName_.empty() || dataMgr_ == nullptr) {
        LOG_W(BMS_TAG_INSTALLER, "invalid bundleName_ or dataMgr is nullptr");
        return;
    }
    if (!isAppExist_) {
        LOG_W(BMS_TAG_INSTALLER, "bundle %{public}s is not existed", bundleName_.c_str());
        return;
    }

    InnerBundleInfo info;
    tempInfo_.GetTempBundleInfo(info);
    InnerBundleUserInfo userInfo;
    if (!info.GetInnerBundleUserInfo(userId, userInfo)) {
        LOG_W(BMS_TAG_INSTALLER, "current bundle (%{public}s) is not installed at current userId (%{public}d)",
            bundleName_.c_str(), userId);
        return;
    }

    std::string currentAppId = info.GetAppId();
    std::string currentAppIdentifier = info.GetAppIdentifier();
    std::vector<std::string> appIds;
    ErrCode ret = DelayedSingleton<AppControlManager>::GetInstance()->GetAppInstallControlRule(
        AppControlConstants::EDM_CALLING, AppControlConstants::APP_DISALLOWED_UNINSTALL, userId, appIds);
    bool needUpdateInfo = false;
    if (ret == ERR_OK) {
        if ((std::find(appIds.begin(), appIds.end(), currentAppId) != appIds.end()) ||
            (std::find(appIds.begin(), appIds.end(), currentAppIdentifier) != appIds.end())) {
            needUpdateInfo = true;
        }
    }
    if (needUpdateInfo) {
        LOG_W(BMS_TAG_INSTALLER, "bundle %{public}s cannot be removed", bundleName_.c_str());
        userInfo.isRemovable = false;
        info.AddInnerBundleUserInfo(userInfo);
        info.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
        tempInfo_.SetTempBundleInfo(info);
    }
#else
    LOG_W(BMS_TAG_INSTALLER, "app control is disable");
#endif
}

void BaseBundleInstaller::UpdateHasCloudkitConfig()
{
    InnerBundleInfo info;
    tempInfo_.GetTempBundleInfo(info);
    info.UpdateHasCloudkitConfig();
    tempInfo_.SetTempBundleInfo(info);
}

ErrCode BaseBundleInstaller::UninstallBundleFromBmsExtension(const std::string &bundleName)
{
    LOG_D(BMS_TAG_INSTALLER, "start to uninstall bundle from bms extension");
    if (!BundleUtil::IsVmEnabled()) {
        LOG_W(BMS_TAG_INSTALLER, "broker is not started");
        return ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE;
    }
    BmsExtensionDataMgr bmsExtensionDataMgr;
    auto ret = bmsExtensionDataMgr.Uninstall(bundleName);
    if (ret == ERR_OK) {
        LOG_D(BMS_TAG_INSTALLER, "uninstall bundle(%{public}s) from bms extension successfully", bundleName.c_str());
        return ERR_OK;
    }
    if ((ret == ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE) ||
        (ret == ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED)) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall failed due to bundle(%{public}s is not existed)", bundleName.c_str());
        return ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE;
    }
    LOG_E(BMS_TAG_INSTALLER, "uninstall bundle(%{public}s) from bms extension faile due to errcode %{public}d",
        bundleName.c_str(), ret);
    return ret;
}

void BaseBundleInstaller::NotifyHapInstalledToExtension(const std::shared_ptr<BundleDataMgr> &dataMgr,
    const std::string &bundleName, BundleType bundleType, int32_t userId)
{
    // Notification scope contract: module uninstall (application still installed), orphan cleanup,
    // clone/sandbox install, quick fix, SHARED and APP_SERVICE_FWK bundles are not notified.
    if (bundleType == BundleType::SHARED || bundleType == BundleType::APP_SERVICE_FWK) {
        return;
    }
    if (dataMgr == nullptr) {
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "NotifyHapInstalledToExtension dataMgr is null, bundleName: %{public}s",
            bundleName.c_str());
        return;
    }
    BundleInfo bundleInfo;
    if (!dataMgr->GetBundleInfo(bundleName, BundleFlag::GET_BUNDLE_DEFAULT, bundleInfo, userId)) {
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "NotifyHapInstalledToExtension get bundle info failed, bundleName: %{public}s",
            bundleName.c_str());
        return;
    }
    BmsExtensionDataMgr bmsExtensionDataMgr;
    bmsExtensionDataMgr.NotifyHapInstalled(bundleInfo, userId);
}

void BaseBundleInstaller::NotifyHapUninstalledToExtension(const std::string &bundleName, int32_t userId)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    bmsExtensionDataMgr.NotifyHapUninstalled(bundleName, userId);
}

ErrCode BaseBundleInstaller::CheckBundleInBmsExtension(const std::string &bundleName, int32_t userId)
{
    LOG_D(BMS_TAG_INSTALLER, "start to check bundle(%{public}s) from bms extension", bundleName.c_str());
    BmsExtensionDataMgr bmsExtensionDataMgr;
    BundleInfo extensionBundleInfo;
    auto ret = bmsExtensionDataMgr.GetBundleInfo(
        bundleName, static_cast<uint32_t>(BundleFlag::GET_BUNDLE_INFO_WITH_FUSION) |
        static_cast<uint32_t>(BundleFlag::GET_BUNDLE_INFO_WITH_VM), userId, extensionBundleInfo);
    if (ret == ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "the bundle(%{public}s) is already existed in the bms extension", bundleName.c_str());
        return ERR_APPEXECFWK_INSTALL_ALREADY_EXIST;
    }
    return ERR_OK;
}

void BaseBundleInstaller::RemoveTempSoDir(const std::string &tempSoDir, const std::string &bundleName)
{
    LOG_D(BMS_TAG_INSTALLER, "tempSoDir is %{public}s", tempSoDir.c_str());
    auto firstPos = tempSoDir.find(ServiceConstants::TMP_SUFFIX);
    if (firstPos == std::string::npos) {
        LOG_W(BMS_TAG_INSTALLER, "invalid tempSoDir %{public}s", tempSoDir.c_str());
        return;
    }
    auto secondPos = tempSoDir.find(ServiceConstants::PATH_SEPARATOR, firstPos);
    if (secondPos == std::string::npos) {
        LOG_W(BMS_TAG_INSTALLER, "invalid tempSoDir %{public}s", tempSoDir.c_str());
        return;
    }
    auto thirdPos = tempSoDir.find(ServiceConstants::PATH_SEPARATOR, secondPos + 1);
    if (thirdPos == std::string::npos) {
        InstalldClient::GetInstance()->RemoveDir(tempSoDir, BundleDirScene::REMOVE_MODULE_DIR, bundleName);
        return;
    }
    std::string subTempSoDir = tempSoDir.substr(0, thirdPos);
    LOG_D(BMS_TAG_INSTALLER, "subTempSoDir %{public}s", subTempSoDir.c_str());
    InstalldClient::GetInstance()->RemoveDir(subTempSoDir, BundleDirScene::REMOVE_MODULE_DIR, bundleName);
}

ErrCode BaseBundleInstaller::InstallEntryMoudleFirst(std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    InnerBundleInfo &bundleInfo, const InnerBundleUserInfo &innerBundleUserInfo, const InstallParam &installParam)
{
    LOG_D(BMS_TAG_INSTALLER, "start to install entry firstly");
    if (!isAppExist_ || isEntryInstalled_) {
        LOG_D(BMS_TAG_INSTALLER, "no need to install entry firstly");
        return ERR_OK;
    }
    ErrCode result = ERR_OK;
    for (auto &info : newInfos) {
        if (info.second.HasEntry()) {
            modulePath_ = info.first;
            InnerBundleInfo &newInfo = info.second;
            newInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
            bool isReplace = (installParam.installFlag == InstallFlag::REPLACE_EXISTING ||
                installParam.installFlag == InstallFlag::FREE_INSTALL);
            // app exist, but module may not
            result = ProcessBundleUpdateStatus(bundleInfo, newInfo, isReplace, installParam.GetKillProcess());
            if (result == ERR_OK) {
                entryModuleName_ = info.second.GetCurrentModulePackage();
                LOG_D(BMS_TAG_INSTALLER, "entry packageName is %{public}s", entryModuleName_.c_str());
            }
            break;
        }
    }
    isEntryInstalled_ = true;
    return result;
}

ErrCode BaseBundleInstaller::DeliveryProfileToCodeSign() const
{
    LOG_D(BMS_TAG_INSTALLER, "start to delivery sign profile to code signature");
    Security::Verify::ProvisionInfo provisionInfo = verifyRes_.GetProvisionInfo();
    if (provisionInfo.profileBlockLength == 0 || provisionInfo.profileBlock == nullptr) {
        LOG_D(BMS_TAG_INSTALLER, "Emulator does not verify signature");
        return ERR_OK;
    }
    if (provisionInfo.isEnterpriseResigned) {
        LOG_I(BMS_TAG_INSTALLER, "enterprise resigned, skip delivery profile to code signature");
        return ERR_OK;
    }
    if (provisionInfo.distributionType == Security::Verify::AppDistType::ENTERPRISE ||
        provisionInfo.distributionType == Security::Verify::AppDistType::ENTERPRISE_NORMAL ||
        provisionInfo.distributionType == Security::Verify::AppDistType::ENTERPRISE_MDM ||
        provisionInfo.distributionType == Security::Verify::AppDistType::INTERNALTESTING ||
        provisionInfo.distributionType == Security::Verify::AppDistType::DEVELOPER ||
        provisionInfo.type == Security::Verify::ProvisionType::DEBUG) {
        // dual-mode: deliver the sign profile under the effective (prefixed for clone) bundle name so the
        // code signature matches the isolated install identity. dualModeBundleName_ is empty for
        // non-dual-mode apps (and before InitDualModeBundleName runs), so fall back to the provision's
        // original bundle name in that case (old flow).
        const std::string &deliveryBundleName = dualModeBundleName_.empty()
            ? provisionInfo.bundleInfo.bundleName : dualModeBundleName_;
        return spmSession_.DeliverySignProfile(deliveryBundleName,
            provisionInfo.profileBlockLength, provisionInfo.profileBlock.get());
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::RemoveProfileFromCodeSign(const std::string &bundleName) const
{
    LOG_D(BMS_TAG_INSTALLER, "remove sign profile of bundle %{public}s from code signature", bundleName.c_str());
    return InstalldClient::GetInstance()->RemoveSignProfile(bundleName);
}

void BaseBundleInstaller::DeleteOldNativeLibraryPath() const
{
    // dual-mode: old libs live under the prefixed code dir (CreateBundleCodeDir), so clean up the
    // prefixed path; GetEffectiveBundleName() equals bundleName_ in primary mode.
    const std::string &effectiveBundleName = GetEffectiveBundleName();
    std::string oldLibPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        effectiveBundleName + ServiceConstants::PATH_SEPARATOR + ServiceConstants::LIBS;
    if (InstalldClient::GetInstance()->RemoveDir(oldLibPath, BundleDirScene::REMOVE_BUNDLE_LIB_DIR,
        effectiveBundleName) != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER, "bundleNmae: %{public}s remove old libs dir failed", bundleName_.c_str());
    }
}

void BaseBundleInstaller::RemoveTempPathOnlyUsedForSo(const InnerBundleInfo &innerBundleInfo,
    const bool isBundleUpdate) const
{
    LOG_D(BMS_TAG_INSTALLER, "start");
    // dual-mode: temp so path is under the prefixed code dir (CreateBundleCodeDir), so use the
    // effective (prefixed) name for both the path and the RemoveDir identifier.
    std::string effectiveBundleName = GetEffectiveBundleName(innerBundleInfo);
    std::string bundleCodePathName = isBundleUpdate ? (std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) +
        effectiveBundleName) : effectiveBundleName;
    std::string tempDir;
    tempDir.append(Constants::BUNDLE_CODE_DIR).append(ServiceConstants::PATH_SEPARATOR)
        .append(bundleCodePathName).append(ServiceConstants::PATH_SEPARATOR)
        .append(innerBundleInfo.GetCurrentModulePackage())
        .append(ServiceConstants::TMP_SUFFIX);
    bool isDirEmpty = false;
    if (InstalldClient::GetInstance()->IsDirEmpty(tempDir, isDirEmpty) != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER, "IsDirEmpty failed");
    }
    if (isDirEmpty && (InstalldClient::GetInstance()->RemoveDir(
        tempDir, BundleDirScene::REMOVE_MODULE_DIR, effectiveBundleName)) != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLER, "remove tmp so path:%{public}s failed", tempDir.c_str());
    }
    LOG_D(BMS_TAG_INSTALLER, "end");
}

bool BaseBundleInstaller::NeedDeleteOldNativeLib(
    const std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    const InnerBundleInfo &oldInfo)
{
    if (newInfos.empty()) {
        LOG_D(BMS_TAG_INSTALLER, "NewInfos is null");
        return false;
    }

    if (!isAppExist_) {
        LOG_D(BMS_TAG_INSTALLER, "No old app");
        return false;
    }

    if (oldInfo.GetNativeLibraryPath().empty()) {
        LOG_D(BMS_TAG_INSTALLER, "Old app no library");
        return false;
    }

    if ((versionCode_ != oldInfo.GetVersionCode())) {
        LOG_D(BMS_TAG_INSTALLER, "versionCode not same");
        return true;
    }

    if (oldInfo.GetApplicationBundleType() == BundleType::APP_SERVICE_FWK) {
        LOG_D(BMS_TAG_INSTALLER, "Appservice not delete library");
        return false;
    }

    for (const auto &info : newInfos) {
        if (info.second.IsOnlyCreateBundleUser()) {
            LOG_D(BMS_TAG_INSTALLER, "Some hap no update module");
            return false;
        }
    }

    return otaInstall_ || HasAllOldModuleUpdate(oldInfo, newInfos);
}

ErrCode BaseBundleInstaller::UpdateHapToken(bool needUpdate, InnerBundleInfo &newInfo, const bool isDebugGrant)
{
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "UpdateHapToken %{public}s start, needUpdate:%{public}d",
        bundleName_.c_str(), needUpdate);
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    auto bundleUserInfos = newInfo.GetInnerBundleUserInfos();
    for (const auto &uerInfo : bundleUserInfos) {
        if (uerInfo.second.accessTokenId == 0) {
            continue;
        }
        int32_t userId = uerInfo.second.bundleUserInfo.userId;
        if (BundleSpmManager::IsEnabled() &&
            uerInfo.second.accessTokenId == accessTokenId_) {
            // SPM ON: this is the identity the live install session prepared
            // (InitToken/PrepareHapIdentity already carries the NEW policy —
            // for a first install it is a freshly created token, for an update
            // the recovered one). Updating it here would touch the
            // not-yet-committed session identity; the session's own Commit
            // persists the policy. Tokens of OTHER users (outside this
            // session) still get the refresh below. SPM OFF keeps the legacy
            // refresh for every user (equivalence baseline).
            continue;
        }
        // Only apply isDebugGrant for the current installing user to avoid affecting other users
        bool userDebugGrant = (userId == userId_) ? isDebugGrant : false;
        Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
        accessTokenIdEx.tokenIDEx = uerInfo.second.accessTokenIdEx;
        Security::AccessToken::HapInfoCheckResult checkResult;
        int32_t refreshedUid = 0;
        int32_t spmTokenRet = spmSession_.UpdateToken(accessTokenIdEx, newInfo, userId, checkResult,
            verifyRes_.GetProvisionInfo().appServiceCapabilities, false, userDebugGrant,
            0 /* dlpType */, 0 /* appIndex */, &refreshedUid);
        if (spmTokenRet != ERR_OK) {
            LOG_NOFUNC_E(BMS_TAG_INSTALLER, "UpdateHapToken failed %{public}s", bundleName_.c_str());
            SetVerifyPermissionResult(checkResult);
            if (BundleSpmManager::IsRecoverableSpmError(spmTokenRet)) {
                // Bubble the raw AT code up so InstallBundle can run the
                // on-demand recovery and retry.
                return spmTokenRet;
            }
            return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
        }
        // A drift repair inside UpdateToken may have re-targeted the policy
        // update at the identity's live token (ERR_TOKENID_NOT_EXIST on the
        // BMS-recorded id);
        uint32_t recordedTokenId = static_cast<uint32_t>(uerInfo.second.accessTokenIdEx);
        if (needUpdate || accessTokenIdEx.tokenIdExStruct.tokenID != recordedTokenId) {
            newInfo.SetAccessTokenIdEx(accessTokenIdEx, uerInfo.second.bundleUserInfo.userId);
            if (!needUpdate && !tempInfo_.SetTempBundleInfo(newInfo)) {
                LOG_NOFUNC_E(BMS_TAG_INSTALLER, "save repaired token id failed %{public}s",
                    bundleName_.c_str());
                return ERR_APPEXECFWK_SET_INSTALL_TEMP_BUNDLE_ERROR;
            }
        }
        if (refreshedUid > 0) {
            // The AT side refreshed the token-bound uid: persist it into the
            // main user info (uid and gids[0] stay paired).
            InnerBundleUserInfo updatedUserInfo;
            if (newInfo.GetInnerBundleUserInfo(userId, updatedUserInfo) &&
                updatedUserInfo.uid != refreshedUid) {
                updatedUserInfo.uid = refreshedUid;
                updatedUserInfo.appUid = refreshedUid;
                updatedUserInfo.gids.clear();
                updatedUserInfo.gids.emplace_back(refreshedUid);
                newInfo.AddInnerBundleUserInfo(updatedUserInfo);
                LOG_NOFUNC_I(BMS_TAG_INSTALLER,
                    "UpdateHapToken persisted refreshed uid, bundle:%{public}s uid:%{public}d",
                    bundleName_.c_str(), refreshedUid);
                // The caller holds a LOCAL copy and needUpdate (a type change)
                // is false for normal updates, so the tail save does not run:
                // persist the refreshed uid into the temp info HERE, otherwise
                // MarkInstallFinish writes the OLD uid to the memory cache and
                // the DB while the directory owners move to the refreshed one
                // (AT/DB/fs drift). Saved before the (irreversible) chown so a
                // save failure fails the update with the file system untouched.
                if (!tempInfo_.SetTempBundleInfo(newInfo)) {
                    LOG_NOFUNC_E(BMS_TAG_INSTALLER, "save refreshed uid failed %{public}s",
                        bundleName_.c_str());
                    return ERR_APPEXECFWK_SET_INSTALL_TEMP_BUNDLE_ERROR;
                }
                // The uid is the authoritative value now (the AT side already
                // rebound the token and the temp info above persists it):
                // refresh every application-uid-bound directory tree to the
                // new uid. Best effort — the owner change cannot be undone, so
                // a failure is reported instead of rolling the update back.
                RefreshBundleDirsAfterUidChange(newInfo, userId,
                    Constants::INITIAL_APP_INDEX, refreshedUid);
            }
        }

        const std::map<std::string, InnerBundleCloneInfo> &cloneInfos = uerInfo.second.cloneInfos;
        for (const auto &cloneInfoPair : cloneInfos) {
            Security::AccessToken::AccessTokenIDEx cloneAccessTokenIdEx;
            cloneAccessTokenIdEx.tokenIDEx = cloneInfoPair.second.accessTokenIdEx;
            Security::AccessToken::HapInfoCheckResult checkResult;
            int32_t cloneRefreshedUid = 0;
            int32_t cloneTokenRet = spmSession_.UpdateToken(cloneAccessTokenIdEx, newInfo, userId,
                checkResult, verifyRes_.GetProvisionInfo().appServiceCapabilities, false, false,
                0 /* dlpType */, cloneInfoPair.second.appIndex, &cloneRefreshedUid);
            if (cloneTokenRet != ERR_OK) {
                LOG_NOFUNC_E(BMS_TAG_INSTALLER, "UpdateHapToken failed %{public}s", bundleName_.c_str());
                SetVerifyPermissionResult(checkResult);
                if (BundleSpmManager::IsRecoverableSpmError(cloneTokenRet)) {
                    return cloneTokenRet;
                }
                return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
            }
            // Same drift-repair persist as the main identity above (the clone
            // record keeps its per-appIndex entry; same accessTokenIdEx-based
            // comparison — the token is built from that field).
            uint32_t recordedCloneTokenId = static_cast<uint32_t>(cloneInfoPair.second.accessTokenIdEx);
            if (needUpdate ||
                cloneAccessTokenIdEx.tokenIdExStruct.tokenID != recordedCloneTokenId) {
                newInfo.SetAccessTokenIdExWithAppIndex(cloneAccessTokenIdEx,
                    uerInfo.second.bundleUserInfo.userId, cloneInfoPair.second.appIndex);
                if (!needUpdate && !tempInfo_.SetTempBundleInfo(newInfo)) {
                    LOG_NOFUNC_E(BMS_TAG_INSTALLER, "save repaired clone token id failed %{public}s",
                        bundleName_.c_str());
                    return ERR_APPEXECFWK_SET_INSTALL_TEMP_BUNDLE_ERROR;
                }
            }
            if (cloneRefreshedUid > 0 && cloneRefreshedUid != cloneInfoPair.second.uid) {
                // Persist the AT-refreshed clone uid (same pattern as the main
                // identity above): the temp-info save happens HERE because the
                // caller's local copy would otherwise be dropped.
                newInfo.UpdateCloneUid(uerInfo.second.bundleUserInfo.userId,
                    cloneInfoPair.second.appIndex, cloneRefreshedUid);
                LOG_NOFUNC_I(BMS_TAG_INSTALLER,
                    "UpdateHapToken persisted refreshed clone uid, bundle:%{public}s appIndex:%{public}d "
                    "uid:%{public}d", bundleName_.c_str(), cloneInfoPair.second.appIndex, cloneRefreshedUid);
                if (!tempInfo_.SetTempBundleInfo(newInfo)) {
                    LOG_NOFUNC_E(BMS_TAG_INSTALLER, "save refreshed clone uid failed %{public}s",
                        bundleName_.c_str());
                    return ERR_APPEXECFWK_SET_INSTALL_TEMP_BUNDLE_ERROR;
                }
                // Refresh the clone directory trees to the refreshed uid
                // (best effort, same reasoning as the main identity above).
                RefreshBundleDirsAfterUidChange(newInfo, uerInfo.second.bundleUserInfo.userId,
                    cloneInfoPair.second.appIndex, cloneRefreshedUid);
            }
        }
    }
    if (needUpdate && !tempInfo_.SetTempBundleInfo(newInfo)) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLER, "save UpdateInnerBundleInfo failed %{public}s", bundleName_.c_str());
        return ERR_APPEXECFWK_SET_INSTALL_TEMP_BUNDLE_ERROR;
    }
    return ERR_OK;
}

#ifdef APP_DOMAIN_VERIFY_ENABLED
void BaseBundleInstaller::PrepareSkillUri(const std::vector<Skill> &skills,
    std::vector<AppDomainVerify::SkillUri> &skillUris) const
{
    for (const auto &skill : skills) {
        if (!skill.domainVerify) {
            continue;
        }
        for (const auto &uri : skill.uris) {
            if (uri.scheme != SKILL_URI_SCHEME_HTTPS) {
                continue;
            }
            AppDomainVerify::SkillUri skillUri;
            skillUri.scheme = uri.scheme;
            skillUri.host = uri.host;
            skillUri.port = uri.port;
            skillUri.path = uri.path;
            skillUri.pathStartWith = uri.pathStartWith;
            skillUri.pathRegex = uri.pathRegex;
            skillUri.type = uri.type;
            skillUris.push_back(skillUri);
        }
    }
}
#endif

void BaseBundleInstaller::UpdateDynamicSkills()
{
    InnerBundleInfo info;
    if (!GetTempBundleInfo(info)) {
        LOG_E(BMS_TAG_INSTALLER, "GetTempBundleInfo failed, bundleName: %{public}s", bundleName_.c_str());
        return;
    }
    info.UpdateDynamicSkills();
    (void)tempInfo_.SetTempBundleInfo(info);
}

void BaseBundleInstaller::VerifyDomain()
{
#ifdef APP_DOMAIN_VERIFY_ENABLED
    LOG_D(BMS_TAG_INSTALLER, "start to verify domain");
    InnerBundleInfo bundleInfo;
    if (!GetTempBundleInfo(bundleInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "Get innerBundleInfo failed, bundleName: %{public}s", bundleName_.c_str());
        return;
    }
    std::string appIdentifier = bundleInfo.GetAppIdentifier();
    if (isAppExist_) {
        LOG_NOFUNC_I(BMS_TAG_INSTALLER, "app exist, need to clear old domain info");
        ClearDomainVerifyStatus(appIdentifier, bundleName_);
    }
    std::vector<AppDomainVerify::SkillUri> skillUris;
    for (const auto &abilityInfo : bundleInfo.GetInnerAbilityInfos()) {
        std::vector<Skill> mergedBuffer;
        auto &skills = bundleInfo.GetMergedSkills(abilityInfo.first, abilityInfo.second.skills, mergedBuffer);
        PrepareSkillUri(skills, skillUris);
    }
    if (skillUris.empty()) {
        LOG_NOFUNC_I(BMS_TAG_INSTALLER, "no skill uri need to verify domain");
        return;
    }
    std::string fingerprint = bundleInfo.GetCertificateFingerprint();
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "start VerifyDomain, size: %{public}zu", skillUris.size());
    // call VerifyDomain
    std::string identity = IPCSkeleton::ResetCallingIdentity();
    DelayedSingleton<AppDomainVerify::AppDomainVerifyMgrClient>::GetInstance()->VerifyDomain(
        appIdentifier, bundleName_, fingerprint, skillUris);
    IPCSkeleton::SetCallingIdentity(identity);
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "end VerifyDomain");
#else
    LOG_I(BMS_TAG_INSTALLER, "app domain verify is disabled");
    return;
#endif
}

void BaseBundleInstaller::ClearDomainVerifyStatus(const std::string &appIdentifier,
    const std::string &bundleName) const
{
#ifdef APP_DOMAIN_VERIFY_ENABLED
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "start ClearDomainVerifyStatus");
    std::string identity = IPCSkeleton::ResetCallingIdentity();
    // call ClearDomainVerifyStatus
    if (!DelayedSingleton<AppDomainVerify::AppDomainVerifyMgrClient>::GetInstance()->ClearDomainVerifyStatus(
        appIdentifier, bundleName)) {
        LOG_W(BMS_TAG_INSTALLER, "ClearDomainVerifyStatus failed");
    }
    IPCSkeleton::SetCallingIdentity(identity);
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "end ClearDomainVerifyStatus");
#else
    LOG_I(BMS_TAG_INSTALLER, "app domain verify is disabled");
    return;
#endif
}

bool BaseBundleInstaller::IsRdDevice() const
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    bool res = bmsExtensionDataMgr.IsRdDevice();
    if (res) {
        LOG_I(BMS_TAG_INSTALLER, "current device is rd device");
        return true;
    }
    return false;
}

ArkStartupCache BaseBundleInstaller::CreateArkStartupCacheParameter(const std::string &bundleName,
    int32_t userId, BundleType bundleType, int32_t uid)
{
    std::string el1ArkStartupCachePath = ServiceConstants::SYSTEM_OPTIMIZE_PATH +
        bundleName + ServiceConstants::ARK_STARTUP_CACHE_DIR;
    el1ArkStartupCachePath = el1ArkStartupCachePath.replace(el1ArkStartupCachePath.find("%"), 1,
        std::to_string(userId));
    ArkStartupCache createArk;
    createArk.bundleName = bundleName;
    createArk.bundleType = bundleType;
    createArk.cacheDir = el1ArkStartupCachePath;
    createArk.mode = ServiceConstants::SYSTEM_OPTIMIZE_MODE;
    createArk.uid = uid;
    createArk.gid = uid;
    return createArk;
}

ErrCode BaseBundleInstaller::CreateArkStartupCache(const ArkStartupCache &createArk) const
{
    if (createArk.bundleType != BundleType::APP && createArk.bundleType != BundleType::ATOMIC_SERVICE) {
        LOG_W(BMS_TAG_INSTALLER, "%{public}s is not app or atomic service, not allow create ark startup cache dir",
            createArk.bundleName.c_str());
        return ERR_APPEXECFWK_ARK_STARTUP_CACHE_ONLY_ALLOW_CREATE_APP_OR_ATOMIC;
    }

    std::unordered_set<std::string> startupBundles;
    BundleParser::ParseArkStartupCacheConfig(ServiceConstants::APP_STARTUP_CACHE_CONG, startupBundles);
    if (startupBundles.find(createArk.bundleName) == startupBundles.end()) {
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "%{public}s is not in startupBundles", createArk.bundleName.c_str());
        return ERR_APPEXECFWK_ARK_STARTUP_CACHE_ONLY_ALLOW_CREATE_IN_WHITE_LIST;
    }

    CreateDirParam createDirParam;
    createDirParam.bundleName = createArk.bundleName;
    createDirParam.bundleDirScene = BundleDirScene::EL1_ARK_STARTUP_CACHE_DIR;
    ErrCode result = InstalldClient::GetInstance()->Mkdir(createArk.cacheDir,
        createArk.mode, createArk.uid, createArk.gid, createDirParam);
    if (result != ERR_OK) {
        LOG_W(BMS_TAG_DEFAULT, "-n: %{public}s, Mkdir %{public}s failed, error:%{public}d",
            createArk.bundleName.c_str(), createArk.cacheDir.c_str(), errno);
        return result;
    }
    ErrCode ret = InstalldClient::GetInstance()->SetArkStartupCacheApl(createArk.bundleName, createArk.cacheDir);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_DEFAULT, "-n: %{public}s, SetArkStartupCacheApl failed, error:%{public}d",
            createArk.bundleName.c_str(), ret);
        ErrCode removeRet = InstalldClient::GetInstance()->RemoveDir(createArk.cacheDir,
            BundleDirScene::REMOVE_ARK_START_UP_CACHE_DIR, createArk.bundleName);
        if (removeRet != ERR_OK) {
            LOG_E(BMS_TAG_DEFAULT, "-n: %{public}s, RemoveDir %{public}s failed, error:%{public}d",
                createArk.bundleName.c_str(), createArk.cacheDir.c_str(), removeRet);
        }
    }
    return ret;
}

ErrCode BaseBundleInstaller::DeleteArkStartupCache(const std::string &cacheDir,
    const std::string &bundleName, int32_t userId) const
{
    std::string el1ArkStartupCachePath = cacheDir + bundleName + ServiceConstants::ARK_STARTUP_CACHE_DIR;
    el1ArkStartupCachePath = el1ArkStartupCachePath.replace(el1ArkStartupCachePath.find("%"), 1,
        std::to_string(userId));
    return InstalldClient::GetInstance()->RemoveDir(
        el1ArkStartupCachePath, BundleDirScene::REMOVE_ARK_START_UP_CACHE_DIR, bundleName);
}

void BaseBundleInstaller::SetVerifyPermissionResult(const Security::AccessToken::HapInfoCheckResult &checkResult)
{
    auto result = BundlePermissionMgr::GetCheckResultMsg(checkResult);
    SetCheckResultMsg(result);
    LOG_NOFUNC_E(BMS_TAG_INSTALLER, "%{public}s", result.c_str());
}

ErrCode BaseBundleInstaller::RollbackHmpUserInfo(const std::string &bundleName)
{
    LOG_I(BMS_TAG_INSTALLER, "RollbackHmpInstall %{public}s start", bundleName.c_str());
    if (bundleName.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "rollback hmp bundle name empty");
        return ERR_APPEXECFWK_UNINSTALL_INVALID_NAME;
    }
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR;
    }
    auto &mtx = dataMgr_->GetBundleMutex(bundleName);
    std::lock_guard lock {mtx};
    InnerBundleInfo oldInfo;
    if (!dataMgr_->FetchInnerBundleInfo(bundleName, oldInfo)) {
        LOG_W(BMS_TAG_INSTALLER, "rollback hmp bundle info missing");
        return ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE;
    }
    std::set<int32_t> userIds;
    if (!dataMgr_->GetInnerBundleInfoUsers(bundleName, userIds)) {
        LOG_W(BMS_TAG_INSTALLER, "rollback hmp bundle users missing");
        return ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE;
    }
    for (auto userId : userIds) {
        if (oldInfo.GetApplicationBundleType() == BundleType::ATOMIC_SERVICE &&
            oldInfo.GetUid(userId) != Constants::INVALID_UID) {
            std::string bundleDataDir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[1]
                + ServiceConstants::PATH_SEPARATOR + std::to_string(userId) + ServiceConstants::BASE +
                oldInfo.GetBundleName();
            PrepareBundleDirQuota(oldInfo.GetBundleName(), oldInfo.GetUid(userId), bundleDataDir, 0);
        }
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::RollbackHmpCommonInfo(const std::string &bundleName)
{
    if (bundleName.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "rollback hmp bundle name empty");
        return ERR_APPEXECFWK_UNINSTALL_INVALID_NAME;
    }
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR;
    }
    auto &mtx = dataMgr_->GetBundleMutex(bundleName);
    std::lock_guard lock {mtx};
    InnerBundleInfo oldInfo;
    if (!dataMgr_->FetchInnerBundleInfo(bundleName, oldInfo)) {
        LOG_W(BMS_TAG_INSTALLER, "rollback hmp bundle info missing");
        return ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE;
    }
    if (!dataMgr_->UpdateBundleInstallState(GetEffectiveBundleName(oldInfo), InstallState::UNINSTALL_START)) {
        APP_LOGE("rollback hmp start uninstall failed");
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR;
    }
    if (!dataMgr_->UpdateBundleInstallState(GetEffectiveBundleName(oldInfo), InstallState::UNINSTALL_SUCCESS)) {
        LOG_E(BMS_TAG_INSTALLER, "rollback hmp delete inner info failed");
        return ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR;
    }
    PreInstallBundleInfo preInfo;
    preInfo.SetBundleName(bundleName);
    if (!dataMgr_->DeletePreInstallBundleInfo(bundleName, preInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "rollback hmp delete pre install info failed");
    }
#ifdef BUNDLE_FRAMEWORK_QUICK_FIX
    std::shared_ptr<QuickFixDataMgr> quickFixDataMgr = DelayedSingleton<QuickFixDataMgr>::GetInstance();
    if (quickFixDataMgr != nullptr) {
        LOG_D(BMS_TAG_INSTALLER, "DeleteInnerAppQuickFix when bundleName :%{public}s uninstall",
            oldInfo.GetBundleName().c_str());
        quickFixDataMgr->DeleteInnerAppQuickFix(oldInfo.GetBundleName());
    }
#endif
    if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo(
        GetEffectiveBundleName(oldInfo))) {
        LOG_W(BMS_TAG_INSTALLER, "bundleName: %{public}s delete appProvisionInfo failed.",
            oldInfo.GetBundleName().c_str());
    }
    DeleteRouterInfo(oldInfo);
    BundleResourceHelper::DeleteBundleResourceInfo(oldInfo, userId_, false);
    RemoveProfileFromCodeSign(GetEffectiveBundleName(oldInfo));
    ClearDomainVerifyStatus(oldInfo.GetAppIdentifier(), oldInfo.GetBundleName());
    return ERR_OK;
}

void BaseBundleInstaller::DeleteUseLessSharefilesForDefaultUser(const std::string &bundleName,
    int32_t userId) const
{
    if (userId == Constants::DEFAULT_USERID) {
        LOG_D(BMS_TAG_INSTALLD, "bundle %{public}s delete useless sharefiles for userid:%{public}d",
            bundleName.c_str(), userId);
        std::set<int32_t> currentUserIds = dataMgr_->GetAllUser();
        for (int32_t user : currentUserIds) {
            std::string dataDir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[1] +
                ServiceConstants::PATH_SEPARATOR + std::to_string(user);
            std::string shareFilesDataDir = dataDir + ServiceConstants::SHAREFILES + bundleName;
            InstalldClient::GetInstance()->RemoveDir(
                shareFilesDataDir, BundleDirScene::REMOVE_SHARE_FILE_DIR, bundleName);
        }
    }
    return;
}

ErrCode BaseBundleInstaller::CleanShaderCache(const InnerBundleInfo &oldInfo,
    const std::string &bundleName, int32_t userId) const
{
    LOG_D(BMS_TAG_INSTALLER, "start for -n:%{public}s -u:%{public}d", bundleName.c_str(), userId);
    std::vector<std::string> dirs;
    std::vector<int32_t> allAppIndexes = {0};
    std::vector<int32_t> cloneAppIndexes = dataMgr_->GetCloneAppIndexesByInnerBundleInfo(oldInfo, userId);
    allAppIndexes.insert(allAppIndexes.end(), cloneAppIndexes.begin(), cloneAppIndexes.end());
    for (int32_t appIndex: allAppIndexes) {
        std::string cloneBundleName = bundleName;
        if (appIndex != 0) {
            cloneBundleName = BundleCloneCommonHelper::GetCloneDataDir(bundleName, appIndex);
        }

        // clean shader cache in /system_optimize
        std::string systemOptimizeShaderCache = ServiceConstants::SYSTEM_OPTIMIZE_PATH +
            cloneBundleName + ServiceConstants::SHADER_CACHE_SUBDIR;
        systemOptimizeShaderCache = systemOptimizeShaderCache.replace(systemOptimizeShaderCache.find("%"),
            1, std::to_string(userId));
        dirs.emplace_back(systemOptimizeShaderCache);
    }

    ErrCode result =
        InstalldClient::GetInstance()->CleanBundleDirs(dirs, true, bundleName, BundleDirScene::CLEAN_SHADER_CACHE_DIR);
    if (result != ERR_OK) {
        LOG_W(BMS_TAG_DEFAULT, "clean bundle shader cache dirs failed, error:%{public}d", result);
        return result;
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CleanArkStartupCache(const std::string &bundleName) const
{
    LOG_D(BMS_TAG_INSTALLER, "start for -n:%{public}s", bundleName.c_str());
    std::string el1ArkStartupCachePath = ServiceConstants::SYSTEM_OPTIMIZE_PATH + bundleName +
        ServiceConstants::ARK_STARTUP_CACHE_DIR;
    std::vector<std::string> dirs;
    auto userIds = dataMgr_->GetUserIds(bundleName);
    for (const auto &userId : userIds) {
        auto multiPath = el1ArkStartupCachePath;
        multiPath = multiPath.replace(multiPath.find("%"), 1, std::to_string(userId));
        dirs.emplace_back(multiPath);
    }

    if (dirs.empty()) {
        return ERR_OK;
    }
    ErrCode result = InstalldClient::GetInstance()->CleanBundleDirs(
        dirs, true, bundleName, BundleDirScene::CLEAN_ARK_STARTUP_CACHE_DIR);
    if (result != ERR_OK) {
        LOG_W(BMS_TAG_DEFAULT, "clean bundle shader cache dirs failed, error:%{public}d", result);
        return result;
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::DeleteCloudShader(const std::string &bundleName) const
{
    std::string newShaderCloudPath;
    newShaderCloudPath.append(ServiceConstants::NEW_CLOUD_SHADER_PATH).append(bundleName);
    LOG_D(BMS_TAG_INSTALLER, "DeleteCloudShader %{public}s", newShaderCloudPath.c_str());
    return InstalldClient::GetInstance()->RemoveDir(
        newShaderCloudPath, BundleDirScene::REMOVE_CLOUD_SHADER_CACHE_DIR, bundleName, true);
}

ErrCode BaseBundleInstaller::DeleteEl1ShaderAndArkStartupCache(const InnerBundleInfo &oldInfo,
    const std::string &bundleName, int32_t userId) const
{
    std::vector<int32_t> allAppIndexes = {0};
    std::vector<int32_t> cloneAppIndexes = dataMgr_->GetCloneAppIndexesByInnerBundleInfo(oldInfo, userId);
    allAppIndexes.insert(allAppIndexes.end(), cloneAppIndexes.begin(), cloneAppIndexes.end());

    std::vector<std::string> dirs;
    for (int32_t appIndex: allAppIndexes) {
        std::string cloneBundleName = bundleName;
        if (appIndex != 0) {
            cloneBundleName = BundleCloneCommonHelper::GetCloneDataDir(bundleName, appIndex);
        }

        // Remove shader cache in /system_optimize
        std::string systemOptimizeShaderCache = ServiceConstants::SYSTEM_OPTIMIZE_PATH +
            cloneBundleName;
        systemOptimizeShaderCache = systemOptimizeShaderCache.replace(systemOptimizeShaderCache.find("%"),
            1, std::to_string(userId));
        dirs.emplace_back(systemOptimizeShaderCache);
    }

    ErrCode result =
        InstalldClient::GetInstance()->CleanBundleDirs(dirs, false, bundleName, BundleDirScene::CLEAN_EL1_CACHE_DIR);
    if (result != ERR_OK) {
        LOG_W(BMS_TAG_DEFAULT, "delete el1 bundle shader cache dirs failed, error:%{public}d", result);
        return result;
    }
    return ERR_OK;
}

std::string BaseBundleInstaller::GetCheckResultMsg() const
{
    return bundleInstallChecker_->GetCheckResultMsg();
}

void BaseBundleInstaller::SetCheckResultMsg(const std::string checkResultMsg) const
{
    bundleInstallChecker_->SetCheckResultMsg(checkResultMsg);
}

bool BaseBundleInstaller::VerifyActivationLock() const
{
    LOG_I(BMS_TAG_INSTALLER, "verify activation lock start");
    int32_t mode = GetIntParameter(IS_ROOT_MODE_PARAM, USER_MODE);
    if (mode != USER_MODE) {
        char enableActivationLock[BMS_ACTIVATION_LOCK_VAL_LEN] = {0};
        int32_t ret = GetParameter(BMS_ACTIVATION_LOCK, "", enableActivationLock, BMS_ACTIVATION_LOCK_VAL_LEN);
        if (ret <= 0) {
            return true;
        }
        if (std::strcmp(enableActivationLock, BMS_TRUE) != 0) {
            LOG_D(BMS_TAG_INSTALLER, "activation lock no check, because lock is off");
            return true;
        }
    }

    BmsExtensionDataMgr bmsExtensionDataMgr;
    bool pass = false;
    ErrCode res = bmsExtensionDataMgr.VerifyActivationLock(pass);
    if ((res == ERR_OK) && !pass) {
        LOG_E(BMS_TAG_INSTALLER, "machine be controlled, not allow to install app");
        return false;
    }

    LOG_D(BMS_TAG_INSTALLER, "activation lock pass");
    // otherwise, pass
    return true;
}

ErrCode BaseBundleInstaller::CheckAppBlackList(const std::string &bundleName, const int32_t userId) const
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    return bmsExtensionDataMgr.CheckAppBlackList(bundleName, userId);
}

bool BaseBundleInstaller::CheckWhetherCanBeUninstalled(const std::string &bundleName,
    const std::string &appIdentifier) const
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    LOG_D(BMS_TAG_INSTALLER, "CheckUninstall %{public}s", bundleName.c_str());
    bool res = bmsExtensionDataMgr.CheckWhetherCanBeUninstalled(bundleName, appIdentifier);
    if (!res) {
        LOG_E(BMS_TAG_INSTALLER, "uninstall %{public}s rejected", bundleName.c_str());
        return false;
    }
    return true;
}

void BaseBundleInstaller::CheckSystemFreeSizeAndClean() const
{
    if (BundleUtil::CheckSystemFreeSize(BMS_SERVICE_PATH, FIVE_MB)) {
        return;
    }
    BundleMgrHostImpl impl;
    ErrCode ret = impl.CleanBundleCacheFilesAutomatic(FIVE_MB);
    LOG_I(BMS_TAG_INSTALLER, "clean disk ret:%{public}d", ret);
}

void BaseBundleInstaller::CheckBundleNameAndStratAbility(const std::string &bundleName,
    const std::string &appIdentifier) const
{
    LOG_I(BMS_TAG_INSTALLER, "CheckBundleNameAndStratAbility %{public}s", bundleName.c_str());
    BmsExtensionDataMgr bmsExtensionDataMgr;
    bmsExtensionDataMgr.CheckBundleNameAndStratAbility(bundleName, appIdentifier);
}

ErrCode BaseBundleInstaller::MarkInstallFinish(const std::map<std::string, std::string> &modulePathMap)
{
    InnerBundleInfo info;
    if (!GetTempBundleInfo(info)) {
        LOG_W(BMS_TAG_INSTALLER, "mark finish failed");
        return ERR_APPEXECFWK_GET_INSTALL_TEMP_BUNDLE_ERROR;
    }
    info.ResetAOTFlags();
    (void)bundleInstallChecker_->DetermineCloneApp(info);
    info.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    info.SetInstallMark(GetEffectiveBundleName(), info.GetCurModuleName(), InstallExceptionStatus::INSTALL_FINISH);
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    // Reconcile cache (v10, ADR-13/INV-8): the cache write precedes the
    // record-level DB commit below (UpdateInnerBundleInfo record replace for
    // updates / AddInnerBundleInfo insert for fresh installs). The in-flight
    // info IS the final record content — the record is bundle-level, so the
    // single shared copy (v11) covers every installed user; module updates
    // are included (the ProcessModuleUpdate merge only stages tempInfo_,
    // this is the real commit point). Best-effort (INV-3): a write failure
    // only logs; the reconcile walk covers the gap.
    ReconcileCacheHelper::CreateCache(info);
    if (isAppExist_) {
        // SPM commit BEFORE the bundle info is persisted (agreed ordering):
        // on a commit failure the still-armed rollback path cleans the data
        // directories and the session destructor rolls the AT side back, so
        // both sides stay consistent without touching the DB.
        int32_t spmCommitRet = spmSession_.Commit(modulePathMap);
        if (spmCommitRet != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "spm session commit failed, bundleName:%{public}s errCode:%{public}d",
                bundleName_.c_str(), spmCommitRet);
            return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
        }
        // Dual-mode: crossModeFetchTruth_ (captured at fetch) keeps the update target map identical
        // to the one the old info was read from, even if mode params flip mid-install.
        info.SetBundleCheckBySpm(true);
        LOG_I(BMS_TAG_INSTALLER, "mark checkBySpm=true (update) bundle:%{public}s",
            bundleName_.c_str());
        if (!dataMgr_->UpdateInnerBundleInfo(info, true, crossModeFetchTruth_)) {
            if (!dataMgr_->UpdateInnerBundleInfo(info, true, crossModeFetchTruth_)) {
                LOG_W(BMS_TAG_INSTALLER, "save mark failed, -n:%{public}s", bundleName_.c_str());
                UndoCommittedSpmIdentity(info);
                return ERR_APPEXECFWK_ADD_BUNDLE_ERROR;
            }
        }
        for (const auto &userInfo : info.GetInnerBundleUserInfos()) {
            dataMgr_->UpdateShortcutInfoResId(bundleName_, userInfo.second.bundleUserInfo.userId);
        }
        PrintStartWindowIconId(info);
        if (CommitAppSkills(info) != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "commit app skills failed");
            return ERR_APPEXECFWK_ADD_BUNDLE_ERROR;
        }
        return ERR_OK;
    }
    // SPM commit BEFORE the bundle info is persisted (agreed ordering).
    int32_t spmCommitRet = spmSession_.Commit(modulePathMap);
    if (spmCommitRet != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "spm session commit failed, bundleName:%{public}s errCode:%{public}d",
            bundleName_.c_str(), spmCommitRet);
        return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
    }
    info.SetBundleCheckBySpm(true);
    LOG_I(BMS_TAG_INSTALLER, "mark checkBySpm=true (new install) bundle:%{public}s",
        bundleName_.c_str());
    if (!dataMgr_->AddInnerBundleInfo(bundleName_, info, false, crossModeFetchTruth_)) {
        LOG_E(BMS_TAG_INSTALLER, "add bundle failed, -n:%{public}s", bundleName_.c_str());
        dataMgr_->UpdateBundleInstallState(GetEffectiveBundleName(), InstallState::UNINSTALL_START);
        dataMgr_->UpdateBundleInstallState(GetEffectiveBundleName(), InstallState::UNINSTALL_SUCCESS);
        UndoCommittedSpmIdentity(info);
        return ERR_APPEXECFWK_UPDATE_BUNDLE_ERROR;
    }
    if (!dataMgr_->SaveInnerBundleInfo(info)) {
        LOG_W(BMS_TAG_INSTALLER, "save mark failed, -n:%{public}s", bundleName_.c_str());
        UndoCommittedSpmIdentity(info);
        return ERR_APPEXECFWK_UPDATE_BUNDLE_ERROR;
    }
    PrintStartWindowIconId(info);
    if (CommitAppSkills(info) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "commit app skills failed");
        return ERR_APPEXECFWK_UPDATE_BUNDLE_ERROR;
    }
    return ERR_OK;
}

void BaseBundleInstaller::UndoCommittedSpmIdentity(const InnerBundleInfo &info)
{
    // The SPM session was already committed but the BMS-side persistence failed:
    // undo the freshly committed AT identity so the failed install leaves both
    // sides clean (mirrors the -n flow's DB-failure undo). Guards:
    // - keep-data reinstall: the identity predates this flow and belongs to the
    //   keep-data reservation lifecycle, so it is not deleted;
    // - update-only session (UpdateToken, no InitToken): the token is the
    //   installed app's LIVE identity — deleting it would break an app that
    //   stays installed after the DB rollback. The committed policy update
    //   cannot be un-committed (registered residual, mirrors the
    //   CommitAppSkills failure window);
    // - keepTokenId metadata: the undo reserves the identity instead of a hard
    //   delete, so the reservation semantics survives the rollback.
    if (!BundleSpmManager::IsEnabled() || !spmSession_.HasPreparedIdentity()) {
        if (BundleSpmManager::IsEnabled() && spmSession_.IsCommitted() && !spmSession_.HasPreparedIdentity()) {
            LOG_W(BMS_TAG_INSTALLER, "skip spm identity undo on update-only session, bundle:%{public}s",
                bundleName_.c_str());
        }
        return;
    }
    bool keepDataReinstall = dataMgr_->GetUninstallBundleInfoWithUserAndAppIndex(
        GetEffectiveBundleName(), userId_, Constants::INITIAL_APP_INDEX);
    if (keepDataReinstall) {
        return;
    }
    bool keepTokenId = info.HasKeepTokenIdMetadata();
    int32_t delRet = BundleSpmManager::DeleteToken(info.GetAccessTokenId(userId_),
        info.GetBundleName(),
        keepTokenId ? BundleSpmManager::TokenDeleteType::RESERVED_IDENTITY
            : BundleSpmManager::TokenDeleteType::NONE);
    if (delRet != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "undo spm identity failed, bundle:%{public}s errCode:%{public}d",
            bundleName_.c_str(), delRet);
        // Deliberately NOT marking the identity undone: a failed undo must let
        // the later rollback-path deletes retry the DeleteIdentity.
        return;
    }
    // The undo succeeded: the later rollback-path deletes (RollBack /
    // RemoveBundleUserData) skip their own DeleteIdentity for this identity.
    spmIdentityUndone_ = true;
}

void BaseBundleInstaller::PrintStartWindowIconId(const InnerBundleInfo &info)
{
    const auto &abilityMap = info.GetInnerAbilityInfos();
    for (const auto &ability : abilityMap) {
        const auto &abilityInfo = ability.second;
        if (abilityInfo.isLauncherAbility) {
            APP_LOGI_NOFUNC("startWindowIconId %{public}s_%{public}s_%{public}s_%{public}d",
                abilityInfo.bundleName.c_str(), abilityInfo.moduleName.c_str(), abilityInfo.name.c_str(),
                abilityInfo.startWindowIconId);
        }
    }
}

bool BaseBundleInstaller::IsDriverForAllUser(const std::string &bundleName)
{
    if (!OHOS::system::GetBoolParameter(ServiceConstants::IS_DRIVER_FOR_ALL_USERS, true)) {
        return false;
    }

    if (!InitDataMgr()) {
        return false;
    }

    InnerBundleInfo info;
    bool isAppExist = dataMgr_->FetchInnerBundleInfo(bundleName, info);
    if (isAppExist) {
        const auto extensions = info.GetInnerExtensionInfos();
        for (const auto &item : extensions) {
            if (item.second.type == ExtensionAbilityType::DRIVER) {
                APP_LOGI("find driver extension ability, bundleName: %{public}s, moduleName: %{public}s",
                    item.second.bundleName.c_str(), item.second.moduleName.c_str());
                return true;
            }
        }
    }
    return false;
}

int32_t BaseBundleInstaller::GetDriverInstallUser(const std::string &bundleName)
{
    if (!InitDataMgr()) {
        return Constants::START_USERID;
    }

    InnerBundleInfo info;
    bool isAppExist = dataMgr_->FetchInnerBundleInfo(bundleName, info);
    if (isAppExist) {
        const auto userInfos = info.GetInnerBundleUserInfos();
        if (!userInfos.empty()) {
            const auto item = userInfos.begin();
            return item->second.bundleUserInfo.userId;
        }
    }
    return Constants::START_USERID;
}

bool BaseBundleInstaller::IsEnterpriseForAllUser(const InstallParam &installParam, const std::string &bundleName)
{
    if (!installParam.IsEnterpriseForAllUser()) {
        return false;
    }
    if (!OHOS::system::GetBoolParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, false)) {
        LOG_W(BMS_TAG_INSTALLER, "not enterprise device, bundleName: %{public}s", bundleName.c_str());
        return false;
    }
    if (!InitDataMgr()) {
        return false;
    }
    InnerBundleInfo info;
    bool isAppExist = dataMgr_->FetchInnerBundleInfo(bundleName, info);
    if (isAppExist) {
        std::string appDistributionType = info.GetAppDistributionType();
        if (Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE_MDM != appDistributionType &&
            Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE_NORMAL != appDistributionType) {
            LOG_W(BMS_TAG_INSTALLER, "not enterprise app, bundleName: %{public}s", bundleName.c_str());
            return false;
        }
        return info.IsInstalledForAllUser();
    }
    LOG_W(BMS_TAG_INSTALLER, "app not exist: %{public}s", bundleName.c_str());
    return false;
}

void BaseBundleInstaller::RemoveAppClonePreference(const std::string &bundleName, int32_t userId)
{
    auto appClonePrefDataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetAppClonePreferenceDataMgr();
    if (appClonePrefDataMgr == nullptr) {
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "AppClonePreferenceDataMgr is null, skip preference cleanup");
        return;
    }
    appClonePrefDataMgr->DeleteAppClonePreference(bundleName, userId);
    LOG_NOFUNC_I(BMS_TAG_INSTALLER,
        "deleted app clone preference for %{public}s in userId %{public}d on main app uninstall",
        bundleName.c_str(), userId);
}

bool BaseBundleInstaller::SetDisposedRuleWhenBundleUpdateStart(
    const std::unordered_map<std::string, InnerBundleInfo> &infos,
    const InnerBundleInfo &oldBundleInfo, bool isPreInstallApp)
{
#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
    if (isPreInstallApp || !isAppExist_) {
        return false;
    }
    std::vector<std::string> oldModuleNames;
    oldBundleInfo.GetModuleNames(oldModuleNames);
    std::vector<std::string> newModuleNames;
    for (const auto &iter : infos) {
        iter.second.GetModuleNames(newModuleNames);
    }
    needSetDisposeRule_ = false;
    for (const auto &moduleName : oldModuleNames) {
        if (std::find(newModuleNames.begin(), newModuleNames.end(), moduleName) != newModuleNames.end()) {
            needSetDisposeRule_ = true;
            break;
        }
    }
    if (needSetDisposeRule_) {
        LOG_I(BMS_TAG_INSTALLER, "set bms disposed rule when -n :%{public}s install start",
            bundleName_.c_str());
        std::shared_ptr<AppControlManager> appControlMgr = DelayedSingleton<AppControlManager>::GetInstance();
        if (appControlMgr == nullptr) {
            LOG_E(BMS_TAG_INSTALLER, "appControlMgr is nullptr, when -n :%{public}s install start",
                bundleName_.c_str());
            return false;
        }
        appControlMgr->SetDisposedRuleOnlyForBms(oldBundleInfo.GetAppId());
    }
    return needSetDisposeRule_;
#else
    LOG_W(BMS_TAG_INSTALLER, "app control is disable");
    return false;
#endif
}

bool BaseBundleInstaller::DeleteDisposedRuleWhenBundleUpdateEnd(const InnerBundleInfo &oldBundleInfo)
{
#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
    if (!needSetDisposeRule_) {
        return false;
    }
    LOG_I(BMS_TAG_INSTALLER, "delete bms disposed rule when -n :%{public}s install end", bundleName_.c_str());
    std::shared_ptr<AppControlManager> appControlMgr = DelayedSingleton<AppControlManager>::GetInstance();
    if (appControlMgr == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "appControlMgr is nullptr, when -n :%{public}s install end", bundleName_.c_str());
        return false;
    }

    appControlMgr->DeleteDisposedRuleOnlyForBms(oldBundleInfo.GetAppId());
    return true;
#else
    LOG_W(BMS_TAG_INSTALLER, "app control is disable");
    return false;
#endif
}

void BaseBundleInstaller::UpdateAppControlAppIdWhenBundleUpdate(const InnerBundleInfo &oldBundleInfo,
    const std::string &oldAppId, const std::string &newAppId)
{
#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
    auto migrateAppIds = oldBundleInfo.GetOldAppIds();
    // Skip only when this is a fresh install, or a plain update of a bundle that was never
    // re-signed (empty history and unchanged appId). A non-empty history means the bundle
    // was re-signed before, so the sweep also runs for ordinary updates to repair rows
    // stranded by re-signs that happened before this migration was introduced.
    // Unlike NotifyAssetAppIdUpdate, this sweep is not gated on the appId change.
    if (!isAppExist_ || newAppId.empty() || (oldAppId == newAppId && migrateAppIds.empty())) {
        LOG_NOFUNC_D(BMS_TAG_INSTALLER,
            "skip app control appId update, bundle:%{public}s, isAppExist:%{public}d, "
            "appIdChanged:%{public}d, historyCount:%{public}zu",
            bundleName_.c_str(), isAppExist_ ? 1 : 0, oldAppId != newAppId ? 1 : 0, migrateAppIds.size());
        return;
    }
    std::shared_ptr<AppControlManager> appControlMgr = DelayedSingleton<AppControlManager>::GetInstance();
    if (appControlMgr == nullptr) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLER, "appControlMgr is nullptr, bundle:%{public}s", bundleName_.c_str());
        return;
    }
    migrateAppIds.push_back(oldAppId);
    ErrCode ret = appControlMgr->UpdateAppControlAppId(migrateAppIds, newAppId);
    if (ret != ERR_OK) {
        // best-effort: never fail the install because rule migration failed; stranded rows
        // stay keyed by the old appIds below and are repaired by the next update's sweep.
        LOG_NOFUNC_W(BMS_TAG_INSTALLER,
            "update app control appId failed ret:%{public}d, bundle:%{public}s, "
            "oldAppId:%{private}s, newAppId:%{private}s",
            ret, bundleName_.c_str(), oldAppId.c_str(), newAppId.c_str());
    }
#else
    LOG_W(BMS_TAG_INSTALLER, "app control is disable");
#endif
}

void BaseBundleInstaller::NotifyAssetAppIdUpdate(const InnerBundleInfo &oldInfo,
    const std::string &oldAppId, const std::string &newAppId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    // In the per-bundle install lock on purpose, to observe the committed
    // record without affecting other bundles; the work is bounded and
    // best-effort. Move to a post-install task if the asset side proves slow.
    auto migrateAppIds = oldInfo.GetOldAppIds();
    // Nothing to migrate unless the appId changed; unlike
    // UpdateAppControlAppIdWhenBundleUpdate, a non-empty history alone does not run this.
    if (!isAppExist_ || newAppId.empty() || oldAppId == newAppId) {
        LOG_NOFUNC_D(BMS_TAG_INSTALLER,
            "skip asset appId update, bundle:%{public}s, isAppExist:%{public}d, "
            "appIdChanged:%{public}d, historyCount:%{public}zu",
            bundleName_.c_str(), isAppExist_ ? 1 : 0, oldAppId != newAppId ? 1 : 0,
            migrateAppIds.size());
        return;
    }
    if (dataMgr_ == nullptr) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLER, "dataMgr is nullptr, bundle:%{public}s", bundleName_.c_str());
        return;
    }
    // Try every appId from the history plus the old one; exclude the new
    // appId, which an A-B-A re-sign round trip can leave in the history.
    migrateAppIds.push_back(oldAppId);
    std::vector<std::string> oldAppIdList;
    for (const auto &appId : migrateAppIds) {
        if (!appId.empty() && appId != newAppId &&
            std::find(oldAppIdList.begin(), oldAppIdList.end(), appId) == oldAppIdList.end()) {
            oldAppIdList.push_back(appId);
        }
    }
    if (oldAppIdList.empty()) {
        LOG_NOFUNC_D(BMS_TAG_INSTALLER,
            "asset appId update has no candidate old appId, bundle:%{public}s",
            bundleName_.c_str());
        return;
    }
    // Migrate every user the bundle is installed for (asset data is per-user).
    // A cross-mode update rewrites a record kept in tempBundleInfos_ (a dual-mode
    // variant or a hidden single-mode app), while GetUserIds reads only bundleInfos_:
    // it would return the other variant's users or none at all, so take the user
    // list from the fetched record instead.
    std::vector<int32_t> userIds;
    if (crossModeFetchTruth_) {
        for (const auto &userInfoItem : oldInfo.GetInnerBundleUserInfos()) {
            userIds.push_back(userInfoItem.second.bundleUserInfo.userId);
        }
    } else {
        userIds = dataMgr_->GetUserIds(bundleName_);
    }
    if (userIds.empty()) {
        // Abnormal: an installed record with no users.
        LOG_NOFUNC_W(BMS_TAG_INSTALLER,
            "asset appId update has no user, bundle:%{public}s, crossMode:%{public}d",
            bundleName_.c_str(), crossModeFetchTruth_ ? 1 : 0);
        return;
    }
    auto &assetWrapper = AssetDlWrapper::GetInstance();
    size_t callCount = 0;
    size_t failedCount = 0;
    for (int32_t userId : userIds) {
        // The main app and its clones share the appId, so migrate every clone too.
        // Seed with the record's own app index: 0 for a main record,
        // DUAL_MODE_CLONE_APP_INDEX for a dual-mode variant.
        std::vector<int32_t> appIndexes { oldInfo.GetAppIndex() };
        const InnerBundleUserInfo *userInfoPtr = nullptr;
        if (oldInfo.GetInnerBundleUserInfo(userId, userInfoPtr)) {
            for (const auto &cloneInfo : userInfoPtr->cloneInfos) {
                int32_t cloneAppIndex = atoi(cloneInfo.first.c_str());
                if (cloneAppIndex != Constants::DEFAULT_APP_INDEX) {
                    appIndexes.push_back(cloneAppIndex);
                }
            }
        }
        for (int32_t appIndex : appIndexes) {
            int32_t ret = assetWrapper.UpdateAppId(newAppId, oldAppIdList, userId, bundleName_, appIndex);
            callCount++;
            if (ret == 0) {
                continue;
            }
            if (ret == ERR_ASSET_SO_LOAD_FAILED || ret == ERR_ASSET_SYMBOL_NOT_FOUND) {
                // The operator is unusable on this product, so the remaining
                // combinations would all fail the same way; stop here.
                LOG_NOFUNC_D(BMS_TAG_INSTALLER,
                    "asset dl operator unavailable, bundle:%{public}s, ret:%{public}d",
                    bundleName_.c_str(), ret);
                return;
            }
            // best-effort: never fail the install; a later appId change retries.
            failedCount++;
            LOG_NOFUNC_W(BMS_TAG_INSTALLER,
                "update asset appId failed ret:%{public}d, bundle:%{public}s, "
                "userId:%{public}d, appIndex:%{public}d, candidateCount:%{public}zu, "
                "oldAppId:%{private}s, newAppId:%{private}s",
                ret, bundleName_.c_str(), userId, appIndex, oldAppIdList.size(),
                oldAppId.c_str(), newAppId.c_str());
        }
    }
    LOG_NOFUNC_D(BMS_TAG_INSTALLER,
        "asset appId update finished, bundle:%{public}s, crossMode:%{public}d, "
        "userCount:%{public}zu, callCount:%{public}zu, failedCount:%{public}zu",
        bundleName_.c_str(), crossModeFetchTruth_ ? 1 : 0, userIds.size(), callCount, failedCount);
}

bool BaseBundleInstaller::SetDisposedRuleWhenBundleUninstallStart(
    const std::string &bundleName, const std::string &appId, bool isMultiUser)
{
#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
    if (isMultiUser) {
        return false;
    }
    LOG_I(BMS_TAG_INSTALLER, "set bms disposed rule when -n :%{public}s uninstall start",
        bundleName.c_str());
    std::shared_ptr<AppControlManager> appControlMgr = DelayedSingleton<AppControlManager>::GetInstance();
    if (appControlMgr == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "appControlMgr is nullptr, when -n :%{public}s uninstall start",
            bundleName.c_str());
        return false;
    }
    appControlMgr->SetDisposedRuleOnlyForBms(appId);
    return true;
#else
    LOG_W(BMS_TAG_INSTALLER, "app control is disable");
    return false;
#endif
}

bool BaseBundleInstaller::DeleteDisposedRuleWhenBundleUninstallEnd(
    const std::string &bundleName, const std::string &appId, bool isMultiUser)
{
#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
    if (isMultiUser) {
        return false;
    }
    LOG_I(BMS_TAG_INSTALLER, "delete bms disposed rule when -n :%{public}s uninstall end", bundleName.c_str());
    std::shared_ptr<AppControlManager> appControlMgr = DelayedSingleton<AppControlManager>::GetInstance();
    if (appControlMgr == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "appControlMgr is nullptr, when -n :%{public}s uninstall end", bundleName.c_str());
        return false;
    }
    appControlMgr->DeleteDisposedRuleOnlyForBms(appId);
    return true;
#else
    LOG_W(BMS_TAG_INSTALLER, "app control is disable");
    return false;
#endif
}

bool BaseBundleInstaller::AddAppGalleryHapToTempPath(const bool isPreInstall,
    const std::unordered_map<std::string, InnerBundleInfo> &infos)
{
    if ((dataMgr_ == nullptr) || isPreInstall || infos.empty()) {
        LOG_D(BMS_TAG_INSTALLER, "no need to process");
        return false;
    }
    const InnerBundleInfo &bundleInfo = infos.begin()->second;
    if (!bundleInfo.IsSystemApp()) {
        LOG_D(BMS_TAG_INSTALLER, "not system app");
        return false;
    }
    std::string bundleName = OHOS::system::GetParameter(ServiceConstants::CLOUD_SHADER_OWNER, "");
    if (bundleName.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "ag param get failed");
        return false;
    }
    if (bundleInfo.GetBundleName() != bundleName) {
        LOG_D(BMS_TAG_INSTALLER, "bundle %{public}s is not appGallery", bundleInfo.GetBundleName().c_str());
        return false;
    }
    if (!BundleUtil::DeleteDir(ServiceConstants::BMS_APP_COPY_TEMP_PATH)) {
        LOG_E(BMS_TAG_INSTALLER, "delete app copy temp path failed %{public}d", errno);
    }
    std::string targetPath = BundleUtil::CreateTempDir(ServiceConstants::BMS_APP_COPY_TEMP_PATH);
    if (targetPath.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "app copy temp path create failed %{public}d", errno);
        return false;
    }
    needDeleteAppTempPath_ = true;
    for (const auto &item : infos) {
        auto pos = item.first.rfind(ServiceConstants::FILE_SEPARATOR_CHAR);
        if (pos == std::string::npos) {
            LOG_E(BMS_TAG_INSTALLER, "path %{public}s may error", item.first.c_str());
            continue;
        }
        if (!BundleUtil::CopyFileFast(item.first, targetPath + item.first.substr(pos), true)) {
            LOG_E(BMS_TAG_INSTALLER, "copy hap %{public}s failed err %{public}d", item.first.c_str(), errno);
            return false;
        }
    }
    if (!BundleUtil::RenameFile(targetPath, ServiceConstants::BMS_APP_TEMP_PATH)) {
        LOG_E(BMS_TAG_INSTALLER, "rename app temp path failed %{public}d", errno);
        return false;
    }

    LOG_I(BMS_TAG_INSTALLER, "copy hap file to app_temp end");
    return true;
}

bool BaseBundleInstaller::DeleteAppGalleryHapFromTempPath()
{
    if (!needDeleteAppTempPath_) {
        return true;
    }
    // rename app_temp to app_copy_temp
    if (!BundleUtil::RenameFile(ServiceConstants::BMS_APP_TEMP_PATH, ServiceConstants::BMS_APP_COPY_TEMP_PATH)) {
        LOG_E(BMS_TAG_INSTALLER, "rename app_temp to app_copy_temp failed %{public}d", errno);
        return false;
    }
    if (!BundleUtil::DeleteDir(ServiceConstants::BMS_APP_COPY_TEMP_PATH)) {
        LOG_E(BMS_TAG_INSTALLER, "delete app_copy_temp failed %{public}d", errno);
        return false;
    }
    LOG_I(BMS_TAG_INSTALLER, "delete app_temp file end");
    return true;
}

void BaseBundleInstaller::CheckPreBundle(const std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    const InstallParam &installParam, bool isRecover)
{
    if (newInfos.empty() || isRecover || installParam.isPreInstallApp) {
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "newInfos is null or no need to check");
        return;
    }
    // check is system app or not
    const auto &newInfo = newInfos.begin()->second;
    std::string bundleName = newInfo.GetBundleName();
    if (!newInfo.IsSystemApp()) {
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "%{public}s not system app", bundleName.c_str());
        return;
    }
    // check is uninstalled preset app or not
    if (dataMgr_->IsBundleExist(bundleName)) {
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "%{public}s has installed", bundleName.c_str());
        return;
    }
    PreInstallBundleInfo preInstallBundleInfo;
    if (!dataMgr_->GetPreInstallBundleInfo(bundleName, preInstallBundleInfo)) {
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "%{public}s not preset app", bundleName.c_str());
        return;
    }
    if (preInstallBundleInfo.GetBundlePaths().empty()) {
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "preset app bundle path empty");
        return;
    }
    // check identifier and appId
    ScopedDecompressedHap scopedHap(preInstallBundleInfo.GetBundlePaths().front());
    if (!scopedHap.IsValid()) {
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "decompress preset app failed %{public}s",
            preInstallBundleInfo.GetBundlePaths().front().c_str());
        return;
    }
    const std::string &hapPath = scopedHap.GetHapPath();
    Security::Verify::HapVerifyResult hapVerifyResult;
    ErrCode result = BundleVerifyMgr::HapVerify(hapPath, hapVerifyResult, true);
    if (result != ERR_OK) {
        LOG_NOFUNC_W(BMS_TAG_INSTALLER, "get preset app's appId fail %{public}s", hapPath.c_str());
        return;
    }
    Security::Verify::ProvisionInfo provisionInfo = hapVerifyResult.GetProvisionInfo();
    if (CheckAppIdentifier(provisionInfo.bundleInfo.appIdentifier, newInfo.GetAppIdentifier(),
        provisionInfo.appId, newInfo.GetProvisionId())) {
        LOG_NOFUNC_I(BMS_TAG_INSTALLER, "%{public}s need recover before install", bundleName.c_str());
        InstallParam userInstallParam;
        userInstallParam.userId = installParam.userId;
        userInstallParam.installFlag = InstallFlag::REPLACE_EXISTING;
        BaseBundleInstaller installer;
        result = installer.Recover(bundleName, userInstallParam);
        isPreBundleRecovered_ = (result == ERR_OK);
        if (!isPreBundleRecovered_) {
            LOG_NOFUNC_E(BMS_TAG_INSTALLER, "recover before install result: %{public}d", result);
        }
        return;
    }
    LOG_NOFUNC_W(BMS_TAG_INSTALLER, "%{public}s appId or appIdentifier not same with preset app, need not recover",
        bundleName.c_str());
}

ErrCode BaseBundleInstaller::CheckShellCanInstallPreApp(
    const std::unordered_map<std::string, InnerBundleInfo> &newInfos)
{
    if (!IsShellOrDevAssistant() && !(OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false) &&
        BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_ALLOW_USE_BM))) {
        return ERR_OK;
    }
    if (newInfos.empty()) {
        return ERR_OK;
    }
    std::string bundleName = newInfos.begin()->second.GetBundleName();
    if (dataMgr_->IsBundleExist(bundleName)) {
        return ERR_OK;
    }
    PreInstallBundleInfo preInstallBundleInfo;
    if (!dataMgr_->GetPreInstallBundleInfo(bundleName, preInstallBundleInfo)) {
        return ERR_OK;
    }
    if (preInstallBundleInfo.GetBundlePaths().empty()) {
        LOG_NOFUNC_W(BMS_TAG_DEFAULT, "pre bundle path empty");
        return ERR_OK;
    }
    ScopedDecompressedHap scopedHap(preInstallBundleInfo.GetBundlePaths().front());
    if (!scopedHap.IsValid()) {
        LOG_NOFUNC_E(BMS_TAG_DEFAULT, "decompress pre bundle failed %{public}s",
            preInstallBundleInfo.GetBundlePaths().front().c_str());
        return ERR_APPEXECFWK_INSTALL_DECOMPRESS_APP_FAILED;
    }
    const std::string &hapPath = scopedHap.GetHapPath();
    Security::Verify::HapVerifyResult hapVerifyResult;
    ErrCode verifyRes = BundleVerifyMgr::HapVerify(hapPath, hapVerifyResult);
    if (verifyRes != ERR_OK) {
        LOG_NOFUNC_W(BMS_TAG_DEFAULT, "get appId fail %{public}s", hapPath.c_str());
        return ERR_OK;
    }
    Security::Verify::ProvisionInfo provisionInfo = hapVerifyResult.GetProvisionInfo();
    if (CheckAppIdentifier(provisionInfo.bundleInfo.appIdentifier, newInfos.begin()->second.GetAppIdentifier(),
        provisionInfo.appId, newInfos.begin()->second.GetProvisionId())) {
        return ERR_OK;
    }
    LOG_E(BMS_TAG_DEFAULT, "%{public}s appId or appIdentifier not same with preinstalled app",
        newInfos.begin()->second.GetBundleName().c_str());
    return ERR_APPEXECFWK_INSTALL_APPID_NOT_SAME_WITH_PREINSTALLED;
}

bool BaseBundleInstaller::RecoverHapToken(const std::string &bundleName, const int32_t userId,
    Security::AccessToken::AccessTokenIDEx& accessTokenIdEx, const InnerBundleInfo &innerBundleInfo,
    const bool isDebugGrant)
{
    if (BundleSpmManager::IsEnabled()) {
        // SPM ON: do NOT recover the token/uid from the BMS uninstall record —
        // the AT side kept the reserved identity (RESERVED_DATA) at uninstall and
        // PrepareHapIdentity returns the SAME token and uid, so the flow below
        // falls to InitToken which goes through the SPM init interface.
        return false;
    }
    UninstallBundleInfo uninstallBundleInfo;
    if (!dataMgr_->GetUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
        return false;
    }
    LOG_I(BMS_TAG_INSTALLER, "bundleName:%{public}s getUninstallBundleInfo success", bundleName.c_str());
    if (uninstallBundleInfo.userInfos.empty()) {
        LOG_W(BMS_TAG_INSTALLER, "bundleName:%{public}s empty userInfos", bundleName.c_str());
        return false;
    }
    if (uninstallBundleInfo.userInfos.find(std::to_string(userId)) != uninstallBundleInfo.userInfos.end()) {
        accessTokenIdEx.tokenIdExStruct.tokenID =
            uninstallBundleInfo.userInfos.at(std::to_string(userId)).accessTokenId;
        accessTokenIdEx.tokenIDEx = uninstallBundleInfo.userInfos.at(std::to_string(userId)).accessTokenIdEx;
        Security::AccessToken::HapInfoCheckResult checkResult;
        if (BundlePermissionMgr::UpdateHapToken(accessTokenIdEx, innerBundleInfo, userId, checkResult,
            verifyRes_.GetProvisionInfo().appServiceCapabilities, false, isDebugGrant) == ERR_OK) {
            return true;
        } else {
            LOG_W(BMS_TAG_INSTALLER, "bundleName:%{public}s UpdateHapToken failed", bundleName.c_str());
            SetVerifyPermissionResult(checkResult);
        }
    }
    return false;
}

void BaseBundleInstaller::UpdateKillApplicationProcess(const InnerBundleInfo &oldInfo)
{
    if (!InitDataMgr()) {
        LOG_E(BMS_TAG_INSTALLER, "DataMgr null");
        return;
    }
    auto currentBundleUserIds = dataMgr_->GetUserIds(bundleName_);
    //kill the bundle process in all user during updating
    for (auto userId : currentBundleUserIds) {
        // kill the bundle process during updating
        if (!AbilityManagerHelper::UninstallApplicationProcesses(
            oldInfo.GetApplicationName(), oldInfo.GetUid(userId), true)) {
            LOG_W(BMS_TAG_INSTALLER, "fail to kill running application");
        }
        InnerBundleUserInfo userInfo;
        if (!oldInfo.GetInnerBundleUserInfo(userId, userInfo)) {
            LOG_W(BMS_TAG_INSTALLER, "the origin application is not installed at current user");
            continue;
        }
        for (auto &cloneInfo : userInfo.cloneInfos) {
            if (!AbilityManagerHelper::UninstallApplicationProcesses(
                oldInfo.GetApplicationName(), cloneInfo.second.uid, true, atoi(cloneInfo.first.c_str()))) {
                LOG_W(BMS_TAG_INSTALLER, "fail to kill clone application");
            }
        }
        // kill cli sandbox
        for (auto &sandboxInfo : userInfo.sandboxInfos) {
            if (!AbilityManagerHelper::UninstallApplicationProcesses(
                oldInfo.GetApplicationName(), sandboxInfo.second.uid, true, atoi(sandboxInfo.first.c_str()))) {
                LOG_W(BMS_TAG_INSTALLER, "fail to kill cli sandbox: %{public}s, %{public}s",
                    oldInfo.GetApplicationName().c_str(), sandboxInfo.first.c_str());
            }
        }
    }
}

std::string BaseBundleInstaller::GetAssetAccessGroups(const std::string &bundleName)
{
    if (!InitDataMgr()) {
        LOG_E(BMS_TAG_INSTALLER, "DataMgr null");
        return Constants::EMPTY_STRING;
    }
    std::vector<std::string> assetAccessGroups;
    ErrCode ret = dataMgr_->GetAssetAccessGroups(bundleName, assetAccessGroups);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "GetAssetAccessGroups failed, ret=%{public}d", ret);
        return Constants::EMPTY_STRING;
    }
    std::string assetAccessGroupsStr;
    if (!assetAccessGroups.empty()) {
        std::stringstream assetAccessGroupsStream;
        std::copy(assetAccessGroups.begin(), assetAccessGroups.end(),
            std::ostream_iterator<std::string>(assetAccessGroupsStream, ","));
        assetAccessGroupsStr = assetAccessGroupsStream.str();
        if (!assetAccessGroupsStr.empty()) {
            assetAccessGroupsStr.pop_back();
        }
    }
    return assetAccessGroupsStr;
}

std::string BaseBundleInstaller::GetDeveloperId(const std::string &bundleName)
{
    if (!InitDataMgr()) {
        LOG_E(BMS_TAG_INSTALLER, "DataMgr null");
        return Constants::EMPTY_STRING;
    }
    std::string developerId;
    ErrCode ret = dataMgr_->GetDeveloperId(bundleName, developerId);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "GetDeveloperId failed, ret=%{public}d", ret);
    }
    return developerId;
}

void BaseBundleInstaller::GetModuleNames(const std::string &bundleName, std::vector<std::string> &moduleNames)
{
    if (!InitDataMgr()) {
        LOG_E(BMS_TAG_INSTALLER, "DataMgr null");
        return;
    }
    dataMgr_->GetBundleModuleNames(bundleName, moduleNames);
}

ErrCode BaseBundleInstaller::CheckAppDistributionType()
{
    if (isAppExist_) {
        LOG_D(BMS_TAG_INSTALLER, "no check appDisType when bundle update");
        return ERR_OK;
    }
    auto res = bundleInstallChecker_->CheckAppDistributionType(appDistributionType_);
    if (res != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "check appDisType failed when bundles installed %{public}d", res);
        return ERR_APP_DISTRIBUTION_TYPE_NOT_ALLOW_INSTALL;
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::CheckPreAppAllowHdcInstall(const InstallParam &installParam,
    const std::vector<Security::Verify::HapVerifyResult> &hapVerifyRes)
{
    if (!installParam.isCallByShell || sysEventInfo_.callingUid == Constants::ROOT_UID) {
        return ERR_OK;
    }

    if (hapVerifyRes.empty()) {
        return ERR_OK;
    }

    Security::Verify::ProvisionInfo provisionInfo = hapVerifyRes.begin()->GetProvisionInfo();
    if (provisionInfo.isOpenHarmony) {
        return ERR_OK;
    }

    if (provisionInfo.distributionType != Security::Verify::AppDistType::OS_INTEGRATION) {
        return ERR_OK;
    }

    if (provisionInfo.type != Security::Verify::ProvisionType::RELEASE) {
        return ERR_OK;
    }

    auto privileges = provisionInfo.appPrivilegeCapabilities;
    if (find(privileges.begin(), privileges.end(), PRIVILEGE_ALLOW_HDC_INSTALL) != privileges.end()) {
        return ERR_OK;
    }

    if (IsRdDevice()) {
        return ERR_OK;
    }
    return ERR_APPEXECFWK_INSTALL_OS_INTEGRATION_BUNDLE_NOT_ALLOWED_FOR_SHELL;
}

ErrCode BaseBundleInstaller::CheckInstallGrantPermission(const InstallParam &installParam,
    const std::vector<Security::Verify::HapVerifyResult> &hapVerifyRes)
{
    if (!installParam.isCallByShell || hapVerifyRes.empty()) {
        return ERR_OK;
    }
    auto item = installParam.parameters.find(ServiceConstants::BMS_PARA_INSTALL_GRANT_PERMISSION);
    if ((item == installParam.parameters.end()) || (item->second != ServiceConstants::BMS_TRUE)) {
        return ERR_OK;
    }
    Security::Verify::ProvisionInfo provisionInfo = hapVerifyRes.begin()->GetProvisionInfo();
    if (provisionInfo.type != Security::Verify::ProvisionType::DEBUG) {
        return ERR_APPEXECFWK_INSTALL_GRANT_PERMISSION_NOT_DEBUG_BUNDLE;
    }
    return ERR_OK;
}

bool BaseBundleInstaller::CheckIsDebugGrant(const InstallParam &installParam,
    const std::string &appProvisionType)
{
    auto item = installParam.parameters.find(ServiceConstants::BMS_PARA_INSTALL_GRANT_PERMISSION);
    if ((item != installParam.parameters.end()) && (item->second == ServiceConstants::BMS_TRUE) &&
        installParam.isCallByShell &&
        appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG) {
        return true;
    }
    return false;
}

void BaseBundleInstaller::CheckPreBundleRecoverResult(ErrCode &result)
{
    if (isPreBundleRecovered_ && result != ERR_OK && sysEventInfo_.callingUid != ServiceConstants::SHELL_UID &&
        sysEventInfo_.callingUid != Constants::ROOT_UID) {
        LOG_E(BMS_TAG_INSTALLER, "install failed, result = %{public}d, only restore to preinstalled", result);
        result = ERR_APPEXECFWK_INSTALL_FAILED_AND_RESTORE_TO_PREINSTALLED;
    }
}

void BaseBundleInstaller::RemovePluginOnlyInCurrentUser(const InnerBundleInfo &info)
{
    InnerBundleUserInfo userInfo;
    std::string hostBundleName = info.GetBundleName();
    if (!info.GetInnerBundleUserInfo(userId_, userInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "%{public}s get user %{public}d failed",
            hostBundleName.c_str(), userId_);
        return;
    }
    if (!InitDataMgr()) {
        return;
    }
    std::unordered_map<std::string, PluginBundleInfo> pluginBundleInfos = info.GetAllPluginBundleInfo();
    for (const auto &pluginName : userInfo.installedPluginSet) {
        if (info.HasMultiUserPlugin(pluginName)) {
            continue;
        }
        LOG_I(BMS_TAG_INSTALLER, "%{public}s remove plugin %{public}s", hostBundleName.c_str(), pluginName.c_str());
        auto it = pluginBundleInfos.find(pluginName);
        if (it == pluginBundleInfos.end()) {
            LOG_E(BMS_TAG_INSTALLER, "can not find plugin %{public}s when uninstall %{public}s",
                pluginName.c_str(), hostBundleName.c_str());
            continue;
        }
        dataMgr_->DeleteRouterInfoForPlugin(hostBundleName, it->second);
        if (dataMgr_->RemovePluginInfo(hostBundleName, pluginName, userId_) != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "remove plugin %{public}s fail when uninstall %{public}s",
                pluginName.c_str(), hostBundleName.c_str());
            continue;
        }
        if ((InstalldClient::GetInstance()->RemoveDir(
            it->second.codePath, BundleDirScene::REMOVE_BUNDLE_PLUGIN_DIR, hostBundleName)) != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "delete dir %{public}s failed", it->second.codePath.c_str());
        }
    }
}

std::string BaseBundleInstaller::GetModulePath(
    const InnerBundleInfo &info, const bool isBundleUpdate, const bool isModuleUpdate)
{
    if (isBundleUpdate) {
        // dual-mode: +new- rotate dir is under the prefixed code dir, so use the effective name.
        // (other branches use info.GetAppCodePath() which is already prefixed.)
        return std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
            std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) + GetEffectiveBundleName(info) +
            ServiceConstants::PATH_SEPARATOR + info.GetCurrentModulePackage();
    }
    if (isModuleUpdate) {
        return info.GetAppCodePath() + ServiceConstants::PATH_SEPARATOR +
            info.GetCurrentModulePackage() + ServiceConstants::TMP_SUFFIX;
    }
    return info.GetAppCodePath() + ServiceConstants::PATH_SEPARATOR + info.GetCurrentModulePackage();
}

ErrCode BaseBundleInstaller::ProcessBundleCodePath(
    const std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    const InnerBundleInfo &oldInfo, const std::string &bundleName,
    const bool isBundleUpdate, const bool needCopyHap)
{
    if (!isBundleUpdate) {
        // move so file to real installation dir
        bool needDeleteOldLibraryPath = NeedDeleteOldNativeLib(newInfos, oldInfo);
        auto result = MoveSoFileToRealInstallationDir(newInfos, needDeleteOldLibraryPath);
        CHECK_RESULT(result, "move so file to install path failed %{public}d");
        result = FinalProcessHapAndSoForBundleUpdate(newInfos, needCopyHap, needDeleteOldLibraryPath);
        CHECK_RESULT(result, "final process hap and so failed %{public}d");
        // attention pls, rename operation shoule be almost the last operation to guarantee the rollback operation
        // when someone failure occurs in the installation flow
        result = RenameAllTempDir(newInfos);
        CHECK_RESULT(result, "rename temp dirs failed with result %{public}d");
        return result;
    }
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "ProcessBundleCodePath start -n %{public}s", bundleName.c_str());
    // rename so path
    ErrCode result = MoveSoFileToRealInstallationDir(newInfos, false, true);
    CHECK_RESULT(result, "move so file to install path failed %{public}d");
    RemoveEmptyDirs(newInfos, true);
    for (const auto &item : newInfos) {
        RemoveTempPathOnlyUsedForSo(item.second, true);
    }
    // process files in +new-
    // process dynamic icon file
    result = ProcessDynamicIconFileWhenUpdate(oldInfo, bundleName);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "-n %{public}s copy extend resource to install path failed %{public}d",
            oldInfo.GetBundleName().c_str(), result);
    }
    // process plugin dir
    result = ProcessPluginFilesWhenUpdate(oldInfo);
    CHECK_RESULT(result, "copy plugin file to install path failed %{public}d");
    // rename real code path to +old code path
    result = InnerProcessCodePathRealToOld(bundleName, oldInfo.GetVersionCode());
    CHECK_RESULT(result, "rename rename real to +old code path failed, error is %{public}d");
    // rename +new- code path to real code path
    result = InnerProcessCodePathNewToReal(bundleName, oldInfo.GetVersionCode());
    CHECK_RESULT(result, "rename rename +new to real code path failed, error is %{public}d");
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "ProcessBundleCodePath end -n %{public}s", bundleName.c_str());
    return ERR_OK;
}

ErrCode BaseBundleInstaller::ProcessDynamicIconFileWhenUpdate(
    const InnerBundleInfo &oldInfo, const std::string &bundleName)
{
    auto extendResourceInfos = oldInfo.GetExtendResourceInfos();
    if (extendResourceInfos.empty()) {
        return ERR_OK;
    }
    APP_LOGI("-n %{public}s has dynamic icon, process start", oldInfo.GetBundleName().c_str());
    for (const auto &extendResource : extendResourceInfos) {
        ErrCode result = InstalldClient::GetInstance()->CopyExtendResourceFile(
            bundleName, extendResource.second.moduleName);
        if (result != ERR_OK) {
            APP_LOGE("-n %{public}s copy ext_resource failed", oldInfo.GetBundleName().c_str());
            return result;
        }
    }
    APP_LOGI("-n %{public}s has dynamic icon, process end", oldInfo.GetBundleName().c_str());
    return ERR_OK;
}

ErrCode BaseBundleInstaller::ProcessPluginFilesWhenUpdate(const InnerBundleInfo &oldInfo)
{
    auto pluginInfos = oldInfo.GetAllPluginBundleInfo();
    if (pluginInfos.empty()) {
        return ERR_OK;
    }
    APP_LOGI("-n %{public}s has plugin", oldInfo.GetBundleName().c_str());
    // The plugin source/destination paths are constructed inside installd from
    // the bundle name; foundation never concatenates or sends them over IPC.
    // Must be the effective name (dual-mode clone prefixed): the record keeps
    // the original name, while the +old-/+new- code path rotation in the same
    // update flow uses the effective one. Resolve from oldInfo so that a fresh
    // installer instance (dualModeBundleName_ unset) still resolves correctly.
    auto result = InstalldClient::GetInstance()->CopyPluginDirWhenUpdate(GetEffectiveBundleName(oldInfo));
    if (result != ERR_OK) {
        APP_LOGE("-n %{public}s copy plugin file failed", oldInfo.GetBundleName().c_str());
        return result;
    }
    APP_LOGI("-n %{public}s process plugin file end", oldInfo.GetBundleName().c_str());
    return ERR_OK;
}

ErrCode BaseBundleInstaller::InnerProcessCodePathCreateNewDir(const std::string &bundleName,
    const bool isBundleUpdate)
{
    if (!isBundleUpdate) {
        return ERR_OK;
    }
    (void)DelayedSingleton<InstallExceptionMgr>::GetInstance()->HandleBundleExceptionInfo(bundleName);
    InstallExceptionInfo exceptionInfo;
    exceptionInfo.status = InstallRenameExceptionStatus::CREATE_NEW_DIR;
    ErrCode result = DelayedSingleton<InstallExceptionMgr>::GetInstance()->SaveBundleExceptionInfo(bundleName,
        exceptionInfo);
    CHECK_RESULT(result, "save create new dir exception failed, error is %{public}d");
    return result;
}

ErrCode BaseBundleInstaller::InnerProcessCodePathRealToOld(
    const std::string &bundleName, const uint32_t oldVersionCode)
{
    // 1. save real to +old- status
    InstallExceptionInfo exceptionInfo;
    exceptionInfo.status = InstallRenameExceptionStatus::RENAME_RELA_TO_OLD_PATH;
    exceptionInfo.versionCode = oldVersionCode;
    ErrCode result = DelayedSingleton<InstallExceptionMgr>::GetInstance()->SaveBundleExceptionInfo(bundleName,
        exceptionInfo);
    CHECK_RESULT(result, "save real to +old exception failed, error is %{public}d");
    // 2. rename real to +old-
    std::string realAppCodePath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        bundleName;
    std::string oldAppCodePath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        std::string(ServiceConstants::BUNDLE_OLD_CODE_DIR) + bundleName;
    result = InstalldClient::GetInstance()->RenameModuleDir(realAppCodePath, oldAppCodePath,
        bundleName, BundleDirScene::BUNDLE_CODE_DIR);
    if (result != ERR_OK) {
        if (!BundleUtil::IsExistDir(realAppCodePath) && errno == ENOENT) {
            LOG_NOFUNC_W(BMS_TAG_INSTALLER, "realAppCodePath(%{public}s) is not exist", realAppCodePath.c_str());
        } else {
            LOG_NOFUNC_E(BMS_TAG_INSTALLER, "rename real to +old- code path failed, error is %{public}d", result);
            return result;
        }
    }
    return ERR_OK;
}

ErrCode BaseBundleInstaller::InnerProcessCodePathNewToReal(
    const std::string &bundleName, const uint32_t oldVersionCode)
{
    // 1. save +new to real status
    InstallExceptionInfo exceptionInfo;
    exceptionInfo.status = InstallRenameExceptionStatus::RENAME_NEW_TO_REAL_PATH;
    exceptionInfo.versionCode = oldVersionCode;
    ErrCode result = DelayedSingleton<InstallExceptionMgr>::GetInstance()->SaveBundleExceptionInfo(bundleName,
        exceptionInfo);
    CHECK_RESULT(result, "save +new to real exception failed, error is %{public}d");
    // 2. rename +new to real
    std::string newAppCodePath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) + bundleName;
    std::string realAppCodePath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        bundleName;
    result = InstalldClient::GetInstance()->RenameModuleDir(newAppCodePath, realAppCodePath,
        bundleName, BundleDirScene::BUNDLE_CODE_DIR);
    CHECK_RESULT(result, "rename +new to real path failed, error is %{public}d");
    return ERR_OK;
}

void BaseBundleInstaller::ProcessOldCodePath(
    const std::string &bundleName, const bool isBundleUpdate)
{
    if (!isBundleUpdate) {
        return;
    }
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "ProcessOldCodePath start -n %{public}s", bundleName.c_str());
    InstallExceptionInfo exceptionInfo;
    exceptionInfo.status = InstallRenameExceptionStatus::DELETE_OLD_PATH;
    ErrCode result = DelayedSingleton<InstallExceptionMgr>::GetInstance()->SaveBundleExceptionInfo(bundleName,
        exceptionInfo);
    if (result != ERR_OK) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLER, "save delete +old -bundle %{public}s exception failed, error is %{public}d",
            bundleName.c_str(), result);
    }
    // rename first
    std::string oldAppCodePath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        std::string(ServiceConstants::BUNDLE_OLD_CODE_DIR) + bundleName;
    std::string tempPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        std::string(ServiceConstants::BUNDLE_TEMP_CODE_DIR) + bundleName;
    result = InstalldClient::GetInstance()->RenameModuleDir(oldAppCodePath, tempPath,
        bundleName, BundleDirScene::BUNDLE_CODE_DIR);
    if (result == ERR_OK) {
        // delete +temp- code path
        result = InstalldClient::GetInstance()->RemoveDir(tempPath, BundleDirScene::REMOVE_BUNDLE_CODE_DIR, bundleName);
    } else {
        LOG_NOFUNC_E(BMS_TAG_INSTALLER, "rename bundle %{public}s old to temp path error is %{public}d",
            bundleName.c_str(), result);
        result = InstalldClient::GetInstance()->RemoveDir(
            oldAppCodePath, BundleDirScene::REMOVE_BUNDLE_CODE_DIR, bundleName);
    }
    if (result == ERR_OK) {
        result = DelayedSingleton<InstallExceptionMgr>::GetInstance()->DeleteBundleExceptionInfo(bundleName);
    } else {
        LOG_NOFUNC_E(BMS_TAG_INSTALLER, "remove bundle %{public}s old code path error is %{public}d",
            bundleName.c_str(), result);
    }
    if (result != ERR_OK) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLER, "delete bundle %{public}s exception error is %{public}d",
            bundleName.c_str(), result);
    }
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "ProcessOldCodePath end -n %{public}s", bundleName.c_str());
}

void BaseBundleInstaller::RollbackCodePath(const std::string &bundleName, bool isBundleUpdate)
{
    if (!isBundleUpdate) {
        return;
    }
    bool result = DelayedSingleton<InstallExceptionMgr>::GetInstance()->HandleBundleExceptionInfo(bundleName);
    if (!result) {
        LOG_NOFUNC_I(BMS_TAG_INSTALLER, "Rollback codePath failed -n %{public}s", bundleName.c_str());
        // check real path whether exist
        std::string realPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
            bundleName;
        if (!BundleUtil::IsExistDirNoLog(realPath)) {
            LOG_NOFUNC_E(BMS_TAG_INSTALLER, "real codePath not exist -n %{public}s -e %{public}d",
                bundleName.c_str(), errno);
        }
    }
}

void BaseBundleInstaller::InnerProcessTargetSoPath(const InnerBundleInfo &info, const bool isBundleUpdate,
                                                   const std::string &modulePath, std::string &nativeLibraryPath,
                                                   std::string &targetSoPath)
{
    bool isLibIsolated = info.IsLibIsolated(info.GetCurModuleName());
    // extract so file: if hap so is not isolated, then extract so to tmp path.
    if (isLibIsolated) {
        if (BundleUtil::EndWith(modulePath, ServiceConstants::TMP_SUFFIX)) {
            nativeLibraryPath = BuildTempNativeLibraryPath(nativeLibraryPath);
        }
    } else {
        nativeLibraryPath = info.GetCurrentModulePackage() + ServiceConstants::TMP_SUFFIX +
            ServiceConstants::PATH_SEPARATOR + nativeLibraryPath;
    }
    // dual-mode: target so path is under the prefixed code dir (CreateBundleCodeDir), so use the
    // effective (prefixed) name for both the +new- rotate dir and the normal code dir.
    std::string effectiveBundleName = GetEffectiveBundleName(info);
    if (isBundleUpdate) {
        targetSoPath.append(Constants::BUNDLE_CODE_DIR).append(ServiceConstants::PATH_SEPARATOR)
            .append(ServiceConstants::BUNDLE_NEW_CODE_DIR).append(effectiveBundleName)
            .append(ServiceConstants::PATH_SEPARATOR).append(nativeLibraryPath)
            .append(ServiceConstants::PATH_SEPARATOR);
    } else {
        targetSoPath.append(Constants::BUNDLE_CODE_DIR).append(ServiceConstants::PATH_SEPARATOR)
            .append(effectiveBundleName).append(ServiceConstants::PATH_SEPARATOR).append(nativeLibraryPath)
            .append(ServiceConstants::PATH_SEPARATOR);
    }
}

ErrCode BaseBundleInstaller::RecoverOnDemandInstallBundle(const std::string &bundleName,
    const InstallParam &installParam, int32_t &uid)
{
    LOG_I(BMS_TAG_INSTALLER, "recover on demand install bundle -n: %{public}s", bundleName.c_str());
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(bundleName);
    if (!OnDemandInstallDataMgr::GetInstance().GetOnDemandInstallBundleInfo(bundleName, preInstallBundleInfo)
        || preInstallBundleInfo.GetBundlePaths().empty()) {
        LOG_E(BMS_TAG_INSTALLER, "Get onDemandBundle failed, -n: %{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME;
    }
    LOG_D(BMS_TAG_INSTALLER, "Get on demand bundle success");
    std::vector<std::string> pathVec = preInstallBundleInfo.GetBundlePaths();
    auto innerInstallParam = installParam;
    innerInstallParam.needSavePreInstallInfo = true;
    innerInstallParam.isPreInstallApp = true;
    innerInstallParam.removable = true;
    innerInstallParam.preinstallSourceFlag = ApplicationInfoFlag::FLAG_PREINSTALLED_APP;
    innerInstallParam.compressedPreload = preInstallBundleInfo.IsCompressed();
    innerInstallParam.isDataPreloadHap = IsDataPreloadHap(pathVec.empty() ? "" : pathVec.front());
    innerInstallParam.copyHapToInstallPath = innerInstallParam.compressedPreload;
    ErrCode result = ProcessBundleInstall(pathVec, innerInstallParam, preInstallBundleInfo.GetAppType(), uid, true);
    // No on-demand recovery chain on this entry: wrap the raw AT recovery codes.
    result = BundleSpmManager::WrapRecoverableSpmErrorCode(result);
    if (result == ERR_OK) {
        OnDemandInstallDataMgr::GetInstance().DeleteOnDemandInstallBundleInfo(bundleName);
    }
    return result;
}

bool BaseBundleInstaller::ProcessExtProfile(const InstallParam &installParam)
{
    // dual-mode: ext profile dir is under the prefixed code dir (CreateBundleCodeDir), so use the
    // effective (prefixed) name; equals bundleName_ in primary mode.
    const std::string &effectiveBundleName = GetEffectiveBundleName();
    auto extProfileDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + effectiveBundleName
        + ServiceConstants::PATH_SEPARATOR + ServiceConstants::EXT_PROFILE;
    std::string targetPath = extProfileDir + ServiceConstants::PATH_SEPARATOR + ServiceConstants::MANIFEST_JSON;
    auto iter = installParam.parameters.find(ServiceConstants::ENTERPRISE_MANIFEST);
    if ((iter == installParam.parameters.end()) || (iter->second.empty())) {
        bool isExtProfileExist = false;
        InstalldClient::GetInstance()->IsExistDir(extProfileDir, isExtProfileExist);
        if (isExtProfileExist) {
            if (RemoveModuleDir(targetPath, effectiveBundleName) != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLER, "fail to delete ext profile file, error is %{public}d", errno);
                return false;
            }
        }
        return true;
    }
    LOG_I(BMS_TAG_INSTALLER, "create ext profile dir %{public}s", extProfileDir.c_str());
    ErrCode result =
        InstalldClient::GetInstance()->CreateBundleDir(effectiveBundleName, BundleDirScene::EXTEND_PROFILE_DIR, extProfileDir);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "fail to create ext profile dir, error is %{public}d", result);
        return false;
    }
    std::string profileSourceRelativePath;
    if (!GetPathRelativeToRoot(
        iter->second, ServiceConstants::HAP_COPY_PATH, profileSourceRelativePath)) {
        LOG_E(BMS_TAG_INSTALLER, "invalid ext profile source path");
        return false;
    }
    if (InstalldClient::GetInstance()->CopyExtendProfileFile(
        effectiveBundleName, profileSourceRelativePath, false) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "copy file from %{public}s to %{public}s failed", iter->second.c_str(),
            targetPath.c_str());
        return false;
    }
    return true;
}

void BaseBundleInstaller::SetHybridSpawn()
{
    if (!InitDataMgr()) {
        return;
    }
    InnerBundleInfo info;
    if (!dataMgr_->FetchInnerBundleInfo(bundleName_, info)) {
        LOG_E(BMS_TAG_INSTALLER, "Get innerBundleInfo failed");
        return;
    }
    std::string arkTSMode = info.GetApplicationArkTSMode();
    if (arkTSMode == Constants::ARKTS_MODE_STATIC || arkTSMode == Constants::ARKTS_MODE_HYBRID) {
        if (OHOS::system::GetBoolParameter(ServiceConstants::HYBRID_SPAWN_UNIFIED, false)) {
            LOG_D(BMS_TAG_INSTALLER, "persist.appspawn.hybridspawn.unified is true");
            return;
        }
        LOG_I(BMS_TAG_INSTALLER, "set persist.appspawn.hybridspawn.enable true");
        OHOS::system::SetParameter(ServiceConstants::HYBRID_SPAWN_ENABLE, BMS_TRUE);
    }
}

bool BaseBundleInstaller::CheckAddResultMsg(const InnerBundleInfo &info, bool isContainEntry)
{
    if (!isContainEntry) {
        if (info.GetModuleDeduplicateHar()) {
            SetCheckResultMsg(DEDUPLICATEHAR_NOTE);
            return true;
        }
    }
    return false;
}

bool BaseBundleInstaller::IsBundleCrossAppSharedConfig(const std::unordered_map<std::string, InnerBundleInfo> &newInfos)
{
    for (const auto &item : newInfos) {
        if (item.second.IsBundleCrossAppSharedConfig()) {
            return true;
        }
    }
    return false;
}

void BaseBundleInstaller::SetAPIAndSdkVersions(int32_t targetAPIVersion,
    uint32_t minAPIVersion, const std::string &compileSdkVersion)
{
    sysEventInfo_.minAPIVersion = minAPIVersion;
    sysEventInfo_.targetAPIVersion = targetAPIVersion;
    sysEventInfo_.compileSdkVersion = compileSdkVersion;
}

void BaseBundleInstaller::SetUid(int32_t uid)
{
    sysEventInfo_.uid = uid;
}

void BaseBundleInstaller::InnerProcessNewBundleDataDir(const bool isOta,
    const InnerBundleInfo &oldBundleInfo, const InnerBundleInfo &newBundleInfo)
{
    if (!isOta || !isAppExist_) {
        return;
    }
    uint32_t dirType = static_cast<uint32_t>(CreateBundleDirType::CREATE_NONE_DIR);
    if (!oldBundleInfo.NeedCreateEl5Dir() && newBundleInfo.NeedCreateEl5Dir()) {
        dirType |= static_cast<uint32_t>(CreateBundleDirType::CREATE_EL5_DIR);
    }
    auto newDataGroup = newBundleInfo.GetDataGroupInfos();
    if (!newDataGroup.empty()) {
        auto oldDataGroup = oldBundleInfo.GetDataGroupInfos();
        for (const auto &item : newDataGroup) {
            if (oldDataGroup.find(item.first) == oldDataGroup.end()) {
                dirType |= static_cast<uint32_t>(CreateBundleDirType::CREATE_GROUP_DIR);
                break;
            }
        }
    }
    if (dirType == static_cast<uint32_t>(CreateBundleDirType::CREATE_NONE_DIR)) {
        return;
    }
    auto newBundleDirMgr = DelayedSingleton<NewBundleDataDirMgr>::GetInstance();
    if (newBundleDirMgr != nullptr) {
        (void)newBundleDirMgr->AddNewBundleDirInfo(newBundleInfo.GetBundleName(), dirType);
    }
}

void BaseBundleInstaller::StopRelable(const InnerBundleInfo &info)
{
    if (!OHOS::system::GetBoolParameter(ServiceConstants::BMS_RELABEL_PARAM, false)) {
        return;
    }
    CreateDirParam param;
    param.bundleName = info.GetBundleName();
    param.uid = info.GetUid(userId_);
    param.debug = info.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
    param.apl = info.GetAppPrivilegeLevel();
    param.isPreInstallApp = info.IsPreInstallApp();
    param.stopReason = "ProcessBundleUninstall";
    InstalldClient::GetInstance()->StopSetFileCon(param, ServiceConstants::StopReason::DELETE);
}

void BaseBundleInstaller::SetIsAbcCompressed()
{
    sysEventInfo_.isAbcCompressed = bundleInstallChecker_->GetIsAbcCompressed();
}

bool BaseBundleInstaller::AddInstallingBundleName(const InstallParam &installParam)
{
    if (installParam.isOTA || otaInstall_) {
        return false;
    }
    if (!InitDataMgr()) {
        return false;
    }
    if (!bundleName_.empty()) {
        dataMgr_->AddInstallingBundleName(bundleName_, installParam.userId);
    }
    auto iter = installParam.parameters.find(ServiceConstants::BMS_PARA_INSTALL_BUNDLE_NAME);
    if (iter == installParam.parameters.end()) {
        return false;
    }
    if (iter->second != bundleName_) {
        dataMgr_->AddInstallingBundleName(iter->second, installParam.userId);
    }
    return true;
}

bool BaseBundleInstaller::DeleteInstallingBundleName(const InstallParam &installParam)
{
    if (installParam.isOTA || otaInstall_) {
        return false;
    }
    if (!InitDataMgr()) {
        return false;
    }
    if (!bundleName_.empty()) {
        dataMgr_->DeleteInstallingBundleName(bundleName_, installParam.userId);
    }
    auto iter = installParam.parameters.find(ServiceConstants::BMS_PARA_INSTALL_BUNDLE_NAME);
    if (iter == installParam.parameters.end()) {
        return false;
    }
    if (iter->second != bundleName_) {
        dataMgr_->DeleteInstallingBundleName(iter->second, installParam.userId);
    }
    return true;
}

void BaseBundleInstaller::NotifyBundleCallback(const NotifyType &type, int32_t uid)
{
    NotifyBundleEvents event = {
        .type = type,
        .uid = uid,
        .bundleType = static_cast<int32_t>(BundleType::APP),
        .bundleName = bundleName_,
        .modulePackage = moduleName_,
    };
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    commonEventMgr->NotifyPluginEvents(event, dataMgr_, true);
}

void BaseBundleInstaller::ResolveCrossModeInstall(const InstallParam &installParam)
{
    if (!DualModeHelper::IsDualModeDevice()) {
        return;
    }
    if (DualModeHelper::IsDiffPackageCategory(installParam.deviceModeDistributionPolicy)) {
        if (DualModeHelper::IsSecondaryMode()) {
            dualModeInstallRole_ = DualModeInstallRole::PRIMARY;
        } else {
            dualModeInstallRole_ = DualModeInstallRole::SECONDARY;
        }
    }
    resolvedDeviceModeDistributionPolicy_ = installParam.deviceModeDistributionPolicy;
}

const std::string& BaseBundleInstaller::GetEffectiveBundleName() const
{
    return dualModeBundleName_.empty() ? bundleName_ : dualModeBundleName_;
}

std::string BaseBundleInstaller::GetEffectiveBundleName(const InnerBundleInfo &bundleInfo) const
{
    // If dual-mode bundle name is set, use it as priority
    if (!dualModeBundleName_.empty()) {
        return dualModeBundleName_;
    }
    // Otherwise derive from the persisted clone-app flag: return the prefixed name for secondary-mode
    // clone apps so that cross-flow callers (uninstall/recover, where dualModeBundleName_ is unset on a
    // fresh installer instance) also resolve to the isolated name instead of the original.
    return bundleInfo.IsDualModeCloneApp()
        ? DualModeHelper::GetDualModeBundleName(bundleInfo.GetBundleName())
        : bundleInfo.GetBundleName();
}

void BaseBundleInstaller::HandleReconcileCache()
{
    // Zero-intrusion guard: without the installer addressing state there is no
    // record to maintain; the main flow result is never touched here (INV-3).
    if (bundleName_.empty() || userId_ == Constants::INVALID_USERID) {
        return;
    }
    // The wrapper tails share this rebuild point: the persisted info is the
    // source of truth for the record fields (bundleName_ holds the storage
    // key, i.e. the original bundle name).
    if (!InitDataMgr()) {
        return;
    }
    InnerBundleInfo info;
    if (!dataMgr_->FetchInnerBundleInfo(bundleName_, info)) {
        LOG_W(BMS_TAG_INSTALLER, "fetch info for reconcile cache failed, bundleName: %{public}s",
            bundleName_.c_str());
        return;
    }
    // Shared best-effort write point (build + create + failure logging), same
    // as the other install hooks. Single shared copy (v11): the fetched
    // record content is bundle-level, so one write covers every installed
    // user — the uninstall-failure rebuild and the module-uninstall rebuild
    // both land here.
    ReconcileCacheHelper::CreateCache(info);
}

bool BaseBundleInstaller::IsPreInstallDiffPackage(const std::string &bundleName)
{
    if (dataMgr_ == nullptr) {
        return false;
    }
    PreInstallBundleInfo preInstallBundleInfo;
    if (!dataMgr_->GetPreInstallBundleInfo(DualModeHelper::GetDualModeBundleName(bundleName), preInstallBundleInfo)) {
        return false;
    }
    return DualModeHelper::IsDiffPackageCategory(preInstallBundleInfo.GetDeviceModeDistributionPolicy());
}

}  // namespace AppExecFwk
}  // namespace OHOS
