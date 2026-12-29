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

#include "installd/installd_host_impl.h"

#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <filesystem>
#include <fstream>
#include <future>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <unordered_map>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "aot/aot_executor.h"
#include "app_log_tag_wrapper.h"
#ifdef SECURITY_PRIVACY_SERVER_ENABLE
#include "installd/binary_security_wrapper.h"
#endif
#include "bundle_constants.h"
#include "bundle_service_constants.h"
#if defined(CODE_SIGNATURE_ENABLE)
#include "byte_buffer.h"
#include "code_sign_utils.h"
#endif
#include "common_profile.h"
#ifdef CONFIG_POLOCY_ENABLE
#include "config_policy_utils.h"
#endif
#include "directory_ex.h"
#include "decompress.h"
#ifdef WITH_SELINUX
#include "hap_restorecon.h"
#include "selinux/selinux.h"
#ifndef SELINUX_HAP_DEBUGGABLE
#define SELINUX_HAP_DEBUGGABLE 2
#endif
#ifndef SELINUX_HAP_INPUT_ISOLATE_FULL
#define SELINUX_HAP_INPUT_ISOLATE_FULL 512
#endif
#endif // WITH_SELINUX
#include "file_mount_manager.h"
#include "hitrace_meter.h"
#include "installd/installd_operator.h"
#include "installd/installd_permission_mgr.h"
#include "interfaces/hap_verify.h"
#include "ipc/copy_hap_to_install_path_param.h"
#include "ipc/move_hap_to_install_dir_param.h"
#include "ipc/verify_bin_param.h"
#include "accesstoken_kit.h"
#ifdef SECURITY_PRIVACY_SERVER_ENABLE
#include "installd/binary_security_wrapper.h"
#endif
#include "parameters.h"
#include "provision/provision_verify.h"
#include "inner_bundle_clone_common.h"
#include "policycoreutils.h"
#include "storage_acl.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
const std::vector<std::string> BUNDLE_DATA_DIR = {
    "/cache",
    "/files",
    "/temp",
    "/preferences",
    "/haps"
};
constexpr const char* CLOUD_FILE_PATH = "/data/service/el2/%/hmdfs/cloud/data/";
constexpr const char* SHARE_FILE_PATH = "/data/service/el2/%/share/";
constexpr const char* BUNDLE_BACKUP_HOME_PATH_EL1 = "/data/service/el1/%/backup/bundles/";
constexpr const char* BUNDLE_BACKUP_HOME_PATH_EL2 = "/data/service/el2/%/backup/bundles/";
constexpr const char* BUNDLE_BACKUP_HOME_PATH_EL1_NEW = "/data/app/el1/%/base/";
constexpr const char* BUNDLE_BACKUP_HOME_PATH_EL2_NEW = "/data/app/el2/%/base/";
constexpr const char* DISTRIBUTED_FILE_NON_ACCOUNT = "/data/service/el2/%/hmdfs/non_account/data/";
constexpr const char* SHAREFILES_DATA_PATH_EL2 = "/data/app/el2/%/sharefiles/";
constexpr const char* PRINT_SERVICE_DATA_PATH = "/data/service/el1/%/print_service/data/";
constexpr const char* BUNDLE_BACKUP_INNER_DIR = "/.backup";
constexpr const char* EXTENSION_CONFIG_DEFAULT_PATH = "/system/etc/ams_extension_config.json";
#ifdef CONFIG_POLOCY_ENABLE
constexpr const char* EXTENSION_CONFIG_FILE_PATH = "/etc/ams_extension_config.json";
#endif
constexpr const char* EXTENSION_CONFIG_NAME = "ams_extension_config";
constexpr const char* EXTENSION_TYPE_NAME = "extension_type_name";
constexpr const char* EXTENSION_SERVICE_NEED_CREATE_SANDBOX = "need_create_sandbox";
constexpr const char* HSP_VERSION_PREFIX = "v";
constexpr const char* SHELL_ENTRY_TXT = "g:2000:rwx";
constexpr const char* APP_EL1_PATH = "/data/app/el1/";
constexpr const char* ARK_PROFILE_PATH = "aot_compiler/ark_profile";
constexpr const char* PGO_FILE_PATH = "pgo_files";
constexpr const char* PGO_DIR_PATH = "/data/local/pgo/";
constexpr int32_t APP_DATA_SIZE_INDEX = 0;
constexpr int32_t BUNDLE_DATA_SIZE_INDEX = 1;
constexpr uint64_t MAX_EXTENSION_DIR_COUNT = 100;
constexpr uint64_t VECTOR_SIZE_MAX = 200;
constexpr int16_t MAX_BATCH_QUERY_BUNDLE_SIZE = 1024;
constexpr int32_t INSTALLS_UID = 3060;
constexpr int64_t ONE_GB = 1024 * 1024 * 1024;
constexpr int64_t TEN_GB = ONE_GB * 10;
constexpr size_t MAX_BIN_FILES_COUNT = 100;
constexpr size_t MAX_SIGN_DATA_SIZE = 1024 * 1024;
constexpr const char* QUICK_FIX_PATCH_DIR = "patch/";

// Prefix paths for sandbox dir state change (Backup/Recover/Delete/DeleteBackupSandboxDir),
// '%' is the userId placeholder. The full paths are concatenated inside the installd process,
// the caller can only control userId and sandboxDir. Every entry must stay under the bundle
// data prefixes; sandboxDir is constrained by IsValidBundleName so it cannot contain any
// path separator.
const std::vector<std::string> SANDBOX_DIR_PREFIX_PATHS = {
    "/data/app/el1/%/base/",
    "/data/app/el2/%/base/",
    "/data/app/el3/%/base/",
    "/data/app/el4/%/base/",
    "/data/app/el5/%/base/",
    "/data/app/el1/%/database/",
    "/data/app/el2/%/database/",
    "/data/app/el3/%/database/",
    "/data/app/el4/%/database/",
    "/data/app/el5/%/database/",
    "/data/service/el1/%/backup/bundles/",
    "/data/service/el2/%/backup/bundles/",
    "/data/service/el2/%/share/",
    "/data/service/el2/%/hmdfs/cloud/data/",
    "/data/service/el2/%/hmdfs/account/data/",
    "/data/service/el2/%/hmdfs/non_account/data/",
    "/data/app/el2/%/log/",
    "/data/app/el2/%/sharefiles/",
};
constexpr const char* BACKUP_DIR_PREFIX = "+backup+";
constexpr const char* DELETE_DIR_PREFIX = "+delete+";

ErrCode ChangeSandboxDirName(int32_t userId, const std::string &sandboxDir,
    const std::string &oldDirName, const std::string &newDirName)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (userId < 0 || !InstalldOperator::IsValidBundleName(sandboxDir)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Change sandbox dir name with invalid param, userId:%{public}d, sandboxDir:%{private}s",
            userId, sandboxDir.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    ErrCode result = ERR_OK;
    for (const auto &prefixTemplate : SANDBOX_DIR_PREFIX_PATHS) {
        std::string prefix = prefixTemplate;
        prefix.replace(prefix.find("%"), 1, std::to_string(userId));
        std::string oldDir = prefix + oldDirName;
        std::string newDir = prefix + newDirName;
        // The source dir is not guaranteed to exist under every el level, skip it silently.
        if (access(oldDir.c_str(), F_OK) != 0) {
            continue;
        }
        if (!InstalldOperator::RenameFile(oldDir, newDir)) {
            LOG_E(BMS_TAG_INSTALLD, "rename file %{private}s to %{private}s failed errno:%{public}d",
                oldDir.c_str(), newDir.c_str(), errno);
            result = ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
        }
    }
    return result;
}

bool IsValidPathComponent(const std::string &value)
{
    return InstalldOperator::IsFileNameValid(value) &&
        value.find(ServiceConstants::PATH_SEPARATOR) == std::string::npos;
}

bool IsValidRelativePath(const std::string &value)
{
    return !value.empty() && InstalldOperator::IsFileNameValid(value) &&
        value.front() != ServiceConstants::PATH_SEPARATOR[0];
}

std::string BuildBundleRoot(const std::string &root, const std::string &bundleName)
{
    return root + ServiceConstants::PATH_SEPARATOR + bundleName + ServiceConstants::PATH_SEPARATOR;
}

bool IsPathInRoot(const std::string &root, const std::string &path)
{
    return InstalldOperator::IsValidPath(root, path);
}

bool BuildPathInRoot(const std::string &root, const std::string &relativePath, std::string &path)
{
    if (!IsValidRelativePath(relativePath)) {
        return false;
    }
    path = root + relativePath;
    if (!IsPathInRoot(root, path)) {
        return false;
    }
    if (!InstalldOperator::IsExistFile(path) && !InstalldOperator::IsExistDir(path)) {
        return true;
    }

    std::string realRoot;
    std::string realPath;
    if (!PathToRealPath(root, realRoot) || !PathToRealPath(path, realPath)) {
        return false;
    }
    if (realRoot.back() != ServiceConstants::PATH_SEPARATOR[0]) {
        realRoot.append(ServiceConstants::PATH_SEPARATOR);
    }
    return IsPathInRoot(realRoot, realPath);
}

bool BuildQuickFixTargetDir(const std::string &bundleName, uint32_t versionCode,
    const QuickFixTargetParam &targetParam, std::string &targetDir)
{
    const std::string codeRoot = BuildBundleRoot(Constants::BUNDLE_CODE_DIR, bundleName);
    if (targetParam.type == QuickFixType::HOT_RELOAD) {
        if (!targetParam.targetPathSuffix.empty()) {
            return false;
        }
        targetDir = codeRoot + ServiceConstants::HOT_RELOAD_PATH + std::to_string(versionCode);
        return true;
    }
    if (targetParam.type != QuickFixType::PATCH) {
        return false;
    }
    if (!targetParam.targetPathSuffix.empty()) {
        if (!IsValidPathComponent(targetParam.targetPathSuffix) ||
            targetParam.targetPathSuffix.find('.') != std::string::npos) {
            return false;
        }
        targetDir = codeRoot + QUICK_FIX_PATCH_DIR + targetParam.targetPathSuffix;
        return true;
    }
    targetDir = codeRoot + ServiceConstants::PATCH_PATH + std::to_string(versionCode);
    return true;
}

enum class DirType : uint8_t {
    DIR_EL1,
    DIR_EL2,
};
constexpr int32_t READ_ONLY = 1;
constexpr int32_t CONTENT_EDIT = 2;
constexpr int32_t NETWORK_WITHOUT_PRINT = 5;
constexpr int32_t NETWORK_WITH_PRINT = 6;
constexpr int32_t UNMOUNT_DIS_SHARE_TIMEOUT_MS = 3000;
constexpr int64_t BLOCK_SIZE = 512;
#if defined(CODE_SIGNATURE_ENABLE)
using namespace OHOS::Security::CodeSign;
#endif

// appIdentifier replacement for debug provisions, aligned with the BMS legacy path.
constexpr const char* DEBUG_APP_IDENTIFIER = "DEBUG_LIB_ID";
constexpr const char* DEFAULT_APL_NORMAL = "normal";

void FillSessionProvisionInfo(const Security::Verify::ProvisionInfo &provisionInfo,
    const Security::AccessToken::ProfileData &profileData, SessionProvisionInfo &info)
{
    info.bundleName = provisionInfo.bundleInfo.bundleName;
    info.apl = provisionInfo.bundleInfo.apl.empty() ? DEFAULT_APL_NORMAL
        : provisionInfo.bundleInfo.apl;
    info.distributionType = static_cast<int32_t>(provisionInfo.distributionType);
    info.provisionType = static_cast<int32_t>(provisionInfo.type);
    info.isEnterpriseResigned = profileData.isEnterpriseResigned;
    info.isDeveloperDistribution =
        provisionInfo.distributionType == Security::Verify::AppDistType::DEVELOPER;
    info.appIdentifier = provisionInfo.bundleInfo.appIdentifier;
    // The profile block vector is the single source of truth: the separate length
    // field comes from another process and must not be trusted to match the vector
    // size (an inconsistent claimed length would cause an out-of-bound read when
    // the block is copied into the code sign param).
    info.profileBlockLength = static_cast<uint32_t>(profileData.profileBlock.size());
    info.appServiceCapabilities = provisionInfo.appServiceCapabilities;
    info.distributionCertificate = provisionInfo.bundleInfo.distributionCertificate;
    if (!profileData.profileBlock.empty()) {
        info.profileBlock.reset(new (std::nothrow) unsigned char[profileData.profileBlock.size()]);
        if (info.profileBlock != nullptr) {
            std::copy(profileData.profileBlock.begin(), profileData.profileBlock.end(),
                info.profileBlock.get());
        }
    }
}

// Overwrites the code-sign security fields of param from the SPM provision when
// the session has provision info; keeps the BMS-provided values otherwise.
void FillCodeSignParamFromProvision(const SessionProvisionInfo &info,
    CodeSignatureParam &param)
{
    if (param.sessionId == 0) {
        // Legacy install (SPM OFF / no session): the BMS-provided IPC params
        // are authoritative — keep the caller-provided profile block and
        // fields untouched (QueryProvisionInfoBySessionId made no lookup for
        // the zero session id, see its early return).
        return;
    }
    if (info.bundleName.empty()) {
        // No session provision under SPM ON: the IPC-carried profile block is
        // untrusted under SPM — drop it so downstream cannot consume
        // caller-provided security data.
        param.profileBlock.reset();
        param.profileBlockLength = 0;
        return;
    }
    param.bundleName = info.bundleName;
    param.isEnterpriseResigned = info.isEnterpriseResigned;
    param.isDeveloperDistribution = info.isDeveloperDistribution;
    param.appIdentifier = (info.provisionType == 0) ? DEBUG_APP_IDENTIFIER : info.appIdentifier;
    param.isEnterpriseBundle =
        info.distributionType == static_cast<int32_t>(Security::Verify::AppDistType::ENTERPRISE) ||
        info.distributionType ==
            static_cast<int32_t>(Security::Verify::AppDistType::ENTERPRISE_NORMAL) ||
        info.distributionType ==
            static_cast<int32_t>(Security::Verify::AppDistType::ENTERPRISE_MDM);
    param.isInternaltestingBundle =
        info.distributionType ==
            static_cast<int32_t>(Security::Verify::AppDistType::INTERNALTESTING);
    if (info.profileBlockLength > 0 && info.profileBlock != nullptr) {
        param.profileBlock.reset(new (std::nothrow) unsigned char[info.profileBlockLength]);
        if (param.profileBlock == nullptr) {
            // Zero the length as well: leaving the old value together with a null
            // block would make the downstream copy dereference nullptr.
            param.profileBlockLength = 0;
            return;
        }
        std::copy(info.profileBlock.get(), info.profileBlock.get() + info.profileBlockLength,
            param.profileBlock.get());
        param.profileBlockLength = info.profileBlockLength;
    } else {
        // Session provision without a block: same untrusted-input rule as above.
        param.profileBlock.reset();
        param.profileBlockLength = 0;
    }
}
}

InstalldHostImpl::InstalldHostImpl()
{
    LOG_NOFUNC_I(BMS_TAG_INSTALLD, "installd service created");
}

InstalldHostImpl::~InstalldHostImpl()
{
    LOG_NOFUNC_I(BMS_TAG_INSTALLD, "installd service destroyed");
}

ErrCode InstalldHostImpl::CreateBundleDir(
    const std::string &bundleName, BundleDirScene scene, const std::string &bundleDir)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (bundleDir.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function CreateBundleDir with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::IsValidBundleName(bundleName) ||
        !InstalldOperator::IsValidPathByCreateBundleDirScene(scene, bundleName, bundleDir)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function CreateBundleDir with invalid param, bundleName:%{public}s, bundleDir:%{private}s, "
            "scene:%{public}d",
            bundleName.c_str(), bundleDir.c_str(), static_cast<int32_t>(scene));
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (InstalldOperator::IsExistDir(bundleDir)) {
        LOG_W(BMS_TAG_INSTALLD, "bundleDir %{public}s is exist", bundleDir.c_str());
        if (!OHOS::ForceRemoveDirectoryBMS(bundleDir)) {
            InstalldOperator::DeleteDirFlexible(bundleDir, true);
        }
    }
    if (!InstalldOperator::MkRecursiveDir(bundleDir, true)) {
        LOG_E(BMS_TAG_INSTALLD, "create bundle dir %{public}s failed, errno:%{public}d", bundleDir.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
    }
    InstalldOperator::RmvDeleteDfx(bundleDir);
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractPluginModuleFiles(const ExtractModuleFilesParam &param)
{
    LOG_D(BMS_TAG_INSTALLD, "ExtractPluginModuleFiles hostBundleName:%{public}s", param.hostBundleName.c_str());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (!InstalldOperator::IsValidBundleName(param.hostBundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling ExtractPluginModuleFiles with invalid hostBundleName");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (param.bundleNameWithTime.empty() || param.moduleName.empty() || param.bundlePath.empty() ||
        param.nativeLibraryPath.empty() || param.cpuAbi.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "Calling ExtractPluginModuleFiles with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::IsFileNameValid(param.bundleNameWithTime) ||
        !InstalldOperator::IsFileNameValid(param.bundlePath) ||
        !InstalldOperator::IsFileNameValid(param.moduleName) ||
        !InstalldOperator::IsFileNameValid(param.nativeLibraryPath)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling ExtractPluginModuleFiles with invalid bundleNameWithTime or moduleName "
            "or nativeLibraryPath");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    std::string pluginBundleDir = std::string(Constants::BUNDLE_CODE_DIR) +
        ServiceConstants::PATH_SEPARATOR + param.hostBundleName +
        ServiceConstants::PATH_SEPARATOR + ServiceConstants::PLUGIN_FILE_PATH +
        ServiceConstants::PATH_SEPARATOR + param.bundleNameWithTime;
    std::string targetPath = pluginBundleDir + ServiceConstants::PATH_SEPARATOR + param.moduleName;
    std::string targetSoPath = pluginBundleDir + ServiceConstants::PATH_SEPARATOR + param.nativeLibraryPath;

    if (!InstalldOperator::IsValidPathByExtractModuleFiles(param.bundlePath, targetPath, targetSoPath)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function ExtractModuleFiles with invalid param, bundlePath: %{private}s, targetPath: "
            "%{private}s, targetSoPath: %{private}s",
            param.bundlePath.c_str(), targetPath.c_str(), targetSoPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::MkRecursiveDir(targetPath, true)) {
        LOG_E(BMS_TAG_INSTALLD, "create target dir %{private}s failed, errno:%{public}d", targetPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
    }

    if (!InstalldOperator::ExtractFiles(param.bundlePath, targetSoPath, param.cpuAbi,
        param.needFakeDecompression, param.isSystemApp, param.bundleName, param.hasBuildHash)) {
        LOG_E(BMS_TAG_INSTALLD, "extract plugin module files failed, errno:%{public}d", errno);
        InstalldOperator::DeleteDir(targetPath);
        return ERR_APPEXECFWK_INSTALLD_EXTRACT_FAILED;
    }

    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyApFile(const std::string &bundleName,
    const std::string &moduleName, int32_t userId)
{
    LOG_D(BMS_TAG_INSTALLD, "CopyApFile bundleName:%{public}s moduleName:%{public}s",
        bundleName.c_str(), moduleName.c_str());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (!InstalldOperator::IsValidBundleName(bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling CopyApFile with invalid bundleName");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::IsValidUserId(userId)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling CopyApFile with invalid userId");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::IsValidModuleName(moduleName)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling CopyApFile with invalid moduleName");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    // Path construction (sunk from BMS)
    std::string arkProfilePath = std::string(APP_EL1_PATH) + std::to_string(userId) +
        ServiceConstants::PATH_SEPARATOR + ARK_PROFILE_PATH +
        ServiceConstants::PATH_SEPARATOR + bundleName + ServiceConstants::PATH_SEPARATOR;
    std::string mergedAp = arkProfilePath + "merged_" + moduleName + ServiceConstants::AP_SUFFIX;
    std::string rtAp = arkProfilePath + "rt_" + moduleName + ServiceConstants::AP_SUFFIX;
    std::string destAp = std::string(PGO_DIR_PATH) + bundleName + "_" + moduleName +
        ServiceConstants::AP_SUFFIX;

    // merged/rt selection (sunk from BMS GetSouceAp)
    std::string sourceAp;
    if (InstalldOperator::IsExistFile(mergedAp)) {
        sourceAp = mergedAp;
    } else if (InstalldOperator::IsExistFile(rtAp)) {
        sourceAp = rtAp;
    } else {
        LOG_E(BMS_TAG_INSTALLD, "CopyApFile source ap not exist");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    // Path prefix validation
    if (!InstalldOperator::IsValidPathByCopyFileScene(sourceAp, destAp, BundleDirScene::COPY_AP_FILE)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling CopyApFile with invalid path");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::CopyFileFast(sourceAp, destAp)) {
        LOG_E(BMS_TAG_INSTALLD, "CopyApFile failed, errno:%{public}d", errno);
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    if (!OHOS::ChangeModeFile(destAp, mode)) {
        LOG_E(BMS_TAG_INSTALLD, "CopyApFile change mode failed");
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }

    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyHapToTempPath(const std::string &bundleName, const std::string &hapRealPath,
    const std::string &tempDirName, const std::string &hapFileName)
{
    LOG_D(BMS_TAG_INSTALLD, "CopyHapToTempPath bundleName:%{public}s", bundleName.c_str());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    std::string oldPath = hapRealPath;
    std::string newPath = std::string(ServiceConstants::BUNDLE_MANAGER_SERVICE_PATH) +
        ServiceConstants::PATH_SEPARATOR + tempDirName +
        ServiceConstants::PATH_SEPARATOR + hapFileName;
    if (!InstalldOperator::IsValidPathByCopyFileScene(oldPath, newPath, BundleDirScene::COPY_HAP_TO_TEMP_PATH)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling CopyHapToTempPath with invalid path prefix");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::CopyFileFast(oldPath, newPath)) {
        LOG_E(BMS_TAG_INSTALLD, "CopyHapToTempPath failed, errno:%{public}d", errno);
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    if (!OHOS::ChangeModeFile(newPath, mode)) {
        LOG_E(BMS_TAG_INSTALLD, "CopyHapToTempPath change mode failed");
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractHapModuleFiles(const HapModuleExtractParam &param)
{
    LOG_D(BMS_TAG_INSTALLD, "ExtractHapModuleFiles bundleName:%{public}s moduleName:%{public}s installMode:%{public}d",
        param.bundleName.c_str(), param.moduleName.c_str(), param.installMode);
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    ErrCode ret = InstalldOperator::ValidateExtractHapModuleParams(param);
    if (ret != ERR_OK) {
        return ret;
    }
    std::string srcModulePath;
    std::string targetPath;
    std::string targetSoPath;
    InstalldOperator::BuildExtractHapModulePaths(param, srcModulePath, targetPath, targetSoPath);
    if (!InstalldOperator::IsValidPathByExtractModuleFiles(srcModulePath, targetPath, targetSoPath)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling ExtractHapModuleFiles with invalid path, srcModulePath: %{private}s, targetPath: %{private}s, "
            "targetSoPath: %{private}s",
            srcModulePath.c_str(), targetPath.c_str(), targetSoPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::MkRecursiveDir(targetPath, true)) {
        LOG_E(BMS_TAG_INSTALLD, "create target dir %{public}s failed, errno:%{public}d", targetPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
    }
    if (!InstalldOperator::ExtractFiles(srcModulePath, targetSoPath, param.cpuAbi,
        param.needFakeDecompression, param.isSystemApp, param.bundleName, param.hasBuildHash)) {
        LOG_E(BMS_TAG_INSTALLD, "ExtractHapModuleFiles failed, errno:%{public}d", errno);
        InstalldOperator::DeleteDir(targetPath);
        return ERR_APPEXECFWK_INSTALLD_EXTRACT_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractServiceModuleFiles(const ExtractModuleFilesParam &param)
{
    LOG_D(BMS_TAG_INSTALLD, "ExtractServiceModuleFiles bundleName:%{public}s moduleName:%{public}s",
        param.bundleName.c_str(), param.moduleName.c_str());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    ErrCode ret = InstalldOperator::ValidateExtractServiceModuleParams(
        param.bundleName, param.moduleName, param.bundlePath, param.nativeLibraryPath, param.cpuAbi);
    if (ret != ERR_OK) {
        return ret;
    }
    std::string srcModulePath;
    std::string targetPath;
    std::string targetSoPath;
    InstalldOperator::BuildExtractServiceModulePaths(
        param.bundleName, param.moduleName, param.bundlePath, param.nativeLibraryPath, param.versionCode,
        srcModulePath, targetPath, targetSoPath);
    if (!InstalldOperator::IsValidPathByExtractModuleFiles(srcModulePath, targetPath, targetSoPath)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling ExtractServiceModuleFiles with invalid path, srcModulePath: %{private}s, targetPath: %{private}s, "
            "targetSoPath: %{private}s",
            srcModulePath.c_str(), targetPath.c_str(), targetSoPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::MkRecursiveDir(targetPath, true)) {
        LOG_E(BMS_TAG_INSTALLD, "create target dir %{private}s failed, errno:%{public}d", targetPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
    }
    if (!InstalldOperator::ExtractFiles(srcModulePath, targetSoPath, param.cpuAbi,
        param.needFakeDecompression, param.isSystemApp, param.bundleName, param.hasBuildHash)) {
        LOG_E(BMS_TAG_INSTALLD, "ExtractServiceModuleFiles failed, errno:%{public}d", errno);
        InstalldOperator::DeleteDir(targetPath);
        return ERR_APPEXECFWK_INSTALLD_EXTRACT_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractQuickFixSoFile(const std::string &bundleName, const std::string &hqfFilePath,
    const std::string &nativeLibraryPath, const std::string &cpuAbi, bool isReplace, int32_t versionCode,
    const std::string &targetPathSuffix)
{
    LOG_D(BMS_TAG_INSTALLD, "ExtractQuickFixSoFile bundleName:%{public}s", bundleName.c_str());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (!InstalldOperator::IsValidBundleName(bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling ExtractQuickFixSoFile with invalid bundleName");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::IsFileNameValid(hqfFilePath) ||
        !InstalldOperator::IsFileNameValid(nativeLibraryPath) ||
        !InstalldOperator::IsFileNameValid(cpuAbi) ||
        (!targetPathSuffix.empty() && !InstalldOperator::IsFileNameValid(targetPathSuffix))) {
        LOG_E(BMS_TAG_INSTALLD, "Calling ExtractQuickFixSoFile with path traversal characters");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    std::string basePath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        bundleName + ServiceConstants::PATH_SEPARATOR;
    std::string hqfSoPath;
    if (isReplace) {
        hqfSoPath = basePath;
    } else if (!targetPathSuffix.empty()) {
        hqfSoPath = basePath + "patch/" + targetPathSuffix + "/";
    } else {
        hqfSoPath = basePath + "patch_" + std::to_string(versionCode) + "/";
    }

    std::string targetPath = hqfSoPath + nativeLibraryPath;

    if (!InstalldOperator::IsValidPathByBundleDirScene(BundleDirScene::EXTRACT_FILES, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling ExtractQuickFixSoFile with invalid targetPath prefix");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    ExtractParam extractParam;
    extractParam.bundleName = bundleName;
    extractParam.extractFileType = ExtractFileType::SO;
    extractParam.srcPath = hqfFilePath;
    extractParam.targetPath = targetPath;
    extractParam.cpuAbi = cpuAbi;
    extractParam.needRemoveOld = isReplace;

    if (!InstalldOperator::ExtractFiles(extractParam)) {
        LOG_E(BMS_TAG_INSTALLD, "extract quick fix so failed, errno:%{public}d", errno);
        return ERR_APPEXECFWK_INSTALLD_EXTRACT_FAILED;
    }

    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractQuickFixRes(const std::string &bundleName, const std::string &moduleName,
    const std::string &hqfFilePath, bool needFakeDecompression)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) ||
        !InstalldOperator::IsValidPathByExtractQuickFixRes(bundleName, moduleName, hqfFilePath)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function ExtractQuickFixRes with invalid param, bundleName:%{public}s, "
            "moduleName:%{private}s, hqfFilePath:%{private}s",
            bundleName.c_str(), moduleName.c_str(), hqfFilePath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    std::string targetPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        bundleName + ServiceConstants::PATH_SEPARATOR + moduleName + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::RES_FILE_PATH;
    ExtractParam extractParam;
    extractParam.bundleName = bundleName;
    extractParam.extractFileType = ExtractFileType::RES_FILE;
    extractParam.srcPath = hqfFilePath;
    extractParam.targetPath = targetPath;
    extractParam.needFakeDecompression = needFakeDecompression;
    if (!InstalldOperator::ExtractFiles(extractParam)) {
        LOG_E(BMS_TAG_INSTALLD, "ExtractQuickFixRes failed, bundleName:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_EXTRACT_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractSoFiles(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, const std::string &cpuAbi, bool needFakeDecompression,
    bool isSystemApp, bool appendModuleName)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) ||
        !InstalldOperator::IsValidPathByExtractSoFiles(bundleName, moduleName, hapFilePath, cpuAbi,
            appendModuleName)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function ExtractSoFiles with invalid param, bundleName:%{public}s, "
            "moduleName:%{private}s, hapFilePath:%{private}s, cpuAbi:%{private}s",
            bundleName.c_str(), moduleName.c_str(), hapFilePath.c_str(), cpuAbi.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    // sink from BMS: HAP_COPY_PATH/{bundleName}_tmp/libs[/moduleName]
    std::string targetPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
        bundleName + ServiceConstants::TMP_SUFFIX + ServiceConstants::LIBS;
    if (appendModuleName) {
        targetPath.append(moduleName);
    }
    ExtractParam extractParam;
    extractParam.bundleName = bundleName;
    extractParam.extractFileType = ExtractFileType::SO;
    extractParam.srcPath = hapFilePath;
    extractParam.targetPath = targetPath;
    extractParam.cpuAbi = cpuAbi;
    extractParam.needFakeDecompression = needFakeDecompression;
    extractParam.isSystemApp = isSystemApp;
    if (!InstalldOperator::ExtractFiles(extractParam)) {
        LOG_E(BMS_TAG_INSTALLD, "ExtractSoFiles failed, bundleName:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_EXTRACT_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractArkProfile(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, int32_t userId)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) ||
        !InstalldOperator::IsValidPathByExtractArkProfile(bundleName, moduleName, hapFilePath, userId)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function ExtractArkProfile with invalid param, bundleName:%{public}s, "
            "moduleName:%{private}s, hapFilePath:%{private}s, userId:%{public}d",
            bundleName.c_str(), moduleName.c_str(), hapFilePath.c_str(), userId);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    std::string targetPath = std::string(Constants::APP_EL1_PATH) + std::to_string(userId) +
        ServiceConstants::PATH_SEPARATOR + Constants::ARK_PROFILE_PATH +
        ServiceConstants::PATH_SEPARATOR + bundleName;
    // Verify targetPath against BundleDirScene whitelist (per skill template step 5)
    if (!InstalldOperator::IsValidPathByBundleDirScene(BundleDirScene::EXTRACT_FILES, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "targetPath failed BundleDirScene whitelist check");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    ExtractParam extractParam;
    extractParam.bundleName = bundleName;
    extractParam.extractFileType = ExtractFileType::AP;
    extractParam.srcPath = hapFilePath;
    extractParam.targetPath = targetPath;
    if (!InstalldOperator::ExtractFiles(extractParam)) {
        LOG_E(BMS_TAG_INSTALLD, "ExtractArkProfile failed, bundleName:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_EXTRACT_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractArkNative(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, const std::string &cpuAbi,
    bool needFakeDecompression, bool isSystemApp, int32_t userId)
{
    // moduleName: validated for format only (no path separators); not used in target path construction.
    // needFakeDecompression, isSystemApp: passed through to ExtractParam for future use;
    // current callers always pass false.
    // userId: reserved for potential multi-user ark cache isolation; not used in current path formula.
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) ||
        !InstalldOperator::IsValidPathByExtractArkNative(bundleName, moduleName, hapFilePath, cpuAbi)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function ExtractArkNative with invalid param, bundleName:%{public}s, "
            "moduleName:%{private}s, hapFilePath:%{private}s, cpuAbi:%{private}s",
            bundleName.c_str(), moduleName.c_str(), hapFilePath.c_str(), cpuAbi.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    std::string arkNativeFilePath;
    auto abiIter = ServiceConstants::ABI_MAP.find(cpuAbi);
    if (abiIter != ServiceConstants::ABI_MAP.end()) {
        arkNativeFilePath = abiIter->second + ServiceConstants::PATH_SEPARATOR;
    }
    std::string targetPath = std::string(ServiceConstants::HAP_ARK_CACHE_PATH) + bundleName +
        ServiceConstants::PATH_SEPARATOR + arkNativeFilePath;
    ExtractParam extractParam;
    extractParam.bundleName = bundleName;
    extractParam.extractFileType = ExtractFileType::AN;
    extractParam.srcPath = hapFilePath;
    extractParam.targetPath = targetPath;
    extractParam.cpuAbi = cpuAbi;
    extractParam.needFakeDecompression = needFakeDecompression;
    extractParam.isSystemApp = isSystemApp;
    if (!InstalldOperator::ExtractFiles(extractParam)) {
        LOG_E(BMS_TAG_INSTALLD, "ExtractArkNative failed, bundleName:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_EXTRACT_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractResourceFiles(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, bool needFakeDecompression, bool useNewCodeDir, bool useModuleTmp)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) ||
        !InstalldOperator::IsValidPathByExtractResourceFiles(bundleName, moduleName, hapFilePath,
            useNewCodeDir, useModuleTmp)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function ExtractResourceFiles with invalid param, bundleName:%{public}s, "
            "moduleName:%{private}s, hapFilePath:%{private}s",
            bundleName.c_str(), moduleName.c_str(), hapFilePath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    // align GetModulePath: BUNDLE_CODE_DIR/[+new-]{bn}/{mn}[_tmp]/
    std::string codeDirName = useNewCodeDir
        ? (std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) + bundleName) : bundleName;
    std::string moduleDirName = useModuleTmp
        ? (moduleName + ServiceConstants::TMP_SUFFIX) : moduleName;
    std::string targetPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        codeDirName + ServiceConstants::PATH_SEPARATOR + moduleDirName + ServiceConstants::PATH_SEPARATOR;
    ExtractParam extractParam;
    extractParam.bundleName = bundleName;
    extractParam.extractFileType = ExtractFileType::RESOURCE;
    extractParam.srcPath = hapFilePath;
    extractParam.targetPath = targetPath;
    extractParam.needFakeDecompression = needFakeDecompression;
    if (!InstalldOperator::ExtractFiles(extractParam)) {
        LOG_E(BMS_TAG_INSTALLD, "ExtractResourceFiles failed, bundleName:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_EXTRACT_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractResFileDir(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, bool needFakeDecompression, bool isSystemApp,
    bool useNewCodeDir, bool useModuleTmp, const bool hasBuildHash)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) ||
        !InstalldOperator::IsValidPathByExtractResFileDir(bundleName, moduleName, hapFilePath,
            useNewCodeDir, useModuleTmp)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function ExtractResFileDir with invalid param, bundleName:%{public}s, "
            "moduleName:%{private}s, hapFilePath:%{private}s",
            bundleName.c_str(), moduleName.c_str(), hapFilePath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    // align GetModulePath: BUNDLE_CODE_DIR/[+new-]{bn}/{mn}[_tmp]/resources/resfile/
    std::string codeDirName = useNewCodeDir
        ? (std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) + bundleName) : bundleName;
    std::string moduleDirName = useModuleTmp
        ? (moduleName + ServiceConstants::TMP_SUFFIX) : moduleName;
    std::string targetPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        codeDirName + ServiceConstants::PATH_SEPARATOR + moduleDirName + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::RES_FILE_PATH;
    ExtractParam extractParam;
    extractParam.bundleName = bundleName;
    extractParam.extractFileType = ExtractFileType::RES_FILE;
    extractParam.srcPath = hapFilePath;
    extractParam.targetPath = targetPath;
    extractParam.needFakeDecompression = needFakeDecompression;
    extractParam.isSystemApp = isSystemApp;
    extractParam.hasBuildHash = hasBuildHash;
    if (!InstalldOperator::ExtractFiles(extractParam)) {
        LOG_E(BMS_TAG_INSTALLD, "ExtractResFileDir failed, bundleName:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_EXTRACT_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractNPAPIPlugin(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, int32_t userId)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) ||
        !InstalldOperator::IsValidPathByExtractNPAPIPlugin(bundleName, moduleName, hapFilePath, userId)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function ExtractNPAPIPlugin with invalid param, bundleName:%{public}s, "
            "moduleName:%{private}s, hapFilePath:%{private}s, userId:%{public}d",
            bundleName.c_str(), moduleName.c_str(), hapFilePath.c_str(), userId);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    std::string targetPath = std::string(ServiceConstants::NPAPI_PLUGIN_TARGET_BASE_PATH) +
        std::to_string(userId) + ServiceConstants::NPAPI_PLUGIN_TARGET_DIR + bundleName;
    ExtractParam extractParam;
    extractParam.bundleName = bundleName;
    extractParam.extractFileType = ExtractFileType::NPAPI_PLUGIN;
    extractParam.srcPath = hapFilePath;
    extractParam.targetPath = targetPath;
    if (!InstalldOperator::ExtractFiles(extractParam)) {
        LOG_E(BMS_TAG_INSTALLD, "ExtractNPAPIPlugin failed, bundleName:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_EXTRACT_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractSharedModuleFiles(const ExtractModuleFilesParam &param)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (!InstalldOperator::IsValidBundleName(param.bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling ExtractSharedModuleFiles with invalid bundleName");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (param.moduleName.empty() || param.bundlePath.empty() ||
        param.nativeLibraryPath.empty() || param.cpuAbi.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "Calling ExtractSharedModuleFiles with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::IsFileNameValid(param.bundlePath) ||
        !InstalldOperator::IsFileNameValid(param.moduleName) ||
        !InstalldOperator::IsFileNameValid(param.nativeLibraryPath)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling ExtractSharedModuleFiles with invalid moduleName or nativeLibraryPath");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    std::string tempNativeLibraryPath =
        InstalldOperator::ObtainTempSoPath(param.moduleName, param.nativeLibraryPath);
    if (tempNativeLibraryPath.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "Calling ExtractSharedModuleFiles with invalid nativeLibraryPath");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    // Construct paths
    std::string versionDir = std::string(Constants::BUNDLE_CODE_DIR) +
        ServiceConstants::PATH_SEPARATOR + param.bundleName +
        ServiceConstants::PATH_SEPARATOR + HSP_VERSION_PREFIX +
        std::to_string(param.versionCode);
    std::string targetPath = versionDir + ServiceConstants::PATH_SEPARATOR + param.moduleName;
    std::string targetSoPath = versionDir + ServiceConstants::PATH_SEPARATOR + tempNativeLibraryPath;

    if (!InstalldOperator::IsValidPathByExtractModuleFiles(param.bundlePath, targetPath, targetSoPath)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling ExtractSharedModuleFiles with invalid param, bundlePath: %{private}s",
            param.bundlePath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    // Create the module dir
    if (!InstalldOperator::MkRecursiveDir(targetPath, true)) {
        LOG_E(BMS_TAG_INSTALLD, "create target dir %{private}s failed, errno:%{public}d", targetPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
    }

    // Extract SO files
    if (!InstalldOperator::ExtractFiles(
        param.bundlePath, targetSoPath, param.cpuAbi, param.needFakeDecompression, param.isSystemApp, param.bundleName,
        param.hasBuildHash)) {
        LOG_E(BMS_TAG_INSTALLD, "extract shared module so files failed, errno:%{public}d", errno);
        InstalldOperator::DeleteDir(targetPath);
        return ERR_APPEXECFWK_INSTALLD_EXTRACT_FAILED;
    }

    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractHnpFilesByScene(const ExtractHnpFilesParam &extractHnpFilesParam)
{
    LOG_D(BMS_TAG_INSTALLD, "ExtractHnpFilesByScene extractHnpFilesParam %{public}s",
        extractHnpFilesParam.ToString().c_str());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    std::string srcPath;
    std::string targetPath;
    if (!InstalldOperator::ValidateAndBuildHnpPaths(extractHnpFilesParam, srcPath, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function ExtractHnpFilesByScene with invalid param, srcPath:%{private}s, "
            "targetPath:%{private}s",
            srcPath.c_str(), targetPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    ExtractParam extractParam;
    extractParam.bundleName = extractHnpFilesParam.bundleName;
    extractParam.srcPath = srcPath;
    extractParam.targetPath = targetPath;
    extractParam.cpuAbi = extractHnpFilesParam.cpuAbi;
    extractParam.extractFileType = ExtractFileType::HNPS_FILE;

    LOG_D(BMS_TAG_INSTALLD, "ExtractHnpFilesByScene targetPath: %{public}s", targetPath.c_str());

    if (!InstalldOperator::ExtractFiles(extractHnpFilesParam.hnpPackageMap, extractParam)) {
        LOG_E(BMS_TAG_INSTALLD, "extract hnp files failed errno:%{public}d", errno);
        return ERR_APPEXECFWK_NATIVE_HNP_EXTRACT_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ProcessBundleInstallNative(const InstallHnpParam &installHnpParam)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(installHnpParam.packageName)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function ProcessBundleInstallNative with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::ProcessBundleInstallNative(installHnpParam)) {
        return ERR_APPEXECFWK_NATIVE_INSTALL_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ProcessBundleUnInstallNative(const std::string &userId, const std::string &packageName)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(packageName)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function ProcessBundleUnInstallNative with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::ProcessBundleUnInstallNative(userId, packageName)) {
        return ERR_APPEXECFWK_NATIVE_UNINSTALL_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExecuteAOT(const AOTArgs &aotArgs, std::vector<uint8_t> &pendSignData)
{
    LOG_D(BMS_TAG_INSTALLD, "begin to execute AOT, args : %{public}s", aotArgs.ToString().c_str());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    ErrCode ret = ERR_OK;
    AOTExecutor::GetInstance().ExecuteAOT(aotArgs, ret, pendSignData);
    LOG_D(BMS_TAG_INSTALLD, "execute AOT ret : %{public}d", ret);
    return ret;
}

ErrCode InstalldHostImpl::PendSignAOT(const std::string &anFileName, const std::vector<uint8_t> &signData)
{
    LOG_D(BMS_TAG_INSTALLD, "begin to pend sign AOT, anFileName : %{public}s", anFileName.c_str());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidPathByBundleDirScene(BundleDirScene::PEND_SIGN_AOT, anFileName)) {
        LOG_E(BMS_TAG_INSTALLD, "anFileName %{public}s not in allowed prefix ", anFileName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::EndsWith(anFileName, ServiceConstants::AN_SUFFIX)) {
        LOG_E(BMS_TAG_INSTALLD, "anFileName %{public}s does not end with .an", anFileName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (signData.size() > MAX_SIGN_DATA_SIZE) {
        LOG_E(BMS_TAG_INSTALLD, "signData size %{public}zu exceeds max limit %{public}zu",
            signData.size(), MAX_SIGN_DATA_SIZE);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    ErrCode ret = AOTExecutor::GetInstance().PendSignAOT(anFileName, signData);
    LOG_D(BMS_TAG_INSTALLD, "pend sign AOT ret : %{public}d", ret);
    return ret;
}

ErrCode InstalldHostImpl::StopAOT()
{
    LOG_I(BMS_TAG_INSTALLD, "StopAOT begin");
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "verify permission failed");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    return AOTExecutor::GetInstance().StopAOT();
}

ErrCode InstalldHostImpl::DeleteUninstallTmpDirs(const std::vector<std::string> &dirs)
{
    LOG_I(BMS_TAG_INSTALLD, "DeleteUninstallTmpDirs begin");
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "verify permission failed");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    ErrCode ret = ERR_OK;
    for (const std::string &dir : dirs) {
        if (!InstalldOperator::IsValidPathByDeleteUninstallTmpDirs(dir)) {
            LOG_E(BMS_TAG_INSTALLD, "invalid tmp dir path, dir: %{private}s", dir.c_str());
            ret = ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
            continue;
        }

        if (!InstalldOperator::DeleteUninstallTmpDir(dir)) {
            ret = ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
        }
    }
    return ret;
}

ErrCode InstalldHostImpl::RenameModuleDir(
    const std::string &oldPath, const std::string &newPath, const std::string &bundleName, BundleDirScene scene)
{
    LOG_D(BMS_TAG_INSTALLD, "rename %{public}s to %{public}s", oldPath.c_str(), newPath.c_str());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (oldPath.empty() || newPath.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function RenameModuleDir with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::IsValidBundleName(bundleName) ||
        !InstalldOperator::IsValidPathByRenameModuleDir(oldPath, newPath, bundleName, scene)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function RenameModuleDir with invalid param, bundleName:%{public}s, oldPath:%{private}s, "
            "newPath:%{private}s, scene:%{public}d",
            bundleName.c_str(), oldPath.c_str(), newPath.c_str(), static_cast<int32_t>(scene));
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::RenameDir(oldPath, newPath)) {
        LOG_D(BMS_TAG_INSTALLD, "rename module dir %{public}s to %{public}s failed errno:%{public}d",
            oldPath.c_str(), newPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_RNAME_DIR_FAILED;
    }
    return ERR_OK;
}

namespace {
constexpr const char* LIBS_DIR_NAME = "libs";
constexpr const char* LIBS_TMP_NAME = "libs_tmp";
constexpr size_t MAX_SO_PATH_SEGMENT_COUNT = 2;

bool IsValidRelativeSoPath(const std::string &relativeSoPath)
{
    if (!IsValidRelativePath(relativeSoPath)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid relative so path");
        return false;
    }
    size_t start = 0;
    size_t segmentCount = 0;
    while (start < relativeSoPath.size()) {
        const size_t sep = relativeSoPath.find(ServiceConstants::PATH_SEPARATOR, start);
        const std::string segment =
            relativeSoPath.substr(start, sep == std::string::npos ? std::string::npos : sep - start);
        if (!IsValidPathComponent(segment)) {
            LOG_E(BMS_TAG_INSTALLD, "invalid relative so path segment");
            return false;
        }
        ++segmentCount;
        if (sep == std::string::npos) {
            break;
        }
        start = sep + 1;
    }
    if (segmentCount > MAX_SO_PATH_SEGMENT_COUNT) {
        LOG_E(BMS_TAG_INSTALLD, "relative so path segment count %{public}d exceeds limit",
            static_cast<int32_t>(segmentCount));
        return false;
    }
    return true;
}

ErrCode DoRenameInstallDir(const std::string &oldPath, const std::string &newPath)
{
    if (!InstalldOperator::RenameDir(oldPath, newPath)) {
        const int renameErrno = errno;
        LOG_D(BMS_TAG_INSTALLD, "rename dir %{public}s to %{public}s failed errno:%{public}d",
            oldPath.c_str(), newPath.c_str(), renameErrno);
        errno = renameErrno;
        return ERR_APPEXECFWK_INSTALLD_RNAME_DIR_FAILED;
    }
    return ERR_OK;
}
}  // namespace

ErrCode InstalldHostImpl::RenameModuleInstallDir(const std::string &bundleName, const std::string &moduleName)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) || !IsValidPathComponent(moduleName)) {
        LOG_E(BMS_TAG_INSTALLD, "RenameModuleInstallDir invalid param, bundleName:%{public}s",
            bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    const std::string oldPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        bundleName + ServiceConstants::PATH_SEPARATOR + moduleName + ServiceConstants::TMP_SUFFIX;
    const std::string newPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        bundleName + ServiceConstants::PATH_SEPARATOR + moduleName;
    return DoRenameInstallDir(oldPath, newPath);
}

ErrCode InstalldHostImpl::RenameLibsInstallDir(const std::string &bundleName)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "RenameLibsInstallDir invalid param, bundleName:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    const std::string bundleDir =
        std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName;
    const std::string oldPath = bundleDir + ServiceConstants::PATH_SEPARATOR + LIBS_TMP_NAME;
    const std::string newPath = bundleDir + ServiceConstants::PATH_SEPARATOR + LIBS_DIR_NAME;
    return DoRenameInstallDir(oldPath, newPath);
}

ErrCode InstalldHostImpl::RenameSoInstallDir(const std::string &bundleName, const std::string &relativeSoPath)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) || !IsValidRelativeSoPath(relativeSoPath)) {
        LOG_E(BMS_TAG_INSTALLD, "RenameSoInstallDir invalid param, bundleName:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    const std::string bundleDir =
        std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName;
    const std::string oldPath = bundleDir + ServiceConstants::PATH_SEPARATOR + ServiceConstants::LIBS_TMP_DIR;
    const std::string newPath = bundleDir + ServiceConstants::PATH_SEPARATOR + relativeSoPath;
    return DoRenameInstallDir(oldPath, newPath);
}

ErrCode InstalldHostImpl::RenameBundleCodeDir(const std::string &bundleName, CodeDirRenameOp op)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "RenameBundleCodeDir invalid param, bundleName:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    const std::string codeRoot = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR;
    const std::string realPath = codeRoot + bundleName;
    const std::string oldDirPath = codeRoot + std::string(ServiceConstants::BUNDLE_OLD_CODE_DIR) + bundleName;
    const std::string newDirPath = codeRoot + std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) + bundleName;
    const std::string tempDirPath = codeRoot + std::string(ServiceConstants::BUNDLE_TEMP_CODE_DIR) + bundleName;
    std::string oldPath;
    std::string newPath;
    switch (op) {
        case CodeDirRenameOp::REAL_TO_OLD:
            oldPath = realPath;
            newPath = oldDirPath;
            break;
        case CodeDirRenameOp::OLD_TO_REAL:
            oldPath = oldDirPath;
            newPath = realPath;
            break;
        case CodeDirRenameOp::NEW_TO_REAL:
            oldPath = newDirPath;
            newPath = realPath;
            break;
        case CodeDirRenameOp::OLD_TO_TEMP:
            oldPath = oldDirPath;
            newPath = tempDirPath;
            break;
        default:
            LOG_E(BMS_TAG_INSTALLD, "RenameBundleCodeDir invalid op:%{public}d", static_cast<int32_t>(op));
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return DoRenameInstallDir(oldPath, newPath);
}

ErrCode InstalldHostImpl::RenameSkillModuleInstallDir(const std::string &bundleName, const std::string &moduleName)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) || !IsValidPathComponent(moduleName)) {
        LOG_E(BMS_TAG_INSTALLD, "RenameSkillModuleInstallDir invalid param, bundleName:%{public}s",
            bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    const std::string skillDir =
        std::string(Constants::BASE_SKILL_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName;
    const std::string oldPath =
        skillDir + ServiceConstants::PATH_SEPARATOR + moduleName + ServiceConstants::TMP_SUFFIX;
    const std::string newPath = skillDir + ServiceConstants::PATH_SEPARATOR + moduleName;
    return DoRenameInstallDir(oldPath, newPath);
}

ErrCode InstalldHostImpl::RenameSkillModuleTempDir(const std::string &bundleName, const std::string &moduleName)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) || !IsValidPathComponent(moduleName)) {
        LOG_E(BMS_TAG_INSTALLD, "RenameSkillModuleTempDir invalid param, bundleName:%{public}s",
            bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    const std::string skillDir =
        std::string(Constants::BASE_SKILL_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName;
    const std::string oldPath =
        skillDir + ServiceConstants::PATH_SEPARATOR + moduleName + ServiceConstants::SKILL_TEMP_PATH;
    const std::string newPath = skillDir + ServiceConstants::PATH_SEPARATOR + moduleName;
    return DoRenameInstallDir(oldPath, newPath);
}

static void GetBackupExtDirByType(std::string &bundleBackupDir, const std::string &bundleName, const DirType dirType)
{
    switch (dirType) {
        case DirType::DIR_EL1:
            bundleBackupDir = BUNDLE_BACKUP_HOME_PATH_EL1 + bundleName;
            break;
        case DirType::DIR_EL2:
            bundleBackupDir = BUNDLE_BACKUP_HOME_PATH_EL2 + bundleName;
            break;
        default:
            break;
    }
}

static void GetNewBackupExtDirByType(std::string &bundleBackupDir,
    const std::string &bundleName, const DirType dirType)
{
    switch (dirType) {
        case DirType::DIR_EL1:
            bundleBackupDir = BUNDLE_BACKUP_HOME_PATH_EL1_NEW + bundleName + BUNDLE_BACKUP_INNER_DIR;
            break;
        case DirType::DIR_EL2:
            bundleBackupDir = BUNDLE_BACKUP_HOME_PATH_EL2_NEW + bundleName + BUNDLE_BACKUP_INNER_DIR;
            break;
        default:
            break;
    }
}

static void CreateBackupExtHomeDir(const std::string &bundleName, const int32_t userid, const int32_t uid,
    std::string &bundleBackupDir, const DirType dirType)
{
    GetBackupExtDirByType(bundleBackupDir, bundleName, dirType);
    LOG_D(BMS_TAG_INSTALLD, "CreateBackupExtHomeDir begin, type %{public}d, path %{public}s",
        static_cast<int32_t>(dirType), bundleBackupDir.c_str());
    if (bundleBackupDir.empty()) {
        LOG_W(BMS_TAG_INSTALLD, "CreateBackupExtHomeDir backup dir empty, type  %{public}d",
            static_cast<int32_t>(dirType));
        return;
    }
    // Setup BackupExtensionAbility's home directory in a harmless way
    bundleBackupDir = bundleBackupDir.replace(bundleBackupDir.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::MkOwnerDir(
        bundleBackupDir, S_IRWXU | S_IRWXG | S_ISGID, uid, ServiceConstants::BACKU_HOME_GID)) {
        static std::once_flag logOnce;
        std::call_once(logOnce, []() {
            LOG_W(BMS_TAG_INSTALLD, "CreateBackupExtHomeDir MkOwnerDir(backup's home dir) failed errno:%{public}d",
                errno);
        });
    }
}

static void CreateNewBackupExtHomeDir(const std::string &bundleName, const int32_t userid, const int32_t uid,
    std::string &bundleBackupDir, const DirType dirType)
{
    GetNewBackupExtDirByType(bundleBackupDir, bundleName, dirType);
    LOG_D(BMS_TAG_INSTALLD, "CreateNewBackupExtHomeDir begin, type %{public}d, path %{public}s",
        static_cast<int32_t>(dirType), bundleBackupDir.c_str());
    if (bundleBackupDir.empty()) {
        LOG_W(BMS_TAG_INSTALLD, "CreateNewBackupExtHomeDir backup dir empty, type  %{public}d",
            static_cast<int32_t>(dirType));
        return;
    }
    // Setup BackupExtensionAbility's home directory in a harmless way
    bundleBackupDir = bundleBackupDir.replace(bundleBackupDir.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::MkOwnerDir(
        bundleBackupDir, S_IRWXU | S_IRWXG | S_ISGID, uid, ServiceConstants::BACKU_HOME_GID)) {
        static std::once_flag logOnce;
        std::call_once(logOnce, []() {
            LOG_W(BMS_TAG_INSTALLD, "CreateNewBackupExtHomeDir MkOwnerDir(backup's home dir) failed errno:%{public}d",
                errno);
        });
    }
}

static void CreateShareDir(const std::string &bundleName, const int32_t userid, const int32_t uid, const int32_t gid)
{
    std::string bundleShareDir = SHARE_FILE_PATH + bundleName;
    bundleShareDir = bundleShareDir.replace(bundleShareDir.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::MkOwnerDir(bundleShareDir, S_IRWXU | S_IRWXG | S_ISGID, uid, gid)) {
        static std::once_flag logOnce;
        std::call_once(logOnce, []() {
            LOG_W(BMS_TAG_INSTALLD, "CreateShareDir MkOwnerDir(share's home dir) failed errno:%{public}d", errno);
        });
    }
}

static void CreateCloudDir(const std::string &bundleName, const int32_t userid, const int32_t uid, const int32_t gid)
{
    std::string bundleCloudDir = CLOUD_FILE_PATH + bundleName;
    bundleCloudDir = bundleCloudDir.replace(bundleCloudDir.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::MkOwnerDir(bundleCloudDir, S_IRWXU | S_IRWXG | S_ISGID, uid, gid)) {
        static std::once_flag logOnce;
        std::call_once(logOnce, []() {
            LOG_W(BMS_TAG_INSTALLD, "CreateCloudDir MkOwnerDir(cloud's home dir) failed errno:%{public}d", errno);
        });
    }
}

static void CreatePrintServiceDirInner(const std::string &bundleName, const int32_t userid,
    const int32_t appIndex, const int32_t uid)
{
    std::string printServiceBaseDir = PRINT_SERVICE_DATA_PATH;
    printServiceBaseDir = printServiceBaseDir.replace(
        printServiceBaseDir.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::IsExistDir(printServiceBaseDir)) {
        LOG_W(BMS_TAG_INSTALLD, "print service base dir not exists: %{public}s", printServiceBaseDir.c_str());
        return;
    }
    std::string bundleDirName = (appIndex > 0)
        ? BundleCloneCommonHelper::GetCloneDataDir(bundleName, appIndex)
        : bundleName;
    std::string printServiceDir = printServiceBaseDir + bundleDirName;
    if (!InstalldOperator::MkOwnerDir(
        printServiceDir, S_IRWXU | S_IRWXG | S_ISGID, uid, ServiceConstants::PRINT_SERVICE_GID)) {
        static std::once_flag logOnce;
        std::call_once(logOnce, []() {
            LOG_W(BMS_TAG_INSTALLD, "CreatePrintServiceDir MkOwnerDir failed errno:%{public}d", errno);
        });
    }
}


/**
 * @brief Create bundle data dir(BUNDLE_DATA_DIR) in /data/app/el2/userid/sharefiles/
 * @return NA
 */
ErrCode InstalldHostImpl::CreateSharefilesDataDirEl2(const CreateDirParam &createDirParam)
{
    std::string bundleName = createDirParam.bundleName;
    LOG_D(BMS_TAG_INSTALLD, "begin for %{public}s", bundleName.c_str());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_W(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
#ifndef X86_EMULATOR_MODE
    // SPM: the apl carried by the IPC param must match the session provision —
    // same fail-closed cross-check as the other dir-creation entry points.
    ErrCode aplRet = GetResolvedApl(createDirParam);
    if (aplRet != ERR_OK) {
        return aplRet;
    }
#endif
    ErrCode res = ERR_OK;
    FileStat fileStat;
    int32_t uid = createDirParam.uid;
    int32_t gid = createDirParam.gid;
    std::string shareFilesDataDir = SHAREFILES_DATA_PATH_EL2;
    shareFilesDataDir.replace(shareFilesDataDir.find("%"), 1, std::to_string(createDirParam.userId));
    // check /data/app/el2/userid/sharefiles exist or not
    if (access(shareFilesDataDir.c_str(), F_OK) != 0) {
        LOG_W(BMS_TAG_INSTALLD, "No %{public}s, bundleName:%{public}s",
            shareFilesDataDir.c_str(), bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
    }
    std::string bundleShareFilesDataDir = shareFilesDataDir + bundleName;
    if (!InstalldOperator::MkOwnerDir(bundleShareFilesDataDir, S_IRWXU, uid, gid)) {
        LOG_W(BMS_TAG_INSTALLD, "MkOwnerDir %{public}s failed: %{public}d",
            bundleShareFilesDataDir.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
    }
    for (const auto &dir : BUNDLE_DATA_DIR) {
        std::string childBundleDataDir = bundleShareFilesDataDir + dir;
        if (!InstalldOperator::MkOwnerDir(childBundleDataDir, S_IRWXU, uid, gid)) {
            LOG_W(BMS_TAG_INSTALLD, "MkOwnerDir [%{public}s] failed: %{public}d",
                childBundleDataDir.c_str(), errno);
        }
    }
    unsigned int hapFlags = GetHapFlags(createDirParam.isPreInstallApp, createDirParam.debug,
        createDirParam.isDlpSandbox, createDirParam.dlpType, false);
    res = SetDirApl(bundleShareFilesDataDir, bundleName, createDirParam.apl, hapFlags, createDirParam.uid);
    if (res != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLD, "SetDirApl failed: %{public}s, errno: %{public}d",
            bundleShareFilesDataDir.c_str(), res);
    }
    LOG_D(BMS_TAG_INSTALLD, "succeed for %{public}s", bundleName.c_str());
    return res;
}

ErrCode InstalldHostImpl::CreateBundleDataDirWithVector(const std::vector<CreateDirParam> &createDirParams)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (createDirParams.empty() || createDirParams.size() > MAX_BATCH_QUERY_BUNDLE_SIZE) {
        LOG_E(BMS_TAG_INSTALLD, "createDirParams size %{public}zu out of range [1, %{public}d]",
            createDirParams.size(), MAX_BATCH_QUERY_BUNDLE_SIZE);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    for (const auto &item : createDirParams) {
        if (!InstalldOperator::IsValidBundleName(item.bundleName) ||
            !InstalldOperator::IsValidUserId(item.userId) ||
            !InstalldOperator::IsValidUid(item.uid) ||
            !InstalldOperator::IsValidUid(item.gid)) {
            LOG_E(BMS_TAG_INSTALLD, "param -n %{public}s -u %{public}d -uid %{public}d -gid %{public}d",
                item.bundleName.c_str(), item.userId, item.uid, item.gid);
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
    }
    LOG_I(BMS_TAG_INSTALLD, "begin");
    ErrCode res = ERR_OK;
    for (const auto &item : createDirParams) {
        ErrCode result = ERR_OK;
        if (item.dataDirEl == DataDirEl::NONE) {
            result = CreateBundleDataDir(item);
        } else {
            result = CreateBundleDataDirWithEl(item);
        }
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLD, "CreateBundleDataDir failed in %{public}s, errCode is %{public}d",
                item.bundleName.c_str(), result);
            res = result;
        }
    }
    LOG_I(BMS_TAG_INSTALLD, "end");
    return res;
}

ErrCode InstalldHostImpl::AddUserDirDeleteDfx(int32_t userId)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidUserId(userId)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function AddUserDirDeleteDfx with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    std::vector<std::string> elPath(ServiceConstants::BUNDLE_EL);
    elPath.push_back(ServiceConstants::DIR_EL5);
    for (const auto &el : elPath) {
        std::string bundleDataDir = GetBundleDataDir(el, userId) + ServiceConstants::BASE;
        if (access(bundleDataDir.c_str(), F_OK) != 0) {
            LOG_W(BMS_TAG_INSTALLD, "Base directory %{public}s does not existed, userId:%{public}d",
                bundleDataDir.c_str(), userId);
            return ERR_OK;
        }
        InstalldOperator::AddDeleteDfx(bundleDataDir);
        std::string databaseParentDir = GetBundleDataDir(el, userId) + ServiceConstants::DATABASE;
        if (access(databaseParentDir.c_str(), F_OK) != 0) {
            LOG_W(BMS_TAG_INSTALLD, "DataBase directory %{public}s does not existed, userId:%{public}d",
                databaseParentDir.c_str(), userId);
            return ERR_OK;
        }
        InstalldOperator::AddDeleteDfx(databaseParentDir);
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::AclSetDir(bool debug, const std::string &dir, bool setAccess, bool setDefault)
{
    if (!debug) {
        return ERR_OK;
    }
    if (setAccess) {
        int status = StorageDaemon::AclSetAccess(dir, SHELL_ENTRY_TXT);
        LOG_I(BMS_TAG_INSTALLD, "AclSetAccess: %{public}d, %{private}s", status, dir.c_str());
    }
    if (setDefault) {
        int status = StorageDaemon::AclSetDefault(dir, SHELL_ENTRY_TXT);
        LOG_I(BMS_TAG_INSTALLD, "AclSetDefault: %{public}d, %{private}s", status, dir.c_str());
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::AclSetExtensionDirs(bool debug, const std::string &parentDir,
    const std::vector<std::string> &extensionDirs, bool setAccess, bool setDefault)
{
    if (!debug) {
        return ERR_OK;
    }
    if (extensionDirs.empty()) {
        return ERR_OK;
    }
    for (const auto &extension : extensionDirs) {
        std::string extensionDir = parentDir + extension;
        AclSetDir(debug, extensionDir, setAccess, setDefault);
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::CreateBundleDataDir(const CreateDirParam &createDirParam)
{
    const std::string bundleName = createDirParam.bundleName;
    const int32_t userId = createDirParam.userId;
    LOG_I(BMS_TAG_INSTALLD, "CreateBundleDataDir %{public}s begin, %{public}d",
        bundleName.c_str(), userId);
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
#ifndef X86_EMULATOR_MODE
    ErrCode aplRet = GetResolvedApl(createDirParam);
    if (aplRet != ERR_OK) {
        return aplRet;
    }
#endif
    if (!InstalldOperator::IsValidBundleName(createDirParam.bundleName) ||
        !InstalldOperator::IsValidUserId(createDirParam.userId) ||
        !InstalldOperator::IsValidUid(createDirParam.uid) || !InstalldOperator::IsValidUid(createDirParam.gid)) {
        LOG_E(BMS_TAG_INSTALLD, "param -n %{public}s -u %{public}d -uid %{public}d -gid %{public}d",
            createDirParam.bundleName.c_str(),
            createDirParam.userId, createDirParam.uid, createDirParam.gid);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    for (const auto &extensionDir : createDirParam.extensionDirs) {
        if (!InstalldOperator::IsFileNameValid(extensionDir)) {
            LOG_E(BMS_TAG_INSTALLD, "invalid extensionDir param");
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
    }
    unsigned int hapFlags = GetHapFlags(createDirParam.isPreInstallApp, createDirParam.debug,
        createDirParam.isDlpSandbox, createDirParam.dlpType, false);
    for (const auto &el : ServiceConstants::BUNDLE_EL) {
        if ((createDirParam.createDirFlag == CreateDirFlag::CREATE_DIR_UNLOCKED) &&
            (el == ServiceConstants::BUNDLE_EL[0])) {
            continue;
        }
        std::string bundleDataDir = GetBundleDataDir(el, createDirParam.userId) + ServiceConstants::BASE;
        if (access(bundleDataDir.c_str(), F_OK) != 0) {
            LOG_W(BMS_TAG_INSTALLD, "Base directory %{public}s does not existed, bundleName:%{public}s",
                bundleDataDir.c_str(), createDirParam.bundleName.c_str());
            return ERR_OK;
        }
        // create base extension dir
        int mode = createDirParam.debug ? (S_IRWXU | S_IRWXG | S_IRWXO) : S_IRWXU;
        if (CreateExtensionDir(createDirParam, bundleDataDir, mode, createDirParam.gid) != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLD, "create extension dir failed, parent dir %{public}s", bundleDataDir.c_str());
        }
        AclSetExtensionDirs(createDirParam.debug, bundleDataDir, createDirParam.extensionDirs, true, true);
        bundleDataDir += createDirParam.bundleName;
        if (!InstalldOperator::MkOwnerDir(bundleDataDir, mode, createDirParam.uid, createDirParam.gid)) {
            LOG_E(BMS_TAG_INSTALLD, "CreateBundledatadir MkOwnerDir failed errno:%{public}d", errno);
            return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
        }
        AclSetDir(createDirParam.debug, bundleDataDir, true, true);
        InstalldOperator::RmvDeleteDfx(bundleDataDir);
        if (el == ServiceConstants::BUNDLE_EL[0]) {
            // create shadercache in /system_optimize
            std::string systemOptimizeShaderCachePath = ServiceConstants::SYSTEM_OPTIMIZE_PATH;
            systemOptimizeShaderCachePath = systemOptimizeShaderCachePath.replace(
                systemOptimizeShaderCachePath.find("%"),
                1, std::to_string(userId));
            systemOptimizeShaderCachePath = systemOptimizeShaderCachePath +
                createDirParam.bundleName + ServiceConstants::SHADER_CACHE_SUBDIR;
            InstalldOperator::MkOwnerDir(systemOptimizeShaderCachePath, ServiceConstants::NEW_SHADER_CACHE_MODE,
                createDirParam.uid, ServiceConstants::NEW_SHADER_CACHE_GID);
            SetArkStartupCacheApl(createDirParam.bundleName, systemOptimizeShaderCachePath);
        }
        if (el == ServiceConstants::BUNDLE_EL[1]) {
            for (const auto &dir : BUNDLE_DATA_DIR) {
                if (!InstalldOperator::MkOwnerDir(bundleDataDir + dir, mode,
                    createDirParam.uid, createDirParam.gid)) {
                    LOG_E(BMS_TAG_INSTALLD, "CreateBundledatadir MkOwnerDir el2 failed errno:%{public}d", errno);
                    return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
                }
            }
            std::string logParentDir = GetBundleDataDir(el, createDirParam.userId) + ServiceConstants::LOG;
            std::string logDir = logParentDir + createDirParam.bundleName;
            if (!InstalldOperator::MkOwnerDir(
                logDir, S_IRWXU | S_IRWXG | S_ISGID, createDirParam.uid, ServiceConstants::LOG_DIR_GID)) {
                LOG_E(BMS_TAG_INSTALLD, "create log dir failed errno:%{public}d", errno);
                return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
            }
            // create log extension dir
            if (CreateExtensionDir(createDirParam, logParentDir, S_IRWXU | S_IRWXG | S_ISGID,
                ServiceConstants::LOG_DIR_GID, true) != ERR_OK) {
                LOG_W(BMS_TAG_INSTALLD, "create extension dir failed, parent dir %{public}s", logParentDir.c_str());
            }
            CreateSharefilesDataDirEl2(createDirParam);
        }
        ErrCode ret = SetDirApl(
            bundleDataDir, createDirParam.bundleName, createDirParam.apl, hapFlags, createDirParam.uid);
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLD, "CreateBundleDataDir SetDirApl failed");
            return ret;
        }

        std::string databaseParentDir = GetBundleDataDir(el, createDirParam.userId) + ServiceConstants::DATABASE;
        std::string databaseDir = databaseParentDir + createDirParam.bundleName;
        mode = createDirParam.debug ? (S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH) : (S_IRWXU | S_IRWXG);
        if (!InstalldOperator::MkOwnerDir(
            databaseDir, mode, createDirParam.uid, createDirParam.uid)) {
            LOG_E(BMS_TAG_INSTALLD, "CreateBundle databaseDir MkOwnerDir failed errno:%{public}d", errno);
            return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
        }
        AclSetDir(createDirParam.debug, databaseDir, false, true);
        InstalldOperator::RmvDeleteDfx(databaseDir);
        ret = SetDirApl(databaseDir, createDirParam.bundleName, createDirParam.apl, hapFlags, createDirParam.uid);
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLD, "CreateBundleDataDir SetDirApl failed");
            return ret;
        }
        // create database extension dir
        if (CreateExtensionDir(createDirParam, databaseParentDir, mode, createDirParam.uid) != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLD, "create extension dir failed, parent dir %{public}s", databaseParentDir.c_str());
        }
        AclSetExtensionDirs(createDirParam.debug, databaseParentDir, createDirParam.extensionDirs, false, true);
    }
    std::string distributedfile = ServiceConstants::HMDFS_ACCOUNT_DATA_PATH;
    distributedfile = distributedfile.replace(distributedfile.find("%"), 1, std::to_string(createDirParam.userId));
    if (!InstalldOperator::MkOwnerDir(distributedfile + createDirParam.bundleName,
        S_IRWXU | S_IRWXG | S_ISGID, createDirParam.uid, ServiceConstants::DFS_GID)) {
        LOG_E(BMS_TAG_INSTALLD, "Failed to mk dir for distributedfile errno:%{public}d", errno);
    }

    distributedfile = DISTRIBUTED_FILE_NON_ACCOUNT;
    distributedfile = distributedfile.replace(distributedfile.find("%"), 1, std::to_string(createDirParam.userId));
    if (!InstalldOperator::MkOwnerDir(distributedfile + createDirParam.bundleName,
        S_IRWXU | S_IRWXG | S_ISGID, createDirParam.uid, ServiceConstants::DFS_GID)) {
        LOG_E(BMS_TAG_INSTALLD, "Failed to mk dir for non account distributedfile errno:%{public}d", errno);
    }

    std::string bundleBackupDir;
    CreateBackupExtHomeDir(createDirParam.bundleName, createDirParam.userId, createDirParam.uid, bundleBackupDir,
        DirType::DIR_EL2);
    ErrCode ret = SetDirApl(
        bundleBackupDir, createDirParam.bundleName, createDirParam.apl, hapFlags, createDirParam.uid);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "CreateBackupExtHomeDir DIR_EL2 SetDirApl failed, errno is %{public}d", ret);
    }

    CreateBackupExtHomeDir(createDirParam.bundleName, createDirParam.userId, createDirParam.uid, bundleBackupDir,
        DirType::DIR_EL1);
    ret = SetDirApl(bundleBackupDir, createDirParam.bundleName, createDirParam.apl, hapFlags, createDirParam.uid);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "CreateBackupExtHomeDir DIR_EL1 SetDirApl failed, errno is %{public}d", ret);
    }

    std::string newBundleBackupDir;
    CreateNewBackupExtHomeDir(createDirParam.bundleName,
        createDirParam.userId, createDirParam.uid, newBundleBackupDir, DirType::DIR_EL2);
    ret = SetDirApl(newBundleBackupDir, createDirParam.bundleName, createDirParam.apl,
        createDirParam.isPreInstallApp, createDirParam.debug, createDirParam.uid);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "CreateNewBackupExtHomeDir DIR_EL2 SetDirApl failed, errno is %{public}d", ret);
    }

    CreateNewBackupExtHomeDir(createDirParam.bundleName,
        createDirParam.userId, createDirParam.uid, newBundleBackupDir, DirType::DIR_EL1);
    ret = SetDirApl(newBundleBackupDir, createDirParam.bundleName, createDirParam.apl,
        createDirParam.isPreInstallApp, createDirParam.debug, createDirParam.uid);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "CreateNewBackupExtHomeDir DIR_EL1 SetDirApl failed: %{public}d", ret);
    }

    CreateShareDir(createDirParam.bundleName, createDirParam.userId, createDirParam.uid, createDirParam.gid);
    CreateCloudDir(createDirParam.bundleName, createDirParam.userId, createDirParam.uid, ServiceConstants::DFS_GID);

    if (createDirParam.hasDriverExtension) {
        CreatePrintServiceDirInner(createDirParam.bundleName, createDirParam.userId,
            createDirParam.appIndex, createDirParam.uid);
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::CreateBundleDataDirWithEl(const CreateDirParam &createDirParam)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_I(BMS_TAG_INSTALLD, "%{public}s begin, %{public}d, el %{public}" PRIu8 "",
        createDirParam.bundleName.c_str(), createDirParam.userId, static_cast<uint8_t>(createDirParam.dataDirEl));
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
#ifndef X86_EMULATOR_MODE
    ErrCode aplRet = GetResolvedApl(createDirParam);
    if (aplRet != ERR_OK) {
        return aplRet;
    }
#endif
    if (createDirParam.bundleName.empty() || createDirParam.userId < 0 ||
        createDirParam.uid < 0 || createDirParam.gid < 0) {
        LOG_E(BMS_TAG_INSTALLD, "invalid param, bundleName %{public}s userId %{public}d uid %{public}d gid %{public}d",
            createDirParam.bundleName.c_str(), createDirParam.userId, createDirParam.uid, createDirParam.gid);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (createDirParam.dataDirEl == DataDirEl::NONE || createDirParam.dataDirEl == DataDirEl::EL1 ||
        createDirParam.dataDirEl == DataDirEl::EL5) {
        LOG_E(BMS_TAG_INSTALLD, "invalid el: %{public}d", static_cast<uint8_t>(createDirParam.dataDirEl));
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    uint32_t index = static_cast<uint32_t>(createDirParam.dataDirEl) - 1;
    if (index >= ServiceConstants::BUNDLE_EL.size()) {
        LOG_E(BMS_TAG_INSTALLD, "invalid dataDirEl %{public}d", index);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    std::string el = ServiceConstants::BUNDLE_EL[index];
    std::string bundleDataDir = GetBundleDataDir(el, createDirParam.userId) + ServiceConstants::BASE;
    if (access(bundleDataDir.c_str(), F_OK) != 0) {
        LOG_W(BMS_TAG_INSTALLD, "Base directory %{public}s does not existed, bundleName:%{public}s",
            bundleDataDir.c_str(), createDirParam.bundleName.c_str());
        return ERR_OK;
    }
    ErrCode ret = ERR_OK;
    // create common dirs for all el: ${bundleName} and ${extension} under base and database
    ret = CreateCommonDataDir(createDirParam, el);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "CreateCommonDataDir failed %{public}d", ret);
        return ret;
    }
    // create dirs unique to el2
    if (createDirParam.dataDirEl == DataDirEl::EL2) {
        ret = CreateEl2DataDir(createDirParam);
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLD, "CreateEl2DataDir failed %{public}d", ret);
            return ret;
        }
    }
    return ret;
}

ErrCode InstalldHostImpl::CreateCommonDataDir(const CreateDirParam &createDirParam, const std::string &el)
{
    if (createDirParam.dataDirEl == DataDirEl::NONE || createDirParam.dataDirEl == DataDirEl::EL5) {
        LOG_I(BMS_TAG_INSTALLD, "el not support: %{public}" PRIu8 "", static_cast<uint8_t>(createDirParam.dataDirEl));
        return ERR_OK;
    }
    unsigned int hapFlags = GetHapFlags(createDirParam.isPreInstallApp, createDirParam.debug,
        createDirParam.isDlpSandbox, createDirParam.dlpType, false);
    std::string bundleDataDir = GetBundleDataDir(el, createDirParam.userId) + ServiceConstants::BASE;
    int mode = createDirParam.debug ? (S_IRWXU | S_IRWXG | S_IRWXO) : S_IRWXU;

    // create base extension dir: /data/app/${elx}/${userId}/base/${extensionDir}
    if (CreateExtensionDir(createDirParam, bundleDataDir, mode, createDirParam.gid) != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLD, "create extension dir failed, parent dir %{public}s", bundleDataDir.c_str());
    }
    AclSetExtensionDirs(createDirParam.debug, bundleDataDir, createDirParam.extensionDirs, true, true);

    // create base bundleName dir: /data/app/${elx}/${userId}/base/${bundleName}
    bundleDataDir += createDirParam.bundleName;
    if (!InstalldOperator::MkOwnerDir(bundleDataDir, mode, createDirParam.uid, createDirParam.gid)) {
        LOG_E(BMS_TAG_INSTALLD, "CreateBundledatadir MkOwnerDir failed errno:%{public}d", errno);
        return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
    }
    AclSetDir(createDirParam.debug, bundleDataDir, true, true);
    InstalldOperator::RmvDeleteDfx(bundleDataDir);
    ErrCode ret = SetDirApl(
        bundleDataDir, createDirParam.bundleName, createDirParam.apl, hapFlags, createDirParam.uid);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "CreateBundleDataDir SetDirApl failed");
        return ret;
    }

    // create database bundleName dir: /data/app/${elx}/${userId}/database/${bundleName}
    std::string databaseParentDir = GetBundleDataDir(el, createDirParam.userId) + ServiceConstants::DATABASE;
    std::string databaseDir = databaseParentDir + createDirParam.bundleName;
    mode = createDirParam.debug ? (S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH) : (S_IRWXU | S_IRWXG);
    if (!InstalldOperator::MkOwnerDir(databaseDir, mode, createDirParam.uid, createDirParam.gid)) {
        LOG_E(BMS_TAG_INSTALLD, "CreateBundle databaseDir MkOwnerDir failed errno:%{public}d", errno);
        return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
    }
    AclSetDir(createDirParam.debug, databaseDir, false, true);
    InstalldOperator::RmvDeleteDfx(databaseDir);
    ret = SetDirApl(databaseDir, createDirParam.bundleName, createDirParam.apl, hapFlags, createDirParam.uid);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "CreateBundleDataDir SetDirApl failed");
        return ret;
    }

    // create database extension dir: /data/app/${elx}/${userId}/database/${extensionDir}
    if (CreateExtensionDir(createDirParam, databaseParentDir, mode, createDirParam.gid) != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLD, "create extension dir failed, parent dir %{public}s", databaseParentDir.c_str());
    }
    AclSetExtensionDirs(createDirParam.debug, databaseParentDir, createDirParam.extensionDirs, false, true);
    return ERR_OK;
}

ErrCode InstalldHostImpl::CreateEl2DataDir(const CreateDirParam &createDirParam)
{
    std::string el = ServiceConstants::DIR_EL2;
    std::string bundleDataDir = GetBundleDataDir(el, createDirParam.userId) +
        ServiceConstants::BASE + createDirParam.bundleName;
    int mode = createDirParam.debug ? (S_IRWXU | S_IRWXG | S_IRWXO) : S_IRWXU;

    // create el2 sub dir: /data/app/el2/${userId}/base/${bundleName}/cache|files|temp|preferences|haps
    for (const auto &dir : BUNDLE_DATA_DIR) {
        if (!InstalldOperator::MkOwnerDir(bundleDataDir + dir, mode,
            createDirParam.uid, createDirParam.gid)) {
            LOG_E(BMS_TAG_INSTALLD, "CreateBundledatadir MkOwnerDir el2 failed errno:%{public}d", errno);
            return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
        }
    }

    // create log dir: /data/app/el2/${userId}/log/${bundleName}
    std::string logParentDir = GetBundleDataDir(el, createDirParam.userId) + ServiceConstants::LOG;
    std::string logDir = logParentDir + createDirParam.bundleName;
    if (!InstalldOperator::MkOwnerDir(
        logDir, S_IRWXU | S_IRWXG | S_ISGID, createDirParam.uid, ServiceConstants::LOG_DIR_GID)) {
        LOG_E(BMS_TAG_INSTALLD, "create log dir failed errno:%{public}d", errno);
        return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
    }

    // create log extension dir: /data/app/el2/${userId}/log/${extensionDir}
    if (CreateExtensionDir(createDirParam, logParentDir, S_IRWXU | S_IRWXG | S_ISGID,
        ServiceConstants::LOG_DIR_GID, true) != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLD, "create extension dir failed, parent dir %{public}s", logParentDir.c_str());
    }

    // create sharefiles dir: /data/app/el2/${userId}/sharefiles/${bundleName}
    CreateSharefilesDataDirEl2(createDirParam);

    // /data/service/el2/${userId}/hmdfs/account/data/${bundleName}
    std::string distributedfile = ServiceConstants::HMDFS_ACCOUNT_DATA_PATH;
    distributedfile = distributedfile.replace(distributedfile.find("%"), 1, std::to_string(createDirParam.userId));
    if (!InstalldOperator::MkOwnerDir(distributedfile + createDirParam.bundleName,
        S_IRWXU | S_IRWXG | S_ISGID, createDirParam.uid, ServiceConstants::DFS_GID)) {
        LOG_E(BMS_TAG_INSTALLD, "Failed to mk dir for distributedfile errno:%{public}d", errno);
    }

    // /data/service/el2/${userId}/hmdfs/non_account/data/${bundleName}
    distributedfile = DISTRIBUTED_FILE_NON_ACCOUNT;
    distributedfile = distributedfile.replace(distributedfile.find("%"), 1, std::to_string(createDirParam.userId));
    if (!InstalldOperator::MkOwnerDir(distributedfile + createDirParam.bundleName,
        S_IRWXU | S_IRWXG | S_ISGID, createDirParam.uid, ServiceConstants::DFS_GID)) {
        LOG_E(BMS_TAG_INSTALLD, "Failed to mk dir for non account distributedfile errno:%{public}d", errno);
    }

    // /data/service/el2/${userId}/backup/bundles/${bundleName}
    std::string bundleBackupDir;
    CreateBackupExtHomeDir(createDirParam.bundleName, createDirParam.userId, createDirParam.uid, bundleBackupDir,
        DirType::DIR_EL2);
    unsigned int hapFlags = GetHapFlags(createDirParam.isPreInstallApp, createDirParam.debug,
        createDirParam.isDlpSandbox, createDirParam.dlpType, false);
    ErrCode ret = SetDirApl(
        bundleBackupDir, createDirParam.bundleName, createDirParam.apl, hapFlags, createDirParam.uid);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "CreateBackupExtHomeDir DIR_EL2 SetDirApl failed, errno is %{public}d", ret);
    }

    // /data/app/el2/${userId}/base/${bundleName}/.backup
    std::string newBundleBackupDir;
    CreateNewBackupExtHomeDir(createDirParam.bundleName,
        createDirParam.userId, createDirParam.uid, newBundleBackupDir, DirType::DIR_EL2);
    ret = SetDirApl(newBundleBackupDir, createDirParam.bundleName, createDirParam.apl,
        createDirParam.isPreInstallApp, createDirParam.debug, createDirParam.uid);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "CreateNewBackupExtHomeDir DIR_EL2 SetDirApl failed, errno is %{public}d", ret);
    }

    // /data/service/el2/${userId}/share/${bundleName}
    CreateShareDir(createDirParam.bundleName, createDirParam.userId, createDirParam.uid, createDirParam.gid);

    // /data/service/el2/${userId}/hmdfs/cloud/data/${bundleName}
    CreateCloudDir(createDirParam.bundleName, createDirParam.userId, createDirParam.uid, ServiceConstants::DFS_GID);
    return ERR_OK;
}

ErrCode InstalldHostImpl::CreateExtensionDir(const CreateDirParam &createDirParam, const std::string& parentDir,
    int32_t mode, int32_t gid, bool isLog)
{
    if (createDirParam.extensionDirs.empty()) {
        return ERR_OK;
    }
#ifndef X86_EMULATOR_MODE
    ErrCode aplRet = GetResolvedApl(createDirParam);
    if (aplRet != ERR_OK) {
        return aplRet;
    }
#endif
    unsigned int hapFlags = GetHapFlags(createDirParam.isPreInstallApp, createDirParam.debug,
        createDirParam.isDlpSandbox, createDirParam.dlpType, true);
    LOG_I(BMS_TAG_INSTALLD, "CreateExtensionDir parent dir %{public}s for bundle %{public}s, hapFlags:%{public}d",
        parentDir.c_str(), createDirParam.bundleName.c_str(), hapFlags);
    for (const auto &item : createDirParam.extensionDirs) {
        std::string extensionDir = parentDir + item;
        LOG_I(BMS_TAG_INSTALLD, "begin to create extension dir %{public}s", extensionDir.c_str());
        if (!InstalldOperator::MkOwnerDir(
            extensionDir, mode, createDirParam.uid, gid)) {
            LOG_E(BMS_TAG_INSTALLD, "CreateExtension dir %{public}s error %{public}s",
                extensionDir.c_str(), strerror(errno));
            return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
        }
        InstalldOperator::RmvDeleteDfx(extensionDir);
        if (isLog) {
            continue;
        }
        auto ret = SetDirApl(
            extensionDir, createDirParam.bundleName, createDirParam.apl, hapFlags, createDirParam.uid);
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLD, "dir %{public}s SetDirApl failed", extensionDir.c_str());
            return ret;
        }
    }
    return ERR_OK;
}

static ErrCode RemoveBackupExtHomeDir(const std::string &bundleName, const int userid, DirType dirType)
{
    std::string bundleBackupDir;
    GetBackupExtDirByType(bundleBackupDir, bundleName, dirType);
    LOG_D(BMS_TAG_INSTALLD, "RemoveBackupExtHomeDir begin, type %{public}d, path %{public}s",
        static_cast<int32_t>(dirType), bundleBackupDir.c_str());
    if (bundleBackupDir.empty()) {
        LOG_W(BMS_TAG_INSTALLD, "RemoveBackupExtHomeDir backup dir empty, type  %{public}d",
            static_cast<int32_t>(dirType));
        return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    }
    bundleBackupDir = bundleBackupDir.replace(bundleBackupDir.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::DeleteDir(bundleBackupDir)) {
        LOG_E(BMS_TAG_INSTALLD, "remove dir %{public}s failed, errno is %{public}d", bundleBackupDir.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    }
    return ERR_OK;
}

static ErrCode RemoveNewBackupExtHomeDir(const std::string &bundleName, const int userid, DirType dirType)
{
    std::string bundleBackupDir;
    GetNewBackupExtDirByType(bundleBackupDir, bundleName, dirType);
    LOG_D(BMS_TAG_INSTALLD, "RemoveNewBackupExtHomeDir begin, type %{public}d, path %{public}s",
        static_cast<int32_t>(dirType), bundleBackupDir.c_str());
    if (bundleBackupDir.empty()) {
        LOG_W(BMS_TAG_INSTALLD, "RemoveNewBackupExtHomeDir backup dir empty, type  %{public}d",
            static_cast<int32_t>(dirType));
        return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    }
    bundleBackupDir = bundleBackupDir.replace(bundleBackupDir.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::DeleteDir(bundleBackupDir)) {
        LOG_E(BMS_TAG_INSTALLD, "remove dir %{public}s failed, errno is %{public}d", bundleBackupDir.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    }
    return ERR_OK;
}

static void CleanBackupExtHomeDir(const std::string &bundleName, const int userid, DirType dirType)
{
    std::string bundleBackupDir;
    GetBackupExtDirByType(bundleBackupDir, bundleName, dirType);
    LOG_D(BMS_TAG_INSTALLD, "CleanBackupExtHomeDir begin, type %{public}d, path %{public}s",
        static_cast<int32_t>(dirType), bundleBackupDir.c_str());
    if (bundleBackupDir.empty()) {
        LOG_W(BMS_TAG_INSTALLD, "CleanBackupExtHomeDir backup dir empty, type %{public}d",
            static_cast<int32_t>(dirType));
        return;
    }
    bundleBackupDir = bundleBackupDir.replace(bundleBackupDir.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::DeleteFiles(bundleBackupDir)) {
        LOG_W(BMS_TAG_INSTALLD, "clean dir %{public}s failed, errno is %{public}d", bundleBackupDir.c_str(), errno);
    }
}

static void CleanNewBackupExtHomeDir(const std::string &bundleName, const int userid, DirType dirType)
{
    std::string bundleBackupDir;
    GetNewBackupExtDirByType(bundleBackupDir, bundleName, dirType);
    LOG_D(BMS_TAG_INSTALLD, "CleanNewBackupExtHomeDir begin, type %{public}d, path %{public}s",
        static_cast<int32_t>(dirType), bundleBackupDir.c_str());
    if (bundleBackupDir.empty()) {
        LOG_W(BMS_TAG_INSTALLD, "CleanNewBackupExtHomeDir backup dir empty, type %{public}d",
            static_cast<int32_t>(dirType));
        return;
    }
    bundleBackupDir = bundleBackupDir.replace(bundleBackupDir.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::DeleteFiles(bundleBackupDir)) {
        LOG_W(BMS_TAG_INSTALLD, "clean dir %{public}s failed, errno is %{public}d", bundleBackupDir.c_str(), errno);
    }
}

static ErrCode RemoveDistributedDir(const std::string &bundleName, const int32_t userid, const bool async)
{
    std::future<int32_t> unMountFuture = std::async(std::launch::async,
    [&bundleName, userid]() {
        return OHOS::Storage::DistributedFile::FileMountManager::UMountDisShareFile(bundleName, userid);
    });
    std::future_status status = unMountFuture.wait_for(
        std::chrono::milliseconds(UNMOUNT_DIS_SHARE_TIMEOUT_MS));
    if (status == std::future_status::timeout) {
        LOG_E(BMS_TAG_INSTALLD, "unmount remote_share timeout for %{public}s", bundleName.c_str());
    } else if (status == std::future_status::ready) {
        int32_t unMountRet = unMountFuture.get();
        LOG_I(BMS_TAG_INSTALLD, "unmount remote_share result %{public}d for %{public}s",
            unMountRet, bundleName.c_str());
    }
    std::string distributedFile = ServiceConstants::HMDFS_ACCOUNT_DATA_PATH + bundleName;
    distributedFile = distributedFile.replace(distributedFile.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::DeleteDirFlexible(distributedFile, async)) {
        LOG_E(BMS_TAG_INSTALLD, "remove dir %{public}s failed, errno is %{public}d", distributedFile.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    }
    std::string fileNonAccount = DISTRIBUTED_FILE_NON_ACCOUNT + bundleName;
    fileNonAccount = fileNonAccount.replace(fileNonAccount.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::DeleteDir(fileNonAccount)) {
        LOG_E(BMS_TAG_INSTALLD, "remove dir %{public}s failed, errno is %{public}d", fileNonAccount.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    }
    return ERR_OK;
}

static void CleanDistributedDir(const std::string &bundleName, const int userid)
{
    std::string fileNonAccount = DISTRIBUTED_FILE_NON_ACCOUNT + bundleName;
    fileNonAccount = fileNonAccount.replace(fileNonAccount.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::DeleteFiles(fileNonAccount)) {
        LOG_W(BMS_TAG_INSTALLD, "clean dir %{public}s failed, errno is %{public}d", fileNonAccount.c_str(), errno);
    }
}

static void CleanPrintServiceDir(const std::string &bundleName, const int userid)
{
    std::string printServiceDir = PRINT_SERVICE_DATA_PATH + bundleName;
    printServiceDir = printServiceDir.replace(printServiceDir.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::DeleteFiles(printServiceDir)) {
        LOG_W(BMS_TAG_INSTALLD, "clean dir %{public}s failed, errno is %{public}d", printServiceDir.c_str(), errno);
    }
}

static ErrCode RemovePrintServiceDir(const std::string &bundleName, const int userid)
{
    std::string printServiceDir = PRINT_SERVICE_DATA_PATH + bundleName;
    printServiceDir = printServiceDir.replace(printServiceDir.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::DeleteDir(printServiceDir)) {
        LOG_E(BMS_TAG_INSTALLD, "remove dir %{public}s failed errno:%{public}d", printServiceDir.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    }
    return ERR_OK;
}

static ErrCode RemoveShareDir(const std::string &bundleName, const int userid)
{
    std::string shareFileDir = SHARE_FILE_PATH + bundleName;
    shareFileDir = shareFileDir.replace(shareFileDir.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::DeleteDir(shareFileDir)) {
        LOG_E(BMS_TAG_INSTALLD, "remove dir %{public}s failed errno:%{public}d", shareFileDir.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    }
    return ERR_OK;
}

static void CleanShareDir(const std::string &bundleName, const int userid)
{
    std::string shareFileDir = SHARE_FILE_PATH + bundleName;
    shareFileDir = shareFileDir.replace(shareFileDir.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::DeleteFiles(shareFileDir)) {
        LOG_W(BMS_TAG_INSTALLD, "clean dir %{public}s failed errno:%{public}d", shareFileDir.c_str(), errno);
    }
}

static ErrCode RemoveCloudDir(const std::string &bundleName, const int userid)
{
    std::string cloudFileDir = CLOUD_FILE_PATH + bundleName;
    cloudFileDir = cloudFileDir.replace(cloudFileDir.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::DeleteDir(cloudFileDir)) {
        LOG_E(BMS_TAG_INSTALLD, "remove dir %{public}s failed errno:%{public}d", cloudFileDir.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    }
    return ERR_OK;
}

static void CleanCloudDir(const std::string &bundleName, const int userid)
{
    std::string cloudFileDir = CLOUD_FILE_PATH + bundleName;
    cloudFileDir = cloudFileDir.replace(cloudFileDir.find("%"), 1, std::to_string(userid));
    if (!InstalldOperator::DeleteFiles(cloudFileDir)) {
        LOG_W(BMS_TAG_INSTALLD, "clean dir %{public}s failed errno:%{public}d", cloudFileDir.c_str(), errno);
    }
}

static void CleanBundleDataSubDirs(const std::string &bundleDataDir)
{
    for (const auto &dir : BUNDLE_DATA_DIR) {
        std::string subDir = bundleDataDir + dir;
        if (!InstalldOperator::DeleteFiles(subDir)) {
            LOG_W(BMS_TAG_INSTALLD, "clean dir %{public}s failed: %{public}d", subDir.c_str(), errno);
        }
    }
    if (!InstalldOperator::DeleteFilesExceptDirs(bundleDataDir, BUNDLE_DATA_DIR)) {
        LOG_W(BMS_TAG_INSTALLD, "clean dir %{public}s failed errno:%{public}d", bundleDataDir.c_str(), errno);
    }
}

static void CleanBundleDataForEl2(const std::string &suffixName, const int userid)
{
    std::string dataDir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[1] +
        ServiceConstants::PATH_SEPARATOR + std::to_string(userid);
    std::string databaseDir = dataDir + ServiceConstants::DATABASE + suffixName;
    if (!InstalldOperator::DeleteFiles(databaseDir)) {
        LOG_W(BMS_TAG_INSTALLD, "clean dir %{public}s failed errno:%{public}d", databaseDir.c_str(), errno);
    }
    std::string logDir = dataDir + ServiceConstants::LOG + suffixName;
    if (!InstalldOperator::DeleteFiles(logDir)) {
        LOG_W(BMS_TAG_INSTALLD, "clean dir %{public}s failed errno:%{public}d", logDir.c_str(), errno);
    }
    std::string bundleDataDir = dataDir + ServiceConstants::BASE + suffixName;
    CleanBundleDataSubDirs(bundleDataDir);

    // add data sharefiles bundle dir to be cleaned
    std::string dataShareFilesBundleDir = dataDir + ServiceConstants::SHAREFILES + suffixName;
    CleanBundleDataSubDirs(dataShareFilesBundleDir);
}

ErrCode InstalldHostImpl::RemoveBundleDataDir(const std::string &bundleName, const int32_t userId,
    bool isAtomicService, const bool async)
{
    LOG_D(BMS_TAG_INSTALLD, "InstalldHostImpl::RemoveBundleDataDir bundleName:%{public}s", bundleName.c_str());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) || !InstalldOperator::IsValidUserId(userId)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function CreateBundleDataDir with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (isAtomicService) {
        LOG_I(BMS_TAG_INSTALLD, "bundleName:%{public}s is atomic service, need process", bundleName.c_str());
        return InnerRemoveAtomicServiceBundleDataDir(bundleName, userId, async);
    }

    ErrCode result = InnerRemoveBundleDataDir(bundleName, userId, async);
    if (result != ERR_OK) {
        return InnerRemoveBundleDataDir(bundleName, userId, async);
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::RemoveModuleDataDir(const std::string &ModuleDir, const int userid)
{
    LOG_D(BMS_TAG_INSTALLD, "InstalldHostImpl::RemoveModuleDataDir ModuleDir:%{public}s", ModuleDir.c_str());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (ModuleDir.empty() || !InstalldOperator::IsValidUserId(userid)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function CreateModuleDataDir with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    for (const auto &el : ServiceConstants::BUNDLE_EL) {
        std::string moduleDataDir = GetBundleDataDir(el, userid) + ServiceConstants::BASE + ModuleDir;
        if (!InstalldOperator::IsFileNameValid(moduleDataDir)) {
            LOG_E(BMS_TAG_INSTALLD, "moduleDataDir %{public}s contains invalid path sequence", moduleDataDir.c_str());
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
        if (!InstalldOperator::DeleteDir(moduleDataDir)) {
            LOG_E(BMS_TAG_INSTALLD, "remove dir %{public}s failed errno:%{public}d", moduleDataDir.c_str(), errno);
        }
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::RemoveDir(const std::string &dir, BundleDirScene scene, const std::string &bundleName,
    bool async)
{
    LOG_D(BMS_TAG_INSTALLD, "InstalldHostImpl::RemoveDir:%{public}s", dir.c_str());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (dir.empty() || !InstalldOperator::IsValidPathByRemoveDirScene(dir, bundleName, scene)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function RemoveDir with invalid param, dir:%{private}s, bundleName:%{public}s, "
            "scene:%{public}d",
            dir.c_str(), bundleName.c_str(), static_cast<int32_t>(scene));
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::DeleteDirFlexible(dir, async)) {
        LOG_E(BMS_TAG_INSTALLD, "remove dir %{public}s failed errno:%{public}d", dir.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetDiskUsageFromPath(const std::vector<std::string> &path, const std::string &bundleName,
    BundleDirScene scene, int64_t &statSize, int64_t timeoutMs)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    std::vector<std::string> validPath;
    for (auto& item : path) {
        if (InstalldOperator::IsValidPathByGetDiskUsageFromPathScene(item, bundleName, scene)) {
            validPath.emplace_back(item);
        }
    }

    if (scene == BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE) {
        // Cache size accounts for directory contents only: CleanBundleDataDir keeps the cache
        // dir itself, so the root dir's own inode usage must not be counted, and an emptied
        // cache dir reports 0 (consistent with GetCacheDiskUsageFromPath / GetAppCacheSize).
        statSize = InstalldOperator::GetCacheDiskUsageFromPath(validPath, timeoutMs);
    } else {
        statSize = InstalldOperator::GetDiskUsageFromPath(validPath, timeoutMs);
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetBundleInodeCount(int32_t uid, uint64_t &inodeCount,
    const std::string &bundleName, const int32_t userId, const int32_t appIndex)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        APP_LOGE_NOFUNC("installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    // Legacy callers pass only (uid, inodeCount); the new params keep their
    // defaults and route to the quota path, so validate them only when set.
    if (!bundleName.empty() && (!InstalldOperator::IsValidBundleName(bundleName) ||
        !InstalldOperator::IsValidUserId(userId) || !InstalldOperator::IsValidAppIndex(appIndex))) {
        APP_LOGE_NOFUNC("GetBundleInodeCount param -n %{public}s -u %{public}d -appIndex %{public}d",
            bundleName.c_str(), userId, appIndex);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (uid < 0) {
        APP_LOGE_NOFUNC("Calling the function GetBundleInodeCount with invalid uid, uid: %{public}d", uid);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    // Scan-vs-quota routing is centralized in InstalldOperator::GetDiskUsageForUid.
    // A scan failure propagates the error; the quota path never fails.
    int64_t dataSize = 0;
    int64_t inodeCnt = 0;
    ErrCode ret = InstalldOperator::GetDiskUsageForUid(uid, bundleName, userId, appIndex, dataSize, &inodeCnt);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("GetBundleInodeCount scan failed, uid: %{public}d, ret: %{public}d", uid, ret);
        return ret;
    }
    inodeCount = static_cast<uint64_t>(inodeCnt);
    return ERR_OK;
}

ErrCode InstalldHostImpl::CleanBundleDataDir(const std::string &dataDir,
    const std::string &bundleName, int32_t userId)
{
    LOG_NOFUNC_I(BMS_TAG_INSTALLD, "CleanBundleDataDir %{public}s begin, %{public}d",
        bundleName.c_str(), userId);
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "CleanBundleDataDir %{public}s failed for permission denied", dataDir.c_str());
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (dataDir.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "CleanBundleDataDir failed with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "CleanBundleDataDir invalid bundleName %{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::IsValidUserId(userId)) {
        LOG_E(BMS_TAG_INSTALLD, "CleanBundleDataDir invalid userId %{public}d", userId);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::IsValidPathByBundleDirScene(BundleDirScene::CLEAN_BUNDLE_DATA_DIR, dataDir)) {
        LOG_E(BMS_TAG_INSTALLD, "CleanBundleDataDir path %{public}s not in allowed prefix", dataDir.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::DeleteFiles(dataDir)) {
        LOG_E(BMS_TAG_INSTALLD, "CleanBundleDataDir delete files failed errno:%{public}d", errno);
        return ERR_APPEXECFWK_INSTALLD_CLEAN_DIR_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::CleanBundleDataDirByName(const std::string &bundleName, const int userid, const int appIndex,
    const bool isAtomicService)
{
    LOG_I(BMS_TAG_INSTALLD,
        "CleanBundleDataDirByName %{public}s %{public}d %{public}d %{public}d",
        bundleName.c_str(), userid, appIndex, isAtomicService);
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) || !InstalldOperator::IsValidUserId(userid) ||
        !InstalldOperator::IsValidAppIndex(appIndex)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function CleanBundleDataDirByName with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    std::vector<std::string> pathNames;
    if (isAtomicService) {
        if (!InstalldOperator::GetAtomicServiceBundleDataDir(bundleName, userid, pathNames)) {
            LOG_W(BMS_TAG_INSTALLD, "atomic bundle %{public}s no other path", bundleName.c_str());
        }
    }
    pathNames.emplace_back(bundleName);
    for (auto &name : pathNames) {
        InnerCleanBundleDataDirByName(name, userid, appIndex);
    }
    return ERR_OK;
}

void InstalldHostImpl::InnerCleanBundleDataDirByName(std::string &suffixName, const int userid,
    const int appIndex)
{
    if (appIndex > 0) {
        suffixName = BundleCloneCommonHelper::GetCloneDataDir(suffixName, appIndex);
    }
    std::vector<std::string> elPath(ServiceConstants::BUNDLE_EL);
    elPath.push_back(ServiceConstants::DIR_EL5);
    for (const auto &el : elPath) {
        if (el == ServiceConstants::BUNDLE_EL[1]) {
            CleanBundleDataForEl2(suffixName, userid);
            continue;
        }
        std::string bundleDataDir = GetBundleDataDir(el, userid) + ServiceConstants::BASE + suffixName;
        if (!InstalldOperator::DeleteFiles(bundleDataDir)) {
            LOG_W(BMS_TAG_INSTALLD, "clean dir %{public}s failed errno:%{public}d", bundleDataDir.c_str(), errno);
        }
        std::string databaseDir = GetBundleDataDir(el, userid) + ServiceConstants::DATABASE + suffixName;
        if (!InstalldOperator::DeleteFiles(databaseDir)) {
            LOG_W(BMS_TAG_INSTALLD, "clean dir %{public}s failed errno:%{public}d", databaseDir.c_str(), errno);
        }
    }
    CleanShareDir(suffixName, userid);
    CleanCloudDir(suffixName, userid);
    CleanBackupExtHomeDir(suffixName, userid, DirType::DIR_EL2);
    CleanBackupExtHomeDir(suffixName, userid, DirType::DIR_EL1);
    CleanNewBackupExtHomeDir(suffixName, userid, DirType::DIR_EL2);
    CleanNewBackupExtHomeDir(suffixName, userid, DirType::DIR_EL1);
    CleanDistributedDir(suffixName, userid);
    CleanPrintServiceDir(suffixName, userid);
}

std::string InstalldHostImpl::GetBundleDataDir(const std::string &el, const int userid) const
{
    std::string dataDir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR +
                          el +
                          ServiceConstants::PATH_SEPARATOR +
                          std::to_string(userid);
    return dataDir;
}

std::string InstalldHostImpl::GetAppDataPath(const std::string &bundleName, const std::string &el,
    const int32_t userId, const int32_t appIndex)
{
    if (appIndex == 0) {
        return ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + el + ServiceConstants::PATH_SEPARATOR +
            std::to_string(userId) + ServiceConstants::BASE + bundleName;
    } else {
        std::string innerDataDir = BundleCloneCommonHelper::GetCloneDataDir(bundleName, appIndex);
        return ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + el + ServiceConstants::PATH_SEPARATOR +
            std::to_string(userId) + ServiceConstants::BASE + innerDataDir;
    }
}

// List immediate subdirectories of dirPath (skipping "." and ".."); used to enumerate
// base/<bundle>/haps/<moduleName> dirs from disk instead of BMS metadata (design D3).
static void ListSubDirs(const std::string &dirPath, std::vector<std::string> &subDirs)
{
    DIR *dir = opendir(dirPath.c_str());
    if (dir == nullptr) {
        return;
    }
    struct dirent *entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        std::string subDir = dirPath + ServiceConstants::PATH_SEPARATOR + entry->d_name;
        struct stat statBuf;
        if (lstat(subDir.c_str(), &statBuf) == 0 && S_ISDIR(statBuf.st_mode)) {
            subDirs.emplace_back(subDir);
        }
    }
    closedir(dir);
}

// Append haps/<module>/{cache,files} paths for every module dir enumerated under hapsDir.
// "files" has no named constant in BMS (BUNDLE_DATA_DIR uses the literal); keep it here.
static void AppendHapsSubDirPaths(const std::string &hapsDir,
    std::vector<std::string> &cacheDirPaths, std::vector<std::string> &filesDirPaths)
{
    std::vector<std::string> moduleDirs;
    ListSubDirs(hapsDir, moduleDirs);
    for (const auto &moduleDir : moduleDirs) {
        cacheDirPaths.push_back(moduleDir + ServiceConstants::PATH_SEPARATOR + Constants::CACHE_DIR);
        filesDirPaths.push_back(moduleDir + ServiceConstants::PATH_SEPARATOR + "files");
    }
}

// Build the cache/files/database dir path groups for one bundle (spec 4.3 / D3 / D5):
// el1-el5 database/<bn> whole dirs, and el2-only sharefiles/<bn>/{cache,files} plus
// sharefiles/<bn>/haps/<module>/{cache,files} (matches GetAppCacheSize / BundleCacheMgr).
static void BuildAppDataDirCategoryPaths(const std::string &bundleNameDir, const int32_t userId,
    std::vector<std::string> &cacheDirPaths, std::vector<std::string> &filesDirPaths,
    std::vector<std::string> &databaseDirPaths)
{
    std::vector<std::string> elPath(ServiceConstants::BUNDLE_EL);
    elPath.push_back(ServiceConstants::DIR_EL5);
    for (const auto &el : elPath) {
        std::string elRoot = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + el +
            ServiceConstants::PATH_SEPARATOR + std::to_string(userId);
        std::string baseDir = elRoot + ServiceConstants::BASE + bundleNameDir;
        cacheDirPaths.push_back(baseDir + ServiceConstants::PATH_SEPARATOR + Constants::CACHE_DIR);
        filesDirPaths.push_back(baseDir + ServiceConstants::PATH_SEPARATOR + "files");
        databaseDirPaths.push_back(elRoot + ServiceConstants::DATABASE + bundleNameDir);
        AppendHapsSubDirPaths(baseDir + ServiceConstants::HAPS, cacheDirPaths, filesDirPaths);
        if (ServiceConstants::BUNDLE_EL[1] == el) {
            // sharefiles exists in el2 only (CreateSharefilesDataDirEl2); included to match
            // GetAppCacheSize / BundleCacheMgr accounting (design D5).
            std::string sharefilesDir = elRoot + ServiceConstants::SHAREFILES + bundleNameDir;
            cacheDirPaths.push_back(sharefilesDir + ServiceConstants::PATH_SEPARATOR + Constants::CACHE_DIR);
            filesDirPaths.push_back(sharefilesDir + ServiceConstants::PATH_SEPARATOR + "files");
            AppendHapsSubDirPaths(sharefilesDir + ServiceConstants::HAPS, cacheDirPaths, filesDirPaths);
        }
    }
}

int64_t InstalldHostImpl::GetAppCacheSize(const std::string &bundleName,
    const int32_t userId, const int32_t appIndex, const std::vector<std::string> &moduleNameList)
{
    std::string bundleNameDir = bundleName;
    if (appIndex > 0) {
        bundleNameDir = BundleCloneCommonHelper::GetCloneDataDir(bundleName, appIndex);
    }
    std::vector<std::string> cachePaths;
    std::vector<std::string> elPath(ServiceConstants::BUNDLE_EL);
    elPath.push_back(ServiceConstants::DIR_EL5);
    for (const auto &el : elPath) {
        cachePaths.push_back(std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + el +
            ServiceConstants::PATH_SEPARATOR + std::to_string(userId) + ServiceConstants::BASE +
            bundleNameDir + ServiceConstants::PATH_SEPARATOR + Constants::CACHE_DIR);
        if (ServiceConstants::BUNDLE_EL[1] == el) {
            cachePaths.push_back(std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + el +
                ServiceConstants::PATH_SEPARATOR + std::to_string(userId) + ServiceConstants::SHAREFILES +
                bundleNameDir + ServiceConstants::PATH_SEPARATOR + Constants::CACHE_DIR);
        }
        for (const auto &moduleName : moduleNameList) {
            std::string moduleCachePath = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + el +
                ServiceConstants::PATH_SEPARATOR + std::to_string(userId) + ServiceConstants::BASE + bundleNameDir +
                ServiceConstants::HAPS + moduleName + ServiceConstants::PATH_SEPARATOR + Constants::CACHE_DIR;
            cachePaths.push_back(moduleCachePath);
            if (ServiceConstants::BUNDLE_EL[1] == el) {
                moduleCachePath = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + el +
                    ServiceConstants::PATH_SEPARATOR + std::to_string(userId) + ServiceConstants::SHAREFILES +
                    bundleNameDir + ServiceConstants::HAPS + moduleName + ServiceConstants::PATH_SEPARATOR +
                    Constants::CACHE_DIR;
                cachePaths.push_back(moduleCachePath);
            }
        }
    }
    return InstalldOperator::GetCacheDiskUsageFromPath(cachePaths);
}

ErrCode InstalldHostImpl::GetTopNLargestItemsInAppDataDir(const std::string &bundleName, const int32_t appIndex,
    const int32_t userId, const int32_t timeout, std::string &largestItems)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    auto startTime = std::chrono::steady_clock::now();
    LOG_I(BMS_TAG_INSTALLD, "-n %{public}s, -a %{public}d, -u %{public}d, -t %{public}d get top N",
        bundleName.c_str(), appIndex, userId, timeout);

    // Validate input parameters
    if (!InstalldOperator::IsFileNameValid(bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "GetTopNLargestItemsInAppDataDir: bundleName is invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (userId < 0) {
        LOG_E(BMS_TAG_INSTALLD, "GetTopNLargestItemsInAppDataDir: invalid userId=%{public}d", userId);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    // Collect all data subdirectories to scan using InstalldOperator::GetBundleDataDirPaths
    std::vector<std::string> dataDirPaths;
    if (!InstalldOperator::GetBundleDataDirPaths(bundleName, appIndex, userId, dataDirPaths)) {
        LOG_E(BMS_TAG_INSTALLD, "GetTopNLargestItemsInAppDataDir: GetBundleDataDirPaths failed");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    LOG_D(BMS_TAG_INSTALLD, "GetTopNLargestItemsInAppDataDir: collected %{public}zu data directory paths",
        dataDirPaths.size());

    // Call GetLargestFilesRecursive to find largest items
    std::vector<std::pair<std::string, uint64_t>> resultPathsWithSize;
    if (!InstalldOperator::GetLargestFilesRecursive(dataDirPaths, timeout, resultPathsWithSize)) {
        LOG_E(BMS_TAG_INSTALLD, "GetTopNLargestItemsInAppDataDir: GetLargestFilesRecursive failed");
        return ERR_APPEXECFWK_INSTALL_STAT_FILE_FAILED;
    }

    // Anonymize all paths in the result for privacy protection
    for (auto &pathWithSize : resultPathsWithSize) {
        pathWithSize.first = InstalldOperator::AnonymizePath(pathWithSize.first);
    }

    // Convert result to JSON string
    nlohmann::json resultJson;
    nlohmann::json itemsArray = nlohmann::json::array();

    for (const auto &pathWithSize : resultPathsWithSize) {
        nlohmann::json item;
        item["path"] = pathWithSize.first;
        item["size"] = pathWithSize.second;
        itemsArray.push_back(item);
    }

    resultJson["items"] = itemsArray;
    // use replace error handler to avoid throwing on invalid UTF-8 bytes in file names
    largestItems = resultJson.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);

    auto endTime = std::chrono::steady_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(endTime - startTime).count();
    LOG_I(BMS_TAG_INSTALLD, "GetTopNLargestItemsInAppDataDir: success, bundleName=%{public}s, "
        "appIndex=%{public}d, userId=%{public}d, found %{public}zu items, cost: %{public}lld ms",
        bundleName.c_str(), appIndex, userId, resultPathsWithSize.size(),
        static_cast<long long>(duration));

    return ERR_OK;
}

static std::string SerializeFileCategoryStats(
    const std::vector<std::pair<std::string, uint64_t>> &extTotalSizes,
    const std::vector<std::pair<std::string, std::vector<std::pair<std::string, uint64_t>>>> &extDirSizes)
{
    nlohmann::json extensionsArray = nlohmann::json::array();
    for (size_t i = 0; i < extTotalSizes.size(); ++i) {
        const auto &[ext, totalSize] = extTotalSizes[i];
        nlohmann::json extCategoryEntry;
        extCategoryEntry["extension"] = ext;
        extCategoryEntry["totalSize"] = totalSize;

        nlohmann::json dirsArray = nlohmann::json::array();
        if (i < extDirSizes.size()) {
            const auto &[dirExt, dirs] = extDirSizes[i];
            for (const auto &[dirPath, dirSize] : dirs) {
                nlohmann::json dirEntry;
                dirEntry["path"] = InstalldOperator::AnonymizePath(dirPath);
                dirEntry["size"] = dirSize;
                dirsArray.push_back(dirEntry);
            }
        }
        extCategoryEntry["dirs"] = dirsArray;
        extensionsArray.push_back(extCategoryEntry);
    }

    nlohmann::json resultJson;
    resultJson["extensions"] = extensionsArray;
    // use replace error handler to avoid throwing on invalid UTF-8 bytes in file names
    return resultJson.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

ErrCode InstalldHostImpl::GetAppDataFileCategoryStats(const std::string &bundleName, const int32_t appIndex,
    const int32_t userId, const int32_t timeout, std::string &extStatsJson)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    auto startTime = std::chrono::steady_clock::now();
    LOG_NOFUNC_I(BMS_TAG_INSTALLD,
        "GetAppDataFileCategoryStats -n %{public}s, -a %{public}d, -u %{public}d, -t %{public}d",
        bundleName.c_str(), appIndex, userId, timeout);

    if (!InstalldOperator::IsFileNameValid(bundleName)) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLD, "GetAppDataFileCategoryStats: bundleName is invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (userId < 0) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLD, "GetAppDataFileCategoryStats: invalid userId=%{public}d", userId);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    std::vector<std::string> dataDirPaths;
    if (!InstalldOperator::GetBundleDataDirPaths(bundleName, appIndex, userId, dataDirPaths)) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLD, "GetAppDataFileCategoryStats: GetBundleDataDirPaths failed");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    std::vector<std::pair<std::string, uint64_t>> extTotalSizes;
    std::vector<std::pair<std::string, std::vector<std::pair<std::string, uint64_t>>>> extDirSizes;
    if (!InstalldOperator::GetAppDataFileCategoryStats(dataDirPaths, timeout, extTotalSizes, extDirSizes)) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLD, "GetAppDataFileCategoryStats: InstalldOperator scan failed");
        return ERR_APPEXECFWK_INSTALL_STAT_FILE_FAILED;
    }

    extStatsJson = SerializeFileCategoryStats(extTotalSizes, extDirSizes);

    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - startTime).count();
    LOG_NOFUNC_I(BMS_TAG_INSTALLD, "GetAppDataFileCategoryStats: success, bundleName=%{public}s, "
        "appIndex=%{public}d, userId=%{public}d, found %{public}zu extensions, cost: %{public}lld ms",
        bundleName.c_str(), appIndex, userId, extTotalSizes.size(), static_cast<long long>(duration));

    return ERR_OK;
}

ErrCode InstalldHostImpl::GetAppDataDirCategorySizes(const std::string &bundleName, const int32_t appIndex,
    const int32_t userId, const int32_t timeout,
    int64_t &cacheSize, int64_t &filesSize, int64_t &databaseSize)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "GetDirCategorySizes: installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    auto startTime = std::chrono::steady_clock::now();
    LOG_NOFUNC_I(BMS_TAG_INSTALLD,
        "GetDirCategorySizes -n %{public}s, -a %{public}d, -u %{public}d, -t %{public}d",
        bundleName.c_str(), appIndex, userId, timeout);

    cacheSize = 0;
    filesSize = 0;
    databaseSize = 0;
    if (!InstalldOperator::IsFileNameValid(bundleName)) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLD, "GetDirCategorySizes: bundleName is invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (userId < 0) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLD, "GetDirCategorySizes: invalid userId=%{public}d", userId);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    std::string bundleNameDir = bundleName;
    if (appIndex > 0) {
        bundleNameDir = BundleCloneCommonHelper::GetCloneDataDir(bundleName, appIndex);
    }
    std::vector<std::string> cacheDirPaths;
    std::vector<std::string> filesDirPaths;
    std::vector<std::string> databaseDirPaths;
    BuildAppDataDirCategoryPaths(bundleNameDir, userId, cacheDirPaths, filesDirPaths, databaseDirPaths);

    if (!InstalldOperator::GetDirCategorySizes(cacheDirPaths, filesDirPaths, databaseDirPaths,
        timeout, cacheSize, filesSize, databaseSize)) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLD, "GetDirCategorySizes: InstalldOperator scan failed");
        return ERR_APPEXECFWK_INSTALL_STAT_FILE_FAILED;
    }

    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - startTime).count();
    LOG_NOFUNC_I(BMS_TAG_INSTALLD,
        "GetDirCategorySizes: success, bundleName=%{public}s, appIndex=%{public}d, userId=%{public}d, "
        "cache=%{public}lld, files=%{public}lld, db=%{public}lld, cost: %{public}lld ms",
        bundleName.c_str(), appIndex, userId,
        static_cast<long long>(cacheSize), static_cast<long long>(filesSize),
        static_cast<long long>(databaseSize), static_cast<long long>(duration));
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetBundleStats(const std::string &bundleName, const int32_t userId,
    std::vector<int64_t> &bundleStats, const std::unordered_set<int32_t> &uids, const int32_t appIndex,
    const uint32_t statFlag, const std::vector<std::string> &moduleNameList, int64_t *inodeCount)
{
    LOG_D(BMS_TAG_INSTALLD,
        "bundleName = %{public}s, userId = %{public}d, uids size = %{public}zu, appIndex = %{public}d, "
        "statFlag = %{public}d", bundleName.c_str(), userId, uids.size(), appIndex, statFlag);
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) || !InstalldOperator::IsValidUserId(userId) ||
        !InstalldOperator::IsValidAppIndex(appIndex)) {
        LOG_E(BMS_TAG_INSTALLD, "param -n %{public}s -u %{public}d -appIndex %{public}d",
            bundleName.c_str(), userId, appIndex);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!IsValidUidSet(uids)) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    bundleStats = {0, 0, 0, 0, 0};
    if (inodeCount != nullptr) {
        *inodeCount = -1;
    }
    int64_t appDataSize = 0;
    int64_t bundleDataSize = 0;
    int64_t bundleCacheSize = 0;
    ErrCode ret = CalcStatsByFlag(bundleName, userId, appIndex, uids, statFlag, moduleNameList,
        inodeCount, appDataSize, bundleDataSize, bundleCacheSize);
    if (ret != ERR_OK) {
        return ret;
    }
    // index 0 : bundle data size
    bundleStats[0] = appDataSize;
    // index 1 : local bundle data size
    bundleStats[1] = bundleDataSize;
    // index 4 : cache size
    bundleStats[4] = bundleCacheSize;
    LOG_NOFUNC_I(BMS_TAG_INSTALLD, "GetBundleStats %{public}s %{public}" PRId64 " %{public}" PRId64 " %{public}" PRId64,
        bundleName.c_str(), appDataSize, bundleDataSize, bundleCacheSize);
    return ERR_OK;
}

bool InstalldHostImpl::IsValidUidSet(const std::unordered_set<int32_t> &uids)
{
    for (const auto &uid : uids) {
        if (!InstalldOperator::IsValidUid(uid)) {
            LOG_E(BMS_TAG_INSTALLD, "uid %{public}d out of range", uid);
            return false;
        }
    }
    return true;
}

ErrCode InstalldHostImpl::CalcStatsByFlag(const std::string &bundleName, const int32_t userId,
    const int32_t appIndex, const std::unordered_set<int32_t> &uids, const uint32_t statFlag,
    const std::vector<std::string> &moduleNameList, int64_t *inodeCount,
    int64_t &appDataSize, int64_t &bundleDataSize, int64_t &bundleCacheSize)
{
    std::vector<std::string> bundlePath;
    bundlePath.push_back(std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName);
    bundlePath.push_back(std::string(Constants::BASE_SKILL_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName);
    if ((statFlag & OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_INSTALL_SIZE) !=
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_INSTALL_SIZE) {
        appDataSize = appIndex == 0 ? InstalldOperator::GetDiskUsageFromPath(bundlePath) : 0;
    }
    if ((statFlag & OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_DATA_SIZE) !=
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_DATA_SIZE) {
        if (!uids.empty()) {
            ErrCode scanRet = ScanUidsForStats(bundleName, userId, appIndex, uids,
                bundleDataSize, inodeCount);
            if (scanRet != ERR_OK) {
                return scanRet;
            }
        }
    }
    if ((statFlag & OHOS::AppExecFwk::Constants::GET_BUNDLE_WITHOUT_CACHE_SIZE) !=
        OHOS::AppExecFwk::Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_CACHE_SIZE) {
        bundleCacheSize = GetAppCacheSize(bundleName, userId, appIndex, moduleNameList);
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ScanUidsForStats(const std::string &bundleName, const int32_t userId,
    const int32_t appIndex, const std::unordered_set<int32_t> &uids,
    int64_t &bundleDataSize, int64_t *inodeCount)
{
    for (const auto &uid : uids) {
        int64_t uidSize = 0;
        int64_t uidInode = 0;
        ErrCode ret = InstalldOperator::GetDiskUsageForUid(uid, bundleName, userId, appIndex,
            uidSize, (inodeCount != nullptr) ? &uidInode : nullptr);
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLD, "GetBundleStats scan failed, uid: %{public}d, ret: %{public}d",
                uid, ret);
            return ret;
        }
        bundleDataSize += uidSize;
        if (inodeCount != nullptr) {
            *inodeCount = (*inodeCount < 0) ? uidInode : (*inodeCount + uidInode);
        }
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::BatchGetBundleStats(const std::vector<std::string> &bundleNames,
    const std::unordered_map<std::string, std::unordered_set<int32_t>> &uidMap,
    std::vector<BundleStorageStats> &bundleStats, const int32_t userId)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if ((bundleNames.size() == 0) || (bundleNames.size() > MAX_BATCH_QUERY_BUNDLE_SIZE)) {
        LOG_E(BMS_TAG_INSTALLD, "bundleNames is empty or size out of range");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (bundleNames.size() != uidMap.size()) {
        LOG_E(BMS_TAG_INSTALLD, "bundleNames and bundleModulesListMap size not equal impl");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    for (const auto &name : bundleNames) {
        if (!InstalldOperator::IsValidBundleName(name)) {
            LOG_E(BMS_TAG_INSTALLD, "invalid bundle name %{public}s", name.c_str());
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
    }
    for (auto &name : bundleNames) {
        BundleStorageStats stats;
        stats.bundleName = name;
        stats.bundleStats = {0, 0, 0, 0, 0};
        std::vector<std::string> bundlePath;
        bundlePath.push_back(
            std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + stats.bundleName);
        bundlePath.push_back(
            std::string(Constants::BASE_SKILL_DIR) + ServiceConstants::PATH_SEPARATOR + stats.bundleName);
        int64_t appDataSize = InstalldOperator::GetDiskUsageFromPath(bundlePath);
        int64_t bundleDataSize = 0;
        bool scanFailed = false;
        auto uids = uidMap.find(name);
        if (uids != uidMap.end()) {
            scanFailed = !ScanBundleUidsForBatch(name, userId, uids->second, bundleDataSize);
        }
        stats.bundleStats[APP_DATA_SIZE_INDEX] = appDataSize;
        stats.bundleStats[BUNDLE_DATA_SIZE_INDEX] = scanFailed ? 0 : bundleDataSize;
        bundleStats.emplace_back(stats);
    }
    return ERR_OK;
}

bool InstalldHostImpl::ScanBundleUidsForBatch(const std::string &name, const int32_t userId,
    const std::unordered_set<int32_t> &uidSet, int64_t &bundleDataSize)
{
    for (const auto &uid : uidSet) {
        int64_t uidSize = 0;
        ErrCode ret = InstalldOperator::GetDiskUsageForUid(uid, name, userId, 0, uidSize);
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLD, "BatchGetBundleStats scan failed, name: %{public}s, ret: %{public}d",
                name.c_str(), ret);
            return false;
        }
        bundleDataSize += uidSize;
    }
    return true;
}

ErrCode InstalldHostImpl::GetAllBundleStats(std::vector<int64_t> &bundleStats,
    const std::vector<int32_t> &uids, const std::vector<std::string> &bundleNames, const int32_t userId)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (uids.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "invalid uid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    for (const auto &uid : uids) {
        if (!InstalldOperator::IsValidUid(uid)) {
            LOG_E(BMS_TAG_INSTALLD, "invalid uid %{public}d", uid);
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
    }
    int64_t totalFileSize = InstalldOperator::GetDiskUsageFromQuota(INSTALLS_UID);
    int64_t totalDataSize = 0;
    static const std::string emptyBundleName;
    for (size_t index = 0; index < uids.size(); ++index) {
        const auto &uid = uids[index];
        const std::string &bundleName = (index < bundleNames.size()) ? bundleNames[index] : emptyBundleName;
        // Scan-vs-quota routing is centralized in InstalldOperator::GetDiskUsageForUid.
        // A scan failure skips this uid only, the rest of the aggregation continues.
        int64_t bundleDataSize = 0;
        ErrCode scanRet = InstalldOperator::GetDiskUsageForUid(uid, bundleName, userId, 0, bundleDataSize);
        if (scanRet != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLD, "GetAllBundleStats scan failed, uid: %{public}d, ret: %{public}d",
                uid, scanRet);
            continue;
        }
        if (bundleDataSize > TEN_GB) {
            LOG_W(BMS_TAG_INSTALLD, "large data size %{public}" PRId64 " uid %{public}d", bundleDataSize, uid);
        }
        // index 1 : local bundle data size
        totalDataSize += bundleDataSize;
    }
    bundleStats.push_back(totalFileSize);
    bundleStats.push_back(totalDataSize);
    bundleStats.push_back(0);
    bundleStats.push_back(0);
    bundleStats.push_back(0);
    LOG_I(BMS_TAG_INSTALLD, "installs size %{public}" PRId64 " data size %{public}" PRId64 "",
        totalFileSize, totalDataSize);
    return ERR_OK;
}

unsigned int InstalldHostImpl::GetHapFlags(const bool isPreInstallApp, const bool debug, const bool isDlpSandbox,
    const int32_t dlpType, const bool isExtensionDir)
{
    unsigned int hapFlags = 0;
#ifdef WITH_SELINUX
    hapFlags = isPreInstallApp ? SELINUX_HAP_RESTORECON_PREINSTALLED_APP : 0;
    hapFlags |= debug ? SELINUX_HAP_DEBUGGABLE : 0;
    if (isDlpSandbox) {
        if (dlpType == CONTENT_EDIT || dlpType == NETWORK_WITHOUT_PRINT || dlpType == NETWORK_WITH_PRINT) {
            hapFlags |= SELINUX_HAP_DLP_FULL_CONTROL;
        } else if (dlpType == READ_ONLY) {
            hapFlags |= SELINUX_HAP_DLP_READ_ONLY;
        } else {
            LOG_I(BMS_TAG_INSTALLD, "not need to set specified selinux");
        }
    }
    hapFlags |= isExtensionDir ? SELINUX_HAP_INPUT_ISOLATE_FULL : 0;
#endif
    return hapFlags;
}

ErrCode InstalldHostImpl::SetFileConForce(const std::vector<std::string> &paths, const CreateDirParam &createDirParam)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "permission denied");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
#ifndef X86_EMULATOR_MODE
    // SPM: the apl carried by the IPC param must match the session provision —
    // same fail-closed cross-check as the dir-creation entry points.
    ErrCode aplRet = GetResolvedApl(createDirParam);
    if (aplRet != ERR_OK) {
        return aplRet;
    }
#endif
#ifdef WITH_SELINUX
    for (const auto &path : paths) {
        if (!InstalldOperator::IsValidPathByBundleDirScene(BundleDirScene::SET_FILE_CON_FORCE, path)) {
            LOG_E(BMS_TAG_INSTALLD, "path param error, not support");
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
    }
    if (paths.empty() || !InstalldOperator::IsValidBundleName(createDirParam.bundleName) ||
        !InstalldOperator::IsValidApl(createDirParam.apl) || !InstalldOperator::IsValidUid(createDirParam.uid)) {
        LOG_E(BMS_TAG_INSTALLD, "param error size:%{public}zu, bundleName:%{public}s, apl:%{public}s, uid:%{public}d",
            paths.size(), createDirParam.bundleName.c_str(), createDirParam.apl.c_str(), createDirParam.uid);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    unsigned int hapFlags = GetHapFlags(createDirParam.isPreInstallApp,
        createDirParam.debug, createDirParam.isDlpSandbox, createDirParam.dlpType, createDirParam.isExtensionDir);
    HapFileInfo hapFileInfo;
    hapFileInfo.pathNameOrig = paths;
    hapFileInfo.apl = createDirParam.apl;
    hapFileInfo.packageName = createDirParam.bundleName;
    hapFileInfo.flags = SELINUX_HAP_RESTORECON_RECURSE;
    hapFileInfo.hapFlags = hapFlags;
    hapFileInfo.uid = static_cast<uint32_t>(createDirParam.uid);
    ResultInfo resultInfo;
    int ret = HapFileRestoreContext::GetInstance().SetFileConForce(hapFileInfo,
        createDirParam.remainingNum, resultInfo);
    if (ret != 0) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLD, "HapFileRestorecon failed, bundleName: %{public}s, errcode:%{public}d",
            createDirParam.bundleName.c_str(), ret);
        return ERR_APPEXECFWK_INSTALLD_SET_SELINUX_LABEL_FAILED;
    }
#endif
    return ERR_OK;
}

ErrCode InstalldHostImpl::StopSetFileCon(const CreateDirParam &createDirParam, int32_t reason)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "permission denied");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
#ifdef WITH_SELINUX
    if (!InstalldOperator::IsValidBundleName(createDirParam.bundleName) ||
        !InstalldOperator::IsValidApl(createDirParam.apl) || !InstalldOperator::IsValidUid(createDirParam.uid)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function StopSetFileCon with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    unsigned int hapFlags = GetHapFlags(createDirParam.isPreInstallApp,
        createDirParam.debug, createDirParam.isDlpSandbox, createDirParam.dlpType, createDirParam.isExtensionDir);
    HapFileInfo hapFileInfo;
    hapFileInfo.apl = createDirParam.apl;
    hapFileInfo.packageName = createDirParam.bundleName;
    hapFileInfo.flags = SELINUX_HAP_RESTORECON_RECURSE;
    hapFileInfo.hapFlags = hapFlags;
    hapFileInfo.uid = static_cast<uint32_t>(createDirParam.uid);
    int ret = HapFileRestoreContext::GetInstance().StopSetFileCon(hapFileInfo, static_cast<StopReason>(reason),
        createDirParam.stopReason);
    if (ret != 0) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLD, "StopSetFileCon failed, bundleName: %{public}s, errcode:%{public}d",
            createDirParam.bundleName.c_str(), ret);
        return ERR_APPEXECFWK_INSTALLD_STOP_SET_SELINUX_LABEL_FAILED;
    }
#endif
    return ERR_OK;
}

ErrCode InstalldHostImpl::SetDirsApl(const CreateDirParam &createDirParam, bool isExtensionDir)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
#ifndef X86_EMULATOR_MODE
    ErrCode aplRet = GetResolvedApl(createDirParam);
    if (aplRet != ERR_OK) {
        return aplRet;
    }
#endif
    if (!InstalldOperator::IsValidBundleName(createDirParam.bundleName) ||
        !InstalldOperator::IsValidUid(createDirParam.uid) ||
        createDirParam.extensionDirs.empty() || (createDirParam.extensionDirs.size() > MAX_BATCH_QUERY_BUNDLE_SIZE)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function SetDirsApl with invalid param size");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    for (const auto &dir : createDirParam.extensionDirs) {
        if (!InstalldOperator::IsFileNameValid(dir)) {
            LOG_E(BMS_TAG_INSTALLD, "Calling the function SetDirsApl with invalid dir");
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
    }
    unsigned int hapFlags = GetHapFlags(createDirParam.isPreInstallApp,
        createDirParam.debug, createDirParam.isDlpSandbox, createDirParam.dlpType, isExtensionDir);
    ErrCode res = ERR_OK;
    for (auto &dir : createDirParam.extensionDirs) {
        LOG_W(BMS_TAG_INSTALLD, "update extension dir for: bundle(%{public}s)", createDirParam.bundleName.c_str());
        for (const auto &el : ServiceConstants::BUNDLE_EL) {
            std::string bundleDataDir = GetBundleDataDir(el, createDirParam.userId);
            std::string elBaseExtensionDir = bundleDataDir + ServiceConstants::BASE + dir;
            auto ret = SetDirApl(elBaseExtensionDir, createDirParam.bundleName,
                createDirParam.apl, hapFlags, createDirParam.uid);
            if (ret != ERR_OK) {
                res = ret;
            }
            std::string elDatabaseExtensionDir = bundleDataDir + ServiceConstants::DATABASE + dir;
            ret = SetDirApl(elDatabaseExtensionDir, createDirParam.bundleName,
                createDirParam.apl, hapFlags, createDirParam.uid);
            if (ret != ERR_OK) {
                res = ret;
            }
        }
    }
    return res;
}

ErrCode InstalldHostImpl::SetDirApl(const std::string &dir, const std::string &bundleName, const std::string &apl,
    bool isPreInstallApp, bool debug, int32_t uid)
{
    unsigned int hapFlags = GetHapFlags(isPreInstallApp, debug, false, 0, false);
    return SetDirApl(dir, bundleName, apl, hapFlags, uid);
}

ErrCode InstalldHostImpl::SetDirApl(const std::string &dir, const std::string &bundleName, const std::string &apl,
    unsigned int hapFlags, int32_t uid)
{
#ifdef WITH_SELINUX
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    // The bundleName may carry a clone prefix (+clone-<appIndex>+); the SELinux label must be
    // derived from the original bundle name. Keep the raw name on parse failure.
    std::string originalBundleName = bundleName;
    if (bundleName.find(ServiceConstants::CLONE_PREFIX) == 0) {
        int32_t appIndex = 0;
        BundleCloneCommonHelper::ParseCloneDataDir(bundleName, originalBundleName, appIndex);
    }
    // check param
    if (!InstalldOperator::IsValidPathByBundleDirScene(BundleDirScene::SET_DIR_APL, dir) ||
        !InstalldOperator::IsValidBundleName(originalBundleName) || !InstalldOperator::IsValidUid(uid)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function SetDirApl with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::IsValidApl(apl)) {
        LOG_E(BMS_TAG_INSTALLD, "invaild apl %{public}s", apl.c_str());
        return ERR_APPEXECFWK_INSTALLD_SET_SELINUX_LABEL_FAILED;
    }

    HapFileInfo hapFileInfo;
    hapFileInfo.pathNameOrig.push_back(dir);
    hapFileInfo.apl = apl;
    hapFileInfo.packageName = originalBundleName;
    hapFileInfo.flags = SELINUX_HAP_RESTORECON_RECURSE;
    hapFileInfo.hapFlags = hapFlags;
    hapFileInfo.uid = static_cast<uint32_t>(uid);
    HapContext hapContext;
    int ret = hapContext.HapFileRestorecon(hapFileInfo);
    if (ret != 0) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLD, "HapFileRestorecon path: %{public}s failed, apl: %{public}s, errcode:%{public}d",
            dir.c_str(), apl.c_str(), ret);
        return ERR_APPEXECFWK_INSTALLD_SET_SELINUX_LABEL_FAILED;
    }
    return ret;
#else
    return ERR_OK;
#endif // WITH_SELINUX
}

ErrCode InstalldHostImpl::SetArkStartupCacheApl(const std::string &bundleName, const std::string &dir)
{
#ifdef WITH_SELINUX
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "Mkdir %{public}s failed for permission denied", dir.c_str());
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) ||
        !InstalldOperator::IsValidPathByBundleDirScene(BundleDirScene::SET_ARK_STARTUP_CACHE_APL, dir)) {
        LOG_E(BMS_TAG_INSTALLD, "param -n %{public}s -d %{public}s", bundleName.c_str(), dir.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    int ret = Restorecon(dir.c_str());
    if (ret != 0) {
        LOG_E(BMS_TAG_INSTALLD, "Restorecon path: %{public}s failed, errcode:%{public}d",
            dir.c_str(), ret);
        return ERR_APPEXECFWK_INSTALLD_SET_SELINUX_LABEL_FAILED;
    }
    return ret;
#else
    return ERR_OK;
#endif // WITH_SELINUX
}

ErrCode InstalldHostImpl::GetBundleCachePath(const std::string &dir, std::vector<std::string> &cachePath)
{
    LOG_D(BMS_TAG_INSTALLD, "InstalldHostImpl::GetBundleCachePath start");
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (dir.empty() || !InstalldOperator::IsValidPathByBundleDirScene(BundleDirScene::GET_BUNDLE_CACHE_PATH, dir)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function GetBundleCachePath with invalid param, dir: %{private}s",
            dir.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    InstalldOperator::TraverseCacheDirectory(dir, cachePath);
    return ERR_OK;
}

ErrCode InstalldHostImpl::ScanDir(
    const std::string &dir, ScanMode scanMode, ResultMode resultMode, std::vector<std::string> &paths)
{
    LOG_D(BMS_TAG_INSTALLD, "InstalldHostImpl::Scan start %{public}s", dir.c_str());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (dir.empty() || !InstalldOperator::IsValidPathByBundleDirScene(BundleDirScene::SCAN_DIR, dir)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function ScanDir with invalid param, dir: %{private}s", dir.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    InstalldOperator::ScanDir(dir, scanMode, resultMode, paths);
    return ERR_OK;
}

// MoveFile is not an ipc interface any more. The scene specific move interfaces only concatenate the paths from
// the params passed by the foundation process and call it, they do not check the params themselves. It does the
// permission check and validates the concatenated paths by scene.
ErrCode InstalldHostImpl::MoveFile(
    const std::string &oldPath, const std::string &newPath, BundleDirScene scene, const std::string &bundleName)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (!InstalldOperator::IsValidBundleName(bundleName) ||
        !InstalldOperator::IsValidPathByMoveFileScene(oldPath, newPath, scene, bundleName)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function MoveFile with invalid param, bundleName:%{public}s, oldPath:%{private}s, "
            "newPath:%{private}s, scene:%{public}d",
            bundleName.c_str(), oldPath.c_str(), newPath.c_str(), scene);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::MoveFile(oldPath, newPath)) {
        LOG_E(BMS_TAG_INSTALLD, "Move file %{public}s to %{public}s failed errno:%{public}d",
            oldPath.c_str(), newPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::MoveHapToInstallDir(const MoveHapToInstallDirParam &moveHapToInstallDirParam)
{
    const std::string &bundleName = moveHapToInstallDirParam.bundleName;
    const std::string &hapFileName = moveHapToInstallDirParam.hapFileName;
    const std::string bundleRoot = std::string(Constants::BUNDLE_CODE_DIR) +
        ServiceConstants::PATH_SEPARATOR + bundleName + ServiceConstants::PATH_SEPARATOR;
    std::string srcPath;
    // temp install path, keep consistent with the target path of BuildHapToInstallPath
    if (moveHapToInstallDirParam.isFeatureNeedUninstall) {
        srcPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
            ServiceConstants::BUNDLE_NEW_CODE_DIR + bundleName + ServiceConstants::PATH_SEPARATOR + hapFileName;
    } else {
        srcPath = bundleRoot + moveHapToInstallDirParam.modulePackage +
            (moveHapToInstallDirParam.isUpdate ? ServiceConstants::TMP_SUFFIX : "") +
            ServiceConstants::PATH_SEPARATOR + hapFileName;
    }
    // the hap/hsp file of an installed module is placed directly under the bundle code dir,
    // keep consistent with the real installation path in foundation (GetHapPath)
    return MoveFile(srcPath, bundleRoot + hapFileName, BundleDirScene::MOVE_HAP_TO_INSTALL_DIR, bundleName);
}

ErrCode InstalldHostImpl::MoveHapToTempDir(const std::string &bundleName, const std::string &hapFileName,
    int32_t hapIndex)
{
    // the source hap is the file with the same name directly under the bundle code dir
    std::string srcPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        bundleName + ServiceConstants::PATH_SEPARATOR + hapFileName;
    std::string dstPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::TEMP_FILE_PREFIX + bundleName + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::TEMP_MODULE_FILE_PREFIX + std::to_string(hapIndex) +
        ServiceConstants::INSTALL_FILE_SUFFIX;
    return MoveFile(srcPath, dstPath, BundleDirScene::MOVE_HAP_TO_TEMP_DIR, bundleName);
}

ErrCode InstalldHostImpl::RenameDriverKoFile(const std::string &bundleName, const std::string &moduleName,
    const std::string &fileName)
{
    const std::string destDir = std::string(ServiceConstants::SYSTEM_SERVICE_DIR) +
        ServiceConstants::DRIVER_KO_DEST_DIR;
    const std::string realFileName = bundleName + ServiceConstants::DRIVER_FILE_NAME_SEPARATOR + moduleName +
        ServiceConstants::DRIVER_FILE_NAME_SEPARATOR + fileName;
    // keep consistent with the target path of ExtractDriverKoFiles.
    // The checks were done by DriverInstaller::CreateDriverKoDestinedDir in the foundation process before the
    // refactoring, keep them so that the invalid param still fails with ERR_APPEXECFWK_INSTALLD_PARAM_ERROR.
    if (moduleName.empty() || fileName.empty()) {
        LOG_E(BMS_TAG_INSTALLD,
            "RenameDriverKoFile params are invalid, moduleName is empty:%{public}d, fileName is empty:%{public}d",
            moduleName.empty(), fileName.empty());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    const size_t fileNameLength = strlen(ServiceConstants::TEMP_FILE_PREFIX) + realFileName.size();
    if (destDir.size() + fileNameLength > ServiceConstants::MAX_DRIVER_FILE_NAME_LENGTH) {
        LOG_E(BMS_TAG_INSTALLD,
            "RenameDriverKoFile file name is too long, length:%{public}zu, max length:%{public}zu",
            fileNameLength, ServiceConstants::MAX_DRIVER_FILE_NAME_LENGTH);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return MoveFile(destDir + ServiceConstants::TEMP_FILE_PREFIX + realFileName, destDir + realFileName,
        BundleDirScene::MOVE_DRIVER_FILE, bundleName);
}

ErrCode InstalldHostImpl::RenameDriverSoFile(const std::string &bundleName, const std::string &moduleName,
    const std::string &fileName, const std::string &driverDir)
{
    // Build the paths as DriverInstaller::CreateDriverSoDestinedDir did in the foundation process before the
    // refactoring: the system service dir followed by driverDir, and the path separator is appended only when
    // the last char is not the separator. keep consistent with the target path of ExtractDriverSoFiles.
    std::string destDir = std::string(ServiceConstants::SYSTEM_SERVICE_DIR) + driverDir;
    if (destDir.back() != ServiceConstants::PATH_SEPARATOR[0]) {
        destDir += ServiceConstants::PATH_SEPARATOR;
    }
    const std::string realFileName = bundleName + Constants::FILE_UNDERLINE + moduleName +
        Constants::FILE_UNDERLINE + fileName;
    // The checks of the module name and the file name were done by DriverInstaller::CreateDriverSoDestinedDir in
    // the foundation process before the refactoring, keep them so that the invalid param still fails with
    // ERR_APPEXECFWK_INSTALLD_PARAM_ERROR. The metadata value is checked by the foundation process before it is
    // redirected, and the redirected path is only validated by MoveFile, the same as before the refactoring.
    if (moduleName.empty() || fileName.empty()) {
        LOG_E(BMS_TAG_INSTALLD,
            "RenameDriverSoFile params are invalid, moduleName is empty:%{public}d, fileName is empty:%{public}d",
            moduleName.empty(), fileName.empty());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return MoveFile(destDir + ServiceConstants::TEMP_FILE_PREFIX + realFileName, destDir + realFileName,
        BundleDirScene::MOVE_DRIVER_FILE, bundleName);
}

ErrCode InstalldHostImpl::MoveExtendResourceFileToTempDir(const std::string &bundleName,
    const std::string &srcFilePath)
{
    // the temp file keeps the file name of the source file
    std::string dstPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        bundleName + ServiceConstants::PATH_SEPARATOR + ServiceConstants::EXT_RESOURCE_FILE_PATH +
        ServiceConstants::PATH_SEPARATOR +
        srcFilePath.substr(srcFilePath.rfind(ServiceConstants::PATH_SEPARATOR) + 1);
    return MoveFile(srcFilePath, dstPath, BundleDirScene::MOVE_EXTEND_RESOURCE_FILE_TO_TEMP_DIR, bundleName);
}

ErrCode InstalldHostImpl::MoveExtendResourceFileToInstallDir(const std::string &bundleName,
    const std::string &moduleName, const std::string &tempFileName)
{
    const std::string extendResourceRoot = std::string(Constants::BUNDLE_CODE_DIR) +
        ServiceConstants::PATH_SEPARATOR + bundleName + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::EXT_RESOURCE_FILE_PATH + ServiceConstants::PATH_SEPARATOR;
    // the temp extend resource file is renamed to <moduleName>.hsp
    const std::string srcPath = extendResourceRoot + tempFileName;
    const std::string dstPath = extendResourceRoot + moduleName + ServiceConstants::HSP_FILE_SUFFIX;
    return MoveFile(srcPath, dstPath, BundleDirScene::MOVE_EXTEND_RESOURCE_FILE, bundleName);
}

ErrCode InstalldHostImpl::MoveHspToInstallDir(const std::string &bundleName, const std::string &moduleName,
    uint32_t versionCode, bool isEscape)
{
    // temp hsp path, keep consistent with the target path of MoveSharedHspToCodeDir
    const std::string moduleDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        bundleName + ServiceConstants::PATH_SEPARATOR + HSP_VERSION_PREFIX + std::to_string(versionCode) +
        ServiceConstants::PATH_SEPARATOR + moduleName + ServiceConstants::PATH_SEPARATOR;
    // the hsp is moved from <moduleName>/<moduleName>.hsp to <moduleName>.hsp under the module dir,
    // the escape one is suffixed with the escape suffix
    const std::string srcPath = moduleDir + moduleName + ServiceConstants::PATH_SEPARATOR + moduleName +
        ServiceConstants::HSP_FILE_SUFFIX;
    const std::string dstPath = moduleDir + moduleName +
        (isEscape ? ServiceConstants::HSP_ESCAPE_SUFFIX : "") + ServiceConstants::HSP_FILE_SUFFIX;
    return MoveFile(srcPath, dstPath, BundleDirScene::MOVE_HSP_TO_INSTALL_DIR, bundleName);
}

ErrCode InstalldHostImpl::MoveAbcFileToRealDir(const std::string &bundleName, const std::string &abcRelativePath)
{
    const std::string codeRoot = std::string(Constants::BUNDLE_CODE_DIR) +
        ServiceConstants::PATH_SEPARATOR + bundleName;
    // the abc file is moved from abcs/temp/<abcRelativePath> to abcs/<abcRelativePath>
    const std::string srcPath = codeRoot + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::ABCS_TEMP_DIR_PATH + abcRelativePath;
    const std::string dstPath = codeRoot + ServiceConstants::ABCS_DIR_PATH + abcRelativePath;
    return MoveFile(srcPath, dstPath, BundleDirScene::MOVE_ABC_FILE, bundleName);
}

ErrCode InstalldHostImpl::BackupSandboxDir(int32_t userId, const std::string &sandboxDir)
{
    return ChangeSandboxDirName(userId, sandboxDir, sandboxDir,
        std::string(BACKUP_DIR_PREFIX) + sandboxDir);
}

ErrCode InstalldHostImpl::RecoverSandboxDir(int32_t userId, const std::string &sandboxDir)
{
    return ChangeSandboxDirName(userId, sandboxDir, std::string(BACKUP_DIR_PREFIX) + sandboxDir,
        sandboxDir);
}

ErrCode InstalldHostImpl::DeleteSandboxDir(int32_t userId, const std::string &sandboxDir)
{
    return ChangeSandboxDirName(userId, sandboxDir, sandboxDir,
        std::string(DELETE_DIR_PREFIX) + sandboxDir);
}

ErrCode InstalldHostImpl::DeleteBackupSandboxDir(int32_t userId, const std::string &sandboxDir)
{
    return ChangeSandboxDirName(userId, sandboxDir, std::string(BACKUP_DIR_PREFIX) + sandboxDir,
        std::string(DELETE_DIR_PREFIX) + sandboxDir);
}

ErrCode InstalldHostImpl::CopyAbcFile(const std::string &bundleName, int32_t userId,
    const std::string &abcRelativePath)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) || !InstalldOperator::IsValidUserId(userId) ||
        !InstalldOperator::IsFileNameValid(abcRelativePath)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function CopyAbcFile with invalid param, bundleName: %{public}s, "
            "userId: %{public}d, abcRelativePath: %{private}s",
            bundleName.c_str(), userId, abcRelativePath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    std::string oldPath = InstalldOperator::GetAbcRealPath(bundleName, userId, abcRelativePath);
    std::string newPath = std::string(Constants::BUNDLE_CODE_DIR) +
        ServiceConstants::PATH_SEPARATOR + bundleName + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::ABCS_TEMP_DIR_PATH + abcRelativePath;
    if (!InstalldOperator::IsValidPathByCopyFileScene(oldPath, newPath, BundleDirScene::COPY_ABC_FILE)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function CopyAbcFile with invalid param, oldPath:%{private}s, newPath:%{private}s, "
            "scene:%{public}d",
            oldPath.c_str(), newPath.c_str(), static_cast<int32_t>(BundleDirScene::COPY_ABC_FILE));
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::CopyFileFast(oldPath, newPath)) {
        LOG_E(BMS_TAG_INSTALLD, "Copy file %{private}s to %{private}s failed errno:%{public}d",
            oldPath.c_str(), newPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    if (!OHOS::ChangeModeFile(newPath, mode)) {
        LOG_E(BMS_TAG_INSTALLD, "change mode failed");
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopySharedHsp(const std::string &bundleName, const std::string &moduleName,
    const std::string &sourceHspPath, uint32_t versionCode, const std::string &sourceSignaturePath)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) || !InstalldOperator::IsFileNameValid(moduleName) ||
        !InstalldOperator::IsFileNameValid(sourceHspPath) ||
        !InstalldOperator::IsFileNameValid(sourceSignaturePath) ||
        !InstalldOperator::EndsWith(sourceHspPath, ServiceConstants::HSP_FILE_SUFFIX) ||
        !InstalldOperator::EndsWith(sourceSignaturePath, ServiceConstants::CODE_SIGNATURE_FILE_SUFFIX)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid shared hsp param, bundleName:%{private}s, moduleName:%{private}s, "
            "sourceHspPath:%{private}s, sourceSignaturePath:%{private}s",
            bundleName.c_str(), moduleName.c_str(), sourceHspPath.c_str(), sourceSignaturePath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    std::string newPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName +
        ServiceConstants::PATH_SEPARATOR + HSP_VERSION_PREFIX + std::to_string(versionCode) +
        ServiceConstants::PATH_SEPARATOR + moduleName + ServiceConstants::PATH_SEPARATOR + moduleName +
        ServiceConstants::PATH_SEPARATOR + moduleName + ServiceConstants::HSP_FILE_SUFFIX;
    if (!InstalldOperator::IsValidPathByCopyFileScene(sourceHspPath, newPath, BundleDirScene::COPY_SHARED_HSP)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid path, sourceHspPath:%{private}s, newPath:%{private}s",
            sourceHspPath.c_str(), newPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    const std::string signaturePrefix = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::PATH_SEPARATOR + ServiceConstants::SECURITY_STREAM_INSTALL_PATH +
        ServiceConstants::PATH_SEPARATOR;
    if (sourceSignaturePath.compare(0, signaturePrefix.size(), signaturePrefix) != 0) {
        LOG_E(BMS_TAG_INSTALLD, "invalid source signature path, sourceSignaturePath:%{private}s",
            sourceSignaturePath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::CopyFileFast(sourceHspPath, newPath)) {
        LOG_E(BMS_TAG_INSTALLD, "Copy shared hsp %{private}s to %{private}s failed errno:%{public}d",
            sourceHspPath.c_str(), newPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    if (!OHOS::ChangeModeFile(newPath, mode)) {
        LOG_E(BMS_TAG_INSTALLD, "change mode failed");
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }

#if defined(CODE_SIGNATURE_ENABLE)
    Security::CodeSign::EntryMap entryMap = {{ ServiceConstants::CODE_SIGNATURE_HAP, newPath }};
    ErrCode ret = Security::CodeSign::CodeSignUtils::EnforceCodeSignForApp(entryMap, sourceSignaturePath);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "shared hsp code signature failed due to %{public}d", ret);
        return ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_FAILED;
    }
#endif
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyServiceHsp(const std::string &bundleName, const std::string &moduleName,
    const std::string &sourceHspPath, uint32_t versionCode)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) || !InstalldOperator::IsFileNameValid(moduleName) ||
        !InstalldOperator::IsFileNameValid(sourceHspPath) ||
        !InstalldOperator::EndsWith(sourceHspPath, ServiceConstants::HSP_FILE_SUFFIX)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid service hsp param, bundleName:%{private}s, moduleName:%{private}s, "
            "sourceHspPath:%{private}s",
            bundleName.c_str(), moduleName.c_str(), sourceHspPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (versionCode == 0) {
        LOG_E(BMS_TAG_INSTALLD, "invalid versionCode:%{public}u", versionCode);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    std::string newPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName +
        ServiceConstants::PATH_SEPARATOR + HSP_VERSION_PREFIX + std::to_string(versionCode) +
        ServiceConstants::PATH_SEPARATOR + moduleName + ServiceConstants::PATH_SEPARATOR + moduleName +
        ServiceConstants::HSP_FILE_SUFFIX;
    if (!InstalldOperator::IsValidPathByCopyFileScene(sourceHspPath, newPath, BundleDirScene::COPY_SERVICE_HSP)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid path, sourceHspPath:%{private}s, newPath:%{private}s",
            sourceHspPath.c_str(), newPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::CopyFileFast(sourceHspPath, newPath)) {
        LOG_E(BMS_TAG_INSTALLD, "Copy service hsp %{private}s to %{private}s failed errno:%{public}d",
            sourceHspPath.c_str(), newPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    if (!OHOS::ChangeModeFile(newPath, mode)) {
        LOG_E(BMS_TAG_INSTALLD, "change mode failed");
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopySkillHsp(const std::string &bundleName, const std::string &moduleName,
    const std::string &hspFileName, const std::string &sourceTempDir, bool isUpdate)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) || !InstalldOperator::IsFileNameValid(moduleName) ||
        !InstalldOperator::IsFileNameValid(hspFileName) || !InstalldOperator::IsFileNameValid(sourceTempDir)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid skill hsp param, bundleName:%{private}s, moduleName:%{private}s, "
            "hspFileName:%{private}s, sourceTempDir:%{private}s",
            bundleName.c_str(), moduleName.c_str(), hspFileName.c_str(), sourceTempDir.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    // moduleName and hspFileName are single path components — reject embedded separators.
    // sourceTempDir may contain sub-paths under SECURITY_STREAM_INSTALL_PATH.
    if (moduleName.find(ServiceConstants::PATH_SEPARATOR) != std::string::npos ||
        hspFileName.find(ServiceConstants::PATH_SEPARATOR) != std::string::npos) {
        LOG_E(BMS_TAG_INSTALLD, "moduleName or hspFileName contains path separator");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::EndsWith(hspFileName, ServiceConstants::HSP_FILE_SUFFIX)) {
        LOG_E(BMS_TAG_INSTALLD, "hspFileName does not end with .hsp suffix");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    std::string moduleDirName = moduleName;
    if (isUpdate) {
        moduleDirName += ServiceConstants::SKILL_TEMP_PATH;
    }

    std::string oldPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::SECURITY_STREAM_INSTALL_PATH + ServiceConstants::PATH_SEPARATOR + sourceTempDir +
        ServiceConstants::PATH_SEPARATOR + hspFileName;
    std::string newPath = std::string(Constants::BASE_SKILL_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName +
        ServiceConstants::PATH_SEPARATOR + moduleDirName + ServiceConstants::PATH_SEPARATOR + moduleDirName +
        ServiceConstants::HSP_FILE_SUFFIX;
    if (!InstalldOperator::IsValidPathByCopyFileScene(oldPath, newPath, BundleDirScene::COPY_SKILL_HSP)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid path, oldPath:%{private}s, newPath:%{private}s",
            oldPath.c_str(), newPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::CopyFileFast(oldPath, newPath)) {
        LOG_E(BMS_TAG_INSTALLD, "Copy skill hsp %{private}s to %{private}s failed errno:%{public}d",
            oldPath.c_str(), newPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    if (!OHOS::ChangeModeFile(newPath, mode)) {
        LOG_E(BMS_TAG_INSTALLD, "change mode failed");
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyPgoFile(const std::string &bundleName, const std::string &moduleName,
    const std::string &pgoFileName, const std::string &pgoFileDir, int32_t userId)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) || !InstalldOperator::IsValidUserId(userId) ||
        !InstalldOperator::IsFileNameValid(moduleName) || !InstalldOperator::IsFileNameValid(pgoFileName) ||
        !InstalldOperator::IsFileNameValid(pgoFileDir)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function CopyPgoFile with invalid param, bundleName: %{public}s, moduleName: %{public}s, "
            "pgoFileName: %{private}s, pgoFileDir: %{private}s, userId: %{public}d",
            bundleName.c_str(), moduleName.c_str(), pgoFileName.c_str(), pgoFileDir.c_str(), userId);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    // construct source path: HAP_COPY_PATH/pgo_files/pgoFileDir/pgoFileName
    std::string sourcePath = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::PATH_SEPARATOR + PGO_FILE_PATH +
        ServiceConstants::PATH_SEPARATOR + pgoFileDir +
        ServiceConstants::PATH_SEPARATOR + pgoFileName;
    // construct target path: APP_EL1_PATH/userId/aot_compiler/ark_profile/bundleName/moduleName.ap
    std::string targetPath = std::string(APP_EL1_PATH) + std::to_string(userId) +
        ServiceConstants::PATH_SEPARATOR + ARK_PROFILE_PATH +
        ServiceConstants::PATH_SEPARATOR + bundleName +
        ServiceConstants::PATH_SEPARATOR + moduleName + ServiceConstants::AP_SUFFIX;
    if (!InstalldOperator::IsValidPathByCopyFileScene(
        sourcePath, targetPath, BundleDirScene::COPY_PGO_FILE)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function CopyPgoFile with invalid param, sourcePath:%{private}s, targetPath:%{private}s, "
            "scene:%{public}d",
            sourcePath.c_str(), targetPath.c_str(),
            static_cast<int32_t>(BundleDirScene::COPY_PGO_FILE));
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::CopyFileFast(sourcePath, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "Copy file %{private}s to %{private}s failed errno:%{public}d",
            sourcePath.c_str(), targetPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    if (!OHOS::ChangeModeFile(targetPath, mode)) {
        LOG_E(BMS_TAG_INSTALLD, "change mode failed");
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyPluginHsp(const std::string &hostBundleName, const std::string &bundleName,
    const std::string &moduleName, const std::string &sourceHspPath, const std::string &sourceSignaturePath)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(hostBundleName) || !InstalldOperator::IsFileNameValid(bundleName) ||
        !InstalldOperator::IsFileNameValid(moduleName) || sourceHspPath.empty() || sourceSignaturePath.empty() ||
        !InstalldOperator::IsFileNameValid(sourceHspPath) || !InstalldOperator::IsFileNameValid(sourceSignaturePath) ||
        !InstalldOperator::EndsWith(sourceHspPath, ServiceConstants::HSP_FILE_SUFFIX) ||
        !InstalldOperator::EndsWith(sourceSignaturePath, ServiceConstants::CODE_SIGNATURE_FILE_SUFFIX) ||
        sourceHspPath.find(ServiceConstants::HAP_COPY_PATH) != 0 ||
        sourceHspPath.find(ServiceConstants::SECURITY_STREAM_INSTALL_PATH) == std::string::npos ||
        sourceSignaturePath.find(ServiceConstants::HAP_COPY_PATH) != 0 ||
        sourceSignaturePath.find(ServiceConstants::SECURITY_STREAM_INSTALL_PATH) == std::string::npos) {
        LOG_E(BMS_TAG_INSTALLD, "invalid plugin hsp param, hostBundleName:%{private}s, bundleName:%{private}s, "
            "moduleName:%{private}s, sourceHspPath:%{private}s, sourceSignaturePath:%{private}s",
            hostBundleName.c_str(), bundleName.c_str(), moduleName.c_str(), sourceHspPath.c_str(),
            sourceSignaturePath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    std::string newPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        hostBundleName + ServiceConstants::PATH_SEPARATOR + ServiceConstants::PLUGIN_FILE_PATH +
        ServiceConstants::PATH_SEPARATOR + bundleName + ServiceConstants::PATH_SEPARATOR + moduleName +
        ServiceConstants::HSP_FILE_SUFFIX;
    if (!InstalldOperator::IsValidPathByCopyFileScene(sourceHspPath, newPath, BundleDirScene::COPY_PLUGIN_HSP)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid path, sourceHspPath:%{private}s, newPath:%{private}s",
            sourceHspPath.c_str(), newPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::CopyFileFast(sourceHspPath, newPath)) {
        LOG_E(BMS_TAG_INSTALLD, "Copy plugin hsp %{private}s to %{private}s failed errno:%{public}d",
            sourceHspPath.c_str(), newPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    if (!OHOS::ChangeModeFile(newPath, mode)) {
        LOG_E(BMS_TAG_INSTALLD, "change mode failed");
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }

#if defined(CODE_SIGNATURE_ENABLE)
    Security::CodeSign::EntryMap entryMap = {{ ServiceConstants::CODE_SIGNATURE_HAP, newPath }};
    ErrCode ret = Security::CodeSign::CodeSignUtils::EnforceCodeSignForApp(entryMap, sourceSignaturePath);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "plugin hsp code signature failed due to %{public}d", ret);
        return ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_FAILED;
    }
#endif
    return ERR_OK;
}

ErrCode InstalldHostImpl::Mkdir(const std::string &dir, const int32_t mode, const int32_t uid, const int32_t gid,
    const CreateDirParam &createDirParam)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "Mkdir %{public}s failed for permission denied", dir.c_str());
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    LOG_D(BMS_TAG_INSTALLD, "Mkdir start %{public}s", dir.c_str());
    if (dir.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "Mkdir %{public}s failed for invalid param", dir.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::IsValidPathByMkDirScene(createDirParam.bundleDirScene, createDirParam.bundleName, dir)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function Mkdir with invalid param, scene:%{public}d, bundleName:%{public}s, "
            "dir:%{private}s",
            createDirParam.bundleDirScene, createDirParam.bundleName.c_str(), dir.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::MkOwnerDir(dir, mode, uid, gid)) {
        LOG_E(BMS_TAG_INSTALLD, "Mkdir %{public}s failed errno:%{public}d", dir.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_MKDIR_FAILED;
    }
    if (dir.find(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) == 0) {
        InstalldOperator::RmvDeleteDfx(dir);
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetFileStat(const std::string &file, BundleDirScene scene, FileStat &fileStat)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (!InstalldOperator::IsValidPathByGetFileStatScene(file, scene)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function GetFileStat with invalid param, file: %{private}s, scene: %{public}d", file.c_str(),
            static_cast<int32_t>(scene));
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    LOG_D(BMS_TAG_INSTALLD, "GetFileStat start %{public}s", file.c_str());
    struct stat s;
    if (stat(file.c_str(), &s) != 0) {
        LOG_E(BMS_TAG_INSTALLD, "Stat file(%{public}s) failed", file.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    fileStat.uid = static_cast<int32_t>(s.st_uid);
    fileStat.gid = static_cast<int32_t>(s.st_gid);
    fileStat.lastModifyTime = static_cast<int64_t>(s.st_mtime);
    fileStat.isDir = s.st_mode & S_IFDIR;
    fileStat.mode = static_cast<int32_t>(s.st_mode);
    return ERR_OK;
}

ErrCode InstalldHostImpl::ChangeFileStat(const std::string &file, FileStat &fileStat, BundleDirScene scene)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (!InstalldOperator::IsValidPathByBundleDirScene(scene, file)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function ChangeFileStat with invalid param, file: %{private}s, scene: %{public}d",
            file.c_str(), static_cast<int32_t>(scene));
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    LOG_I(BMS_TAG_INSTALLD, "path: %{public}s, mode: %{public}d, uid: %{public}d, gid: %{public}d",
        file.c_str(), fileStat.mode, fileStat.uid, fileStat.gid);
    std::string filePath = "";
    if (!PathToRealPath(file, filePath)) {
        LOG_E(BMS_TAG_INSTALLD, "not real path: %{public}s", file.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    struct stat s;
    if (stat(filePath.c_str(), &s) != 0) {
        LOG_E(BMS_TAG_INSTALLD, "Stat filePath(%{public}s) failed errno %{public}d", filePath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (fileStat.mode < 0 || fileStat.mode > ServiceConstants::MODE_BASE || fileStat.uid < 0 || fileStat.gid < 0) {
        LOG_E(BMS_TAG_INSTALLD, "ChangeFileStat with invalid param mode:%{public}d, uid:%{public}d, gid:%{public}d",
            fileStat.mode, fileStat.uid, fileStat.gid);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (fileStat.mode != static_cast<int32_t>(s.st_mode)) {
        if (chmod(filePath.c_str(), fileStat.mode) != 0) {
            LOG_E(BMS_TAG_INSTALLD, "ChangeFileStat chmod failed errno %{public}d", errno);
            return ERR_APPEXECFWK_INSTALLD_CHANGE_FILE_STAT_FAILED;
        }
    }
    if (fileStat.uid != static_cast<int32_t>(s.st_uid) || fileStat.gid != static_cast<int32_t>(s.st_gid)) {
        if (chown(filePath.c_str(), fileStat.uid, fileStat.gid) != 0) {
            LOG_E(BMS_TAG_INSTALLD, "ChangeFileStat chown failed errno %{public}d", errno);
            return ERR_APPEXECFWK_INSTALLD_CHANGE_FILE_STAT_FAILED;
        }
    }

    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyHapToInstallPath(const CopyHapToInstallPathParam &param)
{
    LOG_D(BMS_TAG_INSTALLD, "CopyHapToInstallPath param: %{public}s", param.ToString().c_str());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    std::string targetPath;
    std::string signatureFilePath;
    if (!InstalldOperator::BuildHapToInstallPath(param, targetPath, signatureFilePath)) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::CopyFileFast(param.srcHapPath, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "Copy file %{private}s to %{private}s failed errno:%{public}d",
            param.srcHapPath.c_str(), targetPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    if (!OHOS::ChangeModeFile(targetPath, mode)) {
        LOG_E(BMS_TAG_INSTALLD, "change mode failed");
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }

    if (signatureFilePath.empty()) {
        LOG_D(BMS_TAG_INSTALLD, "signature file path is empty and no need to process code signature");
        return ERR_OK;
    }

#if defined(CODE_SIGNATURE_ENABLE)
    Security::CodeSign::EntryMap entryMap = {{ ServiceConstants::CODE_SIGNATURE_HAP, targetPath }};
    ErrCode ret = Security::CodeSign::CodeSignUtils::EnforceCodeSignForApp(entryMap, signatureFilePath);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "hap or hsp code signature failed due to %{public}d", ret);
        return ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_FAILED;
    }
#endif
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractDiffFiles(const std::string &filePath, const std::string &targetPath,
    const std::string &cpuAbi)
{
    if (filePath.empty() || targetPath.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function ExtractDiffFiles with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (!InstalldOperator::IsValidPathByExtractDiffFiles(filePath, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function ExtractDiffFiles with invalid param, filePath: %{private}s, targetPath: %{private}s",
            filePath.c_str(), targetPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::ExtractDiffFiles(filePath, targetPath, cpuAbi)) {
        LOG_E(BMS_TAG_INSTALLD, "fail to ExtractDiffFiles errno:%{public}d", errno);
        return ERR_BUNDLEMANAGER_QUICK_FIX_EXTRACT_DIFF_FILES_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ApplyDiffPatch(const std::string &oldSoPath, const std::string &diffFilePath,
    const std::string &newSoPath, int32_t uid)
{
    if (oldSoPath.empty() || diffFilePath.empty() || newSoPath.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function ExtractDiffFiles with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if  (!InstalldOperator::IsValidPathByApplyDiffPatch(oldSoPath, diffFilePath, newSoPath)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function ApplyDiffPatch with invalid param, oldSoPath: %{private}s, diffFilePath: "
            "%{private}s, newSoPath: %{private}s",
            oldSoPath.c_str(), diffFilePath.c_str(), newSoPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::ApplyDiffPatch(oldSoPath, diffFilePath, newSoPath, uid)) {
        LOG_E(BMS_TAG_INSTALLD, "fail to ApplyDiffPatch errno:%{public}d", errno);
        return ERR_BUNDLEMANAGER_QUICK_FIX_APPLY_DIFF_PATCH_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::IsExistDir(const std::string &dir, bool &isExist)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    isExist = InstalldOperator::IsExistDir(dir);
    return ERR_OK;
}

ErrCode InstalldHostImpl::IsExistFile(const std::string &path, bool &isExist)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    isExist = InstalldOperator::IsExistFile(path);
    return ERR_OK;
}

ErrCode InstalldHostImpl::IsExistApFile(const std::string &path, bool &isExist)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    isExist = InstalldOperator::IsExistApFile(path);
    return ERR_OK;
}

ErrCode InstalldHostImpl::IsDirEmpty(const std::string &dir, bool &isDirEmpty)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    isDirEmpty = InstalldOperator::IsDirEmpty(dir);
    return ERR_OK;
}

ErrCode InstalldHostImpl::ObtainQuickFixFileDir(const std::string &dir, std::vector<std::string> &dirVec)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidPathByBundleDirScene(BundleDirScene::OBTAIN_QUICK_FIX_FILE_DIR, dir)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function ObtainQuickFixFileDir with invalid param, dir: %{private}s",
            dir.c_str());
        return ERR_OK;
    }
    InstalldOperator::ObtainQuickFixFileDir(dir, dirVec);
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyFiles(const std::string &sourceDir, const std::string &destinationDir,
    const std::string &bundleName, BundleDirScene scene)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (!InstalldOperator::IsValidBundleName(bundleName) ||
        !InstalldOperator::IsValidPathByCopyFilesScene(sourceDir, destinationDir, bundleName, scene)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function CopyFiles with invalid param, sourceDir: %{private}s, destinationDir: %{private}s, "
            "bundleName: %{public}s, scene: %{public}d",
            sourceDir.c_str(), destinationDir.c_str(), bundleName.c_str(), static_cast<int32_t>(scene));
        return ERR_OK;
    }

    InstalldOperator::CopyFiles(sourceDir, destinationDir);
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyHqfFile(const std::string &bundleName, const std::string &moduleName,
    const std::string &hqfSourceRelativePath, uint32_t versionCode, const QuickFixTargetParam &targetParam)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) || !IsValidPathComponent(moduleName) ||
        !IsValidRelativePath(hqfSourceRelativePath) ||
        !InstalldOperator::EndsWith(hqfSourceRelativePath, ServiceConstants::QUICK_FIX_FILE_SUFFIX)) {
        LOG_E(BMS_TAG_INSTALLD, "CopyHqfFile invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    const std::string sourceRoot = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::PATH_SEPARATOR + ServiceConstants::SECURITY_QUICK_FIX_PATH +
        ServiceConstants::PATH_SEPARATOR;
    std::string sourcePath;
    if (!BuildPathInRoot(sourceRoot, hqfSourceRelativePath, sourcePath)) {
        LOG_E(BMS_TAG_INSTALLD, "CopyHqfFile source path is invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    const std::string targetRoot = BuildBundleRoot(Constants::BUNDLE_CODE_DIR, bundleName);
    std::string targetDir;
    if (!BuildQuickFixTargetDir(bundleName, versionCode, targetParam, targetDir)) {
        LOG_E(BMS_TAG_INSTALLD, "CopyHqfFile target param is invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    const std::string targetPath = targetDir + ServiceConstants::PATH_SEPARATOR + moduleName +
        ServiceConstants::QUICK_FIX_FILE_SUFFIX;
    if (!IsPathInRoot(targetRoot, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "CopyHqfFile target path is invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::CopyFileWithMode(sourcePath, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "CopyHqfFile failed, errno:%{public}d", errno);
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyExtendResourceFile(const std::string &bundleName, const std::string &moduleName)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) || !IsValidPathComponent(moduleName)) {
        LOG_E(BMS_TAG_INSTALLD, "CopyExtendResourceFile invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    const std::string sourceRoot = BuildBundleRoot(Constants::BUNDLE_CODE_DIR, bundleName) +
        ServiceConstants::EXT_RESOURCE_FILE_PATH + ServiceConstants::PATH_SEPARATOR;
    if (!InstalldOperator::IsExistDir(sourceRoot)) {
        LOG_W(BMS_TAG_INSTALLD, "CopyExtendResourceFile source directory does not exist");
        return ERR_OK;
    }
    const std::string fileName = moduleName + ServiceConstants::HSP_FILE_SUFFIX;
    const std::string sourcePath = sourceRoot + fileName;
    const std::string targetBundleName = std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) + bundleName;
    const std::string targetRoot = BuildBundleRoot(Constants::BUNDLE_CODE_DIR, targetBundleName) +
        ServiceConstants::EXT_RESOURCE_FILE_PATH + ServiceConstants::PATH_SEPARATOR;
    const std::string targetPath = targetRoot + fileName;
    if (!IsPathInRoot(sourceRoot, sourcePath) || !IsPathInRoot(targetRoot, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "CopyExtendResourceFile path is invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::IsExistDir(targetRoot) && !InstalldOperator::MkRecursiveDir(targetRoot, true)) {
        LOG_E(BMS_TAG_INSTALLD, "CopyExtendResourceFile create target directory failed, errno:%{public}d", errno);
        return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
    }
    if (!InstalldOperator::CopyFileWithMode(sourcePath, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "CopyExtendResourceFile failed, errno:%{public}d", errno);
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyExtendProfileFile(
    const std::string &bundleName, const std::string &profileSourceRelativePath, bool isUpdate)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    const std::string sourcePrefix = std::string(ServiceConstants::EXT_PROFILE) +
        ServiceConstants::PATH_SEPARATOR;
    if (!InstalldOperator::IsValidBundleName(bundleName) || !IsValidRelativePath(profileSourceRelativePath) ||
        profileSourceRelativePath.compare(0, sourcePrefix.size(), sourcePrefix) != 0) {
        LOG_E(BMS_TAG_INSTALLD, "CopyExtendProfileFile invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    const std::string sourceRoot = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::PATH_SEPARATOR + sourcePrefix;
    std::string sourcePath;
    if (!BuildPathInRoot(sourceRoot, profileSourceRelativePath.substr(sourcePrefix.size()), sourcePath)) {
        LOG_E(BMS_TAG_INSTALLD, "CopyExtendProfileFile source path is invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    const std::string targetBundleName = isUpdate ?
        std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) + bundleName : bundleName;
    const std::string targetRoot = BuildBundleRoot(Constants::BUNDLE_CODE_DIR, targetBundleName) +
        ServiceConstants::EXT_PROFILE + ServiceConstants::PATH_SEPARATOR;
    const std::string targetPath = targetRoot + ServiceConstants::MANIFEST_JSON;
    if (!IsPathInRoot(targetRoot, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "CopyExtendProfileFile path is invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::CopyFileWithMode(sourcePath, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "CopyExtendProfileFile failed, errno:%{public}d", errno);
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    return ERR_OK;
}


ErrCode InstalldHostImpl::GetNativeLibraryFileNames(const std::string &filePath, const std::string &cpuAbi,
    std::vector<std::string> &fileNames)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (filePath.empty() || !InstalldOperator::IsValidPathByGetNativeLibraryFileNames(filePath)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function GetNativeLibraryFileNames with invalid param, filePath: %{private}s",
            filePath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    InstalldOperator::GetNativeLibraryFileNames(filePath, cpuAbi, fileNames);
    return ERR_OK;
}

namespace {
// SPM provision helper (defined near its main consumer QueryProvisionInfoBySessionId):
// forward declared here because VerifyCodeSignature* runs earlier in this file;
// all unnamed namespace definitions in one translation unit denote the same namespace.
void FillCodeSignParamFromProvision(const SessionProvisionInfo &info, CodeSignatureParam &param);
} // namespace

ErrCode InstalldHostImpl::VerifyCodeSignature(const CodeSignatureParam &codeSignatureParam)
{
    LOG_D(BMS_TAG_INSTALLD, "start to process the code signature for so files");
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    // SPM: under sessionId != 0 the security fields are re-assembled from the
    // provision cached in the access token service for this session.
    CodeSignatureParam localParam = codeSignatureParam;
    SessionProvisionInfo spmProvisionInfo;
    ErrCode queryRet = QueryProvisionInfoBySessionId(codeSignatureParam.sessionId,
        codeSignatureParam.bundleName, spmProvisionInfo);
    if (queryRet != ERR_OK) {
        return queryRet;
    }
    FillCodeSignParamFromProvision(spmProvisionInfo, localParam);
    // The stringified param carries the appIdentifier: keep the private
    // annotation consistent with the direct appIdentifier log below.
    LOG_D(BMS_TAG_INSTALLD, "code sign param is %{private}s", localParam.ToString().c_str());
    if (!InstalldOperator::IsValidBundleName(localParam.bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function VerifyCodeSignature with invalid bundleName");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::IsFileNameValid(localParam.modulePath)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function VerifyCodeSignature with invalid modulePath");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!localParam.targetSoPath.empty() &&
        !InstalldOperator::IsValidPathByBundleDirScene(
            BundleDirScene::VERIFY_CODE_SIGNATURE, localParam.targetSoPath)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function VerifyCodeSignature with invalid targetSoPath prefix");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (localParam.profileBlockLength >= ServiceConstants::MAX_PROFILE_BLOCK_LENGTH) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function VerifyCodeSignature with invalid profileBlockLength: %{public}u",
            localParam.profileBlockLength);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    ErrCode ret = InstalldOperator::VerifyCodeSignature(localParam);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "verify code signature failed: %{public}d", ret);
        return ret;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::CheckEncryption(const CheckEncryptionParam &checkEncryptionParam, bool &isEncryption)
{
    LOG_D(BMS_TAG_INSTALLD, "start to process check encryption");
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (!InstalldOperator::IsValidBundleName(checkEncryptionParam.bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function CheckEncryption with invalid bundleName");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (checkEncryptionParam.modulePath.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function CheckEncryption with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::IsFileNameValid(checkEncryptionParam.modulePath)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function CheckEncryption with invalid modulePath");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::IsValidAppIdentifier(checkEncryptionParam.appIdentifier)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function CheckEncryption with invalid appIdentifier");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    auto ret = InstalldOperator::CheckEncryption(checkEncryptionParam, isEncryption);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "check encryption failed due to %{public}d", ret);
        return ret;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::MoveFiles(const std::string &srcDir, const std::string &desDir,
    const std::string &bundleName, BundleDirScene scene)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (srcDir.empty() || desDir.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function MoveFiles with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::IsValidBundleName(bundleName) ||
        !InstalldOperator::IsValidPathByMoveFilesScene(srcDir, desDir, bundleName, scene)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function MoveFiles with invalid param, srcDir: %{private}s, desDir: %{private}s, bundleName: "
            "%{public}s, scene: %{public}d",
            srcDir.c_str(), desDir.c_str(), bundleName.c_str(), static_cast<int32_t>(scene));
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::MoveFiles(srcDir, desDir)) {
        LOG_E(BMS_TAG_INSTALLD, "move files failed errno:%{public}d", errno);
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::MoveModuleSoFilesToRealPath(const std::string &bundleName, uint32_t versionCode,
    const std::string &moduleName, const std::string &nativeLibraryPath)
{
    // Both dirs are built here rather than passed from foundation process:
    // {BUNDLE_CODE_DIR}/{bundleName}/v{versionCode}/
    std::string versionDir = std::string(Constants::BUNDLE_CODE_DIR) +
        ServiceConstants::PATH_SEPARATOR + bundleName +
        ServiceConstants::PATH_SEPARATOR + HSP_VERSION_PREFIX + std::to_string(versionCode);
    std::string tempSoPath = versionDir + ServiceConstants::PATH_SEPARATOR +
        InstalldOperator::ObtainTempSoPath(moduleName, nativeLibraryPath);
    std::string realSoPath = versionDir + ServiceConstants::PATH_SEPARATOR + nativeLibraryPath +
        ServiceConstants::PATH_SEPARATOR;
    return MoveFiles(tempSoPath, realSoPath, bundleName, BundleDirScene::MOVE_SO_TO_REAL_PATH);
}

ErrCode InstalldHostImpl::MoveHapSoFilesToRealPath(const std::string &bundleName, const std::string &moduleName,
    const std::string &nativeLibraryPath, bool isBundleUpdate, bool needDeleteOldLibraryPath)
{
    // Both dirs are built here rather than passed from foundation process:
    // {BUNDLE_CODE_DIR}/{bundleName or +new-{bundleName}}/
    std::string bundleCodePathName = isBundleUpdate ?
        (std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) + bundleName) : bundleName;
    std::string bundleCodeDir = std::string(Constants::BUNDLE_CODE_DIR) +
        ServiceConstants::PATH_SEPARATOR + bundleCodePathName + ServiceConstants::PATH_SEPARATOR;
    std::string tempSoDir = bundleCodeDir + moduleName + ServiceConstants::TMP_SUFFIX +
        ServiceConstants::PATH_SEPARATOR + nativeLibraryPath;
    std::string realSoDir = bundleCodeDir +
        (needDeleteOldLibraryPath ? ServiceConstants::LIBS_TMP_DIR : nativeLibraryPath);
    return MoveFiles(tempSoDir, realSoDir, bundleName, BundleDirScene::MOVE_SO_TO_REAL_PATH);
}

ErrCode InstalldHostImpl::ExtractDriverSoFiles(const std::string &srcPath,
    const std::unordered_multimap<std::string, std::string> &dirMap)
{
    LOG_D(BMS_TAG_INSTALLD, "start to copy driver so files");
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (dirMap.empty() || !InstalldOperator::IsValidPathByBundleDirScene(BundleDirScene::EXTRACT_DRIVER_SO_FILES,
        srcPath)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function ExtractDriverSoFiles with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    for (const auto &iter : dirMap) {
        if (!InstalldOperator::IsFileNameValid(iter.first) || !InstalldOperator::IsFileNameValid(iter.second)) {
            LOG_E(BMS_TAG_INSTALLD, "invalid param in dirMap");
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
    }

    if (!InstalldOperator::ExtractDriverSoFiles(srcPath, dirMap)) {
        LOG_E(BMS_TAG_INSTALLD, "copy driver so files failed errno:%{public}d", errno);
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractDriverKoFiles(const ExtractParam &extractParam,
    const std::unordered_multimap<std::string, std::string> &dirMap)
{
    LOG_D(BMS_TAG_INSTALLD, "start to extract driver raw files from HAP");
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    for (const auto &iter : dirMap) {
        if (!InstalldOperator::IsFileNameValid(iter.first) || !InstalldOperator::IsFileNameValid(iter.second)) {
            LOG_E(BMS_TAG_INSTALLD, "invalid param in dirMap");
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
    }

    if (!InstalldOperator::ExtractDriverKoFiles(extractParam, dirMap)) {
        LOG_E(BMS_TAG_INSTALLD, "extract driver raw files failed errno:%{public}d", errno);
        return ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractEncryptedSoFiles(const std::string &hapPath, const std::string &realSoFilesPath,
    const std::string &cpuAbi, const std::string &tmpSoPath, int32_t uid)
{
    LOG_D(BMS_TAG_INSTALLD, "start to obtain decoded so files");
#if defined(CODE_ENCRYPTION_ENABLE)
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (hapPath.empty() || tmpSoPath.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "hapPath %{public}s or tmpSoPath %{public}s is empty",
            hapPath.c_str(), tmpSoPath.c_str());
        return ERR_BUNDLEMANAGER_QUICK_FIX_INVALID_PATH;
    }

    if (!InstalldOperator::IsValidPathByExtractEncryptedSoFiles(hapPath, realSoFilesPath, tmpSoPath)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function ExtractEncryptedSoFiles with invalid param, hapPath: %{private}s, realSoFilesPath: "
            "%{private}s, tmpSoPath: %{private}s",
            hapPath.c_str(), realSoFilesPath.c_str(), tmpSoPath.c_str());
        return ERR_BUNDLEMANAGER_QUICK_FIX_INVALID_PATH;
    }
    if (realSoFilesPath.empty()) {
        /* obtain the decoded so files from hapPath*/
        return InstalldOperator::ExtractSoFilesToTmpHapPath(hapPath, cpuAbi, tmpSoPath, uid);
    } else {
        /* obtain the decoded so files from realSoFilesPath*/
        return InstalldOperator::ExtractSoFilesToTmpSoPath(hapPath, realSoFilesPath, cpuAbi, tmpSoPath, uid);
    }
#else
    LOG_D(BMS_TAG_INSTALLD, "code encryption is not supported");
    return ERR_BUNDLEMANAGER_QUICK_FIX_NOT_SUPPORT_CODE_ENCRYPTION;
#endif
}

#if defined(CODE_SIGNATURE_ENABLE)
ErrCode InstalldHostImpl::PrepareEntryMap(const CodeSignatureParam &codeSignatureParam,
    Security::CodeSign::EntryMap &entryMap)
{
    LOG_D(BMS_TAG_INSTALLD, "PrepareEntryMap target so path is %{public}s", codeSignatureParam.targetSoPath.c_str());
    if (codeSignatureParam.modulePath.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "real path of the installed hap is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (codeSignatureParam.targetSoPath.empty()) {
        LOG_W(BMS_TAG_INSTALLD, "target so path is empty");
        return ERR_OK;
    }
    std::vector<std::string> fileNames;
    if (!InstalldOperator::GetNativeLibraryFileNames(
        codeSignatureParam.modulePath, codeSignatureParam.cpuAbi, fileNames)) {
        LOG_E(BMS_TAG_INSTALLD, "get native library file names failed");
        return ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_FAILED;
    }
    const std::string prefix = ServiceConstants::LIBS + codeSignatureParam.cpuAbi + ServiceConstants::PATH_SEPARATOR;
    for (const auto &fileName : fileNames) {
        std::string entryName = prefix + fileName;
        std::string path = codeSignatureParam.targetSoPath;
        if (path.back() != ServiceConstants::FILE_SEPARATOR_CHAR) {
            path += ServiceConstants::FILE_SEPARATOR_CHAR;
        }
        entryMap.emplace(entryName, path + fileName);
        LOG_D(BMS_TAG_INSTALLD, "entryMap add soEntry %{public}s: %{public}s",
            entryName.c_str(), (path + fileName).c_str());
    }
    return ERR_OK;
}
#endif

ErrCode InstalldHostImpl::VerifyCodeSignatureForHap(const CodeSignatureParam &codeSignatureParam)
{
#if defined(CODE_SIGNATURE_ENABLE)
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    // SPM: under sessionId != 0 the security fields are re-assembled from the provision
    // cached in the access token service for this session (after the permission gate).
    CodeSignatureParam localParam = codeSignatureParam;
    SessionProvisionInfo spmProvisionInfo;
    ErrCode queryRet = QueryProvisionInfoBySessionId(codeSignatureParam.sessionId,
        codeSignatureParam.bundleName, spmProvisionInfo);
    if (queryRet != ERR_OK) {
        return queryRet;
    }
    FillCodeSignParamFromProvision(spmProvisionInfo, localParam);
    // The stringified param carries the appIdentifier: keep the private
    // annotation consistent with the direct appIdentifier log below.
    LOG_D(BMS_TAG_INSTALLD, "code sign param is %{private}s", localParam.ToString().c_str());
    ErrCode ret = ERR_OK;
    if (localParam.isCompileSdkOpenHarmony && !Security::CodeSign::CodeSignUtils::IsSupportOHCodeSign()) {
        LOG_D(BMS_TAG_INSTALLD, "code signature is not supported");
        return ret;
    }
    Security::CodeSign::EntryMap entryMap;
    if ((ret = PrepareEntryMap(localParam, entryMap)) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "prepare entry map failed");
        return ret;
    }
    uint32_t codeSignFlag = 0;
    if (!localParam.isCompressNativeLibrary) {
        codeSignFlag |= Security::CodeSign::CodeSignInfoFlag::IS_UNCOMPRESSED_NATIVE_LIBS;
    }
    if (localParam.isEnterpriseResigned) {
        codeSignFlag |= Security::CodeSign::CodeSignInfoFlag::IS_ENTERPRISE_RESIGN;
    }
    if (localParam.isDeveloperDistribution) {
        codeSignFlag |= Security::CodeSign::CodeSignInfoFlag::IS_LOCAL_HSP_PLUGIN;
    }
    if (localParam.isSideloadApp) {
        codeSignFlag |= Security::CodeSign::CodeSignInfoFlag::IS_SIDE_LOADING_APP;
        LOG_D(BMS_TAG_INSTALLD, "codeSignFlag add IS_SIDE_LOADING_APP");
    }
    if (localParam.signatureFileDir.empty()) {
        std::shared_ptr<CodeSignHelper> codeSignHelper = std::make_shared<CodeSignHelper>();
        Security::CodeSign::FileType fileType = localParam.isPreInstalledBundle ?
            FILE_ENTRY_ONLY : FILE_ALL;
        if (localParam.profileBlockLength >= static_cast<uint32_t>(
            ServiceConstants::MAX_PROFILE_BLOCK_LENGTH)) {
            // Mirror the VerifyCodeSignature bound: a parcel may claim a huge
            // length while the block pointer is null (>= MAX skips the buffer
            // read on deserialization) — reject before the CopyFrom below.
            LOG_E(BMS_TAG_INSTALLD, "profileBlockLength is invalid: %{public}u",
                localParam.profileBlockLength);
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
        if (localParam.isEnterpriseBundle) {
            LOG_D(BMS_TAG_INSTALLD, "Verify code signature for enterprise bundle");
            Security::CodeSign::ByteBuffer byteBuffer;
            byteBuffer.CopyFrom(reinterpret_cast<const uint8_t *>(localParam.profileBlock.get()),
                localParam.profileBlockLength);
            ret = codeSignHelper->EnforceCodeSignForAppWithOwnerId(
                localParam.modulePath, entryMap, fileType, byteBuffer, codeSignFlag);
        } else if (localParam.isInternaltestingBundle) {
            LOG_D(BMS_TAG_INSTALLD, "Verify code signature for internaltesting bundle");
            Security::CodeSign::ByteBuffer byteBuffer;
            byteBuffer.CopyFrom(reinterpret_cast<const uint8_t *>(localParam.profileBlock.get()),
                localParam.profileBlockLength);
            ret = codeSignHelper->EnforceCodeSignForAppWithOwnerId(
                localParam.modulePath, entryMap, fileType, byteBuffer, codeSignFlag);
        } else if (localParam.isPlugin) {
            LOG_D(BMS_TAG_INSTALLD, "Verify code signature for plugin");
            std::string pluginId;
            InstalldOperator::ObtainSignInfoForPlugin(localParam.modulePath, pluginId);
            ret = codeSignHelper->EnforceCodeSignForAppWithPluginId(localParam.appIdentifier,
                pluginId, localParam.modulePath, entryMap, fileType, codeSignFlag);
        } else {
            LOG_D(BMS_TAG_INSTALLD, "Verify code signature for non-enterprise bundle");
            ret = codeSignHelper->EnforceCodeSignForApp(
                localParam.modulePath, entryMap, fileType, codeSignFlag);
        }
        LOG_NOFUNC_I(BMS_TAG_INSTALLD, "Verify code signature %{public}s", localParam.modulePath.c_str());
    } else {
        LOG_D(BMS_TAG_INSTALLD, "Verify code signature with: %{public}s", localParam.signatureFileDir.c_str());
        ret = Security::CodeSign::CodeSignUtils::EnforceCodeSignForApp(entryMap, localParam.signatureFileDir);
    }
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "hap or hsp code signature failed due to %{public}d", ret);
        if (CODE_SIGNATURE_ERR_MAP.find(ret) != CODE_SIGNATURE_ERR_MAP.end()) {
            return CODE_SIGNATURE_ERR_MAP.at(ret);
        }
        return ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_FAILED;
    }
#else
    LOG_W(BMS_TAG_INSTALLD, "code signature feature is not supported");
#endif
    return ERR_OK;
}

ErrCode InstalldHostImpl::DeliverySignProfile(const std::string &bundleName, int32_t profileBlockLength,
    const unsigned char *profileBlock, int32_t sessionId)
{
#if defined(CODE_SIGNATURE_ENABLE)
    LOG_I(BMS_TAG_INSTALLD, "start");
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (!InstalldOperator::IsValidBundleName(bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function DeliverySignProfile with invalid bundleName");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (sessionId != 0) {
        // SPM: fetch the profile block from the provision cached in the access
        // token service for this session instead of the IPC payload.
        SessionProvisionInfo spmProvisionInfo;
        ErrCode queryRet = QueryProvisionInfoBySessionId(sessionId, bundleName, spmProvisionInfo);
        if (queryRet != ERR_OK) {
            return queryRet;
        }
        if (spmProvisionInfo.profileBlockLength == 0 || spmProvisionInfo.profileBlock == nullptr) {
            LOG_E(BMS_TAG_INSTALLD, "session %{public}d has no profile block to deliver", sessionId);
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
        if (spmProvisionInfo.profileBlockLength >= static_cast<uint32_t>(
            ServiceConstants::MAX_PROFILE_BLOCK_LENGTH)) {
            // Same bound as the legacy branch below: an AT-returned oversized
            // block is a contract anomaly, fail closed instead of allocating.
            LOG_E(BMS_TAG_INSTALLD, "session %{public}d profile block too large: %{public}u",
                sessionId, spmProvisionInfo.profileBlockLength);
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
        Security::CodeSign::ByteBuffer spmBuffer;
        spmBuffer.CopyFrom(spmProvisionInfo.profileBlock.get(), spmProvisionInfo.profileBlockLength);
        std::string deliveryName = spmProvisionInfo.bundleName.empty() ? bundleName
            : spmProvisionInfo.bundleName;
        ErrCode spmRet = Security::CodeSign::CodeSignUtils::EnableKeyInProfile(deliveryName, spmBuffer);
        if (spmRet != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLD, "delivery code sign profile failed due to error %{public}d", spmRet);
            return ERR_BUNDLE_MANAGER_CODE_SIGNATURE_DELIVERY_FILE_FAILED;
        }
        return ERR_OK;
    }

    if (profileBlockLength <= 0 || profileBlockLength >= ServiceConstants::MAX_PROFILE_BLOCK_LENGTH) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function DeliverySignProfile with invalid profileBlockLength: %{public}d",
            profileBlockLength);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (profileBlock == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function DeliverySignProfile with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    LOG_D(BMS_TAG_INSTALLD, "delivery profile of bundle %{public}s and profile size is %{public}d", bundleName.c_str(),
        profileBlockLength);
    Security::CodeSign::ByteBuffer byteBuffer;
    byteBuffer.CopyFrom(reinterpret_cast<const uint8_t *>(profileBlock), profileBlockLength);
    ErrCode ret = Security::CodeSign::CodeSignUtils::EnableKeyInProfile(bundleName, byteBuffer);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "delivery code sign profile failed due to error %{public}d", ret);
        return ERR_BUNDLE_MANAGER_CODE_SIGNATURE_DELIVERY_FILE_FAILED;
    }
    LOG_I(BMS_TAG_INSTALLD, "end");
#else
    LOG_W(BMS_TAG_INSTALLD, "code signature feature is not supported");
#endif
    return ERR_OK;
}

ErrCode InstalldHostImpl::AddCertAndEnableKey(const std::string &certPath, const std::string &certContent)
{
    LOG_I(BMS_TAG_INSTALLD, "start");
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidCertPath(certPath)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function AddCertAndEnableKey with invalid param, certPath: %{private}s",
            certPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::WriteCertToFile(certPath, certContent)) {
        LOG_E(BMS_TAG_INSTALLD, "write cert to file failed");
        return ERR_APPEXECFWK_ENTERPRISE_CERT_WRITE_CERT_FAILED;
    }
#if defined(CODE_SIGNATURE_ENABLE)
    LOG_D(BMS_TAG_INSTALLD, "cert size is %{public}u", static_cast<unsigned int>(certContent.length()));
    Security::CodeSign::ByteBuffer byteBuffer;
    byteBuffer.CopyFrom(reinterpret_cast<const uint8_t *>(certContent.c_str()), certContent.length());
    ErrCode ret = Security::CodeSign::CodeSignUtils::EnableKeyForEnterpriseResign(byteBuffer);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "failed due to error %{public}d", ret);
        InstalldOperator::DeleteDir(certPath);
        return ERR_APPEXECFWK_ENTERPRISE_CERT_ENABLE_KEY_ERROR;
    }
#else
    LOG_W(BMS_TAG_INSTALLD, "code signature feature is not supported");
#endif
    LOG_I(BMS_TAG_INSTALLD, "end");
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetEnterpriseCertInfo(const std::string &certPath, EnterpriseCertInfo &certInfo)
{
    LOG_I(BMS_TAG_INSTALLD, "start");
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidCertPath(certPath)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid cert path: %{private}s", certPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    size_t pos = certPath.find_last_of('/');
    if (pos != std::string::npos) {
        certInfo.certAlias = certPath.substr(pos + 1);
    }
    std::string subjectOrg;
    int64_t notAfter = 0;
    ErrCode parseRet = InstalldOperator::ParseEnterpriseCertFile(certPath, subjectOrg, notAfter);
    if (parseRet != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLD, "read or parse cert failed: %{private}s, err: %{public}d",
            certPath.c_str(), parseRet);
        return ERR_APPEXECFWK_ENTERPRISE_CERT_READ_CERT_FAILED;
    }
    certInfo.enterpriseName = subjectOrg;
    certInfo.notAfter = notAfter;
    LOG_I(BMS_TAG_INSTALLD, "end");
    return ERR_OK;
}

ErrCode InstalldHostImpl::RemoveSignProfile(const std::string &bundleName)
{
    LOG_D(BMS_TAG_INSTALLD, "start to remove sign profile");
#if defined(CODE_SIGNATURE_ENABLE)
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (!InstalldOperator::IsValidBundleName(bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function RemoveSignProfile with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    ErrCode ret = Security::CodeSign::CodeSignUtils::RemoveKeyInProfile(bundleName);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "remove code sign profile failed due to error %{public}d", ret);
        return ERR_BUNDLE_MANAGER_CODE_SIGNATURE_REMOVE_FILE_FAILED;
    }
#else
    LOG_W(BMS_TAG_INSTALLD, "code signature feature is not supported");
#endif
    return ERR_OK;
}

bool InstalldHostImpl::CheckPathValid(const std::string &path, const std::string &prefix)
{
    if (path.empty()) {
        return true;
    }
    if (path.find(ServiceConstants::RELATIVE_PATH) != std::string::npos) {
        LOG_E(BMS_TAG_INSTALLD, "path(%{public}s) contain relevant path", path.c_str());
        return false;
    }
    if (path.find(prefix) == std::string::npos) {
        LOG_E(BMS_TAG_INSTALLD, "prefix(%{public}s) cannot be found", prefix.c_str());
        return false;
    }
    return true;
}

ErrCode InstalldHostImpl::SetEncryptionPolicy(const EncryptionParam &encryptionParam, std::string &keyId)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "permission denied");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidUid(encryptionParam.uid)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid encryptionParam.uid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if ((encryptionParam.encryptionDirType == EncryptionDirType::APP) &&
        !InstalldOperator::IsValidBundleName(encryptionParam.bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid encryptionParam.bundleName");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if ((encryptionParam.encryptionDirType == EncryptionDirType::GROUP) &&
        !InstalldOperator::IsFileNameValid(encryptionParam.groupId)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid encryptionParam.groupId");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::GenerateKeyIdAndSetPolicy(encryptionParam, keyId)) {
        LOG_E(BMS_TAG_INSTALLD, "EncryptionPaths fail");
        return ERR_APPEXECFWK_INSTALLD_GENERATE_KEY_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::DeleteEncryptionKeyId(const EncryptionParam &encryptionParam)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "permission denied");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidUserId(encryptionParam.userId)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid encryptionParam.userId");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if ((encryptionParam.encryptionDirType == EncryptionDirType::APP) &&
        !InstalldOperator::IsValidBundleName(encryptionParam.bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid encryptionParam.bundleName");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if ((encryptionParam.encryptionDirType == EncryptionDirType::GROUP) &&
        !InstalldOperator::IsFileNameValid(encryptionParam.groupId)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid encryptionParam.groupId");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::DeleteKeyId(encryptionParam)) {
        LOG_E(BMS_TAG_INSTALLD, "EncryptionPaths fail");
        return ERR_APPEXECFWK_INSTALLD_DELETE_KEY_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::RemoveExtensionDir(int32_t userId, const std::vector<std::string> &extensionBundleDirs)
{
    LOG_I(BMS_TAG_INSTALLD, "RemoveExtensionDir userId: %{public}d, extensionBundleDir size: %{public}zu",
        userId, extensionBundleDirs.size());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidUserId(userId)) {
        LOG_E(BMS_TAG_INSTALLD, "RemoveExtensionDir userId %{public}d out of range [0, 10000]", userId);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (extensionBundleDirs.empty() || extensionBundleDirs.size() > MAX_EXTENSION_DIR_COUNT) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function RemoveExtensionDir with invalid size: %{public}zu",
            extensionBundleDirs.size());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    for (const std::string &extensionBundleDir : extensionBundleDirs) {
        if (extensionBundleDir.empty()) {
            LOG_E(BMS_TAG_INSTALLD, "RemoveExtensionDir failed for param invalid");
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
        if (!InstalldOperator::IsFileNameValid(extensionBundleDir)) {
            LOG_E(BMS_TAG_INSTALLD, "RemoveExtensionDir failed for invalid path format: %{public}s",
                extensionBundleDir.c_str());
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
        auto ret = RemoveExtensionDir(userId, extensionBundleDir);
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLD, "remove dir failed: %{public}s", extensionBundleDir.c_str());
            return ret;
        }
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::RemoveExtensionDir(int32_t userId, const std::string &extensionBundleDir)
{
    LOG_I(BMS_TAG_INSTALLD, "begin RemoveExtensionDir dir %{public}s", extensionBundleDir.c_str());
    for (const auto &el : ServiceConstants::BUNDLE_EL) {
        const std::string bundleDataDir = GetBundleDataDir(el, userId);
        std::string baseDir = bundleDataDir + ServiceConstants::BASE + extensionBundleDir;
        if (!InstalldOperator::DeleteDir(baseDir)) {
            LOG_E(BMS_TAG_INSTALLD, "remove base dir %{public}s failed errno:%{public}d", baseDir.c_str(), errno);
            return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
        }

        std::string databaseDir = bundleDataDir + ServiceConstants::DATABASE + extensionBundleDir;
        if (!InstalldOperator::DeleteDir(databaseDir)) {
            LOG_E(BMS_TAG_INSTALLD, "remove database dir %{public}s failed errno:%{public}d",
                databaseDir.c_str(), errno);
            return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
        }

        if (el == ServiceConstants::BUNDLE_EL[1]) {
            std::string logDir = bundleDataDir + ServiceConstants::LOG + extensionBundleDir;
            if (!InstalldOperator::DeleteDir(logDir)) {
                LOG_E(BMS_TAG_INSTALLD, "remove log dir %{public}s failed errno:%{public}d", logDir.c_str(), errno);
                return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
            }
        }
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::IsExistExtensionDir(int32_t userId, const std::string &extensionBundleDir, bool &isExist)
{
    LOG_I(BMS_TAG_INSTALLD, "IsExistExtensionDir called, userId %{public}d dir %{public}s",
        userId, extensionBundleDir.c_str());
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidUserId(userId) ||
        !InstalldOperator::IsFileNameValid(extensionBundleDir)) {
        LOG_E(BMS_TAG_INSTALLD, "Invalid param: userId %{public}d or extensionBundleDir %{public}s",
            userId, extensionBundleDir.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    for (const auto &el : ServiceConstants::BUNDLE_EL) {
        const std::string bundleDataDir = GetBundleDataDir(el, userId);
        std::string baseDir = bundleDataDir + ServiceConstants::BASE + extensionBundleDir;
        if (!InstalldOperator::IsExistDir(baseDir)) {
            LOG_I(BMS_TAG_INSTALLD, "dir %{public}s is not existed", baseDir.c_str());
            isExist = false;
            return ERR_OK;
        }

        std::string databaseDir = bundleDataDir + ServiceConstants::DATABASE + extensionBundleDir;
        if (!InstalldOperator::IsExistDir(databaseDir)) {
            LOG_I(BMS_TAG_INSTALLD, "dir %{public}s is not existed", databaseDir.c_str());
            isExist = false;
            return ERR_OK;
        }

        if (el == ServiceConstants::BUNDLE_EL[1]) {
            std::string logDir = bundleDataDir + ServiceConstants::LOG + extensionBundleDir;
            if (!InstalldOperator::IsExistDir(logDir)) {
                LOG_I(BMS_TAG_INSTALLD, "dir %{public}s is not existed", logDir.c_str());
                isExist = false;
                return ERR_OK;
            }
        }
    }
    isExist = true;
    return ERR_OK;
}

ErrCode InstalldHostImpl::CreateExtensionDataDir(const CreateDirParam &createDirParam)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(createDirParam.bundleName) ||
        !InstalldOperator::IsValidUserId(createDirParam.userId) ||
        !InstalldOperator::IsValidUid(createDirParam.uid) || !InstalldOperator::IsValidUid(createDirParam.gid) ||
        createDirParam.extensionDirs.empty() || !InstalldOperator::IsValidApl(createDirParam.apl) ||
        (createDirParam.extensionDirs.size() > MAX_BATCH_QUERY_BUNDLE_SIZE)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function CreateExtensionDataDir with invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    for (const auto &extensionDir : createDirParam.extensionDirs) {
        if (!InstalldOperator::IsFileNameValid(extensionDir)) {
            LOG_E(BMS_TAG_INSTALLD, "invalid extensionDir param");
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
    }
    LOG_I(BMS_TAG_INSTALLD, "begin to create extension dir for bundle %{public}s, which has %{public}zu extension dir",
        createDirParam.bundleName.c_str(), createDirParam.extensionDirs.size());
    for (const auto &el : ServiceConstants::BUNDLE_EL) {
        if ((createDirParam.createDirFlag == CreateDirFlag::CREATE_DIR_UNLOCKED) &&
            (el == ServiceConstants::BUNDLE_EL[0])) {
            continue;
        }

        std::string bundleDataDir = GetBundleDataDir(el, createDirParam.userId) + ServiceConstants::BASE;
        if (access(bundleDataDir.c_str(), F_OK) != 0) {
            LOG_W(BMS_TAG_INSTALLD, "Base directory %{public}s does not existed, bundleName:%{public}s",
                bundleDataDir.c_str(), createDirParam.bundleName.c_str());
            return ERR_OK;
        }
        int mode = createDirParam.debug ? (S_IRWXU | S_IRWXG | S_IRWXO) : S_IRWXU;
        if (CreateExtensionDir(createDirParam, bundleDataDir, mode, createDirParam.gid) != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLD, "create extension dir failed, parent dir %{public}s", bundleDataDir.c_str());
            return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
        }
        AclSetExtensionDirs(createDirParam.debug, bundleDataDir, createDirParam.extensionDirs, true, true);
        if (el == ServiceConstants::BUNDLE_EL[1]) {
            std::string logParentDir = GetBundleDataDir(el, createDirParam.userId) + ServiceConstants::LOG;
            if (CreateExtensionDir(createDirParam, logParentDir, S_IRWXU | S_IRWXG | S_ISGID,
                ServiceConstants::LOG_DIR_GID, true) != ERR_OK) {
                LOG_W(BMS_TAG_INSTALLD, "create extension dir failed, parent dir %{public}s", logParentDir.c_str());
            }
        }
        mode = createDirParam.debug ? (S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH) : (S_IRWXU | S_IRWXG);
        std::string databaseParentDir = GetBundleDataDir(el, createDirParam.userId) + ServiceConstants::DATABASE;
        if (CreateExtensionDir(createDirParam, databaseParentDir, mode, createDirParam.gid) != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLD, "create extension dir failed, parent dir %{public}s", databaseParentDir.c_str());
            return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
        }
        AclSetExtensionDirs(createDirParam.debug, databaseParentDir, createDirParam.extensionDirs, false, true);
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetExtensionSandboxTypeList(std::vector<std::string> &typeList)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    nlohmann::json jsonBuf;
    std::string extensionConfigPath = GetExtensionConfigPath();
    if (extensionConfigPath.find("..") != std::string::npos) {
        LOG_E(BMS_TAG_INSTALLD, "Invalid extension config path contains ..: %{public}s", extensionConfigPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!ReadFileIntoJson(extensionConfigPath, jsonBuf)) {
        LOG_I(BMS_TAG_INSTALLD, "Parse file %{public}s failed", extensionConfigPath.c_str());
        return ERR_APPEXECFWK_INSTALL_FAILED_PROFILE_PARSE_FAIL;
    }
    LoadNeedCreateSandbox(jsonBuf, typeList);
    return ERR_OK;
}

std::string InstalldHostImpl::GetExtensionConfigPath() const
{
#ifdef CONFIG_POLOCY_ENABLE
    char buf[MAX_PATH_LEN] = { 0 };
    char *configPath = GetOneCfgFile(EXTENSION_CONFIG_FILE_PATH, buf, MAX_PATH_LEN);
    if (configPath == nullptr || configPath[0] == '\0') {
        LOG_E(BMS_TAG_INSTALLD, "GetOneCfgFile failed");
        return EXTENSION_CONFIG_DEFAULT_PATH;
    }
    if (strlen(configPath) > MAX_PATH_LEN) {
        LOG_E(BMS_TAG_INSTALLD, "configPath length exceeds");
        return EXTENSION_CONFIG_DEFAULT_PATH;
    }
    return configPath;
#else
    return EXTENSION_CONFIG_DEFAULT_PATH;
#endif
}

void InstalldHostImpl::LoadNeedCreateSandbox(const nlohmann::json &object, std::vector<std::string> &typeList)
{
    if (!object.contains(EXTENSION_CONFIG_NAME) || !object.at(EXTENSION_CONFIG_NAME).is_array()) {
        LOG_E(BMS_TAG_INSTALLD, "Extension config not existed");
        return;
    }

    for (auto &item : object.at(EXTENSION_CONFIG_NAME).items()) {
        const nlohmann::json& jsonObject = item.value();
        if (!jsonObject.contains(EXTENSION_TYPE_NAME) || !jsonObject.at(EXTENSION_TYPE_NAME).is_string()) {
            continue;
        }
        std::string extensionType = jsonObject.at(EXTENSION_TYPE_NAME).get<std::string>();
        if (LoadExtensionNeedCreateSandbox(jsonObject, extensionType)) {
            typeList.emplace_back(extensionType);
        }
    }
}

bool InstalldHostImpl::LoadExtensionNeedCreateSandbox(const nlohmann::json &object, std::string extensionTypeName)
{
    if (!object.contains(EXTENSION_SERVICE_NEED_CREATE_SANDBOX) ||
        !object.at(EXTENSION_SERVICE_NEED_CREATE_SANDBOX).is_boolean()) {
        LOG_D(BMS_TAG_INSTALLD, "need create sandbox config not existed");
        return false;
    }
    return object.at(EXTENSION_SERVICE_NEED_CREATE_SANDBOX).get<bool>();
}

bool InstalldHostImpl::ReadFileIntoJson(const std::string &filePath, nlohmann::json &jsonBuf)
{
    if (filePath.length() > PATH_MAX) {
        LOG_E(BMS_TAG_INSTALLD, "path length(%{public}u) longer than max length(%{public}d)",
            static_cast<unsigned int>(filePath.length()), PATH_MAX);
        return false;
    }
    std::string realPath;
    realPath.reserve(PATH_MAX);
    realPath.resize(PATH_MAX - 1);
    if (realpath(filePath.c_str(), &(realPath[0])) == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "transform real path: %{public}s  error: %{public}d", filePath.c_str(), errno);
        return false;
    }
    if (access(filePath.c_str(), F_OK) != 0) {
        LOG_D(BMS_TAG_INSTALLD, "access file %{public}s failed, error: %{public}s", filePath.c_str(), strerror(errno));
        return false;
    }

    std::fstream in;
    char errBuf[256];
    errBuf[0] = '\0';
    in.open(filePath, std::ios_base::in);
    if (!in.is_open()) {
        strerror_r(errno, errBuf, sizeof(errBuf));
        LOG_E(BMS_TAG_INSTALLD, "the file cannot be open due to  %{public}s, errno:%{public}d", errBuf, errno);
        return false;
    }

    in.seekg(0, std::ios::end);
    int64_t size = in.tellg();
    if (size <= 0) {
        LOG_E(BMS_TAG_INSTALLD, "the file is an empty file, errno:%{public}d", errno);
        in.close();
        return false;
    }

    in.seekg(0, std::ios::beg);
    jsonBuf = nlohmann::json::parse(in, nullptr, false, true);
    in.close();
    if (jsonBuf.is_discarded()) {
        LOG_E(BMS_TAG_INSTALLD, "bad profile file");
        return false;
    }

    return true;
}

ErrCode InstalldHostImpl::InnerRemoveAtomicServiceBundleDataDir(
    const std::string &bundleName, const int32_t userId, const bool async)
{
    LOG_D(BMS_TAG_INSTALLD, "process atomic service bundleName:%{public}s", bundleName.c_str());
    std::vector<std::string> pathName;
    if (!InstalldOperator::GetAtomicServiceBundleDataDir(bundleName, userId, pathName)) {
        LOG_W(BMS_TAG_INSTALLD, "atomic bundle %{public}s no other path", bundleName.c_str());
    }
    pathName.emplace_back(bundleName);
    LOG_I(BMS_TAG_INSTALLD, "bundle %{public}s need delete path size:%{public}zu", bundleName.c_str(), pathName.size());
    ErrCode result = ERR_OK;
    for (const auto &name : pathName) {
        ErrCode tmpResult = InnerRemoveBundleDataDir(name, userId, async);
        if (tmpResult != ERR_OK) {
            result = tmpResult;
        }
    }
    return result;
}

ErrCode InstalldHostImpl::InnerRemoveBundleDataDir(
    const std::string &bundleName, const int32_t userId, const bool async)
{
    for (const auto &el : ServiceConstants::BUNDLE_EL) {
        std::string dataDir = GetBundleDataDir(el, userId);
        std::string bundleDataDir = dataDir + ServiceConstants::BASE + bundleName;
        if (!InstalldOperator::DeleteDirFlexible(bundleDataDir, async)) {
            LOG_E(BMS_TAG_INSTALLD, "remove dir %{public}s failed errno:%{public}d", bundleDataDir.c_str(), errno);
            return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
        }
        std::string databaseDir = dataDir + ServiceConstants::DATABASE + bundleName;
        if (!InstalldOperator::DeleteDirFlexible(databaseDir, async)) {
            LOG_E(BMS_TAG_INSTALLD, "remove dir %{public}s failed errno:%{public}d", databaseDir.c_str(), errno);
            return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
        }
        if (el == ServiceConstants::BUNDLE_EL[0]) {
            // remove shadercache in /system_optimize
            std::string systemOptimizeShaderCachePath = ServiceConstants::SYSTEM_OPTIMIZE_PATH;
            systemOptimizeShaderCachePath = systemOptimizeShaderCachePath.replace(
                systemOptimizeShaderCachePath.find("%"),
                1, std::to_string(userId));
            systemOptimizeShaderCachePath = systemOptimizeShaderCachePath +
                bundleName;
            if (!InstalldOperator::DeleteDir(systemOptimizeShaderCachePath)) {
                LOG_E(BMS_TAG_INSTALLD, "remove dir %{public}s failed errno:%{public}d",
                    systemOptimizeShaderCachePath.c_str(), errno);
                return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
            }
            // remove ark_startup_cache/bundlename
            std::string arkStartupCacheDir = ServiceConstants::SYSTEM_OPTIMIZE_PATH +
                bundleName + ServiceConstants::ARK_STARTUP_CACHE_DIR;
            arkStartupCacheDir = arkStartupCacheDir.replace(arkStartupCacheDir.find("%"), 1,
                std::to_string(userId));
            if (!InstalldOperator::DeleteDir(arkStartupCacheDir)) {
                LOG_W(BMS_TAG_INSTALLD, "remove dir %{public}s failed, errno:%{public}d",
                    arkStartupCacheDir.c_str(), errno);
            }
        }
        if (el == ServiceConstants::BUNDLE_EL[1]) {
            std::string logDir = dataDir + ServiceConstants::LOG + bundleName;
            if (!InstalldOperator::DeleteDir(logDir)) {
                LOG_E(BMS_TAG_INSTALLD, "remove dir %{public}s failed errno:%{public}d", logDir.c_str(), errno);
                return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
            }

            // remove SHAREFILES_DATA_PATH_EL2
            std::string shareFilesDataDir = dataDir + ServiceConstants::SHAREFILES + bundleName;
            if (!InstalldOperator::DeleteDir(shareFilesDataDir)) {
                LOG_E(BMS_TAG_INSTALLD, "remove dir %{public}s failed: %{public}d", shareFilesDataDir.c_str(), errno);
                return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
            }
        }
    }
    if (RemoveShareDir(bundleName, userId) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "failed to remove share dir");
        return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    }
    if (RemoveCloudDir(bundleName, userId) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "failed to remove cloud dir");
        return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    }
    if (RemoveBackupExtHomeDir(bundleName, userId, DirType::DIR_EL2) != ERR_OK ||
        RemoveBackupExtHomeDir(bundleName, userId, DirType::DIR_EL1) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "failed to remove backup ext home dir");
        return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    }
    if (RemoveNewBackupExtHomeDir(bundleName, userId, DirType::DIR_EL2) != ERR_OK ||
        RemoveNewBackupExtHomeDir(bundleName, userId, DirType::DIR_EL1) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "failed to remove new backup ext home dir");
        return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    }
    if (RemoveDistributedDir(bundleName, userId, async) != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "failed to remove distributed file dir");
        return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    }
    if (RemovePrintServiceDir(bundleName, userId) != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLD, "failed to remove print service dir, bundle: %{public}s", bundleName.c_str());
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::MigrateData(const std::vector<std::string> &sourcePaths, const std::string &destinationPath)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (sourcePaths.size() > VECTOR_SIZE_MAX) {
        LOG_E(BMS_TAG_INSTALLD, "source paths size out of range");
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_INVALID;
    }
    auto checkPath = [](const auto &path) { return path.find(ServiceConstants::RELATIVE_PATH) != std::string::npos; };
    if (sourcePaths.empty() || std::any_of(sourcePaths.begin(), sourcePaths.end(), checkPath)) {
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_INVALID;
    }
    if (destinationPath.empty() || checkPath(destinationPath)) {
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_DESTINATION_PATH_INVALID;
    }
    bool isInvalidsourcePath = false;
    if (!InstalldOperator::IsValidPathByMigrateData(sourcePaths, destinationPath, isInvalidsourcePath)) {
        if (isInvalidsourcePath) {
            LOG_E(BMS_TAG_INSTALLD, "Calling the function MigrateData with invalid sourcePaths");
            return ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_INVALID;
        } else {
            LOG_E(BMS_TAG_INSTALLD,
                "Calling the function MigrateData with invalid destinationPath, destinationPath: %{private}s",
                destinationPath.c_str());
            return ERR_BUNDLE_MANAGER_MIGRATE_DATA_DESTINATION_PATH_INVALID;
        }
    }
    return InstalldOperator::MigrateData(sourcePaths, destinationPath);
}

ErrCode InstalldHostImpl::MoveHapToCodeDir(const std::string &originPath, const std::string &targetPath)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (!InstalldOperator::IsValidPathByMoveHapToCodeDir(originPath, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function MoveHapToCodeDir with invalid param, originPath: %{private}s, targetPath: "
            "%{private}s",
            originPath.c_str(), targetPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::MoveFile(originPath, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "move file %{public}s to %{public}s failed errno:%{public}d",
            originPath.c_str(), targetPath.c_str(), errno);
        if (errno == ENOENT) {
            return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
        }
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
    if (!InstalldOperator::FsyncFile(targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "FsyncFile %{public}s failed errno:%{public}d", targetPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    if (!OHOS::ChangeModeFile(targetPath, mode)) {
        LOG_E(BMS_TAG_INSTALLD, "change mode failed");
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
    if (!InstalldOperator::ChangeFileAttr(targetPath, INSTALLS_UID, INSTALLS_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "ChangeAttr %{public}s failed errno:%{public}d", targetPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }

#ifdef WITH_SELINUX
    const char *context = "u:object_r:data_app_el1_file:s0";
    if (lsetfilecon(targetPath.c_str(), context) < 0) {
        LOG_E(BMS_TAG_INSTALLD, "setcon %{public}s failed errno:%{public}d", targetPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
#endif
    return ERR_OK;
}

ErrCode InstalldHostImpl::MoveSharedHspToCodeDir(const std::string &bundleName, const std::string &moduleName,
    const std::string &sourceHspPath, uint32_t versionCode)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) || !InstalldOperator::IsFileNameValid(moduleName) ||
        !InstalldOperator::IsFileNameValid(sourceHspPath) ||
        !InstalldOperator::EndsWith(sourceHspPath, ServiceConstants::HSP_FILE_SUFFIX)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid shared hsp param, bundleName:%{private}s, moduleName:%{private}s, "
            "sourceHspPath:%{private}s",
            bundleName.c_str(), moduleName.c_str(), sourceHspPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    std::string targetPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName +
        ServiceConstants::PATH_SEPARATOR + HSP_VERSION_PREFIX + std::to_string(versionCode) +
        ServiceConstants::PATH_SEPARATOR + moduleName + ServiceConstants::PATH_SEPARATOR + moduleName +
        ServiceConstants::PATH_SEPARATOR + moduleName + ServiceConstants::HSP_FILE_SUFFIX;
    if (!InstalldOperator::IsValidPathByCopyFileScene(sourceHspPath, targetPath, BundleDirScene::COPY_SHARED_HSP)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid path, sourceHspPath:%{private}s, targetPath:%{private}s",
            sourceHspPath.c_str(), targetPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::MoveFile(sourceHspPath, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "move shared hsp %{private}s to %{private}s failed errno:%{public}d",
            sourceHspPath.c_str(), targetPath.c_str(), errno);
        if (errno == ENOENT) {
            return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
        }
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
    if (!InstalldOperator::FsyncFile(targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "FsyncFile %{private}s failed errno:%{public}d", targetPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    if (!OHOS::ChangeModeFile(targetPath, mode)) {
        LOG_E(BMS_TAG_INSTALLD, "change mode failed");
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
    if (!InstalldOperator::ChangeFileAttr(targetPath, INSTALLS_UID, INSTALLS_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "ChangeAttr %{private}s failed errno:%{public}d", targetPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }

#ifdef WITH_SELINUX
    const char *context = "u:object_r:data_app_el1_file:s0";
    if (lsetfilecon(targetPath.c_str(), context) < 0) {
        LOG_E(BMS_TAG_INSTALLD, "setcon %{private}s failed errno:%{public}d", targetPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
#endif
    return ERR_OK;
}

ErrCode InstalldHostImpl::MovePluginHspToCodeDir(const std::string &hostBundleName,
    const std::string &pluginBundleName, const std::string &moduleName, const std::string &sourceHspPath)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(hostBundleName) || !InstalldOperator::IsFileNameValid(pluginBundleName) ||
        !InstalldOperator::IsFileNameValid(moduleName) || sourceHspPath.empty() ||
        !InstalldOperator::EndsWith(sourceHspPath, ServiceConstants::HSP_FILE_SUFFIX) ||
        sourceHspPath.find(ServiceConstants::HAP_COPY_PATH) != 0 ||
        sourceHspPath.find(ServiceConstants::SECURITY_STREAM_INSTALL_PATH) == std::string::npos) {
        LOG_E(BMS_TAG_INSTALLD, "invalid plugin hsp param, hostBundleName:%{private}s, pluginBundleName:%{private}s, "
            "moduleName:%{private}s, sourceHspPath:%{private}s",
            hostBundleName.c_str(), pluginBundleName.c_str(), moduleName.c_str(), sourceHspPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    std::string targetPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        hostBundleName + ServiceConstants::PATH_SEPARATOR + ServiceConstants::PLUGIN_FILE_PATH +
        ServiceConstants::PATH_SEPARATOR + pluginBundleName + ServiceConstants::PATH_SEPARATOR + moduleName +
        ServiceConstants::HSP_FILE_SUFFIX;
    if (!InstalldOperator::IsValidPathByCopyFileScene(sourceHspPath, targetPath, BundleDirScene::COPY_PLUGIN_HSP)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid path, sourceHspPath:%{private}s, targetPath:%{private}s",
            sourceHspPath.c_str(), targetPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    if (!InstalldOperator::MoveFile(sourceHspPath, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "move plugin hsp %{private}s to %{private}s failed errno:%{public}d",
            sourceHspPath.c_str(), targetPath.c_str(), errno);
        if (errno == ENOENT) {
            return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
        }
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
    if (!InstalldOperator::FsyncFile(targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "FsyncFile %{private}s failed errno:%{public}d", targetPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
    mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH;
    if (!OHOS::ChangeModeFile(targetPath, mode)) {
        LOG_E(BMS_TAG_INSTALLD, "change mode failed");
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
    if (!InstalldOperator::ChangeFileAttr(targetPath, INSTALLS_UID, INSTALLS_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "ChangeAttr %{private}s failed errno:%{public}d", targetPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }

#ifdef WITH_SELINUX
    const char *context = "u:object_r:data_app_el1_file:s0";
    if (lsetfilecon(targetPath.c_str(), context) < 0) {
        LOG_E(BMS_TAG_INSTALLD, "setcon %{private}s failed errno:%{public}d", targetPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
#endif
    return ERR_OK;
}

std::string InstalldHostImpl::GetGroupDirPath(const std::string &el, int32_t userId, const std::string &uuid)
{
    return ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + el + ServiceConstants::PATH_SEPARATOR + std::to_string(userId)
        + ServiceConstants::DATA_GROUP_PATH + uuid;
}

ErrCode InstalldHostImpl::CreateDataGroupDirs(const std::vector<CreateDirParam> &params)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "permission denied");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    for (const CreateDirParam &param : params) {
        if (!InstalldOperator::IsValidUserId(param.userId) || !InstalldOperator::IsValidUid(param.uid) ||
            !InstalldOperator::IsValidUid(param.gid) || !InstalldOperator::IsValidUuid(param.uuid)) {
            LOG_E(BMS_TAG_INSTALLD, "Calling the function CreateDataGroupDirs with invalid param");
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
    }
    ErrCode result = ERR_OK;
    for (const CreateDirParam &param : params) {
        if (param.dataDirEl == DataDirEl::EL5) {
            // Handle EL5 data group directory creation
            if (CreateEl5DataGroupDir(param) != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLD, "create el5 group dir failed");
                result = ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
            }
        } else {
            // Handle default el2-el4 data group directory creation
            if (CreateDataGroupDir(param) != ERR_OK) {
                LOG_E(BMS_TAG_INSTALLD, "create el2-el5 group dir failed");
                result = ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
            }
        }
    }
    return result;
}

ErrCode InstalldHostImpl::CreateDataGroupDir(const CreateDirParam &param)
{
    if (param.uuid.empty() || param.userId < 0 ||
        param.uid < 0 || param.gid < 0) {
        LOG_E(BMS_TAG_INSTALLD, "invalid param, uuid %{private}s "
            "-u %{public}d uid %{public}d gid %{public}d", param.uuid.c_str(),
            param.userId, param.uid, param.gid);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    // Create el2~el4 group dirs
    ErrCode result = ERR_OK;
    const std::vector<std::string> elList { "el2", "el3", "el4" };
    for (const auto &el : elList) {
        std::string userDir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR +
            el + ServiceConstants::PATH_SEPARATOR + std::to_string(param.userId);
        if (access(userDir.c_str(), F_OK) != 0) {
            LOG_NOFUNC_E(BMS_TAG_INSTALLD, "user directory %{public}s does not existed", userDir.c_str());
            result = ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
            continue;
        }
        std::string groupDir = userDir + ServiceConstants::DATA_GROUP_PATH + param.uuid;
        bool isPathExist = InstalldOperator::IsExistDir(groupDir);
        if (!InstalldOperator::MkOwnerDir(
            groupDir, ServiceConstants::DATA_GROUP_DIR_MODE, param.uid, param.gid)) {
            LOG_NOFUNC_E(BMS_TAG_INSTALLD, "create group dir failed error %{public}s", strerror(errno));
            result = ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
            continue;
        }
        // Set independent SELinux labels for group directories when first create path
        if (!isPathExist && !param.hasInputMethodExtension) {
            // default is data_app_el2_file, now is data_app_el2_group_file
            if (!InstalldOperator::RestoreconPath(groupDir)) {
                LOG_NOFUNC_E(BMS_TAG_INSTALLD, "RestoreconPath el2-el5 failed");
                result = ERR_APPEXECFWK_INSTALLD_RESTORECON_PATH_FAILED;
            }
        }
    }
    return result;
}

ErrCode InstalldHostImpl::CreateEl5DataGroupDir(const CreateDirParam &param)
{
    if (param.uuid.empty() || param.userId < 0 ||
        param.uid < 0 || param.gid < 0) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLD, "invalid param for el5, -u %{public}d uid %{public}d gid %{public}d",
            param.userId, param.uid, param.gid);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    // Create el5 group dir
    ErrCode result = ERR_OK;
    std::string userDir = std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) +
        ServiceConstants::PATH_SEPARATOR + std::to_string(param.userId);
    if (access(userDir.c_str(), F_OK) != 0) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLD, "el5 user directory %{public}s does not existed",
            userDir.c_str());
        return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
    }
    std::string groupDir = userDir + ServiceConstants::DATA_GROUP_PATH + param.uuid;
    bool isPathExist = InstalldOperator::IsExistDir(groupDir);
    if (!InstalldOperator::MkOwnerDir(groupDir, ServiceConstants::DATA_GROUP_DIR_MODE,
        param.uid, param.gid)) {
        LOG_E(BMS_TAG_INSTALLD, "create el5 group dir:%{public}s failed error %{public}s",
            groupDir.c_str(), strerror(errno));
        return ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED;
    }
    // Set independent SELinux label for el5 group directory when first create group dir
    if (!isPathExist && !param.hasInputMethodExtension) {
        // default is data_app_el5_file, now is data_app_el5_group_file
        if (!InstalldOperator::RestoreconPath(groupDir)) {
            LOG_NOFUNC_E(BMS_TAG_INSTALLD, "RestoreconPath el5 failed");
            result = ERR_APPEXECFWK_INSTALLD_RESTORECON_PATH_FAILED;
        }
    }
    return result;
}

ErrCode InstalldHostImpl::DeleteDataGroupDirs(const std::vector<std::string> &uuidList, int32_t userId)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "permission denied");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (uuidList.empty() || !InstalldOperator::IsValidUserId(userId)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid param, uuidList size %{public}zu "
            "-u %{public}d", uuidList.size(), userId);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    for (const std::string &uuid : uuidList) {
        if (!InstalldOperator::IsValidUuid(uuid)) {
            LOG_E(BMS_TAG_INSTALLD, "invalid uuid param");
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
    }
    // remove el2~el4 group dirs (el5 is handled separately)
    ErrCode result = ERR_OK;
    for (const auto &el : ServiceConstants::BUNDLE_EL) {
        if (el == ServiceConstants::BUNDLE_EL[0]) {
            continue;
        }
        for (const std::string &uuid : uuidList) {
            std::string groupDir = GetGroupDirPath(el, userId, uuid);
            if (!InstalldOperator::DeleteDir(groupDir)) {
                LOG_E(BMS_TAG_INSTALLD, "remove dir %{private}s failed, errno is %{public}d", groupDir.c_str(), errno);
                result = ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
            }
        }
    }

    auto el5Res = DeleteEl5DataGroupDirs(uuidList, userId);
    if (el5Res != ERR_OK) {
        LOG_W(BMS_TAG_INSTALLD, "el5 group directory del failed, res %{public}d", el5Res);
        result = el5Res;
    }
    return result;
}

ErrCode InstalldHostImpl::DeleteEl5DataGroupDirs(const std::vector<std::string> &uuidList, int32_t userId)
{
    ErrCode result = ERR_OK;
    for (const std::string &uuid : uuidList) {
        std::string groupDir = GetGroupDirPath(ServiceConstants::DIR_EL5, userId, uuid);
        if (access(groupDir.c_str(), F_OK) != 0) {
            LOG_D(BMS_TAG_INSTALLD, "group directory %{private}s does not existed", groupDir.c_str());
            continue;
        }
        // delete dir
        if (!InstalldOperator::DeleteDir(groupDir)) {
            LOG_E(BMS_TAG_INSTALLD, "remove dir %{private}s failed, errno is %{public}d", groupDir.c_str(), errno);
            result = ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
            continue;
        }
        // delete key id
        EncryptionParam encryptionParam("", uuid, 0, userId, EncryptionDirType::GROUP);
        if (!InstalldOperator::DeleteKeyId(encryptionParam)) {
            LOG_E(BMS_TAG_INSTALLD, "delete keyId fail");
            result = ERR_APPEXECFWK_INSTALLD_DELETE_KEY_FAILED;
        }
    }
    return result;
}

ErrCode InstalldHostImpl::ClearDir(const std::string &dir, BundleDirScene scene)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "permission denied");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (dir.empty() || !InstalldOperator::IsValidPathByClearDirScene(dir, scene)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function ClearDir with invalid param, dir: %{private}s, scene: %{public}d",
            dir.c_str(), static_cast<int32_t>(scene));
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::ClearDir(dir)) {
        LOG_E(BMS_TAG_INSTALLD, "ClearDir failed");
        return ERR_APPEXECFWK_INSTALLD_CLEAN_DIR_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::HashSoFile(const std::string& soPath, uint32_t catchSoNum, uint64_t catchSoMaxSize,
    std::vector<std::string> &soName, std::vector<std::string> &soHash)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "permission denied");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (!InstalldOperator::IsValidPathByBundleDirScene(BundleDirScene::HASH_SO_FILE, soPath)) {
        LOG_E(BMS_TAG_INSTALLD, "Calling the function HashSoFile with invalid param, soPath: %{private}s",
            soPath.c_str());
        return ERR_APPEXECFWK_NO_SO_EXISTED;
    }

    return InstalldOperator::HashSoFile(soPath, catchSoNum, catchSoMaxSize, soName, soHash);
}

ErrCode InstalldHostImpl::HashFiles(const std::vector<std::string> &files, std::vector<std::string> &filesHash)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "permission denied");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (files.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "empty dir");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    for (const auto& file : files) {
        if (!InstalldOperator::IsValidPathByHashFiles(file)) {
            LOG_E(
                BMS_TAG_INSTALLD, "Calling the function HashFiles with invalid param, file: %{private}s", file.c_str());
            filesHash.push_back("");
            continue;
        }
        std::string hash = InstalldOperator::Sha256File(file);
        filesHash.push_back(hash);
    }

    return ERR_OK;
}

ErrCode InstalldHostImpl::RestoreconPath(const std::string &path, const std::string &bundleName, BundleDirScene scene)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "permission denied");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    if (!InstalldOperator::IsValidBundleName(bundleName) ||
        !InstalldOperator::IsValidPathByRestoreconPathScene(bundleName, path, scene)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function RestoreconPath with invalid param, bundleName: %{private}s, path: %{private}s, "
            "scene: %{public}d",
            bundleName.c_str(), path.c_str(), static_cast<int32_t>(scene));
        return ERR_APPEXECFWK_INSTALLD_RESTORECON_PATH_FAILED;
    }

    if (!InstalldOperator::RestoreconPath(path)) {
        LOG_E(BMS_TAG_INSTALLD, "RestoreconPath failed");
        return ERR_APPEXECFWK_INSTALLD_RESTORECON_PATH_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ProcessBinFiles(const VerifyBinParam &verifyBinParam)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "permission denied");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(verifyBinParam.bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid bundleName: %{public}s", verifyBinParam.bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (verifyBinParam.isUninstall) {
        std::string realName = verifyBinParam.bundleName;
        int32_t appIndex = InstalldOperator::GetAppIndexByBundleName(realName);
        LOG_D(BMS_TAG_INSTALLD,
            "ProcessHapBinUninstall -n %{public}s -u %{public}d appIndex=%{public}d",
            realName.c_str(), verifyBinParam.userId, appIndex);
#ifdef SECURITY_PRIVACY_SERVER_ENABLE
        auto uninstallRet = BinarySecurityWrapper::GetInstance().ProcessHapBinUninstall(realName,
            verifyBinParam.appIdentifier, verifyBinParam.userId, appIndex);
        if (uninstallRet != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLD, "ProcessHapBinUninstall failed %{public}d", uninstallRet);
            return ERR_APPEXECFWK_INSTALL_FAILED_VERIFY_BIN_PERMISSION;
        }
#endif
        return ERR_OK;
    }
    if (verifyBinParam.binFilePaths.empty()) {
        LOG_D(BMS_TAG_INSTALLD, "binFilePaths is empty");
        return ERR_OK;
    }
    if (verifyBinParam.binFilePaths.size() > MAX_BIN_FILES_COUNT) {
        LOG_E(BMS_TAG_INSTALLD, "binFilePaths size %{public}zu exceeds max limit %{public}zu",
            verifyBinParam.binFilePaths.size(), MAX_BIN_FILES_COUNT);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (verifyBinParam.permissionControlModes.size() != verifyBinParam.binFilePaths.size()) {
        LOG_E(BMS_TAG_INSTALLD,
            "binFilePaths and permissionControlModes size mismatch pathCnt=%{public}zu modeCnt=%{public}zu",
            verifyBinParam.binFilePaths.size(), verifyBinParam.permissionControlModes.size());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    std::string prefix = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        verifyBinParam.bundleName + ServiceConstants::PATH_SEPARATOR;
    mode_t mode = S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH;
#ifdef SECURITY_PRIVACY_SERVER_ENABLE
    std::vector<BinFileInfo> infos;
#endif
    for (size_t i = 0; i < verifyBinParam.binFilePaths.size(); ++i) {
        const auto &path = verifyBinParam.binFilePaths[i];
        std::string binFilePath;
        if (!PathToRealPath(path, binFilePath)) {
            LOG_E(BMS_TAG_INSTALLD, "not real path: %{public}s", path.c_str());
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
        if (!InstalldOperator::IsFileNameValid(binFilePath)) {
            LOG_E(BMS_TAG_INSTALLD, "invalid file path: %{public}s", binFilePath.c_str());
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
        if (binFilePath.find(prefix) != 0) {
            LOG_E(BMS_TAG_INSTALLD, "invalid file path: %{public}s", binFilePath.c_str());
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
        if (access(binFilePath.c_str(), F_OK) != 0) {
            LOG_E(BMS_TAG_INSTALLD, "file not exist: %{public}s", binFilePath.c_str());
            return ERR_APPEXECFWK_INSTALL_ACCESS_FILE_FAILED;
        }
        if (chmod(binFilePath.c_str(), mode) != 0) {
            LOG_E(BMS_TAG_INSTALLD, "chmod failed for %{public}s, errno:%{public}d",
                binFilePath.c_str(), errno);
            return ERR_APPEXECFWK_INSTALLD_CHMOD_FAILED;
        }
        if (!InstalldOperator::CheckElfFile(binFilePath)) {
            LOG_W(BMS_TAG_INSTALLD, "skip non-executable file: %{public}s", binFilePath.c_str());
            continue;
        }
#ifdef SECURITY_PRIVACY_SERVER_ENABLE
        ErrCode result = InstalldOperator::SetBinFileLabel(binFilePath, verifyBinParam.isDebug);
        if (result != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLD, "SetBinFileLabel failed for %{public}s, errcode:%{public}d",
                binFilePath.c_str(), result);
            return result;
        }
        BinFileInfo binInfo;
        binInfo.path = binFilePath;
        binInfo.permissionControlMode = verifyBinParam.permissionControlModes[i];
        LOG_D(BMS_TAG_INSTALLD,
            "ProcessHapBinInstall pass to BSS -n %{public}s path=%{private}s mode=%{public}d",
            verifyBinParam.bundleName.c_str(), binInfo.path.c_str(), binInfo.permissionControlMode);
        infos.emplace_back(binInfo);
#endif
    }
    LOG_D(BMS_TAG_INSTALLD, "bundleName:%{public}s, appIdentifier:%{private}s",
        verifyBinParam.bundleName.c_str(), verifyBinParam.appIdentifier.c_str());
    std::string realName = verifyBinParam.bundleName;
    int32_t appIndex = InstalldOperator::GetAppIndexByBundleName(realName);
#ifdef SECURITY_PRIVACY_SERVER_ENABLE
    HapBinInstallParam hapBinInstallParam;
    hapBinInstallParam.bundleName = realName;
    hapBinInstallParam.appIdentifier = verifyBinParam.appIdentifier;
    hapBinInstallParam.userId = verifyBinParam.userId;
    hapBinInstallParam.appIndex = appIndex;
    hapBinInstallParam.sessionId = verifyBinParam.sessionId;
    hapBinInstallParam.binFileInfos = std::move(infos);
    for (uint32_t i = 0; i < BMS_PERMISSION_BITMAP_WORD_NUM; ++i) {
        hapBinInstallParam.permMap[i] = verifyBinParam.permMap[i];
    }
    auto result = BinarySecurityWrapper::GetInstance().ProcessHapBinInstall(hapBinInstallParam);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "ProcessHapBinInstall failed %{public}d", result);
        return ERR_APPEXECFWK_INSTALL_FAILED_VERIFY_BIN_PERMISSION;
    }
#endif
    return ERR_OK;
}

ErrCode InstalldHostImpl::CheckExternalSourcePluginSwitch(int32_t &outSwitchStatus)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "permission denied");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
#ifdef SECURITY_PRIVACY_SERVER_ENABLE
    auto ret = BinarySecurityWrapper::GetInstance().RequestIndependentBinarySwitchAsync(outSwitchStatus);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "RequestIndependentBinarySwitchAsync failed %{public}d", ret);
        return ERR_APPEXECFWK_PLUGIN_EXTERNAL_SWITCH_CHECK_ERROR;
    }
#else
    LOG_E(BMS_TAG_INSTALLD, "SECURITY_PRIVACY_SERVER_ENABLE is disabled");
    return ERR_APPEXECFWK_PLUGIN_PRIVACY_SERVER_DISABLED;
#endif
    return ERR_OK;
}

ErrCode InstalldHostImpl::CheckHspPluginCertValidity(const std::string &bundleName, int32_t sessionId)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "permission denied");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (sessionId == 0) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    SessionProvisionInfo spmProvisionInfo;
    ErrCode queryRet = QueryProvisionInfoBySessionId(sessionId, bundleName, spmProvisionInfo);
    if (queryRet != ERR_OK) {
        return queryRet;
    }
    if (spmProvisionInfo.provisionType == 0) {
        // debug provision, skip the hsp plugin cert check (security decision, keep
        // visible in release builds)
        LOG_I(BMS_TAG_INSTALLD, "debug provision, skip hsp plugin cert check");
        return ERR_OK;
    }
#ifdef SECURITY_PRIVACY_SERVER_ENABLE
    Security::Verify::HspPlugin hspPluginInfo;
    hspPluginInfo.certType = Security::Verify::BinaryCertType::Binary_RELEASE;
    int32_t parseRet = Security::Verify::ParseHspPluginInfo(
        spmProvisionInfo.distributionCertificate, hspPluginInfo);
    if (parseRet != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "parse hsp plugin info failed, ret %{public}d", parseRet);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return BinarySecurityWrapper::GetInstance().CheckHspPluginCertValidity(hspPluginInfo);
#else
    LOG_E(BMS_TAG_INSTALLD, "SECURITY_PRIVACY_SERVER_ENABLE is disabled");
    return ERR_APPEXECFWK_PLUGIN_PRIVACY_SERVER_DISABLED;
#endif
    return ERR_OK;
}

ErrCode InstalldHostImpl::CheckAppSideLoadingAsync(int32_t userId)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "permission denied");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
#ifdef SECURITY_PRIVACY_SERVER_ENABLE
    bool result = BinarySecurityWrapper::GetInstance().CheckAppSideLoadingAsync(userId);
    if (!result) {
        LOG_E(BMS_TAG_INSTALLD, "CheckAppSideLoadingAsync failed %{public}d", userId);
        return ERR_APPEXECFWK_INSTALL_DEVELOPER_ID_BUNDLE_NOT_ALLOWED;
    }
#else
    LOG_E(BMS_TAG_INSTALLD, "SECURITY_PRIVACY_SERVER_ENABLE is disabled");
    return ERR_APPEXECFWK_PLUGIN_PRIVACY_SERVER_DISABLED;
#endif
    return ERR_OK;
}

ErrCode InstalldHostImpl::ResetBmsDBSecurity()
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "permission denied");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    ResetBmsDBSecurityByPath(ServiceConstants::BUNDLE_MANAGER_SERVICE_PATH, ServiceConstants::BUNDLE_RDB_FLAG);
    ResetBmsDBSecurityByPath(ServiceConstants::BUNDLE_RDB_BINLOG_PATH, ServiceConstants::BUNDLE_RDB_BINLOG);
    ResetBmsDBSecurityByPath(ServiceConstants::BUNDLE_RESOURCE_RDB_PATH, ServiceConstants::BUNDLE_RESOURCE_RDB_FLAG);
    ResetBmsDBSecurityByPath(ServiceConstants::BUNDLE_RESOURCE_BINLOG_PATH, ServiceConstants::BUNDLE_RDB_BINLOG);
    return ERR_OK;
}

ErrCode InstalldHostImpl::ResetBmsDBSecurityByPath(const std::string &parentPath, const std::string &fileFlag)
{
    if (!InstalldOperator::IsExistDir(parentPath)) {
        LOG_W(BMS_TAG_INSTALLD, "ResetBmsDBSecurityByPath %{public}s does not existed", parentPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_CHANGE_FILE_STAT_FAILED;
    }
    FileStat fileStat;
    fileStat.uid = Constants::FOUNDATION_UID;
    fileStat.gid = Constants::FOUNDATION_UID;
    for (const auto& entry: std::filesystem::directory_iterator(parentPath)) {
        const auto& fileName = entry.path().filename().string();
        const auto& targetPath = entry.path().string();
        if (entry.is_regular_file() && (fileName.find(fileFlag) == 0 ||
            fileName.rfind(ServiceConstants::JSON_SUFFIX) ==
            (fileName.length() - strlen(ServiceConstants::JSON_SUFFIX)))) {
            auto res = ResetSecurityByPath(fileStat, targetPath);
            if (ERR_OK != res) {
                return res;
            }
        }
    }
    if (fileFlag == ServiceConstants::BUNDLE_RDB_BINLOG) {
        ResetSecurityByPath(fileStat, parentPath);
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ResetSecurityByPath(const FileStat &fileStat, const std::string &targetPath)
{
    if (access(targetPath.c_str(), F_OK) != 0) {
        LOG_W(BMS_TAG_INSTALLD, "ResetSecurityByPath %{public}s does not existed", targetPath.c_str());
        return ERR_OK;
    }
    
    struct stat s;
    if (stat(targetPath.c_str(), &s) != 0) {
        LOG_E(BMS_TAG_INSTALLD, "Stat file(%{public}s) failed errno %{public}d", targetPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (fileStat.uid != static_cast<int32_t>(s.st_uid) || fileStat.gid != static_cast<int32_t>(s.st_gid)) {
        if (chown(targetPath.c_str(), fileStat.uid, fileStat.gid) != 0) {
            LOG_E(BMS_TAG_INSTALLD, "ChangeFileStat chown failed errno %{public}d", errno);
            return ERR_APPEXECFWK_INSTALLD_CHANGE_FILE_STAT_FAILED;
        }
#ifdef WITH_SELINUX
        const char *context = "u:object_r:bms_db_file:s0";
        if (lsetfilecon(targetPath.c_str(), context) < 0) {
            LOG_E(BMS_TAG_INSTALLD, "setcon %{public}s failed errno:%{public}d", targetPath.c_str(), errno);
        }
#endif
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::CleanBundleDirs(const std::vector<std::string> &dirs, bool keepParent,
    const std::string &bundleName, BundleDirScene scene)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (dirs.empty() || !InstalldOperator::IsValidBundleName(bundleName)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling the function CleanBundleDirs with invalid param, dirs is empty or invalid bundleName, "
            "bundleName: %{public}s",
            bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    ErrCode ret = ERR_OK;
    for (const std::string &dir : dirs) {
        if (dir.empty() || !InstalldOperator::IsValidPathByCleanBundleDirsScene(dir, bundleName, scene)) {
            LOG_W(BMS_TAG_INSTALLD,
                "failed for param invalid, dir: %{private}s, bundleName: %{public}s, scene: %{public}d", dir.c_str(),
                bundleName.c_str(), static_cast<int32_t>(scene));
            continue;
        }

        if (keepParent) {
            if (!InstalldOperator::ClearDir(dir)) {
                ret = ERR_APPEXECFWK_INSTALLD_CLEAN_DIR_FAILED;
                LOG_W(BMS_TAG_INSTALLD, "delete files in %{public}s failed errno:%{public}d", dir.c_str(), errno);
            }
        } else {
            if (!InstalldOperator::DeleteDirFlexible(dir, true)) {
                LOG_W(BMS_TAG_INSTALLD, "remove dir %{public}s failed errno:%{public}d", dir.c_str(), errno);
            }
        }
    }
    return ret;
}

ErrCode InstalldHostImpl::CopyPluginDirWhenUpdate(const std::string &bundleName)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid bundleName");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    // Security: source and destination paths are constructed inside installd from
    // the validated identifier only. No path string sent over IPC is ever trusted,
    // so a compromised foundation process cannot redirect this operation to any
    // other directory.
    const std::string sourceDir = BuildBundleRoot(Constants::BUNDLE_CODE_DIR, bundleName) +
        ServiceConstants::PLUGIN_FILE_PATH;
    const std::string targetBundleName = std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) + bundleName;
    const std::string destinationDir = BuildBundleRoot(Constants::BUNDLE_CODE_DIR, targetBundleName) +
        ServiceConstants::PLUGIN_FILE_PATH;

    if (!InstalldOperator::IsExistDir(sourceDir)) {
        LOG_W(BMS_TAG_INSTALLD, "source plugin dir does not exist, skip copy");
        return ERR_OK;
    }
    if (!InstalldOperator::CopyDir(sourceDir, destinationDir)) {
        LOG_E(BMS_TAG_INSTALLD, "copy plugin dir failed");
        return ERR_APPEXECFWK_INSTALLD_COPY_DIR_FAILED;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::DeleteCertAndRemoveKey(const std::vector<std::string> &certPaths)
{
    LOG_I(BMS_TAG_INSTALLD, "start");
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (certPaths.empty() || certPaths.size() > ServiceConstants::MAX_ENTERPRISE_RESIGN_CERT_NUM) {
        LOG_E(BMS_TAG_INSTALLD, "invalid certPaths");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    ErrCode ret = ERR_OK;
    for (const std::string &path : certPaths) {
        if (!InstalldOperator::IsValidCertPath(path)) {
            LOG_E(BMS_TAG_INSTALLD, "invalid certPath, certPath: %{private}s", path.c_str());
            ret = ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
            continue;
        }
        ErrCode result = InstalldOperator::DeleteCertAndRemoveKey(path);
        if (result != ERR_OK) {
            LOG_W(BMS_TAG_INSTALLD, "del cert failed %{public}s", path.c_str());
            ret = result;
        }
    }
    
    return ret;
}

ErrCode InstalldHostImpl::ExtractSkillsPackage(const SkillsPackageParam &param,
    std::vector<SkillsPackageInfo> &skillInfoList)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(param.bundleName) ||
        param.bundleName.find('/') != std::string::npos ||
        !InstalldOperator::IsValidPathByExtractSkillsPackage(param)) {
        LOG_E(BMS_TAG_INSTALLD,
            "Calling ExtractSkillsPackage with invalid param, bundleName:%{public}s, moduleName:%{public}s",
            param.bundleName.c_str(), param.moduleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return InstalldOperator::ExtractSkillsPackage(param, skillInfoList);
}

ErrCode InstalldHostImpl::GetCacheDiskUsageFromPath(const std::vector<std::string> &paths,
    int64_t &statSize, int64_t timeoutMs)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    std::vector<std::string> validPath;
    for (auto& item : paths) {
        if (InstalldOperator::IsValidPathByGetCacheDiskUsageFromPath(item)) {
            validPath.emplace_back(item);
        }
    }

    statSize = InstalldOperator::GetCacheDiskUsageFromPath(validPath, timeoutMs);
    return ERR_OK;
}

ErrCode InstalldHostImpl::DeleteOldCacheFiles(
    const std::vector<std::string> &paths, const uint64_t /*cacheSize*/, uint64_t & /*cleanedSize*/)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }

    std::vector<std::string> validPath;
    for (auto& item : paths) {
        if (InstalldOperator::IsValidPathByGetCacheDiskUsageFromPath(item)) {
            validPath.emplace_back(item);
        }
    }

    for (const auto &path : validPath) {
        InstalldOperator::DeleteFilesExceptDirs(path, {"/web"});
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::CreatePrintServiceDir(const std::string &bundleName, int32_t userId,
    int32_t appIndex, int32_t appUid)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName) || !InstalldOperator::IsValidUserId(userId) ||
        !InstalldOperator::IsValidAppIndex(appIndex) || !InstalldOperator::IsValidUid(appUid)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid params, bundleName: %{public}s, userId: %{public}d, "
            "appIndex: %{public}d, appUid: %{public}d", bundleName.c_str(), userId, appIndex, appUid);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    std::string printServiceBaseDir = PRINT_SERVICE_DATA_PATH;
    printServiceBaseDir = printServiceBaseDir.replace(
        printServiceBaseDir.find("%"), 1, std::to_string(userId));
    if (!InstalldOperator::IsExistDir(printServiceBaseDir)) {
        LOG_E(BMS_TAG_INSTALLD, "print service base dir not exists: %{public}s", printServiceBaseDir.c_str());
        return ERR_APPEXECFWK_PRINT_SERVICE_PARENT_DIR_NOT_EXISTS;
    }
    CreatePrintServiceDirInner(bundleName, userId, appIndex, appUid);
    return ERR_OK;
}

ErrCode InstalldHostImpl::BundleInstallFinished(const std::string &bundleName)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid bundleName: %{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    LOG_I(BMS_TAG_INSTALLD, "BundleInstallFinished bundleName=%{public}s", bundleName.c_str());
    return FileManagement::Decompress::BundelInstallFinished(bundleName);
}

ErrCode InstalldHostImpl::QueryProvisionInfoBySessionId(int32_t sessionId,
    const std::string &bundleName, SessionProvisionInfo &info)
{
    if (sessionId == 0) {
        // legacy install: the BMS-provided IPC params are authoritative
        return ERR_OK;
    }
    uint64_t cacheGeneration = 0;
    {
        std::lock_guard<std::mutex> lock(sessionProvisionCacheMutex_);
        auto it = sessionProvisionCache_.find(sessionId);
        if (it != sessionProvisionCache_.end()) {
            info = it->second;
            return ERR_OK;
        }
        // Snapshot the generation before the un-locked AT lookup below: a
        // ClearSessionProvisionCache racing the lookup bumps it, and the
        // re-check before the insert then drops the stale entry instead of
        // resurrecting a provision of an already-finished session.
        cacheGeneration = sessionProvisionCacheGeneration_;
    }
    std::vector<Security::AccessToken::TrustedBundleInfo> bundleInfoList;
    int32_t ret = Security::AccessToken::AccessTokenKit::GetCacheSignInfoBySessionId(sessionId,
        Security::AccessToken::SignInfoQueryFlag::QUERY_PROFILE, bundleInfoList);
    if (ret != Security::AccessToken::AccessTokenKitRet::RET_SUCCESS || bundleInfoList.empty()) {
        // fallback for clone or sandbox installs whose session cache is gone:
        // query by the original undecorated bundle name (same decoration-strip
        // and validation rules as IsValidBundleName; an invalid composite name
        // fails closed instead of querying the AT side with garbage).
        std::string originalBundleName;
        if (!InstalldOperator::GetOriginalBundleName(bundleName, originalBundleName)) {
            LOG_E(BMS_TAG_INSTALLD, "invalid composite bundle name for session %{public}d",
                sessionId);
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
        bundleInfoList.clear();
        // Dual-mode query mode: the check runs on the DECORATED input name (the
        // dual-mode prefix is already stripped from originalBundleName and would
        // never match there) — a dual-mode clone name queries the SUB-mode
        // identity, every other name queries the default/main mode; the explicit
        // mode avoids the CURRENT_MODE runtime resolution which is not allowed
        // for install paths. The prefix check is self-contained in the operator
        // because the installd process does not link DualModeHelper.
        Security::AccessToken::MultipleMode queryMode =
            InstalldOperator::IsDualModeCloneName(bundleName)
            ? Security::AccessToken::MultipleMode::SUB_MODE
            : Security::AccessToken::MultipleMode::DEFAULT_OR_MAIN_MODE;
        ret = Security::AccessToken::AccessTokenKit::GetHapSignInfo(
            originalBundleName,
            Security::AccessToken::SignInfoQueryFlag::QUERY_PROFILE, queryMode, bundleInfoList);
        if (ret != Security::AccessToken::AccessTokenKitRet::RET_SUCCESS || bundleInfoList.empty()) {
            LOG_E(BMS_TAG_INSTALLD, "query provision by session %{public}d failed, ret %{public}d",
                sessionId, ret);
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
    }
    const auto &trustedBundleInfo = bundleInfoList[0];
    if (trustedBundleInfo.profileData.profileBlock.size() >=
        static_cast<size_t>(ServiceConstants::MAX_PROFILE_BLOCK_LENGTH)) {
        // Cap the allocation BEFORE the copy into the session cache entry: the
        // per-param checks downstream only cover their own copies.
        LOG_E(BMS_TAG_INSTALLD, "profile block of session %{public}d exceeds the cap", sessionId);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    Security::Verify::ProvisionInfo provisionInfo;
    if (Security::Verify::ParseProvision(trustedBundleInfo.profileData.provisionRaw, provisionInfo) !=
        Security::Verify::AppProvisionVerifyResult::PROVISION_OK) {
        LOG_E(BMS_TAG_INSTALLD, "parse provision of session %{public}d failed", sessionId);
        return ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE;
    }
    FillSessionProvisionInfo(provisionInfo, trustedBundleInfo.profileData, info);
    if (info.profileBlock == nullptr && info.profileBlockLength > 0) {
        LOG_E(BMS_TAG_INSTALLD, "copy profile block of session %{public}d failed", sessionId);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    {
        std::lock_guard<std::mutex> lock(sessionProvisionCacheMutex_);
        if (sessionProvisionCacheGeneration_ != cacheGeneration) {
            // The session was cleared while the AT lookup was in flight: do not
            // resurrect the entry. The filled info is still returned to THIS
            // caller (the lookup started before the clear), it just does not
            // linger in the cache for later sessions.
            return ERR_OK;
        }
        // Capacity bound: entries of sessions abandoned by a crashed BMS process
        // are never evicted by ClearSessionProvisionCache (nobody finishes those
        // sessions). Drop the oldest entries when the bound is reached — this is
        // only a cache, a dropped entry is re-queried from the AT side on demand.
        if (sessionProvisionCache_.size() >= MAX_SESSION_PROVISION_CACHE_SIZE) {
            size_t evictCount = sessionProvisionCache_.size() - MAX_SESSION_PROVISION_CACHE_SIZE + 1;
            for (size_t i = 0; i < evictCount && !sessionProvisionCache_.empty(); i++) {
                sessionProvisionCache_.erase(sessionProvisionCache_.begin());
            }
        }
        sessionProvisionCache_[sessionId] = info;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetResolvedApl(const CreateDirParam &createDirParam)
{
    if (createDirParam.sessionId == 0) {
        return ERR_OK;
    }
    SessionProvisionInfo info;
    ErrCode ret = QueryProvisionInfoBySessionId(createDirParam.sessionId,
        createDirParam.bundleName, info);
    if (ret != ERR_OK) {
        return ret;
    }
    if (info.bundleName.empty()) {
        // A parsed provision always carries a bundle name — an empty one means
        // the session provision is malformed, and trusting the caller-provided
        // APL then would silently skip the cross-check (fail-open). Fail closed.
        LOG_E(BMS_TAG_INSTALLD, "session provision has no bundle name, session %{public}d",
            createDirParam.sessionId);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (info.apl != createDirParam.apl) {
        LOG_E(BMS_TAG_INSTALLD, "apl mismatch, session %{public}d ipc apl %{public}s at apl %{public}s",
            createDirParam.sessionId, createDirParam.apl.c_str(), info.apl.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::ClearSessionProvisionCache(int32_t sessionId)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "permission denied");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    std::lock_guard<std::mutex> lock(sessionProvisionCacheMutex_);
    sessionProvisionCache_.erase(sessionId);
    ++sessionProvisionCacheGeneration_;
    return ERR_OK;
}

ErrCode InstalldHostImpl::MigrateBundleDirsOwner(const CreateDirParam &createDirParam)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    // Defensive parse: callers pass the ORIGINAL bundle name, but a decorated
    // one (clone prefix) must still validate instead of being rejected.
    std::string originalBundleName = createDirParam.bundleName;
    if (createDirParam.bundleName.find(ServiceConstants::CLONE_PREFIX) == 0) {
        int32_t parsedIndex = 0;
        BundleCloneCommonHelper::ParseCloneDataDir(createDirParam.bundleName, originalBundleName, parsedIndex);
    }
    if (!InstalldOperator::IsValidBundleName(originalBundleName) ||
        !InstalldOperator::IsValidUserId(createDirParam.userId) || !InstalldOperator::IsValidUid(createDirParam.uid) ||
        !InstalldOperator::IsValidUid(createDirParam.gid) ||
        !InstalldOperator::IsValidAppIndex(createDirParam.appIndex)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid params, bundleName: %{public}s, userId: %{public}d, "
            "appIndex: %{public}d, newUid: %{public}d",
            originalBundleName.c_str(), createDirParam.userId, createDirParam.appIndex, createDirParam.uid);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    // Refresh the app-uid-bound dirs to the new uid with the SAME dir set as
    // the unlock refresh (UpdateAppDataMgr::UpdateAppDataDirSelinuxLabel):
    // 1) replay CreateBundleDataDir — the known dirs (el1~el4 base/database
    //    trees plus the sub-dirs, extension, shader, log, sharefiles,
    //    distributedfile, backup, share, cloud and print dirs) get owner/mode/
    //    label re-applied with the new uid, the existing trees are recursively
    //    migrated (CheckPathIsSame -> chmod + ChangeDirOwnerRecursively on
    //    mismatch) and a missing dir is re-created;
    // 2) refresh the el5 screen-lock data trees when BMS flags them
    //    (isContainsEl5Dir, the same permission gate as the unlock refresh),
    //    including the encryption policy rebind.
    // Best effort — the owner change cannot be undone, so every step still
    // runs after a failure and the first failure is returned.
    // The clone trees live under the decorated name, mirroring the creation
    // sites (CreateBundleDataDir receives the effective name from BMS; the
    // print service dir derives the same decoration itself).
    std::string effectiveBundleName = (createDirParam.appIndex > 0)
        ? BundleCloneCommonHelper::GetCloneDataDir(originalBundleName, createDirParam.appIndex)
        : originalBundleName;
    CreateDirParam replayParam = createDirParam;
    replayParam.bundleName = effectiveBundleName;
    // The print service dir derives its own clone decoration from appIndex
    // (CreatePrintServiceDirInner); with the already-decorated bundleName the
    // index must be reset, otherwise the dir name is decorated twice.
    replayParam.appIndex = 0;
    ErrCode result = CreateBundleDataDir(replayParam);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLD, "replay bundle data dirs failed, bundleName: %{public}s "
            "userId: %{public}d newUid: %{public}d ret: %{public}d",
            originalBundleName.c_str(), createDirParam.userId, createDirParam.uid, result);
    }
    if (!createDirParam.isContainsEl5Dir) {
        return result;
    }
    // el5: owner migration only (gid = uid, the app's gid equals its uid); the
    // SELinux label is name-based and unaffected by the chown, so no label
    // replay here. A missing user-level el5 parent means no el5 storage — skip.
    std::string el5Root = std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) +
        ServiceConstants::PATH_SEPARATOR + std::to_string(createDirParam.userId);
    if (access(el5Root.c_str(), F_OK) != 0) {
        LOG_W(BMS_TAG_INSTALLD, "el5 user directory %{private}s does not existed", el5Root.c_str());
        return result;
    }
    std::vector<std::pair<std::string, int32_t>> el5Dirs = {
        {el5Root + ServiceConstants::BASE + effectiveBundleName, S_IRWXU},
        {el5Root + ServiceConstants::DATABASE + effectiveBundleName, S_IRWXU | S_IRWXG},
    };
    for (const auto &el5Dir : el5Dirs) {
        if (!InstalldOperator::MkOwnerDir(el5Dir.first, el5Dir.second,
            createDirParam.uid, createDirParam.uid)) {
            LOG_E(BMS_TAG_INSTALLD, "migrate el5 dir failed, path: %{private}s errno: %{public}d",
                el5Dir.first.c_str(), errno);
            if (result == ERR_OK) {
                result = ERR_APPEXECFWK_INSTALLD_MIGRATE_DIR_OWNER_FAILED;
            }
        }
    }
    // The el5 key is generated per (uid, bundleName) (GenerateAppKey takes the
    // uid as input): rebind it to the new uid, otherwise the refreshed identity
    // cannot decrypt the el5 trees. The keyId is only logged on the BMS side,
    // so it is dropped here.
    EncryptionParam encryptionParam(effectiveBundleName, "", createDirParam.uid,
        createDirParam.userId, EncryptionDirType::APP);
    std::string keyId;
    if (!InstalldOperator::GenerateKeyIdAndSetPolicy(encryptionParam, keyId)) {
        LOG_E(BMS_TAG_INSTALLD, "rebind el5 encryption policy failed, bundleName: %{public}s",
            effectiveBundleName.c_str());
        if (result == ERR_OK) {
            result = ERR_APPEXECFWK_INSTALLD_GENERATE_KEY_FAILED;
        }
    }
    return result;
}

ErrCode InstalldHostImpl::LinkDedupedSo(const std::string &bundleName, const std::string &libraryPath,
    const std::string &sha256, uint32_t &resultCode)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "LinkDedupedSo %{private}s failed for permission denied",
            libraryPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (bundleName.empty() || libraryPath.empty() || sha256.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "LinkDedupedSo failed for invalid param");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "LinkDedupedSo failed for invalid bundleName %{public}s",
            bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::IsValidDedupSoPath(bundleName, libraryPath)) {
        LOG_E(BMS_TAG_INSTALLD, "LinkDedupedSo failed for invalid libraryPath %{private}s",
            libraryPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!InstalldOperator::IsValidDedupSoSha256(sha256)) {
        LOG_E(BMS_TAG_INSTALLD, "LinkDedupedSo failed for invalid sha256");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return InstalldOperator::LinkDedupedSo(libraryPath, sha256, resultCode);
}

ErrCode InstalldHostImpl::CreateReconcileCache(const ReconcileCacheParam &param)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    // Effective bundle name is accepted: clone/dual-mode prefixed names pass
    // IsValidBundleName, raw names keep the whitelist charset (no "/" or "..").
    if (!InstalldOperator::IsValidBundleName(param.bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid params, bundleName: %{public}s",
            param.bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return InstalldOperator::WriteReconcileCache(param);
}

ErrCode InstalldHostImpl::RemoveReconcileCache(const std::string &bundleName)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid params, bundleName: %{public}s",
            bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return InstalldOperator::RemoveReconcileCacheFiles(bundleName);
}

ErrCode InstalldHostImpl::ParseReconcileCache(const std::string &bundleName,
    ReconcileCacheParam &param)
{
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (!InstalldOperator::IsValidBundleName(bundleName)) {
        LOG_E(BMS_TAG_INSTALLD, "invalid params, bundleName: %{public}s",
            bundleName.c_str());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return InstalldOperator::ParseReconcileCacheFile(bundleName, param);
}

ErrCode InstalldHostImpl::QueryAllReconcileCache(std::vector<ReconcileCacheParam> &params)
{
    // v13 batch query: installd-only surface (no BMS relay), so the caller
    // gate is installd's own foundation-process check — same trusted-caller
    // contract as the single record parse.
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    return InstalldOperator::QueryAllReconcileCacheFiles(params);
}

ErrCode InstalldHostImpl::BatchCreateReconcileCache(const std::vector<ReconcileCacheParam> &params,
    int32_t &failedCount)
{
    // v15 batch create: installd-only surface (no BMS relay), so the caller
    // gate is installd's own foundation-process check — same trusted-caller
    // contract as the single record write and the batch query.
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    return InstalldOperator::BatchWriteReconcileCache(params, failedCount);
}

ErrCode InstalldHostImpl::ResolveVnodePath(uint64_t vnode, std::string &path)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (!InstalldPermissionMgr::VerifyCallingPermission(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLD, "[EXEC_FIX] installd permission denied, only used for foundation process");
        return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
    }
    if (vnode == 0) {
        LOG_E(BMS_TAG_INSTALLD, "[EXEC_FIX] vnode is 0");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return InstalldOperator::ResolveVnodePath(vnode, path);
}
}  // namespace AppExecFwk
}  // namespace OHOS
