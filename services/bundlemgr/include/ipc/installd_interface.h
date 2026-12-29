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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_INSTALLD_INTERFACE_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_INSTALLD_INTERFACE_H

#include <map>
#include <string>
#include <unordered_set>
#include <vector>

#include "iremote_broker.h"

#include "aot/aot_args.h"
#include "appexecfwk_errors.h"
#include "bundle_service_constants.h"
#include "bundle_storage_stats.h"
#include "enterprise_cert_info.h"
#include "ipc/check_encryption_param.h"
#include "ipc/code_signature_param.h"
#include "ipc/copy_hap_to_install_path_param.h"
#include "ipc/create_dir_param.h"
#include "ipc/encryption_param.h"
#include "ipc/extract_hnp_files_param.h"
#include "ipc/extract_module_files_param.h"
#include "ipc/extract_param.h"
#include "ipc/file_stat.h"
#include "ipc/hap_module_extract_param.h"
#include "ipc/install_hnp_param.h"
#include "ipc/move_hap_to_install_dir_param.h"
#include "ipc/reconcile_cache_param.h"
#include "ipc/skills_package_param.h"
#include "ipc/verify_bin_param.h"
#include "installd/installd_constants.h"
#include "quick_fix/hqf_info.h"
#include "skills_installer/skills_package_info.h"

namespace OHOS {
namespace AppExecFwk {
struct QuickFixTargetParam {
    QuickFixType type = QuickFixType::UNKNOWN;
    std::string targetPathSuffix;
};

// v15: the reconcile-cache record list bound of one batch transfer — shared
// by the proxy's pre-send check (request side, invalid caller input) and the
// host's read-side check (wire defense). Mirrors the batch-query reply bound.
constexpr int32_t MAX_RECONCILE_CACHE_PARCEL_COUNT = 10000;

class IInstalld : public IRemoteBroker {
public:
    DECLARE_INTERFACE_DESCRIPTOR(u"ohos.appexecfwk.Installd");
    /**
     * @brief Create a bundle code directory.
     * @param bundleName Indicates the bundle name for path validation.
     * @param scene Indicates the scene code for path validation.
     * @param bundleDir Indicates the bundle code directory path that to be created.
     * @return Returns ERR_OK if the bundle directory created successfully; returns error code otherwise.
     */
    virtual ErrCode CreateBundleDir(const std::string &bundleName, BundleDirScene scene, const std::string &bundleDir)
    {
        return ERR_OK;
    }
    /**
     * @brief Extract the files of a HAP module with path construction in installd.
     * @param param Indicates the HAP module extract parameters.
     * @return Returns ERR_OK if the HAP file extracted successfully; returns error code otherwise.
     */
    virtual ErrCode ExtractHapModuleFiles(const HapModuleExtractParam &param)
    {
        return ERR_OK;
    }
    /**
     * @brief Extract quick fix so files.
     * @param bundleName Indicates the bundle name for path construction and validation.
     * @param hqfFilePath Indicates the source HQF file path.
     * @param nativeLibraryPath Indicates the native library relative path.
     * @param cpuAbi Indicates the cpuAbi.
     * @param isReplace Indicates whether it's replace mode.
     * @param versionCode Indicates the version code for patch path construction.
     * @param targetPathSuffix Indicates the optional target path suffix.
     * @return Returns ERR_OK if extracted successfully; returns error code otherwise.
     */
    virtual ErrCode ExtractQuickFixSoFile(const std::string &bundleName, const std::string &hqfFilePath,
        const std::string &nativeLibraryPath, const std::string &cpuAbi, bool isReplace, int32_t versionCode,
        const std::string &targetPathSuffix)
    {
        return ERR_OK;
    }

    virtual ErrCode ExtractQuickFixRes(const std::string &bundleName, const std::string &moduleName,
        const std::string &hqfFilePath, bool needFakeDecompression)
    {
        return ERR_OK;
    }

    virtual ErrCode ExtractSoFiles(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, const std::string &cpuAbi, bool needFakeDecompression,
        bool isSystemApp, bool appendModuleName)
    {
        return ERR_OK;
    }

    virtual ErrCode ExtractArkProfile(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, int32_t userId)
    {
        return ERR_OK;
    }

    virtual ErrCode ExtractArkNative(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, const std::string &cpuAbi,
        bool needFakeDecompression, bool isSystemApp, int32_t userId)
    {
        return ERR_OK;
    }

    virtual ErrCode ExtractResourceFiles(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, bool needFakeDecompression, bool useNewCodeDir, bool useModuleTmp)
    {
        return ERR_OK;
    }

    virtual ErrCode ExtractResFileDir(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, bool needFakeDecompression, bool isSystemApp,
        bool useNewCodeDir, bool useModuleTmp, const bool hasBuildHash)
    {
        return ERR_OK;
    }

    virtual ErrCode ExtractNPAPIPlugin(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, int32_t userId)
    {
        return ERR_OK;
    }

    /**
     * @brief Extract plugin module files.
     * @param param Indicates the plugin module extract param.
     * @return Returns ERR_OK if extracted successfully; returns error code otherwise.
     */
    virtual ErrCode ExtractPluginModuleFiles(const ExtractModuleFilesParam &param)
    {
        return ERR_OK;
    }

    /**
     * @brief Extract service module files with path construction in installd.
     * @param param Indicates the ExtractModuleFilesParam containing all parameters.
     * @return Returns ERR_OK if extracted successfully; returns error code otherwise.
     */
    virtual ErrCode ExtractServiceModuleFiles(const ExtractModuleFilesParam &param)
    {
        return ERR_OK;
    }

    /**
     * @brief Extract shared module files for HSP installation.
     * @param param Contains bundleName, versionCode, moduleName, bundlePath, nativeLibraryPath, cpuAbi,
     *              needFakeDecompression and isSystemApp.
     * @return Returns ERR_OK if extracted successfully; returns error code otherwise.
     */
    virtual ErrCode ExtractSharedModuleFiles(const ExtractModuleFilesParam &param)
    {
        return ERR_OK;
    }

    /**
     * @brief Copy HAP file to temp path for sandbox access.
     * @param bundleName Indicates the bundle name for path validation.
     * @param hapRealPath Indicates the real HAP file path after RevertToRealPath mapping.
     * @param tempDirName Indicates the temp directory name (timestamp_counter format).
     * @param hapFileName Indicates the HAP file name extracted from sandbox path.
     * @return Returns ERR_OK if copied successfully; returns error code otherwise.
     */
    virtual ErrCode CopyHapToTempPath(const std::string &bundleName, const std::string &hapRealPath,
        const std::string &tempDirName, const std::string &hapFileName)
    {
        return ERR_OK;
    }

    virtual ErrCode ExtractHnpFilesByScene(const ExtractHnpFilesParam &extractHnpFilesParam)
    {
        return ERR_OK;
    }

    /**
     * @brief Copy AP file for AOT profile.
     * @param bundleName Indicates the bundle name for path construction and validation.
     * @param moduleName Indicates the module name for merged/rt selection.
     * @param userId Indicates the user ID for ark profile path construction.
     * @return Returns ERR_OK if copied successfully; returns error code otherwise.
     */
    virtual ErrCode CopyApFile(const std::string &bundleName, const std::string &moduleName, int32_t userId)
    {
        return ERR_OK;
    }

    virtual ErrCode ProcessBundleInstallNative(const InstallHnpParam &installHnpParam)
    {
        return ERR_OK;
    }

    virtual ErrCode ProcessBundleUnInstallNative(const std::string &userId, const std::string &bundleName)
    {
        return ERR_OK;
    }

    virtual ErrCode ExecuteAOT(const AOTArgs &aotArgs, std::vector<uint8_t> &pendSignData)
    {
        return ERR_APPEXECFWK_INSTALLD_AOT_EXECUTE_FAILED;
    }

    virtual ErrCode PendSignAOT(const std::string &anFileName, const std::vector<uint8_t> &signData)
    {
        return ERR_APPEXECFWK_INSTALLD_SIGN_AOT_FAILED;
    }

    virtual ErrCode StopAOT()
    {
        return ERR_APPEXECFWK_INSTALLD_STOP_AOT_FAILED;
    }

    virtual ErrCode DeleteUninstallTmpDirs(const std::vector<std::string> &dirs)
    {
        return ERR_APPEXECFWK_INSTALLD_REMOVE_DIR_FAILED;
    }
    /**
     * @brief Rename the module directory from temporaily path to the real path.
     * @param oldPath Indicates the old path name.
     * @param newPath Indicates the new path name.
     * @param bundleName Indicates the bundle name for path validation.
     * @param scene Indicates the scene code for path validation.
     * @return Returns ERR_OK if the module directory renamed successfully; returns error code otherwise.
     * @deprecated Kept only for compatibility. New scenarios must use the semantic rename interfaces
     *             (RenameModuleInstallDir / RenameLibsInstallDir / RenameSoInstallDir / RenameBundleCodeDir /
     *             RenameSkillModuleInstallDir / RenameSkillModuleTempDir) so that installd constructs the paths.
     */
    virtual ErrCode RenameModuleDir(const std::string &oldDir, const std::string &newDir, const std::string &bundleName,
        BundleDirScene scene)
    {
        return ERR_OK;
    }
    /**
     * @brief Rename a module install directory from the temporary path to the real path.
     *        Both paths are constructed in installd; the caller only passes semantic parameters.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @param moduleName Indicates the module name whose temp directory is renamed.
     * @return Returns ERR_OK if the module directory renamed successfully; returns error code otherwise.
     */
    virtual ErrCode RenameModuleInstallDir(const std::string &bundleName, const std::string &moduleName)
    {
        return ERR_OK;
    }
    /**
     * @brief Rename the libs install directory from the temporary path to the real path.
     *        Both paths are constructed in installd; the caller only passes semantic parameters.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @return Returns ERR_OK if the libs directory renamed successfully; returns error code otherwise.
     */
    virtual ErrCode RenameLibsInstallDir(const std::string &bundleName)
    {
        return ERR_OK;
    }
    /**
     * @brief Rename the so directory from the temporary path to the real path.
     *        Both paths are constructed in installd; the caller only passes semantic parameters.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @param relativeSoPath Indicates the so directory path relative to the bundle code directory.
     * @return Returns ERR_OK if the so directory renamed successfully; returns error code otherwise.
     */
    virtual ErrCode RenameSoInstallDir(const std::string &bundleName, const std::string &relativeSoPath)
    {
        return ERR_OK;
    }
    /**
     * @brief Rename the bundle code directory between install states (real/+old-/+new-/+temp-).
     *        Both paths are constructed in installd; the caller only passes semantic parameters.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @param op Indicates the rename operation between install states.
     * @return Returns ERR_OK if the bundle code directory renamed successfully; returns error code otherwise.
     */
    virtual ErrCode RenameBundleCodeDir(const std::string &bundleName, CodeDirRenameOp op)
    {
        return ERR_OK;
    }
    /**
     * @brief Rename a skill module install directory from the temporary path to the real path.
     *        Both paths are constructed in installd; the caller only passes semantic parameters.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @param moduleName Indicates the module name whose temp directory is renamed.
     * @return Returns ERR_OK if the skill module directory renamed successfully; returns error code otherwise.
     */
    virtual ErrCode RenameSkillModuleInstallDir(const std::string &bundleName, const std::string &moduleName)
    {
        return ERR_OK;
    }
    /**
     * @brief Rename a skill module temp directory ({module}+temp) to the real path.
     *        Both paths are constructed in installd; the caller only passes semantic parameters.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @param moduleName Indicates the module name whose temp directory is renamed.
     * @return Returns ERR_OK if the skill module directory renamed successfully; returns error code otherwise.
     */
    virtual ErrCode RenameSkillModuleTempDir(const std::string &bundleName, const std::string &moduleName)
    {
        return ERR_OK;
    }
    /**
     * @brief Create a bundle data directory.
     * @param createDirParam Indicates param to be set to the directory.
     * @return Returns ERR_OK if the bundle data directory created successfully; returns error code otherwise.
     */
    virtual ErrCode CreateBundleDataDir(const CreateDirParam &createDirParam)
    {
        return ERR_OK;
    }

    virtual ErrCode CreateBundleDataDirWithVector(const std::vector<CreateDirParam> &createDirParams)
    {
        return ERR_OK;
    }
    /**
     * @brief Remove a bundle data directory.
     * @param bundleDir Indicates the bundle data directory path that to be created.
     * @param userid Indicates userid to be set to the directory.
     * @return Returns ERR_OK if the bundle data directory created successfully; returns error code otherwise.
     */
    virtual ErrCode RemoveBundleDataDir(const std::string &bundleDir, const int32_t userId,
        bool isAtomicService = false, const bool async = false)
    {
        return ERR_OK;
    }
    /**
     * @brief Remove a module and it's abilities data directory.
     * @param ModuleDir Indicates the module data directory path that to be created.
     * @param userid Indicates userid to be set to the directory.
     * @return Returns ERR_OK if the data directories created successfully; returns error code otherwise.
     */
    virtual ErrCode RemoveModuleDataDir(const std::string &ModuleDir, const int userid)
    {
        return ERR_OK;
    }
    /**
     * @brief Remove a directory.
     * @param dir Indicates the directory path that to be removed.
     * @param scene Indicates the scene code for path validation.
     * @param bundleName Indicates the bundle name for path validation.
     * @return Returns ERR_OK if the  directory removed successfully; returns error code otherwise.
     */
    virtual ErrCode RemoveDir(const std::string &dir, BundleDirScene scene, const std::string &bundleName = "",
        bool async = false)
    {
        return ERR_OK;
    }
    /**
     * @brief Get disk usage for dir.
     * @param path Indicates the directory vector.\
     * @param bundleName Indicates the bundle name for path validation.
     * @param scene Indicates the scene code for path validation.
     * @param statSize Indicates size of path.
     * @return Returns true if successfully; returns false otherwise.
     */
    virtual ErrCode GetDiskUsageFromPath(const std::vector<std::string> &path, const std::string &bundleName,
        BundleDirScene scene, int64_t &statSize, int64_t timeoutMs = -1)
    {
        statSize = 0;
        return ERR_OK;
    }
    /**
     * @brief Get bundle inode count for UID.
     * @param uid The user ID of the application.
     * @param inodeCount Output parameter for inode count.
     * @param bundleName Indicates the bundle name for the scan routing.
     * @param userId Indicates the user Id for the scan routing.
     * @param appIndex Indicates the app index for the scan routing.
     * @return Returns ERR_OK if get bundle inode successfully; on scan
     *         failure returns the error.
     */
    virtual ErrCode GetBundleInodeCount(int32_t uid, uint64_t &inodeCount,
        const std::string &bundleName = "", const int32_t userId = -1, const int32_t appIndex = 0)
    {
        return ERR_OK;
    }
    /**
     * @brief Clean all files in a bundle data directory.
     * @param bundleDir Indicates the data directory path that to be cleaned.
     * @return Returns ERR_OK if the data directory cleaned successfully; returns error code otherwise.
     */
    virtual ErrCode CleanBundleDataDir(const std::string &bundleDir, const std::string &bundleName, int32_t userId)
    {
        return ERR_OK;
    }
    /**
     * @brief Clean a bundle data directory.
     * @param bundleName Indicates the bundleName data directory path that to be cleaned.
     * @param userid Indicates userid to be set to the directory.
     * @param appIndex Indicates userid to be set to the directory.
     * @return Returns ERR_OK if the bundle data directory cleaned successfully; returns error code otherwise.
     */
    virtual ErrCode CleanBundleDataDirByName(const std::string &bundleName, const int userid, const int appIndex = 0,
        const bool isAtomicService = false)
    {
        return ERR_OK;
    }

    virtual ErrCode CleanBundleDirs(const std::vector<std::string> &dirs, bool keepParent,
        const std::string &bundleName, BundleDirScene scene)
    {
        return ERR_OK;
    }
    /**
     * @brief Get bundle Stats.
     * @param bundleName Indicates the bundle name.
     * @param userId Indicates the user Id.
     * @param bundleStats Indicates the bundle Stats.
     * @return Returns ERR_OK if get stats successfully; returns error code otherwise.
     */
    virtual ErrCode GetBundleStats(const std::string &bundleName, const int32_t userId,
        std::vector<int64_t> &bundleStats, const std::unordered_set<int32_t> &uids, const int32_t appIndex = 0,
        const uint32_t statFlag = 0, const std::vector<std::string> &moduleNameList = {},
        int64_t *inodeCount = nullptr)
    {
        return ERR_OK;
    }

    virtual ErrCode BatchGetBundleStats(const std::vector<std::string> &bundleNames,
        const std::unordered_map<std::string, std::unordered_set<int32_t>> &uidMap,
        std::vector<BundleStorageStats> &bundleStats, const int32_t userId = -1)
    {
        return ERR_OK;
    }

    virtual ErrCode GetAllBundleStats(std::vector<int64_t> &bundleStats,
        const std::vector<int32_t> &uids, const std::vector<std::string> &bundleNames = {},
        const int32_t userId = -1)
    {
        return ERR_OK;
    }
    /**
     * @brief Set dir apl.
     * @param dir Indicates the data dir.
     * @param bundleName Indicates the bundle name.
     * @param apl Indicates the apl type.
     * @param isPreInstallApp Indicates the bundle install type.
     * @param debug Indicates the bundle debug mode.
     * @param uid Indicates the uid.
     * @return Returns ERR_OK if set apl successfully; returns error code otherwise.
     */
    virtual ErrCode SetDirApl(const std::string &dir, const std::string &bundleName, const std::string &apl,
        bool isPreInstallApp, bool debug, int32_t uid)
    {
        return ERR_OK;
    }

    virtual ErrCode SetDirsApl(const CreateDirParam &createDirParam, bool isExtensionDir)
    {
        return ERR_OK;
    }

    virtual ErrCode SetFileConForce(const std::vector<std::string> &paths, const CreateDirParam &createDirParam)
    {
        return ERR_OK;
    }

    virtual ErrCode StopSetFileCon(const CreateDirParam &createDirParam, int32_t reason)
    {
        return ERR_OK;
    }

    /**
     * @brief Set dir apl.
     * @param dir Indicates the data dir.
     * @return Returns ERR_OK if set apl successfully; returns error code otherwise.
     */
    virtual ErrCode SetArkStartupCacheApl(const std::string &bundleName, const std::string &dir)
    {
        return ERR_OK;
    }

    /**
     * @brief Get all cache file path.
     * @param dir Indicates the data dir.
     * @param cachesPath Indicates the cache file path.
     * @return Returns ERR_OK if get cache file path successfully; returns error code otherwise.
     */
    virtual ErrCode GetBundleCachePath(const std::string &dir, std::vector<std::string> &cachePath)
    {
        return ERR_OK;
    }
    /**
     * @brief Scan dir by scanMode and resultMode. this interface has higher permissions to scan.
     * @param dir Indicates the directory to be scanned.
     * @param scanMode Indicates the scan mode.
     *                 Scan all subfiles and subfolders in the directory in SUB_FILE_ALL mode
     *                 Scan all subfolders in the directory in SUB_FILE_DIR mode
     *                 Scan all subfiles in the directory in SUB_FILE_FILE mode
     * @param resultMode Indicates the result mode.
     *                 Get absolute path in ABSOLUTE_PATH mode
     *                 Get relative path in RELATIVE_PATH mode
     * @return Returns ERR_OK if scan dir successfully; returns error code otherwise.
     */
    virtual ErrCode ScanDir(
        const std::string &dir, ScanMode scanMode, ResultMode resultMode, std::vector<std::string> &paths)
    {
        return ERR_OK;
    }

    /**
     * @brief Move hap or hsp file from the temp install dir to the real install dir under the bundle code dir.
     *        Both paths are constructed inside the installd process, only the path fragments are passed.
     * @param moveHapToInstallDirParam Indicates the parameters for move hap to install dir:
     *        bundleName is the dir name under the bundle code dir, modulePackage is the dir name of the temp
     *        install path, hapFileName is the hap or hsp file name (named after the module name) and is also
     *        the file name of the real install path, isUpdate indicates whether the temp install path is under
     *        the module tmp dir, isFeatureNeedUninstall indicates whether the temp install path is under the
     *        new code dir.
     * @return Returns ERR_OK if move file successfully; returns error code otherwise.
     */
    virtual ErrCode MoveHapToInstallDir(const MoveHapToInstallDirParam &moveHapToInstallDirParam)
    {
        return ERR_OK;
    }

    /**
     * @brief Move hap or hsp file to the temp dir of the bundle under the bms bundle manager service path.
     *        The source and target paths are constructed inside the installd process.
     * @param bundleName Indicates the bundle name.
     * @param hapFileName Indicates the hap or hsp file name under the bundle code dir of the bundle.
     *                     The source path is built in installd.
     * @param hapIndex Indicates the index of the hap file, which is used to build the target file name.
     * @return Returns ERR_OK if move file successfully; returns error code otherwise.
     */
    virtual ErrCode MoveHapToTempDir(const std::string &bundleName, const std::string &hapFileName, int32_t hapIndex)
    {
        return ERR_OK;
    }

    /**
     * @brief Rename the driver ko file from the temp dest path to the real dest path under the driver ko
     *        dest dir. Both paths are constructed inside the installd process.
     * @param bundleName Indicates the bundle name.
     * @param moduleName Indicates the module name.
     * @param fileName Indicates the driver ko file name.
     * @return Returns ERR_OK if rename driver ko file successfully; returns error code otherwise.
     */
    virtual ErrCode RenameDriverKoFile(const std::string &bundleName, const std::string &moduleName,
        const std::string &fileName)
    {
        return ERR_OK;
    }

    /**
     * @brief Rename the driver so file from the temp dest path to the real dest path. Both paths are
     *        constructed inside the installd process.
     * @param bundleName Indicates the bundle name.
     * @param moduleName Indicates the module name.
     * @param fileName Indicates the driver so file name.
     * @param driverDir Indicates the driver so dest dir, which is relative to the system service dir,
     *        such as print_service/.
     * @return Returns ERR_OK if rename driver so file successfully; returns error code otherwise.
     */
    virtual ErrCode RenameDriverSoFile(const std::string &bundleName, const std::string &moduleName,
        const std::string &fileName, const std::string &driverDir)
    {
        return ERR_OK;
    }

    /**
     * @brief Move extend resource file to the extend resource dir of the bundle. The target path is
     *        constructed inside the installd process.
     * @param bundleName Indicates the bundle name.
     * @param srcFilePath Indicates the source extend resource file path.
     * @return Returns ERR_OK if move file successfully; returns error code otherwise.
     */
    virtual ErrCode MoveExtendResourceFileToTempDir(const std::string &bundleName, const std::string &srcFilePath)
    {
        return ERR_OK;
    }

    /**
     * @brief Move extend resource file from the temp file name to the real file name under the extend resource
     *        dir of the bundle. Both paths are constructed inside the installd process.
     * @param bundleName Indicates the bundle name.
     * @param moduleName Indicates the module name, which is used to build the real file name.
     * @param tempFileName Indicates the temp file name under the extend resource dir.
     * @return Returns ERR_OK if move file successfully; returns error code otherwise.
     */
    virtual ErrCode MoveExtendResourceFileToInstallDir(const std::string &bundleName, const std::string &moduleName,
        const std::string &tempFileName)
    {
        return ERR_OK;
    }

    /**
     * @brief Move shared hsp file from the temp hsp path to the real hsp path under the version dir.
     *        Both paths are constructed inside the installd process.
     * @param bundleName Indicates the bundle name.
     * @param moduleName Indicates the module name.
     * @param versionCode Indicates the version code for the version dir.
     * @param isEscape Indicates whether the real hsp file name is with the escape suffix.
     * @return Returns ERR_OK if move file successfully; returns error code otherwise.
     */
    virtual ErrCode MoveHspToInstallDir(const std::string &bundleName, const std::string &moduleName,
        uint32_t versionCode, bool isEscape)
    {
        return ERR_OK;
    }

    /**
     * @brief Move abc file from the temp verify dir to the real verify dir under the bundle code dir.
     *        Both paths are constructed inside the installd process.
     * @param bundleName Indicates the bundle name.
     * @param abcRelativePath Indicates the abc file relative path under the verify dir.
     * @return Returns ERR_OK if move file successfully; returns error code otherwise.
     */
    virtual ErrCode MoveAbcFileToRealDir(const std::string &bundleName, const std::string &abcRelativePath)
    {
        return ERR_OK;
    }

    /**
     * @brief Rename the sandbox dir of the specified user to +backup+sandboxDir under all
     *        bundle data prefix paths. The full paths are concatenated inside the installd
     *        process, the caller can only control userId and sandboxDir.
     * @param userId Indicates the user id.
     * @param sandboxDir Indicates the sandbox directory name of the bundle under the data
     *        prefix paths, which is the bundleName for normal bundles and the data dir name
     *        (e.g. +clone-N+bundleName) for clone/sandbox bundles.
     * @return Returns ERR_OK if backup successfully; returns error code otherwise.
     */
    virtual ErrCode BackupSandboxDir(int32_t userId, const std::string &sandboxDir)
    {
        return ERR_OK;
    }

    /**
     * @brief Rename the +backup+sandboxDir of the specified user back to sandboxDir under
     *        all bundle data prefix paths.
     * @param userId Indicates the user id.
     * @param sandboxDir Indicates the sandbox directory name of the bundle.
     * @return Returns ERR_OK if recover successfully; returns error code otherwise.
     */
    virtual ErrCode RecoverSandboxDir(int32_t userId, const std::string &sandboxDir)
    {
        return ERR_OK;
    }

    /**
     * @brief Rename the sandbox dir of the specified user to +delete+sandboxDir under all
     *        bundle data prefix paths.
     * @param userId Indicates the user id.
     * @param sandboxDir Indicates the sandbox directory name of the bundle.
     * @return Returns ERR_OK if delete successfully; returns error code otherwise.
     */
    virtual ErrCode DeleteSandboxDir(int32_t userId, const std::string &sandboxDir)
    {
        return ERR_OK;
    }

    /**
     * @brief Rename the +backup+sandboxDir of the specified user to +delete+sandboxDir
     *        under all bundle data prefix paths.
     * @param userId Indicates the user id.
     * @param sandboxDir Indicates the sandbox directory name of the bundle.
     * @return Returns ERR_OK if delete backup successfully; returns error code otherwise.
     */
    virtual ErrCode DeleteBackupSandboxDir(int32_t userId, const std::string &sandboxDir)
    {
        return ERR_OK;
    }

    /**
     * @brief Copy shared hsp file to the shared hsp install dir under the bundle code dir.
     * @param bundleName Indicates the bundle name.
     * @param moduleName Indicates the module name.
     * @param sourceHspPath Indicates the source hsp file path in the security dir.
     * @param versionCode Indicates the version code for the version dir.
     * @param sourceSignaturePath Indicates the source code signature file path in the security dir.
     * @return Returns ERR_OK if copy shared hsp successfully; returns error code otherwise.
     */
    virtual ErrCode CopySharedHsp(const std::string &bundleName, const std::string &moduleName,
        const std::string &sourceHspPath, uint32_t versionCode, const std::string &sourceSignaturePath)
    {
        return ERR_OK;
    }

    /**
     * @brief Copy skill hsp file from security stream install dir to skill install dir.
     * @param bundleName Indicates the bundle name.
     * @param moduleName Indicates the module name.
     * @param hspFileName Indicates the source hsp file name.
     * @param sourceTempDir Indicates the source temp dir.
     * @param isUpdate Indicates whether the module is being updated.
     * @return Returns ERR_OK if copy skill hsp successfully; returns error code otherwise.
     */
    virtual ErrCode CopySkillHsp(const std::string &bundleName, const std::string &moduleName,
        const std::string &hspFileName, const std::string &sourceTempDir, bool isUpdate)
    {
        return ERR_OK;
    }

    /**
     * @brief Copy pgo file from HAP copy path to ark profile path.
     * @param bundleName Indicates the bundle name.
     * @param moduleName Indicates the module name.
     * @param pgoFileName Indicates the pgo file name.
     * @param pgoFileDir Indicates the pgo file directory name.
     * @param userId Indicates the user id.
     * @return Returns ERR_OK if copy pgo file successfully; returns error code otherwise.
     */
    virtual ErrCode CopyPgoFile(const std::string &bundleName, const std::string &moduleName,
        const std::string &pgoFileName, const std::string &pgoFileDir, int32_t userId)
    {
        return ERR_OK;
    }

    /**
     * @brief Copy HAP file to install path with path construction in installd.
     * @param copyHapToInstallPathParam Indicates the parameters for copy hap to install path.
     * @return Returns ERR_OK if copied successfully; returns error code otherwise.
     */
    virtual ErrCode CopyHapToInstallPath(const CopyHapToInstallPathParam &copyHapToInstallPathParam)
    {
        return ERR_OK;
    }

    /**
     * @brief Copy service hsp file to the service hsp install dir under the bundle code dir.
     * @param bundleName Indicates the bundle name.
     * @param moduleName Indicates the module name.
     * @param sourceHspPath Indicates the source hsp file path provided by the caller.
     * @param versionCode Indicates the version code for the version dir.
     * @return Returns ERR_OK if copy service hsp successfully; returns error code otherwise.
     */
    virtual ErrCode CopyServiceHsp(const std::string &bundleName, const std::string &moduleName,
        const std::string &sourceHspPath, uint32_t versionCode)
    {
        return ERR_OK;
    }

    /**
     * @brief Copy plugin hsp to the plugin install dir under the host bundle code dir.
     * @param hostBundleName Indicates the host bundle name.
     * @param bundleName Indicates the plugin bundle dir name under the host bundle.
     * @param moduleName Indicates the module name.
     * @param sourceHspPath Indicates the full source path of the plugin hsp file under the security stream install dir.
     * @param sourceSignaturePath Indicates the full source path of the code signature file under the security stream
     *        install dir.
     * @return Returns ERR_OK if copy plugin hsp successfully; returns error code otherwise.
     */
    virtual ErrCode CopyPluginHsp(const std::string &hostBundleName, const std::string &bundleName,
        const std::string &moduleName, const std::string &sourceHspPath, const std::string &sourceSignaturePath)
    {
        return ERR_OK;
    }

    /**
     * @brief Create directory recursively.
     * @param dir Indicates dir which will be created.
     * @param mode Indicates dir mode.
     * @param uid Indicates dir uid.
     * @param gid Indicates dir gid.
     * @param createDirParam Indicates param to be set to the directory.
     * @return Returns ERR_OK if create directory successfully; returns error code otherwise.
     */
    virtual ErrCode Mkdir(const std::string &dir, const int32_t mode, const int32_t uid, const int32_t gid,
        const CreateDirParam &createDirParam)
    {
        return ERR_OK;
    }

    /**
     * @brief Get file stat.
     * @param file Indicates file.
     * @param scene Indicates the scene code for path validation.
     * @param fileStat Indicates fileStat.
     * @return Returns ERR_OK if get file stat successfully; returns error code otherwise.
     */
    virtual ErrCode GetFileStat(const std::string &file, BundleDirScene scene, FileStat &fileStat)
    {
        return ERR_OK;
    }

    virtual ErrCode ChangeFileStat(const std::string &file, FileStat &fileStat, BundleDirScene scene)
    {
        return ERR_OK;
    }

    virtual ErrCode ExtractDiffFiles(const std::string &filePath, const std::string &targetPath,
        const std::string &cpuAbi)
    {
        return ERR_OK;
    }

    virtual ErrCode ApplyDiffPatch(const std::string &oldSoPath, const std::string &diffFilePath,
    const std::string &newSoPath, int32_t uid)
    {
        return ERR_OK;
    }

    virtual ErrCode IsExistDir(const std::string &dir, bool &isExist)
    {
        return ERR_OK;
    }

    virtual ErrCode IsExistFile(const std::string &path, bool &isExist)
    {
        return ERR_OK;
    }

    virtual ErrCode IsExistApFile(const std::string &path, bool &isExist)
    {
        return ERR_OK;
    }

    virtual ErrCode IsDirEmpty(const std::string &dir, bool &isDirEmpty)
    {
        return ERR_OK;
    }

    virtual ErrCode ObtainQuickFixFileDir(const std::string &dir, std::vector<std::string> &dirVec)
    {
        return ERR_OK;
    }

    virtual ErrCode CopyFiles(const std::string &sourceDir, const std::string &destinationDir,
        const std::string &bundleName, BundleDirScene scene)
    {
        return ERR_OK;
    }

    virtual ErrCode GetNativeLibraryFileNames(const std::string &filePath, const std::string &cpuAbi,
        std::vector<std::string> &fileNames)
    {
        return ERR_OK;
    }

    virtual ErrCode VerifyCodeSignature(const CodeSignatureParam &codeSignatureParam)
    {
        return ERR_OK;
    }

    virtual ErrCode CheckEncryption(const CheckEncryptionParam &checkEncryptionParam, bool &isEncryption)
    {
        return ERR_OK;
    }

    /**
     * @brief Moves the so files extracted to the temp dir of a module (shared bundle or service
     *        framework module) to the real so dir. Both dirs are built in installs process from
     *        {BUNDLE_CODE_DIR}/{bundleName}/v{versionCode}/.
     * @param bundleName Indicates the bundle name of the module.
     * @param versionCode Indicates the version code of the module.
     * @param moduleName Indicates the module name.
     * @param nativeLibraryPath Indicates the native library relative path, such as libs/arm64.
     * @return Returns ERR_OK if successful; returns error code otherwise.
     */
    virtual ErrCode MoveModuleSoFilesToRealPath(const std::string &bundleName, uint32_t versionCode,
        const std::string &moduleName, const std::string &nativeLibraryPath)
    {
        return ERR_OK;
    }

    /**
     * @brief Moves the so files extracted to the temp dir of a hap module to the real so dir.
     *        Both dirs are built in installs process from {BUNDLE_CODE_DIR}/{bundleName}/.
     * @param bundleName Indicates the bundle name of the hap.
     * @param moduleName Indicates the module package name of the hap.
     * @param nativeLibraryPath Indicates the native library relative path, such as libs/arm64.
     * @param isBundleUpdate Indicates whether the bundle is being updated.
     * @param needDeleteOldLibraryPath Indicates whether the so files are moved to libs+tmp dir.
     * @return Returns ERR_OK if successful; returns error code otherwise.
     */
    virtual ErrCode MoveHapSoFilesToRealPath(const std::string &bundleName, const std::string &moduleName,
        const std::string &nativeLibraryPath, bool isBundleUpdate, bool needDeleteOldLibraryPath)
    {
        return ERR_OK;
    }

    virtual ErrCode ExtractDriverSoFiles(const std::string &srcPath,
        const std::unordered_multimap<std::string, std::string> &dirMap)
    {
        return ERR_OK;
    }

    virtual ErrCode ExtractDriverKoFiles(const ExtractParam &extractParam,
        const std::unordered_multimap<std::string, std::string> &dirMap)
    {
        return ERR_OK;
    }

    virtual ErrCode ExtractEncryptedSoFiles(const std::string &hapPath, const std::string &realSoFilesPath,
        const std::string &cpuAbi, const std::string &tmpSoPath, int32_t uid)
    {
        return ERR_OK;
    }

    virtual ErrCode VerifyCodeSignatureForHap(const CodeSignatureParam &codeSignatureParam)
    {
        return ERR_OK;
    }

    virtual ErrCode DeliverySignProfile(const std::string &bundleName, int32_t profileBlockLength,
        const unsigned char *profileBlock, int32_t sessionId = 0)
    {
        return ERR_OK;
    }

    virtual ErrCode RemoveSignProfile(const std::string &bundleName)
    {
        return ERR_OK;
    }

    virtual ErrCode AddCertAndEnableKey(const std::string &certPath, const std::string &certContent)
    {
        return ERR_OK;
    }

    virtual ErrCode GetEnterpriseCertInfo(const std::string &certPath, EnterpriseCertInfo &certInfo)
    {
        return ERR_OK;
    }

    virtual ErrCode SetEncryptionPolicy(const EncryptionParam &encryptionParam, std::string &keyId)
    {
        return ERR_OK;
    }

    virtual ErrCode DeleteEncryptionKeyId(const EncryptionParam &encryptionParam)
    {
        return ERR_OK;
    }

    virtual ErrCode RemoveExtensionDir(int32_t userId, const std::vector<std::string> &extensionBundleDirs)
    {
        return ERR_OK;
    }

    virtual ErrCode IsExistExtensionDir(int32_t userId, const std::string &extensionBundleDir, bool &isExist)
    {
        return ERR_OK;
    }

    virtual ErrCode CreateExtensionDataDir(const CreateDirParam &createDirParam)
    {
        return ERR_OK;
    }

    virtual ErrCode GetExtensionSandboxTypeList(std::vector<std::string> &typeList)
    {
        return ERR_OK;
    }

    virtual ErrCode AddUserDirDeleteDfx(int32_t userId)
    {
        return ERR_OK;
    }

    virtual ErrCode MoveHapToCodeDir(const std::string &originPath, const std::string &targetPath)
    {
        return ERR_OK;
    }

    /**
     * @brief Move shared hsp to code dir.
     * @param bundleName Indicates the bundle name of shared bundle.
     * @param moduleName Indicates the module name.
     * @param sourceHspPath Indicates the source hsp file path in the security dir.
     * @param versionCode Indicates the version code.
     * @return Returns ERR_OK if move shared hsp successfully; returns error code otherwise.
     */
    virtual ErrCode MoveSharedHspToCodeDir(const std::string &bundleName, const std::string &moduleName,
        const std::string &sourceHspPath, uint32_t versionCode)
    {
        return ERR_OK;
    }

    /**
     * @brief Move the plugin hsp file from the security stream install dir to the plugin install dir
     * under the bundle code dir.
     * @param hostBundleName Indicates the host bundle name.
     * @param pluginBundleName Indicates the plugin install dir name.
     * @param moduleName Indicates the module name.
     * @param sourceHspPath Indicates the full source path of the plugin hsp file under the security stream install dir.
     * @return Returns ERR_OK if move plugin hsp successfully; returns error code otherwise.
     */
    virtual ErrCode MovePluginHspToCodeDir(const std::string &hostBundleName, const std::string &pluginBundleName,
        const std::string &moduleName, const std::string &sourceHspPath)
    {
        return ERR_OK;
    }

    virtual ErrCode CreateDataGroupDirs(const std::vector<CreateDirParam> &params)
    {
        return ERR_OK;
    }

    virtual ErrCode MigrateData(const std::vector<std::string> &sourcePaths, const std::string &destinationPath)
    {
        return ERR_OK;
    }

    virtual ErrCode DeleteDataGroupDirs(const std::vector<std::string> &uuidList, int32_t userId)
    {
        return ERR_OK;
    }

    virtual ErrCode LoadInstalls()
    {
        return ERR_OK;
    }

    virtual ErrCode HashSoFile(const std::string& soPath, uint32_t catchSoNum, uint64_t catchSoMaxSize,
        std::vector<std::string> &soName, std::vector<std::string> &soHash)
    {
        return ERR_OK;
    }

    virtual ErrCode HashFiles(const std::vector<std::string> &files, std::vector<std::string> &filesHash)
    {
        return ERR_OK;
    }

    virtual ErrCode ClearDir(const std::string &dir, BundleDirScene scene)
    {
        return ERR_APPEXECFWK_INSTALLD_CLEAN_DIR_FAILED;
    }

    virtual ErrCode RestoreconPath(const std::string &path, const std::string &bundleName, BundleDirScene scene)
    {
        return ERR_OK;
    }

    virtual ErrCode ProcessBinFiles(const VerifyBinParam &verifyBinParam)
    {
        return ERR_OK;
    }

    virtual ErrCode CheckExternalSourcePluginSwitch(int32_t &outSwitchStatus)
    {
        return ERR_OK;
    }

    virtual ErrCode CheckHspPluginCertValidity(const std::string &bundleName, int32_t sessionId)
    {
        return ERR_OK;
    }

    virtual ErrCode CheckAppSideLoadingAsync(int32_t userId)
    {
        return ERR_OK;
    }

    virtual ErrCode ResetBmsDBSecurity()
    {
        return ERR_OK;
    }

    /**
     * @brief Copy the plugin directory of the specified bundle from its real code
     *        path to the +new- staging code path when updating the bundle.
     * @param bundleName Indicates the bundle name. The source and destination
     *        paths are constructed inside installd, never sent over IPC.
     * @return Returns ERR_OK if the plugin directory is copied successfully or
     *         the source plugin directory does not exist; returns error code otherwise.
     */
    virtual ErrCode CopyPluginDirWhenUpdate(const std::string &bundleName)
    {
        return ERR_OK;
    }

    virtual ErrCode DeleteCertAndRemoveKey(const std::vector<std::string> &certPaths)
    {
        return ERR_OK;
    }

    /**
     * @brief Get top N largest items in application data directory.
     * @param bundleName Indicates the bundle name.
     * @param appIndex Indicates the app index.
     * @param userId Indicates the user ID.
     * @param timeout Indicates the maximum scan time in seconds.
     * @param largestItems Output parameter containing JSON string of largest items with path and size.
     * @return Returns ERR_OK if get successfully; returns error code otherwise.
     */
    virtual ErrCode GetTopNLargestItemsInAppDataDir(const std::string &bundleName, const int32_t appIndex,
        const int32_t userId, const int32_t timeout, std::string &largestItems)
    {
        return ERR_OK;
    }

    /**
     * @brief Get application data size category statistics by file extension.
     * @param bundleName Indicates the bundle name.
     * @param appIndex Indicates the app index.
     * @param userId Indicates the user ID.
     * @param timeout Indicates the maximum scan time in seconds.
     * @param categoryStatsJson Output parameter containing JSON string of extension-based size category statistics.
     * @return Returns ERR_OK if get successfully; returns error code otherwise.
     */
    virtual ErrCode GetAppDataFileCategoryStats(const std::string &bundleName, const int32_t appIndex,
        const int32_t userId, const int32_t timeout, std::string &categoryStatsJson)
    {
        return ERR_OK;
    }

    /**
     * @brief Get total sizes of cache/files/database directories in the bundle's app data.
     * @param bundleName Indicates the bundle name.
     * @param appIndex Indicates the app index.
     * @param userId Indicates the user ID.
     * @param timeout Indicates the maximum scan time in seconds.
     * @param cacheSize Output parameter for total size of cache directories.
     * @param filesSize Output parameter for total size of files directories.
     * @param databaseSize Output parameter for total size of database directories.
     * @return Returns ERR_OK if get successfully; returns error code otherwise.
     */
    virtual ErrCode GetAppDataDirCategorySizes(const std::string &bundleName, const int32_t appIndex,
        const int32_t userId, const int32_t timeout,
        int64_t &cacheSize, int64_t &filesSize, int64_t &databaseSize)
    {
        return ERR_OK;
    }

    /**
     * @brief Extract skills package with validation.
     * @param param Contains bundleName, moduleName, hspPath and skillNameList.
     * @param skillInfoList Output parameter containing skill extraction results with description.
     * @return Returns ERR_OK if extracted successfully; returns error code otherwise.
     */
    virtual ErrCode ExtractSkillsPackage(const SkillsPackageParam &param,
        std::vector<SkillsPackageInfo> &skillInfoList)
    {
        return ERR_OK;
    }

    /**
     * @brief Delete older cache files until the desired cache size is achieved.
     * @param paths Indicates the paths of cache files to be deleted.
     * @param cacheSize Indicates the size of cache files that need to be deleted.
     * @param cleanedSize Output parameter indicating the size of deleted cache files.
     * @return Returns ERR_OK if delete old cache files successfully; returns error code otherwise.
     */
    virtual ErrCode DeleteOldCacheFiles(
        const std::vector<std::string> &paths, const uint64_t cacheSize, uint64_t &cleanedSize)
    {
        return ERR_OK;
    }

    virtual ErrCode GetCacheDiskUsageFromPath(const std::vector<std::string> &paths,
        int64_t &statSize, int64_t timeoutMs = -1)
    {
        return ERR_OK;
    }

    /**
     * @brief Create a print service directory for driver application.
     * @param bundleName Indicates the bundle name of the driver application.
     * @param userId Indicates the user id.
     * @param appIndex Indicates the app index for clone application.
     * @param appUid Indicates the uid of the application to be set as directory owner.
     * @return Returns ERR_OK if the print service directory created successfully;
     *         returns error code otherwise.
     */
    virtual ErrCode CreatePrintServiceDir(const std::string &bundleName, int32_t userId,
        int32_t appIndex, int32_t appUid)
    {
        return ERR_OK;
    }

    /**
     * @brief Copy abc file from temp dir to bundle code dir.
     * @param bundleName Indicates the bundle name for path construction and validation.
     * @param userId Indicates the user id for path construction.
     * @param abcRelativePath Indicates the abc file relative path.
     * @return Returns ERR_OK if copied successfully; returns error code otherwise.
     */
    virtual ErrCode CopyAbcFile(const std::string &bundleName, int32_t userId, const std::string &abcRelativePath)
    {
        return ERR_OK;
    }

    virtual ErrCode CopyHqfFile(const std::string &bundleName, const std::string &moduleName,
        const std::string &hqfSourceRelativePath, uint32_t versionCode, const QuickFixTargetParam &targetParam)
    {
        return ERR_OK;
    }

    virtual ErrCode CopyExtendProfileFile(
        const std::string &bundleName, const std::string &profileSourceRelativePath, bool isUpdate)
    {
        return ERR_OK;
    }

    virtual ErrCode CopyExtendResourceFile(const std::string &bundleName, const std::string &moduleName)
    {
        return ERR_OK;
    }

    virtual ErrCode BundleInstallFinished(const std::string &bundleName)
    {
        return ERR_OK;
    }

    /**
     * @brief Clear the provision info cached in installd for the given SPM session.
     *        Called by BMS after a session is committed or rolled back. Reserved for
     *        SPM stage 3; no-op success under SPM OFF (sessionId is always 0).
     * @param sessionId Indicates the SPM session id allocated by access token service.
     * @return Returns ERR_OK.
     */
    virtual ErrCode ClearSessionProvisionCache(int32_t sessionId)
    {
        return ERR_OK;
    }

    /**
     * @brief Migrate the owner of every application-uid-bound directory tree of
     *        one identity to the new uid (SPM ON: the access token service
     *        refreshed the token-bound uid and BMS adopts it as the authority).
     *        Refreshes the SAME directory set as the unlock refresh
     *        (UpdateAppDataMgr::UpdateAppDataDirSelinuxLabel) by replaying
     *        CreateBundleDataDir with the new uid — el1~el4 base/database
     *        trees (recursively migrated, missing dirs re-created, owner/
     *        mode/label re-applied) plus the el5 screen-lock data trees when
     *        BMS flags them (isContainsEl5Dir, the same permission gate as
     *        the unlock refresh), including the el5 encryption policy rebind.
     *        Best effort: failures are logged and the remaining steps still
     *        run (the owner change cannot be undone).
     * @param createDirParam Indicates the replay parameters: bundleName is
     *        the ORIGINAL (undecorated) name, appIndex decorates the clone
     *        dirs inside, uid/gid carry the new uid, apl/isPreInstallApp/
     *        debug/extensionDirs/hasDriverExtension drive the replay, and
     *        isContainsEl5Dir gates the el5 supplement.
     * @return Returns ERR_OK when every step succeeded; returns the first
     *         failure otherwise (all steps are still tried).
     */
    virtual ErrCode MigrateBundleDirsOwner(const CreateDirParam &createDirParam)
    {
        return ERR_OK;
    }

    /**
     * @brief Links a deduplicated shared library (so) into the bundle code dir:
     *        installd creates a symbolic link at libraryPath pointing to a system
     *        provisioned dedup source so selected by sha256.
     * @param bundleName Indicates the bundle the link is created for; used with
     *        libraryPath for the path domain validation.
     * @param libraryPath Indicates the link position inside the bundle code dir.
     * @param sha256 Indicates the SHA-256 of the original so removed from the
     *        package at build time.
     * @param resultCode Indicates the musl result code (the SO_DEDUP_RESULT_*
     *        contract mirrored in bundle_dedup_so_helper.h).
     * @return Returns ERR_OK when the musl result code was obtained; an error
     *         code otherwise (IPC or validation failure).
     */
    virtual ErrCode LinkDedupedSo(const std::string &bundleName, const std::string &libraryPath,
        const std::string &sha256, uint32_t &resultCode)
    {
        // fails closed on purpose: ERR_OK with the resultCode untouched
        // would be misread as "linked" (do not "fix" this back to ERR_OK)
        return ERR_APPEXECFWK_INSTALLD_DEDUP_SO_LINK_FAILED;
    }

    /**
     * @brief Create the reconcile cache file for one bundle in the public
     *        directory (install/update path). Persists the record into a tmp file first, then
     *        renames it over the target file (atomic replace, never overwrites in
     *        place). Failures never block the caller's main flow.
     * @param param Indicates the bundle-level cache record to persist (single
     *        shared copy per bundle, no user-dimension addressing).
     * @return Returns ERR_OK if the cache file is persisted; returns error code otherwise.
     */
    virtual ErrCode CreateReconcileCache(const ReconcileCacheParam &param)
    {
        return ERR_OK;
    }

    /**
     * @brief Remove the reconcile cache file of one bundle in the public
     *        directory (exact file name, uninstall path).
     * @param bundleName Indicates the effective bundle name (also the cache file name).
     * @return Returns ERR_OK if removed successfully; returns error code otherwise.
     */
    virtual ErrCode RemoveReconcileCache(const std::string &bundleName)
    {
        return ERR_OK;
    }

    /**
     * @brief Parse the reconcile cache record of one bundle in the public directory.
     * @param bundleName Indicates the effective bundle name (also the cache file name).
     * @param param Output parameter containing the parsed bundle-level record.
     * @return Returns ERR_OK if parsed; returns
     *         ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST when no cache file
     *         exists (v12: the state set is fully encoded in the error code, the
     *         former isExist out-param is retired); returns
     *         ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_PARSE_FAILED when the file
     *         exists but cannot be parsed; returns
     *         ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED on IO failure;
     *         returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR for param error.
     */
    virtual ErrCode ParseReconcileCache(const std::string &bundleName,
        ReconcileCacheParam &param)
    {
        return ERR_OK;
    }

    /**
     * @brief Parse every reconcile cache record under the public directory
     *        (v13 batch query) — installd-only surface, no BMS relay: the
     *        caller is the foundation process (host impl gate).
     * @param params Output: all successfully parsed records, deterministic
     *        ascending bundleName order.
     * @return Returns ERR_OK when the walk completed — per-file failures
     *         (corrupt or raced-removed records) are skipped and logged, a
     *         missing or empty directory yields an empty list; returns
     *         ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED when the
     *         directory cannot be read; returns
     *         ERR_APPEXECFWK_INSTALLD_PARAM_ERROR for param error.
     */
    virtual ErrCode QueryAllReconcileCache(std::vector<ReconcileCacheParam> &params)
    {
        return ERR_OK;
    }

    /**
     * @brief Create the reconcile cache files for a batch of bundles in the
     *        public directory (v15 batch create — the OTA rebuild passes the
     *        whole settled-device record list in one transfer instead of one
     *        IPC per bundle). installd fans the records out onto its worker
     *        pool; each record is written with exactly the single-record
     *        semantics (same bundleName stripe lock, tmp+fsync+rename atomic
     *        replace, format v4 field set). installd-only surface, no BMS
     *        relay: the caller is the foundation process (host impl gate).
     * @param params Indicates the bundle-level records to persist; the list
     *        size must be within the parcel count bound.
     * @param failedCount Output: how many records failed (per-record
     *        failures never block the batch — best-effort).
     * @return Returns ERR_OK when the batch completed (per-record failures
     *         are carried by failedCount, not by the return code); returns
     *         ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED when the caller is
     *         not the foundation process; returns
     *         ERR_APPEXECFWK_INSTALLD_PARAM_ERROR for an out-of-bound list
     *         size; returns parcel error on transfer failure.
     */
    virtual ErrCode BatchCreateReconcileCache(const std::vector<ReconcileCacheParam> &params,
        int32_t &failedCount)
    {
        return ERR_OK;
    }

    /**
     * @brief Resolve the absolute file path from a vnode (inode number) reported by
     *        hiview FS_VERITY_ERROR events. The privileged open_by_handle_at lookup
     *        runs in the installd process which holds CAP_DAC_READ_SEARCH; the caller
     *        (bms) does not hold that capability.
     * @param vnode Indicates the vnode (inode number as a decimal string) to resolve.
     * @param path Output parameter for the resolved absolute file path.
     * @return Returns ERR_OK if resolved successfully; returns error code otherwise.
     */
    virtual ErrCode ResolveVnodePath(uint64_t vnode, std::string &path)
    {
        return ERR_APPEXECFWK_INSTALLD_RESOLVE_VNODE_FAILED;
    }
};

#define INSTALLD_PARCEL_WRITE_INTERFACE_TOKEN(parcel, token)                        \
    do {                                                                            \
        bool ret = parcel.WriteInterfaceToken((token));                             \
        if (!ret) {                                                                 \
            APP_LOGE("write interface token failed");             \
            return ERR_APPEXECFWK_PARCEL_ERROR;                                     \
        }                                                                           \
    } while (0)

#define INSTALLD_PARCEL_WRITE(parcel, type, value)                                  \
    do {                                                                            \
        bool ret = parcel.Write##type((value));                                     \
        if (!ret) {                                                                 \
            APP_LOGE("write parameter failed");                   \
            return ERR_APPEXECFWK_PARCEL_ERROR;                                     \
        }                                                                           \
    } while (0)
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_INSTALLD_INTERFACE_H
