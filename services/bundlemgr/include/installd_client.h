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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_INSTALLD_CLIENT_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_INSTALLD_CLIENT_H

#include <condition_variable>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>

#include "nocopyable.h"
#include "singleton.h"

#include "app_log_wrapper.h"
#include "appexecfwk_errors.h"
#include "bundle_constants.h"
#include "ipc/installd_interface.h"

namespace OHOS {
namespace AppExecFwk {
class InstalldClient : public DelayedSingleton<InstalldClient> {
public:
    /**
     * @brief Create a bundle code directory through an installd proxy object.
     * @param bundleName Indicates the bundle name for path validation.
     * @param scene Indicates the scene code for path validation.
     * @param bundleDir Indicates the bundle code directory path that to be created.
     * @return Returns ERR_OK if the bundle directory created successfully; returns error code otherwise.
     */
    ErrCode CreateBundleDir(const std::string &bundleName, BundleDirScene scene, const std::string &bundleDir);
    /**
     * @brief Extract the files of a HAP module to the code directory.
     * @param srcModulePath Indicates the HAP file path.
     * @param targetPath normal files decompression path.
     * @param targetSoPath so files decompression path.
     * @param cpuAbi cpuAbi.
     * @param bundleName Indicates the bundle name.
     * @return Returns ERR_OK if the HAP file extracted successfully; returns error code otherwise.
     */
    /**
     * @brief Extract service module files with path construction in installd.
     * @param param Indicates the ExtractModuleFilesParam containing all parameters.
     * @return Returns ERR_OK if extracted successfully; returns error code otherwise.
     */
    ErrCode ExtractServiceModuleFiles(const ExtractModuleFilesParam &param);

    ErrCode ExtractPluginModuleFiles(const ExtractModuleFilesParam &param);
    ErrCode ExtractSharedModuleFiles(const ExtractModuleFilesParam &param);
        
    /**
     * @brief Extract the files of a HAP module with path construction in installd.
     * @param param Indicates the HAP module extract parameters.
     * @return Returns ERR_OK if the HAP file extracted successfully; returns error code otherwise.
     */
    ErrCode ExtractHapModuleFiles(const HapModuleExtractParam &param);
    /**
     * @brief Rename the module directory from temporaily path to the real path.
     * @param oldPath Indicates the old path name.
     * @param newPath Indicates the new path name.
     * @param bundleName Indicates the bundle name for path validation.
     * @param scene Indicates the scene code for path validation.
     * @return Returns ERR_OK if the module directory renamed successfully; returns error code otherwise.
     * @deprecated Kept only for compatibility. New scenarios must not pass full paths constructed on the
     *             foundation side; use the semantic rename interfaces (RenameModuleInstallDir /
     *             RenameLibsInstallDir / RenameSoInstallDir / RenameBundleCodeDir /
     *             RenameSkillModuleInstallDir / RenameSkillModuleTempDir) instead.
     */
    ErrCode RenameModuleDir(const std::string &oldPath, const std::string &newPath, const std::string &bundleName,
        BundleDirScene scene);
    /**
     * @brief Rename a module install directory from the temporary path to the real path.
     *        Both paths are constructed in installd; the caller only passes semantic parameters.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @param moduleName Indicates the module name whose temp directory is renamed.
     * @return Returns ERR_OK if the module directory renamed successfully; returns error code otherwise.
     */
    ErrCode RenameModuleInstallDir(const std::string &bundleName, const std::string &moduleName);
    /**
     * @brief Rename the libs install directory from the temporary path to the real path.
     *        Both paths are constructed in installd; the caller only passes semantic parameters.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @return Returns ERR_OK if the libs directory renamed successfully; returns error code otherwise.
     */
    ErrCode RenameLibsInstallDir(const std::string &bundleName);
    /**
     * @brief Rename the so directory from the temporary path to the real path.
     *        Both paths are constructed in installd; the caller only passes semantic parameters.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @param relativeSoPath Indicates the so directory path relative to the bundle code directory.
     * @return Returns ERR_OK if the so directory renamed successfully; returns error code otherwise.
     */
    ErrCode RenameSoInstallDir(const std::string &bundleName, const std::string &relativeSoPath);
    /**
     * @brief Rename the bundle code directory between install states (real/+old-/+new-/+temp-).
     *        Both paths are constructed in installd; the caller only passes semantic parameters.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @param op Indicates the rename operation between install states.
     * @return Returns ERR_OK if the bundle code directory renamed successfully; returns error code otherwise.
     */
    ErrCode RenameBundleCodeDir(const std::string &bundleName, CodeDirRenameOp op);
    /**
     * @brief Rename a skill module install directory from the temporary path to the real path.
     *        Both paths are constructed in installd; the caller only passes semantic parameters.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @param moduleName Indicates the module name whose temp directory is renamed.
     * @return Returns ERR_OK if the skill module directory renamed successfully; returns error code otherwise.
     */
    ErrCode RenameSkillModuleInstallDir(const std::string &bundleName, const std::string &moduleName);
    /**
     * @brief Rename a skill module temp directory ({module}+temp) to the real path.
     *        Both paths are constructed in installd; the caller only passes semantic parameters.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @param moduleName Indicates the module name whose temp directory is renamed.
     * @return Returns ERR_OK if the skill module directory renamed successfully; returns error code otherwise.
     */
    ErrCode RenameSkillModuleTempDir(const std::string &bundleName, const std::string &moduleName);
    /**
     * @brief Create a bundle data directory.
     * @param createDirParam Indicates param to be set to the directory.
     * @return Returns ERR_OK if the bundle data directory created successfully; returns error code otherwise.
     */
    ErrCode CreateBundleDataDir(const CreateDirParam &createDirParam);

    ErrCode CreateBundleDataDirWithVector(const std::vector<CreateDirParam> &createDirParams);

    /**
     * @brief Remove a bundle data directory.
     * @param bundleName Indicates the bundleName data directory path that to be created.
     * @param userid Indicates userid to be set to the directory.
     * @return Returns ERR_OK if the bundle data directory created successfully; returns error code otherwise.
     */
    ErrCode RemoveBundleDataDir(const std::string &bundleName, const int32_t userId,
        bool isAtomicService = false, const bool async = false);
    /**
     * @brief Remove a module data directory.
     * @param ModuleDir Indicates the module data directory path that to be created.
     * @param userid Indicates userid to be set to the directory.
     * @return Returns ERR_OK if the data directories created successfully; returns error code otherwise.
     */
    ErrCode RemoveModuleDataDir(const std::string &ModuleDir, const int userid);
    /**
     * @brief Remove a directory.
     * @param dir Indicates the directory path that to be removed.
     * @param scene Indicates the scene code for path validation.
     * @param bundleName Indicates the bundle name for path validation.
     * @return Returns ERR_OK if the  directory removed successfully; returns error code otherwise.
     */
    ErrCode RemoveDir(const std::string &dir, BundleDirScene scene, const std::string &bundleName = "",
        bool async = false);
    /**
     * @brief Get disk usage for dir.
     * @param path Indicates the directory vector.
     * @param bundleName Indicates the bundle name for path validation.
     * @param scene Indicates the scene code for path validation.
     * @param statSize Indicates size of path.
     * @param timeoutMs Indicates the timeout time.
     * @return Returns true if successfully; returns false otherwise.
     */
    ErrCode GetDiskUsageFromPath(const std::vector<std::string> &path, const std::string &bundleName,
        BundleDirScene scene, int64_t &statSize, int64_t timeoutMs = -1);
    /**
     * @brief Get bundle inode count for UID.
     * @param uid The uid of the application.
     * @param inodeCount Output parameter for inode count.
     * @param bundleName The bundle name for the scan routing.
     * @param userId The user Id for the scan routing.
     * @param appIndex The app index for the scan routing.
     * @return Returns ERR_OK if successfully; on scan failure returns the error.
     */
    ErrCode GetBundleInodeCount(int32_t uid, uint64_t &inodeCount,
        const std::string &bundleName = "", const int32_t userId = -1, const int32_t appIndex = 0);

    /**
     * @brief Clean all files in a bundle data directory.
     * @param bundleDir Indicates the data directory path that to be cleaned.
     * @return Returns ERR_OK if the data directory cleaned successfully; returns error code otherwise.
     */
    ErrCode CleanBundleDataDir(const std::string &bundleDir, const std::string &bundleName, int32_t userId);
    /**
     * @brief Clean a bundle data directory.
     * @param bundleName Indicates the bundleName data directory path that to be cleaned.
     * @param userid Indicates userid to be set to the directory.
     * @param appIndex Indicates app index to be set to the directory.
     * @return Returns ERR_OK if the bundle data directory cleaned successfully; returns error code otherwise.
     */
    ErrCode CleanBundleDataDirByName(const std::string &bundleName, const int userid, const int appIndex = 0,
        const bool isAtomicService = false);
    /**
     * @brief Get bundle Stats.
     * @param bundleName Indicates the bundle name.
     * @param userId Indicates the user Id.
     * @param bundleStats Indicates the bundle Stats.
     * @return Returns ERR_OK if get stats successfully; returns error code otherwise.
     */
    ErrCode GetBundleStats(const std::string &bundleName, const int32_t userId,
        std::vector<int64_t> &bundleStats, const std::unordered_set<int32_t> &uids,
        const int32_t appIndex = 0, const uint32_t statFlag = 0,
        const std::vector<std::string> &moduleNameList = {},
        int64_t *inodeCount = nullptr);

    ErrCode BatchGetBundleStats(const std::vector<std::string> &bundleNames,
        const std::unordered_map<std::string, std::unordered_set<int32_t>> &uidMap,
        std::vector<BundleStorageStats> &bundleStats, const int32_t userId = -1);

    ErrCode GetAllBundleStats(std::vector<int64_t> &bundleStats, const std::vector<int32_t> &uids,
        const std::vector<std::string> &bundleNames = {}, const int32_t userId = -1);

    ErrCode MigrateData(const std::vector<std::string> &sourcePaths, const std::string &destinationPath);

    /**
     * @brief Reset the installd proxy object when installd service died.
     * @return
     */
    void ResetInstalldProxy();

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
    ErrCode SetDirApl(const std::string &dir, const std::string &bundleName, const std::string &apl,
        bool isPreInstallApp, bool debug, int32_t uid);

    ErrCode SetDirsApl(const CreateDirParam &createDirParam, bool isExtensionDir);

    ErrCode SetFileConForce(const std::vector<std::string> &paths, const CreateDirParam &createDirParam);

    ErrCode StopSetFileCon(const CreateDirParam &createDirParam, int32_t reason);

    /**
     * @brief Set dir apl.
     * @param dir Indicates the data dir.
     * @return Returns ERR_OK if set apl successfully; returns error code otherwise.
     */
    ErrCode SetArkStartupCacheApl(const std::string &bundleName, const std::string &dir);

    /**
     * @brief Get all cache file path.
     * @param dir Indicates the data dir.
     * @param cachesPath Indicates the cache file path.
     * @return Returns ERR_OK if get cache file path successfully; returns error code otherwise.
     */
    ErrCode GetBundleCachePath(const std::string &dir, std::vector<std::string> &cachePath);

    ErrCode ScanDir(
        const std::string &dir, ScanMode scanMode, ResultMode resultMode, std::vector<std::string> &paths);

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
    ErrCode MoveHapToInstallDir(const MoveHapToInstallDirParam &moveHapToInstallDirParam);

    /**
     * @brief Move hap or hsp file to the temp dir of the bundle under the bms bundle manager service path.
     *        The source and target paths are constructed inside the installd process.
     * @param bundleName Indicates the bundle name.
     * @param hapFileName Indicates the hap or hsp file name under the bundle code dir of the bundle.
     * @param hapIndex Indicates the index of the hap file, which is used to build the target file name.
     * @return Returns ERR_OK if move file successfully; returns error code otherwise.
     */
    ErrCode MoveHapToTempDir(const std::string &bundleName, const std::string &hapFileName, int32_t hapIndex);

    /**
     * @brief Rename the driver ko file from the temp dest path to the real dest path under the driver ko
     *        dest dir. Both paths are constructed inside the installd process.
     * @param bundleName Indicates the bundle name.
     * @param moduleName Indicates the module name.
     * @param fileName Indicates the driver ko file name.
     * @return Returns ERR_OK if rename driver ko file successfully; returns error code otherwise.
     */
    ErrCode RenameDriverKoFile(const std::string &bundleName, const std::string &moduleName,
        const std::string &fileName);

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
    ErrCode RenameDriverSoFile(const std::string &bundleName, const std::string &moduleName,
        const std::string &fileName, const std::string &driverDir);

    /**
     * @brief Move extend resource file to the extend resource dir of the bundle. The target path is
     *        constructed inside the installd process.
     * @param bundleName Indicates the bundle name.
     * @param srcFilePath Indicates the source extend resource file path.
     * @return Returns ERR_OK if move file successfully; returns error code otherwise.
     */
    ErrCode MoveExtendResourceFileToTempDir(const std::string &bundleName, const std::string &srcFilePath);

    /**
     * @brief Move extend resource file from the temp file name to the real file name under the extend resource
     *        dir of the bundle. Both paths are constructed inside the installd process.
     * @param bundleName Indicates the bundle name.
     * @param moduleName Indicates the module name, which is used to build the real file name.
     * @param tempFileName Indicates the temp file name under the extend resource dir.
     * @return Returns ERR_OK if move file successfully; returns error code otherwise.
     */
    ErrCode MoveExtendResourceFileToInstallDir(const std::string &bundleName, const std::string &moduleName,
        const std::string &tempFileName);

    /**
     * @brief Move shared hsp file from the temp hsp path to the real hsp path under the version dir.
     *        Both paths are constructed inside the installd process.
     * @param bundleName Indicates the bundle name.
     * @param moduleName Indicates the module name.
     * @param versionCode Indicates the version code for the version dir.
     * @param isEscape Indicates whether the real hsp file name is with the escape suffix.
     * @return Returns ERR_OK if move file successfully; returns error code otherwise.
     */
    ErrCode MoveHspToInstallDir(const std::string &bundleName, const std::string &moduleName, uint32_t versionCode,
        bool isEscape);

    /**
     * @brief Move abc file from the temp verify dir to the real verify dir under the bundle code dir.
     *        Both paths are constructed inside the installd process.
     * @param bundleName Indicates the bundle name.
     * @param abcRelativePath Indicates the abc file relative path under the verify dir.
     * @return Returns ERR_OK if move file successfully; returns error code otherwise.
     */
    ErrCode MoveAbcFileToRealDir(const std::string &bundleName, const std::string &abcRelativePath);

    /**
     * @brief Rename the sandbox dir of the specified user to +backup+sandboxDir under all
     *        bundle data prefix paths.
     * @param userId Indicates the user id.
     * @param sandboxDir Indicates the sandbox directory name of the bundle under the data
     *        prefix paths, which is the bundleName for normal bundles and the data dir name
     *        (e.g. +clone-N+bundleName) for clone/sandbox bundles.
     * @return Returns ERR_OK if backup successfully; returns error code otherwise.
     */
    ErrCode BackupSandboxDir(int32_t userId, const std::string &sandboxDir);

    /**
     * @brief Rename the +backup+sandboxDir of the specified user back to sandboxDir under
     *        all bundle data prefix paths.
     * @param userId Indicates the user id.
     * @param sandboxDir Indicates the sandbox directory name of the bundle.
     * @return Returns ERR_OK if recover successfully; returns error code otherwise.
     */
    ErrCode RecoverSandboxDir(int32_t userId, const std::string &sandboxDir);

    /**
     * @brief Rename the sandbox dir of the specified user to +delete+sandboxDir under all
     *        bundle data prefix paths.
     * @param userId Indicates the user id.
     * @param sandboxDir Indicates the sandbox directory name of the bundle.
     * @return Returns ERR_OK if delete successfully; returns error code otherwise.
     */
    ErrCode DeleteSandboxDir(int32_t userId, const std::string &sandboxDir);

    /**
     * @brief Rename the +backup+sandboxDir of the specified user to +delete+sandboxDir
     *        under all bundle data prefix paths.
     * @param userId Indicates the user id.
     * @param sandboxDir Indicates the sandbox directory name of the bundle.
     * @return Returns ERR_OK if delete backup successfully; returns error code otherwise.
     */
    ErrCode DeleteBackupSandboxDir(int32_t userId, const std::string &sandboxDir);

    ErrCode CopyPluginHsp(const std::string &hostBundleName, const std::string &bundleName,
        const std::string &moduleName, const std::string &sourceHspPath, const std::string &sourceSignaturePath);

    ErrCode CopyServiceHsp(const std::string &bundleName, const std::string &moduleName,
        const std::string &sourceHspPath, uint32_t versionCode);

    ErrCode CopyHapToInstallPath(const CopyHapToInstallPathParam &copyHapToInstallPathParam);

    ErrCode CopyPgoFile(const std::string &bundleName, const std::string &moduleName,
        const std::string &pgoFileName, const std::string &pgoFileDir, int32_t userId);

    ErrCode CopySkillHsp(const std::string &bundleName, const std::string &moduleName,
        const std::string &hspFileName, const std::string &sourceTempDir, bool isUpdate);

    ErrCode CopySharedHsp(const std::string &bundleName, const std::string &moduleName,
        const std::string &sourceHspPath, uint32_t versionCode, const std::string &sourceSignaturePath);

    ErrCode Mkdir(const std::string &dir, const int32_t mode, const int32_t uid, const int32_t gid,
        const CreateDirParam &createDirParam);

    ErrCode GetFileStat(const std::string &file, BundleDirScene scene, FileStat &fileStat);

    ErrCode ChangeFileStat(const std::string &file, FileStat &fileStat, BundleDirScene scene);

    ErrCode ExtractDiffFiles(const std::string &filePath, const std::string &targetPath,
        const std::string &cpuAbi);

    ErrCode ApplyDiffPatch(const std::string &oldSoPath, const std::string &diffFilePath,
        const std::string &newSoPath, int32_t uid = Constants::INVALID_UID);

    ErrCode IsExistDir(const std::string &dir, bool &isExist);

    ErrCode IsExistFile(const std::string &path, bool &isExist);

    ErrCode IsExistApFile(const std::string &path, bool &isExist);

    ErrCode IsDirEmpty(const std::string &dir, bool &isDirEmpty);

    ErrCode ObtainQuickFixFileDir(const std::string &dir, std::vector<std::string> &dirVec);

    ErrCode CopyFiles(const std::string &sourceDir, const std::string &destinationDir, const std::string &bundleName,
        BundleDirScene scene);

    ErrCode CopyExtendProfileFile(
        const std::string &bundleName, const std::string &profileSourceRelativePath, bool isUpdate);

    ErrCode CopyExtendResourceFile(const std::string &bundleName, const std::string &moduleName);

    ErrCode CopyHqfFile(const std::string &bundleName, const std::string &moduleName,
        const std::string &hqfSourceRelativePath, uint32_t versionCode, const QuickFixTargetParam &targetParam);

    ErrCode ExtractResFileDir(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, bool needFakeDecompression, bool isSystemApp,
        bool useNewCodeDir, bool useModuleTmp, const bool hasBuildHash);

    ErrCode ExtractSoFiles(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, const std::string &cpuAbi, bool needFakeDecompression,
        bool isSystemApp, bool appendModuleName);

    ErrCode ExtractQuickFixSoFile(const std::string &bundleName, const std::string &hqfFilePath,
        const std::string &nativeLibraryPath, const std::string &cpuAbi, bool isReplace, int32_t versionCode,
        const std::string &targetPathSuffix);

    ErrCode ExtractQuickFixRes(const std::string &bundleName, const std::string &moduleName,
        const std::string &hqfFilePath, bool needFakeDecompression);

    ErrCode ExtractResourceFiles(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, bool needFakeDecompression, bool useNewCodeDir, bool useModuleTmp);

    ErrCode ExtractArkNative(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, const std::string &cpuAbi,
        bool needFakeDecompression, bool isSystemApp, int32_t userId);

    ErrCode ExtractArkProfile(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, int32_t userId);

    ErrCode CopyHapToTempPath(const std::string &bundleName, const std::string &hapRealPath,
        const std::string &tempDirName, const std::string &hapFileName);

    ErrCode CopyApFile(const std::string &bundleName, const std::string &moduleName, int32_t userId);

    ErrCode ExtractNPAPIPlugin(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, int32_t userId);

    ErrCode ExtractHnpFilesByScene(const ExtractHnpFilesParam &extractHnpFilesParam);

    ErrCode ProcessBundleInstallNative(const InstallHnpParam &installHnpParam);

    ErrCode ProcessBundleUnInstallNative(const std::string &userId, const std::string &bundleName);

    ErrCode GetNativeLibraryFileNames(const std::string &filePath, const std::string &cpuAbi,
        std::vector<std::string> &fileNames);

    ErrCode ExecuteAOT(const AOTArgs &aotArgs, std::vector<uint8_t> &pendSignData);

    ErrCode PendSignAOT(const std::string &anFileName, const std::vector<uint8_t> &signData);

    ErrCode StopAOT();

    ErrCode DeleteUninstallTmpDirs(const std::vector<std::string> &dirs);

    ErrCode VerifyCodeSignature(const CodeSignatureParam &codeSignatureParam);

    ErrCode VerifyCodeSignatureForHap(const CodeSignatureParam &codeSignatureParam);

    ErrCode CheckEncryption(const CheckEncryptionParam &checkEncryptionParam, bool &isEncryption);

    ErrCode MoveModuleSoFilesToRealPath(const std::string &bundleName, uint32_t versionCode,
        const std::string &moduleName, const std::string &nativeLibraryPath);

    ErrCode MoveHapSoFilesToRealPath(const std::string &bundleName, const std::string &moduleName,
        const std::string &nativeLibraryPath, bool isBundleUpdate, bool needDeleteOldLibraryPath);

    ErrCode ExtractDriverSoFiles(const std::string &srcPath,
        const std::unordered_multimap<std::string, std::string> &dirMap);

    ErrCode ExtractDriverKoFiles(const ExtractParam &extractParam,
        const std::unordered_multimap<std::string, std::string> &dirMap);

    void OnLoadSystemAbilitySuccess(const sptr<IRemoteObject> &remoteObject);

    void OnLoadSystemAbilityFail();

    bool StartInstalldService();

    ErrCode ExtractEncryptedSoFiles(const std::string &hapPath, const std::string &realSoFilesPath,
        const std::string &cpuAbi, const std::string &tmpSoPath, int32_t uid);

    ErrCode DeliverySignProfile(const std::string &bundleName, int32_t profileBlockLength,
        const unsigned char *profileBlock, int32_t sessionId = 0);

    ErrCode RemoveSignProfile(const std::string &bundleName);

    ErrCode AddCertAndEnableKey(const std::string &certPath, const std::string &certContent);

    ErrCode GetEnterpriseCertInfo(const std::string &certPath, EnterpriseCertInfo &certInfo);

    ErrCode SetEncryptionPolicy(const EncryptionParam &encryptionParam, std::string &keyId);

    ErrCode DeleteEncryptionKeyId(const EncryptionParam &encryptionParam);

    ErrCode RemoveExtensionDir(int32_t userId, const std::vector<std::string> &extensionBundleDirs);

    ErrCode IsExistExtensionDir(int32_t userId, const std::string &extensionBundleDir, bool &isExist);

    ErrCode CreateExtensionDataDir(const CreateDirParam &createDirParam);

    ErrCode GetExtensionSandboxTypeList(std::vector<std::string> &typeList);

    ErrCode AddUserDirDeleteDfx(int32_t userId);

    ErrCode MoveHapToCodeDir(const std::string &originPath, const std::string &targetPath);

    ErrCode MovePluginHspToCodeDir(const std::string &hostBundleName, const std::string &pluginBundleName,
        const std::string &moduleName, const std::string &sourceHspPath);

    ErrCode MoveSharedHspToCodeDir(const std::string &bundleName, const std::string &moduleName,
        const std::string &sourceHspPath, uint32_t versionCode);

    ErrCode CreateDataGroupDirs(const std::vector<CreateDirParam> &params);

    ErrCode DeleteDataGroupDirs(const std::vector<std::string> &uuidList, int32_t userId);

    ErrCode LoadInstalls();

    ErrCode ClearDir(const std::string &dir, BundleDirScene scene);

    ErrCode RestoreconPath(const std::string &path, const std::string &bundleName, BundleDirScene scene);

    ErrCode ProcessBinFiles(const VerifyBinParam &verifyBinParam);

    ErrCode CheckExternalSourcePluginSwitch(int32_t &outSwitchStatus);

    ErrCode CheckHspPluginCertValidity(const std::string &bundleName, int32_t sessionId);

    ErrCode CheckAppSideLoadingAsync(int32_t userId);

    ErrCode HashSoFile(const std::string& soPath, uint32_t catchSoNum, uint64_t catchSoMaxSize,
        std::vector<std::string> &soName, std::vector<std::string> &soHash);

    ErrCode HashFiles(const std::vector<std::string> &files, std::vector<std::string> &filesHash);
    
    ErrCode ResetBmsDBSecurity();

    /**
     * @brief Clean a bundle data directory.
     * @param dirs Indicates the directory path that to be cleaned.
     * @param bundleName Indicates the bundle name for path validation.
     * @param scene Indicates the scene code for path validation.
     * @return Returns ERR_OK if the bundle dirs cleaned successfully; returns error code otherwise.
     */
    ErrCode CleanBundleDirs(const std::vector<std::string> &dirs, bool keepParent,
        const std::string &bundleName, BundleDirScene scene);

    ErrCode CopyPluginDirWhenUpdate(const std::string &bundleName);

    ErrCode DeleteCertAndRemoveKey(const std::vector<std::string> &certPaths);

    /**
     * @brief Extract skills package with validation.
     * @param param Contains bundleName, moduleName, hspPath and skillNameList.
     * @param skillInfoList Output parameter containing skill extraction results with description.
     * @return Returns ERR_OK if extracted successfully; returns error code otherwise.
     */
    ErrCode ExtractSkillsPackage(const SkillsPackageParam &param,
        std::vector<SkillsPackageInfo> &skillInfoList);

    /**
     * @brief Get top N largest items in app data directory.
     * @param bundleName Indicates the bundle name.
     * @param appIndex Indicates the app index.
     * @param userId Indicates the user ID.
     * @param timeout Indicates the maximum scan time in seconds.
     * @param largestItems Output parameter containing JSON string of largest items with path and size.
     * @return Returns ERR_OK if get largest items successfully; returns error code otherwise.
     */
    ErrCode GetTopNLargestItemsInAppDataDir(const std::string &bundleName, const int32_t appIndex,
        const int32_t userId, const int32_t timeout, std::string &largestItems);

    /**
     * @brief Get application data size category statistics by file extension.
     * @param bundleName Indicates the bundle name.
     * @param appIndex Indicates the app index.
     * @param userId Indicates the user ID.
     * @param timeout Indicates the maximum scan time in seconds.
     * @param categoryStatsJson Output parameter containing JSON string of extension-based size category statistics.
     * @return Returns ERR_OK if get successfully; returns error code otherwise.
     */
    ErrCode GetAppDataFileCategoryStats(const std::string &bundleName, const int32_t appIndex,
        const int32_t userId, const int32_t timeout, std::string &categoryStatsJson);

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
    ErrCode GetAppDataDirCategorySizes(const std::string &bundleName, const int32_t appIndex,
        const int32_t userId, const int32_t timeout,
        int64_t &cacheSize, int64_t &filesSize, int64_t &databaseSize);

    /**
     * @brief Delete older cache files until the desired cache size is achieved.
     * @param paths Indicates the paths of cache files to be deleted.
     * @param cacheSize Indicates the size of cache files that need to be deleted.
     * @param cleanedSize Output parameter indicating the size of deleted cache files.
     * @return Returns ERR_OK if delete old cache files successfully; returns error code otherwise.
     */
    ErrCode DeleteOldCacheFiles(const std::vector<std::string> &paths, const uint64_t cacheSize, uint64_t &cleanedSize);

    ErrCode GetCacheDiskUsageFromPath(const std::vector<std::string> &paths, int64_t &statSize, int64_t timeoutMs = -1);

    /**
     * @brief Create a print service directory for driver application through an installd proxy object.
     * @param bundleName Indicates the bundle name of the driver application.
     * @param userId Indicates the user id.
     * @param appIndex Indicates the app index for clone application.
     * @param appUid Indicates the uid of the application.
     * @return Returns ERR_OK if the directory is ready; returns error code otherwise.
     */
    ErrCode CreatePrintServiceDir(const std::string &bundleName, int32_t userId,
        int32_t appIndex, int32_t appUid);

    /**
     * @brief Copy abc file from temp dir to bundle code dir.
     * @param bundleName Indicates the bundle name for path construction and validation.
     * @param userId Indicates the user id for path construction.
     * @param abcRelativePath Indicates the abc file relative path.
     * @return Returns ERR_OK if copied successfully; returns error code otherwise.
     */
    ErrCode CopyAbcFile(const std::string &bundleName, int32_t userId, const std::string &abcRelativePath);

    ErrCode BundleInstallFinished(const std::string &bundleName);

    ErrCode ClearSessionProvisionCache(int32_t sessionId);

    /**
     * @brief Migrate the owner of every application-uid-bound directory tree of
     *        one identity to the new uid (SPM ON: the access token service
     *        refreshed the token-bound uid and BMS adopts it as the authority).
     *        Best effort on the installd side; failures are observable through
     *        the returned code but must not roll the install back (the owner
     *        change cannot be undone).
     * @param createDirParam Indicates the replay parameters: bundleName is
     *        the ORIGINAL (undecorated) name, uid/gid carry the new uid, and
     *        isContainsEl5Dir gates the el5 supplement (same permission gate
     *        as the unlock refresh).
     * @return Returns ERR_OK when every step succeeded.
     */
    ErrCode MigrateBundleDirsOwner(const CreateDirParam &createDirParam);

    /**
     * @brief Link a deduplicated so into the bundle code dir through installd.
     * @param bundleName Indicates the bundle the link is created for.
     * @param libraryPath Indicates the link position inside the bundle code dir.
     * @param sha256 Indicates the SHA-256 of the original so removed at build time.
     * @param resultCode Indicates the musl result code (the SO_DEDUP_RESULT_* contract
     *        of bundle_dedup_so_helper.h; 4 means a fallback symlink already exists,
     *        the caller fails closed and rolls back).
     * @return Returns ERR_OK when the musl result code was obtained; error otherwise.
     */
    ErrCode LinkDedupedSo(const std::string &bundleName, const std::string &libraryPath,
        const std::string &sha256, uint32_t &resultCode);

    /**
     * @brief Create the shared reconcile cache file for one bundle in the
     *        installd process (install/update path, atomic replace).
     * @param param Indicates the bundle-level cache record.
     * @return Returns ERR_OK on success; returns error code otherwise.
     */
    ErrCode CreateReconcileCache(const ReconcileCacheParam &param);

    /**
     * @brief Remove the reconcile cache file of one bundle from the public
     *        directory in the installd process (uninstall path, idempotent).
     * @param bundleName Indicates the effective bundle name (file name stem).
     * @return Returns ERR_OK on success; returns error code otherwise.
     */
    ErrCode RemoveReconcileCache(const std::string &bundleName);

    /**
     * @brief Parse the reconcile cache record of one bundle from the public
     *        directory in the installd process.
     * @param bundleName Indicates the effective bundle name (file name stem).
     * @param isExist Output: false when no cache file exists for the bundle.
     * @param param Output: the parsed bundle-level record (valid when isExist=true).
     * @return Returns ERR_OK on success (including the no-record case); returns
     *         error code for param error or IO failure.
     */
    ErrCode ParseReconcileCache(const std::string &bundleName,
        ReconcileCacheParam &param);

    /**
     * @brief Parse every reconcile cache record under the public directory
     *        in the installd process (v13 batch query) — installd-only
     *        surface, no BMS relay: the caller runs in the foundation
     *        process.
     * @param params Output: all successfully parsed records, deterministic
     *        ascending bundleName order (per-file failures are skipped in
     *        the installd walk; a missing/empty directory yields an empty
     *        list).
     * @return Returns ERR_OK when the walk completed; returns error code
     *         for param error or IO failure.
     */
    ErrCode QueryAllReconcileCache(std::vector<ReconcileCacheParam> &params);

    /**
     * @brief Create the reconcile cache files for the whole settled-device
     *        record list in one installd transfer (v15 batch create — the
     *        OTA rebuild path). installd-only surface, no BMS relay: the
     *        caller runs in the foundation process.
     * @param params Indicates the bundle-level records to persist (list
     *        size bounded by the parcel count bound).
     * @param failedCount Output: how many records failed (per-record
     *        failures never block the batch — best-effort).
     * @return Returns ERR_OK when the batch transfer completed; returns
     *         error code otherwise.
     */
    ErrCode BatchCreateReconcileCache(const std::vector<ReconcileCacheParam> &params,
        int32_t &failedCount);

    /**
     * @brief Resolve the absolute file path from a vnode (inode number).
     * @param vnode Indicates the vnode (inode number) to resolve.
     * @param path Output parameter for the resolved absolute file path.
     * @return Returns ERR_OK if resolved successfully; returns error code otherwise.
     */
    ErrCode ResolveVnodePath(uint64_t vnode, std::string &path);

private:
    sptr<IInstalld> GetInstalldProxy();
    bool LoadInstalldService();

    template<typename F, typename... Args>
    ErrCode CallService(F func, Args&&... args)
    {
        int32_t maxRetryTimes = 2;
        int32_t retryInterval = 50;
        ErrCode errCode = ERR_APPEXECFWK_INSTALLD_SERVICE_DIED;
        for (int32_t retryTimes = 0; retryTimes < maxRetryTimes; retryTimes++) {
            auto proxy = GetInstalldProxy();
            if (proxy == nullptr) {
                errCode = ERR_APPEXECFWK_INSTALLD_GET_PROXY_ERROR;
                continue;
            }
            errCode = (proxy->*func)(std::forward<Args>(args)...);
            if (errCode == ERR_APPEXECFWK_INSTALLD_SERVICE_DIED) {
                APP_LOGE("CallService failed, retry times: %{public}d", retryTimes + 1);
                ResetInstalldProxy();
                std::this_thread::sleep_for(std::chrono::milliseconds(retryInterval));
            } else {
                return errCode;
            }
        }
        return errCode;
    }

private:
    std::mutex mutex_;
    std::mutex getProxyMutex_;
    std::condition_variable loadSaCondition_;
    sptr<IInstalld> installdProxy_;
    sptr<IRemoteObject::DeathRecipient> recipient_;
    // Timeout for waiting the installd load callback, in milliseconds. 0 keeps the production
    // timeout (LOAD_SA_TIMEOUT_MS); only tests may override it before first use. Guarded by mutex_.
    int32_t loadSaTimeoutMs_ { 0 };
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_INSTALLD_CLIENT_H
