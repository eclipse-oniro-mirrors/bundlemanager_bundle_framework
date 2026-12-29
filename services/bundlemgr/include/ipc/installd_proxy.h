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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_INSTALLD_PROXY_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_INSTALLD_PROXY_H

#include <string>

#include "appexecfwk_errors.h"
#include "bundle_constants.h"
#include "bundle_framework_services_ipc_interface_code.h"
#include "iremote_proxy.h"
#include "ipc/installd_interface.h"

namespace OHOS {
namespace AppExecFwk {
class InstalldProxy : public IRemoteProxy<IInstalld> {
public:
    explicit InstalldProxy(const sptr<IRemoteObject> &object);
    virtual ~InstalldProxy() override;
    /**
     * @brief Create a bundle code directory through a proxy object.
     * @param bundleName Indicates the bundle name for path validation.
     * @param scene Indicates the scene code for path validation.
     * @param bundleDir Indicates the bundle code directory path that to be created.
     * @return Returns ERR_OK if the bundle directory created successfully; returns error code otherwise.
     */
    virtual ErrCode CreateBundleDir(
        const std::string &bundleName, BundleDirScene scene, const std::string &bundleDir) override;
    /**
     * @brief Extract the files of a HAP module with path construction in installd.
     * @param param Indicates the HAP module extract parameters.
     * @return Returns ERR_OK if the HAP file extracted successfully; returns error code otherwise.
     */
    virtual ErrCode ExtractHapModuleFiles(const HapModuleExtractParam &param) override;

    virtual ErrCode ExtractSoFiles(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, const std::string &cpuAbi, bool needFakeDecompression,
        bool isSystemApp, bool appendModuleName) override;

    virtual ErrCode ExtractQuickFixSoFile(const std::string &bundleName, const std::string &hqfFilePath,
        const std::string &nativeLibraryPath, const std::string &cpuAbi, bool isReplace, int32_t versionCode,
        const std::string &targetPathSuffix) override;

    virtual ErrCode ExtractQuickFixRes(const std::string &bundleName, const std::string &moduleName,
        const std::string &hqfFilePath, bool needFakeDecompression) override;

    virtual ErrCode ExtractResFileDir(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, bool needFakeDecompression, bool isSystemApp,
        bool useNewCodeDir, bool useModuleTmp, const bool hasBuildHash) override;

    virtual ErrCode ExtractNPAPIPlugin(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, int32_t userId) override;

    virtual ErrCode ExtractResourceFiles(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, bool needFakeDecompression, bool useNewCodeDir,
        bool useModuleTmp) override;

    virtual ErrCode ExtractArkNative(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, const std::string &cpuAbi,
        bool needFakeDecompression, bool isSystemApp, int32_t userId) override;

    virtual ErrCode ExtractArkProfile(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, int32_t userId) override;

    virtual ErrCode ExtractPluginModuleFiles(const ExtractModuleFilesParam &param) override;

    virtual ErrCode ExtractServiceModuleFiles(const ExtractModuleFilesParam &param) override;

    virtual ErrCode ExtractSharedModuleFiles(const ExtractModuleFilesParam &param) override;

    virtual ErrCode ExtractHnpFilesByScene(const ExtractHnpFilesParam &extractHnpFilesParam) override;

    virtual ErrCode CopyHapToTempPath(const std::string &bundleName, const std::string &hapRealPath,
        const std::string &tempDirName, const std::string &hapFileName) override;

    virtual ErrCode CopyApFile(const std::string &bundleName, const std::string &moduleName,
        int32_t userId) override;

    virtual ErrCode ProcessBundleInstallNative(const InstallHnpParam &installHnpParam) override;

    virtual ErrCode ProcessBundleUnInstallNative(const std::string &userId, const std::string &bundleName) override;

    virtual ErrCode ExecuteAOT(const AOTArgs &aotArgs, std::vector<uint8_t> &pendSignData) override;

    virtual ErrCode PendSignAOT(const std::string &anFileName, const std::vector<uint8_t> &signData) override;

    virtual ErrCode StopAOT() override;

    virtual ErrCode DeleteUninstallTmpDirs(const std::vector<std::string> &dirs) override;
    /**
     * @brief Rename the module directory from temporaily path to the real path through a proxy object.
     * @param oldPath Indicates the old path name.
     * @param newPath Indicates the new path name.
     * @param bundleName Indicates the bundle name for path validation.
     * @param scene Indicates the scene code for path validation.
     * @return Returns ERR_OK if the module directory renamed successfully; returns error code otherwise.
     */
    virtual ErrCode RenameModuleDir(const std::string &oldPath, const std::string &newPath,
        const std::string &bundleName, BundleDirScene scene) override;
    /**
     * @brief Rename a module install directory from the temporary path to the real path through a proxy object.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @param moduleName Indicates the module name whose temp directory is renamed.
     * @return Returns ERR_OK if the module directory renamed successfully; returns error code otherwise.
     */
    virtual ErrCode RenameModuleInstallDir(const std::string &bundleName, const std::string &moduleName) override;
    /**
     * @brief Rename the libs install directory from the temporary path to the real path through a proxy object.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @return Returns ERR_OK if the libs directory renamed successfully; returns error code otherwise.
     */
    virtual ErrCode RenameLibsInstallDir(const std::string &bundleName) override;
    /**
     * @brief Rename the so directory from the temporary path to the real path through a proxy object.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @param relativeSoPath Indicates the so directory path relative to the bundle code directory.
     * @return Returns ERR_OK if the so directory renamed successfully; returns error code otherwise.
     */
    virtual ErrCode RenameSoInstallDir(const std::string &bundleName, const std::string &relativeSoPath) override;
    /**
     * @brief Rename the bundle code directory between install states through a proxy object.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @param op Indicates the rename operation between install states.
     * @return Returns ERR_OK if the bundle code directory renamed successfully; returns error code otherwise.
     */
    virtual ErrCode RenameBundleCodeDir(const std::string &bundleName, CodeDirRenameOp op) override;
    /**
     * @brief Rename a skill module install directory from the temporary path to the real path through a proxy object.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @param moduleName Indicates the module name whose temp directory is renamed.
     * @return Returns ERR_OK if the skill module directory renamed successfully; returns error code otherwise.
     */
    virtual ErrCode RenameSkillModuleInstallDir(const std::string &bundleName, const std::string &moduleName) override;
    /**
     * @brief Rename a skill module temp directory ({module}+temp) to the real path through a proxy object.
     * @param bundleName Indicates the bundle name (effective name, including clone/sandbox prefix).
     * @param moduleName Indicates the module name whose temp directory is renamed.
     * @return Returns ERR_OK if the skill module directory renamed successfully; returns error code otherwise.
     */
    virtual ErrCode RenameSkillModuleTempDir(const std::string &bundleName, const std::string &moduleName) override;
    /**
     * @brief Create a bundle data directory through a proxy object.
     * @param createDirParam Indicates param to be set to the directory.
     * @return Returns ERR_OK if the bundle data directory created successfully; returns error code otherwise.
     */
    virtual ErrCode CreateBundleDataDir(const CreateDirParam &createDirPara) override;

    virtual ErrCode CreateBundleDataDirWithVector(const std::vector<CreateDirParam> &createDirParams) override;
    /**
     * @brief Remove a bundle data directory through a proxy object.
     * @param bundleDir Indicates the bundle data directory path that to be created.
     * @param userid Indicates userid to be set to the directory.
     * @return Returns ERR_OK if the bundle data directory created successfully; returns error code otherwise.
     */
    virtual ErrCode RemoveBundleDataDir(const std::string &bundleDir, const int32_t userId,
        bool isAtomicService = false, const bool async = false) override;
    /**
     * @brief Remove a module data directory through a proxy object.
     * @param ModuleDir Indicates the module data directory path that to be created.
     * @param userid Indicates userid to be set to the directory.
     * @return Returns ERR_OK if the data directories created successfully; returns error code otherwise.
     */
    virtual ErrCode RemoveModuleDataDir(const std::string &ModuleDir, const int userid) override;
    /**
     * @brief Remove a directory through a proxy object.
     * @param dir Indicates the directory path that to be removed.
     * @param scene Indicates the scene code for path validation.
     * @param bundleName Indicates the bundle name for path validation.
     * @return Returns ERR_OK if the  directory removed successfully; returns error code otherwise.
     */
    virtual ErrCode RemoveDir(const std::string &dir, BundleDirScene scene,  const std::string &bundleName = "",
        bool async = false) override;
    /**
     * @brief Get disk usage for dir.
     * @param path Indicates the directory vector.
     * @param bundleName Indicates the bundle name for path validation.
     * @param scene Indicates the scene code for path validation.
     * @param statSize Indicates size of path.
     * @return Returns true if successfully; returns false otherwise.
     */
    virtual ErrCode GetDiskUsageFromPath(const std::vector<std::string> &path, const std::string &bundleName,
        BundleDirScene scene, int64_t &statSize, int64_t timeoutMs = -1) override;
    /**
     * @brief Get bundle inode count for UID.
     * @param uid The user ID of the application.
     * @param inodeCount Output parameter for inode count.
     * @return Returns ERR_OK if get bundle inode successfully; returns error code otherwise.
     */
    virtual ErrCode GetBundleInodeCount(int32_t uid, uint64_t &inodeCount,
        const std::string &bundleName = "", const int32_t userId = -1,
        const int32_t appIndex = 0) override;
    /**
     * @brief Clean all files in a bundle data directory through a proxy object.
     * @param bundleDir Indicates the data directory path that to be cleaned.
     * @return Returns ERR_OK if the data directory cleaned successfully; returns error code otherwise.
     */
    virtual ErrCode CleanBundleDataDir(const std::string &bundlePath,
        const std::string &bundleName, int32_t userId) override;
    /**
     * @brief Clean a bundle data directory through a proxy object.
     * @param bundleName Indicates the bundleName data directory path that to be cleaned.
     * @param userid Indicates userid to be set to the directory.
     * @param appIndex Indicates app index to be set to the directory.
     * @return Returns ERR_OK if the bundle data directory cleaned successfully; returns error code otherwise.
     */
    virtual ErrCode CleanBundleDataDirByName(const std::string &bundleName, const int userid,
        const int appIndex = 0, const bool isAtomicService = false) override;

    virtual ErrCode CleanBundleDirs(const std::vector<std::string> &dirs, bool keepParent,
        const std::string &bundleName, BundleDirScene scene) override;
    /**
     * @brief Get bundle Stats.
     * @param bundleName Indicates the bundle name.
     * @param userId Indicates the user Id.
     * @param bundleStats Indicates the bundle Stats.
     * @return Returns ERR_OK if get stats successfully; returns error code otherwise.
     */
    virtual ErrCode GetBundleStats(const std::string &bundleName, const int32_t userId,
        std::vector<int64_t> &bundleStats, const std::unordered_set<int32_t> &uids,
        const int32_t appIndex = 0, const uint32_t statFlag = 0,
        const std::vector<std::string> &moduleNameList = {},
        int64_t *inodeCount = nullptr) override;

    virtual ErrCode BatchGetBundleStats(const std::vector<std::string> &bundleNames,
        const std::unordered_map<std::string, std::unordered_set<int32_t>> &uidMap,
        std::vector<BundleStorageStats> &bundleStats, const int32_t userId = -1) override;

    virtual ErrCode GetAllBundleStats(std::vector<int64_t> &bundleStats,
        const std::vector<int32_t> &uids, const std::vector<std::string> &bundleNames = {},
        const int32_t userId = -1) override;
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
        bool isPreInstallApp, bool debug, int32_t uid) override;

    virtual ErrCode SetDirsApl(const CreateDirParam &createDirParam, bool isExtensionDir) override;

    virtual ErrCode SetFileConForce(const std::vector<std::string> &paths,
        const CreateDirParam &createDirParam) override;

    virtual ErrCode StopSetFileCon(const CreateDirParam &createDirParam, int32_t reason) override;

    /**
     * @brief Set dir apl.
     * @param dir Indicates the data dir.
     * @return Returns ERR_OK if set apl successfully; returns error code otherwise.
     */
    virtual ErrCode SetArkStartupCacheApl(const std::string &bundleName, const std::string &dir) override;

    /**
     * @brief Get all cache file path.
     * @param dir Indicates the data dir.
     * @param cachesPath Indicates the cache file path.
     * @return Returns ERR_OK if get cache file path successfully; returns error code otherwise.
     */
    virtual ErrCode GetBundleCachePath(const std::string &dir, std::vector<std::string> &cachePath) override;

    virtual ErrCode ScanDir(
        const std::string &dir, ScanMode scanMode, ResultMode resultMode, std::vector<std::string> &paths) override;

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
        const int32_t userId, const int32_t timeout, std::string &largestItems) override;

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
        const int32_t userId, const int32_t timeout, std::string &categoryStatsJson) override;

    virtual ErrCode GetAppDataDirCategorySizes(const std::string &bundleName, const int32_t appIndex,
        const int32_t userId, const int32_t timeout,
        int64_t &cacheSize, int64_t &filesSize, int64_t &databaseSize) override;

    virtual ErrCode MoveHapToInstallDir(const MoveHapToInstallDirParam &moveHapToInstallDirParam) override;

    virtual ErrCode MoveHapToTempDir(const std::string &bundleName, const std::string &hapFileName,
        int32_t hapIndex) override;

    virtual ErrCode RenameDriverKoFile(const std::string &bundleName, const std::string &moduleName,
        const std::string &fileName) override;

    virtual ErrCode RenameDriverSoFile(const std::string &bundleName, const std::string &moduleName,
        const std::string &fileName, const std::string &driverDir) override;

    virtual ErrCode MoveExtendResourceFileToTempDir(const std::string &bundleName,
        const std::string &srcFilePath) override;

    virtual ErrCode MoveExtendResourceFileToInstallDir(const std::string &bundleName, const std::string &moduleName,
        const std::string &tempFileName) override;

    virtual ErrCode MoveHspToInstallDir(const std::string &bundleName, const std::string &moduleName,
        uint32_t versionCode, bool isEscape) override;

    virtual ErrCode MoveAbcFileToRealDir(const std::string &bundleName, const std::string &abcRelativePath) override;

    virtual ErrCode BackupSandboxDir(int32_t userId, const std::string &sandboxDir) override;

    virtual ErrCode RecoverSandboxDir(int32_t userId, const std::string &sandboxDir) override;

    virtual ErrCode DeleteSandboxDir(int32_t userId, const std::string &sandboxDir) override;

    virtual ErrCode DeleteBackupSandboxDir(int32_t userId, const std::string &sandboxDir) override;

    virtual ErrCode CopyPluginHsp(const std::string &hostBundleName, const std::string &bundleName,
        const std::string &moduleName, const std::string &sourceHspPath,
        const std::string &sourceSignaturePath) override;

    virtual ErrCode CopyServiceHsp(const std::string &bundleName, const std::string &moduleName,
        const std::string &sourceHspPath, uint32_t versionCode) override;

    virtual ErrCode CopyHapToInstallPath(const CopyHapToInstallPathParam &copyHapToInstallPathParam) override;

    virtual ErrCode CopyPgoFile(const std::string &bundleName, const std::string &moduleName,
        const std::string &pgoFileName, const std::string &pgoFileDir, int32_t userId) override;

    virtual ErrCode CopySkillHsp(const std::string &bundleName, const std::string &moduleName,
        const std::string &hspFileName, const std::string &sourceTempDir, bool isUpdate) override;

    virtual ErrCode CopySharedHsp(const std::string &bundleName, const std::string &moduleName,
        const std::string &sourceHspPath, uint32_t versionCode, const std::string &sourceSignaturePath) override;

    virtual ErrCode Mkdir(const std::string &dir, const int32_t mode, const int32_t uid, const int32_t gid,
        const CreateDirParam &createDirParam) override;

    virtual ErrCode GetFileStat(const std::string &file, BundleDirScene scene, FileStat &fileStat) override;

    virtual ErrCode ChangeFileStat(const std::string &file, FileStat &fileStat, BundleDirScene scene) override;

    virtual ErrCode ExtractDiffFiles(const std::string &filePath, const std::string &targetPath,
        const std::string &cpuAbi) override;

    virtual ErrCode ApplyDiffPatch(const std::string &oldSoPath, const std::string &diffFilePath,
        const std::string &newSoPath, int32_t uid) override;

    virtual ErrCode IsExistDir(const std::string &dir, bool &isExist) override;

    virtual ErrCode IsExistFile(const std::string &path, bool &isExist) override;

    virtual ErrCode IsExistApFile(const std::string &path, bool &isExist) override;

    virtual ErrCode IsDirEmpty(const std::string &dir, bool &isDirEmpty) override;

    virtual ErrCode ObtainQuickFixFileDir(const std::string &dir, std::vector<std::string> &dirVec) override;

    virtual ErrCode CopyFiles(const std::string &sourceDir, const std::string &destinationDir,
        const std::string &bundleName, BundleDirScene scene) override;

    virtual ErrCode CopyExtendProfileFile(
        const std::string &bundleName, const std::string &profileSourceRelativePath, bool isUpdate) override;

    virtual ErrCode CopyExtendResourceFile(const std::string &bundleName, const std::string &moduleName) override;

    virtual ErrCode CopyHqfFile(const std::string &bundleName, const std::string &moduleName,
        const std::string &hqfSourceRelativePath, uint32_t versionCode,
        const QuickFixTargetParam &targetParam) override;

    virtual ErrCode GetNativeLibraryFileNames(const std::string &filePath, const std::string &cpuAbi,
        std::vector<std::string> &fileNames) override;

    virtual ErrCode VerifyCodeSignature(const CodeSignatureParam &codeSignatureParam) override;

    virtual ErrCode CheckEncryption(const CheckEncryptionParam &checkEncryptionParam,
        bool &isEncryption) override;

    virtual ErrCode MoveModuleSoFilesToRealPath(const std::string &bundleName, uint32_t versionCode,
        const std::string &moduleName, const std::string &nativeLibraryPath) override;

    virtual ErrCode MoveHapSoFilesToRealPath(const std::string &bundleName, const std::string &moduleName,
        const std::string &nativeLibraryPath, bool isBundleUpdate, bool needDeleteOldLibraryPath) override;

    virtual ErrCode ExtractDriverSoFiles(const std::string &srcPath,
        const std::unordered_multimap<std::string, std::string> &dirMap) override;

    virtual ErrCode ExtractDriverKoFiles(const ExtractParam &extractParam,
        const std::unordered_multimap<std::string, std::string> &dirMap) override;

    virtual ErrCode ExtractEncryptedSoFiles(const std::string &hapPath, const std::string &realSoFilesPath,
        const std::string &cpuAbi, const std::string &tmpSoPath, int32_t uid) override;

    virtual ErrCode VerifyCodeSignatureForHap(const CodeSignatureParam &codeSignatureParam) override;

    virtual ErrCode DeliverySignProfile(const std::string &bundleName, int32_t profileBlockLength,
        const unsigned char *profileBlock, int32_t sessionId = 0) override;

    virtual ErrCode RemoveSignProfile(const std::string &bundleName) override;

    virtual ErrCode AddCertAndEnableKey(const std::string &certPath, const std::string &certContent) override;

    virtual ErrCode GetEnterpriseCertInfo(const std::string &certPath, EnterpriseCertInfo &certInfo) override;

    virtual ErrCode SetEncryptionPolicy(const EncryptionParam &encryptionParam, std::string &keyId) override;

    virtual ErrCode DeleteEncryptionKeyId(const EncryptionParam &encryptionParam) override;

    virtual ErrCode RemoveExtensionDir(int32_t userId, const std::vector<std::string> &extensionBundleDirs) override;

    virtual ErrCode IsExistExtensionDir(int32_t userId, const std::string &extensionBundleDir, bool &isExist) override;

    virtual ErrCode CreateExtensionDataDir(const CreateDirParam &createDirParam) override;

    virtual ErrCode GetExtensionSandboxTypeList(std::vector<std::string> &typeList) override;

    virtual ErrCode MigrateData(
        const std::vector<std::string> &sourcePaths, const std::string &destinationPath) override;

    virtual ErrCode AddUserDirDeleteDfx(int32_t userId) override;

    virtual ErrCode MoveHapToCodeDir(const std::string &originPath, const std::string &targetPath) override;

    virtual ErrCode MovePluginHspToCodeDir(const std::string &hostBundleName, const std::string &pluginBundleName,
        const std::string &moduleName, const std::string &sourceHspPath) override;

    virtual ErrCode MoveSharedHspToCodeDir(const std::string &bundleName, const std::string &moduleName,
        const std::string &sourceHspPath, uint32_t versionCode) override;

    virtual ErrCode CreateDataGroupDirs(const std::vector<CreateDirParam> &params) override;

    virtual ErrCode DeleteDataGroupDirs(const std::vector<std::string> &uuidList, int32_t userId) override;

    virtual ErrCode LoadInstalls() override;

    virtual ErrCode ClearDir(const std::string &dir, BundleDirScene scene) override;

    virtual ErrCode RestoreconPath(const std::string &path, const std::string &bundleName,
        BundleDirScene scene) override;

    virtual ErrCode ProcessBinFiles(const VerifyBinParam &verifyBinParam) override;

    virtual ErrCode CheckExternalSourcePluginSwitch(int32_t &outSwitchStatus) override;

    virtual ErrCode CheckHspPluginCertValidity(const std::string &bundleName, int32_t sessionId) override;

    virtual ErrCode CheckAppSideLoadingAsync(int32_t userId) override;

    virtual ErrCode HashSoFile(const std::string& soPath, uint32_t catchSoNum, uint64_t catchSoMaxSize,
        std::vector<std::string> &soName, std::vector<std::string> &soHash) override;
    virtual ErrCode HashFiles(const std::vector<std::string> &files, std::vector<std::string> &filesHash) override;
        
    virtual ErrCode ResetBmsDBSecurity() override;
    
    /**
     * @brief Copy the plugin directory of the specified bundle from its real code
     *        path to the +new- staging code path when updating the bundle.
     * @param bundleName Indicates the bundle name. The source and destination
     *        paths are constructed inside installd, never sent over IPC.
     * @return Returns ERR_OK if the plugin directory is copied successfully or
     *         the source plugin directory does not exist; returns error code otherwise.
     */
    virtual ErrCode CopyPluginDirWhenUpdate(const std::string &bundleName) override;

    /**
     * @brief Extract skills package with validation.
     * @param param Contains bundleName, moduleName, hspPath and skillNameList.
     * @param skillInfoList Output parameter containing skill extraction results with description.
     * @return Returns ERR_OK if extracted successfully; returns error code otherwise.
     */
    virtual ErrCode ExtractSkillsPackage(const SkillsPackageParam &param,
        std::vector<SkillsPackageInfo> &skillInfoList) override;

    virtual ErrCode DeleteCertAndRemoveKey(const std::vector<std::string> &certPaths) override;

    /**
     * @brief Delete older cache files until the desired cache size is achieved.
     * @param paths Indicates the paths of cache files to be deleted.
     * @param cacheSize Indicates the size of cache files that need to be deleted.
     * @param cleanedSize Output parameter indicating the size of deleted cache files.
     * @return Returns ERR_OK if delete old cache files successfully; returns error code otherwise.
     */
    virtual ErrCode DeleteOldCacheFiles(
        const std::vector<std::string> &paths, const uint64_t cacheSize, uint64_t &cleanedSize) override;

    virtual ErrCode GetCacheDiskUsageFromPath(const std::vector<std::string> &paths,
        int64_t &statSize, int64_t timeoutMs = -1) override;

    virtual ErrCode CreatePrintServiceDir(const std::string &bundleName, int32_t userId,
        int32_t appIndex, int32_t appUid) override;

    virtual ErrCode CopyAbcFile(
        const std::string &bundleName, int32_t userId, const std::string &abcRelativePath) override;

    virtual ErrCode BundleInstallFinished(const std::string &bundleName) override;

    virtual ErrCode ClearSessionProvisionCache(int32_t sessionId) override;

    virtual ErrCode MigrateBundleDirsOwner(const CreateDirParam &createDirParam) override;

    virtual ErrCode LinkDedupedSo(const std::string &bundleName, const std::string &libraryPath,
        const std::string &sha256, uint32_t &resultCode) override;

    virtual ErrCode CreateReconcileCache(const ReconcileCacheParam &param) override;

    virtual ErrCode RemoveReconcileCache(const std::string &bundleName) override;

    virtual ErrCode ParseReconcileCache(const std::string &bundleName,
        ReconcileCacheParam &param) override;

    virtual ErrCode QueryAllReconcileCache(std::vector<ReconcileCacheParam> &params) override;

    /**
     * @brief Create the reconcile cache files for a batch of bundles in one
     *        transfer (v15 batch create — see IInstalld).
     * @param params Indicates the bundle-level records to persist.
     * @param failedCount Output: how many records failed (best-effort).
     * @return Returns ERR_OK when the batch transfer completed; returns
     *         ERR_APPEXECFWK_INSTALLD_PARAM_ERROR for an out-of-bound list
     *         size; returns error code otherwise.
     */
    virtual ErrCode BatchCreateReconcileCache(const std::vector<ReconcileCacheParam> &params,
        int32_t &failedCount) override;

    virtual ErrCode ResolveVnodePath(uint64_t vnode, std::string &path) override;

private:
    ErrCode TransactInstalldCmd(InstalldInterfaceCode code, MessageParcel &data, MessageParcel &reply,
        MessageOption &option);
    static inline BrokerDelegator<InstalldProxy> delegator_;
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_INSTALLD_PROXY_H
