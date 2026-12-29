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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_INSTALLD_OPERATOR_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_INSTALLD_OPERATOR_H

#include <openssl/sha.h>
#include <mutex>
#include <string>
#include <vector>
#include <sys/quota.h>

#include "aot/aot_args.h"
#include "appexecfwk_errors.h"
#include "bundle_extractor.h"
#include "code_sign_helper.h"
#include "installd/installd_constants.h"
#include "interfaces/hap_verify.h"
#include "ipc/check_encryption_param.h"
#include "ipc/code_signature_param.h"
#include "ipc/copy_hap_to_install_path_param.h"
#include "ipc/encryption_param.h"
#include "ipc/extract_param.h"
#include "ipc/extract_hnp_files_param.h"
#include "ipc/hap_module_extract_param.h"
#include "ipc/install_hnp_param.h"
#include "ipc/reconcile_cache_param.h"
#include "ipc/skills_package_param.h"
#include "nocopyable.h"
#include "skills_installer/skills_package_info.h"

namespace OHOS {
namespace AppExecFwk {
using EnforceMetadataProcessForApp = int32_t (*)(const std::unordered_map<std::string, std::string> &,
    const CodeCryptoHapInfo &, bool &);

// Provision info subset queried by installd from the access token service via SPM
// session id. Reserved for SPM stage 3 (sessionProvisionCache_ value type); unused
// under SPM OFF where session id is always 0.
struct SessionProvisionInfo {
    std::string bundleName;
    std::string apl;
    int32_t distributionType = 0;
    int32_t provisionType = 0;
    bool isEnterpriseResigned = false;
    bool isDeveloperDistribution = false;
    std::string appIdentifier;
    uint32_t profileBlockLength = 0;
    std::shared_ptr<unsigned char[]> profileBlock;
    std::string distributionCertificate;
    std::string appServiceCapabilities;
};

class InstalldOperator {
public:
    /**
     * @brief Check link file and unlink.
     * @param path Indicates the file path to be checked.
     * @return Returns true if the file is link and unlink succeed; returns false otherwise.
     */
    static bool CheckAndDeleteLinkFile(const std::string &path);
    /**
     * @brief Check whether a file exist.
     * @param path Indicates the file path to be checked.
     * @return Returns true if the file exist; returns false otherwise.
     */
    static bool IsExistFile(const std::string &path);
    /**
     * @brief Check whether an AP file exists in the current directory of the file.
     * @param path Indicates the file path to be checked.
     * @return Returns true if the file exist; returns false otherwise.
     */
    static bool IsExistApFile(const std::string &path);
    /**
     * @brief Check whether a directory exist.
     * @param path Indicates the directory path to be checked.
     * @return Returns true if the directory exist; returns false otherwise.
     */
    static bool IsExistDir(const std::string &path);
    /**
     * @brief Check whether a directory is empty.
     * @param dir Indicates the directory path to be checked.
     * @return Returns true if the directory is empty; returns false otherwise.
     */
    static bool IsDirEmpty(const std::string &dir);
    /**
     * @brief Make a new directory including the parent path if not exist.
     * @param path Indicates the directory path to be checked.
     * @param isReadByOthers Indicates the directory whether read by other users.
     * @return Returns true if the directory make successfully; returns false otherwise.
     */
    static bool MkRecursiveDir(const std::string &path, bool isReadByOthers);
    /**
     * @brief Delete a directory.
     * @param path Indicates the directory path to be deleted.
     * @return Returns true if the directory deleted successfully; returns false otherwise.
     */
    static bool DeleteDir(const std::string &path);

    static bool DeleteDirFast(const std::string &path);

    static bool DeleteDirFlexible(const std::string &path, const bool async);

    static bool DeleteUninstallTmpDir(const std::string &path);
    /**
     * @brief Extract the files of a compressed package to a specific directory.
     * @param srcModulePath Indicates the package file path.
     * @param targetSoPath so files decompression path.
     * @param cpuAbi cpuAbi.
     * @param bundleName Indicates the bundle name.
     * @return Returns true if the package extracted successfully; returns false otherwise.
     */
    static bool ExtractFiles(const std::string &sourcePath, const std::string &targetSoPath,
        const std::string &cpuAbi, const bool needFakeDecompression, const bool isSystemApp,
        const std::string &bundleName, const bool hasBuildHash);

    static bool IsNativeSo(const std::string &entryName, const std::string &cpuAbi);

    static bool ExtractFiles(const ExtractParam &extractParam);
    static bool ExtractFiles(const std::map<std::string, std::string> &hnpPackageMap,
        const ExtractParam &extractParam);
    static bool ExtractTargetFile(
        const BundleExtractor &extractor,
        const std::string &entryName,
        const ExtractParam &param);
    static bool ChangeModeFile(const ExtractParam &param, const std::string &path);
    static bool FakeDecompression(const BundleExtractor &extractor, const std::string &entryName,
        const ExtractParam &param, const std::string &targetPath);
    static void ExtractTargetHnpFile(
        const BundleExtractor &extractor,
        const std::string &entryName,
        const std::string &targetPath,
        const ExtractFileType &extractFileType = ExtractFileType::SO);
    static bool ProcessBundleInstallNative(const InstallHnpParam &installHnpParam);
    static bool ProcessBundleUnInstallNative(const std::string &userId, const std::string &bundleName);

    /**
     * @brief Extract skills package with validation.
     * @param param Contains bundleName, moduleName, hspPath and skillNameList.
     * @param skillInfoList Output parameter containing skill extraction results with description.
     * @return Returns ERR_OK if extracted successfully; returns error code otherwise.
     */
    static ErrCode ExtractSkillsPackage(const SkillsPackageParam &param,
        std::vector<SkillsPackageInfo> &skillInfoList);

    /**
     * @brief Parse SKILL.md to extract name and description.
     * @param skillMdPath Path to SKILL.md file.
     * @param name Output parameter for skill name.
     * @param description Output parameter for skill description.
     * @return Returns ERR_OK if parsed successfully; returns error code otherwise.
     */
    static ErrCode ParseSkillMd(const std::string &skillMdPath,
        std::string &name, std::string &description);

    /**
     * @brief Extract a single skill folder from HSP file.
     * @param extractor Reference to initialized BundleExtractor.
     * @param skillName Skill name.
     * @param targetPath Target extraction path.
     * @return Returns true if extraction successful; returns false otherwise.
     */
    static bool ExtractSkillFromHsp(
        const BundleExtractor &extractor,
        const std::string &skillName,
        const std::string &targetPath);

    /**
     * @brief Validate skill name by parsing SKILL.md.
     * @param skillName Expected skill name.
     * @param extractedPath Path to extracted SKILL.md file.
     * @return Returns true if validation passed; returns false otherwise.
     */
    static bool ValidateSkillName(
        const std::string &skillName,
        const std::string &extractedPath);

    static bool DeterminePrefix(const ExtractFileType &extractFileType, const std::string &cpuAbi,
        std::string &prefix);

    static bool DetermineSuffix(const ExtractFileType &extractFileType, std::vector<std::string> &suffixes);

    static bool IsNativeFile(
        const std::string &entryName, const ExtractParam &extractParam);

    /**
     * @brief Rename a directory from old path to new path.
     * @param oldPath Indicates the old path name.
     * @param newPath Indicates the new path name.
     * @return Returns true if the directory renamed successfully; returns false otherwise.
     */
    static bool RenameDir(const std::string &oldPath, const std::string &newPath);
    /**
     * @brief Change the owner and group ID of a file or directory.
     * @param filePath Indicates the file or directory path.
     * @param uid Indicates the uid.
     * @param uid Indicates the gid.
     * @return Returns true if changed successfully; returns false otherwise.
     */
    static bool ChangeFileAttr(const std::string &filePath, const int uid, const int gid);
    /**
     * @brief Rename a file from old path to new path.
     * @param oldPath Indicates the old path name.
     * @param newPath Indicates the new path name.
     * @return Returns true if the file renamed successfully; returns false otherwise.
     */
    static bool RenameFile(const std::string &oldPath, const std::string &newPath);
    /**
     * @brief Check whether a path is valid under a root path.
     * @param rootDir Indicates the root path name.
     * @param path Indicates the path to be checked.
     * @return Returns true if the path is valid successfully; returns false otherwise.
     */
    static bool IsValidPath(const std::string &rootDir, const std::string &path);
    /**
     * @brief Check whether a path is valid code path.
     * @param codePath Indicates the path to be checked.
     * @return Returns true if the file renamed successfully; returns false otherwise.
     */
    static bool IsValidCodePath(const std::string &codePath);
    /**
     * @brief Get the parent directory path of a file.
     * @param codePath Indicates the file path.
     * @return Returns the parent directory if get successfully; returns empty string otherwise.
     */
    static std::string GetPathDir(const std::string &path);
    /**
     * @brief Delete files in a directory.
     * @param path Indicates the directory path of the files to be deleted.
     * @return Returns true if the files deleted successfully; returns false otherwise.
     */
    static bool DeleteFiles(const std::string &dataPath);
    /**
     * @brief Delete files in a directory except the directories to be kept.
     * @param dataPath Indicates the directory path of the files to be deleted.
     * @param dirsToKeep Indicates the directories to be kept.
     * @return Returns true if the files deleted successfully; returns false otherwise
     */
    static bool DeleteFilesExceptDirs(const std::string &dataPath, const std::vector<std::string> &dirsToKeep);
    /**
     * @brief Make a directory and change the owner and group ID of it.
     * @param path Indicates the directory path to be made.
     * @param isReadByOthers Indicates the directory whether read by other users.
     * @param uid Indicates the uid.
     * @param uid Indicates the gid.
     * @return Returns true if directory made successfully; returns false otherwise.
     */
    static bool MkOwnerDir(const std::string &path, bool isReadByOthers, const int uid, const int gid);
    /**
     * @brief Make a directory and change the owner and group ID of it.
     * @param path Indicates the directory path to be made.
     * @param mode Indicates the directory mode.
     * @param uid Indicates the uid.
     * @param uid Indicates the gid.
     * @return Returns true if directory made successfully; returns false otherwise.
     */
    static bool MkOwnerDir(const std::string &path,  int mode, const int uid, const int gid);
    /**
     * @brief Get disk usage for dir.
     * @param dir Indicates the directory.
     * @param size Indicates the disk size.
     * @return Returns true if successfully; returns false otherwise.
     */
    static int64_t GetDiskUsage(const std::string &dir, bool isRealPath = false);
    /**
     * @brief Traverse all cache directories.
     * @param currentPath Indicates the current path.
     * @param cacheDirs Indicates the cache directories.
     * @return Returns true if successfully; returns false otherwise.
     */
    static void TraverseCacheDirectory(const std::string &currentPath, std::vector<std::string> &cacheDirs);
    /**
     * @brief Get disk usage from path.
     * @param path Indicates the current path.
     * @param timeoutMs Indicates the timeout time.
     * @return Returns disk size.
     */
    static int64_t GetDiskUsageFromPath(const std::vector<std::string> &path, int64_t timeoutMs = -1);

    static int64_t GetCacheDiskUsageFromPath(const std::vector<std::string> &paths, int64_t timeoutMs = -1);

    static bool InitialiseQuotaMounts();

    static int64_t GetDiskUsageFromQuota(const int32_t uid);

    static int64_t GetBundleInodeCount(int32_t uid);

    /**
     * @brief Get disk usage for one uid of a bundle.
     * @param uid Indicates the uid resolved from a bundle entry.
     * @param bundleName Indicates the bundle name for the data directories;
     *        an empty name always takes the quota path.
     * @param userId Indicates the user Id.
     * @param appIndex Indicates the app index.
     * @param dataSize Indicates the output disk usage in bytes
     *        (st_blocks * 512 for scans, dqb_curspace for quota).
     * @param inodeCount Indicates the optional output entry count: the
     *        scanned entry count on the scan path, the quota inode count
     *        (dqb_curinodes) on the quota path.
     * @return Returns ERR_OK on success; returns
     *         ERR_APPEXECFWK_INSTALLD_PARAM_ERROR when the data directories
     *         cannot be resolved.
     */
    static ErrCode GetDiskUsageForUid(const int32_t uid, const std::string &bundleName,
        const int32_t userId, const int32_t appIndex, int64_t &dataSize, int64_t *inodeCount = nullptr);

    /**
     * @brief Scan the data directories to get the total data size.
     * @param paths Indicates the data directory paths to scan.
     * @param dataSize Indicates the output total size in bytes (st_blocks * 512).
     * @param inodeCount Indicates the output scanned entry count.
     * @return Returns ERR_OK (walk failures degrade to partial results).
     */
    static ErrCode GetBundleDataStatByScan(const std::vector<std::string> &paths,
        int64_t &dataSize, int64_t &inodeCount);

    static bool ScanDir(
        const std::string &dirPath, ScanMode scanMode, ResultMode resultMode, std::vector<std::string> &paths);

    static bool ScanSoFiles(const std::string &newSoPath, const std::string &originPath,
        const std::string &currentPath, std::vector<std::string> &paths);

    static bool CopyFile(const std::string &sourceFile, const std::string &destinationFile);

    static bool CopyFileFast(const std::string &sourcePath, const std::string &destPath);

    static bool CopyFileWithMode(const std::string &sourcePath, const std::string &destPath);

    static bool ChangeDirOwnerRecursively(const std::string &path, const int uid, const int gid);

    static bool IsDiffFiles(const std::string &entryName,
        const std::string &targetPath, const std::string &cpuAbi);

    static bool ExtractDiffFiles(const std::string &filePath, const std::string &targetPath,
        const std::string &cpuAbi);

    static bool ApplyDiffPatch(const std::string &oldSoPath, const std::string &diffFilePath,
        const std::string &newSoPath, int32_t uid);

    static bool ObtainQuickFixFileDir(const std::string &dir, std::vector<std::string> &fileVec);

    static bool CopyFiles(const std::string &sourceDir, const std::string &destinationDir);

    static bool GetNativeLibraryFileNames(const std::string &filePath, const std::string &cpuAbi,
        std::vector<std::string> &fileNames);

    static bool GetAtomicServiceBundleDataDir(const std::string &bundleName,
        const int32_t userId, std::vector<std::string> &allPathNames);

    static bool EndsWith(const std::string &sourceString, const std::string &targetSuffix);

#if defined(CODE_SIGNATURE_ENABLE)
    static bool PrepareEntryMap(const CodeSignatureParam &codeSignatureParam,
        const std::vector<std::string> &soEntryFiles, Security::CodeSign::EntryMap &entryMap);
    static ErrCode PerformCodeSignatureCheck(const CodeSignatureParam &codeSignatureParam,
        const Security::CodeSign::EntryMap &entryMap);
#endif

    static ErrCode VerifyCodeSignature(const CodeSignatureParam &codeSignatureParam);

#if defined(CODE_ENCRYPTION_ENABLE)
    static ErrCode EnforceEncryption(std::unordered_map<std::string, std::string> &entryMap,
        const CodeCryptoHapInfo &hapInfo, bool &isEncryption);
#endif

    static ErrCode CheckEncryption(const CheckEncryptionParam &checkEncryptionParam, bool &isEncryption);

    static ErrCode CheckHapEncryption(const CheckEncryptionParam &checkEncryptionParam, bool &isEncryption);

    static bool MoveFiles(const std::string &srcDir, const std::string &desDir, bool isDesDirNeedCreated = false);

    static bool MoveFileOrDir(const std::string &srcPath, const std::string &destPath, mode_t mode);

    static bool MoveFile(const std::string &srcPath, const std::string &destPath);

    static bool ExtractDriverSoFiles(const std::string &srcPath,
        const std::unordered_multimap<std::string, std::string> &dirMap);

    static bool CopyDriverSoFiles(const std::string &originalDir, const std::string &destinedDir);

    static bool ExtractDriverKoFiles(const ExtractParam &extractParam,
        const std::unordered_multimap<std::string, std::string> &dirMap);

#if defined(CODE_ENCRYPTION_ENABLE)
    static ErrCode ExtractSoFilesToTmpHapPath(const std::string &hapPath, const std::string &cpuAbi,
        const std::string &tmpSoPath, int32_t uid);

    static ErrCode ExtractSoFilesToTmpSoPath(const std::string &hapPath, const std::string &realSoFilesPath,
        const std::string &cpuAbi, const std::string &tmpSoPath, int32_t uid);

    static ErrCode DecryptSoFile(const std::string &hapPath, const std::string &tmpHapPath, int32_t uid,
        uint64_t fileSize, uint64_t offset);

    static ErrCode RemoveEncryptedKey(int32_t uid, const std::vector<std::string> &soList);

    static int32_t CallIoctl(int32_t flag, int32_t associatedFlag, int32_t uid, int32_t &fd);
#endif
    static int32_t MigrateData(const std::vector<std::string> &sourcePaths, const std::string &destinationPath);

    static bool GenerateKeyIdAndSetPolicy(const EncryptionParam &encryptionParam, std::string &keyId);

    static bool DeleteKeyId(const EncryptionParam &encryptionParam);

    /**
     * @brief Add file Delete dfx
     * @param path Indicates the directory path to add dfx.
     * @return
     */
    static void AddDeleteDfx(const std::string &path);

   /**
     * @brief Rmv file Delete dfx
     * @param path Indicates the directory path to add dfx.
     * @return
     */
    static void RmvDeleteDfx(const std::string &path);

    static bool ClearDir(const std::string &dir);

    static bool RestoreconPath(const std::string &path);

    static ErrCode SetBinFileLabel(const std::string &binFilePath, bool isDebug);

    static bool CheckElfFile(const std::string &filePath);

    static std::string Sha256File(const std::string& filePath);
 
    static ErrCode HashSoFile(const std::string& soPath,
        uint32_t catchSoNum,
        uint64_t catchSoMaxSize,
        std::vector<std::string> &soName,
        std::vector<std::string> &soHash);

    static bool WriteCertToFile(const std::string &certFilePath, const std::string &certContent);

    static bool IsFileNameValid(const std::string &fileName);

    static bool ValidateAndBuildHnpPaths(const ExtractHnpFilesParam &param,
        std::string &srcPath, std::string &targetPath);

    static bool BuildHnpTargetPath(const ExtractHnpFilesParam &param, std::string &targetPath);

    static bool ResetBmsDBSecurity();

    /**
     * @brief Copy directory Recursively from source dir to destination dir.
     * @param sourceDir Indicates the source dir.
     * @param destinationDir Indicates the destination dir.
     * @return Returns true if successfully; returns false otherwise.
     */
    static bool CopyDir(const std::string &sourceDir, const std::string &destinationDir);

    static bool FsyncFile(const std::string &path);

    static bool FsyncNpapiPluginFile(const std::string &path);

    static ErrCode DeleteCertAndRemoveKey(const std::string &path);

    static bool IsValidBundleName(const std::string &bundleName);

    // Strips the clone/sandbox decoration from a composite bundle name and
    // validates the result with the IsValidBundleName rules: clone data dir
    // "+clone-<appIndex>+<bundleName>" and sandbox "<appIndex>_<bundleName>".
    // On success outputs the original (undecorated) bundle name; on failure the
    // output is untouched and the name must not be used.
    static bool GetOriginalBundleName(const std::string &bundleName, std::string &originalBundleName);

    // Whether the name is a dual-mode clone name (the
    // CLONE_PREFIX + DUAL_MODE_CLONE_APP_INDEX + "+" prefixed variant, same
    // construction as DualModeHelper::IsDualModeCloneKey). The installd process
    // cannot link DualModeHelper (it lives in the bundle manager sources), so
    // the check is self-contained here.
    static bool IsDualModeCloneName(const std::string &bundleName);

    static bool IsValidModuleName(const std::string &moduleName);

    static bool IsValidUserId(const int32_t userId);

    static bool IsValidUid(const int32_t uid);

    static bool IsValidAppIndex(const int32_t appIndex);

    static bool IsValidApl(const std::string &apl);

    static bool IsValidPathByBundleDirScene(const BundleDirScene &scene, const std::string &path);

    static bool IsValidAppIdentifier(const std::string &appIdentifier);

    static bool IsValidUuid(const std::string &uuid);

    static bool ObtainSignInfoForPlugin(const std::string &appServiceCapabilities, std::string &pluginId);

    static int32_t GetAppIndexByBundleName(std::string &bundleName);

    /**
     * @brief Recursively find largest files/directories up to 6 levels, then drill down to largest file.
     * @param dirPaths Indicates the vector of directory paths to scan.
     * @param timeout Indicates the maximum scan time in seconds.
     *                  If <= 0, use 3 seconds. If > 180, use 180 seconds (max 3 minutes).
     * @param resultPathsWithSize Output parameter containing vector of (path, size) pairs for all found items
     *                            during 6-level recursion, plus the final largest file path from deep drilling.
     * @return Returns true if successfully; returns false otherwise.
     */
    static bool GetLargestFilesRecursive(const std::vector<std::string> &dirPaths,
        const int32_t timeout, std::vector<std::pair<std::string, uint64_t>> &resultPathsWithSize);

    /**
     * @brief Get all bundle data directory paths based on bundleName, appIndex and userId.
     * @param bundleName Indicates the bundle name.
     * @param appIndex Indicates the app index.
     * @param userId Indicates the user ID.
     * @param dataDirPaths Output parameter containing vector of data directory paths.
     * @return Returns true if successfully; returns false otherwise.
     */
    static bool GetBundleDataDirPaths(const std::string &bundleName, const int32_t appIndex,
        const int32_t userId, std::vector<std::string> &dataDirPaths);

    /**
     * @brief Get all app-uid-owned directory paths based on bundleName, appIndex
     *        and userId.
     * @param bundleName Indicates the bundle name.
     * @param appIndex Indicates the app index.
     * @param userId Indicates the user ID.
     * @param dataDirPaths Output parameter containing vector of data directory paths.
     * @return Returns true if successfully; returns false otherwise.
     */
    static bool GetBundleUserDataPaths(const std::string &bundleName, const int32_t appIndex,
        const int32_t userId, std::vector<std::string> &dataDirPaths);

    /**
     * @brief Collect application data file category statistics by file extension.
     *        Performs nftw traversal, per-extension size accumulation, and
     *        per-parent-directory grouping. Returns raw structured data without
     *        sorting, truncation, anonymization, or JSON serialization.
     *        Uses pure STL types: extension -> (totalSize, vector of (dirPath, dirSize)).
     * @param dirPaths Indicates the vector of data directory paths to scan.
     * @param timeout Indicates the maximum scan time in seconds.
     * @param extTotalSizes Output: TOP 100 extensions sorted by totalSize descending.
     * @param extDirSizes Output: TOP 5 extensions with dirs, each sorted by size descending (TOP 10 per extension).
     * @return Returns true if successfully; returns false otherwise.
     */
    static bool GetAppDataFileCategoryStats(const std::vector<std::string> &dirPaths,
        const int32_t timeout,
        std::vector<std::pair<std::string, uint64_t>> &extTotalSizes,
        std::vector<std::pair<std::string, std::vector<std::pair<std::string, uint64_t>>>> &extDirSizes);

    /**
     * @brief Sum directory sizes for cache/files/database dir path groups.
     * @param cacheDirPaths Indicates the cache directory paths (el1-el5 base + haps + el2 sharefiles).
     * @param filesDirPaths Indicates the files directory paths (same layout as cacheDirPaths).
     * @param databaseDirPaths Indicates the database directory paths (el1-el5 whole database dirs).
     * @param timeout Indicates the maximum scan time in seconds (clamped to [3, 180]).
     * @param cacheSize Output total size of all cache directories.
     * @param filesSize Output total size of all files directories.
     * @param databaseSize Output total size of all database directories.
     * @return Returns true if the summing finished (possibly partial on timeout).
     */
    static bool GetDirCategorySizes(const std::vector<std::string> &cacheDirPaths,
        const std::vector<std::string> &filesDirPaths,
        const std::vector<std::string> &databaseDirPaths,
        const int32_t timeout,
        int64_t &cacheSize, int64_t &filesSize, int64_t &databaseSize);

    /**
     * @brief Anonymize a file path by replacing every other character in directory and file names with '*'.
     * @param path Indicates the file path to be anonymized.
     * @return Returns the anonymized path string.
     */
    static std::string AnonymizePath(const std::string &path);

    static bool IsValidPathByCreateBundleDirScene(
        const BundleDirScene &scene, const std::string &bundleName, const std::string &path);

    static bool IsValidPathByMkDirScene(
        const BundleDirScene &scene, const std::string& bundleName, const std::string &path);

    static bool IsValidPathByRenameModuleDir(
        const std::string &oldPath, const std::string &newPath, const std::string &bundleName, BundleDirScene scene);

    /**
     * @brief Check whether the first path segment under a bundle root dir matches the bundle name
     *        or its install-state prefixed variants (+old-/+new-/+temp-).
     * @param segment Indicates the first path segment under the root dir.
     * @param bundleName Indicates the bundle name for comparison.
     * @return Returns true if the segment matches the bundle name or a prefixed variant; returns false otherwise.
     */
    static bool IsSegmentMatchedBundleName(const std::string &segment, const std::string &bundleName);

    /**
     * @brief Check whether a path is exactly the bundle dir or inside it with a limited number of valid
     *        sub segments. The first segment under the root dir must match the bundle name variants.
     * @param root Indicates the root dir (for example Constants::BUNDLE_CODE_DIR).
     * @param bundleName Indicates the bundle name for the first segment comparison.
     * @param path Indicates the path to be checked.
     * @param maxSubSegments Indicates the maximum number of segments allowed below the bundle dir segment.
     * @return Returns true if the path is valid; returns false otherwise.
     */
    static bool IsValidPathInBundleDir(const std::string &root, const std::string &bundleName,
        const std::string &path, size_t maxSubSegments);

    static bool IsValidPathByMoveFileScene(const std::string &oldPath, const std::string &newPath,
        const BundleDirScene &scene, const std::string &bundleName);
    static bool IsValidPathByCopyFileScene(
        const std::string &oldPath, const std::string &newPath, const BundleDirScene &scene);
    static bool IsValidPathByRemoveDirScene(const std::string &dir, const std::string &bundleName,
        const BundleDirScene &scene);
    static bool IsValidPathByMoveHapToCodeDir(const std::string &originPath, const std::string &targetPath);
    static bool IsValidPathByExtractDiffFiles(const std::string &filePath, const std::string &targetPath);
    static bool IsValidPathByApplyDiffPatch(const std::string &oldSoPath, const std::string &diffFilePath,
        const std::string &newSoPath);
    static bool IsValidPathByExtractEncryptedSoFiles(
        const std::string &hapPath, const std::string &realSoFilesPath, const std::string &tmpSoPath);
    static bool IsValidPathByExtractModuleFiles(const std::string &srcModulePath, const std::string &targetPath,
        const std::string &targetSoPath);
    static bool IsValidCertPath(const std::string &certPath);
    static bool IsValidPathByExtractSkillsPackage(const SkillsPackageParam &param);
    static bool IsValidPathByClearDirScene(const std::string &dir, const BundleDirScene &scene);
    static bool IsValidPathByGetNativeLibraryFileNames(const std::string &filePath);
    static bool IsValidPathByRestoreconPathScene(const std::string &bundleName, const std::string &path,
        const BundleDirScene &scene);
    static bool IsValidPathByCopyFilesScene(const std::string &sourceDir, const std::string &destinationDir,
        const std::string &bundleName, const BundleDirScene &scene);
    static bool IsValidPathByMoveFilesScene(const std::string &srcDir, const std::string &desDir,
        const std::string &bundleName, const BundleDirScene &scene);
    static bool IsValidPathByGetDiskUsageFromPathScene(
        const std::string &path, const std::string &bundleName, const BundleDirScene &scene);
    static bool IsValidPathByGetCacheDiskUsageFromPath(const std::string &path);
    static bool IsValidPathByGetFileStatScene(const std::string &file, const BundleDirScene &scene);
    static bool IsValidPathByHashFiles(const std::string &file);
    static bool IsValidPathByExtractSoFiles(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, const std::string &cpuAbi, bool appendModuleName);
    static bool IsValidPathByMigrateData(
        const std::vector<std::string> &sourcePaths, const std::string &destinationPath, bool &isInvalidsourcePath);
    static bool IsValidPathByCleanBundleDirsScene(const std::string &dir, const std::string &bundleName,
        const BundleDirScene &scene);
    static bool IsValidPathByExtractResFileDir(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, bool useNewCodeDir, bool useModuleTmp);
    static bool IsValidPathByDeleteUninstallTmpDirs(const std::string &dir);
    static bool IsValidPathByExtractNPAPIPlugin(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, int32_t userId);
    static bool IsValidPathByExtractQuickFixRes(const std::string &bundleName, const std::string &moduleName,
        const std::string &hqfFilePath);
    static ErrCode ValidateExtractServiceModuleParams(const std::string &bundleName, const std::string &moduleName,
        const std::string &bundlePath, const std::string &nativeLibraryPath, const std::string &cpuAbi);
    static void BuildExtractServiceModulePaths(const std::string &bundleName, const std::string &moduleName,
        const std::string &bundlePath, const std::string &nativeLibraryPath, int32_t versionCode,
        std::string &srcModulePath, std::string &targetPath, std::string &targetSoPath);
    static std::string ObtainTempSoPath(const std::string &moduleName, const std::string &nativeLibraryPath);
    static ErrCode ValidateExtractHapModuleParams(const HapModuleExtractParam &param);
    static void BuildExtractHapModulePaths(const HapModuleExtractParam &param,
        std::string &srcModulePath, std::string &targetPath, std::string &targetSoPath);
    static bool BuildHapToInstallPath(const CopyHapToInstallPathParam &param,
        std::string &targetPath, std::string &signatureFilePath);
    static bool IsValidPathByExtractResourceFiles(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, bool useNewCodeDir, bool useModuleTmp);
    static bool IsValidPathByExtractArkNative(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, const std::string &cpuAbi);
    static bool IsValidPathByExtractArkProfile(const std::string &bundleName, const std::string &moduleName,
        const std::string &hapFilePath, int32_t userId);
    static std::string GetAbcRealPath(const std::string &bundleName, int32_t userId,
        const std::string &relativePath);
    /**
     * @brief Read an enterprise re-signature certificate file and extract its
     *        subject organization and expiration.
     * @param certPath Indicates the certificate file path.
     * @param subjectOrg Indicates the Organization of the cert subject, falling
     *        back to CommonName when Organization is absent.
     * @param notAfter Indicates the notAfter time in milliseconds.
     * @return Returns ERR_OK on success, or
     *         ERR_APPEXECFWK_ENTERPRISE_CERT_READ_CERT_FAILED on read/parse
     *         failure; on builds without code signature the read degrades to
     *         empty data and parsing fails (RC-3).
     */
    static ErrCode ParseEnterpriseCertFile(const std::string &certPath,
        std::string &subjectOrg, int64_t &notAfter);
    /**
     * @brief Create one dedup so link in the installs process: rotate a stale
     *        position placeholder to its backup, delegate to the musl
     *        OH_LinkDedupedSo, then delete the backup on success or restore
     *        it on an abnormal result.
     * @param libraryPath Indicates the so path the link is created at, inside
     *        the bundle code dir (or its +new- staging dir) of the caller.
     * @param sha256 Indicates the sha256 of the so removed at build time.
     * @param resultCode Indicates the musl SO_DEDUP_RESULT_* code of the
     *        attempt, meaningful on every return path.
     * @return Returns ERR_OK when musl was invoked whatever the result code
     *         is; ERR_APPEXECFWK_INSTALLD_DEDUP_SO_LINK_FAILED when the link
     *         position cannot be prepared or is occupied by a directory.
     */
    static ErrCode LinkDedupedSo(const std::string &libraryPath, const std::string &sha256,
        uint32_t &resultCode);
    /**
     * @brief Check a so path stays inside the bundle code dir (or its +new-
     *        staging dir) of the named bundle and carries a valid file name.
     * @param bundleName Indicates the owner bundle of the link domain.
     * @param libraryPath Indicates the so path to validate.
     * @return Returns true when the path is a valid file name inside the
     *         bundle's own existing domain; false otherwise.
     */
    static bool IsValidDedupSoPath(const std::string &bundleName, const std::string &libraryPath);
    /**
     * @brief Check a sha256 value is a 64-character hex digest.
     * @param sha256 Indicates the value to validate.
     * @return Returns true for a 64-character hex string; false otherwise.
     */
    static bool IsValidDedupSoSha256(const std::string &sha256);

    /**
     * @brief Reconcile cache: ensure the shared public cache directory
     *        <rootDir>/public exists. Both levels are created with mode 0700
     *        and the permission bits are re-asserted on every call (idempotent).
     * @param rootDir Indicates the cache root directory (default: the device
     *        service path; tests may inject a writable temp directory).
     * @return Returns ERR_OK if the directory is ready; returns
     *         ERR_APPEXECFWK_INSTALLD_PARAM_ERROR for an invalid rootDir;
     *         returns ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED on IO failure.
     */
    static ErrCode EnsureCacheDir(
        const std::string &rootDir = ServiceConstants::BUNDLE_RECONCILE_CACHE_ROOT_DIR);

    /**
     * @brief Reconcile cache: persist one bundle-level record atomically as
     *        <rootDir>/public/<effectiveBundleName>.cache (single shared copy
     *        per bundle, no user-dimension addressing). The record is
     *        written to a same-directory tmp file (O_TRUNC clears crash
     *        residue), fsynced, then renamed over the target file: readers
     *        observe either the old complete content or the new one, never a
     *        partial write. Any failure unlinks the tmp file.
     * @param param Indicates the bundle-level record; param.bundleName is the
     *        effective bundle name (also the cache file name).
     * @param rootDir Indicates the cache root directory (default: device path).
     * @return Returns ERR_OK on success; returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR
     *         for invalid bundleName or field size overflow; returns
     *         ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED on IO failure.
     */
    static ErrCode WriteReconcileCache(const ReconcileCacheParam &param,
        const std::string &rootDir = ServiceConstants::BUNDLE_RECONCILE_CACHE_ROOT_DIR);

    /**
     * @brief Reconcile cache: persist a batch of bundle-level records under
     *        <rootDir>/public, fanning the records out onto the FFRT worker
     *        pool (v15 batch create — the OTA rebuild path). Each record is
     *        written with exactly the single-record semantics (same
     *        bundleName stripe lock, tmp+fsync+rename atomic replace, format
     *        v4 field set) — the striped locks already live in this process,
     *        so concurrent single writes/removals stay mutually exclusive
     *        with no new sync primitives. Per-record failures are skipped
     *        and counted, never blocking the batch (best-effort).
     * @param params Indicates the bundle-level records to persist.
     * @param failedCount Output: how many records failed.
     * @param rootDir Indicates the cache root the records land under
     *        (defaults to the production root; tests inject their own).
     * @return Returns ERR_OK when the fan-out drained (failures are carried
     *         by failedCount, not by the return code).
     */
    static ErrCode BatchWriteReconcileCache(const std::vector<ReconcileCacheParam> &params,
        int32_t &failedCount,
        const std::string &rootDir = ServiceConstants::BUNDLE_RECONCILE_CACHE_ROOT_DIR);

    /**
     * @brief Reconcile cache: remove the cache file (and any tmp residue) of
     *        one bundle from <rootDir>/public. Idempotent: a missing file is
     *        a success (uninstall of a bundle without cache record).
     * @param bundleName Indicates the effective bundle name (file name stem).
     * @param rootDir Indicates the cache root directory (default: device path).
     * @return Returns ERR_OK on success (including no-record); returns
     *         ERR_APPEXECFWK_INSTALLD_PARAM_ERROR for invalid params; returns
     *         ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED on IO failure.
     */
    static ErrCode RemoveReconcileCacheFiles(const std::string &bundleName,
        const std::string &rootDir = ServiceConstants::BUNDLE_RECONCILE_CACHE_ROOT_DIR);

    /**
     * @brief Reconcile cache: parse the record of one bundle from
     *        <rootDir>/public. The three failure states carry distinct error
     *        codes (v12): a missing file reports NOT_EXIST (a normal
     *        no-record state), a present-but-unusable file (abnormal size,
     *        bad magic/version/payloadSize or field overflow) reports
     *        PARSE_FAILED, and an access failure (stat/open/read) reports
     *        RW_FAILED.
     * @param bundleName Indicates the effective bundle name (file name stem).
     * @param param Output: the parsed bundle-level record (valid when ERR_OK).
     * @param rootDir Indicates the cache root directory (default: device path).
     * @return Returns ERR_OK on success (record returned); returns
     *         ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST when no cache
     *         file exists; returns ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_PARSE_FAILED
     *         when the file exists but cannot be parsed; returns
     *         ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED on IO failure;
     *         returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR for invalid params.
     */
    static ErrCode ParseReconcileCacheFile(const std::string &bundleName,
        ReconcileCacheParam &param, const std::string &rootDir = ServiceConstants::BUNDLE_RECONCILE_CACHE_ROOT_DIR);

    /**
     * @brief Reconcile cache (v13 batch query): walk the public directory
     *        and parse every finished record — installd-only surface, no
     *        BMS relay. Per-file failures (a raced removal surfacing as
     *        NOT_EXIST, a corrupt record as PARSE_FAILED) are skipped and
     *        logged, never failing the whole walk; a missing or empty
     *        directory yields an empty list. The result is deterministic:
     *        ascending bundleName order (directory order is
     *        filesystem-defined). Readers stay lock free, so the walk can
     *        run against concurrent writers and removers.
     * @param params Output: all successfully parsed records (valid when
     *        ERR_OK).
     * @param rootDir Indicates the cache root directory (default: device path).
     * @return Returns ERR_OK when the walk completed; returns
     *         ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED when the
     *         directory cannot be read; returns
     *         ERR_APPEXECFWK_INSTALLD_PARAM_ERROR for invalid params.
     */
    static ErrCode QueryAllReconcileCacheFiles(std::vector<ReconcileCacheParam> &params,
        const std::string &rootDir = ServiceConstants::BUNDLE_RECONCILE_CACHE_ROOT_DIR);

    /**
     * @brief Reconcile cache: build the shared public cache directory path
     *        "<rootDir>/public".
     */
    static std::string GetReconcileCacheDir(
        const std::string &rootDir = ServiceConstants::BUNDLE_RECONCILE_CACHE_ROOT_DIR);

    /**
     * @brief Reconcile cache: build the cache file path
     *        "<rootDir>/public/<effectiveBundleName>.cache".
     */
    static std::string GetReconcileCacheFilePath(const std::string &bundleName,
        const std::string &rootDir = ServiceConstants::BUNDLE_RECONCILE_CACHE_ROOT_DIR);

    static ErrCode ResolveVnodePath(uint64_t vnode, std::string &path);

    // CC-12: extracted from the anonymous namespace in installd_operator.cpp so
    // the success-path boundary check of ResolveVnodePath can be unit-tested
    // directly. open_by_handle_at / fstat / readlink need CAP_DAC_READ_SEARCH,
    // which the unit-test sandbox does not hold, so ResolveVnodePath's success
    // path cannot be driven end-to-end in a host test. Exposing this pure
    // predicate lets tests cover the accept/reject branches (true sub-path,
    // sibling-prefixed path, anchor-equal path) that the CC-6 separator guard
    // and HIST-7 defense-in-depth rely on. Mirrors EndsWith above.
    static bool IsUnderBundleCodeRoot(const std::string &path);

private:
    // Reconcile cache helpers: atomic tmp+fsync+rename write (any step failure
    // unlinks the tmp file) and the binary record codec (header + length
    // prefixed fields, little endian).
    static ErrCode WriteFileAtomically(const std::string &targetPath, const std::vector<uint8_t> &payload);
    static bool EncodeReconcileCacheRecord(const ReconcileCacheParam &param, std::vector<uint8_t> &payload);
    static bool DecodeReconcileCacheRecord(const std::vector<uint8_t> &payload, ReconcileCacheParam &param);
    static void AppendU32(std::vector<uint8_t> &buffer, uint32_t value);
    static bool AppendStringField(std::vector<uint8_t> &buffer, const std::string &value);
    static bool ReadU32(const uint8_t *&cursor, const uint8_t *end, uint32_t &value);
    static bool ReadStringField(const uint8_t *&cursor, const uint8_t *end, std::string &value);

    static bool ObtainNativeSoFile(const BundleExtractor &extractor, const std::string &cpuAbi,
        std::vector<std::string> &soEntryFiles);

    static bool ProcessApplyDiffPatchPath(const std::string &oldSoPath, const std::string &diffFilePath,
        const std::string &newSoPath, std::vector<std::string> &oldSoFileNames,
        std::vector<std::string> &diffFileNames);
    static bool ExtractResourceFiles(const ExtractParam &extractParam, const BundleExtractor &extractor);
    static bool ExtractDriverKoFile(const BundleExtractor &extractor, const ExtractParam &extractParam,
        const std::string &originalDir, const std::string &destinedDir);
    static bool CheckPathIsSame(const std::string &path, int32_t mode, const int32_t uid, const int32_t gid,
        bool &isPathExist);
    static bool IsPathNeedChown(const std::string &path, int32_t mode, bool isPathExist);
    static bool SetKeyIdPolicy(const EncryptionParam &encryptionParam, const std::string &keyId);
    static bool GenerateKeyId(const EncryptionParam &encryptionParam, std::string &keyId);
    static bool MatchPathTemplate(const std::string &path, const std::string &pattern);
#if defined(CODE_ENCRYPTION_ENABLE)
    static std::mutex encryptionMutex_;
    static void *encryptionHandle_;
    static EnforceMetadataProcessForApp enforceMetadataProcessForApp_;
    static bool OpenEncryptionHandle();
#endif
    static std::string GetSameLevelTmpPath(const std::string &path);

    struct OwnershipInfo {
        int32_t uid { 0 };
        int32_t gid { 0 };
        int32_t mode { 0 };
    };
    static int32_t InnerMigrateData(
        const std::string &sourcePaths, const std::string &destinationPath, const OwnershipInfo &info);
    static int32_t MigrateDataCopyFile(
        const std::string &sourceFile, const std::string &destinationFile, const OwnershipInfo &info);
    static int32_t MigrateDataCopyDir(
        const std::string &sourcePaths, const std::string &destinationPath, const OwnershipInfo &info);
    static int32_t MigrateDataCheckPrmissions(
        std::vector<std::string> &realSourcePaths, const std::string &destinationPath, OwnershipInfo &info);
    static int32_t UpdateFileProperties(const std::string &newFile, const OwnershipInfo &info);
    static int32_t ForceCreateDirectory(const std::string &path, const OwnershipInfo &info);
    static int32_t MigrateDataCreateAhead(
        const std::string &sourcePaths, std::string &destinationPath, const OwnershipInfo &info);
    static bool ReadCert(const std::string &path, std::vector<unsigned char> &certData);
    static ErrCode ParseEnterpriseCertInfo(const std::vector<unsigned char> &certData,
        std::string &subjectOrg, int64_t &notAfter);
    static std::optional<struct dqblk> GetQuotaData(int32_t uid);
    static bool CheckDeviceMode(char *buf);
    static bool CheckEfuseStatus(char *buf);
    static bool IsRdDevice();
    static bool ParsePluginId(const std::string &appServiceCapabilities, std::vector<std::string> &pluginIds);
    static ErrCode HapVerify(const std::string &filePath, Security::Verify::HapVerifyResult &hapVerifyResult);

    /**
     * @brief Get top 3 largest files or directories in the given path.
     * @param dirPath Indicates the directory path to scan.
     * @param largestPathsWithSize Output parameter containing vector of (path, size) pairs for top 3 largest items.
     * @return Returns true if successfully; returns false otherwise.
     * @note Internal overload with cache parameter is used by GetLargestFilesRecursive for performance.
     */
    static bool GetLargestFiles(const std::string &dirPath,
        std::vector<std::pair<std::string, uint64_t>> &largestPathsWithSize);

    /**
     * @brief Get top 3 largest items (files or directories) from the given paths.
     * @param dirPaths Indicates the vector of file or directory paths to scan.
     *                Files use their size directly, directories calculate total size.
     * @param largestDirsWithSize Output parameter containing vector of (path, size) pairs for top 3 largest items.
     * @return Returns true if successfully; returns false otherwise.
     */
    static bool GetLargestDirs(const std::vector<std::string> &dirPaths,
        std::vector<std::pair<std::string, uint64_t>> &largestDirsWithSize);
    static bool IsContainsPathPart(const std::string &path, const std::string &pathPart);
    static bool IsContainsBundleName(const std::string &path, const std::string &bundleName);
    static bool IsValidPathByMkDirSceneNeedBundleName(
        const BundleDirScene &scene, const std::string &bundleName, const std::string &path);
    static bool IsValidPathByMkDirSceneNoBundleName(const BundleDirScene &scene, const std::string &path);
    static bool IsValidSourcePathByMoveFileScene(
        const std::string &sourcePath, const BundleDirScene &scene, const std::string &bundleName);
    static bool IsValidTargetPathByMoveFileScene(
        const std::string &targetPath, const BundleDirScene &scene, const std::string &bundleName);
    static bool IsValidSourcePathByCopyVerifyFile(const std::string &sourcePath);
    static bool IsValidSourcePathByCopyFileScene(const std::string &sourcePath, const BundleDirScene &scene);
    static bool IsValidTargetPathByCopyFileScene(const std::string &targetPath, const BundleDirScene &scene);
    static bool IsValidPathByRemoveDirSceneNeedBundleNamePartOne(
        const std::string &dir, const std::string &bundleName, const BundleDirScene &scene);
    static bool IsValidPathByRemoveDirSceneNeedBundleNamePartTwo(
        const std::string &dir, const std::string &bundleName, const BundleDirScene &scene);
    static bool IsValidPathByRemoveDirSceneNoBundleName(const std::string &dir, const BundleDirScene &scene);
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_INSTALLD_OPERATOR_H
