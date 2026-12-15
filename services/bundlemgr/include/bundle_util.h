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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_UTIL_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_UTIL_H

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "appexecfwk_errors.h"
#include "application_info.h"
#include "nlohmann/json.hpp"
#ifdef GLOBAL_RESMGR_ENABLE
#include "res_common.h"
#endif

namespace OHOS {
namespace AppExecFwk {
enum class PackageCheckMode : uint8_t {
    INSTALL,
    ARCHIVE_QUERY,
    PREINSTALL,
    LEGACY_INSTALL
};

enum class DirType : uint8_t {
    STREAM_INSTALL_DIR = 0,
    QUICK_FIX_DIR = 1,
    SIG_FILE_DIR = 2,
    ABC_FILE_DIR = 3,
    PGO_FILE_DIR = 4,
    EXT_RESOURCE_FILE_DIR = 5,
    EXT_PROFILE_DIR = 6,
    UNKNOWN
};
#if defined(CODE_ENCRYPTION_ENABLE)
using CheckSoEncryptedFunc = int32_t (*)(const std::string &, bool &);
#endif

class BundleUtil {
public:
    /**
     * @brief Check whether a file is valid HAP file.
     * @param bundlePath Indicates the HAP file path.
     * @return Returns ERR_OK if the file checked successfully; returns error code otherwise.
     */
    static ErrCode CheckFilePath(const std::string &bundlePath, std::string &realPath,
        PackageCheckMode mode = PackageCheckMode::INSTALL);
    /**
     * @brief Check whether an array of files are valid HAP files.
     * @param bundlePaths Indicates the HAP file paths.
     * @param realPaths Indicates the real paths of HAP files.
     * @return Returns ERR_OK if the file checked successfully; returns error code otherwise.
     */
    static ErrCode CheckFilePath(const std::vector<std::string> &bundlePaths, std::vector<std::string> &realPaths,
        bool rejectOversized = false, PackageCheckMode mode = PackageCheckMode::INSTALL);
    /**
     * @brief Check whether a file is the specific type file.
     * @param fileName Indicates the file path.
     * @param extensionName Indicates the type to be checked.
     * @return Returns true if the file type checked successfully; returns false otherwise.
     */
    static bool CheckFileType(const std::string &fileName, const std::string &extensionName);
    /**
     * @brief Check whether a file is valid APP file.
     * @param appPath Indicates the APP file path.
     * @param realPath Indicates the real path of APP file.
     * @return Returns ERR_OK if the file checked successfully; returns error code otherwise.
     */
    static ErrCode CheckAppFilePath(const std::string &appPath, std::string &realPath,
        PackageCheckMode mode = PackageCheckMode::INSTALL);
    /**
     * @brief Check whether a file name is valid.
     * @param fileName Indicates the file path.
     * @return Returns ERR_OK if the file name checked successfully; returns errcode otherwise.
     */
    static ErrCode CheckFileName(const std::string &fileName);
    /**
     * @brief Check whether a file name is valid against path traversal attacks.
     * @param fileName Indicates the file name to check.
     * @return Returns true if the file name is valid; returns false otherwise.
     */
    static bool IsFileNameValid(const std::string &fileName);
    /**
     * @brief Check whether a Hap size is valid.
     * @param fileName Indicates the file path.
     * @return Returns ERR_OK if the file size checked successfully; returns errcode otherwise.
     */
    static ErrCode CheckFileSize(const std::string &bundlePath, const int64_t fileSize);
    /**
     * @brief Check whether the disk path memory is available for installing the hap.
     * @param bundlePath Indicates the file path.
     * @param diskPath Indicates disk path in the system.
     * @return Returns true if the file size checked successfully; returns false otherwise.
     */
    static bool CheckSystemSize(const std::string &bundlePath, const std::string &diskPath);
    static bool CheckLargeInstallSpace(int64_t packageSize);
    static ErrCode GetInstallPackageSize(const std::string &bundlePath, int64_t &packageSize);
    static ErrCode AccumulateInstallPackageSize(const std::vector<std::string> &bundlePaths, int64_t &totalSize);
    static bool IsLargeInstallPackage(int64_t packageSize);
    static ErrCode CheckAppInstancePackageSize(const std::vector<std::string> &bundlePaths);

    static bool CheckSystemFreeSize(const std::string &path, int64_t size);

    /**
     * @brief Insufficient disk space reported
     * @param path Indicates the file path.
     * @param fileName Indicates the file path.
    */
    static bool CheckSystemSizeAndHisysEvent(const std::string &path, const std::string &fileName);

    /**
     * @brief to obtain the hap paths of the input bundle path.
     * @param currentBundlePath Indicates the current bundle path.
     * @param hapFileList Indicates the hap paths.
     * @return Returns ERR_OK if the hap path obtained successfully; returns errcode otherwise.
     */
    static ErrCode GetHapFilesFromBundlePath(const std::string& currentBundlePath,
        std::vector<std::string>& hapFileList, bool rejectOversized = false,
        PackageCheckMode mode = PackageCheckMode::INSTALL);
    /**
     * @brief to obtain the current time.
     * @return Returns current time.
     */
    static int64_t GetCurrentTime();
    /**
     * @brief to obtain the current time in ms.
     * @return Returns current time.
     */
    static int64_t GetCurrentTimeMs();
    /**
     * @brief to obtain the current time in ns.
     * @return Returns current time.
     */
    static int64_t GetCurrentTimeNs();
    /**
     * @brief key combination of deviceId and bundleName.
     * @param deviceId Indicates the deviceId.
     * @param bundleName Indicates the bundle name.
     * @param key Indicates the key.
     */
    static void DeviceAndNameToKey(
        const std::string &deviceId, const std::string &bundleName, std::string &key);
    /**
     * @brief The key is parsed into deviceId and bundleName.
     * @param key Indicates the key.
     * @param deviceId Indicates the deviceId.
     * @param bundleName Indicates the bundle name.
     * @return Returns result.
     */
    static bool KeyToDeviceAndName(
        const std::string &key, std::string &deviceId, std::string &bundleName);
    /**
     * @brief get userId by callinguid.
     * @return Returns userId.
     */
    static int32_t GetUserIdByCallingUid();
    /**
     * @brief get userId by uid.
     * @param uid Indicates uid.
     * @return Returns userId.
     */
    static int32_t GetUserIdByUid(int32_t uid);
    /**
     * @brief Is file exist.
     * @param path Indicates path.
     * @return Returns result.
     */
    static bool IsExistFile(const std::string &path);
    /**
     * @brief Is file exist.
     * @param path Indicates path.
     * @return Returns result.
     */
    static bool IsExistFileNoLog(const std::string &path);
    /**
     * @brief Is dir exist.
     * @param path Indicates path.
     * @return Returns result.
     */
    static bool IsExistDir(const std::string &path);
    /**
     * @brief Is dir exist.
     * @param path Indicates path.
     * @return Returns result.
     */
    static bool IsExistDirNoLog(const std::string &path);

    static bool IsPathInformationConsistent(const std::string &path, int32_t uid, int32_t gid);

    /**
     * @brief Rename file from oldPath to newPath.
     * @param oldPath Indicates oldPath.
     * @param newPath Indicates newPath.
     * @return Returns result.
     */
    static bool RenameFile(const std::string &oldPath, const std::string &newPath);
    /**
     * @brief Copy file from oldPath to newPath.
     * @param oldPath Indicates oldPath.
     * @param newPath Indicates newPath.
     * @return Returns result.
     */
    static bool CopyFile(
        const std::string &oldPath, const std::string &newPath);

    static bool CopyFileFast(const std::string &sourcePath, const std::string &destPath, const bool needFsync = false);
    /**
     * @brief Delete all dir or file.
     * @param path Indicates sourceStr.
     * @return Returns result.
     */
    static bool DeleteDir(const std::string &path);
    /**
     * @brief set the bit to 1.
     * @param pos Indicates the position.
     * @param num Indicates the value to be processed.
     */
    static void SetBit(const uint8_t pos, uint8_t &num);
    /**
     * @brief set the bit to 0.
     * @param pos Indicates the position.
     * @param num Indicates the value to be processed.
     */
    static void ResetBit(const uint8_t pos, uint8_t &num);
    /**
     * @brief get the bit value.
     * @param pos Indicates the position.
     * @param num Indicates the value to be processed.
     * @return If the bit value is 1, return true; return false otherwise.
     */
    static bool GetBitValue(const uint8_t num, const uint8_t pos);
    static bool CheckOrphanNodeUseRateIsSufficient();
    static bool GetOrphanNodes(const std::string &sysFile, std::vector<int64_t> &numbers);
    static bool IsUtd(const std::string &param);
    static bool IsSpecificUtd(const std::string &param);
    static std::vector<std::string> GetUtdVectorByMimeType(const std::string &mimeType);
    static std::string GetBoolStrVal(bool val);
    static void MakeFsConfig(const std::string &bundleName, int32_t bundleId, const std::string &configPath);
    static void MakeFsConfig(const std::string &bundleName, const std::string &configPath,
        const std::string labelValue, const std::string labelPath);
    static void RemoveFsConfig(const std::string &bundleName, const std::string &configPath);
    static std::string GetAbilityKey(
        const std::string &bundleName, const std::string &moduleName, const std::string &abilityName);
    static std::string CreateInstallTempDir(uint32_t installerId, const DirType &type);
    static std::string CreateSharedBundleTempDir(uint32_t installerId, uint32_t index);
    static int32_t CreateFileDescriptor(const std::string &bundlePath, long long offset);
    static int32_t CreateFileDescriptorForReadOnly(const std::string &bundlePath, long long offset);
    static void CloseFileDescriptor(std::vector<int32_t> &fdVec);
    static Resource GetResource(const std::string &bundleName, const std::string &moduleName, uint32_t resId);
    static bool CreateDir(const std::string &dir);
    static bool RevertToRealPath(const std::string &sandBoxPath, const std::string &bundleName, std::string &realPath);
    static bool StartWith(const std::string &source, const std::string &suffix);
    static bool EndWith(const std::string &source, const std::string &suffix);
    static int64_t GetFileSize(const std::string &filePath);
    static int64_t CalculateFileSize(const std::string &bundlePath);
    static std::string CreateTempDir(const std::string &tempDir);
    static std::string CopyFileToSecurityDir(const std::string &filePath, const DirType &dirType,
        std::vector<std::string> &toDeletePaths, bool rename = false);
    static std::string GetAppInstallPrefix(const std::string &bundleName, bool rename);
    /**
     * @brief Build the code path of a user-isolate installed bundle:
     *        /data/app/el1/bundle/public/<userId>/<bundleName>.
     *        All user-isolate path joins (install, rollback, exception recovery, uninstall)
     *        go through this helper; shared-layer paths keep the existing joins.
     * @param userId Indicates the record owner user id (> 0; DEFAULT_USERID(0) keeps the
     *               shared layout per the FR-24 0-user exemption and never builds here).
     * @param bundleName Indicates the bundle name.
     * @return Returns the code path; returns an empty string for invalid segments so
     *         callers never operate on a half-built path.
     */
    static std::string GetUserBundleCodePath(int32_t userId, const std::string &bundleName);
    static void RestoreAppInstallHaps();
    static void RestoreHaps(const std::string &sourcePath, const std::string &bundleName, const std::string &userId);
    static void DeleteTempDirs(const std::vector<std::string> &tempDirs);
    static std::string ExtractGroupIdByDevelopId(const std::string &developerId);
    // ipcGroupId format matches dataGroupId: non-empty teamId + exactly 4 decimal digits, <= 1024.
    static bool IsValidIpcGroupId(const std::string &ipcGroupId);
    // Insert when format-valid and under MAX_IPC_GROUP_IDS_COUNT; duplicates are allowed no-ops.
    static bool TryAddIpcGroupId(std::unordered_set<std::string> &groupIds, const std::string &ipcGroupId);
    static std::string ToString(const std::vector<std::string> &vector);
    static std::string GetNoDisablingConfigPath();
    static uint32_t ExtractNumberFromString(nlohmann::json &jsonObject, const std::string &key);
    static std::vector<uint8_t> GenerateRandomNumbers(uint8_t size, uint8_t lRange, uint8_t rRange);
    static bool IsSandBoxPath(const std::string &path);
    static bool StrToUint32(const std::string &str, uint32_t &value);
    static std::string ExtractStringFromJson(nlohmann::json &jsonObject, const std::string &key);
    static std::unordered_map<std::string, std::string> ParseMapFromJson(const std::string &jsonStr);
    // json DOM copy/dump/destroy recurse per nesting level, so over-deep json can
    // overflow the thread stack; these are the default caps for the checks below
    static constexpr uint32_t JSON_MAX_NESTING_DEPTH = 1000;
    static constexpr uint64_t JSON_MAX_DUMP_LENGTH = 4096;
    /**
     * @brief Check whether the json nesting depth is within maxDepth (root = 1).
     *        Iterative (one explicit-stack frame per open container): the check
     *        itself must not add another recursion over hostile input, and the
     *        stack stays bounded by the nesting depth, not the node count.
     * @param json Indicates the json value to check.
     * @param maxDepth Indicates the max nesting depth allowed.
     * @return Returns true if the nesting depth is within maxDepth; returns false otherwise.
     */
    static bool IsJsonNestedWithinDepth(const nlohmann::json &json,
        uint32_t maxDepth = JSON_MAX_NESTING_DEPTH);
    /**
     * @brief Check whether the raw json text nests within maxDepth, to be
     *        applied before nlohmann::json::parse(): the recursive-descent
     *        parser recurses per nesting level, so hostile input would
     *        overflow the stack before any DOM-level check could run.
     *        Iterative and comment/string aware (the parser is invoked with
     *        ignore_comments = true). Counts container nesting only: the
     *        brackets of the root container put it at depth 1.
     * @param profile Indicates the raw json text to check.
     * @param maxDepth Indicates the max nesting depth allowed.
     * @return Returns true if the nesting depth is within maxDepth; returns
     *         false otherwise.
     */
    static bool IsJsonNestedWithinDepth(const std::string &profile,
        uint32_t maxDepth = JSON_MAX_NESTING_DEPTH);
    /**
     * @brief Check whether the serialized length of the json is within maxLength.
     *        dump() recurses per nesting level and re-escapes control characters
     *        (each inflates to 6 bytes), so an iterative lower-bound pre-check
     *        with a fixed internal nesting cap rejects oversized or over-deep
     *        input before dump() runs; the exact length is verified after dump().
     * @param json Indicates the json value to check.
     * @param maxLength Indicates the max serialized length allowed.
     * @return Returns true if the serialized length is within maxLength; returns
     *         false otherwise.
     */
    static bool IsJsonDumpWithinLength(const nlohmann::json &json,
        uint64_t maxLength = JSON_MAX_DUMP_LENGTH);
    static std::vector<std::string> FileTypeNormalize(const std::string &fileType);
    static std::string Sha256File(const std::string& filePath);
    static ErrCode GetEnterpriseReSignatureCert(int32_t userId, std::vector<std::string> &certificateAlias);
    static bool IsSoSupportFakeDecompression(const std::string &bundleName, const bool isKeepAlive,
                                             const std::string &hapPath, const bool hasBuildHash);
    static bool IsResFileSupportFakeDecompression(const std::string &bundleName, const bool isKeepAlive,
                                                  const std::string &hapPath, const bool hasBuildHash);
    static bool FakeDecompressionCommonCheck(const std::string &bundleName, const bool isKeepAlive,
                                             const std::string &hapPath, const bool hasBuildHash);
    static void BundleInstallFinished(const std::string &bundleName);
    /**
     * @brief Decompress zip file to dir and collect file paths.
     * @param zipFilePath Indicates the zip file path.
     * @param outFilePath Indicates the output directory.
     * @param filePaths Indicates the collected file paths.
     * @param filterSuffixes Indicates the suffixes to filter, empty means no filter.
     * @return Returns true if decompress successfully; returns false otherwise.
     */
    static bool DecompressToFile(const std::string &zipFilePath, const std::string &outFilePath,
        std::vector<std::string> &filePaths,
        const std::vector<std::string> &filterSuffixes = {}, PackageCheckMode mode = PackageCheckMode::INSTALL,
        ErrCode *sizeError = nullptr);
    static std::vector<std::string> GetPathsToSetContext(const std::string &bundleName,
        int32_t userId, int32_t appIndex);
    static bool IsExecutableBinaryFile(const std::string &filePath);
    static bool IsVmEnabled();
#ifdef GLOBAL_RESMGR_ENABLE
    /**
     * @brief Get the device type of the CURRENT device for resource
     *        configuration: reads the const.product.devicetype system
     *        parameter once per process and maps it to the resource manager
     *        DeviceType enum. Lives in BundleUtil (not the resource config
     *        class) so that minimal targets compiling only bundle_data_mgr
     *        link it without pulling the bundle_resource source set. A
     *        NON-system ResourceManager never self-fills the device type, so
     *        every BMS-created manager must set it on the ResConfig before
     *        UpdateResConfig — device-qualified resources otherwise match
     *        against DEVICE_NOT_SET.
     * @return Returns the mapped DeviceType, or DEVICE_NOT_SET for an
     *         unrecognized parameter value (no fake type is reported).
     */
    static Global::Resource::DeviceType GetDeviceType();

    /**
     * @brief Map a device-type string (the const.product.devicetype value) to
     *        the resource manager DeviceType enum, through the resmgr-exported
     *        res_common.h string constants (kept in sync with the resmgr's
     *        internal ParseDeviceTypeStr). Pure function for testability.
     */
    static Global::Resource::DeviceType ConvertDeviceTypeStr(const std::string &deviceTypeStr);
#endif
private:
    static std::mutex g_mutex;
    static std::recursive_mutex configXmlMutex_;
    static std::recursive_mutex whiteListXmlMutex_;
#if defined(CODE_ENCRYPTION_ENABLE)
    static std::mutex encryptionMutex_;
    static void *encryptionHandle_;
    static CheckSoEncryptedFunc checkSoEncryptedFunc_;
    static bool OpenEncryptionHandle();
    static bool CallSoEncryptedFunc(const std::string &hapPath, bool &isSoEncrypted);
#endif
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_UTIL_H
