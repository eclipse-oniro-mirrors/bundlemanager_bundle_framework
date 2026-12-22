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

#include "bundle_util.h"

#include <cctype>
#include <cinttypes>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <fstream>
#include <random>
#include <sstream>
#include <stack>
#include <sys/sendfile.h>
#include <sys/statfs.h>
#include <utility>
#include <vector>

#include "app_log_tag_wrapper.h"
#include "bundle_file_util.h"
#include "bundle_service_constants.h"
#include "contrib/minizip/unzip.h"
#ifdef CONFIG_POLOCY_ENABLE
#include "config_policy_utils.h"
#endif
#include "decompress.h"
#include "directory_ex.h"
#include "elf.h"
#include "hitrace_meter.h"
#include "inner_bundle_clone_common.h"
#include "installd_client.h"
#include "ipc_skeleton.h"
#include "json_depth_check.h"
#include "mime_type_mgr.h"
#include "parameter.h"
#include "parameters.h"
#include "scope_guard.h"
#include "string_ex.h"
#ifdef BUNDLE_FRAMEWORK_UDMF_ENABLED
#include "type_descriptor.h"
#include "utd_client.h"
#endif

namespace OHOS {
namespace AppExecFwk {
#if defined(CODE_ENCRYPTION_ENABLE)
std::mutex BundleUtil::encryptionMutex_;
void* BundleUtil::encryptionHandle_ = nullptr;
CheckSoEncryptedFunc BundleUtil::checkSoEncryptedFunc_ = nullptr;
#endif
namespace {
const std::string::size_type EXPECT_SPLIT_SIZE = 2;
constexpr int64_t HALF_GB = 1024 * 1024 * 512; // 0.5GB
constexpr int8_t SPACE_NEED_DOUBLE = 2;
static std::string g_deviceUdid;
// lower-bound size contribution of each construct in a json dump() output, used
// by the customData pre-check: brackets, separators, quotes and scalar placeholders
constexpr uint64_t DUMP_BRACKETS_SIZE = 2;       // '['...']' / '{'...'}'
constexpr uint64_t DUMP_SEPARATOR_SIZE = 1;      // ',' between elements
constexpr uint64_t DUMP_QUOTES_SIZE = 2;         // '"'...'"'
constexpr uint64_t DUMP_KEY_DECORATION_SIZE = 3; // '"' + key + '"' + ':'
constexpr uint64_t DUMP_MIN_SCALAR_SIZE = 1;     // number/bool/null placeholder

// Pushes every child of a container node onto the pending-nodes stack and adds
// the container's own lower-bound dump contribution to minDumpSize. Returns
// false when the lower bound already exceeds maxLength (the exact check would
// reject as well).
bool ProcessContainerNode(const nlohmann::json &node, uint32_t depth, uint64_t &minDumpSize,
    uint64_t maxLength, std::stack<std::pair<const nlohmann::json *, uint32_t>> &nodes)
{
    minDumpSize += DUMP_BRACKETS_SIZE; // '['...']' / '{'...'}'
    bool firstChild = true;
    for (auto it = node.begin(); it != node.end(); ++it, firstChild = false) {
        if (!firstChild) {
            minDumpSize += DUMP_SEPARATOR_SIZE; // ',' between elements
        }
        if (node.is_object()) {
            minDumpSize += it.key().size() + DUMP_KEY_DECORATION_SIZE; // '"' + key + '"' + ':'
        }
        nodes.push(std::make_pair(&(*it), depth + 1));
        if (minDumpSize > maxLength) {
            return false;
        }
    }
    return true;
}

// Iteratively checks the nesting depth and the lower bound of the serialized
// size. Must stay non-recursive (explicit stack): json DOM copy/dump/destroy
// are all recursive, so the check itself may not add another recursion over
// hostile input. Returns true only when depth is within maxDepth and the
// serialized form cannot exceed maxLength.
bool IsJsonWithinDepthAndSizeLimit(const nlohmann::json &json, uint32_t maxDepth, uint64_t maxLength)
{
    // node under inspection + its nesting depth (root = 1)
    std::stack<std::pair<const nlohmann::json *, uint32_t>> nodes;
    nodes.push(std::make_pair(&json, 1));
    // lower bound of the dump() output: never larger than the real serialized
    // size, so exceeding maxLength here proves the exact check would reject too
    uint64_t minDumpSize = 0;
    while (!nodes.empty()) {
        const nlohmann::json *node = nodes.top().first;
        uint32_t depth = nodes.top().second;
        nodes.pop();
        if (depth > maxDepth) {
            return false;
        }
        if (node->is_object() || node->is_array()) {
            if (!ProcessContainerNode(*node, depth, minDumpSize, maxLength, nodes)) {
                return false;
            }
            continue;
        }
        if (node->is_string()) {
            minDumpSize += node->get_ref<const std::string &>().size() + DUMP_QUOTES_SIZE; // quotes
        } else {
            minDumpSize += DUMP_MIN_SCALAR_SIZE; // number/bool/null dump to at least one character
        }
        if (minDumpSize > maxLength) {
            return false;
        }
    }
    return true;
}

// hmdfs and sharefs config
constexpr const char* BUNDLE_ID_FILE = "appid";
// single max hap size
constexpr int64_t MAX_HAP_SIZE = BundleFileUtil::LEGACY_INSTALL_PACKAGE_SIZE_LIMIT;
constexpr const char* PROC_FILE_PATH = "/sys/fs/hmfs/userdata/orphan_nodes_info";
constexpr double MAX_INSTALL_NEED_FDUSED_RATE = 0.8;
constexpr int8_t ORPHAN_DATA_SIZE = 2;
constexpr int32_t ONE_M = 1024 * 1024;
constexpr int64_t BLOCK_SIZE = 512;

constexpr const char* ABC_FILE_PATH = "abc_files";
constexpr const char* PGO_FILE_PATH = "pgo_files";
#ifdef CONFIG_POLOCY_ENABLE
const char* NO_DISABLING_CONFIG_PATH = "/etc/ability_runtime/resident_process_in_extreme_memory.json";
#endif
const char* NO_DISABLING_CONFIG_PATH_DEFAULT =
    "/system/etc/ability_runtime/resident_process_in_extreme_memory.json";
const std::string EMPTY_STRING = "";
constexpr int64_t DISK_REMAINING_SIZE_LIMIT = 1024 * 1024 * 10; // 10M
constexpr uint32_t RANDOM_NUMBER_LENGTH = 255;
constexpr uint32_t SANDBOX_PATH_INDEX = 0;
constexpr uint32_t ID_INVALID = 0;
constexpr const char* COLON = ":";
constexpr const char* DEFAULT_START_WINDOW_BACKGROUND_IMAGE_FIT_VALUE = "Cover";
constexpr const char* APP_INSTALL_PREFIX = "+app_install+";
constexpr const char* APP_CLONE_PREFIX = "+app_clone+";
constexpr const char* DATA_CLONE_PATH = "dataclone/";
constexpr const char PACK_INFO[] = "pack.info";
constexpr const char* ILLEGAL_PATH_FIELD = "../";
constexpr const int32_t ZIP_MAX_PATH = 256;
constexpr const int32_t ZIP_BUF_SIZE = 8192;
#if defined(CODE_ENCRYPTION_ENABLE)
constexpr const char LIB_CODE_CRYPTO_SO_PATH[] = "system/lib/libcode_crypto_metadata_process_utils.z.so";
constexpr const char LIB64_CODE_CRYPTO_SO_PATH[] = "system/lib64/libcode_crypto_metadata_process_utils.z.so";
constexpr const char CHECK_SO_ENCRYPTED_FUNCTION_NAME[] = "_ZN4OHOS8Security10CodeCrypto15CodeCryptoUtils23"
    "HasEncryptedSoLibrariesERKNSt3__h12basic_stringIcNS3_11char_traitsIcEENS3_9allocatorIcEEEERb";
#endif
#ifdef GLOBAL_RESMGR_ENABLE
constexpr const char *DEVICE_TYPE_PARAM = "const.product.devicetype";
constexpr const char *DEVICE_TYPE_DEFAULT = "default";
#endif

struct AppExtractionPaths {
    const std::string &outFilePath;
    std::vector<std::string> &filePaths;
    const std::vector<std::string> &filterSuffixes;
};

int64_t GetPackageSizeLimit(PackageCheckMode mode)
{
    if (mode == PackageCheckMode::PREINSTALL || mode == PackageCheckMode::LEGACY_INSTALL) {
        return MAX_HAP_SIZE;
    }
    const int64_t installLimit = BundleFileUtil::GetMaxInstallPackageSize();
    return mode == PackageCheckMode::ARCHIVE_QUERY && installLimit > MAX_HAP_SIZE ? INT64_MAX : installLimit;
}

std::string GetRenameInstallPrefixTag(const std::string &filePath)
{
    std::string appInstallPrefix = std::string(ServiceConstants::BUNDLE_MANAGER_SERVICE_PATH) +
        ServiceConstants::GALLERY_DOWNLOAD_PATH;
    if (filePath.find(appInstallPrefix) != 0) {
        return "";
    }
    std::string userPath = filePath.substr(appInstallPrefix.length());
    auto pos = userPath.find(ServiceConstants::PATH_SEPARATOR);
    if (pos == std::string::npos || pos == userPath.length() - 1) {
        return "";
    }
    std::string remainPath = userPath.substr(pos + 1);
    if (remainPath.find(std::string(ServiceConstants::GALLERY_CLONE_PATH).substr(1)) == 0) {
        return APP_CLONE_PREFIX;
    }
    return APP_INSTALL_PREFIX;
}

static bool IsValidFileName(const char* filename)
{
    if (std::string(filename).find(ILLEGAL_PATH_FIELD) != std::string::npos) {
        APP_LOGE("ExtractFileFromZip failed due to invalid fileName: %{public}s", filename);
        return false;
    }
    return true;
}

static bool ShouldSkipFile(const std::string &fullPath, const char* filename,
    const std::vector<std::string> &filterSuffixes)
{
    if (strcmp(filename, PACK_INFO) == 0) {
        return true;
    }
    if (filterSuffixes.empty()) {
        return false;
    }
    return std::none_of(filterSuffixes.begin(), filterSuffixes.end(),
        [&fullPath](const auto &suffix) {
            return BundleUtil::CheckFileType(fullPath, suffix);
        });
}

static bool WriteUnzippedData(const unzFile &zipFile, FILE *outFile)
{
    std::string buffer;
    buffer.resize(ZIP_BUF_SIZE);
    int bytesRead;
    while ((bytesRead = unzReadCurrentFile(zipFile, &(buffer[0]), ZIP_BUF_SIZE)) > 0) {
        if (fwrite(&(buffer[0]), 1, static_cast<size_t>(bytesRead), outFile) !=
            static_cast<size_t>(bytesRead)) {
            APP_LOGE("Failed to write file");
            return false;
        }
    }
    if (bytesRead < 0) {
        APP_LOGE("Failed to read file from zip");
        return false;
    }
    return true;
}

static bool ExtractFileFromZip(const unzFile &zipFile, const std::string &outFilePath,
    const char* filename, std::vector<std::string> &filePaths,
    const std::vector<std::string> &filterSuffixes)
{
    if (!IsValidFileName(filename)) {
        return false;
    }
    std::string fullPath = outFilePath + "/" + std::string(filename);
    if (ShouldSkipFile(fullPath, filename, filterSuffixes)) {
        return true;
    }
    if (unzOpenCurrentFile(zipFile) != UNZ_OK) {
        APP_LOGE("Failed to open file in zip: %{public}s", filename);
        return false;
    }
    ScopeGuard zipGuard([&zipFile]() { unzCloseCurrentFile(zipFile); });

    FILE *outFile = fopen(fullPath.c_str(), "wb");
    if (!outFile) {
        APP_LOGE("Failed to create output file: %{public}s", fullPath.c_str());
        return false;
    }
    ScopeGuard fileGuard([&outFile]() {
        if (fclose(outFile) != 0) {
            APP_LOGE("Failed to close file");
        }
    });

    if (!WriteUnzippedData(zipFile, outFile)) {
        return false;
    }
    filePaths.emplace_back(fullPath);
    return true;
}

static ErrCode CheckAppPackageSizeBeforeExtract(unzFile zipFile, uint64_t entryCount,
    const std::string &zipFilePath, const std::string &outFilePath, PackageCheckMode mode)
{
    const uint64_t packageLimit = static_cast<uint64_t>(GetPackageSizeLimit(mode));
    uint64_t packageSize = 0;
    const int firstResult = entryCount > 0 ? unzGoToFirstFile(zipFile) : UNZ_OK;
    if (firstResult != UNZ_OK) {
        APP_LOGE("Failed to locate first APP entry, archive=%{private}s, unzip error=%{public}d",
            zipFilePath.c_str(), firstResult);
        return ERR_APPEXECFWK_INSTALL_DECOMPRESS_APP_FAILED;
    }
    for (uint64_t i = 0; i < entryCount; ++i) {
        char filename[ZIP_MAX_PATH] = {};
        unz_file_info64 fileInfo = {};
        const int result = unzGetCurrentFileInfo64(
            zipFile, &fileInfo, filename, sizeof(filename) - 1, nullptr, 0, nullptr, 0);
        if (result != UNZ_OK) {
            APP_LOGE("Failed to read APP entry %{public}" PRIu64 ", archive=%{private}s, unzip error=%{public}d",
                i, zipFilePath.c_str(), result);
            return ERR_APPEXECFWK_INSTALL_DECOMPRESS_APP_FAILED;
        }
        const bool isPackage = BundleUtil::CheckFileType(filename, ServiceConstants::INSTALL_FILE_SUFFIX) ||
            BundleUtil::CheckFileType(filename, ServiceConstants::HSP_FILE_SUFFIX);
        if (isPackage) {
            if (fileInfo.uncompressed_size > packageLimit - std::min(packageSize, packageLimit)) {
                APP_LOGE("APP extraction size exceeds limit, archive=%{private}s, entry=%{private}s, "
                    "entry bytes=%{public}" PRIu64 ", accumulated bytes=%{public}" PRIu64 ", limit=%{public}" PRIu64,
                    zipFilePath.c_str(), filename, static_cast<uint64_t>(fileInfo.uncompressed_size),
                    packageSize, packageLimit);
                return ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE;
            }
            packageSize += fileInfo.uncompressed_size;
        }
        const int nextResult = (i + 1) < entryCount ? unzGoToNextFile(zipFile) : UNZ_OK;
        if (nextResult != UNZ_OK) {
            APP_LOGE("Failed to locate APP entry %{public}" PRIu64 ", archive=%{private}s, unzip error=%{public}d",
                i + 1, zipFilePath.c_str(), nextResult);
            return ERR_APPEXECFWK_INSTALL_DECOMPRESS_APP_FAILED;
        }
    }
    const int64_t requiredSize = static_cast<int64_t>(packageSize) + HALF_GB;
    if (!BundleUtil::CheckSystemFreeSize(outFilePath, requiredSize)) {
        APP_LOGE("APP extraction space check failed, archive=%{private}s, destination=%{private}s, "
            "required bytes=%{public}" PRId64, zipFilePath.c_str(), outFilePath.c_str(), requiredSize);
        return ERR_APPEXECFWK_INSTALL_DISK_MEM_INSUFFICIENT;
    }
    return ERR_OK;
}
}

std::mutex BundleUtil::g_mutex;

ErrCode BundleUtil::CheckFilePath(const std::string &bundlePath, std::string &realPath, PackageCheckMode mode)
{
    ErrCode ret = CheckFileName(bundlePath);
    if (ret != ERR_OK) {
        APP_LOGE("bundle file path invalid");
        return ret;
    }
    if (!CheckFileType(bundlePath, ServiceConstants::INSTALL_FILE_SUFFIX) &&
        !CheckFileType(bundlePath, ServiceConstants::HSP_FILE_SUFFIX) &&
        !CheckFileType(bundlePath, ServiceConstants::QUICK_FIX_FILE_SUFFIX) &&
        !CheckFileType(bundlePath, ServiceConstants::CODE_SIGNATURE_FILE_SUFFIX)) {
        APP_LOGE("file is not hap, hsp, hqf or sig");
        return ERR_APPEXECFWK_INSTALL_INVALID_HAP_NAME;
    }
    if (!PathToRealPath(bundlePath, realPath)) {
        APP_LOGE("file is not real path");
        return ERR_APPEXECFWK_INSTALL_FILE_PATH_IS_NOT_REAL;
    }
    if (access(realPath.c_str(), F_OK) != 0) {
        APP_LOGE("not access the bundle file path: %{public}s, errno:%{public}d", realPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALL_ACCESS_FILE_FAILED;
    }
    const bool isPackage = CheckFileType(bundlePath, ServiceConstants::INSTALL_FILE_SUFFIX) ||
        CheckFileType(bundlePath, ServiceConstants::HSP_FILE_SUFFIX);
    const int64_t maxSize = isPackage ? GetPackageSizeLimit(mode) : MAX_HAP_SIZE;
    ret = CheckFileSize(realPath, maxSize);
    if (ret != ERR_OK) {
        APP_LOGE("file size larger than max hap size Max size is: %{public}" PRId64, maxSize);
        return ret;
    }
    return ERR_OK;
}

ErrCode BundleUtil::CheckAppFilePath(const std::string &appPath, std::string &realPath, PackageCheckMode mode)
{
    ErrCode ret = CheckFileName(appPath);
    if (ret != ERR_OK) {
        APP_LOGE("app file path invalid");
        return ret;
    }
    if (!CheckFileType(appPath, ServiceConstants::APP_FILE_SUFFIX)) {
        APP_LOGE("file is not app");
        return ERR_APPEXECFWK_INSTALL_INVALID_HAP_NAME;
    }
    if (!PathToRealPath(appPath, realPath)) {
        APP_LOGE("app file is not real path");
        return ERR_APPEXECFWK_INSTALL_FILE_PATH_IS_NOT_REAL;
    }
    if (access(realPath.c_str(), F_OK) != 0) {
        APP_LOGE("not access the app file path: %{public}s, errno:%{public}d", realPath.c_str(), errno);
        return ERR_APPEXECFWK_INSTALL_ACCESS_FILE_FAILED;
    }
    const int64_t maxSize = GetPackageSizeLimit(mode);
    ret = CheckFileSize(realPath, maxSize);
    if (ret != ERR_OK) {
        APP_LOGE("app file size check failed, limit: %{public}" PRId64, maxSize);
        return ret;
    }
    return ERR_OK;
}

ErrCode BundleUtil::CheckFilePath(const std::vector<std::string> &bundlePaths, std::vector<std::string> &realPaths,
    bool rejectOversized, PackageCheckMode mode)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    // there are three cases for bundlePaths:
    // 1. one bundle direction in the bundlePaths, some hap files under this bundle direction.
    // 2. one hap direction in the bundlePaths.
    // 3. some hap file directions in the bundlePaths.
    APP_LOGD("check file path");
    if (bundlePaths.empty()) {
        APP_LOGE("bundle file paths invalid");
        return ERR_APPEXECFWK_INSTALL_FILE_PATH_EMPTY;
    }
    ErrCode ret = ERR_OK;

    if (bundlePaths.size() == 1) {
        struct stat s;
        std::string bundlePath = bundlePaths.front();
        if (stat(bundlePath.c_str(), &s) == 0) {
            std::string realPath = "";
            // it is a direction
            if ((s.st_mode & S_IFDIR) &&
                ((ret = GetHapFilesFromBundlePath(bundlePath, realPaths, rejectOversized, mode)) != ERR_OK)) {
                APP_LOGE("GetHapFilesFromBundlePath failed with bundlePath:%{public}s", bundlePaths.front().c_str());
                return ret;
            }
            // it is a file
            if ((s.st_mode & S_IFREG) && (ret = CheckFilePath(bundlePaths.front(), realPath, mode)) == ERR_OK) {
                realPaths.emplace_back(realPath);
            }
            return ret;
        } else {
            APP_LOGE("bundlePath not existed with :%{public}s errno %{public}d", bundlePaths.front().c_str(), errno);
            return ERR_APPEXECFWK_INSTALL_STAT_FILE_FAILED;
        }
    } else {
        for (const std::string& bundlePath : bundlePaths) {
            std::string realPath = "";
            ret = CheckFilePath(bundlePath, realPath, mode);
            if (ret != ERR_OK) {
                return ret;
            }
            realPaths.emplace_back(realPath);
        }
    }
    APP_LOGD("finish check file path");
    return ret;
}

bool BundleUtil::CheckFileType(const std::string &fileName, const std::string &extensionName)
{
    APP_LOGD("path is %{public}s, support suffix is %{public}s", fileName.c_str(), extensionName.c_str());
    if (CheckFileName(fileName) != ERR_OK) {
        return false;
    }

    auto position = fileName.rfind('.');
    if (position == std::string::npos) {
        APP_LOGE("filename no extension name");
        return false;
    }

    std::string suffixStr = fileName.substr(position);
    return LowerStr(suffixStr) == extensionName;
}

ErrCode BundleUtil::CheckFileName(const std::string &fileName)
{
    if (fileName.empty()) {
        APP_LOGE("the file name is empty");
        return ERR_APPEXECFWK_INSTALL_FILE_PATH_EMPTY;
    }
    if (fileName.size() > ServiceConstants::PATH_MAX_SIZE) {
        APP_LOGE("bundle file path length %{public}zu too long", fileName.size());
        return ERR_APPEXECFWK_INSTALL_INVALID_FILE_NAME_SIZE;
    }
    return ERR_OK;
}

bool BundleUtil::IsFileNameValid(const std::string &fileName)
{
    if (fileName.empty()) {
        return false;
    }
    if (fileName == "..") {
        return false;
    }
    if (fileName.find("../") != std::string::npos
        || fileName.find("/..") != std::string::npos
        || fileName.find("//..") != std::string::npos) {
        return false;
    }
    if (fileName.find('\\') != std::string::npos) {
        return false;
    }
    if (fileName.find('\0') != std::string::npos) {
        return false;
    }
    for (char c : fileName) {
        if (static_cast<unsigned char>(c) < 0x20) {
            return false;
        }
    }
    return true;
}

ErrCode BundleUtil::CheckFileSize(const std::string &bundlePath, const int64_t fileSize)
{
    APP_LOGD("fileSize is %{public}" PRId64, fileSize);
    struct stat fileInfo = { 0 };
    if (stat(bundlePath.c_str(), &fileInfo) != 0) {
        APP_LOGE("call stat error:%{public}d", errno);
        return ERR_APPEXECFWK_INSTALL_STAT_FILE_FAILED;
    }
    if (fileInfo.st_size > fileSize) {
        APP_LOGE("HAP size exceeds the limit for the current device type, size=%{public}" PRId64
            " bytes, limit=%{public}" PRId64 " bytes", static_cast<int64_t>(fileInfo.st_size), fileSize);
        return ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE;
    }
    return ERR_OK;
}

bool BundleUtil::CheckSystemSize(const std::string &bundlePath, const std::string &diskPath)
{
    int64_t packageSize = 0;
    if (GetInstallPackageSize(bundlePath, packageSize) != ERR_OK || packageSize > INT64_MAX - HALF_GB) {
        return false;
    }
    const int64_t requiredSize = IsLargeInstallPackage(packageSize) ? packageSize + HALF_GB :
        std::max(packageSize * SPACE_NEED_DOUBLE, HALF_GB);
    return CheckSystemFreeSize(diskPath, requiredSize);
}

bool BundleUtil::CheckLargeInstallSpace(int64_t packageSize)
{
    if (packageSize < 0 || packageSize > INT64_MAX - HALF_GB) {
        return false;
    }
    return CheckSystemFreeSize(ServiceConstants::APP_INSTALL_PATH, packageSize + HALF_GB);
}

ErrCode BundleUtil::GetInstallPackageSize(const std::string &bundlePath, int64_t &packageSize)
{
    struct stat fileInfo = { 0 };
    if (stat(bundlePath.c_str(), &fileInfo) != 0) {
        APP_LOGE("call stat error:%{public}d", errno);
        return ERR_APPEXECFWK_INSTALL_STAT_FILE_FAILED;
    }
    packageSize = fileInfo.st_size;
    return ERR_OK;
}

ErrCode BundleUtil::AccumulateInstallPackageSize(const std::vector<std::string> &bundlePaths, int64_t &totalSize)
{
    const int64_t limit = BundleFileUtil::GetMaxInstallPackageSize();
    if (totalSize < 0 || totalSize > limit) {
        return ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE;
    }
    for (const auto &path : bundlePaths) {
        if (!EndWith(path, ServiceConstants::INSTALL_FILE_SUFFIX) &&
            !EndWith(path, ServiceConstants::HSP_FILE_SUFFIX)) {
            continue;
        }
        int64_t packageSize = 0;
        ErrCode result = GetInstallPackageSize(path, packageSize);
        if (result != ERR_OK) {
            return result;
        }
        if (packageSize < 0 || packageSize > limit - totalSize) {
            APP_LOGE("install package total exceeds limit: %{public}" PRId64, limit);
            return ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE;
        }
        totalSize += packageSize;
    }
    return ERR_OK;
}

ErrCode BundleUtil::CheckAppInstancePackageSize(const std::vector<std::string> &bundlePaths)
{
    for (const auto &path : bundlePaths) {
        if (path.empty()) {
            continue;
        }
        int64_t packageSize = 0;
        ErrCode result = GetInstallPackageSize(path, packageSize);
        if (result != ERR_OK) {
            return result;
        }
        if (packageSize < 0 || packageSize > MAX_HAP_SIZE) {
            APP_LOGE("App instance package exceeds 4 GiB");
            return ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE;
        }
    }
    return ERR_OK;
}

bool BundleUtil::IsLargeInstallPackage(int64_t packageSize)
{
    return packageSize > MAX_HAP_SIZE;
}

bool BundleUtil::CheckSystemFreeSize(const std::string &path, int64_t size)
{
    struct statfs diskInfo = { 0 };
    if (statfs(path.c_str(), &diskInfo) != 0) {
        APP_LOGE("call statfs error:%{public}d", errno);
        return false;
    }
    int64_t freeSize = static_cast<int64_t>(diskInfo.f_bavail * diskInfo.f_bsize);
    return freeSize >= size;
}

bool BundleUtil::CheckSystemSizeAndHisysEvent(const std::string &path, const std::string &fileName)
{
    struct statfs diskInfo = { 0 };
    if (statfs(path.c_str(), &diskInfo) != 0) {
        APP_LOGE("call statfs error:%{public}d", errno);
        return false;
    }
    int64_t freeSize = static_cast<int64_t>(diskInfo.f_bavail * diskInfo.f_bsize);
    return freeSize < DISK_REMAINING_SIZE_LIMIT;
}

ErrCode BundleUtil::GetHapFilesFromBundlePath(const std::string& currentBundlePath,
    std::vector<std::string>& hapFileList, bool rejectOversized, PackageCheckMode mode)
{
    APP_LOGD("GetHapFilesFromBundlePath with path is %{public}s", currentBundlePath.c_str());
    if (currentBundlePath.empty()) {
        return ERR_APPEXECFWK_INSTALL_FILE_PATH_EMPTY;
    }
    DIR* dir = opendir(currentBundlePath.c_str());
    if (dir == nullptr) {
        char errMsg[256] = {0};
        strerror_r(errno, errMsg, sizeof(errMsg));
        APP_LOGE("GetHapFilesFromBundlePath open bundle dir:%{public}s failed due to %{public}s, errno:%{public}d",
            currentBundlePath.c_str(), errMsg, errno);
        return ERR_APPEXECFWK_INSTALL_OPENDIR_FAILED;
    }
    std::string bundlePath = currentBundlePath;
    if (bundlePath.back() != ServiceConstants::FILE_SEPARATOR_CHAR) {
        bundlePath.append(ServiceConstants::PATH_SEPARATOR);
    }
    struct dirent *entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        const std::string hapFilePath = bundlePath + entry->d_name;
        std::string realPath = "";
        ErrCode result = CheckFilePath(hapFilePath, realPath, mode);
        if (rejectOversized && result == ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE &&
            (CheckFileType(hapFilePath, ServiceConstants::INSTALL_FILE_SUFFIX) ||
            CheckFileType(hapFilePath, ServiceConstants::HSP_FILE_SUFFIX))) {
            closedir(dir);
            return result;
        }
        if (result != ERR_OK) {
            APP_LOGE("find invalid hap path %{public}s", hapFilePath.c_str());
            continue;
        }
        hapFileList.emplace_back(realPath);
        APP_LOGD("find hap path %{public}s", realPath.c_str());

        if (!hapFileList.empty() && (hapFileList.size() > ServiceConstants::MAX_HAP_NUMBER)) {
            APP_LOGE("reach the max hap number 128, stop to add more");
            closedir(dir);
            return ERR_APPEXECFWK_INSTALL_HAP_NUMBER_EXCEED_MAX_NUMBER;
        }
    }
    APP_LOGI_NOFUNC("hap number: %{public}zu", hapFileList.size());
    closedir(dir);
    return ERR_OK;
}

int64_t BundleUtil::GetCurrentTime()
{
    int64_t time =
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
    APP_LOGD("the current time in seconds is %{public}" PRId64, time);
    return time;
}

int64_t BundleUtil::GetCurrentTimeMs()
{
    int64_t time =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
    APP_LOGD("the current time in milliseconds is %{public}" PRId64, time);
    return time;
}

int64_t BundleUtil::GetCurrentTimeNs()
{
    int64_t time =
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
    APP_LOGD("the current time in nanoseconds is %{public}" PRId64, time);
    return time;
}

void BundleUtil::DeviceAndNameToKey(
    const std::string &deviceId, const std::string &bundleName, std::string &key)
{
    key.append(deviceId);
    key.append(Constants::FILE_UNDERLINE);
    key.append(bundleName);
    APP_LOGD("bundleName = %{public}s", bundleName.c_str());
}

bool BundleUtil::KeyToDeviceAndName(
    const std::string &key, std::string &deviceId, std::string &bundleName)
{
    bool ret = false;
    std::vector<std::string> splitStrs;
    OHOS::SplitStr(key, Constants::FILE_UNDERLINE, splitStrs);
    // the expect split size should be 2.
    // key rule is <deviceId>_<bundleName>
    if (splitStrs.size() == EXPECT_SPLIT_SIZE) {
        deviceId = splitStrs[0];
        bundleName = splitStrs[1];
        ret = true;
    }
    APP_LOGD("bundleName = %{public}s", bundleName.c_str());
    return ret;
}

int32_t BundleUtil::GetUserIdByCallingUid()
{
    int32_t uid = IPCSkeleton::GetCallingUid();
    APP_LOGD("get calling uid(%{public}d)", uid);
    return GetUserIdByUid(uid);
}

int32_t BundleUtil::GetUserIdByUid(int32_t uid)
{
    if (uid <= Constants::INVALID_UID) {
        APP_LOGE("uid illegal: %{public}d", uid);
        return Constants::INVALID_USERID;
    }

    return uid / Constants::BASE_USER_RANGE;
}

void BundleUtil::MakeFsConfig(const std::string &bundleName, int32_t bundleId, const std::string &configPath)
{
    MakeFsConfig(bundleName, configPath, std::to_string(bundleId), std::string(BUNDLE_ID_FILE));
}

void BundleUtil::MakeFsConfig(const std::string &bundleName, const std::string &configPath,
    const std::string labelValue, const std::string labelPath)
{
    std::string bundleDir = configPath + ServiceConstants::PATH_SEPARATOR + bundleName;
    if (access(bundleDir.c_str(), F_OK) != 0) {
        APP_LOGD("fail to access error:%{public}d", errno);
        if (mkdir(bundleDir.c_str(), S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH) != 0) {
            APP_LOGE("make bundle dir error:%{public}d", errno);
            return;
        }
    }
    std::string finalLabelValue = labelValue;
    if (labelPath == Constants::APP_PROVISION_TYPE_FILE_NAME) {
        finalLabelValue = finalLabelValue ==
            Constants::APP_PROVISION_TYPE_DEBUG ? Constants::DEBUG_TYPE_VALUE : Constants::RELEASE_TYPE_VALUE;
    }
    std::string realBundleDir;
    if (!PathToRealPath(bundleDir, realBundleDir)) {
        APP_LOGE("bundleIdFile is not real path");
        return;
    }

    realBundleDir += std::string(ServiceConstants::PATH_SEPARATOR) + labelPath;
    int32_t bundleIdFd = open(realBundleDir.c_str(), O_WRONLY | O_TRUNC | O_UNCACHE);
    if (bundleIdFd < 0) {
        APP_LOGE("open file %{public}s failed, errorNo: %{public}d:%{public}s",
            realBundleDir.c_str(), errno, strerror(errno));
        return;
    }
    fdsan_exchange_owner_tag(bundleIdFd, 0, BMS_FDSAN_TEMP_TAG);
    if (bundleIdFd > 0) {
        if (write(bundleIdFd, finalLabelValue.c_str(), finalLabelValue.size()) < 0) {
            APP_LOGE("write bundleId error:%{public}d", errno);
        }
    }
    fdsan_close_with_tag(bundleIdFd, BMS_FDSAN_TEMP_TAG);
}

void BundleUtil::RemoveFsConfig(const std::string &bundleName, const std::string &configPath)
{
    std::string bundleDir = configPath + ServiceConstants::PATH_SEPARATOR + bundleName;
    std::string realBundleDir;
    if (!PathToRealPath(bundleDir, realBundleDir)) {
        APP_LOGE("bundleDir is not real path");
        return;
    }
    if (rmdir(realBundleDir.c_str()) != 0) {
        APP_LOGE("remove hmdfs bundle dir error:%{public}d", errno);
    }
}

std::string BundleUtil::GetAbilityKey(
    const std::string &bundleName, const std::string &moduleName, const std::string &abilityName)
{
    return bundleName + ServiceConstants::DOT_SIGN + moduleName + ServiceConstants::DOT_SIGN + abilityName;
}

std::string BundleUtil::CreateTempDir(const std::string &tempDir)
{
    if (!OHOS::ForceCreateDirectory(tempDir)) {
        APP_LOGE("mkdir %{public}s failed", tempDir.c_str());
        return "";
    }
    if (chown(tempDir.c_str(), Constants::FOUNDATION_UID, ServiceConstants::BMS_GID) != 0) {
        APP_LOGE("fail to change %{public}s ownership errno:%{public}d", tempDir.c_str(), errno);
        return "";
    }
    mode_t mode = S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH;
    if (!OHOS::ChangeModeFile(tempDir, mode)) {
        APP_LOGE("change mode failed, temp install dir : %{public}s", tempDir.c_str());
        return "";
    }
    return tempDir;
}

std::string BundleUtil::CreateInstallTempDir(uint32_t installerId, const DirType &type)
{
    std::time_t curTime = std::time(0);
    std::string tempDir = ServiceConstants::HAP_COPY_PATH;
    std::string pathseparator = ServiceConstants::PATH_SEPARATOR;
    if (type == DirType::STREAM_INSTALL_DIR) {
        tempDir += pathseparator + ServiceConstants::STREAM_INSTALL_PATH;
    } else if (type == DirType::QUICK_FIX_DIR) {
        tempDir += pathseparator + ServiceConstants::QUICK_FIX_PATH;
    } else if (type == DirType::SIG_FILE_DIR) {
        tempDir += pathseparator + ServiceConstants::SIGNATURE_FILE_PATH;
    } else if (type == DirType::PGO_FILE_DIR) {
        tempDir += pathseparator + PGO_FILE_PATH;
    } else if (type == DirType::ABC_FILE_DIR) {
        tempDir += pathseparator + ABC_FILE_PATH;
    } else if (type == DirType::EXT_RESOURCE_FILE_DIR) {
        tempDir += pathseparator + ServiceConstants::EXT_RESOURCE_FILE_PATH;
    } else if (type == DirType::EXT_PROFILE_DIR) {
        tempDir += pathseparator + ServiceConstants::EXT_PROFILE;
    } else {
        return "";
    }

    if (CreateTempDir(tempDir).empty()) {
        APP_LOGE("create tempDir failed");
        return "";
    }

    tempDir += ServiceConstants::PATH_SEPARATOR + std::to_string(curTime) +
        std::to_string(installerId) + ServiceConstants::PATH_SEPARATOR;
    return CreateTempDir(tempDir);
}

std::string BundleUtil::CreateSharedBundleTempDir(uint32_t installerId, uint32_t index)
{
    std::time_t curTime = std::time(0);
    std::string tempDir = ServiceConstants::HAP_COPY_PATH;
    tempDir += std::string(ServiceConstants::PATH_SEPARATOR) + ServiceConstants::STREAM_INSTALL_PATH;
    tempDir += ServiceConstants::PATH_SEPARATOR + std::to_string(curTime) + std::to_string(installerId)
        + Constants::FILE_UNDERLINE + std::to_string(index)+ ServiceConstants::PATH_SEPARATOR;
    return CreateTempDir(tempDir);
}

int32_t BundleUtil::CreateFileDescriptor(const std::string &bundlePath, long long offset, bool exclusive)
{
    int fd = -1;
    if (bundlePath.length() > ServiceConstants::PATH_MAX_SIZE) {
        APP_LOGE("the length of the bundlePath exceeds maximum limitation");
        return fd;
    }
    int32_t flags = O_CREAT | O_RDWR | O_UNCACHE;
    if (exclusive) {
        flags |= O_EXCL | O_NOFOLLOW | O_CLOEXEC;
    }
    if ((fd = open(bundlePath.c_str(), flags, S_IRUSR | S_IWUSR)) < 0) {
        APP_LOGE("open bundlePath %{public}s failed errno:%{public}d", bundlePath.c_str(), errno);
        return fd;
    }
    fdsan_exchange_owner_tag(fd, 0, BMS_FDSAN_TEMP_TAG);
    if (offset > 0) {
        lseek(fd, offset, SEEK_SET);
    }
    return fd;
}

int32_t BundleUtil::CreateFileDescriptorForReadOnly(const std::string &bundlePath, long long offset)
{
    int fd = -1;
    if (bundlePath.length() > ServiceConstants::PATH_MAX_SIZE) {
        APP_LOGE("the length of the bundlePath exceeds maximum limitation");
        return fd;
    }
    std::string realPath;
    if (!PathToRealPath(bundlePath, realPath)) {
        APP_LOGE("file is not real path");
        return fd;
    }

    if ((fd = open(realPath.c_str(), O_RDONLY | O_UNCACHE)) < 0) {
        APP_LOGE("open bundlePath %{public}s failed errno:%{public}d", realPath.c_str(), errno);
        return fd;
    }
    fdsan_exchange_owner_tag(fd, 0, BMS_FDSAN_TEMP_TAG);
    if (offset > 0) {
        lseek(fd, offset, SEEK_SET);
    }
    return fd;
}

void BundleUtil::CloseFileDescriptor(std::vector<int32_t> &fdVec)
{
    for_each(fdVec.begin(), fdVec.end(), [](const auto &fd) {
        if (fd >= 0) {
            fdsan_close_with_tag(fd, BMS_FDSAN_TEMP_TAG);
        }
    });
    fdVec.clear();
}

bool BundleUtil::IsExistFile(const std::string &path)
{
    if (path.empty()) {
        return false;
    }

    struct stat buf = {};
    if (stat(path.c_str(), &buf) != 0) {
        APP_LOGD("fail stat errno:%{public}d", errno);
        return false;
    }

    return S_ISREG(buf.st_mode);
}

bool BundleUtil::IsExistFileNoLog(const std::string &path)
{
    if (path.empty()) {
        return false;
    }

    struct stat buf = {};
    if (stat(path.c_str(), &buf) != 0) {
        return false;
    }

    return S_ISREG(buf.st_mode);
}

bool BundleUtil::IsExistDir(const std::string &path)
{
    if (path.empty()) {
        return false;
    }

    struct stat buf = {};
    if (stat(path.c_str(), &buf) != 0) {
        APP_LOGE("fail stat errno:%{public}d", errno);
        return false;
    }

    return S_ISDIR(buf.st_mode);
}

bool BundleUtil::IsExistDirNoLog(const std::string &path)
{
    if (path.empty()) {
        return false;
    }

    struct stat buf = {};
    if (stat(path.c_str(), &buf) != 0) {
        return false;
    }

    return S_ISDIR(buf.st_mode);
}

bool BundleUtil::IsPathInformationConsistent(const std::string &path, int32_t uid, int32_t gid)
{
    if (path.empty()) {
        return false;
    }
    struct stat buf = {};
    if (stat(path.c_str(), &buf) != 0) {
        return false;
    }
    if ((static_cast<int32_t>(buf.st_uid) != uid) || ((static_cast<int32_t>(buf.st_gid) != gid))) {
        APP_LOGE("path uid or gid is not same");
        return false;
    }
    return true;
}

int64_t BundleUtil::CalculateFileSize(const std::string &bundlePath)
{
    struct stat fileInfo = { 0 };
    if (stat(bundlePath.c_str(), &fileInfo) != 0) {
        APP_LOGE("call stat error:%{public}d", errno);
        return 0;
    }

    return static_cast<int64_t>(fileInfo.st_size);
}

bool BundleUtil::RenameFile(const std::string &oldPath, const std::string &newPath)
{
    if (oldPath.empty() || newPath.empty()) {
        APP_LOGE("oldPath or newPath is empty");
        return false;
    }

    if (!DeleteDir(newPath)) {
        APP_LOGE("delete newPath failed");
        return false;
    }

    if (rename(oldPath.c_str(), newPath.c_str()) != 0) {
        APP_LOGE("rename failed, errno:%{public}d", errno);
        return false;
    }
    return true;
}

bool BundleUtil::DeleteDir(const std::string &path)
{
    if (IsExistFile(path)) {
        return OHOS::RemoveFile(path);
    }

    if (IsExistDir(path)) {
        return OHOS::ForceRemoveDirectoryBMS(path);
    }

    return true;
}

bool BundleUtil::IsUtd(const std::string &param)
{
#ifdef BUNDLE_FRAMEWORK_UDMF_ENABLED
    bool isUtd = false;
    auto ret = UDMF::UtdClient::IsUtd(param, isUtd);
    return ret == ERR_OK && isUtd;
#else
    return false;
#endif
}

bool BundleUtil::IsSpecificUtd(const std::string &param)
{
    if (!IsUtd(param)) {
        return false;
    }
#ifdef BUNDLE_FRAMEWORK_UDMF_ENABLED
    std::shared_ptr<UDMF::TypeDescriptor> typeDescriptor;
    auto ret = UDMF::UtdClient::GetInstance().GetTypeDescriptor(param, typeDescriptor);
    if (ret != ERR_OK || typeDescriptor == nullptr) {
        return false;
    }
    std::vector<std::string> mimeTypes = typeDescriptor->GetMimeTypes();
    std::vector<std::string> filenameExtensions = typeDescriptor->GetFilenameExtensions();
    return !mimeTypes.empty() || !filenameExtensions.empty();
#else
    return false;
#endif
}

std::vector<std::string> BundleUtil::GetUtdVectorByMimeType(const std::string &mimeType)
{
#ifdef BUNDLE_FRAMEWORK_UDMF_ENABLED
    std::vector<std::string> utdVector;
    auto ret = UDMF::UtdClient::GetInstance().GetUniformDataTypesByMIMEType(mimeType, utdVector);
    if (ret != ERR_OK || utdVector.empty()) {
        return {};
    }
    return utdVector;
#else
    return {};
#endif
}

std::string BundleUtil::GetBoolStrVal(bool val)
{
    return val ? "true" : "false";
}

bool BundleUtil::CopyFile(
    const std::string &sourceFile, const std::string &destinationFile)
{
    if (sourceFile.empty() || destinationFile.empty()) {
        APP_LOGE("Copy file failed due to sourceFile or destinationFile is empty");
        return false;
    }

    std::ifstream in(sourceFile);
    if (!in.is_open()) {
        APP_LOGE("Copy file failed due to open sourceFile failed errno:%{public}d", errno);
        return false;
    }

    std::ofstream out(destinationFile);
    if (!out.is_open()) {
        APP_LOGE("Copy file failed due to open destinationFile failed errno:%{public}d", errno);
        in.close();
        return false;
    }

    out << in.rdbuf();
    in.close();
    out.close();
    return true;
}

bool BundleUtil::CopyFileFast(const std::string &sourcePath, const std::string &destPath, const bool needFsync)
{
    APP_LOGI("sourcePath : %{private}s, destPath : %{private}s", sourcePath.c_str(), destPath.c_str());
    if (sourcePath.empty() || destPath.empty()) {
        APP_LOGE("invalid path");
        return false;
    }

    // the fast-path dest open below is O_NOFOLLOW: hold the same rule for the
    // stream fallback (CopyFile) reachable on every fast-path failure, whose
    // ofstream would truncate and write through a symlink dest (e.g. a
    // leftover dedup so link)
    struct stat destStat = {};
    if (lstat(destPath.c_str(), &destStat) == 0 && S_ISLNK(destStat.st_mode)) {
        APP_LOGE("destPath is a symlink, refuse to follow");
        return false;
    }

    int32_t sourceFd = open(sourcePath.c_str(), O_RDONLY | O_UNCACHE);
    if (sourceFd < 0) {
        APP_LOGE("sourcePath open failed, errno : %{public}d", errno);
        return CopyFile(sourcePath, destPath);
    }
    fdsan_exchange_owner_tag(sourceFd, 0, BMS_FDSAN_TEMP_TAG);
    struct stat sourceStat;
    if (fstat(sourceFd, &sourceStat) == -1) {
        APP_LOGE("fstat failed, errno : %{public}d", errno);
        fdsan_close_with_tag(sourceFd, BMS_FDSAN_TEMP_TAG);
        return CopyFile(sourcePath, destPath);
    }
    if (sourceStat.st_size < 0) {
        APP_LOGE("invalid st_size");
        fdsan_close_with_tag(sourceFd, BMS_FDSAN_TEMP_TAG);
        return CopyFile(sourcePath, destPath);
    }

    // O_NOFOLLOW: a symlink destination must never be followed and truncated
    // (dedup so links point to the read-only system partition, untouchable)
    int32_t destFd = open(
        destPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_UNCACHE,
        S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    if (destFd == -1) {
        // save errno first: the log write and the fd close below may clobber it
        int32_t savedErrno = errno;
        if (savedErrno == ELOOP) {
            // ELOOP: destPath is a symlink and the O_NOFOLLOW open was refused
            APP_LOGE("destPath open failed, errno : %{public}d, destPath is a symlink, refuse to follow",
                savedErrno);
        } else {
            APP_LOGE("destPath open failed, errno : %{public}d", savedErrno);
        }
        fdsan_close_with_tag(sourceFd, BMS_FDSAN_TEMP_TAG);
        if (savedErrno == ELOOP) {
            return false;
        }
        return CopyFile(sourcePath, destPath);
    }
    fdsan_exchange_owner_tag(destFd, 0, BMS_FDSAN_TEMP_TAG);

    size_t buffer = 524288; // 0.5M
    uint64_t transferCount = 0;
    ssize_t singleTransfer = 0;
    while ((singleTransfer = sendfile(destFd, sourceFd, nullptr, buffer)) > 0) {
        transferCount += static_cast<uint64_t>(singleTransfer);
    }

    if (singleTransfer == -1 || transferCount != static_cast<uint64_t>(sourceStat.st_size)) {
        APP_LOGE("sendfile failed, errno: %{public}d, send count: %{public}" PRIu64 ", file size: %{public}" PRIu64,
            errno, transferCount, static_cast<uint64_t>(sourceStat.st_size));
        fdsan_close_with_tag(sourceFd, BMS_FDSAN_TEMP_TAG);
        fdsan_close_with_tag(destFd, BMS_FDSAN_TEMP_TAG);
        return CopyFile(sourcePath, destPath);
    }

    fdsan_close_with_tag(sourceFd, BMS_FDSAN_TEMP_TAG);
    if (needFsync) {
        (void)fsync(destFd);
    }
    fdsan_close_with_tag(destFd, BMS_FDSAN_TEMP_TAG);
    APP_LOGD("sendfile success");
    return true;
}

Resource BundleUtil::GetResource(const std::string &bundleName, const std::string &moduleName, uint32_t resId)
{
    Resource resource;
    resource.bundleName = bundleName;
    resource.moduleName = moduleName;
    resource.id = resId;
    return resource;
}

bool BundleUtil::CreateDir(const std::string &dir)
{
    if (dir.empty()) {
        APP_LOGE("path is empty");
        return false;
    }

    if (IsExistFile(dir)) {
        return true;
    }

    if (!OHOS::ForceCreateDirectory(dir)) {
        APP_LOGE("mkdir %{public}s failed", dir.c_str());
        return false;
    }

    if (chown(dir.c_str(), Constants::FOUNDATION_UID, ServiceConstants::BMS_GID) != 0) {
        APP_LOGE("fail change %{public}s ownership, errno:%{public}d", dir.c_str(), errno);
        return false;
    }

    mode_t mode = S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH;
    if (!OHOS::ChangeModeFile(dir, mode)) {
        APP_LOGE("change mode failed, temp install dir : %{public}s", dir.c_str());
        return false;
    }
    return true;
}

bool BundleUtil::RevertToRealPath(const std::string &sandBoxPath, const std::string &bundleName, std::string &realPath)
{
    if (sandBoxPath.empty() || bundleName.empty() ||
        (sandBoxPath.find(ServiceConstants::SANDBOX_DATA_PATH) == std::string::npos &&
        sandBoxPath.find(ServiceConstants::APP_INSTALL_SANDBOX_PATH) == std::string::npos)) {
        APP_LOGE("input sandboxPath or bundleName invalid");
        return false;
    }

    realPath = sandBoxPath;
    if (sandBoxPath.find(ServiceConstants::SANDBOX_DATA_PATH) == 0) {
        std::string relaDataPath = std::string(ServiceConstants::REAL_DATA_PATH) + ServiceConstants::PATH_SEPARATOR
            + std::to_string(BundleUtil::GetUserIdByCallingUid()) + ServiceConstants::BASE + bundleName;
        realPath.replace(realPath.find(ServiceConstants::SANDBOX_DATA_PATH),
            std::string(ServiceConstants::SANDBOX_DATA_PATH).size(), relaDataPath);
    } else if (sandBoxPath.find(ServiceConstants::APP_INSTALL_SANDBOX_PATH) == 0) {
        std::string relaDataPath = std::string(ServiceConstants::BUNDLE_MANAGER_SERVICE_PATH) +
            ServiceConstants::GALLERY_DOWNLOAD_PATH + std::to_string(BundleUtil::GetUserIdByCallingUid());
        realPath.replace(realPath.find(ServiceConstants::APP_INSTALL_SANDBOX_PATH),
            std::string(ServiceConstants::APP_INSTALL_SANDBOX_PATH).size(), relaDataPath);
    } else {
        APP_LOGE("input sandboxPath invalid");
        return false;
    }
    return true;
}

bool BundleUtil::IsSandBoxPath(const std::string &path)
{
    if (path.empty()) {
        return false;
    }
    return path.find(ServiceConstants::SANDBOX_DATA_PATH) == SANDBOX_PATH_INDEX;
}

bool BundleUtil::StartWith(const std::string &source, const std::string &prefix)
{
    if (source.empty() || prefix.empty()) {
        return false;
    }

    return source.find(prefix) == 0;
}

bool BundleUtil::EndWith(const std::string &source, const std::string &suffix)
{
    if (source.empty() || suffix.empty()) {
        return false;
    }

    auto position = source.rfind(suffix);
    if (position == std::string::npos) {
        return false;
    }

    std::string suffixStr = source.substr(position);
    return suffixStr == suffix;
}

int64_t BundleUtil::GetFileSize(const std::string &filePath)
{
    struct stat fileInfo = { 0 };
    if (stat(filePath.c_str(), &fileInfo) != 0) {
        APP_LOGE("call stat error:%{public}d", errno);
        return 0;
    }
    return fileInfo.st_blocks * BLOCK_SIZE;
}

std::string BundleUtil::CopyFileToSecurityDir(const std::string &filePath, const DirType &dirType,
    std::vector<std::string> &toDeletePaths, bool rename)
{
    APP_LOGD("the original dir is %{public}s", filePath.c_str());
    std::string destination = "";
    std::string subStr = "";
    destination.append(ServiceConstants::HAP_COPY_PATH).append(ServiceConstants::PATH_SEPARATOR);
    if (dirType == DirType::STREAM_INSTALL_DIR) {
        subStr = ServiceConstants::STREAM_INSTALL_PATH;
        destination.append(ServiceConstants::SECURITY_STREAM_INSTALL_PATH);
        mode_t mode = S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH;
        CreateDirParam createDirParam;
        createDirParam.bundleDirScene = BundleDirScene::SERVICE_BMS_SECURITY_STREAM_INSTALL_DIR;
        if (InstalldClient::GetInstance()->Mkdir(
            destination, mode, Constants::FOUNDATION_UID, ServiceConstants::BMS_GID, createDirParam) != ERR_OK) {
            APP_LOGW("installd mkdir %{private}s failed", destination.c_str());
        }
    }
    if (dirType == DirType::SIG_FILE_DIR) {
        subStr = ServiceConstants::SIGNATURE_FILE_PATH;
        destination.append(ServiceConstants::SECURITY_SIGNATURE_FILE_PATH);
    }
    destination.append(ServiceConstants::PATH_SEPARATOR);
    destination.append(GetAppInstallPrefix(filePath, rename));
    static std::atomic<uint64_t> installCount = 0;
    destination.append(std::to_string(GetCurrentTimeNs()) + std::string("_") + std::to_string(++installCount));
    destination = CreateTempDir(destination);
    auto pos = filePath.find(subStr);
    if (pos == std::string::npos) { // this circumstance could not be considered laterly
        auto lastPathSeperator = filePath.rfind(ServiceConstants::PATH_SEPARATOR);
        if ((lastPathSeperator != std::string::npos) && (lastPathSeperator != filePath.length() - 1)) {
            toDeletePaths.emplace_back(destination);
            destination.append(filePath.substr(lastPathSeperator));
        }
    } else {
        auto secondLastPathSep = filePath.find(ServiceConstants::PATH_SEPARATOR, pos);
        if ((secondLastPathSep == std::string::npos) || (secondLastPathSep == filePath.length() - 1)) {
            return "";
        }
        auto thirdLastPathSep =
            filePath.find(ServiceConstants::PATH_SEPARATOR, secondLastPathSep + 1);
        if ((thirdLastPathSep == std::string::npos) || (thirdLastPathSep == filePath.length() - 1)) {
            return "";
        }
        toDeletePaths.emplace_back(destination);
        std::string innerSubstr =
            filePath.substr(secondLastPathSep, thirdLastPathSep - secondLastPathSep + 1);
        destination = CreateTempDir(destination.append(innerSubstr));
        destination.append(filePath.substr(thirdLastPathSep + 1));
    }
    APP_LOGD("the destination dir is %{public}s", destination.c_str());
    if (destination.empty()) {
        return "";
    }
    if (rename) {
        APP_LOGD("rename file from %{public}s to %{public}s", filePath.c_str(), destination.c_str());
        if (!RenameFile(filePath, destination)) {
            APP_LOGE("rename file from %{private}s to %{private}s failed", filePath.c_str(), destination.c_str());
            return "";
        }
    } else {
        if (!CopyFileFast(filePath, destination, true)) {
            APP_LOGE("copy file from %{private}s to %{private}s failed", filePath.c_str(), destination.c_str());
            return "";
        }
    }
    return destination;
}

std::string BundleUtil::GetUserBundleCodePath(int32_t userId, const std::string &bundleName)
{
    // Canonical user-isolate layout: /data/app/el1/bundle/public/<userId>/<bundleName>.
    // Segment sanity only: bundle-name legality is enforced upstream by profile validation
    // (CheckBundleNameIsValid), and user-isolate records never use prefixed effective names
    // (dual-mode variants stay in the shared layer). userId must be positive:
    // DEFAULT_USERID(0) is outside the isolate domain and always keeps the shared
    // layout - no "public/0/<name>" path is ever buildable.
    // The empty return marks an invalid join so callers never operate on a
    // half-built path.
    if (userId <= 0 || bundleName.empty() || bundleName == "." || bundleName == ".." ||
        bundleName.find(ServiceConstants::PATH_SEPARATOR) != std::string::npos) {
        APP_LOGE("invalid segments for user bundle code path, userId: %{public}d bundleName:%{public}s",
            userId, bundleName.c_str());
        return "";
    }
    return std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        std::to_string(userId) + ServiceConstants::PATH_SEPARATOR + bundleName;
}

std::string BundleUtil::GetAppInstallPrefix(const std::string &filePath, bool rename)
{
    // get ${bundleName} and ${userId} from
    // /data/service/el1/public/bms/bundle_manager_service/app_install/${userId}/${bundleName}/${fileName}.hap
    // /data/service/el1/public/bms/bundle_manager_service/app_install/${userId}/app_clone/dataclone/
    // ${bundleName}/${fileName}.hap
    if (!rename) {
        return "";
    }
    std::string prefix = std::string(ServiceConstants::BUNDLE_MANAGER_SERVICE_PATH) +
        ServiceConstants::GALLERY_DOWNLOAD_PATH;
    if (filePath.find(prefix) != 0) {
        return "";
    }
    std::string tempStr = filePath.substr(prefix.length());
    auto pos = tempStr.rfind(ServiceConstants::PATH_SEPARATOR);
    if (pos == std::string::npos) {
        return "";
    }
    // ${userId}/${bundleName} or ${userId}/app_clone/dataclone/${bundleName}
    tempStr = tempStr.substr(0, pos);
    std::string installPrefix = GetRenameInstallPrefixTag(filePath);
    if (installPrefix.empty()) {
        return "";
    }
    pos = tempStr.find(ServiceConstants::PATH_SEPARATOR);
    if (pos == std::string::npos) {
        return "";
    }
    std::string userId = tempStr.substr(0, pos);
    if (installPrefix == APP_INSTALL_PREFIX && pos != tempStr.rfind(ServiceConstants::PATH_SEPARATOR)) {
        return "";
    }
    if (installPrefix == APP_CLONE_PREFIX) {
        // app_clone/dataclone/${bundleName}
        std::string clonePath = tempStr.substr(pos + 1);
        // app_clone/dataclone/
        std::string appClonePath = std::string(ServiceConstants::GALLERY_CLONE_PATH).substr(1) + DATA_CLONE_PATH;
        if (clonePath.find(appClonePath) != 0 || clonePath.size() <= appClonePath.size()) {
            return "";
        }
    }
    std::string bundleName = tempStr.substr(tempStr.rfind(ServiceConstants::PATH_SEPARATOR) + 1);
    if (bundleName.empty() || userId.empty()) {
        return "";
    }
    // +app_install+${bundleName}+${userId}+ or +app_clone+${bundleName}+${userId}+
    std::string newPrefix = installPrefix + bundleName + ServiceConstants::PLUS_SIGN + userId +
        ServiceConstants::PLUS_SIGN;
    APP_LOGI("newPrefix is %{public}s", newPrefix.c_str());
    return newPrefix;
}

void BundleUtil::RestoreAppInstallHaps()
{
    std::string securityPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::SECURITY_STREAM_INSTALL_PATH + ServiceConstants::PATH_SEPARATOR;
    DIR* dir = opendir(securityPath.c_str());
    if (dir == nullptr) {
        APP_LOGE("open security dir failed errno:%{public}d", errno);
        return;
    }
    struct dirent *entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        if (entry->d_type != DT_DIR) {
            continue;
        }
        std::string dirName = std::string(entry->d_name);
        if (dirName.find(APP_INSTALL_PREFIX) != 0 && dirName.find(APP_CLONE_PREFIX) != 0) {
            continue;
        }
        std::string restorePrefix = dirName.find(APP_CLONE_PREFIX) == 0 ? APP_CLONE_PREFIX : APP_INSTALL_PREFIX;
        // parse bundleName and userId from +app_install+${bundleName}+${userId}+${fileName}
        std::string temp = dirName.substr(restorePrefix.size());
        auto pos = temp.find(ServiceConstants::PLUS_SIGN);
        if (pos == std::string::npos) {
            continue;
        }
        std::string bundleName = temp.substr(0, pos);
        temp = temp.substr(pos + 1);
        pos = temp.find(ServiceConstants::PLUS_SIGN);
        if (pos == std::string::npos) {
            continue;
        }
        std::string userId = temp.substr(0, pos);
        RestoreHaps(securityPath + dirName + ServiceConstants::PATH_SEPARATOR, bundleName, userId);
    }
    closedir(dir);
}

void BundleUtil::RestoreHaps(const std::string &sourcePath, const std::string &bundleName, const std::string &userId)
{
    if (sourcePath.empty() || bundleName.empty() || userId.empty()) {
        return;
    }
    if (OHOS::IsEmptyFolder(sourcePath)) {
        return;
    }
    std::string destPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::GALLERY_DOWNLOAD_PATH +
        userId + ServiceConstants::PATH_SEPARATOR + bundleName + ServiceConstants::PATH_SEPARATOR;
    if (sourcePath.find(APP_CLONE_PREFIX) != std::string::npos) {
        destPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::GALLERY_DOWNLOAD_PATH +
            userId + ServiceConstants::GALLERY_CLONE_PATH + DATA_CLONE_PATH + bundleName +
            ServiceConstants::PATH_SEPARATOR;
    }
    struct stat buf = {};
    if (stat(destPath.c_str(), &buf) != 0 || !S_ISDIR(buf.st_mode)) {
        APP_LOGE("app install bundlename dir not exist");
        return;
    }
    DIR* dir = opendir(sourcePath.c_str());
    if (dir == nullptr) {
        APP_LOGE("open security dir failed errno:%{public}d", errno);
        return;
    }
    struct dirent *entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        std::string fileName = std::string(entry->d_name);
        std::string sourceFile = sourcePath + fileName;
        std::string destFile = destPath + fileName;
        APP_LOGI("restore file from %{public}s to %{public}s", sourceFile.c_str(), destFile.c_str());
        if (!RenameFile(sourceFile, destFile)) {
            APP_LOGE("restore file from %{public}s to %{public}s failed", sourceFile.c_str(), destFile.c_str());
        }
    }
    closedir(dir);
    if (OHOS::IsEmptyFolder(sourcePath)) {
        BundleUtil::DeleteDir(sourcePath);
    }
}

void BundleUtil::DeleteTempDirs(const std::vector<std::string> &tempDirs)
{
    for (const auto &tempDir : tempDirs) {
        APP_LOGD("the temp hap dir %{public}s needs to be deleted", tempDir.c_str());
        BundleUtil::DeleteDir(tempDir);
    }
}

std::vector<uint8_t> BundleUtil::GenerateRandomNumbers(uint8_t size, uint8_t lRange, uint8_t rRange)
{
    std::vector<uint8_t> rangeV;
    if (size == 0 || size > RANDOM_NUMBER_LENGTH) {
        return rangeV;
    }
    rangeV.resize(size);
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint8_t> distributionNum(lRange, rRange);

    std::generate(rangeV.begin(), rangeV.end(), [&]() { return distributionNum(gen); });
    return rangeV;
}

std::string BundleUtil::ExtractGroupIdByDevelopId(const std::string &developerId)
{
    std::string::size_type dot_position = developerId.find('.');
    if (dot_position == std::string::npos) {
        // If cannot find '.' , the input string is developerId, return developerId
        return developerId;
    }
    if (dot_position == 0) {
        // if'.' In the first place, then groupId is empty, return developerId
        return developerId.substr(1);
    }
    // If '.' If it is not the first place, there is a groupId, and the groupId is returned
    return developerId.substr(0, dot_position);
}

bool BundleUtil::IsValidIpcGroupId(const std::string &ipcGroupId)
{
    // Same convention as dataGroupId: non-empty teamId + exactly 4 decimal digits, total <= 1024.
    if (ipcGroupId.size() <= ServiceConstants::IPC_GROUP_ID_DIGIT_SUFFIX_LEN ||
        ipcGroupId.size() > ServiceConstants::IPC_GROUP_ID_MAX_LEN) {
        return false;
    }
    for (size_t i = ipcGroupId.size() - ServiceConstants::IPC_GROUP_ID_DIGIT_SUFFIX_LEN;
        i < ipcGroupId.size(); ++i) {
        if (!isdigit(static_cast<unsigned char>(ipcGroupId[i]))) {
            return false;
        }
    }
    return true;
}

bool BundleUtil::TryAddIpcGroupId(std::unordered_set<std::string> &groupIds, const std::string &ipcGroupId)
{
    if (!IsValidIpcGroupId(ipcGroupId)) {
        APP_LOGW("invalid ipcGroupId format %{private}s", ipcGroupId.c_str());
        return false;
    }
    if (groupIds.size() >= ServiceConstants::MAX_IPC_GROUP_IDS_COUNT &&
        groupIds.find(ipcGroupId) == groupIds.end()) {
        APP_LOGW("ipcGroupIds exceed max %{public}u", ServiceConstants::MAX_IPC_GROUP_IDS_COUNT);
        return false;
    }
    groupIds.insert(ipcGroupId);
    return true;
}

std::string BundleUtil::ToString(const std::vector<std::string> &vector)
{
    std::string ret;
    for (const std::string &item : vector) {
        ret.append(item).append(",");
    }
    return ret;
}

std::string BundleUtil::GetNoDisablingConfigPath()
{
#ifdef CONFIG_POLOCY_ENABLE
    char buf[MAX_PATH_LEN] = { 0 };
    char *configPath = GetOneCfgFile(NO_DISABLING_CONFIG_PATH, buf, MAX_PATH_LEN);
    if (configPath == nullptr || configPath[0] == '\0') {
        APP_LOGE("BundleUtil GetOneCfgFile failed");
        return NO_DISABLING_CONFIG_PATH_DEFAULT;
    }
    if (strlen(configPath) > MAX_PATH_LEN) {
        APP_LOGE("length exceeds");
        return NO_DISABLING_CONFIG_PATH_DEFAULT;
    }
    return configPath;
#else
    return NO_DISABLING_CONFIG_PATH_DEFAULT;
#endif
}

uint32_t BundleUtil::ExtractNumberFromString(nlohmann::json &jsonObject, const std::string &key)
{
    std::string str;
    if (jsonObject.find(key) == jsonObject.end()) {
        APP_LOGE("not find key");
        return ID_INVALID;
    }
    if (!jsonObject.at(key).is_string()) {
        APP_LOGE("key is not string");
        return ID_INVALID;
    }
    str = jsonObject.at(key).get<std::string>();
    if (str.empty() || str.length() > Constants::MAX_JSON_STRING_LENGTH) {
        APP_LOGE("exceeding the maximum string length");
        return ID_INVALID;
    }
    size_t index = str.find(COLON);
    if ((index == std::string::npos) || (index == str.length() - 1)) {
        APP_LOGE("not find colon or format error");
        return ID_INVALID;
    }
    std::string numberStr = str.substr(index + 1);
    if (numberStr.empty()) {
        APP_LOGE("number string is empty");
        return ID_INVALID;
    }
    uint32_t data = 0;
    if (!StrToUint32(numberStr, data)) {
        APP_LOGE("conversion failure");
        return ID_INVALID;
    }
    return data;
}

bool BundleUtil::StrToUint32(const std::string &str, uint32_t &value)
{
    if (str.empty() || !isdigit(str.front())) {
        APP_LOGE("str is empty!");
        return false;
    }
    char* end = nullptr;
    errno = 0;
    auto addr = str.c_str();
    auto result = strtoul(addr, &end, 10); /* 10 means decimal */
    if ((end == addr) || (end[0] != '\0') || (errno == ERANGE) ||
        (result > UINT32_MAX)) {
        APP_LOGE("the result was incorrect!");
        return false;
    }
    value = static_cast<uint32_t>(result);
    return true;
}

std::string BundleUtil::ExtractStringFromJson(nlohmann::json &jsonObject, const std::string &key)
{
    std::string str = DEFAULT_START_WINDOW_BACKGROUND_IMAGE_FIT_VALUE;
    if (jsonObject.find(key) == jsonObject.end()) {
        APP_LOGW("the default value is Cover");
        return str;
    }
    if (!jsonObject.at(key).is_string()) {
        APP_LOGE("key is not string");
        return str;
    }
    str = jsonObject.at(key).get<std::string>();
    if (str.empty() || str.length() > Constants::MAX_JSON_STRING_LENGTH) {
        APP_LOGE("exceeding the maximum string length");
        return DEFAULT_START_WINDOW_BACKGROUND_IMAGE_FIT_VALUE;
    }
    return str;
}

std::unordered_map<std::string, std::string> BundleUtil::ParseMapFromJson(const std::string &jsonStr)
{
    std::unordered_map<std::string, std::string> result;
    if (jsonStr.empty()) {
        APP_LOGD("jsonStr is empty");
        return result;
    }
    APP_LOGD("ParseMapFromJson from %{public}s", jsonStr.c_str());
    nlohmann::json jsonBuf = nlohmann::json::parse(jsonStr, nullptr, false, true);
    if (jsonBuf.is_discarded()) {
        APP_LOGE("json file discarded");
        return result;
    }
    if (!jsonBuf.is_object()) {
        APP_LOGE("jsonBuf is not object");
        return result;
    }
    for (const auto& [key, value] : jsonBuf.items()) {
        result[key] = value.is_string() ? value.get<std::string>() : value.dump();
    }
    return result;
}

bool BundleUtil::IsJsonNestedWithinDepth(const nlohmann::json &json, uint32_t maxDepth)
{
    // the root itself sits at depth 1
    if (maxDepth == 0) {
        return false;
    }
    if (!json.is_object() && !json.is_array()) {
        return true;
    }
    // one frame per open container (depth + cursor): the explicit stack stays
    // bounded by the nesting depth instead of the total node count, so
    // wide-but-flat hostile input cannot grow it unboundedly
    struct DepthFrame {
        uint32_t depth;
        nlohmann::json::const_iterator it;
        nlohmann::json::const_iterator end;
    };
    std::stack<DepthFrame> frames;
    frames.push({1, json.begin(), json.end()});
    while (!frames.empty()) {
        DepthFrame &frame = frames.top();
        if (frame.it == frame.end) {
            frames.pop();
            continue;
        }
        const nlohmann::json &child = *frame.it;
        ++frame.it;
        // every child sits one level below its parent, even a scalar leaf
        if (frame.depth + 1 > maxDepth) {
            return false;
        }
        if (child.is_object() || child.is_array()) {
            frames.push({frame.depth + 1, child.begin(), child.end()});
        }
    }
    return true;
}

bool BundleUtil::IsJsonNestedWithinDepth(const std::string &profile, uint32_t maxDepth)
{
    return IsJsonDepthAllowed(profile, maxDepth);
}

bool BundleUtil::IsJsonDumpWithinLength(const nlohmann::json &json, uint64_t maxLength)
{
    if (!IsJsonWithinDepthAndSizeLimit(json, JSON_MAX_NESTING_DEPTH, maxLength)) {
        return false;
    }
    return json.dump().size() <= maxLength;
}

void BundleUtil::SetBit(const uint8_t pos, uint8_t &num)
{
    num |= (1U << pos);
}
void BundleUtil::ResetBit(const uint8_t pos, uint8_t &num)
{
    num &= ~(1U << pos);
}

bool BundleUtil::GetBitValue(const uint8_t num, const uint8_t pos)
{
    return (num & (1U << pos)) != 0;
}

bool BundleUtil::CheckOrphanNodeUseRateIsSufficient()
{
    std::vector<int64_t> numbers;
    if (!GetOrphanNodes(PROC_FILE_PATH, numbers)) {
        APP_LOGW("GetOrphanNodes failed!");
        return true;
    }
    int64_t curOrphanNode = numbers[0];
    int64_t maxOrphanNode = numbers[1];
    APP_LOGD("orphan node %{public}lld, %{public}lld", static_cast<long long>(curOrphanNode),
        static_cast<long long>(maxOrphanNode));
    if (curOrphanNode >= maxOrphanNode || curOrphanNode < 0) {
        APP_LOGE("orphan node insuff %{public}lld, %{public}lld", static_cast<long long>(curOrphanNode),
            static_cast<long long>(maxOrphanNode));
        return false;
    }
    bool res = (static_cast<double>(curOrphanNode) / maxOrphanNode) < MAX_INSTALL_NEED_FDUSED_RATE;
    if (!res) {
        APP_LOGE("orphan node insuff %{public}lld, %{public}lld", static_cast<long long>(curOrphanNode),
            static_cast<long long>(maxOrphanNode));
    }
    return res;
}

bool BundleUtil::GetOrphanNodes(const std::string &sysFile, std::vector<int64_t> &numbers)
{
    std::ifstream file(sysFile);
    if (!file.is_open()) {
        APP_LOGW("proc file load failed!");
        return false;
    }
    std::string line;
    file.seekg(0, std::ios::end);
    int64_t size = file.tellg();
    if (size <= 0 || size > ONE_M) {
        APP_LOGE("file is empty or too big");
        file.close();
        return false;
    }
    file.seekg(0, std::ios::beg);
    if (getline(file, line)) {
        std::istringstream iss(line);
        int64_t num;
        while (iss >> num) {
            numbers.push_back(num);
        }
    }
    file.close();
    if (numbers.size() < ORPHAN_DATA_SIZE) {
        APP_LOGW("proc file data incorrect!");
        return false;
    }
    return true;
}

std::vector<std::string> BundleUtil::FileTypeNormalize(const std::string &fileType)
{
#ifdef BUNDLE_FRAMEWORK_UDMF_ENABLED
    if (fileType.empty()) {
        APP_LOGW("fileType is empty");
        return {};
    }
    if (BundleUtil::IsUtd(fileType)) {
        return {fileType};
    }
    if (fileType[0] == '.') {
        std::vector<std::string> utdVector;
        if (!MimeTypeMgr::GetUtdVectorByUri(fileType, utdVector)) {
            APP_LOGW("GetUtdVectorByUri failed");
            return {};
        } else {
            return utdVector;
        }
    } else {
        return BundleUtil::GetUtdVectorByMimeType(fileType);
    }
#else
    APP_LOGI("UDMF not support");
    return {};
#endif
}

static bool ExtractAppEntries(unzFile zipFile, uint64_t entryCount, const AppExtractionPaths &paths,
    PackageCheckMode mode, ErrCode *sizeError)
{
    const int64_t packageLimit = GetPackageSizeLimit(mode);
    const uint64_t maxChildSize = static_cast<uint64_t>(packageLimit);
    for (uint64_t i = 0; i < entryCount; i++) {
        char filename[ZIP_MAX_PATH] = {};
        unz_file_info64 fileInfo = {};
        if (unzGetCurrentFileInfo64(zipFile, &fileInfo, filename, sizeof(filename) - 1, nullptr, 0, nullptr, 0) !=
            UNZ_OK) {
            APP_LOGE("Failed to get file info");
            return false;
        }

        const bool isPackage = BundleUtil::CheckFileType(filename, ServiceConstants::INSTALL_FILE_SUFFIX) ||
            BundleUtil::CheckFileType(filename, ServiceConstants::HSP_FILE_SUFFIX);
        if (isPackage && fileInfo.uncompressed_size > maxChildSize) {
            APP_LOGE("APP child package size exceeds limit");
            if (sizeError != nullptr) {
                *sizeError = ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE;
            }
            return false;
        }

        if (!ExtractFileFromZip(zipFile, paths.outFilePath, filename, paths.filePaths, paths.filterSuffixes)) {
            return false;
        }

        if ((i + 1) < entryCount) {
            if (unzGoToNextFile(zipFile) != UNZ_OK) {
                APP_LOGE("Failed to go to next file");
                return false;
            }
        }
    }
    return true;
}

bool BundleUtil::DecompressToFile(const std::string &zipFilePath, const std::string &outFilePath,
    std::vector<std::string> &filePaths, const std::vector<std::string> &filterSuffixes, PackageCheckMode mode,
    ErrCode *sizeError)
{
    mode_t rootMode = 0777;
    struct stat st;
    if (stat(outFilePath.c_str(), &st) != 0) {
        if (mkdir(outFilePath.c_str(), rootMode) != 0) {
            APP_LOGE("Failed to create directory: %{public}s", outFilePath.c_str());
            return false;
        }
    }

    unzFile zipFile = unzOpen64(zipFilePath.c_str());
    if (!zipFile) {
        APP_LOGE("Failed to open zip file: %{public}s", zipFilePath.c_str());
        return false;
    }

    ScopeGuard zipGuard([&zipFile]() {
        unzClose(zipFile);
    });

    unz_global_info64 globalInfo = {};
    if (unzGetGlobalInfo64(zipFile, &globalInfo) != UNZ_OK) {
        APP_LOGE("Failed to get global info from zip file: %{public}s", zipFilePath.c_str());
        return false;
    }

    int64_t appSize = 0;
    const bool isLargeApp = BundleUtil::GetInstallPackageSize(zipFilePath, appSize) == ERR_OK &&
        BundleUtil::IsLargeInstallPackage(appSize);
    if (mode == PackageCheckMode::INSTALL && isLargeApp) {
        ErrCode result = CheckAppPackageSizeBeforeExtract(zipFile, globalInfo.number_entry, zipFilePath, outFilePath,
            mode);
        if (result != ERR_OK) {
            if (sizeError != nullptr) {
                *sizeError = result;
            }
            return false;
        }
    }
    if (globalInfo.number_entry > 0 && unzGoToFirstFile(zipFile) != UNZ_OK) {
        APP_LOGE("Failed to reset zip entry position");
        return false;
    }

    const AppExtractionPaths paths {outFilePath, filePaths, filterSuffixes};
    return ExtractAppEntries(zipFile, globalInfo.number_entry, paths, mode, sizeError);
}

ErrCode BundleUtil::GetEnterpriseReSignatureCert(int32_t userId, std::vector<std::string> &certificateAlias)
{
    std::string path = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::ENTERPRISE_CERT_PATH +
        std::to_string(userId);
    DIR *dir = opendir(path.c_str());
    if (dir == nullptr) {
        if (errno == ENOENT) {
            APP_LOGI("dir not exist");
            return ERR_OK;
        }
        APP_LOGE("fail to opendir:%{public}s, errno:%{public}d", path.c_str(), errno);
        return ERR_APPEXECFWK_ENTERPRISE_CERT_OPEN_DIR_FAILED;
    }
    struct dirent *ptr = nullptr;
    while ((ptr = readdir(dir)) != nullptr) {
        if (ptr->d_type == DT_REG) {
            if (strcmp(ptr->d_name, ".") == 0 || strcmp(ptr->d_name, "..") == 0) {
                continue;
            }
            std::string fileName(ptr->d_name);
            if (EndWith(fileName, ServiceConstants::CER_SUFFIX)) {
                certificateAlias.emplace_back(fileName);
            }
        }
    }
    closedir(dir);
    APP_LOGI("re sign cert size:%{public}zu", certificateAlias.size());
    return ERR_OK;
}

std::vector<std::string> BundleUtil::GetPathsToSetContext(const std::string &bundleName,
    int32_t userId, int32_t appIndex)
{
    std::vector<std::string> paths;
    std::string dataDirName = bundleName;
    if (appIndex == 0) {
        paths.emplace_back(std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName);
    } else {
        dataDirName = BundleCloneCommonHelper::GetCloneDataDir(bundleName, appIndex);
    }
    for (const auto &el : ServiceConstants::FULL_BUNDLE_EL) {
        paths.emplace_back(std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + el +
            ServiceConstants::PATH_SEPARATOR + std::to_string(userId) + ServiceConstants::BASE + dataDirName);
        paths.emplace_back(std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + el +
            ServiceConstants::PATH_SEPARATOR + std::to_string(userId) + ServiceConstants::DATABASE + dataDirName);
    }
    return paths;
}

bool BundleUtil::IsExecutableBinaryFile(const std::string &filePath)
{
    FILE *fp = fopen(filePath.c_str(), "rb");
    if (fp == nullptr) {
        APP_LOGD("Failed to open file: %{private}s", filePath.c_str());
        return false;
    }
    char buff[EI_NIDENT];
    size_t readLen = fread(buff, sizeof(char), EI_NIDENT, fp);
    if (readLen != EI_NIDENT) {
        APP_LOGD("Failed to read ELF ident: %{private}s", filePath.c_str());
        (void)fclose(fp);
        return false;
    }
    if (memcmp(buff, ELFMAG, SELFMAG) != 0) {
        APP_LOGD("Not an ELF file: %{private}s", filePath.c_str());
        (void)fclose(fp);
        return false;
    }
    uint8_t elfClass = static_cast<uint8_t>(buff[EI_CLASS]);
    if (elfClass != ELFCLASS32 && elfClass != ELFCLASS64) {
        APP_LOGD("Unknown ELF class: %{public}d for file: %{private}s", elfClass, filePath.c_str());
        (void)fclose(fp);
        return false;
    }
    int ret = fseek(fp, 0, SEEK_SET);
    if (ret != 0) {
        APP_LOGD("Failed to seek file: %{private}s", filePath.c_str());
        (void)fclose(fp);
        return false;
    }
    bool isExec = false;
    if (elfClass == ELFCLASS32) {
        Elf32_Ehdr ehdr = {};
        readLen = fread(&ehdr, sizeof(Elf32_Ehdr), 1, fp);
        if (readLen != 1) {
            APP_LOGD("Failed to read ELF32 header: %{private}s", filePath.c_str());
            (void)fclose(fp);
            return false;
        }
        isExec = (ehdr.e_type == ET_DYN && ehdr.e_entry != 0) || (ehdr.e_type == ET_EXEC);
        APP_LOGD("ELF32 file %{private}s isExec: %{public}d", filePath.c_str(), isExec);
    } else {
        Elf64_Ehdr ehdr = {};
        readLen = fread(&ehdr, sizeof(Elf64_Ehdr), 1, fp);
        if (readLen != 1) {
            APP_LOGD("Failed to read ELF64 header: %{private}s", filePath.c_str());
            (void)fclose(fp);
            return false;
        }
        isExec = (ehdr.e_type == ET_DYN && ehdr.e_entry != 0) || (ehdr.e_type == ET_EXEC);
        APP_LOGD("ELF64 file %{private}s isExec: %{public}d", filePath.c_str(), isExec);
    }
    (void)fclose(fp);
    return isExec;
}

bool BundleUtil::IsVmEnabled()
{
    bool isEnableHmos = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, false);
    bool isEnableFusion = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_FUSION, false);
    bool isEnableVm = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_VM, false);
    APP_LOGD("Get system parameter isEnableHmos: %{public}d, isEnableFusion: %{public}d, isEnableVm: %{public}d",
        isEnableHmos, isEnableFusion, isEnableVm);
    if (isEnableHmos || isEnableFusion || isEnableVm) {
        return true;
    }
    return false;
}

#ifdef GLOBAL_RESMGR_ENABLE
Global::Resource::DeviceType BundleUtil::ConvertDeviceTypeStr(const std::string &deviceTypeStr)
{
    if (deviceTypeStr == Global::Resource::DEFAULT_STR || deviceTypeStr == Global::Resource::PHONE_STR) {
        return Global::Resource::DeviceType::DEVICE_PHONE;
    }
    if (deviceTypeStr == Global::Resource::TABLET_STR) {
        return Global::Resource::DeviceType::DEVICE_TABLET;
    }
    if (deviceTypeStr == Global::Resource::CAR_STR) {
        return Global::Resource::DeviceType::DEVICE_CAR;
    }
    if (deviceTypeStr == Global::Resource::PAD_STR) {
        return Global::Resource::DeviceType::DEVICE_PAD;
    }
    if (deviceTypeStr == Global::Resource::TV_STR) {
        return Global::Resource::DeviceType::DEVICE_TV;
    }
    if (deviceTypeStr == Global::Resource::WEARABLE_STR) {
        return Global::Resource::DeviceType::DEVICE_WEARABLE;
    }
    if (deviceTypeStr == Global::Resource::TWOINONE_STR) {
        return Global::Resource::DeviceType::DEVICE_TWOINONE;
    }
    APP_LOGW("unknown device type, keep NOT_SET, value:%{public}s", deviceTypeStr.c_str());
    return Global::Resource::DeviceType::DEVICE_NOT_SET;
}

Global::Resource::DeviceType BundleUtil::GetDeviceType()
{
    // Cached once per process: the product device type does not change at
    // runtime, and icon/label parsing creates resource managers at a high
    // frequency — one system parameter read serves all callers.
    static Global::Resource::DeviceType deviceType =
        ConvertDeviceTypeStr(OHOS::system::GetParameter(DEVICE_TYPE_PARAM, DEVICE_TYPE_DEFAULT));
    return deviceType;
}
#endif

#if defined(CODE_ENCRYPTION_ENABLE)
bool BundleUtil::OpenEncryptionHandle()
{
    std::lock_guard<std::mutex> lock(encryptionMutex_);
    if (encryptionHandle_ != nullptr && checkSoEncryptedFunc_ != nullptr) {
        return true;
    }

    encryptionHandle_ = dlopen(LIB64_CODE_CRYPTO_SO_PATH, RTLD_NOW | RTLD_GLOBAL);
    if (encryptionHandle_ == nullptr) {
        APP_LOGW("open encrypt lib64 failed %{public}s", dlerror());
        encryptionHandle_ = dlopen(LIB_CODE_CRYPTO_SO_PATH, RTLD_NOW | RTLD_GLOBAL);
    }
    if (encryptionHandle_ == nullptr) {
        APP_LOGE("open encrypt lib failed %{public}s", dlerror());
        return false;
    }
    checkSoEncryptedFunc_ =
        reinterpret_cast<CheckSoEncryptedFunc>(dlsym(encryptionHandle_, CHECK_SO_ENCRYPTED_FUNCTION_NAME));
    if (checkSoEncryptedFunc_ == nullptr) {
        APP_LOGE("dlsym encrypt err:%{public}s", dlerror());
        dlclose(encryptionHandle_);
        encryptionHandle_ = nullptr;
        return false;
    }
    return true;
}

bool BundleUtil::CallSoEncryptedFunc(const std::string &hapPath, bool &isSoEncrypted)
{
    if (!OpenEncryptionHandle()) {
        APP_LOGE("OpenEncryptionHandle error");
    }

    if (!checkSoEncryptedFunc_) {
        APP_LOGE("checkSoEncryptedFunc_ null");
        return false;
    }

    int32_t funcCallRes = checkSoEncryptedFunc_(hapPath, isSoEncrypted);
    if (funcCallRes != 0) {
        APP_LOGE("checkSoEncryptedFunc_ error:%{public}d hapPath:%{public}s", funcCallRes, hapPath.c_str());
        return false;
    }
    return true;
}
#endif

bool BundleUtil::IsSoSupportFakeDecompression(const std::string &bundleName, const bool isKeepAlive,
    const std::string &hapPath, const bool hasBuildHash)
{
    if (!FakeDecompressionCommonCheck(bundleName, isKeepAlive, hapPath, hasBuildHash)) {
        return false;
    }
#if defined(CODE_ENCRYPTION_ENABLE)
    bool isSoEncrypted = false;
    if (!CallSoEncryptedFunc(hapPath, isSoEncrypted)) {
        APP_LOGE("CallSoEncryptedFunc error");
        return false;
    }

    if (isSoEncrypted) {
        APP_LOGI("so encrypted hapPath:%{public}s", hapPath.c_str());
        return false;
    }
    return true;
#else
    return false;
#endif
}

bool BundleUtil::IsResFileSupportFakeDecompression(const std::string &bundleName, const bool isKeepAlive,
    const std::string &hapPath, const bool hasBuildHash)
{
    return FakeDecompressionCommonCheck(bundleName, isKeepAlive, hapPath, hasBuildHash);
}
bool BundleUtil::FakeDecompressionCommonCheck(const std::string &bundleName, const bool isKeepAlive,
    const std::string &hapPath, const bool hasBuildHash)
{
    APP_LOGD("FakeDecompressionCommonCheck bundleName:%{public}s isKeepAlive:%{public}d hapPath:%{public}s "
             "hasBuildHash:%{public}d",
             bundleName.c_str(),
             isKeepAlive,
             hapPath.c_str(),
             hasBuildHash);
    if (bundleName.empty() || hapPath.empty()) {
        APP_LOGD("param invalid");
        return false;
    }
    if (!FileManagement::Decompress::GetSystemFeature()) {
        APP_LOGD("device not support FakeDecompression");
        return false;
    }
    if (!FileManagement::Decompress::CheckBundleSupported(bundleName, isKeepAlive, hapPath, hasBuildHash)) {
        APP_LOGI("not support FakeDecompression:%{public}s %{public}d %{public}d",
                 bundleName.c_str(),
                 isKeepAlive,
                 hasBuildHash);
        return false;
    }
    return true;
}

void BundleUtil::BundleInstallFinished(const std::string &bundleName)
{
    InstalldClient::GetInstance()->BundleInstallFinished(bundleName);
}
}  // namespace AppExecFwk
}  // namespace OHOS
