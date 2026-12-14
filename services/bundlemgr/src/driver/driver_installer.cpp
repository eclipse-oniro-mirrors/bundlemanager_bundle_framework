/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#include "driver_installer.h"

#include <dlfcn.h>

#include <mutex>

#include "base_bundle_installer.h"
#include "bundle_install_checker.h"
#include "bundle_service_constants.h"
#include "installd_client.h"
#include "ipc/extract_param.h"
#include "parameters.h"
#include "appexecfwk_errors.h"

extern "C" {
typedef struct PrintDriverInfo {
    const char *bundleName;
    const char *appIdentifier;
    const char *versionName;
    uint32_t versionCode;
    const char *const *permissions;
    uint32_t permissionCount;
} PrintDriverInfo;
}

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr const char* PREFIX_RESOURCE_RAWFILE_PATH = "/resources/rawfile/";
constexpr const char* EXTERNAL_DRIVER_SOURCE = "externalDriverSource";
const std::vector<std::string> DRIVER_PROPERTIES {
    "cupsFilter", "cupsBackend", "cupsPpd", "saneConfig", "saneBackend", EXTERNAL_DRIVER_SOURCE
};
constexpr const char* PARAM_EXTERNAL_DRIVER_INSTALL_ENABLE =
    "const.enterprise.external_device.post_install.driver.enable";
constexpr const char* PRINT_DRIVER_CHECK_SO_PATH = "/system/lib64/platformsdk/libprint_driver_install_check.z.so";
constexpr const char* SYMBOL_PRINT_DRIVER_CHECK = "IsInstallAllowedByPrint";

// Result values from print side: >= 0 means allowed (0: allow by acl, 1: allow by policy), < 0 means denied.
using PrintDriverCheckFunc = int32_t (*)(const PrintDriverInfo *);

void *OpenPrintDriverCheckHandle()
{
    void *handle = dlopen(PRINT_DRIVER_CHECK_SO_PATH, RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
        APP_LOGE("dlopen %{public}s failed: %{public}s", PRINT_DRIVER_CHECK_SO_PATH, dlerror());
        return nullptr;
    }
    return handle;
}

PrintDriverCheckFunc LoadPrintDriverCheckFunc(void *handle)
{
    if (handle == nullptr) {
        return nullptr;
    }
    auto func = reinterpret_cast<PrintDriverCheckFunc>(dlsym(handle, SYMBOL_PRINT_DRIVER_CHECK));
    if (func == nullptr) {
        APP_LOGE("dlsym %{public}s failed: %{public}s", SYMBOL_PRINT_DRIVER_CHECK, dlerror());
        return nullptr;
    }
    return func;
}
}  // namespace

DriverInstaller::~DriverInstaller()
{
    if (printDriverCheckHandle_ != nullptr) {
        dlclose(printDriverCheckHandle_);
        printDriverCheckHandle_ = nullptr;
    }
}

ErrCode DriverInstaller::CheckDriverInstallAllowedByPrint(const InnerBundleInfo &info) const
{
    if (printDriverCheckHandle_ == nullptr) {
        printDriverCheckHandle_ = OpenPrintDriverCheckHandle();
    }
    auto checkFunc = LoadPrintDriverCheckFunc(printDriverCheckHandle_);
    if (checkFunc == nullptr) {
        APP_LOGW("print driver install check unavailable, bundle=%{public}s allowed by default",
            info.GetBundleName().c_str());
        return ERR_OK;
    }

    std::string bundleName = info.GetBundleName();
    std::string versionName = info.GetVersionName();
    std::string appIdentifier = info.GetAppIdentifier();
    uint32_t versionCode = info.GetVersionCode();
    std::vector<RequestPermission> requestPermissions = info.GetAllRequestPermissions();
    std::vector<const char *> permissionPtrs;
    permissionPtrs.reserve(requestPermissions.size());
    for (const auto &permission : requestPermissions) {
        permissionPtrs.emplace_back(permission.name.c_str());
    }

    PrintDriverInfo driverInfo = {
        bundleName.c_str(), appIdentifier.c_str(), versionName.c_str(), versionCode, permissionPtrs.data(),
        static_cast<uint32_t>(permissionPtrs.size())
    };
    int32_t result = checkFunc(&driverInfo);
    if (result < 0) {
        APP_LOGE("driver install check by print failed, bundle=%{public}s, result=%{public}d",
            bundleName.c_str(), result);
        return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
    }
    return ERR_OK;
}

ErrCode DriverInstaller::CopyAllDriverFile(const std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    const InnerBundleInfo &oldInfo) const
{
    ErrCode result = ERR_OK;
    for (const auto &info : newInfos) {
        bool isModuleExisted = oldInfo.FindModule(info.second.GetCurrentModulePackage());
        result = CopyDriverSoFile(info.second, info.first, isModuleExisted);
        CHECK_RESULT(result, "copy all driver files failed due to error %{public}d");
    }

    RemoveAndReNameDriverFile(newInfos, oldInfo);
    return result;
}

ErrCode DriverInstaller::CopyDriverSoFile(const InnerBundleInfo &info, const std::string &srcPath,
    bool isModuleExisted) const
{
    APP_LOGD("begin");
    auto extensionAbilityInfos = info.GetInnerExtensionInfos();
    // key is the orignial dir in hap of driver so file
    // value is the destination dir of driver so file
    std::unordered_multimap<std::string, std::string> libsDirMap;
    std::unordered_multimap<std::string, std::string> rawfileDirMap;
    // 1. filter driver so files
    ErrCode result = ERR_OK;
    for (const auto &extAbilityInfo : extensionAbilityInfos) {
        if (extAbilityInfo.second.type != ExtensionAbilityType::DRIVER) {
            continue;
        }
        if (driverInstallExtHandler_ == nullptr) {
            driverInstallExtHandler_ = std::make_shared<DriverInstallExtHandler>();
        }
        auto &metadata = extAbilityInfo.second.metadata;
        auto filterFunc = [this, &result, &info, &libsDirMap, &rawfileDirMap, &isModuleExisted](const Metadata &meta) {
            if (meta.name == EXTERNAL_DRIVER_SOURCE) {
                return HandleExternalDriverSource(info, meta, rawfileDirMap, isModuleExisted, result);
            }
            result = FilterDriverSoFile(info, meta, libsDirMap, isModuleExisted);
            return result != ERR_OK;
        };
        std::any_of(metadata.begin(), metadata.end(), filterFunc);
        CHECK_RESULT(result, "driver so path is invalid, error is %{public}d");
    }
    if (libsDirMap.empty() && rawfileDirMap.empty()) {
        APP_LOGD("no driver so file needs to be cpoied");
        return ERR_OK;
    }

    if (IsPrintOrScanDriver(info)) {
        ErrCode checkResult = CheckDriverInstallAllowedByPrint(info);
        CHECK_RESULT(checkResult, "driver install check by print failed due to error %{public}d");
    }

    if (!libsDirMap.empty()) {
        std::string cpuAbi = "";
        std::string nativeLibraryPath = "";
        info.FetchNativeSoAttrs(info.GetCurrentModulePackage(), cpuAbi, nativeLibraryPath);
        std::string realSoDir;
        realSoDir.append(Constants::BUNDLE_CODE_DIR).append(ServiceConstants::PATH_SEPARATOR)
            .append(info.GetBundleName()).append(ServiceConstants::PATH_SEPARATOR)
            .append(nativeLibraryPath);
        ErrCode ret = InstalldClient::GetInstance()->ExtractDriverSoFiles(realSoDir, libsDirMap);
        if (ret != ERR_OK) {
            APP_LOGE("ExtractDriverSoFiles failed due to error %{public}d", ret);
            return ret;
        }
    }
    // extract /resources/rawfile/ driver files from HAP (new path)
    ErrCode ret = ExtractDriverRawFiles(info, rawfileDirMap);
    CHECK_RESULT(ret, "extract driver raw files failed due to error %{public}d");
    return ERR_OK;
}

ErrCode DriverInstaller::ExtractDriverRawFiles(const InnerBundleInfo &info,
    const std::unordered_multimap<std::string, std::string> &rawfileDirMap) const
{
    APP_LOGD("begin");
    if (rawfileDirMap.empty()) {
        APP_LOGD("no rawfile driver file needs to be extracted");
        return ERR_OK;
    }
    std::string hapPath = info.GetModuleHapPath(info.GetCurrentModulePackage());
    if (hapPath.empty()) {
        APP_LOGE("hap path is empty for rawfile driver extraction");
        return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
    }
    ExtractParam extractParam;
    extractParam.srcPath = hapPath;
    extractParam.extractFileType = ExtractFileType::RESOURCE;
    ErrCode ret = InstalldClient::GetInstance()->ExtractDriverKoFiles(extractParam, rawfileDirMap);
    if (ret != ERR_OK) {
        APP_LOGE("ExtractDriverKoFiles failed due to error %{public}d", ret);
    }
    return ret;
}

bool DriverInstaller::HandleExternalDriverSource(const InnerBundleInfo &info, const Metadata &meta,
    std::unordered_multimap<std::string, std::string> &dirMap, bool isModuleExisted, ErrCode &result) const
{
    const bool enabledByCcm = OHOS::system::GetBoolParameter(PARAM_EXTERNAL_DRIVER_INSTALL_ENABLE, false);
    if (!enabledByCcm) {
        APP_LOGI("external driver install disable");
        return true;
    }
    result = FilterDriverKoFile(info, meta, dirMap, isModuleExisted);
    return result != ERR_OK;
}

ErrCode DriverInstaller::FilterDriverKoFile(const InnerBundleInfo &info, const Metadata &meta,
    std::unordered_multimap<std::string, std::string> &dirMap, bool isModuleExisted) const
{
    APP_LOGD("begin");
    // check dir and obtain name of the file which needs to be copied
    std::string originalDir = meta.resource;
    std::string destinedDir =
        std::string(ServiceConstants::SYSTEM_SERVICE_DIR) + ServiceConstants::DRIVER_KO_DEST_DIR;
    if (originalDir.find(ServiceConstants::RELATIVE_PATH) != std::string::npos) {
        APP_LOGW("metadata resource %{public}s cannot support path", originalDir.c_str());
        return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
    }
    const auto &moduleName = info.GetModuleName(info.GetCurrentModulePackage());
    destinedDir = CreateDriverKoDestinedDir(info.GetBundleName(), moduleName, originalDir, destinedDir,
        isModuleExisted);
    if (destinedDir.empty()) {
        APP_LOGW("CreateDriverKoDestinedDir error");
        return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
    }
    APP_LOGD("metadata destined dir is %{public}s", destinedDir.c_str());
    dirMap.emplace(originalDir, destinedDir);
    return ERR_OK;
}

ErrCode DriverInstaller::FilterDriverSoFile(const InnerBundleInfo &info, const Metadata &meta,
    std::unordered_multimap<std::string, std::string> &dirMap, bool isModuleExisted) const
{
    APP_LOGD("begin");
    // find driver metadata name in driver properties
    if (std::find(DRIVER_PROPERTIES.cbegin(), DRIVER_PROPERTIES.cend(), meta.name) ==
        DRIVER_PROPERTIES.cend()) {
        APP_LOGD("metadata name %{public}s is not existed in driver properties", meta.name.c_str());
        return ERR_OK;
    }

    // check dir and obtain name of the file which needs to be copied
    std::string originalDir = meta.resource;
    std::string destinedDir = meta.value;
    if (originalDir.find(ServiceConstants::RELATIVE_PATH) != std::string::npos ||
        destinedDir.find(ServiceConstants::RELATIVE_PATH) != std::string::npos) {
        APP_LOGW("metadata value %{public}s, resource %{public}s cannot support path",
            destinedDir.c_str(), originalDir.c_str());
        return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
    }

    // create destined dir of driver files
    std::vector<std::string> originalDirVec;
    SplitStr(originalDir, ServiceConstants::PATH_SEPARATOR, originalDirVec, false, false);
    if (originalDirVec.empty()) {
        APP_LOGW("original dir is invalid");
        return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
    }
    auto fileName = originalDirVec.back();
    APP_LOGD("fileName is %{public}s", fileName.c_str());
    const auto &moduleName = info.GetModuleName(info.GetCurrentModulePackage());
    destinedDir = CreateDriverSoDestinedDir(info.GetBundleName(), moduleName, fileName, destinedDir, isModuleExisted);
    APP_LOGD("metadata destined dir is %{public}s", destinedDir.c_str());
    dirMap.emplace(originalDir, destinedDir);
    return ERR_OK;
}

void DriverInstaller::RemoveAndReNameDriverFile(const std::unordered_map<std::string, InnerBundleInfo> &newInfos,
    const InnerBundleInfo &oldInfo) const
{
    for (const auto &info : newInfos) {
        std::string packageName = info.second.GetCurrentModulePackage();
        if (!oldInfo.FindModule(packageName)) {
            continue;
        }
        RemoveDriverSoFile(oldInfo, info.second.GetModuleName(packageName), false);
        RenameDriverFile(info.second);
    }
}

void DriverInstaller::RemoveDriverSoFile(const InnerBundleInfo &info, const std::string &moduleName,
    bool isModuleExisted) const
{
    APP_LOGD("begin");
    auto extensionAbilityInfos = info.GetInnerExtensionInfos();
    for (const auto &extAbilityInfo : extensionAbilityInfos) {
        // find module name from the extAbilityInfo
        std::string extModuleName = extAbilityInfo.second.moduleName;
        APP_LOGD("extModuleName is %{public}s", extModuleName.c_str());
        if ((!moduleName.empty() && moduleName.compare(extModuleName) != 0) ||
            (extAbilityInfo.second.type != ExtensionAbilityType::DRIVER)) {
            APP_LOGD("no driver extension(%{public}d) or moduleName(%{public}s) is not matched",
                static_cast<int32_t>(extAbilityInfo.second.type), moduleName.c_str());
            continue;
        }
        if (driverInstallExtHandler_ == nullptr) {
            driverInstallExtHandler_ = std::make_shared<DriverInstallExtHandler>();
        }
        const auto &metadata = extAbilityInfo.second.metadata;
        for (const auto &meta : metadata) {
            if (std::find(DRIVER_PROPERTIES.cbegin(), DRIVER_PROPERTIES.cend(), meta.name) ==
                DRIVER_PROPERTIES.cend()) {
                APP_LOGD("metadata name %{public}s is not existed in driver properties", meta.name.c_str());
                continue;
            }

            if (!RemoveDriverFile(info, extModuleName, meta, isModuleExisted)) {
                return;
            }
        }
    }
    APP_LOGD("end");
}

bool DriverInstaller::RemoveDriverFile(const InnerBundleInfo &info, const std::string &moduleName,
    const Metadata &meta, bool isModuleExisted) const
{
    if (meta.name == EXTERNAL_DRIVER_SOURCE) {
        std::string metaDestDir =
            std::string(ServiceConstants::SYSTEM_SERVICE_DIR) + ServiceConstants::DRIVER_KO_DEST_DIR;
        std::string destinedDir = CreateDriverKoDestinedDir(info.GetBundleName(), moduleName, meta.resource,
            metaDestDir, isModuleExisted);
        APP_LOGD("Remove driver so file path is %{public}s", destinedDir.c_str());
        if (!destinedDir.empty()) {
            InstalldClient::GetInstance()->RemoveDir(
                destinedDir, BundleDirScene::REMOVE_SYSTEM_SERVICE_DIR);
        }
        return true;
    }
    std::vector<std::string> originalDirVec;
    SplitStr(meta.resource, ServiceConstants::PATH_SEPARATOR, originalDirVec, false, false);
    if (originalDirVec.empty()) {
        APP_LOGW("invalid metadata resource %{public}s", meta.resource.c_str());
        return false;
    }
    auto fileName = originalDirVec.back();
    APP_LOGD("fileName is %{public}s", fileName.c_str());
    std::string destinedDir = CreateDriverSoDestinedDir(info.GetBundleName(), moduleName, fileName,
        meta.value, isModuleExisted);
    APP_LOGD("Remove driver so file path is %{public}s", destinedDir.c_str());
    if (!destinedDir.empty()) {
        std::string systemServiceDir = ServiceConstants::SYSTEM_SERVICE_DIR;
        InstalldClient::GetInstance()->RemoveDir(
            systemServiceDir + destinedDir, BundleDirScene::REMOVE_SYSTEM_SERVICE_DIR);
    }
    return true;
}

std::string DriverInstaller::CreateDriverKoDestinedDir(const std::string &bundleName, const std::string &moduleName,
    const std::string &originalDir, const std::string &destinedDir, bool isModuleExisted) const
{
    APP_LOGD("bundleName is %{public}s, moduleName is %{public}s, fileName is %{public}s, destinedDir is %{public}s",
        bundleName.c_str(), moduleName.c_str(), originalDir.c_str(), destinedDir.c_str());
    if (bundleName.empty() || moduleName.empty() || originalDir.empty() || destinedDir.empty()) {
        APP_LOGW("parameters are invalid");
        return "";
    }
    if (destinedDir.find("..") != std::string::npos) {
        APP_LOGW("destinedDir %{public}s invalid", destinedDir.c_str());
        return "";
    }
    std::string resStr = destinedDir;
    if (resStr.back() != ServiceConstants::PATH_SEPARATOR[0]) {
        resStr += ServiceConstants::PATH_SEPARATOR;
    }
    if (isModuleExisted) {
        resStr.append(ServiceConstants::TEMP_FILE_PREFIX);
    }
    std::string fileName = ConvertResfilePath(originalDir);
    if (fileName.empty()) {
        APP_LOGW("originalDir %{public}s invalid", originalDir.c_str());
        return "";
    }
    resStr.append(bundleName).append(ServiceConstants::DRIVER_FILE_NAME_SEPARATOR).append(moduleName)
        .append(ServiceConstants::DRIVER_FILE_NAME_SEPARATOR).append(fileName);
    if (resStr.size() > ServiceConstants::MAX_DRIVER_FILE_NAME_LENGTH) {
        APP_LOGE("file name %{public}s length invalid", resStr.c_str());
        return "";
    }
    return resStr;
}

std::string DriverInstaller::CreateDriverSoDestinedDir(const std::string &bundleName, const std::string &moduleName,
    const std::string &fileName, const std::string &destinedDir, bool isModuleExisted) const
{
    APP_LOGD("bundleName is %{public}s, moduleName is %{public}s, fileName is %{public}s, destinedDir is %{public}s",
        bundleName.c_str(), moduleName.c_str(), fileName.c_str(), destinedDir.c_str());
    if (bundleName.empty() || moduleName.empty() || fileName.empty() || destinedDir.empty()) {
        APP_LOGW("parameters are invalid");
        return "";
    }
    if (destinedDir.find("..") != std::string::npos) {
        APP_LOGW("destinedDir %{public}s invalid", destinedDir.c_str());
        return "";
    }
    std::string resStr = destinedDir;
    if (driverInstallExtHandler_ != nullptr) {
        driverInstallExtHandler_->RedirectDriverInstallExtPath(resStr);
    }
    if (resStr.back() != ServiceConstants::PATH_SEPARATOR[0]) {
        resStr += ServiceConstants::PATH_SEPARATOR;
    }
    if (isModuleExisted) {
        resStr.append(ServiceConstants::TEMP_FILE_PREFIX);
    }
    resStr.append(bundleName).append(Constants::FILE_UNDERLINE).append(moduleName)
        .append(Constants::FILE_UNDERLINE).append(fileName);
    return resStr;
}

bool DriverInstaller::IsValidDriverDestinedDir(const std::string &destinedDir) const
{
    // the checks of destinedDir in CreateDriverSoDestinedDir. They are done on the metadata value before the
    // driver install ext handler redirects it.
    return !destinedDir.empty() && destinedDir.find("..") == std::string::npos;
}

std::string DriverInstaller::ConvertResfilePath(const std::string &originalDir) const
{
    APP_LOGD("originalDir is %{public}s", originalDir.c_str());
    if (!BundleUtil::StartWith(originalDir, PREFIX_RESOURCE_RAWFILE_PATH)
        || !BundleUtil::EndWith(originalDir, ".ko")) {
        APP_LOGE("originalDir %{public}s invalid", originalDir.c_str());
        return "";
    }
    std::string result = originalDir.substr(strlen(PREFIX_RESOURCE_RAWFILE_PATH));
    std::replace(result.begin(), result.end(), '/', '.');
    APP_LOGD("converted result is %{public}s", result.c_str());
    return result;
}

void DriverInstaller::RenameDriverKoFile(const InnerBundleInfo &info, const std::string &moduleName,
    const Metadata &meta) const
{
    auto fileName = ConvertResfilePath(meta.resource);
    APP_LOGD("fileName is %{public}s", fileName.c_str());
    if (fileName.empty()) {
        APP_LOGW("invalid metadata resource %{public}s", meta.resource.c_str());
        return;
    }
    // the temp path and the real path are built in installd
    InstalldClient::GetInstance()->RenameDriverKoFile(info.GetBundleName(), moduleName, fileName);
}

void DriverInstaller::RenameDriverFile(const InnerBundleInfo &info) const
{
    APP_LOGD("begin");
    auto extensionAbilityInfos = info.GetInnerExtensionInfos();
    for (const auto &extAbilityInfo : extensionAbilityInfos) {
        if (extAbilityInfo.second.type != ExtensionAbilityType::DRIVER) {
            continue;
        }
        std::string extModuleName = extAbilityInfo.second.moduleName;
        APP_LOGD("extModuleName is %{public}s", extModuleName.c_str());
        const auto &metadata = extAbilityInfo.second.metadata;
        for (const auto &meta : metadata) {
            if (std::find(DRIVER_PROPERTIES.cbegin(), DRIVER_PROPERTIES.cend(), meta.name) ==
                DRIVER_PROPERTIES.cend()) {
                APP_LOGD("metadata name %{public}s is not existed in driver properties", meta.name.c_str());
                continue;
            }
            if (meta.name == EXTERNAL_DRIVER_SOURCE) {
                RenameDriverKoFile(info, extModuleName, meta);
            } else {
                std::vector<std::string> originalDirVec;
                SplitStr(meta.resource, ServiceConstants::PATH_SEPARATOR, originalDirVec, false, false);
                if (originalDirVec.empty()) {
                    APP_LOGW("invalid metadata resource %{public}s", meta.resource.c_str());
                    return;
                }
                auto fileName = originalDirVec.back();
                APP_LOGD("fileName is %{public}s", fileName.c_str());
                std::string driverDir = meta.value;
                // The metadata value is checked before it is redirected, as CreateDriverSoDestinedDir did before
                // the refactoring. The invalid one made MoveFile return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR and
                // the file was not renamed.
                if (!IsValidDriverDestinedDir(driverDir)) {
                    APP_LOGW("invalid metadata value %{public}s", driverDir.c_str());
                    continue;
                }
                // the dest dir may be redirected by the driver install ext handler
                if (driverInstallExtHandler_ != nullptr) {
                    driverInstallExtHandler_->RedirectDriverInstallExtPath(driverDir);
                }
                // the temp path and the real path are built in installd
                InstalldClient::GetInstance()->RenameDriverSoFile(info.GetBundleName(), extModuleName, fileName,
                    driverDir);
            }
        }
    }
    APP_LOGD("end");
}
}  // namespace AppExecFwk
}  // namespace OHOS
