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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_PARSER_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_PARSER_H

#include <set>
#include <string>
#include <unordered_set>
#include <vector>

#include "app_privilege_capability.h"
#include "appexecfwk_errors.h"
#include "default_permission.h"
#include "inner_bundle_info.h"
#include "module_test_runner.h"
#include "pre_scan_info.h"

namespace OHOS {
namespace AppExecFwk {
// Dedup so info parsed from the dedupfiles.json carried in a HAP; install-time
// transient data that is not persisted.
struct DedupSoInfo {
    std::string originalPathInHap;  // relative path in the HAP, e.g. libs/arm64-v8a/libc++_shared.so
    std::string originalSha256;     // 64-character (256-bit) hexadecimal string
};
using DedupSoInfoList = std::vector<DedupSoInfo>;

class BundleParser {
private:
    bool CheckRouterData(const nlohmann::json &data) const;
public:
    static bool ReadFileIntoJson(const std::string &filePath, nlohmann::json &jsonBuf);
    /**
     * @brief Parse bundle by the path name, then save in innerBundleInfo info.
     * @param pathName Indicates the path of Bundle.
     * @param innerBundleInfo Indicates the obtained InnerBundleInfo object.
     * @param needCheckProfileSize Indicates whether the declared size of the profile needs to be
     *        checked before it is extracted into the memory. Only the interfaces which accept a
     *        hap path from the caller need the check, so that a malicious package(zip bomb) cannot
     *        exhaust the memory of the bundle manager service.
     * @return Returns ERR_OK if the bundle successfully parsed; returns ErrCode otherwise.
     */
    ErrCode Parse(
        const std::string &pathName,
        InnerBundleInfo &innerBundleInfo,
        bool &isAbcCompressed,
        bool needCheckProfileSize = false) const;

    ErrCode ParsePackInfo(const std::string &pathName, BundlePackInfo &bundlePackInfo) const;
    /**
     * @brief Parse bundle by the path name, then save in innerBundleInfo info.
     * @param pathName Indicates the path of Bundle.
     * @param sysCaps Indicates the sysCap.
     * @return Returns ERR_OK if the bundle successfully parsed; returns ErrCode otherwise.
     */
    ErrCode ParseSysCap(const std::string &pathName, std::vector<std::string> &sysCaps) const;
    /**
     * @brief Parse the dedupfiles.json carried in the HAP root, then save in
     *        dedupSoInfoList. Install-time transient data, not persisted.
     * @param pathName Indicates the path of the HAP file.
     * @param bundleName Indicates the name of the bundle being installed; used
     *        only to carry the failing bundle in the error logs.
     * @param dedupSoInfoList Indicates the obtained dedup so info list. The
     *        list is valid only on an ERR_OK return: on a failure return it is
     *        not cleared and may hold entries validated before the failure
     *        point (documented contract), so callers must discard it unless
     *        ERR_OK is returned.
     * @return Returns ERR_OK with an empty list when the HAP carries no
     *         dedupfiles.json; PARSE_FAILED when the manifest is invalid;
     *         PARSE_UNEXPECTED when the HAP container cannot be opened.
     */
    ErrCode ParseDedupFiles(const std::string &pathName, const std::string &bundleName,
        DedupSoInfoList &dedupSoInfoList) const;
    /**
     * @brief Parse scanInfos by the configFile.
     * @param configFile Indicates the path of configFile.
     * @param scanInfos Indicates the obtained InnerBundleInfo object.
     * @return Returns ERR_OK if the bundle successfully parsed; returns ErrCode otherwise.
     */
    ErrCode ParsePreInstallConfig(
        const std::string &configFile, std::set<PreScanInfo> &scanInfos) const;
    /**
     * @brief Parse scanAppInfos by the configFile.
     * @param configFile Indicates the path of configFile.
     * @param scanInfos Indicates the obtained InnerBundleInfo object.
     * @param scanDemandInfos Indicates the obtained onDemandBundleInfo object.
     * @return Returns ERR_OK if the bundle successfully parsed; returns ErrCode otherwise.
     */
    ErrCode ParsePreAppListConfig(const std::string &configFile, std::set<PreScanInfo> &scanAppInfos,
        std::set<PreScanInfo> &scanDemandInfos) const;
    /**
     * @brief Parse scanInfos by the configFile.
     * @param configFile Indicates the path of configFile.
     * @param scanInfos Indicates the obtained InnerBundleInfo object.
     * @return Returns ERR_OK if the bundle successfully parsed; returns ErrCode otherwise.
     */
    ErrCode ParseDemandInstallConfig(
        const std::string &configFile, std::set<PreScanInfo> &scanInfos) const;
    /**
     * @brief Parse bundleNames by the configFile.
     * @param configFile Indicates the path of configFile.
     * @param uninstallList Indicates the uninstallList.
     * @return Returns ERR_OK if the bundle successfully parsed; returns ErrCode otherwise.
     */
    ErrCode ParsePreUnInstallConfig(
        const std::string &configFile,
        std::set<std::string> &uninstallList) const;
    /**
     * @brief Parse PreBundleConfigInfo by the configFile.
     * @param configFile Indicates the path of configFile.
     * @param preBundleConfigInfos Indicates the obtained preBundleConfigInfo object.
     * @return Returns ERR_OK if the bundle successfully parsed; returns ErrCode otherwise.
     */
    ErrCode ParsePreInstallAbilityConfig(
        const std::string &configFile, std::set<PreBundleConfigInfo> &preBundleConfigInfos) const;

    /**
     * @brief Parse default permission file, then save in DefaultPermission info.
     * @param permissionFile Indicates the permissionFile.
     * @param defaultPermissions Indicates the obtained DefaultPermission object.
     * @return Returns ERR_OK if the bundle successfully parsed; returns ErrCode otherwise.
     */
    ErrCode ParseDefaultPermission(
        const std::string &permissionFile, std::set<DefaultPermission> &defaultPermissions) const;

    static std::map<std::string, std::string> ParseAclExtendedMap(const std::string &appServiceCapabilities);

    /**
     * @brief Parse ipcGroupIds declared in app-services-capabilities, with soft filter.
     *        Invalid ids (teamId + exactly 4 decimal digits, total length <= 1024) are dropped;
     *        at most 150 valid ids are kept. Never throws on malformed input.
     * @param appServiceCapabilities Indicates the app service capabilities json string.
     * @return Returns the valid ipcGroupIds; empty if not granted or not declared.
     */
    static std::vector<std::string> ParseIpcGroupIds(const std::string &appServiceCapabilities);

    /**
     * @brief Parse default extension type name file, then save in ParseExtensionTypeConfig info.
     * @param configFile Indicates the path of configFile.
     * @param extensionTypeList Indicates the obtained extension type name list.
     * @return Returns ERR_OK if the extensionType successfully parsed; returns ErrCode otherwise.
     */
    ErrCode ParseExtTypeConfig(
        const std::string &configFile, std::set<std::string> &extensionTypeList) const;

    /**
     * @brief Parse router map json file, then return router map info if necessary.
     * @param configFile Indicates the path of configFile.
     * @param routerArray Indicates the obtained router item list.
     * @return Returns ERR_OK if the router info successfully parsed; returns ErrCode otherwise.
     */
    ErrCode ParseRouterArray(
        const std::string &configFile, std::vector<RouterItem> &routerArray) const;

    static ErrCode ParseNoDisablingList(const std::string &configPath, std::vector<std::string> &noDisablingList);

    /**
     * @brief Load a whitelist (bundle name set) from a JSON file of the form
     *        {"install_list": ["bundleName", ...]}.
     * @param filePath Indicates the whitelist file path.
     * @param whitelist Indicates the loaded bundle names, cleared before loading.
     * @return Returns true if the file is read and has a valid shape;
     *         returns false otherwise (whitelist left empty).
     */
    static bool LoadWhitelistFromFile(const std::string &filePath,
        std::unordered_set<std::string> &whitelist);

    /**
     * @brief Parse bundleNames by the configFile.
     * @param configFile Indicates the path of configFile.
     * @param bundleNames Indicates the ark startup cache list.
     * @return Returns ERR_OK if the bundle successfully parsed; returns ErrCode otherwise.
     */
    static ErrCode ParseArkStartupCacheConfig(const std::string &configFile,
        std::unordered_set<std::string> &bundleNames);

    ErrCode ParseTestRunner(const std::string &hapPath, ModuleTestRunner &testRunner) const;
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_PARSER_H
