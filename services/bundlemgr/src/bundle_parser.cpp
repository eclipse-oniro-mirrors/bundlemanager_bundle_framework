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

#include "bundle_parser.h"

#include <fstream>
#include <sstream>
#include <stack>
#include <unordered_set>
#include <utility>

#include "bundle_profile.h"
#include "bundle_service_constants.h"
#include "bundle_util.h"
#include "string_ex.h"
#include "default_permission_profile.h"
#include "module_profile.h"
#include "parameter.h"
#include "parameters.h"
#include "pre_bundle_profile.h"
#include "rpcid_decode/syscap_tool.h"
#include "securec.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr const char* BUNDLE_PACKFILE_NAME = "pack.info";
constexpr const char* SYSCAP_NAME = "rpcid.sc";
constexpr int32_t MAX_RPCID_FILE_SIZE = 10 * 1024 * 1024; // 10MB
static constexpr const char* ROUTER_MAP = "routerMap";
static constexpr const char* ROUTER_MAP_DATA = "data";
static constexpr const char* ROUTER_ITEM_KEY_CUSTOM_DATA = "customData";
static constexpr const uint16_t DATA_MAX_LENGTH = 4096;
// nesting depth cap for routerMap customData; json DOM copy/dump/destroy are all
// recursive, an over-deep customData would overflow the thread stack
static constexpr uint32_t MAX_ROUTER_CUSTOM_DATA_DEPTH = 1000;
// lower-bound size contribution of each construct in a json dump() output, used by
// the customData pre-check: brackets, separators, quotes and scalar placeholders
static constexpr uint64_t DUMP_BRACKETS_SIZE = 2;       // '['...']' / '{'...'}'
static constexpr uint64_t DUMP_SEPARATOR_SIZE = 1;      // ',' between elements
static constexpr uint64_t DUMP_QUOTES_SIZE = 2;         // '"'...'"'
static constexpr uint64_t DUMP_KEY_DECORATION_SIZE = 3; // '"' + key + '"' + ':'
static constexpr uint64_t DUMP_MIN_SCALAR_SIZE = 1;     // number/bool/null placeholder
constexpr const char* NO_DISABLING_CONFIG_KEY = "residentProcessInExtremeMemory";
constexpr const char* NO_DISABLING_KEY_BUNDLE_NAME = "bundleName";
constexpr const char* INSTALL_LIST_KEY = "install_list";
constexpr size_t DEDUP_SHA256_LENGTH = 64;
constexpr size_t MIN_DEDUP_SO_PATH_COMPONENTS = 3; // libs/<abi>/<library file>

bool ParseStr(const char *buf, const int itemLen, int totalLen, std::vector<std::string> &sysCaps)
{
    APP_LOGD("Parse rpcid output start, itemLen:%{public}d  totalLen:%{public}d", itemLen, totalLen);
    if (buf == nullptr || itemLen <= 0 || totalLen <= 0) {
        APP_LOGE("param invalid");
        return false;
    }

    int index = 0;
    while (index + itemLen <= totalLen) {
        char item[itemLen + 1];
        if (strncpy_s(item, sizeof(item), buf + index, itemLen) != 0) {
            APP_LOGE("Parse rpcid failed due to strncpy_s error");
            return false;
        }

        item[itemLen] = '\0';
        sysCaps.emplace_back(std::string(item));
        index += itemLen;
    }

    return true;
}

bool IsPlainPathComponent(const std::string &component)
{
    if (component.empty() || component == "." || component == "..") {
        return false;
    }
    for (char c : component) {
        if (c == '\\' || static_cast<unsigned char>(c) < 0x20) {
            return false;
        }
    }
    return true;
}

bool IsValidDedupSoPathInHap(const std::string &path)
{
    if (path.empty() || path.size() > static_cast<size_t>(ServiceConstants::PATH_MAX_SIZE)) {
        return false;
    }
    // an entry carrying the DEDUP_SO_BACKUP_SUFFIX marker falls into the link
    // backup name family (the token-bearing slots and the pre-token legacy
    // name alike): name hygiene keeps a manifest entry out of it
    if (path.find(ServiceConstants::DEDUP_SO_BACKUP_SUFFIX) != std::string::npos) {
        return false;
    }
    // relative POSIX path under libs/<abi>/, the library file name may lack the .so suffix
    if (!BundleUtil::StartWith(path, ServiceConstants::LIBS)) {
        return false;
    }
    size_t componentCount = 0;
    std::string::size_type begin = 0;
    while (begin != std::string::npos && begin <= path.size()) {
        std::string::size_type end = path.find('/', begin);
        if (!IsPlainPathComponent(path.substr(begin,
            end == std::string::npos ? std::string::npos : end - begin))) {
            return false;
        }
        ++componentCount;
        begin = (end == std::string::npos) ? std::string::npos : end + 1;
    }
    // at least three components: libs/<abi>/<library file>
    return componentCount >= MIN_DEDUP_SO_PATH_COMPONENTS;
}

bool IsValidDedupSha256(const std::string &sha256)
{
    if (sha256.size() != DEDUP_SHA256_LENGTH) {
        return false;
    }
    for (char c : sha256) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

// Pushes every child of a container node onto the pending-nodes stack and adds the
// container's own lower-bound dump contribution to minDumpSize. Returns false when the
// lower bound already exceeds DATA_MAX_LENGTH (the exact check would reject as well).
bool ProcessContainerNode(const nlohmann::json &node, uint32_t depth, uint64_t &minDumpSize,
    std::stack<std::pair<const nlohmann::json *, uint32_t>> &nodes)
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
        if (minDumpSize > DATA_MAX_LENGTH) {
            APP_LOGE("customData in routerMap profile is too large");
            return false;
        }
    }
    return true;
}

// Iteratively checks the nesting depth and the lower bound of the serialized size of
// customData. Must stay non-recursive (explicit stack): json DOM copy/dump/destroy are
// all recursive, so the check itself may not add another recursion over hostile input.
// Returns true only when depth <= MAX_ROUTER_CUSTOM_DATA_DEPTH and the serialized form
// cannot exceed DATA_MAX_LENGTH; callers still need the exact dump() check afterwards.
bool IsRouterItemCustomDataWithinLimits(const nlohmann::json &customData)
{
    // node under inspection + its nesting depth (root = 1)
    std::stack<std::pair<const nlohmann::json *, uint32_t>> nodes;
    nodes.push(std::make_pair(&customData, 1));
    // lower bound of the dump() output: never larger than the real serialized size,
    // so exceeding DATA_MAX_LENGTH here proves the exact check would reject it too
    uint64_t minDumpSize = 0;
    while (!nodes.empty()) {
        const nlohmann::json *node = nodes.top().first;
        uint32_t depth = nodes.top().second;
        nodes.pop();
        if (depth > MAX_ROUTER_CUSTOM_DATA_DEPTH) {
            APP_LOGE("customData in routerMap profile is nested deeper than %{public}u",
                MAX_ROUTER_CUSTOM_DATA_DEPTH);
            return false;
        }
        if (node->is_object() || node->is_array()) {
            if (!ProcessContainerNode(*node, depth, minDumpSize, nodes)) {
                return false;
            }
            continue;
        }
        if (node->is_string()) {
            minDumpSize += node->get_ref<const std::string &>().size() + DUMP_QUOTES_SIZE; // quotes
        } else {
            minDumpSize += DUMP_MIN_SCALAR_SIZE; // number/bool/null dump to at least one character
        }
        if (minDumpSize > DATA_MAX_LENGTH) {
            APP_LOGE("customData in routerMap profile is too large");
            return false;
        }
    }
    return true;
}

// Fills routerItem.customData from the object's "customData" field when present and
// within limits; over-deep or oversized values are dropped and the field stays empty.
void FillRouterItemCustomData(const nlohmann::json &object, RouterItem &routerItem)
{
    if (object.find(ROUTER_ITEM_KEY_CUSTOM_DATA) == object.end()) {
        return;
    }
    const nlohmann::json &customData = object.at(ROUTER_ITEM_KEY_CUSTOM_DATA);
    // reject over-deep / oversized subtrees before the recursive dump(),
    // otherwise a hostile profile could overflow the stack or exhaust memory;
    // the rejection reason is logged inside IsRouterItemCustomDataWithinLimits
    if (!IsRouterItemCustomDataWithinLimits(customData)) {
        return;
    }
    std::string dumpStr = customData.dump();
    if (dumpStr.size() > DATA_MAX_LENGTH) {
        APP_LOGE("customData in routerMap profile is too long");
        return;
    }
    routerItem.customData = std::move(dumpStr);
}
} // namespace

bool BundleParser::LoadWhitelistFromFile(const std::string &filePath,
    std::unordered_set<std::string> &whitelist)
{
    whitelist.clear();
    nlohmann::json jsonBuf;
    if (!ReadFileIntoJson(filePath, jsonBuf) || !jsonBuf.is_object() ||
        !jsonBuf.contains(INSTALL_LIST_KEY) || !jsonBuf[INSTALL_LIST_KEY].is_array()) {
        APP_LOGW_NOFUNC("load whitelist failed or invalid, path: %{public}s", filePath.c_str());
        return false;
    }
    for (const auto &item : jsonBuf[INSTALL_LIST_KEY]) {
        if (item.is_string()) {
            whitelist.emplace(item.get<std::string>());
        }
    }
    return true;
}

bool BundleParser::ReadFileIntoJson(const std::string &filePath, nlohmann::json &jsonBuf)
{
    if (access(filePath.c_str(), F_OK) != 0) {
        APP_LOGW_NOFUNC("access file %{public}s failed, error: %{public}s", filePath.c_str(), strerror(errno));
        return false;
    }

    std::fstream in;
    char errBuf[256];
    errBuf[0] = '\0';
    in.open(filePath, std::ios_base::in);
    if (!in.is_open()) {
        strerror_r(errno, errBuf, sizeof(errBuf));
        APP_LOGE_NOFUNC("file open failed due to %{public}s, errno:%{public}d", errBuf, errno);
        return false;
    }

    in.seekg(0, std::ios::end);
    int64_t size = in.tellg();
    if (size <= 0) {
        APP_LOGE_NOFUNC("file %{public}s empty, errno:%{public}d", filePath.c_str(), errno);
        in.close();
        return false;
    }

    in.seekg(0, std::ios::beg);
    jsonBuf = nlohmann::json::parse(in, nullptr, false, true);
    in.close();
    if (jsonBuf.is_discarded()) {
        APP_LOGE_NOFUNC("bad profile file %{public}s ", filePath.c_str());
        return false;
    }

    return true;
}

ErrCode BundleParser::Parse(
    const std::string &pathName,
    InnerBundleInfo &innerBundleInfo,
    bool &isAbcCompressed,
    bool needCheckProfileSize) const
{
    APP_LOGD("parse from %{private}s", pathName.c_str());
    BundleExtractor bundleExtractor(pathName);
    if (!bundleExtractor.Init()) {
        APP_LOGE("bundle extractor init failed");
        return ERR_APPEXECFWK_PARSE_UNEXPECTED;
    }

    // check abc is compressed or not
    bundleExtractor.IsHapCompress(isAbcCompressed);

    // The profile is loaded into the memory and parsed by json, so an oversized profile of a
    // malicious package(zip bomb) must be rejected before it is extracted, otherwise the memory
    // of the bundle manager service would be exhausted.
    if (needCheckProfileSize && !bundleExtractor.IsProfileSizeAllowed()) {
        return ERR_APPEXECFWK_PARSE_FILE_FAILED;
    }

    // to extract config.json
    std::ostringstream outStream;
    if (!bundleExtractor.ExtractProfile(outStream)) {
        APP_LOGE("extract profile file failed");
        return ERR_APPEXECFWK_PARSE_NO_PROFILE;
    }

    if (bundleExtractor.IsNewVersion()) {
        APP_LOGD("module.json transform to InnerBundleInfo");
        innerBundleInfo.SetIsNewVersion(true);
        ModuleProfile moduleProfile;
        return moduleProfile.TransformTo(
            outStream, bundleExtractor, innerBundleInfo);
    }
    APP_LOGD("config.json transform to InnerBundleInfo");
    innerBundleInfo.SetIsNewVersion(false);
    BundleProfile bundleProfile;
    ErrCode ret = bundleProfile.TransformTo(
        outStream, bundleExtractor, innerBundleInfo);
    if (ret != ERR_OK) {
        APP_LOGE("transform stream to innerBundleInfo failed %{public}d", ret);
        return ret;
    }
    auto& abilityInfos = innerBundleInfo.FetchAbilityInfos();
    for (auto& info : abilityInfos) {
        info.second.isStageBasedModel = bundleExtractor.IsStageBasedModel(info.second.name);
        auto iter = innerBundleInfo.FetchInnerModuleInfos().find(info.second.package);
        if (iter != innerBundleInfo.FetchInnerModuleInfos().end()) {
            iter->second.isStageBasedModel = info.second.isStageBasedModel;
        }
    }
    return ERR_OK;
}

ErrCode BundleParser::ParsePackInfo(const std::string &pathName, BundlePackInfo &bundlePackInfo) const
{
    APP_LOGD("parse from %{private}s", pathName.c_str());
    BundleExtractor bundleExtractor(pathName);
    if (!bundleExtractor.Init()) {
        APP_LOGE("bundle extractor init failed");
        return ERR_APPEXECFWK_PARSE_UNEXPECTED;
    }

    // to extract pack.info
    if (!bundleExtractor.HasEntry(BUNDLE_PACKFILE_NAME)) {
        APP_LOGW("cannot find pack.info in the hap file");
        return ERR_OK;
    }
    std::ostringstream outStreamForPackInfo;
    if (!bundleExtractor.ExtractPackFile(outStreamForPackInfo)) {
        APP_LOGE("extract profile file failed");
        return ERR_APPEXECFWK_PARSE_NO_PROFILE;
    }
    BundleProfile bundleProfile;
    ErrCode ret = bundleProfile.TransformTo(outStreamForPackInfo, bundlePackInfo);
    if (ret != ERR_OK) {
        APP_LOGE("transform stream to bundlePackinfo failed %{public}d", ret);
        return ret;
    }
    return ERR_OK;
}

ErrCode BundleParser::ParseSysCap(const std::string &pathName, std::vector<std::string> &sysCaps) const
{
    APP_LOGD("Parse sysCaps from %{private}s", pathName.c_str());
    BundleExtractor bundleExtractor(pathName);
    if (!bundleExtractor.Init()) {
        APP_LOGE("Bundle extractor init failed");
        return ERR_APPEXECFWK_PARSE_UNEXPECTED;
    }

    if (!bundleExtractor.HasEntry(SYSCAP_NAME)) {
        APP_LOGD("Rpcid.sc is not exist, and do not need verification sysCaps");
        return ERR_APPEXECFWK_PARSE_RPCID_FAILED;
    }

    std::stringstream rpcidStream;
    if (!bundleExtractor.ExtractByName(SYSCAP_NAME, rpcidStream)) {
        APP_LOGE("Extract rpcid file failed");
        return ERR_APPEXECFWK_PARSE_RPCID_FAILED;
    }

    int32_t rpcidLen = rpcidStream.tellp();
    if (rpcidLen < 0) {
        return ERR_APPEXECFWK_PARSE_UNEXPECTED;
    }
    if (rpcidLen > MAX_RPCID_FILE_SIZE) {
        APP_LOGE("rpcid.sc file size %{public}d exceeds limit %{public}d", rpcidLen, MAX_RPCID_FILE_SIZE);
        return ERR_APPEXECFWK_PARSE_RPCID_FAILED;
    }
    auto rpcidBuf = std::make_unique<char[]>(rpcidLen);
    rpcidStream.read(rpcidBuf.get(), rpcidLen);
    uint32_t outLen;
    char *outBuffer;
    int result = RPCIDStreamDecodeToBuffer(rpcidBuf.get(), rpcidLen, &outBuffer, &outLen);
    if (result != 0) {
        APP_LOGE("Decode syscaps failed");
        return ERR_APPEXECFWK_PARSE_RPCID_FAILED;
    }

    if (!ParseStr(outBuffer, SINGLE_SYSCAP_LENGTH, outLen, sysCaps)) {
        APP_LOGE("Parse syscaps str failed");
        free(outBuffer);
        return ERR_APPEXECFWK_PARSE_RPCID_FAILED;
    }

    APP_LOGD("Parse sysCaps str success");
    free(outBuffer);
    return ERR_OK;
}

ErrCode BundleParser::ParseDedupFiles(const std::string &pathName, const std::string &bundleName,
    DedupSoInfoList &dedupSoInfoList) const
{
    dedupSoInfoList.clear();
    APP_LOGD("parse dedupfiles.json from %{private}s", pathName.c_str());
    BundleExtractor bundleExtractor(pathName);
    if (!bundleExtractor.Init()) {
        APP_LOGE("bundleName: %{public}s bundle extractor init failed", bundleName.c_str());
        return ERR_APPEXECFWK_PARSE_UNEXPECTED;
    }

    // a HAP without dedupfiles.json keeps the normal install flow (not an error)
    if (!bundleExtractor.HasEntry(ServiceConstants::DEDUP_FILES_NAME)) {
        APP_LOGD("no dedupfiles.json in the hap file");
        return ERR_OK;
    }

    // pre-check the declared size before any unbounded stream/DOM work
    if (!bundleExtractor.IsDedupFilesSizeAllowed(ServiceConstants::MAX_DEDUP_FILES_SIZE)) {
        // the extractor guard already logged the sizes: no second ERROR here
        return ERR_APPEXECFWK_INSTALL_PARSE_FAILED;
    }

    std::stringstream dedupFilesStream;
    // cap the real inflated output: the zip header size fields are untrusted
    if (!bundleExtractor.ExtractByName(ServiceConstants::DEDUP_FILES_NAME, dedupFilesStream,
        ServiceConstants::MAX_DEDUP_FILES_SIZE)) {
        APP_LOGE("bundleName: %{public}s extract dedupfiles.json failed", bundleName.c_str());
        return ERR_APPEXECFWK_INSTALL_PARSE_FAILED;
    }
    // the extraction above is capped, this re-check stays as a belt-and-braces
    // guard before the DOM
    uint64_t extractedSize = static_cast<uint64_t>(dedupFilesStream.tellp());
    if (extractedSize > ServiceConstants::MAX_DEDUP_FILES_SIZE) {
        APP_LOGE("bundleName: %{public}s dedupfiles.json extracted size %{public}llu exceeds limit %{public}u",
            bundleName.c_str(), static_cast<unsigned long long>(extractedSize), ServiceConstants::MAX_DEDUP_FILES_SIZE);
        return ERR_APPEXECFWK_INSTALL_PARSE_FAILED;
    }

    // a deep-nesting payload still amplifies the heap through the DOM: reject before the parse
    if (!BundleExtractor::IsDedupFilesDepthAllowed(dedupFilesStream)) {
        APP_LOGE("bundleName: %{public}s dedupfiles.json nesting depth exceeds limit %{public}d",
            bundleName.c_str(), ServiceConstants::MAX_DEDUP_FILES_DEPTH);
        return ERR_APPEXECFWK_INSTALL_PARSE_FAILED;
    }

    nlohmann::json jsonBuf = nlohmann::json::parse(dedupFilesStream, nullptr, false, true);
    if (jsonBuf.is_discarded() || !jsonBuf.is_object()) {
        APP_LOGE("bundleName: %{public}s invalid dedupfiles.json structure", bundleName.c_str());
        return ERR_APPEXECFWK_INSTALL_PARSE_FAILED;
    }

    if (!jsonBuf.contains(ServiceConstants::DEDUP_REMOVED_SO_FILES_KEY) ||
        !jsonBuf[ServiceConstants::DEDUP_REMOVED_SO_FILES_KEY].is_array()) {
        APP_LOGE("bundleName: %{public}s no removedSoFiles array in dedupfiles.json", bundleName.c_str());
        return ERR_APPEXECFWK_INSTALL_PARSE_FAILED;
    }
    const auto &removedSoFiles = jsonBuf[ServiceConstants::DEDUP_REMOVED_SO_FILES_KEY];
    if (removedSoFiles.size() > ServiceConstants::MAX_DEDUP_SO_FILES) {
        APP_LOGE("bundleName: %{public}s removedSoFiles size %{public}zu exceeds limit %{public}zu",
            bundleName.c_str(), removedSoFiles.size(), ServiceConstants::MAX_DEDUP_SO_FILES);
        return ERR_APPEXECFWK_INSTALL_PARSE_FAILED;
    }
    // a duplicate originalPathInHap is ambiguous: reject the whole manifest
    std::unordered_set<std::string> seenOriginalPaths;
    // the entries validated so far stay in dedupSoInfoList when the loop bails
    // out mid-way: the output contract is valid-only-on-ERR_OK (see the
    // header), callers discard the list on a failure return
    for (const auto &item : removedSoFiles) {
        if (!item.is_object() || !item.contains(ServiceConstants::DEDUP_ORIGINAL_PATH_KEY) ||
            !item[ServiceConstants::DEDUP_ORIGINAL_PATH_KEY].is_string() ||
            !item.contains(ServiceConstants::DEDUP_ORIGINAL_SHA256_KEY) ||
            !item[ServiceConstants::DEDUP_ORIGINAL_SHA256_KEY].is_string()) {
            APP_LOGE("bundleName: %{public}s invalid removedSoFiles item", bundleName.c_str());
            return ERR_APPEXECFWK_INSTALL_PARSE_FAILED;
        }
        DedupSoInfo dedupSoInfo;
        dedupSoInfo.originalPathInHap = item[ServiceConstants::DEDUP_ORIGINAL_PATH_KEY].get<std::string>();
        dedupSoInfo.originalSha256 = item[ServiceConstants::DEDUP_ORIGINAL_SHA256_KEY].get<std::string>();
        if (!IsValidDedupSoPathInHap(dedupSoInfo.originalPathInHap) ||
            !IsValidDedupSha256(dedupSoInfo.originalSha256)) {
            APP_LOGE("bundleName: %{public}s invalid originalPathInHap or originalSha256 in dedupfiles.json",
                bundleName.c_str());
            return ERR_APPEXECFWK_INSTALL_PARSE_FAILED;
        }
        if (!seenOriginalPaths.insert(dedupSoInfo.originalPathInHap).second) {
            APP_LOGE("bundleName: %{public}s duplicate originalPathInHap in dedupfiles.json",
                bundleName.c_str());
            return ERR_APPEXECFWK_INSTALL_PARSE_FAILED;
        }
        // the removed so must no longer exist: a still-present entry would make the
        // install-time clearing unlink a real file
        if (bundleExtractor.HasEntry(dedupSoInfo.originalPathInHap)) {
            APP_LOGE("bundleName: %{public}s dedupfiles.json entry %{private}s still exists in the hap",
                bundleName.c_str(), dedupSoInfo.originalPathInHap.c_str());
            return ERR_APPEXECFWK_INSTALL_PARSE_FAILED;
        }
        dedupSoInfoList.emplace_back(dedupSoInfo);
    }
    APP_LOGD("parse dedupfiles.json success, size %{public}zu", dedupSoInfoList.size());
    return ERR_OK;
}

ErrCode BundleParser::ParsePreInstallConfig(
    const std::string &configFile, std::set<PreScanInfo> &scanInfos) const
{
    APP_LOGD("Parse preInstallConfig from %{public}s", configFile.c_str());
    nlohmann::json jsonBuf;
    if (!ReadFileIntoJson(configFile, jsonBuf)) {
        return ERR_APPEXECFWK_PARSE_FILE_FAILED;
    }

    PreBundleProfile preBundleProfile;
    return preBundleProfile.TransformTo(jsonBuf, scanInfos);
}

ErrCode BundleParser::ParsePreAppListConfig(const std::string &configFile, std::set<PreScanInfo> &scanAppInfos,
    std::set<PreScanInfo> &scanDemandInfos) const
{
    APP_LOGD("parse preAppListInstallConfig from %{public}s", configFile.c_str());
    nlohmann::json jsonBuf;
    if (!ReadFileIntoJson(configFile, jsonBuf)) {
        return ERR_APPEXECFWK_PARSE_FILE_FAILED;
    }

    PreBundleProfile preBundleProfile;
    ErrCode ret = preBundleProfile.TransformToAppList(jsonBuf, scanAppInfos, scanDemandInfos);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("set parameter BMS_DATA_PRELOAD false");
        OHOS::system::SetParameter(ServiceConstants::BMS_DATA_PRELOAD, "false");
    }
    return ret;
}

ErrCode BundleParser::ParseDemandInstallConfig(
    const std::string &configFile, std::set<PreScanInfo> &scanInfos) const
{
    APP_LOGD("Parse onDemandInstallConfig from %{public}s", configFile.c_str());
    nlohmann::json jsonBuf;
    if (!ReadFileIntoJson(configFile, jsonBuf)) {
        return ERR_APPEXECFWK_PARSE_FILE_FAILED;
    }

    PreBundleProfile preBundleProfile;
    return preBundleProfile.TransformToDemandList(jsonBuf, scanInfos);
}

ErrCode BundleParser::ParsePreUnInstallConfig(
    const std::string &configFile,
    std::set<std::string> &uninstallList) const
{
    APP_LOGD("Parse PreUnInstallConfig from %{public}s", configFile.c_str());
    nlohmann::json jsonBuf;
    if (!ReadFileIntoJson(configFile, jsonBuf)) {
        return ERR_APPEXECFWK_PARSE_FILE_FAILED;
    }

    PreBundleProfile preBundleProfile;
    return preBundleProfile.TransformTo(jsonBuf, uninstallList);
}

ErrCode BundleParser::ParsePreInstallAbilityConfig(
    const std::string &configFile, std::set<PreBundleConfigInfo> &preBundleConfigInfos) const
{
    APP_LOGD("Parse PreInstallAbilityConfig from %{public}s", configFile.c_str());
    nlohmann::json jsonBuf;
    if (!ReadFileIntoJson(configFile, jsonBuf)) {
        return ERR_APPEXECFWK_PARSE_FILE_FAILED;
    }

    PreBundleProfile preBundleProfile;
    return preBundleProfile.TransformTo(jsonBuf, preBundleConfigInfos);
}

ErrCode BundleParser::ParseDefaultPermission(
    const std::string &permissionFile, std::set<DefaultPermission> &defaultPermissions) const
{
    APP_LOGD("Parse DefaultPermission from %{private}s", permissionFile.c_str());
    nlohmann::json jsonBuf;
    if (!ReadFileIntoJson(permissionFile, jsonBuf)) {
        return ERR_APPEXECFWK_PARSE_FILE_FAILED;
    }

    DefaultPermissionProfile profile;
    return profile.TransformTo(jsonBuf, defaultPermissions);
}

std::map<std::string, std::string> BundleParser::ParseAclExtendedMap(const std::string &appServiceCapabilities)
{
    std::map<std::string, std::string> aclExtendedMap;
    if (appServiceCapabilities.empty()) {
        APP_LOGD("appServiceCapabilities is empty");
        return aclExtendedMap;
    }
    APP_LOGD("ParseAclExtendedMap from %{private}s", appServiceCapabilities.c_str());
    nlohmann::json jsonBuf = nlohmann::json::parse(appServiceCapabilities, nullptr, false, true);
    if (jsonBuf.is_discarded()) {
        APP_LOGE("json file discarded");
        return aclExtendedMap;
    }
    if (!jsonBuf.is_object()) {
        APP_LOGE("jsonBuf is not object");
        return aclExtendedMap;
    }
    for (const auto& [key, value] : jsonBuf.items()) {
        aclExtendedMap[key] = value.is_string() ? value.get<std::string>() : value.dump();
    }
    return aclExtendedMap;
}

namespace {
const nlohmann::json *GetIpcCapabilityRoot(const nlohmann::json &jsonBuf)
{
    // ProvisionInfo.appServiceCapabilities is normally the flat map {permission: {...}};
    // tolerate the profile wrapper {app-services-capabilities: {permission: {...}}} as well.
    auto wrapperIter = jsonBuf.find(ServiceConstants::APP_SERVICES_CAPABILITIES);
    if (wrapperIter != jsonBuf.end() && wrapperIter->is_object()) {
        return &(*wrapperIter);
    }
    return &jsonBuf;
}

bool GetIpcPermissionConfig(const nlohmann::json &capabilityRoot, nlohmann::json &permissionConfig)
{
    auto permissionIter = capabilityRoot.find(ServiceConstants::ALLOW_CROSS_APP_IPC_CAPABILITY_KEY);
    if (permissionIter == capabilityRoot.end()) {
        APP_LOGD("ALLOW_CROSS_APP_IPC not declared");
        return false;
    }
    if (permissionIter->is_object()) {
        permissionConfig = *permissionIter;
    } else if (permissionIter->is_string()) {
        permissionConfig = nlohmann::json::parse(permissionIter->get<std::string>(), nullptr, false, true);
    } else {
        APP_LOGD("ALLOW_CROSS_APP_IPC config is not supported");
        return false;
    }
    if (permissionConfig.is_discarded() || !permissionConfig.is_object()) {
        APP_LOGD("ALLOW_CROSS_APP_IPC config is invalid");
        return false;
    }
    return true;
}

bool GetDeclaredIpcGroupIds(const nlohmann::json &permissionConfig, std::vector<std::string> &declaredIds)
{
    auto idsIter = permissionConfig.find(ServiceConstants::IPC_GROUP_IDS_KEY);
    if (idsIter == permissionConfig.end()) {
        APP_LOGD("ipcGroupIds not declared");
        return false;
    }
    if (idsIter->is_array()) {
        for (const auto &item : *idsIter) {
            if (item.is_string()) {
                declaredIds.emplace_back(item.get<std::string>());
            }
        }
        return true;
    }
    if (idsIter->is_string()) {
        // Tolerate the comma-separated form ("id1,id2") used by other capabilities.
        OHOS::SplitStr(idsIter->get<std::string>(), ",", declaredIds);
        return true;
    }
    APP_LOGD("ipcGroupIds type is not supported");
    return false;
}
}  // namespace

std::vector<std::string> BundleParser::ParseIpcGroupIds(const std::string &appServiceCapabilities)
{
    std::vector<std::string> ipcGroupIds;
    if (appServiceCapabilities.empty()) {
        APP_LOGD("appServiceCapabilities is empty");
        return ipcGroupIds;
    }
    nlohmann::json jsonBuf = nlohmann::json::parse(appServiceCapabilities, nullptr, false, true);
    if (jsonBuf.is_discarded() || !jsonBuf.is_object()) {
        APP_LOGE("appServiceCapabilities is not a valid json object");
        return ipcGroupIds;
    }
    nlohmann::json permissionConfig;
    if (!GetIpcPermissionConfig(*GetIpcCapabilityRoot(jsonBuf), permissionConfig)) {
        return ipcGroupIds;
    }
    std::vector<std::string> declaredIds;
    if (!GetDeclaredIpcGroupIds(permissionConfig, declaredIds)) {
        return ipcGroupIds;
    }
    std::unordered_set<std::string> seenIds;
    for (const std::string &ipcGroupId : declaredIds) {
        if (seenIds.size() >= ServiceConstants::MAX_IPC_GROUP_IDS_COUNT) {
            APP_LOGD("ipcGroupIds exceed max count, stop parsing");
            break;
        }
        if (BundleUtil::TryAddIpcGroupId(seenIds, ipcGroupId)) {
            ipcGroupIds.emplace_back(ipcGroupId);
        }
    }
    APP_LOGD("parse ipcGroupIds success, count:%{public}zu", ipcGroupIds.size());
    return ipcGroupIds;
}

ErrCode BundleParser::ParseExtTypeConfig(
    const std::string &configFile, std::set<std::string> &extensionTypeList) const
{
    nlohmann::json jsonBuf;
    if (!ReadFileIntoJson(configFile, jsonBuf)) {
        return ERR_APPEXECFWK_PARSE_FILE_FAILED;
    }

    PreBundleProfile preBundleProfile;
    return preBundleProfile.TransformJsonToExtensionTypeList(jsonBuf, extensionTypeList);
}

bool BundleParser::CheckRouterData(const nlohmann::json &data) const
{
    if (data.find(ROUTER_MAP_DATA) == data.end()) {
        APP_LOGW("data is not existed");
        return false;
    }
    if (!data.at(ROUTER_MAP_DATA).is_object()) {
        APP_LOGW("data is not a json object");
        return false;
    }
    for (nlohmann::json::const_iterator kt = data.at(ROUTER_MAP_DATA).begin();
        kt != data.at(ROUTER_MAP_DATA).end(); ++kt) {
        // check every value is string
        if (!kt.value().is_string()) {
            APP_LOGW("Error: Value in data object for key %{public}s must be a string", kt.key().c_str());
            return false;
        }
    }
    return true;
}

ErrCode BundleParser::ParseRouterArray(
    const std::string &jsonString, std::vector<RouterItem> &routerArray) const
{
    if (jsonString.empty()) {
        APP_LOGE("jsonString is empty");
        return ERR_APPEXECFWK_PARSE_NO_PROFILE;
    }
    APP_LOGD("Parse RouterItem from %{private}s", jsonString.c_str());
    nlohmann::json jsonBuf = nlohmann::json::parse(jsonString, nullptr, false, true);
    if (jsonBuf.is_discarded()) {
        APP_LOGE("json file %{private}s discarded", jsonString.c_str());
        return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR;
    }
    if (jsonBuf.find(ROUTER_MAP) == jsonBuf.end()) {
        APP_LOGE("routerMap no exist");
        return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR;
    }
    // reference instead of copy: json copy construction recurses per nesting level,
    // a deep-copy of a hostile routerMap overflows the stack
    const nlohmann::json &routerJson = jsonBuf.at(ROUTER_MAP);
    if (!routerJson.is_array()) {
        APP_LOGE("json under routerMap is not a json array");
        return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR;
    }

    for (const auto &object : routerJson) {
        if (!object.is_object()) {
            return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR;
        }
        RouterItem routerItem;
        if (object.count(ROUTER_MAP_DATA) > 0 && !CheckRouterData(object)) {
            APP_LOGW("check data type failed");
            continue;
        }
        from_json(object, routerItem);
        FillRouterItemCustomData(object, routerItem);
        routerArray.emplace_back(routerItem);
    }
    return ERR_OK;
}

ErrCode BundleParser::ParseNoDisablingList(const std::string &configPath, std::vector<std::string> &noDisablingList)
{
    nlohmann::json object;
    if (!ReadFileIntoJson(configPath, object)) {
        return ERR_APPEXECFWK_INSTALL_FAILED_PROFILE_PARSE_FAIL;
    }
    if (!object.contains(NO_DISABLING_CONFIG_KEY) || !object.at(NO_DISABLING_CONFIG_KEY).is_array()) {
        APP_LOGE("no disabling config not existed");
        return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR;
    }
    for (auto &item : object.at(NO_DISABLING_CONFIG_KEY).items()) {
        const nlohmann::json& jsonObject = item.value();
        if (jsonObject.contains(NO_DISABLING_KEY_BUNDLE_NAME) &&
            jsonObject.at(NO_DISABLING_KEY_BUNDLE_NAME).is_string()) {
            std::string bundleName = jsonObject.at(NO_DISABLING_KEY_BUNDLE_NAME).get<std::string>();
            noDisablingList.emplace_back(bundleName);
        }
    }
    return ERR_OK;
}

ErrCode BundleParser::ParseArkStartupCacheConfig(
    const std::string &configFile,
    std::unordered_set<std::string> &bundleNames)
{
    APP_LOGD("Parse ParseArkStartupCacheConfig from %{public}s", configFile.c_str());
    nlohmann::json jsonBuf;
    if (!ReadFileIntoJson(configFile, jsonBuf)) {
        return ERR_APPEXECFWK_PARSE_FILE_FAILED;
    }

    PreBundleProfile preBundleProfile;
    return preBundleProfile.TransToArkStartupCacheList(jsonBuf, bundleNames);
}

ErrCode BundleParser::ParseTestRunner(
    const std::string &hapPath,
    ModuleTestRunner &testRunner) const
{
    APP_LOGD("parse from %{private}s", hapPath.c_str());
    BundleExtractor bundleExtractor(hapPath);
    if (!bundleExtractor.Init()) {
        APP_LOGE("bundle extractor init failed");
        return ERR_APPEXECFWK_PARSE_UNEXPECTED;
    }

    // to extract module.json
    std::ostringstream outStream;
    if (!bundleExtractor.ExtractModuleProfile(outStream)) {
        APP_LOGE("extract profile file failed");
        return ERR_APPEXECFWK_PARSE_NO_PROFILE;
    }
    ModuleProfile moduleProfile;
    return moduleProfile.TransformToTestRunner(outStream, testRunner);
}
}  // namespace AppExecFwk
}  // namespace OHOS
