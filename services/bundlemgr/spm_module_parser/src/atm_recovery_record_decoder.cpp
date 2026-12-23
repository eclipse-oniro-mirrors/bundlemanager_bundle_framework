/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include "atm_recovery_record_decoder.h"

#include <set>
#include <utility>
#include "nlohmann/json.hpp"

#include "app_log_wrapper.h"
#include "appexecfwk_errors.h"
#include "bundle_constants.h"
#include "bundle_service_constants.h"
#include "device_mode_distribution_policy.h"
#include "string_ex.h"

namespace OHOS::AppExecFwk::AtmRecovery {
namespace {
using Json = nlohmann::json;
using Policy = DeviceModeDistributionPolicy;
constexpr int32_t PRIMARY_MODE = 0;
constexpr int32_t SECONDARY_MODE = 1;
constexpr const char* UID = "uid";
constexpr const char* ACCESS_TOKEN_ID = "accessTokenId";
constexpr const char* ACCESS_TOKEN_ID_EX = "accessTokenIdEx";
constexpr const char* INNER_MODULE_INFO = "innerModuleInfos";
constexpr const char* MODULE_HAP_PATH = "hapPath";
constexpr const char* USER_ID = "userId";
constexpr const char* APP_INDEX = "appIndex";
constexpr const char* BUNDLE_USER_INFO = "bundleUserInfo";
constexpr const char* INNER_BUNDLE_USER_INFOS = "innerBundleUserInfos";
constexpr const char* BUNDLE_NAME = "bundleName";
constexpr const char* CLONE_INFOS = "cloneInfos";
constexpr const char* BASE_BUNDLE_INFO = "baseBundleInfo";
constexpr const char* NAME = "name";
constexpr const char* IS_PREINSTALL_APP = "isPreInstallApp";
constexpr const char* IS_DUAL_MODE_CLONE_APP = "isDualModeCloneApp";
constexpr const char* DEVICE_MODE_DISTRIBUTION_POLICY = "deviceModeDistributionPolicy";
constexpr const char* USER_INFOS = "userInfos";
const std::string SECONDARY_PREFIX = std::string(ServiceConstants::CLONE_PREFIX) +
    std::to_string(Constants::DUAL_MODE_CLONE_APP_INDEX) + "+";

// Keep these copies in sync with appexecfwk_base/include/json_util.h and src/bms_json_util.cpp.
// Local definitions let ATM decode the same records without linking libappexecfwk_base.
enum class JsonType : int8_t {
    NULLABLE,
    BOOLEAN,
    NUMBER,
    OBJECT,
    ARRAY,
    STRING,
};

enum class ArrayType : int8_t {
    NUMBER,
    OBJECT,
    STRING,
    NOT_ARRAY,
};

void GetStrValueIfFindKey(const nlohmann::json &jsonObject,
    const nlohmann::detail::iter_impl<const nlohmann::json> &end,
    const std::string &key, std::string &data, bool isNecessary, int32_t &parseResult)
{
    if (parseResult) {
        return;
    }
    auto iter = jsonObject.find(key);
    if (iter != end) {
        if (!iter->is_string()) {
            APP_LOGE("type error %{public}s not string", key.c_str());
            parseResult = ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR;
            return;
        }
        data = iter->get<std::string>();
        if (data.length() > Constants::MAX_JSON_STRING_LENGTH) {
            parseResult = ERR_APPEXECFWK_PARSE_PROFILE_PROP_SIZE_CHECK_ERROR;
        }
        return;
    }
    if (isNecessary) {
        APP_LOGE("profile prop %{public}s mission", key.c_str());
        parseResult = ERR_APPEXECFWK_PARSE_PROFILE_MISSING_PROP;
    }
}

void GetBoolValueIfFindKey(const nlohmann::json &jsonObject,
    const nlohmann::detail::iter_impl<const nlohmann::json> &end,
    const std::string &key, bool &data, bool isNecessary, int32_t &parseResult)
{
    if (parseResult) {
        return;
    }
    auto iter = jsonObject.find(key);
    if (iter != end) {
        if (!iter->is_boolean()) {
            APP_LOGE("type error %{public}s not bool", key.c_str());
            parseResult = ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR;
            return;
        }
        data = iter->get<bool>();
        return;
    }
    if (isNecessary) {
        APP_LOGE("profile prop %{public}s mission", key.c_str());
        parseResult = ERR_APPEXECFWK_PARSE_PROFILE_MISSING_PROP;
    }
}

bool CheckArrayValueType(const nlohmann::json &value, ArrayType arrayType)
{
    if (!value.is_array()) {
        APP_LOGE("not array");
        return false;
    }
    switch (arrayType) {
        case ArrayType::NUMBER:
            for (const auto &item : value) {
                if (!item.is_number()) {
                    APP_LOGE("array item not number");
                    return false;
                }
            }
            return true;
        case ArrayType::STRING:
            for (const auto &item : value) {
                if (!item.is_string()) {
                    APP_LOGE("array item not string");
                    return false;
                }
            }
            return true;
        default:
            APP_LOGE("not support arrayType: %{public}d", static_cast<int32_t>(arrayType));
            return false;
    }
}

// Validate a map value that is an array of objects (used by GetMapObject for vector-value maps).
// Separate from CheckArrayValueType because the latter is called by GetMapValueIfFindKey
// which deliberately rejects OBJECT as an unsupported arrayType.
static bool CheckArrayOfObjects(const nlohmann::json &value)
{
    if (!value.is_array()) {
        return false;
    }
    for (const auto &item : value) {
        if (!item.is_object() || item.is_null()) {
            return false;
        }
    }
    return true;
}

bool CheckMapValueType(const nlohmann::json &value, JsonType valueType, ArrayType arrayType)
{
    switch (valueType) {
        case JsonType::BOOLEAN:
            return value.is_boolean();
        case JsonType::NUMBER:
            return value.is_number();
        case JsonType::STRING:
            return value.is_string();
        case JsonType::OBJECT:
            return value.is_object() && !value.is_null() && !value.is_discarded();
        case JsonType::ARRAY:
            return CheckArrayValueType(value, arrayType);
        default:
            APP_LOGE("not support valueType: %{public}d", static_cast<int32_t>(valueType));
            return false;
    }
}

void GetMapObject(const nlohmann::json &jsonObject,
    const nlohmann::detail::iter_impl<const nlohmann::json> &end,
    const std::string &key, const nlohmann::json *&outPtr,
    JsonType valueType, ArrayType arrayType,
    bool isNecessary, int32_t &parseResult)
{
    if (parseResult != ERR_OK) {
        return;
    }
    auto iter = jsonObject.find(key);
    if (iter != end) {
        if (!iter->is_object()) {
            APP_LOGE("type error %{public}s not map object", key.c_str());
            parseResult = ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR;
            return;
        }
        for (const auto &[mapKey, mapValue] : iter->items()) {
            if (valueType == JsonType::ARRAY && arrayType == ArrayType::OBJECT) {
                // vector-value map: use dedicated validator to avoid changing
                // CheckArrayValueType which is shared with GetMapValueIfFindKey
                if (!CheckArrayOfObjects(mapValue)) {
                    APP_LOGE("type error %{public}s.%{public}s value not array of objects",
                        key.c_str(), std::string(mapKey).c_str());
                    parseResult = ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR;
                    return;
                }
            } else if (!CheckMapValueType(mapValue, valueType, arrayType)) {
                APP_LOGE("type error %{public}s.%{public}s value type mismatch",
                    key.c_str(), std::string(mapKey).c_str());
                parseResult = ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR;
                return;
            }
        }
        outPtr = &(*iter);
        return;
    }
    if (isNecessary) {
        APP_LOGE("profile prop %{public}s missing", key.c_str());
        parseResult = ERR_APPEXECFWK_PARSE_PROFILE_MISSING_PROP;
    }
}

bool ParseUninstallUserKey(const std::string &key, int32_t &userId, int32_t &appIndex)
{
    auto underLinePos = key.find(Constants::FILE_UNDERLINE);
    if (underLinePos != std::string::npos) {
        if (!OHOS::StrToInt(key.substr(0, underLinePos), userId)) {
            return false;
        }
        if (!OHOS::StrToInt(key.substr(underLinePos + 1), appIndex)) {
            return false;
        }
    } else {
        if (!OHOS::StrToInt(key, userId)) {
            return false;
        }
    }
    return true;
}

template<typename T>
bool ReadInteger(const Json &object, const char *key, T &number, bool required = true)
{
    auto it = object.find(key);
    if (it == object.end()) {
        return !required;
    }
    if (!it->is_number_integer()) {
        return false;
    }
    number = it->get<T>();
    return true;
}

bool ReadIdentity(const Json &object, AtmBundleRecoveryInfo &info)
{
    return object.is_object() && ReadInteger(object, UID, info.uid) &&
        ReadInteger(object, ACCESS_TOKEN_ID, info.accessTokenId) &&
        ReadInteger(object, ACCESS_TOKEN_ID_EX, info.accessTokenIdEx);
}

bool ParseModulePaths(const Json &root, std::vector<std::string> &paths)
{
    const Json *modules = nullptr;
    int32_t parseResult = ERR_OK;
    GetMapObject(root, root.end(), INNER_MODULE_INFO, modules,
        JsonType::OBJECT, ArrayType::NOT_ARRAY, true, parseResult);
    if (modules == nullptr || modules->empty()) {
        return false;
    }
    for (const auto &module : *modules) {
        std::string path;
        // Missing hapPath has the historical empty-string meaning (unpacked installation).
        GetStrValueIfFindKey(module, module.end(), MODULE_HAP_PATH, path, false, parseResult);
        if (parseResult != ERR_OK) {
            return false;
        }
        paths.push_back(std::move(path));
    }
    return true;
}

bool ParseInstances(const Json &user, const char *field, const AtmBundleRecoveryInfo &parent,
    std::set<std::pair<int32_t, int32_t>> &identities, std::vector<AtmBundleRecoveryInfo> &infos)
{
    const Json *children = nullptr;
    int32_t parseResult = ERR_OK;
    GetMapObject(user, user.end(), field, children,
        JsonType::OBJECT, ArrayType::NOT_ARRAY, false, parseResult);
    if (parseResult != ERR_OK) {
        return false;
    }
    if (children == nullptr) {
        return true;
    }
    for (const auto &child : children->items()) {
        AtmBundleRecoveryInfo info = parent;
        if (!ReadIdentity(child.value(), info) || !ReadInteger(child.value(), USER_ID, info.userId) ||
            !ReadInteger(child.value(), APP_INDEX, info.appIndex) || info.userId != parent.userId ||
            info.appIndex == Constants::DEFAULT_APP_INDEX || child.key() != std::to_string(info.appIndex) ||
            !identities.emplace(info.userId, info.appIndex).second) {
            return false;
        }
        infos.push_back(std::move(info));
    }
    return true;
}

bool ParseUsers(const Json &root, const AtmBundleRecoveryInfo &base, std::vector<AtmBundleRecoveryInfo> &infos)
{
    const Json *users = nullptr;
    int32_t parseResult = ERR_OK;
    GetMapObject(root, root.end(), INNER_BUNDLE_USER_INFOS, users,
        JsonType::OBJECT, ArrayType::NOT_ARRAY, true, parseResult);
    if (users == nullptr || users->empty()) {
        return false;
    }
    std::set<std::pair<int32_t, int32_t>> identities;
    for (const auto &user : users->items()) {
        AtmBundleRecoveryInfo info = base;
        const auto &value = user.value();
        const auto userInfo = value.find(BUNDLE_USER_INFO);
        if (!ReadIdentity(value, info) || userInfo == value.end() || !userInfo->is_object() ||
            !ReadInteger(*userInfo, USER_ID, info.userId) ||
            user.key() != base.bundleName + Constants::FILE_UNDERLINE + std::to_string(info.userId) ||
            !identities.emplace(info.userId, info.appIndex).second) {
            return false;
        }
        std::string name = base.bundleName;
        GetStrValueIfFindKey(value, value.end(), BUNDLE_NAME, name, false, parseResult);
        if (parseResult != ERR_OK || name != base.bundleName) {
            return false;
        }
        infos.push_back(info);
        if (!ParseInstances(value, CLONE_INFOS, info, identities, infos)) {
            return false;
        }
    }
    return true;
}

bool ParseBundleInfo(const std::string &key, const Json &root, AtmBundleRecoveryInfo &info)
{
    const auto bundleInfo = root.find(BASE_BUNDLE_INFO);
    if (bundleInfo == root.end() || !bundleInfo->is_object()) {
        return false;
    }
    const auto &bundle = *bundleInfo;
    bool secondary = false;
    int32_t policy = static_cast<int32_t>(Policy::UNSPECIFIED);
    int32_t parseResult = ERR_OK;
    GetStrValueIfFindKey(bundle, bundle.end(), NAME, info.bundleName, true, parseResult);
    GetBoolValueIfFindKey(bundle, bundle.end(), IS_PREINSTALL_APP,
        info.isPreInstallApp, false, parseResult);
    GetBoolValueIfFindKey(root, root.end(), IS_DUAL_MODE_CLONE_APP, secondary, false, parseResult);
    if (parseResult != ERR_OK || info.bundleName.empty() ||
        !ReadInteger(bundle, DEVICE_MODE_DISTRIBUTION_POLICY, policy, false) ||
        policy > static_cast<int32_t>(Policy::FULL_COMPATIBLE_DIFFERENT_PACKAGE) ||
        !ReadInteger(root, APP_INDEX, info.appIndex, false) ||
        secondary != (key == SECONDARY_PREFIX + info.bundleName)) {
        return false;
    }
    if (secondary) {
        if (info.appIndex != Constants::DEFAULT_APP_INDEX &&
            info.appIndex != Constants::DUAL_MODE_CLONE_APP_INDEX) {
            return false;
        }
        info.appIndex = Constants::DUAL_MODE_CLONE_APP_INDEX;
    }
    if (policy == static_cast<int32_t>(Policy::UNIVERSAL_DIFFERENT_PACKAGE) ||
        policy == static_cast<int32_t>(Policy::PARTIAL_COMPATIBLE_DIFFERENT_PACKAGE) ||
        policy == static_cast<int32_t>(Policy::FULL_COMPATIBLE_DIFFERENT_PACKAGE)) {
        info.mode = secondary ? SECONDARY_MODE : PRIMARY_MODE;
    }
    return true;
}

Json ParseRecordJson(const std::string &value)
{
    // Reject duplicate fields instead of silently accepting the last identity value.
    bool duplicateKey = false;
    std::vector<std::set<std::string>> objectKeys;
    auto callback = [&duplicateKey, &objectKeys](int, Json::parse_event_t event, Json &parsed) {
        if (event == Json::parse_event_t::object_start) {
            objectKeys.emplace_back();
        } else if (event == Json::parse_event_t::object_end) {
            objectKeys.pop_back();
        } else if (event == Json::parse_event_t::key) {
            duplicateKey |= !objectKeys.back().insert(parsed.get<std::string>()).second;
        }
        return true;
    };
    auto root = Json::parse(value, callback, false);
    if (root.is_discarded() || !root.is_object()) {
        return false;
    }
    if (duplicateKey) {
        return {};
    }
    return root;
}
} // namespace

bool ParseAtmRecoveryRecord(const std::string &key, const std::string &value,
    std::vector<AtmBundleRecoveryInfo> &infos)
{
    infos.clear();
    const auto root = ParseRecordJson(value);
    AtmBundleRecoveryInfo base;
    if (root.is_object() && ParseBundleInfo(key, root, base) && ParseModulePaths(root, base.hapPaths) &&
        ParseUsers(root, base, infos)) {
        return true;
    }
    infos.clear();
    return false;
}

bool ParseUninstallRecord(const std::string &bundleName, const std::string &value,
    std::vector<AtmBundleRecoveryInfo> &infos)
{
    infos.clear();
    auto record = nlohmann::json::parse(value, nullptr, false);
    if (record.is_discarded() || !record.is_object()) {
        return false;
    }
    if (bundleName.empty() || !record.is_object()) {
        return false;
    }
    const auto users = record.find(USER_INFOS);
    if (users == record.end() || !users->is_object() || users->empty()) {
        return false;
    }
    for (const auto &[key, user] : users->items()) {
        AtmBundleRecoveryInfo info;
        info.isUninstalled = true;
        info.bundleName = bundleName;
        if (!ParseUninstallUserKey(key, info.userId, info.appIndex) || !user.is_object()) {
            infos.clear();
            return false;
        }
        if (!ReadIdentity(user, info)) {
            infos.clear();
            return false;
        }
        infos.push_back(std::move(info));
    }
    return true;
}
} // namespace OHOS::AppExecFwk::AtmRecovery