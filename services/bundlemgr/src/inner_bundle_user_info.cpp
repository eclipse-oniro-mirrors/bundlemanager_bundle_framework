/*
 * Copyright (c) 2022-2026 Huawei Device Co., Ltd.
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

#include "inner_bundle_user_info.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr const char* INNER_BUNDLE_USER_INFO_UID = "uid";
constexpr const char* INNER_BUNDLE_USER_INFO_APP_UID = "appUid";
constexpr const char* INNER_BUNDLE_USER_INFO_GIDS = "gids";
constexpr const char* INNER_BUNDLE_USER_INFO_ACCESS_TOKEN_ID = "accessTokenId";
constexpr const char* INNER_BUNDLE_USER_INFO_ACCESS_TOKEN_ID_EX = "accessTokenIdEx";
constexpr const char* INNER_BUNDLE_USER_INFO_BUNDLE_NAME = "bundleName";
constexpr const char* INNER_BUNDLE_USER_INFO_INSTALL_TIME = "installTime";
constexpr const char* INNER_BUNDLE_USER_INFO_UPDATE_TIME = "updateTime";
constexpr const char* INNER_BUNDLE_USER_INFO_FIRST_INSTALL_TIME = "firstInstallTime";
constexpr const char* INNER_BUNDLE_USER_INFO_BUNDLE_USER_INFO = "bundleUserInfo";
constexpr const char* INNER_BUNDLE_USER_INFO_IS_REMOVABLE = "isRemovable";
constexpr const char* INNER_BUNDLE_USER_INFO_CAN_UNINSTALL = "canUninstall";
constexpr const char* INNER_BUNDLE_USER_INFO_IS_BUNDLE_FIRST_LAUNCH = "isBundleFirstLaunched";
constexpr const char* INNER_BUNDLE_USER_INFO_CLONE_INFOS = "cloneInfos";
constexpr const char* INNER_BUNDLE_USER_INFO_SANDBOX_INFOS = "sandboxInfos";
constexpr const char* INNER_BUNDLE_USER_INFO_INSTALLED_PLUGIN_SET = "installedPluginSet";
constexpr const char* INNER_BUNDLE_USER_INFO_CUR_DYNAMIC_ICON_MODULE = "curDynamicIconModule";
constexpr const char* INNER_BUNDLE_USER_INFO_CUR_ALTERNATE_ICON_NAME = "curAlternateIconName";
constexpr const char* INNER_BUNDLE_USER_INFO_IPC_GROUP_INFOS = "ipcGroupInfos";
} // namespace

void InnerBundleUserInfo::WriteIdentityFields(nlohmann::json &record) const
{
    record[INNER_BUNDLE_USER_INFO_UID] = uid;
    record[INNER_BUNDLE_USER_INFO_APP_UID] = appUid;
    record[INNER_BUNDLE_USER_INFO_GIDS] = gids;
    record[INNER_BUNDLE_USER_INFO_ACCESS_TOKEN_ID] = accessTokenId;
    record[INNER_BUNDLE_USER_INFO_ACCESS_TOKEN_ID_EX] = accessTokenIdEx;
}

void to_json(nlohmann::json& jsonObject, const InnerBundleUserInfo& innerBundleUserInfo)
{
    jsonObject = nlohmann::json {
        {INNER_BUNDLE_USER_INFO_UID, innerBundleUserInfo.uid},
        {INNER_BUNDLE_USER_INFO_APP_UID, innerBundleUserInfo.appUid},
        {INNER_BUNDLE_USER_INFO_GIDS, innerBundleUserInfo.gids},
        {INNER_BUNDLE_USER_INFO_ACCESS_TOKEN_ID, innerBundleUserInfo.accessTokenId},
        {INNER_BUNDLE_USER_INFO_ACCESS_TOKEN_ID_EX, innerBundleUserInfo.accessTokenIdEx},
        {INNER_BUNDLE_USER_INFO_BUNDLE_NAME, innerBundleUserInfo.bundleName},
        {INNER_BUNDLE_USER_INFO_INSTALL_TIME, innerBundleUserInfo.installTime},
        {INNER_BUNDLE_USER_INFO_UPDATE_TIME, innerBundleUserInfo.updateTime},
        {INNER_BUNDLE_USER_INFO_FIRST_INSTALL_TIME, innerBundleUserInfo.firstInstallTime},
        {INNER_BUNDLE_USER_INFO_BUNDLE_USER_INFO, innerBundleUserInfo.bundleUserInfo},
        {INNER_BUNDLE_USER_INFO_IS_REMOVABLE, innerBundleUserInfo.isRemovable},
        {INNER_BUNDLE_USER_INFO_CAN_UNINSTALL, innerBundleUserInfo.canUninstall},
        {INNER_BUNDLE_USER_INFO_IS_BUNDLE_FIRST_LAUNCH, innerBundleUserInfo.isBundleFirstLaunched},
        {INNER_BUNDLE_USER_INFO_CLONE_INFOS, innerBundleUserInfo.cloneInfos},
        {INNER_BUNDLE_USER_INFO_SANDBOX_INFOS, innerBundleUserInfo.sandboxInfos},
        {INNER_BUNDLE_USER_INFO_INSTALLED_PLUGIN_SET, innerBundleUserInfo.installedPluginSet},
        {INNER_BUNDLE_USER_INFO_CUR_DYNAMIC_ICON_MODULE, innerBundleUserInfo.curDynamicIconModule},
        {INNER_BUNDLE_USER_INFO_CUR_ALTERNATE_ICON_NAME, innerBundleUserInfo.curAlternateIconName},
        {INNER_BUNDLE_USER_INFO_IPC_GROUP_INFOS, innerBundleUserInfo.ipcGroupInfos},
    };
}

void from_json(const nlohmann::json& jsonObject, InnerBundleUserInfo& innerBundleUserInfo)
{
    const auto &jsonObjectEnd = jsonObject.end();
    int32_t parseResult = ERR_OK;
    GetValueIfFindKey<int32_t>(jsonObject, jsonObjectEnd, INNER_BUNDLE_USER_INFO_UID,
        innerBundleUserInfo.uid, JsonType::NUMBER, false, parseResult, ArrayType::NOT_ARRAY);
    GetValueIfFindKey<int32_t>(jsonObject, jsonObjectEnd, INNER_BUNDLE_USER_INFO_APP_UID,
        innerBundleUserInfo.appUid, JsonType::NUMBER, false, parseResult, ArrayType::NOT_ARRAY);
    GetValueIfFindKey<std::vector<int32_t>>(jsonObject, jsonObjectEnd, INNER_BUNDLE_USER_INFO_GIDS,
        innerBundleUserInfo.gids, JsonType::ARRAY, false, parseResult, ArrayType::NUMBER);
    GetValueIfFindKey<uint32_t>(jsonObject, jsonObjectEnd, INNER_BUNDLE_USER_INFO_ACCESS_TOKEN_ID,
        innerBundleUserInfo.accessTokenId, JsonType::NUMBER, false, parseResult, ArrayType::NOT_ARRAY);
    GetValueIfFindKey<uint64_t>(jsonObject, jsonObjectEnd, INNER_BUNDLE_USER_INFO_ACCESS_TOKEN_ID_EX,
        innerBundleUserInfo.accessTokenIdEx, JsonType::NUMBER, false, parseResult, ArrayType::NOT_ARRAY);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject, jsonObjectEnd, INNER_BUNDLE_USER_INFO_BUNDLE_NAME,
        innerBundleUserInfo.bundleName, false, parseResult);
    GetValueIfFindKey<int64_t>(jsonObject, jsonObjectEnd, INNER_BUNDLE_USER_INFO_INSTALL_TIME,
        innerBundleUserInfo.installTime, JsonType::NUMBER, false, parseResult, ArrayType::NOT_ARRAY);
    GetValueIfFindKey<int64_t>(jsonObject, jsonObjectEnd, INNER_BUNDLE_USER_INFO_UPDATE_TIME,
        innerBundleUserInfo.updateTime, JsonType::NUMBER, false, parseResult, ArrayType::NOT_ARRAY);
    GetValueIfFindKey<int64_t>(jsonObject, jsonObjectEnd, INNER_BUNDLE_USER_INFO_FIRST_INSTALL_TIME,
        innerBundleUserInfo.firstInstallTime, JsonType::NUMBER, false, parseResult, ArrayType::NOT_ARRAY);
    GetValueIfFindKey<BundleUserInfo>(jsonObject, jsonObjectEnd, INNER_BUNDLE_USER_INFO_BUNDLE_USER_INFO,
        innerBundleUserInfo.bundleUserInfo, JsonType::OBJECT, false, parseResult, ArrayType::NOT_ARRAY);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject, jsonObjectEnd, INNER_BUNDLE_USER_INFO_IS_REMOVABLE,
        innerBundleUserInfo.isRemovable, false, parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject, jsonObjectEnd, INNER_BUNDLE_USER_INFO_CAN_UNINSTALL,
        innerBundleUserInfo.canUninstall, false, parseResult);
    BMSJsonUtil::GetBoolValueIfFindKey(jsonObject, jsonObjectEnd, INNER_BUNDLE_USER_INFO_IS_BUNDLE_FIRST_LAUNCH,
        innerBundleUserInfo.isBundleFirstLaunched, false, parseResult);
    {
        const nlohmann::json *mapPtr = nullptr;
        BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd,
            INNER_BUNDLE_USER_INFO_CLONE_INFOS, mapPtr,
            JsonType::OBJECT, ArrayType::NOT_ARRAY, false, parseResult);
        if (mapPtr != nullptr) {
            innerBundleUserInfo.cloneInfos = mapPtr->get<std::map<std::string, InnerBundleCloneInfo>>();
        }
    }
    {
        const nlohmann::json *mapPtr = nullptr;
        BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd,
            INNER_BUNDLE_USER_INFO_SANDBOX_INFOS, mapPtr,
            JsonType::OBJECT, ArrayType::NOT_ARRAY, false, parseResult);
        if (mapPtr != nullptr) {
            innerBundleUserInfo.sandboxInfos = mapPtr->get<std::map<std::string, InnerCliSandboxInfo>>();
        }
    }
    GetValueIfFindKey<std::unordered_set<std::string>>(jsonObject, jsonObjectEnd,
        INNER_BUNDLE_USER_INFO_INSTALLED_PLUGIN_SET,
        innerBundleUserInfo.installedPluginSet, JsonType::ARRAY, false, parseResult, ArrayType::STRING);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject, jsonObjectEnd, INNER_BUNDLE_USER_INFO_CUR_DYNAMIC_ICON_MODULE,
        innerBundleUserInfo.curDynamicIconModule, false, parseResult);
    BMSJsonUtil::GetStrValueIfFindKey(jsonObject, jsonObjectEnd, INNER_BUNDLE_USER_INFO_CUR_ALTERNATE_ICON_NAME,
        innerBundleUserInfo.curAlternateIconName, false, parseResult);
    {
        const nlohmann::json *mapPtr = nullptr;
        BMSJsonUtil::GetMapObject(jsonObject, jsonObjectEnd,
            INNER_BUNDLE_USER_INFO_IPC_GROUP_INFOS, mapPtr,
            JsonType::OBJECT, ArrayType::NOT_ARRAY, false, parseResult);
        if (mapPtr != nullptr) {
            innerBundleUserInfo.ipcGroupInfos =
                mapPtr->get<std::unordered_map<std::string, IpcGroupInfo>>();
        }
    }
    // OTA compat: records persisted before appUid existed have no "appUid" key;
    // appUid mirrors uid at this stage (the uid-to-userId parent requirement owns later migration).
    if (innerBundleUserInfo.appUid == Constants::INVALID_UID &&
        innerBundleUserInfo.uid != Constants::INVALID_UID) {
        innerBundleUserInfo.appUid = innerBundleUserInfo.uid;
    }
}
} // namespace AppExecFwk
} // namespace OHOS
