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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_INNER_BUNDLE_USER_INFO_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_INNER_BUNDLE_USER_INFO_H

#include "bundle_user_info.h"
#include "inner_bundle_clone_info.h"
#include "inner_cli_sandbox_info.h"
#include "ipc_group_info.h"
#include "json_util.h"
#include "plugin/plugin_bundle_info.h"

namespace OHOS {
namespace AppExecFwk {
struct InnerBundleUserInfo {
    // app install control
    bool isRemovable = true;
    bool canUninstall = true;
    bool isBundleFirstLaunched = false;

    int32_t uid = Constants::INVALID_UID;
    int32_t appUid = Constants::INVALID_UID;
    uint32_t accessTokenId = 0;
    uint64_t accessTokenIdEx = 0;

    // The time(unix time) will be recalculated
    // if the application is reinstalled after being uninstalled.
    int64_t installTime = 0;

    // The time(unix time) will be recalculated
    // if the application is uninstalled after being installed.
    int64_t updateTime = 0;

    // app first install time
    int64_t firstInstallTime = 0;
    std::string bundleName;

    std::vector<int32_t> gids;

    // dynamic icon
    std::string curDynamicIconModule;

    // alternate icon
    std::string curAlternateIconName;

    // appIndex -> cloneInfo
    std::map<std::string, InnerBundleCloneInfo> cloneInfos;

    // appIndex -> cliSandboxInfo
    std::map<std::string, InnerCliSandboxInfo> sandboxInfos;

    // use to record plugin that exist in current user
    std::unordered_set<std::string> installedPluginSet;

    // ipcGroupId -> group identity (uid/gid) allocated for this user
    std::unordered_map<std::string, IpcGroupInfo> ipcGroupInfos;

    BundleUserInfo bundleUserInfo;
    void WriteIdentityFields(nlohmann::json &record) const;

    bool HasSameInstalledIdentity(const InnerBundleUserInfo &other) const
    {
        return uid == other.uid && appUid == other.appUid && accessTokenId == other.accessTokenId &&
            accessTokenIdEx == other.accessTokenIdEx && installTime == other.installTime && updateTime == other.updateTime;
    }

    void ReplaceIdentity(const InnerBundleUserInfo &source)
    {
        for (auto &gid : gids) {
            if (gid == uid) {
                gid = source.uid;
            }
        }
        uid = source.uid;
        appUid = source.appUid;
        accessTokenId = source.accessTokenId;
        accessTokenIdEx = source.accessTokenIdEx;
    }

    bool operator() (const InnerBundleUserInfo& info) const
    {
        if (bundleName == info.bundleName) {
            return bundleUserInfo.userId == info.bundleUserInfo.userId;
        }

        return false;
    }

    static std::string AppIndexToKey(const int32_t appIndex)
    {
        return std::to_string(appIndex);
    }

    bool IsPluginInstalled(const std::string &pluginBundleName) const
    {
        return installedPluginSet.find(pluginBundleName) != installedPluginSet.end();
    }
};

void from_json(const nlohmann::json& jsonObject, InnerBundleUserInfo& bundleUserInfo);
void to_json(nlohmann::json& jsonObject, const InnerBundleUserInfo& bundleUserInfo);
} // namespace AppExecFwk
} // namespace OHOS
#endif // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_INNER_BUNDLE_USER_INFO_H
