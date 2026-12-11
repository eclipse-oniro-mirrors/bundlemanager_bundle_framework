/*
 * Copyright (c) 2024-2026 Huawei Device Co., Ltd.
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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_CACHE_MGR_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_CACHE_MGR_H

#include <mutex>
#include <vector>

#include "account_helper.h"
#include "app_log_tag_wrapper.h"
#include "bundle_data_mgr.h"
#include "event_report.h"
#include "inner_bundle_clone_common.h"
#include "install_param.h"
#include "installd_client.h"
#include "ipc_skeleton.h"
#include "process_cache_callback_interface.h"
#include "system_ability_helper.h"

namespace OHOS {
namespace AppExecFwk {
class BundleCacheMgr {
public:
    static std::vector<std::string> GetBundleCachePath(const std::string &bundleName, const int32_t userId,
        const int32_t appIndex, const std::vector<std::string> &moduleNameList);
    static void ReportCacheTimeOutEvent(HighRiskOperationType operation,
        int32_t userId, int64_t startTime, int64_t endTime);
    /**
     * @brief get cache size of all bundle.
     * @param validBundles indicates the tuple of <bundleName, moduleNames, appCloneIndexes>
     * @param cacheStat indicates the result of all bundle cache size
     * @return Returns ERR_OK if get all bundle cache size; returns errCode otherwise.
     */
    static void GetBundleCacheSize(const std::vector<std::tuple<std::string,
        std::vector<std::string>, std::vector<int32_t>>> &validBundles,
        const int32_t userId, uint64_t &cacheStat);
    static void GetBundleCacheSizeByAppIndex(const std::string &bundleName, int32_t userId,
        int32_t appIndex, const std::vector<std::string> &moduleNames, uint64_t &cacheStat);
    static ErrCode GetBundleInodeCount(int32_t uid, uint64_t &inodeCount,
        const std::string &bundleName = "", int32_t userId = -1, int32_t appIndex = 0);
    static ErrCode GetAllBundleCacheStat(const sptr<IProcessCacheCallback> processCacheCallback);
    static ErrCode CleanBundleCloneCache(const std::string &bundleName, int32_t userId,
        int32_t appCloneIndex, const std::vector<std::string> &moduleNames);
    static ErrCode CleanBundleCache(const std::vector<std::tuple<std::string,
        std::vector<std::string>, std::vector<int32_t>>> &validBundles, int32_t userId);
    static ErrCode CleanAllBundleCache(const sptr<IProcessCacheCallback> processCacheCallback);
    static bool TryMarkCleaning(const std::string &bundleName, const int32_t userId, const int32_t appIndex);
    static void TryMarkCleaning();
    static void MarkCleaningDone(const std::string &bundleName, const int32_t userId, const int32_t appIndex);
    static void MarkCleaningDone();
    static bool TryMarkAllCleaning();
    static bool TryMarkAppCleaning(const std::string &bundleName, const int32_t userId,
        const int32_t appIndex);
    /**
     * @brief clean cache of a specified application and get the cleaned size.
     * @param bundleName indicates the bundle name of the application.
     * @param userId indicates the user id.
     * @param appIndex indicates the app index.
     * @param moduleNames indicates the module names.
     * @param cleanedSize indicates the size of the cache data that is cleaned.
     * @return Returns ERR_OK if clean cache; returns errCode otherwise.
     */
    static ErrCode CleanBundleCacheWithSize(const std::string &bundleName, int32_t userId,
        int32_t appIndex, const std::vector<std::string> &moduleNames, uint64_t &cleanedSize);
    /**
     * @brief clean cache of all bundles and get the cleaned size.
     * @param processCacheCallback indicates the callback to be invoked for returning the result and the cleaned size.
     * @return Returns ERR_OK if clean all bundle cache; returns errCode otherwise.
     */
    static ErrCode CleanAllBundleCacheWithSize(const sptr<IProcessCacheCallback> &processCacheCallback);

private:
    static void CleanAllBundleCacheTaskWithSize(
        const std::vector<std::tuple<std::string, std::vector<std::string>, std::vector<int32_t>>> &validBundles,
        int32_t userId, const sptr<IProcessCacheCallback> &processCacheCallback, int64_t startTime,
        const std::string &callerApp);
    // Per-bundle/clone-app clean loop used by CleanAllBundleCacheTaskWithSize; returns the aggregate result
    // and updates cleanedSize.
    static ErrCode CleanAllBundleCacheLoopWithSize(
        const std::vector<std::tuple<std::string, std::vector<std::string>, std::vector<int32_t>>> &validBundles,
        int32_t userId, uint64_t &cleanedSize, int32_t &cleanedAppCount);

    inline static std::atomic<bool> isCleaningAllCache_{false};
    inline static std::shared_mutex cleaningMutex_;
    inline static std::unordered_set<std::string> cleaningList_;
};
} // AppExecFwk
} // OHOS

#endif // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_CACHE_MGR_H