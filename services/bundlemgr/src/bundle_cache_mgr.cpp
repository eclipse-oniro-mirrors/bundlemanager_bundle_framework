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

#include "app_log_tag_wrapper.h"
#include "bundle_cache_mgr.h"

#include <chrono>
#include <cinttypes>
#include <unordered_map>
#include "bms_extension_client.h"
#include "dual_mode_helper.h"
#include "process_cache_callback_host.h"
#include "bundle_common_event_mgr.h"
#include "bundle_mgr_service.h"
#include "bundle_util.h"
#include "res_sched_client.h"
#include "res_type.h"
#include "scope_guard.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr int32_t INVALID_APP_INDEX = 0;
constexpr size_t INDEX_BUNDLE_NAME = 0;
constexpr size_t INDEX_MODULE_NAMES = 1;
constexpr size_t INDEX_CLONE_APP_INDEX = 2;
constexpr int64_t TOTAL_TIMEOUT_MS = 60000;
constexpr int64_t CACHE_TIMEOUT_MS = 20000;
constexpr int64_t CLEAN_CACHE_TIMEOUT_MS = 20000;
constexpr const char* CLEAN_ALL_CACHE_EXT_TYPE_KEY = "extType";
constexpr const char* CLEAN_ALL_CACHE_EXT_TYPE = "10047";

void ReportCleanAllCachePerfScene(int64_t value)
{
    std::unordered_map<std::string, std::string> payload;
    payload[CLEAN_ALL_CACHE_EXT_TYPE_KEY] = CLEAN_ALL_CACHE_EXT_TYPE;
    ResourceSchedule::ResSchedClient::GetInstance().ReportData(
        ResourceSchedule::ResType::RES_TYPE_KEY_PERF_SCENE, value, payload);
}

// ext returns these two codes when unavailable/not-participating (no-fault); any other non-OK code is a real failure
bool IsExtRealFailure(ErrCode ret)
{
    return ret != ERR_OK
        && ret != ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR
        && ret != ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR;
}

void HandleExtCleanResult(int32_t userId, int32_t &result)
{
    auto extCallback = sptr<ProcessCacheCallbackHost>(new ProcessCacheCallbackHost());
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    ErrCode extRet = bmsExtensionClient->ClearAllBundleCache(userId, extCallback->AsObject());
    if (extRet != ERR_OK) {
        if (IsExtRealFailure(extRet)) {
            LOG_E(BMS_TAG_EXT, "ClearAllBundleCache extension failed, ret: %{public}d", extRet);
        }
        return;
    }
    int32_t extResult = ERR_OK;
    if (!extCallback->WaitForCleanRet(CLEAN_CACHE_TIMEOUT_MS, extResult)) {
        LOG_E(BMS_TAG_EXT, "ClearAllBundleCache extension timeout");
        return;
    }
    if (extResult != ERR_OK && result == ERR_OK) {
        result = extResult;
    }
}
}

std::vector<std::string> BundleCacheMgr::GetBundleCachePath(const std::string &bundleName,
    const int32_t userId, const int32_t appIndex, const std::vector<std::string> &moduleNameList)
{
    std::string bundleNameDir = bundleName;
    std::vector<std::string> cachePaths;
    if (appIndex < INVALID_APP_INDEX) {
        return cachePaths;
    }
    if (appIndex > 0) {
        bundleNameDir = BundleCloneCommonHelper::GetCloneDataDir(bundleName, appIndex);
    } else {
        // dual-mode: clone app's cache paths are keyed by the effective (prefixed) name.
        if (DualModeHelper::IsDualModeDevice()) {
            auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
            if (dataMgr != nullptr) {
                InnerBundleInfo info;
                if (dataMgr->FetchInnerBundleInfo(bundleName, info) && info.IsDualModeCloneApp()) {
                    bundleNameDir = DualModeHelper::GetDualModeBundleName(bundleName);
                }
            }
        }
    }
    
    std::string elBase;
    for (const auto &el : ServiceConstants::FULL_BUNDLE_EL) {
        elBase = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + el + ServiceConstants::PATH_SEPARATOR +
            std::to_string(userId) + ServiceConstants::BASE + bundleNameDir + ServiceConstants::PATH_SEPARATOR;
        std::string baseCachePath = elBase + Constants::CACHE_DIR;
        cachePaths.emplace_back(baseCachePath);

        if (ServiceConstants::BUNDLE_EL[1] == el) {
            baseCachePath = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + el +
                ServiceConstants::PATH_SEPARATOR + std::to_string(userId) + ServiceConstants::SHAREFILES +
                bundleNameDir + ServiceConstants::PATH_SEPARATOR + Constants::CACHE_DIR;
            cachePaths.emplace_back(baseCachePath);
        }
        for (const auto &moduleName : moduleNameList) {
            std::string moduleCachePath = elBase + ServiceConstants::HAPS + moduleName +
                ServiceConstants::PATH_SEPARATOR + Constants::CACHE_DIR;
            cachePaths.emplace_back(moduleCachePath);
            if (ServiceConstants::BUNDLE_EL[1] == el) {
                moduleCachePath = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + el +
                    ServiceConstants::PATH_SEPARATOR + std::to_string(userId) + ServiceConstants::SHAREFILES +
                    bundleNameDir + ServiceConstants::HAPS + moduleName + ServiceConstants::PATH_SEPARATOR +
                    Constants::CACHE_DIR;
                cachePaths.emplace_back(moduleCachePath);
            }
        }
    }
    return cachePaths;
}

void BundleCacheMgr::ReportCacheTimeOutEvent(HighRiskOperationType operation,
    int32_t userId, int64_t startTime, int64_t endTime)
{
    EventInfo eventInfo;
    eventInfo.actionType = static_cast<int32_t>(HighRiskActionType::CACHE_TIMEOUT);
    eventInfo.operationType = static_cast<int32_t>(operation);
    eventInfo.userId = userId;
    eventInfo.startTime = startTime;
    eventInfo.endTime = endTime;
    EventReport::SendHighRiskEvent(eventInfo);
}

void BundleCacheMgr::GetBundleCacheSize(const std::vector<std::tuple<std::string,
    std::vector<std::string>, std::vector<int32_t>>> &validBundles, const int32_t userId,
    uint64_t &cacheStat)
{
    auto startTime = std::chrono::steady_clock::now();
    for (const auto &item : validBundles) {
        std::string bundleName = std::get<INDEX_BUNDLE_NAME>(item);
        std::vector<std::string> moduleNames = std::get<INDEX_MODULE_NAMES>(item);
        std::vector<int32_t> allCloneAppIndex = std::get<INDEX_CLONE_APP_INDEX>(item);
        for (const auto &appIndex : allCloneAppIndex) {
            // Calculate the remaining timeout time
            auto currentTime = std::chrono::steady_clock::now();
            auto elapsedTime = std::chrono::duration_cast<std::chrono::milliseconds>(currentTime - startTime).count();
            auto remainingTime = TOTAL_TIMEOUT_MS - elapsedTime;
            if (remainingTime <= 0) {
                APP_LOGW("timeout");
                return;
            }
            std::vector<std::string> cachePaths = GetBundleCachePath(bundleName, userId, appIndex, moduleNames);
            int64_t cacheSize = 0;
            
            // Transfer remaining time to GetDiskUsageFromPath
            ErrCode ret = InstalldClient::GetInstance()->GetDiskUsageFromPath(
                cachePaths, bundleName, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE, cacheSize, remainingTime);
            if (ret != ERR_OK) {
                APP_LOGW("failed for %{public}s", bundleName.c_str());
                continue;
            }
            APP_LOGD("BundleCache stat: %{public}" PRId64 " bundlename: %{public}s",
                cacheSize, bundleName.c_str());
            cacheStat += static_cast<uint64_t>(cacheSize);
        }
    }
    return;
}

void BundleCacheMgr::GetBundleCacheSizeByAppIndex(const std::string &bundleName, int32_t userId,
    int32_t appIndex, const std::vector<std::string> &moduleNames, uint64_t &cacheStat)
{
    std::vector<std::string> cachePaths = GetBundleCachePath(bundleName, userId, appIndex, moduleNames);
    int64_t cacheSize = 0;
    ErrCode ret = InstalldClient::GetInstance()->GetCacheDiskUsageFromPath(cachePaths, cacheSize);
    if (ret != ERR_OK) {
        APP_LOGW_NOFUNC("BundleCache failed for %{public}s", bundleName.c_str());
        return;
    }
    LOG_NOFUNC_D(BMS_TAG_INSTALLER, "BundleCache stat: %{public}" PRId64 " bundlename: %{public}s",
        cacheSize, bundleName.c_str());
    cacheStat += static_cast<uint64_t>(cacheSize);
    return;
}

ErrCode BundleCacheMgr::GetBundleInodeCount(int32_t uid, uint64_t &inodeCount,
    const std::string &bundleName, int32_t userId, int32_t appIndex)
{
    if (uid < 0) {
        inodeCount = 0;
        APP_LOGE_NOFUNC("Invalid uid: %{public}d", uid);
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }

    uint64_t totalInodeCount = 0;
    ErrCode ret = InstalldClient::GetInstance()->GetBundleInodeCount(uid, totalInodeCount,
        bundleName, userId, appIndex);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("InodeCount failed for uid %{public}d", uid);
        return ret;
    }

    inodeCount = totalInodeCount;
    LOG_NOFUNC_D(BMS_TAG_INSTALLER, "succeeded, uid: %{public}d, inodeCount: %{public}" PRIu64,
        uid, inodeCount);

    return ERR_OK;
}

ErrCode BundleCacheMgr::GetAllBundleCacheStat(const sptr<IProcessCacheCallback> processCacheCallback)
{
    APP_LOGI("start");
    if (processCacheCallback == nullptr) {
        APP_LOGE("GetAllBundleCacheStat processCacheCallback is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    const int64_t startTime = BundleUtil::GetCurrentTimeMs();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        APP_LOGE("GetAllBundleCacheStat dataMgr is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    auto userId = AccountHelper::GetUserIdByCallerType();
    if (userId <= Constants::U1) {
        APP_LOGE("Invalid userid: %{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_PARAMETER;
    }
    std::vector<std::tuple<std::string, std::vector<std::string>, std::vector<int32_t>>> validBundles;
    dataMgr->GetBundleCacheInfos(userId, validBundles, true);
    auto getAllBundleCache = [validBundles, userId, processCacheCallback, startTime]() {
        uint64_t cacheStat = 0;
        APP_LOGI("thread for GetBundleCacheSize start");
        GetBundleCacheSize(validBundles, userId, cacheStat);
        APP_LOGI("bms cache size: %{public}" PRIu64, cacheStat);
        // Query in-lake (BMS-ext) cache; best-effort, accumulate only on success
        int64_t extCacheSize = 0;
        auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
        ErrCode extRet = bmsExtensionClient->GetAllBundleCacheSize(userId, extCacheSize);
        if (extRet == ERR_OK && extCacheSize > 0) {
            cacheStat += static_cast<uint64_t>(extCacheSize);
            LOG_I(BMS_TAG_EXT, "extension cache size: %{public}" PRId64, extCacheSize);
        } else if (extRet == ERR_OK) {
            LOG_W(BMS_TAG_EXT, "extension cache size invalid, skipped: %{public}" PRId64, extCacheSize);
        } else {
            LOG_W(BMS_TAG_EXT, "get all bundle cache size from extension failed, ret: %{public}d", extRet);
        }
        processCacheCallback->OnGetAllBundleCacheFinished(cacheStat);
        APP_LOGI_NOFUNC("GetAllBundleCacheStat size: %{public}" PRIu64, cacheStat);
        auto endTime = BundleUtil::GetCurrentTimeMs();
        auto elapsedTime = endTime - startTime;
        if (elapsedTime >= CACHE_TIMEOUT_MS) {
            ReportCacheTimeOutEvent(HighRiskOperationType::GET_ALL_BUNDLE_CACHE_STAT_TIMEOUT,
                userId, startTime, endTime);
        }
    };
    std::thread(getAllBundleCache).detach();
    APP_LOGI("GetAllBundleCacheStat succeed");
    return ERR_OK;
}

ErrCode BundleCacheMgr::CleanBundleCloneCache(const std::string &bundleName, int32_t userId,
    int32_t appCloneIndex, const std::vector<std::string> &moduleNames)
{
    std::vector<std::string> cachePaths = GetBundleCachePath(bundleName, userId, appCloneIndex, moduleNames);
    int32_t result = ERR_OK;
    for (const auto& cache : cachePaths) {
        int32_t ret = InstalldClient::GetInstance()->CleanBundleDataDir(cache, bundleName, userId);
        if (ret != ERR_OK) {
            result = ret;
            APP_LOGW("CleanBundleDataDir failed, path: %{private}s", cache.c_str());
        }
    }
    return result;
}

ErrCode BundleCacheMgr::CleanBundleCache(const std::vector<std::tuple<std::string,
    std::vector<std::string>, std::vector<int32_t>>> &validBundles, int32_t userId)
{
    int32_t result = ERR_OK;
    for (const auto &item : validBundles) {
        // get cache path for every bundle(contains clone and module)
        std::string bundleName = std::get<INDEX_BUNDLE_NAME>(item);
        std::vector<std::string> moduleNames = std::get<INDEX_MODULE_NAMES>(item);
        std::vector<int32_t> allCloneAppIndex = std::get<INDEX_CLONE_APP_INDEX>(item);
        for (const auto &appIndex : allCloneAppIndex) {
            int32_t ret = CleanBundleCloneCache(bundleName, userId, appIndex, moduleNames);
            if (ret != ERR_OK) {
                result = ret;
                APP_LOGW("CleanBundleCloneCache %{public}s failed, userId: %{public}d, appIndex: %{public}d",
                    bundleName.c_str(), userId, appIndex);
            }
        }
    }
    return result;
}
 
ErrCode BundleCacheMgr::CleanAllBundleCache(const sptr<IProcessCacheCallback> processCacheCallback)
{
    APP_LOGI("start");
    if (processCacheCallback == nullptr) {
        APP_LOGE("processCacheCallback is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    const int64_t startTime = BundleUtil::GetCurrentTimeMs();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto userId = AccountHelper::GetUserIdByCallerType();
    if (userId <= Constants::U1) {
        APP_LOGE("Invalid userid: %{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_PARAMETER;
    }
    std::vector<std::tuple<std::string, std::vector<std::string>, std::vector<int32_t>>> validBundles;
    dataMgr->GetBundleCacheInfos(userId, validBundles, true);
    if (!validBundles.empty()) {
        ReportCleanAllCachePerfScene(0);
        auto CleanAllBundleCache = [validBundles, userId, processCacheCallback, startTime]() {
            BundleCacheMgr::TryMarkCleaning();
            ScopeGuard guard([]() {
                BundleCacheMgr::MarkCleaningDone();
            });
            ErrCode result = ERR_OK;
            APP_LOGI("thread for CleanBundleCache start");
            result = CleanBundleCache(validBundles, userId);
            HandleExtCleanResult(userId, result);
            LOG_I(BMS_TAG_EXT, "ClearAllBundleCache final result: %{public}d", result);
            ReportCleanAllCachePerfScene(1);
            processCacheCallback->OnCleanAllBundleCacheFinished(result);
            auto endTime = BundleUtil::GetCurrentTimeMs();
            auto elapsedTime = endTime - startTime;
            if (elapsedTime >= CACHE_TIMEOUT_MS) {
                ReportCacheTimeOutEvent(HighRiskOperationType::CLEAN_ALL_BUNDLE_CACHE_TIMEOUT,
                    userId, startTime, endTime);
            }
        };
        std::thread(CleanAllBundleCache).detach();
    } else {
        processCacheCallback->OnCleanAllBundleCacheFinished(ERR_OK);
    }
    return ERR_OK;
}

bool BundleCacheMgr::TryMarkCleaning(const std::string &bundleName, const int32_t userId, const int32_t appIndex)
{
    std::unique_lock lock(cleaningMutex_);
    if (isCleaningAllCache_.load()) {
        return false;
    }

    auto [it, inserted] = cleaningList_.emplace(
        bundleName + "_" + std::to_string(userId) + "_" + std::to_string(appIndex));
    return inserted;
}

bool BundleCacheMgr::TryMarkAppCleaning(const std::string &bundleName, const int32_t userId,
    const int32_t appIndex)
{
    std::unique_lock lock(cleaningMutex_);
    auto [it, inserted] = cleaningList_.emplace(
        bundleName + "_" + std::to_string(userId) + "_" + std::to_string(appIndex));
    return inserted;
}

void BundleCacheMgr::TryMarkCleaning()
{
    std::unique_lock lock(cleaningMutex_);
    isCleaningAllCache_.store(true);
}

void BundleCacheMgr::MarkCleaningDone(const std::string &bundleName, const int32_t userId, const int32_t appIndex)
{
    std::unique_lock lock(cleaningMutex_);
    cleaningList_.erase(bundleName + "_" + std::to_string(userId) + "_" + std::to_string(appIndex));
}

void BundleCacheMgr::MarkCleaningDone()
{
    std::unique_lock lock(cleaningMutex_);
    isCleaningAllCache_.store(false);
}

bool BundleCacheMgr::TryMarkAllCleaning()
{
    std::unique_lock lock(cleaningMutex_);
    if (isCleaningAllCache_.load()) {
        return false;
    }
    isCleaningAllCache_.store(true);
    return true;
}

ErrCode BundleCacheMgr::CleanBundleCacheWithSize(const std::string &bundleName, int32_t userId,
    int32_t appIndex, const std::vector<std::string> &moduleNames, uint64_t &cleanedSize)
{
    uint64_t beforeSize = 0;
    GetBundleCacheSizeByAppIndex(bundleName, userId, appIndex, moduleNames, beforeSize);
    ErrCode result = CleanBundleCloneCache(bundleName, userId, appIndex, moduleNames);
    uint64_t afterSize = 0;
    GetBundleCacheSizeByAppIndex(bundleName, userId, appIndex, moduleNames, afterSize);
    if (afterSize > beforeSize) {
        APP_LOGW_NOFUNC("clean cache with size error, beforeSize = %{public}" PRIu64 ", afterSize = %{public}" PRIu64,
            beforeSize, afterSize);
    }
    cleanedSize = (afterSize > beforeSize) ? 0 : (beforeSize - afterSize);
    return result;
}

ErrCode BundleCacheMgr::CleanAllBundleCacheLoopWithSize(
    const std::vector<std::tuple<std::string, std::vector<std::string>, std::vector<int32_t>>> &validBundles,
    int32_t userId, uint64_t &cleanedSize, int32_t &cleanedAppCount)
{
    ErrCode result = ERR_OK;
    for (const auto &item : validBundles) {
        std::string bundleName = std::get<INDEX_BUNDLE_NAME>(item);
        std::vector<std::string> moduleNames = std::get<INDEX_MODULE_NAMES>(item);
        std::vector<int32_t> allCloneAppIndex = std::get<INDEX_CLONE_APP_INDEX>(item);
        for (const auto &appIndex : allCloneAppIndex) {
            if (!TryMarkAppCleaning(bundleName, userId, appIndex)) {
                LOG_I(BMS_TAG_INSTALLER, "%{public}s -u %{public}d -i %{public}d is being cleaned, skip",
                    bundleName.c_str(), userId, appIndex);
                continue;
            }
            ScopeGuard appGuard([&bundleName, &userId, &appIndex]() {
                MarkCleaningDone(bundleName, userId, appIndex);
            });
            // CleanAll targets non-running apps whose cache size stays stable during cleaning, so accumulate
            // the before-clean size directly (perf: no re-stat after each clean).
            uint64_t singleCleanedSize = 0;
            GetBundleCacheSizeByAppIndex(bundleName, userId, appIndex, moduleNames, singleCleanedSize);
            ErrCode ret = CleanBundleCloneCache(bundleName, userId, appIndex, moduleNames);
            if (ret != ERR_OK) {
                result = ret;
                APP_LOGW("CleanBundleCloneCache %{public}s failed, userId: %{public}d, appIndex: %{public}d",
                    bundleName.c_str(), userId, appIndex);
            } else {
                ++cleanedAppCount;
                cleanedSize += singleCleanedSize;
            }
        }
    }
    return result;
}

void BundleCacheMgr::CleanAllBundleCacheTaskWithSize(
    const std::vector<std::tuple<std::string, std::vector<std::string>, std::vector<int32_t>>> &validBundles,
    int32_t userId, const sptr<IProcessCacheCallback> &processCacheCallback, int64_t startTime,
    const std::string &callerApp)
{
    if (!BundleCacheMgr::TryMarkAllCleaning()) {
        APP_LOGI("CleanAllBundleCacheWithSize is already being cleaned");
        processCacheCallback->OnCleanAllBundleCacheFinishedWithSize(ERR_BUNDLE_MANAGER_CLEAN_CACHE_TASK_CONFLICT, 0);
        return;
    }
    uint64_t cleanedSize = 0;
    int32_t cleanedAppCount = 0;
    ErrCode result = ERR_OK;
    {
        ScopeGuard guard([]() {
            BundleCacheMgr::MarkCleaningDone();
        });
        APP_LOGI("thread for CleanAllBundleCacheWithSize start");
        result = CleanAllBundleCacheLoopWithSize(validBundles, userId, cleanedSize, cleanedAppCount);
        LOG_I(BMS_TAG_EXT, "CleanAllBundleCacheWithSize final result: %{public}d", result);
        ReportCleanAllCachePerfScene(1);
    }
    // release the all-cleaning mark before notifying, so an immediate retry is not spuriously rejected
    processCacheCallback->OnCleanAllBundleCacheFinishedWithSize(result, cleanedSize);
    // kit full clean: publish whenever something was actually cleaned; partial
    // failures still report the size/count that succeeded
    if (cleanedSize > 0) {
        auto commonEventMgr = DelayedSingleton<BundleCommonEventMgr>::GetInstance();
        if (commonEventMgr != nullptr) {
            commonEventMgr->NotifyCleanCacheEventAsync(
                { callerApp, userId, "cleanAllBundleCacheAndGetSize", cleanedAppCount, cleanedSize });
        }
    }
    auto endTime = BundleUtil::GetCurrentTimeMs();
    auto elapsedTime = endTime - startTime;
    if (elapsedTime >= CACHE_TIMEOUT_MS) {
        ReportCacheTimeOutEvent(HighRiskOperationType::CLEAN_ALL_BUNDLE_CACHE_TIMEOUT,
            userId, startTime, endTime);
    }
}

ErrCode BundleCacheMgr::CleanAllBundleCacheWithSize(const sptr<IProcessCacheCallback> &processCacheCallback)
{
    APP_LOGD("start");
    if (processCacheCallback == nullptr) {
        APP_LOGE("CleanAllBundleCacheWithSize processCacheCallback is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    const int64_t startTime = BundleUtil::GetCurrentTimeMs();
    auto bms = DelayedSingleton<BundleMgrService>::GetInstance();
    if (bms == nullptr) {
        APP_LOGE("BundleMgrService is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto dataMgr = bms->GetDataMgr();
    if (dataMgr == nullptr) {
        APP_LOGE("CleanAllBundleCacheWithSize dataMgr is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto userId = AccountHelper::GetUserIdByCallerType();
    if (userId <= Constants::U1) {
        APP_LOGE("Invalid userid: %{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_PARAMETER;
    }
    std::vector<std::tuple<std::string, std::vector<std::string>, std::vector<int32_t>>> validBundles;
    dataMgr->GetBundleCacheInfos(userId, validBundles, true);
    if (validBundles.empty()) {
        processCacheCallback->OnCleanAllBundleCacheFinishedWithSize(ERR_OK, 0);
        return ERR_OK;
    }
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    std::string callingBundleName;
    (void)dataMgr->GetBundleNameForUid(callingUid, callingBundleName);
    std::string callerApp = callingBundleName.empty() ? std::to_string(callingUid) : callingBundleName;
    ReportCleanAllCachePerfScene(0);
    std::thread(CleanAllBundleCacheTaskWithSize,
        validBundles, userId, processCacheCallback, startTime, callerApp).detach();
    return ERR_OK;
}
}  // namespace AppExecFwk
}  // namespace OHOS
