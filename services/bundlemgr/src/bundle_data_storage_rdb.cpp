/*
 * Copyright (c) 2022-2025 Huawei Device Co., Ltd.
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

#include "bundle_data_storage_rdb.h"

#include <algorithm>
#include <future>
#include <thread>

#include "app_log_tag_wrapper.h"
#include "bundle_constants.h"
#include "bundle_exception_handler.h"
#include "bundle_service_constants.h"
#include "dual_mode_helper.h"
#include "event_report.h"
#include "user_record_key_helper.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr const char* BUNDLE_RDB_TABLE_NAME = ServiceConstants::INSTALLED_BUNDLE_TABLE;
const uint8_t MAX_THREADS = 8;  // Cap to avoid over-scheduling
const uint8_t PARALLEL_SIZE = 30;
 // Thread-local storage for results
struct ThreadResult {
    uint64_t totalSize = 0;
    std::map<std::string, InnerBundleInfo> validInfos;  // bundleName -> InnerBundleInfo
    std::vector<std::string> errorKeys;
    // Bundles needing exception handling, each kept with its DB original key so
    // the exception path re-lands them under the key they were persisted with
    // (user-record/dual-mode rows keep their prefixed identity)
    std::vector<std::pair<std::string, InnerBundleInfo>> needExceptionHandle;
    // Directly store bundles that need database update (key != bundleName)
    std::vector<std::pair<std::string, InnerBundleInfo>> needUpdateInfos;  // originalKey -> InnerBundleInfo
};

void TransResult(const std::string &key, const std::string &jsonStr, ThreadResult &result)
{
    result.totalSize += static_cast<uint64_t>(jsonStr.size());
    InnerBundleInfo innerBundleInfo;
    nlohmann::json jsonObject = nlohmann::json::parse(jsonStr, nullptr, false, true);
    // Collect error keys for later batch deletion
    if (jsonObject.is_discarded()) {
        result.errorKeys.push_back(key);
        return;
    }
    if (innerBundleInfo.FromJson(jsonObject) != ERR_OK) {
        result.errorKeys.push_back(key);
        return;
    }
    // Performance optimization: Reset privilege capability directly
    innerBundleInfo.ResetPrivilegeCapability();
    innerBundleInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    const std::string &bundleName = innerBundleInfo.GetBundleName();
    // Check if exception handling is needed (deferred to main thread). Keep the DB
    // original key with the record so it is re-landed under the key it was persisted
    // with, never collapsing a user-record/dual-mode row into the bare-name slot.
    if (innerBundleInfo.GetInstallMark().status != InstallExceptionStatus::INSTALL_FINISH) {
        result.needExceptionHandle.emplace_back(key, innerBundleInfo);
    }
    // Store in thread-local results
    // Dual-mode: keep DB original key (may be prefixed +clone-10000+) so primary/secondary
    // same-name records do not collapse during load; classification de-prefixes later.
    result.validInfos.emplace(key, innerBundleInfo);
    // This avoids the need to traverse a map later to find the mapping
    // === DUAL_MODE: Skip self-heal for dual-mode clone keys ===
    // Dual-mode clone keys (e.g., +clone-10000+com.example.app) are intentionally different
    // from bundleName (com.example.app) and should not trigger self-healing rewrite
    // === USER_ISOLATE: same for user-record keys (u<userId>+name) ===
    if (key != bundleName && !DualModeHelper::IsDualModeCloneKey(key) &&
        !UserRecordKeyHelper::IsUserRecordKey(key)) {
        result.needUpdateInfos.emplace_back(key, innerBundleInfo);
        APP_LOGD("Self-heal: marking key=%{public}s for rewrite (diff from bundleName=%{public}s)",
                  key.c_str(), bundleName.c_str());
    }
    // === DUAL_MODE / USER_ISOLATE END ===
}

// Forward declaration (definition below, same anonymous namespace): the
// exception-handling gate reuses the exact key derivation the save/delete
// paths key rows by.
std::string GetStorageKey(const InnerBundleInfo &innerBundleInfo);

void ProcessRsult(ThreadResult &result, std::shared_ptr<BundleExceptionHandler> &handler,
    std::map<std::string, InnerBundleInfo> &infos,
    std::map<std::string, InnerBundleInfo> &updateInfos)
{
    for (auto &exceptionPair : result.needExceptionHandle) {
        InnerBundleInfo &innerBundleInfo = exceptionPair.second;
        const std::string &key = exceptionPair.first;
        // Row-key consistency gate: the exception handler deletes the
        // storage row under a key re-derived from the record content, so a row
        // whose content diverges from its DB key (a corrupted row - the save
        // path keys and contents the record from the same source and cannot
        // produce it) must not enter the handler: the derived delete key would
        // point at a different, legitimate row. Mirror the load-side posture
        // (SplitLoadedDataNoLock): skip the row, keep it for forensics. Unlike
        // the load side there is no normalize-and-keep here - a normalized
        // divergent row would still be deleted by the handler, so deletion
        // safety wins.
        // An empty key is not a record identity (the save/delete
        // paths reject it - only a hand-planted corrupted row can carry it);
        // skip it like the load side does, before any comparison.
        if (key.empty()) {
            APP_LOGW("empty row key skipped in exception handling");
            continue;
        }
        if (UserRecordKeyHelper::IsUserRecordKey(key)) {
            int32_t keyUserId = Constants::INVALID_USERID;
            std::string keyBundleName;
            if (!UserRecordKeyHelper::ParseUserRecordKey(key, keyUserId, keyBundleName) ||
                keyUserId <= 0 || keyBundleName != innerBundleInfo.GetBundleName()) {
                APP_LOGW("user-record row skipped in exception handling, key:%{public}s",
                    key.c_str());
                continue;
            }
            // Key-wins mirror: the key is the record identity; a divergent
            // recordUserId is normalized to the key's owner so the handler and
            // every later derivation (the storage delete key included) follow
            // the DB row.
            if (innerBundleInfo.GetRecordUserId() != keyUserId) {
                APP_LOGW("recordUserId %{public}d diverges from its key, the key wins, "
                    "key:%{public}s", innerBundleInfo.GetRecordUserId(), key.c_str());
                innerBundleInfo.SetRecordUserId(keyUserId);
            }
        }
        // Unified final key-equivalence check for both families. The
        // segment checks above (parse, owner, name) do not guarantee the row
        // key IS the canonical key: a leading-zero key ("u0100+x" parses as
        // owner 100) and a clone-flagged record under a u key (the clone flag
        // takes priority in GetStorageKey) both pass the segments yet
        // re-derive a DIFFERENT delete key - the handler would then delete a
        // legitimate row while the planted row survives. The row key must
        // equal exactly the key the handler's delete derives.
        if (key != GetStorageKey(innerBundleInfo)) {
            APP_LOGW("row key diverges from the record content, skipped in exception "
                "handling, key:%{public}s", key.c_str());
            continue;
        }
        bool isBundleValid = true;
        handler->HandleInvalidBundle(innerBundleInfo, isBundleValid);
        if (!isBundleValid) {
            continue;
        }
        // Add valid bundle after exception handling, under its DB original key —
        // a user-record/dual-mode row keeps its prefixed identity
        // instead of polluting the shared bare-bundleName slot
        infos.emplace(key, innerBundleInfo);
    }
    for (auto &pair : result.validInfos) {
        const std::string &bundleName = pair.first;
        InnerBundleInfo &innerBundleInfo = pair.second;
        // Check if this bundle was already added via exception handling
        if (infos.find(bundleName) == infos.end()) {
            infos.emplace(bundleName, innerBundleInfo);
        }
    }
    // Directly merge needUpdateInfos - no traversal needed
    for (const auto &updatePair : result.needUpdateInfos) {
        updateInfos.emplace(updatePair.first, updatePair.second);
    }
}

// Derive the RDB storage key from the record content: dual-mode ->
// user-record (u<userId>+name) -> plain bundleName. Callers never pass a key, so the
// key always follows the record type it was persisted with.
std::string GetStorageKey(const InnerBundleInfo &innerBundleInfo)
{
    if (innerBundleInfo.IsDualModeCloneApp()) {
        // Dual-mode: secondary-mode clone apps are stored under a prefixed key (+clone-10000+name).
        // Idempotency guard: the prefix build is a pure concat, so a residue
        // name already carrying the prefix (a switched-mode leftover the save path
        // cannot produce) must pass through unchanged - prefixing it again would
        // land the row under a double-prefixed key nothing ever reads back.
        return DualModeHelper::IsDualModeCloneKey(innerBundleInfo.GetBundleName())
            ? innerBundleInfo.GetBundleName()
            : DualModeHelper::GetDualModeBundleName(innerBundleInfo.GetBundleName());
    }
    if (innerBundleInfo.GetRecordUserId() != Constants::INVALID_USERID) {
        // User-isolate: owner-user records are stored under a prefixed key (u<userId>+name).
        return UserRecordKeyHelper::MakeUserRecordKey(
            innerBundleInfo.GetRecordUserId(), innerBundleInfo.GetBundleName());
    }
    return innerBundleInfo.GetBundleName();
}
}
BundleDataStorageRdb::BundleDataStorageRdb()
{
    APP_LOGI_NOFUNC("BundleDataStorageRdb instance is created");
    BmsRdbConfig bmsRdbConfig;
    bmsRdbConfig.dbName = ServiceConstants::BUNDLE_RDB_NAME;
    bmsRdbConfig.tableName = BUNDLE_RDB_TABLE_NAME;
    rdbDataManager_ = std::make_shared<RdbDataManager>(bmsRdbConfig);
    rdbDataManager_->CreateTable();
}

BundleDataStorageRdb::~BundleDataStorageRdb()
{
    APP_LOGI_NOFUNC("BundleDataStorageRdb instance is destroyed");
}

bool BundleDataStorageRdb::LoadAllData(std::map<std::string, InnerBundleInfo> &infos)
{
    APP_LOGI_NOFUNC("Load all installed bundle data to map");
    if (rdbDataManager_ == nullptr) {
        APP_LOGE("rdbDataManager is null");
        return false;
    }

    std::map<std::string, std::string> datas;
    if (!rdbDataManager_->QueryAllData(datas)) {
        APP_LOGE("QueryAllData failed");
        return false;
    }

    TransformStrToInfo(datas, infos);
    return !infos.empty();
}

void BundleDataStorageRdb::TransformStrToInfo(
    const std::map<std::string, std::string> &datas,
    std::map<std::string, InnerBundleInfo> &infos)
{
    APP_LOGI_NOFUNC("bundle TransformStrToInfo start");
    if (rdbDataManager_ == nullptr || datas.empty()) {
        APP_LOGE_NOFUNC("rdbDataManager is null");
        return;
    }
    const size_t dataSize = datas.size();
    uint8_t actualThreads = 1;
    if (dataSize >= PARALLEL_SIZE) {
        const size_t maxTd = dataSize / PARALLEL_SIZE;
        actualThreads = std::max(uint8_t(1), static_cast<uint8_t>(std::min(maxTd, static_cast<size_t>(MAX_THREADS))));
    }
    const size_t itemsPerThread = (dataSize + actualThreads - 1) / actualThreads;
    APP_LOGI_NOFUNC("%{public}zu bundles with %{public}u threads", dataSize, actualThreads);
    std::vector<ThreadResult> threadResults(actualThreads);
    std::vector<std::future<void>> futures;
    for (uint8_t i = 0; i < actualThreads; ++i) {
        const size_t startIndex = static_cast<size_t>(i) * itemsPerThread;
        const size_t endIndex = std::min(startIndex + itemsPerThread, dataSize);
        auto startIter = datas.begin();
        std::advance(startIter, static_cast<std::map<std::string, std::string>::difference_type>(startIndex));
        auto endIter = datas.begin();
        std::advance(endIter, static_cast<std::map<std::string, std::string>::difference_type>(endIndex));
        futures.push_back(std::async(std::launch::async,
            [this, startIter, endIter, &result = threadResults[i]]() {
            for (auto iter = startIter; iter != endIter; ++iter) {
                TransResult(iter->first, iter->second, result);
            }
        }));
    }
    for (auto &future : futures) {
        future.get();
    }
    std::map<std::string, InnerBundleInfo> updateInfos;
    uint64_t totalSize = 0;
    auto handler = std::make_shared<BundleExceptionHandler>(shared_from_this());
    for (auto &result : threadResults) {
        totalSize += result.totalSize;
        for (const auto &errorKey : result.errorKeys) {
            APP_LOGE_NOFUNC("Error key: %{public}s", errorKey.c_str());
            rdbDataManager_->DeleteData(errorKey);
        }
        ProcessRsult(result, handler, infos, updateInfos);
    }
    if (updateInfos.size() > 0) {
        UpdateDataBase(updateInfos);
    }
    APP_LOGI_NOFUNC("bundle TransformStrToInfo end totalSize:%{public}" PRIu64, totalSize);
}

void BundleDataStorageRdb::UpdateDataBase(std::map<std::string, InnerBundleInfo> &infos)
{
    APP_LOGD("Begin to update database");
    EventReport::ReportDataPartitionUsageEvent();
    if (rdbDataManager_ == nullptr) {
        APP_LOGE("rdbDataManager is null");
        return;
    }

    for (const auto& item : infos) {
        // === DUAL_MODE: Skip deleting dual-mode clone keys ===
        // Dual-mode clone keys should not be deleted during self-healing rewrite
        // === USER_ISOLATE: same for user-record keys (u<userId>+name) ===
        if (DualModeHelper::IsDualModeCloneKey(item.first) ||
            UserRecordKeyHelper::IsUserRecordKey(item.first)) {
            APP_LOGD("Self-heal: skipping delete of prefixed key=%{public}s", item.first.c_str());
            continue;
        }
        // === DUAL_MODE / USER_ISOLATE END ===

        if (SaveStorageBundleInfo(item.second)) {
            rdbDataManager_->DeleteData(item.first);
        }
    }
    APP_LOGD("Update database done");
}

bool BundleDataStorageRdb::ReplaceInstalledIdentity(const std::string &key, const InnerBundleUserInfo &expected,
    const InnerBundleUserInfo &replacement)
{
    std::string original;
    if (!rdbDataManager_ || !rdbDataManager_->QueryData(key, original)) {
        return false;
    }
    auto json = nlohmann::json::parse(original, nullptr, false);
    if (json.is_discarded() || !InnerBundleInfo::ReplacePersistedIdentity(json, expected, replacement)) {
        return false;
    }
    NativeRdb::AbsRdbPredicates predicates(BUNDLE_RDB_TABLE_NAME);
    predicates.EqualTo(ServiceConstants::BMS_KEY, key);
    predicates.EqualTo(ServiceConstants::BMS_VALUE, original);
    NativeRdb::ValuesBucket values;
    values.PutString(ServiceConstants::BMS_VALUE, json.dump());
    int32_t changed = 0;
    return rdbDataManager_->UpdateData(values, predicates, changed) && changed == 1;
}

bool BundleDataStorageRdb::SaveStorageBundleInfo(const InnerBundleInfo &innerBundleInfo)
{
    EventReport::ReportDataPartitionUsageEvent();
    if (rdbDataManager_ == nullptr) {
        APP_LOGE("rdbDataManager is null");
        return false;
    }

    LOG_NOFUNC_I(BMS_TAG_COMMON, "rdb SaveStorageBundleInfo -n %{public}s", innerBundleInfo.GetBundleName().c_str());
    std::string value = innerBundleInfo.ToString();
    if (value.empty()) {
        LOG_NOFUNC_E(BMS_TAG_COMMON, "err: empty str");
        return false;
    }
    std::string storageKey = GetStorageKey(innerBundleInfo);
    if (storageKey.empty()) {
        // An empty key (a nameless shared record, or an isolated record whose name
        // fails the key rules) is not a record identity: writing it would collapse
        // every nameless record into one "" row.
        LOG_NOFUNC_E(BMS_TAG_COMMON, "err: empty storage key");
        return false;
    }
    bool ret = rdbDataManager_->InsertData(storageKey, value);
    return ret;
}

ErrCode BundleDataStorageRdb::SaveStorageBundleInfoWithCode(const InnerBundleInfo &innerBundleInfo)
{
    EventReport::ReportDataPartitionUsageEvent();
    if (rdbDataManager_ == nullptr) {
        APP_LOGE("rdbDataManager is null");
        return ERR_APPEXECFWK_NULL_PTR;
    }

    LOG_NOFUNC_I(BMS_TAG_COMMON, "rdb SaveStorageBundleInfo -n %{public}s", innerBundleInfo.GetBundleName().c_str());
    std::string value = innerBundleInfo.ToString();
    if (value.empty()) {
        LOG_NOFUNC_E(BMS_TAG_COMMON, "err: empty str");
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    std::string storageKey = GetStorageKey(innerBundleInfo);
    if (storageKey.empty()) {
        // See SaveStorageBundleInfo: an empty key is not a record identity.
        LOG_NOFUNC_E(BMS_TAG_COMMON, "err: empty storage key");
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    return rdbDataManager_->InsertDataWithCode(storageKey, value);
}


bool BundleDataStorageRdb::DeleteStorageBundleInfo(const InnerBundleInfo &innerBundleInfo)
{
    if (rdbDataManager_ == nullptr) {
        APP_LOGE("rdbDataManager is null");
        return false;
    }

    std::string storageKey = GetStorageKey(innerBundleInfo);
    if (storageKey.empty()) {
        // Deleting "" is never legitimate: it is not a record identity, and wiping
        // such a row would orphan whatever nameless record produced it.
        APP_LOGE("empty storage key");
        return false;
    }
    bool ret = rdbDataManager_->DeleteData(storageKey);
    APP_LOGD("DeleteStorageBundleInfo %{public}d", ret);
    return ret;
}
}  // namespace AppExecFwk
}  // namespace OHOS
