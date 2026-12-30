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

#include "bundle_data_mgr.h"

#include <algorithm>
#include <array>
#include <sys/stat.h>
#include <tuple>
#include <unordered_map>

#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
#ifdef ACCOUNT_ENABLE
#include "os_account_info.h"
#endif
#endif
#include "ability_manager_helper.h"
#include "accesstoken_kit.h"
#include "bundle_spm_manager.h"
#include "bundle_stats/bundle_stats_cache_mgr.h"
#include "account_helper.h"
#include "app_install_extended_info.h"
#include "app_mgr_client.h"
#include "app_disable_forbidden/app_disable_forbidden_mgr.h"
#include "app_log_tag_wrapper.h"
#include "app_provision_info_manager.h"
#include "bms_extension_client.h"
#include "bms_key_event_mgr.h"
#include "bms_update_selinux_mgr.h"
#include "bundle_common_event_mgr.h"
#include "bundle_data_storage_rdb.h"
#include "bundle_service_constants.h"
#include "bundle_util.h"
#include "common_event_support.h"
#include "dual_mode_helper.h"
#include "preinstall_data_storage_rdb.h"
#include "hap_token_info.h"
#include "bundle_event_callback_death_recipient.h"
#include "bundle_file_util.h"
#include "bundle_mgr_service.h"
#include "bundle_mgr_client.h"
#include "bundle_parser.h"
#include "bundle_permission_mgr.h"
#include "bundle_status_callback_death_recipient.h"
#include "user_record_key_helper.h"
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
#include "clone/clone_for_account_util.h"
#endif
#include "ipc/create_dir_param.h"
#ifdef CONFIG_POLOCY_ENABLE
#include "config_policy_utils.h"
#endif
#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
#include "default_app_mgr.h"
#endif
#include "event_report.h"
#include "hitrace_meter.h"
#include "inner_bundle_clone_common.h"
#include "installd_client.h"
#include "interfaces/hap_verify.h"
#include "ipc_skeleton.h"
#include "skills_description_manager.h"
#ifdef GLOBAL_I18_ENABLE
#include "locale_config.h"
#include "locale_info.h"
#endif
#include "mime_type_mgr.h"
#include "parameters.h"
#include "router_map_helper.h"
#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
#include "bundle_overlay_data_manager.h"
#endif
#include "bundle_extractor.h"
#include "parameter.h"
#include "scope_guard.h"
#ifdef BUNDLE_FRAMEWORK_UDMF_ENABLED
#include "type_descriptor.h"
#include "utd_client.h"
#endif

#ifdef APP_DOMAIN_VERIFY_ENABLED
#include "app_domain_verify_mgr_client.h"
#endif

#include "router_data_storage_rdb.h"
#include "shortcut_data_storage_rdb.h"
#include "system_ability_definition.h"
#include "system_ability_helper.h"
#include "ohos_account_kits.h"
#include "xcollie_helper.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr int MAX_EVENT_CALL_BACK_SIZE = 100;
constexpr int8_t DATA_GROUP_INDEX_START = 1;
constexpr int8_t IPC_GROUP_INDEX_START = 1;
constexpr int32_t IPC_GROUP_INDEX_MAX = 50000;
constexpr int8_t PROFILE_PREFIX_LENGTH = 9;
constexpr int32_t MAX_PLUGIN_CALLBACK_SIZE = 256;
constexpr uint16_t UUID_LENGTH_MAX = 512;
constexpr const char* GLOBAL_RESOURCE_BUNDLE_NAME = "ohos.global.systemres";
// freeInstall action
constexpr const char* FREE_INSTALL_ACTION = "ohos.want.action.hapFreeInstall";
// share action
constexpr const char* SHARE_ACTION = "ohos.want.action.sendData";
constexpr const char* WANT_PARAM_PICKER_SUMMARY = "ability.picker.summary";
constexpr const char* SUMMARY_TOTAL_COUNT = "totalCount";
constexpr const char* WANT_PARAM_SUMMARY = "summary";
constexpr int8_t DEFAULT_SUMMARY_COUNT = 0;
// data share
constexpr const char* DATA_PROXY_URI_PREFIX = "datashareproxy://";
constexpr int8_t DATA_PROXY_URI_PREFIX_LEN = 17;
// profile path
constexpr const char* INTENT_PROFILE_PATH = "resources/base/profile/insight_intent.json";
constexpr const char* NETWORK_PROFILE_PATH = "resources/base/profile/network_config.json";
constexpr const char* ADDITION_PROFILE_PATH = "resources/base/profile/addition.json";
constexpr const char* UTD_SDT_PROFILE_PATH = "resources/rawfile/arkdata/utd/utd.json5";
constexpr const char* PKG_CONTEXT_PROFILE_PATH = "pkgContextInfo.json";
constexpr const char* FILE_ICON_PROFILE_PATH = "resources/base/profile/file_icon.json";
constexpr const char* INSIGHT_INTENT_PROFILE_PATH = "resources/base/profile/extract_insight_intent.json";
constexpr const char* PROFILE_PATH = "resources/base/profile/";
constexpr const char* PROFILE_PREFIX = "$profile:";
constexpr const char* JSON_SUFFIX = ".json";
constexpr const char* SCHEME_HTTPS = "https";
constexpr const char* META_DATA_SHORTCUTS_NAME = "ohos.ability.shortcuts";
constexpr const char* BMS_EVENT_ADDITIONAL_INFO_CHANGED = "bms.event.ADDITIONAL_INFO_CHANGED";
constexpr const char* ACCESS_TOKEN_ID = "accessTokenId";
constexpr const char* IS_INSTALL_BY_BUNDLE_NAME = "isInstallByBundleName";
constexpr const char* IS_RECOVER = "isRecover";
constexpr const char* TYPE = "type";
constexpr const char* RESULT_CODE = "resultCode";
constexpr const char* CLONE_BUNDLE_PREFIX = "clone_";
constexpr const char* RESOURCE_STRING_PREFIX = "$string:";
constexpr const char* EMPTY_STRING = "";
constexpr const char* SHORTCUT_OPERATION_CREATE = "ADD";
constexpr const char* SHORTCUT_OPERATION_DELETE = "DEL";
constexpr const char* EXTEND_DATASIZE_PATH_SUFFIX = "/etc/hap_extend_datasize_ralations.json";
constexpr const char* HAP_EXTEND_DATASIZE_RELATIONS = "hap.extend.datasize.ralations";
constexpr const char* BUNDLE_NAME_KEY = "bundle_name";
constexpr const char* SA_UID = "sa_uid";

// BundleExtractor::GetMaxProfileUncompressedSize() returns KB while the
// profile extraction caps work in bytes.
constexpr size_t KILOBYTE = 1024;
size_t GetMaxProfileJsonSize()
{
    return static_cast<size_t>(BundleExtractor::GetMaxProfileUncompressedSize()) * KILOBYTE;
}

const std::map<ProfileType, const char*> PROFILE_TYPE_MAP = {
    { ProfileType::INTENT_PROFILE, INTENT_PROFILE_PATH },
    { ProfileType::ADDITION_PROFILE, ADDITION_PROFILE_PATH},
    { ProfileType::NETWORK_PROFILE, NETWORK_PROFILE_PATH },
    { ProfileType::UTD_SDT_PROFILE, UTD_SDT_PROFILE_PATH },
    { ProfileType::PKG_CONTEXT_PROFILE, PKG_CONTEXT_PROFILE_PATH },
    { ProfileType::FILE_ICON_PROFILE, FILE_ICON_PROFILE_PATH },
    { ProfileType::INSIGHT_INTENT_PROFILE, INSIGHT_INTENT_PROFILE_PATH },
    { ProfileType::CLOUD_PROFILE, ServiceConstants::CLOUD_PROFILE_PATH },
    { ProfileType::EASY_GO_PROFILE, EMPTY_STRING },
    { ProfileType::SHARE_FILES_PROFILE, EMPTY_STRING },
};
const std::vector<ProfileType> PROFILE_TYPES = {
    ProfileType::EASY_GO_PROFILE,
    ProfileType::SHARE_FILES_PROFILE,
};
const std::string SCHEME_END = "://";
const std::string LINK_FEATURE = "linkFeature";
const std::string ATOMIC_SERVICE_DIR_PREFIX = "+auid-";
const std::string CLONE_APP_DIR_PREFIX = "+clone-";
const std::string PLUS = "+";
constexpr const char* PARAM_URI_SEPARATOR = ":///";
constexpr const char* URI_SEPARATOR = "://";
constexpr uint8_t PARAM_URI_SEPARATOR_LEN = 4;
constexpr int8_t INVALID_BUNDLEID = -1;
constexpr int32_t DATA_GROUP_UID_OFFSET = 100000;
// Data group indexes use [1, 50000) so their uids land in [100001, 149999], splitting the per-user
// uid space evenly with ipc groups (IPC_GROUP_UID_OFFSET 150000, index [1, 50000)) and avoiding overlap.
constexpr int32_t DATA_GROUP_INDEX_MAX = 50000;
constexpr int32_t IPC_GROUP_UID_OFFSET = 150000;
constexpr int8_t ONLY_ONE_USER = 1;
constexpr const char* LAST_ALLOCATED_BUNDLE_ID_KEY = "lastAllocatedBundleId";
constexpr unsigned int OTA_CODE_ENCRYPTION_TIMEOUT = 4 * 60;
const std::string FUNCATION_HANDLE_OTA_CODE_ENCRYPTION = "BundleDataMgr::HandleOTACodeEncryption()";
const std::string BUNDLE_NAME = "BUNDLE_NAME";
const std::string SHORTCUT_ID = "SHORTCUT_ID";
const std::string USER_ID = "USER_ID";
const std::string APP_INDEX = "APP_INDEX";
#ifndef BUNDLE_FRAMEWORK_FREE_INSTALL
constexpr int APP_MGR_SERVICE_ID = 501;
#endif
#ifdef GLOBAL_RESMGR_ENABLE
const std::string DOT_SEPARATOR = ".";
const std::string COLON_SEPARATOR = ":";
const std::string PREFIX_APP = "app.";
const std::string PREFIX_DOLLAR = "$";
const std::string FIELD_MEDIA = "media";
const std::string FIELD_STRING = "string";
#endif
constexpr int32_t DYNAMIC_SHORTCUT_TYPE = 2;

// Sort infos in place: system apps first, then ascending by bundleName in each group.
// Items with the same key keep their relative order (stable).
template<typename T>
void SortInfosBySystemAppFirst(std::vector<T> &infos, const std::unordered_map<std::string, bool> &isSystemAppMap)
{
    auto isSystemApp = [&isSystemAppMap](const std::string &bundleName) {
        auto item = isSystemAppMap.find(bundleName);
        return item != isSystemAppMap.end() && item->second;
    };
    std::stable_sort(infos.begin(), infos.end(),
        [&isSystemApp](const T &first, const T &second) {
            bool isFirstSystem = isSystemApp(first.bundleName);
            bool isSecondSystem = isSystemApp(second.bundleName);
            if (isFirstSystem != isSecondSystem) {
                return isFirstSystem;
            }
            return first.bundleName < second.bundleName;
        });
}
}

BundleDataMgr::BundleDataMgr()
{
    InitStateTransferMap();
    dataStorage_ = std::make_shared<BundleDataStorageRdb>();
    preInstallDataStorage_ = std::make_shared<PreInstallDataStorageRdb>();
    sandboxAppHelper_ = DelayedSingleton<BundleSandboxAppHelper>::GetInstance();
    bundleStateStorage_ = std::make_shared<BundleStateStorage>();
    shortcutStorage_ = std::make_shared<ShortcutDataStorageRdb>();
    shortcutVisibleStorage_ = std::make_shared<ShortcutVisibleDataStorageRdb>();
    shortcutEnabledStorage_ = std::make_shared<ShortcutEnabledDataStorageRdb>();
    routerStorage_ = std::make_shared<RouterDataStorageRdb>();
    uninstallDataMgr_ = std::make_shared<UninstallDataMgrStorageRdb>();
    firstInstallDataMgr_ = std::make_shared<FirstInstallDataMgrStorageRdb>();
    baseAppUid_ = system::GetIntParameter<int32_t>("const.product.baseappid", Constants::BASE_APP_UID);
    if (baseAppUid_ < Constants::BASE_APP_UID || baseAppUid_ >= Constants::MAX_APP_UID) {
        baseAppUid_ = Constants::BASE_APP_UID;
    }
    lastAllocatedBundleId_ = baseAppUid_;
    APP_LOGI("BundleDataMgr instance is created");
}

BundleDataMgr::~BundleDataMgr()
{
    APP_LOGI("BundleDataMgr instance is destroyed");
    installStates_.clear();
    transferStates_.clear();
    bundleInfos_.clear();
}

void BundleDataMgr::DefragMemory()
{
    APP_LOGI_NOFUNC("start to defrag bundleInfos memory");
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::map<std::string, InnerBundleInfo> compactedMap(bundleInfos_);
    bundleInfos_.swap(compactedMap);
    // pool strings are not reallocated by the copy above, compact them too
    PermissionStringPool::GetInstance().Defrag();
    APP_LOGI_NOFUNC("defrag bundleInfos memory done, size: %{public}zu", bundleInfos_.size());
}

bool BundleDataMgr::LoadDataFromPersistentStorage()
{
    APP_LOGD("LoadDataFromPersistentStorage begin");
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    // === DUAL_MODE: seed the default policy set (const.bms.devicemodedistributionpolicy) when
    // the key was never persisted. Runs FIRST, before the empty-storage early return below, so
    // the default is in place from the FIRST boot on (a fresh device has an empty DB and never
    // reaches the classification path); once the key exists this is a no-op and the dual-mode
    // classification later in this call applies the value. ===
    if (DualModeHelper::IsDualModeDevice()) {
        InitDualModeDefaultPoliciesNoLock();
    }
    // Judge whether bundleState json db exists.
    // If it does not exist, create it and return the judgment result.
    bool bundleStateDbExist = bundleStateStorage_->HasBundleUserInfoJsonDb();
    // === USER_ISOLATE: load into a staging map first so the split below can route
    // user-record keys into the isolate layer while every other key keeps the
    // historical shared-layer placement (KEY values are preserved verbatim, keeping
    // same-name records of different layers/users from collapsing). ===
    std::map<std::string, InnerBundleInfo> loadedData;
    if (!dataStorage_->LoadAllData(loadedData)) {
        APP_LOGW("LoadAllData failed");
        return false;
    }

    if (loadedData.empty()) {
        APP_LOGW("persistent data is empty");
        return false;
    }

    SplitLoadedDataNoLock(loadedData);

    // Restore uid and gid before dual mode classification
    RestoreUidAndGid();

    // === DUAL_MODE: Classify apps by isDualModeCloneApp + current mode ===
    // After RestoreUidAndGid, classify apps into queryable (bundleInfos_) and
    // non-queryable (tempBundleInfos_) based on current mode.
    ClassifyDualModeAppsNoLock();

    if (!bundleStateDbExist) {
        // Compatible old bundle status in kV db
        CompatibleOldBundleStateInKvDb();
    } else {
        ResetBundleStateData();
        // Load all bundle status from json db.
        if (DualModeHelper::IsDualModeDevice()) {
            LoadAllBundleStateDataFromJsonDbDualMode();
        } else {
            LoadAllBundleStateDataFromJsonDb();
        }
    }

    SetInitialUserFlag(true);

    RestoreSandboxUidAndGid(bundleIdMap_);
    return true;
}

void BundleDataMgr::SplitLoadedDataNoLock(std::map<std::string, InnerBundleInfo> &loadedData)
{
    for (auto &item : loadedData) {
        const std::string &key = item.first;
        // An empty key is not a record identity (the save/delete paths
        // reject it - only a hand-planted corrupted row can carry it); skip it
        // like the parse-fail user-record rows, routed into no layer.
        if (key.empty()) {
            APP_LOGW("empty storage key skipped on load");
            continue;
        }
        if (!UserRecordKeyHelper::IsUserRecordKey(key)) {
            // Key-wins mirror (the u-key branch below normalizes the identity to the key's
            // user): a bare-name row with a residual recordUserId (a state the save
            // path cannot produce, only a corrupted row can) belongs to the shared
            // layer, so the in-memory copy is normalized too — without this the
            // residual identity would re-derive a u<userId>+ storage key at the next
            // direct save and fork a second row (breaking the device-wide same-name mutex).
            if (item.second.GetRecordUserId() != Constants::INVALID_USERID) {
                APP_LOGW("recordUserId %{public}d diverges from its bare-name key, the key wins, "
                    "key:%{public}s", item.second.GetRecordUserId(), key.c_str());
                item.second.SetRecordUserId(Constants::INVALID_USERID);
            }
            BundleType type = item.second.GetApplicationBundleType();
            {
                std::lock_guard<std::mutex> stateLock(stateMutex_);
                installStates_.emplace(key, InstallState::INSTALL_SUCCESS);
            }
            bundleInfos_.insert_or_assign(key, item.second);
            AddAppHspBundleName(type, key);
            continue;
        }
        // Shape hit but strict-parse failure (e.g. a corrupt u100+x row): defensive
        // skip — routed into no layer, registered in no install state, never deleted
        // (the DB row stays for forensics; the storage self-heal is exempted from
        // user-record keys, so nothing rewrites it either).
        int32_t keyUserId = Constants::INVALID_USERID;
        std::string keyBundleName;
        if (!UserRecordKeyHelper::ParseUserRecordKey(key, keyUserId, keyBundleName)) {
            APP_LOGW("invalid user-record key skipped on load, key:%{public}s", key.c_str());
            continue;
        }
        // Two-level posture: the shape level
        // above stays lenient ("u0+..." still parses, fail-safe diagnosis), but the
        // layer containment level rejects a non-positive owner - the 0 user is
        // outside the isolate domain, and a contained u0 record would be a
        // permanent orphan: every identity derivation (install-state key, storage
        // key, effective name) fails closed on the unbuildable key, so it could
        // never be uninstalled or deleted, and it would trip the same-name mutex
        // for every user. Skipped like a parse failure: no layer, no install
        // state, the DB row stays for forensics.
        if (keyUserId <= 0) {
            APP_LOGW("user-record key with non-positive owner skipped on load, key:%{public}s",
                key.c_str());
            continue;
        }
        // The key is the record identity: a record whose bundleName diverges from
        // the key's name segment (a state the save path cannot produce, only a
        // corrupted row can) is skipped like a parse failure — routed into no layer,
        // registered in no install state, the DB row stays for forensics.
        if (item.second.GetBundleName() != keyBundleName) {
            APP_LOGW("bundleName %{public}s diverges from its key name segment, skipped on load,"
                " key:%{public}s", item.second.GetBundleName().c_str(), key.c_str());
            continue;
        }
        // The key is the record identity; a divergent recordUserId (a state the
        // save path cannot produce, only a corrupted row can) is normalized to the
        // key's user so the loaded record never carries a stale owner.
        if (item.second.GetRecordUserId() != keyUserId) {
            APP_LOGW("recordUserId %{public}d diverges from its key, the key wins, key:%{public}s",
                item.second.GetRecordUserId(), key.c_str());
            item.second.SetRecordUserId(keyUserId);
        }
        BundleType type = item.second.GetApplicationBundleType();
        {
            std::lock_guard<std::mutex> stateLock(stateMutex_);
            installStates_.emplace(key, InstallState::INSTALL_SUCCESS);
        }
        userBundleInfos_[keyUserId].insert_or_assign(keyBundleName, item.second);
        // The app-service HSP name set is a bare-bundleName set (its entries are looked
        // up against bundleInfos_ and erased by bare name on uninstall), so isolate
        // records contribute the parsed name, never their DB key.
        AddAppHspBundleName(type, keyBundleName);
    }
}

bool BundleDataMgr::IsBopdModeEnabled()
{
    static const std::unordered_set<std::string> bopdModeSet = {
        "0x2", "0x3", "0x6", "0x7", "0xa", "0xe", "0xf"
    };
    std::string bopdMode = OHOS::system::GetParameter("ohos.boot.bopd.mode", "");
    return !bopdMode.empty() && bopdModeSet.find(bopdMode) != bopdModeSet.end();
}

bool BundleDataMgr::IsCleanupModeEnabled()
{
    // The SA clean framework sets ohos.boot.cleanup.mode="true" to mark the cleanup window.
    std::string cleanMode = OHOS::system::GetParameter("ohos.boot.cleanup.mode", "");
    return cleanMode == "true";
}

namespace {
// Forward declaration (the definition sits next to MakeInstallStateKey below):
// the boot-time state migration is the earliest consumer of the record-identity
// state key in this translation unit.
std::string MakeBundleStateKey(const std::string &bundleName, const InnerBundleInfo &info);
}  // namespace

void BundleDataMgr::CompatibleOldBundleStateInKvDb()
{
    // Boot-time KV -> json state migration, both layers (the split load has
    // already populated userBundleInfos_ at this point). The state row key =
    // record identity (see MakeBundleStateKey): a shared record migrates under
    // its bare key exactly as before, a dual-mode clone under its prefixed key,
    // and an isolated record under its u<userId>+<bundleName> key.
    for (const auto& bundleInfoItem : bundleInfos_) {
        for (auto& innerBundleUserInfoItem : bundleInfoItem.second.GetInnerBundleUserInfos()) {
            auto& bundleUserInfo = innerBundleUserInfoItem.second.bundleUserInfo;
            if (bundleUserInfo.IsInitialState()) {
                continue;
            }
            // save old bundle state to json db
            bundleStateStorage_->SaveBundleStateStorage(
                MakeBundleStateKey(bundleInfoItem.first, bundleInfoItem.second),
                bundleUserInfo.userId, bundleUserInfo);
        }
    }
    for (const auto& userItem : userBundleInfos_) {
        for (const auto& bundleInfoItem : userItem.second) {
            for (auto& innerBundleUserInfoItem : bundleInfoItem.second.GetInnerBundleUserInfos()) {
                auto& bundleUserInfo = innerBundleUserInfoItem.second.bundleUserInfo;
                if (bundleUserInfo.IsInitialState()) {
                    continue;
                }
                bundleStateStorage_->SaveBundleStateStorage(
                    MakeBundleStateKey(bundleInfoItem.first, bundleInfoItem.second),
                    bundleUserInfo.userId, bundleUserInfo);
            }
        }
    }
}

void BundleDataMgr::LoadAllBundleStateDataFromJsonDb()
{
    APP_LOGD("Load all bundle state start");
    std::map<std::string, std::map<int32_t, BundleUserInfo>> bundleStateInfos;
    if (!bundleStateStorage_->LoadAllBundleStateData(bundleStateInfos) || bundleStateInfos.empty()) {
        APP_LOGW("Load all bundle state failed");
        return;
    }

    for (const auto& bundleState : bundleStateInfos) {
        // User-isolate: a u<userId>+<bundleName> row routes back to the
        // per-user layer record (the split load has already populated
        // userBundleInfos_). A dirty key is skipped without guessing.
        if (ApplyUserRecordStateNoLock(bundleState.first, bundleState.second)) {
            continue;
        }
        auto infoItem = bundleInfos_.find(bundleState.first);
        if (infoItem == bundleInfos_.end()) {
            APP_LOGW("BundleName(%{public}s) not exist in cache", bundleState.first.c_str());
            continue;
        }

        InnerBundleInfo& newInfo = infoItem->second;
        for (auto& bundleUserState : bundleState.second) {
            auto& tempUserInfo = bundleUserState.second;
            newInfo.SetApplicationEnabled(tempUserInfo.enabled, bundleUserState.second.setEnabledCaller,
                bundleUserState.first);
            for (auto& disabledAbility : tempUserInfo.disabledAbilities) {
                newInfo.SetAbilityEnabled("", disabledAbility, false, bundleUserState.first);
            }
        }
    }

    APP_LOGD("Load all bundle state end");
}

void BundleDataMgr::LoadAllBundleStateDataFromJsonDbDualMode()
{
    APP_LOGD("dual-mode Load all bundle state start");
    std::map<std::string, std::map<int32_t, BundleUserInfo>> bundleStateInfos;
    if (!bundleStateStorage_->LoadAllBundleStateData(bundleStateInfos) || bundleStateInfos.empty()) {
        APP_LOGW("Load all bundle state failed");
        return;
    }

    for (const auto& bundleState : bundleStateInfos) {
        // User-isolate: a u<userId>+<bundleName> row routes back to the
        // per-user layer record (same routing as the non-dual-mode reload;
        // the u prefix and the +clone- prefix are mutually exclusive, and
        // an isolated record is never a dual-mode clone).
        if (ApplyUserRecordStateNoLock(bundleState.first, bundleState.second)) {
            continue;
        }
        // dual-mode: prefixed keys hold the clone variant's state, route to the clone record only.
        if (DualModeHelper::IsDualModeCloneKey(bundleState.first)) {
            ApplyDualModeCloneBundleState(bundleState.first, bundleState.second);
            continue;
        }
        auto infoItem = bundleInfos_.find(bundleState.first);
        if (infoItem == bundleInfos_.end()) {
            APP_LOGW("BundleName(%{public}s) not exist in cache", bundleState.first.c_str());
            continue;
        }

        InnerBundleInfo& newInfo = infoItem->second;
        if (newInfo.IsDualModeCloneApp()) {
            APP_LOGW("BundleName(%{public}s) is dual-mode clone, skip", bundleState.first.c_str());
            continue;
        }
        for (auto& bundleUserState : bundleState.second) {
            auto& tempUserInfo = bundleUserState.second;
            newInfo.SetApplicationEnabled(tempUserInfo.enabled, bundleUserState.second.setEnabledCaller,
                bundleUserState.first);
            for (auto& disabledAbility : tempUserInfo.disabledAbilities) {
                newInfo.SetAbilityEnabled("", disabledAbility, false, bundleUserState.first);
            }
        }
    }

    APP_LOGD("dual-mode Load all bundle state end");
}

void BundleDataMgr::ApplyDualModeCloneBundleState(const std::string &stateKey,
    const std::map<int32_t, BundleUserInfo> &bundleUserStates)
{
    std::string originalName;
    if (!DualModeHelper::ParseDualModeBundleName(stateKey, originalName)) {
        APP_LOGW("dual-mode state key(%{public}s) parse failed, skip", stateKey.c_str());
        return;
    }
    InnerBundleInfo *targetInfo = nullptr;
    auto infoItem = bundleInfos_.find(originalName);
    if (infoItem != bundleInfos_.end() && infoItem->second.IsDualModeCloneApp()) {
        targetInfo = &infoItem->second;
    } else {
        auto tempItem = tempBundleInfos_.find(originalName);
        if (tempItem != tempBundleInfos_.end() && tempItem->second.IsDualModeCloneApp()) {
            targetInfo = &tempItem->second;
        }
    }
    if (targetInfo == nullptr) {
        APP_LOGW("dual-mode clone record(%{public}s) not found for state key(%{public}s), skip",
            originalName.c_str(), stateKey.c_str());
        return;
    }
    for (auto& bundleUserState : bundleUserStates) {
        auto& tempUserInfo = bundleUserState.second;
        targetInfo->SetApplicationEnabled(tempUserInfo.enabled, bundleUserState.second.setEnabledCaller,
            bundleUserState.first);
        for (auto& disabledAbility : tempUserInfo.disabledAbilities) {
            targetInfo->SetAbilityEnabled("", disabledAbility, false, bundleUserState.first);
        }
    }
}

bool BundleDataMgr::ApplyUserRecordStateNoLock(const std::string &stateKey,
    const std::map<int32_t, BundleUserInfo> &bundleUserStates)
{
    if (!UserRecordKeyHelper::IsUserRecordKey(stateKey)) {
        return false;
    }
    std::string recordName;
    int32_t recordUserId = Constants::INVALID_USERID;
    if (!UserRecordKeyHelper::ParseUserRecordKey(stateKey, recordUserId, recordName)) {
        APP_LOGW("dirty user-record state key(%{public}s) skipped", stateKey.c_str());
        return true;
    }
    auto userItem = userBundleInfos_.find(recordUserId);
    if (userItem == userBundleInfos_.end()) {
        APP_LOGW("state key(%{public}s) owner %{public}d not exist in cache",
            stateKey.c_str(), recordUserId);
        return true;
    }
    auto infoItem = userItem->second.find(recordName);
    if (infoItem == userItem->second.end()) {
        APP_LOGW("BundleName(%{public}s) not exist in cache", recordName.c_str());
        return true;
    }
    InnerBundleInfo& newInfo = infoItem->second;
    for (auto& bundleUserState : bundleUserStates) {
        auto& tempUserInfo = bundleUserState.second;
        newInfo.SetApplicationEnabled(tempUserInfo.enabled, bundleUserState.second.setEnabledCaller,
            bundleUserState.first);
        for (auto& disabledAbility : tempUserInfo.disabledAbilities) {
            newInfo.SetAbilityEnabled("", disabledAbility, false, bundleUserState.first);
        }
    }
    return true;
}

void BundleDataMgr::ResetBundleStateData()
{
    for (auto& bundleInfoItem : bundleInfos_) {
        bundleInfoItem.second.ResetBundleState(Constants::ALL_USERID);
    }
    // === USER_ISOLATE: the isolate layer needs the same clean
    // baseline as the shared layer (per-owner entries exist on any device,
    // independent of the dual-mode temp layer below).
    for (auto& userItem : userBundleInfos_) {
        for (auto& bundleInfoItem : userItem.second) {
            bundleInfoItem.second.ResetBundleState(Constants::ALL_USERID);
        }
    }
    if (DualModeHelper::IsDualModeDevice()) {
        // dual-mode: hidden variants need a clean baseline as well.
        for (auto& bundleInfoItem : tempBundleInfos_) {
            bundleInfoItem.second.ResetBundleState(Constants::ALL_USERID);
        }
    }
}

namespace {
// Format tokens of the const.bms.devicemodedistributionpolicy value.
constexpr const char* DUAL_MODE_PARAM_PC_KEY = "pcmode";
constexpr const char* DUAL_MODE_PARAM_PAD_KEY = "padmode";
constexpr char DUAL_MODE_PARAM_SEGMENT_SEP = ';';
constexpr char DUAL_MODE_PARAM_KEY_VALUE_SEP = ':';
// Truncated preview length for a malformed parameter on the skip log (the value is device
// config and normally short, but a corrupted one may be arbitrarily long).
constexpr size_t DUAL_MODE_PARAM_LOG_PREVIEW_LEN = 50;

// Parse "pcmode:0,1,3,4,5,6,7,8;padmode:0,2,3,4,5,6,7,8;" into the per-mode policy CSVs.
// Segment order is free, a trailing ';' is optional and empty/unknown segments are skipped.
// On a duplicate mode key the first occurrence wins. Returns true only when BOTH mode keys
// were found with a non-empty value; the CSVs themselves are validated by the caller through
// DualModeHelper::ParsePersistedPolicies (the single validation source for policy CSVs).
bool ParseDeviceModeDistributionParam(const std::string &param,
    std::string &pcModePolicies, std::string &padModePolicies)
{
    bool hasPcMode = false;
    bool hasPadMode = false;
    size_t pos = 0;
    while (pos < param.size()) {
        size_t segmentEnd = param.find(DUAL_MODE_PARAM_SEGMENT_SEP, pos);
        size_t segmentLen = (segmentEnd == std::string::npos) ? (param.size() - pos)
            : (segmentEnd - pos);
        std::string segment = param.substr(pos, segmentLen);
        pos = (segmentEnd == std::string::npos) ? param.size() : segmentEnd + 1;
        size_t keyValueSep = segment.find(DUAL_MODE_PARAM_KEY_VALUE_SEP);
        if (keyValueSep == std::string::npos) {
            continue;  // malformed segment: skip, keep parsing the remaining ones
        }
        std::string key = segment.substr(0, keyValueSep);
        std::string value = segment.substr(keyValueSep + 1);
        if (key == DUAL_MODE_PARAM_PC_KEY && !hasPcMode) {
            pcModePolicies = value;
            hasPcMode = true;
        } else if (key == DUAL_MODE_PARAM_PAD_KEY && !hasPadMode) {
            padModePolicies = value;
            hasPadMode = true;
        }
    }
    return hasPcMode && hasPadMode && !pcModePolicies.empty() && !padModePolicies.empty();
}
}  // namespace

// === DUAL_MODE: seed the default device-mode distribution policies ===
// On a dual-mode device, when DualModeDeviceModeDistributionPolicies was never persisted (no
// explicit switch has run yet), seed it with the device-configured default: parse
// const.bms.devicemodedistributionpolicy into the per-mode policy CSVs, pick the current
// system mode's CSV (GetSysMode: 0=tablet -> padmode, 1=2in1 -> pcmode) and persist it.
// Called at the start of LoadDataFromPersistentStorage — BEFORE its empty-storage early
// return — so the default is in place from the FIRST boot on (a fresh device has an empty DB
// and never reaches the boot classification); on later boots the dual-mode classification in
// the same call applies the value. Idempotent: an existing key is never touched (an explicit
// switch result always wins). Every skip path (param missing, unparseable format, unclear
// mode, invalid policy CSV, save failure) only logs and leaves the key absent, so the boot
// classification falls back to the mode-based requirement-1 logic and a later explicit switch
// works as usual. The bms_param RDB access inside the boot bundleInfoMutex_ window follows the
// switch-path precedent (a low-frequency one-shot management op; see the note in
// FilterBundleListByDeviceModeDistributionPolicies).
void BundleDataMgr::InitDualModeDefaultPoliciesNoLock()
{
    auto bmsPara = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    if (bmsPara == nullptr) {
        APP_LOGE_NOFUNC("Dual mode: init default policies failed, bmsPara is nullptr");
        return;
    }
    // The requirement: an existing DualModeDeviceModeDistributionPolicies value is left as is.
    std::string policiesStr;
    if (bmsPara->GetBmsParam(ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY,
        policiesStr)) {
        APP_LOGD("Dual mode: policies already exist, skip default policies init");
        return;
    }
    std::string param = OHOS::system::GetParameter(
        ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICY_PARAM, "");
    if (param.empty()) {
        APP_LOGE_NOFUNC("Dual mode: no default policies param, skip default policies init");
        return;
    }
    std::string pcModePolicies;
    std::string padModePolicies;
    if (!ParseDeviceModeDistributionParam(param, pcModePolicies, padModePolicies)) {
        APP_LOGW_NOFUNC("Dual mode: default policies param malformed, skip: %{public}s",
            param.substr(0, DUAL_MODE_PARAM_LOG_PREVIEW_LEN).c_str());
        return;
    }
    // The requirement: with an unclear current mode nothing is processed, only a log is left.
    int32_t sysMode = DualModeHelper::GetSysMode();
    if (sysMode == ServiceConstants::DUAL_MODE_VALUE_INVALID) {
        APP_LOGW_NOFUNC("Dual mode: current mode unclear, skip default policies init");
        return;
    }
    std::string defaultPolicies = (sysMode == ServiceConstants::DUAL_MODE_VALUE_2IN1)
        ? pcModePolicies
        : padModePolicies;
    // Only seed a CSV the persisted-value parse accepts (single validation source); an
    // invalid configured set stays unpersisted so it cannot block a later correct seeding.
    std::set<DeviceModeDistributionPolicy> policySet;
    if (!DualModeHelper::ParsePersistedPolicies(defaultPolicies, policySet)) {
        APP_LOGW_NOFUNC("Dual mode: default policies invalid, mode %{public}d, skip: %{public}s",
            sysMode, defaultPolicies.c_str());
        return;
    }
    if (!bmsPara->SaveBmsParam(ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY,
        defaultPolicies)) {
        APP_LOGE_NOFUNC("Dual mode: save default policies failed");
        return;
    }
    APP_LOGI("Dual mode: default policies saved, mode %{public}d, policies %{public}s",
        sysMode, defaultPolicies.c_str());
}

void BundleDataMgr::ClassifyDualModeAppsNoLock()
{
    // === DUAL_MODE: Classify different-package apps (*_DIFFERENT_PACKAGE) based on current mode ===
    // Primary mode: secondary-mode apps (prefixed) → tempBundleInfos_, primary-mode apps → bundleInfos_
    // Secondary mode: primary-mode apps (non-prefixed) → tempBundleInfos_, secondary-mode apps (prefixed) → bundleInfos_
    // Final result: both maps use original bundle name as key (no prefix)
    // Note: Only different-package apps need mode-based classification; other apps stay in bundleInfos_

    // Early return if not a dual-mode device (requirement-1 behavior)
    if (!DualModeHelper::IsDualModeDevice()) {
        APP_LOGD("Dual mode: not a dual-mode device, skip classification");
        return;
    }
    bool isSecondaryMode = DualModeHelper::IsSecondaryMode();
    APP_LOGI("Dual mode: classification start, total=%{public}zu, secondary=%{public}d",
        bundleInfos_.size(), isSecondaryMode);
    // === DUAL_MODE: policy-driven classification (requirement 2, ADR-7) ===
    // Read the persisted policy set and hide filterable-policy apps not in the set. If the policy
    // set is valid, MAIN_ONLY/SUB_ONLY visibility is policy-driven (mode-based Step 3 below is
    // skipped to avoid overriding the policy set). If absent/invalid, mode-based Step 3 applies.
    bool hasValidPolicySet = ClassifyDualModeAppsByPolicyNoLock();
    // Step 1: Move all prefixed apps to tempBundleInfos_ with original name as key
    // Erase prefixed keys immediately during collection to avoid second pass
    for (auto it = bundleInfos_.begin(); it != bundleInfos_.end();) {
        const std::string &dbKey = it->first;
        const InnerBundleInfo &innerBundleInfo = it->second;
        DeviceModeDistributionPolicy policy = innerBundleInfo.GetDeviceModeDistributionPolicy();

        // Only process different-package (*_DIFFERENT_PACKAGE) apps
        if (!DualModeHelper::IsDiffPackageCategory(policy)) {
            ++it;
            continue;
        }

        // Move all prefixed apps to temp with original name as key
        if (DualModeHelper::IsDualModeCloneKey(dbKey)) {
            std::string originalName;
            DualModeHelper::ParseDualModeBundleName(dbKey, originalName);
            tempBundleInfos_[originalName] = it->second;
            // Erase immediately and get next iterator
            it = bundleInfos_.erase(it);
        } else {
            ++it;
        }
    }

    // Step 2: Based on current mode, restore apps that should be visible
    // Secondary mode: swap different-package apps from temp to bundleInfos_
    // Primary mode: all apps stay in temp (already hidden)
    if (isSecondaryMode) {
        // Erase during traversal using erase return value for safe iteration
        for (auto it = tempBundleInfos_.begin(); it != tempBundleInfos_.end();) {
            const std::string &originalName = it->first;
            const InnerBundleInfo &innerBundleInfo = it->second;
            DeviceModeDistributionPolicy policy = innerBundleInfo.GetDeviceModeDistributionPolicy();

            // Only process different-package apps
            if (!DualModeHelper::IsDiffPackageCategory(policy)) {
                ++it;
                continue;
            }

            // Move from temp to bundleInfos_. When bundleInfos_ already holds an entry under
            // the same original name, swap the two so the temp entry (clone) becomes visible in
            // bundleInfos_ and the existing entry (primary) stays hidden in tempBundleInfos_.
            // Use a local copy: `it` aliases tempBundleInfos_[originalName], so writing through
            // that key would clobber it->second before it is written back to bundleInfos_.
            // Keep the swapped primary in tempBundleInfos_ (do NOT erase) so it stays hidden.
            auto existingIt = bundleInfos_.find(originalName);
            if (existingIt != bundleInfos_.end()) {
                APP_LOGI_NOFUNC("Dual mode: -n %{public}s need change in secondary mode", originalName.c_str());
                InnerBundleInfo tempInfo = it->second;
                tempBundleInfos_[originalName] = existingIt->second;
                bundleInfos_[originalName] = tempInfo;
                ++it;
            } else {
                bundleInfos_[originalName] = it->second;
                it = tempBundleInfos_.erase(it);
            }
        }
        // Secondary mode: different-package primary variants (non-clone) still in bundleInfos_ have no
        // clone counterpart in tempBundleInfos_ (so the swap pass above skipped them). They must
        // be hidden in secondary mode — move them to tempBundleInfos_.
        for (auto it = bundleInfos_.begin(); it != bundleInfos_.end();) {
            if (DualModeHelper::IsDiffPackageCategory(it->second.GetDeviceModeDistributionPolicy())
                && !it->second.IsDualModeCloneApp()) {
                tempBundleInfos_[it->first] = it->second;
                it = bundleInfos_.erase(it);
            } else {
                ++it;
            }
        }
    }

    // Step 3: MAIN_ONLY / SUB_ONLY single-mode apps — move between bundleInfos_ and
    // tempBundleInfos_ by the original name (no clone key, one package) based on the current mode.
    // MAIN_ONLY: visible in main mode, hidden in secondary. SUB_ONLY: visible in secondary, hidden
    // in main. Different-package apps are already classified above and are left untouched here.
    // Skipped when a valid policy set exists: Step 0 already classified MAIN_ONLY/SUB_ONLY by the
    // policy set (in-set → visible, not-in-set → hidden), and mode-based defaults would override
    // that (e.g. MAIN_ONLY hidden in secondary mode despite being in the policy set).
    if (!hasValidPolicySet) {
        ClassifyDualModeAppsByDeviceModeNoLock(isSecondaryMode);
    }

    APP_LOGI("Dual mode: classification done - bundleInfos=%{public}zu, tempBundleInfos=%{public}zu",
             bundleInfos_.size(), tempBundleInfos_.size());
    // === DUAL_MODE END ===
}

// === DUAL_MODE: policy-driven classification body (requirement 2, ADR-7) ===
// Caller must hold bundleInfoMutex_. See ClassifyDualModeAppsNoLock.
bool BundleDataMgr::ClassifyDualModeAppsByPolicyNoLock()
{
    std::string policiesStr;
    auto bmsPara = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    bool hasPolicies = (bmsPara != nullptr)
        && bmsPara->GetBmsParam(ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY, policiesStr);
    if (!hasPolicies) {
        APP_LOGW_NOFUNC("Dual mode: persisted policies not exist");
        return false;
    }
    std::set<DeviceModeDistributionPolicy> policySet;
    if (!DualModeHelper::ParsePersistedPolicies(policiesStr, policySet)) {
        // Truncated preview only: the persisted value may be corrupted or arbitrarily long.
        APP_LOGE_NOFUNC("Dual mode: persisted policies invalid, fall back to requirement-1: %{public}s",
            policiesStr.substr(0, 20).c_str());
        return false;
    }

    // Hide filterable-policy (1/2/3/5/7) apps whose policy is NOT in the set. UNSPECIFIED (0)
    // always visible; different-package policies (4/6/8) excluded here (handled by mode-based
    // classification). Same-name temp guard mirrors the runtime path
    // (FilterBundleListByDeviceModeDistributionPoliciesNoLock): keep both entries on an
    // inconsistent variant pairing instead of silently overwriting the temp entry. NOTE: this
    // leaves a should-be-hidden app visible — see the runtime-path note; an occurrence
    // indicates data inconsistency needing manual investigation.
    for (auto it = bundleInfos_.begin(); it != bundleInfos_.end();) {
        DeviceModeDistributionPolicy policy = it->second.GetDeviceModeDistributionPolicy();
        if (policy != DeviceModeDistributionPolicy::UNSPECIFIED
            && !DualModeHelper::IsDiffPackageCategory(policy)
            && policySet.count(policy) == 0) {
            auto tempItem = tempBundleInfos_.find(it->first);
            if (tempItem == tempBundleInfos_.end()) {
                tempBundleInfos_[it->first] = std::move(it->second);
                it = bundleInfos_.erase(it);
                continue;
            }
            APP_LOGW("Dual mode: inconsistent variant pairing at boot, keep visible bundle=%{public}s",
                it->first.c_str());
        }
        ++it;
    }
    return true;
}

// === DUAL_MODE: mode-based classification body (requirement 1 fallback, shared since r16) ===
// Caller must hold bundleInfoMutex_. Places MAIN_ONLY/SUB_ONLY single-mode apps by the given
// mode (MAIN_ONLY visible in main mode, SUB_ONLY in secondary; the mismatched side moves to
// tempBundleInfos_). The symmetric hide/show passes converge from any starting state, so this
// is safe to call both at boot classification (no valid persisted policy set — param absent
// or parse failed) and at switch rollback (SaveBmsParam failed with no valid baseline:
// single-mode apps return to the initialization-time placement while different-package and
// filterable entries keep the failed switch's placement, converging on the next successful
// switch or reboot).
void BundleDataMgr::ClassifyDualModeAppsByDeviceModeNoLock(bool isSecondaryMode)
{
    // User-isolate: dual-mode classification addresses shared/temp-layer
    // records only; isolated records are per-owner and never migrate between
    // mode layers.
    auto shouldBeHidden = [isSecondaryMode](DeviceModeDistributionPolicy policy) {
        if (policy == DeviceModeDistributionPolicy::MAIN_ONLY) {
            return isSecondaryMode; // main-only hidden in secondary mode
        }
        if (policy == DeviceModeDistributionPolicy::SUB_ONLY) {
            return !isSecondaryMode; // sub-only hidden in main mode
        }
        return false;
    };
    // Move MAIN_ONLY/SUB_ONLY apps that should be hidden from bundleInfos_ to tempBundleInfos_.
    for (auto it = bundleInfos_.begin(); it != bundleInfos_.end();) {
        if (shouldBeHidden(it->second.GetDeviceModeDistributionPolicy())) {
            tempBundleInfos_[it->first] = it->second;
            it = bundleInfos_.erase(it);
        } else {
            ++it;
        }
    }
    // Move MAIN_ONLY/SUB_ONLY apps that should be visible from tempBundleInfos_ to bundleInfos_.
    for (auto it = tempBundleInfos_.begin(); it != tempBundleInfos_.end();) {
        DeviceModeDistributionPolicy policy = it->second.GetDeviceModeDistributionPolicy();
        if ((policy == DeviceModeDistributionPolicy::MAIN_ONLY ||
            policy == DeviceModeDistributionPolicy::SUB_ONLY) && !shouldBeHidden(policy)) {
            bundleInfos_[it->first] = it->second;
            it = tempBundleInfos_.erase(it);
        } else {
            ++it;
        }
    }
}

// === DUAL_MODE: runtime visibility switch (requirement 2) ===
ErrCode BundleDataMgr::FilterBundleListByDeviceModeDistributionPolicies(
    const std::set<DeviceModeDistributionPolicy> &policies)
{
    APP_LOGI("Dual mode: FilterBundleListByDeviceModeDistributionPolicies size=%{public}zu", policies.size());

    // Mode switch only applies to dual-mode devices; on other devices policies never take
    // effect (all apps stay visible), so reject the switch instead of persisting policies.
    if (!DualModeHelper::IsDualModeDevice()) {
        APP_LOGE_NOFUNC("FilterBundleListByDeviceModeDistributionPolicies: not a dual-mode device, reject");
        return ERR_APPEXECFWK_DUAL_MODE_DEVICE_NOT_SUPPORTED;
    }

    if (!DualModeHelper::IsValidPolicySet(policies)) {
        APP_LOGE_NOFUNC("FilterBundleListByDeviceModeDistributionPolicies invalid policies: empty, out-of-range"
            " value, or missing different-package policies (4/6/8)");
        return ERR_APPEXECFWK_DUAL_MODE_POLICY_INVALID;
    }

    // Dual-mode switch is mutually exclusive with install/update/uninstall (and with another
    // switch): take the exclusive side without blocking. A queued task holding the shared side
    // (or another in-flight switch) makes this fail fast with SWITCH_BUSY — before any lock on
    // the bundle maps, before any migration or persist, so nothing changes. Permanent errors
    // (device gate / parameter) are checked above on purpose: callers must not retry into BUSY
    // on a non-dual-mode device or with an invalid set.
    std::unique_lock<std::shared_mutex> switchLock(dualModeSwitchMutex_, std::try_to_lock);
    if (!switchLock.owns_lock()) {
        APP_LOGW("Dual mode: switch rejected, install/uninstall task or another switch in flight");
        return ERR_APPEXECFWK_DUAL_MODE_SWITCH_BUSY;
    }

    // Resolve the param helper and read the rollback baseline BEFORE taking
    // bundleInfoMutex_: the RDB read no longer sits inside the map
    // write lock, which is then held only for the migration and the save. Reading here is
    // still race-free — the exclusive switch lock is already held and this key has no other
    // production writer.
    auto bmsPara = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    if (bmsPara == nullptr) {
        APP_LOGE_NOFUNC("FilterBundleListByDeviceModeDistributionPolicies bmsPara is nullptr");
        return ERR_APPEXECFWK_DUAL_MODE_PERSIST_FAILED;
    }
    // Keep the persisted policy set as the rollback baseline (2026-08-26 order change: memory
    // migrates first, the value is persisted afterwards). A missing or corrupted baseline
    // (first switch after boot with no persisted set, or a damaged value the boot
    // classification already fell back from) cannot be replayed through the migration body —
    // on a later save failure single-mode apps fall back to the initialization-time
    // mode-based placement (r16); the other entries keep this switch's placement and converge
    // on the next successful switch or reboot.
    std::string oldPoliciesCsv;
    std::set<DeviceModeDistributionPolicy> oldPolicies;
    bool rollbackPossible = bmsPara->GetBmsParam(
        ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY, oldPoliciesCsv)
        && DualModeHelper::ParsePersistedPolicies(oldPoliciesCsv, oldPolicies);
    if (!rollbackPossible) {
        APP_LOGW_NOFUNC("Dual mode: no valid persisted policy set as rollback baseline");
    }

    // Same-set short-circuit: the requested set equals the persisted one — re-running the
    // migration would only rotate different-package entries (4/6/8) once more without any
    // policy change. The comparison is set-based only: a mode flip between two modes sharing
    // one identical set is not distinguished (one set change per flip is the contract).
    if (rollbackPossible && (oldPolicies == policies)) {
        APP_LOGI_NOFUNC("Dual mode: FilterBundleListByDeviceModeDistributionPolicies policies unchanged, skip");
        return ERR_OK;
    }

    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    bootReconcileNames_.reset();
    // Migrate first, persist last; on save failure re-run the migration body with the
    // baseline set: filterable policies re-place by set membership and different-package
    // entries rotate a second time — the per-call rotation is an involution, so the two
    // calls land back on the pre-switch state (memory and the persisted value stay
    // consistent).
    // NOTE: SaveBmsParam below does a synchronous RDB write inside
    // this write lock — worst case (E_SQLITE_BUSY 3x500ms retry + lazy DB open) blocks all
    // shared_lock queries (GetBundleInfo etc.) for up to seconds. Accepted as-is: low-
    // frequency management op, single-lock ordering (no deadlock), and same-lock I/O
    // precedents exist (DefragMemory full map copy; GenerateBundleId file write). Moving
    // the persist out of the lock needs a concurrent-switch TOCTOU design first — deferred.
    // (The baseline RDB read used to sit inside this lock too; moved above it
    // to keep the map lock window to the migration + save only.)
    FilterBundleListByDeviceModeDistributionPoliciesNoLock(policies);
    if (!bmsPara->SaveBmsParam(
        ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY,
        DualModeHelper::PoliciesToCsv(policies))) {
        APP_LOGE_NOFUNC("FilterBundleListByDeviceModeDistributionPolicies SaveBmsParam failed, rollback");
        if (rollbackPossible) {
            FilterBundleListByDeviceModeDistributionPoliciesNoLock(oldPolicies);
        } else {
            // No valid baseline to replay: single-mode apps converge to the initialization-time
            // mode-based placement (r16); the other entries keep this switch's placement.
            ClassifyDualModeAppsByDeviceModeNoLock(DualModeHelper::IsSecondaryMode());
        }
        return ERR_APPEXECFWK_DUAL_MODE_PERSIST_FAILED;
    }

    APP_LOGI("Dual mode: FilterBundleListByDeviceModeDistributionPolicies done - "
             "bundleInfos=%{public}zu, tempBundleInfos=%{public}zu",
             bundleInfos_.size(), tempBundleInfos_.size());
    return ERR_OK;
}

// === DUAL_MODE: shared side of the switch <-> install/update/uninstall mutual exclusion ===
// Called by the BundleInstallerManager::AddTask wrapper (queued task bodies) and the
// BundleInstallerHost direct-entry guard. Tries the shared side WITHOUT blocking (r13):
// returns nullptr when a mode switch holds the exclusive side and the caller fails fast
// with ERR_APPEXECFWK_DUAL_MODE_SWITCH_BUSY; multiple operations share this side
// concurrently. See FilterBundleListByDeviceModeDistributionPolicies for the lock order.
std::unique_ptr<std::shared_lock<std::shared_mutex>> BundleDataMgr::TryLockForBundleOperation()
{
    auto lock = std::make_unique<std::shared_lock<std::shared_mutex>>(dualModeSwitchMutex_, std::try_to_lock);
    if (!lock->owns_lock()) {
        APP_LOGE_NOFUNC("Dual mode: TryLockForBundleOperation failed, a mode switch is in flight");
        return nullptr;  // a mode switch holds the exclusive side: caller fails fast (r13)
    }
    return lock;
}

// === DUAL_MODE: lock-free migration body (requirement 2) ===
// Caller must hold bundleInfoMutex_. See FilterBundleListByDeviceModeDistributionPolicies.
// Mode-free by design: the migration does NOT sense primary/secondary mode — the caller flips
// the device mode and triggers one switch per flip. Invariant: every bundle name moves at
// most once per call (a name hidden by the hide pass never re-enters bundleInfos_ in the same
// call), so a repeated call without a mode flip flips every rotated name again (not
// idempotent — one switch per flip is the contract). Semantics per policy value (2026-08-26
// design change: different-package policies rotate per call instead of following the set):
// - UNSPECIFIED (0): always visible, never migrated.
// - filterable policies (1/2/3/5/7): set membership decides — in the set -> bundleInfos_,
//   else -> tempBundleInfos_ (idempotent while the set is unchanged).
// - different-package policies (4/6/8; a valid set always contains them): ROTATE once per
//   call, regardless of which side the entry is on — a same-name pair (entry on both sides)
//   swaps, a single variant on either side crosses over. One switch per mode flip makes the
//   rotation track the mode.
void BundleDataMgr::FilterBundleListByDeviceModeDistributionPoliciesNoLock(
    const std::set<DeviceModeDistributionPolicy> &policySet)
{
    // Hide pass: move entries that must leave bundleInfos_ into tempBundleInfos_.
    std::set<std::string> hiddenNames;
    for (auto it = bundleInfos_.begin(); it != bundleInfos_.end();) {
        DeviceModeDistributionPolicy policy = it->second.GetDeviceModeDistributionPolicy();
        if (policy == DeviceModeDistributionPolicy::UNSPECIFIED) {
            ++it;  // always visible, never migrated
            continue;
        }
        bool hasSameNameTemp = tempBundleInfos_.find(it->first) != tempBundleInfos_.end();
        if (DualModeHelper::IsDiffPackageCategory(policy)) {
            // Different-package single variant: rotate out on every call. A same-name temp
            // entry is a variant pair — the show pass rotates the pair as a unit (swap), so
            // keep both sides untouched here (the pair must rotate exactly once).
            if (hasSameNameTemp) {
                ++it;
                continue;
            }
        } else if (policySet.count(policy) != 0 || hasSameNameTemp) {
            // In the set -> stays visible. A same-name temp entry cannot legitimately pair
            // with a filterable bundle entry (per-app policy is single-valued; install-time
            // consistency checks block category transitions) — inconsistent variant pairing:
            // the hide pass keeps both entries; the show pass below may rotate the pair
            // (temp variant in the set) or leave it. Reachable only in this anomalous state
            // (unreachable via normal flow: reinstall is blocked by installStates_ residue
            // and the state transfer rules); an occurrence indicates data inconsistency
            // needing manual investigation.
            if (hasSameNameTemp) {
                APP_LOGW("Dual mode: inconsistent variant pairing, hide pass keeps entry, "
                    "show pass may rotate pair, bundle=%{public}s",
                    it->first.c_str());
            }
            ++it;
            continue;
        }
        hiddenNames.insert(it->first);
        tempBundleInfos_[it->first] = std::move(it->second);
        it = bundleInfos_.erase(it);
    }
    // Show pass: rotate entries in tempBundleInfos_ whose policy is in the set (a valid set
    // always contains 4/6/8). No same-name occupant: the entry crosses over alone (a
    // different-package single variant rotates in). Same-name occupant: swap — one rotation
    // for the pair, regardless of the occupant's policy category (mode-free — the caller
    // triggers one switch per mode flip, so the rotation tracks the mode). Trade-off: an
    // anomalous occupant (e.g. an UNSPECIFIED entry) rotated out to temp has no return path —
    // unreachable via normal flow (see the hide-pass note); an occurrence indicates data
    // inconsistency needing manual investigation. Entries hidden by the hide pass are
    // skipped: without this, a different-package single variant rotated out above would be
    // rotated back in below within the same call (two moves instead of one).
    for (auto it = tempBundleInfos_.begin(); it != tempBundleInfos_.end();) {
        if (hiddenNames.count(it->first) != 0) {
            ++it;
            continue;
        }
        DeviceModeDistributionPolicy policy = it->second.GetDeviceModeDistributionPolicy();
        if (policy != DeviceModeDistributionPolicy::UNSPECIFIED
            && policySet.count(policy) != 0) {
            auto bundleItem = bundleInfos_.find(it->first);
            if (bundleItem == bundleInfos_.end()) {
                bundleInfos_[it->first] = std::move(it->second);
                it = tempBundleInfos_.erase(it);
                continue;
            }
            std::swap(it->second, bundleItem->second);
        }
        ++it;
    }
}

bool BundleDataMgr::MoveBundleInfoToTemp(const std::string &bundleName)
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto it = bundleInfos_.find(bundleName);
    if (it == bundleInfos_.end()) {
        return false;
    }
    auto item = tempBundleInfos_.find(bundleName);
    if (item != tempBundleInfos_.end()) {
        return false;
    }
    tempBundleInfos_[bundleName] = it->second;
    bundleInfos_.erase(it);
    return true;
}

bool BundleDataMgr::MoveTempBundleInfoToCurrent(const std::string &bundleName)
{
    if (bundleName.empty()) {
        return false;
    }
    // Dual-mode: in-memory move of the other-mode (tempBundleInfos_) record back to the
    // current-mode map (bundleInfos_), symmetric to MoveBundleInfoToTemp. No DB write here:
    // a non-clone record is stored under the original bundleName key on both sides, so the
    // later update commit (UpdateInnerBundleInfo with storage save) overwrites the same row.
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto it = tempBundleInfos_.find(bundleName);
    if (it == tempBundleInfos_.end()) {
        return false;
    }
    auto item = bundleInfos_.find(bundleName);
    if (item != bundleInfos_.end()) {
        return false;
    }
    bundleInfos_[bundleName] = std::move(it->second);
    tempBundleInfos_.erase(it);
    return true;
}

bool BundleDataMgr::EnableTempBundleInfo(const std::string &bundleName)
{
    // Dual-mode: temp-side counterpart of EnableBundle (bundleInfos_). Keeps a record moved back
    // to tempBundleInfos_ (e.g. by the install-failure rollback) usable when a later mode switch
    // swaps it into view. Memory-only, no DB write, mirroring EnableBundle.
    if (bundleName.empty()) {
        APP_LOGW("EnableTempBundleInfo bundleName is empty");
        return false;
    }
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = tempBundleInfos_.find(bundleName);
    if (infoItem == tempBundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s in tempBundleInfos_", bundleName.c_str());
        return false;
    }
    infoItem->second.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    return true;
}

bool BundleDataMgr::UpdateBundleInfoPolicy(const std::string &bundleName,
    DeviceModeDistributionPolicy deviceModeDistributionPolicy,
    AppSandboxPolicy appSandboxPolicy)
{
    if (bundleName.empty()) {
        APP_LOGE("bundleName empty");
        return false;
    }
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("%{public}s not exist", bundleName.c_str());
        return false;
    }
    item->second.SetDeviceModeDistributionPolicy(deviceModeDistributionPolicy);
    item->second.SetAppSandboxPolicy(appSandboxPolicy);
    if (!dataStorage_->SaveStorageBundleInfo(item->second)) {
        APP_LOGE("save %{public}s to db failed", bundleName.c_str());
        return false;
    }
    auto tempItem = tempBundleInfos_.find(bundleName);
    if (tempItem == tempBundleInfos_.end()) {
        APP_LOGE("%{public}s not exist in temp bundle info", bundleName.c_str());
        return false;
    }
    tempItem->second.SetDeviceModeDistributionPolicy(deviceModeDistributionPolicy);
    tempItem->second.SetAppSandboxPolicy(appSandboxPolicy);
    if (!dataStorage_->SaveStorageBundleInfo(tempItem->second)) {
        APP_LOGE("temp bundle info save %{public}s to db failed", bundleName.c_str());
        return false;
    }
    return true;
}

bool BundleDataMgr::UpdateBundleInstallState(const std::string &bundleName,
    const InstallState state, const bool isKeepData)
{
    if (bundleName.empty()) {
        APP_LOGW("update failed: bundle name is empty");
        return false;
    }

    // always keep lock bundleInfoMutex_ before locking stateMutex_ to avoid deadlock
    std::unique_lock<std::shared_mutex> lck(bundleInfoMutex_);
    std::lock_guard<std::mutex> lock(stateMutex_);
    // Dual-mode: the caller passes the effective name (prefixed for clone apps); use it directly
    // as the installStates_ key.
    auto item = installStates_.find(bundleName);
    if (auto names = bootReconcileNames_.lock()) {
        std::string name = bundleName;
        if (DualModeHelper::IsDualModeCloneKey(bundleName)) {
            DualModeHelper::ParseDualModeBundleName(bundleName, name);
        }
        names->erase(name);
    }
    if (item == installStates_.end()) {
        if (state == InstallState::INSTALL_START) {
            installStates_.emplace(bundleName, state);
            APP_LOGD("update succeed");
            return true;
        }
        APP_LOGW_NOFUNC("update failed: incorrect state -n: %{public}s", bundleName.c_str());
        return false;
    }

    auto stateRange = transferStates_.equal_range(state);
    for (auto previousState = stateRange.first; previousState != stateRange.second; ++previousState) {
        if (item->second == previousState->second) {
            APP_LOGD("update succeed, current:%{public}d, state:%{public}d",
                static_cast<int32_t>(previousState->second), static_cast<int32_t>(state));
            if (IsDeleteDataState(state)) {
                installStates_.erase(item);
                // The state key follows the record identity: a
                // user-record key routes to the per-user delete; a
                // shape-valid but unparseable key (a corrupted row the load
                // side already skipped) has no layer to delete from, so the
                // delete is skipped with the state row already erased above.
                if (UserRecordKeyHelper::IsUserRecordKey(bundleName)) {
                    int32_t recordUserId = Constants::INVALID_USERID;
                    std::string userName;
                    if (UserRecordKeyHelper::ParseUserRecordKey(bundleName, recordUserId, userName)) {
                        DeleteUserBundleInfo(recordUserId, userName, state, isKeepData);
                    } else {
                        APP_LOGW("invalid user-record key skipped on delete, key:%{public}s",
                            bundleName.c_str());
                    }
                    return true;
                }
                // bundleInfos_ is keyed by the original name; the caller passes the effective name
                // (prefixed for clone apps), so strip the prefix before deleting bundle info.
                std::string originalName = bundleName;
                if (DualModeHelper::IsDualModeCloneKey(bundleName)) {
                    DualModeHelper::ParseDualModeBundleName(bundleName, originalName);
                }
                DeleteBundleInfo(originalName, state, isKeepData);
                return true;
            }
            item->second = state;
            return true;
        }
    }
    APP_LOGW_NOFUNC("UpdateBundleInstallState -n %{public}s fail current:%{public}d state:%{public}d",
        bundleName.c_str(), static_cast<int32_t>(item->second), static_cast<int32_t>(state));
    return false;
}

namespace {
// State-machine KEY: the install state follows the record identity, not the
// bare bundleName. A user-isolate record registers under its user-record key; a dual-mode
// clone keeps the prefixed name; everything else uses the bare name. An empty result means
// the user-record key could not be built (fail-closed): callers treat it as "no such
// state", which rejects the write.
std::string MakeInstallStateKey(const std::string &bundleName, bool isDualModeClone, int32_t recordUserId)
{
    if (recordUserId != Constants::INVALID_USERID) {
        return UserRecordKeyHelper::MakeUserRecordKey(recordUserId, bundleName);
    }
    return isDualModeClone ? DualModeHelper::GetDualModeBundleName(bundleName) : bundleName;
}

// Bundle-state (bundle_user_info.json) row key = the record identity, mirroring
// the dual-mode prefixed-key precedent. A user-isolate record with a valid
// identity derives the u<userId>+<bundleName> key (the boot-time reload routes
// such a row back to the per-user layer); the shared record keeps the bare key
// and the dual-mode clone keeps the prefixed key (historical behavior on both).
// Collapsing the former IsDualModeDevice() branch is behavior-equivalent: a
// clone record only exists while the device is dual-mode (the mode params are
// const/read-only), so the prefixed form is derived exactly where the old
// dual-mode branch did, and every other record keeps the bare key.
// Note: the enable/ability write points still look the record up in the shared
// layer only (the write-path layering is pending), so
// u-form rows currently come from the migration path; the derivation is ready
// for the layered write path.
std::string MakeBundleStateKey(const std::string &bundleName, const InnerBundleInfo &info)
{
    if (info.GetRecordUserId() != Constants::INVALID_USERID) {
        return UserRecordKeyHelper::MakeUserRecordKey(info.GetRecordUserId(), bundleName);
    }
    // Idempotency guard: GetDualModeBundleName is a pure concat, so a
    // residue name already carrying the clone prefix (a switched-mode leftover
    // the save path cannot produce) must pass through unchanged - prefixing it
    // again would land the bundle-state row under a double-prefixed key the
    // reload never reads back.
    if (info.IsDualModeCloneApp() && !DualModeHelper::IsDualModeCloneKey(bundleName)) {
        return DualModeHelper::GetDualModeBundleName(bundleName);
    }
    return bundleName;
}
}  // namespace

bool BundleDataMgr::AddInnerBundleInfo(const std::string &bundleName, InnerBundleInfo &info, bool checkStatus,
    bool toTempBundle, int32_t recordUserId)
{
    APP_LOGD("to save info:%{public}s", info.GetBundleName().c_str());
    if (bundleName.empty()) {
        APP_LOGW("save info fail, empty bundle name");
        return false;
    }
    // Fail-closed backstop: a dual-mode cross-mode temp target is a
    // clone-family record and never carries an isolate identity. The install gate
    // rejects the combination upstream (a cross-mode flow carrying the isolate
    // marker fails there); a temp add reaching here with a valid recordUserId
    // means a caller bypassed or violated the disjoint-features rule. Fail
    // closed instead of guessing the layer: reject means create nothing,
    // modify nothing. The rule is record-scoped, not device-scoped: ordinary
    // same-name-same-package apps isolate fine on dual-mode devices.
    if (toTempBundle && recordUserId != Constants::INVALID_USERID) {
        APP_LOGE("add bundle rejected, dual-mode temp target never carries a user-isolate "
            "identity, bundleName:%{public}s recordUserId:%{public}d", bundleName.c_str(), recordUserId);
        return false;
    }
    // The disjoint pair is (dual-mode clone record) x
    // (user-isolate identity), NOT (dual-mode device) x isolation - a dual-mode
    // device still isolates ordinary same-name-same-package apps. A record
    // carrying BOTH the clone flag and a recordUserId is the impossible
    // combination (the install gate rejects it upstream; reaching here means a
    // caller bypassed it). Fail closed: create nothing, modify nothing.
    if (info.IsDualModeCloneApp() && recordUserId != Constants::INVALID_USERID) {
        APP_LOGE("add bundle rejected, a dual-mode clone record never carries a user-isolate "
            "identity, bundleName:%{public}s recordUserId:%{public}d", bundleName.c_str(), recordUserId);
        return false;
    }

    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    // Layer dispatch (disjoint-features rule): two orthogonal
    // parameters, each owning one dimension - toTempBundle picks the temp layer (the
    // other-mode package is hidden) versus the main maps, recordUserId picks the
    // per-user layer versus the shared layer. The entry check above guarantees they
    // never conflict (a temp target never carries an isolate identity), so
    // recordUserId alone decides the isolated dispatch here.
    const bool toIsolated = recordUserId != Constants::INVALID_USERID;
    std::map<std::string, InnerBundleInfo> &targetMap = toTempBundle ? tempBundleInfos_ : bundleInfos_;
    if (!toIsolated) {
        auto infoItem = targetMap.find(bundleName);
        if (infoItem != targetMap.end()) {
            APP_LOGW("bundleName: %{public}s : bundle info already exist", bundleName.c_str());
            return false;
        }
        // Device-wide same-name mutex: a shared target is refused when any user
        // already holds an isolated record of the same name. In production the install
        // gate rejects this earlier; this hook also covers the preinstall path, which
        // bypasses the gate but always reaches here. Reject means create nothing.
        if (!toTempBundle) {
            for (const auto &userItem : userBundleInfos_) {
                if (userItem.second.find(bundleName) != userItem.second.end()) {
                    APP_LOGE("add shared bundle rejected, user-isolate record exists, "
                        "bundleName:%{public}s recordUserId:%{public}d",
                        bundleName.c_str(), userItem.first);
                    return false;
                }
            }
        }
    } else {
        // User-isolate target: outer find() keeps a rejected install from materializing
        // an empty per-user entry (reject means create nothing, modify nothing).
        auto userItem = userBundleInfos_.find(recordUserId);
        if (userItem != userBundleInfos_.end()
            && userItem->second.find(bundleName) != userItem->second.end()) {
            APP_LOGW("bundleName: %{public}s : bundle info already exist", bundleName.c_str());
            return false;
        }
        // Device-wide same-name mutex: refuse when the shared layer already holds
        // the name.
        if (bundleInfos_.find(bundleName) != bundleInfos_.end()) {
            APP_LOGE("add user-isolate bundle rejected, shared record exists, "
                "bundleName:%{public}s recordUserId:%{public}d", bundleName.c_str(), recordUserId);
            return false;
        }
    }
    // ipc groups were prepared on the temp copy without uid; allocate them while still holding the lock
    // so the uid index stays globally unique and the commit below stays atomic.
    AllocateIpcGroupInfos(info);

    std::lock_guard<std::mutex> stateLock(stateMutex_);
    // State-machine KEY = record identity; the dual-mode prefix only applies
    // to clone apps, never to a user-isolate record (the two features are disjoint).
    std::string stateKey = MakeInstallStateKey(bundleName, info.IsDualModeCloneApp(),
        toIsolated ? recordUserId : Constants::INVALID_USERID);
    auto statusItem = installStates_.find(stateKey);
    if (statusItem == installStates_.end()) {
        APP_LOGW("save info fail, bundleName:%{public}s is not installed", stateKey.c_str());
        return false;
    }
#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
    // Hoisted above the ODID/first-install and app-detail side
    // effects so the reject stays "create nothing, modify nothing".
    // The overlay type/target fields are parsed from the
    // package before this point and nothing between here and the former
    // in-branch position rewrites them, so the guard decision is unchanged;
    // only its position relative to the side effects moved.
    if (info.GetOverlayType() == OVERLAY_EXTERNAL_BUNDLE
        && recordUserId != Constants::INVALID_USERID
        && bundleInfos_.find(info.GetTargetBundleName()) != bundleInfos_.end()) {
        APP_LOGE("add bundle rejected, isolated overlay carrier cannot target a "
            "shared bundle, bundleName:%{public}s target:%{public}s recordUserId:%{public}d",
            bundleName.c_str(), info.GetTargetBundleName().c_str(), recordUserId);
        return false;
    }
#endif
    std::string developerId = info.GetDeveloperId();
    if (!developerId.empty()) {
        // Read lastOdid from FirstInstallBundleInfo using ALL_USERID to make ODID reset count
        // independent of userId, only associated with bundleName
        std::string lastOdid;
        FirstInstallBundleInfo lastOdidInfo;
        if (GetFirstInstallBundleInfo(bundleName, Constants::ALL_USERID, lastOdidInfo)) {
            lastOdid = lastOdidInfo.lastOdid;
        }

        std::string odid = GenerateOdidNoLock(developerId);
        info.UpdateOdid(developerId, odid);
        // Increment odid reset count when generating new odid different from last odid
        if (!lastOdid.empty() && !odid.empty() && odid != lastOdid) {
            lastOdidInfo.IncrementOdidResetCount();
            APP_LOGI("odid reset for bundle %{public}s, last odid:%{private}s, new odid:%{private}s, count:%{public}d",
                bundleName.c_str(), lastOdid.c_str(), odid.c_str(), lastOdidInfo.odidResetCount);
            firstInstallDataMgr_->AddFirstInstallBundleInfo(bundleName, Constants::ALL_USERID, lastOdidInfo);
        }
    }
    if (!checkStatus || statusItem->second == InstallState::INSTALL_START) {
        APP_LOGD("save bundle:%{public}s info", bundleName.c_str());
        if (info.GetBaseApplicationInfo().needAppDetail) {
            AddAppDetailAbilityInfo(info);
        }
#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
        if (info.GetOverlayType() == OVERLAY_EXTERNAL_BUNDLE) {
            // The isolated-carrier -> shared-target
            // reject lives above the ODID/app-detail side effects;
            // the wiring below only runs for combinations that passed it.
            InnerBundleInfo newInfo = info;
            std::string targetBundleName = newInfo.GetTargetBundleName();
            auto targetInfoItem = bundleInfos_.find(targetBundleName);
            if (targetInfoItem != bundleInfos_.end()) {
                OverlayDataMgr::GetInstance()->UpdateExternalOverlayInfo(newInfo, info, targetInfoItem->second);
                // storage target bundle info
                dataStorage_->SaveStorageBundleInfo(targetInfoItem->second);
            } else {
                // User-isolate: the external overlay target may itself be an
                // isolated record of the installing user (the mutex keeps the same
                // name out of the shared layer). The storage save is
                // content-keyed, so it lands under the u<userId>+ key
                // automatically. A shared carrier (invalid recordUserId)
                // keeps the historical miss - the shared->isolated-target
                // combination stays a documented non-enabled boundary.
                auto userItem = userBundleInfos_.find(recordUserId);
                if (userItem != userBundleInfos_.end()) {
                    auto isolatedTarget = userItem->second.find(targetBundleName);
                    if (isolatedTarget != userItem->second.end()) {
                        OverlayDataMgr::GetInstance()->UpdateExternalOverlayInfo(
                            newInfo, info, isolatedTarget->second);
                        dataStorage_->SaveStorageBundleInfo(isolatedTarget->second);
                    }
                }
            }
        }
        if (info.GetOverlayType() == OVERLAY_INTERNAL_BUNDLE) {
            int32_t overlayModuleState = OverlayState::OVERLAY_INVALID;
            (void)info.GetOverlayModuleState(info.GetCurrentModulePackage(), info.GetUserId(), overlayModuleState);
            info.SetOverlayModuleState(info.GetCurrentModulePackage(), overlayModuleState, info.GetUserId());
        }
        if (info.GetOverlayType() == NON_OVERLAY_TYPE) {
            // build overlay connection for external overlay
            BuildExternalOverlayConnection(info.GetCurrentModulePackage(), info, info.GetUserId(), recordUserId);
        }
#endif
        if (toIsolated) {
            // Pin the record identity so the storage key is self-describing;
            // the per-user entry materializes only at this commit point.
            info.SetRecordUserId(recordUserId);
            userBundleInfos_[recordUserId].emplace(bundleName, info);
            // Identity trace for the isolated commit point (record lifecycle start),
            // mirroring the "del user record" log on the uninstall side.
            APP_LOGI("add user record, recordUserId:%{public}d bundle name:%{public}s",
                recordUserId, bundleName.c_str());
        } else {
            if (!toTempBundle) {
                // Shared target: normalize a residual identity (defense in depth; the
                // gate never produces it, the storage key must stay self-describing).
                info.SetRecordUserId(Constants::INVALID_USERID);
            }
            targetMap.emplace(bundleName, info);
        }
        AddAppHspBundleName(info.GetApplicationBundleType(), bundleName);
        if (!toTempBundle) {
            // DB-persisted: refresh the reverse-lookup entries of the new
            // identities (SPM ON only; a failed install never reaches here, so
            // the map is never polluted mid-install).
            InsertBundleIdMapEntries(info);
        }
        return true;
    }
    return false;
}

bool BundleDataMgr::AddNewModuleInfo(
    const std::string &bundleName, const InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo,
    int32_t recordUserId)
{
    LOG_I(BMS_TAG_DEFAULT, "addInfo:%{public}s", newInfo.GetCurrentModulePackage().c_str());
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    // Layer dispatch: default keeps the historical shared layer; a valid recordUserId
    // targets the per-user isolate layer.
    std::map<std::string, InnerBundleInfo> *targetMapPtr = &bundleInfos_;
    if (recordUserId != Constants::INVALID_USERID) {
        auto userItem = userBundleInfos_.find(recordUserId);
        if (userItem == userBundleInfos_.end()) {
            APP_LOGW("bundleName: %{public}s : bundle info not exist, recordUserId:%{public}d",
                bundleName.c_str(), recordUserId);
            return false;
        }
        targetMapPtr = &userItem->second;
    }
    auto infoItem = targetMapPtr->find(bundleName);
    if (infoItem == targetMapPtr->end()) {
        APP_LOGW("bundleName: %{public}s : bundle info not exist", bundleName.c_str());
        return false;
    }
    std::lock_guard<std::mutex> stateLock(stateMutex_);
    std::string stateKey = MakeInstallStateKey(bundleName, oldInfo.IsDualModeCloneApp(), recordUserId);
    auto statusItem = installStates_.find(stateKey);
    if (statusItem == installStates_.end()) {
        APP_LOGW("save info fail, app:%{public}s is not updated", bundleName.c_str());
        return false;
    }
    if (statusItem->second == InstallState::UPDATING_SUCCESS) {
        if (AddNewModuleInfo(newInfo, oldInfo)) {
            targetMapPtr->at(bundleName) = oldInfo;
            return true;
        }
    }
    return false;
}

void BundleDataMgr::UpdateBaseBundleInfoIntoOld(const InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo)
{
    oldInfo.UpdateBaseBundleInfo(newInfo.GetBaseBundleInfo(), newInfo.HasEntry());
    oldInfo.UpdateBaseApplicationInfo(newInfo);
    oldInfo.UpdateRemovable(newInfo.IsPreInstallApp(), newInfo.IsRemovable());
    oldInfo.UpdateMultiAppMode(newInfo);
    oldInfo.UpdateReleaseType(newInfo);
    oldInfo.SetAppType(newInfo.GetAppType());
    oldInfo.SetAppFeature(newInfo.GetAppFeature());
    oldInfo.SetCompressedPreload(newInfo.IsCompressedPreload());
}

bool BundleDataMgr::AddNewModuleInfo(const InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo)
{
    APP_LOGD("save bundle:%{public}s info", oldInfo.GetBundleName().c_str());
    ProcessAllowedAcls(newInfo, oldInfo);
    if (IsUpdateInnerBundleInfoSatisified(oldInfo, newInfo)) {
        UpdateBaseBundleInfoIntoOld(newInfo, oldInfo);
    }
    if (oldInfo.GetOldAppIds().empty()) {
        oldInfo.AddOldAppId(oldInfo.GetAppId());
    }
    oldInfo.SetProvisionId(newInfo.GetProvisionId());
    oldInfo.SetCertificateFingerprint(newInfo.GetCertificateFingerprint());
    oldInfo.SetAppIdentifier(newInfo.GetAppIdentifier());
    oldInfo.AddOldAppId(newInfo.GetAppId());
    oldInfo.SetAppPrivilegeLevel(newInfo.GetAppPrivilegeLevel());
    oldInfo.UpdateNativeLibAttrs(newInfo.GetBaseApplicationInfo());
    oldInfo.UpdateArkNativeAttrs(newInfo.GetBaseApplicationInfo());
    oldInfo.SetAsanLogPath(newInfo.GetAsanLogPath());
    oldInfo.SetBundlePackInfo(newInfo.GetBundlePackInfo());
    oldInfo.AddModuleInfo(newInfo);
    oldInfo.UpdateAppDetailAbilityAttrs();
    if (oldInfo.GetBaseApplicationInfo().needAppDetail) {
        AddAppDetailAbilityInfo(oldInfo);
    }
    oldInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    oldInfo.SetIsNewVersion(newInfo.GetIsNewVersion());
    oldInfo.UpdateOdidByBundleInfo(newInfo);
    oldInfo.SetDFXParamStatus();
    oldInfo.SetInstalledForAllUser(newInfo.IsInstalledForAllUser());
#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
    if ((oldInfo.GetOverlayType() == NON_OVERLAY_TYPE) && (newInfo.GetOverlayType() != NON_OVERLAY_TYPE)) {
        oldInfo.SetOverlayType(newInfo.GetOverlayType());
    }
    if (!UpdateOverlayInfo(newInfo, oldInfo)) {
        APP_LOGD("bundleName: %{public}s : update overlay info failed", oldInfo.GetBundleName().c_str());
        return false;
    }
#endif
    APP_LOGD("update storage success bundle:%{public}s", oldInfo.GetBundleName().c_str());
    return true;
}

bool BundleDataMgr::RemoveModuleInfo(
    const std::string &bundleName, const std::string &modulePackage, InnerBundleInfo &oldInfo,
    bool needSaveStorage, int32_t recordUserId)
{
    APP_LOGD("remove module info:%{public}s/%{public}s", bundleName.c_str(), modulePackage.c_str());
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    // Layer dispatch: default keeps the historical shared layer; a valid recordUserId
    // targets the per-user isolate layer.
    std::map<std::string, InnerBundleInfo> *targetMapPtr = &bundleInfos_;
    if (recordUserId != Constants::INVALID_USERID) {
        auto userItem = userBundleInfos_.find(recordUserId);
        if (userItem == userBundleInfos_.end()) {
            APP_LOGW("bundleName: %{public}s bundle info not exist, recordUserId:%{public}d",
                bundleName.c_str(), recordUserId);
            return false;
        }
        targetMapPtr = &userItem->second;
    }
    auto infoItem = targetMapPtr->find(bundleName);
    if (infoItem == targetMapPtr->end()) {
        APP_LOGW("bundleName: %{public}s bundle info not exist", bundleName.c_str());
        return false;
    }
    std::lock_guard<std::mutex> stateLock(stateMutex_);
    std::string stateKey = MakeInstallStateKey(bundleName, oldInfo.IsDualModeCloneApp(), recordUserId);
    auto statusItem = installStates_.find(stateKey);
    if (statusItem == installStates_.end()) {
        APP_LOGW("save info fail, app:%{public}s is not updated", bundleName.c_str());
        return false;
    }
    if (statusItem->second == InstallState::UNINSTALL_START || statusItem->second == InstallState::ROLL_BACK) {
        APP_LOGD("save bundle:%{public}s info", bundleName.c_str());
#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
        std::string targetBundleName = oldInfo.GetTargetBundleName();
        InnerBundleInfo targetInnerBundleInfo;
        if (bundleInfos_.find(targetBundleName) != bundleInfos_.end()) {
            targetInnerBundleInfo = bundleInfos_.at(targetBundleName);
        }
        OverlayDataMgr::GetInstance()->RemoveOverlayModuleInfo(bundleName, modulePackage, oldInfo,
            targetInnerBundleInfo);
        if ((oldInfo.GetOverlayType() == OVERLAY_EXTERNAL_BUNDLE) && !targetInnerBundleInfo.GetBundleName().empty()) {
            // save target innerBundleInfo
            if (dataStorage_->SaveStorageBundleInfo(targetInnerBundleInfo)) {
                APP_LOGD("update storage success bundle:%{public}s", targetBundleName.c_str());
                bundleInfos_.at(targetBundleName) = targetInnerBundleInfo;
            }
        }
        // remove target module and overlay module state will change to OVERLAY_INVALID
        if (oldInfo.GetOverlayType() == NON_OVERLAY_TYPE) {
            ResetExternalOverlayModuleState(bundleName, modulePackage);
        }
#endif
        oldInfo.RemoveModuleInfo(modulePackage);
        oldInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
        if (!oldInfo.isExistedOverlayModule()) {
            oldInfo.SetOverlayType(NON_OVERLAY_TYPE);
        }
        oldInfo.SetDFXParamStatus();
        if (needSaveStorage && !dataStorage_->SaveStorageBundleInfo(oldInfo)) {
            APP_LOGE("update storage failed bundle:%{public}s", bundleName.c_str());
            return false;
        }
        const std::string routerBundleName = oldInfo.IsDualModeCloneApp()
            ? DualModeHelper::GetDualModeBundleName(bundleName) : bundleName;
        DeleteRouterInfo(routerBundleName, modulePackage);
        targetMapPtr->at(bundleName) = oldInfo;
        APP_LOGD("update storage success bundle:%{public}s", bundleName.c_str());
    }
    return true;
}

bool BundleDataMgr::GetUninstallBundleInfoWithUserAndAppIndex(const std::string &bundleName,
    int32_t userId, int32_t appIndex) const
{
    UninstallBundleInfo uninstallBundleInfo;
    if (uninstallDataMgr_ == nullptr) {
        APP_LOGE("rdbDataManager is null");
        return false;
    }
    if (bundleName.empty()) {
        APP_LOGE("param error");
        return false;
    }
    
    if (!uninstallDataMgr_->GetUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
        APP_LOGD("bundle is not uninstalled with keepdata before");
        return false;
    }
 
    int32_t uid = uninstallBundleInfo.GetUid(userId, appIndex);
    if (uid == Constants::INVALID_UID) {
        APP_LOGD("can not found bundle: %{public}s in uninstallBundleInfo for index: %{public}d in user: %{public}d",
            bundleName.c_str(), appIndex, userId);
        return false;
    }
    return true;
}

bool BundleDataMgr::MatchInstalledBundle(const std::map<std::string, InnerBundleInfo> &bundleInfos,
    const std::string &developerId, const std::string &assetAccessGroup, int32_t userId) const
{
    for (const auto &item : bundleInfos) {
        const InnerBundleInfo &info = item.second;
        if (info.GetDeveloperId() != developerId) {
            continue;
        }
        const auto &assetAccessGroups = info.GetAssetAccessGroups();
        if (std::find(assetAccessGroups.begin(), assetAccessGroups.end(), assetAccessGroup) ==
            assetAccessGroups.end()) {
            continue;
        }
        if (info.HasInnerBundleUserInfo(userId)) {
            return true;
        }
    }
    return false;
}

bool BundleDataMgr::IsUninstallRecordVisible(const std::string &bundleKey, DeviceModeDistributionPolicy policy,
    bool isSecondaryMode, const std::set<DeviceModeDistributionPolicy> &policySet) const
{
    const bool isCloneKey = DualModeHelper::IsDualModeCloneKey(bundleKey);
    // Prefixed records are visible only in secondary mode, including legacy records without a persisted policy.
    if (isCloneKey) {
        return isSecondaryMode;
    }
    // The key is unprefixed here, so a different-package record is visible only in primary mode.
    if (DualModeHelper::IsDiffPackageCategory(policy)) {
        return !isSecondaryMode;
    }
    // Records with an unspecified policy remain visible regardless of the policy set.
    if (policy == DeviceModeDistributionPolicy::UNSPECIFIED) {
        return true;
    }
    // A valid policy set determines visibility and takes precedence over the mode defaults below.
    if (!policySet.empty()) {
        return policySet.count(policy) != 0;
    }
    // Without a valid policy set, main-only records are visible only in primary mode.
    if (policy == DeviceModeDistributionPolicy::MAIN_ONLY) {
        return !isSecondaryMode;
    }
    // Without a valid policy set, sub-only records are visible only in secondary mode.
    if (policy == DeviceModeDistributionPolicy::SUB_ONLY) {
        return isSecondaryMode;
    }
    return true;
}

bool BundleDataMgr::MatchUninstallBundleInfo(const std::map<std::string, UninstallBundleInfo> &uninstallBundleInfos,
    const std::string &developerId, const std::string &assetAccessGroup, int32_t userId) const
{
    const bool isDualModeDevice = DualModeHelper::IsDualModeDevice();
    const bool isSecondaryMode = isDualModeDevice && DualModeHelper::IsSecondaryMode();
    std::set<DeviceModeDistributionPolicy> policySet;
    if (isDualModeDevice) {
        auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
        std::string policiesStr;
        if (bmsParam != nullptr && bmsParam->GetBmsParam(
            ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY, policiesStr)) {
            if (!DualModeHelper::ParsePersistedPolicies(policiesStr, policySet)) {
                policySet.clear();
            }
        }
    }
    const std::string userKey = std::to_string(userId);
    for (const auto &item : uninstallBundleInfos) {
        const UninstallBundleInfo &uninstallBundleInfo = item.second;
        if (!isDualModeDevice) {
            // On non-dual-mode devices, exclude records with the secondary-mode prefix.
            if (DualModeHelper::IsDualModeCloneKey(item.first)) {
                continue;
            }
        } else if (!IsUninstallRecordVisible(item.first, uninstallBundleInfo.deviceModeDistributionPolicy,
            isSecondaryMode, policySet)) {
            continue;
        }
        if (uninstallBundleInfo.developerId != developerId) {
            continue;
        }
        if (std::find(uninstallBundleInfo.assetAccessGroups.begin(),
            uninstallBundleInfo.assetAccessGroups.end(), assetAccessGroup) ==
            uninstallBundleInfo.assetAccessGroups.end()) {
            continue;
        }
        for (const auto &userInfo : uninstallBundleInfo.userInfos) {
            const std::string &key = userInfo.first;
            if (key == userKey ||
                (key.size() > userKey.size() && key.compare(0, userKey.size(), userKey) == 0 &&
                key[userKey.size()] == '_')) {
                return true;
            }
        }
    }
    return false;
}

ErrCode BundleDataMgr::CheckBundleExistByDeveloperIdAndAssetGroup(
    const std::string &developerId, const std::string &assetAccessGroup, int32_t userId, bool &isExist) const
{
    isExist = false;
    if (developerId.empty() || assetAccessGroup.empty()) {
        APP_LOGE("developerId or assetAccessGroup is empty");
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }
    if (userId < Constants::DEFAULT_USERID) {
        APP_LOGE("invalid userId %{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        if (MatchInstalledBundle(bundleInfos_, developerId, assetAccessGroup, userId)) {
            isExist = true;
            return ERR_OK;
        }
    }

    std::map<std::string, UninstallBundleInfo> uninstallBundleInfos;
    if (!QueryAllUninstallBundleInfo(uninstallBundleInfos)) {
        APP_LOGE("get all uninstall bundle info failed");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    isExist = MatchUninstallBundleInfo(uninstallBundleInfos, developerId, assetAccessGroup, userId);
    return ERR_OK;
}

bool BundleDataMgr::UpdateUninstallBundleInfo(const std::string &bundleName,
    const UninstallBundleInfo &uninstallBundleInfo)
{
    if (uninstallDataMgr_ == nullptr) {
        APP_LOGE("rdbDataManager is null");
        return false;
    }
    if (bundleName.empty() || uninstallBundleInfo.userInfos.empty()) {
        APP_LOGE("param error");
        return false;
    }
    UninstallBundleInfo oldUninstallBundleInfo;
    if (uninstallDataMgr_->GetUninstallBundleInfo(bundleName, oldUninstallBundleInfo)) {
        std::string newUser = uninstallBundleInfo.userInfos.begin()->first;
        if (oldUninstallBundleInfo.userInfos.find(newUser) != oldUninstallBundleInfo.userInfos.end()) {
            APP_LOGE("u %{public}s has been saved", newUser.c_str());
            return false;
        }
        oldUninstallBundleInfo.userInfos[newUser] = uninstallBundleInfo.userInfos.begin()->second;
        oldUninstallBundleInfo.deviceModeDistributionPolicy = uninstallBundleInfo.deviceModeDistributionPolicy;
        oldUninstallBundleInfo.checkBySpm = uninstallBundleInfo.checkBySpm;
        oldUninstallBundleInfo.developerId = uninstallBundleInfo.developerId;
        oldUninstallBundleInfo.assetAccessGroups = uninstallBundleInfo.assetAccessGroups;
        return uninstallDataMgr_->UpdateUninstallBundleInfo(bundleName, oldUninstallBundleInfo);
    }
    return uninstallDataMgr_->UpdateUninstallBundleInfo(bundleName, uninstallBundleInfo);
}

bool BundleDataMgr::GetUninstallBundleInfo(const std::string &bundleName,
    UninstallBundleInfo &uninstallBundleInfo) const
{
    if (uninstallDataMgr_ == nullptr) {
        APP_LOGE("rdbDataManager is null");
        return false;
    }
    if (bundleName.empty()) {
        APP_LOGE("param error");
        return false;
    }
    return uninstallDataMgr_->GetUninstallBundleInfo(bundleName, uninstallBundleInfo);
}

bool BundleDataMgr::GetAllUninstallBundleInfo(
    std::map<std::string, UninstallBundleInfo> &uninstallBundleInfos) const
{
    if (uninstallDataMgr_ == nullptr) {
        APP_LOGE("rdbDataManager is null");
        return false;
    }
    return uninstallDataMgr_->GetAllUninstallBundleInfo(uninstallBundleInfos);
}

bool BundleDataMgr::QueryAllUninstallBundleInfo(
    std::map<std::string, UninstallBundleInfo> &uninstallBundleInfos) const
{
    uninstallBundleInfos.clear();
    if (uninstallDataMgr_ == nullptr) {
        APP_LOGE("uninstallDataMgr is null");
        return false;
    }
    return uninstallDataMgr_->QueryAllUninstallBundleInfo(uninstallBundleInfos);
}

bool BundleDataMgr::DeleteUninstallBundleInfo(const std::string &bundleName, int32_t userId)
{
    if (uninstallDataMgr_ == nullptr) {
        APP_LOGE("rdbDataManager is null");
        return false;
    }
    if (bundleName.empty()) {
        APP_LOGE("param error");
        return false;
    }
    UninstallBundleInfo uninstallBundleInfo;
    if (!uninstallDataMgr_->GetUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
        APP_LOGE("bundle %{public}s is not found", bundleName.c_str());
        return false;
    }
    auto it = uninstallBundleInfo.userInfos.find(std::to_string(userId));
    if (it == uninstallBundleInfo.userInfos.end()) {
        APP_LOGE("user %{public}d is not found", userId);
        return false;
    }
    uninstallBundleInfo.userInfos.erase(std::to_string(userId));
    if (uninstallBundleInfo.userInfos.empty()) {
        return uninstallDataMgr_->DeleteUninstallBundleInfo(bundleName);
    }
    return uninstallDataMgr_->UpdateUninstallBundleInfo(bundleName, uninstallBundleInfo);
}

bool BundleDataMgr::UpdateUninstallBundleCheckBySpm(const std::string &bundleName, bool checkBySpm)
{
    if (uninstallDataMgr_ == nullptr) {
        return false;
    }
    UninstallBundleInfo uninstallBundleInfo;
    if (!uninstallDataMgr_->GetUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
        return false;
    }
    uninstallBundleInfo.checkBySpm = checkBySpm;
    return uninstallDataMgr_->UpdateUninstallBundleInfo(bundleName, uninstallBundleInfo);
}

bool BundleDataMgr::RemoveUninstalledBundleinfos(int32_t userId)
{
    if (uninstallDataMgr_ == nullptr) {
        APP_LOGE("uninstallDataMgr is null");
        return false;
    }
    std::map<std::string, UninstallBundleInfo> uninstallBundleInfos;
    if (!uninstallDataMgr_->GetAllUninstallBundleInfo(uninstallBundleInfos)) {
        APP_LOGE("get all uninstall bundle info failed");
        return false;
    }
    std::string userKey = std::to_string(userId);
    std::string prefix = userKey + "_";
    for (auto &item : uninstallBundleInfos) {
        bool modified = false;
        for (auto it = item.second.userInfos.begin(); it != item.second.userInfos.end();) {
            const std::string &key = it->first;
            if (key == userKey || key.rfind(prefix, 0) == 0) {
                it = item.second.userInfos.erase(it);
                modified = true;
            } else {
                ++it;
            }
        }
        if (!modified) {
            continue;
        }
        if (item.second.userInfos.empty()) {
            if (!uninstallDataMgr_->DeleteUninstallBundleInfo(item.first)) {
                APP_LOGE("delete uninstall bundle %{public}s failed", item.first.c_str());
                continue;
            }
        } else {
            if (!uninstallDataMgr_->UpdateUninstallBundleInfo(item.first, item.second)) {
                APP_LOGE("update uninstall bundle %{public}s failed", item.first.c_str());
                continue;
            }
        }
    }
    return true;
}

bool BundleDataMgr::DeleteUninstallCloneBundleInfo(const std::string &bundleName, int32_t userId, int32_t appIndex)
{
    if (uninstallDataMgr_ == nullptr) {
        APP_LOGE("uninstallDataMgr is null");
        return false;
    }
    if (bundleName.empty()) {
        APP_LOGE("param error");
        return false;
    }
    UninstallBundleInfo uninstallBundleInfo;
    if (!uninstallDataMgr_->GetUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
        APP_LOGE("bundle %{public}s is not found", bundleName.c_str());
        return false;
    }
    std::string key = std::to_string(userId) + "_" + std::to_string(appIndex);
    auto it = uninstallBundleInfo.userInfos.find(key);
    if (it == uninstallBundleInfo.userInfos.end()) {
        APP_LOGE("-u %{public}d -i %{public}d is not found", userId, appIndex);
        return false;
    }
    uninstallBundleInfo.userInfos.erase(key);
    if (uninstallBundleInfo.userInfos.empty()) {
        return uninstallDataMgr_->DeleteUninstallBundleInfo(bundleName);
    }
    return uninstallDataMgr_->UpdateUninstallBundleInfo(bundleName, uninstallBundleInfo);
}

bool BundleDataMgr::AddFirstInstallBundleInfo(const std::string &bundleName, const int32_t userId,
    const FirstInstallBundleInfo &firstInstallBundleInfo)
{
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        return false;
    }
    if (firstInstallDataMgr_ == nullptr) {
        APP_LOGE("firstInstallDataMgr_ is null");
        return false;
    }

    if (firstInstallDataMgr_->IsExistFirstInstallBundleInfo(bundleName, userId)
        && userId != Constants::ALL_USERID) {
        APP_LOGW("bundleName %{public}s, user %{public}d has been saved", bundleName.c_str(), userId);
        return true;
    }
    return firstInstallDataMgr_->AddFirstInstallBundleInfo(bundleName, userId, firstInstallBundleInfo);
}

bool BundleDataMgr::GetFirstInstallBundleInfo(const std::string &bundleName, const int32_t userId,
    FirstInstallBundleInfo &firstInstallBundleInfo)
{
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        return false;
    }
    if (firstInstallDataMgr_ == nullptr) {
        APP_LOGE("firstInstallDataMgr_ is null");
        return false;
    }
    return firstInstallDataMgr_->GetFirstInstallBundleInfo(bundleName, userId, firstInstallBundleInfo);
}

bool BundleDataMgr::DeleteFirstInstallBundleInfo(int32_t userId)
{
    if (firstInstallDataMgr_ == nullptr) {
        APP_LOGE("firstInstallDataMgr_ is null");
        return false;
    }
    return firstInstallDataMgr_->DeleteFirstInstallBundleInfo(userId);
}

bool BundleDataMgr::RemoveHspModuleByVersionCode(int32_t versionCode, InnerBundleInfo &info)
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::string bundleName = info.GetBundleName();
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("bundleName: %{public}s bundle info not exist", bundleName.c_str());
        return false;
    }
    std::lock_guard<std::mutex> stateLock(stateMutex_);
    std::string stateKey = info.IsDualModeCloneApp()
        ? DualModeHelper::GetDualModeBundleName(bundleName) : bundleName;
    auto statusItem = installStates_.find(stateKey);
    if (statusItem == installStates_.end()) {
        APP_LOGW("save info fail, app:%{public}s is not updated", bundleName.c_str());
        return false;
    }
    if (statusItem->second == InstallState::UNINSTALL_START || statusItem->second == InstallState::ROLL_BACK) {
        if (!DeleteRouterInfoForSharedBundle(info, versionCode)) {
            APP_LOGE("delete router map failed bundle:%{public}s", bundleName.c_str());
            return false;
        }
        info.DeleteHspModuleByVersion(versionCode);
        info.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
        if (dataStorage_->SaveStorageBundleInfo(info)) {
            APP_LOGD("update storage success bundle:%{public}s", bundleName.c_str());
            bundleInfos_.at(bundleName) = info;
            return true;
        }
    }
    return true;
}

bool BundleDataMgr::DeleteRouterInfoForSharedBundle(const InnerBundleInfo &info, const int32_t versionCode)
{
    std::vector<std::string> moduleNames;
    info.GetModuleNames(moduleNames);
    bool ret = true;
    for (auto &moduleName : moduleNames) {
        if (!routerStorage_->DeleteRouterInfo(info.GetBundleName(), moduleName, versionCode)) {
            ret = false;
        }
    }
    return ret;
}

ErrCode BundleDataMgr::AddInnerBundleUserInfo(
    const std::string &bundleName, const InnerBundleUserInfo& newUserInfo)
{
    APP_LOGD("AddInnerBundleUserInfo:%{public}s", bundleName.c_str());
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("bundleName: %{public}s bundle info not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    std::lock_guard<std::mutex> stateLock(stateMutex_);
    InnerBundleInfo info = infoItem->second;
    info.AddInnerBundleUserInfo(newUserInfo);
    info.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    ErrCode ret = dataStorage_->SaveStorageBundleInfoWithCode(info);
    if (ret != ERR_OK) {
        APP_LOGW("update storage failed bundle:%{public}s, errcode:%{public}d", bundleName.c_str(), ret);
        return ret;
    }
    infoItem->second = info;
    // DB-persisted: refresh the reverse-lookup entries of the new user's
    // identity (SPM ON only; idempotent per derived bundleId).
    InsertBundleIdMapEntries(info);
    return ERR_OK;
}

bool BundleDataMgr::RemoveInnerBundleUserInfo(
    const std::string &bundleName, int32_t userId)
{
    APP_LOGD("RemoveInnerBundleUserInfo:%{public}s", bundleName.c_str());
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("bundleName: %{public}s bundle info not exist", bundleName.c_str());
        return false;
    }

    std::lock_guard<std::mutex> stateLock(stateMutex_);
    InnerBundleInfo info = infoItem->second;
    info.RemoveInnerBundleUserInfo(userId);
    info.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    if (!dataStorage_->SaveStorageBundleInfo(info)) {
        APP_LOGW("update storage failed bundle:%{public}s", bundleName.c_str());
        return false;
    }
    infoItem->second = info;

    if (DualModeHelper::IsDualModeDevice()) {
        // dual-mode: clone app's state was stored under the prefixed key.
        std::string stateKey = info.IsDualModeCloneApp()
            ? DualModeHelper::GetDualModeBundleName(bundleName) : bundleName;
        bundleStateStorage_->DeleteBundleState(stateKey, userId);
    } else {
        bundleStateStorage_->DeleteBundleState(bundleName, userId);
    }
    // The bundle may stay installed for other users, so only this user's
    // (bundleName, userId) stats-cache rows are dropped here.
    BundleStatsCacheMgr::OnBundleUserRemoved(bundleName, userId);
    return true;
}

bool BundleDataMgr::UpdateInnerBundleInfo(
    const std::string &bundleName, InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo,
    int32_t recordUserId)
{
    LOG_I(BMS_TAG_DEFAULT, "updateInfo:%{public}s", bundleName.c_str());
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    // Layer dispatch: default keeps the historical shared layer; a valid recordUserId
    // targets the per-user isolate layer.
    std::map<std::string, InnerBundleInfo> *targetMapPtr = &bundleInfos_;
    if (recordUserId != Constants::INVALID_USERID) {
        auto userItem = userBundleInfos_.find(recordUserId);
        if (userItem == userBundleInfos_.end()) {
            APP_LOGW("bundleName: %{public}s bundle info not exist, recordUserId:%{public}d",
                bundleName.c_str(), recordUserId);
            return false;
        }
        targetMapPtr = &userItem->second;
    }
    auto infoItem = targetMapPtr->find(bundleName);
    if (infoItem == targetMapPtr->end()) {
        APP_LOGW("bundleName: %{public}s bundle info not exist", bundleName.c_str());
        return false;
    }
    std::lock_guard<std::mutex> stateLock(stateMutex_);
    std::string stateKey = MakeInstallStateKey(bundleName, oldInfo.IsDualModeCloneApp(), recordUserId);
    auto statusItem = installStates_.find(stateKey);
    if (statusItem == installStates_.end()) {
        APP_LOGW("save info fail, app:%{public}s is not updated", bundleName.c_str());
        return false;
    }
    // ROLL_BACK and USER_CHANGE should not be here
    if (statusItem->second == InstallState::UPDATING_SUCCESS
        || statusItem->second == InstallState::ROLL_BACK
        || statusItem->second == InstallState::USER_CHANGE) {
        APP_LOGD("begin to update, bundleName : %{public}s, moduleName : %{public}s",
            oldInfo.GetBundleName().c_str(), newInfo.GetCurrentModulePackage().c_str());
        if (UpdateInnerBundleInfo(newInfo, oldInfo)) {
            targetMapPtr->at(bundleName) = oldInfo;
            APP_LOGD("update storage success bundle:%{public}s", oldInfo.GetBundleName().c_str());
            return true;
        }
    }
    return false;
}

bool BundleDataMgr::UpdateInnerBundleInfo(InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo)
{
    if (newInfo.GetOverlayType() == NON_OVERLAY_TYPE) {
        oldInfo.KeepOldOverlayConnection(newInfo);
    }
    ProcessAllowedAcls(newInfo, oldInfo);
    newInfo.UpdateModuleRemovable(oldInfo);
    oldInfo.UpdateModuleInfo(newInfo);
    oldInfo.SetDFXParamStatus();
    // 1.exist entry, update entry.
    // 2.only exist feature, update feature.
    if (IsUpdateInnerBundleInfoSatisified(oldInfo, newInfo)) {
        UpdateBaseBundleInfoIntoOld(newInfo, oldInfo);
    }
    oldInfo.SetCertificateFingerprint(newInfo.GetCertificateFingerprint());
    if (oldInfo.GetOldAppIds().empty()) {
        oldInfo.AddOldAppId(oldInfo.GetAppId());
    }
    oldInfo.AddOldAppId(newInfo.GetAppId());
    oldInfo.SetProvisionId(newInfo.GetProvisionId());
    oldInfo.SetAppIdentifier(newInfo.GetAppIdentifier());
    oldInfo.SetAppPrivilegeLevel(newInfo.GetAppPrivilegeLevel());
    oldInfo.UpdateAppDetailAbilityAttrs();
    oldInfo.UpdateDataGroupInfos(newInfo.GetDataGroupInfos());
    for (const auto &userItem : newInfo.GetInnerBundleUserInfos()) {
        int32_t userId = userItem.second.bundleUserInfo.userId;
        if (newInfo.IsIpcGroupsPrepared()) {
            // The install path resolved the full declaration, so an empty map really means "none".
            oldInfo.SetIpcGroupInfos(userId, userItem.second.ipcGroupInfos);
        } else {
            oldInfo.UpdateIpcGroupInfos(userId, userItem.second.ipcGroupInfos);
        }
    }
    if (oldInfo.GetBaseApplicationInfo().needAppDetail) {
        AddAppDetailAbilityInfo(oldInfo);
    }
    oldInfo.UpdateNativeLibAttrs(newInfo.GetBaseApplicationInfo());
    oldInfo.UpdateArkNativeAttrs(newInfo.GetBaseApplicationInfo());
    oldInfo.SetAsanLogPath(newInfo.GetAsanLogPath());
    if (newInfo.GetAppCrowdtestDeadline() != Constants::INHERIT_CROWDTEST_DEADLINE) {
        oldInfo.SetAppCrowdtestDeadline(newInfo.GetAppCrowdtestDeadline());
    }
    oldInfo.SetBundlePackInfo(newInfo.GetBundlePackInfo());
    // clear apply quick fix frequency
    oldInfo.ResetApplyQuickFixFrequency();
    oldInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    oldInfo.SetIsNewVersion(newInfo.GetIsNewVersion());
    oldInfo.SetAppProvisionMetadata(newInfo.GetAppProvisionMetadata());
    oldInfo.UpdateOdidByBundleInfo(newInfo);
    oldInfo.SetInstalledForAllUser(newInfo.IsInstalledForAllUser());
#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
    if (newInfo.GetIsNewVersion() && newInfo.GetOverlayType() == NON_OVERLAY_TYPE) {
        if (!UpdateOverlayInfo(newInfo, oldInfo)) {
            APP_LOGD("update overlay info failed");
            return false;
        }
    }
    if ((newInfo.GetOverlayType() != NON_OVERLAY_TYPE) && (!UpdateOverlayInfo(newInfo, oldInfo))) {
        APP_LOGD("update overlay info failed");
        return false;
    }
#endif
    return true;
}

bool BundleDataMgr::QueryAbilityInfo(const Want &want, int32_t flags, int32_t userId, AbilityInfo &abilityInfo,
    int32_t appIndex) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("request user id is invalid");
        return false;
    }

    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    std::string abilityName = element.GetAbilityName();
    LOG_D(BMS_TAG_QUERY, "QueryAbilityInfo bundleName:%{public}s abilityName:%{public}s",
        bundleName.c_str(), abilityName.c_str());
    // explicit query
    if (!bundleName.empty() && !abilityName.empty()) {
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        bool ret = ExplicitQueryAbilityInfoForClone(want, flags, requestUserId, abilityInfo, appIndex);
#else
        bool ret = ExplicitQueryAbilityInfo(want, flags, requestUserId, abilityInfo, appIndex);
#endif
        if (!ret) {
            LOG_NOFUNC_I(BMS_TAG_QUERY, "EQA no match %{public}s/%{public}s/%{public}s %{public}d %{public}d",
                bundleName.c_str(), element.GetModuleName().c_str(), abilityName.c_str(), userId, appIndex);
            return false;
        }
        return true;
    }
    std::vector<AbilityInfo> abilityInfos;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    bool ret = ImplicitQueryAbilityInfosForClone(want, flags, requestUserId, abilityInfos, appIndex);
#else
    bool ret = ImplicitQueryAbilityInfos(want, flags, requestUserId, abilityInfos, appIndex);
#endif
    if (!ret) {
        LOG_D(BMS_TAG_QUERY,
            "implicit queryAbilityInfos error action:%{public}s uri:%{private}s type:%{public}s",
            want.GetAction().c_str(), want.GetUriString().c_str(), want.GetType().c_str());
        return false;
    }
    if (abilityInfos.size() == 0) {
        LOG_W(BMS_TAG_QUERY, "no matching abilityInfo action:%{public}s uri:%{private}s type:%{public}s",
            want.GetAction().c_str(), want.GetUriString().c_str(), want.GetType().c_str());
        return false;
    }
    abilityInfo = abilityInfos[0];
    return true;
}

void BundleDataMgr::SortExtensionAbilityInfos(std::vector<ExtensionAbilityInfo> &extensionInfos) const
{
    if (extensionInfos.size() <= 1) {
        return;
    }
    std::unordered_map<std::string, bool> isSystemAppMap;
    {
        // pre-compute system app flags of distinct bundle names under one shared lock
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        for (const auto &extensionInfo : extensionInfos) {
            if (isSystemAppMap.find(extensionInfo.bundleName) != isSystemAppMap.end()) {
                continue;
            }
            auto item = bundleInfos_.find(extensionInfo.bundleName);
            isSystemAppMap.emplace(extensionInfo.bundleName,
                item != bundleInfos_.end() && item->second.IsSystemApp());
        }
    }
    SortInfosBySystemAppFirst(extensionInfos, isSystemAppMap);
}

void BundleDataMgr::GetCloneAbilityInfos(std::vector<AbilityInfo> &abilityInfos,
    const ElementName &element, int32_t flags, int32_t userId) const
{
    std::vector<int32_t> cloneAppIndexes = GetCloneAppIndexes(element.GetBundleName(), userId);
    if (cloneAppIndexes.empty()) {
        APP_LOGI("clone app index is empty");
        return;
    }
    for (int32_t appIndex: cloneAppIndexes) {
        AbilityInfo cloneAbilityInfo;
        bool ret = ExplicitQueryCloneAbilityInfo(element, flags, userId, appIndex, cloneAbilityInfo);
        if (ret) {
            abilityInfos.emplace_back(cloneAbilityInfo);
        }
    }
}

void BundleDataMgr::GetCloneAbilityInfosV9(std::vector<AbilityInfo> &abilityInfos,
    const ElementName &element, int32_t flags, int32_t userId) const
{
    std::vector<int32_t> cloneAppIndexes = GetCloneAppIndexes(element.GetBundleName(), userId);
    if (cloneAppIndexes.empty()) {
        APP_LOGI("clone app index is empty");
        return;
    }
    for (int32_t appIndex: cloneAppIndexes) {
        AbilityInfo cloneAbilityInfo;
        ErrCode ret = ExplicitQueryCloneAbilityInfoV9(element, flags, userId, appIndex, cloneAbilityInfo);
        if (ret == ERR_OK) {
            abilityInfos.emplace_back(cloneAbilityInfo);
        }
    }
}

bool BundleDataMgr::QueryAbilityInfos(
    const Want &want, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("request user id is invalid");
        return false;
    }

    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    std::string abilityName = element.GetAbilityName();
    LOG_D(BMS_TAG_QUERY, "QueryAbilityInfos bundleName:%{public}s abilityName:%{public}s",
        bundleName.c_str(), abilityName.c_str());
    // explicit query
    if (!bundleName.empty() && !abilityName.empty()) {
        AbilityInfo abilityInfo;
        bool ret = ExplicitQueryAbilityInfo(want, flags, requestUserId, abilityInfo);
        LOG_D(BMS_TAG_QUERY, "explicit query ret:%{public}d bundleName:%{public}s abilityName:%{public}s",
            ret, bundleName.c_str(), abilityName.c_str());
        if (ret) {
            abilityInfos.emplace_back(abilityInfo);
        }
        // get cloneApp's abilityInfos
        GetCloneAbilityInfos(abilityInfos, element, flags, userId);
        LOG_NOFUNC_I(BMS_TAG_QUERY, "ExplicitQueryAbility size:%{public}zu -n %{public}s -m %{public}s -a %{public}s"
            " -u %{public}d", abilityInfos.size(), bundleName.c_str(), element.GetModuleName().c_str(),
            abilityName.c_str(), userId);
        return !abilityInfos.empty();
    }
    // implicit query
    (void)ImplicitQueryAbilityInfos(want, flags, requestUserId, abilityInfos);
    ImplicitQueryCloneAbilityInfos(want, flags, requestUserId, abilityInfos);
    if (abilityInfos.size() == 0) {
        LOG_W(BMS_TAG_QUERY, "no matching abilityInfo action:%{public}s uri:%{private}s type:%{public}s"
            " userId:%{public}d", want.GetAction().c_str(), want.GetUriString().c_str(), want.GetType().c_str(),
            requestUserId);
        return false;
    }
    return true;
}

ErrCode BundleDataMgr::QueryAbilityInfosV9(
    const Want &want, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("request user id is invalid");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    std::string abilityName = element.GetAbilityName();
    LOG_D(BMS_TAG_QUERY, "QueryAbilityInfosV9 bundleName:%{public}s abilityName:%{public}s",
        bundleName.c_str(), abilityName.c_str());
    // explicit query
    if (!bundleName.empty() && !abilityName.empty()) {
        AbilityInfo abilityInfo;
        ErrCode ret = ExplicitQueryAbilityInfoV9(want, flags, requestUserId, abilityInfo);
        LOG_D(BMS_TAG_QUERY, "explicit queryV9 ret:%{public}d, bundleName:%{public}s abilityName:%{public}s",
            ret, bundleName.c_str(), abilityName.c_str());
        if (ret == ERR_OK) {
            abilityInfos.emplace_back(abilityInfo);
        }
        // get cloneApp's abilityInfos
        GetCloneAbilityInfosV9(abilityInfos, element, flags, userId);
        LOG_NOFUNC_I(BMS_TAG_QUERY, "ExplicitQueryAbility V9 size:%{public}zu -n %{public}s -m %{public}s -a %{public}s"
            " -u %{public}d", abilityInfos.size(), bundleName.c_str(), element.GetModuleName().c_str(),
            abilityName.c_str(), userId);
        if (abilityInfos.empty()) {
            return ret;
        }
        return ERR_OK;
    }
    // implicit query
    ErrCode ret = ImplicitQueryAbilityInfosV9(want, flags, requestUserId, abilityInfos);
    ImplicitQueryCloneAbilityInfosV9(want, flags, requestUserId, abilityInfos);
    if (abilityInfos.empty()) {
        if (ret != ERR_OK) {
            return ret;
        }
        LOG_W(BMS_TAG_QUERY, "no matching abilityInfo action:%{public}s uri:%{private}s type:%{public}s"
            " userId:%{public}d", want.GetAction().c_str(), want.GetUriString().c_str(), want.GetType().c_str(),
            requestUserId);
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::BatchQueryAbilityInfos(
    const std::vector<Want> &wants, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("request user id is invalid");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    for (size_t i = 0; i < wants.size(); i++) {
        std::vector<AbilityInfo> tmpAbilityInfos;
        ElementName element = wants[i].GetElement();
        std::string bundleName = element.GetBundleName();
        std::string abilityName = element.GetAbilityName();
        APP_LOGD("QueryAbilityInfosV9 bundle name:%{public}s, ability name:%{public}s",
            bundleName.c_str(), abilityName.c_str());
        // explicit query
        if (!bundleName.empty() && !abilityName.empty()) {
            AbilityInfo abilityInfo;
            ErrCode ret = ExplicitQueryAbilityInfoV9(wants[i], flags, requestUserId, abilityInfo);
            if (ret != ERR_OK) {
                APP_LOGE("explicit queryAbilityInfoV9 error:%{public}d, bundleName:%{public}s, abilityName:%{public}s",
                    ret, bundleName.c_str(), abilityName.c_str());
                return ret;
            }
            tmpAbilityInfos.emplace_back(abilityInfo);
        } else {
            // implicit query
            ErrCode ret = ImplicitQueryAbilityInfosV9(wants[i], flags, requestUserId, tmpAbilityInfos);
            if (ret != ERR_OK) {
                APP_LOGD("implicit queryAbilityInfosV9 error. action:%{public}s, uri:%{private}s, type:%{public}s",
                    wants[i].GetAction().c_str(), wants[i].GetUriString().c_str(), wants[i].GetType().c_str());
                return ret;
            }
        }
        for (size_t j = 0; j < tmpAbilityInfos.size(); j++) {
            auto it = std::find_if(abilityInfos.begin(), abilityInfos.end(),
                [&](const AbilityInfo& info) {
                    return tmpAbilityInfos[j].bundleName == info.bundleName &&
                        tmpAbilityInfos[j].moduleName == info.moduleName &&
                        tmpAbilityInfos[j].name == info.name;
                });
            if (it == abilityInfos.end()) {
                abilityInfos.push_back(tmpAbilityInfos[j]);
            }
        }
    }

    if (abilityInfos.empty()) {
        APP_LOGW("no matching abilityInfo");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }

    return ERR_OK;
}

bool BundleDataMgr::ExplicitQueryAbilityInfo(const Want &want, int32_t flags, int32_t userId,
    AbilityInfo &abilityInfo, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    std::string abilityName = element.GetAbilityName();
    std::string moduleName = element.GetModuleName();
    LOG_D(BMS_TAG_QUERY,
        "ExplicitQueryAbilityInfo bundleName:%{public}s moduleName:%{public}s abilityName:%{public}s",
        bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
    LOG_D(BMS_TAG_QUERY, "flags:%{public}d userId:%{public}d", flags, userId);

    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("request user id is invalid");
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;
    if ((appIndex == 0) && (!GetInnerBundleInfoWithFlags(bundleName, flags, innerBundleInfo, requestUserId))) {
        LOG_D(BMS_TAG_QUERY, "ExplicitQueryAbilityInfo failed, bundleName:%{public}s", bundleName.c_str());
        return false;
    }
    InnerBundleInfo sandboxInfo;
    // explict query from sandbox manager
    if (appIndex > 0) {
        if (sandboxAppHelper_ == nullptr) {
            LOG_W(BMS_TAG_QUERY, "sandboxAppHelper_ is nullptr");
            return false;
        }
        auto ret = sandboxAppHelper_->GetSandboxAppInfo(bundleName, appIndex, requestUserId, sandboxInfo);
        if (ret != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "GetSandboxAppInfo failed errCode %{public}d, bundleName:%{public}s",
                ret, bundleName.c_str());
            return false;
        }
        innerBundleInfo = &sandboxInfo;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ExplicitQueryAbilityInfo is null.");
        return false;
    }

    int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
    auto ability = innerBundleInfo->FindAbilityInfo(moduleName, abilityName, responseUserId);
    if (!ability) {
        LOG_D(BMS_TAG_QUERY, "ExplicitQueryAbility not found UIAbility -n %{public}s -m %{public}s -a %{public}s"
            " -u %{public}d", bundleName.c_str(), moduleName.c_str(), abilityName.c_str(), responseUserId);
        return false;
    }
    return QueryAbilityInfoWithFlags(ability, flags, responseUserId, *innerBundleInfo, abilityInfo);
}

#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
bool BundleDataMgr::ExplicitQueryAbilityInfoForClone(const Want &want, int32_t flags, int32_t userId,
    AbilityInfo &abilityInfo, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    std::string abilityName = element.GetAbilityName();
    std::string moduleName = element.GetModuleName();
    LOG_D(BMS_TAG_QUERY,
        "ExplicitQueryAbilityInfoForClone bundleName:%{public}s moduleName:%{public}s abilityName:%{public}s",
        bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
    LOG_D(BMS_TAG_QUERY, "flags:%{public}d userId:%{public}d", flags, userId);

    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("request user id is invalid");
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;
    if ((appIndex == 0) &&
        (ERR_OK != GetInnerBundleInfoForClone(bundleName, flags, innerBundleInfo, requestUserId))) {
        LOG_D(BMS_TAG_QUERY, "ExplicitQueryAbilityInfoForClone failed, bundleName:%{public}s", bundleName.c_str());
        return false;
    }
    InnerBundleInfo sandboxInfo;
    // explict query from sandbox manager
    if (appIndex > 0) {
        if (sandboxAppHelper_ == nullptr) {
            LOG_W(BMS_TAG_QUERY, "sandboxAppHelper_ is nullptr");
            return false;
        }
        auto ret = sandboxAppHelper_->GetSandboxAppInfo(bundleName, appIndex, requestUserId, sandboxInfo);
        if (ret != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "GetSandboxAppInfo failed errCode %{public}d, bundleName:%{public}s",
                ret, bundleName.c_str());
            return false;
        }
        innerBundleInfo = &sandboxInfo;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ExplicitQueryAbilityInfoForClone is null.");
        return false;
    }

    int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
    auto ability = innerBundleInfo->FindAbilityInfo(moduleName, abilityName, responseUserId);
    if (!ability) {
        LOG_D(BMS_TAG_QUERY, "ExplicitQueryAbility not found UIAbility -n %{public}s -m %{public}s -a %{public}s"
            " -u %{public}d", bundleName.c_str(), moduleName.c_str(), abilityName.c_str(), responseUserId);
        return false;
    }
    int32_t queryAppIndex = appIndex;
    if (appIndex == Constants::MAIN_APP_INDEX &&
        !(static_cast<uint32_t>(flags) & static_cast<uint32_t>(ApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE))) {
        int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(*innerBundleInfo, responseUserId);
        if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
            LOG_NOFUNC_W(BMS_TAG_QUERY, "clone enable -> all disabled, bundleName:%{public}s", bundleName.c_str());
            return false;
        }
        queryAppIndex = enableAppIndex;
        LOG_NOFUNC_D(BMS_TAG_QUERY, "clone enable -> use appIndex:%{public}d, bundleName:%{public}s",
            queryAppIndex, bundleName.c_str());
    }
    return QueryAbilityInfoWithFlags(ability, flags, responseUserId, *innerBundleInfo, abilityInfo, queryAppIndex);
}
#endif

ErrCode BundleDataMgr::ExplicitQueryAbilityInfoV9(const Want &want, int32_t flags, int32_t userId,
    AbilityInfo &abilityInfo, int32_t appIndex) const
{
    if (appIndex < 0) {
        LOG_E(BMS_TAG_QUERY, "ExplicitQueryAbilityInfoV9 appIndex out of range");
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }
    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    std::string abilityName = element.GetAbilityName();
    std::string moduleName = element.GetModuleName();
    LOG_D(BMS_TAG_QUERY,
        "ExplicitQueryAbilityInfoV9 bundleName:%{public}s moduleName:%{public}s abilityName:%{public}s",
        bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
    LOG_D(BMS_TAG_QUERY, "flags:%{public}d userId:%{public}d", flags, userId);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;
    if (appIndex == 0) {
        ErrCode ret = GetInnerBundleInfoWithFlagsV9(bundleName, flags, innerBundleInfo, requestUserId);
        if (ret != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "ExplicitQueryAbilityInfoV9 fail bundleName:%{public}s", bundleName.c_str());
            return ret;
        }
    }
    InnerBundleInfo sandboxInfo;
    // explict query from sandbox manager
    if (appIndex > 0) {
        if (sandboxAppHelper_ == nullptr) {
            LOG_W(BMS_TAG_QUERY, "sandboxAppHelper_ is nullptr");
            return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
        }
        auto ret = sandboxAppHelper_->GetSandboxAppInfo(bundleName, appIndex, requestUserId, sandboxInfo);
        if (ret != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "GetSandboxAppInfo failed errCode %{public}d, bundleName:%{public}s",
                ret, bundleName.c_str());
            return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
        }
        innerBundleInfo = &sandboxInfo;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ExplicitQueryAbilityInfoV9 is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
    auto ability = innerBundleInfo->FindAbilityInfoV9(moduleName, abilityName);
    if (!ability) {
        LOG_D(BMS_TAG_QUERY, "ExplicitQueryAbilityInfoV9 not found UIAbility -n %{public}s -m %{public}s "
            "-a %{public}s", bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }

    return QueryAbilityInfoWithFlagsV9(ability, flags, responseUserId, *innerBundleInfo, abilityInfo);
}

void BundleDataMgr::FilterAbilityInfosByModuleName(const std::string &moduleName,
    std::vector<AbilityInfo> &abilityInfos) const
{
    LOG_D(BMS_TAG_QUERY, "FilterAbilityInfosByModuleName moduleName: %{public}s", moduleName.c_str());
    if (moduleName.empty()) {
        return;
    }
    for (auto iter = abilityInfos.begin(); iter != abilityInfos.end();) {
        if (iter->moduleName != moduleName) {
            iter = abilityInfos.erase(iter);
        } else {
            ++iter;
        }
    }
}

void BundleDataMgr::ImplicitQueryCloneAbilityInfos(
    const Want &want, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos) const
{
    LOG_D(BMS_TAG_QUERY, "begin ImplicitQueryCloneAbilityInfos");
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return;
    }

    if (want.GetAction().empty() && want.GetEntities().empty()
        && want.GetUriString().empty() && want.GetType().empty() && want.GetStringParam(LINK_FEATURE).empty()) {
        LOG_E(BMS_TAG_QUERY, "param invalid");
        return;
    }
    LOG_D(BMS_TAG_QUERY, "action:%{public}s, uri:%{private}s, type:%{public}s",
        want.GetAction().c_str(), want.GetUriString().c_str(), want.GetType().c_str());
    LOG_D(BMS_TAG_QUERY, "flags:%{public}d, userId:%{public}d", flags, userId);
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        LOG_W(BMS_TAG_QUERY, "bundleInfos_ is empty");
        return;
    }
    std::string bundleName = want.GetElement().GetBundleName();
    if (!bundleName.empty()) {
        // query in current bundleName
        if (!ImplicitQueryCurCloneAbilityInfos(want, flags, requestUserId, abilityInfos)) {
            return;
        }
    } else {
        // query all
        ImplicitQueryAllCloneAbilityInfos(want, flags, requestUserId, abilityInfos);
    }
    FilterAbilityInfosByAppLinking(want, flags, abilityInfos);
    // sort by priority, descending order.
    if (abilityInfos.size() > 1) {
        std::stable_sort(abilityInfos.begin(), abilityInfos.end(),
            [](AbilityInfo a, AbilityInfo b) { return a.priority > b.priority; });
    }
    LOG_D(BMS_TAG_QUERY, "end ImplicitQueryCloneAbilityInfos");
}

bool BundleDataMgr::ImplicitQueryAbilityInfos(
    const Want &want, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return false;
    }

    if (want.GetAction().empty() && want.GetEntities().empty()
        && want.GetUriString().empty() && want.GetType().empty() && want.GetStringParam(LINK_FEATURE).empty()) {
        LOG_W(BMS_TAG_QUERY, "param invalid");
        return false;
    }
    LOG_D(BMS_TAG_QUERY, "action:%{public}s, uri:%{private}s, type:%{public}s",
        want.GetAction().c_str(), want.GetUriString().c_str(), want.GetType().c_str());
    LOG_D(BMS_TAG_QUERY, "flags:%{public}d, userId:%{public}d", flags, userId);
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        LOG_W(BMS_TAG_QUERY, "bundleInfos_ is empty");
        return false;
    }
    std::string bundleName = want.GetElement().GetBundleName();
    if (!bundleName.empty()) {
        // query in current bundleName
        if (!ImplicitQueryCurAbilityInfos(want, flags, requestUserId, abilityInfos, appIndex)) {
            LOG_D(BMS_TAG_QUERY, "ImplicitQueryCurAbilityInfos failed bundleName:%{public}s",
                bundleName.c_str());
            return false;
        }
    } else {
        // query all
        ImplicitQueryAllAbilityInfos(want, flags, requestUserId, abilityInfos, appIndex);
    }
    FilterAbilityInfosByAppLinking(want, flags, abilityInfos);
    // sort by priority, descending order.
    if (abilityInfos.size() > 1) {
        std::stable_sort(abilityInfos.begin(), abilityInfos.end(),
            [](AbilityInfo a, AbilityInfo b) { return a.priority > b.priority; });
    }
    return true;
}

#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
bool BundleDataMgr::ImplicitQueryAbilityInfosForClone(
    const Want &want, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return false;
    }

    if (want.GetAction().empty() && want.GetEntities().empty()
        && want.GetUriString().empty() && want.GetType().empty() && want.GetStringParam(LINK_FEATURE).empty()) {
        LOG_W(BMS_TAG_QUERY, "param invalid");
        return false;
    }
    LOG_D(BMS_TAG_QUERY, "action:%{public}s, uri:%{private}s, type:%{public}s",
        want.GetAction().c_str(), want.GetUriString().c_str(), want.GetType().c_str());
    LOG_D(BMS_TAG_QUERY, "flags:%{public}d, userId:%{public}d", flags, userId);
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        LOG_W(BMS_TAG_QUERY, "bundleInfos_ is empty");
        return false;
    }
    std::string bundleName = want.GetElement().GetBundleName();
    if (!bundleName.empty()) {
        // query in current bundleName
        if (!ImplicitQueryCurAbilityInfosForClone(want, flags, requestUserId, abilityInfos, appIndex)) {
            LOG_D(BMS_TAG_QUERY, "ImplicitQueryCurAbilityInfosForClone failed bundleName:%{public}s",
                bundleName.c_str());
            return false;
        }
    } else {
        // query all
        ImplicitQueryAllAbilityInfos(want, flags, requestUserId, abilityInfos, appIndex);
    }
    FilterAbilityInfosByAppLinking(want, flags, abilityInfos);
    // sort by priority, descending order.
    if (abilityInfos.size() > 1) {
        std::stable_sort(abilityInfos.begin(), abilityInfos.end(),
            [](AbilityInfo a, AbilityInfo b) { return a.priority > b.priority; });
    }
    return true;
}
#endif

ErrCode BundleDataMgr::ImplicitQueryAbilityInfosV9(
    const Want &want, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos, int32_t appIndex) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    if (want.GetAction().empty() && want.GetEntities().empty()
        && want.GetUriString().empty() && want.GetType().empty() && want.GetStringParam(LINK_FEATURE).empty()) {
        LOG_E(BMS_TAG_QUERY, "param invalid");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    LOG_D(BMS_TAG_QUERY, "action:%{public}s uri:%{private}s type:%{public}s",
        want.GetAction().c_str(), want.GetUriString().c_str(), want.GetType().c_str());
    LOG_D(BMS_TAG_QUERY, "flags:%{public}d userId:%{public}d", flags, userId);
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ is empty");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    std::string bundleName = want.GetElement().GetBundleName();
    if (!bundleName.empty()) {
        // query in current bundleName
        ErrCode ret = ImplicitQueryCurAbilityInfosV9(want, flags, requestUserId, abilityInfos, appIndex);
        if (ret != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "ImplicitQueryCurAbilityInfosV9 failed bundleName:%{public}s",
                bundleName.c_str());
            return ret;
        }
    } else {
        // query all
        ImplicitQueryAllAbilityInfosV9(want, flags, requestUserId, abilityInfos, appIndex);
    }
    FilterAbilityInfosByAppLinking(want, flags, abilityInfos);
    // sort by priority, descending order.
    if (abilityInfos.size() > 1) {
        std::stable_sort(abilityInfos.begin(), abilityInfos.end(),
            [](AbilityInfo a, AbilityInfo b) { return a.priority > b.priority; });
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::FindMatchedAbilityForLink(
    const std::string &link, int32_t flags, int32_t userId, bool &found) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        LOG_E(BMS_TAG_QUERY, "invalid userId");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (link.empty()) {
        LOG_E(BMS_TAG_QUERY, "param invalid");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ is empty");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    Want want;
    want.SetUri(link);
    std::vector<std::string> mimeTypes;
    MimeTypeMgr::GetMimeTypeByUri(want.GetUriString(), mimeTypes);

    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &innerBundleInfo = item.second;
        if (CheckBundleAndAbilityDisabled(innerBundleInfo, flags, userId) != ERR_OK) {
            continue;
        }
        int32_t responseUserId = innerBundleInfo.GetResponseUserId(userId);
        if (IsMatchedAbilityExist(want, innerBundleInfo, responseUserId, mimeTypes)) {
            found = true;
            return ERR_OK;
        }
    }

    found = false;
    return ERR_OK;
}

bool BundleDataMgr::IsMatchedAbilityExist(const Want &want, const InnerBundleInfo &info,
    int32_t userId, const std::vector<std::string> &paramMimeTypes) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    for (const auto &abilityInfoPair : info.GetInnerAbilityInfos()) {
        const InnerAbilityInfo &innerAbilityInfo = abilityInfoPair.second;

        if (innerAbilityInfo.name == ServiceConstants::APP_DETAIL_ABILITY) {
            continue;
        }

        if (!info.IsAbilityEnabled(innerAbilityInfo.bundleName, innerAbilityInfo.name,
            GetUserId(userId), 0)) {
            LOG_W(BMS_TAG_QUERY, "Ability %{public}s is disabled", innerAbilityInfo.name.c_str());
            continue;
        }

        std::vector<Skill> mergedBuffer;
        auto &skills = info.GetMergedSkills(abilityInfoPair.first, innerAbilityInfo.skills, mergedBuffer);
        bool isPrivateType = MatchPrivateType(
            want, innerAbilityInfo.supportExtNames, innerAbilityInfo.supportMimeTypes, paramMimeTypes);
        if (isPrivateType) {
            return true;
        }
        for (size_t skillIndex = 0; skillIndex < skills.size(); ++skillIndex) {
            const Skill &skill = skills[skillIndex];
            size_t matchUriIndex = 0;
            if (skill.Match(want, matchUriIndex)) {
                return true;
            }
        }
    }
    return false;
}

void BundleDataMgr::ImplicitQueryCloneAbilityInfosV9(
    const Want &want, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos) const
{
    LOG_D(BMS_TAG_QUERY, "begin ImplicitQueryCloneAbilityInfosV9");
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return;
    }
    if (want.GetAction().empty() && want.GetEntities().empty()
        && want.GetUriString().empty() && want.GetType().empty() && want.GetStringParam(LINK_FEATURE).empty()) {
        LOG_E(BMS_TAG_QUERY, "param invalid");
        return;
    }
    LOG_D(BMS_TAG_QUERY, "action:%{public}s uri:%{private}s type:%{public}s",
        want.GetAction().c_str(), want.GetUriString().c_str(), want.GetType().c_str());
    LOG_D(BMS_TAG_QUERY, "flags:%{public}d userId:%{public}d", flags, userId);

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ is empty");
        return;
    }
    std::string bundleName = want.GetElement().GetBundleName();
    if (!bundleName.empty()) {
        // query in current bundleName
        if (!ImplicitQueryCurCloneAbilityInfosV9(want, flags, requestUserId, abilityInfos)) {
            return;
        }
    } else {
        // query all
        ImplicitQueryAllCloneAbilityInfosV9(want, flags, requestUserId, abilityInfos);
    }
    FilterAbilityInfosByAppLinking(want, flags, abilityInfos);
    // sort by priority, descending order.
    if (abilityInfos.size() > 1) {
        std::stable_sort(abilityInfos.begin(), abilityInfos.end(),
            [](AbilityInfo a, AbilityInfo b) { return a.priority > b.priority; });
    }
    LOG_D(BMS_TAG_QUERY, "end ImplicitQueryCloneAbilityInfosV9");
}

bool BundleDataMgr::QueryAbilityInfoWithFlags(const std::optional<AbilityInfo> &option, int32_t flags, int32_t userId,
    const InnerBundleInfo &innerBundleInfo, AbilityInfo &info, int32_t appIndex) const
{
    LOG_D(BMS_TAG_QUERY,
        "begin to QueryAbilityInfoWithFlags flags=%{public}d,userId=%{public}d,appIndex=%{public}d",
        flags, userId, appIndex);
    if ((static_cast<uint32_t>(flags) & GET_ABILITY_INFO_SYSTEMAPP_ONLY) == GET_ABILITY_INFO_SYSTEMAPP_ONLY &&
        !innerBundleInfo.IsSystemApp()) {
        LOG_W(BMS_TAG_QUERY, "no system app ability info for this calling");
        return false;
    }
    if (!(static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_DISABLE)) {
        if (!innerBundleInfo.IsAbilityEnabled((*option), userId, appIndex)) {
            LOG_W(BMS_TAG_QUERY, "bundleName:%{public}s ability:%{public}s is disabled",
                option->bundleName.c_str(), option->name.c_str());
            return false;
        }
    }
    info = (*option);
    if ((static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_PERMISSION) != GET_ABILITY_INFO_WITH_PERMISSION) {
        info.permissions.clear();
    }
    if ((static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_METADATA) != GET_ABILITY_INFO_WITH_METADATA) {
        info.metaData.customizeData.clear();
        info.metadata.clear();
    }
    if ((static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_SKILL) != GET_ABILITY_INFO_WITH_SKILL) {
        info.skills.clear();
    } else {
        innerBundleInfo.AppendDynamicSkillsToAbilityIfExist(info);
    }
    if ((static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_APPLICATION) == GET_ABILITY_INFO_WITH_APPLICATION) {
        innerBundleInfo.GetApplicationInfo(
            ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT, userId, info.applicationInfo);
    }
    // set uid for NAPI cache use
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (innerBundleInfo.GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
        if (!innerBundleUserInfoPtr) {
            LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by QueryAbilityInfoWithFlags is null");
            return false;
        }
        if (appIndex == 0) {
            info.uid = innerBundleUserInfoPtr->uid;
            // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
            if (innerBundleInfo.IsDualModeCloneApp()) {
                info.appIndex = innerBundleInfo.GetAppIndex();
            }
        } else {
            std::string appIndexKey = InnerBundleUserInfo::AppIndexToKey(appIndex);
            if (innerBundleUserInfoPtr->cloneInfos.find(appIndexKey) != innerBundleUserInfoPtr->cloneInfos.end()) {
                auto cloneInfo = innerBundleUserInfoPtr->cloneInfos.at(appIndexKey);
                info.uid = cloneInfo.uid;
                info.appIndex = cloneInfo.appIndex;
            } else {
                LOG_W(BMS_TAG_QUERY, "can't find cloneInfos");
                return false;
            }
        }
    }
    return true;
}

ErrCode BundleDataMgr::IsSystemApp(const std::string &bundleName, bool &isSystemApp)
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto bundleInfoItem = bundleInfos_.find(bundleName);
    if (bundleInfoItem == bundleInfos_.end()) {
        APP_LOGW("%{public}s not found", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    isSystemApp = bundleInfoItem->second.IsSystemApp();
    return ERR_OK;
}

ErrCode BundleDataMgr::QueryAbilityInfoWithFlagsV9(const std::optional<AbilityInfo> &option,
    int32_t flags, int32_t userId, const InnerBundleInfo &innerBundleInfo, AbilityInfo &info,
    int32_t appIndex) const
{
    LOG_D(BMS_TAG_QUERY, "begin to QueryAbilityInfoWithFlagsV9");
    if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_ONLY_SYSTEM_APP)) ==
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_ONLY_SYSTEM_APP) &&
        !innerBundleInfo.IsSystemApp()) {
        LOG_W(BMS_TAG_QUERY, "target not system app");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    if (!(static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_DISABLE))) {
        if (appIndex < Constants::CLI_SANDBOX_APP_INDEX_MIN || appIndex > Constants::CLI_SANDBOX_APP_INDEX_MAX) {
            if (!innerBundleInfo.IsAbilityEnabled((*option), userId, appIndex)) {
                LOG_W(BMS_TAG_QUERY, "bundleName:%{public}s ability:%{public}s is disabled",
                    option->bundleName.c_str(), option->name.c_str());
                return ERR_BUNDLE_MANAGER_ABILITY_DISABLED;
            }
        }
    }
    info = (*option);
    if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_PERMISSION)) !=
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_PERMISSION)) {
        info.permissions.clear();
    }
    if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_METADATA)) !=
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_METADATA)) {
        info.metaData.customizeData.clear();
        info.metadata.clear();
    }
    if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_SKILL)) !=
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_SKILL)) {
        info.skills.clear();
    } else {
        innerBundleInfo.AppendDynamicSkillsToAbilityIfExist(info);
    }
    if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_APPLICATION)) ==
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_APPLICATION)) {
        innerBundleInfo.GetApplicationInfoV9(static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_DEFAULT),
            userId, info.applicationInfo, appIndex);
    }
    // set uid for NAPI cache use
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (innerBundleInfo.GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
        if (!innerBundleUserInfoPtr) {
            LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by QueryAbilityInfoWithFlagsV9 is null");
            return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
        }
        if (appIndex == 0) {
            info.uid = innerBundleUserInfoPtr->uid;
            // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
            if (innerBundleInfo.IsDualModeCloneApp()) {
                info.appIndex = innerBundleInfo.GetAppIndex();
            }
        } else if (appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) {
            // dual-mode: clone app's uid is stored in userInfo itself, not in cloneInfos.
            if (!innerBundleInfo.IsDualModeCloneApp()) {
                LOG_W(BMS_TAG_QUERY, "appIndex %{public}d is only for dual-mode clone app", appIndex);
                return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
            }
            info.uid = innerBundleUserInfoPtr->uid;
            info.appIndex = innerBundleInfo.GetAppIndex();
        } else {
            std::string appIndexKey = InnerBundleUserInfo::AppIndexToKey(appIndex);
            if (appIndex >= Constants::CLI_SANDBOX_APP_INDEX_MIN && appIndex <= Constants::CLI_SANDBOX_APP_INDEX_MAX) {
                auto iter = innerBundleUserInfoPtr->sandboxInfos.find(appIndexKey);
                if (iter != innerBundleUserInfoPtr->sandboxInfos.end()) {
                    info.uid = iter->second.uid;
                    info.appIndex = appIndex;
                } else {
                    return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
                }
            } else {
                if (innerBundleUserInfoPtr->cloneInfos.find(appIndexKey) != innerBundleUserInfoPtr->cloneInfos.end()) {
                    auto cloneInfo = innerBundleUserInfoPtr->cloneInfos.at(appIndexKey);
                    info.uid = cloneInfo.uid;
                    info.appIndex = cloneInfo.appIndex;
                } else {
                    return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
                }
            }
        }
    }
    return ERR_OK;
}

bool BundleDataMgr::ImplicitQueryCurAbilityInfos(const Want &want, int32_t flags, int32_t userId,
    std::vector<AbilityInfo> &abilityInfos, int32_t appIndex) const
{
    LOG_D(BMS_TAG_QUERY, "begin to ImplicitQueryCurAbilityInfos");
    int32_t appFlags = (static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_DISABLE)
        ? GET_APPLICATION_INFO_WITH_DISABLE : GET_BASIC_APPLICATION_INFO;
    std::string bundleName = want.GetElement().GetBundleName();
    const InnerBundleInfo* innerBundleInfo = nullptr;
    if ((appIndex == 0) && (!GetInnerBundleInfoWithFlags(bundleName, appFlags, innerBundleInfo, userId))) {
        LOG_W(BMS_TAG_QUERY, "ImplicitQueryCurAbilityInfos failed bundleName:%{public}s", bundleName.c_str());
        return false;
    }
    InnerBundleInfo sandboxInfo;
    if (appIndex > 0) {
        if (sandboxAppHelper_ == nullptr) {
            LOG_W(BMS_TAG_QUERY, "sandboxAppHelper_ is nullptr");
            return false;
        }
        auto ret = sandboxAppHelper_->GetSandboxAppInfo(bundleName, appIndex, userId, sandboxInfo);
        if (ret != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "GetSandboxAppInfo failed errCode:%{public}d bundleName:%{public}s",
                ret, bundleName.c_str());
            return false;
        }
        innerBundleInfo = &sandboxInfo;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ImplicitQueryCurAbilityInfos is null.");
        return false;
    }
    int32_t responseUserId = innerBundleInfo->GetResponseUserId(userId);
    std::vector<std::string> mimeTypes;
    MimeTypeMgr::GetMimeTypeByUri(want.GetUriString(), mimeTypes);
    GetMatchAbilityInfos(want, flags, *innerBundleInfo, responseUserId, abilityInfos, mimeTypes);
    FilterAbilityInfosByModuleName(want.GetElement().GetModuleName(), abilityInfos);
    return true;
}

#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
bool BundleDataMgr::ImplicitQueryCurAbilityInfosForClone(const Want &want, int32_t flags, int32_t userId,
    std::vector<AbilityInfo> &abilityInfos, int32_t appIndex) const
{
    LOG_D(BMS_TAG_QUERY, "begin to ImplicitQueryCurAbilityInfosForClone");
    int32_t appFlags = (static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_DISABLE)
        ? GET_APPLICATION_INFO_WITH_DISABLE : GET_BASIC_APPLICATION_INFO;
    std::string bundleName = want.GetElement().GetBundleName();
    const InnerBundleInfo* innerBundleInfo = nullptr;
    if ((appIndex == 0) &&
        (ERR_OK != GetInnerBundleInfoForClone(bundleName, appFlags, innerBundleInfo, userId))) {
        LOG_W(BMS_TAG_QUERY, "ImplicitQueryCurAbilityInfosForClone failed bundleName:%{public}s", bundleName.c_str());
        return false;
    }
    InnerBundleInfo sandboxInfo;
    if (appIndex > 0) {
        if (sandboxAppHelper_ == nullptr) {
            LOG_W(BMS_TAG_QUERY, "sandboxAppHelper_ is nullptr");
            return false;
        }
        auto ret = sandboxAppHelper_->GetSandboxAppInfo(bundleName, appIndex, userId, sandboxInfo);
        if (ret != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "GetSandboxAppInfo failed errCode:%{public}d bundleName:%{public}s",
                ret, bundleName.c_str());
            return false;
        }
        innerBundleInfo = &sandboxInfo;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ImplicitQueryCurAbilityInfosForClone is null.");
        return false;
    }
    int32_t responseUserId = innerBundleInfo->GetResponseUserId(userId);
    std::vector<std::string> mimeTypes;
    MimeTypeMgr::GetMimeTypeByUri(want.GetUriString(), mimeTypes);
    int32_t queryAppIndex = appIndex;
    if (appIndex == Constants::MAIN_APP_INDEX &&
        !(static_cast<uint32_t>(flags) & static_cast<uint32_t>(AbilityInfoFlag::GET_ABILITY_INFO_WITH_DISABLE))) {
        int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(*innerBundleInfo, responseUserId);
        if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
            LOG_NOFUNC_W(BMS_TAG_QUERY, "clone enable -> all disabled, bundleName:%{public}s", bundleName.c_str());
            return false;
        }
        queryAppIndex = enableAppIndex;
        LOG_NOFUNC_D(BMS_TAG_QUERY, "clone enable -> use appIndex:%{public}d, bundleName:%{public}s",
            queryAppIndex, bundleName.c_str());
    }
    GetMatchAbilityInfos(want, flags, *innerBundleInfo, responseUserId, abilityInfos, mimeTypes, queryAppIndex);
    FilterAbilityInfosByModuleName(want.GetElement().GetModuleName(), abilityInfos);
    return true;
}
#endif

bool BundleDataMgr::ImplicitQueryCurCloneAbilityInfos(const Want &want, int32_t flags, int32_t userId,
    std::vector<AbilityInfo> &abilityInfos) const
{
    LOG_D(BMS_TAG_QUERY, "begin ImplicitQueryCurCloneAbilityInfos");
    int32_t appFlags = (static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_DISABLE)
        ? GET_APPLICATION_INFO_WITH_DISABLE : GET_BASIC_APPLICATION_INFO;
    std::string bundleName = want.GetElement().GetBundleName();
    std::vector<int32_t> cloneAppIndexes = GetCloneAppIndexesNoLock(bundleName, userId);
    if (cloneAppIndexes.empty()) {
        return false;
    }
    std::vector<std::string> mimeTypes;
    MimeTypeMgr::GetMimeTypeByUri(want.GetUriString(), mimeTypes);
    for (int32_t appIndex: cloneAppIndexes) {
        const InnerBundleInfo* innerBundleInfo = nullptr;
        if (!GetInnerBundleInfoWithFlags(bundleName, appFlags, innerBundleInfo, userId, appIndex)) {
            continue;
        }
        if (!innerBundleInfo) {
            LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ImplicitQueryCurCloneAbilityInfos is null.");
            continue;
        }
        int32_t responseUserId = innerBundleInfo->GetResponseUserId(userId);

        GetMatchAbilityInfos(want, flags, *innerBundleInfo, responseUserId, abilityInfos, mimeTypes, appIndex);
        FilterAbilityInfosByModuleName(want.GetElement().GetModuleName(), abilityInfos);
    }
    LOG_D(BMS_TAG_QUERY, "end ImplicitQueryCurCloneAbilityInfos");
    return true;
}

ErrCode BundleDataMgr::ImplicitQueryCurAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
    std::vector<AbilityInfo> &abilityInfos, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "begin to ImplicitQueryCurAbilityInfosV9");
    if (appIndex < 0) {
        LOG_E(BMS_TAG_QUERY, "ImplicitQueryCurAbilityInfosV9 appIndex out of range");
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }
    std::string bundleName = want.GetElement().GetBundleName();
    const InnerBundleInfo* innerBundleInfo = nullptr;
    if (appIndex == 0) {
        ErrCode ret = GetInnerBundleInfoWithFlagsV9(bundleName, flags, innerBundleInfo, userId);
        if (ret != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "ImplicitQueryCurAbilityInfosV9 failed, bundleName:%{public}s",
                bundleName.c_str());
            return ret;
        }
    }
    InnerBundleInfo sandboxInfo;
    if (appIndex > 0) {
        if (sandboxAppHelper_ == nullptr) {
            LOG_W(BMS_TAG_QUERY, "sandboxAppHelper_ is nullptr");
            return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
        }
        auto ret = sandboxAppHelper_->GetSandboxAppInfo(bundleName, appIndex, userId, sandboxInfo);
        if (ret != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "GetSandboxAppInfo failed errCode %{public}d bundleName:%{public}s",
                ret, bundleName.c_str());
            return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
        }
        innerBundleInfo = &sandboxInfo;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ImplicitQueryCurAbilityInfosV9 is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    int32_t responseUserId = innerBundleInfo->GetResponseUserId(userId);
    std::vector<std::string> mimeTypes;
    MimeTypeMgr::GetMimeTypeByUri(want.GetUriString(), mimeTypes);
    GetMatchAbilityInfosV9(want, flags, *innerBundleInfo, responseUserId, abilityInfos, mimeTypes);
    FilterAbilityInfosByModuleName(want.GetElement().GetModuleName(), abilityInfos);
    return ERR_OK;
}

bool BundleDataMgr::ImplicitQueryCurCloneAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
    std::vector<AbilityInfo> &abilityInfos) const
{
    LOG_D(BMS_TAG_QUERY, "begin ImplicitQueryCurCloneAbilityInfosV9");
    std::string bundleName = want.GetElement().GetBundleName();

    std::vector<int32_t> cloneAppIndexes = GetCloneAppIndexesNoLock(bundleName, userId);
    if (cloneAppIndexes.empty()) {
        return false;
    }
    std::vector<std::string> mimeTypes;
    MimeTypeMgr::GetMimeTypeByUri(want.GetUriString(), mimeTypes);
    for (int32_t appIndex: cloneAppIndexes) {
        const InnerBundleInfo* innerBundleInfo = nullptr;
        ErrCode ret = GetInnerBundleInfoWithFlagsV9(bundleName, flags, innerBundleInfo, userId, appIndex);
        if (ret != ERR_OK) {
            LOG_W(BMS_TAG_QUERY, "failed, bundleName:%{public}s, appIndex:%{public}d",
                bundleName.c_str(), appIndex);
            continue;
        }
        if (!innerBundleInfo) {
            LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ImplicitQueryCurCloneAbilityInfosV9 is null.");
            continue;
        }
        int32_t responseUserId = innerBundleInfo->GetResponseUserId(userId);
        GetMatchAbilityInfosV9(want, flags, *innerBundleInfo, responseUserId, abilityInfos, mimeTypes, appIndex);
        FilterAbilityInfosByModuleName(want.GetElement().GetModuleName(), abilityInfos);
    }
    LOG_D(BMS_TAG_QUERY, "end ImplicitQueryCurCloneAbilityInfosV9");
    return true;
}

void BundleDataMgr::ImplicitQueryAllAbilityInfos(const Want &want, int32_t flags, int32_t userId,
    std::vector<AbilityInfo> &abilityInfos, int32_t appIndex) const
{
    LOG_D(BMS_TAG_QUERY, "begin to ImplicitQueryAllAbilityInfos");
    int32_t appFlags = (static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_DISABLE)
        ? GET_APPLICATION_INFO_WITH_DISABLE : GET_BASIC_APPLICATION_INFO;
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        LOG_W(BMS_TAG_QUERY, "invalid userId");
        return;
    }
    std::vector<std::string> mimeTypes;
    MimeTypeMgr::GetMimeTypeByUri(want.GetUriString(), mimeTypes);
    // query from bundleInfos_
    if (appIndex == 0) {
        for (const auto &item : bundleInfos_) {
            const InnerBundleInfo &innerBundleInfo = item.second;
            int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
            if (CheckInnerBundleInfoWithFlags(innerBundleInfo, appFlags, responseUserId) != ERR_OK) {
                LOG_D(BMS_TAG_QUERY,
                    "ImplicitQueryAllAbilityInfos failed, bundleName:%{public}s, responseUserId:%{public}d",
                    innerBundleInfo.GetBundleName().c_str(), responseUserId);
                continue;
            }
            GetMatchAbilityInfos(want, flags, innerBundleInfo, responseUserId, abilityInfos, mimeTypes);
        }
    } else {
        // query from sandbox manager for sandbox bundle
        if (sandboxAppHelper_ == nullptr) {
            LOG_W(BMS_TAG_QUERY, "sandboxAppHelper_ is nullptr");
            return;
        }
        auto sandboxMap = sandboxAppHelper_->GetSandboxAppInfoMap();
        for (const auto &item : sandboxMap) {
            InnerBundleInfo info;
            size_t pos = item.first.rfind(Constants::FILE_UNDERLINE);
            if (pos == std::string::npos) {
                LOG_D(BMS_TAG_QUERY, "sandbox map contains invalid element");
                continue;
            }
            std::string innerBundleName = item.first.substr(pos + 1);
            if (sandboxAppHelper_->GetSandboxAppInfo(innerBundleName, appIndex, userId, info) != ERR_OK) {
                LOG_D(BMS_TAG_QUERY, "obtain innerBundleInfo of sandbox app failed");
                continue;
            }
            int32_t responseUserId = info.GetResponseUserId(userId);
            GetMatchAbilityInfos(want, flags, info, responseUserId, abilityInfos, mimeTypes);
        }
    }
    APP_LOGD("finish to ImplicitQueryAllAbilityInfos");
}

void BundleDataMgr::ImplicitQueryAllCloneAbilityInfos(const Want &want, int32_t flags, int32_t userId,
    std::vector<AbilityInfo> &abilityInfos) const
{
    LOG_D(BMS_TAG_QUERY, "begin ImplicitQueryAllCloneAbilityInfos");
    int32_t appFlags = (static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_DISABLE)
        ? GET_APPLICATION_INFO_WITH_DISABLE : GET_BASIC_APPLICATION_INFO;
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        LOG_W(BMS_TAG_QUERY, "invalid userId");
        return;
    }
    std::vector<std::string> mimeTypes;
    MimeTypeMgr::GetMimeTypeByUri(want.GetUriString(), mimeTypes);
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &innerBundleInfo = item.second;
        std::vector<int32_t> cloneAppIndexes = GetCloneAppIndexesNoLock(innerBundleInfo.GetBundleName(), userId);
        if (cloneAppIndexes.empty()) {
            continue;
        }
        int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
        for (int32_t appIndex: cloneAppIndexes) {
            if (CheckInnerBundleInfoWithFlags(innerBundleInfo, appFlags, responseUserId, appIndex) != ERR_OK) {
                LOG_D(BMS_TAG_QUERY,
                    "failed, bundleName:%{public}s, responseUserId:%{public}d, appIndex:%{public}d",
                    innerBundleInfo.GetBundleName().c_str(), responseUserId, appIndex);
                continue;
            }
            GetMatchAbilityInfos(want, flags, innerBundleInfo, responseUserId, abilityInfos, mimeTypes, appIndex);
        }
    }
    LOG_D(BMS_TAG_QUERY, "end ImplicitQueryAllCloneAbilityInfos");
}

void BundleDataMgr::ImplicitQueryAllAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
    std::vector<AbilityInfo> &abilityInfos, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "begin to ImplicitQueryAllAbilityInfosV9");
    // query from bundleInfos_
    std::vector<std::string> mimeTypes;
    MimeTypeMgr::GetMimeTypeByUri(want.GetUriString(), mimeTypes);
    if (appIndex == 0) {
        for (const auto &item : bundleInfos_) {
            const InnerBundleInfo &innerBundleInfo = item.second;
            auto bundleType = innerBundleInfo.GetApplicationBundleType();
            bool isSystemHspWithoutEntry = (bundleType == BundleType::APP_SERVICE_FWK) &&
                !innerBundleInfo.HasEntry();
            if (bundleType == BundleType::SHARED || isSystemHspWithoutEntry) {
                LOG_D(BMS_TAG_QUERY,
                    "bundle %{public}s is cross-app hsp or system hsp without entry, ignore",
                    innerBundleInfo.GetBundleName().c_str());
                continue;
            }
            ErrCode ret = CheckBundleAndAbilityDisabled(innerBundleInfo, flags, userId);
            if (ret != ERR_OK) {
                continue;
            }

            int32_t responseUserId = innerBundleInfo.GetResponseUserId(userId);
            GetMatchAbilityInfosV9(want, flags, innerBundleInfo, responseUserId, abilityInfos, mimeTypes);
        }
    } else {
        // query from sandbox manager for sandbox bundle
        if (sandboxAppHelper_ == nullptr) {
            LOG_W(BMS_TAG_QUERY, "sandboxAppHelper_ is nullptr");
            return;
        }
        auto sandboxMap = sandboxAppHelper_->GetSandboxAppInfoMap();
        for (const auto &item : sandboxMap) {
            InnerBundleInfo info;
            size_t pos = item.first.rfind(Constants::FILE_UNDERLINE);
            if (pos == std::string::npos) {
                LOG_W(BMS_TAG_QUERY, "sandbox map contains invalid element");
                continue;
            }
            std::string innerBundleName = item.first.substr(pos + 1);
            if (sandboxAppHelper_->GetSandboxAppInfo(innerBundleName, appIndex, userId, info) != ERR_OK) {
                LOG_D(BMS_TAG_QUERY, "obtain innerBundleInfo of sandbox app failed");
                continue;
            }

            int32_t responseUserId = info.GetResponseUserId(userId);
            GetMatchAbilityInfosV9(want, flags, info, responseUserId, abilityInfos, mimeTypes);
        }
    }
    LOG_D(BMS_TAG_QUERY, "finish to ImplicitQueryAllAbilityInfosV9");
}

void BundleDataMgr::ImplicitQueryAllCloneAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
    std::vector<AbilityInfo> &abilityInfos) const
{
    LOG_D(BMS_TAG_QUERY, "begin ImplicitQueryAllCloneAbilityInfosV9");
    std::vector<std::string> mimeTypes;
    MimeTypeMgr::GetMimeTypeByUri(want.GetUriString(), mimeTypes);
    for (const auto &item : bundleInfos_) {
        std::vector<int32_t> cloneAppIndexes = GetCloneAppIndexesNoLock(item.second.GetBundleName(), userId);
        if (cloneAppIndexes.empty()) {
            continue;
        }
        for (int32_t appIndex: cloneAppIndexes) {
            const InnerBundleInfo* innerBundleInfo = nullptr;
            ErrCode ret = GetInnerBundleInfoWithFlagsV9(item.first, flags, innerBundleInfo, userId, appIndex);
            if (ret != ERR_OK) {
                LOG_W(BMS_TAG_QUERY, "failed, bundleName:%{public}s, appIndex:%{public}d",
                    item.first.c_str(), appIndex);
                continue;
            }
            if (!innerBundleInfo) {
                LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ImplicitQueryAllCloneAbilityInfosV9 is null.");
                continue;
            }
            int32_t responseUserId = innerBundleInfo->GetResponseUserId(userId);
            GetMatchAbilityInfosV9(want, flags, *innerBundleInfo, responseUserId, abilityInfos, mimeTypes, appIndex);
        }
    }
    LOG_D(BMS_TAG_QUERY, "end ImplicitQueryAllCloneAbilityInfosV9");
}

bool BundleDataMgr::CheckAbilityInfoFlagExist(int32_t flags, AbilityInfoFlag abilityInfoFlag) const
{
    return (static_cast<uint32_t>(flags) & static_cast<uint32_t>(abilityInfoFlag)) == abilityInfoFlag;
}

void BundleDataMgr::GetMatchAbilityInfos(const Want &want, int32_t flags, const InnerBundleInfo &info,
    int32_t userId, std::vector<AbilityInfo> &abilityInfos,
    const std::vector<std::string> &paramMimeTypes, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (CheckAbilityInfoFlagExist(flags, GET_ABILITY_INFO_SYSTEMAPP_ONLY) && !info.IsSystemApp()) {
        return;
    }
    for (const auto &abilityInfoPair : info.GetInnerAbilityInfos()) {
        bool isPrivateType = MatchPrivateType(
            want, abilityInfoPair.second.supportExtNames, abilityInfoPair.second.supportMimeTypes, paramMimeTypes);
        std::vector<Skill> mergedBuffer;
        auto &skills = info.GetMergedSkills(abilityInfoPair.first, abilityInfoPair.second.skills, mergedBuffer);
        for (size_t skillIndex = 0; skillIndex < skills.size(); ++skillIndex) {
            const Skill &skill = skills[skillIndex];
            size_t matchUriIndex = 0;
            if (isPrivateType || skill.Match(want, matchUriIndex)) {
                AbilityInfo abilityinfo = InnerAbilityInfo::ConvertToAbilityInfo(abilityInfoPair.second);
                if (abilityinfo.name == ServiceConstants::APP_DETAIL_ABILITY) {
                    continue;
                }
                if (!CheckAbilityInfoFlagExist(flags, GET_ABILITY_INFO_WITH_DISABLE) &&
                    !info.IsAbilityEnabled(abilityinfo, GetUserId(userId), appIndex)) {
                    LOG_W(BMS_TAG_QUERY, "Ability %{public}s is disabled", abilityinfo.name.c_str());
                    continue;
                }
                if (CheckAbilityInfoFlagExist(flags, GET_ABILITY_INFO_WITH_APPLICATION)) {
                    info.GetApplicationInfo(ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT,
                        userId, abilityinfo.applicationInfo, appIndex);
                }
                if (!CheckAbilityInfoFlagExist(flags, GET_ABILITY_INFO_WITH_PERMISSION)) {
                    abilityinfo.permissions.clear();
                }
                if (!CheckAbilityInfoFlagExist(flags, GET_ABILITY_INFO_WITH_METADATA)) {
                    abilityinfo.metaData.customizeData.clear();
                    abilityinfo.metadata.clear();
                }
                if (!CheckAbilityInfoFlagExist(flags, GET_ABILITY_INFO_WITH_SKILL)) {
                    abilityinfo.skills.clear();
                } else {
                    info.AppendDynamicSkillsToAbilityIfExist(abilityinfo);
                }
                if (CheckAbilityInfoFlagExist(flags, GET_ABILITY_INFO_WITH_SKILL_URI)) {
                    AddSkillUrisInfo(skills, abilityinfo.skillUri, skillIndex, matchUriIndex);
                }
                // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
                abilityinfo.appIndex = info.ResolveDualModeResponseAppIndex(appIndex);
                abilityInfos.emplace_back(abilityinfo);
                break;
            }
        }
    }
}

void BundleDataMgr::AddSkillUrisInfo(const std::vector<Skill> &skills,
    std::vector<SkillUriForAbilityAndExtension> &skillUris,
    std::optional<size_t> matchSkillIndex, std::optional<size_t> matchUriIndex) const
{
    for (size_t skillIndex = 0; skillIndex < skills.size(); ++skillIndex) {
        const Skill &skill = skills[skillIndex];
        for (size_t uriIndex = 0; uriIndex < skill.uris.size(); ++uriIndex) {
            const SkillUri &uri = skill.uris[uriIndex];
            SkillUriForAbilityAndExtension skillinfo;
            skillinfo.scheme = uri.scheme;
            skillinfo.host = uri.host;
            skillinfo.port = uri.port;
            skillinfo.path = uri.path;
            skillinfo.pathStartWith = uri.pathStartWith;
            skillinfo.pathRegex = uri.pathRegex;
            skillinfo.type = uri.type;
            skillinfo.utd = uri.utd;
            skillinfo.maxFileSupported = uri.maxFileSupported;
            skillinfo.linkFeature = uri.linkFeature;
            if (matchSkillIndex.has_value() && matchUriIndex.has_value() &&
                skillIndex == matchSkillIndex.value() && uriIndex == matchUriIndex.value()) {
                skillinfo.isMatch = true;
            }
            skillUris.emplace_back(skillinfo);
        }
    }
}

void BundleDataMgr::EmplaceAbilityInfo(const InnerBundleInfo &info, const std::vector<Skill> &skills,
    AbilityInfo &abilityInfo, int32_t flags, int32_t userId, std::vector<AbilityInfo> &infos,
    std::optional<size_t> matchSkillIndex, std::optional<size_t> matchUriIndex, int32_t appIndex) const
{
    if (!(static_cast<uint32_t>(flags) & static_cast<uint32_t>(
        GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_DISABLE))) {
        if (!info.IsAbilityEnabled(abilityInfo, GetUserId(userId), appIndex)) {
            LOG_W(BMS_TAG_QUERY, "Ability %{public}s is disabled", abilityInfo.name.c_str());
            return;
        }
    }
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_APPLICATION)) ==
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_APPLICATION)) {
        info.GetApplicationInfoV9(static_cast<uint32_t>(GetApplicationFlag::GET_APPLICATION_INFO_DEFAULT),
            userId, abilityInfo.applicationInfo, appIndex);
    }
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_PERMISSION)) !=
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_PERMISSION)) {
        abilityInfo.permissions.clear();
    }
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_METADATA)) !=
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_METADATA)) {
        abilityInfo.metaData.customizeData.clear();
        abilityInfo.metadata.clear();
    }
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_SKILL)) !=
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_SKILL)) {
        abilityInfo.skills.clear();
    } else {
        info.AppendDynamicSkillsToAbilityIfExist(abilityInfo);
    }
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_SKILL_URI)) ==
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_SKILL_URI)) {
        AddSkillUrisInfo(skills, abilityInfo.skillUri, matchSkillIndex, matchUriIndex);
    }
    if (appIndex > Constants::INITIAL_APP_INDEX && appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX) {
        // set uid for NAPI cache use
        const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
        if (info.GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
            if (innerBundleUserInfoPtr) {
                std::string appIndexKey = InnerBundleUserInfo::AppIndexToKey(appIndex);
                if (innerBundleUserInfoPtr->cloneInfos.find(appIndexKey) != innerBundleUserInfoPtr->cloneInfos.end()) {
                    abilityInfo.uid = innerBundleUserInfoPtr->cloneInfos.at(appIndexKey).uid;
                    abilityInfo.appIndex = innerBundleUserInfoPtr->cloneInfos.at(appIndexKey).appIndex;
                }
            } else {
                LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by EmplaceAbilityInfo is null");
            }
        }
    }
    // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
    if (info.IsDualModeCloneApp()) {
        abilityInfo.appIndex = info.GetAppIndex();
    }
    infos.emplace_back(abilityInfo);
}

void BundleDataMgr::GetMatchAbilityInfosV9(const Want &want, int32_t flags, const InnerBundleInfo &info,
    int32_t userId, std::vector<AbilityInfo> &abilityInfos,
    const std::vector<std::string> &paramMimeTypes, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_ONLY_SYSTEM_APP)) ==
        static_cast<uint32_t>((GetAbilityInfoFlag::GET_ABILITY_INFO_ONLY_SYSTEM_APP)) && !info.IsSystemApp()) {
        LOG_W(BMS_TAG_QUERY, "target not system app");
        return;
    }
    for (const auto &abilityInfoPair : info.GetInnerAbilityInfos()) {
        AbilityInfo abilityinfo = InnerAbilityInfo::ConvertToAbilityInfo(abilityInfoPair.second);
        std::vector<Skill> mergedBuffer;
        auto &skills = info.GetMergedSkills(abilityInfoPair.first, abilityInfoPair.second.skills, mergedBuffer);
        bool isPrivateType = MatchPrivateType(
            want, abilityInfoPair.second.supportExtNames, abilityInfoPair.second.supportMimeTypes, paramMimeTypes);
        if (isPrivateType) {
            EmplaceAbilityInfo(info, skills, abilityinfo, flags, userId, abilityInfos,
                std::nullopt, std::nullopt, appIndex);
            continue;
        }
        if (want.GetAction() == SHARE_ACTION) {
            if (!MatchShare(want, skills)) {
                continue;
            }
            EmplaceAbilityInfo(info, skills, abilityinfo, flags, userId, abilityInfos,
                std::nullopt, std::nullopt, appIndex);
            continue;
        }
        for (size_t skillIndex = 0; skillIndex < skills.size(); ++skillIndex) {
            const Skill &skill = skills[skillIndex];
            size_t matchUriIndex = 0;
            if (skill.Match(want, matchUriIndex)) {
                if (abilityinfo.name == ServiceConstants::APP_DETAIL_ABILITY) {
                    continue;
                }
                EmplaceAbilityInfo(info, skills, abilityinfo, flags, userId, abilityInfos,
                    skillIndex, matchUriIndex, appIndex);
                break;
            }
        }
    }
}

bool BundleDataMgr::MatchShare(const Want &want, const std::vector<Skill> &skills) const
{
    if (want.GetAction() != SHARE_ACTION) {
        LOG_E(BMS_TAG_QUERY, "action not action");
        return false;
    }
    std::vector<Skill> shareActionSkills = FindSkillsContainShareAction(skills);
    if (shareActionSkills.empty()) {
        LOG_D(BMS_TAG_QUERY, "shareActionSkills is empty");
        return false;
    }
    auto wantParams = want.GetParams();
    auto pickerSummary = wantParams.GetWantParams(WANT_PARAM_PICKER_SUMMARY);
    int32_t totalCount = pickerSummary.GetIntParam(SUMMARY_TOTAL_COUNT, DEFAULT_SUMMARY_COUNT);
    if (totalCount <= DEFAULT_SUMMARY_COUNT) {
        LOG_W(BMS_TAG_QUERY, "Invalid total count");
    }
    auto shareSummary = pickerSummary.GetWantParams(WANT_PARAM_SUMMARY);
    auto utds = shareSummary.KeySet();
    for (auto &skill : shareActionSkills) {
        bool match = true;
        for (const auto &utd : utds) {
            int32_t count = shareSummary.GetIntParam(utd, DEFAULT_SUMMARY_COUNT);
            if (!MatchUtd(skill, utd, count)) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

bool BundleDataMgr::MatchUtd(Skill &skill, const std::string &utd, int32_t count) const
{
    if (skill.uris.empty() || count <= DEFAULT_SUMMARY_COUNT) {
        LOG_W(BMS_TAG_QUERY, "skill.uris is empty or invalid utd count");
        return false;
    }
    bool isMatch = false;
    for (SkillUri &skillUri : skill.uris) {
        if (!skillUri.utd.empty()) {
            if (MatchUtd(skillUri.utd, utd)) {
                skillUri.maxFileSupported -= count;
                isMatch = true;
                if (skillUri.maxFileSupported < 0) {
                    return false;
                }
            }
        } else {
            if (MatchTypeWithUtd(skillUri.type, utd)) {
                skillUri.maxFileSupported -= count;
                isMatch = true;
                if (skillUri.maxFileSupported < 0) {
                    return false;
                }
            }
        }
    }
    return isMatch;
}

bool BundleDataMgr::MatchUtd(const std::string &skillUtd, const std::string &wantUtd) const
{
#ifdef BUNDLE_FRAMEWORK_UDMF_ENABLED
    LOG_D(BMS_TAG_QUERY, "skillUtd %{public}s, wantUtd %{public}s", skillUtd.c_str(), wantUtd.c_str());
    std::shared_ptr<UDMF::TypeDescriptor> wantTypeDescriptor;
    auto ret = UDMF::UtdClient::GetInstance().GetTypeDescriptor(wantUtd, wantTypeDescriptor);
    if (ret != ERR_OK || wantTypeDescriptor == nullptr) {
        LOG_W(BMS_TAG_QUERY, "GetTypeDescriptor failed");
        return false;
    }
    bool matchRet = false;
    ret = wantTypeDescriptor->BelongsTo(skillUtd, matchRet);
    if (ret != ERR_OK) {
        LOG_W(BMS_TAG_QUERY, "GetTypeDescriptor failed");
        return false;
    }
    return matchRet;
#endif
    return false;
}

bool BundleDataMgr::MatchTypeWithUtd(const std::string &mimeType, const std::string &wantUtd) const
{
#ifdef BUNDLE_FRAMEWORK_UDMF_ENABLED
    LOG_D(BMS_TAG_QUERY, "mimeType %{public}s, wantUtd %{public}s", mimeType.c_str(), wantUtd.c_str());
    std::vector<std::string> typeUtdVector = BundleUtil::GetUtdVectorByMimeType(mimeType);
    for (const std::string &typeUtd : typeUtdVector) {
        if (MatchUtd(typeUtd, wantUtd)) {
            return true;
        }
    }
    return false;
#endif
    return false;
}

std::vector<Skill> BundleDataMgr::FindSkillsContainShareAction(const std::vector<Skill> &skills) const
{
    std::vector<Skill> shareActionSkills;
    for (const auto &skill : skills) {
        auto &actions = skill.actions;
        auto matchAction = std::find_if(std::begin(actions), std::end(actions), [](const auto &action) {
            return SHARE_ACTION == action;
        });
        if (matchAction == actions.end()) {
            continue;
        }
        shareActionSkills.emplace_back(skill);
    }
    return shareActionSkills;
}

void BundleDataMgr::ModifyLauncherAbilityInfo(bool isStage, AbilityInfo &abilityInfo) const
{
    if (abilityInfo.labelId == 0) {
        if (isStage) {
            abilityInfo.labelId = abilityInfo.applicationInfo.labelId;
            abilityInfo.label = abilityInfo.applicationInfo.label;
        } else {
            abilityInfo.applicationInfo.label = abilityInfo.bundleName;
            abilityInfo.label = abilityInfo.bundleName;
        }
    }

    if (abilityInfo.iconId == 0) {
        abilityInfo.iconId = abilityInfo.applicationInfo.iconId;
    }
}

void BundleDataMgr::GetMatchLauncherAbilityInfos(const Want& want,
    const InnerBundleInfo& info, std::vector<AbilityInfo>& abilityInfos,
    int64_t installTime, int32_t userId) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGD("request user id is invalid");
        return;
    }
    int32_t responseUserId = info.GetResponseUserId(requestUserId);
    if (responseUserId == Constants::INVALID_USERID) {
        APP_LOGD("response user id is invalid");
        return;
    }
    // get clone bundle info
    const InnerBundleUserInfo *bundleUserInfoPtr = nullptr;
    (void)info.GetInnerBundleUserInfo(responseUserId, bundleUserInfoPtr);
    if (!bundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetMatchLauncherAbilityInfos is null.");
        return;
    }
    if (ServiceConstants::ALLOW_MULTI_ICON_BUNDLE.find(info.GetBundleName()) !=
        ServiceConstants::ALLOW_MULTI_ICON_BUNDLE.end()) {
        GetMultiLauncherAbilityInfo(want, info, *bundleUserInfoPtr, installTime, abilityInfos);
        return;
    }
    AbilityInfo mainAbilityInfo;
    info.GetMainAbilityInfo(mainAbilityInfo);
    if (!mainAbilityInfo.name.empty() && (mainAbilityInfo.type == AbilityType::PAGE)) {
        APP_LOGD("bundleName %{public}s exist mainAbility", info.GetBundleName().c_str());
        info.GetApplicationInfo(ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT,
            responseUserId, mainAbilityInfo.applicationInfo);
        BmsExtensionDataMgr bmsExtensionDataMgr;
        if (mainAbilityInfo.applicationInfo.removable &&
            !bmsExtensionDataMgr.IsTargetApp(info.GetBundleName(), info.GetAppIdentifier())) {
            mainAbilityInfo.applicationInfo.removable = info.GetUninstallState() && bundleUserInfoPtr->canUninstall;
        }
        mainAbilityInfo.installTime = installTime;
        // fix labelId or iconId is equal 0
        ModifyLauncherAbilityInfo(info.GetIsNewVersion(), mainAbilityInfo);
        abilityInfos.emplace_back(mainAbilityInfo);
        GetMatchLauncherAbilityInfosForCloneInfos(info, mainAbilityInfo, *bundleUserInfoPtr,
            abilityInfos);
        return;
    }
    // add app detail ability
    if (info.GetBaseApplicationInfo().needAppDetail) {
        LOG_D(BMS_TAG_QUERY, "bundleName: %{public}s add detail ability info", info.GetBundleName().c_str());
        std::string moduleName = "";
        auto ability = info.FindAbilityInfo(moduleName, ServiceConstants::APP_DETAIL_ABILITY, responseUserId);
        if (!ability) {
            LOG_D(BMS_TAG_QUERY, "bundleName: %{public}s cant find ability", info.GetBundleName().c_str());
            return;
        }
        if (!info.GetIsNewVersion()) {
            ability->applicationInfo.label = info.GetBundleName();
        }
        ability->installTime = installTime;
        // dual-mode: ability infos of a dual-mode clone record carry appIndex 10000
        if (info.IsDualModeCloneApp()) {
            ability->appIndex = ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
        }
        abilityInfos.emplace_back(*ability);
        GetMatchLauncherAbilityInfosForCloneInfos(info, *ability, *bundleUserInfoPtr, abilityInfos);
    }
}

void BundleDataMgr::GetMultiLauncherAbilityInfo(const Want& want,
    const InnerBundleInfo& info, const InnerBundleUserInfo &bundleUserInfo,
    int64_t installTime, std::vector<AbilityInfo>& abilityInfos) const
{
    int32_t count = 0;
    for (const auto& abilityInfoPair : info.GetInnerAbilityInfos()) {
        std::vector<Skill> mergedBuffer;
        auto &skills = info.GetMergedSkills(abilityInfoPair.first, abilityInfoPair.second.skills, mergedBuffer);
        for (const Skill& skill : skills) {
            if (skill.MatchLauncher(want) && (abilityInfoPair.second.type == AbilityType::PAGE)) {
                count++;
                AbilityInfo abilityInfo = InnerAbilityInfo::ConvertToAbilityInfo(abilityInfoPair.second);
                AbilityInfo tmpInfo = abilityInfo;
                info.GetApplicationInfo(ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT,
                    bundleUserInfo.bundleUserInfo.userId, abilityInfo.applicationInfo);
                abilityInfo.installTime = installTime;
                // dual-mode: ability infos of a dual-mode clone record carry appIndex 10000
                if (info.IsDualModeCloneApp()) {
                    abilityInfo.appIndex = ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
                }
                // fix labelId or iconId is equal 0
                ModifyLauncherAbilityInfo(info.GetIsNewVersion(), abilityInfo);
                abilityInfos.emplace_back(abilityInfo);
                GetMatchLauncherAbilityInfosForCloneInfos(info, tmpInfo, bundleUserInfo, abilityInfos);
                break;
            }
        }
    }
    APP_LOGI_NOFUNC("GetMultiLauncherAbilityInfo -n %{public}s has %{public}d launcher ability",
        info.GetBundleName().c_str(), count);
}

void BundleDataMgr::GetMatchLauncherAbilityInfosForCloneInfos(
    const InnerBundleInfo& info,
    const AbilityInfo &abilityInfo,
    const InnerBundleUserInfo &bundleUserInfo,
    std::vector<AbilityInfo>& abilityInfos) const
{
    for (const auto &item : bundleUserInfo.cloneInfos) {
        APP_LOGD("bundleName:%{public}s appIndex:%{public}d start", info.GetBundleName().c_str(), item.second.appIndex);
        AbilityInfo cloneAbilityInfo = abilityInfo;
        info.GetApplicationInfo(ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT,
            bundleUserInfo.bundleUserInfo.userId, cloneAbilityInfo.applicationInfo, item.second.appIndex);
        cloneAbilityInfo.installTime = item.second.installTime;
        cloneAbilityInfo.uid = item.second.uid;
        cloneAbilityInfo.appIndex = item.second.appIndex;
        // fix labelId or iconId is equal 0
        ModifyLauncherAbilityInfo(info.GetIsNewVersion(), cloneAbilityInfo);
        abilityInfos.emplace_back(cloneAbilityInfo);
    }
}

void BundleDataMgr::ModifyApplicationInfoByCloneInfo(const InnerBundleCloneInfo &cloneInfo,
    ApplicationInfo &applicationInfo) const
{
    applicationInfo.accessTokenId = cloneInfo.accessTokenId;
    applicationInfo.accessTokenIdEx = cloneInfo.accessTokenIdEx;
    applicationInfo.enabled = cloneInfo.enabled;
    applicationInfo.uid = cloneInfo.uid;
    applicationInfo.appUid = cloneInfo.appUid;
    applicationInfo.appIndex = cloneInfo.appIndex;
}

void BundleDataMgr::ModifyBundleInfoByCloneInfo(const InnerBundleCloneInfo &cloneInfo,
    BundleInfo &bundleInfo) const
{
    bundleInfo.uid = cloneInfo.uid;
    bundleInfo.appUid = cloneInfo.appUid;
    bundleInfo.gid = cloneInfo.uid; // no gids, need add
    bundleInfo.installTime = cloneInfo.installTime;
    bundleInfo.appIndex = cloneInfo.appIndex;
    if (!bundleInfo.applicationInfo.bundleName.empty()) {
        ModifyApplicationInfoByCloneInfo(cloneInfo, bundleInfo.applicationInfo);
    }
}

void BundleDataMgr::GetCloneBundleInfos(const InnerBundleInfo& info, int32_t flags, int32_t userId,
    std::vector<BundleInfo> &bundleInfos) const
{
    // get clone bundle info
    const InnerBundleUserInfo *bundleUserInfoPtr = nullptr;
    (void)info.GetInnerBundleUserInfo(userId, bundleUserInfoPtr);
    if (!bundleUserInfoPtr) {
        LOG_D(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetCloneBundleInfos is null");
        return;
    }
    if (bundleUserInfoPtr->cloneInfos.empty()) {
        return;
    }
    int32_t checkFlag = ApplicationFlag::GET_BASIC_APPLICATION_INFO;
    if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE))
        == static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE)) {
        checkFlag = ApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE;
    }
    bundleInfos.reserve(bundleInfos.size() + bundleUserInfoPtr->cloneInfos.size());
    LOG_D(BMS_TAG_QUERY, "app %{public}s start get bundle clone info",
        info.GetBundleName().c_str());
    for (const auto &item : bundleUserInfoPtr->cloneInfos) {
        if (CheckInnerBundleInfoWithFlags(info, checkFlag, userId, item.second.appIndex) != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "clone app %{public}s appIndex:%{public}d is disabled, skip",
                info.GetBundleName().c_str(), item.second.appIndex);
            continue;
        }
        BundleInfo cloneBundleInfo;
        ErrCode ret = info.GetBundleInfoV9(flags, cloneBundleInfo, userId, item.second.appIndex);
        if (ret == ERR_OK) {
            ProcessCertificate(cloneBundleInfo, info.GetBundleName(), flags);
            ProcessBundleMenu(cloneBundleInfo, flags, true);
            ProcessBundleRouterMap(info, cloneBundleInfo, flags, userId);
            bundleInfos.emplace_back(std::move(cloneBundleInfo));
        }
    }
}

void BundleDataMgr::GetBundleNameAndIndexByName(
    const std::string &keyName, std::string &bundleName, int32_t &appIndex) const
{
    bundleName = keyName;
    appIndex = 0;
    // dual-mode clone: keyName format "+clone-10000+{bundleName}"
    std::string dualModeBundleName;
    if (DualModeHelper::ParseDualModeBundleName(keyName, dualModeBundleName)) {
        bundleName = dualModeBundleName;
        appIndex = ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
        return;
    }
    // for clone bundle name
    auto pos = keyName.find(CLONE_BUNDLE_PREFIX);
    if ((pos == std::string::npos) || (pos == 0)) {
        return;
    }
    std::string index = keyName.substr(0, pos);
    if (!OHOS::StrToInt(index, appIndex)) {
        appIndex = 0;
        return;
    }
    bundleName = keyName.substr(pos + strlen(CLONE_BUNDLE_PREFIX));
}

std::vector<int32_t> BundleDataMgr::GetCloneAppIndexes(const std::string &bundleName, int32_t userId) const
{
    std::vector<int32_t> cloneAppIndexes;
    std::vector<InnerBundleUserInfo> innerBundleUserInfos;
    if (userId == Constants::ANY_USERID) {
        if (!GetInnerBundleUserInfos(bundleName, innerBundleUserInfos)) {
            LOG_W(BMS_TAG_QUERY, "no userInfos for this bundle(%{public}s)", bundleName.c_str());
            return cloneAppIndexes;
        }
        userId = innerBundleUserInfos.begin()->bundleUserInfo.userId;
    }
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return cloneAppIndexes;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        LOG_W(BMS_TAG_QUERY, "no bundleName %{public}s found", bundleName.c_str());
        return cloneAppIndexes;
    }
    const InnerBundleInfo &bundleInfo = infoItem->second;
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!bundleInfo.GetInnerBundleUserInfo(requestUserId, innerBundleUserInfoPtr)) {
        return cloneAppIndexes;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetCloneAppIndexes is null");
        return cloneAppIndexes;
    }
    const std::map<std::string, InnerBundleCloneInfo> &cloneInfos = innerBundleUserInfoPtr->cloneInfos;
    if (cloneInfos.empty()) {
        return cloneAppIndexes;
    }
    for (const auto &cloneInfo : cloneInfos) {
        LOG_I(BMS_TAG_QUERY, "get cloneAppIndexes: %{public}d", cloneInfo.second.appIndex);
        cloneAppIndexes.emplace_back(cloneInfo.second.appIndex);
    }
    return cloneAppIndexes;
}

std::set<int32_t> BundleDataMgr::GetCloneAppIndexes(const std::string &bundleName) const
{
    std::set<int32_t> cloneAppIndexes;
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        LOG_W(BMS_TAG_QUERY, "no bundleName %{public}s found", bundleName.c_str());
        return cloneAppIndexes;
    }
    return infoItem->second.GetCloneBundleAppIndexes();
}

std::vector<int32_t> BundleDataMgr::GetCliSandboxAppIndexes(const std::string &bundleName, int32_t userId) const
{
    std::vector<int32_t> cliSandboxAppIndexes;
    std::vector<InnerBundleUserInfo> innerBundleUserInfos;
    if (userId == Constants::ANY_USERID) {
        if (!GetInnerBundleUserInfos(bundleName, innerBundleUserInfos)) {
            LOG_W(BMS_TAG_QUERY, "no userInfos for this bundle(%{public}s)", bundleName.c_str());
            return cliSandboxAppIndexes;
        }
        userId = innerBundleUserInfos.begin()->bundleUserInfo.userId;
    }
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return cliSandboxAppIndexes;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        LOG_W(BMS_TAG_QUERY, "no bundleName %{public}s found", bundleName.c_str());
        return cliSandboxAppIndexes;
    }
    const InnerBundleInfo &bundleInfo = infoItem->second;
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!bundleInfo.GetInnerBundleUserInfo(requestUserId, innerBundleUserInfoPtr)) {
        return cliSandboxAppIndexes;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetCliSandboxAppIndexes is null");
        return cliSandboxAppIndexes;
    }
    for (const auto &sandboxInfo : innerBundleUserInfoPtr->sandboxInfos) {
        LOG_I(BMS_TAG_QUERY, "get cliSandboxAppIndexes: %{public}d", sandboxInfo.second.appIndex);
        cliSandboxAppIndexes.emplace_back(sandboxInfo.second.appIndex);
    }
    return cliSandboxAppIndexes;
}

std::vector<int32_t> BundleDataMgr::GetCloneAppIndexesNoLock(const std::string &bundleName, int32_t userId) const
{
    std::vector<int32_t> cloneAppIndexes;
    std::vector<InnerBundleUserInfo> innerBundleUserInfos;
    if (userId == Constants::ANY_USERID) {
        if (!GetInnerBundleUserInfos(bundleName, innerBundleUserInfos)) {
            LOG_W(BMS_TAG_QUERY, "no userInfos for this bundle(%{public}s)", bundleName.c_str());
            return cloneAppIndexes;
        }
        userId = innerBundleUserInfos.begin()->bundleUserInfo.userId;
    }
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return cloneAppIndexes;
    }
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        LOG_W(BMS_TAG_QUERY, "no bundleName %{public}s found", bundleName.c_str());
        return cloneAppIndexes;
    }
    const InnerBundleInfo &bundleInfo = infoItem->second;
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!bundleInfo.GetInnerBundleUserInfo(requestUserId, innerBundleUserInfoPtr)) {
        return cloneAppIndexes;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetCloneAppIndexesNoLock is null");
        return cloneAppIndexes;
    }
    const std::map<std::string, InnerBundleCloneInfo> &cloneInfos = innerBundleUserInfoPtr->cloneInfos;
    if (cloneInfos.empty()) {
        return cloneAppIndexes;
    }
    for (const auto &cloneInfo : cloneInfos) {
        LOG_I(BMS_TAG_QUERY, "get cloneAppIndexes unLock: %{public}d", cloneInfo.second.appIndex);
        cloneAppIndexes.emplace_back(cloneInfo.second.appIndex);
    }
    return cloneAppIndexes;
}

int32_t BundleDataMgr::GetCliSandboxCountByCreator(const std::string &bundleName, int32_t userId,
    const std::string &creatorBundleName) const
{
    int32_t count = 0;
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return count;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        LOG_W(BMS_TAG_QUERY, "no bundleName %{public}s found", bundleName.c_str());
        return count;
    }
    const InnerBundleInfo &bundleInfo = infoItem->second;
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!bundleInfo.GetInnerBundleUserInfo(requestUserId, innerBundleUserInfoPtr)) {
        return count;
    }
    if (innerBundleUserInfoPtr == nullptr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleUserInfo obtained by GetCliSandboxCountByCreator is null");
        return count;
    }
    const std::map<std::string, InnerCliSandboxInfo> &sandboxInfos = innerBundleUserInfoPtr->sandboxInfos;
    for (const auto &sandboxInfo : sandboxInfos) {
        const auto &names = sandboxInfo.second.creatorBundleNames;
        if (std::find(names.begin(), names.end(), creatorBundleName) != names.end()) {
            count++;
        }
    }
    return count;
}

void BundleDataMgr::AddAppDetailAbilityInfo(InnerBundleInfo &info) const
{
    InnerAbilityInfo appDetailAbility;
    appDetailAbility.name = ServiceConstants::APP_DETAIL_ABILITY;
    appDetailAbility.bundleName = info.GetBundleName();
    appDetailAbility.enabled = true;
    appDetailAbility.type = AbilityType::PAGE;
    appDetailAbility.isNativeAbility = true;

    ApplicationInfo applicationInfo = info.GetBaseApplicationInfo();
    appDetailAbility.applicationName = applicationInfo.name;
    appDetailAbility.labelId = applicationInfo.labelResource.id;
    if (!info.GetIsNewVersion()) {
        appDetailAbility.labelId = 0;
        appDetailAbility.label = info.GetBundleName();
    }
    appDetailAbility.iconId = applicationInfo.iconResource.id;
    appDetailAbility.moduleName = applicationInfo.iconResource.moduleName;

    if ((appDetailAbility.iconId == 0) || !info.GetIsNewVersion()) {
        LOG_D(BMS_TAG_QUERY, "AddAppDetailAbilityInfo appDetailAbility.iconId is 0");
        // get system resource icon Id
        auto iter = bundleInfos_.find(GLOBAL_RESOURCE_BUNDLE_NAME);
        if (iter != bundleInfos_.end()) {
            LOG_D(BMS_TAG_QUERY, "AddAppDetailAbilityInfo get system resource iconId");
            appDetailAbility.iconId = iter->second.GetBaseApplicationInfo().iconId;
        } else {
            LOG_W(BMS_TAG_QUERY, "AddAppDetailAbilityInfo error: ohos.global.systemres does not exist");
        }
    }
    // not show in the mission list
    appDetailAbility.removeMissionAfterTerminate = true;
    // set hapPath, for label resource
    auto innerModuleInfo = info.GetInnerModuleInfoByModuleName(appDetailAbility.moduleName);
    if (innerModuleInfo) {
        appDetailAbility.package = innerModuleInfo->modulePackage;
        appDetailAbility.hapPath = innerModuleInfo->hapPath;
    }
    appDetailAbility.visible = true;
    std::string keyName;
    keyName.append(appDetailAbility.bundleName).append(".")
        .append(appDetailAbility.package).append(".").append(appDetailAbility.name);
    info.InsertAbilitiesInfo(keyName, appDetailAbility);
}

void BundleDataMgr::GetAllLauncherAbility(const Want &want, std::vector<AbilityInfo> &abilityInfos,
    const int32_t userId, const int32_t requestUserId) const
{
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        if (info.IsDisabled()) {
            LOG_W(BMS_TAG_QUERY, "app %{public}s is disabled", info.GetBundleName().c_str());
            continue;
        }
        if (info.GetBaseApplicationInfo().hideDesktopIcon) {
            LOG_D(BMS_TAG_QUERY, "Bundle(%{public}s) hide desktop icon", info.GetBundleName().c_str());
            continue;
        }
        if (info.GetBaseBundleInfo().entryInstallationFree) {
            LOG_D(BMS_TAG_QUERY, "Bundle(%{public}s) is atomic service, hide desktop icon",
                info.GetBundleName().c_str());
            continue;
        }

        // get installTime from innerBundleUserInfo
        int64_t installTime = 0;
        std::string userIdKey = info.GetBundleName() + "_" + std::to_string(userId);
        std::string userZeroKey = info.GetBundleName() + "_" + std::to_string(0);
        std::string userOneKey = info.GetBundleName() + "_" + std::to_string(1);
        auto iter = std::find_if(info.GetInnerBundleUserInfos().begin(), info.GetInnerBundleUserInfos().end(),
            [&userIdKey, &userZeroKey, &userOneKey](const std::pair<std::string, InnerBundleUserInfo> &infoMap) {
            return (infoMap.first == userIdKey || infoMap.first == userZeroKey || infoMap.first == userOneKey);
        });
        if (iter != info.GetInnerBundleUserInfos().end()) {
            installTime = iter->second.installTime;
        }
        GetMatchLauncherAbilityInfos(want, info, abilityInfos, installTime, userId);
    }
}

ErrCode BundleDataMgr::GetLauncherAbilityByBundleName(const Want &want, std::vector<AbilityInfo> &abilityInfos,
    const int32_t userId, const int32_t requestUserId) const
{
    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    const auto &item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        LOG_W(BMS_TAG_QUERY, "no bundleName %{public}s found", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &info = item->second;
    if (info.IsDisabled()) {
        LOG_W(BMS_TAG_QUERY, "app %{public}s is disabled", info.GetBundleName().c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_DISABLED;
    }
    if (info.GetBaseApplicationInfo().hideDesktopIcon) {
        LOG_D(BMS_TAG_QUERY, "Bundle(%{public}s) hide desktop icon", bundleName.c_str());
        return ERR_OK;
    }
    if (info.GetBaseBundleInfo().entryInstallationFree) {
        LOG_D(BMS_TAG_QUERY, "Bundle(%{public}s) is atomic service, hide desktop icon", bundleName.c_str());
        return ERR_OK;
    }
    // get installTime from innerBundleUserInfo
    int64_t installTime = 0;
    std::string userIdKey = info.GetBundleName() + "_" + std::to_string(userId);
    std::string userZeroKey = info.GetBundleName() + "_" + std::to_string(0);
    std::string userOneKey = info.GetBundleName() + "_" + std::to_string(1);
    auto iter = std::find_if(info.GetInnerBundleUserInfos().begin(), info.GetInnerBundleUserInfos().end(),
        [&userIdKey, &userZeroKey, &userOneKey](const std::pair<std::string, InnerBundleUserInfo> &infoMap) {
        return (infoMap.first == userIdKey || infoMap.first == userZeroKey || infoMap.first == userOneKey);
    });
    if (iter != info.GetInnerBundleUserInfos().end()) {
        installTime = iter->second.installTime;
    }
    GetMatchLauncherAbilityInfos(want, item->second, abilityInfos, installTime, userId);
    FilterAbilityInfosByModuleName(element.GetModuleName(), abilityInfos);
    return ERR_OK;
}

ErrCode BundleDataMgr::QueryLauncherAbilityInfos(
    const Want &want, int32_t userId, std::vector<AbilityInfo> &abilityInfos) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        LOG_E(BMS_TAG_QUERY, "request user id is invalid");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        LOG_W(BMS_TAG_QUERY, "bundleInfos_ is empty");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    if (bundleName.empty()) {
        // query all launcher ability
        GetAllLauncherAbility(want, abilityInfos, userId, requestUserId);
        return ERR_OK;
    }
    // query definite abilities by bundle name
    ErrCode ret = GetLauncherAbilityByBundleName(want, abilityInfos, userId, requestUserId);
    if (ret == ERR_OK) {
        LOG_D(BMS_TAG_QUERY, "ability infos have been found");
    }
    return ret;
}

ErrCode BundleDataMgr::GetLauncherAbilityInfoSync(const Want &want, const int32_t userId,
    std::vector<AbilityInfo> &abilityInfos) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        LOG_E(BMS_TAG_QUERY, "request user id is invalid");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    const auto &item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        LOG_W(BMS_TAG_QUERY, "no bundleName %{public}s found", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &info = item->second;
    if(!BundlePermissionMgr::IsSystemApp()){
        int32_t responseUserId = info.GetResponseUserId(userId);
        if (responseUserId == Constants::INVALID_USERID) {
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }
    }
    if (info.GetBaseApplicationInfo().hideDesktopIcon) {
        LOG_D(BMS_TAG_QUERY, "Bundle(%{public}s) hide desktop icon", bundleName.c_str());
        return ERR_OK;
    }
    if (info.GetBaseBundleInfo().entryInstallationFree) {
        LOG_D(BMS_TAG_QUERY, "Bundle(%{public}s) is atomic service, hide desktop icon", bundleName.c_str());
        return ERR_OK;
    }
    // get installTime from innerBundleUserInfo
    int64_t installTime = 0;
    std::string userIdKey = info.GetBundleName() + "_" + std::to_string(userId);
    std::string userZeroKey = info.GetBundleName() + "_" + std::to_string(0);
    std::string userOneKey = info.GetBundleName() + "_" + std::to_string(1);
    auto iter = std::find_if(info.GetInnerBundleUserInfos().begin(), info.GetInnerBundleUserInfos().end(),
        [&userIdKey, &userZeroKey, &userOneKey](const std::pair<std::string, InnerBundleUserInfo> &infoMap) {
        return (infoMap.first == userIdKey || infoMap.first == userZeroKey || infoMap.first == userOneKey);
    });
    if (iter != info.GetInnerBundleUserInfos().end()) {
        installTime = iter->second.installTime;
    }
    GetMatchLauncherAbilityInfos(want, item->second, abilityInfos, installTime, userId);
    FilterAbilityInfosByModuleName(element.GetModuleName(), abilityInfos);
    return ERR_OK;
}

bool BundleDataMgr::QueryAbilityInfoByUri(
    const std::string &abilityUri, int32_t userId, AbilityInfo &abilityInfo) const
{
    LOG_D(BMS_TAG_QUERY, "abilityUri is %{private}s", abilityUri.c_str());
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return false;
    }

    if (abilityUri.empty()) {
        return false;
    }
    if (abilityUri.find(ServiceConstants::DATA_ABILITY_URI_PREFIX) == std::string::npos) {
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        LOG_W(BMS_TAG_QUERY, "bundleInfos_ data is empty");
        return false;
    }
    std::string noPpefixUri = abilityUri.substr(strlen(ServiceConstants::DATA_ABILITY_URI_PREFIX));
    auto posFirstSeparator = noPpefixUri.find(ServiceConstants::FILE_SEPARATOR_CHAR);
    if (posFirstSeparator == std::string::npos) {
        return false;
    }
    auto posSecondSeparator = noPpefixUri.find(ServiceConstants::FILE_SEPARATOR_CHAR, posFirstSeparator + 1);
    std::string uri;
    if (posSecondSeparator == std::string::npos) {
        uri = noPpefixUri.substr(posFirstSeparator + 1, noPpefixUri.size() - posFirstSeparator - 1);
    } else {
        uri = noPpefixUri.substr(posFirstSeparator + 1, posSecondSeparator - posFirstSeparator - 1);
    }
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        if (info.IsDisabled()) {
            LOG_D(BMS_TAG_QUERY, "app %{public}s is disabled", info.GetBundleName().c_str());
            continue;
        }

        int32_t responseUserId = info.GetResponseUserId(requestUserId);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        int32_t queryAppIndex = Constants::MAIN_APP_INDEX;
        int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(info, responseUserId);
        if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
            LOG_NOFUNC_W(BMS_TAG_QUERY, "car mode: maybe all apps are disabled, bundleName:%{public}s",
                info.GetBundleName().c_str());
            continue;
        }
        queryAppIndex = enableAppIndex;
        LOG_NOFUNC_D(BMS_TAG_QUERY, "car mode: use appIndex:%{public}d, bundleName:%{public}s",
            queryAppIndex, info.GetBundleName().c_str());
#else
        if (!info.GetApplicationEnabled(responseUserId)) {
            continue;
        }
#endif

        auto ability = info.FindAbilityInfoByUri(uri);
        if (!ability) {
            continue;
        }

        abilityInfo = (*ability);
        // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
        abilityInfo.appIndex = info.ResolveDualModeResponseAppIndex(abilityInfo.appIndex);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        abilityInfo.appIndex = queryAppIndex;
        info.GetApplicationInfo(
            ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT, responseUserId,
            abilityInfo.applicationInfo, queryAppIndex);
#else
        info.GetApplicationInfo(
            ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT, responseUserId,
            abilityInfo.applicationInfo);
#endif
        return true;
    }

    LOG_W(BMS_TAG_QUERY, "query abilityUri(%{private}s) failed", abilityUri.c_str());
    return false;
}

bool BundleDataMgr::QueryAbilityInfosByUri(const std::string &abilityUri, std::vector<AbilityInfo> &abilityInfos)
{
    LOG_D(BMS_TAG_QUERY, "abilityUri is %{private}s", abilityUri.c_str());
    if (abilityUri.empty()) {
        return false;
    }
    if (abilityUri.find(ServiceConstants::DATA_ABILITY_URI_PREFIX) == std::string::npos) {
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        LOG_W(BMS_TAG_QUERY, "bundleInfos_ data is empty");
        return false;
    }
    std::string noPpefixUri = abilityUri.substr(strlen(ServiceConstants::DATA_ABILITY_URI_PREFIX));
    auto posFirstSeparator = noPpefixUri.find(ServiceConstants::FILE_SEPARATOR_CHAR);
    if (posFirstSeparator == std::string::npos) {
        return false;
    }
    auto posSecondSeparator = noPpefixUri.find(ServiceConstants::FILE_SEPARATOR_CHAR, posFirstSeparator + 1);
    std::string uri;
    if (posSecondSeparator == std::string::npos) {
        uri = noPpefixUri.substr(posFirstSeparator + 1, noPpefixUri.size() - posFirstSeparator - 1);
    } else {
        uri = noPpefixUri.substr(posFirstSeparator + 1, posSecondSeparator - posFirstSeparator - 1);
    }

    for (auto &item : bundleInfos_) {
        InnerBundleInfo &info = item.second;
        if (info.IsDisabled()) {
            LOG_D(BMS_TAG_QUERY, "app %{public}s is disabled", info.GetBundleName().c_str());
            continue;
        }
        info.FindAbilityInfosByUri(uri, abilityInfos, GetUserId());
    }
    if (abilityInfos.size() == 0) {
        return false;
    }

    return true;
}

bool BundleDataMgr::GetApplicationInfo(
    const std::string &appName, int32_t flags, const int userId, ApplicationInfo &appInfo) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    if (ERR_OK != GetInnerBundleInfoForClone(appName, flags, innerBundleInfo, requestUserId)) {
        LOG_D(BMS_TAG_QUERY, "GetApplicationInfo failed, bundleName:%{public}s", appName.c_str());
        return false;
    }
#else
    if (!GetInnerBundleInfoWithFlags(appName, flags, innerBundleInfo, requestUserId)) {
        LOG_D(BMS_TAG_QUERY, "GetApplicationInfo failed, bundleName:%{public}s", appName.c_str());
        return false;
    }
#endif
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetApplicationInfo is null.");
        return false;
    }

    int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    int32_t queryAppIndex = 0;
    if (!(static_cast<uint32_t>(flags) & GET_APPLICATION_INFO_WITH_DISABLE)) {
        int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(*innerBundleInfo, responseUserId);
        if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
            LOG_NOFUNC_W(BMS_TAG_QUERY, "clone enable -> all disabled, bundleName:%{public}s", appName.c_str());
            return false;
        }
        queryAppIndex = enableAppIndex;
        LOG_NOFUNC_D(BMS_TAG_QUERY, "clone enable -> use appIndex:%{public}d, bundleName:%{public}s",
            queryAppIndex, appName.c_str());
    }
    innerBundleInfo->GetApplicationInfo(flags, responseUserId, appInfo, queryAppIndex);
#else
    innerBundleInfo->GetApplicationInfo(flags, responseUserId, appInfo);
#endif // BMS_ENABLE_CLONE_FOR_ACCOUNT
    return true;
}

ErrCode BundleDataMgr::GetApplicationInfoV9(
    const std::string &appName, int32_t flags, int32_t userId, ApplicationInfo &appInfo, const int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo *innerBundleInfo = nullptr;
    int32_t flag = 0;
    if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE))
        == static_cast<uint32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE)) {
        flag = static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE);
    }
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    auto ret = GetInnerBundleInfoForClone(appName, flag, innerBundleInfo, requestUserId, appIndex);
#else
    auto ret = GetInnerBundleInfoWithBundleFlagsV9(appName, flag, innerBundleInfo, requestUserId, appIndex);
#endif
    if (ret != ERR_OK) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "GetInnerBundleInfoWithBundleFlagsV9 failed -n:%{public}s -u:%{public}d -i:%{public}d",
            appName.c_str(), requestUserId, appIndex);
        return ret;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetApplicationInfoV9 is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    int32_t queryAppIndex = appIndex;
    if (!(static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE))) {
        int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(*innerBundleInfo, responseUserId);
        if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
            LOG_NOFUNC_W(BMS_TAG_QUERY, "clone enable -> all disabled, bundleName:%{public}s", appName.c_str());
            return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
        }
        queryAppIndex = enableAppIndex;
        LOG_NOFUNC_D(BMS_TAG_QUERY, "clone enable -> use appIndex:%{public}d, bundleName:%{public}s",
            queryAppIndex, appName.c_str());
    }
    ret = innerBundleInfo->GetApplicationInfoV9(flags, responseUserId, appInfo, queryAppIndex);
    if (ret != ERR_OK) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "GetApplicationInfoV9 failed -n:%{public}s -u:%{public}d -i:%{public}d",
            appName.c_str(), responseUserId, queryAppIndex);
        return ret;
    }
    return ret;
#else
    ret = innerBundleInfo->GetApplicationInfoV9(flags, responseUserId, appInfo, appIndex);
    if (ret != ERR_OK) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "GetApplicationInfoV9 failed -n:%{public}s -u:%{public}d -i:%{public}d",
            appName.c_str(), responseUserId, appIndex);
        return ret;
    }
    return ret;
#endif // BMS_ENABLE_CLONE_FOR_ACCOUNT
}

ErrCode BundleDataMgr::GetApplicationInfoWithResponseId(
    const std::string &appName, int32_t flags, int32_t &userId, ApplicationInfo &appInfo) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;
    int32_t flag = 0;
    if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE))
        == static_cast<uint32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE)) {
        flag = static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE);
    }
    auto ret = GetInnerBundleInfoWithBundleFlagsV9(appName, flag, innerBundleInfo, requestUserId);
    if (ret != ERR_OK) {
        LOG_D(BMS_TAG_QUERY,
            "GetApplicationInfoV9 failed, bundleName:%{public}s, requestUserId:%{public}d",
            appName.c_str(), requestUserId);
        return ret;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetApplicationInfoWithResponseId is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
    ret = innerBundleInfo->GetApplicationInfoV9(flags, responseUserId, appInfo);
    if (ret != ERR_OK) {
        LOG_D(BMS_TAG_QUERY,
            "GetApplicationInfoV9 failed, bundleName:%{public}s, responseUserId:%{public}d",
            appName.c_str(), responseUserId);
        return ret;
    }
    userId = responseUserId;
    return ret;
}

void BundleDataMgr::GetCloneAppInfo(const InnerBundleInfo &info, int32_t userId, int32_t flags,
    std::vector<ApplicationInfo> &appInfos) const
{
    std::vector<int32_t> appIndexVec = GetCloneAppIndexesNoLock(info.GetBundleName(), userId);
    for (int32_t appIndex : appIndexVec) {
        bool isEnabled = false;
        ErrCode ret = info.GetApplicationEnabledV9(userId, isEnabled, appIndex);
        if (ret != ERR_OK) {
            continue;
        }
        if (isEnabled || (static_cast<uint32_t>(flags) & GET_APPLICATION_INFO_WITH_DISABLE)) {
            ApplicationInfo cloneAppInfo;
            info.GetApplicationInfo(flags, userId, cloneAppInfo, appIndex);
            if (cloneAppInfo.appIndex == appIndex) {
                appInfos.emplace_back(std::move(cloneAppInfo));
            }
        }
    }
}

bool BundleDataMgr::GetApplicationInfos(
    int32_t flags, const int userId, std::vector<ApplicationInfo> &appInfos) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        LOG_W(BMS_TAG_QUERY, "bundleInfos_ data is empty");
        return false;
    }

    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        if (info.IsDisabled()) {
            LOG_D(BMS_TAG_QUERY, "app %{public}s is disabled", info.GetBundleName().c_str());
            continue;
        }
        if (info.GetApplicationBundleType() == BundleType::SKILL) {
            LOG_D(BMS_TAG_QUERY, "app %{public}s is skill", info.GetBundleName().c_str());
            continue;
        }
        int32_t responseUserId = info.GetResponseUserId(requestUserId);
        if (info.GetApplicationEnabled(responseUserId) ||
            (static_cast<uint32_t>(flags) & GET_APPLICATION_INFO_WITH_DISABLE)) {
            ApplicationInfo appInfo;
            info.GetApplicationInfo(flags, responseUserId, appInfo);
            appInfos.emplace_back(std::move(appInfo));
        }
        GetCloneAppInfo(info, responseUserId, flags, appInfos);
    }
    LOG_D(BMS_TAG_QUERY, "get installed bundles success");
    return !appInfos.empty();
}

bool BundleDataMgr::UpdateExtResources(const std::string &bundleName,
    const std::vector<ExtendResourceInfo> &extendResourceInfos)
{
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return false;
    }

    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return false;
    }

    auto info = infoItem->second;
    info.AddExtendResourceInfos(extendResourceInfos);
    if (!dataStorage_->SaveStorageBundleInfo(info)) {
        APP_LOGW("SaveStorageBundleInfo failed %{public}s", bundleName.c_str());
        return false;
    }

    bundleInfos_.at(bundleName) = info;
    return true;
}

bool BundleDataMgr::RemoveExtResources(const std::string &bundleName,
    const std::vector<std::string> &moduleNames)
{
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return false;
    }

    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return false;
    }

    auto info = infoItem->second;
    info.RemoveExtendResourceInfos(moduleNames);
    if (!dataStorage_->SaveStorageBundleInfo(info)) {
        APP_LOGW("SaveStorageBundleInfo failed %{public}s", bundleName.c_str());
        return false;
    }

    bundleInfos_.at(bundleName) = info;
    return true;
}

ErrCode BundleDataMgr::GetExtendResourceInfo(
    const std::string &bundleName, const std::string &moduleName,
    ExtendResourceInfo &extendResourceInfo)
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGE("can not find bundle %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    auto extendResourceInfos = infoItem->second.GetExtendResourceInfos();
    auto iter = extendResourceInfos.find(moduleName);
    if (iter == extendResourceInfos.end()) {
        APP_LOGE("can not find module %{public}s", moduleName.c_str());
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    extendResourceInfo = iter->second;
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAlternateIconInfoByName(const std::string &bundleName, const std::string &alternateIconName,
    ExtendResourceInfo &extendResourceInfo)
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    return infoItem->second.FindAlternateIconInfoByName(alternateIconName, extendResourceInfo);
}

void BundleDataMgr::UpdateCurAlternateIcon(const std::string &bundleName, const std::string &alternateIconName,
    const int32_t userId)
{
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return;
    }

    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return;
    }

    auto info = infoItem->second;
    info.SetCurAlternateIcon(alternateIconName, userId);
    if (!dataStorage_->SaveStorageBundleInfo(info)) {
        APP_LOGW("SaveStorageBundleInfo failed %{public}s", bundleName.c_str());
        return;
    }

    bundleInfos_.at(bundleName) = info;
}

ErrCode BundleDataMgr::GetAlternateIconInfoWhenUpdate(const std::string &bundleName,
    std::vector<AlternateIconInfo> &alternateIconInfos)
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW("bundleName: %{public}s not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    item->second.GetAlternateIconInfoWhenUpdate(alternateIconInfos);
    return ERR_OK;
}

bool BundleDataMgr::IsDynamicIconModuleExist(const std::string &bundleName)
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW("bundleName: %{public}s not exist", bundleName.c_str());
        return false;
    }
    return item->second.IsDynamicIconModuleExist();
}

bool BundleDataMgr::UpateCurDynamicIconModule(
    const std::string &bundleName, const std::string &moduleName, const int32_t userId, const int32_t appIndex)
{
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return false;
    }

    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return false;
    }

    auto info = infoItem->second;
    info.SetCurDynamicIconModule(moduleName, userId, appIndex);
    if (!dataStorage_->SaveStorageBundleInfo(info)) {
        APP_LOGW("SaveStorageBundleInfo failed %{public}s", bundleName.c_str());
        return false;
    }

    bundleInfos_.at(bundleName) = info;
    return true;
}

void BundleDataMgr::GetCloneAppInfoV9(const InnerBundleInfo &info, int32_t userId, int32_t flags,
    std::vector<ApplicationInfo> &appInfos) const
{
    std::vector<int32_t> appIndexVec = GetCloneAppIndexesNoLock(info.GetBundleName(), userId);
    for (int32_t appIndex : appIndexVec) {
        bool isEnabled = false;
        ErrCode ret = info.GetApplicationEnabledV9(userId, isEnabled, appIndex);
        if (ret != ERR_OK) {
            continue;
        }
        if (isEnabled || (static_cast<uint32_t>(flags) &
            static_cast<uint32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE))) {
            ApplicationInfo cloneAppInfo;
            ret = info.GetApplicationInfoV9(flags, userId, cloneAppInfo, appIndex);
            if (ret == ERR_OK) {
                appInfos.emplace_back(std::move(cloneAppInfo));
            }
        }
    }
}

ErrCode BundleDataMgr::GetApplicationInfosV9(
    int32_t flags, int32_t userId, std::vector<ApplicationInfo> &appInfos) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        if (info.IsDisabled()) {
            APP_LOGD("app %{public}s is disabled", info.GetBundleName().c_str());
            continue;
        }
        if (info.GetApplicationBundleType() == BundleType::SKILL) {
            APP_LOGD("app %{public}s is skill", info.GetBundleName().c_str());
            continue;
        }
        int32_t responseUserId = info.GetResponseUserId(requestUserId);
        if (info.GetApplicationEnabled(responseUserId) ||
            (static_cast<uint32_t>(flags) &
            static_cast<uint32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE))) {
            ApplicationInfo appInfo;
            if (info.GetApplicationInfoV9(flags, responseUserId, appInfo) == ERR_OK) {
                appInfos.emplace_back(std::move(appInfo));
            }
        }
        GetCloneAppInfoV9(info, responseUserId, flags, appInfos);
    }
    APP_LOGD("get installed bundles success");
    return ERR_OK;
}

bool BundleDataMgr::GetBundleInfo(
    const std::string &bundleName, int32_t flags, BundleInfo &bundleInfo, int32_t userId) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    std::vector<InnerBundleUserInfo> innerBundleUserInfos;
    if (userId == Constants::ANY_USERID) {
        if (!GetInnerBundleUserInfos(bundleName, innerBundleUserInfos)) {
            LOG_W(BMS_TAG_QUERY, "no userInfos for this bundle(%{public}s)", bundleName.c_str());
            return false;
        }
        userId = innerBundleUserInfos.begin()->bundleUserInfo.userId;
    }

    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo *innerBundleInfo = nullptr;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    if (ERR_OK != GetInnerBundleInfoForClone(bundleName, flags, innerBundleInfo, requestUserId)) {
        LOG_NOFUNC_W(BMS_TAG_QUERY, "GetBundleInfo failed -n %{public}s -u %{public}d",
            bundleName.c_str(), requestUserId);
        return false;
    }
#else
    if (!GetInnerBundleInfoWithFlags(bundleName, flags, innerBundleInfo, requestUserId)) {
        LOG_D(BMS_TAG_QUERY, "GetBundleInfo failed -n %{public}s -u %{public}d",
            bundleName.c_str(), requestUserId);
        return false;
    }
#endif
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetBundleInfo is null.");
        return false;
    }
    // for only one user, bundle info can not be obtained during installation
    if ((innerBundleInfo->GetInnerBundleUserInfos().size() <= ONLY_ONE_USER) &&
        (innerBundleInfo->GetInstallMark().status == InstallExceptionStatus::INSTALL_START)) {
        LOG_NOFUNC_W(BMS_TAG_QUERY, "GetBundleInfo failed -n %{public}s -u %{public}d, not ready",
            bundleName.c_str(), requestUserId);
        return false;
    }

    int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    int32_t queryAppIndex = 0;
    if (!(static_cast<uint32_t>(flags) & static_cast<uint32_t>(ApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE))) {
        int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(*innerBundleInfo, responseUserId);
        if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
            LOG_NOFUNC_W(BMS_TAG_QUERY, "clone enable -> all disabled, bundleName:%{public}s", bundleName.c_str());
            return false;
        }        
        queryAppIndex = enableAppIndex;
        LOG_NOFUNC_D(BMS_TAG_QUERY, "clone enable -> use appIndex:%{public}d, bundleName:%{public}s",
            queryAppIndex, bundleName.c_str());
    }
    innerBundleInfo->GetBundleInfo(flags, bundleInfo, responseUserId, queryAppIndex);
#else
    innerBundleInfo->GetBundleInfo(flags, bundleInfo, responseUserId);
#endif // BMS_ENABLE_CLONE_FOR_ACCOUNT
    if ((static_cast<uint32_t>(flags) & BundleFlag::GET_BUNDLE_WITH_MENU) == BundleFlag::GET_BUNDLE_WITH_MENU) {
        ProcessBundleMenu(bundleInfo, flags, false);
    }
    if ((static_cast<uint32_t>(flags) & BundleFlag::GET_BUNDLE_WITH_ROUTER_MAP) ==
        BundleFlag::GET_BUNDLE_WITH_ROUTER_MAP) {
        ProcessBundleRouterMap(*innerBundleInfo, bundleInfo,
            static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE) |
            static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ROUTER_MAP), userId);
    }
    LOG_D(BMS_TAG_QUERY, "get bundleInfo(%{public}s) successfully in user(%{public}d)",
        bundleName.c_str(), userId);
    return true;
}

ErrCode BundleDataMgr::BuildBundleInfoWithProcess(const InnerBundleInfo &info, const std::string &bundleName,
    uint32_t flags, int32_t userId, int32_t responseUserId, int32_t appIndex, BundleInfo &bundleInfo) const
{
    ErrCode ret = info.GetBundleInfoV9(flags, bundleInfo, responseUserId, appIndex);
    if (ret != ERR_OK) {
        return ret;
    }
    ProcessCertificate(bundleInfo, bundleName, flags);
    ProcessBundleMenu(bundleInfo, flags, true);
    ProcessBundleRouterMap(info, bundleInfo, flags, userId);
    return ERR_OK;
}

ErrCode BundleDataMgr::GetBundleInfoV9(
    const std::string &bundleName, int32_t flags, BundleInfo &bundleInfo, int32_t userId, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);

    if (userId == Constants::ANY_USERID) {
        std::vector<InnerBundleUserInfo> innerBundleUserInfos;
        if (!GetInnerBundleUserInfos(bundleName, innerBundleUserInfos)) {
            LOG_W(BMS_TAG_QUERY, "no userInfos for this bundle(%{public}s)", bundleName.c_str());
            return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
        }
        userId = innerBundleUserInfos.begin()->bundleUserInfo.userId;
    }

    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    int32_t originalUserId = requestUserId;
    PreProcessAnyUserFlag(bundleName, flags, requestUserId);
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    auto ret = GetInnerBundleInfoForClone(bundleName, flags, innerBundleInfo, requestUserId);
#else
    auto ret = GetInnerBundleInfoWithBundleFlagsV9(bundleName, flags, innerBundleInfo, requestUserId);
#endif
    if (ret != ERR_OK) {
        LOG_D(BMS_TAG_QUERY, "GetBundleInfoV9 failed, error code: %{public}d, bundleName:%{public}s",
            ret, bundleName.c_str());
        return ret;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetBundleInfoV9 is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    // for only one user, bundle info can not be obtained during installation
    if ((innerBundleInfo->GetInnerBundleUserInfos().size() <= ONLY_ONE_USER) &&
        (innerBundleInfo->GetInstallMark().status == InstallExceptionStatus::INSTALL_START)) {
        LOG_NOFUNC_W(BMS_TAG_QUERY, "GetBundleInfo failed -n %{public}s -u %{public}d, not ready",
            bundleName.c_str(), requestUserId);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    int32_t queryAppIndex = appIndex;
    if (!(static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE))) {
        int enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(*innerBundleInfo, responseUserId);
        if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
            LOG_NOFUNC_W(BMS_TAG_QUERY, "clone enable -> all disabled, bundleName:%{public}s", bundleName.c_str());
            return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
        }
        queryAppIndex = enableAppIndex;
        LOG_NOFUNC_D(BMS_TAG_QUERY, "clone enable -> enable appIndex:%{public}d, bundleName:%{public}s",
            queryAppIndex, bundleName.c_str());
    }
    ErrCode buildRet = BuildBundleInfoWithProcess(*innerBundleInfo, bundleName, flags, userId,
        responseUserId, queryAppIndex, bundleInfo);
    if (buildRet != ERR_OK) {
        return buildRet;
    }
    PostProcessAnyUserFlags(flags, responseUserId, originalUserId, bundleInfo, *innerBundleInfo);
    LOG_D(BMS_TAG_QUERY, "get bundleInfo(%{public}s) successfully in user(%{public}d)",
        bundleName.c_str(), userId);
    return ERR_OK;
#else
    ErrCode buildRet = BuildBundleInfoWithProcess(*innerBundleInfo, bundleName, flags, userId,
        responseUserId, appIndex, bundleInfo);
    if (buildRet != ERR_OK) {
        return buildRet;
    }
    PostProcessAnyUserFlags(flags, responseUserId, originalUserId, bundleInfo, *innerBundleInfo);
    LOG_D(BMS_TAG_QUERY, "get bundleInfo(%{public}s) successfully in user(%{public}d)",
        bundleName.c_str(), userId);
    return ERR_OK;
#endif // BMS_ENABLE_CLONE_FOR_ACCOUNT
}

ErrCode BundleDataMgr::GetAssetGroupsInfo(const int32_t uid, AssetGroupInfo &assetGroupInfo) const
{
    InnerBundleInfo innerBundleInfo;
    if (GetInnerBundleInfoAndIndexByUid(uid, innerBundleInfo, assetGroupInfo.appIndex) != ERR_OK) {
        if (sandboxAppHelper_ == nullptr) {
            return ERR_BUNDLE_MANAGER_INVALID_UID;
        }
        if (sandboxAppHelper_->GetInnerBundleInfoByUid(uid, innerBundleInfo) != ERR_OK) {
            return ERR_BUNDLE_MANAGER_INVALID_UID;
        }
    }

    assetGroupInfo.bundleName = innerBundleInfo.GetBundleName();
    assetGroupInfo.appId = innerBundleInfo.GetAppId();
    assetGroupInfo.appIdentifier = innerBundleInfo.GetAppIdentifier();
    assetGroupInfo.developerId = innerBundleInfo.GetDeveloperId();
    assetGroupInfo.assetAccessGroups = innerBundleInfo.GetAssetAccessGroups();

    APP_LOGD("-u:%{public}d, -n:%{public}s, -i:%{public}d, ai:%{public}s, air:%{public}s, d:%{public}s",
        uid, assetGroupInfo.bundleName.c_str(), assetGroupInfo.appIndex, assetGroupInfo.appId.c_str(),
        assetGroupInfo.appIdentifier.c_str(), assetGroupInfo.developerId.c_str());
    return ERR_OK;
}

void BundleDataMgr::BatchGetBundleInfo(const std::vector<std::string> &bundleNames, int32_t flags,
    std::vector<BundleInfo> &bundleInfos, int32_t userId) const
{
    bundleInfos.reserve(bundleInfos.size() + bundleNames.size());
    for (const auto &bundleName : bundleNames) {
        BundleInfo bundleInfo;
        ErrCode ret = GetBundleInfoV9(bundleName, flags, bundleInfo, userId);
        if (ret != ERR_OK) {
            continue;
        }
        bundleInfos.emplace_back(std::move(bundleInfo));
    }
}

ErrCode BundleDataMgr::GetBundleInfoForSelf(int32_t flags, BundleInfo &bundleInfo)
{
    int32_t uid = IPCSkeleton::GetCallingUid();
    int32_t appIndex = 0;
    std::string bundleName;
    ErrCode ret = GetBundleNameAndIndex(uid, bundleName, appIndex);
    if (ret != ERR_OK) {
        APP_LOGD("uid: %{public}d invalid!", uid);
        return ret;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;
    InnerBundleInfo sandboxInfo;
    if (GetInnerBundleInfoNoLock(bundleName, uid, appIndex, innerBundleInfo) != ERR_OK) {
        if (sandboxAppHelper_ == nullptr) {
            LOG_E(BMS_TAG_QUERY, "GetBundleInfoForSelf failed uid:%{public}d", uid);
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }
        if (sandboxAppHelper_->GetInnerBundleInfoByUid(uid, sandboxInfo) != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "sandbox GetBundleInfoForSelf failed uid:%{public}d", uid);
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }
        innerBundleInfo = &sandboxInfo;
    }
    
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetBundleInfoForSelf is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    int32_t userId = uid / Constants::BASE_USER_RANGE;
    if (appIndex >= Constants::CLI_SANDBOX_APP_INDEX_MIN && appIndex <= Constants::CLI_SANDBOX_APP_INDEX_MAX) {
        innerBundleInfo->GetBundleInfoForCliSandbox(flags, bundleInfo, userId, appIndex);
    } else {
        innerBundleInfo->GetBundleInfoV9(flags, bundleInfo, userId, appIndex);
    }
    ProcessCertificate(bundleInfo, innerBundleInfo->GetBundleName(), flags);
    ProcessBundleMenu(bundleInfo, flags, true);
    ProcessBundleRouterMap(*innerBundleInfo, bundleInfo, flags, userId);
    LOG_D(BMS_TAG_QUERY, "get bundleInfoForSelf %{public}s successfully in user %{public}d",
        innerBundleInfo->GetBundleName().c_str(), userId);
    return ERR_OK;
}

ErrCode BundleDataMgr::ProcessBundleMenu(BundleInfo &bundleInfo, int32_t flags, bool clearData) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (clearData) {
        if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE))
            != static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE)) {
            return ERR_OK;
        }
        if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_MENU))
            != static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_MENU)) {
            APP_LOGD("no GET_BUNDLE_INFO_WITH_MENU flag, remove menu content");
            std::for_each(bundleInfo.hapModuleInfos.begin(), bundleInfo.hapModuleInfos.end(), [](auto &hapModuleInfo) {
                hapModuleInfo.fileContextMenu = Constants::EMPTY_STRING;
            });
            return ERR_OK;
        }
    }
    for (auto &hapModuleInfo : bundleInfo.hapModuleInfos) {
        const std::string &menuProfile = hapModuleInfo.fileContextMenu;
        auto pos = menuProfile.find(PROFILE_PREFIX);
        if (pos == std::string::npos) {
            APP_LOGD("invalid menu profile");
            continue;
        }
        std::string menuFileName = menuProfile.substr(pos + PROFILE_PREFIX_LENGTH);
        std::string menuFilePath = PROFILE_PATH + menuFileName + JSON_SUFFIX;

        std::string menuProfileContent;
        GetJsonProfileByExtractor(hapModuleInfo.hapPath, menuFilePath, menuProfileContent);
        hapModuleInfo.fileContextMenu = std::move(menuProfileContent);
    }
    return ERR_OK;
}

void BundleDataMgr::ProcessBundleRouterMap(const InnerBundleInfo &innerBundleInfo,
    BundleInfo& bundleInfo, int32_t flag, int32_t userId) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (routerStorage_ == nullptr) {
        APP_LOGE("routerStorage_ is null");
        return;
    }
    APP_LOGD("ProcessBundleRouterMap with flags: %{public}d", flag);
    if ((static_cast<uint32_t>(flag) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE))
        != static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE)) {
        return;
    }
    if ((static_cast<uint32_t>(flag) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ROUTER_MAP))
        != static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ROUTER_MAP)) {
        return;
    }
    // dual-mode: mirror InsertRouterInfo — a clone record's router rows live under
    // the prefixed effective name.
    std::string routerKey = innerBundleInfo.IsDualModeCloneApp()
        ? DualModeHelper::GetDualModeBundleName(bundleInfo.name)
        : bundleInfo.name;
    for (auto &hapModuleInfo : bundleInfo.hapModuleInfos) {
        const std::string &routerPath = hapModuleInfo.routerMap;
        auto pos = routerPath.find(PROFILE_PREFIX);
        if (pos == std::string::npos) {
            APP_LOGD("invalid router map profile");
            continue;
        }
        if (!routerStorage_->GetRouterInfo(routerKey, hapModuleInfo.moduleName,
            bundleInfo.versionCode, hapModuleInfo.routerArray)) {
            APP_LOGE("get failed for %{public}s", hapModuleInfo.moduleName.c_str());
            continue;
        }
    }

    // get plugin router info
    std::vector<RouterItem> pluginRouterInfos;
    GetRouterInfoForPlugin(innerBundleInfo, userId, pluginRouterInfos);
    // get hsp router info
    std::vector<RouterItem> sharedBundleRouterInfos;
    GetRouterInfoForSharedBundle(innerBundleInfo, sharedBundleRouterInfos);
    MergeRouterItems(sharedBundleRouterInfos, pluginRouterInfos);
    RouterMapHelper::MergeRouter(bundleInfo, pluginRouterInfos);
}

void BundleDataMgr::GetRouterInfoForPlugin(const InnerBundleInfo &hostInfo,
    int32_t userId, std::vector<RouterItem> &routerInfos) const
{
    if (routerStorage_ == nullptr) {
        APP_LOGE("routerStorage_ is null");
        return;
    }
    std::vector<PluginBundleInfo> pluginBundleInfos;
    std::vector<RouterItem> tempInfos;
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("invalid userid :%{public}d", userId);
        return;
    }
    // dual-mode: enumerate plugins from the record being processed; a name-based
    // bundleInfos_ lookup would hit the current-mode record instead.
    GetPluginInfosFromRecord(hostInfo, requestUserId, pluginBundleInfos, false);
    for (const auto &pluginInfo : pluginBundleInfos) {
        for (const auto &module : pluginInfo.pluginModuleInfos) {
            if (!routerStorage_->GetRouterInfo(pluginInfo.pluginBundleName, module.moduleName,
                pluginInfo.versionCode, tempInfos) || tempInfos.empty()) {
                continue;
            }
            routerInfos.insert(routerInfos.end(),
                std::make_move_iterator(tempInfos.begin()),
                std::make_move_iterator(tempInfos.end()));
            tempInfos.clear();
        }
    }
}

void BundleDataMgr::GetRouterInfoForSharedBundle(const InnerBundleInfo &innerBundleInfo,
    std::vector<RouterItem> &routerInfos) const
{
    std::vector<BaseSharedBundleInfo> baseSharedBundleInfos;
    // dual-mode: take dependencies from the record being processed; a name-based
    // bundleInfos_ lookup would hit the current-mode record instead.
    std::vector<Dependency> dependencies = innerBundleInfo.GetDependencies();
    baseSharedBundleInfos.reserve(dependencies.size());
    for (const auto &item : dependencies) {
        BaseSharedBundleInfo baseSharedBundleInfo;
        if (GetBaseSharedBundleInfo(item, baseSharedBundleInfo)) {
            baseSharedBundleInfos.emplace_back(std::move(baseSharedBundleInfo));
        }
    }

    for (auto &info : baseSharedBundleInfos) {
        std::vector<RouterItem> tempInfos;
        auto provider = bundleInfos_.find(info.bundleName);
        if (provider == bundleInfos_.end()) {
            continue;
        }
        const auto *escape = provider->second.FindSharedModule(info.moduleName, info.versionCode, true);
        if (escape != nullptr && escape->hapPath == info.hapPath) {
            // The shared router table has no role key. Read the selected escape HSP instead.
            auto pos = escape->routerMap.find(PROFILE_PREFIX);
            if (pos == std::string::npos) {
                continue;
            }
            std::string profilePath = PROFILE_PATH +
                escape->routerMap.substr(pos + PROFILE_PREFIX_LENGTH) + JSON_SUFFIX;
            std::string profile;
            if (GetJsonProfileByExtractor(info.hapPath, profilePath, profile) != ERR_OK) {
                continue;
            }
            BundleParser parser;
            ErrCode result = parser.ParseRouterArray(profile, tempInfos);
            if (result != ERR_OK) {
                APP_LOGE("parse alternate module router failed, bundleName: %{private}s, moduleName: %{private}s, "
                    "versionCode: %{public}u, errCode: %{public}d",
                    info.bundleName.c_str(), info.moduleName.c_str(), info.versionCode, result);
                continue;
            }
        } else if (!routerStorage_->GetRouterInfo(info.bundleName, info.moduleName,
            info.versionCode, tempInfos) || tempInfos.empty()) {
            continue;
        }
        routerInfos.insert(routerInfos.end(),
            std::make_move_iterator(tempInfos.begin()),
            std::make_move_iterator(tempInfos.end()));
    }
}

void BundleDataMgr::MergeRouterItems(
    const std::vector<RouterItem>& sharedBundleRouterInfos,
    std::vector<RouterItem>& pluginRouterInfos) const
{
    std::unordered_map<std::string, RouterItem> routerMap;
    routerMap.reserve(pluginRouterInfos.size() + sharedBundleRouterInfos.size());

    for (const auto& item : pluginRouterInfos) {
        routerMap[item.name] = item;
    }
    
    for (const auto& item : sharedBundleRouterInfos) {
        routerMap[item.name] = item;
    }
    
    pluginRouterInfos.clear();
    pluginRouterInfos.reserve(routerMap.size());
    for (auto &pair : routerMap) {
        pluginRouterInfos.emplace_back(std::move(pair.second));
    }
}

bool BundleDataMgr::UpdateRouterDB()
{
    if (routerStorage_ == nullptr) {
        APP_LOGE("routerStorage_ is null");
        return false;
    }
    return routerStorage_->UpdateDB();
}

void BundleDataMgr::InsertRouterInfo(const InnerBundleInfo &innerBundleInfo)
{
    std::map<std::string, std::pair<std::string, std::string>> hapPathMap;
    FindRouterHapPath(innerBundleInfo, hapPathMap);
    std::map<std::string, std::string> routerInfoMap;
    for (auto hapIter = hapPathMap.begin(); hapIter != hapPathMap.end(); hapIter++) {
        std::string routerMapString;
        if (GetJsonProfileByExtractor(hapIter->second.first, hapIter->second.second, routerMapString) != ERR_OK) {
            APP_LOGW("get json string from %{public}s failed", hapIter->second.second.c_str());
            continue;
        }
        routerInfoMap[hapIter->first] = routerMapString;
    }
    // dual-mode: a clone app's router is stored under the prefixed effective name.
    std::string bundleName = innerBundleInfo.IsDualModeCloneApp()
        ? DualModeHelper::GetDualModeBundleName(innerBundleInfo.GetBundleName())
        : innerBundleInfo.GetBundleName();
    if (!routerStorage_->InsertRouterInfo(bundleName, routerInfoMap, innerBundleInfo.GetVersionCode())) {
        APP_LOGW("-n %{public}s insert router failed", bundleName.c_str());
    }
}

bool BundleDataMgr::HasPluginInstalledByOtherBundle(const std::string &hostBundleName,
    const std::string &pluginBundleName, const uint32_t versionCode)
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &infoItem : bundleInfos_) {
        for (auto& innerBundleUserInfoItem : infoItem.second.GetInnerBundleUserInfos()) {
            if ((infoItem.first != hostBundleName) &&
                innerBundleUserInfoItem.second.IsPluginInstalled(pluginBundleName)) {
                auto& bundleUserInfo = innerBundleUserInfoItem.second.bundleUserInfo;
                PluginBundleInfo pluginInfo;
                if (!InnerGetPluginBundleInfo(infoItem.first, pluginBundleName, bundleUserInfo.userId, pluginInfo)) {
                    continue;
                }
                if (pluginInfo.versionCode == versionCode) {
                    // other app has installed the same plugin
                    return true;
                }
            }
        }
    }
    return false;
}


void BundleDataMgr::ProcessCertificate(BundleInfo& bundleInfo, const std::string &bundleName, int32_t flags) const
{
    if ((static_cast<uint32_t>(flags) &
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SIGNATURE_INFO))
        == static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SIGNATURE_INFO)) {
        AppProvisionInfo appProvisionInfo;
        if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->
            GetAppProvisionInfo(bundleName, appProvisionInfo)) {
            APP_LOGW("bundleName:%{public}s GetAppProvisionInfo failed", bundleName.c_str());
            return;
        }
        bundleInfo.signatureInfo.certificate = appProvisionInfo.certificate;
        bundleInfo.signatureInfo.validity = appProvisionInfo.validity;
    }
}

bool BundleDataMgr::DeleteRouterInfo(const std::string &bundleName, const std::string &moduleName)
{
    if (routerStorage_ == nullptr) {
        APP_LOGE("routerStorage_ is null");
        return false;
    }
    return routerStorage_->DeleteRouterInfo(bundleName, moduleName);
}

bool BundleDataMgr::DeleteRouterInfo(const std::string &bundleName)
{
    if (routerStorage_ == nullptr) {
        APP_LOGE("routerStorage_ is null");
        return false;
    }
    return routerStorage_->DeleteRouterInfo(bundleName);
}

void BundleDataMgr::DeleteRouterInfoForPlugin(const std::string &hostBundleName,
    const PluginBundleInfo &pluginInfo)
{
    if (HasPluginInstalledByOtherBundle(hostBundleName, pluginInfo.pluginBundleName, pluginInfo.versionCode)) {
        return;
    }
    if (routerStorage_ == nullptr) {
        APP_LOGE("routerStorage_ is null");
        return;
    }
    for (const auto &module : pluginInfo.pluginModuleInfos) {
        routerStorage_->DeleteRouterInfo(pluginInfo.pluginBundleName, module.moduleName, pluginInfo.versionCode);
    }
}

void BundleDataMgr::UpdateRouterInfo(const std::string &bundleName)
{
    if (routerStorage_ == nullptr) {
        APP_LOGE("routerStorage_ is null");
        return;
    }
    std::map<std::string, std::pair<std::string, std::string>> hapPathMap;
    uint32_t versionCode = 0;
    std::string effectiveBundleName = bundleName;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        const auto infoItem = bundleInfos_.find(bundleName);
        if (infoItem == bundleInfos_.end()) {
            APP_LOGW("bundleName: %{public}s bundle info not exist", bundleName.c_str());
            return;
        }
        FindRouterHapPath(infoItem->second, hapPathMap);
        versionCode = infoItem->second.GetVersionCode();
        // dual-mode: a clone app's router is stored under the prefixed effective name.
        if (infoItem->second.IsDualModeCloneApp()) {
            effectiveBundleName = DualModeHelper::GetDualModeBundleName(bundleName);
        }
    }
    UpdateRouterInfo(effectiveBundleName, hapPathMap, versionCode);
}

void BundleDataMgr::FindRouterHapPath(const InnerBundleInfo &innerBundleInfo,
    std::map<std::string, std::pair<std::string, std::string>> &hapPathMap)
{
    const auto &moduleMap = innerBundleInfo.GetInnerModuleInfos();
    for (auto it = moduleMap.begin(); it != moduleMap.end(); it++) {
        std::string routerPath = it->second.routerMap;
        auto pos = routerPath.find(PROFILE_PREFIX);
        if (pos == std::string::npos) {
            continue;
        }
        std::string routerJsonName = routerPath.substr(pos + PROFILE_PREFIX_LENGTH);
        std::string routerJsonPath = PROFILE_PATH + routerJsonName + JSON_SUFFIX;
        hapPathMap[it->second.moduleName] = std::make_pair(it->second.hapPath, routerJsonPath);
    }
}

void BundleDataMgr::UpdateRouterInfo(InnerBundleInfo &innerBundleInfo)
{
    std::map<std::string, std::pair<std::string, std::string>> hapPathMap;
    FindRouterHapPath(innerBundleInfo, hapPathMap);
    // dual-mode: a clone app's router is stored under the prefixed effective name.
    std::string bundleName = innerBundleInfo.IsDualModeCloneApp()
        ? DualModeHelper::GetDualModeBundleName(innerBundleInfo.GetBundleName())
        : innerBundleInfo.GetBundleName();
    UpdateRouterInfo(bundleName, hapPathMap, innerBundleInfo.GetVersionCode());
}

void BundleDataMgr::UpdateRouterInfo(const std::string &bundleName,
    std::map<std::string, std::pair<std::string, std::string>> &hapPathMap, const uint32_t versionCode)
{
    std::map<std::string, std::string> routerInfoMap;
    for (auto hapIter = hapPathMap.begin(); hapIter != hapPathMap.end(); hapIter++) {
        std::string routerMapString;
        if (GetJsonProfileByExtractor(hapIter->second.first, hapIter->second.second, routerMapString) != ERR_OK) {
            APP_LOGW("get json string from %{public}s failed", hapIter->second.second.c_str());
            continue;
        }
        routerInfoMap[hapIter->first] = routerMapString;
    }
    if (!routerStorage_->UpdateRouterInfo(bundleName, routerInfoMap, versionCode)) {
        APP_LOGW("add router for %{public}s failed", bundleName.c_str());
    }
}

void BundleDataMgr::GetAllBundleNames(std::set<std::string> &bundleNames)
{
    if (routerStorage_ == nullptr) {
        APP_LOGE("routerStorage_ is null");
        return;
    }
    return routerStorage_->GetAllBundleNames(bundleNames);
}

void BundleDataMgr::PreProcessAnyUserFlag(const std::string &bundleName, int32_t& flags, int32_t &userId) const
{
    if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ANY_USER)) != 0) {
        flags = static_cast<uint32_t>(
            static_cast<uint32_t>(flags) | static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE));
        std::vector<InnerBundleUserInfo> innerBundleUserInfos;
        if (!GetInnerBundleUserInfos(bundleName, innerBundleUserInfos)) {
            LOG_W(BMS_TAG_QUERY, "no userInfos for this bundle(%{public}s)", bundleName.c_str());
            return;
        }
        if (innerBundleUserInfos.empty()) {
            return;
        }
        for (auto &bundleUserInfo: innerBundleUserInfos) {
            if (bundleUserInfo.bundleUserInfo.userId == userId) {
                return;
            }
            if (bundleUserInfo.bundleUserInfo.userId < Constants::START_USERID) {
                return;
            }
        }
        userId = innerBundleUserInfos.begin()->bundleUserInfo.userId;
    }
}

void BundleDataMgr::PostProcessAnyUserFlags(
    int32_t flags, int32_t userId, int32_t originalUserId, BundleInfo &bundleInfo,
    const InnerBundleInfo &innerBundleInfo) const
{
    bool withApplicationFlag =
        (static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION))
            == static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION);
    if (withApplicationFlag) {
        if (userId >= Constants::START_USERID && userId != originalUserId) {
            uint32_t flagInstalled = static_cast<uint32_t>(ApplicationInfoFlag::FLAG_INSTALLED);
            uint32_t applicationFlags = static_cast<uint32_t>(bundleInfo.applicationInfo.applicationFlags);
            if ((applicationFlags & flagInstalled) != 0) {
                bundleInfo.applicationInfo.applicationFlags = static_cast<int32_t>(applicationFlags ^ flagInstalled);
            }
        }

        bool withAnyUser =
            (static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ANY_USER))
                == static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ANY_USER);
        if (withAnyUser) {
            const std::map<std::string, InnerBundleUserInfo>& innerUserInfos
                = innerBundleInfo.GetInnerBundleUserInfos();
            uint32_t flagOtherInstalled = static_cast<uint32_t>(ApplicationInfoFlag::FLAG_OTHER_INSTALLED);
            uint32_t applicationFlags = static_cast<uint32_t>(bundleInfo.applicationInfo.applicationFlags);
            if (!innerBundleInfo.HasInnerBundleUserInfo(originalUserId)) {
                bundleInfo.applicationInfo.applicationFlags =
                    static_cast<int32_t>(applicationFlags | flagOtherInstalled);
            } else if (innerUserInfos.size() > 1) {
                bundleInfo.applicationInfo.applicationFlags =
                    static_cast<int32_t>(applicationFlags | flagOtherInstalled);
            }
        }
    }
}

ErrCode BundleDataMgr::GetBaseSharedBundleInfos(const std::string &bundleName,
    std::vector<BaseSharedBundleInfo> &baseSharedBundleInfos, GetDependentBundleInfoFlag flag) const
{
    APP_LOGD("start, bundleName:%{public}s", bundleName.c_str());
    if ((flag == GetDependentBundleInfoFlag::GET_APP_SERVICE_HSP_BUNDLE_INFO) ||
        (flag == GetDependentBundleInfoFlag::GET_ALL_DEPENDENT_BUNDLE_INFO)) {
        // for app service hsp
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        std::lock_guard<std::mutex> hspLock(hspBundleNameMutex_);
        for (const std::string &hspName : appServiceHspBundleName_) {
            APP_LOGD("get hspBundleName: %{public}s", hspName.c_str());
            auto infoItem = bundleInfos_.find(hspName);
            if (infoItem == bundleInfos_.end()) {
                APP_LOGW("get hsp bundleInfo failed, hspName:%{public}s", hspName.c_str());
                continue;
            }
            ConvertServiceHspToSharedBundleInfo(infoItem->second, baseSharedBundleInfos);
        }
    }
    if (flag == GetDependentBundleInfoFlag::GET_APP_CROSS_HSP_BUNDLE_INFO ||
        flag == GetDependentBundleInfoFlag::GET_ALL_DEPENDENT_BUNDLE_INFO) {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        auto infoItem = bundleInfos_.find(bundleName);
        if (infoItem == bundleInfos_.end()) {
            APP_LOGW("GetBaseSharedBundleInfos get bundleInfo failed, bundleName:%{public}s", bundleName.c_str());
            return (flag == GetDependentBundleInfoFlag::GET_APP_CROSS_HSP_BUNDLE_INFO) ?
                ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST : ERR_OK;
        }
        const InnerBundleInfo &innerBundleInfo = infoItem->second;
        std::vector<Dependency> dependencies = innerBundleInfo.GetDependencies();
        for (const auto &item : dependencies) {
            BaseSharedBundleInfo baseSharedBundleInfo;
            if (GetBaseSharedBundleInfo(item, baseSharedBundleInfo)) {
                baseSharedBundleInfos.emplace_back(baseSharedBundleInfo);
            }
        }
    }
    APP_LOGD("GetBaseSharedBundleInfos(%{public}s) successfully", bundleName.c_str());
    return ERR_OK;
}

bool BundleDataMgr::GetBundleType(const std::string &bundleName, BundleType &bundleType)const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return false;
    }
    bundleType = item->second.GetApplicationBundleType();
    APP_LOGI("bundle %{public}s Type is %{public}d", bundleName.c_str(), bundleType);
    return true;
}

bool BundleDataMgr::GetBaseSharedBundleInfo(const Dependency &dependency,
    BaseSharedBundleInfo &baseSharedBundleInfo) const
{
    auto infoItem = bundleInfos_.find(dependency.bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGD("GetBaseSharedBundleInfo failed, can not find dependency bundle %{public}s",
            dependency.bundleName.c_str());
        return false;
    }
    const InnerBundleInfo &innerBundleInfo = infoItem->second;
    if (innerBundleInfo.GetApplicationBundleType() == BundleType::SHARED) {
        (void)GetAdaptBaseShareBundleInfo(innerBundleInfo, dependency, baseSharedBundleInfo);
    } else {
        APP_LOGW("GetBaseSharedBundleInfo failed, can not find bundleType %{public}d",
            innerBundleInfo.GetApplicationBundleType());
        return false;
    }
    APP_LOGD("GetBaseSharedBundleInfo(%{public}s) successfully)", dependency.bundleName.c_str());
    return true;
}

bool BundleDataMgr::GetAdaptBaseShareBundleInfo(
    const InnerBundleInfo &innerBundleInfo,
    const Dependency &dependency,
    BaseSharedBundleInfo &baseSharedBundleInfo) const
{
    // check cross hsp size and calling token
    if ((innerBundleInfo.GetAllHspVersion().size() <= 1) || (BundlePermissionMgr::IsNativeTokenType())) {
        return innerBundleInfo.GetMaxVerBaseSharedBundleInfo(dependency.moduleName, baseSharedBundleInfo);
    }
    // get running app hsp versionCode
    std::map<std::string, uint32_t> shareBundles;
    if ((AbilityManagerHelper::QueryRunningSharedBundles(IPCSkeleton::GetCallingPid(), shareBundles) == ERR_OK)) {
        auto item = shareBundles.find(dependency.bundleName);
        if ((item != shareBundles.end()) && innerBundleInfo.GetBaseSharedBundleInfo(dependency.moduleName,
            item->second, baseSharedBundleInfo)) {
            APP_LOGI_NOFUNC("get shared hsp %{public}s %{public}u",
                dependency.bundleName.c_str(), item->second);
            return true;
        }
    }
    return innerBundleInfo.GetMaxVerBaseSharedBundleInfo(dependency.moduleName, baseSharedBundleInfo);
}

bool BundleDataMgr::DeleteSharedBundleInfo(const std::string &bundleName)
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    bool ret = false;
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem != bundleInfos_.end()) {
        APP_LOGD("del bundle name:%{public}s", bundleName.c_str());
        const InnerBundleInfo &innerBundleInfo = infoItem->second;
        ret = dataStorage_->DeleteStorageBundleInfo(innerBundleInfo);
        if (!ret) {
            APP_LOGW("delete storage error name:%{public}s", bundleName.c_str());
        }
        bundleInfos_.erase(bundleName);
        BundleStatsCacheMgr::OnBundleUninstalled(bundleName);
    }
    std::lock_guard<std::mutex> stateLock(stateMutex_);
    installStates_.erase(bundleName);
    return ret;
}

ErrCode BundleDataMgr::GetBundlePackInfo(
    const std::string &bundleName, int32_t flags, BundlePackInfo &bundlePackInfo, int32_t userId) const
{
    APP_LOGD("Service BundleDataMgr GetBundlePackInfo start");
    int32_t requestUserId;
    if (userId == Constants::UNSPECIFIED_USERID) {
        requestUserId = GetUserIdByCallingUid();
    } else {
        requestUserId = userId;
    }

    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGW("getBundlePackInfo userId is invalid");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo *innerBundleInfo = nullptr;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    if (ERR_OK != GetInnerBundleInfoForClone(bundleName, flags, innerBundleInfo, requestUserId)) {
        APP_LOGW("GetBundlePackInfo failed, bundleName:%{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
#else
    if (!GetInnerBundleInfoWithFlags(bundleName, flags, innerBundleInfo, requestUserId)) {
        APP_LOGW("GetBundlePackInfo failed, bundleName:%{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
#endif
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetBundlePackInfo is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    if (!(static_cast<uint32_t>(flags) & GET_APPLICATION_INFO_WITH_DISABLE)) {
        int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
        int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(*innerBundleInfo, responseUserId);
        if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
            LOG_NOFUNC_W(BMS_TAG_QUERY, "car mode: maybe all apps are disabled, bundleName:%{public}s",
                bundleName.c_str());
            return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
        }
        LOG_NOFUNC_D(BMS_TAG_QUERY, "car mode: use appIndex:%{public}d, bundleName:%{public}s",
            enableAppIndex, bundleName.c_str());
    }
#endif
    BundlePackInfo innerBundlePackInfo = innerBundleInfo->GetBundlePackInfo();
    if (static_cast<uint32_t>(flags) & GET_PACKAGES) {
        bundlePackInfo.packages = innerBundlePackInfo.packages;
        return ERR_OK;
    }
    if (static_cast<uint32_t>(flags) & GET_BUNDLE_SUMMARY) {
        bundlePackInfo.summary.app = innerBundlePackInfo.summary.app;
        bundlePackInfo.summary.modules = innerBundlePackInfo.summary.modules;
        return ERR_OK;
    }
    if (static_cast<uint32_t>(flags) & GET_MODULE_SUMMARY) {
        bundlePackInfo.summary.modules = innerBundlePackInfo.summary.modules;
        return ERR_OK;
    }
    bundlePackInfo = innerBundlePackInfo;
    return ERR_OK;
}

bool BundleDataMgr::GetBundleInfosByMetaData(
    const std::string &metaData, std::vector<BundleInfo> &bundleInfos) const
{
    if (metaData.empty()) {
        APP_LOGW("bundle name is empty");
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty");
        return false;
    }

    bool find = false;
    int32_t requestUserId = GetUserId();
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        if (info.IsDisabled()) {
            APP_LOGD("app %{public}s is disabled", info.GetBundleName().c_str());
            continue;
        }
        if (info.CheckSpecialMetaData(metaData)) {
            BundleInfo bundleInfo;
            int32_t responseUserId = info.GetResponseUserId(requestUserId);
            info.GetBundleInfo(
                BundleFlag::GET_BUNDLE_WITH_ABILITIES, bundleInfo, responseUserId);
            bundleInfos.emplace_back(bundleInfo);
            find = true;
        }
    }
    return find;
}

bool BundleDataMgr::GetBundleList(std::vector<std::string> &bundleNames,
    int32_t userId, int32_t flags) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty");
        return false;
    }

    bool find = false;
    for (const auto &infoItem : bundleInfos_) {
        const InnerBundleInfo &innerBundleInfo = infoItem.second;
        if (innerBundleInfo.GetApplicationBundleType() == BundleType::SKILL) {
            continue;
        }
        int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
        ErrCode ret = CheckInnerBundleInfoWithFlags(innerBundleInfo, flags, responseUserId);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        if (ret == ERR_BUNDLE_MANAGER_APPLICATION_DISABLED) {
            if (CloneForAccountUtil::GetEnabledCloneAppIndex(innerBundleInfo,
                responseUserId) == Constants::ALL_CLONE_APP_INDEX) {
                continue;
            }
        } else if (ret != ERR_OK) {
            continue;
        }
#else
        if (ret != ERR_OK) {
            continue;
        }
#endif

        bundleNames.emplace_back(infoItem.first);
        find = true;
    }
    APP_LOGD("user(%{public}d) get installed bundles list result(%{public}d)", userId, find);
    return find;
}

bool BundleDataMgr::GetDebugBundleList(std::vector<std::string> &bundleNames, int32_t userId) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("UserId is invalid");
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGE("bundleInfos_ data is empty");
        return false;
    }

    for (const auto &infoItem : bundleInfos_) {
        const InnerBundleInfo &innerBundleInfo = infoItem.second;
        int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
        ErrCode ret = CheckInnerBundleInfoWithFlags(
            innerBundleInfo, BundleFlag::GET_BUNDLE_DEFAULT, responseUserId);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        if (ret == ERR_BUNDLE_MANAGER_APPLICATION_DISABLED) {
            if (CloneForAccountUtil::GetEnabledCloneAppIndex(innerBundleInfo,
                responseUserId) == Constants::ALL_CLONE_APP_INDEX) {
                continue;
            }
        } else if (ret != ERR_OK) {
            continue;
        }
#else
        if (ret != ERR_OK) {
            continue;
        }
#endif

        ApplicationInfo appInfo = innerBundleInfo.GetBaseApplicationInfo();
        if (appInfo.appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG) {
            bundleNames.emplace_back(infoItem.first);
        }
    }

    bool find = !bundleNames.empty();
    APP_LOGD("user(%{public}d) get installed debug bundles list result(%{public}d)", userId, find);
    return find;
}

bool BundleDataMgr::GetBundleInfos(
    int32_t flags, std::vector<BundleInfo> &bundleInfos, int32_t userId) const
{
    if (userId == Constants::ALL_USERID) {
        return GetAllBundleInfos(flags, bundleInfos);
    }

    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        LOG_W(BMS_TAG_QUERY, "bundleInfos_ data is empty");
        return false;
    }

    return InnerGetBundleInfos(bundleInfos_, flags, requestUserId, bundleInfos);
}

bool BundleDataMgr::GetTempBundleInfos(
    int32_t flags, std::vector<BundleInfo> &bundleInfos, int32_t userId) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (tempBundleInfos_.empty()) {
        // Non-dual-mode devices never populate tempBundleInfos_: an empty result is a
        // normal "nothing to rebuild", not an error.
        return false;
    }
    return InnerGetBundleInfos(tempBundleInfos_, flags, requestUserId, bundleInfos);
}

bool BundleDataMgr::InnerGetBundleInfos(const std::map<std::string, InnerBundleInfo> &infos,
    int32_t flags, int32_t requestUserId, std::vector<BundleInfo> &bundleInfos) const
{
    bool find = false;
    for (const auto &item : infos) {
        const InnerBundleInfo &innerBundleInfo = item.second;
        auto bundleType = innerBundleInfo.GetApplicationBundleType();
        if (bundleType == BundleType::SHARED || bundleType == BundleType::SKILL) {
            LOG_D(BMS_TAG_QUERY, "app %{public}s is cross-app shared bundle or skill bundle, ignore",
                innerBundleInfo.GetBundleName().c_str());
            continue;
        }

        int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
        bool mainAppEnabled = true;
        if (CheckInnerBundleInfoWithFlags(innerBundleInfo, flags, responseUserId) != ERR_OK) {
            if (innerBundleInfo.IsDisabled()) {
                continue;
            } else {
                // main app is application-disabled, skip main app but still process clones
                mainAppEnabled = false;
            }
        }

        if (mainAppEnabled) {
            BundleInfo bundleInfo;
            if (!innerBundleInfo.GetBundleInfo(flags, bundleInfo, responseUserId)) {
                continue;
            }
            bundleInfos.emplace_back(std::move(bundleInfo));
            find = true;
        }
        // add clone bundle info
        // flags convert
        GetCloneBundleInfos(innerBundleInfo, flags, responseUserId, bundleInfos);
    }

    LOG_D(BMS_TAG_QUERY, "get bundleInfos result(%{public}d) in user(%{public}d)", find, requestUserId);
    return find;
}

ErrCode BundleDataMgr::CheckInnerBundleInfoWithFlags(
    const InnerBundleInfo &innerBundleInfo, const int32_t flags, int32_t userId, int32_t appIndex) const
{
    if (userId == Constants::INVALID_USERID) {
        APP_LOGD("userId is invalid");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (innerBundleInfo.IsDisabled()) {
        APP_LOGW("bundleName: %{public}s status is disabled", innerBundleInfo.GetBundleName().c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_DISABLED;
    }

    if (appIndex == 0) {
        if (!(static_cast<uint32_t>(flags) & GET_APPLICATION_INFO_WITH_DISABLE)
            && !innerBundleInfo.GetApplicationEnabled(userId)) {
            APP_LOGW("bundleName: %{public}s userId: %{public}d incorrect",
                innerBundleInfo.GetBundleName().c_str(), userId);
            return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
        }
    } else if (appIndex > 0 && appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX) {
        int32_t requestUserId = GetUserId(userId);
        if (requestUserId == Constants::INVALID_USERID) {
            return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
        }
        int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
        bool isEnabled = false;
        ErrCode ret = innerBundleInfo.GetApplicationEnabledV9(responseUserId, isEnabled, appIndex);
        if (ret != ERR_OK) {
            return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
        }
        if (!(static_cast<uint32_t>(flags) & GET_APPLICATION_INFO_WITH_DISABLE) && !isEnabled) {
            APP_LOGW("bundleName: %{public}s userId: %{public}d, appIndex: %{public}d incorrect",
                innerBundleInfo.GetBundleName().c_str(), requestUserId, appIndex);
            return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
        }
    } else {
        LOG_E(BMS_TAG_QUERY, "CheckInnerBundleInfoWithFlags appIndex out of range");
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::CheckInnerBundleInfoWithFlagsV9(
    const InnerBundleInfo &innerBundleInfo, const int32_t flags, int32_t userId, int32_t appIndex) const
{
    if (userId == Constants::INVALID_USERID) {
        APP_LOGD("userId is invalid");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (innerBundleInfo.IsDisabled()) {
        APP_LOGW("bundleName: %{public}s status is disabled", innerBundleInfo.GetBundleName().c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_DISABLED;
    }

    if (appIndex == 0) {
        if (!(static_cast<uint32_t>(flags) &
            static_cast<uint32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE))) {
            bool isEnabled = false;
            ErrCode ret = innerBundleInfo.GetApplicationEnabledV9(userId, isEnabled, appIndex);
            if (ret != ERR_OK) {
                APP_LOGW("bundleName: %{public}s userId: %{public}d incorrect",
                    innerBundleInfo.GetBundleName().c_str(), userId);
                return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
            }
            if (!isEnabled) {
                APP_LOGW("bundleName: %{public}s userId: %{public}d incorrect",
                    innerBundleInfo.GetBundleName().c_str(), userId);
                return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
            }
        }
    } else if (appIndex > 0 && appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX) {
        int32_t requestUserId = GetUserId(userId);
        if (requestUserId == Constants::INVALID_USERID) {
            return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
        }
        int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
        bool isEnabled = false;
        ErrCode ret = innerBundleInfo.GetApplicationEnabledV9(responseUserId, isEnabled, appIndex);
        if (ret != ERR_OK) {
            return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
        }
        if (!(static_cast<uint32_t>(flags) &
            static_cast<uint32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE))
            && !isEnabled) {
            APP_LOGW("bundleName: %{public}s userId: %{public}d, appIndex: %{public}d incorrect",
                innerBundleInfo.GetBundleName().c_str(), requestUserId, appIndex);
            return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
        }
    } else {
        LOG_E(BMS_TAG_QUERY, "CheckInnerBundleInfoWithFlagsV9 appIndex out of range");
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::CheckBundleAndAbilityDisabled(
    const InnerBundleInfo &info, int32_t flags, int32_t userId) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    if (info.IsDisabled()) {
        LOG_NOFUNC_E(BMS_TAG_COMMON, "bundle disabled -n %{public}s -u %{public}d -f %{public}d",
            info.GetBundleName().c_str(), userId, flags);
        return ERR_BUNDLE_MANAGER_BUNDLE_DISABLED;
    }

    int32_t responseUserId = info.GetResponseUserId(requestUserId);
    bool isEnabled = false;
    auto ret = info.GetApplicationEnabledV9(responseUserId, isEnabled);
    if (ret != ERR_OK) {
        LOG_NOFUNC_W(BMS_TAG_COMMON, "bundle %{public}s not install in user %{public}d ret:%{public}d",
                info.GetBundleName().c_str(), responseUserId, ret);
        return ret;
    }
    if (!(static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_DISABLE))
        && !isEnabled) {
        LOG_NOFUNC_W(BMS_TAG_COMMON, "set enabled false -n %{public}s -u %{public}d -f %{public}d",
            info.GetBundleName().c_str(), responseUserId, flags);
        return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
    }
    return ERR_OK;
}

bool BundleDataMgr::GetAllBundleInfos(int32_t flags, std::vector<BundleInfo> &bundleInfos) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty");
        return false;
    }

    bool find = false;
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        if (info.IsDisabled()) {
            APP_LOGD("app %{public}s is disabled", info.GetBundleName().c_str());
            continue;
        }
        auto bundleType = info.GetApplicationBundleType();
        if (bundleType == BundleType::SHARED || bundleType == BundleType::SKILL) {
            APP_LOGD("app %{public}s is cross-app shared bundle or skill bundle, ignore",
                info.GetBundleName().c_str());
            continue;
        }
        BundleInfo bundleInfo;
        info.GetBundleInfo(flags, bundleInfo, Constants::ALL_USERID);
        bundleInfos.emplace_back(std::move(bundleInfo));
        find = true;
        // add clone bundle info
        GetCloneBundleInfos(info, flags, Constants::ALL_USERID, bundleInfos);
    }

    APP_LOGD("get all bundleInfos result(%{public}d)", find);
    return find;
}

ErrCode BundleDataMgr::GetBundleInfosV9(int32_t flags, std::vector<BundleInfo> &bundleInfos, int32_t userId) const
{
    if (userId == Constants::ALL_USERID) {
        return GetAllBundleInfosV9(flags, bundleInfos);
    }
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty() && (!IsQueryAllDeviceMode(flags) || tempBundleInfos_.empty())) {
        LOG_W(BMS_TAG_QUERY, "bundleInfos_ data is empty");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    bundleInfos.reserve(bundleInfos.size() + bundleInfos_.size());
    bool ofAnyUserFlag =
        (static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ANY_USER)) != 0;
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &innerBundleInfo = item.second;
        auto bundleType = innerBundleInfo.GetApplicationBundleType();
        if (bundleType == BundleType::SHARED || bundleType == BundleType::SKILL) {
            LOG_D(BMS_TAG_QUERY, "app %{public}s is cross-app shared bundle or skill bundle, ignore",
                innerBundleInfo.GetBundleName().c_str());
            continue;
        }
        int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
        auto flag = GET_BASIC_APPLICATION_INFO;
        if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE))
            == static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE)) {
            flag = GET_APPLICATION_INFO_WITH_DISABLE;
        }
        bool mainAppEnabled = true;
        if (CheckInnerBundleInfoWithFlags(innerBundleInfo, flag, responseUserId) != ERR_OK) {
            auto &hp = innerBundleInfo.GetInnerBundleUserInfos();
            if (ofAnyUserFlag && hp.size() > 0) {
                responseUserId = hp.begin()->second.bundleUserInfo.userId;
            } else if (innerBundleInfo.IsDisabled()) {
                // bundle is completely disabled, skip everything including clones
                continue;
            } else {
                // main app is application-disabled, skip main app but still process clones
                mainAppEnabled = false;
            }
        }
        uint32_t launchFlag = static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_ONLY_WITH_LAUNCHER_ABILITY);
        if (((static_cast<uint32_t>(flags) & launchFlag) == launchFlag) && (innerBundleInfo.IsHideDesktopIcon())) {
            LOG_D(BMS_TAG_QUERY, "bundleName %{public}s is hide desktopIcon",
                innerBundleInfo.GetBundleName().c_str());
            continue;
        }
        uint32_t cloudFlag = static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_CLOUD_KIT);
        if (((static_cast<uint32_t>(flags) & cloudFlag) == cloudFlag) &&
            !innerBundleInfo.GetCloudFileSyncEnabled() &&
            !innerBundleInfo.GetCloudStructuredDataSyncEnabled()) {
            APP_LOGD("getAllBundleInfosV9 bundleName %{public}s does not enable cloud sync",
                innerBundleInfo.GetBundleName().c_str());
            continue;
        }
        if (mainAppEnabled) {
            BundleInfo bundleInfo;
            if (innerBundleInfo.GetBundleInfoV9(flags, bundleInfo, responseUserId) == ERR_OK) {
                ProcessCertificate(bundleInfo, innerBundleInfo.GetBundleName(), flags);
                ProcessBundleMenu(bundleInfo, flags, true);
                ProcessBundleRouterMap(innerBundleInfo, bundleInfo, flags, userId);
                PostProcessAnyUserFlags(flags, responseUserId, requestUserId, bundleInfo, innerBundleInfo);
                bundleInfos.emplace_back(std::move(bundleInfo));
            }
        }
        if (!ofAnyUserFlag && ((static_cast<uint32_t>(flags) &
            static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_EXCLUDE_CLONE)) !=
            static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_EXCLUDE_CLONE))) {
            // add clone bundle info
            GetCloneBundleInfos(innerBundleInfo, flags, responseUserId, bundleInfos);
        }
    }
    // dual-mode: append other-mode variants (tempBundleInfos_)
    if (IsQueryAllDeviceMode(flags)) {
        GetTempBundleInfosV9(flags, requestUserId, ofAnyUserFlag, bundleInfos);
    }
    if (bundleInfos.empty()) {
        LOG_W(BMS_TAG_QUERY, "bundleInfos is empty");
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAllBundleInfosV9(int32_t flags, std::vector<BundleInfo> &bundleInfos) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty() && (!IsQueryAllDeviceMode(flags) || tempBundleInfos_.empty())) {
        APP_LOGW("bundleInfos_ data is empty");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    bundleInfos.reserve(bundleInfos.size() + bundleInfos_.size());
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        if (info.IsDisabled()) {
            APP_LOGD("app %{public}s is disabled", info.GetBundleName().c_str());
            continue;
        }
        auto bundleType = info.GetApplicationBundleType();
        if (bundleType == BundleType::SHARED || bundleType == BundleType::SKILL) {
            APP_LOGD("app %{public}s is cross-app shared bundle or skill bundle, ignore",
                info.GetBundleName().c_str());
            continue;
        }
        if (((static_cast<uint32_t>(flags) &
            static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_ONLY_WITH_LAUNCHER_ABILITY)) ==
            static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_ONLY_WITH_LAUNCHER_ABILITY)) &&
            (info.IsHideDesktopIcon())) {
            APP_LOGD("getAllBundleInfosV9 bundleName %{public}s is hide desktopIcon", info.GetBundleName().c_str());
            continue;
        }
        uint32_t cloudFlag = static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_CLOUD_KIT);
        if (((static_cast<uint32_t>(flags) & cloudFlag) == cloudFlag) &&
            !info.GetCloudFileSyncEnabled() &&
            !info.GetCloudStructuredDataSyncEnabled()) {
            APP_LOGD("getAllBundleInfosV9 bundleName %{public}s does not enable cloud sync",
                info.GetBundleName().c_str());
            continue;
        }
        BundleInfo bundleInfo;
        info.GetBundleInfoV9(flags, bundleInfo, Constants::ALL_USERID);
        ProcessCertificate(bundleInfo, info.GetBundleName(), flags);
        auto ret = ProcessBundleMenu(bundleInfo, flags, true);
        if (ret == ERR_OK) {
            bundleInfos.emplace_back(std::move(bundleInfo));
            if (((static_cast<uint32_t>(flags) &
                static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_EXCLUDE_CLONE)) !=
                static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_EXCLUDE_CLONE))) {
                // add clone bundle info
                GetCloneBundleInfos(info, flags, Constants::ALL_USERID, bundleInfos);
            }
        }
    }
    // dual-mode: append other-mode variants (tempBundleInfos_)
    if (IsQueryAllDeviceMode(flags)) {
        GetAllTempBundleInfosV9(flags, bundleInfos);
    }
    if (bundleInfos.empty()) {
        APP_LOGW("bundleInfos is empty");
    }
    return ERR_OK;
}

bool BundleDataMgr::IsQueryAllDeviceMode(int32_t flags)
{
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ALL_DEVICE_MODE))
        != static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ALL_DEVICE_MODE)) {
        return false;
    }
    // system parameters are read only when the flag is set
    return DualModeHelper::IsDualModeDevice();
}

// dual-mode: append other-mode variants for GetBundleInfosV9 (variants only,
// no clones). Caller must hold bundleInfoMutex_ (shared)
void BundleDataMgr::GetTempBundleInfosV9(int32_t flags, int32_t requestUserId, bool ofAnyUserFlag,
    std::vector<BundleInfo> &bundleInfos) const
{
    if (tempBundleInfos_.empty()) {
        return;
    }
    LOG_D(BMS_TAG_QUERY, "query bundle infos of all device modes, temp size: %{public}zu",
        tempBundleInfos_.size());
    for (const auto &item : tempBundleInfos_) {
        const InnerBundleInfo &innerBundleInfo = item.second;
        auto bundleType = innerBundleInfo.GetApplicationBundleType();
        if (bundleType == BundleType::SHARED || bundleType == BundleType::SKILL) {
            LOG_D(BMS_TAG_QUERY, "temp app %{public}s is cross-app shared bundle or skill bundle, ignore",
                innerBundleInfo.GetBundleName().c_str());
            continue;
        }
        int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
        auto flag = GET_BASIC_APPLICATION_INFO;
        if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE))
            == static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE)) {
            flag = GET_APPLICATION_INFO_WITH_DISABLE;
        }
        if (CheckInnerBundleInfoWithFlags(innerBundleInfo, flag, responseUserId) != ERR_OK) {
            auto &hp = innerBundleInfo.GetInnerBundleUserInfos();
            if (ofAnyUserFlag && hp.size() > 0) {
                responseUserId = hp.begin()->second.bundleUserInfo.userId;
            } else {
                // skip the disabled/uninstalled variant
                continue;
            }
        }
        uint32_t launchFlag = static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_ONLY_WITH_LAUNCHER_ABILITY);
        if (((static_cast<uint32_t>(flags) & launchFlag) == launchFlag) && (innerBundleInfo.IsHideDesktopIcon())) {
            LOG_D(BMS_TAG_QUERY, "temp bundleName %{public}s is hide desktopIcon",
                innerBundleInfo.GetBundleName().c_str());
            continue;
        }
        uint32_t cloudFlag = static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_CLOUD_KIT);
        if (((static_cast<uint32_t>(flags) & cloudFlag) == cloudFlag) &&
            !innerBundleInfo.GetCloudFileSyncEnabled() &&
            !innerBundleInfo.GetCloudStructuredDataSyncEnabled()) {
            LOG_D(BMS_TAG_QUERY, "temp bundleName %{public}s does not enable cloud sync",
                innerBundleInfo.GetBundleName().c_str());
            continue;
        }
        BundleInfo bundleInfo;
        if (innerBundleInfo.GetBundleInfoV9(flags, bundleInfo, responseUserId) == ERR_OK) {
            ProcessCertificate(bundleInfo, innerBundleInfo.GetBundleName(), flags);
            ProcessBundleMenu(bundleInfo, flags, true);
            ProcessBundleRouterMap(innerBundleInfo, bundleInfo, flags, requestUserId);
            PostProcessAnyUserFlags(flags, responseUserId, requestUserId, bundleInfo, innerBundleInfo);
            bundleInfos.emplace_back(std::move(bundleInfo));
        }
    }
}

// dual-mode: append other-mode variants for GetAllBundleInfosV9.
// Caller must hold bundleInfoMutex_ (shared)
void BundleDataMgr::GetAllTempBundleInfosV9(int32_t flags, std::vector<BundleInfo> &bundleInfos) const
{
    if (tempBundleInfos_.empty()) {
        return;
    }
    LOG_D(BMS_TAG_QUERY, "query bundle infos of all device modes, temp size: %{public}zu",
        tempBundleInfos_.size());
    for (const auto &item : tempBundleInfos_) {
        const InnerBundleInfo &info = item.second;
        if (info.IsDisabled()) {
            APP_LOGD("temp app %{public}s is disabled", info.GetBundleName().c_str());
            continue;
        }
        auto bundleType = info.GetApplicationBundleType();
        if (bundleType == BundleType::SHARED || bundleType == BundleType::SKILL) {
            APP_LOGD("temp app %{public}s is cross-app shared bundle or skill bundle, ignore",
                info.GetBundleName().c_str());
            continue;
        }
        if (((static_cast<uint32_t>(flags) &
            static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_ONLY_WITH_LAUNCHER_ABILITY)) ==
            static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_ONLY_WITH_LAUNCHER_ABILITY)) &&
            (info.IsHideDesktopIcon())) {
            APP_LOGD("temp bundleName %{public}s is hide desktopIcon", info.GetBundleName().c_str());
            continue;
        }
        uint32_t cloudFlag = static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_CLOUD_KIT);
        if (((static_cast<uint32_t>(flags) & cloudFlag) == cloudFlag) &&
            !info.GetCloudFileSyncEnabled() &&
            !info.GetCloudStructuredDataSyncEnabled()) {
            APP_LOGD("temp bundleName %{public}s does not enable cloud sync", info.GetBundleName().c_str());
            continue;
        }
        BundleInfo bundleInfo;
        info.GetBundleInfoV9(flags, bundleInfo, Constants::ALL_USERID);
        ProcessCertificate(bundleInfo, info.GetBundleName(), flags);
        auto ret = ProcessBundleMenu(bundleInfo, flags, true);
        if (ret == ERR_OK) {
            bundleInfos.emplace_back(std::move(bundleInfo));
        }
    }
}

bool BundleDataMgr::GetBundleNameForUid(const int32_t uid, std::string &bundleName) const
{
    int32_t appIndex = 0;
    return GetBundleNameAndIndexForUid(uid, bundleName, appIndex) == ERR_OK;
}

bool BundleDataMgr::GetNeedAppDetail(const std::string &bundleName, bool &needAppDetail) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        LOG_W(BMS_TAG_QUERY, "GetNeedAppDetail bundle not exist, bundle:%{public}s", bundleName.c_str());
        return false;
    }
    needAppDetail = infoItem->second.GetBaseApplicationInfo().needAppDetail;
    return true;
}

ErrCode BundleDataMgr::GetBundleNameAndIndexForUid(const int32_t uid, std::string &bundleName,
    int32_t &appIndex) const
{
    ErrCode ret = GetBundleNameAndIndex(uid, bundleName, appIndex);
    if (ret != ERR_OK) {
        APP_LOGD("uid: %{public}d invalid!", uid);
        return ret;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;
    InnerBundleInfo sandboxInfo;
    if (GetInnerBundleInfoNoLock(bundleName, uid, appIndex, innerBundleInfo) != ERR_OK) {
        if (sandboxAppHelper_ == nullptr) {
            return ERR_BUNDLE_MANAGER_INVALID_UID;
        }
        if (sandboxAppHelper_->GetInnerBundleInfoByUid(uid, sandboxInfo) != ERR_OK) {
            return ERR_BUNDLE_MANAGER_INVALID_UID;
        }
        innerBundleInfo = &sandboxInfo;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetBundleNameAndIndexForUid is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    bundleName = innerBundleInfo->GetBundleName();
    APP_LOGD("GetBundleNameForUid, uid %{public}d, bundleName %{public}s, appIndex %{public}d",
        uid, bundleName.c_str(), appIndex);
    return ERR_OK;
}

ErrCode BundleDataMgr::GetBundleNameAndIndex(const int32_t uid, std::string &bundleName,
    int32_t &appIndex) const
{
    if (uid < Constants::BASE_APP_UID) {
        APP_LOGD("the uid(%{public}d) is not an application", uid);
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }
    int32_t userId = GetUserIdByUid(uid);
    int32_t bundleId = uid - userId * Constants::BASE_USER_RANGE;
    if (bundleId < 0) {
        APP_LOGD("the uid(%{public}d) is not an application", uid);
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }
    std::string keyName;
    {
        std::shared_lock<std::shared_mutex> bundleIdLock(bundleIdMapMutex_);
        auto bundleIdIter = bundleIdMap_.find(bundleId);
        if (bundleIdIter != bundleIdMap_.end()) {
            keyName = bundleIdIter->second;
        }
    }
    if (!keyName.empty() && ParseBundleIdKey(keyName, bundleName, appIndex)) {
        if (!BundleSpmManager::IsEnabled()) {
            // OFF: the local allocator guarantees a globally unique bundleId —
            // the hit is authoritative.
            return ERR_OK;
        }
        // ON: cross-check the hit against the persisted user info before
        // trusting it — defense in depth against a stale entry (an identity
        // removed without a map eviction, e.g. a user removal or the by-name
        // AT recovery) and against an AT allocation that ever violates the
        // confirmed composition contract (same bundleId per bundle across
        // users, globally unique across bundles). A mismatch degrades to the
        // AT fallback, never a wrong answer.
        {
            std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
            auto infoItem = bundleInfos_.find(bundleName);
            if (infoItem != bundleInfos_.end() &&
                infoItem->second.GetUid(userId, appIndex) == uid) {
                return ERR_OK;
            }
        }
        APP_LOGW_NOFUNC("bundleIdMap_ entry for uid %{public}d failed the cross-check, "
            "falling back to AT", uid);
    }
    if (!BundleSpmManager::IsEnabled()) {
        APP_LOGD("bundleId %{public}d is not existed", bundleId);
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }
    // ON: miss (or cross-check mismatch) — the access token service is the
    // authoritative resolver for AT-allocated identities (covers identities
    // installed after the last restore and the DLP sandbox store).
    APP_LOGD("uid %{public}d not resolved locally, fallback to access token service", uid);
    Security::AccessToken::HapBaseInfo baseInfo;
    if (Security::AccessToken::AccessTokenKit::GetHapBaseInfoByUid(uid, baseInfo) !=
        Security::AccessToken::AccessTokenKitRet::RET_SUCCESS) {
        APP_LOGW_NOFUNC("uid %{public}d not existed in access token service, calling pid %{public}d",
            uid, IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }
    bundleName = baseInfo.bundleName;
    appIndex = baseInfo.instIndex;
    return ERR_OK;
}

ErrCode BundleDataMgr::GetInnerBundleInfoNoLock(const std::string bundleName, const int32_t uid,
    const int32_t appIndex, const InnerBundleInfo *&innerBundleInfo) const
{
    int32_t userId = GetUserIdByUid(uid);
    auto bundleInfoIter = bundleInfos_.find(bundleName);
    if (bundleInfoIter == bundleInfos_.end()) {
        APP_LOGE("bundleName %{public}s is not existed in bundleInfos_", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }
    int32_t oriUid = bundleInfoIter->second.GetUid(userId, appIndex);
    if (oriUid == uid) {
        innerBundleInfo = &(bundleInfoIter->second);
        return ERR_OK;
    }

    APP_LOGW("bn %{public}s uid %{public}d oriUid %{public}d ", bundleName.c_str(), uid, oriUid);
    return ERR_BUNDLE_MANAGER_INVALID_UID;
}

ErrCode BundleDataMgr::GetInnerBundleInfoAndIndexByUid(const int32_t uid, InnerBundleInfo& innerBundleInfo,
    int32_t &appIndex) const
{
    if (uid < Constants::BASE_APP_UID) {
        APP_LOGD("the uid(%{public}d) is not an application", uid);
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }
    // Unified resolution (bundleIdMap_ + ON cross-check/AT fallback), then the
    // final persisted-info fetch with the uid match as the defense in depth.
    std::string bundleName;
    if (GetBundleNameAndIndex(uid, bundleName, appIndex) != ERR_OK) {
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }
    int32_t userId = GetUserIdByUid(uid);
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto bundleInfoIter = bundleInfos_.find(bundleName);
    if (bundleInfoIter == bundleInfos_.end()) {
        APP_LOGE("bundleName %{public}s is not existed in bundleInfos_", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }
    int32_t oriUid = bundleInfoIter->second.GetUid(userId, appIndex);
    if (oriUid == uid) {
        innerBundleInfo = bundleInfoIter->second;
        return ERR_OK;
    }

    APP_LOGW("bn %{public}s uid %{public}d oriUid %{public}d ", bundleName.c_str(), uid, oriUid);
    return ERR_BUNDLE_MANAGER_INVALID_UID;
}

ErrCode BundleDataMgr::GetInnerBundleInfoByUid(const int32_t uid, InnerBundleInfo& innerBundleInfo) const
{
    int32_t appIndex = 0;
    return GetInnerBundleInfoAndIndexByUid(uid, innerBundleInfo, appIndex);
}

// Dual-mode: whether the preinstall record describes a package variant visible in the given
// mode. A different-package app has two fan-out records (primary + clone) and each record
// belongs to exactly one mode; a same-package record with a filterable policy (1/2/3/5/7)
// follows the persisted policy set: in-set -> visible, out-of-set -> hidden. Mirrors
// IsUninstallRecordVisible (the visibility contract of the uninstall-record query) and
// ClassifyDualModeAppsByPolicyNoLock (the visibility classification of installed apps), so the
// recovery list never offers an entry the query interfaces would hide, and never hides an app
// the current mode can see (e.g. a MAIN_ONLY app uninstalled in secondary mode while the
// secondary-mode policy set contains MAIN_ONLY must stay recoverable in secondary mode).
// - clone record (different-package secondary variant): secondary mode only
// - different-package primary record: primary mode only
// - UNSPECIFIED: visible regardless of the policy set
// - valid policy set: in-set -> visible, out-of-set -> hidden (single-mode policies and other
//   filterable same-package policies alike, in both modes)
// - no valid policy set: MAIN_ONLY -> primary mode only; SUB_ONLY -> secondary mode only;
//   other same-package records -> visible in both modes
static bool IsPreInstallRecordVisibleInMode(const PreInstallBundleInfo &preInstallBundleInfo,
    bool isSecondaryMode, const std::set<DeviceModeDistributionPolicy> &policySet)
{
    if (preInstallBundleInfo.IsDualModeCloneApp()) {
        return isSecondaryMode;
    }
    DeviceModeDistributionPolicy policy = preInstallBundleInfo.GetDeviceModeDistributionPolicy();
    if (DualModeHelper::IsDiffPackageCategory(policy)) {
        return !isSecondaryMode;
    }
    if (policy == DeviceModeDistributionPolicy::UNSPECIFIED) {
        return true;
    }
    // A valid policy set determines visibility and takes precedence over the mode defaults.
    if (!policySet.empty()) {
        return policySet.count(policy) != 0;
    }
    if (policy == DeviceModeDistributionPolicy::MAIN_ONLY) {
        return !isSecondaryMode;
    }
    if (policy == DeviceModeDistributionPolicy::SUB_ONLY) {
        return isSecondaryMode;
    }
    return true;
}

// Dual-mode: whether the record is one of the two fan-out records of a different-package app.
// Such a record describes one mode's package only, so its installed-state check must look at
// the current-mode map (bundleInfos_) exclusively; the tempBundleInfos_ entry under the same
// name is the OTHER mode's package and must not be consulted.
static bool IsDualModeVariantRecord(const PreInstallBundleInfo &preInstallBundleInfo)
{
    return preInstallBundleInfo.IsDualModeCloneApp() ||
        DualModeHelper::IsDiffPackageCategory(preInstallBundleInfo.GetDeviceModeDistributionPolicy());
}

const std::vector<PreInstallBundleInfo> BundleDataMgr::GetRecoverablePreInstallBundleInfos(int32_t userId)
{
    std::vector<PreInstallBundleInfo> recoverablePreInstallBundleInfos;
    if (userId == Constants::INVALID_USERID) {
        APP_LOGW("userId %{public}d is invalid", userId);
        return recoverablePreInstallBundleInfos;
    }
    std::vector<PreInstallBundleInfo> preInstallBundleInfos = GetAllPreInstallBundleInfos();
    // Dual-mode: recovery only targets apps visible in the current mode. Snapshot the mode once
    // so a mode flip mid-loop cannot make per-record decisions inconsistent.
    bool isDualModeDevice = DualModeHelper::IsDualModeDevice();
    bool isSecondaryMode = isDualModeDevice && DualModeHelper::IsSecondaryMode();
    std::set<DeviceModeDistributionPolicy> policySet;
    if (isDualModeDevice) {
        // Snapshot the persisted policy set once — the same visibility source the
        // query-interface classification (ClassifyDualModeAppsByPolicyNoLock) consults — so the
        // recovery list matches what the current mode can actually see. A missing or invalid
        // set leaves policySet empty and IsPreInstallRecordVisibleInMode falls back to the
        // mode-based defaults. Read outside bundleInfoMutex_ (the switch-path precedent for
        // bms_param access; see InitDualModeDefaultPoliciesNoLock).
        auto bmsParam = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
        std::string policiesStr;
        if (bmsParam != nullptr && bmsParam->GetBmsParam(
            ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY, policiesStr)) {
            if (!DualModeHelper::ParsePersistedPolicies(policiesStr, policySet)) {
                // Truncated preview only (same rule as ClassifyDualModeAppsByPolicyNoLock): the
                // persisted value may be corrupted or arbitrarily long.
                APP_LOGE_NOFUNC("Dual mode: persisted policies invalid, recoverable query falls"
                    " back to the mode-based defaults: %{public}s", policiesStr.substr(0, 20).c_str());
                policySet.clear();
            }
        }
    }
    for (auto preInstallBundleInfo: preInstallBundleInfos) {
        if (!preInstallBundleInfo.IsRemovable()) {
            if ((preInstallBundleInfo.GetBundleType() != BundleType::APP) &&
                (preInstallBundleInfo.GetBundleType() != BundleType::ATOMIC_SERVICE)) {
                continue;
            }
        }
        // Dual-mode: skip records not visible in the current mode — the other mode's variant
        // record of a different-package app (also removes the duplicate entry the two fan-out
        // records used to produce), and same-package records whose filterable policy the
        // current mode's policy set hides (MAIN_ONLY/SUB_ONLY fallback to the mode defaults
        // when no valid set exists).
        if (isDualModeDevice &&
            !IsPreInstallRecordVisibleInMode(preInstallBundleInfo, isSecondaryMode, policySet)) {
            APP_LOGD("dual mode: -n %{public}s is not visible in current mode, skip recoverable query",
                preInstallBundleInfo.GetBundleName().c_str());
            continue;
        }
        if (preInstallBundleInfo.HasForceUninstalledUser(userId)) {
            APP_LOGW("-n %{public}s is force unisntalled in -u %{public}d",
                preInstallBundleInfo.GetBundleName().c_str(), userId);
            continue;
        }
        if (BundleUserMgrHostImpl::SkipThirdPreloadAppInstallation(userId, preInstallBundleInfo)) {
            continue;
        }
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        auto infoItem = bundleInfos_.find(preInstallBundleInfo.GetBundleName());
        if (infoItem == bundleInfos_.end()) {
            // Dual-mode: a non-variant app present in tempBundleInfos_ is installed but hidden
            // in the current mode (single-mode / policy-set hiding). It is not visible, so it
            // is not recoverable — recovering it would bypass the hiding.
            if (isDualModeDevice && !IsDualModeVariantRecord(preInstallBundleInfo) &&
                tempBundleInfos_.find(preInstallBundleInfo.GetBundleName()) != tempBundleInfos_.end()) {
                APP_LOGD("dual mode: -n %{public}s is hidden in current mode, skip recoverable query",
                    preInstallBundleInfo.GetBundleName().c_str());
                continue;
            }
            recoverablePreInstallBundleInfos.emplace_back(preInstallBundleInfo);
            continue;
        }
        if (infoItem->second.IsU1Enable() &&
            !infoItem->second.HasInnerBundleUserInfo(Constants::U1)) {
            recoverablePreInstallBundleInfos.emplace_back(preInstallBundleInfo);
            continue;
        }
        if (!infoItem->second.HasInnerBundleUserInfo(Constants::DEFAULT_USERID) &&
            !infoItem->second.HasInnerBundleUserInfo(Constants::U1) &&
            !infoItem->second.HasInnerBundleUserInfo(userId)) {
            recoverablePreInstallBundleInfos.emplace_back(preInstallBundleInfo);
        }
    }
    return recoverablePreInstallBundleInfos;
}

bool BundleDataMgr::IsBundleExist(const std::string &bundleName) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    return bundleInfos_.find(bundleName) != bundleInfos_.end();
}

bool BundleDataMgr::HasUserInstallInBundle(
    const std::string &bundleName, const int32_t userId) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        return false;
    }

    return infoItem->second.HasInnerBundleUserInfo(userId);
}

#ifdef ABILITY_RUNTIME_ENABLE
std::vector<int32_t> BundleDataMgr::GetNoRunningBundleCloneIndexes(const sptr<IAppMgr> appMgrProxy,
    const std::string &bundleName, int32_t userId, const std::vector<int32_t> &cloneAppIndexes) const
{
    std::vector<int32_t> noRunningCloneAppIndexes;
    if (appMgrProxy == nullptr) {
        APP_LOGW("fail to find the app mgr service to check app is running");
        return noRunningCloneAppIndexes;
    }

    for (const auto &appIndex : cloneAppIndexes) {
        bool running = SystemAbilityHelper::IsAppRunning(appMgrProxy, bundleName, appIndex, userId);
        if (running) {
            APP_LOGW_NOFUNC("No del cache %{public}s %{public}d %{public}d",
                bundleName.c_str(), appIndex, userId);
            continue;
        }
        noRunningCloneAppIndexes.emplace_back(appIndex);
    }
    return noRunningCloneAppIndexes;
}
#endif

void BundleDataMgr::GetBundleCacheInfo(
    std::function<std::vector<int32_t>(std::string&, std::vector<int32_t>&)> idxFilter,
    const InnerBundleInfo &info,
    std::vector<std::tuple<std::string, std::vector<std::string>, std::vector<int32_t>>> &validBundles,
    const int32_t userId, bool isClean) const
{
    std::string bundleName = info.GetBundleName();
    if (isClean && !info.GetBaseApplicationInfo().userDataClearable) {
        APP_LOGW("Not clearable:%{public}s, userid:%{public}d", bundleName.c_str(), userId);
        return;
    }
    std::vector<std::string> moduleNameList;
    info.GetModuleNames(moduleNameList);
    std::vector<int32_t> cloneAppIndexes = GetCloneAppIndexesByInnerBundleInfo(info, userId);
    cloneAppIndexes.emplace_back(0);
    std::vector<int32_t> cliSandboxAppIndexes = GetCliSandboxAppIndexesByInnerBundleInfo(info, userId);
    cloneAppIndexes.insert(cloneAppIndexes.end(), cliSandboxAppIndexes.begin(), cliSandboxAppIndexes.end());
    std::vector<int32_t> allAppIndexes = cloneAppIndexes;
    if (isClean) {
        allAppIndexes = idxFilter(bundleName, cloneAppIndexes);
    }
    validBundles.emplace_back(std::make_tuple(bundleName, moduleNameList, allAppIndexes));
    // add atomic service
    if (info.GetApplicationBundleType() == BundleType::ATOMIC_SERVICE) {
        std::string atomicServiceName;
        AccountSA::OhosAccountInfo accountInfo;
        auto ret = GetDirForAtomicServiceByUserId(bundleName, userId, accountInfo, atomicServiceName);
        if (ret == ERR_OK && !atomicServiceName.empty()) {
            APP_LOGD("atomicServiceName: %{public}s", atomicServiceName.c_str());
            validBundles.emplace_back(std::make_tuple(atomicServiceName, moduleNameList, allAppIndexes));
        }
    }
}

const std::map<std::string, InnerBundleInfo> BundleDataMgr::GetAllInnerBundleInfos() const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::map<std::string, InnerBundleInfo> infos = bundleInfos_;
    for (const auto &userRecords : userBundleInfos_) {
        for (const auto &record : userRecords.second) {
            const std::string recordKey =
                UserRecordKeyHelper::MakeUserRecordKey(userRecords.first, record.first);
            if (recordKey.empty()) {
                // Fail closed, same contract as InsertBundleIdMapEntries: a record
                // whose key cannot be built (a u0 row - the 0 user is outside the
                // isolate domain; the loader skips such
                // rows, so only direct map corruption can plant one here) has no
                // snapshot identity and must never surface as a bogus ""-keyed
                // entry (or collapse several such rows into one).
                continue;
            }
            infos[recordKey] = record.second;
        }
    }
    return infos;
}

const std::map<std::string, InnerBundleInfo> BundleDataMgr::GetAllInnerBundleInfos(
    int32_t userId) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::map<std::string, InnerBundleInfo> infos = bundleInfos_;
    if (userId <= Constants::DEFAULT_USERID) {
        return infos;
    }
    auto userItem = userBundleInfos_.find(userId);
    if (userItem == userBundleInfos_.end()) {
        return infos;
    }
    for (const auto &record : userItem->second) {
        if (record.first.empty()) {
            // Fail closed, same contract as the full snapshot: a record without
            // a name has no view identity and must never surface as a bogus
            // ""-keyed entry.
            continue;
        }
        if (infos.find(record.first) != infos.end()) {
            // Shared-isolated same-name mutex violation = corrupted state;
            // fail closed and keep the shared record rather than guessing which
            // one is real.
            APP_LOGE("user record %{public}s collides with a shared key", record.first.c_str());
            continue;
        }
        infos[record.first] = record.second;
    }
    return infos;
}

void BundleDataMgr::GetBundleCacheInfos(const int32_t userId, std::vector<std::tuple<std::string,
    std::vector<std::string>, std::vector<int32_t>>> &validBundles, bool isClean) const
{
#ifdef ABILITY_RUNTIME_ENABLE
    sptr<IAppMgr> appMgrProxy = iface_cast<IAppMgr>(SystemAbilityHelper::GetSystemAbility(APP_MGR_SERVICE_ID));
    if (appMgrProxy == nullptr) {
        APP_LOGE("CleanBundleCache fail to find the app mgr service to check app is running");
        return;
    }
    auto idxFiltor = [&appMgrProxy, userId, this](std::string &bundleName, std::vector<int32_t> &allidx) {
        return this->GetNoRunningBundleCloneIndexes(appMgrProxy, bundleName, userId, allidx);
    };
#else
    auto idxFiltor = [](std::string &bundleName, std::vector<int32_t> &allidx) {
        return allidx;
    };
#endif
    std::map<std::string, InnerBundleInfo> infos = GetAllInnerBundleInfos();
    for (const auto &item : infos) {
        GetBundleCacheInfo(idxFiltor, item.second, validBundles, userId, isClean);
    }
    return;
}

std::string BundleDataMgr::GetRelationPath() const
{
#ifdef CONFIG_POLOCY_ENABLE
    char buf[MAX_PATH_LEN] = { 0 };
    char *relationPath = GetOneCfgFile(EXTEND_DATASIZE_PATH_SUFFIX, buf, MAX_PATH_LEN);
    if (relationPath == nullptr || relationPath[0] == '\0') {
        LOG_E(BMS_TAG_INSTALLD, "GetOneCfgFile failed");
        return "";
    }
    if (strlen(relationPath) >= MAX_PATH_LEN) {
        LOG_E(BMS_TAG_INSTALLD, "relationPath length exceeds");
        return "";
    }
    return relationPath;
#endif
    return "";
}

void BundleDataMgr::LoadSaUidMap(std::map<std::string, std::set<int32_t>> &saUidMap) const
{
    std::string relationPath = GetRelationPath();
    if (relationPath.empty()) {
        APP_LOGE("relationPath is empty.");
        return;
    }
    if (relationPath.length() >= PATH_MAX) {
        APP_LOGE("relationPath length(%{public}u) longer than max length(%{public}d)",
            static_cast<unsigned int>(relationPath.length()), PATH_MAX);
        return;
    }
    std::string realPath;
    realPath.reserve(PATH_MAX);
    realPath.resize(PATH_MAX);
    if (realpath(relationPath.c_str(), &(realPath[0])) == nullptr) {
        APP_LOGE("transform real path: %{private}s  error: %{public}d", relationPath.c_str(), errno);
        return;
    }
    nlohmann::json object;
    if (!BundleParser::ReadFileIntoJson(relationPath, object)) {
        APP_LOGE("Parse file %{private}s failed", relationPath.c_str());
        return;
    }

    if (!object.contains(HAP_EXTEND_DATASIZE_RELATIONS) || !object.at(HAP_EXTEND_DATASIZE_RELATIONS).is_array()) {
        APP_LOGE("Hap extend dataSize relations not existed");
        return;
    }

    for (auto &relation : object.at(HAP_EXTEND_DATASIZE_RELATIONS).items()) {
        const nlohmann::json &jsonObject = relation.value();
        if (!jsonObject.contains(BUNDLE_NAME_KEY) || !jsonObject.at(BUNDLE_NAME_KEY).is_string()) {
            continue;
        }
        std::string bundleName = jsonObject.at(BUNDLE_NAME_KEY).get<std::string>();
        if (bundleName.empty() || !jsonObject.contains(SA_UID) || !jsonObject.at(SA_UID).is_array()) {
            continue;
        }
        std::set<int32_t> saUidList;
        for (auto &saUid : jsonObject.at(SA_UID).items()) {
            if (!saUid.value().is_number()) {
                continue;
            }
            saUidList.emplace(saUid.value().get<int32_t>());
        }
        saUidMap[bundleName] = saUidList;
    }
}

std::set<int32_t> BundleDataMgr::GetBindingSAUidsByBundleName(const std::string &bundleName,
    const std::map<std::string, std::set<int32_t>> &saUidMap) const
{
    std::set<int32_t> saUids;
    if (saUidMap.empty()) {
        APP_LOGE("saUid map is empty");
        return saUids;
    }
    auto relation = saUidMap.find(bundleName);
    if (relation == saUidMap.end()) {
        APP_LOGD("Bundle %{public}s not found in saUidMap", bundleName.c_str());
        return saUids;
    }
    return relation->second;
}

bool BundleDataMgr::ScanBundleStats(const std::string &bundleName,
    const int32_t userId, std::vector<int64_t> &bundleStats,
    const int32_t appIndex, int32_t &uid, int64_t *inodeCount,
    const uint32_t statFlag) const
{
    std::string effectiveName = bundleName;
    bool isDualModeClone = false;
    std::vector<std::string> moduleNameList;
    int32_t responseUserId = ResolveScanTarget(bundleName, userId, appIndex, uid,
        effectiveName, isDualModeClone, moduleNameList);
    if (responseUserId == Constants::INVALID_USERID) {
        APP_LOGD("bundle:%{public}s [%{public}d] is not existed and not uninstalled with keepdata",
            bundleName.c_str(), appIndex);
        return false;
    }
    std::unordered_set<int32_t> uids;
    uids.emplace(uid);
    CollectSaUidsIfMainApp(bundleName, userId, appIndex, uids);

    int32_t installdAppIndex = isDualModeClone ? Constants::MAIN_APP_INDEX : appIndex;
    // statFlag is passed through: dims whose WITHOUT_* bit is set stay 0.
    ErrCode ret = InstalldClient::GetInstance()->GetBundleStats(
        effectiveName, responseUserId, bundleStats, uids, installdAppIndex, statFlag, moduleNameList,
        inodeCount);
    if (ret != ERR_OK) {
        APP_LOGW("%{public}s getStats failed ret: %{public}d", bundleName.c_str(), ret);
        return false;
    }
    CalculatePreInstalledBundleSize(bundleName, appIndex, bundleStats);
    return true;
}

int32_t BundleDataMgr::ResolveScanTarget(const std::string &bundleName, const int32_t userId,
    const int32_t appIndex, int32_t &uid, std::string &effectiveName,
    bool &isDualModeClone, std::vector<std::string> &moduleNameList) const
{
    int32_t responseUserId = -1;
    uid = Constants::INVALID_UID;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        const auto infoItem = bundleInfos_.find(bundleName);
        if (infoItem != bundleInfos_.end()) {
            responseUserId = infoItem->second.GetResponseUserId(userId);
            uid = infoItem->second.GetUid(responseUserId, appIndex);
            infoItem->second.GetModuleNames(moduleNameList);
            if (infoItem->second.IsDualModeCloneApp()) {
                effectiveName = DualModeHelper::GetDualModeBundleName(bundleName);
                isDualModeClone = true;
            }
        }
    }
    if (uid == Constants::INVALID_UID) {
        UninstallBundleInfo uninstallBundleInfo;
        if (!GetUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
            return Constants::INVALID_USERID;
        }
        responseUserId = userId;
        uid = uninstallBundleInfo.GetUid(responseUserId, appIndex);
        moduleNameList = uninstallBundleInfo.moduleNames;
        if (uid == Constants::INVALID_UID) {
            APP_LOGD("can not found bundle: %{public}s in uninstallBundleInfo for index: %{public}d",
                bundleName.c_str(), appIndex);
            return Constants::INVALID_USERID;
        }
    }
    return responseUserId;
}

void BundleDataMgr::CollectSaUidsIfMainApp(const std::string &bundleName, const int32_t userId,
    const int32_t appIndex, std::unordered_set<int32_t> &uids) const
{
    auto activeUserId = AccountHelper::GetUserIdByCallerType();
    if (appIndex != Constants::MAIN_APP_INDEX || activeUserId != userId) {
        return;
    }
    std::map<std::string, std::set<int32_t>> saUidMap;
    LoadSaUidMap(saUidMap);
    auto saUids = GetBindingSAUidsByBundleName(bundleName, saUidMap);
    uids.insert(saUids.begin(), saUids.end());
}

bool BundleDataMgr::GetBundleStats(const std::string &bundleName,
    const int32_t userId, std::vector<int64_t> &bundleStats, const int32_t appIndex, const uint32_t statFlag) const
{
    int32_t uid = Constants::INVALID_UID;
    ResolveStatsCacheUid(bundleName, userId, appIndex, uid);
    // The read side shares the write-side productivity caliber (uid == userId,
    // force-scan test mode included): a row is only served for an entry whose
    // uid the write gate would have admitted, so a failed uid resolution (not
    // installed and not kept by a keepdata uninstall), a non-productivity uid
    // or a uid regressed by a version update can never hit the stale cache.
    if (BundleStatsCacheMgr::ShouldWriteCache(uid, userId) &&
        ReadStatsCacheOnHit(bundleName, userId, appIndex, statFlag, bundleStats)) {
        return true;
    }
    std::vector<int64_t> scanned;
    int64_t scannedInode = -1;
    if (!ScanBundleStats(bundleName, userId, scanned, appIndex, uid, &scannedInode, statFlag)) {
        return false;
    }
    bundleStats = scanned;
    WriteStatsCacheAfterMiss(bundleName, userId, appIndex, uid, statFlag, scannedInode, bundleStats);
    return true;
}

void BundleDataMgr::ResolveStatsCacheUid(const std::string &bundleName, const int32_t userId,
    const int32_t appIndex, int32_t &uid) const
{
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        const auto infoItem = bundleInfos_.find(bundleName);
        if (infoItem != bundleInfos_.end()) {
            int32_t responseUserId = infoItem->second.GetResponseUserId(userId);
            uid = infoItem->second.GetUid(responseUserId, appIndex);
        }
    }
    if (uid == Constants::INVALID_UID) {
        UninstallBundleInfo uninstallBundleInfo;
        if (GetUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
            uid = uninstallBundleInfo.GetUid(userId, appIndex);
        }
    }
}

bool BundleDataMgr::ReadStatsCacheOnHit(const std::string &bundleName, const int32_t userId,
    const int32_t appIndex, const uint32_t statFlag, std::vector<int64_t> &bundleStats) const
{
    if (!BundleStatsCacheMgr::IsCacheEnabled()) {
        return false;
    }
    BundleStatsCacheData cacheData;
    if (!BundleStatsCacheMgr::GetCachedData(bundleName, userId, appIndex, cacheData)
        || cacheData.bundleStats.size() < 5
        || !std::all_of(cacheData.bundleStats.begin(), cacheData.bundleStats.end(),
            BundleStatsCacheMgr::IsValidDim)) {
        return false;
    }
    bundleStats = cacheData.bundleStats;
    // Keep public semantics on a hit: dims skipped by statFlag stay 0.
    if ((statFlag & Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_INSTALL_SIZE) != 0) {
        bundleStats[0] = 0;
    }
    if ((statFlag & Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_DATA_SIZE) != 0) {
        bundleStats[1] = 0;
    }
    if ((statFlag & Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_CACHE_SIZE) != 0) {
        bundleStats[4] = 0;
    }
    APP_LOGD("GetBundleStats cache hit -n:%{public}s -u:%{public}d -i:%{public}d",
        bundleName.c_str(), userId, appIndex);
    BundleStatsCacheMgr::RefreshCacheAfterHit(bundleName, userId, appIndex);
    return true;
}

void BundleDataMgr::WriteStatsCacheAfterMiss(const std::string &bundleName, const int32_t userId,
    const int32_t appIndex, const int32_t uid, const uint32_t statFlag, const int64_t scannedInode,
    const std::vector<int64_t> &bundleStats) const
{
    // A failed scan (-1) is never cached; dims skipped by statFlag are marked -1.
    if (!BundleStatsCacheMgr::ShouldWriteCache(uid, userId)
        || !BundleStatsCacheMgr::IsValidDim(scannedInode) || bundleStats.size() < 5) {
        return;
    }
    BundleStatsCacheData cacheData;
    cacheData.uid = uid;
    cacheData.scanTime = BundleUtil::GetCurrentTimeMs();
    cacheData.bundleStats = bundleStats;
    if ((statFlag & Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_INSTALL_SIZE) != 0) {
        cacheData.bundleStats[0] = -1;
    }
    if ((statFlag & Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_DATA_SIZE) != 0) {
        cacheData.bundleStats[1] = -1;
    }
    if ((statFlag & Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_CACHE_SIZE) != 0) {
        cacheData.bundleStats[4] = -1;
    }
    cacheData.inodeCount = scannedInode;
    BundleStatsCacheMgr::MergeAndWriteCache(bundleName, userId, appIndex, cacheData);
}

void BundleDataMgr::CalculatePreInstalledBundleSize(const std::string& bundleName, const int32_t appIndex,
    std::vector<int64_t> &bundleStats) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem != bundleInfos_.end() && appIndex == 0 && infoItem->second.IsPreInstallApp() && !bundleStats.empty()) {
        for (const auto &innerModuleInfo : infoItem->second.GetInnerModuleInfos()) {
            if (innerModuleInfo.second.hapPath.find(Constants::BUNDLE_CODE_DIR) == 0) {
                continue;
            }
            bundleStats[0] += BundleUtil::GetFileSize(innerModuleInfo.second.hapPath);
        }
    }
}

ErrCode BundleDataMgr::BatchGetBundleStats(const std::vector<std::string> &bundleNames, const int32_t userId,
    std::unordered_map<std::string, std::unordered_set<int32_t>> &uidMap,
    std::vector<BundleStorageStats> &bundleStats) const
{
    auto activeUserId = AccountHelper::GetUserIdByCallerType();
    if (activeUserId != userId) {
        if (DualModeHelper::IsDualModeDevice()) {
            return BatchGetBundleStatsDualMode(bundleNames, uidMap, bundleStats, userId);
        } else {
            return InstalldClient::GetInstance()->BatchGetBundleStats(bundleNames, uidMap, bundleStats, userId);
        }
    }
    std::map<std::string, std::set<int32_t>> saUidMap;
    LoadSaUidMap(saUidMap);
    if (!bundleNames.empty()) {
        for (const auto &bundleName : bundleNames) {
            auto saUids = GetBindingSAUidsByBundleName(bundleName, saUidMap);
            if (!saUids.empty()) {
                uidMap[bundleName].insert(saUids.begin(), saUids.end());
            }
        }
    }
    if (DualModeHelper::IsDualModeDevice()) {
        return BatchGetBundleStatsDualMode(bundleNames, uidMap, bundleStats, userId);
    } else {
        return InstalldClient::GetInstance()->BatchGetBundleStats(bundleNames, uidMap, bundleStats, userId);
    }
}

ErrCode BundleDataMgr::BatchGetBundleStatsDualMode(const std::vector<std::string> &bundleNames,
    const std::unordered_map<std::string, std::unordered_set<int32_t>> &uidMap,
    std::vector<BundleStorageStats> &bundleStats, const int32_t userId) const
{
    // dual-mode: clone app's code dir is keyed by the effective (prefixed) name.
    std::vector<std::string> effectiveNames;
    std::unordered_map<std::string, std::unordered_set<int32_t>> effectiveUidMap;
    // Restore original bundleName in results so callers can correlate by original name.
    std::unordered_map<std::string, std::string> effectiveToOriginal;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        for (const auto &name : bundleNames) {
            auto infoItem = bundleInfos_.find(name);
            if (infoItem != bundleInfos_.end() && infoItem->second.IsDualModeCloneApp()) {
                std::string effectiveName = DualModeHelper::GetDualModeBundleName(name);
                effectiveNames.push_back(effectiveName);
                effectiveToOriginal[effectiveName] = name;
                auto uidIt = uidMap.find(name);
                if (uidIt != uidMap.end()) {
                    effectiveUidMap[effectiveName] = uidIt->second;
                }
            } else {
                effectiveNames.push_back(name);
                auto uidIt = uidMap.find(name);
                if (uidIt != uidMap.end()) {
                    effectiveUidMap[name] = uidIt->second;
                }
            }
        }
    }
    // The Installd side routes shared-uid apps by uid == userId.
    ErrCode ret = InstalldClient::GetInstance()->BatchGetBundleStats(
        effectiveNames, effectiveUidMap, bundleStats, userId);
    if (ret != ERR_OK) {
        APP_LOGW("BatchGetBundleStatsDualMode failed, ret:%{public}d", ret);
        return ret;
    }
    for (auto &stats : bundleStats) {
        auto it = effectiveToOriginal.find(stats.bundleName);
        if (it != effectiveToOriginal.end()) {
            stats.bundleName = it->second;
        }
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::BatchGetBundleStats(const std::vector<std::string> &bundleNames, const int32_t userId,
    std::vector<BundleStorageStats> &bundleStats) const
{
    std::unordered_map<std::string, std::unordered_set<int32_t>> uidMap;
    // Main uid per bundle (before SA uids are merged into uidMap), used for
    // the productivity-app (shared-uid) miss write-back gate below.
    std::unordered_map<std::string, int32_t> mainUidMap;
    std::vector<std::string> bundleNameList = bundleNames;
    std::vector<BundleStorageStats> bundleStatsList;
    if (!HasUserId(userId)) {
        APP_LOGE("userId %{public}d not exist.", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    {
        // Validate the install state BEFORE touching the stats cache: a
        // stale row of an already-uninstalled bundle must never be served
        // as a cache hit.
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        for (auto bundleName = bundleNameList.begin(); bundleName != bundleNameList.end();) {
            const auto infoItem = bundleInfos_.find(*bundleName);
            std::string name = *bundleName;
            InnerBundleUserInfo userInfo;
            if (infoItem == bundleInfos_.end() ||
                !infoItem->second.GetInnerBundleUserInfo(infoItem->second.GetResponseUserId(userId), userInfo)) {
                UninstallBundleInfo uninstallBundleInfo;
                if (!GetUninstallBundleInfo(*bundleName, uninstallBundleInfo)) {
                    APP_LOGD("bundle is not existed and not uninstalled with keepdata before");
                    BundleStorageStats stats;
                    stats.bundleName = *bundleName;
                    bundleName = bundleNameList.erase(bundleName);
                    stats.errCode = ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
                    bundleStatsList.push_back(stats);
                } else {
                    APP_LOGD("bundle: %{public}s is uninstalled with keepdata before, uid: %{public}d",
                        name.c_str(), uninstallBundleInfo.GetUid(userId));
                    uidMap[*bundleName].insert(uninstallBundleInfo.GetUid(userId));
                    mainUidMap[*bundleName] = uninstallBundleInfo.GetUid(userId);
                    ++bundleName;
                }
                continue;
            }
            APP_LOGD("bundle: %{public}s is installed, uid: %{public}d",
                    name.c_str(), userInfo.uid);
            uidMap[*bundleName].insert(userInfo.uid);
            mainUidMap[*bundleName] = userInfo.uid;
            ++bundleName;
        }
    }
    // Skip Installd only when cache hits emptied the list; placeholder-only
    // or originally-empty input still goes through for error compatibility.
    bool anyCacheHit = false;
    if (BundleStatsCacheMgr::IsCacheEnabled()) {
        for (auto bundleName = bundleNameList.begin(); bundleName != bundleNameList.end();) {
            // The read side shares the write-side productivity caliber
            // (uid == userId): a row is only served for an entry whose main
            // uid the write gate would have admitted.
            auto mainUidIt = mainUidMap.find(*bundleName);
            BundleStatsCacheData cacheData;
            if (mainUidIt != mainUidMap.end()
                && BundleStatsCacheMgr::ShouldWriteCache(mainUidIt->second, userId)
                && BundleStatsCacheMgr::GetCachedData(*bundleName, userId, 0, cacheData)
                && cacheData.bundleStats.size() >= 5
                && std::all_of(cacheData.bundleStats.begin(), cacheData.bundleStats.end(),
                    BundleStatsCacheMgr::IsValidDim)) {
                BundleStorageStats stats;
                stats.bundleName = *bundleName;
                stats.bundleStats = cacheData.bundleStats;
                // The batch path never computes cache size.
                stats.bundleStats[4] = 0;
                bundleStatsList.push_back(stats);
                BundleStatsCacheMgr::RefreshCacheAfterHit(*bundleName, userId, 0);
                bundleName = bundleNameList.erase(bundleName);
                anyCacheHit = true;
                continue;
            }
            ++bundleName;
        }
    }
    // Skip Installd only when cache hits emptied the list.
    ErrCode ret = ERR_OK;
    if (!bundleNameList.empty() || bundleNames.empty() || !anyCacheHit) {
        ret = BatchGetBundleStats(bundleNameList, userId, uidMap, bundleStats);
        if (ret != ERR_OK) {
            APP_LOGE("getStats failed ret: %{public}d", ret);
            return ret;
        }
    }
    if (!bundleStatsList.empty()) {
        bundleStats.insert(bundleStats.end(), bundleStatsList.begin(), bundleStatsList.end());
    }
    for (const auto &name : bundleNameList) {
        GetPreBundleSize(name, bundleStats);
    }
    PopulateCacheAfterBatchMissWithStats(bundleNameList, mainUidMap, userId, bundleStats);
    return ERR_OK;
}

void BundleDataMgr::PopulateCacheAfterBatchMissWithStats(const std::vector<std::string> &bundleNameList,
    const std::unordered_map<std::string, int32_t> &mainUidMap, int32_t userId,
    const std::vector<BundleStorageStats> &bundleStats) const
{
    if (!BundleStatsCacheMgr::IsCacheEnabled()) {
        return;
    }
    for (const auto &name : bundleNameList) {
        auto uidIt = mainUidMap.find(name);
        if (uidIt == mainUidMap.end() ||
            !BundleStatsCacheMgr::ShouldWriteCache(uidIt->second, userId)) {
            continue;
        }
        auto statsIter = std::find_if(bundleStats.begin(), bundleStats.end(),
            [&name](const BundleStorageStats &stats) { return stats.bundleName == name; });
        if (statsIter == bundleStats.end() || statsIter->errCode != ERR_OK
            || statsIter->bundleStats.size() < 5) {
            continue;
        }
        std::vector<int64_t> partialStats = statsIter->bundleStats;
        // index 4 : cache size, never computed by the batch path
        partialStats[4] = -1;
        BundleStatsCacheMgr::PopulateCacheAfterMiss(name, userId, 0, uidIt->second, partialStats);
    }
}

void BundleDataMgr::GetPreBundleSize(const std::string &name, std::vector<BundleStorageStats> &bundleStats) const
{
    auto statsIter = std::find_if(bundleStats.begin(), bundleStats.end(),
        [&name](const BundleStorageStats &stats) { return stats.bundleName == name; });
    if (statsIter == bundleStats.end()) {
        return;
    }
    std::vector<std::string> hapPaths;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        const auto infoItem = bundleInfos_.find(name);
        if (infoItem != bundleInfos_.end() && infoItem->second.IsPreInstallApp() && !bundleStats.empty()) {
            for (const auto &innerModuleInfo : infoItem->second.GetInnerModuleInfos()) {
                if (innerModuleInfo.second.hapPath.find(Constants::BUNDLE_CODE_DIR) == 0) {
                    continue;
                }
                hapPaths.emplace_back(innerModuleInfo.second.hapPath);
            }
        }
    }
    for (const auto &path : hapPaths) {
        statsIter->bundleStats[0] += BundleUtil::GetFileSize(path);
    }
}

void BundleDataMgr::GetBundleModuleNames(const std::string &bundleName,
    std::vector<std::string> &moduleNameList) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("No modules of: %{public}s", bundleName.c_str());
        return;
    }
    infoItem->second.GetModuleNames(moduleNameList);
}

bool BundleDataMgr::GetAllUnisntallBundleUids(const int32_t requestUserId,
    const std::map<std::string, UninstallBundleInfo> &uninstallBundleInfos,
    std::unordered_set<int32_t> &uids) const
{
    for (const auto &info : uninstallBundleInfos) {
        std::string bundleName = info.first;
        if (info.second.userInfos.empty()) {
            continue;
        }
        
        if (info.second.bundleType != BundleType::ATOMIC_SERVICE && info.second.bundleType != BundleType::APP) {
            APP_LOGD("BundleType is invalid: %{public}d, bundname: %{public}s", info.second.bundleType, bundleName.c_str());
            continue;
        }
        
        std::string mainBundle = std::to_string(requestUserId);
        std::string cloneBundle = mainBundle + "_";
        for (const auto& pair : info.second.userInfos) {
            const std::string& key = pair.first;
            if (key == mainBundle || key.find(cloneBundle) == 0) {
                uids.emplace(pair.second.uid);
                APP_LOGI("get uid: %{public}d for app: %{public}s", pair.second.uid,
                    bundleName.c_str());
            }
        }
    }
    return true;
}

void BundleDataMgr::GetAllInstallBundleUids(const int32_t userId, const int32_t requestUserId, int32_t &responseUserId,
    std::unordered_set<int32_t> &uids, std::vector<std::string> &bundleNames) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    responseUserId = userId;
    auto activeUserId = AccountHelper::GetUserIdByCallerType();
    bool isActiveUserId = (activeUserId == userId);
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        std::string bundleName = info.GetBundleName();
        responseUserId = info.GetResponseUserId(requestUserId);
        if (responseUserId == Constants::INVALID_USERID) {
            APP_LOGD("bundle %{public}s is not installed in user %{public}d or 0", bundleName.c_str(), userId);
            continue;
        }
        BundleType type = info.GetApplicationBundleType();
        if (type != BundleType::ATOMIC_SERVICE && type != BundleType::APP) {
            APP_LOGD("BundleType is invalid: %{public}d, bundname: %{public}s", type, bundleName.c_str());
            continue;
        }
        std::vector<int32_t> allAppIndexes = {0};
        if (type == BundleType::APP) {
            std::vector<int32_t> cloneAppIndexes = GetCloneAppIndexesByInnerBundleInfo(info, responseUserId);
            allAppIndexes.insert(allAppIndexes.end(), cloneAppIndexes.begin(), cloneAppIndexes.end());
            std::vector<int32_t> cliAppIndexes = GetCliSandboxAppIndexesByInnerBundleInfo(info, responseUserId);
            allAppIndexes.insert(allAppIndexes.end(), cliAppIndexes.begin(), cliAppIndexes.end());
        }
        for (int32_t appIndex: allAppIndexes) {
            int32_t uid = info.GetUid(responseUserId, appIndex);
            uids.emplace(uid);
        }
        if (isActiveUserId) {
            bundleNames.emplace_back(bundleName);
        }
    }
}

bool BundleDataMgr::GetAllBundleStats(const int32_t userId, std::vector<int64_t> &bundleStats) const
{
    std::unordered_set<int32_t> uids;
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("invalid userid :%{public}d", userId);
        return false;
    }
    CollectAllBundleUids(userId, requestUserId, uids);
    std::vector<int32_t> uidVec(uids.begin(), uids.end());
    uidVec.erase(std::remove_if(uidVec.begin(), uidVec.end(),
        [](int32_t uid) { return uid < 0; }), uidVec.end());
    std::vector<std::string> bundleNamesVec = BuildParallelBundleNames(uidVec, requestUserId);
    int64_t cachedAppDataSize = 0;
    int64_t cachedUserDataSize = 0;
    bool anyCacheHit = false;
    FilterCachedEntriesFromBatch(uidVec, bundleNamesVec, requestUserId,
        cachedAppDataSize, cachedUserDataSize, anyCacheHit);
    if (!AssembleBatchResult(uidVec, bundleNamesVec, requestUserId,
        cachedAppDataSize, cachedUserDataSize, anyCacheHit, bundleStats)) {
        return false;
    }
    if (bundleStats.empty()) {
        APP_LOGE("bundle stats is empty");
        return true;
    }
    return true;
}

void BundleDataMgr::CollectAllBundleUids(int32_t userId, int32_t requestUserId,
    std::unordered_set<int32_t> &uids) const
{
    int32_t responseUserId = -1;
    std::vector<std::string> bundleNames;
    GetAllInstallBundleUids(userId, requestUserId, responseUserId, uids, bundleNames);
    if (!bundleNames.empty()) {
        std::map<std::string, std::set<int32_t>> saUidMap;
        LoadSaUidMap(saUidMap);
        for (const auto &bundleName : bundleNames) {
            auto saUids = GetBindingSAUidsByBundleName(bundleName, saUidMap);
            uids.insert(saUids.begin(), saUids.end());
        }
    }
    std::map<std::string, UninstallBundleInfo> uninstallBundleInfos;
    GetAllUninstallBundleInfo(uninstallBundleInfos);
    GetAllUnisntallBundleUids(requestUserId, uninstallBundleInfos, uids);
}

bool BundleDataMgr::AssembleBatchResult(std::vector<int32_t> &uidVec,
    std::vector<std::string> &bundleNamesVec, int32_t requestUserId,
    int64_t cachedAppDataSize, int64_t cachedUserDataSize, bool anyCacheHit,
    std::vector<int64_t> &bundleStats) const
{
    if (!uidVec.empty()) {
        if (InstalldClient::GetInstance()->GetAllBundleStats(bundleStats, uidVec, bundleNamesVec,
            requestUserId) != ERR_OK) {
            APP_LOGW("GetAllBundleStats failed, userId: %{public}d", requestUserId);
            return false;
        }
        if (bundleStats.size() > 1) {
            bundleStats[0] += cachedAppDataSize;
            bundleStats[1] += cachedUserDataSize;
        }
        PopulateCacheAfterBatchMiss(uidVec, bundleNamesVec, requestUserId);
    } else if (anyCacheHit) {
        // All shared entries hit the cache: construct entirely from cache.
        bundleStats.push_back(cachedAppDataSize);
        bundleStats.push_back(cachedUserDataSize);
        bundleStats.push_back(0);
        bundleStats.push_back(0);
        bundleStats.push_back(0);
    } else {
        return false;
    }
    return true;
}

std::vector<std::string> BundleDataMgr::BuildParallelBundleNames(
    const std::vector<int32_t> &uidVec, int32_t requestUserId) const
{
    std::unordered_map<int32_t, std::string> uidToName;
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        int32_t infoResponseUserId = info.GetResponseUserId(requestUserId);
        if (infoResponseUserId == Constants::INVALID_USERID) {
            continue;
        }
        int32_t mainUid = info.GetUid(infoResponseUserId, 0);
        if (mainUid >= 0) {
            uidToName[mainUid] = info.GetBundleName();
        }
    }
    std::vector<std::string> names;
    for (const auto &uid : uidVec) {
        auto iter = uidToName.find(uid);
        names.push_back(iter != uidToName.end() ? iter->second : "");
    }
    return names;
}

void BundleDataMgr::FilterCachedEntriesFromBatch(std::vector<int32_t> &uidVec,
    std::vector<std::string> &bundleNamesVec, int32_t requestUserId,
    int64_t &cachedAppDataSize, int64_t &cachedUserDataSize, bool &anyCacheHit) const
{
    if (!BundleStatsCacheMgr::IsCacheEnabled() || bundleNamesVec.empty()) {
        return;
    }
    std::vector<int32_t> scanUids;
    std::vector<std::string> scanNames;
    for (size_t i = 0; i < bundleNamesVec.size(); ++i) {
        const std::string &name = bundleNamesVec[i];
        // The read side shares the write-side productivity caliber
        // (uid == userId): a row is only served for an entry whose uid the
        // write gate would have admitted.
        if (!name.empty() && BundleStatsCacheMgr::ShouldWriteCache(uidVec[i], requestUserId)) {
            BundleStatsCacheData cacheData;
            if (BundleStatsCacheMgr::GetCachedData(name, requestUserId, 0, cacheData)
                && cacheData.bundleStats.size() > 1
                && BundleStatsCacheMgr::IsValidDim(cacheData.bundleStats[0])
                && BundleStatsCacheMgr::IsValidDim(cacheData.bundleStats[1])) {
                cachedAppDataSize += cacheData.bundleStats[0];
                cachedUserDataSize += cacheData.bundleStats[1];
                anyCacheHit = true;
                BundleStatsCacheMgr::RefreshCacheAfterHit(name, requestUserId, 0);
                continue;
            }
        }
        scanUids.push_back(uidVec[i]);
        scanNames.push_back(bundleNamesVec[i]);
    }
    uidVec = std::move(scanUids);
    bundleNamesVec = std::move(scanNames);
}

void BundleDataMgr::PopulateCacheAfterBatchMiss(const std::vector<int32_t> &uidVec,
    const std::vector<std::string> &bundleNamesVec, int32_t requestUserId) const
{
    if (!BundleStatsCacheMgr::IsCacheEnabled()) {
        return;
    }
    for (size_t index = 0; index < bundleNamesVec.size(); ++index) {
        if (bundleNamesVec[index].empty()
            || !BundleStatsCacheMgr::ShouldWriteCache(uidVec[index], requestUserId)) {
            continue;
        }
        BundleStatsCacheMgr::RefreshCacheAfterHit(bundleNamesVec[index], requestUserId, 0);
    }
}

#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
int64_t BundleDataMgr::GetBundleSpaceSize(const std::string &bundleName) const
{
    return GetBundleSpaceSize(bundleName, AccountHelper::GetUserIdByCallerType());
}

int64_t BundleDataMgr::GetBundleSpaceSize(const std::string &bundleName, int32_t userId) const
{
    int64_t spaceSize = 0;
    int64_t bundleDataSize = 0;
    int64_t localBundleDataSize = 0;
    if (userId != Constants::ALL_USERID) {
        std::vector<int64_t> bundleStats;
        if (!GetBundleStats(bundleName, userId, bundleStats) || bundleStats.empty()) {
            APP_LOGW("GetBundleStats: bundleName: %{public}s failed", bundleName.c_str());
            return spaceSize;
        }

        bundleDataSize = bundleStats[0];
        localBundleDataSize = bundleStats[1];
        spaceSize = bundleDataSize + localBundleDataSize;
        return spaceSize;
    }

    for (const auto &iterUserId : GetAllUser()) {
        std::vector<int64_t> bundleStats;
        if (!GetBundleStats(bundleName, iterUserId, bundleStats) || bundleStats.empty()) {
            APP_LOGW("GetBundleStats: bundleName: %{public}s failed", bundleName.c_str());
            continue;
        }

        bundleDataSize = bundleStats[0];
        localBundleDataSize = bundleStats[1];
        if (spaceSize == 0) {
            spaceSize = bundleDataSize + localBundleDataSize;
        } else {
            spaceSize += localBundleDataSize;
        }
    }

    return spaceSize;
}

int64_t BundleDataMgr::GetAllFreeInstallBundleSpaceSize() const
{
    int64_t allSize = 0;
    std::map<std::string, std::vector<std::string>> freeInstallModules;
    if (!GetFreeInstallModules(freeInstallModules)) {
        APP_LOGW("no removable bundles");
        return allSize;
    }

    for (const auto &iter : freeInstallModules) {
        APP_LOGD("%{public}s is freeInstall bundle", iter.first.c_str());
        allSize += GetBundleSpaceSize(iter.first, Constants::ALL_USERID);
    }

    APP_LOGI("All freeInstall app size:%{public}" PRId64, allSize);
    return allSize;
}

bool BundleDataMgr::GetFreeInstallModules(
    std::map<std::string, std::vector<std::string>> &freeInstallModules) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ is data is empty");
        return false;
    }

    for (const auto &iter : bundleInfos_) {
        std::vector<std::string> modules;
        if (!iter.second.GetFreeInstallModules(modules)) {
            continue;
        }

        freeInstallModules.emplace(iter.first, modules);
    }

    return !freeInstallModules.empty();
}
#endif

bool BundleDataMgr::GetBundlesForUid(const int uid, std::vector<std::string> &bundleNames) const
{
    int32_t appIndex = 0;
    std::string bundleName;
    ErrCode ret = GetBundleNameAndIndex(uid, bundleName, appIndex);
    if (ret != ERR_OK) {
        APP_LOGW("uid: %{public}d invalid!", uid);
        return false;
    }
    bundleNames.emplace_back(bundleName);
    return true;
}

ErrCode BundleDataMgr::GetNameForUid(const int uid, std::string &name) const
{
    int32_t appIndex = 0;
    ErrCode ret = GetBundleNameAndIndex(uid, name, appIndex);
    if (ret != ERR_OK) {
        APP_LOGD("uid(%{public}d) invalid", uid);
        return ret;
    }
    APP_LOGD("GetBundleNameForUid, uid %{public}d, bundleName %{public}s, appIndex %{public}d",
        uid, name.c_str(), appIndex);
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAppIdentifierAndAppIndex(const uint32_t accessTokenId,
    std::string &appIdentifier, int32_t &appIndex)
{
    Security::AccessToken::HapTokenInfo tokenInfo;
    if (Security::AccessToken::AccessTokenKit::GetHapTokenInfo(accessTokenId, tokenInfo) != ERR_OK) {
        APP_LOGE("accessTokenId %{public}d not exist", accessTokenId);
        return ERR_BUNDLE_MANAGER_ACCESS_TOKENID_NOT_EXIST;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const auto infoItem = bundleInfos_.find(tokenInfo.bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGE("bundleName %{public}s not exist", tokenInfo.bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    const InnerBundleInfo &innerBundleInfo = infoItem->second;
    appIdentifier = innerBundleInfo.GetAppIdentifier();
    appIndex = tokenInfo.instIndex;
    return ERR_OK;
}

ErrCode BundleDataMgr::GetInnerBundleInfoWithSandboxByUid(const int uid, InnerBundleInfo &innerBundleInfo) const
{
    ErrCode ret = GetInnerBundleInfoByUid(uid, innerBundleInfo);
    if (ret != ERR_OK) {
        APP_LOGD("get innerBundleInfo from bundleInfo_ by uid failed");
        if (sandboxAppHelper_ == nullptr) {
            APP_LOGW("sandboxAppHelper_ is nullptr");
            return ERR_BUNDLE_MANAGER_INVALID_UID;
        }
        if (sandboxAppHelper_->GetInnerBundleInfoByUid(uid, innerBundleInfo) != ERR_OK) {
            APP_LOGE("Call GetInnerBundleInfoByUid failed");
            return ERR_BUNDLE_MANAGER_INVALID_UID;
        }
    }
    return ERR_OK;
}

bool BundleDataMgr::GetBundleGids(const std::string &bundleName, std::vector<int> &gids) const
{
    int32_t requestUserId = GetUserId();
    InnerBundleUserInfo innerBundleUserInfo;
    if (!GetInnerBundleUserInfoByUserId(bundleName, requestUserId, innerBundleUserInfo)) {
        APP_LOGW("the user(%{public}d) is not exists in bundleName(%{public}s) ",
            requestUserId, bundleName.c_str());
        return false;
    }
    gids = innerBundleUserInfo.gids;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    if (innerBundleUserInfo.bundleUserInfo.enabled) {
        return true;
    }
    for (const auto &cloneItem : innerBundleUserInfo.cloneInfos) {
        if (cloneItem.second.enabled) {
            gids = cloneItem.second.gids;
            LOG_NOFUNC_D(BMS_TAG_QUERY, "GetBundleGids clone enable -> use gids, appIndex:%{public}d, "
                "bundleName:%{public}s", cloneItem.second.appIndex, bundleName.c_str());
            return true;
        }
    }
#endif
    return true;
}

bool BundleDataMgr::GetBundleGidsByUid(
    const std::string &bundleName, const int &uid, std::vector<int> &gids) const
{
    return true;
}

bool BundleDataMgr::QueryKeepAliveBundleInfos(std::vector<BundleInfo> &bundleInfos) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty");
        return false;
    }

    int32_t requestUserId = GetUserId();
    for (const auto &info : bundleInfos_) {
        if (info.second.IsDisabled()) {
            APP_LOGD("app %{public}s is disabled", info.second.GetBundleName().c_str());
            continue;
        }
        if (info.second.GetIsKeepAlive()) {
            BundleInfo bundleInfo;
            int32_t responseUserId = info.second.GetResponseUserId(requestUserId);
            info.second.GetBundleInfo(BundleFlag::GET_BUNDLE_WITH_ABILITIES, bundleInfo, responseUserId);
            if (bundleInfo.name == "") {
                continue;
            }
            bundleInfos.emplace_back(bundleInfo);
        }
    }
    return !(bundleInfos.empty());
}

ErrCode BundleDataMgr::GetAbilityLabel(const std::string &bundleName, const std::string &moduleName,
    const std::string &abilityName, std::string &label) const
{
#ifdef GLOBAL_RESMGR_ENABLE
    AbilityInfo abilityInfo;
    int32_t responseUserId = -1;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        int32_t requestUserId = GetUserId();
        if (requestUserId == Constants::INVALID_USERID) {
            return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
        }
        const InnerBundleInfo *innerBundleInfo = nullptr;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        ErrCode ret =
            GetInnerBundleInfoForClone(bundleName, BundleFlag::GET_BUNDLE_DEFAULT, innerBundleInfo, requestUserId);
#else
        ErrCode ret =
            GetInnerBundleInfoWithFlagsV9(bundleName, BundleFlag::GET_BUNDLE_DEFAULT, innerBundleInfo, requestUserId);
#endif
        if (ret != ERR_OK) {
            return ret;
        }
        if (!innerBundleInfo) {
            LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetAbilityLabel is null.");
            return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
        }
        
        ret = FindAbilityInfoInBundleInfo(*innerBundleInfo, moduleName, abilityName, abilityInfo);
        if (ret != ERR_OK) {
            APP_LOGE("Find ability failed. bundleName: %{public}s, moduleName: %{public}s, abilityName: %{public}s",
                bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
            return ret;
        }
        responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
        bool isEnable = false;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        int32_t queryAppIndex = Constants::MAIN_APP_INDEX;
        int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(*innerBundleInfo, responseUserId);
        if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
            LOG_NOFUNC_W(BMS_TAG_QUERY, "car mode: maybe all apps are disabled, bundleName:%{public}s",
                bundleName.c_str());
            return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
        }
        queryAppIndex = enableAppIndex;
        LOG_NOFUNC_D(BMS_TAG_QUERY, "car mode: use appIndex:%{public}d, bundleName:%{public}s",
            queryAppIndex, bundleName.c_str());
        ret = innerBundleInfo->IsAbilityEnabledV9(abilityInfo, responseUserId, isEnable, queryAppIndex);
#else
        ret = innerBundleInfo->IsAbilityEnabledV9(abilityInfo, responseUserId, isEnable);
#endif
        if (ret != ERR_OK) {
            return ret;
        }
        if (!isEnable) {
            APP_LOGW("%{public}s ability disabled: %{public}s", bundleName.c_str(), abilityName.c_str());
            return ERR_BUNDLE_MANAGER_ABILITY_DISABLED;
        }
    }
    if (abilityInfo.labelId == 0) {
        label = abilityInfo.label;
        return ERR_OK;
    }
    std::shared_ptr<OHOS::Global::Resource::ResourceManager> resourceManager =
        GetResourceManager(bundleName, abilityInfo.moduleName, responseUserId);
    if (resourceManager == nullptr) {
        APP_LOGW("InitResourceManager failed");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto state = resourceManager->GetStringById(static_cast<uint32_t>(abilityInfo.labelId), label);
    if (state != OHOS::Global::Resource::RState::SUCCESS) {
        APP_LOGW("ResourceManager GetStringById failed");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return ERR_OK;
#else
    APP_LOGW("GLOBAL_RES_MGR_ENABLE is false");
    return ERR_BUNDLE_MANAGER_GLOBAL_RES_MGR_ENABLE_DISABLED;
#endif
}

ErrCode BundleDataMgr::GetHapModuleInfo(
    const AbilityInfo &abilityInfo, HapModuleInfo &hapModuleInfo, int32_t userId) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    APP_LOGD("GetHapModuleInfo bundleName: %{public}s", abilityInfo.bundleName.c_str());
    auto infoItem = bundleInfos_.find(abilityInfo.bundleName);
    if (infoItem == bundleInfos_.end()) {
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    const InnerBundleInfo &innerBundleInfo = infoItem->second;
    if (innerBundleInfo.IsDisabled()) {
        APP_LOGW("app %{public}s is disabled", innerBundleInfo.GetBundleName().c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_DISABLED;
    }

    int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    int32_t queryAppIndex = Constants::MAIN_APP_INDEX;
    int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(innerBundleInfo, responseUserId);
    if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
        LOG_NOFUNC_W(BMS_TAG_QUERY, "car mode: maybe all apps are disabled, bundleName:%{public}s",
            abilityInfo.bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_DISABLED;
    }
    queryAppIndex = enableAppIndex;
    LOG_NOFUNC_D(BMS_TAG_QUERY, "car mode: use appIndex:%{public}d, bundleName:%{public}s",
        queryAppIndex, abilityInfo.bundleName.c_str());
    auto module = innerBundleInfo.FindHapModuleInfo(abilityInfo.package, responseUserId, queryAppIndex);
#else
    auto module = innerBundleInfo.FindHapModuleInfo(abilityInfo.package, responseUserId);
#endif
    if (!module) {
        APP_LOGW("can not find module %{public}s, bundleName:%{public}s", abilityInfo.package.c_str(),
            abilityInfo.bundleName.c_str());
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    hapModuleInfo = std::move(*module);
    return ERR_OK;
}

ErrCode BundleDataMgr::GetLaunchWantForBundle(
    const std::string &bundleName, Want &want, int32_t userId) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo *innerBundleInfo = nullptr;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    ErrCode ret = GetInnerBundleInfoForClone(
        bundleName, BundleFlag::GET_BUNDLE_DEFAULT, innerBundleInfo, userId);
#else
    ErrCode ret = GetInnerBundleInfoWithFlagsV9(
        bundleName, BundleFlag::GET_BUNDLE_DEFAULT, innerBundleInfo, userId);
#endif
    if (ret != ERR_OK) {
        APP_LOGD("GetInnerBundleInfoWithFlagsV9 failed, bundleName:%{public}s", bundleName.c_str());
        return ret;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetLaunchWantForBundle is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
    int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(*innerBundleInfo, responseUserId);
    if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
        LOG_NOFUNC_W(BMS_TAG_QUERY, "GetLaunchWantForBundle clone enable -> enable all clone apps disabled, "
            "bundleName:%{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
    }
    want.SetParam(Constants::APP_INDEX, enableAppIndex);
    LOG_NOFUNC_D(BMS_TAG_QUERY, "GetLaunchWantForBundle clone enable -> use appIndex:%{public}d, bundleName:%{public}s",
        enableAppIndex, bundleName.c_str());
#endif // BMS_ENABLE_CLONE_FOR_ACCOUNT
    std::string mainAbility = innerBundleInfo->GetMainAbility();
    if (mainAbility.empty()) {
        APP_LOGW("no main ability in the bundle %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    want.SetElementName("", bundleName, mainAbility);
    want.SetAction(Constants::ACTION_HOME);
    want.AddEntity(Constants::ENTITY_HOME);
    return ERR_OK;
}

ErrCode BundleDataMgr::GetLaunchWantForBundleSync(
    const std::string &bundleName, Want &want, int32_t userId) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo *innerBundleInfo = nullptr;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    ErrCode ret = GetInnerBundleInfoForClone(
        bundleName, BundleFlag::GET_BUNDLE_DEFAULT, innerBundleInfo, userId);
#else
    ErrCode ret = GetInnerBundleInfoWithFlagsV9(
        bundleName, BundleFlag::GET_BUNDLE_DEFAULT, innerBundleInfo, userId);
#endif
    if (ret != ERR_OK) {
        APP_LOGD("GetInnerBundleInfoWithFlagsV9 failed, bundleName:%{public}s", bundleName.c_str());
        return ret;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetLaunchWantForBundle is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
    int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(*innerBundleInfo, responseUserId);
    if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
        LOG_NOFUNC_W(BMS_TAG_QUERY, "GetLaunchWantForBundleSync clone enable -> enable all clone apps disabled, "
            "bundleName:%{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
    }
    want.SetParam(Constants::APP_INDEX, enableAppIndex);
    LOG_NOFUNC_D(BMS_TAG_QUERY, "GetLaunchWantForBundleSync clone enable -> use appIndex:%{public}d, "
        "bundleName:%{public}s", enableAppIndex, bundleName.c_str());
#endif // BMS_ENABLE_CLONE_FOR_ACCOUNT

    std::string mainAbility = innerBundleInfo->GetMainAbility();
    if (mainAbility.empty()) {
        APP_LOGW("no main ability in the bundle %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    want.SetElementName("", bundleName, mainAbility);
    SetLaunchWantActionAndEntity(innerBundleInfo, want);
    return ERR_OK;
}

void BundleDataMgr::SetLaunchWantActionAndEntity(
    const InnerBundleInfo *innerBundleInfo, Want &want) const
{
    auto entryActionMatcher = [](const std::string &action) {
        return action == Constants::ACTION_HOME || action == Constants::WANT_ACTION_HOME;
    };
    
    const auto &infos = innerBundleInfo->GetInnerAbilityInfos();
    const std::string &key = innerBundleInfo->GetEntryAbilityKey();
    auto abilityIt = infos.find(key);
    if (abilityIt == infos.end()) {
        want.SetAction(Constants::ACTION_HOME);
        want.AddEntity(Constants::ENTITY_HOME);
        return;
    }
    std::vector<Skill> mergedBuffer;
    auto &skills = innerBundleInfo->GetMergedSkills(key, abilityIt->second.skills, mergedBuffer);
    for (const auto &skill : skills) {
        auto actionIt = std::find_if(skill.actions.begin(), skill.actions.end(),
            entryActionMatcher);
        if (actionIt == skill.actions.end()) {
            continue;
        }
        auto entityIt = std::find(skill.entities.begin(), skill.entities.end(),
            Constants::ENTITY_HOME);
        if (entityIt == skill.entities.end()) {
            continue;
        }
        want.SetAction(*actionIt);
        want.AddEntity(*entityIt);
        return;
    }
    want.SetAction(Constants::ACTION_HOME);
    want.AddEntity(Constants::ENTITY_HOME);
}

bool BundleDataMgr::CheckIsSystemAppByUid(const int uid) const
{
    // If the value of uid is 0 (ROOT_UID) or 1000 (BMS_UID),
    // the uid should be the system uid.
    if (uid == Constants::ROOT_UID || uid == ServiceConstants::BMS_UID) {
        return true;
    }
    int32_t appIndex = 0;
    std::string bundleName;
    ErrCode ret = GetBundleNameAndIndex(uid, bundleName, appIndex);
    if (ret != ERR_OK) {
        APP_LOGW("uid: %{public}d invalid!", uid);
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;
    if (GetInnerBundleInfoNoLock(bundleName, uid, appIndex, innerBundleInfo) != ERR_OK) {
        APP_LOGE("get innerBundleInfo by uid :%{public}d failed", uid);
        return false;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by CheckIsSystemAppByUid is null.");
        return false;
    }

    return innerBundleInfo->IsSystemApp();
}

void BundleDataMgr::InitStateTransferMap()
{
    transferStates_.emplace(InstallState::INSTALL_SUCCESS, InstallState::INSTALL_START);
    transferStates_.emplace(InstallState::INSTALL_FAIL, InstallState::INSTALL_START);
    transferStates_.emplace(InstallState::UNINSTALL_START, InstallState::INSTALL_SUCCESS);
    transferStates_.emplace(InstallState::UNINSTALL_START, InstallState::INSTALL_START);
    transferStates_.emplace(InstallState::UNINSTALL_START, InstallState::UPDATING_SUCCESS);
    transferStates_.emplace(InstallState::UNINSTALL_FAIL, InstallState::UNINSTALL_START);
    transferStates_.emplace(InstallState::UNINSTALL_START, InstallState::UNINSTALL_START);
    transferStates_.emplace(InstallState::UNINSTALL_SUCCESS, InstallState::UNINSTALL_START);
    transferStates_.emplace(InstallState::UPDATING_START, InstallState::INSTALL_SUCCESS);
    transferStates_.emplace(InstallState::UPDATING_SUCCESS, InstallState::UPDATING_START);
    transferStates_.emplace(InstallState::UPDATING_FAIL, InstallState::UPDATING_START);
    transferStates_.emplace(InstallState::UPDATING_FAIL, InstallState::INSTALL_START);
    transferStates_.emplace(InstallState::UPDATING_START, InstallState::INSTALL_START);
    transferStates_.emplace(InstallState::INSTALL_SUCCESS, InstallState::UPDATING_START);
    transferStates_.emplace(InstallState::INSTALL_SUCCESS, InstallState::UPDATING_SUCCESS);
    transferStates_.emplace(InstallState::INSTALL_SUCCESS, InstallState::UNINSTALL_START);
    transferStates_.emplace(InstallState::UPDATING_START, InstallState::UPDATING_SUCCESS);
    transferStates_.emplace(InstallState::ROLL_BACK, InstallState::UPDATING_START);
    transferStates_.emplace(InstallState::ROLL_BACK, InstallState::UPDATING_SUCCESS);
    transferStates_.emplace(InstallState::UPDATING_FAIL, InstallState::UPDATING_SUCCESS);
    transferStates_.emplace(InstallState::INSTALL_SUCCESS, InstallState::ROLL_BACK);
    transferStates_.emplace(InstallState::UNINSTALL_START, InstallState::USER_CHANGE);
    transferStates_.emplace(InstallState::UPDATING_START, InstallState::USER_CHANGE);
    transferStates_.emplace(InstallState::INSTALL_SUCCESS, InstallState::USER_CHANGE);
    transferStates_.emplace(InstallState::UPDATING_SUCCESS, InstallState::USER_CHANGE);
    transferStates_.emplace(InstallState::USER_CHANGE, InstallState::INSTALL_SUCCESS);
    transferStates_.emplace(InstallState::USER_CHANGE, InstallState::UPDATING_SUCCESS);
    transferStates_.emplace(InstallState::USER_CHANGE, InstallState::UPDATING_START);
}

bool BundleDataMgr::IsDeleteDataState(const InstallState state) const
{
    return (state == InstallState::INSTALL_FAIL || state == InstallState::UNINSTALL_FAIL ||
            state == InstallState::UNINSTALL_SUCCESS || state == InstallState::UPDATING_FAIL);
}

bool BundleDataMgr::IsDisableState(const InstallState state) const
{
    if (state == InstallState::UPDATING_START || state == InstallState::UNINSTALL_START) {
        return true;
    }
    return false;
}

void BundleDataMgr::DeleteBundleInfo(const std::string &bundleName, const InstallState state, const bool isKeepData)
{
    if (InstallState::INSTALL_FAIL == state) {
        APP_LOGW("del fail, bundle:%{public}s has no installed info", bundleName.c_str());
        return;
    }

    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("create infoItem fail, bundleName:%{public}s", bundleName.c_str());
        return;
    }
#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
    // remove external overlay bundle info and connection
    RemoveOverlayInfoAndConnection(infoItem->second, bundleName);
#endif
    APP_LOGI("del bundle name:%{public}s", bundleName.c_str());
    const InnerBundleInfo &innerBundleInfo = infoItem->second;
    if (!isKeepData) {
        RecycleUidAndGid(innerBundleInfo);
    }
    bool ret = dataStorage_->DeleteStorageBundleInfo(innerBundleInfo);
    if (!ret) {
        APP_LOGW("delete storage error name:%{public}s", bundleName.c_str());
    }
    bundleInfos_.erase(bundleName);
    // Clean up the stats cache on uninstall regardless of keepdata.
    BundleStatsCacheMgr::OnBundleUninstalled(bundleName);
    if (DeleteShortcutEnabledInfo(bundleName) != ERR_OK) {
        APP_LOGW("DeleteShortcutEnabledInfo failed, bundleName: %{public}s", bundleName.c_str());
    }
    std::lock_guard<std::mutex> hspLock(hspBundleNameMutex_);
    if (appServiceHspBundleName_.find(bundleName) != appServiceHspBundleName_.end()) {
        appServiceHspBundleName_.erase(bundleName);
    }
    if (!isKeepData) {
        ErrCode deleteDesktopRes = DeleteDesktopShortcutInfo(bundleName);
        EventReport::SendDesktopShortcutEvent(DesktopShortcutOperation::DELETE, Constants::ALL_USERID, bundleName,
            0, Constants::EMPTY_STRING, IPCSkeleton::GetCallingUid(), deleteDesktopRes);
    }
}

void BundleDataMgr::DeleteUserBundleInfo(const int32_t recordUserId, const std::string &bundleName,
    const InstallState state, const bool isKeepData)
{
    if (InstallState::INSTALL_FAIL == state) {
        APP_LOGW("del fail, user record:%{public}s has no installed info", bundleName.c_str());
        return;
    }
    // The 0 user is outside the isolate domain and negatives are invalid;
    // no layer could ever contain such a record (the load side skips those rows).
    if (recordUserId <= 0) {
        APP_LOGW("del user record fail, invalid recordUserId:%{public}d", recordUserId);
        return;
    }
    auto userItem = userBundleInfos_.find(recordUserId);
    if (userItem == userBundleInfos_.end()) {
        APP_LOGW("create userItem fail, recordUserId:%{public}d", recordUserId);
        return;
    }
    auto infoItem = userItem->second.find(bundleName);
    if (infoItem == userItem->second.end()) {
        APP_LOGW("create infoItem fail, recordUserId:%{public}d bundleName:%{public}s",
            recordUserId, bundleName.c_str());
        return;
    }
#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
    // remove external overlay bundle info and connection (layer-scoped)
    RemoveOverlayInfoAndConnection(infoItem->second, bundleName);
#endif
    // Identity trace for the isolated delete (record lifecycle end), mirroring
    // the "add user record" log on the install side.
    APP_LOGI("del user record, recordUserId:%{public}d bundle name:%{public}s",
        recordUserId, bundleName.c_str());
    const InnerBundleInfo &innerBundleInfo = infoItem->second;
    if (!isKeepData) {
        RecycleUidAndGid(innerBundleInfo);
    }
    bool ret = dataStorage_->DeleteStorageBundleInfo(innerBundleInfo);
    if (!ret) {
        APP_LOGW("delete storage error recordUserId:%{public}d name:%{public}s",
            recordUserId, bundleName.c_str());
    }
    userItem->second.erase(infoItem);
    if (userItem->second.empty()) {
        // Never leave a materialized empty per-owner entry behind (the add path
        // only materializes an entry at its first record).
        userBundleInfos_.erase(userItem);
    }
    // The HSP reverse set is a bare-bundleName set (an isolated record
    // contributes its bare name on load), so the bare name erases it.
    // Stats/shortcut/desktop cleanups stay shared-layer scoped for now: their
    // per-user semantics for isolated records arrive with the install matrix.
    std::lock_guard<std::mutex> hspLock(hspBundleNameMutex_);
    if (appServiceHspBundleName_.find(bundleName) != appServiceHspBundleName_.end()) {
        appServiceHspBundleName_.erase(bundleName);
    }
}

bool BundleDataMgr::GetInnerBundleInfoWithFlags(const std::string &bundleName,
    const int32_t flags, int32_t userId, int32_t appIndex) const
{
    if (bundleName.empty()) {
        return false;
    }
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return false;
    }

    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty");
        return false;
    }
    APP_LOGD("GetInnerBundleInfoWithFlags: %{public}s", bundleName.c_str());
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        LOG_NOFUNC_W(BMS_TAG_COMMON, "bundle not exist -n %{public}s -u %{public}d -i %{public}d -f %{public}d",
            bundleName.c_str(), userId, appIndex, flags);
        return false;
    }
    const InnerBundleInfo &innerBundleInfo = item->second;
    if (innerBundleInfo.IsDisabled()) {
        LOG_NOFUNC_E(BMS_TAG_COMMON, "bundle disabled -n %{public}s -u %{public}d -i %{public}d -f %{public}d",
            bundleName.c_str(), userId, appIndex, flags);
        return false;
    }
    int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
    if (appIndex == 0) {
        if (!(static_cast<uint32_t>(flags) & GET_APPLICATION_INFO_WITH_DISABLE)
            && !innerBundleInfo.GetApplicationEnabled(responseUserId)) {
            LOG_NOFUNC_W(BMS_TAG_COMMON, "not found -n %{public}s -u %{public}d"
                " -i %{public}d -f %{public}d", bundleName.c_str(), responseUserId, appIndex, flags);
            return false;
        }
    } else if (appIndex > 0 && appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX) {
        bool isEnabled = false;
        ErrCode ret = innerBundleInfo.GetApplicationEnabledV9(responseUserId, isEnabled, appIndex);
        if (ret != ERR_OK) {
            LOG_NOFUNC_W(BMS_TAG_COMMON, "bundle %{public}s not install in user %{public}d -i %{public}d",
                bundleName.c_str(), responseUserId, appIndex);
            return false;
        }
        if (!(static_cast<uint32_t>(flags) & GET_APPLICATION_INFO_WITH_DISABLE) && !isEnabled) {
            LOG_NOFUNC_W(BMS_TAG_COMMON, "set enabled false -n %{public}s -u %{public}d -i %{public}d -f %{public}d",
                bundleName.c_str(), responseUserId, appIndex, flags);
            return false;
        }
    } else {
        return false;
    }
    return true;
}

bool BundleDataMgr::GetInnerBundleInfoWithFlags(const std::string &bundleName,
    const int32_t flags, const InnerBundleInfo *&info, int32_t userId, int32_t appIndex) const
{
    bool res = GetInnerBundleInfoWithFlags(bundleName, flags, userId, appIndex);
    if (!res) {
        return false;
    }
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW_NOFUNC("%{public}s not find", bundleName.c_str());
        return false;
    }
    info = &(item->second);
    return true;
}

bool BundleDataMgr::GetInnerBundleInfoWithBundleFlagsAndLock(const std::string &bundleName,
    const int32_t flags, InnerBundleInfo& info, int32_t userId) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    if (ERR_OK != GetInnerBundleInfoForClone(bundleName, flags, innerBundleInfo, userId)) {
        LOG_D(BMS_TAG_QUERY, "GetApplicationInfo failed, bundleName:%{public}s", bundleName.c_str());
        return false;
    }
    if (!(static_cast<uint32_t>(flags) &
          static_cast<uint32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE))) {
        int32_t requestUserId = GetUserId(userId);
        int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
        int enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(*innerBundleInfo, responseUserId);
        if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
            LOG_NOFUNC_W(
                BMS_TAG_QUERY, "car mode: maybe all apps are disabled, bundleName:%{public}s", bundleName.c_str());
            return false;
        }
        LOG_NOFUNC_D(BMS_TAG_QUERY, "car mode:bundleName:%{public}s", bundleName.c_str());
    }
#else
    bool res = GetInnerBundleInfoWithFlags(bundleName, flags, innerBundleInfo, userId);
    if (!res) {
        APP_LOGD("GetInnerBundleInfoWithBundleFlagsAndLock: bundleName %{public}s not find", bundleName.c_str());
        return res;
    }
#endif
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetInnerBundleInfoWithBundleFlagsAndLock is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    info = *innerBundleInfo;
    return true;
}

ErrCode BundleDataMgr::GetInnerBundleInfoWithFlagsV9(const std::string &bundleName,
    const int32_t flags, const InnerBundleInfo *&info, int32_t userId, int32_t appIndex) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    if (bundleInfos_.empty()) {
        APP_LOGD("bundleInfos_ data is empty");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    APP_LOGD(
        "GetInnerBundleInfoWithFlagsV9:bundleName:%{public}s,flags:%{public}d,userId:%{public}d,appIndex:%{public}d",
        bundleName.c_str(), flags, userId, appIndex);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        LOG_NOFUNC_W(BMS_TAG_COMMON, "bundle not exist -n %{public}s -u %{public}d -i %{public}d -f %{public}d",
            bundleName.c_str(), userId, appIndex, flags);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &innerBundleInfo = item->second;
    if (innerBundleInfo.IsDisabled()) {
        LOG_NOFUNC_E(BMS_TAG_COMMON, "bundle disabled -n %{public}s -u %{public}d -i %{public}d -f %{public}d",
            bundleName.c_str(), userId, appIndex, flags);
        return ERR_BUNDLE_MANAGER_BUNDLE_DISABLED;
    }

    int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
    bool isEnabled = false;
    auto ret = innerBundleInfo.GetApplicationEnabledV9(responseUserId, isEnabled, appIndex);
    if (ret != ERR_OK) {
        LOG_NOFUNC_W(BMS_TAG_COMMON, "bundle %{public}s not install in user %{public}d -i %{public}d",
            bundleName.c_str(), responseUserId, appIndex);
        return ret;
    }
    if (!(static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_DISABLE))
        && !isEnabled) {
        LOG_NOFUNC_W(BMS_TAG_COMMON, "set enabled false -n %{public}s -u %{public}d -i %{public}d -f %{public}d",
            bundleName.c_str(), responseUserId, appIndex, flags);
        return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
    }
    info = &innerBundleInfo;
    return ERR_OK;
}

ErrCode BundleDataMgr::GetInnerBundleInfoWithBundleFlagsV9(const std::string &bundleName,
    const int32_t flags, const InnerBundleInfo *&info, int32_t userId, int32_t appIndex) const
{
    if (bundleName.empty()) {
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty, bundleName: %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    APP_LOGD("GetInnerBundleInfoWithFlagsV9: %{public}s", bundleName.c_str());
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW_NOFUNC("%{public}s not find", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &innerBundleInfo = item->second;
    if (innerBundleInfo.IsDisabled()) {
        APP_LOGW("bundleName: %{public}s status is disabled", innerBundleInfo.GetBundleName().c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_DISABLED;
    }

    int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
    bool isEnabled = false;
    auto ret = innerBundleInfo.GetApplicationEnabledV9(responseUserId, isEnabled, appIndex);
    if (ret != ERR_OK) {
        return ret;
    }
    if (!(static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE))
        && !isEnabled) {
        APP_LOGW("bundleName: %{public}s is disabled", innerBundleInfo.GetBundleName().c_str());
        return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
    }
    info = &innerBundleInfo;
    return ERR_OK;
}

ErrCode BundleDataMgr::GetMetadataByBundleName(const std::string &bundleName,
    std::vector<ModuleMetadata> &metadataInfos, int32_t userId) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty, bundleName: %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW_NOFUNC("%{public}s not find", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &innerBundleInfo = item->second;
    if (innerBundleInfo.IsDisabled()) {
        APP_LOGW("bundleName: %{public}s status is disabled", innerBundleInfo.GetBundleName().c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_DISABLED;
    }
    if (innerBundleInfo.GetApplicationBundleType() != BundleType::SHARED &&
        innerBundleInfo.GetApplicationBundleType() != BundleType::APP_SERVICE_FWK &&
        !innerBundleInfo.HasInnerBundleUserInfo(userId)) {
        APP_LOGW("bundleName: %{public}s not installed for userId: %{public}d", bundleName.c_str(), userId);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    innerBundleInfo.GetMetadataByBundleName(metadataInfos);
    return ERR_OK;
}

#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
ErrCode BundleDataMgr::GetInnerBundleInfoForClone(const std::string &bundleName, const int32_t flags,
        const InnerBundleInfo *&info, int32_t userId, int32_t appIndex) const
{
    if (bundleName.empty()) {
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty, bundleName: %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    APP_LOGD("GetInnerBundleInfoForClone: %{public}s", bundleName.c_str());
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW_NOFUNC("%{public}s not find", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &innerBundleInfo = item->second;
    if (innerBundleInfo.IsDisabled()) {
        APP_LOGW("bundleName: %{public}s status is disabled", innerBundleInfo.GetBundleName().c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_DISABLED;
    }
    int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
    bool isEnabled = false;
    auto ret = innerBundleInfo.GetApplicationEnabledV9(responseUserId, isEnabled, appIndex);
    if (ret != ERR_OK) {
        return ret;
    }
    if (appIndex != Constants::MAIN_APP_INDEX &&
        (appIndex <= Constants::MAIN_APP_INDEX || appIndex > Constants::INITIAL_SANDBOX_APP_INDEX) &&
        !(innerBundleInfo.IsDualModeCloneApp() &&
          appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX)) {
        LOG_NOFUNC_W(BMS_TAG_COMMON, "appIndex out of range -n %{public}s -u %{public}d -i %{public}d",
            bundleName.c_str(), requestUserId, appIndex);
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }
    info = &innerBundleInfo;
    return ERR_OK;
}
#endif

bool BundleDataMgr::DisableBundle(const std::string &bundleName)
{
    APP_LOGD("DisableBundle %{public}s", bundleName.c_str());
    if (bundleName.empty()) {
        APP_LOGW("bundleName empty");
        return false;
    }

    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return false;
    }
    infoItem->second.SetBundleStatus(InnerBundleInfo::BundleStatus::DISABLED);
    return true;
}

bool BundleDataMgr::EnableBundle(const std::string &bundleName)
{
    APP_LOGD("EnableBundle %{public}s", bundleName.c_str());
    if (bundleName.empty()) {
        APP_LOGW("bundleName empty");
        return false;
    }

    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return false;
    }
    infoItem->second.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    return true;
}

ErrCode BundleDataMgr::IsDebuggableApplication(const std::string &bundleName, bool &isDebuggable) const
{
    APP_LOGD("IsDebuggableApplication %{public}s", bundleName.c_str());
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        return ERR_OK;
    }

    const InnerBundleInfo &bundleInfo = infoItem->second;
    isDebuggable = bundleInfo.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;

    return ERR_OK;
}

ErrCode BundleDataMgr::IsApplicationEnabled(
    const std::string &bundleName, int32_t appIndex, bool &isEnabled, int32_t userId) const
{
    APP_LOGD("IsApplicationEnabled %{public}s", bundleName.c_str());
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    int32_t responseUserId = infoItem->second.GetResponseUserId(GetUserId(userId));
    if (appIndex == 0) {
        ErrCode ret = infoItem->second.GetApplicationEnabledV9(responseUserId, isEnabled);
        if (ret != ERR_OK) {
            APP_LOGW("GetApplicationEnabled failed: %{public}s", bundleName.c_str());
        }
        return ret;
    } else if (appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX && infoItem->second.IsDualModeCloneApp()) {
        // dual-mode: clone app with appIndex=10000 reads its own userInfo state.
        ErrCode ret = infoItem->second.GetApplicationEnabledV9(responseUserId, isEnabled, appIndex);
        if (ret != ERR_OK) {
            APP_LOGW("GetApplicationEnabled failed: %{public}s, appIndex: %{public}d",
                bundleName.c_str(), appIndex);
        }
        return ret;
    }
    const InnerBundleInfo &bundleInfo = infoItem->second;
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!bundleInfo.GetInnerBundleUserInfo(responseUserId, innerBundleUserInfoPtr)) {
        APP_LOGW("can not find userId %{public}d", responseUserId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by IsApplicationEnabled is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto iter = innerBundleUserInfoPtr->cloneInfos.find(std::to_string(appIndex));
    if (iter == innerBundleUserInfoPtr->cloneInfos.end()) {
        APP_LOGW("can not find appIndex %{public}d", appIndex);
        return ERR_APPEXECFWK_SANDBOX_INSTALL_INVALID_APP_INDEX;
    }
    isEnabled = iter->second.enabled;
    return ERR_OK;
}

ErrCode BundleDataMgr::SetApplicationEnabled(const std::string &bundleName,
    int32_t appIndex, bool isEnable, const std::string &caller, int32_t userId, bool &stateChanged)
{
    APP_LOGD("SetApplicationEnabled %{public}s", bundleName.c_str());
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    stateChanged = false;
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGW("Request userId %{public}d is invalid, bundleName:%{public}s", userId, bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    InnerBundleInfo& newInfo = infoItem->second;

    bool currentEnabled = false;
    (void)newInfo.GetApplicationEnabledV9(requestUserId, currentEnabled, appIndex);
    stateChanged = (currentEnabled != isEnable);

    if (appIndex != 0 &&
        !(newInfo.IsDualModeCloneApp() && appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX)) {
        auto ret = newInfo.SetCloneApplicationEnabled(isEnable, appIndex, caller, requestUserId);
        if (ret != ERR_OK) {
            APP_LOGW("SetCloneApplicationEnabled for innerBundleInfo fail, errCode is %{public}d", ret);
            return ret;
        }
        if (!dataStorage_->SaveStorageBundleInfo(newInfo)) {
            APP_LOGE("SaveStorageBundleInfo failed for bundle %{public}s", newInfo.GetBundleName().c_str());
            return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
        }
        return ERR_OK;
    }

    auto ret = newInfo.SetApplicationEnabled(isEnable, caller, requestUserId);
    if (ret != ERR_OK) {
        APP_LOGW("SetApplicationEnabled failed, err %{public}d", ret);
        return ret;
    }

    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!newInfo.GetInnerBundleUserInfo(requestUserId, innerBundleUserInfoPtr)) {
        APP_LOGW("can not find bundleUserInfo in userId: %{public}d", requestUserId);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by SetApplicationEnabled is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    if (DualModeHelper::IsDualModeDevice()) {
        // dual-mode: clone app's state is stored under the prefixed key.
        std::string stateKey = newInfo.IsDualModeCloneApp()
            ? DualModeHelper::GetDualModeBundleName(bundleName) : bundleName;
        if (innerBundleUserInfoPtr->bundleUserInfo.IsInitialState()) {
            bundleStateStorage_->DeleteBundleState(stateKey, requestUserId);
        } else {
            bundleStateStorage_->SaveBundleStateStorage(
                stateKey, requestUserId, innerBundleUserInfoPtr->bundleUserInfo);
        }
    } else {
        if (innerBundleUserInfoPtr->bundleUserInfo.IsInitialState()) {
            bundleStateStorage_->DeleteBundleState(bundleName, requestUserId);
        } else {
            bundleStateStorage_->SaveBundleStateStorage(
                bundleName, requestUserId, innerBundleUserInfoPtr->bundleUserInfo);
        }
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::BatchSetApplicationEnabled(int32_t userId, int32_t enableAppIndex,
    int32_t disableAppIndex, const std::string &caller, bool killProcess, bool needSendEvent,
    bool skipDisableForbidden)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGI("BatchSetApplicationEnabled userId=%{public}d, enableAppIndex=%{public}d, "
        "disableAppIndex=%{public}d, killProcess=%{public}d, needSendEvent=%{public}d, "
        "skipDisableForbidden=%{public}d",
        userId, enableAppIndex, disableAppIndex, killProcess, needSendEvent, skipDisableForbidden);

    auto validateRet = ValidateBatchSetAppIndex(enableAppIndex, disableAppIndex);
    if (validateRet != ERR_OK) {
        return validateRet;
    }

    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("userId %{public}d is invalid", userId);
        return ERR_APPEXECFWK_USER_NOT_EXIST;
    }

    std::vector<NotifyBundleEvents> eventsToSend;
    std::vector<std::tuple<std::string, int32_t, int32_t, int32_t>> disabledBundles;
    std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> sysEventsToSend;
    std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> exceptionEventsToSend;

    auto processRet = ProcessBatchForAllBundles(requestUserId, enableAppIndex, disableAppIndex, caller,
        needSendEvent, skipDisableForbidden, eventsToSend, disabledBundles, sysEventsToSend,
        exceptionEventsToSend);
    if (processRet != ERR_OK) {
        // Exception and rollback events are collected while bundleInfoMutex_ is held (with the
        // dual-mode policy resolved from the in-memory record at collect time) and flushed here
        // after the lock is released, keeping the batch critical section free of HiSysEvent IPC.
        for (const auto &[evtBundleName, evtUserId, evtIsEnable, evtAppIndex, evtCaller, evtPolicy] :
            exceptionEventsToSend) {
            EventReport::SendComponentStateSysEventForException(
                evtBundleName, "", evtUserId, evtIsEnable, evtAppIndex, evtCaller, evtPolicy);
        }
        return processRet;
    }

    for (const auto &[evtBundleName, evtUserId, evtIsEnable, evtAppIndex, evtCaller, evtPolicy] :
        sysEventsToSend) {
        EventReport::SendComponentStateSysEvent(
            evtBundleName, "", evtUserId, evtIsEnable, evtAppIndex, evtCaller, evtPolicy);
    }

    if (killProcess) {
        KillDisabledBundleProcesses(disabledBundles, caller);
    }
    if (needSendEvent && !eventsToSend.empty()) {
        SendBatchNotifyEventsAsync(std::move(eventsToSend));
    }

    APP_LOGI("BatchSetApplicationEnabled completed successfully");
    return ERR_OK;
}

ErrCode BundleDataMgr::ProcessBatchForAllBundles(int32_t requestUserId, int32_t enableAppIndex,
    int32_t disableAppIndex, const std::string &caller, bool needSendEvent,
    bool skipDisableForbidden,
    std::vector<NotifyBundleEvents> &eventsToSend,
    std::vector<std::tuple<std::string, int32_t, int32_t, int32_t>> &disabledBundles,
    std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> &sysEventsToSend,
    std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> &exceptionEventsToSend)
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::vector<std::tuple<std::string, int32_t, bool, std::string>> rollbackList;
    for (auto &item : bundleInfos_) {
        InnerBundleInfo &innerBundleInfo = item.second;
        if (innerBundleInfo.GetAppIndex() != 0) {
            continue;
        }
        const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
        if (!innerBundleInfo.GetInnerBundleUserInfo(requestUserId, innerBundleUserInfoPtr) ||
            !innerBundleUserInfoPtr || innerBundleUserInfoPtr->cloneInfos.empty()) {
            continue;
        }
        const std::string &bundleName = item.first;

        if (disableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
            if (innerBundleUserInfoPtr->cloneInfos.find(std::to_string(enableAppIndex))
                == innerBundleUserInfoPtr->cloneInfos.end()) {
                continue;
            }
            for (const auto &cloneItem : innerBundleUserInfoPtr->cloneInfos) {
                int32_t cloneAppIndex = cloneItem.second.appIndex;
                if (cloneAppIndex == enableAppIndex) {
                    continue;
                }
                auto ret = ProcessDisableForBundle(innerBundleInfo, innerBundleUserInfoPtr, bundleName,
                    cloneAppIndex, caller, requestUserId, needSendEvent, skipDisableForbidden,
                    eventsToSend, disabledBundles, rollbackList, sysEventsToSend, exceptionEventsToSend);
                if (ret != ERR_OK) {
                    return ret;
                }
            }
        } else {
            auto ret = ProcessDisableForBundle(innerBundleInfo, innerBundleUserInfoPtr, bundleName,
                disableAppIndex, caller, requestUserId, needSendEvent, skipDisableForbidden,
                eventsToSend, disabledBundles, rollbackList, sysEventsToSend, exceptionEventsToSend);
            if (ret != ERR_OK) {
                return ret;
            }
        }
        auto ret = ProcessEnableForBundle(innerBundleInfo, innerBundleUserInfoPtr, bundleName,
            enableAppIndex, caller, requestUserId, needSendEvent,
            eventsToSend, rollbackList, sysEventsToSend, exceptionEventsToSend);
        if (ret != ERR_OK) {
            return ret;
        }
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::ProcessDisableForBundle(InnerBundleInfo &innerBundleInfo,
    const InnerBundleUserInfo *innerBundleUserInfoPtr, const std::string &bundleName,
    int32_t disableAppIndex, const std::string &caller, int32_t requestUserId,
    bool needSendEvent, bool skipDisableForbidden,
    std::vector<NotifyBundleEvents> &eventsToSend,
    std::vector<std::tuple<std::string, int32_t, int32_t, int32_t>> &disabledBundles,
    std::vector<std::tuple<std::string, int32_t, bool, std::string>> &rollbackList,
    std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> &sysEventsToSend,
    std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> &exceptionEventsToSend)
{
    // Capture the dual-mode policy from the in-memory record while the batch lock is held,
    // so the deferred event flush needs no FetchInnerBundleInfo after the lock is released.
    int32_t deviceModeDistributionPolicy =
        static_cast<int32_t>(innerBundleInfo.GetDeviceModeDistributionPolicy());
    auto cloneIter = innerBundleUserInfoPtr->cloneInfos.find(std::to_string(disableAppIndex));
    if (cloneIter == innerBundleUserInfoPtr->cloneInfos.end()) {
        return ERR_OK;
    }
    bool currentEnabled = false;
    auto enabledRet = innerBundleInfo.GetApplicationEnabledV9(requestUserId, currentEnabled, disableAppIndex);
    if (enabledRet != ERR_OK || !currentEnabled) {
        return ERR_OK;
    }
    auto forbidRet = CheckDisableForbidden(bundleName, requestUserId, disableAppIndex, skipDisableForbidden);
    if (forbidRet == ERR_BUNDLE_MANAGER_PERMISSION_DENIED) {
        return ERR_OK; // forbidden, skip this bundle
    }
    if (forbidRet != ERR_OK) {
        APP_LOGE("CheckDisableForbidden failed for %{public}s appIndex %{public}d, ret=%{public}d",
            bundleName.c_str(), disableAppIndex, forbidRet);
        ReportErrorAndRollback(bundleName, requestUserId, false, disableAppIndex, caller,
            deviceModeDistributionPolicy, rollbackList, exceptionEventsToSend);
        return forbidRet;
    }
    auto ret = innerBundleInfo.SetCloneApplicationEnabled(false, disableAppIndex, caller, requestUserId);
    if (ret != ERR_OK) {
        APP_LOGE("disable appIndex %{public}d failed for %{public}s, ret=%{public}d",
            disableAppIndex, bundleName.c_str(), ret);
        ReportErrorAndRollback(bundleName, requestUserId, false, disableAppIndex, caller,
            deviceModeDistributionPolicy, rollbackList, exceptionEventsToSend);
        return ret;
    }
    rollbackList.emplace_back(bundleName, disableAppIndex, false, caller);
    if (!dataStorage_->SaveStorageBundleInfo(innerBundleInfo)) {
        APP_LOGE("SaveStorageBundleInfo failed for %{public}s appIndex %{public}d",
            bundleName.c_str(), disableAppIndex);
        ReportErrorAndRollback(bundleName, requestUserId, false, disableAppIndex, caller,
            deviceModeDistributionPolicy, rollbackList, exceptionEventsToSend);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    disabledBundles.emplace_back(bundleName, requestUserId, disableAppIndex, deviceModeDistributionPolicy);
    if (needSendEvent) {
        eventsToSend.push_back(BuildBatchNotifyEvent(
            innerBundleInfo, *innerBundleUserInfoPtr, bundleName, disableAppIndex, requestUserId));
    }
    sysEventsToSend.emplace_back(bundleName, requestUserId, false, disableAppIndex, caller,
        deviceModeDistributionPolicy);
    return ERR_OK;
}

ErrCode BundleDataMgr::ProcessEnableForBundle(InnerBundleInfo &innerBundleInfo,
    const InnerBundleUserInfo *innerBundleUserInfoPtr, const std::string &bundleName,
    int32_t enableAppIndex, const std::string &caller, int32_t requestUserId,
    bool needSendEvent,
    std::vector<NotifyBundleEvents> &eventsToSend,
    std::vector<std::tuple<std::string, int32_t, bool, std::string>> &rollbackList,
    std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> &sysEventsToSend,
    std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> &exceptionEventsToSend)
{
    // Capture the dual-mode policy from the in-memory record while the batch lock is held,
    // so the deferred event flush needs no FetchInnerBundleInfo after the lock is released.
    int32_t deviceModeDistributionPolicy =
        static_cast<int32_t>(innerBundleInfo.GetDeviceModeDistributionPolicy());
    auto cloneIter = innerBundleUserInfoPtr->cloneInfos.find(std::to_string(enableAppIndex));
    if (cloneIter == innerBundleUserInfoPtr->cloneInfos.end()) {
        return ERR_OK;
    }
    bool currentEnabled = false;
    auto enabledRet = innerBundleInfo.GetApplicationEnabledV9(requestUserId, currentEnabled, enableAppIndex);
    if (enabledRet != ERR_OK || currentEnabled) {
        return ERR_OK;
    }
    auto ret = innerBundleInfo.SetCloneApplicationEnabled(true, enableAppIndex, caller, requestUserId);
    if (ret != ERR_OK) {
        APP_LOGE("enable appIndex %{public}d failed for %{public}s, ret=%{public}d",
            enableAppIndex, bundleName.c_str(), ret);
        ReportErrorAndRollback(bundleName, requestUserId, true, enableAppIndex, caller,
            deviceModeDistributionPolicy, rollbackList, exceptionEventsToSend);
        return ret;
    }
    rollbackList.emplace_back(bundleName, enableAppIndex, true, caller);
    if (!dataStorage_->SaveStorageBundleInfo(innerBundleInfo)) {
        APP_LOGE("SaveStorageBundleInfo failed for %{public}s appIndex %{public}d",
            bundleName.c_str(), enableAppIndex);
        ReportErrorAndRollback(bundleName, requestUserId, true, enableAppIndex, caller,
            deviceModeDistributionPolicy, rollbackList, exceptionEventsToSend);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (needSendEvent) {
        eventsToSend.push_back(BuildBatchNotifyEvent(
            innerBundleInfo, *innerBundleUserInfoPtr, bundleName, enableAppIndex, requestUserId));
    }
    sysEventsToSend.emplace_back(bundleName, requestUserId, true, enableAppIndex, caller,
        deviceModeDistributionPolicy);
    return ERR_OK;
}

ErrCode BundleDataMgr::CheckDisableForbidden(const std::string &bundleName, int32_t requestUserId,
    int32_t disableAppIndex, bool skipDisableForbidden)
{
    if (skipDisableForbidden) {
        return ERR_OK;
    }
    auto forbiddenMgr = DelayedSingleton<AppDisableForbiddenMgr>::GetInstance();
    if (forbiddenMgr == nullptr) {
        APP_LOGE("AppDisableForbiddenMgr is nullptr");
        return ERR_APPEXECFWK_SERVICE_NOT_READY;
    }
    bool forbidden = false;
    auto forbidRet = forbiddenMgr->IsApplicationDisableForbiddenNoCheck(
        bundleName, requestUserId, disableAppIndex, forbidden);
    if (forbidRet != ERR_OK) {
        APP_LOGE("DisableForbiddenRdb get data failed for %{public}s, ret=%{public}d",
            bundleName.c_str(), forbidRet);
        return ERR_APPEXECFWK_SERVICE_NOT_READY;
    }
    if (forbidden) {
        APP_LOGW("bundle: %{public}s appIndex: %{public}d is forbidden to be disabled, skip",
            bundleName.c_str(), disableAppIndex);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    return ERR_OK;
}

NotifyBundleEvents BundleDataMgr::BuildBatchNotifyEvent(const InnerBundleInfo &innerBundleInfo,
    const InnerBundleUserInfo &userInfo, const std::string &bundleName,
    int32_t appIndex, int32_t userId)
{
    return NotifyBundleEvents {
        .type = NotifyType::APPLICATION_ENABLE,
        .changeType = ChangeType::BATCH_SET_APPLICATION_ENABLED,
        .resultCode = ERR_OK,
        .accessTokenId = userInfo.accessTokenId,
        .uid = userInfo.uid,
        .appIndex = appIndex,
        .userId = userId,
        .bundleName = bundleName,
        .appDistributionType = innerBundleInfo.GetAppDistributionType(),
    };
}

void BundleDataMgr::ReportErrorAndRollback(const std::string &bundleName, int32_t userId,
    bool isEnable, int32_t appIndex, const std::string &caller, int32_t deviceModeDistributionPolicy,
    std::vector<std::tuple<std::string, int32_t, bool, std::string>> &rollbackList,
    std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> &exceptionEventsToSend)
{
    // Defer the event: this runs inside the batch unique_lock on bundleInfoMutex_; the
    // dual-mode policy is captured by the caller from the in-memory record at collect time.
    exceptionEventsToSend.emplace_back(bundleName, userId, isEnable, appIndex, caller,
        deviceModeDistributionPolicy);
    RollbackBatchSetEnabled(rollbackList, userId, exceptionEventsToSend);
}

void BundleDataMgr::RollbackBatchSetEnabled(
    const std::vector<std::tuple<std::string, int32_t, bool, std::string>> &rollbackList,
    int32_t userId,
    std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> &exceptionEventsToSend)
{
    APP_LOGI("RollbackBatchSetEnabled rollback %{public}zu items", rollbackList.size());
    for (auto it = rollbackList.rbegin(); it != rollbackList.rend(); ++it) {
        const auto &[bundleName, appIndex, setEnabled, caller] = *it;
        auto infoItem = bundleInfos_.find(bundleName);
        if (infoItem == bundleInfos_.end()) {
            continue;
        }
        auto ret = infoItem->second.SetCloneApplicationEnabled(!setEnabled, appIndex, caller, userId);
        if (ret != ERR_OK) {
            APP_LOGE("rollback failed for %{public}s appIndex %{public}d, ret=%{public}d",
                bundleName.c_str(), appIndex, ret);
            exceptionEventsToSend.emplace_back(bundleName, userId, !setEnabled, appIndex,
                caller + "_rollback_fail", static_cast<int32_t>(infoItem->second.GetDeviceModeDistributionPolicy()));
            continue;
        }
        if (!dataStorage_->SaveStorageBundleInfo(infoItem->second)) {
            APP_LOGE("rollback SaveStorageBundleInfo failed for %{public}s", bundleName.c_str());
            exceptionEventsToSend.emplace_back(bundleName, userId, !setEnabled, appIndex,
                caller + "_rollback_save_fail",
                static_cast<int32_t>(infoItem->second.GetDeviceModeDistributionPolicy()));
        }
    }
}

ErrCode BundleDataMgr::ValidateBatchSetAppIndex(int32_t enableAppIndex, int32_t disableAppIndex)
{
    if (enableAppIndex <= 0) {
        APP_LOGE("enableAppIndex must be greater than 0, enable:%{public}d", enableAppIndex);
        return ERR_BUNDLE_MANAGER_INVALID_PARAMETER;
    }
    if (disableAppIndex != Constants::ALL_CLONE_APP_INDEX && disableAppIndex <= 0) {
        APP_LOGE("disableAppIndex must be greater than 0 or ALL_CLONE_APP_INDEX, disable:%{public}d",
            disableAppIndex);
        return ERR_BUNDLE_MANAGER_INVALID_PARAMETER;
    }
    int32_t maxCloneCount = BundleFileUtil::GetCloneMaxCount();
    if (enableAppIndex > maxCloneCount || disableAppIndex > maxCloneCount) {
        APP_LOGE("appIndex exceeds max clone count %{public}d, enable:%{public}d disable:%{public}d",
            maxCloneCount, enableAppIndex, disableAppIndex);
        return ERR_BUNDLE_MANAGER_INVALID_PARAMETER;
    }
    if (enableAppIndex == disableAppIndex) {
        APP_LOGE("enableAppIndex and disableAppIndex cannot be the same: %{public}d", enableAppIndex);
        return ERR_BUNDLE_MANAGER_INVALID_PARAMETER;
    }
    return ERR_OK;
}

void BundleDataMgr::KillDisabledBundleProcesses(
    const std::vector<std::tuple<std::string, int32_t, int32_t, int32_t>> &disabledBundles,
    const std::string &caller)
{
    auto appMgrClient = DelayedSingleton<AppMgrClient>::GetInstance();
    if (appMgrClient == nullptr) {
        APP_LOGE("AppMgrClient is nullptr, kill app process failed");
        return;
    }
    for (const auto &[bundleName, userId, appIndex, deviceModeDistributionPolicy] : disabledBundles) {
        APP_LOGD("kill process, -n %{public}s -u %{public}d -i %{public}d", bundleName.c_str(), userId, appIndex);
        std::string identity = IPCSkeleton::ResetCallingIdentity();
        auto ret = appMgrClient->KillApplicationWithUserId(bundleName, userId, appIndex);
        IPCSkeleton::SetCallingIdentity(identity);
        if (ret != ERR_OK) {
            APP_LOGE("kill app process failed for %{public}s", bundleName.c_str());
            EventReport::SendComponentStateSysEventForException(
                bundleName, "", userId, false, appIndex, caller + "_kill_process_fail",
                deviceModeDistributionPolicy);
        }
    }
}

void BundleDataMgr::SendBatchNotifyEventsAsync(std::vector<NotifyBundleEvents> &&eventsToSend)
{
    auto commonEventMgr = DelayedSingleton<BundleCommonEventMgr>::GetInstance();
    if (commonEventMgr == nullptr) {
        APP_LOGE("BundleCommonEventMgr is nullptr");
        return;
    }
    auto dataMgr = DelayedSingleton<BundleDataMgr>::GetInstance();
    if (dataMgr == nullptr) {
        APP_LOGE("BundleDataMgr is nullptr");
        return;
    }
    for (const auto &event : eventsToSend) {
        commonEventMgr->NotifyBundleStatusAsync(event, dataMgr);
    }
}

ErrCode BundleDataMgr::SetBundleFirstLaunch(const std::string &bundleName, int32_t userId,
    int32_t appIndex, bool isBundleFirstLaunched)
{
    APP_LOGD("SetBundleFirstLaunch %{public}s, :%{public}d, :%{public}d, :%{public}d",
        bundleName.c_str(), userId, appIndex, isBundleFirstLaunched);
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGW("Request userId %{public}d is invalid, bundleName:%{public}s", userId, bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    bool isSecondaryMode = DualModeHelper::IsSecondaryMode();
    bool isSecondaryAppIndex = (appIndex / ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) > 0;
    bool isValidAppIndex = (isSecondaryMode && isSecondaryAppIndex) || (!isSecondaryMode && !isSecondaryAppIndex);
    if (!isValidAppIndex) {
        APP_LOGW("Request appIndex %{public}d is invalid", appIndex);
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleInfo& info = infoItem->second;
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!info.GetInnerBundleUserInfo(requestUserId, innerBundleUserInfoPtr)) {
        APP_LOGW("can not find userId %{public}d in bundle %{public}s", requestUserId, bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    if (!innerBundleUserInfoPtr) {
        APP_LOGE("innerBundleUserInfoPtr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    // Check if isBundleFirstLaunched value has changed
    bool currentValue = false;
    bool isMainApp = (appIndex % ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) == 0;
    if (isMainApp) {
        currentValue = innerBundleUserInfoPtr->isBundleFirstLaunched;
    } else {
        auto iter = innerBundleUserInfoPtr->cloneInfos.find(std::to_string(appIndex));
        if (iter == innerBundleUserInfoPtr->cloneInfos.end()) {
            APP_LOGW("can not find appIndex %{public}d in bundle %{public}s", appIndex, bundleName.c_str());
            return ERR_BUNDLE_MANAGER_APPINDEX_NOT_EXIST;
        }
        currentValue = iter->second.isBundleFirstLaunched;
    }
    if (currentValue == isBundleFirstLaunched) {
        APP_LOGD("isBundleFirstLaunched value not changed, no need to update");
        return ERR_OK;
    }
    ErrCode ret = ERR_OK;
    if (isMainApp) {
        ret = info.SetBundleFirstLaunch(isBundleFirstLaunched, requestUserId);
    } else {
        ret = info.SetCloneBundleFirstLaunch(isBundleFirstLaunched, appIndex, requestUserId);
    }
    if (ret != ERR_OK) {
        APP_LOGW("SetBundleFirstLaunch failed, err %{public}d", ret);
        return ret;
    }
    if (!dataStorage_->SaveStorageBundleInfo(info)) {
        APP_LOGE("SaveStorageBundleInfo failed for bundle %{public}s", info.GetBundleName().c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return ERR_OK;
}

bool BundleDataMgr::SetModuleRemovable(const std::string &bundleName, const std::string &moduleName, 
    bool isEnable, const int32_t userId, const int32_t callingUid)
{
    if (bundleName.empty() || moduleName.empty()) {
        APP_LOGW("bundleName or moduleName is empty");
        return false;
    }
    if (userId == Constants::INVALID_USERID) {
        APP_LOGW("get a invalid userid, bundleName: %{public}s", bundleName.c_str());
        return false;
    }
    std::string callingBundleName;
    if (GetNameForUid(callingUid, callingBundleName) != ERR_OK) {
        callingBundleName = std::to_string(callingUid);
    }
    APP_LOGD("bundleName:%{public}s, moduleName:%{public}s, userId:%{public}d",
        bundleName.c_str(), moduleName.c_str(), userId);
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return false;
    }
    InnerBundleInfo newInfo = infoItem->second;
    newInfo.SetModuleRemovableSet(moduleName, isEnable, userId, callingBundleName);
    bool ret = newInfo.SetModuleRemovable(moduleName, isEnable, userId);
    if (ret && dataStorage_->SaveStorageBundleInfo(newInfo)) {
        ret = infoItem->second.SetModuleRemovable(moduleName, isEnable, userId);
        infoItem->second.SetModuleRemovableSet(moduleName, isEnable, userId, callingBundleName);
#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
        if (isEnable) {
            // call clean task
            APP_LOGD("bundle:%{public}s isEnable:%{public}d ret:%{public}d call clean task",
                bundleName.c_str(), isEnable, ret);
            DelayedSingleton<BundleMgrService>::GetInstance()->GetAgingMgr()->Start(
                BundleAgingMgr::AgingTriggertype::UPDATE_REMOVABLE_FLAG);
        }
#endif
        return ret;
    } else {
        APP_LOGW("bundle:%{public}s SetModuleRemoved failed", bundleName.c_str());
        return false;
    }
}

ErrCode BundleDataMgr::IsModuleRemovable(const std::string &bundleName, const std::string &moduleName,
    bool &isRemovable, int32_t userId) const
{
    if (bundleName.empty() || moduleName.empty()) {
        APP_LOGW("bundleName or moduleName is empty");
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }
    if (userId == Constants::INVALID_USERID) {
        APP_LOGW("get a invalid userid, bundleName: %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }
    APP_LOGD("bundleName:%{public}s, moduleName:%{public}s, userId:%{public}d",
        bundleName.c_str(), moduleName.c_str(), userId);
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleInfo newInfo = infoItem->second;
    if (!newInfo.HasInnerBundleUserInfo(userId)) {
        APP_LOGW("%{public}d can not find bundle %{public}s", userId, bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    return newInfo.IsModuleRemovable(moduleName, userId, isRemovable);
}

ErrCode BundleDataMgr::IsAbilityEnabled(const AbilityInfo &abilityInfo, int32_t appIndex, bool &isEnable) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(abilityInfo.bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", abilityInfo.bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    std::vector<int32_t> appIndexVec = GetCloneAppIndexesNoLock(abilityInfo.bundleName, Constants::ALL_USERID);
    // dual-mode: allow appIndex=10000 for dual-mode clone apps
    if ((appIndex != 0) && (std::find(appIndexVec.begin(), appIndexVec.end(), appIndex) == appIndexVec.end()) &&
        !(infoItem->second.IsDualModeCloneApp() &&
          appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX)) {
        APP_LOGE("appIndex %{public}d is invalid", appIndex);
        return ERR_APPEXECFWK_SANDBOX_INSTALL_INVALID_APP_INDEX;
    }
    InnerBundleInfo innerBundleInfo = infoItem->second;
    auto ability = innerBundleInfo.FindAbilityInfoV9(
        abilityInfo.moduleName, abilityInfo.name);
    if (!ability) {
        APP_LOGW("ability not found, bundleName:%{public}s, moduleName:%{public}s, abilityName:%{public}s",
            abilityInfo.bundleName.c_str(), abilityInfo.moduleName.c_str(), abilityInfo.name.c_str());
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    int32_t responseUserId = innerBundleInfo.GetResponseUserId(GetUserId());
    return innerBundleInfo.IsAbilityEnabledV9((*ability), responseUserId, isEnable, appIndex);
}

ErrCode BundleDataMgr::SetAbilityEnabled(const AbilityInfo &abilityInfo, int32_t appIndex,
    bool isEnabled, int32_t userId, bool &stateChanged)
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    stateChanged = false;
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGW("Request userId is invalid, bundleName:%{public}s, abilityName:%{public}s",
            abilityInfo.bundleName.c_str(), abilityInfo.name.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    auto infoItem = bundleInfos_.find(abilityInfo.bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", abilityInfo.bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleInfo& newInfo = infoItem->second;

    bool currentEnabled = false;
    (void)newInfo.IsAbilityEnabledV9(abilityInfo, requestUserId, currentEnabled, appIndex);
    stateChanged = (currentEnabled != isEnabled);

    if (appIndex != 0 &&
        !(newInfo.IsDualModeCloneApp() && appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX)) {
        ErrCode ret = newInfo.SetCloneAbilityEnabled(
            abilityInfo.moduleName, abilityInfo.name, isEnabled, userId, appIndex);
        if (ret != ERR_OK) {
            APP_LOGW("SetCloneAbilityEnabled failed result: %{public}d, bundleName:%{public}s, abilityName:%{public}s",
                ret, abilityInfo.bundleName.c_str(), abilityInfo.name.c_str());
            return ret;
        }
        if (!dataStorage_->SaveStorageBundleInfo(newInfo)) {
            APP_LOGE("SaveStorageBundleInfo bundle %{public}s failed", newInfo.GetBundleName().c_str());
            return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
        }
        return ERR_OK;
    }
    auto ret = newInfo.SetAbilityEnabled(
        abilityInfo.moduleName, abilityInfo.name, isEnabled, userId);
    if (ret != ERR_OK) {
        APP_LOGW("SetAbilityEnabled failed result: %{public}d, bundleName:%{public}s, abilityName:%{public}s",
            ret, abilityInfo.bundleName.c_str(), abilityInfo.name.c_str());
        return ret;
    }
    InnerBundleUserInfo innerBundleUserInfo;
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!newInfo.GetInnerBundleUserInfo(requestUserId, innerBundleUserInfoPtr)) {
        APP_LOGW("can not find bundleUserInfo in userId: %{public}d, bundleName:%{public}s, abilityName:%{public}s",
            requestUserId, abilityInfo.bundleName.c_str(), abilityInfo.name.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by SetAbilityEnabled is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (DualModeHelper::IsDualModeDevice()) {
        // dual-mode: clone app's state is stored under the prefixed key.
        std::string stateKey = newInfo.IsDualModeCloneApp()
            ? DualModeHelper::GetDualModeBundleName(abilityInfo.bundleName) : abilityInfo.bundleName;
        if (innerBundleUserInfoPtr->bundleUserInfo.IsInitialState()) {
            bundleStateStorage_->DeleteBundleState(stateKey, requestUserId);
        } else {
            bundleStateStorage_->SaveBundleStateStorage(
                stateKey, requestUserId, innerBundleUserInfoPtr->bundleUserInfo);
        }
    } else {
        if (innerBundleUserInfoPtr->bundleUserInfo.IsInitialState()) {
            bundleStateStorage_->DeleteBundleState(abilityInfo.bundleName, requestUserId);
        } else {
            bundleStateStorage_->SaveBundleStateStorage(
                abilityInfo.bundleName, requestUserId, innerBundleUserInfoPtr->bundleUserInfo);
        }
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::SetAbilityFileTypes(const std::string &bundleName, const std::string &moduleName,
    const std::string &abilityName, const std::vector<std::string> &fileTypes)
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("-n %{public}s not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    ErrCode ret = item->second.SetAbilityFileTypes(moduleName, abilityName, fileTypes);
    if (ret != ERR_OK) {
        APP_LOGE("SetAbilityFileTypes failed:%{public}d", ret);
        return ret;
    }
    if (!dataStorage_->SaveStorageBundleInfo(item->second)) {
        APP_LOGE("SaveStorageBundleInfo failed");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return ERR_OK;
}

std::shared_ptr<BundleSandboxAppHelper> BundleDataMgr::GetSandboxAppHelper() const
{
    return sandboxAppHelper_;
}

bool BundleDataMgr::RegisterBundleStatusCallback(const sptr<IBundleStatusCallback> &bundleStatusCallback)
{
    APP_LOGD("RegisterBundleStatusCallback %{public}s", bundleStatusCallback->GetBundleName().c_str());
    std::unique_lock<std::shared_mutex> lock(callbackMutex_);
    callbackList_.emplace_back(bundleStatusCallback);
    if (bundleStatusCallback->AsObject() != nullptr) {
        sptr<BundleStatusCallbackDeathRecipient> deathRecipient =
            new (std::nothrow) BundleStatusCallbackDeathRecipient();
        if (deathRecipient == nullptr) {
            APP_LOGW("deathRecipient is null");
            return false;
        }
        bundleStatusCallback->AsObject()->AddDeathRecipient(deathRecipient);
        callbackDeathRecipientMap_[bundleStatusCallback->AsObject()] = deathRecipient;
    }
    return true;
}

bool BundleDataMgr::RegisterBundleEventCallback(const sptr<IBundleEventCallback> &bundleEventCallback)
{
    if (bundleEventCallback == nullptr) {
        APP_LOGW("bundleEventCallback is null");
        return false;
    }
    std::lock_guard lock(eventCallbackMutex_);
    if (eventCallbackList_.size() >= MAX_EVENT_CALL_BACK_SIZE) {
        APP_LOGW("eventCallbackList_ reach max size %{public}d", MAX_EVENT_CALL_BACK_SIZE);
        return false;
    }
    if (bundleEventCallback->AsObject() != nullptr) {
        sptr<BundleEventCallbackDeathRecipient> deathRecipient =
            new (std::nothrow) BundleEventCallbackDeathRecipient();
        if (deathRecipient == nullptr) {
            APP_LOGW("deathRecipient is null");
            return false;
        }
        bundleEventCallback->AsObject()->AddDeathRecipient(deathRecipient);
        eventCallbackDeathRecipientMap_[bundleEventCallback->AsObject()] = deathRecipient;
    }
    eventCallbackList_.emplace_back(bundleEventCallback);
    return true;
}

bool BundleDataMgr::UnregisterBundleEventCallback(const sptr<IBundleEventCallback> &bundleEventCallback)
{
    APP_LOGD("begin to UnregisterBundleEventCallback");
    if (bundleEventCallback == nullptr) {
        APP_LOGW("bundleEventCallback is null");
        return false;
    }
    std::lock_guard lock(eventCallbackMutex_);
    auto remoteObject = bundleEventCallback->AsObject();
    if (remoteObject != nullptr) {
        auto it = eventCallbackDeathRecipientMap_.find(remoteObject);
        if (it != eventCallbackDeathRecipientMap_.end()) {
            remoteObject->RemoveDeathRecipient(it->second);
            eventCallbackDeathRecipientMap_.erase(it);
        }
    }
    eventCallbackList_.erase(std::remove_if(eventCallbackList_.begin(), eventCallbackList_.end(),
        [&bundleEventCallback](const sptr<IBundleEventCallback> &callback) {
            return callback->AsObject() == bundleEventCallback->AsObject();
        }), eventCallbackList_.end());
    return true;
}

void BundleDataMgr::NotifyBundleEventCallback(const EventFwk::CommonEventData &eventData) const
{
    APP_LOGD("begin to NotifyBundleEventCallback");
    std::vector<sptr<IBundleEventCallback>> eventCallbackListCopy;
    {
        std::lock_guard lock(eventCallbackMutex_);
        eventCallbackListCopy = eventCallbackList_;
    }
    bool needEventsForOtherUsers = false;
    for (const auto &callback : eventCallbackListCopy) {
        if (callback != nullptr && callback->IsNotifyAllUsers()) {
            needEventsForOtherUsers = true;
            break;
        }
    }
    std::vector<EventFwk::CommonEventData> otherUserEvents;
    if (needEventsForOtherUsers) {
        otherUserEvents = GetEventsForOtherUsers(eventData);
    }
    for (const auto &callback : eventCallbackListCopy) {
        if (callback == nullptr) {
            continue;
        }
        callback->OnReceiveEvent(eventData);
        if (!callback->IsNotifyAllUsers()) {
            continue;
        }
        for (const auto &otherUserEvent : otherUserEvents) {
            callback->OnReceiveEvent(otherUserEvent);
        }
    }
    APP_LOGD("finish to NotifyBundleEventCallback");
}

std::vector<EventFwk::CommonEventData> BundleDataMgr::GetEventsForOtherUsers(
    const EventFwk::CommonEventData &eventData) const
{
    std::vector<EventFwk::CommonEventData> otherUserEvents;
    const auto &want = eventData.GetWant();
    const std::string &action = want.GetAction();
    if ((action != EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED) &&
        (action != EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED)) {
        return otherUserEvents;
    }
    // only successful operations are fanned out to other users, aligned with the
    // resultCode gate of NotifyBundleStatus in common event flow
    if (want.GetIntParam(RESULT_CODE, ERR_OK) != ERR_OK) {
        return otherUserEvents;
    }
    // only INSTALL and UPDATE events are fanned out to other users, aligned with
    // the NotifyType filter of ProcessBundleChangedEventForOtherUsers in common
    // event flow; other CHANGED-mapped types (enable/disable/uninstall-state) are
    // single-user state changes and must not be notified to other users
    int32_t notifyType = want.GetIntParam(TYPE, static_cast<int32_t>(NotifyType::INSTALL));
    if ((notifyType != static_cast<int32_t>(NotifyType::INSTALL)) &&
        (notifyType != static_cast<int32_t>(NotifyType::UPDATE))) {
        return otherUserEvents;
    }
    std::string bundleName = want.GetElement().GetBundleName();
    if (bundleName.empty()) {
        bundleName = want.GetStringParam(Constants::BUNDLE_NAME);
    }
    if (bundleName.empty()) {
        LOG_NOFUNC_W(BMS_TAG_DEFAULT, "bundleName is empty when notify event callback for other users");
        return otherUserEvents;
    }
    auto userIds = GetUserIds(bundleName);
    if (userIds.size() <= 1) {
        return otherUserEvents;
    }
    int32_t eventUserId = want.GetIntParam(Constants::USER_ID, Constants::INVALID_USERID);
    if (eventUserId == Constants::INVALID_USERID) {
        LOG_NOFUNC_W(BMS_TAG_DEFAULT,
            "invalid event userId when notify event callback for other users, bundleName:%{public}s",
            bundleName.c_str());
        return otherUserEvents;
    }
    // skip install-by-bundle-name events (e.g. installs triggered by new user
    // creation), recover installs and clone/sandbox events (appIndex != 0) for
    // install-type events only, aligned with the scope of the exclusions of
    // ProcessBundleChangedEventForOtherUsers in common event flow (update-type
    // clone events are still fanned out)
    if (notifyType == static_cast<int32_t>(NotifyType::INSTALL) &&
        (want.GetBoolParam(IS_INSTALL_BY_BUNDLE_NAME, false) || want.GetBoolParam(IS_RECOVER, false) ||
        want.GetIntParam(Constants::APP_INDEX, 0) != 0)) {
        return otherUserEvents;
    }
    for (const auto &userId : userIds) {
        if (userId == eventUserId) {
            continue;
        }
        AAFwk::Want newWant = want;
        if (action == EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED) {
            newWant.SetAction(EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED);
        }
        ApplicationInfo appInfo;
        if (GetApplicationInfoV9(bundleName,
            static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE), userId, appInfo) != ERR_OK) {
            LOG_NOFUNC_D(BMS_TAG_DEFAULT,
                "get appInfo failed when notify event callback for other users, bundleName:%{public}s, "
                "userId:%{public}d", bundleName.c_str(), userId);
            continue;
        }
        newWant.SetParam(Constants::UID, appInfo.uid);
        newWant.SetParam(Constants::USER_ID, userId);
        newWant.SetParam(ACCESS_TOKEN_ID, static_cast<int32_t>(appInfo.accessTokenId));
        EventFwk::CommonEventData newCommonData { newWant };
        otherUserEvents.emplace_back(newCommonData);
    }
    LOG_NOFUNC_I(BMS_TAG_DEFAULT, "GetEventsForOtherUsers bundleName:%{public}s, otherUserEvents size:%{public}zu",
        bundleName.c_str(), otherUserEvents.size());
    return otherUserEvents;
}

bool BundleDataMgr::ClearBundleStatusCallback(const sptr<IBundleStatusCallback> &bundleStatusCallback)
{
    APP_LOGD("ClearBundleStatusCallback %{public}s", bundleStatusCallback->GetBundleName().c_str());
    std::unique_lock<std::shared_mutex> lock(callbackMutex_);
    auto remoteObject = bundleStatusCallback->AsObject();
    if (remoteObject != nullptr) {
        auto it = callbackDeathRecipientMap_.find(remoteObject);
        if (it != callbackDeathRecipientMap_.end()) {
            remoteObject->RemoveDeathRecipient(it->second);
            callbackDeathRecipientMap_.erase(it);
        }
    }
    callbackList_.erase(std::remove_if(callbackList_.begin(),
        callbackList_.end(),
        [&](const sptr<IBundleStatusCallback> &callback) {
            return callback->AsObject() == bundleStatusCallback->AsObject();
        }),
        callbackList_.end());
    return true;
}

bool BundleDataMgr::UnregisterBundleStatusCallback()
{
    std::unique_lock<std::shared_mutex> lock(callbackMutex_);
    for (const auto &callback : callbackList_) {
        if (callback != nullptr && callback->AsObject() != nullptr) {
            auto remoteObject = callback->AsObject();
            auto it = callbackDeathRecipientMap_.find(remoteObject);
            if (it != callbackDeathRecipientMap_.end()) {
                remoteObject->RemoveDeathRecipient(it->second);
            }
        }
    }
    callbackDeathRecipientMap_.clear();
    callbackList_.clear();
    return true;
}

ErrCode BundleDataMgr::GenerateUidAndGid(InnerBundleUserInfo &innerBundleUserInfo)
{
    if (innerBundleUserInfo.bundleName.empty()) {
        APP_LOGW("bundleName is null");
        return ERR_APPEXECFWK_INSTALL_BUNDLENAME_IS_EMPTY;
    }

    if (BundleSpmManager::IsEnabled()) {
        // SPM ON: the uid allocation authority is the access token service
        // (PrepareHapIdentity in InitToken); the local bundle-id counter must
        // never allocate. An already allocated uid (adopted from the SPM
        // identity in InitToken) only completes its gids — re-allocating from
        // the independent local counter would drift the uid. An INVALID uid
        // means the AT side returned no uid for the identity — fail fast
        // (mirrors the installer-level fail-fast) instead of allocating a
        // BMS-side uid that would drift from the token's uid binding.
        // A zero uid (corrupt record) is rejected as well: it would chown the
        // data dirs to root.
        if (innerBundleUserInfo.uid > 0) {
            innerBundleUserInfo.appUid = innerBundleUserInfo.uid;
            if (std::find(innerBundleUserInfo.gids.begin(), innerBundleUserInfo.gids.end(),
                innerBundleUserInfo.uid) == innerBundleUserInfo.gids.end()) {
                innerBundleUserInfo.gids.emplace_back(innerBundleUserInfo.uid);
            }
            return ERR_OK;
        }
        APP_LOGE("SPM ON but no uid from AT identity, bundleName:%{public}s userId:%{public}d",
            innerBundleUserInfo.bundleName.c_str(), innerBundleUserInfo.bundleUserInfo.userId);
        return ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED;
    }

    int32_t bundleId = INVALID_BUNDLEID;
    ErrCode ret = GenerateBundleId(innerBundleUserInfo.bundleName, bundleId);
    if (ret != ERR_OK) {
        APP_LOGW("Generate bundleId failed, bundleName: %{public}s", innerBundleUserInfo.bundleName.c_str());
        return ERR_APPEXECFWK_INSTALL_BUNDLEID_EXCEED_MAX_NUMBER;
    }

    innerBundleUserInfo.uid = innerBundleUserInfo.bundleUserInfo.userId * Constants::BASE_USER_RANGE
        + bundleId % Constants::BASE_USER_RANGE;
    innerBundleUserInfo.appUid = innerBundleUserInfo.uid;
    if (std::find(innerBundleUserInfo.gids.begin(), innerBundleUserInfo.gids.end(),
        innerBundleUserInfo.uid) == innerBundleUserInfo.gids.end()) {
        innerBundleUserInfo.gids.emplace_back(innerBundleUserInfo.uid);
    }
    return ERR_OK;
}

bool BundleDataMgr::ParseBundleIdKey(const std::string &keyName, std::string &bundleName, int32_t &appIndex)
{
    // bundleName key formats: sandbox "\d+_w+", clone "\d+clone_w+", dual-mode "+clone-10000+w+", others
    if (!keyName.empty() && isdigit(static_cast<unsigned char>(keyName[0]))) {
        size_t pos = keyName.find_first_not_of("0123456789");
        if (pos == std::string::npos) {
            return false;
        }
        std::string index = keyName.substr(0, pos);
        if (!OHOS::StrToInt(index, appIndex)) {
            return false;
        }
        auto clonePos = keyName.find(CLONE_BUNDLE_PREFIX);
        if (clonePos != std::string::npos && clonePos == pos) {
            bundleName = keyName.substr(clonePos + strlen(CLONE_BUNDLE_PREFIX));
            return true;
        }

        auto sandboxPos = keyName.find(Constants::FILE_UNDERLINE);
        if (sandboxPos != std::string::npos && sandboxPos == pos) {
            bundleName = keyName.substr(sandboxPos + strlen(Constants::FILE_UNDERLINE));
            return true;
        }
    }

    // dual-mode clone: keyName format "+clone-10000+{bundleName}"
    if (DualModeHelper::IsDualModeCloneKey(keyName)) {
        std::string originalName;
        if (DualModeHelper::ParseDualModeBundleName(keyName, originalName)) {
            bundleName = originalName;
            appIndex = ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
            return true;
        }
        APP_LOGW("dual-mode clone key parse failed, keyName:%{public}s", keyName.c_str());
    }

    bundleName = keyName;
    appIndex = 0;
    return true;
}

void BundleDataMgr::InsertBundleIdMapEntry(int32_t uid, const std::string &keyName)
{
    int32_t userId = GetUserIdByUid(uid);
    int32_t bundleId = uid - userId * Constants::BASE_USER_RANGE;
    if (bundleId < 0) {
        APP_LOGW("invalid derived bundleId for uid %{public}d", uid);
        return;
    }
    std::unique_lock<std::shared_mutex> lock(bundleIdMapMutex_);
    auto item = bundleIdMap_.find(bundleId);
    if (item == bundleIdMap_.end()) {
        bundleIdMap_.emplace(bundleId, keyName);
        return;
    }
    if (item->second != keyName) {
        // The derived bundleId is already mapped to a different name: per the
        // AT allocation contract (globally unique bundleIds) this should not
        // happen — warn for observability and let the latest identity win
        // (the query cross-check rejects a wrong-bundle hit anyway).
        APP_LOGW("bundleId %{public}d already mapped to %{public}s, overwrite to %{public}s",
            bundleId, item->second.c_str(), keyName.c_str());
        bundleIdMap_[bundleId] = keyName;
    }
}

void BundleDataMgr::InsertBundleIdMapEntries(const InnerBundleInfo &info)
{
    if (!BundleSpmManager::IsEnabled()) {
        // OFF: the local allocator (GenerateBundleId) and the boot restore
        // maintain bundleIdMap_; the install hook is an ON-only refresh.
        return;
    }
    bool isDualMode = info.IsDualModeCloneApp();
    const std::string &bundleName = info.GetBundleName();
    // Fail closed on a dirty owner (same contract as the snapshot skip in
    // GetAllInnerBundleInfos and the load-time skip): a recordUserId that is
    // neither the shared default (INVALID_USERID) nor a positive isolate user
    // (a directly-planted u0 row - the 0 user is outside the isolate domain
    // and the loader skips such rows, so only direct map corruption can plant
    // one) has an unbuildable identity and must never acquire a shared one
    // here (the uid would resolve to a bare name it does not own). Only the
    // boot restore degrades such a row to the bare-name registration so the
    // uid stays queryable.
    const int32_t recordUserId = info.GetRecordUserId();
    if (recordUserId != Constants::INVALID_USERID && recordUserId <= 0) {
        APP_LOGW("skip bundleIdMap refresh, non-positive record owner, "
            "recordUserId:%{public}d bundleName:%{public}s", recordUserId, bundleName.c_str());
        return;
    }
    // > 0 rather than != INVALID (same stance as RecycleUidAndGid): after the
    // dirty-owner guard only the shared default and positive isolate users
    // remain, so > 0 is exactly the isolate domain.
    const bool isIsolated = recordUserId > 0;
    std::string userRecordKeyName;
    if (isIsolated) {
        userRecordKeyName = UserRecordKeyHelper::MakeUserRecordKey(
            info.GetRecordUserId(), bundleName);
        if (userRecordKeyName.empty()) {
            // Fail closed: an identity whose key cannot be built must never pollute the
            // reverse lookup (the uid would resolve to a bare name it does not own).
            APP_LOGW("skip bundleIdMap refresh, user-record key build failed, "
                "bundleName:%{public}s", bundleName.c_str());
            return;
        }
    }
    for (const auto &userItem : info.GetInnerBundleUserInfos()) {
        const auto &userInfo = userItem.second;
        if (userInfo.uid <= 0) {
            continue;
        }
        std::string keyName = isDualMode
            ? DualModeHelper::GetDualModeBundleName(userInfo.bundleName)
            : (isIsolated ? userRecordKeyName : userInfo.bundleName);
        InsertBundleIdMapEntry(userInfo.uid, keyName);
        for (const auto &cloneItem : userInfo.cloneInfos) {
            if (cloneItem.second.uid <= 0) {
                continue;
            }
            InsertBundleIdMapEntry(cloneItem.second.uid,
                BundleCloneCommonHelper::GetCloneBundleIdKey(bundleName, cloneItem.second.appIndex));
        }
        for (const auto &cliItem : userInfo.sandboxInfos) {
            if (cliItem.second.uid <= 0) {
                continue;
            }
            // A legacy record that still shares the main app uid (records
            // created before the dedicated-uid fix) derives the MAIN bundleId —
            // inserting the composite name here would overwrite the main entry
            // (the query cross-check cannot catch it: the shared uid resolves
            // through sandboxInfos too), so it is skipped.
            if (cliItem.second.uid == userInfo.uid) {
                continue;
            }
            InsertBundleIdMapEntry(cliItem.second.uid,
                BundleCloneCommonHelper::GetCloneBundleIdKey(bundleName, cliItem.second.appIndex));
        }
    }
}

namespace {
std::string ComputeEffectiveName(const std::string &bundleName, int32_t appIndex, bool isDualModeClone)
{
    // Dual-mode clone (appIndex=10000) must be checked first: it also satisfies
    // appIndex > 0, but uses a different naming format (DualModeHelper, not CloneBundleIdKey).
    if (isDualModeClone) {
        return DualModeHelper::GetDualModeBundleName(bundleName);
    }
    if (appIndex > 0) {
        return BundleCloneCommonHelper::GetCloneBundleIdKey(bundleName, appIndex);
    }
    return bundleName;
}

void EraseOldBundleIdEntry(std::map<int32_t, std::string> &bundleIdMap,
    int32_t oldBundleId, const std::string &effectiveName, bool &needRemoveOld)
{
    auto it = bundleIdMap.find(oldBundleId);
    if (it != bundleIdMap.end() && it->second == effectiveName) {
        bundleIdMap.erase(it);
        needRemoveOld = true;
        return;
    }
    APP_LOGW("UpdateBundleUid: oldBundleId %{public}d not matching effectiveName %{public}s in bundleIdMap_, "
        "may be duplicate bundleId scenario, skip erase", oldBundleId, effectiveName.c_str());
    if (access((std::string(ServiceConstants::HMDFS_CONFIG_PATH) + ServiceConstants::PATH_SEPARATOR +
        effectiveName).c_str(), F_OK) == 0) {
        needRemoveOld = true;
    }
}

void InsertNewBundleIdEntry(std::map<int32_t, std::string> &bundleIdMap,
    int32_t &lastAllocatedBundleId, int32_t newBundleId,
    const std::string &effectiveName, bool &needSaveBundleId)
{
    auto insertResult = bundleIdMap.emplace(newBundleId, effectiveName);
    if (!insertResult.second) {
        if (insertResult.first->second != effectiveName) {
            APP_LOGW("UpdateBundleUid: newBundleId %{public}d already in use by %{public}s, overwriting",
                newBundleId, insertResult.first->second.c_str());
        }
        bundleIdMap[newBundleId] = effectiveName;
    }
    if (newBundleId > lastAllocatedBundleId) {
        lastAllocatedBundleId = newBundleId;
        needSaveBundleId = true;
    }
}
} // anonymous namespace

ErrCode BundleDataMgr::UpdateBundleUid(const std::string &bundleName, int32_t userId,
    int32_t appIndex, int32_t oldUid, int32_t newUid, bool isDualModeClone)
{
    if (bundleName.empty()) {
        return ERR_APPEXECFWK_INSTALL_BUNDLENAME_IS_EMPTY;
    }
    if (oldUid <= 0 || newUid <= 0) {
        APP_LOGE("UpdateBundleUid: invalid uid value");
        return ERR_APPEXECFWK_INSTALL_PARAM_ERROR;
    }
    int32_t oldBundleId = oldUid - userId * Constants::BASE_USER_RANGE;
    int32_t newBundleId = newUid - userId * Constants::BASE_USER_RANGE;
    if (oldBundleId == newBundleId) {
        APP_LOGD("UpdateBundleUid: bundle=%{public}s userId=%{public}d appIndex=%{public}d "
            "oldBundleId==newBundleId=%{public}d, skip",
            bundleName.c_str(), userId, appIndex, newBundleId);
        return ERR_OK;
    }

    std::string effectiveName = ComputeEffectiveName(bundleName, appIndex, isDualModeClone);
    APP_LOGI("UpdateBundleUid: bundle=%{public}s userId=%{public}d appIndex=%{public}d "
        "oldUid=%{public}d newUid=%{public}d oldBundleId=%{public}d newBundleId=%{public}d",
        bundleName.c_str(), userId, appIndex, oldUid, newUid, oldBundleId, newBundleId);
    bool needRemoveOld = false;
    bool needSaveBundleId = false;
    UpdateBundleIdMapForUid(oldBundleId, newBundleId, effectiveName,
        needRemoveOld, needSaveBundleId);
    UpdateFsConfigForUid(effectiveName, newBundleId, needRemoveOld, needSaveBundleId);
    return ERR_OK;
}

ErrCode BundleDataMgr::UpdateSandboxBundleUid(const std::string &bundleName, int32_t userId,
    int32_t appIndex, int32_t oldUid, int32_t newUid)
{
    if (bundleName.empty()) {
        return ERR_APPEXECFWK_INSTALL_BUNDLENAME_IS_EMPTY;
    }
    if (oldUid <= 0 || newUid <= 0) {
        APP_LOGE("UpdateSandboxBundleUid: invalid uid value");
        return ERR_APPEXECFWK_INSTALL_PARAM_ERROR;
    }
    int32_t oldBundleId = oldUid - userId * Constants::BASE_USER_RANGE;
    int32_t newBundleId = newUid - userId * Constants::BASE_USER_RANGE;
    if (oldBundleId == newBundleId) {
        APP_LOGD("UpdateSandboxBundleUid: bundle=%{public}s userId=%{public}d appIndex=%{public}d "
            "oldBundleId==newBundleId=%{public}d, skip",
            bundleName.c_str(), userId, appIndex, newBundleId);
        return ERR_OK;
    }
    std::string effectiveName = std::to_string(appIndex) +
        Constants::FILE_UNDERLINE + bundleName;
    APP_LOGI("UpdateSandboxBundleUid: bundle=%{public}s userId=%{public}d appIndex=%{public}d "
        "oldUid=%{public}d newUid=%{public}d oldBundleId=%{public}d newBundleId=%{public}d",
        bundleName.c_str(), userId, appIndex, oldUid, newUid, oldBundleId, newBundleId);
    bool needRemoveOld = false;
    bool needSaveBundleId = false;
    UpdateBundleIdMapForUid(oldBundleId, newBundleId, effectiveName,
        needRemoveOld, needSaveBundleId);
    UpdateFsConfigForUid(effectiveName, newBundleId, needRemoveOld, needSaveBundleId);
    return ERR_OK;
}

void BundleDataMgr::UpdateBundleIdMapForUid(int32_t oldBundleId, int32_t newBundleId,
    const std::string &effectiveName, bool &needRemoveOld, bool &needSaveBundleId)
{
    std::unique_lock<std::shared_mutex> lock(bundleIdMapMutex_);
    EraseOldBundleIdEntry(bundleIdMap_, oldBundleId, effectiveName, needRemoveOld);
    InsertNewBundleIdEntry(bundleIdMap_, lastAllocatedBundleId_, newBundleId, effectiveName, needSaveBundleId);
    APP_LOGI("UpdateBundleUid: effectiveName=%{public}s oldBundleId=%{public}d newBundleId=%{public}d cursor=%{public}d",
        effectiveName.c_str(), oldBundleId, newBundleId, lastAllocatedBundleId_);
}

void BundleDataMgr::UpdateFsConfigForUid(const std::string &effectiveName, int32_t newBundleId,
    bool needRemoveOld, bool needSaveBundleId)
{
    if (needRemoveOld) {
        BundleUtil::RemoveFsConfig(effectiveName, ServiceConstants::HMDFS_CONFIG_PATH);
        BundleUtil::RemoveFsConfig(effectiveName, ServiceConstants::SHAREFS_CONFIG_PATH);
    }
    BundleUtil::MakeFsConfig(effectiveName, newBundleId, ServiceConstants::HMDFS_CONFIG_PATH);
    BundleUtil::MakeFsConfig(effectiveName, newBundleId, ServiceConstants::SHAREFS_CONFIG_PATH);
    if (needSaveBundleId) {
        SaveLastAllocatedBundleId();
    }
}

ErrCode BundleDataMgr::GenerateBundleId(const std::string &bundleName, int32_t &bundleId)
{
    std::unique_lock<std::shared_mutex> lock(bundleIdMapMutex_);
    if (bundleIdMap_.empty()) {
        APP_LOGD("first app install");
        bundleId = baseAppUid_;
        bundleIdMap_.emplace(bundleId, bundleName);
        lastAllocatedBundleId_ = bundleId;
        SaveLastAllocatedBundleId();
        return ERR_OK;
    }

    for (const auto &innerBundleId : bundleIdMap_) {
        if (innerBundleId.second == bundleName) {
            bundleId = innerBundleId.first;
            return ERR_OK;
        }
    }

    // Cursor-based allocation: start from lastAllocated+1 to avoid
    // immediately reusing a bundleId that was just freed by uninstall.
    // - Normal: cursor==max, next slot is naturally free
    // - After uninstall: cursor > max, skipping the just-freed hole
    // - Full map: wraps around to find the first free slot
    int32_t start = lastAllocatedBundleId_;
    int32_t cursor = start;
    do {
        cursor = (cursor >= Constants::MAX_APP_UID) ? baseAppUid_ : cursor + 1;
        if (bundleIdMap_.find(cursor) == bundleIdMap_.end()) {
            APP_LOGD("the %{public}d app install bundleName:%{public}s", cursor, bundleName.c_str());
            bundleId = cursor;
            bundleIdMap_.emplace(bundleId, bundleName);
            BundleUtil::MakeFsConfig(bundleName, bundleId, ServiceConstants::HMDFS_CONFIG_PATH);
            BundleUtil::MakeFsConfig(bundleName, bundleId, ServiceConstants::SHAREFS_CONFIG_PATH);
            lastAllocatedBundleId_ = bundleId;
            SaveLastAllocatedBundleId();
            return ERR_OK;
        }
    } while (cursor != start);

    APP_LOGW("the bundleId exceeding the maximum value, bundleName:%{public}s", bundleName.c_str());
    return ERR_APPEXECFWK_INSTALL_BUNDLEID_EXCEED_MAX_NUMBER;
}

void BundleDataMgr::SaveLastAllocatedBundleId()
{
    auto bmsPara = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    if (bmsPara != nullptr) {
        bmsPara->SaveBmsParam(LAST_ALLOCATED_BUNDLE_ID_KEY, std::to_string(lastAllocatedBundleId_));
    }
}

ErrCode BundleDataMgr::SetAlternateModuleState(const std::string &bundleName,
    const std::string &moduleName, int64_t versionCode, bool enabled)
{
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    auto &mutex = GetBundleMutex(bundleName);
    std::lock_guard bundleLock {mutex};
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto it = bundleInfos_.find(bundleName);
    if (it == bundleInfos_.end() || it->second.GetApplicationBundleType() != BundleType::SHARED) {
        APP_LOGW("shared bundle %{private}s not found", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    bool currentEnabled = false;
    ErrCode result = it->second.GetAlternateModuleState(moduleName, versionCode, currentEnabled);
    if (result != ERR_OK) {
        APP_LOGE("get alternate module state failed, errCode: %{public}d", result);
        return result;
    }
    if (currentEnabled == enabled) {
        return ERR_OK;
    }
    InnerBundleInfo updated = it->second;
    result = updated.SetAlternateModuleState(moduleName, versionCode, enabled);
    if (result != ERR_OK) {
        APP_LOGE("set alternate module state failed, bundleName: %{private}s, moduleName: %{private}s, "
            "versionCode: %{public}lld, errCode: %{public}d",
            bundleName.c_str(), moduleName.c_str(), static_cast<long long>(versionCode), result);
        return result;
    }
    if (dataStorage_ == nullptr || !dataStorage_->SaveStorageBundleInfo(updated)) {
        APP_LOGE("persist alternate module state failed");
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    it->second = updated;
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAlternateModuleState(const std::string &bundleName,
    const std::string &moduleName, int64_t versionCode, bool &enabled) const
{
    enabled = false;
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto it = bundleInfos_.find(bundleName);
    if (it == bundleInfos_.end() || it->second.GetApplicationBundleType() != BundleType::SHARED) {
        APP_LOGW("shared bundle %{private}s not found", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    ErrCode result = it->second.GetAlternateModuleState(moduleName, versionCode, enabled);
    if (result != ERR_OK) {
        APP_LOGE("get alternate module state failed, bundleName: %{private}s, moduleName: %{private}s, "
            "versionCode: %{public}lld, errCode: %{public}d",
            bundleName.c_str(), moduleName.c_str(), static_cast<long long>(versionCode), result);
    }
    return result;
}

ErrCode BundleDataMgr::SetModuleUpgradeFlag(const std::string &bundleName,
    const std::string &moduleName, const int32_t upgradeFlag)
{
    APP_LOGD("SetModuleUpgradeFlag %{public}d", upgradeFlag);
    if (bundleName.empty() || moduleName.empty()) {
        APP_LOGW("bundleName or moduleName is empty");
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleInfo &newInfo = infoItem->second;
    ErrCode setFlag = newInfo.SetModuleUpgradeFlag(moduleName, upgradeFlag);
    if (setFlag == ERR_OK) {
        if (dataStorage_->SaveStorageBundleInfo(newInfo)) {
            return ERR_OK;
        }
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    APP_LOGW("dataStorage SetModuleUpgradeFlag %{public}s failed", bundleName.c_str());
    return setFlag;
}

int32_t BundleDataMgr::GetModuleUpgradeFlag(const std::string &bundleName, const std::string &moduleName) const
{
    APP_LOGD("bundleName is bundleName:%{public}s, moduleName:%{public}s", bundleName.c_str(), moduleName.c_str());
    if (bundleName.empty() || moduleName.empty()) {
        APP_LOGW("bundleName or moduleName is empty");
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return false;
    }
    InnerBundleInfo newInfo = infoItem->second;
    return newInfo.GetModuleUpgradeFlag(moduleName);
}

void BundleDataMgr::RecycleUidAndGid(const InnerBundleInfo &info)
{
    auto userInfos = info.GetInnerBundleUserInfos();
    if (userInfos.empty()) {
        APP_LOGE("user infos is empty");
        return;
    }

    auto innerBundleUserInfo = userInfos.begin()->second;
    int32_t bundleId = innerBundleUserInfo.uid -
        innerBundleUserInfo.bundleUserInfo.userId * Constants::BASE_USER_RANGE;
    std::unique_lock<std::shared_mutex> lock(bundleIdMapMutex_);
    auto infoItem = bundleIdMap_.find(bundleId);
    if (infoItem == bundleIdMap_.end()) {
        return;
    }

    // The uninstall reservation is keyed by the record identity: a dual-mode clone
    // reserves under the prefixed name, a user-isolate record under the
    // user-record key (u<userId>+<bundleName>).
    std::string reservationKey = info.GetBundleName();
    if (info.IsDualModeCloneApp()) {
        reservationKey = DualModeHelper::GetDualModeBundleName(info.GetBundleName());
    } else if (info.GetRecordUserId() > 0) {
        // > 0 rather than != INVALID: a dirty recordUserId=0 row (the 0
        // user is outside the isolate domain) has an unbuildable key; keep the
        // bare-name reservation key instead of handing an empty key to the lookup.
        reservationKey = UserRecordKeyHelper::MakeUserRecordKey(info.GetRecordUserId(),
            info.GetBundleName());
    }
    UninstallBundleInfo uninstallBundleInfo;
    if (GetUninstallBundleInfo(reservationKey, uninstallBundleInfo)) {
        return;
    }
    bundleIdMap_.erase(bundleId);
    // The fs-config paths keep the file-layout name: the dual-mode prefix doubles as
    // the path segment; a user-isolate record keeps the shared (bare) layout.
    const std::string fsConfigName = info.IsDualModeCloneApp()
        ? DualModeHelper::GetDualModeBundleName(info.GetBundleName())
        : info.GetBundleName();
    BundleUtil::RemoveFsConfig(fsConfigName, ServiceConstants::HMDFS_CONFIG_PATH);
    BundleUtil::RemoveFsConfig(fsConfigName, ServiceConstants::SHAREFS_CONFIG_PATH);
}

bool BundleDataMgr::RestoreUidAndGid()
{
    for (const auto &info : bundleInfos_) {
        RestoreUidAndGidForRecordNoLock(info.second, Constants::EMPTY_STRING);
    }
    // === USER_ISOLATE: the isolate layer restores under the user-record identity
    for (const auto &userItem : userBundleInfos_) {
        for (const auto &infoItem : userItem.second) {
            RestoreUidAndGidForRecordNoLock(infoItem.second,
                UserRecordKeyHelper::MakeUserRecordKey(userItem.first, infoItem.first));
        }
    }
    // Restore persisted cursor from BmsParam to survive reboot.
    // Always attempt to read the persisted value regardless of map fullness.
    // Example: after uninstalling bundleId 10001 (cursor persisted as 10001),
    // map shrinks to {10000}. On reboot, if we fall back to max(map)==10000,
    // the next allocation would immediately reuse 10001 — defeating the purpose.
    bool restored = false;
    auto bmsPara = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    if (bmsPara != nullptr) {
        std::string val;
        if (bmsPara->GetBmsParam(LAST_ALLOCATED_BUNDLE_ID_KEY, val)) {
            int32_t persisted = 0;
            if (OHOS::StrToInt(val, persisted)
                && persisted >= baseAppUid_ && persisted < Constants::MAX_APP_UID) {
                lastAllocatedBundleId_ = persisted;
                restored = true;
            } else {
                APP_LOGW("lastAllocatedBundleId value invalid, ignored: %{public}s", val.c_str());
            }
        }
    }
    // Fallback: use max key from restored bundleIdMap_
    if (!restored && !bundleIdMap_.empty()) {
        lastAllocatedBundleId_ = bundleIdMap_.rbegin()->first;
    }
    RestoreUidAndGidFromUninstallInfo();
    return true;
}

void BundleDataMgr::RestoreUidAndGidForRecordNoLock(const InnerBundleInfo &innerBundleInfo,
    const std::string &userRecordKey)
{
    bool onlyInsertOne = false;
    for (const auto &infoItem : innerBundleInfo.GetInnerBundleUserInfos()) {
        auto innerBundleUserInfo = infoItem.second;
        AddUserId(innerBundleUserInfo.bundleUserInfo.userId);
        // Same guard as the clone loop below: a corrupt main record (uid <= 0,
        // OTA / corruption leftovers) must not poison the id map or the fs
        // config. The user id registration above still runs so the user set
        // stays complete.
        if (innerBundleUserInfo.uid <= 0) {
            continue;
        }
        // === DUAL_MODE / USER_ISOLATE: the id-map registration name and the
        // fs-config layout name are distinct identities. A dual-mode clone uses the
        // prefixed name for both (the prefix doubles as the file path segment,
        // matching what CreateBundleDataDir used at install time). A user-isolate
        // record registers in the id map under the whole-record user-record key
        // (u<userId>+<bundleName>) but keeps the shared (bare)
        // file layout for fs config, matching what RecycleUidAndGid removes on
        // uninstall (RemoveFsConfig keys the isolate record by its bare name).
        // The two prefixed families are mutually exclusive (first character
        // differs), so the branches can never both apply. ===
        std::string restoreName = innerBundleUserInfo.bundleName;
        std::string fsConfigName = innerBundleUserInfo.bundleName;
        if (!userRecordKey.empty()) {
            restoreName = userRecordKey;
        } else if (innerBundleInfo.IsDualModeCloneApp()) {
            restoreName = DualModeHelper::GetDualModeBundleName(innerBundleUserInfo.bundleName);
            fsConfigName = restoreName;
        }
        if (!onlyInsertOne) {
            onlyInsertOne = true;
            int32_t bundleId = innerBundleUserInfo.uid -
                innerBundleUserInfo.bundleUserInfo.userId * Constants::BASE_USER_RANGE;
            // Same range check as RestoreUidAndGidFromUninstallInfo: a
            // corrupt record must not poison the id map or the fs config.
            // Only the main write is skipped — the clone/cli identities of
            // this user are independent records and still restore below.
            if (bundleId < Constants::BASE_APP_UID || bundleId >= Constants::MAX_APP_UID) {
                APP_LOGW("invalid main bundleId %{public}d, uid %{public}d", bundleId,
                    innerBundleUserInfo.uid);
                onlyInsertOne = false;
            } else {
                std::unique_lock<std::shared_mutex> lock(bundleIdMapMutex_);
                auto item = bundleIdMap_.find(bundleId);
                if (item == bundleIdMap_.end()) {
                    bundleIdMap_.emplace(bundleId, restoreName);
                } else {
                    bundleIdMap_[bundleId] = restoreName;
                }
                BundleUtil::MakeFsConfig(fsConfigName, bundleId, ServiceConstants::HMDFS_CONFIG_PATH);
                BundleUtil::MakeFsConfig(fsConfigName, bundleId,
                    ServiceConstants::SHAREFS_CONFIG_PATH);
                BundleUtil::MakeFsConfig(fsConfigName, ServiceConstants::HMDFS_CONFIG_PATH,
                    innerBundleInfo.GetAppProvisionType(), Constants::APP_PROVISION_TYPE_FILE_NAME);
            }
        }
        // appClone
        std::string bundleName = innerBundleInfo.GetBundleName();
        std::map<std::string, InnerBundleCloneInfo> &clones = innerBundleUserInfo.cloneInfos;
        for (auto iter = clones.begin(); iter != clones.end(); iter++) {
            auto &cloneInfo = iter->second;
            if (cloneInfo.uid <= 0) {
                // Same guard as the main user info: a corrupt record must
                // not poison the id map or the fs config.
                continue;
            }
            int32_t bundleId = cloneInfo.uid - cloneInfo.userId * Constants::BASE_USER_RANGE;
            if (bundleId < Constants::BASE_APP_UID || bundleId >= Constants::MAX_APP_UID) {
                APP_LOGW("invalid clone bundleId %{public}d, uid %{public}d", bundleId, cloneInfo.uid);
                continue;
            }
            std::string cloneBundleName =
                BundleCloneCommonHelper::GetCloneBundleIdKey(bundleName, cloneInfo.appIndex);
            std::unique_lock<std::shared_mutex> lock(bundleIdMapMutex_);
            auto item = bundleIdMap_.find(bundleId);
            if (item == bundleIdMap_.end()) {
                bundleIdMap_.emplace(bundleId, cloneBundleName);
            } else {
                bundleIdMap_[bundleId] = cloneBundleName;
            }
            BundleUtil::MakeFsConfig(cloneBundleName, bundleId, ServiceConstants::HMDFS_CONFIG_PATH);
            BundleUtil::MakeFsConfig(cloneBundleName, bundleId,
                ServiceConstants::SHAREFS_CONFIG_PATH);
            BundleUtil::MakeFsConfig(innerBundleUserInfo.bundleName, ServiceConstants::HMDFS_CONFIG_PATH,
                innerBundleInfo.GetAppProvisionType(), Constants::APP_PROVISION_TYPE_FILE_NAME);
        }
        // cli sandbox
        const auto &cliSandboxInfos = innerBundleUserInfo.sandboxInfos;
        for (auto iter = cliSandboxInfos.begin(); iter != cliSandboxInfos.end(); iter++) {
            auto &cliInfo = iter->second;
            if (cliInfo.uid <= 0) {
                continue;
            }
            // A dedicated CLI uid carries its own derived bundleId and is
            // registered in the map like a clone identity. A legacy record
            // that still shares the main app uid (records created before
            // the dedicated-uid fix) derives the MAIN bundleId — registering
            // it would overwrite the main entry with the composite name
            // (the ON cross-check cannot catch it: the shared uid resolves
            // through sandboxInfos too), so it is skipped — the main entry
            // already resolves that uid.
            if (cliInfo.uid == innerBundleUserInfo.uid) {
                continue;
            }
            int32_t bundleId = cliInfo.uid - cliInfo.userId * Constants::BASE_USER_RANGE;
            if (bundleId < Constants::BASE_APP_UID || bundleId >= Constants::MAX_APP_UID) {
                APP_LOGW("invalid cli sandbox bundleId %{public}d, uid %{public}d", bundleId, cliInfo.uid);
                continue;
            }
            std::string cliBundleName =
                BundleCloneCommonHelper::GetCloneBundleIdKey(bundleName, cliInfo.appIndex);
            std::unique_lock<std::shared_mutex> lock(bundleIdMapMutex_);
            auto item = bundleIdMap_.find(bundleId);
            if (item == bundleIdMap_.end()) {
                bundleIdMap_.emplace(bundleId, cliBundleName);
            } else {
                bundleIdMap_[bundleId] = cliBundleName;
            }
            BundleUtil::MakeFsConfig(cliBundleName, bundleId, ServiceConstants::HMDFS_CONFIG_PATH);
            BundleUtil::MakeFsConfig(cliBundleName, bundleId,
                ServiceConstants::SHAREFS_CONFIG_PATH);
            BundleUtil::MakeFsConfig(innerBundleUserInfo.bundleName, ServiceConstants::HMDFS_CONFIG_PATH,
                innerBundleInfo.GetAppProvisionType(), Constants::APP_PROVISION_TYPE_FILE_NAME);
        }
    }
}

void BundleDataMgr::RestoreSandboxUidAndGid(std::map<int32_t, std::string> &bundleIdMap)
{
    if (sandboxAppHelper_ != nullptr) {
        std::unique_lock<std::shared_mutex> lock(bundleIdMapMutex_);
        sandboxAppHelper_->RestoreSandboxUidAndGid(bundleIdMap);
    }
}

std::mutex &BundleDataMgr::GetBundleMutex(const std::string &bundleName)
{
    bundleMutex_.lock_shared();
    auto it = bundleMutexMap_.find(bundleName);
    if (it == bundleMutexMap_.end()) {
        bundleMutex_.unlock_shared();
        std::unique_lock lock {bundleMutex_};
        return bundleMutexMap_[bundleName];
    }
    auto &bundleMutex = it->second;
    bundleMutex_.unlock_shared();
    return bundleMutex;
}

bool BundleDataMgr::GetProvisionId(const std::string &bundleName, std::string &provisionId) const
{
    APP_LOGD("GetProvisionId %{public}s", bundleName.c_str());
    if (bundleName.empty()) {
        APP_LOGW("bundleName empty");
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return false;
    }
    provisionId = infoItem->second.GetProvisionId();
    return true;
}

bool BundleDataMgr::GetAppFeature(const std::string &bundleName, std::string &appFeature) const
{
    APP_LOGD("GetAppFeature %{public}s", bundleName.c_str());
    if (bundleName.empty()) {
        APP_LOGW("bundleName empty");
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return false;
    }
    appFeature = infoItem->second.GetAppFeature();
    return true;
}

void BundleDataMgr::SetInitialUserFlag(bool flag)
{
    APP_LOGD("SetInitialUserFlag %{public}d", flag);
    if (!initialUserFlag_ && flag && bundlePromise_ != nullptr) {
        bundlePromise_->NotifyAllTasksExecuteFinished();
    }

    initialUserFlag_ = flag;
}

std::shared_ptr<IBundleDataStorage> BundleDataMgr::GetDataStorage() const
{
    return dataStorage_;
}

bool BundleDataMgr::GetAllFormsInfo(std::vector<FormInfo> &formInfos) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty");
        return false;
    }
    auto result = false;
    for (const auto &item : bundleInfos_) {
        if (item.second.IsDisabled()) {
            APP_LOGD("app %{public}s is disabled", item.second.GetBundleName().c_str());
            continue;
        }
        item.second.GetFormsInfoByApp(formInfos);
        result = true;
    }
    APP_LOGD("all the form infos find success");
    return result;
}

bool BundleDataMgr::GetFormsInfoByModule(
    const std::string &bundleName, const std::string &moduleName, std::vector<FormInfo> &formInfos) const
{
    if (bundleName.empty()) {
        APP_LOGW("bundle name is empty");
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty");
        return false;
    }
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("bundleName %{public}s not exist", bundleName.c_str());
        return false;
    }
    if (infoItem->second.IsDisabled()) {
        APP_LOGW("app %{public}s is disabled", infoItem->second.GetBundleName().c_str());
        return false;
    }
    infoItem->second.GetFormsInfoByModule(moduleName, formInfos);
    if (formInfos.empty()) {
        return false;
    }
    APP_LOGD("module forminfo find success");
    return true;
}

bool BundleDataMgr::GetFormsInfoByApp(const std::string &bundleName, std::vector<FormInfo> &formInfos) const
{
    if (bundleName.empty()) {
        APP_LOGW("bundle name is empty");
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty");
        return false;
    }
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("bundleName %{public}s not exist", bundleName.c_str());
        return false;
    }
    if (infoItem->second.IsDisabled()) {
        APP_LOGW("app %{public}s is disabled", infoItem->second.GetBundleName().c_str());
        return false;
    }
    infoItem->second.GetFormsInfoByApp(formInfos);
    APP_LOGD("App forminfo find success");
    return true;
}

void BundleDataMgr::UpdateShortcutInfoResId(const std::string &bundleName, const int32_t userId)
{
#ifdef GLOBAL_RESMGR_ENABLE
    std::vector<ShortcutInfo> shortcutInfos;
    shortcutVisibleStorage_->GetStorageShortcutInfos(bundleName, Constants::ALL_CLONE_APP_INDEX,
        userId, shortcutInfos, true);
    if (shortcutInfos.empty()) {
        APP_LOGW("shortcutInfos is empty");
        return;
    }
    auto ProcessResourceField = [](const std::shared_ptr<OHOS::Global::Resource::ResourceManager> &resManager,
        const std::string &prefix, const std::string &field, uint32_t &resId) {
        if (resManager == nullptr) {
            APP_LOGW("resManager is nullptr");
            return;
        }
        if (field.empty() || resId == 0) {
            return;
        }
        std::string resType = PREFIX_DOLLAR + prefix + COLON_SEPARATOR;
        std::string resourceName;
        if (field.compare(0, resType.size(), resType) == 0) {
            resourceName = PREFIX_APP + prefix + DOT_SEPARATOR + field.substr(resType.size());
        } else {
            resourceName = PREFIX_APP + prefix + DOT_SEPARATOR + field;
        }
        if (resManager->GetResId(resourceName, resId) != Global::Resource::SUCCESS) {
            APP_LOGW("Get resId by name error, name:%{public}s", resourceName.c_str());
        }
    };
    std::unordered_map<std::string, std::shared_ptr<OHOS::Global::Resource::ResourceManager>> resManagers;
    for (auto &info : shortcutInfos) {
        auto [iter, inserted] = resManagers.emplace(info.moduleName, nullptr);
        if (inserted) {
            iter->second = GetResourceManager(info.bundleName, info.moduleName, userId);
            if (iter->second == nullptr) {
                APP_LOGW("InitResourceManager failed");
                resManagers.erase(iter);
                continue;
            }
        }
        ProcessResourceField(iter->second, FIELD_MEDIA, info.icon, info.iconId);
        ProcessResourceField(iter->second, FIELD_STRING, info.label, info.labelId);
    }
    if (!shortcutVisibleStorage_->AddDynamicShortcutInfos(shortcutInfos, userId)) {
        APP_LOGE("rdb AddDynamicShortcutInfos failed");
    }
#else
    APP_LOGW("GLOBAL_RESMGR_ENABLE disable");
#endif
}

bool BundleDataMgr::GetShortcutInfos(
    const std::string &bundleName, int32_t userId, std::vector<ShortcutInfo> &shortcutInfos) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGW("input invalid userid, bundleName:%{public}s, userId:%{public}d", bundleName.c_str(), userId);
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo *innerBundleInfo = nullptr;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    if (ERR_OK != GetInnerBundleInfoForClone(
        bundleName, BundleFlag::GET_BUNDLE_DEFAULT, innerBundleInfo, requestUserId)) {
        APP_LOGW("GetShortcutInfos failed, bundleName:%{public}s, requestUserId:%{public}d",
            bundleName.c_str(), requestUserId);
        return false;
    }
#else
    if (!GetInnerBundleInfoWithFlags(
        bundleName, BundleFlag::GET_BUNDLE_DEFAULT, innerBundleInfo, requestUserId)) {
        APP_LOGW("GetShortcutInfos failed, bundleName:%{public}s, requestUserId:%{public}d",
            bundleName.c_str(), requestUserId);
        return false;
    }
#endif
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetShortcutInfos is null.");
        return false;
    }
    int32_t storageAppIndex = Constants::MAIN_APP_INDEX;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
    int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(*innerBundleInfo, responseUserId);
    if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
        LOG_NOFUNC_W(BMS_TAG_QUERY, "car mode: maybe all apps are disabled, bundleName:%{public}s",
            bundleName.c_str());
        return false;
    }
    storageAppIndex = enableAppIndex;
    LOG_NOFUNC_D(BMS_TAG_QUERY, "car mode: use appIndex:%{public}d, bundleName:%{public}s",
        storageAppIndex, bundleName.c_str());
#endif
    GetShortcutInfosByInnerBundleInfo(*innerBundleInfo, shortcutInfos);

    // dual-mode: the clone record reads/writes its shortcut visibility rows with appIndex 10000
    if (innerBundleInfo->IsDualModeCloneApp()) {
        storageAppIndex = ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
    }
    shortcutVisibleStorage_->GetStorageShortcutInfos(
        bundleName, storageAppIndex, requestUserId, shortcutInfos);
    RemoveInvalidShortcutInfo(shortcutInfos);
    shortcutEnabledStorage_->FilterShortcutInfosEnabled(bundleName, shortcutInfos);
    return true;
}

void BundleDataMgr::RemoveInvalidShortcutInfo(std::vector<ShortcutInfo> &shortcutInfos) const
{
    std::unordered_set<std::string> dynamicIds;
    for (const auto &info : shortcutInfos) {
        if (info.sourceType == DYNAMIC_SHORTCUT_TYPE) {
            dynamicIds.emplace(info.id);
        }
    }
    if (dynamicIds.empty()) {
        return;
    }
    shortcutInfos.erase(
        std::remove_if(shortcutInfos.begin(), shortcutInfos.end(),
            [&dynamicIds](const ShortcutInfo& info) {
                return info.sourceType != DYNAMIC_SHORTCUT_TYPE && dynamicIds.find(info.id) != dynamicIds.end();
            }), shortcutInfos.end());
}

std::string BundleDataMgr::TryGetRawDataByExtractor(const std::string &hapPath, const std::string &profileName,
    const AbilityInfo &abilityInfo) const
{
    std::string rawData;
    GetJsonProfileByExtractor(hapPath, profileName, rawData);
    if (rawData.empty()) { // if get failed ,try get from resmgr
        BundleMgrClient bundleMgrClient;
        std::vector<std::string> rawJson;
        if (!bundleMgrClient.GetResConfigFile(abilityInfo, META_DATA_SHORTCUTS_NAME, rawJson)) {
            APP_LOGD("GetResConfigFile return false");
            return "";
        }
        return rawJson.empty() ? "" : rawJson[0];
    }
    return rawData;
}

bool BundleDataMgr::ProcessShortcutInfo(const AbilityInfo &abilityInfo, ShortcutJson &shortcutJson) const
{
    std::string rawData;
    for (const auto &meta : abilityInfo.metadata) {
        if (meta.name.compare(META_DATA_SHORTCUTS_NAME) == 0) {
            std::string resName = meta.resource;
            std::string hapPath = abilityInfo.hapPath;
            size_t pos = resName.rfind(PROFILE_PREFIX);
            bool posValid = (pos != std::string::npos) && (pos != resName.length() - strlen(PROFILE_PREFIX));
            if (!posValid) {
                APP_LOGE("resName invalid %{public}s", resName.c_str());
                return false;
            }
            std::string profileName = PROFILE_PATH + resName.substr(pos + strlen(PROFILE_PREFIX)) + JSON_SUFFIX;
            rawData = TryGetRawDataByExtractor(hapPath, profileName, abilityInfo);
            break;
        }
    }
    if (rawData.empty()) {
        APP_LOGE("shortcutinfo is empty");
        return false;
    }
    nlohmann::json jsonObject = nlohmann::json::parse(rawData, nullptr, false, true);
    if (jsonObject.is_discarded()) {
        APP_LOGE("shortcuts json invalid");
        return false;
    }
    shortcutJson = jsonObject.get<ShortcutJson>();
    return true;
}

bool BundleDataMgr::GetShortcutInfosByInnerBundleInfo(
    const InnerBundleInfo &info, std::vector<ShortcutInfo> &shortcutInfos) const
{
    if (!info.GetIsNewVersion()) {
        info.GetShortcutInfos(shortcutInfos);
        SetDualModeCloneShortcutAppIndex(info, shortcutInfos);
        return true;
    }
    AbilityInfo abilityInfo;
    info.GetMainAbilityInfo(abilityInfo);
    if (abilityInfo.hapPath.empty() || abilityInfo.metadata.size() <= 0) {
        return false;
    }

    ShortcutJson shortcutJson;
    if (!ProcessShortcutInfo(abilityInfo, shortcutJson)) {
        return false;
    }
    for (const Shortcut &item : shortcutJson.shortcuts) {
        ShortcutInfo shortcutInfo;
        shortcutInfo.bundleName = abilityInfo.bundleName;
        shortcutInfo.moduleName = abilityInfo.moduleName;
        info.InnerProcessShortcut(item, shortcutInfo);
        shortcutInfo.sourceType = 1;
        APP_LOGI_NOFUNC("shortcutInfo: -n %{public}s, id %{public}s, iconId %{public}d, labelId %{public}d",
            shortcutInfo.bundleName.c_str(), shortcutInfo.id.c_str(), shortcutInfo.iconId, shortcutInfo.labelId);
        shortcutInfos.emplace_back(shortcutInfo);
    }
    (void)InnerProcessShortcutId(info.GetBundleUpdateTime(Constants::ALL_USERID), abilityInfo.hapPath, shortcutInfos);
    SetDualModeCloneShortcutAppIndex(info, shortcutInfos);
    return true;
}

void BundleDataMgr::SetDualModeCloneShortcutAppIndex(
    const InnerBundleInfo &info, std::vector<ShortcutInfo> &shortcutInfos) const
{
    // dual-mode: shortcut infos of a dual-mode clone record carry appIndex 10000
    if (!info.IsDualModeCloneApp()) {
        return;
    }
    for (auto &shortcutInfo : shortcutInfos) {
        shortcutInfo.appIndex = ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
    }
}

bool BundleDataMgr::GetShortcutInfosByAbilityInfo(const InnerBundleInfo &info, const AbilityInfo &abilityInfo,
    std::vector<ShortcutInfo> &shortcutInfos) const 
{
    if (abilityInfo.hapPath.empty() || abilityInfo.metadata.size() <= 0) {
        return false;
    }
    
    ShortcutJson shortcutJson;
    if (!ProcessShortcutInfo(abilityInfo, shortcutJson)) {
        return false;
    }
    for (const Shortcut &item : shortcutJson.shortcuts) {
        ShortcutInfo shortcutInfo;
        shortcutInfo.bundleName = abilityInfo.bundleName;
        shortcutInfo.moduleName = abilityInfo.moduleName;
        shortcutInfo.hostAbility = abilityInfo.name;
        info.InnerProcessShortcut(item, shortcutInfo);
        shortcutInfo.sourceType = 1;
        APP_LOGI_NOFUNC("shortcutInfo: -n %{public}s, id %{public}s, iconId %{public}d, labelId %{public}d",
            shortcutInfo.bundleName.c_str(), shortcutInfo.id.c_str(), shortcutInfo.iconId, shortcutInfo.labelId);
        shortcutInfos.emplace_back(shortcutInfo);
    }
    (void)InnerProcessShortcutId(info.GetBundleUpdateTime(Constants::ALL_USERID), abilityInfo.hapPath, shortcutInfos);
    return true;
}

#ifdef GLOBAL_RESMGR_ENABLE
std::shared_ptr<Global::Resource::ResourceManager> BundleDataMgr::GetResourceManager(const std::string &hapPath) const
{
    if (hapPath.empty()) {
        APP_LOGE("hapPath is empty");
        return nullptr;
    }
    std::shared_ptr<Global::Resource::ResourceManager> resourceManager(Global::Resource::CreateResourceManager());
    if (resourceManager == nullptr) {
        APP_LOGE("InitResMgr failed, -h:%{public}s", hapPath.c_str());
        return nullptr;
    }

    std::unique_ptr<Global::Resource::ResConfig> resConfig(Global::Resource::CreateResConfig());
    if (!resConfig) {
        APP_LOGE("resConfig is nullptr");
        return nullptr;
    }
    // A non-system manager never self-fills the device type: set it before the
    // first UpdateResConfig so device-qualified resources match correctly.
    resConfig->SetDeviceType(BundleUtil::GetDeviceType());
    resourceManager->UpdateResConfig(*resConfig);
    if (!resourceManager->AddResource(hapPath.c_str(), Global::Resource::SELECT_STRING)) {
        APP_LOGW("AddResource failed");
    }
    return resourceManager;
}
#endif

bool BundleDataMgr::CheckUpdateTimeWithBmsParam(const int64_t updateTime) const
{
    auto bmsPara = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    if (bmsPara == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "bmsPara is nullptr");
        return false;
    }
    std::string val;
    if (!bmsPara->GetBmsParam(ServiceConstants::BMS_SYSTEM_TIME_FOR_SHORTCUT, val)) {
        LOG_E(BMS_TAG_DEFAULT, "GetBmsParam BMS_SYSTEM_TIME_FOR_SHORTCUT failed");
        return false;
    }
    if (std::to_string(updateTime) < val) {
        LOG_W(BMS_TAG_DEFAULT, "updateTime is less than val");
        return false;
    }
    return true;
}

bool BundleDataMgr::InnerProcessShortcutId(const int64_t updateTime,
    const std::string &hapPath, std::vector<ShortcutInfo> &shortcutInfos) const
{
#ifdef GLOBAL_RESMGR_ENABLE
    bool needToParseShortcutId = false;
    for (const auto &info : shortcutInfos) {
        if (info.id.find(RESOURCE_STRING_PREFIX) == 0) {
            needToParseShortcutId = true;
            break;
        }
    }
    if (!needToParseShortcutId) {
        return false;
    }

    if (!CheckUpdateTimeWithBmsParam(updateTime)) {
        return false;
    }

    APP_LOGI("shortcut id conatins $string: need parse");
    auto resourceManager = GetResourceManager(hapPath);
    if (resourceManager == nullptr) {
        APP_LOGI("create resource mgr failed");
        return false;
    }

    for (auto &info : shortcutInfos) {
        if (info.id.find(RESOURCE_STRING_PREFIX) != 0) {
            continue;
        }
        uint32_t id = static_cast<uint32_t>(atoi(info.id.substr(std::string(RESOURCE_STRING_PREFIX).size()).c_str()));
        std::string shortcutId;
        OHOS::Global::Resource::RState errValue = resourceManager->GetStringById(id, shortcutId);
        if (errValue != OHOS::Global::Resource::RState::SUCCESS) {
            APP_LOGE("GetStringById failed, id:%{public}d", id);
            continue;
        }
        info.id = shortcutId;
    }
    return true;

#else
    return true;
#endif
}

ErrCode BundleDataMgr::GetShortcutInfoV9(
    const std::string &bundleName, int32_t userId, std::vector<ShortcutInfo> &shortcutInfos) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGW("input invalid userid, bundleName:%{public}s, userId:%{public}d", bundleName.c_str(), userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo *innerBundleInfo = nullptr;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    ErrCode ret = GetInnerBundleInfoForClone(bundleName,
        BundleFlag::GET_BUNDLE_DEFAULT, innerBundleInfo, requestUserId);
#else
    ErrCode ret = GetInnerBundleInfoWithFlagsV9(bundleName,
        BundleFlag::GET_BUNDLE_DEFAULT, innerBundleInfo, requestUserId);
#endif
    if (ret != ERR_OK) {
        APP_LOGD("GetInnerBundleInfoWithFlagsV9 failed, bundleName:%{public}s, requestUserId:%{public}d",
            bundleName.c_str(), requestUserId);
        return ret;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetShortcutInfoV9 is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    GetShortcutInfosByInnerBundleInfo(*innerBundleInfo, shortcutInfos);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
    int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(*innerBundleInfo, responseUserId);
    if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
        LOG_NOFUNC_W(BMS_TAG_QUERY, "GetShortcutInfoV9 clone enable -> enable all clone apps disabled, "
            "bundleName:%{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
    }
    for (auto &info : shortcutInfos) {
        info.appIndex = enableAppIndex;
    }
#endif

    // dual-mode: the clone record reads/writes its shortcut visibility rows with appIndex 10000
    int32_t storageAppIndex = innerBundleInfo->IsDualModeCloneApp() ?
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX : Constants::MAIN_APP_INDEX;
    shortcutVisibleStorage_->GetStorageShortcutInfos(
        bundleName, storageAppIndex, requestUserId, shortcutInfos);
    RemoveInvalidShortcutInfo(shortcutInfos);
    shortcutEnabledStorage_->FilterShortcutInfosEnabled(bundleName, shortcutInfos);
    return ERR_OK;
}

ErrCode BundleDataMgr::GetShortcutInfoByAppIndex(const std::string &bundleName, const int32_t appIndex,
    std::vector<ShortcutInfo> &shortcutInfos) const
{
    if ((appIndex < 0) || (appIndex > BundleFileUtil::GetCloneMaxCount() &&
        appIndex != ServiceConstants::DUAL_MODE_CLONE_APP_INDEX)) {
        APP_LOGE("name %{public}s invalid appIndex :%{public}d", bundleName.c_str(), appIndex);
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }
    int32_t requestUserId = GetUserId();
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGW("input invalid userid, bundleName:%{public}s, userId:%{public}d", bundleName.c_str(), requestUserId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo *innerBundleInfo = nullptr;
    int32_t flag = static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_DISABLE);
    ErrCode ret = GetInnerBundleInfoWithFlagsV9(bundleName, flag, innerBundleInfo, requestUserId, appIndex);
    if (ret != ERR_OK) {
        APP_LOGD("GetInnerBundleInfoWithFlagsV9 failed, bundleName:%{public}s, requestUserId:%{public}d",
            bundleName.c_str(), requestUserId);
        return ret;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetShortcutInfoByAppIndex is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    // dual-mode: a clone record always resolves to appIndex 10000 regardless of the request
    int32_t queryAppIndex = innerBundleInfo->IsDualModeCloneApp() ?
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX : appIndex;
    GetShortcutInfosByInnerBundleInfo(*innerBundleInfo, shortcutInfos);
    for (auto &info : shortcutInfos) {
        info.appIndex = queryAppIndex;
    }
    shortcutVisibleStorage_->GetStorageShortcutInfos(bundleName, queryAppIndex, requestUserId, shortcutInfos);
    RemoveInvalidShortcutInfo(shortcutInfos);
    shortcutEnabledStorage_->FilterShortcutInfosEnabled(bundleName, shortcutInfos);
    return ERR_OK;
}

ErrCode BundleDataMgr::GetShortcutInfoByAbility(const std::string &bundleName,
    const std::string &moduleName, const std::string &abilityName,
    int32_t userId, int32_t appIndex, std::vector<ShortcutInfo> &shortcutInfos) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE_NOFUNC("invalid userId, -n:%{public}s -u:%{public}d", bundleName.c_str(), userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    if ((appIndex < 0) || (appIndex > BundleFileUtil::GetCloneMaxCount() &&
        appIndex != ServiceConstants::DUAL_MODE_CLONE_APP_INDEX)) {
        APP_LOGE("name %{public}s invalid appIndex:%{public}d", bundleName.c_str(), appIndex);
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo *innerBundleInfo = nullptr;
    ErrCode ret = GetInnerBundleInfoWithFlagsV9(bundleName,
        BundleFlag::GET_BUNDLE_DEFAULT, innerBundleInfo, requestUserId, appIndex);
    if (ret != ERR_OK) {
        APP_LOGD("GetInnerBundleInfoWithFlagsV9 failed, -n:%{public}s, -u:%{public}d",
            bundleName.c_str(), requestUserId);
        return ret;
    }
    if (!innerBundleInfo) {
        APP_LOGE_NOFUNC("The InnerBundleInfo obtained by GetShortcutInfoByAbility is null.");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    // Find ability info
    AbilityInfo abilityInfo;
    ret = innerBundleInfo->FindAbilityInfo(moduleName, abilityName, abilityInfo);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("find ability failed -n:%{public}s -m:%{public}s -a:%{public}s", bundleName.c_str(),
            moduleName.c_str(), abilityName.c_str());
        return ret;
    }

    // Get all shortcut infos by abilityInfo
    std::vector<ShortcutInfo> allShortcutInfos;
    if (!innerBundleInfo->GetIsNewVersion()) {
        innerBundleInfo->GetShortcutInfos(allShortcutInfos);
    } else {
        (void)GetShortcutInfosByAbilityInfo(*innerBundleInfo, abilityInfo, allShortcutInfos);
    }
    
    // dual-mode: a clone record always resolves to appIndex 10000 regardless of the request
    int32_t queryAppIndex = innerBundleInfo->IsDualModeCloneApp() ?
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX : appIndex;
    for (auto &info : allShortcutInfos) {
        info.appIndex = queryAppIndex;
    }

    ProcessShortcutInfos(*innerBundleInfo, moduleName, abilityName, queryAppIndex, requestUserId, allShortcutInfos);

    // Filter by host ability
    for (const auto &shortcutInfo : allShortcutInfos) {
        if (shortcutInfo.moduleName == moduleName && shortcutInfo.hostAbility == abilityName) {
            shortcutInfos.emplace_back(shortcutInfo);
        }
    }

    return ERR_OK;
}

void BundleDataMgr::ProcessShortcutInfos(const InnerBundleInfo &innerBundleInfo, const std::string moduleName,
    const std::string abilityName, const int32_t appIndex,
    const int32_t requestUserId, std::vector<ShortcutInfo> &shortcutInfos) const
{
    auto moduleInfo = innerBundleInfo.GetInnerModuleInfoForEntry();
    std::string mainAbilityName = innerBundleInfo.GetMainAbility();
    std::string bundleName = innerBundleInfo.GetBundleName();
    if (!moduleInfo) {
        APP_LOGW("bundle %{public}s has no entry", bundleName.c_str());
        shortcutVisibleStorage_->GetStorageShortcutInfos(bundleName, appIndex,
            requestUserId, shortcutInfos, true);
        RemoveInvalidShortcutInfo(shortcutInfos);
    } else {
        if (moduleName == moduleInfo->moduleName && abilityName == mainAbilityName) {
            shortcutVisibleStorage_->GetStorageShortcutInfos(bundleName, appIndex,
                requestUserId, shortcutInfos);
            RemoveInvalidShortcutInfo(shortcutInfos);
            shortcutEnabledStorage_->FilterShortcutInfosEnabled(bundleName, shortcutInfos);
        } else {
            shortcutVisibleStorage_->GetStorageShortcutInfos(bundleName, appIndex,
                requestUserId, shortcutInfos, true);
            RemoveInvalidShortcutInfo(shortcutInfos);
        }
    }
    
    for (auto &shortcut : shortcutInfos) {
        if (shortcut.hostAbility.empty()) {
            shortcut.hostAbility = mainAbilityName;
        }
    }
}

bool BundleDataMgr::GetAllCommonEventInfo(const std::string &eventKey,
    std::vector<CommonEventInfo> &commonEventInfos) const
{
    if (eventKey.empty()) {
        APP_LOGW("event key is empty");
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty");
        return false;
    }
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        if (info.IsDisabled()) {
            APP_LOGD("app %{public}s is disabled", info.GetBundleName().c_str());
            continue;
        }
        info.GetCommonEvents(eventKey, commonEventInfos);
    }
    if (commonEventInfos.size() == 0) {
        APP_LOGW("commonEventInfos is empty");
        return false;
    }
    APP_LOGE("commonEventInfos find success");
    return true;
}

bool BundleDataMgr::SavePreInstallBundleInfo(
    const std::string &bundleName, const PreInstallBundleInfo &preInstallBundleInfo)
{
    if (preInstallDataStorage_ == nullptr) {
        APP_LOGW("preInstallDataStorage_ is nullptr");
        return false;
    }

    if (preInstallDataStorage_->SavePreInstallStorageBundleInfo(preInstallBundleInfo)) {
        APP_LOGD("write storage success bundle:%{public}s", bundleName.c_str());
        return true;
    }

    return false;
}

bool BundleDataMgr::DeletePreInstallBundleInfo(
    const std::string &bundleName, const PreInstallBundleInfo &preInstallBundleInfo)
{
    if (preInstallDataStorage_ == nullptr) {
        APP_LOGW("preInstallDataStorage_ is nullptr");
        return false;
    }

    if (preInstallDataStorage_->DeletePreInstallStorageBundleInfo(preInstallBundleInfo)) {
        APP_LOGD("Delete PreInstall Storage success bundle:%{public}s", bundleName.c_str());
        return true;
    }

    return false;
}

bool BundleDataMgr::GetPreInstallBundleInfo(
    const std::string &bundleName, PreInstallBundleInfo &preInstallBundleInfo)
{
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return false;
    }
    if (preInstallDataStorage_ == nullptr) {
        return false;
    }
    if (!preInstallDataStorage_->LoadPreInstallBundleInfo(bundleName, preInstallBundleInfo)) {
        APP_LOGW_NOFUNC("get preInstall bundleInfo failed -n: %{public}s", bundleName.c_str());
        return false;
    }
    return true;
}

bool BundleDataMgr::LoadAllPreInstallBundleInfos(std::vector<PreInstallBundleInfo> &preInstallBundleInfos)
{
    if (preInstallDataStorage_ == nullptr) {
        APP_LOGW("preInstallDataStorage_ is nullptr");
        return false;
    }

    if (preInstallDataStorage_->LoadAllPreInstallBundleInfos(preInstallBundleInfos)) {
        APP_LOGD("load all storage success");
        return true;
    }

    return false;
}

bool BundleDataMgr::SaveInnerBundleInfo(const InnerBundleInfo &info) const
{
    APP_LOGD("write install InnerBundleInfo to storage with bundle:%{public}s", info.GetBundleName().c_str());
    if (dataStorage_->SaveStorageBundleInfo(info)) {
        APP_LOGD("save install InnerBundleInfo successfully");
        return true;
    }
    APP_LOGW("save install InnerBundleInfo failed, bundleName:%{public}s", info.GetBundleName().c_str());
    return false;
}

bool BundleDataMgr::GetInnerBundleUserInfoByUserId(const std::string &bundleName,
    int32_t userId, InnerBundleUserInfo &innerBundleUserInfo) const
{
    APP_LOGD("get user info start: bundleName: (%{public}s)  userId: (%{public}d) ",
        bundleName.c_str(), userId);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return false;
    }

    if (bundleName.empty()) {
        APP_LOGW("bundle name is empty");
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos data is empty, bundleName:%{public}s", bundleName.c_str());
        return false;
    }

    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("bundleName:%{public}s not exist", bundleName.c_str());
        return false;
    }

    return infoItem->second.GetInnerBundleUserInfo(requestUserId, innerBundleUserInfo);
}

int32_t BundleDataMgr::GetUserId(int32_t userId) const
{
    if (userId == Constants::ANY_USERID || userId == Constants::ALL_USERID) {
        return userId;
    }

    if (userId == Constants::UNSPECIFIED_USERID) {
        userId = GetUserIdByCallingUid();
    }

    if (!HasUserId(userId)) {
        APP_LOGD("user is not existed");
        userId = Constants::INVALID_USERID;
    }

    return userId;
}

int32_t BundleDataMgr::GetUserIdByUid(int32_t uid) const
{
    return BundleUtil::GetUserIdByUid(uid);
}

void BundleDataMgr::AddUserId(int32_t userId)
{
    std::lock_guard<std::mutex> lock(multiUserIdSetMutex_);
    auto item = multiUserIdsSet_.find(userId);
    if (item != multiUserIdsSet_.end()) {
        return;
    }

    multiUserIdsSet_.insert(userId);
}

void BundleDataMgr::RemoveUserId(int32_t userId)
{
    bool removed = false;
    {
        std::lock_guard<std::mutex> lock(multiUserIdSetMutex_);
        auto item = multiUserIdsSet_.find(userId);
        if (item == multiUserIdsSet_.end()) {
            return;
        }
        multiUserIdsSet_.erase(item);
        removed = true;
    }
    if (removed) {
        // Clean up the stats cache for the removed user (RDB delete,
        // intentionally outside multiUserIdSetMutex_).
        BundleStatsCacheMgr::OnUserRemoved(userId);
    }
}

bool BundleDataMgr::HasUserId(int32_t userId) const
{
    std::lock_guard<std::mutex> lock(multiUserIdSetMutex_);
    return multiUserIdsSet_.find(userId) != multiUserIdsSet_.end();
}

int32_t BundleDataMgr::GetUserIdByCallingUid() const
{
    return BundleUtil::GetUserIdByCallingUid();
}

std::set<int32_t> BundleDataMgr::GetAllUser() const
{
    std::lock_guard<std::mutex> lock(multiUserIdSetMutex_);
    return multiUserIdsSet_;
}

void BundleDataMgr::CreateAppInstallDir(int32_t userId)
{
    std::string path = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::GALLERY_DOWNLOAD_PATH + std::to_string(userId);
    CreateDirParam createDirParam;
    createDirParam.bundleDirScene = BundleDirScene::SERVICE_BMS_GALLERY_DOWNLOAD_DIR;
    ErrCode ret = InstalldClient::GetInstance()->Mkdir(path,
        S_IRWXU | S_IRWXG | S_IXOTH | S_ISGID,
        Constants::FOUNDATION_UID, ServiceConstants::APP_INSTALL_GID, createDirParam);
    if (ret != ERR_OK) {
        APP_LOGE("create app install %{public}d failed", userId);
        return;
    }

    std::string appClonePath = path + ServiceConstants::GALLERY_CLONE_PATH;
    ret = InstalldClient::GetInstance()->Mkdir(appClonePath,
        S_IRWXU | S_IRWXG | S_IXOTH | S_ISGID,
        Constants::FOUNDATION_UID, ServiceConstants::APP_INSTALL_GID, createDirParam);
    if (ret != ERR_OK) {
        APP_LOGE("create app clone %{public}d failed", userId);
    }
}

void BundleDataMgr::RemoveAppInstallDir(int32_t userId)
{
    std::string path = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::GALLERY_DOWNLOAD_PATH + std::to_string(userId);
    ErrCode ret = InstalldClient::GetInstance()->RemoveDir(path, BundleDirScene::REMOVE_GALLERY_DOWNLOAD_DIR);
    if (ret != ERR_OK) {
        APP_LOGE("remove app install %{public}d failed", userId);
    }
}

bool BundleDataMgr::GetInnerBundleUserInfos(
    const std::string &bundleName, std::vector<InnerBundleUserInfo> &innerBundleUserInfos) const
{
    APP_LOGD("get all user info in bundle(%{public}s)", bundleName.c_str());
    if (bundleName.empty()) {
        APP_LOGW("bundle name is empty");
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos data is empty, bundleName:%{public}s", bundleName.c_str());
        return false;
    }

    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW_NOFUNC("%{public}s not exist", bundleName.c_str());
        return false;
    }

    for (auto userInfo : infoItem->second.GetInnerBundleUserInfos()) {
        innerBundleUserInfos.emplace_back(userInfo.second);
    }

    return !innerBundleUserInfos.empty();
}

std::string BundleDataMgr::GetAppPrivilegeLevel(const std::string &bundleName, int32_t userId)
{
    APP_LOGD("GetAppPrivilegeLevel:%{public}s, userId:%{public}d", bundleName.c_str(), userId);
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo *info = nullptr;
    if (!GetInnerBundleInfoWithFlags(bundleName, 0, info, userId)) {
        return Constants::EMPTY_STRING;
    }
    if (!info) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetAppPrivilegeLevel is null.");
        return Constants::EMPTY_STRING;
    }

    return info->GetAppPrivilegeLevel();
}

bool BundleDataMgr::QueryExtensionAbilityInfos(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &extensionInfos, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        LOG_E(BMS_TAG_QUERY, "invalid userId, userId:%{public}d", userId);
        return false;
    }

    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    std::string extensionName = element.GetAbilityName();
    LOG_D(BMS_TAG_QUERY, "bundleName:%{public}s extensionName:%{public}s",
        bundleName.c_str(), extensionName.c_str());
    // explicit query
    if (!bundleName.empty() && !extensionName.empty()) {
        ExtensionAbilityInfo info;
        if (ExplicitQueryExtensionInfo(want, flags, requestUserId, info, appIndex)) {
            extensionInfos.emplace_back(info);
        }
        LOG_NOFUNC_I(BMS_TAG_QUERY, "EQE size:%{public}zu %{public}s/%{public}s/%{public}s %{public}d %{public}d",
            extensionInfos.size(), bundleName.c_str(), element.GetModuleName().c_str(), extensionName.c_str(),
            userId, appIndex);
        return !extensionInfos.empty();
    }

    bool ret = ImplicitQueryExtensionInfos(want, flags, requestUserId, extensionInfos, appIndex);
    if (!ret) {
        LOG_D(BMS_TAG_QUERY,
            "implicit queryExtension error action:%{public}s uri:%{private}s type:%{public}s"
            " userId:%{public}d", want.GetAction().c_str(), want.GetUriString().c_str(), want.GetType().c_str(),
            requestUserId);
        return false;
    }
    if (extensionInfos.size() == 0) {
        LOG_W(BMS_TAG_QUERY, "no matching abilityInfo action:%{public}s uri:%{private}s type:%{public}s"
            " userId:%{public}d", want.GetAction().c_str(), want.GetUriString().c_str(), want.GetType().c_str(),
            requestUserId);
        return false;
    }
    LOG_D(BMS_TAG_QUERY, "query extensionAbilityInfo successfully");
    return true;
}

ErrCode BundleDataMgr::QueryExtensionAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &extensionInfos, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    std::string extensionName = element.GetAbilityName();
    LOG_D(BMS_TAG_QUERY, "bundle name:%{public}s, extension name:%{public}s",
        bundleName.c_str(), extensionName.c_str());
    // explicit query
    if (!bundleName.empty() && !extensionName.empty()) {
        ExtensionAbilityInfo info;
        ErrCode ret = ExplicitQueryExtensionInfoV9(want, flags, requestUserId, info, appIndex);
        if (ret == ERR_OK) {
            extensionInfos.emplace_back(info);
        }
        LOG_NOFUNC_I(BMS_TAG_QUERY, "ExplicitQueryExtension V9 size:%{public}zu -n %{public}s -e %{public}s"
            " -u %{public}d -i %{public}d", extensionInfos.size(), bundleName.c_str(), extensionName.c_str(),
            userId, appIndex);
        return ret;
    }
    ErrCode ret = ImplicitQueryExtensionInfosV9(want, flags, requestUserId, extensionInfos, appIndex);
    if (ret != ERR_OK) {
        LOG_D(BMS_TAG_QUERY, "ImplicitQueryExtensionInfosV9 error");
        return ret;
    }
    if (extensionInfos.empty()) {
        LOG_W(BMS_TAG_QUERY, "no matching abilityInfo action:%{public}s uri:%{private}s type:%{public}s"
            " userId:%{public}d", want.GetAction().c_str(), want.GetUriString().c_str(), want.GetType().c_str(),
            requestUserId);
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    LOG_D(BMS_TAG_QUERY, "QueryExtensionAbilityInfosV9 success");
    return ERR_OK;
}

ErrCode BundleDataMgr::QueryExtensionAbilityInfos(uint32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &extensionInfos, int32_t appIndex) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        LOG_E(BMS_TAG_QUERY, "invalid userId, userId:%{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    ErrCode ret = ImplicitQueryAllExtensionInfos(flags, requestUserId, extensionInfos, appIndex);
    if (ret != ERR_OK) {
        LOG_D(BMS_TAG_QUERY, "ImplicitQueryAllExtensionInfos error: %{public}d", ret);
        return ret;
    }
    if (extensionInfos.empty()) {
        LOG_W(BMS_TAG_QUERY, "no matching abilityInfo");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    LOG_D(BMS_TAG_QUERY, "success");
    return ERR_OK;
}

ErrCode BundleDataMgr::QueryExtensionAbilityInfosByExtensionTypeName(const std::string &typeName,
    uint32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &extensionInfos, int32_t appIndex) const
{
    LOG_I(BMS_TAG_QUERY, "query failed %{public}s %{public}d", typeName.c_str(), userId);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    ErrCode ret = ImplicitQueryAllExtensionInfos(
        flags, requestUserId, extensionInfos, appIndex, typeName);
    if (ret != ERR_OK) {
        LOG_W(BMS_TAG_QUERY, "ImplicitQueryAllExtensionInfos error: %{public}d", ret);
        return ret;
    }
    if (extensionInfos.empty()) {
        LOG_W(BMS_TAG_QUERY, "no matching abilityInfo");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    LOG_D(BMS_TAG_QUERY, "success");
    return ERR_OK;
}

void BundleDataMgr::GetOneExtensionInfosByExtensionTypeName(const std::string &typeName, uint32_t flags, int32_t userId,
    const InnerBundleInfo &info, std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex) const
{
    auto innerExtensionInfos = info.GetInnerExtensionInfos();
    for (const auto &item : innerExtensionInfos) {
        if (typeName != item.second.extensionTypeName) {
            continue;
        }
        ExtensionAbilityInfo extensionInfo = InnerExtensionInfo::ConvertToExtensionInfo(item.second);
        // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
        extensionInfo.appIndex = info.ResolveDualModeResponseAppIndex(extensionInfo.appIndex);
        infos.emplace_back(extensionInfo);
        return;
    }
}

bool BundleDataMgr::ExplicitQueryExtensionInfo(const Want &want, int32_t flags, int32_t userId,
    ExtensionAbilityInfo &extensionInfo, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    std::string moduleName = element.GetModuleName();
    std::string extensionName = element.GetAbilityName();
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo *innerBundleInfo = nullptr;
    if ((appIndex == 0) && (!GetInnerBundleInfoWithFlags(bundleName, flags, innerBundleInfo, requestUserId))) {
        LOG_W(BMS_TAG_QUERY, "ExplicitQueryExtensionInfo failed");
        return false;
    }
    InnerBundleInfo sandboxInfo;
    if (appIndex > Constants::INITIAL_SANDBOX_APP_INDEX) {
        if (sandboxAppHelper_ == nullptr) {
            LOG_W(BMS_TAG_QUERY, "sandboxAppHelper_ is nullptr");
            return false;
        }
        auto ret = sandboxAppHelper_->GetSandboxAppInfo(bundleName, appIndex, requestUserId, sandboxInfo);
        if (ret != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "GetSandboxAppInfo failed errCode %{public}d", ret);
            return false;
        }
        innerBundleInfo = &sandboxInfo;
    }
    if (appIndex > Constants::INITIAL_APP_INDEX && appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX) {
        bool res = GetInnerBundleInfoWithFlags(bundleName, flags, innerBundleInfo, requestUserId, appIndex);
        if (!res) {
            LOG_W(BMS_TAG_QUERY, "ExplicitQueryExtensionInfo failed");
            return false;
        }
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ExplicitQueryExtensionInfo is null.");
        return false;
    }
    auto extension = innerBundleInfo->FindExtensionInfo(moduleName, extensionName);
    if (!extension) {
        LOG_W(BMS_TAG_QUERY, "extensionAbility not found or disabled");
        return false;
    }
    if ((static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_PERMISSION) != GET_ABILITY_INFO_WITH_PERMISSION) {
        extension->permissions.clear();
    }
    if ((static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_METADATA) != GET_ABILITY_INFO_WITH_METADATA) {
        extension->metadata.clear();
    }
    if ((static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_SKILL) != GET_ABILITY_INFO_WITH_SKILL) {
        extension->skills.clear();
    }
    extensionInfo = (*extension);
    if ((static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_APPLICATION) == GET_ABILITY_INFO_WITH_APPLICATION) {
        int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
        innerBundleInfo->GetApplicationInfo(ApplicationFlag::GET_BASIC_APPLICATION_INFO |
            ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT, responseUserId,
            extensionInfo.applicationInfo, appIndex);
    }
    // set uid for NAPI cache use
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (innerBundleInfo->GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
        if (innerBundleUserInfoPtr) {
            extensionInfo.uid = innerBundleUserInfoPtr->uid;
            if (appIndex > 0 && appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX) {
                std::string key = InnerBundleUserInfo::AppIndexToKey(appIndex);
                if (innerBundleUserInfoPtr->cloneInfos.find(key) != innerBundleUserInfoPtr->cloneInfos.end()) {
                    auto cloneInfo = innerBundleUserInfoPtr->cloneInfos.at(key);
                    extensionInfo.uid = cloneInfo.uid;
                }
            }
        } else {
            LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ExplicitQueryExtensionInfo is null");
        }
    }
    // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
    extensionInfo.appIndex = innerBundleInfo->ResolveDualModeResponseAppIndex(appIndex);
    return true;
}

ErrCode BundleDataMgr::ExplicitQueryExtensionInfoV9(const Want &want, int32_t flags, int32_t userId,
    ExtensionAbilityInfo &extensionInfo, int32_t appIndex) const
{
    if (appIndex < 0) {
        LOG_E(BMS_TAG_QUERY, "ExplicitQueryExtensionInfoV9 appIndex out of range");
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }
    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    std::string moduleName = element.GetModuleName();
    std::string extensionName = element.GetAbilityName();
    LOG_D(BMS_TAG_QUERY, "bundleName:%{public}s, moduleName:%{public}s, abilityName:%{public}s",
        bundleName.c_str(), moduleName.c_str(), extensionName.c_str());
    LOG_D(BMS_TAG_QUERY, "flags:%{public}d, userId:%{public}d, appIndex:%{public}d",
        flags, userId, appIndex);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo *innerBundleInfo = nullptr;
    InnerBundleInfo sandboxInfo;
    if (appIndex == 0 || appIndex == Constants::DUAL_MODE_CLONE_APP_INDEX) {
        ErrCode ret = GetInnerBundleInfoWithFlagsV9(bundleName, flags, innerBundleInfo, requestUserId, appIndex);
        if (ret != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "ExplicitQueryExtensionInfoV9 failed");
            return ret;
        }
    } else if (appIndex > 0 && appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX) {
        ErrCode ret = GetInnerBundleInfoWithFlagsV9(bundleName, flags, innerBundleInfo, requestUserId, appIndex);
        if (ret != ERR_OK) {
            LOG_W(BMS_TAG_QUERY, "ExplicitQueryExtensionInfoV9 failed");
            return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
        }
    } else if (appIndex > Constants::INITIAL_SANDBOX_APP_INDEX) {
        if (sandboxAppHelper_ == nullptr) {
            LOG_W(BMS_TAG_QUERY, "sandboxAppHelper_ is nullptr");
            return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
        }
        auto ret = sandboxAppHelper_->GetSandboxAppInfo(bundleName, appIndex, requestUserId, sandboxInfo);
        if (ret != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "GetSandboxAppInfo failed errCode %{public}d", ret);
            return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
        }
        innerBundleInfo = &sandboxInfo;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ExplicitQueryExtensionInfoV9 is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto extension = innerBundleInfo->FindExtensionInfo(moduleName, extensionName);
    if (!extension) {
        LOG_W(BMS_TAG_QUERY, "extensionAbility not found or disabled");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_PERMISSION)) !=
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_PERMISSION)) {
        extension->permissions.clear();
    }
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_METADATA)) !=
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_METADATA)) {
        extension->metadata.clear();
    }
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_SKILL)) !=
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_SKILL)) {
        extension->skills.clear();
    }
    extensionInfo = (*extension);
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_APPLICATION)) ==
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_APPLICATION)) {
        int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
        innerBundleInfo->GetApplicationInfoV9(
            static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_DEFAULT),
            responseUserId, extensionInfo.applicationInfo, appIndex);
    }
    // set uid for NAPI cache use
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (innerBundleInfo->GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
        if (innerBundleUserInfoPtr) {
            extensionInfo.uid = innerBundleUserInfoPtr->uid;
            if (appIndex > 0 && appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX) {
                std::string key = InnerBundleUserInfo::AppIndexToKey(appIndex);
                if (innerBundleUserInfoPtr->cloneInfos.find(key) != innerBundleUserInfoPtr->cloneInfos.end()) {
                    auto cloneInfo = innerBundleUserInfoPtr->cloneInfos.at(key);
                    extensionInfo.uid = cloneInfo.uid;
                }
            }
        } else {
            LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ExplicitQueryExtensionInfoV9 is null");
        }
    }
    // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
    extensionInfo.appIndex = innerBundleInfo->ResolveDualModeResponseAppIndex(appIndex);
    return ERR_OK;
}

void BundleDataMgr::FilterExtensionAbilityInfosByModuleName(const std::string &moduleName,
    std::vector<ExtensionAbilityInfo> &extensionInfos) const
{
    LOG_D(BMS_TAG_QUERY, "FilterExtensionAbilityInfos moduleName: %{public}s", moduleName.c_str());
    if (moduleName.empty()) {
        return;
    }
    for (auto iter = extensionInfos.begin(); iter != extensionInfos.end();) {
        if (iter->moduleName != moduleName) {
            iter = extensionInfos.erase(iter);
        } else {
            ++iter;
        }
    }
}

bool BundleDataMgr::ImplicitQueryExtensionInfos(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &extensionInfos, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (want.GetAction().empty() && want.GetEntities().empty()
        && want.GetUriString().empty() && want.GetType().empty() && want.GetStringParam(LINK_FEATURE).empty()) {
        LOG_W(BMS_TAG_QUERY, "param invalid");
        return false;
    }
    LOG_D(BMS_TAG_QUERY, "action:%{public}s, uri:%{private}s, type:%{public}s",
        want.GetAction().c_str(), want.GetUriString().c_str(), want.GetType().c_str());
    LOG_D(BMS_TAG_QUERY, "flags:%{public}d, userId:%{public}d", flags, userId);

    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::string bundleName = want.GetElement().GetBundleName();
    if (!bundleName.empty()) {
        // query in current bundle
        if (!ImplicitQueryCurExtensionInfos(want, flags, requestUserId, extensionInfos, appIndex)) {
            LOG_D(BMS_TAG_QUERY, "ImplicitQueryCurExtension failed, bundleName:%{public}s",
                bundleName.c_str());
            return false;
        }
    } else {
        // query all
        ImplicitQueryAllExtensionInfos(want, flags, requestUserId, extensionInfos, appIndex);
    }
    // sort by priority, descending order.
    if (extensionInfos.size() > 1) {
        std::stable_sort(extensionInfos.begin(), extensionInfos.end(),
            [](ExtensionAbilityInfo a, ExtensionAbilityInfo b) { return a.priority > b.priority; });
    }
    return true;
}

ErrCode BundleDataMgr::ImplicitQueryExtensionInfosV9(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &extensionInfos, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (want.GetAction().empty() && want.GetEntities().empty()
        && want.GetUriString().empty() && want.GetType().empty() && want.GetStringParam(LINK_FEATURE).empty()) {
        LOG_W(BMS_TAG_QUERY, "param invalid");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    LOG_D(BMS_TAG_QUERY, "action:%{public}s, uri:%{private}s, type:%{public}s",
        want.GetAction().c_str(), want.GetUriString().c_str(), want.GetType().c_str());
    LOG_D(BMS_TAG_QUERY, "flags:%{public}d, userId:%{public}d", flags, userId);

    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::string bundleName = want.GetElement().GetBundleName();
    if (!bundleName.empty()) {
        // query in current bundle
        ErrCode ret = ImplicitQueryCurExtensionInfosV9(want, flags, requestUserId, extensionInfos, appIndex);
        if (ret != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "ImplicitQueryCurExtensionInfos failed, bundleName:%{public}s",
                bundleName.c_str());
            return ret;
        }
    } else {
        // query all
        ImplicitQueryAllExtensionInfosV9(want, flags, requestUserId, extensionInfos, appIndex);
    }
    // sort by priority, descending order.
    if (extensionInfos.size() > 1) {
        std::stable_sort(extensionInfos.begin(), extensionInfos.end(),
            [](ExtensionAbilityInfo a, ExtensionAbilityInfo b) { return a.priority > b.priority; });
    }
    return ERR_OK;
}

bool BundleDataMgr::ImplicitQueryCurExtensionInfos(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "begin to ImplicitQueryCurExtensionInfos");
    int32_t appFlags = (static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_DISABLE)
        ? GET_APPLICATION_INFO_WITH_DISABLE : GET_BASIC_APPLICATION_INFO;
    std::string bundleName = want.GetElement().GetBundleName();
    const InnerBundleInfo *innerBundleInfo = nullptr;
    if ((appIndex == 0) && (!GetInnerBundleInfoWithFlags(bundleName, appFlags, innerBundleInfo, userId))) {
        LOG_D(BMS_TAG_QUERY, "ImplicitQueryExtensionAbilityInfos failed, bundleName:%{public}s",
            bundleName.c_str());
        return false;
    }
    InnerBundleInfo sandboxInfo;
    if (appIndex > Constants::INITIAL_SANDBOX_APP_INDEX) {
        if (sandboxAppHelper_ == nullptr) {
            LOG_W(BMS_TAG_QUERY, "sandboxAppHelper_ is nullptr");
            return false;
        }
        auto ret = sandboxAppHelper_->GetSandboxAppInfo(bundleName, appIndex, userId, sandboxInfo);
        if (ret != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "GetSandboxAppInfo failed errCode %{public}d", ret);
            return false;
        }
        innerBundleInfo = &sandboxInfo;
    }
    if (appIndex > 0 && appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX) {
        bool ret = GetInnerBundleInfoWithFlags(bundleName, appFlags, innerBundleInfo, userId, appIndex);
        if (!ret) {
            LOG_D(BMS_TAG_QUERY, "ImplicitQueryExtensionAbilityInfos failed errCode %{public}d", ret);
            return false;
        }
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ImplicitQueryCurExtensionInfos is null.");
        return false;
    }
    int32_t responseUserId = innerBundleInfo->GetResponseUserId(userId);
    GetMatchExtensionInfos(want, flags, responseUserId, *innerBundleInfo, infos, appIndex);
    FilterExtensionAbilityInfosByModuleName(want.GetElement().GetModuleName(), infos);
    LOG_D(BMS_TAG_QUERY, "finish to ImplicitQueryCurExtensionInfos");
    return true;
}

ErrCode BundleDataMgr::ImplicitQueryCurExtensionInfosV9(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "begin to ImplicitQueryCurExtensionInfosV9");
    if (appIndex < 0) {
        LOG_E(BMS_TAG_QUERY, "ImplicitQueryCurExtensionInfosV9 appIndex out of range");
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }
    std::string bundleName = want.GetElement().GetBundleName();
    const InnerBundleInfo *innerBundleInfo = nullptr;
    InnerBundleInfo sandboxInfo;
    if (appIndex == 0) {
        ErrCode ret = GetInnerBundleInfoWithFlagsV9(bundleName, flags, innerBundleInfo, userId);
        if (ret != ERR_OK) {
            LOG_W(BMS_TAG_QUERY, "GetInnerBundleInfoWithFlagsV9 failed, bundleName:%{public}s",
                bundleName.c_str());
            return ret;
        }
    } else if (appIndex > 0 && appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX) {
        ErrCode ret = GetInnerBundleInfoWithFlagsV9(bundleName, flags, innerBundleInfo, userId, appIndex);
        if (ret != ERR_OK) {
            LOG_W(BMS_TAG_QUERY, "GetInnerBundleInfoWithFlagsV9 failed, bundleName:%{public}s",
                bundleName.c_str());
            return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
        }
    } else if (appIndex > Constants::INITIAL_SANDBOX_APP_INDEX) {
        if (sandboxAppHelper_ == nullptr) {
            LOG_W(BMS_TAG_QUERY, "sandboxAppHelper_ is nullptr");
            return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
        }
        auto ret = sandboxAppHelper_->GetSandboxAppInfo(bundleName, appIndex, userId, sandboxInfo);
        if (ret != ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "GetSandboxAppInfo failed errCode %{public}d", ret);
            return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
        }
        innerBundleInfo = &sandboxInfo;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ImplicitQueryCurExtensionInfosV9 is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    int32_t responseUserId = innerBundleInfo->GetResponseUserId(userId);
    GetMatchExtensionInfosV9(want, flags, responseUserId, *innerBundleInfo, infos, appIndex);
    FilterExtensionAbilityInfosByModuleName(want.GetElement().GetModuleName(), infos);
    LOG_D(BMS_TAG_QUERY, "finish to ImplicitQueryCurExtensionInfosV9");
    return ERR_OK;
}

void BundleDataMgr::ImplicitQueryAllExtensionInfos(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "begin to ImplicitQueryAllExtensionInfos");
    int32_t appFlags = (static_cast<uint32_t>(flags) & GET_ABILITY_INFO_WITH_DISABLE)
        ? GET_APPLICATION_INFO_WITH_DISABLE : GET_BASIC_APPLICATION_INFO;
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        LOG_E(BMS_TAG_QUERY, "invalid userId, userId:%{public}d", userId);
        return;
    }

    // query from bundleInfos_
    if (appIndex == 0) {
        for (const auto &item : bundleInfos_) {
            const InnerBundleInfo &innerBundleInfo = item.second;
            int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
            if (CheckInnerBundleInfoWithFlags(innerBundleInfo, appFlags, responseUserId) != ERR_OK) {
                continue;
            }
            GetMatchExtensionInfos(want, flags, responseUserId, innerBundleInfo, infos);
        }
    } else if (appIndex > Constants::INITIAL_SANDBOX_APP_INDEX) {
        // query from sandbox manager for sandbox bundle
        if (sandboxAppHelper_ == nullptr) {
            LOG_W(BMS_TAG_QUERY, "sandboxAppHelper_ is nullptr");
            return;
        }
        auto sandboxMap = sandboxAppHelper_->GetSandboxAppInfoMap();
        for (const auto &item : sandboxMap) {
            InnerBundleInfo info;
            size_t pos = item.first.rfind(Constants::FILE_UNDERLINE);
            if (pos == std::string::npos) {
                LOG_W(BMS_TAG_QUERY, "sandbox map contains invalid element");
                continue;
            }
            std::string innerBundleName = item.first.substr(pos + 1);
            if (sandboxAppHelper_->GetSandboxAppInfo(innerBundleName, appIndex, userId, info) != ERR_OK) {
                LOG_D(BMS_TAG_QUERY, "obtain innerBundleInfo of sandbox app failed");
                continue;
            }

            int32_t responseUserId = info.GetResponseUserId(userId);
            GetMatchExtensionInfos(want, flags, responseUserId, info, infos);
        }
    } else if (appIndex > Constants::INITIAL_APP_INDEX && appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX) {
        LOG_D(BMS_TAG_QUERY, "start to query extensionAbility in appClone");
        for (const auto &item : bundleInfos_) {
            int32_t responseUserId = item.second.GetResponseUserId(requestUserId);
            const InnerBundleInfo &innerBundleInfo = item.second;
            if (CheckInnerBundleInfoWithFlags(innerBundleInfo, appFlags, responseUserId, appIndex) != ERR_OK) {
                LOG_D(BMS_TAG_QUERY,
                    "failed, bundleName:%{public}s, responseUserId:%{public}d, appIndex:%{public}d",
                    innerBundleInfo.GetBundleName().c_str(), responseUserId, appIndex);
                continue;
            }
            GetMatchExtensionInfos(want, flags, responseUserId, innerBundleInfo, infos, appIndex);
        }
    }
    LOG_D(BMS_TAG_QUERY, "finish to ImplicitQueryAllExtensionInfos");
}

void BundleDataMgr::ImplicitQueryAllExtensionInfosV9(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "begin to ImplicitQueryAllExtensionInfosV9");
    // query from bundleInfos_
    if (appIndex == 0) {
        for (const auto &item : bundleInfos_) {
            const InnerBundleInfo &innerBundleInfo = item.second;
            ErrCode ret = CheckBundleAndAbilityDisabled(innerBundleInfo, flags, userId);
            if (ret != ERR_OK) {
                LOG_D(BMS_TAG_QUERY, "ImplicitQueryExtensionAbilityInfos failed, bundleName:%{public}s",
                    item.first.c_str());
                continue;
            }
            int32_t responseUserId = innerBundleInfo.GetResponseUserId(userId);
            GetMatchExtensionInfosV9(want, flags, responseUserId, innerBundleInfo, infos);
        }
    } else if (appIndex > 0 && appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX) {
        for (const auto &item : bundleInfos_) {
            const InnerBundleInfo &innerBundleInfo = item.second;
            int32_t responseUserId = innerBundleInfo.GetResponseUserId(userId);
            if (CheckInnerBundleInfoWithFlagsV9(innerBundleInfo, flags, responseUserId, appIndex) != ERR_OK) {
                LOG_D(BMS_TAG_QUERY,
                    "failed, bundleName:%{public}s, responseUserId:%{public}d, appIndex:%{public}d",
                    innerBundleInfo.GetBundleName().c_str(), responseUserId, appIndex);
                continue;
            }
            GetMatchExtensionInfosV9(want, flags, responseUserId, innerBundleInfo, infos, appIndex);
        }
    } else if (appIndex > Constants::INITIAL_SANDBOX_APP_INDEX) {
        // query from sandbox manager for sandbox bundle
        if (sandboxAppHelper_ == nullptr) {
            LOG_W(BMS_TAG_QUERY, "sandboxAppHelper_ is nullptr");
            return;
        }
        auto sandboxMap = sandboxAppHelper_->GetSandboxAppInfoMap();
        for (const auto &item : sandboxMap) {
            InnerBundleInfo info;
            size_t pos = item.first.rfind(Constants::FILE_UNDERLINE);
            if (pos == std::string::npos) {
                LOG_W(BMS_TAG_QUERY, "sandbox map contains invalid element");
                continue;
            }
            std::string innerBundleName = item.first.substr(pos + 1);
            if (sandboxAppHelper_->GetSandboxAppInfo(innerBundleName, appIndex, userId, info) != ERR_OK) {
                LOG_D(BMS_TAG_QUERY, "obtain innerBundleInfo of sandbox app failed");
                continue;
            }

            int32_t responseUserId = info.GetResponseUserId(userId);
            GetMatchExtensionInfosV9(want, flags, responseUserId, info, infos);
        }
    }
    LOG_D(BMS_TAG_QUERY, "finish to ImplicitQueryAllExtensionInfosV9");
}

void BundleDataMgr::GetExtensionAbilityInfoByTypeName(uint32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &infos, const std::string &typeName) const
{
    for (const auto &item : bundleInfos_) {
        if ((flags &
                static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_BY_TYPE_NAME)) ==
                static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_BY_TYPE_NAME)) {
            if (item.second.GetInnerExtensionInfos().empty() || !item.second.IsSystemApp()) {
                continue;
            }
            bool ret = GetInnerBundleInfoWithFlags(item.first, flags, userId);
            if (!ret) {
                LOG_D(BMS_TAG_QUERY, "GetInnerBundleInfoWithFlagsV9 failed, bundleName:%{public}s",
                    item.first.c_str());
                continue;
            }
            int32_t responseUserId = item.second.GetResponseUserId(userId);
            GetOneExtensionInfosByExtensionTypeName(typeName, flags, responseUserId, item.second, infos);
            if (infos.size() > 0) {
                return;
            }
        } else {
            const InnerBundleInfo* innerBundleInfo = nullptr;
            bool ret = GetInnerBundleInfoWithFlags(item.first, flags, innerBundleInfo, userId);
            if (!ret) {
                LOG_D(BMS_TAG_QUERY, "GetInnerBundleInfoWithFlagsV9 failed, bundleName:%{public}s",
                    item.first.c_str());
                continue;
            }
            if (!innerBundleInfo) {
                LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetExtensionAbilityInfoByTypeName is null.");
                continue;
            }
            int32_t responseUserId = innerBundleInfo->GetResponseUserId(userId);
            GetAllExtensionInfos(flags, responseUserId, *innerBundleInfo, infos);
        }
    }
}

ErrCode BundleDataMgr::ImplicitQueryAllExtensionInfos(uint32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex, const std::string &typeName) const
{
    LOG_D(BMS_TAG_QUERY, "begin to ImplicitQueryAllExtensionInfos");
    // query from bundleInfos_
    if (appIndex == 0) {
        GetExtensionAbilityInfoByTypeName(flags, userId, infos, typeName);
    } else if (appIndex > Constants::INITIAL_SANDBOX_APP_INDEX) {
        // query from sandbox manager for sandbox bundle
        if (sandboxAppHelper_ == nullptr) {
            LOG_W(BMS_TAG_QUERY, "sandboxAppHelper_ is nullptr");
            return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
        }
        auto sandboxMap = sandboxAppHelper_->GetSandboxAppInfoMap();
        for (const auto &item : sandboxMap) {
            InnerBundleInfo info;
            size_t pos = item.first.rfind(Constants::FILE_UNDERLINE);
            if (pos == std::string::npos) {
                LOG_W(BMS_TAG_QUERY, "sandbox map contains invalid element");
                continue;
            }
            std::string innerBundleName = item.first.substr(pos + 1);
            if (sandboxAppHelper_->GetSandboxAppInfo(innerBundleName, appIndex, userId, info) != ERR_OK) {
                LOG_D(BMS_TAG_QUERY, "obtain innerBundleInfo of sandbox app failed");
                continue;
            }
            int32_t responseUserId = info.GetResponseUserId(userId);
            GetAllExtensionInfos(flags, responseUserId, info, infos, appIndex);
        }
    } else if (appIndex > 0 && appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX) {
        for (const auto &item : bundleInfos_) {
            const InnerBundleInfo* innerBundleInfo = nullptr;
            bool ret = GetInnerBundleInfoWithFlags(item.first, flags, innerBundleInfo, userId, appIndex);
            if (!ret) {
                LOG_D(BMS_TAG_QUERY, "GetInnerBundleInfoWithFlagsV9 failed, bundleName:%{public}s",
                    item.first.c_str());
                continue;
            }
            if (!innerBundleInfo) {
                LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ImplicitQueryAllExtensionInfos is null.");
                continue;
            }
            int32_t responseUserId = innerBundleInfo->GetResponseUserId(userId);
            GetAllExtensionInfos(flags, responseUserId, *innerBundleInfo, infos, appIndex);
        }
    }
    LOG_D(BMS_TAG_QUERY, "finish to ImplicitQueryAllExtensionInfos");
    return ERR_OK;
}

void BundleDataMgr::GetMatchExtensionInfos(const Want &want, int32_t flags, const int32_t &userId,
    const InnerBundleInfo &info, std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    for (const auto &innerExtensionInfo : info.GetInnerExtensionInfos()) {
        const auto &extensionSkillInfos = innerExtensionInfo.second.skills;
        for (size_t skillIndex = 0; skillIndex < extensionSkillInfos.size(); ++skillIndex) {
            const Skill &skill = extensionSkillInfos[skillIndex];
            size_t matchUriIndex = 0;
            if (!skill.Match(want, matchUriIndex)) {
                continue;
            }
            ExtensionAbilityInfo extensionInfo =
                InnerExtensionInfo::ConvertToExtensionInfo(innerExtensionInfo.second);
            if ((static_cast<uint32_t>(flags) & GET_EXTENSION_INFO_WITH_APPLICATION) ==
                GET_EXTENSION_INFO_WITH_APPLICATION) {
                info.GetApplicationInfo(
                    ApplicationFlag::GET_BASIC_APPLICATION_INFO |
                    ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT, userId,
                    extensionInfo.applicationInfo);
            }
            if ((static_cast<uint32_t>(flags) & GET_EXTENSION_INFO_WITH_PERMISSION) !=
                GET_EXTENSION_INFO_WITH_PERMISSION) {
                extensionInfo.permissions.clear();
            }
            if ((static_cast<uint32_t>(flags) & GET_EXTENSION_INFO_WITH_METADATA) != GET_EXTENSION_INFO_WITH_METADATA) {
                extensionInfo.metadata.clear();
            }
            if ((static_cast<uint32_t>(flags) & GET_EXTENSION_INFO_WITH_SKILL) != GET_EXTENSION_INFO_WITH_SKILL) {
                extensionInfo.skills.clear();
            }
            if ((static_cast<uint32_t>(flags) &
                GET_EXTENSION_INFO_WITH_SKILL_URI) == GET_EXTENSION_INFO_WITH_SKILL_URI) {
                AddSkillUrisInfo(extensionSkillInfos, extensionInfo.skillUri, skillIndex, matchUriIndex);
            }
            // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
            extensionInfo.appIndex = info.ResolveDualModeResponseAppIndex(appIndex);
            infos.emplace_back(std::move(extensionInfo));
            break;
        }
    }
}

void BundleDataMgr::EmplaceExtensionInfo(const InnerBundleInfo &info, const std::vector<Skill> &skills,
    ExtensionAbilityInfo &extensionInfo, int32_t flags, int32_t userId, std::vector<ExtensionAbilityInfo> &infos,
    std::optional<size_t> matchSkillIndex, std::optional<size_t> matchUriIndex, int32_t appIndex) const
{
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_APPLICATION)) ==
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_APPLICATION)) {
        info.GetApplicationInfoV9(static_cast<int32_t>(
            GetApplicationFlag::GET_APPLICATION_INFO_DEFAULT), userId, extensionInfo.applicationInfo, appIndex);
    }
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_PERMISSION)) !=
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_PERMISSION)) {
        extensionInfo.permissions.clear();
    }
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_METADATA)) !=
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_METADATA)) {
        extensionInfo.metadata.clear();
    }
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_SKILL)) !=
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_SKILL)) {
        extensionInfo.skills.clear();
    }
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_SKILL_URI)) ==
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_SKILL_URI)) {
        AddSkillUrisInfo(skills, extensionInfo.skillUri, matchSkillIndex, matchUriIndex);
    }
    // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
    extensionInfo.appIndex = info.ResolveDualModeResponseAppIndex(appIndex);
    infos.emplace_back(extensionInfo);
}

void BundleDataMgr::GetMatchExtensionInfosV9(const Want &want, int32_t flags, int32_t userId,
    const InnerBundleInfo &info, std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    for (const auto &innerExtensionInfo : info.GetInnerExtensionInfos()) {
        const auto &extensionSkillInfos = innerExtensionInfo.second.skills;
        if (want.GetAction() == SHARE_ACTION) {
            if (!MatchShare(want, extensionSkillInfos)) {
                continue;
            }
            ExtensionAbilityInfo extensionInfo =
                InnerExtensionInfo::ConvertToExtensionInfo(innerExtensionInfo.second);
            EmplaceExtensionInfo(info, extensionSkillInfos, extensionInfo, flags, userId, infos,
                std::nullopt, std::nullopt, appIndex);
            continue;
        }
        for (size_t skillIndex = 0; skillIndex < extensionSkillInfos.size(); ++skillIndex) {
            const Skill &skill = extensionSkillInfos[skillIndex];
            size_t matchUriIndex = 0;
            if (!skill.Match(want, matchUriIndex)) {
                continue;
            }
            ExtensionAbilityInfo extensionInfo =
                InnerExtensionInfo::ConvertToExtensionInfo(innerExtensionInfo.second);
            EmplaceExtensionInfo(info, extensionSkillInfos, extensionInfo, flags, userId, infos,
                skillIndex, matchUriIndex, appIndex);
            break;
        }
    }
}

void BundleDataMgr::GetAllExtensionInfos(uint32_t flags, int32_t userId,
    const InnerBundleInfo &info, std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex) const
{
    auto innerExtensionInfos = info.GetInnerExtensionInfos();
    for (const auto &item : innerExtensionInfos) {
        ExtensionAbilityInfo extensionInfo = InnerExtensionInfo::ConvertToExtensionInfo(item.second);
        if ((flags &
            static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_APPLICATION)) ==
            static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_APPLICATION)) {
            info.GetApplicationInfoV9(static_cast<int32_t>(
                GetApplicationFlag::GET_APPLICATION_INFO_DEFAULT), userId, extensionInfo.applicationInfo, appIndex);
        }
        if ((flags &
            static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_PERMISSION)) !=
            static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_PERMISSION)) {
            extensionInfo.permissions.clear();
        }
        if ((flags &
            static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_METADATA)) !=
            static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_METADATA)) {
            extensionInfo.metadata.clear();
        }
        if ((flags &
            static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_SKILL)) !=
            static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_SKILL)) {
            extensionInfo.skills.clear();
        }
        // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
        extensionInfo.appIndex = info.ResolveDualModeResponseAppIndex(appIndex);
        infos.emplace_back(extensionInfo);
    }
}

bool BundleDataMgr::QueryExtensionAbilityInfos(const ExtensionAbilityType &extensionType, const int32_t &userId,
    std::vector<ExtensionAbilityInfo> &extensionInfos) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        LOG_E(BMS_TAG_QUERY, "invalid userId, userId:%{public}d", requestUserId);
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &innerBundleInfo = item.second;
        int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
        if (CheckInnerBundleInfoWithFlags(innerBundleInfo, 0, responseUserId) != ERR_OK) {
            continue;
        }
        auto innerExtensionInfos = innerBundleInfo.GetInnerExtensionInfos();
        for (const auto &info : innerExtensionInfos) {
            if (info.second.type == extensionType) {
                ExtensionAbilityInfo extensionAbilityInfo = InnerExtensionInfo::ConvertToExtensionInfo(info.second);
                innerBundleInfo.GetApplicationInfo(
                    ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT, responseUserId,
                    extensionAbilityInfo.applicationInfo);
                // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
                extensionAbilityInfo.appIndex = innerBundleInfo.ResolveDualModeResponseAppIndex(extensionAbilityInfo.appIndex);
                extensionInfos.emplace_back(extensionAbilityInfo);
            }
        }
    }
    return true;
}

bool BundleDataMgr::QueryExtensionAbilityInfoByUri(const std::string &uri, int32_t userId,
    ExtensionAbilityInfo &extensionAbilityInfo) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        LOG_W(BMS_TAG_QUERY, "invalid userId -1");
        return false;
    }
    if (uri.empty()) {
        LOG_W(BMS_TAG_QUERY, "uri empty");
        return false;
    }
    std::string convertUri = uri;
    // example of valid param uri : fileShare:///com.example.FileShare/person/10
    // example of convertUri : fileShare://com.example.FileShare
    size_t schemePos = uri.find(PARAM_URI_SEPARATOR);
    if (schemePos != uri.npos) {
        // 1. cut string
        size_t cutPos = uri.find(ServiceConstants::PATH_SEPARATOR, schemePos + PARAM_URI_SEPARATOR_LEN);
        if (cutPos != uri.npos) {
            convertUri = uri.substr(0, cutPos);
        }
        // 2. replace :/// with ://
        convertUri.replace(schemePos, PARAM_URI_SEPARATOR_LEN, URI_SEPARATOR);
    } else {
        if (convertUri.compare(0, DATA_PROXY_URI_PREFIX_LEN, DATA_PROXY_URI_PREFIX) != 0) {
            LOG_W(BMS_TAG_QUERY, "invalid uri : %{private}s", uri.c_str());
            return false;
        }
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        LOG_W(BMS_TAG_QUERY, "bundleInfos_ data is empty, uri:%{public}s", uri.c_str());
        return false;
    }
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        if (info.IsDisabled()) {
            LOG_D(BMS_TAG_QUERY, "app %{public}s is disabled", info.GetBundleName().c_str());
            continue;
        }

        int32_t responseUserId = info.GetResponseUserId(requestUserId);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        int32_t queryAppIndex = Constants::MAIN_APP_INDEX;
        int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(info, responseUserId);
        if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
            LOG_NOFUNC_W(BMS_TAG_QUERY, "car mode: maybe all apps are disabled, bundleName:%{public}s",
                info.GetBundleName().c_str());
            continue;
        }
        queryAppIndex = enableAppIndex;
        LOG_NOFUNC_D(BMS_TAG_QUERY, "car mode: use appIndex:%{public}d, bundleName:%{public}s",
            queryAppIndex, info.GetBundleName().c_str());
#else
        if (!info.GetApplicationEnabled(responseUserId)) {
            continue;
        }
#endif
        bool ret = info.FindExtensionAbilityInfoByUri(convertUri, extensionAbilityInfo);
        if (!ret) {
            continue;
        }
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        info.GetApplicationInfo(
            ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT, responseUserId,
            extensionAbilityInfo.applicationInfo, queryAppIndex);
#else
        info.GetApplicationInfo(
            ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT, responseUserId,
            extensionAbilityInfo.applicationInfo);
#endif
        // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
        extensionAbilityInfo.appIndex = info.ResolveDualModeResponseAppIndex(extensionAbilityInfo.appIndex);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        extensionAbilityInfo.appIndex = queryAppIndex;
#endif
        return true;
    }
    LOG_NOFUNC_W(BMS_TAG_QUERY, "QueryExtensionAbilityInfoByUri %{public}s %{public}d failed",
        convertUri.c_str(), userId);
    return false;
}

bool BundleDataMgr::QueryExtensionAbilityInfoByUriOptimal(const std::string &uri, int32_t userId,
    ExtensionAbilityInfo &extensionAbilityInfo) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        LOG_NOFUNC_W(BMS_TAG_QUERY, "QueryExtensionAbilityInfoByUriOptimal invalid userId");
        return false;
    }
    if (uri.empty()) {
        LOG_NOFUNC_W(BMS_TAG_QUERY, "QueryExtensionAbilityInfoByUriOptimal uri empty");
        return false;
    }
    std::string convertUri = uri;
    size_t schemePos = uri.find(PARAM_URI_SEPARATOR);
    if (schemePos != uri.npos) {
        size_t cutPos = uri.find(ServiceConstants::PATH_SEPARATOR, schemePos + PARAM_URI_SEPARATOR_LEN);
        if (cutPos != uri.npos) {
            convertUri = uri.substr(0, cutPos);
        }
        convertUri.replace(schemePos, PARAM_URI_SEPARATOR_LEN, URI_SEPARATOR);
    } else {
        if (convertUri.compare(0, DATA_PROXY_URI_PREFIX_LEN, DATA_PROXY_URI_PREFIX) != 0) {
            LOG_NOFUNC_W(BMS_TAG_QUERY, "QueryExtensionAbilityInfoByUriOptimal invalid uri");
            return false;
        }
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        LOG_NOFUNC_W(BMS_TAG_QUERY, "QueryExtensionAbilityInfoByUriOptimal bundleInfos_ empty");
        return false;
    }
    ExtensionAbilityInfo normalResult;
    bool hasNormalResult = false;
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        if (info.IsDisabled()) {
            LOG_D(BMS_TAG_QUERY, "QueryExtensionAbilityInfoByUriOptimal app %{public}s disabled",
                info.GetBundleName().c_str());
            continue;
        }
        int32_t responseUserId = info.GetResponseUserId(requestUserId);
        if (!info.GetApplicationEnabled(responseUserId)) {
            continue;
        }
        ExtensionAbilityInfo tmpInfo;
        bool ret = info.FindExtensionAbilityInfoByUri(convertUri, tmpInfo);
        if (!ret) {
            continue;
        }
        info.GetApplicationInfo(
            ApplicationFlag::GET_APPLICATION_INFO_WITH_CERTIFICATE_FINGERPRINT, responseUserId,
            tmpInfo.applicationInfo);
        // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
        tmpInfo.appIndex = info.ResolveDualModeResponseAppIndex(tmpInfo.appIndex);
        if (info.IsSystemApp()) {
            extensionAbilityInfo = tmpInfo;
            return true;
        }
        if (!hasNormalResult) {
            normalResult = tmpInfo;
            hasNormalResult = true;
        }
    }
    if (hasNormalResult) {
        extensionAbilityInfo = normalResult;
        return true;
    }
    LOG_NOFUNC_W(BMS_TAG_QUERY, "QueryExtensionAbilityInfoByUriOptimal (%{public}s) failed", convertUri.c_str());
    return false;
}

std::string BundleDataMgr::GetStringById(const std::string &bundleName, const std::string &moduleName,
    uint32_t resId, int32_t userId, const std::string &localeInfo)
{
    APP_LOGD("GetStringById:%{public}s , %{public}s, %{public}d", bundleName.c_str(), moduleName.c_str(), resId);
#ifdef GLOBAL_RESMGR_ENABLE
    std::shared_ptr<OHOS::Global::Resource::ResourceManager> resourceManager =
        GetResourceManager(bundleName, moduleName, userId, localeInfo);
    if (resourceManager == nullptr) {
        APP_LOGW("InitResourceManager failed");
        return Constants::EMPTY_STRING;
    }
    std::string label;
    OHOS::Global::Resource::RState errValue = resourceManager->GetStringById(resId, label);
    if (errValue != OHOS::Global::Resource::RState::SUCCESS) {
        APP_LOGW("GetStringById failed, bundleName:%{public}s, id:%{public}d", bundleName.c_str(), resId);
        return Constants::EMPTY_STRING;
    }
    return label;
#else
    APP_LOGW("GLOBAL_RESMGR_ENABLE is false");
    return Constants::EMPTY_STRING;
#endif
}

std::string BundleDataMgr::GetStringByIdForSharedBundle(const std::string &bundleName,
    const std::string &moduleName, uint32_t resId) const
{
    APP_LOGD("GetStringByIdForSharedBundle:%{public}s, %{public}s, %{public}d",
        bundleName.c_str(), moduleName.c_str(), resId);
#ifdef GLOBAL_RESMGR_ENABLE
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return Constants::EMPTY_STRING;
    }
    const InnerBundleInfo &innerBundleInfo = item->second;
    std::string hapPath;
    for (const auto &[pkg, info] : innerBundleInfo.GetInnerModuleInfos()) {
        if (moduleName != info.moduleName) {
            continue;
        }
        hapPath = info.hapPath.empty() ? info.moduleResPath : info.hapPath;
        if (!hapPath.empty()) {
            break;
        }
    }
    auto resourceManager = GetResourceManager(hapPath);
    if (resourceManager == nullptr) {
        APP_LOGE("CreateResourceManager failed, bundleName:%{public}s", bundleName.c_str());
        return Constants::EMPTY_STRING;
    }
    std::string label;
    if (resourceManager->GetStringById(resId, label) != OHOS::Global::Resource::RState::SUCCESS) {
        APP_LOGW("GetStringById failed, bundleName:%{public}s, id:%{public}d", bundleName.c_str(), resId);
        return Constants::EMPTY_STRING;
    }
    return label;
#else
    APP_LOGW("GLOBAL_RESMGR_ENABLE is false");
    return Constants::EMPTY_STRING;
#endif
}

ErrCode BundleDataMgr::GetStringByIdList(const std::string &bundleName, const std::string &moduleName,
    const std::vector<uint32_t> &resIdList, std::vector<std::string> &labelList, int32_t userId, 
    const std::string &localeInfo)
{
    APP_LOGD("GetStringByIdList: %{public}s , %{public}s, resIdList.size: %{public}zu",
        bundleName.c_str(), moduleName.c_str(), resIdList.size());
#ifdef GLOBAL_RESMGR_ENABLE
    std::shared_ptr<OHOS::Global::Resource::ResourceManager> resourceManager =
        GetResourceManager(bundleName, moduleName, userId, localeInfo);
    if (resourceManager == nullptr) {
        APP_LOGW("InitResourceManager failed");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    for (uint32_t resId : resIdList) {
        std::string label;
        OHOS::Global::Resource::RState errValue = resourceManager->GetStringById(resId, label);
        if (errValue != OHOS::Global::Resource::RState::SUCCESS) {
            APP_LOGW("GetStringById failed, bundleName:%{public}s, id:%{public}d", bundleName.c_str(), resId);
            continue;
        }
        labelList.emplace_back(label);
    }

    return ERR_OK;
#else
    APP_LOGW("GLOBAL_RESMGR_ENABLE is false");
    return ERR_OK;
#endif
}

std::string BundleDataMgr::GetIconById(
    const std::string &bundleName, const std::string &moduleName, uint32_t resId, uint32_t density, int32_t userId)
{
    APP_LOGI("GetIconById bundleName:%{public}s, moduleName:%{public}s, resId:%{public}d, density:%{public}d",
        bundleName.c_str(), moduleName.c_str(), resId, density);
#ifdef GLOBAL_RESMGR_ENABLE
    std::shared_ptr<OHOS::Global::Resource::ResourceManager> resourceManager =
        GetResourceManager(bundleName, moduleName, userId);
    if (resourceManager == nullptr) {
        APP_LOGW("InitResourceManager failed");
        return Constants::EMPTY_STRING;
    }
    std::string base64;
    OHOS::Global::Resource::RState errValue = resourceManager->GetMediaBase64DataById(resId, base64, density);
    if (errValue != OHOS::Global::Resource::RState::SUCCESS) {
        APP_LOGW("GetIconById failed, bundleName:%{public}s, id:%{public}d", bundleName.c_str(), resId);
        return Constants::EMPTY_STRING;
    }
    return base64;
#else
    APP_LOGW("GLOBAL_RESMGR_ENABLE is false");
    return Constants::EMPTY_STRING;
#endif
}

#ifdef GLOBAL_RESMGR_ENABLE
std::shared_ptr<Global::Resource::ResourceManager> BundleDataMgr::GetResourceManager(
    const std::string &bundleName, const std::string &moduleName, int32_t userId, const std::string &localeInfo) const
{
    BundleInfo bundleInfo;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        const InnerBundleInfo* innerBundleInfo = nullptr;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        if (ERR_OK !=
            GetInnerBundleInfoForClone(bundleName, BundleFlag::GET_BUNDLE_DEFAULT, innerBundleInfo, userId)) {
            APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
            return nullptr;
        }
#else
        if (!GetInnerBundleInfoWithFlags(bundleName, BundleFlag::GET_BUNDLE_DEFAULT, innerBundleInfo, userId)) {
            APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
            return nullptr;
        }
#endif

        if (!innerBundleInfo) {
            LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetResourceManager is null.");
            return nullptr;
        }
        int32_t responseUserId = innerBundleInfo->GetResponseUserId(userId);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        int enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(*innerBundleInfo, responseUserId);
        if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
            LOG_NOFUNC_W(
                BMS_TAG_QUERY, "car mode: maybe all apps are disabled, bundleName:%{public}s", bundleName.c_str());
            return nullptr;
        }
        innerBundleInfo->GetBundleInfo(BundleFlag::GET_BUNDLE_DEFAULT, bundleInfo, responseUserId, enableAppIndex);
#else
        innerBundleInfo->GetBundleInfo(BundleFlag::GET_BUNDLE_DEFAULT, bundleInfo, responseUserId);
#endif
    }
    std::shared_ptr<Global::Resource::ResourceManager> resourceManager(Global::Resource::CreateResourceManager());
    if (resourceManager == nullptr) {
        APP_LOGE("InitResourceManager failed, bundleName:%{public}s", bundleName.c_str());
        return nullptr;
    }

    std::unique_ptr<Global::Resource::ResConfig> resConfig(Global::Resource::CreateResConfig());
    if (!resConfig) {
        APP_LOGE("resConfig is nullptr");
        return nullptr;
    }
#ifdef GLOBAL_I18_ENABLE
    std::map<std::string, std::string> configs;
    OHOS::Global::I18n::LocaleInfo locale(
        localeInfo.empty() ? Global::I18n::LocaleConfig::GetEffectiveLanguage() : localeInfo, configs);
    resConfig->SetLocaleInfo(locale.GetLanguage().c_str(), locale.GetScript().c_str(), locale.GetRegion().c_str());
#endif
    // A non-system manager never self-fills the device type: set it before the
    // first UpdateResConfig so device-qualified resources match correctly.
    resConfig->SetDeviceType(BundleUtil::GetDeviceType());
    resourceManager->UpdateResConfig(*resConfig);

    for (auto hapModuleInfo : bundleInfo.hapModuleInfos) {
        std::string moduleResPath;
        if (moduleName.empty() || moduleName == hapModuleInfo.moduleName) {
            moduleResPath = hapModuleInfo.hapPath.empty() ? hapModuleInfo.resourcePath : hapModuleInfo.hapPath;
        }
        if (!moduleResPath.empty()) {
            APP_LOGD("DistributedBms::InitResourceManager, moduleResPath: %{public}s", moduleResPath.c_str());
            if (!resourceManager->AddResource(moduleResPath.c_str(), Global::Resource::SELECT_STRING
            | Global::Resource::SELECT_MEDIA)) {
                APP_LOGW("DistributedBms::InitResourceManager AddResource failed");
            }
        }
    }
    return resourceManager;
}
#endif

const std::vector<PreInstallBundleInfo> BundleDataMgr::GetAllPreInstallBundleInfos()
{
    std::vector<PreInstallBundleInfo> preInstallBundleInfos;
    LoadAllPreInstallBundleInfos(preInstallBundleInfos);
    return preInstallBundleInfos;
}

bool BundleDataMgr::ImplicitQueryInfoByPriority(const Want &want, int32_t flags, int32_t userId,
    AbilityInfo &abilityInfo, ExtensionAbilityInfo &extensionInfo) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGW("invalid userId: %{public}d", userId);
        return false;
    }
    std::vector<AbilityInfo> abilityInfos;
    bool abilityValid =
        ImplicitQueryAbilityInfos(want, flags, requestUserId, abilityInfos) && (abilityInfos.size() > 0);
    std::vector<ExtensionAbilityInfo> extensionInfos;
    bool extensionValid =
        ImplicitQueryExtensionInfos(want, flags, requestUserId, extensionInfos) && (extensionInfos.size() > 0);
    if (!abilityValid && !extensionValid) {
        // both invalid
        APP_LOGW("can't find target AbilityInfo or ExtensionAbilityInfo");
        return false;
    }
    if (abilityValid && extensionValid) {
        // both valid
        if (abilityInfos[0].priority >= extensionInfos[0].priority) {
            APP_LOGD("find target AbilityInfo with higher priority, name : %{public}s", abilityInfos[0].name.c_str());
            abilityInfo = abilityInfos[0];
        } else {
            APP_LOGD("find target ExtensionAbilityInfo with higher priority, name : %{public}s",
                extensionInfos[0].name.c_str());
            extensionInfo = extensionInfos[0];
        }
    } else if (abilityValid) {
        // only ability valid
        APP_LOGD("find target AbilityInfo, name : %{public}s", abilityInfos[0].name.c_str());
        abilityInfo = abilityInfos[0];
    } else {
        // only extension valid
        APP_LOGD("find target ExtensionAbilityInfo, name : %{public}s", extensionInfos[0].name.c_str());
        extensionInfo = extensionInfos[0];
    }
    return true;
}

bool BundleDataMgr::ImplicitQueryInfos(const Want &want, int32_t flags, int32_t userId, bool withDefault,
    std::vector<AbilityInfo> &abilityInfos, std::vector<ExtensionAbilityInfo> &extensionInfos, bool &findDefaultApp)
{
    APP_LOGI_NOFUNC("ImplicitQueryInfos action:%{public}s uri:%{private}s type:%{public}s flags:%{public}d "
        "userId:%{public}d withDefault:%{public}d", want.GetAction().c_str(), want.GetUriString().c_str(),
        want.GetType().c_str(), flags, userId, withDefault);
#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
    // step1 : find default infos
    if (withDefault && DefaultAppMgr::GetInstance().GetDefaultApplication(want, userId, abilityInfos, extensionInfos)) {
        FilterAbilityInfosByAppLinking(want, flags, abilityInfos);
        if (!abilityInfos.empty() || !extensionInfos.empty()) {
            APP_LOGI("find target default application");
            findDefaultApp = true;
            if (want.GetUriString().rfind(SCHEME_HTTPS, 0) != 0) {
                return true;
            }
            for (auto &info : abilityInfos) {
                info.linkType = LinkType::DEFAULT_APP;
            }
        }
    }
    // step2 : find backup default infos
    if (withDefault &&
        DefaultAppMgr::GetInstance().GetDefaultApplication(want, userId, abilityInfos, extensionInfos, true)) {
        FilterAbilityInfosByAppLinking(want, flags, abilityInfos);
        if (!abilityInfos.empty() || !extensionInfos.empty()) {
            APP_LOGI("find target backup default application");
            findDefaultApp = true;
            if (want.GetUriString().rfind(SCHEME_HTTPS, 0) != 0) {
                return true;
            }
            for (auto &info : abilityInfos) {
                info.linkType = LinkType::DEFAULT_APP;
            }
        }
    }
#endif
    // step3 : implicit query infos
    bool abilityRet =
        ImplicitQueryAbilityInfos(want, flags, userId, abilityInfos) && (abilityInfos.size() > 0);
    APP_LOGD("abilityRet: %{public}d, abilityInfos size: %{public}zu", abilityRet, abilityInfos.size());

    bool extensionRet =
        ImplicitQueryExtensionInfos(want, flags, userId, extensionInfos) && (extensionInfos.size() > 0);
    APP_LOGD("extensionRet: %{public}d, extensionInfos size: %{public}zu", extensionRet, extensionInfos.size());

    ImplicitQueryCloneAbilityInfos(want, flags, userId, abilityInfos);
    return abilityRet || extensionRet || abilityInfos.size() > 0;
}

bool BundleDataMgr::GetAllDependentModuleNames(const std::string &bundleName, const std::string &moduleName,
    std::vector<std::string> &dependentModuleNames)
{
    APP_LOGD("GetAllDependentModuleNames bundleName: %{public}s, moduleName: %{public}s",
        bundleName.c_str(), moduleName.c_str());
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW("GetAllDependentModuleNames: bundleName:%{public}s not find", bundleName.c_str());
        return false;
    }
    const InnerBundleInfo &innerBundleInfo = item->second;
    return innerBundleInfo.GetAllDependentModuleNames(moduleName, dependentModuleNames);
}

void BundleDataMgr::UpdateRemovable(
    const std::string &bundleName, bool removable)
{
    APP_LOGD("UpdateRemovable %{public}s", bundleName.c_str());
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return;
    }

    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return;
    }

    if (infoItem->second.IsRemovable() != removable) {
        infoItem->second.UpdateRemovable(true, removable);
        SaveInnerBundleInfo(infoItem->second);
    }
}

void BundleDataMgr::UpdatePrivilegeCapability(
    const std::string &bundleName, const ApplicationInfo &appInfo)
{
    APP_LOGD("UpdatePrivilegeCapability %{public}s", bundleName.c_str());
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return;
    }

    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return;
    }

    infoItem->second.UpdatePrivilegeCapability(appInfo);
}

static AccessTokenRestoreInfo MakeRestoreInfo(const std::string &bundleName, int32_t userId,
    int32_t appIndex, uint64_t accessTokenIdEx)
{
    AccessTokenRestoreInfo restoreInfo;
    restoreInfo.bundleName = bundleName;
    restoreInfo.userId = userId;
    restoreInfo.appIndex = appIndex;
    restoreInfo.accessTokenIdEx = accessTokenIdEx;
    return restoreInfo;
}

static void CollectRestoreInfosFromUserInfo(const std::string &bundleName,
    const InnerBundleUserInfo &userInfo, std::vector<AccessTokenRestoreInfo> &restoreInfos)
{
    int32_t userId = userInfo.bundleUserInfo.userId;
    if (userInfo.accessTokenIdEx != 0) {
        restoreInfos.emplace_back(MakeRestoreInfo(bundleName, userId, 0, userInfo.accessTokenIdEx));
    }
    for (const auto &cloneItem : userInfo.cloneInfos) {
        const InnerBundleCloneInfo &cloneInfo = cloneItem.second;
        if (cloneInfo.accessTokenIdEx == 0) {
            continue;
        }
        restoreInfos.emplace_back(
            MakeRestoreInfo(bundleName, userId, cloneInfo.appIndex, cloneInfo.accessTokenIdEx));
    }
    // cli sandbox apps hold their own persisted tokens; their appIndex range
    // [CLI_SANDBOX_APP_INDEX_MIN, CLI_SANDBOX_APP_INDEX_MAX] never overlaps clone's.
    for (const auto &sandboxItem : userInfo.sandboxInfos) {
        const InnerCliSandboxInfo &sandboxInfo = sandboxItem.second;
        if (sandboxInfo.accessTokenIdEx == 0) {
            continue;
        }
        restoreInfos.emplace_back(
            MakeRestoreInfo(bundleName, userId, sandboxInfo.appIndex, sandboxInfo.accessTokenIdEx));
    }
}

static void CollectAccessTokenRestoreInfos(const std::map<std::string, InnerBundleInfo> &bundleInfos,
    std::vector<AccessTokenRestoreInfo> &restoreInfos)
{
    for (const auto &bundleItem : bundleInfos) {
        const InnerBundleInfo &innerBundleInfo = bundleItem.second;
        for (const auto &userItem : innerBundleInfo.GetInnerBundleUserInfos()) {
            CollectRestoreInfosFromUserInfo(bundleItem.first, userItem.second, restoreInfos);
        }
    }
}

bool BundleDataMgr::FetchInnerBundleInfo(
    const std::string &bundleName, InnerBundleInfo &innerBundleInfo)
{
    APP_LOGD("FetchInnerBundleInfo %{public}s", bundleName.c_str());
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW_NOFUNC("FetchInnerBundleInfo not found %{public}s", bundleName.c_str());
        return false;
    }

    innerBundleInfo = infoItem->second;
    return true;
}

void BundleDataMgr::GetAccessTokenRestoreInfos(std::vector<AccessTokenRestoreInfo> &restoreInfos)
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    CollectAccessTokenRestoreInfos(bundleInfos_, restoreInfos);
}

bool BundleDataMgr::FetchTempBundleInfo(const std::string &bundleName, InnerBundleInfo &innerBundleInfo)
{
    // dual-mode: counterpart of a dual-mode same-name app lives in
    // tempBundleInfos_ (the non-current-mode variant). Mirrors FetchInnerBundleInfo.
    if (bundleName.empty()) {
        APP_LOGW("FetchTempBundleInfo bundleName is empty");
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = tempBundleInfos_.find(bundleName);
    if (infoItem == tempBundleInfos_.end()) {
        return false;
    }
    innerBundleInfo = infoItem->second;
    return true;
}

bool BundleDataMgr::IsHideDesktopIconForEvent(const std::string &bundleName) const
{
    APP_LOGD("IsHideDesktopIconForEvent %{public}s", bundleName.c_str());
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW_NOFUNC("IsHideDesktopIconForEvent not found %{public}s", bundleName.c_str());
        return false;
    }
    return infoItem->second.IsHideDesktopIconForEvent();
}

bool BundleDataMgr::GetInnerBundleInfoUsers(const std::string &bundleName, std::set<int32_t> &userIds)
{
    InnerBundleInfo info;
    if (!FetchInnerBundleInfo(bundleName, info)) {
        APP_LOGW("FetchInnerBundleInfo failed");
        return false;
    }
    std::map<std::string, InnerBundleUserInfo> userInfos = info.GetInnerBundleUserInfos();
    for (const auto &userInfo : userInfos) {
        userIds.insert(userInfo.second.bundleUserInfo.userId);
    }
    return true;
}

bool BundleDataMgr::IsSystemHsp(const std::string &bundleName)
{
    InnerBundleInfo info;
    if (!FetchInnerBundleInfo(bundleName, info)) {
        APP_LOGW("FetchInnerBundleInfo %{public}s failed", bundleName.c_str());
        return false;
    }
    return info.GetApplicationBundleType() == BundleType::APP_SERVICE_FWK;
}

#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
bool BundleDataMgr::QueryInfoAndSkillsByElement(int32_t userId, const Element& element,
    AbilityInfo& abilityInfo, ExtensionAbilityInfo& extensionInfo, std::vector<Skill>& skills) const
{
    APP_LOGD("begin to QueryInfoAndSkillsByElement");
    const std::string& bundleName = element.bundleName;
    const std::string& moduleName = element.moduleName;
    const std::string& abilityName = element.abilityName;
    const std::string& extensionName = element.extensionName;
    const int32_t appIndex = element.appIndex;
    Want want;
    ElementName elementName("", bundleName, abilityName, moduleName);
    want.SetElement(elementName);
    bool isAbility = !element.abilityName.empty();

    if (isAbility) {
        // get ability info
        ErrCode ret = ExplicitQueryCloneAbilityInfoV9(elementName,
            static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_DEFAULT), userId, appIndex, abilityInfo);
        if (ret != ERR_OK) {
            LOG_I(BMS_TAG_QUERY, "ExplicitQueryAbility no match -n %{public}s -m %{public}s -a %{public}s"
                " -u %{public}d", bundleName.c_str(), moduleName.c_str(), abilityName.c_str(), userId);
            return false;
        }
    } else {
        // get extension info
        elementName.SetAbilityName(extensionName);
        want.SetElement(elementName);
        ErrCode ret = ExplicitQueryExtensionInfoV9(want,
            static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_DEFAULT),
            userId, extensionInfo, appIndex);
        if (ret != ERR_OK) {
            APP_LOGD("ExplicitQueryExtensionInfo failed, extensionName:%{public}s", extensionName.c_str());
            return false;
        }
    }

    // get skills info
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ is empty");
        return false;
    }
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW("can't find bundleName : %{public}s", bundleName.c_str());
        return false;
    }
    const InnerBundleInfo& innerBundleInfo = item->second;
    if (isAbility) {
        std::string key;
        key.append(bundleName).append(".").append(abilityInfo.package).append(".").append(abilityName);
        APP_LOGD("begin to find ability skills, key : %{public}s", key.c_str());
        for (const auto &infoItem : innerBundleInfo.GetInnerAbilityInfos()) {
            if (infoItem.first == key) {
                std::vector<Skill> mergedBuffer;
                skills = innerBundleInfo.GetMergedSkills(key, infoItem.second.skills, mergedBuffer);
                APP_LOGD("find ability skills success");
                break;
            }
        }
    } else {
        std::string key;
        key.append(bundleName).append(".").append(moduleName).append(".").append(extensionName);
        APP_LOGD("begin to find extension skills, key : %{public}s", key.c_str());
        for (const auto &infoItem : innerBundleInfo.GetInnerExtensionInfos()) {
            if (infoItem.first == key) {
                skills = infoItem.second.skills;
                APP_LOGD("find extension skills success");
                break;
            }
        }
    }
    APP_LOGD("QueryInfoAndSkillsByElement success");
    return true;
}

bool BundleDataMgr::GetElement(int32_t userId, const int32_t appIndex, const ElementName& elementName, 
    Element& element) const
{
    APP_LOGD("begin to GetElement");
    const std::string& bundleName = elementName.GetBundleName();
    const std::string& moduleName = elementName.GetModuleName();
    const std::string& abilityName = elementName.GetAbilityName();
    if (bundleName.empty() || moduleName.empty() || abilityName.empty()) {
        APP_LOGW("bundleName or moduleName or abilityName is empty");
        return false;
    }
    Want want;
    want.SetElement(elementName);
    AbilityInfo abilityInfo;
    ErrCode ret = ExplicitQueryCloneAbilityInfoV9(elementName,
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_DEFAULT), userId, appIndex, abilityInfo);
    if (ret == ERR_OK) {
        APP_LOGD("ElementName is ability");
        element.bundleName = bundleName;
        element.moduleName = moduleName;
        element.abilityName = abilityName;
        element.appIndex = appIndex;
        return true;
    }

    ExtensionAbilityInfo extensionInfo;
    ret = ExplicitQueryExtensionInfoV9(want,
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_DEFAULT),
        userId, extensionInfo, appIndex);
    if (ret == ERR_OK) {
        APP_LOGD("ElementName is extension");
        element.bundleName = bundleName;
        element.moduleName = moduleName;
        element.extensionName = abilityName;
        element.appIndex = appIndex;
        return true;
    }

    APP_LOGI("query ability from broker");
    AbilityInfo brokerAbilityInfo;
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    ErrCode resultCode = bmsExtensionClient->QueryAbilityInfo(
        want, static_cast<uint32_t>(AbilityInfoFlag::GET_ABILITY_INFO_WITH_FUSION) |
        static_cast<uint32_t>(AbilityInfoFlag::GET_ABILITY_INFO_WITH_VM), userId, brokerAbilityInfo, true);
    if (resultCode == ERR_OK) {
        APP_LOGI("ElementName is brokerAbility");
        element.bundleName = bundleName;
        element.moduleName = moduleName;
        element.abilityName = abilityName;
        return true;
    }

    APP_LOGW("ElementName doesn't exist");
    return false;
}
#endif

ErrCode BundleDataMgr::GetMediaData(const std::string &bundleName, const std::string &moduleName,
    const std::string &abilityName, std::unique_ptr<uint8_t[]> &mediaDataPtr, size_t &len, int32_t userId) const
{
    APP_LOGI("begin");
#ifdef GLOBAL_RESMGR_ENABLE
    AbilityInfo abilityInfo;
    int32_t responseUserId;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        int32_t requestUserId = GetUserId(userId);
        if (requestUserId == Constants::INVALID_USERID) {
            LOG_E(BMS_TAG_QUERY, "The requestUserId is invalid.");
            return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
        }
        const InnerBundleInfo* innerBundleInfo = nullptr;
        ErrCode errCode = GetInnerBundleInfoWithFlagsV9(
            bundleName, BundleFlag::GET_BUNDLE_DEFAULT, innerBundleInfo, requestUserId);
        if (errCode != ERR_OK) {
            LOG_E(BMS_TAG_QUERY, "GetInnerBundleInfoWithFlagsV9 failed, bundleName:%{public}s",
                bundleName.c_str());
            return errCode;
        }
        if (!innerBundleInfo) {
            LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetMediaData is null.");
            return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
        }
        errCode = FindAbilityInfoInBundleInfo(*innerBundleInfo, moduleName, abilityName, abilityInfo);
        if (errCode != ERR_OK) {
            APP_LOGE("Find ability failed. bundleName: %{public}s, moduleName: %{public}s, abilityName: %{public}s",
                bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
            return errCode;
        }
        bool isEnable = false;
        responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
        errCode = innerBundleInfo->IsAbilityEnabledV9(abilityInfo, responseUserId, isEnable);
        if (errCode != ERR_OK) {
            LOG_E(BMS_TAG_QUERY, "The IsAbilityEnabledV9 not enabled.");
            return errCode;
        }
        if (!isEnable) {
            APP_LOGE("%{public}s ability disabled: %{public}s", bundleName.c_str(), abilityName.c_str());
            return ERR_BUNDLE_MANAGER_ABILITY_DISABLED;
        }
    }
    std::shared_ptr<Global::Resource::ResourceManager> resourceManager =
        GetResourceManager(bundleName, abilityInfo.moduleName, responseUserId);
    if (resourceManager == nullptr) {
        APP_LOGE("InitResourceManager failed, bundleName:%{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    OHOS::Global::Resource::RState ret =
        resourceManager->GetMediaDataById(static_cast<uint32_t>(abilityInfo.iconId), len, mediaDataPtr);
    if (ret != OHOS::Global::Resource::RState::SUCCESS || mediaDataPtr == nullptr || len == 0) {
        APP_LOGE("GetMediaDataById failed, bundleName:%{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return ERR_OK;
#else
    return ERR_BUNDLE_MANAGER_GLOBAL_RES_MGR_ENABLE_DISABLED;
#endif
}

std::shared_mutex &BundleDataMgr::GetStatusCallbackMutex()
{
    return callbackMutex_;
}

std::vector<sptr<IBundleStatusCallback>> BundleDataMgr::GetCallBackList() const
{
    return callbackList_;
}

bool BundleDataMgr::UpdateQuickFixInnerBundleInfo(const std::string &bundleName,
    const InnerBundleInfo &innerBundleInfo)
{
    APP_LOGD("to update info:%{public}s", bundleName.c_str());
    if (bundleName.empty()) {
        APP_LOGW("update info fail, empty bundle name");
        return false;
    }

    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("bundle:%{public}s info is not existed", bundleName.c_str());
        return false;
    }

    if (dataStorage_->SaveStorageBundleInfo(innerBundleInfo)) {
        bundleInfos_.at(bundleName) = innerBundleInfo;
        return true;
    }
    APP_LOGE("to update info:%{public}s failed", bundleName.c_str());
    return false;
}

bool BundleDataMgr::UpdateInnerBundleInfo(InnerBundleInfo &innerBundleInfo, bool needSaveStorage,
    bool toTempBundle, int32_t recordUserId)
{
    std::string bundleName = innerBundleInfo.GetBundleName();
    if (bundleName.empty()) {
        APP_LOGW("UpdateInnerBundleInfo failed, empty bundle name");
        return false;
    }
    // Fail-closed backstop (mirrors AddInnerBundleInfo): a dual-mode
    // cross-mode temp target is a clone-family record and never carries an isolate
    // identity. The install gate rejects the combination upstream; an update
    // reaching here with both set means a caller violated the disjoint-features
    // rule. Fail closed instead of guessing the layer: reject means update
    // nothing, modify nothing. The rule is record-scoped, not device-scoped:
    // ordinary same-name-same-package apps isolate fine on dual-mode devices.
    if (toTempBundle && recordUserId != Constants::INVALID_USERID) {
        APP_LOGE("update bundle rejected, dual-mode temp target never carries a user-isolate "
            "identity, bundleName:%{public}s recordUserId:%{public}d", bundleName.c_str(), recordUserId);
        return false;
    }
    // Mirror of the add-path backstop: a clone-flagged record never
    // carries an isolate identity either - same record-scoped rule, any device.
    if (innerBundleInfo.IsDualModeCloneApp() && recordUserId != Constants::INVALID_USERID) {
        APP_LOGE("update bundle rejected, a dual-mode clone record never carries a "
            "user-isolate identity, bundleName:%{public}s recordUserId:%{public}d",
            bundleName.c_str(), recordUserId);
        return false;
    }
    APP_LOGD("UpdateInnerBundleInfo:%{public}s", bundleName.c_str());
    // Layer dispatch (disjoint-features rule): two orthogonal
    // parameters, each owning one dimension - toTempBundle picks the temp layer
    // versus the main maps, recordUserId picks the per-user layer versus the shared
    // layer. The entry check above guarantees they never conflict (a temp target
    // never carries an isolate identity), so recordUserId alone decides the
    // isolated dispatch here.
    const bool toIsolated = recordUserId != Constants::INVALID_USERID;
    std::string lastOdid;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        std::map<std::string, InnerBundleInfo> *targetMapPtr = toTempBundle ? &tempBundleInfos_ : &bundleInfos_;
        if (toIsolated) {
            auto userItem = userBundleInfos_.find(recordUserId);
            if (userItem == userBundleInfos_.end()) {
                APP_LOGW("bundle:%{public}s user record not exist, recordUserId:%{public}d",
                    bundleName.c_str(), recordUserId);
                return false;
            }
            targetMapPtr = &userItem->second;
        }
        auto infoItem = targetMapPtr->find(bundleName);
        if (infoItem == targetMapPtr->end()) {
            APP_LOGW("bundle:%{public}s info is not existed", bundleName.c_str());
            return false;
        }
        infoItem->second.GetOdid(lastOdid);
    }
    std::string developerId = innerBundleInfo.GetDeveloperId();
    if (!developerId.empty()) {
        std::string odid;
        GenerateOdid(developerId, odid);
        innerBundleInfo.UpdateOdid(developerId, odid);
        if (!lastOdid.empty() && !odid.empty() && odid != lastOdid) {
            FirstInstallBundleInfo lastOdidInfo;
            GetFirstInstallBundleInfo(bundleName, Constants::ALL_USERID, lastOdidInfo);
            lastOdidInfo.IncrementOdidResetCount();
            lastOdidInfo.lastOdid = odid;
            APP_LOGI("odid reset for bundle %{public}s, last odid:%{private}s, new odid:%{private}s, count:%{public}d",
                bundleName.c_str(), lastOdid.c_str(), odid.c_str(), lastOdidInfo.odidResetCount);
            firstInstallDataMgr_->AddFirstInstallBundleInfo(bundleName, Constants::ALL_USERID, lastOdidInfo);
        }
    }
    {
        std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
        AllocateIpcGroupInfos(innerBundleInfo);
    }
    if (toIsolated) {
        // Pin the record identity so the storage key is self-describing,
        // mirroring the Add commit point.
        innerBundleInfo.SetRecordUserId(recordUserId);
    } else if (!toTempBundle) {
        // Shared target: normalize a residual identity (defense in depth; the
        // gate never produces it, the storage key must stay self-describing).
        innerBundleInfo.SetRecordUserId(Constants::INVALID_USERID);
    }
    if (needSaveStorage && !dataStorage_->SaveStorageBundleInfo(innerBundleInfo)) {
        APP_LOGE("to update InnerBundleInfo:%{public}s failed", bundleName.c_str());
        return false;
    }
    {
        std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
        std::map<std::string, InnerBundleInfo> *targetMapPtr = toTempBundle ? &tempBundleInfos_ : &bundleInfos_;
        if (toIsolated) {
            auto userItem = userBundleInfos_.find(recordUserId);
            if (userItem == userBundleInfos_.end()) {
                APP_LOGW("bundle:%{public}s user record not exist after saving storage, "
                    "recordUserId:%{public}d", bundleName.c_str(), recordUserId);
                return false;
            }
            targetMapPtr = &userItem->second;
        }
        auto infoItem = targetMapPtr->find(bundleName);
        if (infoItem == targetMapPtr->end()) {
            APP_LOGW("bundle:%{public}s info is not existed after saving storage", bundleName.c_str());
            return false;
        }
        infoItem->second = innerBundleInfo;
    }
    if (!toTempBundle) {
        // DB-persisted: refresh the reverse-lookup entries (covers the -n flow
        // where a new user is persisted through this function; idempotent for
        // plain updates whose entries already exist).
        InsertBundleIdMapEntries(innerBundleInfo);
    }
    return true;
}

bool BundleDataMgr::UpdateAppCategoryAndPersist(const std::string &bundleName,
    DeviceModeDistributionPolicy deviceModeDistributionPolicy)
{
    if (bundleName.empty()) {
        APP_LOGW("DualOTARefresh: empty bundle name");
        return false;
    }
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto it = bundleInfos_.find(bundleName);
    if (it != bundleInfos_.end()) {
        it->second.SetDeviceModeDistributionPolicy(deviceModeDistributionPolicy);
        if (dataStorage_ && !dataStorage_->SaveStorageBundleInfo(it->second)) {
            APP_LOGE("DualOTARefresh: persist failed: %{public}s", bundleName.c_str());
            return false;
        }
        return true;
    }
    auto tempIt = tempBundleInfos_.find(bundleName);
    if (tempIt != tempBundleInfos_.end()) {
        tempIt->second.SetDeviceModeDistributionPolicy(deviceModeDistributionPolicy);
        if (dataStorage_ && !dataStorage_->SaveStorageBundleInfo(tempIt->second)) {
            APP_LOGE("DualOTARefresh: persist failed: %{public}s", bundleName.c_str());
            return false;
        }
        return true;
    }
    APP_LOGW("DualOTARefresh: bundle not found: %{public}s", bundleName.c_str());
    return false;
}

bool BundleDataMgr::UpdatePartialInnerBundleInfo(const InnerBundleInfo &info)
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::string bundleName = info.GetBundleName();
    if (bundleName.empty()) {
        APP_LOGE("bundle name empty");
        return false;
    }
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("%{public}s not exist", bundleName.c_str());
        return false;
    }
    item->second.UpdatePartialInnerBundleInfo(info);
    if (!dataStorage_->SaveStorageBundleInfo(item->second)) {
        APP_LOGE("save %{public}s to db failed", bundleName.c_str());
        return false;
    }
    return true;
}

bool BundleDataMgr::QueryOverlayInnerBundleInfo(const std::string &bundleName, InnerBundleInfo &info)
{
    APP_LOGD("start to query overlay innerBundleInfo");
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.find(bundleName) != bundleInfos_.end()) {
        info = bundleInfos_.at(bundleName);
        return true;
    }

    APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
    return false;
}

BundleDataMgr::BootReconcilePriority BundleDataMgr::GetBootReconcilePriority(const std::string &name,
    bool isPreinstalled)
{
    if (BmsKeyEventMgr::IsMainBundle(name)) {
        return BootReconcilePriority::MAIN;
    }
    return isPreinstalled ? BootReconcilePriority::PREINSTALLED : BootReconcilePriority::OTHER;
}

bool BundleDataMgr::SaveBootReconcileBundle(InnerBundleInfo &info)
{
    const std::string name = info.GetBundleName();
    if (name.empty() || !dataStorage_ || info.IsDualModeCloneApp()) {
        return false;
    }

    // The caller serializes with the installer by holding the package mutex.
    std::unique_lock lock(bundleInfoMutex_);
    std::lock_guard stateLock(stateMutex_);
    if (installStates_.count(name) != 0 || bundleInfos_.count(name) != 0) {
        return false;
    }

    info.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    if (!dataStorage_->SaveStorageBundleInfo(info)) {
        return false;
    }
    bundleInfos_.emplace(name, info);
    installStates_.emplace(name, InstallState::INSTALL_SUCCESS);
    AddAppHspBundleName(info.GetApplicationBundleType(), name);
    for (const auto &entry : info.GetInnerBundleUserInfos()) {
        const auto &user = entry.second;
        if (user.uid > 0) {
            InsertBundleIdMapEntry(user.uid, name);
        }
    }
    return true;
}

bool BundleDataMgr::UpdateBootReconcileBundle(const InnerBundleInfo &profile)
{
    const auto name = profile.GetBundleName();
    std::unique_lock lock(bundleInfoMutex_);
    const auto it = bundleInfos_.find(name);
    if (it == bundleInfos_.end() || !dataStorage_ || it->second.IsDualModeCloneApp() || profile.IsDualModeCloneApp()) {
        return false;
    }
    std::lock_guard stateLock(stateMutex_);
    const auto state = installStates_.find(name);
    if (state == installStates_.end() || (state->second != InstallState::INSTALL_SUCCESS &&
        state->second != InstallState::UPDATING_SUCCESS)) {
        return false;
    }

    // Assignment deep-copies the shared application and bundle metadata before any edits.
    InnerBundleInfo updated;
    updated = it->second;
    if (!updated.ReconcileHapProfile(profile)) {
        return true;
    }
    if (!dataStorage_->SaveStorageBundleInfo(updated)) {
        return false;
    }
    if (it->second.GetApplicationBundleType() != updated.GetApplicationBundleType()) {
        std::lock_guard hspLock(hspBundleNameMutex_);
        if (updated.GetApplicationBundleType() == BundleType::APP_SERVICE_FWK) {
            appServiceHspBundleName_.insert(name);
        } else {
            appServiceHspBundleName_.erase(name);
        }
    }
    it->second = updated;
    APP_LOGI("bundle_cache DB profile refreshed for %{public}s", name.c_str());
    return true;
}

std::shared_ptr<std::set<std::string>> BundleDataMgr::BeginBootReconcile(std::vector<std::string> &names)
{
    auto eligible = std::make_shared<std::set<std::string>>();
    std::unique_lock lock(bundleInfoMutex_);
    if (!bootReconcileNames_.expired()) {
        return nullptr;
    }
    std::array<std::vector<std::string>, static_cast<size_t>(BootReconcilePriority::COUNT)> orderedNames;
    for (const auto &[name, info] : bundleInfos_) {
        auto type = info.GetApplicationBundleType();
        if (type == BundleType::SHARED || type == BundleType::SKILL ||
            (info.GetAppIndex() != 0 && !info.IsDualModeCloneApp()) || info.GetInnerBundleUserInfos().empty()) {
            continue;
        }
        eligible->insert(name);
        const auto priority = GetBootReconcilePriority(name, info.IsPreInstallApp());
        orderedNames[static_cast<size_t>(priority)].push_back(name);
    }
    for (const auto &group : orderedNames) {
        names.insert(names.end(), group.begin(), group.end());
    }
    bootReconcileNames_ = eligible;
    return eligible;
}

bool BundleDataMgr::IsBootReconcileEligible(const std::string &name) const
{
    std::shared_lock lock(bundleInfoMutex_);
    auto names = bootReconcileNames_.lock();
    return names && names->count(name);
}

bool BundleDataMgr::ReadBootReconcileInfo(const std::string &name, InnerBundleInfo &info) const
{
    std::shared_lock lock(bundleInfoMutex_);
    auto names = bootReconcileNames_.lock();
    auto it = bundleInfos_.find(name);
    if (!names || !names->count(name) || it == bundleInfos_.end()) {
        return false;
    }
    const auto &record = it->second;
    if (record.GetInnerBundleUserInfos().empty()) {
        return false;
    }
    auto key = record.IsDualModeCloneApp() ? DualModeHelper::GetDualModeBundleName(name) : name;
    {
        std::lock_guard stateLock(stateMutex_);
        auto state = installStates_.find(key);
        if (state == installStates_.end() || (state->second != InstallState::INSTALL_SUCCESS &&
            state->second != InstallState::UPDATING_SUCCESS)) {
            return false;
        }
    }
    info = record;
    return true;
}

bool BundleDataMgr::SaveBootReconcileIdentity(const std::string &name, int32_t userId,
    const InnerBundleUserInfo &expected, int32_t uid, int32_t appUid, Security::AccessToken::AccessTokenIDEx token)
{
    std::unique_lock packageLock(GetBundleMutex(name), std::try_to_lock);
    if (!packageLock.owns_lock() || !dataStorage_) {
        return false;
    }
    InnerBundleInfo visible;
    if (!ReadBootReconcileInfo(name, visible) || !visible.HasInnerBundleUserInfo(userId)) {
        return false;
    }
    auto key = visible.IsDualModeCloneApp() ? DualModeHelper::GetDualModeBundleName(name) : name;
    // Foreground installs must not wait for the RDB operation. The conditional
    // UPDATE matches both the stored identity and the original serialized row.
    packageLock.unlock();
    InnerBundleUserInfo replacement;
    replacement.uid = uid;
    replacement.appUid = appUid;
    replacement.accessTokenId = token.tokenIdExStruct.tokenID;
    replacement.accessTokenIdEx = token.tokenIDEx;
    if (!IsBootReconcileEligible(name) || !dataStorage_->ReplaceInstalledIdentity(key, expected, replacement)) {
        return false;
    }
    // A mode switch can move this same record into the hidden map while RDB is busy.
    // Reflect only the already committed fields in its current location.
    std::unique_lock lock(bundleInfoMutex_);
    auto *records = &bundleInfos_;
    auto it = records->find(name);
    if (it == records->end() || it->second.IsDualModeCloneApp() != visible.IsDualModeCloneApp()) {
        records = &tempBundleInfos_;
        it = records->find(name);
    }
    InnerBundleUserInfo current;
    if (it == records->end() || it->second.IsDualModeCloneApp() != visible.IsDualModeCloneApp() ||
        !it->second.GetInnerBundleUserInfo(userId, current) || !current.HasSameInstalledIdentity(expected)) {
        return false;
    }
    current.ReplaceIdentity(replacement);
    it->second.AddInnerBundleUserInfo(current);
    // A shared runtime UID can equal the user ID and cannot identify one bundle.
    if (records == &bundleInfos_ && expected.uid != uid && uid >= Constants::BASE_APP_UID && uid != userId) {
        InsertBundleIdMapEntry(uid, key);
    }
    return true;
}

void BundleDataMgr::GetBundleNameList(const int32_t userId, std::vector<std::string>& bundleNameList)
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto& [bundleName, infoItem] : bundleInfos_) {
        auto bundleType = infoItem.GetApplicationBundleType();
        if (bundleType == BundleType::SHARED || bundleType == BundleType::SKILL) {
                continue;
        } else {
            int32_t responseUserId = infoItem.GetResponseUserId(userId);
            if (responseUserId == Constants::INVALID_USERID) {
                continue;
            }
        }
        bundleNameList.emplace_back(bundleName);
    }
}

void BundleDataMgr::GetListForBundleInfo(const int32_t userId,
    bool isCurrentMode, std::vector<std::pair<std::string, bool>>& bundleInfoList)
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto filterAndAppend = [&] (const std::map<std::string , InnerBundleInfo> &infos) {
        for (const auto& [bundleName, infoItem] : infos) {
            auto bundleType = infoItem.GetApplicationBundleType();
            int32_t responseUserId = infoItem.GetResponseUserId(userId);
            if (bundleType == BundleType::SHARED || bundleType == BundleType::SKILL ||
                responseUserId == Constants::INVALID_USERID) {
                continue;
            }
            bool isDualModeCloneApp = infoItem.IsDualModeCloneApp();
            bundleInfoList.emplace_back(bundleName, isDualModeCloneApp);
        }
    };
    filterAndAppend(bundleInfos_);
    if (!isCurrentMode) {
        filterAndAppend(tempBundleInfos_);
    }
}

void BundleDataMgr::GetBundleInfoList(const std::string &bundleName, std::vector<InnerBundleInfo>& bundleInfoList)
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem != bundleInfos_.end()) {
        bundleInfoList.emplace_back(infoItem->second);
    }
    auto tempItem = tempBundleInfos_.find(bundleName);
    if (tempItem != tempBundleInfos_.end()) {
        bundleInfoList.emplace_back(tempItem->second);
    }
}

std::vector<std::string> BundleDataMgr::GetSystemAppNames(int32_t userId) const
{
    std::vector<std::string> systemApps;
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &[bundleName, info] : bundleInfos_) {
        if (!info.IsSystemApp()) {
            continue;
        }
        int32_t responseUserId = info.GetResponseUserId(userId);
        if (responseUserId == Constants::INVALID_USERID) {
            continue;
        }
        systemApps.emplace_back(bundleName);
    }
    APP_LOGI("ScanSystemAppSize found %{public}zu system apps for userId=%{public}d", systemApps.size(), userId);
    return systemApps;
}

void BundleDataMgr::GetDriverBundlePrintDirInfos(std::vector<PrintServiceDirInfo> &printDirInfos) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        if (!info.HasDriverExtension()) {
            continue;
        }
        for (const auto &userItem : info.GetInnerBundleUserInfos()) {
            const InnerBundleUserInfo &userInfo = userItem.second;
            printDirInfos.push_back({item.first, userInfo.bundleUserInfo.userId,
                Constants::MAIN_APP_INDEX, userInfo.uid});
            for (const auto &cloneItem : userInfo.cloneInfos) {
                printDirInfos.push_back({item.first, userInfo.bundleUserInfo.userId,
                    cloneItem.second.appIndex, cloneItem.second.uid});
            }
        }
    }
}

ErrCode BundleDataMgr::GetAllAppProvisionInfo(const int32_t userId, std::vector<AppProvisionInfo> &appProvisionInfos)
{
    if (DualModeHelper::IsDualModeDevice()) {
        return GetAllAppProvisionInfoForDualMode(userId, appProvisionInfos);
    }
    if (!HasUserId(userId)) {
        APP_LOGW("GetAllAppProvisionInfo user is not existed.");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::vector<std::string> bundleNameList;
    GetBundleNameList(userId, bundleNameList);
    for (const auto& bundleName : bundleNameList) {
        AppProvisionInfo appProvisionInfo;
        if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAppProvisionInfo(bundleName, appProvisionInfo)) {
            APP_LOGW("bundleName:%{public}s GetAllAppProvisionInfo failed", bundleName.c_str());
            continue;
        }
        appProvisionInfo.bundleName = bundleName;
        appProvisionInfos.emplace_back(appProvisionInfo);
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAllAppProvisionInfoForDualMode(const int32_t userId, std::vector<AppProvisionInfo> &appProvisionInfos)
{
    if (!HasUserId(userId)) {
        APP_LOGW("GetAllAppProvisionInfo user is not existed.");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::vector<std::pair<std::string, bool>> bundleInfoList;
    GetListForBundleInfo(userId, true, bundleInfoList);
    for (const auto& [bundleName, isDualModeCloneApp] : bundleInfoList) {
        std::string effectiveBundleName = isDualModeCloneApp ? DualModeHelper::GetDualModeBundleName(bundleName) : bundleName;
        AppProvisionInfo appProvisionInfo;
        if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAppProvisionInfo(effectiveBundleName, appProvisionInfo)) {
            APP_LOGW("effectiveBundleName:%{public}s GetAllAppProvisionInfo failed", effectiveBundleName.c_str());
            continue;
        }
        appProvisionInfo.bundleName = bundleName;
        appProvisionInfo.appIndex = isDualModeCloneApp ? ServiceConstants::DUAL_MODE_CLONE_APP_INDEX : 0;
        appProvisionInfos.emplace_back(appProvisionInfo);
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAppProvisionInfo(const std::string &bundleName, int32_t userId,
    AppProvisionInfo &appProvisionInfo)
{
    if (!HasUserId(userId)) {
        APP_LOGW("GetAppProvisionInfo user is not existed. bundleName:%{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW_NOFUNC("-n %{public}s not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    // dual-mode: after ClassifyDualModeAppsNoLock both maps use the original name as key, and a clone
    // app is marked by IsDualModeCloneApp; its provision is stored under the prefixed name,
    // so derive the provision key from IsDualModeCloneApp.
    std::string effectiveBundleName = bundleName;
    bool isDualModeCloneApp = false;
    if (DualModeHelper::IsDualModeDevice()) {
        isDualModeCloneApp = infoItem->second.IsDualModeCloneApp();
        effectiveBundleName = isDualModeCloneApp ? DualModeHelper::GetDualModeBundleName(bundleName) : bundleName;
    }
    if (infoItem->second.GetApplicationBundleType() != BundleType::SHARED) {
        int32_t responseUserId = infoItem->second.GetResponseUserId(userId);
        if (responseUserId == Constants::INVALID_USERID) {
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }
    }
    if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAppProvisionInfo(
        effectiveBundleName, appProvisionInfo)) {
        APP_LOGW("bundleName:%{public}s GetAppProvisionInfo failed", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    appProvisionInfo.bundleName = bundleName;
    appProvisionInfo.appIndex = isDualModeCloneApp ? ServiceConstants::DUAL_MODE_CLONE_APP_INDEX : 0;
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAppProvisionInfoInDevice(const std::string &bundleName, int32_t userId,
    std::vector<AppProvisionInfo> &appProvisionInfos)
{
    if (!HasUserId(userId)) {
        APP_LOGW("GetAppProvisionInfoInDevice user is not existed. bundleName:%{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (bundleName.empty()) {
        APP_LOGW("GetAppProvisionInfoInDevice bundleName is empty.");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    std::vector<InnerBundleInfo> bundleInfoList;
    GetBundleInfoList(bundleName, bundleInfoList);
    if (bundleInfoList.empty()) {
        APP_LOGW("GetAppProvisionInfoInDevice bundleName is not existed. bundleName:%{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    for (auto it = bundleInfoList.begin(); it != bundleInfoList.end(); ) {
        const auto& bundleInfo = *it;
        auto bundleType = bundleInfo.GetApplicationBundleType();
        int32_t responseUserId = bundleInfo.GetResponseUserId(userId);
        if (bundleType == BundleType::SHARED || bundleType == BundleType::SKILL ||
            responseUserId == Constants::INVALID_USERID) {
            APP_LOGW("userId: %{public}d is invalid, and will find next bundleInfo", userId);
            it = bundleInfoList.erase(it);
        } else {
            ++it;
        }
    }
    if (bundleInfoList.empty()) {
        APP_LOGW("GetAppProvisionInfoInDevice bundleName is not existed. bundleName:%{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    appProvisionInfos.clear();
    for (const auto& bundleInfo : bundleInfoList) {
        bool isDualModeCloneApp = bundleInfo.IsDualModeCloneApp();
        std::string effectiveBundleName = isDualModeCloneApp ?
            DualModeHelper::GetDualModeBundleName(bundleName) : bundleName;
        AppProvisionInfo appProvisionInfo;
        if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAppProvisionInfo(
            effectiveBundleName, appProvisionInfo)) {
            APP_LOGW("effectiveBundleName:%{public}s GetAppProvisionInfoInDevice failed",
                effectiveBundleName.c_str());
            continue;
        }
        appProvisionInfo.bundleName = bundleName;
        appProvisionInfo.appIndex = isDualModeCloneApp ? ServiceConstants::DUAL_MODE_CLONE_APP_INDEX : 0;
        appProvisionInfos.emplace_back(appProvisionInfo);
    }
    if (appProvisionInfos.empty()) {
        APP_LOGW("bundleName:%{public}s GetAppProvisionInfoInDevice failed", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAllAppProvisionInfoInDevice(
    const int32_t userId, std::vector<AppProvisionInfo> &appProvisionInfos)
{
    if (!HasUserId(userId)) {
        APP_LOGW("GetAllAppProvisionInfo user is not existed.");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::vector<std::pair<std::string, bool>> bundleInfoList;
    GetListForBundleInfo(userId, false, bundleInfoList);
    for (const auto& [bundleName, isDualModeCloneApp] : bundleInfoList) {
        std::string effectiveBundleName = isDualModeCloneApp ?
            DualModeHelper::GetDualModeBundleName(bundleName) : bundleName;
        AppProvisionInfo appProvisionInfo;
        if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAppProvisionInfo(
            effectiveBundleName, appProvisionInfo)) {
            APP_LOGW("effectiveBundleName:%{public}s GetAllAppProvisionInfoInDevice failed",
                effectiveBundleName.c_str());
            continue;
        }
        appProvisionInfo.bundleName = bundleName;
        appProvisionInfo.appIndex = isDualModeCloneApp ? ServiceConstants::DUAL_MODE_CLONE_APP_INDEX : 0;
        appProvisionInfos.emplace_back(appProvisionInfo);
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetProvisionMetadata(const std::string &bundleName, int32_t userId,
    std::vector<Metadata> &provisionMetadatas) const
{
    // Reserved interface
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAllSharedBundleInfo(std::vector<SharedBundleInfo> &sharedBundles) const
{
    APP_LOGD("GetAllSharedBundleInfo");
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);

    for (const auto& [key, innerBundleInfo] : bundleInfos_) {
        if (innerBundleInfo.GetApplicationBundleType() != BundleType::SHARED) {
            continue;
        }
        SharedBundleInfo sharedBundleInfo;
        innerBundleInfo.GetSharedBundleInfo(sharedBundleInfo);
        sharedBundles.emplace_back(sharedBundleInfo);
    }

    return ERR_OK;
}

ErrCode BundleDataMgr::GetSharedBundleInfo(const std::string &bundleName, const std::string &moduleName,
    std::vector<SharedBundleInfo> &sharedBundles)
{
    APP_LOGD("GetSharedBundleInfo");
    if (bundleName.empty() || moduleName.empty()) {
        APP_LOGW("bundleName or moduleName is empty");
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }

    std::vector<Dependency> dependencies;
    ErrCode errCode = GetSharedDependencies(bundleName, moduleName, dependencies);
    if (errCode != ERR_OK) {
        APP_LOGD("GetSharedDependencies failed errCode is %{public}d, bundleName:%{public}s",
            errCode, bundleName.c_str());
        return errCode;
    }

    for (const auto& dep : dependencies) {
        SharedBundleInfo sharedBundleInfo;
        errCode = GetSharedBundleInfoBySelf(dep.bundleName, sharedBundleInfo);
        if (errCode != ERR_OK) {
            APP_LOGD("GetSharedBundleInfoBySelf failed errCode is %{public}d, bundleName:%{public}s",
                errCode, bundleName.c_str());
            return errCode;
        }
        sharedBundles.emplace_back(sharedBundleInfo);
    }

    return ERR_OK;
}

ErrCode BundleDataMgr::GetSharedBundleInfoBySelf(const std::string &bundleName, SharedBundleInfo &sharedBundleInfo)
{
    APP_LOGD("GetSharedBundleInfoBySelf bundleName: %{public}s", bundleName.c_str());
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    return GetSharedBundleInfoBySelfNoLock(bundleName, sharedBundleInfo);
}

ErrCode BundleDataMgr::GetSharedBundleInfoBySelfNoLock(const std::string &bundleName,
    SharedBundleInfo &sharedBundleInfo)
{
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("GetSharedBundleInfoBySelf failed, can not find bundle %{public}s",
            bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &innerBundleInfo = infoItem->second;
    if (innerBundleInfo.GetApplicationBundleType() != BundleType::SHARED) {
        APP_LOGW("GetSharedBundleInfoBySelf failed, the bundle(%{public}s) is not shared library",
            bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    innerBundleInfo.GetSharedBundleInfo(sharedBundleInfo);
    APP_LOGD("GetSharedBundleInfoBySelf(%{public}s) successfully)", bundleName.c_str());
    return ERR_OK;
}

ErrCode BundleDataMgr::GetSharedDependencies(const std::string &bundleName, const std::string &moduleName,
    std::vector<Dependency> &dependencies)
{
    APP_LOGD("GetSharedDependencies bundleName: %{public}s, moduleName: %{public}s",
        bundleName.c_str(), moduleName.c_str());
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW("GetSharedDependencies failed, can not find bundle %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &innerBundleInfo = item->second;
    if (!innerBundleInfo.GetAllSharedDependencies(moduleName, dependencies)) {
        APP_LOGW("GetSharedDependencies failed, can not find module %{public}s", moduleName.c_str());
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    APP_LOGD("GetSharedDependencies(bundle %{public}s, module %{public}s) successfully)",
        bundleName.c_str(), moduleName.c_str());
    return ERR_OK;
}

bool BundleDataMgr::CheckHspVersionIsRelied(int32_t versionCode, const InnerBundleInfo &info) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::string hspBundleName = info.GetBundleName();
    if (versionCode == Constants::ALL_VERSIONCODE) {
        // uninstall hsp bundle, check other bundle denpendency
        return CheckHspBundleIsRelied(hspBundleName);
    }
    std::vector<std::string> hspModules = info.GetAllHspModuleNamesForVersion(static_cast<uint32_t>(versionCode));
    // check whether has higher version
    std::vector<uint32_t> versionCodes = info.GetAllHspVersion();
    for (const auto &item : versionCodes) {
        if (item > static_cast<uint32_t>(versionCode)) {
            return false;
        }
    }
    // check other bundle denpendency
    for (const auto &[bundleName, innerBundleInfo] : bundleInfos_) {
        if (bundleName == hspBundleName) {
            continue;
        }
        std::vector<Dependency> dependencyList = innerBundleInfo.GetDependencies();
        for (const auto &dependencyItem : dependencyList) {
            if (dependencyItem.bundleName == hspBundleName &&
                std::find(hspModules.begin(), hspModules.end(), dependencyItem.moduleName) != hspModules.end()) {
                return true;
            }
        }
    }
    return false;
}

bool BundleDataMgr::CheckHspBundleIsRelied(const std::string &hspBundleName) const
{
    for (const auto &[bundleName, innerBundleInfo] : bundleInfos_) {
        if (bundleName == hspBundleName) {
            continue;
        }
        std::vector<Dependency> dependencyList = innerBundleInfo.GetDependencies();
        for (const auto &dependencyItem : dependencyList) {
            if (dependencyItem.bundleName == hspBundleName) {
                return true;
            }
        }
    }
    return false;
}

ErrCode BundleDataMgr::GetSharedBundleInfo(const std::string &bundleName, int32_t flags, BundleInfo &bundleInfo)
{
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &innerBundleInfo = infoItem->second;
    innerBundleInfo.GetSharedBundleInfo(flags, bundleInfo);
    return ERR_OK;
}

bool BundleDataMgr::IsPreInstallApp(const std::string &bundleName)
{
    APP_LOGD("IsPreInstallApp bundleName: %{public}s", bundleName.c_str());
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW("IsPreInstallApp failed, can not find bundle %{public}s",
            bundleName.c_str());
        return false;
    }
    return item->second.IsPreInstallApp();
}

ErrCode BundleDataMgr::GetProxyDataInfos(const std::string &bundleName, const std::string &moduleName,
    int32_t userId, std::vector<ProxyData> &proxyDatas) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* info = nullptr;
    auto ret = GetInnerBundleInfoWithBundleFlagsV9(
        bundleName, static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE), info, userId);
    if (ret != ERR_OK) {
        APP_LOGD("GetProxyData failed for GetInnerBundleInfo failed, bundleName:%{public}s", bundleName.c_str());
        return ret;
    }
    if (!info) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetProxyDataInfos is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return info->GetProxyDataInfos(moduleName, proxyDatas);
}

ErrCode BundleDataMgr::GetAllProxyDataInfos(int32_t userId, std::vector<ProxyData> &proxyDatas) const
{
    std::vector<BundleInfo> bundleInfos;
    auto ret = GetBundleInfosV9(
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE), bundleInfos, userId);
    if (ret != ERR_OK) {
        APP_LOGD("GetAllProxyDataInfos failed for GetBundleInfos failed");
        return ret;
    }
    for (const auto &bundleInfo : bundleInfos) {
        for (const auto &hapModuleInfo : bundleInfo.hapModuleInfos) {
            proxyDatas.insert(
                proxyDatas.end(), hapModuleInfo.proxyDatas.begin(), hapModuleInfo.proxyDatas.end());
        }
    }
    return ERR_OK;
}

std::string BundleDataMgr::GetBundleNameByAppId(const std::string &appId) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto it = std::find_if(bundleInfos_.cbegin(), bundleInfos_.cend(), [&appId](const auto &pair) {
        return appId == pair.second.GetAppId();
    });
    if (it == bundleInfos_.cend()) {
        APP_LOGW("invalid appId, can't find bundleName");
        return Constants::EMPTY_STRING;
    }
    return it->second.GetBundleName();
}

void BundleDataMgr::SetAOTCompileStatus(const std::string &bundleName, const std::string &moduleName,
    AOTCompileStatus aotCompileStatus, uint32_t versionCode)
{
    APP_LOGD("SetAOTCompileStatus, bundleName : %{public}s, moduleName : %{public}s, aotCompileStatus : %{public}d",
        bundleName.c_str(), moduleName.c_str(), aotCompileStatus);
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW("bundleName %{public}s not exist", bundleName.c_str());
        (void)InstalldClient::GetInstance()->RemoveDir(
            ServiceConstants::HAP_ARK_CACHE_PATH + bundleName, BundleDirScene::REMOVE_AOT_ARK_CACHE_DIR, bundleName);
        return;
    }
    if (item->second.GetVersionCode() != versionCode) {
        APP_LOGW("versionCode inconsistent, param : %{public}u, current : %{public}u, bundleName:%{public}s",
            versionCode, item->second.GetVersionCode(), bundleName.c_str());
        return;
    }
    item->second.SetAOTCompileStatus(moduleName, aotCompileStatus);
    std::string abi;
    std::string path;
    if (aotCompileStatus == AOTCompileStatus::IDLE_COMPILE_SUCCESS ||
        aotCompileStatus == AOTCompileStatus::INSTALL_COMPILE_SUCCESS) {
        abi = ServiceConstants::ARM64_V8A;
        path = std::string(ServiceConstants::ARM64) + ServiceConstants::PATH_SEPARATOR;
    }
    item->second.SetArkNativeFileAbi(abi);
    item->second.SetArkNativeFilePath(path);
    if (!dataStorage_->SaveStorageBundleInfo(item->second)) {
        APP_LOGW("SaveStorageBundleInfo failed bundleName:%{public}s", bundleName.c_str());
    }
}

void BundleDataMgr::ResetAllBundleAOTFlags()
{
    APP_LOGI_NOFUNC("ResetAllBundleAOTFlags begin");
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::for_each(bundleInfos_.begin(), bundleInfos_.end(), [this](auto &item) {
        if (item.second.IsAOTFlagsInitial()) {
            return;
        }
        item.second.ResetAOTFlags();
        if (!dataStorage_->SaveStorageBundleInfo(item.second)) {
            APP_LOGW("SaveStorageBundleInfo failed, bundleName : %{public}s", item.second.GetBundleName().c_str());
        }
    });
    APP_LOGI_NOFUNC("ResetAllBundleAOTFlags end");
}

void BundleDataMgr::ResetAOTFlags(const std::string &bundleName)
{
    APP_LOGD("ResetAOTFlags begin, bundleName : %{public}s", bundleName.c_str());
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("bundleName %{public}s not exist", bundleName.c_str());
        return;
    }
    if (item->second.IsAOTFlagsInitial()) {
        return;
    }
    item->second.ResetAOTFlags();
    if (!dataStorage_->SaveStorageBundleInfo(item->second)) {
        APP_LOGW("SaveStorageBundleInfo failed, bundleName : %{public}s", item->second.GetBundleName().c_str());
        return;
    }
    APP_LOGD("ResetAOTFlags end");
}

ErrCode BundleDataMgr::ResetAOTCompileStatus(const std::string &bundleName, const std::string &moduleName,
    int32_t triggerMode)
{
    APP_LOGI("ResetAOTCompileStatus begin");
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("bundleName %{public}s not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    ErrCode ret = item->second.ResetAOTCompileStatus(moduleName);
    if (ret != ERR_OK) {
        return ret;
    }
    if (!dataStorage_->SaveStorageBundleInfo(item->second)) {
        APP_LOGW("SaveStorageBundleInfo failed, bundleName : %{public}s", item->second.GetBundleName().c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    APP_LOGI("ResetAOTCompileStatus end");
    return ERR_OK;
}

std::vector<std::string> BundleDataMgr::GetAllBundleName() const
{
    APP_LOGD("GetAllBundleName begin");
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::vector<std::string> bundleNames;
    bundleNames.reserve(bundleInfos_.size());
    std::transform(bundleInfos_.cbegin(), bundleInfos_.cend(), std::back_inserter(bundleNames), [](const auto &item) {
        return item.first;
    });
    return bundleNames;
}

std::vector<std::string> BundleDataMgr::GetAllTempBundleName() const
{
    // dual-mode: enumerate tempBundleInfos_ keys, mirroring
    // GetAllBundleName. Used by resource refresh to process all dual-mode apps.
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::vector<std::string> bundleNames;
    bundleNames.reserve(tempBundleInfos_.size());
    std::transform(tempBundleInfos_.cbegin(), tempBundleInfos_.cend(),
        std::back_inserter(bundleNames), [](const auto &item) { return item.first; });
    return bundleNames;
}

std::vector<std::string> BundleDataMgr::GetAllSystemHspCodePaths() const
{
    std::vector<std::string> systemHspCodePaths;
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &item : bundleInfos_) {
        if (item.second.GetApplicationBundleType() == BundleType::APP_SERVICE_FWK) {
            std::string installPath = item.second.GetAppCodePath();
            APP_LOGD("get appcodepath:%{public}s for %{public}s",
                installPath.c_str(), item.second.GetBundleName().c_str());
            systemHspCodePaths.emplace_back(installPath);
        }
    }
    return systemHspCodePaths;
}

std::vector<std::string> BundleDataMgr::GetAllExtensionBundleNames(const std::vector<ExtensionAbilityType> &types) const
{
    APP_LOGD("GetAllExtensionBundleNames begin");
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::vector<std::string> bundleNames;
    for (const auto &[bundleName, innerBundleInfo] : bundleInfos_) {
        const auto extensionAbilityInfos = innerBundleInfo.GetInnerExtensionInfos();
        for (const auto &extensionItem : extensionAbilityInfos) {
            if (std::find(types.begin(), types.end(), extensionItem.second.type) != types.end()) {
                bundleNames.emplace_back(bundleName);
                break;
            }
        }
    }
    return bundleNames;
}

std::vector<std::tuple<std::string, int32_t, int32_t>> BundleDataMgr::GetAllLiteBundleInfo(const int32_t userId) const
{
    std::set<int32_t> userIds = GetAllUser();
    if (userIds.find(userId) == userIds.end()) {
        APP_LOGW("invalid userId");
        return {};
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::vector<std::tuple<std::string, int32_t, int32_t>> bundles;
    for (const auto &[bundleName, innerBundleInfo] : bundleInfos_) {
        auto installedUsers = innerBundleInfo.GetUsers();
        if (installedUsers.find(userId) == installedUsers.end()) {
            continue;
        }
        bundles.emplace_back(bundleName, innerBundleInfo.GetUid(userId), innerBundleInfo.GetGid(userId));
    }
    return bundles;
}

std::vector<std::string> BundleDataMgr::GetBundleNamesForNewUser() const
{
    APP_LOGD("begin");
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::vector<std::string> bundleNames;
    for (const auto &item : bundleInfos_) {
        if (item.second.GetApplicationBundleType() == BundleType::SHARED ||
            item.second.GetApplicationBundleType() == BundleType::APP_SERVICE_FWK ||
            item.second.GetApplicationBundleType() == BundleType::SKILL) {
            APP_LOGD("app %{public}s is cross-app shared bundle or appService or skill bundle, ignore",
                item.second.GetBundleName().c_str());
            continue;
        }
        // this function is used to install additional bundle in new user, so ignore pre-install app
        if (item.second.IsPreInstallApp()) {
            APP_LOGD("app %{public}s is pre-install app, ignore", item.second.GetBundleName().c_str());
            continue;
        }
        if (item.second.IsInstalledForAllUser() &&
            OHOS::system::GetBoolParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, false)) {
            APP_LOGI("%{public}s is installed for all user", item.second.GetBundleName().c_str());
            bundleNames.emplace_back(item.second.GetBundleName());
            continue;
        }
        const auto extensions = item.second.GetInnerExtensionInfos();
        for (const auto &extensionItem : extensions) {
            if (extensionItem.second.type == ExtensionAbilityType::DRIVER &&
                OHOS::system::GetBoolParameter(ServiceConstants::IS_DRIVER_FOR_ALL_USERS, true)) {
                bundleNames.emplace_back(extensionItem.second.bundleName);
                APP_LOGI("driver bundle found: %{public}s", extensionItem.second.bundleName.c_str());
                break;
            }
        }
    }
    return bundleNames;
}

bool BundleDataMgr::QueryInnerBundleInfo(const std::string &bundleName, InnerBundleInfo &info) const
{
    APP_LOGD("QueryInnerBundleInfo begin, bundleName : %{public}s", bundleName.c_str());
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGD("QueryInnerBundleInfo not find %{public}s", bundleName.c_str());
        return false;
    }
    info = item->second;
    return true;
}

std::vector<int32_t> BundleDataMgr::GetUserIds(const std::string &bundleName) const
{
    APP_LOGD("GetUserIds begin, bundleName : %{public}s", bundleName.c_str());
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::vector<int32_t> userIds;
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can't find bundleName : %{public}s", bundleName.c_str());
        return userIds;
    }
    auto userInfos = infoItem->second.GetInnerBundleUserInfos();
    std::transform(userInfos.cbegin(), userInfos.cend(), std::back_inserter(userIds), [](const auto &item) {
        return item.second.bundleUserInfo.userId;
    });
    return userIds;
}

void BundleDataMgr::CreateAppEl5GroupDir(const std::string &bundleName, int32_t userId, bool toTempBundle)
{
    std::unordered_map<std::string, std::vector<DataGroupInfo>> dataGroupInfoMap;
    bool hasInputMethodExtension = false;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        // dual-mode: toTempBundle targets the hidden (other-mode) variant's record —
        // cross-mode installs persist their data group infos on tempBundleInfos_.
        const auto &targetMap = toTempBundle ? tempBundleInfos_ : bundleInfos_;
        auto bundleInfoItem = targetMap.find(bundleName);
        if (bundleInfoItem == targetMap.end()) {
            APP_LOGW("CreateAppEl5GroupDir: %{public}s not found in %{public}s map",
                bundleName.c_str(), toTempBundle ? "tempBundleInfos_" : "bundleInfos_");
            return;
        }
        bool needCreateEl5Dir = bundleInfoItem->second.NeedCreateEl5Dir();
        if (!needCreateEl5Dir) {
            return;
        }
        hasInputMethodExtension = bundleInfoItem->second.HasInputMethodExtension();
        dataGroupInfoMap = bundleInfoItem->second.GetDataGroupInfos();
    }
    if (dataGroupInfoMap.empty()) {
        return;
    }
    std::vector<DataGroupInfo> dataGroupInfos;
    for (const auto &groupItem : dataGroupInfoMap) {
        for (const DataGroupInfo &dataGroupInfo : groupItem.second) {
            if (dataGroupInfo.userId == userId) {
                dataGroupInfos.emplace_back(dataGroupInfo);
            }
        }
    }
    if (CreateEl5GroupDirs(dataGroupInfos, userId, hasInputMethodExtension) != ERR_OK) {
        APP_LOGW("create el5 group dirs for %{public}s %{public}d failed", bundleName.c_str(), userId);
    }
}

bool BundleDataMgr::CreateAppGroupDir(
    const std::unordered_map<std::string, std::vector<DataGroupInfo>> &dataGroupInfoMap,
    int32_t userId, bool needCreateEl5Dir, DataDirEl dirEl, bool hasInputMethodExtension)
{
    if (dataGroupInfoMap.empty()) {
        return true;
    }
    std::vector<DataGroupInfo> dataGroupInfos;
    for (const auto &groupItem : dataGroupInfoMap) {
        for (const DataGroupInfo &dataGroupInfo : groupItem.second) {
            if (dataGroupInfo.userId == userId) {
                dataGroupInfos.emplace_back(dataGroupInfo);
            }
        }
    }
    return CreateGroupDirs(dataGroupInfos, userId, needCreateEl5Dir, dirEl, hasInputMethodExtension) == ERR_OK;
}

ErrCode BundleDataMgr::QueryIpcGroupInfos(const std::string &bundleName, int32_t userId,
    std::vector<IpcGroupInfo> &infos) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW_NOFUNC("QueryIpcGroupInfos %{public}s is not existed", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    infos.clear();
    std::unordered_map<std::string, IpcGroupInfo> ipcGroupInfos;
    if (!infoItem->second.GetIpcGroupInfos(userId, ipcGroupInfos)) {
        APP_LOGD("QueryIpcGroupInfos no user info, bundleName:%{public}s userId:%{public}d",
            bundleName.c_str(), userId);
        return ERR_OK;
    }
    for (const auto &item : ipcGroupInfos) {
        infos.push_back(item.second);
    }
    return ERR_OK;
}

void BundleDataMgr::SyncIpcGroupInfos(InnerBundleInfo &info, const std::unordered_set<std::string> &validIds)
{
    // A group id has one index for every bundle, user and variant. Collect the indexes already in use
    // (the target's own records first), then give every declared id the same index for every user.
    std::map<std::string, int32_t> indexMap;
    std::set<int32_t> usedIndexes;
    // If an id already has an index, keep the first one collected: the target being committed first,
    // then installed bundles, then hidden variants.
    std::vector<const InnerBundleInfo *> sources { &info };
    for (const auto &item : bundleInfos_) {
        sources.push_back(&item.second);
    }
    for (const auto &item : tempBundleInfos_) {
        sources.push_back(&item.second);
    }
    for (const InnerBundleInfo *source : sources) {
        for (int32_t userId : source->GetUsers()) {
            std::unordered_map<std::string, IpcGroupInfo> userInfos;
            if (!source->GetIpcGroupInfos(userId, userInfos)) {
                continue;
            }
            for (const auto &item : userInfos) {
                int32_t index = item.second.uid - userId * Constants::BASE_USER_RANGE - IPC_GROUP_UID_OFFSET;
                if (index >= IPC_GROUP_INDEX_START && index < IPC_GROUP_INDEX_MAX) {
                    indexMap.emplace(item.first, index);
                    usedIndexes.insert(index);
                }
            }
        }
    }
    for (int32_t userId : info.GetUsers()) {
        std::unordered_map<std::string, IpcGroupInfo> userInfos;
        for (const std::string &groupId : validIds) {
            auto iter = indexMap.find(groupId);
            if (iter == indexMap.end()) {
                int32_t index = IPC_GROUP_INDEX_START;
                while (index < IPC_GROUP_INDEX_MAX && usedIndexes.find(index) != usedIndexes.end()) {
                    index++;
                }
                if (index >= IPC_GROUP_INDEX_MAX) {
                    APP_LOGW("skip ipcGroupId %{private}s: uniqueId pool exhausted", groupId.c_str());
                    continue;
                }
                iter = indexMap.emplace(groupId, index).first;
                usedIndexes.insert(index);
            }
            IpcGroupInfo ipcGroupInfo;
            ipcGroupInfo.ipcGroupId = groupId;
            ipcGroupInfo.uid = iter->second + userId * Constants::BASE_USER_RANGE + IPC_GROUP_UID_OFFSET;
            ipcGroupInfo.gid = ipcGroupInfo.uid;
            userInfos[groupId] = ipcGroupInfo;
            APP_LOGD("SyncIpcGroupInfos bundleName:%{public}s userId:%{public}d groupId:%{private}s "
                "index:%{public}d uid:%{public}d gid:%{public}d",
                info.GetBundleName().c_str(), userId, groupId.c_str(), iter->second, ipcGroupInfo.uid,
                ipcGroupInfo.gid);
        }
        info.SetIpcGroupInfos(userId, userInfos);
    }
}

ErrCode BundleDataMgr::GenerateIpcGroupInfos(const std::string &bundleName,
    const std::unordered_set<std::string> &ipcGroupIdList, int32_t userId, bool needSaveStorage,
    bool toTempBundle)
{
    APP_LOGD("called for user: %{public}d", userId);
    std::unordered_set<std::string> validIds;
    for (const std::string &groupId : ipcGroupIdList) {
        BundleUtil::TryAddIpcGroupId(validIds, groupId);
    }
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::map<std::string, InnerBundleInfo> &targetMap = toTempBundle ? tempBundleInfos_ : bundleInfos_;
    auto bundleInfoItem = targetMap.find(bundleName);
    if (bundleInfoItem == targetMap.end()) {
        APP_LOGW("%{public}s not found in %{public}s", bundleName.c_str(),
            toTempBundle ? "tempBundleInfos_" : "bundleInfos_");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    if (validIds.empty()) {
        // Nothing declared or granted: only clear when there is something to clear, so apps without
        // ipc groups do not cost a persist on every boot.
        bool hasRecords = false;
        for (int32_t userId : bundleInfoItem->second.GetUsers()) {
            std::unordered_map<std::string, IpcGroupInfo> userInfos;
            if (bundleInfoItem->second.GetIpcGroupInfos(userId, userInfos) && !userInfos.empty()) {
                hasRecords = true;
                break;
            }
        }
        if (!hasRecords) {
            return ERR_OK;
        }
    }
    // Copy -> sync -> save -> swap: a failed persist leaves both memory and DB unchanged.
    InnerBundleInfo info = bundleInfoItem->second;
    SyncIpcGroupInfos(info, validIds);
    if (needSaveStorage && !dataStorage_->SaveStorageBundleInfo(info)) {
        APP_LOGW("update storage failed bundle:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_ADD_BUNDLE_ERROR;
    }
    bundleInfoItem->second = info;
    return ERR_OK;
}

void BundleDataMgr::AllocateIpcGroupInfos(InnerBundleInfo &innerBundleInfo)
{
    // Called at commit time with the lock held. The recorded ids are the declaration (install prepare
    // already dropped undeclared ids), so syncing them only assigns the missing uids.
    std::unordered_set<std::string> declaredIds;
    for (int32_t userId : innerBundleInfo.GetUsers()) {
        std::unordered_map<std::string, IpcGroupInfo> userInfos;
        if (!innerBundleInfo.GetIpcGroupInfos(userId, userInfos)) {
            continue;
        }
        for (const auto &item : userInfos) {
            declaredIds.insert(item.first);
        }
    }
    if (!declaredIds.empty()) {
        SyncIpcGroupInfos(innerBundleInfo, declaredIds);
    }
}

bool BundleDataMgr::CreateAppGroupDir(const std::string &bundleName, int32_t userId, bool toTempBundle)
{
    std::unordered_map<std::string, std::vector<DataGroupInfo>> dataGroupInfoMap;
    bool needCreateEl5Dir = false;
    bool hasInputMethodExtension = false;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        // dual-mode: toTempBundle targets the hidden (other-mode) variant's record —
        // cross-mode installs persist their data group infos on tempBundleInfos_.
        const auto &targetMap = toTempBundle ? tempBundleInfos_ : bundleInfos_;
        auto bundleInfoItem = targetMap.find(bundleName);
        if (bundleInfoItem == targetMap.end()) {
            APP_LOGW("CreateAppGroupDir: %{public}s not found in %{public}s map",
                bundleName.c_str(), toTempBundle ? "tempBundleInfos_" : "bundleInfos_");
            return false;
        }
        dataGroupInfoMap = bundleInfoItem->second.GetDataGroupInfos();
        needCreateEl5Dir = bundleInfoItem->second.NeedCreateEl5Dir();
        hasInputMethodExtension = bundleInfoItem->second.HasInputMethodExtension();
    }
    return CreateAppGroupDir(dataGroupInfoMap, userId, needCreateEl5Dir, DataDirEl::NONE, hasInputMethodExtension);
}

ErrCode BundleDataMgr::CreateGroupDirs(const std::vector<DataGroupInfo> &dataGroupInfos,
    int32_t userId,
    bool needCreateEl5Dir, DataDirEl dirEl, bool hasInputMethodExtension)
{
    if (dataGroupInfos.empty()) {
        return ERR_OK;
    }
    std::vector<CreateDirParam> params;
    for (const DataGroupInfo &dataGroupInfo : dataGroupInfos) {
        CreateDirParam param;
        param.uuid = dataGroupInfo.uuid;
        param.uid = dataGroupInfo.uid;
        param.gid = dataGroupInfo.gid;
        param.userId = dataGroupInfo.userId;
        param.hasInputMethodExtension = hasInputMethodExtension;
        params.emplace_back(param);
    }
    ErrCode res = ERR_OK;
    auto nonEl5Res = InstalldClient::GetInstance()->CreateDataGroupDirs(params);
    if (nonEl5Res != ERR_OK) {
        APP_LOGE("mkdir group dir failed %{public}d", nonEl5Res);
        res = nonEl5Res;
    }
    if (!needCreateEl5Dir || (dirEl != DataDirEl::EL5 && dirEl != DataDirEl::NONE)) {
        return res;
    }
    auto el5Res = CreateEl5GroupDirs(dataGroupInfos, userId, hasInputMethodExtension);
    if (el5Res != ERR_OK) {
        APP_LOGE("el5Res %{public}d", el5Res);
        res = el5Res;
    }
    return res;
}

ErrCode BundleDataMgr::CreateEl5GroupDirs(const std::vector<DataGroupInfo> &dataGroupInfos,
    int32_t userId, bool hasInputMethodExtension)
{
    if (dataGroupInfos.empty()) {
        return ERR_OK;
    }
    std::vector<CreateDirParam> createDirParams;
    for (const DataGroupInfo &dataGroupInfo : dataGroupInfos) {
        CreateDirParam param;
        param.uuid = dataGroupInfo.uuid;
        param.userId = userId;
        param.uid = dataGroupInfo.uid;
        param.gid = dataGroupInfo.gid;
        param.dataDirEl = OHOS::AppExecFwk::DataDirEl::EL5;
        // Set inputmethod extension flag
        param.hasInputMethodExtension = hasInputMethodExtension;
        createDirParams.emplace_back(param);
    }
    // Use CreateDataGroupDirs to create group directories under el5
    auto result = InstalldClient::GetInstance()->CreateDataGroupDirs(createDirParams);
    if (result != ERR_OK) {
        APP_LOGE("CreateDataGroupDirs failed for el5 group dirs");
        return result;
    }
    // Set encryption policy for el5 group directories
    ErrCode res = ERR_OK;
    for (const DataGroupInfo &dataGroupInfo : dataGroupInfos) {
        EncryptionParam encryptionParam("", dataGroupInfo.uuid, dataGroupInfo.uid, userId, EncryptionDirType::GROUP);
        std::string keyId = "";
        auto setPolicyRes = InstalldClient::GetInstance()->SetEncryptionPolicy(encryptionParam, keyId);
        if (setPolicyRes != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER, "SetEncryptionPolicy failed");
            res = setPolicyRes;
        }
    }
    return res;
}

ErrCode BundleDataMgr::GetSpecifiedDistributionType(
    const std::string &bundleName, std::string &specifiedDistributionType)
{
    APP_LOGD("GetSpecifiedDistributionType bundleName: %{public}s", bundleName.c_str());
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW_NOFUNC("-n %{public}s does not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    if (infoItem->second.GetApplicationBundleType() != BundleType::SHARED) {
        int32_t userId = AccountHelper::GetOsAccountLocalIdFromUid(IPCSkeleton::GetCallingUid());
        int32_t responseUserId = infoItem->second.GetResponseUserId(userId);
        if (responseUserId == Constants::INVALID_USERID) {
            APP_LOGW("bundleName: %{public}s does not exist in current userId", bundleName.c_str());
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }
    }
    std::string effectiveBundleName = bundleName;
    if (DualModeHelper::IsDualModeDevice()) {
        effectiveBundleName = infoItem->second.IsDualModeCloneApp() ?
            DualModeHelper::GetDualModeBundleName(bundleName) : bundleName;
    }
    if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetSpecifiedDistributionType(effectiveBundleName,
        specifiedDistributionType)) {
        APP_LOGW("effectiveBundleName:%{public}s GetSpecifiedDistributionType failed", effectiveBundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAdditionalInfo(
    const std::string &bundleName, std::string &additionalInfo)
{
    APP_LOGD("GetAdditionalInfo bundleName: %{public}s", bundleName.c_str());
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW_NOFUNC("%{public}s not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    if (infoItem->second.GetApplicationBundleType() != BundleType::SHARED) {
        int32_t userId = AccountHelper::GetOsAccountLocalIdFromUid(IPCSkeleton::GetCallingUid());
        int32_t responseUserId = infoItem->second.GetResponseUserId(userId);
        if (responseUserId == Constants::INVALID_USERID) {
            APP_LOGW("bundleName: %{public}s does not exist in current userId", bundleName.c_str());
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }
    }
    std::string effectiveBundleName = bundleName;
    if (DualModeHelper::IsDualModeDevice()) {
        effectiveBundleName = infoItem->second.IsDualModeCloneApp() ?
            DualModeHelper::GetDualModeBundleName(bundleName) : bundleName;
    }
    if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAdditionalInfo(effectiveBundleName,
        additionalInfo)) {
        APP_LOGW("effectiveBundleName:%{public}s GetAdditionalInfo failed", effectiveBundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAdditionalInfoForAllUser(
    const std::string &bundleName, std::string &additionalInfo)
{
    APP_LOGD("GetAdditionalInfoForAllUser bundleName: %{public}s", bundleName.c_str());
    if (DualModeHelper::IsDualModeDevice()) {
        APP_LOGW("IsDualModeDevice, not surpport this function.");
        return ERR_APPEXECFWK_DUAL_MODE_DEVICE_NOT_SUPPORTED;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW_NOFUNC("%{public}s not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAdditionalInfo(bundleName,
        additionalInfo)) {
        APP_LOGW("bundleName:%{public}s GetAdditionalInfo failed", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GenerateAppInstallExtendedInfo(const InnerBundleInfo &innerBundleInfo,
    AppInstallExtendedInfo &appInstallExtendedInfo)
{
    std::string bundleName = innerBundleInfo.GetBundleName();
    appInstallExtendedInfo.bundleName = bundleName;

    if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetSpecifiedDistributionType(bundleName,
        appInstallExtendedInfo.specifiedDistributionType)) {
        APP_LOGW("bundleName:%{public}s GetSpecifiedDistributionType failed", bundleName.c_str());
    }

    if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->GetAdditionalInfo(bundleName,
        appInstallExtendedInfo.additionalInfo)) {
        APP_LOGW("bundleName:%{public}s GetAdditionalInfo failed", bundleName.c_str());
    }

    appInstallExtendedInfo.crowdtestDeadline = innerBundleInfo.GetAppCrowdtestDeadline();
    appInstallExtendedInfo.installSource = innerBundleInfo.GetInstallSource();
    appInstallExtendedInfo.compatibleVersion = innerBundleInfo.GetCompatibleVersion();
    appInstallExtendedInfo.compatibleMinorVersion = innerBundleInfo.GetCompatibleMinorVersion();
    appInstallExtendedInfo.compatiblePatchVersion = innerBundleInfo.GetCompatiblePatchVersion();

    // collect module info and dependencies in single pass
    for (const auto& [modulePackage, innerModuleInfo] : innerBundleInfo.GetInnerModuleInfos()) {
        appInstallExtendedInfo.hashParam.emplace(modulePackage, innerModuleInfo.hashValue);
        appInstallExtendedInfo.requiredDeviceFeatures.emplace(modulePackage,
            innerBundleInfo.GetRequiredDeviceFeatures(modulePackage));
        if (!innerModuleInfo.hapPath.empty()) {
            appInstallExtendedInfo.hapPath.push_back(innerModuleInfo.hapPath);
        }
    }

    // collect sharedBundleInfos with lambda to reduce nesting depth
    std::set<std::string> uniqueDependencies;
    auto addDependency = [this, &uniqueDependencies, &appInstallExtendedInfo](const Dependency &dep) {
        if (uniqueDependencies.find(dep.bundleName) != uniqueDependencies.end()) {
            return;
        }
        uniqueDependencies.insert(dep.bundleName);
        SharedBundleInfo sharedBundleInfo;
        if (GetSharedBundleInfoBySelfNoLock(dep.bundleName, sharedBundleInfo) == ERR_OK) {
            auto &sharedModuleInfos = sharedBundleInfo.sharedModuleInfos;
            sharedModuleInfos.erase(std::remove_if(sharedModuleInfos.begin(), sharedModuleInfos.end(),
                [](const SharedModuleInfo &moduleInfo) {
                    if (BundleUtil::IsExistFile(moduleInfo.hapPath)) {
                        return false;
                    }
                    APP_LOGW("Remove invalid shared module %{public}s, hapPath %{public}s",
                        moduleInfo.name.c_str(), moduleInfo.hapPath.c_str());
                    return true;
                }), sharedModuleInfos.end());
            appInstallExtendedInfo.sharedBundleInfos.emplace_back(sharedBundleInfo);
        } else {
            APP_LOGW("GetSharedBundleInfo failed for bundle %{public}s", dep.bundleName.c_str());
        }
    };

    for (const auto& [modulePackage, innerModuleInfo] : innerBundleInfo.GetInnerModuleInfos()) {
        std::vector<Dependency> dependencies;
        if (!innerBundleInfo.GetAllSharedDependencies(modulePackage, dependencies)) {
            APP_LOGD("GetAllSharedDependencies failed for module %{public}s, skip", modulePackage.c_str());
            continue;
        }
        for (const auto& dep : dependencies) {
            addDependency(dep);
        }
    }

    return ERR_OK;
}

ErrCode BundleDataMgr::GetAllAppInstallExtendedInfo(std::vector<AppInstallExtendedInfo> &appInstallExtendedInfos)
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);

    for (const auto& [bundleName, innerBundleInfo] : bundleInfos_) {
        if (innerBundleInfo.IsDisabled()) {
            APP_LOGD("app %{public}s is disabled", bundleName.c_str());
            continue;
        }
        if (innerBundleInfo.GetApplicationBundleType() == BundleType::SHARED ||
            innerBundleInfo.GetApplicationBundleType() == BundleType::SKILL) {
            APP_LOGD("app %{public}s is cross-app shared bundle or skill bundle", bundleName.c_str());
            continue;
        }
        if (innerBundleInfo.GetApplicationBundleType() == BundleType::APP_SERVICE_FWK) {
            if (HasOnlySharedModules(innerBundleInfo)) {
                APP_LOGD("app %{public}s has only shared bundle", bundleName.c_str());
                continue;
            }
        }
        int32_t userId = AccountHelper::GetOsAccountLocalIdFromUid(IPCSkeleton::GetCallingUid());
        if (!innerBundleInfo.GetUsers().count(userId)) {
            APP_LOGD("user %{public}d is not exist", userId);
            continue;
        }
        AppInstallExtendedInfo appInstallExtendedInfo;
        ErrCode ret = GenerateAppInstallExtendedInfo(innerBundleInfo, appInstallExtendedInfo);
        if (ret != ERR_OK) {
            APP_LOGE("GenerateAppInstallExtendedInfo failed for %{public}s, ret: %{public}d",
                bundleName.c_str(), ret);
            continue;
        }
        appInstallExtendedInfos.emplace_back(appInstallExtendedInfo);
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::SetExtNameOrMIMEToApp(const std::string &bundleName, const std::string &moduleName,
    const std::string &abilityName, const std::string &extName, const std::string &mimeType)
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW("bundleName %{public}s not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    ErrCode ret;
    if (!extName.empty()) {
        ret = item->second.SetExtName(moduleName, abilityName, extName);
        if (ret != ERR_OK) {
            APP_LOGD("set ext name to app failed, bundleName:%{public}s", bundleName.c_str());
            return ret;
        }
    }
    if (!mimeType.empty()) {
        ret = item->second.SetMimeType(moduleName, abilityName, mimeType);
        if (ret != ERR_OK) {
            APP_LOGD("set mime type to app failed, bundleName:%{public}s", bundleName.c_str());
            return ret;
        }
    }
    if (!dataStorage_->SaveStorageBundleInfo(item->second)) {
        APP_LOGE("SaveStorageBundleInfo failed, bundleName:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::DelExtNameOrMIMEToApp(const std::string &bundleName, const std::string &moduleName,
    const std::string &abilityName, const std::string &extName, const std::string &mimeType)
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW("bundleName %{public}s not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    ErrCode ret;
    if (!extName.empty()) {
        ret = item->second.DelExtName(moduleName, abilityName, extName);
        if (ret != ERR_OK) {
            APP_LOGD("delete ext name to app failed, bundleName:%{public}s", bundleName.c_str());
            return ret;
        }
    }
    if (!mimeType.empty()) {
        ret = item->second.DelMimeType(moduleName, abilityName, mimeType);
        if (ret != ERR_OK) {
            APP_LOGD("delete mime type to app failed, bundleName:%{public}s", bundleName.c_str());
            return ret;
        }
    }
    if (!dataStorage_->SaveStorageBundleInfo(item->second)) {
        APP_LOGE("SaveStorageBundleInfo failed, bundleName:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    return ERR_OK;
}

bool BundleDataMgr::MatchPrivateType(const Want &want,
    const std::vector<std::string> &supportExtNames, const std::vector<std::string> &supportMimeTypes,
    const std::vector<std::string> &paramMimeTypes) const
{
    std::string uri = want.GetUriString();
    APP_LOGD("MatchPrivateType, uri is %{private}s", uri.c_str());
    auto suffixIndex = uri.rfind('.');
    if (suffixIndex == std::string::npos) {
        return false;
    }
    std::string suffix = uri.substr(suffixIndex + 1);
    bool supportPrivateType = std::any_of(supportExtNames.begin(), supportExtNames.end(), [&](const auto &extName) {
        return extName == suffix;
    });
    if (supportPrivateType) {
        APP_LOGI("uri is a supported private-type file");
        return true;
    }

    if (!paramMimeTypes.empty()) {
        auto iter = std::find_first_of(
            paramMimeTypes.begin(), paramMimeTypes.end(), supportMimeTypes.begin(), supportMimeTypes.end());
        if (iter != paramMimeTypes.end()) {
            APP_LOGI("uri is a supported mime-type file");
            return true;
        }
    }
    return false;
}

bool BundleDataMgr::QueryAppGalleryAbilityName(std::string &bundleName, std::string &abilityName)
{
    APP_LOGD("QueryAppGalleryAbilityName called");
    AbilityInfo abilityInfo;
    ExtensionAbilityInfo extensionInfo;
    Want want;
    want.SetAction(FREE_INSTALL_ACTION);
    if (!ImplicitQueryInfoByPriority(
        want, 0, Constants::ANY_USERID, abilityInfo, extensionInfo)) {
        APP_LOGD("ImplicitQueryInfoByPriority for action %{public}s failed", FREE_INSTALL_ACTION);
        return false;
    }
    if (!abilityInfo.name.empty()) {
        bundleName = abilityInfo.bundleName;
        abilityName = abilityInfo.name;
    } else {
        bundleName = extensionInfo.bundleName;
        abilityName = extensionInfo.name;
    }

    if (bundleName.empty() || abilityName.empty()) {
        APP_LOGW("bundleName: %{public}s or abilityName: %{public}s is empty()",
            bundleName.c_str(), abilityName.c_str());
        return false;
    }
    bool isSystemApp = false;
    if (IsSystemApp(bundleName, isSystemApp) != ERR_OK || !isSystemApp) {
        APP_LOGW("%{public}s is not systemApp", bundleName.c_str());
        bundleName.clear();
        abilityName.clear();
        return false;
    }
    APP_LOGD("QueryAppGalleryAbilityName bundleName: %{public}s, abilityName: %{public}s",
        bundleName.c_str(), abilityName.c_str());
    return true;
}

std::string BundleDataMgr::GetProfilePath(ProfileType profileType, const InnerModuleInfo &innerModuleInfo) const
{
    if (!innerModuleInfo.isEntry) {
        APP_LOGD("not a entry module");
        return EMPTY_STRING;
    }
    std::string profileConfig;
    switch (profileType) {
        case ProfileType::EASY_GO_PROFILE: {
            profileConfig = innerModuleInfo.easyGo;
            break;
        }
        case ProfileType::SHARE_FILES_PROFILE: {
            profileConfig = innerModuleInfo.shareFiles;
            break;
        }
        default: {
            APP_LOGE("unsupported profile type: %{public}d", profileType);
            return EMPTY_STRING;
        }
    }
    auto pos = profileConfig.find(PROFILE_PREFIX);
    if (pos == std::string::npos) {
        APP_LOGD("invalid profile config");
        return EMPTY_STRING;
    }
    std::string profileFileName = profileConfig.substr(pos + PROFILE_PREFIX_LENGTH);
    std::string profileFilePath = PROFILE_PATH + profileFileName + JSON_SUFFIX;
    return profileFilePath;
}

ErrCode BundleDataMgr::GetLaunchServices(const std::string &bundleName, const std::string &moduleName,
    int32_t userId, LaunchServicesResult &result) const
{
    APP_LOGD("GetLaunchServices bundleName: %{public}s, moduleName: %{public}s",
        bundleName.c_str(), moduleName.c_str());
    // ALL_USERID is a bundle manager internal definition and is not a valid input here.
    if (userId == Constants::ALL_USERID) {
        APP_LOGE("GetLaunchServices does not support ALL_USERID");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const auto &item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("bundleName: %{public}s is not found", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &bundleInfo = item->second;
    int32_t responseUserId = bundleInfo.GetResponseUserId(requestUserId);
    APP_LOGD("GetLaunchServices responseUserId: %{public}d", responseUserId);
    if (responseUserId == Constants::INVALID_USERID) {
        APP_LOGE("bundleName: %{public}s is not installed for the user", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    auto moduleInfo = bundleInfo.GetInnerModuleInfoByModuleName(moduleName);
    if (!moduleInfo) {
        APP_LOGE("moduleName: %{public}s is not found", moduleName.c_str());
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    result.launchServices = moduleInfo->launchServices;
    result.developerId = bundleInfo.GetDeveloperId();
    result.appIdentifier = bundleInfo.GetAppIdentifier();
    return ERR_OK;
}

ErrCode BundleDataMgr::GetJsonProfile(ProfileType profileType, const std::string &bundleName,
    const std::string &moduleName, std::string &profile, int32_t userId) const
{
    APP_LOGD("profileType: %{public}d, bundleName: %{public}s, moduleName: %{public}s",
        profileType, bundleName.c_str(), moduleName.c_str());
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    auto mapItem = PROFILE_TYPE_MAP.find(profileType);
    if (mapItem == PROFILE_TYPE_MAP.end()) {
        APP_LOGE("profileType: %{public}d is invalid", profileType);
        return ERR_BUNDLE_MANAGER_PROFILE_NOT_EXIST;
    }
    std::string profilePath = mapItem->second;
    std::string hapPath;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        const auto &item = bundleInfos_.find(bundleName);
        if (item == bundleInfos_.end()) {
            APP_LOGE("bundleName: %{public}s is not found", bundleName.c_str());
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }
        const InnerBundleInfo &bundleInfo = item->second;
        bool isEnabled = false;
        int32_t responseUserId = bundleInfo.GetResponseUserId(requestUserId);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        int32_t queryAppIndex = Constants::MAIN_APP_INDEX;
        int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(bundleInfo, responseUserId);
        if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
            LOG_NOFUNC_W(BMS_TAG_QUERY, "car mode: maybe all apps are disabled, bundleName:%{public}s",
                bundleName.c_str());
            return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
        }
        queryAppIndex = enableAppIndex;
        LOG_NOFUNC_D(BMS_TAG_QUERY, "car mode: use appIndex:%{public}d, bundleName:%{public}s",
            queryAppIndex, bundleName.c_str());
        ErrCode res = bundleInfo.GetApplicationEnabledV9(responseUserId, isEnabled, queryAppIndex);
#else
        ErrCode res = bundleInfo.GetApplicationEnabledV9(responseUserId, isEnabled);
#endif
        if (res != ERR_OK) {
            APP_LOGE("check application enabled failed, bundleName: %{public}s", bundleName.c_str());
            return res;
        }
        if (!isEnabled) {
            APP_LOGE("bundleName: %{public}s is disabled", bundleInfo.GetBundleName().c_str());
            return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
        }
        std::string moduleNameTmp = moduleName;
        if (moduleName.empty()) {
            APP_LOGW("moduleName is empty, try to get profile from entry module");
            std::map<std::string, InnerModuleInfo> moduleInfos = bundleInfo.GetInnerModuleInfos();
            for (const auto &info : moduleInfos) {
                if (info.second.isEntry) {
                    moduleNameTmp = info.second.moduleName;
                    APP_LOGW("try to get profile from entry module: %{public}s", moduleNameTmp.c_str());
                    break;
                }
            }
        }
        auto moduleInfo = bundleInfo.GetInnerModuleInfoByModuleName(moduleNameTmp);
        if (!moduleInfo) {
            APP_LOGE("moduleName: %{public}s is not found", moduleNameTmp.c_str());
            return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
        }
        if (profilePath.empty()) {
            profilePath = GetProfilePath(profileType, *moduleInfo);
        }
        if (profilePath.empty()) {
            APP_LOGD("profile: %{public}d not config", profileType);
            return ERR_BUNDLE_MANAGER_PROFILE_NOT_EXIST;
        }
        hapPath = moduleInfo->hapPath;
    }
    return GetJsonProfileByExtractor(hapPath, profilePath, profile, GetMaxProfileJsonSize());
}

ErrCode BundleDataMgr::GetShareFilesJsonFromHap(const std::string &hapPath, const InnerModuleInfo &moduleInfo,
    std::string &jsonContent) const
{
    APP_LOGD("GetShareFilesJsonFromHap: hapPath=%{private}s, moduleName=%{public}s",
        hapPath.c_str(), moduleInfo.moduleName.c_str());

    // 1. Check if shareFiles configuration is empty
    if (moduleInfo.shareFiles.empty()) {
        jsonContent = "";
        APP_LOGD("shareFiles config is empty for module: %{public}s", moduleInfo.moduleName.c_str());
        return ERR_OK;
    }

    // 2. Use existing GetProfilePath method to get complete file path
    // Note: GetProfilePath checks isEntry and only processes entry modules
    std::string profilePath = GetProfilePath(ProfileType::SHARE_FILES_PROFILE, moduleInfo);
    if (profilePath.empty()) {
        APP_LOGW("failed to get shareFiles profile path for module: %{public}s",
            moduleInfo.moduleName.c_str());
        return ERR_BUNDLE_MANAGER_PROFILE_NOT_EXIST;
    }

    // 3. Use existing GetJsonProfileByExtractor method to extract file content
    ErrCode ret = GetJsonProfileByExtractor(hapPath, profilePath, jsonContent, GetMaxProfileJsonSize());
    if (ret != ERR_OK) {
        APP_LOGW("failed to extract shareFiles json for module: %{public}s, err=%{public}d",
            moduleInfo.moduleName.c_str(), ret);
        return ret;
    }

    APP_LOGD("successfully extracted shareFiles json for module: %{public}s, %{public}s",
        moduleInfo.moduleName.c_str(), jsonContent.c_str());
    return ERR_OK;
}

ErrCode __attribute__((no_sanitize("cfi"))) BundleDataMgr::GetJsonProfileByExtractor(const std::string &hapPath,
    const std::string &profilePath, std::string &profile, size_t maxProfileSize) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("GetJsonProfileByExtractor with hapPath %{private}s and profilePath %{private}s",
        hapPath.c_str(), profilePath.c_str());
    BundleExtractor bundleExtractor(hapPath);
    if (!bundleExtractor.Init()) {
        APP_LOGE("bundle extractor init failed");
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    if (!bundleExtractor.HasEntry(profilePath)) {
        APP_LOGD("profile not exist");
        return ERR_BUNDLE_MANAGER_PROFILE_NOT_EXIST;
    }
    std::stringstream profileStream;
    // Cap the inflated output; maxProfileSize == 0 means no limit.
    if (!bundleExtractor.ExtractByName(profilePath, profileStream, maxProfileSize)) {
        APP_LOGE("extract profile failed or exceed max size %{public}zu, profilePath: %{private}s",
            maxProfileSize, profilePath.c_str());
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    profile = profileStream.str();
    return ERR_OK;
}

bool BundleDataMgr::QueryDataGroupInfos(const std::string &bundleName, int32_t userId,
    std::vector<DataGroupInfo> &infos) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW_NOFUNC("QueryDataGroupInfos %{public}s is not existed", bundleName.c_str());
        return false;
    }
    auto dataGroupInfos = infoItem->second.GetDataGroupInfos();
    for (const auto &item : dataGroupInfos) {
        auto dataGroupIter = std::find_if(std::begin(item.second), std::end(item.second),
            [userId](const DataGroupInfo &info) {
            return info.userId == userId;
        });
        if (dataGroupIter != std::end(item.second)) {
            infos.push_back(*dataGroupIter);
        }
    }
    return true;
}

bool BundleDataMgr::GetGroupDir(const std::string &dataGroupId, std::string &dir, int32_t userId) const
{
    std::string uuid;
    if (BundlePermissionMgr::IsSystemApp() &&
        BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        for (const auto &item : bundleInfos_) {
            const auto &dataGroupInfos = item.second.GetDataGroupInfos();
            auto dataGroupInfosIter = dataGroupInfos.find(dataGroupId);
            if (dataGroupInfosIter == dataGroupInfos.end()) {
                continue;
            }
            auto dataInUserIter = std::find_if(std::begin(dataGroupInfosIter->second),
                std::end(dataGroupInfosIter->second),
                [userId](const DataGroupInfo &info) { return info.userId == userId; });
            if (dataInUserIter != std::end(dataGroupInfosIter->second)) {
                uuid = dataInUserIter->uuid;
                break;
            }
        }
    } else {
        int32_t callingUid = IPCSkeleton::GetCallingUid();
        int32_t appIndex = 0;
        std::string bundleName;
        ErrCode ret = GetBundleNameAndIndex(callingUid, bundleName, appIndex);
        if (ret != ERR_OK) {
            APP_LOGW("uid: %{public}d invalid!", callingUid);
            return false;
        }
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        const InnerBundleInfo* innerBundleInfo = nullptr;
        if (GetInnerBundleInfoNoLock(bundleName, callingUid, appIndex, innerBundleInfo) != ERR_OK) {
            APP_LOGD("verify uid failed, callingUid is %{public}d", callingUid);
            return false;
        }
        if (!innerBundleInfo) {
            LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetGroupDir is null.");
            return false;
        }
        const auto &dataGroupInfos = innerBundleInfo->GetDataGroupInfos();
        auto dataGroupInfosIter = dataGroupInfos.find(dataGroupId);
        if (dataGroupInfosIter == dataGroupInfos.end()) {
            APP_LOGW("calling bundle do not have dataGroupId: %{public}s", dataGroupId.c_str());
            return false;
        }
        auto dataGroupIter = std::find_if(std::begin(dataGroupInfosIter->second), std::end(dataGroupInfosIter->second),
            [userId](const DataGroupInfo &info) {
            return info.userId == userId;
        });
        if (dataGroupIter != std::end(dataGroupInfosIter->second)) {
            uuid = dataGroupIter->uuid;
        }
    }
    if (uuid.empty()) {
        APP_LOGW("get uuid by data group id failed");
        return false;
    }
    dir = std::string(ServiceConstants::REAL_DATA_PATH) + ServiceConstants::PATH_SEPARATOR + std::to_string(userId)
        + ServiceConstants::DATA_GROUP_PATH + uuid;
    APP_LOGD("groupDir: %{private}s", dir.c_str());
    return true;
}

void BundleDataMgr::CreateNewDataGroupInfo(const std::string &groupId, const int32_t userId,
    const DataGroupInfo &oldDataGroupInfo, DataGroupInfo &newDataGroupInfo)
{
    newDataGroupInfo.dataGroupId = groupId;
    newDataGroupInfo.userId = userId;

    newDataGroupInfo.uuid = oldDataGroupInfo.uuid;
    int32_t uniqueId = oldDataGroupInfo.uid - oldDataGroupInfo.userId * Constants::BASE_USER_RANGE -
        DATA_GROUP_UID_OFFSET;
    int32_t uid = uniqueId + userId * Constants::BASE_USER_RANGE + DATA_GROUP_UID_OFFSET;
    newDataGroupInfo.uid = uid;
    newDataGroupInfo.gid = uid;
}

void BundleDataMgr::ProcessAllUserDataGroupInfosWhenBundleUpdate(InnerBundleInfo &innerBundleInfo)
{
    auto dataGroupInfos = innerBundleInfo.GetDataGroupInfos();
    if (dataGroupInfos.empty()) {
        return;
    }
    for (int32_t userId : innerBundleInfo.GetUsers()) {
        for (const auto &dataItem : dataGroupInfos) {
            std::string groupId = dataItem.first;
            if (dataItem.second.empty()) {
                APP_LOGW("id infos %{public}s empty in -n %{public}s", groupId.c_str(),
                    innerBundleInfo.GetBundleName().c_str());
                continue;
            }
            DataGroupInfo dataGroupInfo;
            CreateNewDataGroupInfo(groupId, userId, dataItem.second[0], dataGroupInfo);
            innerBundleInfo.AddDataGroupInfo(groupId, dataGroupInfo);
        }
    }
}

void BundleDataMgr::GenerateDataGroupUuidAndUid(DataGroupInfo &dataGroupInfo, int32_t userId,
    std::unordered_set<int32_t> &uniqueIdSet) const
{
    int32_t uniqueId = DATA_GROUP_INDEX_START;
    for (int32_t i = DATA_GROUP_INDEX_START; i < DATA_GROUP_INDEX_MAX; i++) {
        if (uniqueIdSet.find(i) == uniqueIdSet.end()) {
            uniqueId = i;
            break;
        }
    }
    if (uniqueIdSet.find(uniqueId) != uniqueIdSet.end()) {
        APP_LOGE_NOFUNC("uniqueId is full");
        return;
    }

    int32_t uid = userId * Constants::BASE_USER_RANGE + uniqueId + DATA_GROUP_UID_OFFSET;
    dataGroupInfo.uid = uid;
    dataGroupInfo.gid = uid;

    std::string str = GenerateUuidByKey(dataGroupInfo.dataGroupId);
    dataGroupInfo.uuid = str;
    uniqueIdSet.insert(uniqueId);
}

void BundleDataMgr::GenerateDataGroupInfos(const std::string &bundleName,
    const std::unordered_set<std::string> &dataGroupIdList, int32_t userId, bool needSaveStorage,
    bool toTempBundle)
{
    APP_LOGD("called for user: %{public}d", userId);
    std::unordered_map<std::string, std::vector<DataGroupInfo>> dataGroupInfoMap;
    bool needCreateEl5Dir = false;
    bool hasInputMethodExtension = false;
    std::unordered_set<int32_t> userIds;
    {
        std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
        // Dual-mode: the cross-mode variant is stored in tempBundleInfos_ with the original name as
        // key; route by toTempBundle (same routing as AddInnerBundleInfo/UpdateInnerBundleInfo) so
        // the data group infos are attached to the variant being installed, not the other-mode one.
        std::map<std::string, InnerBundleInfo> &targetMap = toTempBundle ? tempBundleInfos_ : bundleInfos_;
        auto bundleInfoItem = targetMap.find(bundleName);
        if (bundleInfoItem == targetMap.end()) {
            APP_LOGW("%{public}s not found in %{public}s", bundleName.c_str(),
                toTempBundle ? "tempBundleInfos_" : "bundleInfos_");
            return;
        }
        auto dataGroupInfos = bundleInfoItem->second.GetDataGroupInfos();
        for (const auto &dataItem : dataGroupInfos) {
            std::string oldGroupId = dataItem.first;
            if (dataGroupIdList.find(oldGroupId) == dataGroupIdList.end()) {
                bundleInfoItem->second.DeleteDataGroupInfo(oldGroupId);
            }
        }
        if (dataGroupIdList.empty()) {
            APP_LOGD("dataGroupIdList is empty");
            return;
        }
        std::map<std::string, std::pair<int32_t, std::string>> dataGroupIndexMap;
        std::unordered_set<int32_t> uniqueIdSet;
        GetDataGroupIndexMap(dataGroupIndexMap, uniqueIdSet);
        for (const std::string &groupId : dataGroupIdList) {
            DataGroupInfo dataGroupInfo;
            dataGroupInfo.dataGroupId = groupId;
            dataGroupInfo.userId = userId;
            auto iter = dataGroupIndexMap.find(groupId);
            if (iter != dataGroupIndexMap.end()) {
                dataGroupInfo.uuid = iter->second.second;
                int32_t uid = iter->second.first + userId * Constants::BASE_USER_RANGE + DATA_GROUP_UID_OFFSET;
                dataGroupInfo.uid = uid;
                dataGroupInfo.gid = uid;
            } else {
                // need to generate a valid uniqueId
                GenerateDataGroupUuidAndUid(dataGroupInfo, userId, uniqueIdSet);
            }
            bundleInfoItem->second.AddDataGroupInfo(groupId, dataGroupInfo);
        }
        ProcessAllUserDataGroupInfosWhenBundleUpdate(bundleInfoItem->second);
        if (needSaveStorage && !dataStorage_->SaveStorageBundleInfo(bundleInfoItem->second)) {
            APP_LOGW("update storage failed bundle:%{public}s", bundleName.c_str());
        }
        dataGroupInfoMap = bundleInfoItem->second.GetDataGroupInfos();
        needCreateEl5Dir = bundleInfoItem->second.NeedCreateEl5Dir();
        hasInputMethodExtension = bundleInfoItem->second.HasInputMethodExtension();
        userIds = bundleInfoItem->second.GetUsers();
    }
    for (int32_t userId : userIds) {
        (void)CreateAppGroupDir(dataGroupInfoMap, userId, needCreateEl5Dir, DataDirEl::NONE, hasInputMethodExtension);
    }
}

void BundleDataMgr::GenerateNewUserDataGroupInfos(const std::string &bundleName, int32_t userId,
    bool toTempBundle)
{
    APP_LOGD("called for -b %{public}s, -u %{public}d", bundleName.c_str(), userId);
    std::unordered_map<std::string, std::vector<DataGroupInfo>> dataGroupInfoMap;
    bool needCreateEl5Dir = false;
    bool hasInputMethodExtension = false;
    {
        std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
        // Dual-mode: the cross-mode variant is stored in tempBundleInfos_; route by toTempBundle.
        std::map<std::string, InnerBundleInfo> &targetMap = toTempBundle ? tempBundleInfos_ : bundleInfos_;
        auto bundleInfoItem = targetMap.find(bundleName);
        if (bundleInfoItem == targetMap.end()) {
            APP_LOGD("%{public}s not found in %{public}s", bundleName.c_str(),
                toTempBundle ? "tempBundleInfos_" : "bundleInfos_");
            return;
        }
        auto dataGroupInfos = bundleInfoItem->second.GetDataGroupInfos();
        if (dataGroupInfos.empty()) {
            return;
        }
        for (const auto &dataItem : dataGroupInfos) {
            std::string groupId = dataItem.first;
            if (dataItem.second.empty()) {
                APP_LOGW("id infos %{public}s empty in %{public}s", groupId.c_str(), bundleName.c_str());
                continue;
            }
            DataGroupInfo dataGroupInfo;
            CreateNewDataGroupInfo(groupId, userId, dataItem.second[0], dataGroupInfo);
            bundleInfoItem->second.AddDataGroupInfo(groupId, dataGroupInfo);
        }
        if (!dataStorage_->SaveStorageBundleInfo(bundleInfoItem->second)) {
            APP_LOGW("update storage failed bundle:%{public}s", bundleName.c_str());
        }
        dataGroupInfoMap = bundleInfoItem->second.GetDataGroupInfos();
        needCreateEl5Dir = bundleInfoItem->second.NeedCreateEl5Dir();
        hasInputMethodExtension = bundleInfoItem->second.HasInputMethodExtension();
    }
    //need create group dir
    (void)CreateAppGroupDir(dataGroupInfoMap, userId, needCreateEl5Dir, DataDirEl::NONE, hasInputMethodExtension);
}

void BundleDataMgr::DeleteUserDataGroupInfos(const std::string &bundleName, int32_t userId, bool keepData,
    bool toTempBundle)
{
    APP_LOGD("called for -b %{public}s, -u %{public}d", bundleName.c_str(), userId);
    std::vector<std::string> uuidList;
    {
        std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
        // Dual-mode: the uninstalled variant may be the hidden one stored in tempBundleInfos_.
        std::map<std::string, InnerBundleInfo> &targetMap = toTempBundle ? tempBundleInfos_ : bundleInfos_;
        auto bundleInfoItem = targetMap.find(bundleName);
        if (bundleInfoItem == targetMap.end()) {
            APP_LOGW("%{public}s not found in %{public}s", bundleName.c_str(),
                toTempBundle ? "tempBundleInfos_" : "bundleInfos_");
            return;
        }
        auto dataGroupInfos = bundleInfoItem->second.GetDataGroupInfos();
        if (dataGroupInfos.empty()) {
            return;
        }
        for (const auto &dataItem : dataGroupInfos) {
            std::string groupId = dataItem.first;
            if (dataItem.second.empty()) {
                APP_LOGW("id infos %{public}s empty in %{public}s", groupId.c_str(), bundleName.c_str());
                continue;
            }
            bundleInfoItem->second.RemoveGroupInfos(userId, groupId);
            if (!keepData && !IsDataGroupIdExistNoLock(groupId, userId)) {
                uuidList.emplace_back(dataItem.second[0].uuid);
            }
        }
        if (!dataStorage_->SaveStorageBundleInfo(bundleInfoItem->second)) {
            APP_LOGW("update storage failed bundle:%{public}s", bundleName.c_str());
        }
    }
    auto result = InstalldClient::GetInstance()->DeleteDataGroupDirs(uuidList, userId);
    if (result != ERR_OK) {
        APP_LOGE("delete group dir failed, err %{public}d", result);
    }
}

void BundleDataMgr::GenerateNewUserIpcGroupInfos(const std::string &bundleName, int32_t userId,
    bool toTempBundle)
{
    APP_LOGD("called for -b %{public}s, -u %{public}d", bundleName.c_str(), userId);
    if (!OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_ACROSS_APP_IPC, false)) {
        APP_LOGW("GenerateNewUserIpcGroupInfos bundleName:%{public}s userId:%{public}d "
            "cross app ipc disabled by system parameter, skip", bundleName.c_str(), userId);
        return;
    }
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    std::map<std::string, InnerBundleInfo> &targetMap = toTempBundle ? tempBundleInfos_ : bundleInfos_;
    auto bundleInfoItem = targetMap.find(bundleName);
    if (bundleInfoItem == targetMap.end()) {
        APP_LOGD("%{public}s not found in %{public}s", bundleName.c_str(),
            toTempBundle ? "tempBundleInfos_" : "bundleInfos_");
        return;
    }
    InnerBundleInfo info = bundleInfoItem->second;
    // Every existing user already holds the declared ids, so syncing them for all users adds the new one.
    std::unordered_set<std::string> declaredIds;
    for (int32_t existingUserId : info.GetUsers()) {
        std::unordered_map<std::string, IpcGroupInfo> userInfos;
        if (!info.GetIpcGroupInfos(existingUserId, userInfos)) {
            continue;
        }
        for (const auto &item : userInfos) {
            declaredIds.insert(item.first);
        }
    }
    if (declaredIds.empty()) {
        APP_LOGD("no ipc group to inherit for new user, bundleName:%{public}s", bundleName.c_str());
        return;
    }
    SyncIpcGroupInfos(info, declaredIds);
    if (!dataStorage_->SaveStorageBundleInfo(info)) {
        APP_LOGW("update storage failed bundle:%{public}s", bundleName.c_str());
        return;
    }
    bundleInfoItem->second = info;
}

ErrCode BundleDataMgr::ScanAllBundleIpcGroupInfo()
{
    APP_LOGI("ScanAllBundleIpcGroupInfo start");
    const bool ipcGroupEnabled = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_ACROSS_APP_IPC, false);
    APP_LOGI("ScanAllBundleIpcGroupInfo enable_across_app_ipc:%{public}d", ipcGroupEnabled);
    struct ScanTarget {
        std::string bundleName;
        int32_t userId;
        bool toTempBundle;
    };
    std::vector<ScanTarget> targets;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        for (const auto &item : bundleInfos_) {
            auto userIds = item.second.GetUsers();
            if (!userIds.empty()) {
                targets.push_back({item.first, *userIds.begin(), false});
            }
        }
        for (const auto &item : tempBundleInfos_) {
            auto userIds = item.second.GetUsers();
            if (!userIds.empty()) {
                targets.push_back({item.first, *userIds.begin(), true});
            }
        }
    }
    // The declaration is app level, so one installed user's provision info is enough.
    ErrCode result = ERR_OK;
    for (const ScanTarget &target : targets) {
        std::unordered_set<std::string> ipcGroupIds;
        if (ipcGroupEnabled) {
            AppProvisionInfo appProvisionInfo;
            if (GetAppProvisionInfo(target.bundleName, target.userId, appProvisionInfo) != ERR_OK) {
                APP_LOGD("get app provision info failed, bundleName:%{public}s", target.bundleName.c_str());
                continue;
            }
            std::vector<std::string> parsedIds =
                BundleParser::ParseIpcGroupIds(appProvisionInfo.appServiceCapabilities);
            ipcGroupIds.insert(parsedIds.begin(), parsedIds.end());
        }
        ErrCode ret = GenerateIpcGroupInfos(target.bundleName, ipcGroupIds, target.userId, true,
            target.toTempBundle);
        if (ret != ERR_OK && result == ERR_OK) {
            result = ret;
        }
    }
    APP_LOGI("ScanAllBundleIpcGroupInfo end, ret:%{public}d", result);
    return result;
}

void BundleDataMgr::GetDataGroupIndexMap(
    std::map<std::string, std::pair<int32_t, std::string>> &dataGroupIndexMap,
    std::unordered_set<int32_t> &uniqueIdSet) const
{
    // Dual-mode: hidden variants (tempBundleInfos_) also occupy data group uniqueId indexes;
    // collect from both maps to keep the index pool globally unique.
    auto collectFunc = [&dataGroupIndexMap, &uniqueIdSet](
        const std::map<std::string, InnerBundleInfo> &infoMap) {
        for (const auto &bundleInfo : infoMap) {
            for (const auto &infoItem : bundleInfo.second.GetDataGroupInfos()) {
                for_each(std::begin(infoItem.second), std::end(infoItem.second),
                    [&](const DataGroupInfo &dataGroupInfo) {
                    int32_t index = dataGroupInfo.uid - dataGroupInfo.userId * Constants::BASE_USER_RANGE
                        - DATA_GROUP_UID_OFFSET;
                    dataGroupIndexMap[dataGroupInfo.dataGroupId] =
                        std::pair<int32_t, std::string>(index, dataGroupInfo.uuid);
                    uniqueIdSet.insert(index);
                });
            }
        }
    };
    collectFunc(bundleInfos_);
    collectFunc(tempBundleInfos_);
}

// "Share" here means the data group is held by more than one HOLDER, where a holder is a
// bundle × mode-variant pair: the same app's primary and clone variants are two distinct holders
// on purpose (deletion safety) — a hidden variant still uses the physical group directory, so it
// must keep the directory from being deleted even though it is not "another app".
bool BundleDataMgr::IsShareDataGroupIdNoLock(const std::string &dataGroupId, int32_t userId) const
{
    APP_LOGD("IsShareDataGroupIdNoLock, dataGroupId is %{public}s", dataGroupId.c_str());
    int32_t count = 0;
    auto countFunc = [&count, &dataGroupId, userId](const std::map<std::string, InnerBundleInfo> &infoMap) {
        for (const auto &info : infoMap) {
            auto dataGroupInfos = info.second.GetDataGroupInfos();
            auto iter = dataGroupInfos.find(dataGroupId);
            if (iter == dataGroupInfos.end()) {
                continue;
            }

            auto dataGroupIter = std::find_if(std::begin(iter->second), std::end(iter->second),
                [userId](const DataGroupInfo &dataGroupInfo) {
                return dataGroupInfo.userId == userId;
            });
            if (dataGroupIter == std::end(iter->second)) {
                continue;
            }
            count++;
        }
    };
    // Dual-mode: hidden variants in tempBundleInfos_ may still share the same data group; the
    // count accumulates across both maps (cross-map sharing must be detected as well).
    countFunc(bundleInfos_);
    countFunc(tempBundleInfos_);
    if (count > 1) {
        APP_LOGW("dataGroupId: %{public}s is held by multiple holders", dataGroupId.c_str());
        return true;
    }
    return false;
}

bool BundleDataMgr::IsDataGroupIdExistNoLock(const std::string &dataGroupId, int32_t userId) const
{
    APP_LOGD("dataGroupId is %{public}s, user %{public}d", dataGroupId.c_str(), userId);
    auto existFunc = [&dataGroupId, userId](const std::map<std::string, InnerBundleInfo> &infoMap) {
        for (const auto &info : infoMap) {
            auto dataGroupInfos = info.second.GetDataGroupInfos();
            auto iter = dataGroupInfos.find(dataGroupId);
            if (iter == dataGroupInfos.end()) {
                continue;
            }

            auto dataGroupIter = std::find_if(std::begin(iter->second), std::end(iter->second),
                [userId](const DataGroupInfo &dataGroupInfo) {
                return dataGroupInfo.userId == userId;
            });
            if (dataGroupIter == std::end(iter->second)) {
                continue;
            }
            return true;
        }
        return false;
    };
    // Dual-mode: hidden variants in tempBundleInfos_ still own their data group dirs.
    return existFunc(bundleInfos_) || existFunc(tempBundleInfos_);
}

void BundleDataMgr::DeleteGroupDirsForException(const InnerBundleInfo &oldInfo, int32_t userId) const
{
    //find ids existed in newInfo, but not in oldInfo when there is no others share this id
    std::vector<std::string> uuidList;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        // Dual-mode: the installed variant may be stored in tempBundleInfos_ (cross-mode install).
        // NOTE: with the same original name in both maps this lookup prefers bundleInfos_ (the
        // visible variant); correct routing would need the fetch truth — this function currently
        // has no production caller, wire it through an explicit toTempBundle parameter if revived.
        // A plain pointer keeps the fallback lookup readable without reassigning an iterator that
        // originally came from bundleInfos_.
        const InnerBundleInfo *storedInfo = nullptr;
        auto bundleInfoItem = bundleInfos_.find(oldInfo.GetBundleName());
        if (bundleInfoItem != bundleInfos_.end()) {
            storedInfo = &bundleInfoItem->second;
        } else {
            auto tempBundleInfoItem = tempBundleInfos_.find(oldInfo.GetBundleName());
            if (tempBundleInfoItem != tempBundleInfos_.end()) {
                storedInfo = &tempBundleInfoItem->second;
            }
        }
        if (storedInfo == nullptr) {
            APP_LOGE("find bundle %{public}s failed", oldInfo.GetBundleName().c_str());
            return;
        }
        auto newDataGroupInfos = storedInfo->GetDataGroupInfos();
        if (newDataGroupInfos.empty()) {
            return;
        }
        auto oldDatagroupInfos = oldInfo.GetDataGroupInfos();
        for (const auto &newDataItem : newDataGroupInfos) {
            std::string newGroupId = newDataItem.first;
            if (newDataItem.second.empty()) {
                APP_LOGE("infos empty in %{public}s %{public}s", oldInfo.GetBundleName().c_str(), newGroupId.c_str());
                continue;
            }
            if (oldDatagroupInfos.find(newGroupId) != oldDatagroupInfos.end() ||
                IsShareDataGroupIdNoLock(newGroupId, userId)) {
                continue;
            }
            uuidList.emplace_back(newDataItem.second[0].uuid);
        }
    }
    auto result = InstalldClient::GetInstance()->DeleteDataGroupDirs(uuidList, userId);
    if (result != ERR_OK) {
        APP_LOGE("delete group dir failed, err %{public}d", result);
    }
}

ErrCode BundleDataMgr::FindAbilityInfoInBundleInfo(const InnerBundleInfo &innerBundleInfo,
    const std::string &moduleName, const std::string &abilityName, AbilityInfo &abilityInfo) const
{
    if (moduleName.empty()) {
        auto ability = innerBundleInfo.FindAbilityInfoV9(moduleName, abilityName);
        if (!ability) {
            return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
        }
        abilityInfo = *ability;
        return ERR_OK;
    }

    ErrCode ret = innerBundleInfo.FindAbilityInfo(moduleName, abilityName, abilityInfo);
    if (ret != ERR_OK) {
        APP_LOGD("%{public}s:FindAbilityInfo failed: %{public}d", innerBundleInfo.GetBundleName().c_str(), ret);
    }
    return ret;
}

bool BundleDataMgr::HasAppOrAtomicServiceInUser(const std::string &bundleName, int32_t userId) const
{
    if (!HasUserId(userId)) {
        APP_LOGW("user %{public}d error", userId);
        return false;
    }
    if (bundleName.empty()) {
        APP_LOGW("param -n %{public}s error", bundleName.c_str());
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto iter = bundleInfos_.find(bundleName);
    if (iter == bundleInfos_.end()) {
        APP_LOGW("bundle %{public}s not found", bundleName.c_str());
        return false;
    }
    BundleType bundleType = iter->second.GetApplicationBundleType();
    if (bundleType != BundleType::APP && bundleType != BundleType::ATOMIC_SERVICE) {
        APP_LOGW("bundle %{public}s is not app or atomicservice", bundleName.c_str());
        return false;
    }
    return iter->second.GetResponseUserId(userId) != Constants::INVALID_USERID;
}

bool BundleDataMgr::GetAllAppAndAtomicServiceInUser(int32_t userId, std::vector<std::string> &bundleList) const
{
    if (!HasUserId(userId)) {
        APP_LOGW("param -u %{public}d error", userId);
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &item : bundleInfos_) {
        BundleType bundleType = item.second.GetApplicationBundleType();
        if (bundleType != BundleType::APP && bundleType != BundleType::ATOMIC_SERVICE) {
            continue;
        }
        if (item.second.GetResponseUserId(userId) != Constants::INVALID_USERID) {
            bundleList.emplace_back(item.first);
        }
    }
    return !bundleList.empty();
}

void BundleDataMgr::ScanAllBundleGroupInfo()
{
    // valid info, key: index, value: dataGroupId
    std::map<int32_t, std::string> indexMap;
    // valid info, key: dataGroupId, value: index
    std::map<std::string, int32_t> groupIdMap;
    // invalid infos, key: bundleNames, value: dataGroupId
    std::map<std::string, std::set<std::string>> needProcessGroupInfoBundleNames;
    // invalid GroupId
    std::set<std::string> errorGroupIds;
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto scanFunc = [&indexMap, &groupIdMap, &needProcessGroupInfoBundleNames, &errorGroupIds](
        const std::map<std::string, InnerBundleInfo> &infoMap) {
        for (const auto &info : infoMap) {
            std::unordered_map<std::string, std::vector<DataGroupInfo>> dataGroupInfos =
                info.second.GetDataGroupInfos();
            if (dataGroupInfos.empty()) {
                continue;
            }
            for (const auto &dataGroupItem : dataGroupInfos) {
                std::string dataGroupId = dataGroupItem.first;
                if (dataGroupItem.second.empty()) {
                    APP_LOGW("dataGroupInfos is empty in %{public}s", dataGroupId.c_str());
                    continue;
                }
                int32_t groupUidIndex = dataGroupItem.second[0].uid -
                    dataGroupItem.second[0].userId * Constants::BASE_USER_RANGE - DATA_GROUP_UID_OFFSET;
                if (groupUidIndex >= DATA_GROUP_INDEX_START && groupUidIndex < DATA_GROUP_INDEX_MAX &&
                    indexMap.find(groupUidIndex) == indexMap.end() &&
                    groupIdMap.find(dataGroupId) == groupIdMap.end()) {
                    indexMap[groupUidIndex] = dataGroupId;
                    groupIdMap[dataGroupId] = groupUidIndex;
                    continue;
                }
                if (indexMap.find(groupUidIndex) == indexMap.end() &&
                    groupIdMap.find(dataGroupId) != groupIdMap.end()) {
                    APP_LOGW("id %{public}s has valid index %{public}d, not index %{public}d",
                        dataGroupId.c_str(), groupIdMap[dataGroupId], groupUidIndex);
                }
                if (indexMap.find(groupUidIndex) != indexMap.end() && indexMap[groupUidIndex] == dataGroupId) {
                    continue;
                }
                if (indexMap.find(groupUidIndex) != indexMap.end() && indexMap[groupUidIndex] != dataGroupId) {
                    APP_LOGW("id %{public}s has invalid index %{public}d", dataGroupId.c_str(), groupUidIndex);
                }
                errorGroupIds.insert(dataGroupId);
                // invalid index or groupId
                APP_LOGW("error index %{public}d groudId %{public}s -n %{public}s",
                    groupUidIndex, dataGroupId.c_str(), info.first.c_str());
                needProcessGroupInfoBundleNames[info.first].insert(dataGroupId);
            }
        }
    };
    // Dual-mode: hidden variants (tempBundleInfos_) also hold data group infos and share the same
    // index pool; scan both maps so conflicts across variants are detected.
    scanFunc(bundleInfos_);
    scanFunc(tempBundleInfos_);
    HandleGroupIdAndIndex(errorGroupIds, indexMap, groupIdMap);
    if (!HandleErrorDataGroupInfos(groupIdMap, needProcessGroupInfoBundleNames)) {
        APP_LOGE("process bundle data group failed");
    }
}

void BundleDataMgr::HandleGroupIdAndIndex(
    const std::set<std::string> errorGroupIds,
    std::map<int32_t, std::string> &indexMap,
    std::map<std::string, int32_t> &groupIdMap)
{
    if (errorGroupIds.empty() || indexMap.empty() || groupIdMap.empty()) {
        return;
    }
    for (const auto &groupId : errorGroupIds) {
        if (groupIdMap.find(groupId) != groupIdMap.end()) {
            continue;
        }
        int32_t groupIndex = DATA_GROUP_INDEX_START;
        for (int32_t index = DATA_GROUP_INDEX_START; index < DATA_GROUP_INDEX_MAX; ++index) {
            if (indexMap.find(index) == indexMap.end()) {
                groupIndex = index;
                break;
            }
        }
        groupIdMap[groupId] = groupIndex;
        indexMap[groupIndex] = groupId;
    }
}

bool BundleDataMgr::HandleErrorDataGroupInfos(
    const std::map<std::string, int32_t> &groupIdMap,
    const std::map<std::string, std::set<std::string>> &needProcessGroupInfoBundleNames)
{
    if (groupIdMap.empty() || needProcessGroupInfoBundleNames.empty()) {
        return true;
    }
    bool ret = true;
    // Tri-state result: NOT_FOUND (normal for single-variant apps) must not be conflated with
    // FAILED (entry present but the fix or its persistence failed).
    enum class FixResult { NOT_FOUND, OK, FAILED };
    auto fixFunc = [this, &groupIdMap](std::map<std::string, InnerBundleInfo> &infoMap,
        const std::string &bundleName, const std::set<std::string> &groupIds,
        const char *mapLabel) -> FixResult {
        auto bundleInfoIter = infoMap.find(bundleName);
        if (bundleInfoIter == infoMap.end()) {
            return FixResult::NOT_FOUND;
        }
        std::unordered_map<std::string, std::vector<DataGroupInfo>> dataGroupInfos =
            bundleInfoIter->second.GetDataGroupInfos();
        if (dataGroupInfos.empty()) {
            return FixResult::OK;
        }
        bool ok = true;
        auto userIds = bundleInfoIter->second.GetUsers();
        for (const auto &groudId : groupIds) {
            auto groupIndexIter = groupIdMap.find(groudId);
            if (groupIndexIter == groupIdMap.end()) {
                APP_LOGW("id map not found group %{public}s", groudId.c_str());
                ok = false;
                continue;
            }
            auto dataGroupInfoIter = dataGroupInfos.find(groudId);
            if ((dataGroupInfoIter == dataGroupInfos.end()) || dataGroupInfoIter->second.empty()) {
                continue;
            }
            for (int32_t userId : userIds) {
                DataGroupInfo dataGroupInfo;
                dataGroupInfo.dataGroupId = groudId;
                dataGroupInfo.userId = userId;
                dataGroupInfo.uuid = dataGroupInfoIter->second[0].uuid;
                int32_t uid = userId * Constants::BASE_USER_RANGE + groupIndexIter->second + DATA_GROUP_UID_OFFSET;
                dataGroupInfo.uid = uid;
                dataGroupInfo.gid = uid;
                bundleInfoIter->second.AddDataGroupInfo(groudId, dataGroupInfo);
            }
        }
        if (!dataStorage_->SaveStorageBundleInfo(bundleInfoIter->second)) {
            APP_LOGE("SaveStorageBundleInfo bundle %{public}s failed in %{public}s",
                bundleName.c_str(), mapLabel);
            ok = false;
        }
        return ok ? FixResult::OK : FixResult::FAILED;
    };
    for (const auto &item : needProcessGroupInfoBundleNames) {
        // Dual-mode: the same original name may exist in both maps (the visible variant and the
        // hidden clone/other-mode variant); fix whichever entries exist. Missing from one map is
        // normal, not an error; a failure on any existing entry must propagate.
        FixResult visibleResult = fixFunc(bundleInfos_, item.first, item.second, "bundleInfos_");
        FixResult hiddenResult = fixFunc(tempBundleInfos_, item.first, item.second, "tempBundleInfos_");
        if ((visibleResult == FixResult::NOT_FOUND && hiddenResult == FixResult::NOT_FOUND) ||
            visibleResult == FixResult::FAILED || hiddenResult == FixResult::FAILED) {
            ret = false;
        }
    }
    return ret;
}

#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
bool BundleDataMgr::UpdateOverlayInfo(const InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo)
{
    InnerBundleInfo targetInnerBundleInfo;
    std::string targetBundleName = newInfo.GetTargetBundleName();
    auto targetInfoItem = bundleInfos_.find(targetBundleName);
    if (targetInfoItem != bundleInfos_.end()) {
        targetInnerBundleInfo = targetInfoItem->second;
    }

    if (OverlayDataMgr::GetInstance()->UpdateOverlayInfo(newInfo, oldInfo, targetInnerBundleInfo) != ERR_OK) {
        APP_LOGW("update overlay info failed");
        return false;
    }
    // storage target bundle info
    if (!targetInnerBundleInfo.GetBundleName().empty() &&
        dataStorage_->SaveStorageBundleInfo(targetInnerBundleInfo)) {
        bundleInfos_.at(targetInnerBundleInfo.GetBundleName()) = targetInnerBundleInfo;
    }
    // build overlay connection for external overlay
    if (newInfo.GetOverlayType() == NON_OVERLAY_TYPE) {
        const auto &moduleInfos = newInfo.GetInnerModuleInfos();
        std::string moduleName = (moduleInfos.begin()->second).moduleName;
        BuildExternalOverlayConnection(moduleName, oldInfo, newInfo.GetUserId());
    }
    return true;
}

void BundleDataMgr::ResetExternalOverlayModuleState(const std::string &bundleName, const std::string &modulePackage)
{
    for (auto &info : bundleInfos_) {
        if (info.second.GetTargetBundleName() != bundleName) {
            continue;
        }
        const auto &innerModuleInfos = info.second.GetInnerModuleInfos();
        for (const auto &moduleInfo : innerModuleInfos) {
            if (moduleInfo.second.targetModuleName == modulePackage) {
                info.second.SetOverlayModuleState(moduleInfo.second.moduleName, OverlayState::OVERLAY_INVALID);
                break;
            }
        }
        if (!dataStorage_->SaveStorageBundleInfo(info.second)) {
            APP_LOGW("update storage success bundle:%{public}s", info.second.GetBundleName().c_str());
        }
    }
}

void BundleDataMgr::BuildExternalOverlayConnection(const std::string &moduleName, InnerBundleInfo &oldInfo,
    int32_t userId, int32_t recordUserId)
{
    APP_LOGD("start to update external overlay connection of module %{public}s under user %{public}d",
        moduleName.c_str(), userId);
    // fix: the record identity scopes the carrier scan - a
    // user-isolated target scans only its own user layer; the shared-target
    // scope (default, legacy 3-arg callers) scans the shared layer.
    if (recordUserId != Constants::INVALID_USERID) {
        auto userItem = userBundleInfos_.find(recordUserId);
        if (userItem == userBundleInfos_.end()) {
            APP_LOGW("no user layer %{public}d to scan for external overlay carriers", recordUserId);
            return;
        }
        static_cast<void>(ProcessExternalOverlayCarriers(userItem->second, moduleName, oldInfo, "user"));
        return;
    }
    static_cast<void>(ProcessExternalOverlayCarriers(bundleInfos_, moduleName, oldInfo, "shared"));
}

bool BundleDataMgr::ProcessExternalOverlayCarriers(std::map<std::string, InnerBundleInfo> &carriers,
    const std::string &moduleName, InnerBundleInfo &oldInfo, const char *layer)
{
    APP_LOGD("scan %{public}s layer for external overlay carriers of %{public}s",
        layer, oldInfo.GetBundleName().c_str());
    for (auto &info : carriers) {
        if (info.second.GetTargetBundleName() != oldInfo.GetBundleName()) {
            continue;
        }
        // check target bundle is preInstall application
        if (!oldInfo.IsPreInstallApp()) {
            APP_LOGW("target bundle is not preInstall application");
            return false;
        }

        // check fingerprint of current bundle with target bundle
        if (oldInfo.GetCertificateFingerprint() != info.second.GetCertificateFingerprint()) {
            APP_LOGW("target bundle has different fingerprint with current bundle");
            return false;
        }
        // external overlay does not support FA model
        if (!oldInfo.GetIsNewVersion()) {
            APP_LOGW("target bundle is not stage model");
            return false;
        }
        // external overlay does not support service
        if (oldInfo.GetEntryInstallationFree()) {
            APP_LOGW("target bundle is service");
            return false;
        }

        const auto &innerModuleInfos = info.second.GetInnerModuleInfos();
        std::vector<std::string> overlayModuleVec;
        for (const auto &moduleInfo : innerModuleInfos) {
            if (moduleInfo.second.targetModuleName != moduleName) {
                continue;
            }
            OverlayModuleInfo overlayModuleInfo;
            overlayModuleInfo.bundleName = info.second.GetBundleName();
            overlayModuleInfo.moduleName = moduleInfo.second.moduleName;
            overlayModuleInfo.targetModuleName = moduleInfo.second.targetModuleName;
            overlayModuleInfo.hapPath = info.second.GetModuleHapPath(moduleInfo.second.moduleName);
            overlayModuleInfo.priority = moduleInfo.second.targetPriority;
            oldInfo.AddOverlayModuleInfo(overlayModuleInfo);
            overlayModuleVec.emplace_back(moduleInfo.second.moduleName);
        }
        std::string bundleDir;
        const std::string &moduleHapPath =
            info.second.GetModuleHapPath((innerModuleInfos.begin()->second).moduleName);
        OverlayDataMgr::GetInstance()->GetBundleDir(moduleHapPath, bundleDir);
        OverlayBundleInfo overlayBundleInfo;
        overlayBundleInfo.bundleName = info.second.GetBundleName();
        overlayBundleInfo.bundleDir = bundleDir;
        overlayBundleInfo.state = info.second.GetOverlayState();
        overlayBundleInfo.priority = info.second.GetTargetPriority();
        oldInfo.AddOverlayBundleInfo(overlayBundleInfo);
        auto userSet = GetAllUser();
        for (const auto &innerUserId : userSet) {
            for (const auto &overlayModule : overlayModuleVec) {
                int32_t state = OverlayState::OVERLAY_INVALID;
                info.second.GetOverlayModuleState(overlayModule, innerUserId, state);
                if (state == OverlayState::OVERLAY_INVALID) {
                    info.second.SetOverlayModuleState(overlayModule, OVERLAY_ENABLE, innerUserId);
                    // need save info
                    if (!dataStorage_->SaveStorageBundleInfo(info.second)) {
                        APP_LOGE("update storage bundle:%{public}s failed", info.second.GetBundleName().c_str());
                    }
                }
            }
        }
    }
    return true;
}

void BundleDataMgr::RemoveOverlayInfoAndConnection(const InnerBundleInfo &innerBundleInfo,
    const std::string &bundleName)
{
    // Both passes follow the removed record's identity
    // - an isolated record's counterpart records (its target / its
    // carriers) live in its own user layer, a shared one's in the shared layer.
    std::map<std::string, InnerBundleInfo> *counterpartLayer = &bundleInfos_;
    if (innerBundleInfo.GetRecordUserId() != Constants::INVALID_USERID) {
        auto userItem = userBundleInfos_.find(innerBundleInfo.GetRecordUserId());
        if (userItem == userBundleInfos_.end()) {
            APP_LOGW("no user layer %{public}d to clean overlay connection",
                innerBundleInfo.GetRecordUserId());
            return;
        }
        counterpartLayer = &(userItem->second);
    }

    if (innerBundleInfo.GetOverlayType() == OVERLAY_EXTERNAL_BUNDLE) {
        std::string targetBundleName = innerBundleInfo.GetTargetBundleName();
        auto targetInfoItem = counterpartLayer->find(targetBundleName);
        if (targetInfoItem == counterpartLayer->end()) {
            APP_LOGW("target bundle(%{public}s) is not installed", targetBundleName.c_str());
        } else {
            InnerBundleInfo targetInnerBundleInfo = counterpartLayer->at(targetBundleName);
            OverlayDataMgr::GetInstance()->RemoveOverlayBundleInfo(bundleName, targetInnerBundleInfo);
            if (dataStorage_->SaveStorageBundleInfo(targetInnerBundleInfo)) {
                APP_LOGD("update storage success bundle:%{public}s", bundleName.c_str());
                counterpartLayer->at(targetBundleName) = targetInnerBundleInfo;
            }
        }
    }

    if (innerBundleInfo.GetOverlayType() == NON_OVERLAY_TYPE) {
        InvalidateOverlayCarrierStates(*counterpartLayer, bundleName);
    }
}

void BundleDataMgr::InvalidateOverlayCarrierStates(std::map<std::string, InnerBundleInfo> &carriers,
    const std::string &bundleName)
{
    for (auto &info : carriers) {
        if (info.second.GetTargetBundleName() != bundleName) {
            continue;
        }
        const auto &innerModuleInfos = info.second.GetInnerModuleInfos();
        for (const auto &moduleInfo : innerModuleInfos) {
            info.second.SetOverlayModuleState(moduleInfo.second.moduleName, OverlayState::OVERLAY_INVALID);
        }
        dataStorage_->SaveStorageBundleInfo(info.second);
    }
}
#endif

bool BundleDataMgr::GetOldAppIds(const std::string &bundleName, std::vector<std::string> &appIds) const
{
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto innerBundleInfo = bundleInfos_.find(bundleName);
    if (innerBundleInfo == bundleInfos_.end()) {
        APP_LOGE("can not find bundle %{public}s", bundleName.c_str());
        return false;
    }
    appIds = innerBundleInfo->second.GetOldAppIds();
    return true;
}

bool BundleDataMgr::IsUpdateInnerBundleInfoSatisified(const InnerBundleInfo &oldInfo,
    const InnerBundleInfo &newInfo) const
{
    return newInfo.GetApplicationBundleType() == BundleType::APP_SERVICE_FWK ||
        !oldInfo.HasEntry() || newInfo.HasEntry() ||
        (oldInfo.GetApplicationBundleType() == BundleType::ATOMIC_SERVICE &&
        oldInfo.GetVersionCode() != newInfo.GetVersionCode());
}

std::string BundleDataMgr::GetModuleNameByBundleAndAbility(
    const std::string& bundleName, const std::string& abilityName)
{
    if (bundleName.empty() || abilityName.empty()) {
        APP_LOGE("bundleName or abilityName is empty");
        return std::string();
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto innerBundleInfo = bundleInfos_.find(bundleName);
    if (innerBundleInfo == bundleInfos_.end()) {
        APP_LOGE("can not find bundle %{public}s", bundleName.c_str());
        return std::string();
    }
    auto abilityInfo = innerBundleInfo->second.FindAbilityInfoV9(Constants::EMPTY_STRING, abilityName);
    if (!abilityInfo) {
        APP_LOGE("bundleName:%{public}s, abilityName:%{public}s can find moduleName",
            bundleName.c_str(), abilityName.c_str());
        return std::string();
    }
    return abilityInfo->moduleName;
}

ErrCode BundleDataMgr::SetAdditionalInfo(const std::string& bundleName,
    const std::string& additionalInfo) const
{
    APP_LOGD("Called. BundleName: %{public}s", bundleName.c_str());
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGE("BundleName: %{public}s does not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    if (infoItem->second.GetApplicationBundleType() != BundleType::SHARED) {
        int32_t userId = AccountHelper::GetOsAccountLocalIdFromUid(IPCSkeleton::GetCallingUid());
        int32_t responseUserId = infoItem->second.GetResponseUserId(userId);
        if (responseUserId == Constants::INVALID_USERID) {
            APP_LOGE("BundleName: %{public}s does not exist in current userId", bundleName.c_str());
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }
    }

    auto appProvisionInfoManager = DelayedSingleton<AppProvisionInfoManager>::GetInstance();
    if (appProvisionInfoManager == nullptr) {
        APP_LOGE("Failed, appProvisionInfoManager is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    std::string effectiveBundleName = bundleName;
    if (DualModeHelper::IsDualModeDevice()) {
        effectiveBundleName = infoItem->second.IsDualModeCloneApp() ?
            DualModeHelper::GetDualModeBundleName(bundleName) : bundleName;
    }
    if (!appProvisionInfoManager->SetAdditionalInfo(effectiveBundleName, additionalInfo)) {
        APP_LOGE("effectiveBundleName: %{public}s set additional info failed", effectiveBundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    lock.unlock();

    ElementName element;
    element.SetBundleName(bundleName);
    OHOS::AAFwk::Want want;
    want.SetAction(BMS_EVENT_ADDITIONAL_INFO_CHANGED);
    want.SetElement(element);
    EventFwk::CommonEventData commonData { want };
    NotifyBundleEventCallback(commonData);
    return ERR_OK;
}

ErrCode BundleDataMgr::SetAdditionalInfoByIndex(const std::string& bundleName,
    const std::string& additionalInfo, int32_t appIndex) const
{
    APP_LOGD("Called. BundleName: %{public}s, appIndex: %{public}d", bundleName.c_str(), appIndex);
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    bool needDualModeCloneApp = (appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    int32_t userId = AccountHelper::GetOsAccountLocalIdFromUid(IPCSkeleton::GetCallingUid());
    bool targetAppExist = false;
    bool otherModeAppExist = false;
    auto checkAppExist = [&] (const std::map<std::string, InnerBundleInfo> &infos) {
        auto infoItem = infos.find(bundleName);
        if (infoItem == infos.end()) {
            return;
        }
        if (infoItem->second.IsDualModeCloneApp() != needDualModeCloneApp) {
            otherModeAppExist = true;
            return;
        }
        if (infoItem->second.GetApplicationBundleType() != BundleType::SHARED &&
            infoItem->second.GetResponseUserId(userId) == Constants::INVALID_USERID) {
            return;
        }
        targetAppExist = true;
    };
    checkAppExist(bundleInfos_);
    checkAppExist(tempBundleInfos_);
    if (!targetAppExist) {
        if (otherModeAppExist) {
            APP_LOGE("bundleName: %{public}s does not install app with appIndex: %{public}d",
                bundleName.c_str(), appIndex);
            return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
        }
        APP_LOGE("bundleName: %{public}s does not exist.", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    std::string effectiveBundleName = needDualModeCloneApp ?
        DualModeHelper::GetDualModeBundleName(bundleName) : bundleName;

    auto appProvisionInfoManager = DelayedSingleton<AppProvisionInfoManager>::GetInstance();
    if (appProvisionInfoManager == nullptr) {
        APP_LOGE("Failed, appProvisionInfoManager is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    if (!appProvisionInfoManager->SetAdditionalInfo(effectiveBundleName, additionalInfo)) {
        APP_LOGE("effectiveBundleName: %{public}s set additional info failed", effectiveBundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    lock.unlock();

    ElementName element;
    element.SetBundleName(bundleName);
    OHOS::AAFwk::Want want;
    want.SetAction(BMS_EVENT_ADDITIONAL_INFO_CHANGED);
    want.SetElement(element);
    EventFwk::CommonEventData commonData { want };
    NotifyBundleEventCallback(commonData);
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAppServiceHspBundleInfo(const std::string &bundleName, BundleInfo &bundleInfo)
{
    APP_LOGD("start, bundleName:%{public}s", bundleName.c_str());
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        return ERR_BUNDLE_MANAGER_INVALID_PARAMETER;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGE("can not find bundle %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &innerBundleInfo = infoItem->second;
    auto res = innerBundleInfo.GetAppServiceHspInfo(bundleInfo);
    if (res != ERR_OK) {
        APP_LOGW_NOFUNC("get appservice hsp %{public}s fail", bundleName.c_str());
        return res;
    }
    return ERR_OK;
}

void BundleDataMgr::ConvertServiceHspToSharedBundleInfo(const InnerBundleInfo &innerBundleInfo,
    std::vector<BaseSharedBundleInfo> &baseSharedBundleInfos) const
{
    APP_LOGD("start");
    BundleInfo bundleInfo;
    if (innerBundleInfo.GetAppServiceHspInfo(bundleInfo) == ERR_OK) {
        APP_LOGD("get app service hsp bundleName:%{public}s", innerBundleInfo.GetBundleName().c_str());
        for (const auto &hapModule : bundleInfo.hapModuleInfos) {
            BaseSharedBundleInfo baseSharedBundleInfo;
            baseSharedBundleInfo.bundleName = bundleInfo.name;
            baseSharedBundleInfo.moduleName = hapModule.moduleName;
            baseSharedBundleInfo.versionCode = bundleInfo.versionCode;
            baseSharedBundleInfo.nativeLibraryPath = hapModule.nativeLibraryPath;
            baseSharedBundleInfo.hapPath = hapModule.hapPath;
            baseSharedBundleInfo.moduleArkTSMode = hapModule.moduleArkTSMode;
            baseSharedBundleInfo.compressNativeLibs = hapModule.compressNativeLibs;
            baseSharedBundleInfo.nativeLibraryFileNames = hapModule.nativeLibraryFileNames;
            baseSharedBundleInfo.librarySupportDirectory = hapModule.librarySupportDirectory;
            baseSharedBundleInfos.emplace_back(baseSharedBundleInfo);
        }
        return;
    }
    APP_LOGW("GetAppServiceHspInfo failed, bundleName:%{public}s", innerBundleInfo.GetBundleName().c_str());
}

void BundleDataMgr::AddAppHspBundleName(const BundleType type, const std::string &bundleName)
{
    if (type == BundleType::APP_SERVICE_FWK) {
        APP_LOGD("add app hsp bundleName:%{public}s", bundleName.c_str());
        std::lock_guard<std::mutex> hspLock(hspBundleNameMutex_);
        appServiceHspBundleName_.insert(bundleName);
    }
}

ErrCode BundleDataMgr::CreateBundleDataDir(int32_t userId)
{
    APP_LOGI("with -u %{public}d begin", userId);
    std::map<std::string, InnerBundleInfo> bundleInfosCopy;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        bundleInfosCopy = bundleInfos_;
    }
    std::vector<CreateDirParam> createDirParams;
    std::vector<CreateDirParam> el5Params;
    for (const auto &item : bundleInfosCopy) {
        const InnerBundleInfo &info = item.second;
        int32_t responseUserId = info.GetResponseUserId(userId);
        if (responseUserId == Constants::INVALID_USERID) {
            APP_LOGW("bundle %{public}s is not installed in user %{public}d or 0",
                info.GetBundleName().c_str(), userId);
            continue;
        }
        CreateDirParam createDirParam;
        // dual-mode: use the effective (prefixed) name for directories, aligned with the install chain
        createDirParam.bundleName = info.IsDualModeCloneApp()
            ? DualModeHelper::GetDualModeBundleName(info.GetBundleName())
            : info.GetBundleName();
        createDirParam.userId = responseUserId;
        createDirParam.uid = info.GetUid(responseUserId);
        createDirParam.gid = info.GetGid(responseUserId);
        createDirParam.apl = info.GetAppPrivilegeLevel();
        createDirParam.isPreInstallApp = info.IsPreInstallApp();
        createDirParam.debug = info.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
        createDirParam.createDirFlag = CreateDirFlag::CREATE_DIR_UNLOCKED;
        createDirParam.extensionDirs = info.GetAllExtensionDirs();
        createDirParams.emplace_back(createDirParam);

        std::vector<RequestPermission> reqPermissions = info.GetAllRequestPermissions();
        auto it = std::find_if(reqPermissions.begin(), reqPermissions.end(), [](const RequestPermission& permission) {
            return permission.name == ServiceConstants::PERMISSION_PROTECT_SCREEN_LOCK_DATA;
        });
        if (it != reqPermissions.end()) {
            el5Params.emplace_back(createDirParam);
        }
        (void)CreateAppGroupDir(info.GetDataGroupInfos(), responseUserId, info.NeedCreateEl5Dir(),
            DataDirEl::NONE, info.HasInputMethodExtension());
    }
    APP_LOGI("begin create dirs");
    auto res = InstalldClient::GetInstance()->CreateBundleDataDirWithVector(createDirParams);
    APP_LOGI("end, res %{public}d", res);
    CreateEl5Dir(el5Params, true);
    return res;
}

ErrCode BundleDataMgr::CreateBundleDataDirWithEl(int32_t userId, DataDirEl dirEl)
{
    APP_LOGI("with -u %{public}d -el %{public}d begin", userId, static_cast<uint8_t>(dirEl));
    std::vector<CreateDirParam> createDirParams;
    std::map<std::string, InnerBundleInfo> bundleInfosCopy;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        bundleInfosCopy = bundleInfos_;
    }
    for (const auto &item : bundleInfosCopy) {
        const InnerBundleInfo &info = item.second;
        if (!info.HasInnerBundleUserInfo(userId)) {
            APP_LOGW("bundle %{public}s is not installed in user %{public}d or 0",
                info.GetBundleName().c_str(), userId);
            continue;
        }
        if (dirEl == DataDirEl::EL5 && !info.NeedCreateEl5Dir()) {
            continue;
        }
        CreateDirParam createDirParam;
        // dual-mode: use the effective (prefixed) name for directories, aligned with the install chain
        createDirParam.bundleName = info.IsDualModeCloneApp()
            ? DualModeHelper::GetDualModeBundleName(info.GetBundleName())
            : info.GetBundleName();
        createDirParam.userId = userId;
        createDirParam.uid = info.GetUid(userId);
        createDirParam.gid = info.GetGid(userId);
        createDirParam.apl = info.GetAppPrivilegeLevel();
        createDirParam.isPreInstallApp = info.IsPreInstallApp();
        createDirParam.debug =
            info.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
        createDirParam.extensionDirs = info.GetAllExtensionDirs();
        createDirParam.createDirFlag = CreateDirFlag::CREATE_DIR_UNLOCKED;
        createDirParam.dataDirEl = dirEl;
        createDirParams.emplace_back(createDirParam);
        (void)CreateAppGroupDir(info.GetDataGroupInfos(), userId, info.NeedCreateEl5Dir(),
            dirEl, info.HasInputMethodExtension());
    }
    ErrCode res = ERR_OK;
    if (dirEl != DataDirEl::EL5) {
        res = InstalldClient::GetInstance()->CreateBundleDataDirWithVector(createDirParams);
    } else {
        CreateEl5Dir(createDirParams, true);
    }
    APP_LOGI("with -u %{public}d -el %{public}d end", userId, static_cast<uint8_t>(dirEl));
    return res;
}

ErrCode BundleDataMgr::CreateBundleDataDirByBundleName(
    const std::string &bundleName, int32_t userId, int32_t appIndex)
{
    LOG_I(BMS_TAG_INSTALLER, "with -n %{public}s -u %{public}d -i %{public}d begin",
        bundleName.c_str(), userId, appIndex);
    if (bundleName.empty()) {
        LOG_E(BMS_TAG_INSTALLER, "bundleName is empty");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    // This is a creation-type interface: only a concrete user id is accepted.
    // All negative ids (wildcards, UNSPECIFIED, INVALID) are rejected instead
    // of being resolved to some other user, which would create the dirs for
    // a user the caller never asked for.
    if (userId < 0) {
        LOG_E(BMS_TAG_INSTALLER, "invalid userId %{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (appIndex < Constants::MAIN_APP_INDEX) {
        LOG_E(BMS_TAG_INSTALLER, "invalid appIndex %{public}d", appIndex);
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }
    InnerBundleInfo innerBundleInfo;
    int32_t uid = 0;
    ErrCode ret = GetBundleDataDirInfo(bundleName, userId, appIndex, innerBundleInfo, uid);
    if (ret != ERR_OK) {
        return ret;
    }

    CreateDirParam createDirParam = MakeBundleDataDirParam(
        innerBundleInfo, bundleName, userId, appIndex, uid);
    auto res = InstalldClient::GetInstance()->CreateBundleDataDir(createDirParam);
    // el5 (screen lock data) and data group dirs follow the same anchors as
    // the unlock refresh chain, so the rebuilt bundle gets the full dir set.
    CreateEl5AndDataGroupDirs(innerBundleInfo, createDirParam, userId, appIndex, uid);
    LOG_I(BMS_TAG_INSTALLER, "with -n %{public}s -u %{public}d -i %{public}d end, res %{public}d",
        bundleName.c_str(), userId, appIndex, res);
    return res;
}

ErrCode BundleDataMgr::GetBundleDataDirInfo(const std::string &bundleName, int32_t userId,
    int32_t appIndex, InnerBundleInfo &innerBundleInfo, int32_t &uid)
{
    if (!HasUserId(userId)) {
        LOG_E(BMS_TAG_INSTALLER, "user %{public}d is not existed", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (!FetchInnerBundleInfo(bundleName, innerBundleInfo)) {
        LOG_E(BMS_TAG_INSTALLER, "bundle %{public}s is not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    // Create the dirs only for the requested user; never fall back to another
    // installed user (e.g. user 0) silently.
    if (!innerBundleInfo.HasInnerBundleUserInfo(userId)) {
        LOG_E(BMS_TAG_INSTALLER, "bundle %{public}s is not installed in user %{public}d",
            bundleName.c_str(), userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    uid = innerBundleInfo.GetUid(userId, appIndex);
    // A zero uid means a corrupt record; reject it as well, otherwise installd
    // would chown the data dirs to root (aligned with the installer-side check).
    if (uid <= 0) {
        LOG_E(BMS_TAG_INSTALLER,
            "bundle %{public}s with appIndex %{public}d in user %{public}d has invalid uid %{public}d",
            bundleName.c_str(), appIndex, userId, uid);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    return ERR_OK;
}

CreateDirParam BundleDataMgr::MakeBundleDataDirParam(const InnerBundleInfo &innerBundleInfo,
    const std::string &bundleName, int32_t userId, int32_t appIndex, int32_t uid)
{
    CreateDirParam createDirParam;
    if (appIndex == Constants::MAIN_APP_INDEX) {
        // dual-mode: use the effective (prefixed) name for directories, aligned with the install chain
        createDirParam.bundleName = innerBundleInfo.IsDualModeCloneApp()
            ? DualModeHelper::GetDualModeBundleName(innerBundleInfo.GetBundleName())
            : innerBundleInfo.GetBundleName();
        createDirParam.extensionDirs = innerBundleInfo.GetAllExtensionDirs();
    } else {
        // clone or sandbox app data dir is decorated with the clone prefix
        createDirParam.bundleName = BundleCloneCommonHelper::GetCloneDataDir(bundleName, appIndex);
    }
    createDirParam.userId = userId;
    createDirParam.uid = uid;
    createDirParam.gid = uid;
    createDirParam.apl = innerBundleInfo.GetAppPrivilegeLevel();
    createDirParam.isPreInstallApp = innerBundleInfo.IsPreInstallApp();
    createDirParam.debug =
        innerBundleInfo.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
    createDirParam.hasDriverExtension = innerBundleInfo.HasDriverExtension();
    createDirParam.extensionDirs = innerBundleInfo.GetAllExtensionDirs();
    return createDirParam;
}

void BundleDataMgr::CreateEl5AndDataGroupDirs(const InnerBundleInfo &innerBundleInfo,
    const CreateDirParam &createDirParam, int32_t userId, int32_t appIndex, int32_t uid)
{
    std::vector<CreateDirParam> el5Params;
    std::vector<RequestPermission> reqPermissions = innerBundleInfo.GetAllRequestPermissions();
    auto it = std::find_if(reqPermissions.begin(), reqPermissions.end(), [](const RequestPermission& permission) {
        return permission.name == ServiceConstants::PERMISSION_PROTECT_SCREEN_LOCK_DATA;
    });
    if (it != reqPermissions.end()) {
        if (appIndex == Constants::MAIN_APP_INDEX) {
            // main identity reuses the dir param, same as the unlock refresh
            // (InnerCreateEl5Dir uses the dir name as-is)
            el5Params.emplace_back(createDirParam);
        } else {
            // clones (including dual-mode 10000) use the original name +
            // appIndex, same as BundleCloneInstaller::CreateEl5Dir;
            // InnerCreateEl5Dir decorates the name exactly once
            CreateDirParam el5Param;
            el5Param.bundleName = innerBundleInfo.GetBundleName();
            el5Param.userId = userId;
            el5Param.uid = uid;
            el5Param.gid = uid;
            el5Param.apl = innerBundleInfo.GetAppPrivilegeLevel();
            el5Param.isPreInstallApp = innerBundleInfo.IsPreInstallApp();
            el5Param.debug =
                innerBundleInfo.GetBaseApplicationInfo().appProvisionType == Constants::APP_PROVISION_TYPE_DEBUG;
            el5Param.appIndex = appIndex;
            el5Params.emplace_back(el5Param);
        }
    }
    if (!el5Params.empty()) {
        CreateEl5Dir(el5Params, true);
    }
    if (appIndex == Constants::MAIN_APP_INDEX) {
        // data group dirs are only created for the main identity, aligned
        // with the clone chains which never create them
        (void)CreateAppGroupDir(innerBundleInfo.GetDataGroupInfos(), userId,
            innerBundleInfo.NeedCreateEl5Dir(), DataDirEl::NONE, innerBundleInfo.HasInputMethodExtension());
    }
}

void BundleDataMgr::CreateEl5Dir(const std::vector<CreateDirParam> &el5Params,
    bool needSaveStorage, bool toTempBundle)
{
    for (const auto &el5Param : el5Params) {
        APP_LOGI("-n %{public}s -u %{public}d -i %{public}d",
            el5Param.bundleName.c_str(), el5Param.userId, el5Param.appIndex);
        InnerCreateEl5Dir(el5Param);
        SetEl5DirPolicy(el5Param, needSaveStorage, toTempBundle);
    }
}

void BundleDataMgr::CreateEl5DirNoCache(const std::vector<CreateDirParam> &el5Params, InnerBundleInfo &info)
{
    for (const auto &el5Param : el5Params) {
        APP_LOGI("-n %{public}s -u %{public}d -i %{public}d",
            el5Param.bundleName.c_str(), el5Param.userId, el5Param.appIndex);
        InnerCreateEl5Dir(el5Param);
        std::string keyId = "";
        SetEl5DirPolicy(el5Param, info, keyId);
    }
}

int32_t BundleDataMgr::GetUidByBundleName(const std::string &bundleName, int32_t userId, int32_t appIndex) const
{
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return Constants::INVALID_UID;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGD("GetUidByBundleName not found %{public}s", bundleName.c_str());
        return Constants::INVALID_UID;
    }
    const InnerBundleInfo &innerBundleInfo = infoItem->second;
    if (userId == Constants::UNSPECIFIED_USERID) {
        userId = GetUserIdByCallingUid();
    }
    int32_t responseUserId = innerBundleInfo.GetResponseUserId(userId);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    int32_t queryAppIndex = appIndex;
    if (appIndex == Constants::ALL_CLONE_APP_INDEX) {
        int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(innerBundleInfo, responseUserId);
        if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
            queryAppIndex = Constants::MAIN_APP_INDEX;
            LOG_NOFUNC_W(BMS_TAG_QUERY, "clone enable -> all disabled, fall back to main, bundleName:%{public}s",
                bundleName.c_str());
        } else {
            queryAppIndex = enableAppIndex;
            LOG_NOFUNC_D(BMS_TAG_QUERY, "clone enable -> use appIndex:%{public}d, bundleName:%{public}s",
                queryAppIndex, bundleName.c_str());
        }
    }
    return innerBundleInfo.GetUid(responseUserId, queryAppIndex);
#else
    return innerBundleInfo.GetUid(responseUserId, appIndex);
#endif // BMS_ENABLE_CLONE_FOR_ACCOUNT
}

void BundleDataMgr::InnerCreateEl5Dir(const CreateDirParam &el5Param)
{
    std::string parentDir = std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) +
        ServiceConstants::PATH_SEPARATOR + std::to_string(el5Param.userId);
    if (!BundleUtil::IsExistDir(parentDir)) {
        APP_LOGE("parent dir(%{public}s) missing: el5", parentDir.c_str());
        return;
    }
    std::vector<std::string> dirs;
    std::string bundleNameDir = el5Param.bundleName;
    if (el5Param.appIndex > 0) {
        bundleNameDir = BundleCloneCommonHelper::GetCloneDataDir(el5Param.bundleName, el5Param.appIndex);
    }
    dirs.emplace_back(parentDir + ServiceConstants::BASE + bundleNameDir);
    dirs.emplace_back(parentDir + ServiceConstants::DATABASE + bundleNameDir);
    for (const std::string &dir : dirs) {
        uint32_t mode = S_IRWXU;
        CreateDirParam createDirParam;
        createDirParam.bundleName = el5Param.bundleName;
        createDirParam.bundleDirScene = BundleDirScene::SCREEN_LOCK_FILE_BASE_DIR;
        if (dir.find(ServiceConstants::DATABASE) != std::string::npos) {
            mode = S_IRWXU | S_IRWXG;
            createDirParam.bundleDirScene = BundleDirScene::SCREEN_LOCK_FILE_DATA_BASE_DIR;
        }
        if (InstalldClient::GetInstance()->Mkdir(dir, mode, el5Param.uid, el5Param.uid, createDirParam) != ERR_OK) {
            LOG_NOFUNC_W(BMS_TAG_INSTALLER, "create el5 dir %{public}s failed", dir.c_str());
        }
        ErrCode result = InstalldClient::GetInstance()->SetDirApl(
            dir, el5Param.bundleName, el5Param.apl, el5Param.isPreInstallApp, el5Param.debug, el5Param.uid);
        if (result != ERR_OK) {
            LOG_NOFUNC_W(BMS_TAG_INSTALLER, "fail to SetDirApl dir %{public}s, error is %{public}d", dir.c_str(), result);
        }
    }
}

void BundleDataMgr::SetEl5DirPolicy(const CreateDirParam &el5Param, bool needSaveStorage, bool toTempBundle)
{
    InnerBundleInfo info;
    // dual-mode: el5Param.bundleName may be the effective (prefixed) name; fetch by the original name.
    std::string fetchName = el5Param.bundleName;
    std::string originalName;
    int32_t parsedAppIndex = 0;
    if (BundleCloneCommonHelper::ParseCloneDataDir(fetchName, originalName, parsedAppIndex)) {
        fetchName = originalName;
    }
    // dual-mode: toTempBundle resolves the record from tempBundleInfos_ (the other-mode
    // variant's own record), so the hidden variants' el5 dirs get the encryption policy too.
    bool fetched = toTempBundle ? FetchTempBundleInfo(fetchName, info)
        : FetchInnerBundleInfo(fetchName, info);
    if (!fetched) {
        LOG_E(BMS_TAG_INSTALLER, "get bundle %{public}s failed in %{public}s map",
            fetchName.c_str(), toTempBundle ? "tempBundleInfos_" : "bundleInfos_");
        return;
    }
    std::string keyId = "";
    SetEl5DirPolicy(el5Param, info, keyId);
}

void BundleDataMgr::SetEl5DirPolicy(const CreateDirParam &el5Param, InnerBundleInfo &info, std::string &keyId)
{
    int32_t uid = el5Param.uid;
    // dual-mode: align the el5 key name with the dir name (InnerCreateEl5Dir); el5Param.bundleName
    // carries the effective (prefixed) name for dual-mode clone apps.
    std::string bundleName = el5Param.bundleName.empty() ? info.GetBundleName() : el5Param.bundleName;
    if (el5Param.appIndex > 0) {
        bundleName = BundleCloneCommonHelper::GetCloneDataDir(bundleName, el5Param.appIndex);
    }
    EncryptionParam encryptionParam(bundleName, "", uid, el5Param.userId, EncryptionDirType::APP);
    auto result = InstalldClient::GetInstance()->SetEncryptionPolicy(encryptionParam, keyId);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_INSTALLER, "SetEncryptionPolicy failed");
    }
    LOG_D(BMS_TAG_INSTALLER, "%{public}s, keyId: %{public}s", bundleName.c_str(), keyId.c_str());
}

ErrCode BundleDataMgr::CanOpenLink(
    const std::string &link, bool &canOpen) const
{
    APP_LOGD("link: %{public}s", link.c_str());
    auto uid = IPCSkeleton::GetCallingUid();
    int32_t appIndex = 0;
    std::string bundleName;
    ErrCode ret = GetBundleNameAndIndex(uid, bundleName, appIndex);
    if (ret != ERR_OK) {
        APP_LOGW("uid: %{public}d invalid!", uid);
        return ret;
    }
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        const InnerBundleInfo* innerBundleInfo = nullptr;
        if (GetInnerBundleInfoNoLock(bundleName, uid, appIndex, innerBundleInfo) != ERR_OK) {
            APP_LOGE("get innerBundleInfo by uid :%{public}d failed", uid);
            return ERR_BUNDLE_MANAGER_SCHEME_NOT_IN_QUERYSCHEMES;
        }
        if (!innerBundleInfo) {
            LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by CanOpenLink is null.");
            return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
        }
        auto querySchemes = innerBundleInfo->GetQuerySchemes();
        if (querySchemes.empty()) {
            APP_LOGI("querySchemes is empty");
            return ERR_BUNDLE_MANAGER_SCHEME_NOT_IN_QUERYSCHEMES;
        }

        size_t pos = link.find(SCHEME_END);
        if (pos == std::string::npos) {
            APP_LOGD("parse link : %{public}s failed", link.c_str());
            return ERR_BUNDLE_MANAGER_INVALID_SCHEME;
        }
        std::string scheme = link.substr(0, pos);
        transform(scheme.begin(), scheme.end(), scheme.begin(), ::tolower);
        if (std::find(querySchemes.begin(), querySchemes.end(), scheme) == querySchemes.end()) {
            APP_LOGI("scheme :%{public}s is not in the querySchemes", scheme.c_str());
            return ERR_BUNDLE_MANAGER_SCHEME_NOT_IN_QUERYSCHEMES;
        }
    }

    ret = FindMatchedAbilityForLink(
        link, static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_DEFAULT), GetUserIdByUid(uid), canOpen);
    if (ret != ERR_OK) {
        APP_LOGD("FindMatchedAbilityForLink error");
        return ERR_BUNDLE_MANAGER_SCHEME_NOT_IN_QUERYSCHEMES;
    }
    APP_LOGI_NOFUNC("link:%{public}s canOpen:%{public}d", link.c_str(), canOpen);
    return ERR_OK;
}

void BundleDataMgr::GenerateOdid(const std::string &developerId, std::string &odid) const
{
    APP_LOGD("GenerateOdid start, developerId:%{public}s", developerId.c_str());
    if (developerId.empty()) {
        APP_LOGE_NOFUNC("developerId is empty");
        return;
    }

    // Acquire lock and call the no-lock version
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    odid = GenerateOdidNoLock(developerId);
}

std::string BundleDataMgr::GenerateOdidNoLock(const std::string &developerId) const
{
    APP_LOGD("GenerateOdidNoLock start, developerId:%{public}s", developerId.c_str());
    if (developerId.empty()) {
        APP_LOGE_NOFUNC("developerId is empty");
        return "";
    }
    std::string groupId = BundleUtil::ExtractGroupIdByDevelopId(developerId);
    // Reuse existing odid for the same groupId. The caller must hold bundleInfoMutex_,
    // which guards both bundleInfos_ and tempBundleInfos_. tempBundleInfos_ must also be
    // checked for dual-mode correctness: in secondary mode the primary-mode variant of a
    // different-package app is moved there by ClassifyDualModeAppsNoLock, so cross-mode odid reuse
    // is only achievable by looking in both maps.
    auto findExistingOdid = [groupId](const std::map<std::string, InnerBundleInfo> &infos,
        const char *mapName) -> std::string {
        for (const auto &item : infos) {
            std::string developerIdExist;
            std::string odidExist;
            item.second.GetDeveloperidAndOdid(developerIdExist, odidExist);
            std::string groupIdExist = BundleUtil::ExtractGroupIdByDevelopId(developerIdExist);
            if (groupId == groupIdExist && !odidExist.empty()) {
                APP_LOGI_NOFUNC("found existing odid:%{private}s for groupId:%{public}s in %{public}s",
                    odidExist.c_str(), groupId.c_str(), mapName);
                return odidExist;
            }
        }
        return "";
    };

    std::string reused = findExistingOdid(bundleInfos_, "bundleInfos_");
    if (reused.empty()) {
        reused = findExistingOdid(tempBundleInfos_, "tempBundleInfos_");
    }
    if (!reused.empty()) {
        return reused;
    }

    // No existing odid found, generate new one
    std::string newOdid = GenerateUuid();
    APP_LOGI_NOFUNC("generated new odid:%{private}s for groupId:%{public}s, developerId:%{public}s",
        newOdid.c_str(), groupId.c_str(), developerId.c_str());
    return newOdid;
}

ErrCode BundleDataMgr::GetOdid(std::string &odid) const
{
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    int32_t appIndex = 0;
    std::string bundleName;
    ErrCode ret = GetBundleNameAndIndex(callingUid, bundleName, appIndex);
    if (ret != ERR_OK) {
        APP_LOGW("uid: %{public}d invalid!", callingUid);
        return ret;
    }  
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;
    InnerBundleInfo sandboxInfo;
    if (GetInnerBundleInfoNoLock(bundleName, callingUid, appIndex, innerBundleInfo) != ERR_OK) {
        if (sandboxAppHelper_ == nullptr) {
            APP_LOGE("sandboxAppHelper_ is nullptr");
            return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
        }
        if (sandboxAppHelper_->GetInnerBundleInfoByUid(callingUid, sandboxInfo) != ERR_OK) {
            APP_LOGW("app that corresponds to the callingUid %{public}d could not be found", callingUid);
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }
        innerBundleInfo = &sandboxInfo;
    }
    
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetOdid is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::string developerId;
    innerBundleInfo->GetDeveloperidAndOdid(developerId, odid);
    return ERR_OK;
}

ErrCode BundleDataMgr::GetOdidByBundleName(const std::string &bundleName, std::string &odid) const
{
    APP_LOGI_NOFUNC("start GetOdidByBundleName -n %{public}s", bundleName.c_str());
    InnerBundleInfo innerBundleInfo;
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const auto &item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("bundleName: %{public}s is not found", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &bundleInfo = item->second;
    bundleInfo.GetOdid(odid);
    return ERR_OK;
}

ErrCode BundleDataMgr::GetOdidResetCount(const std::string &bundleName, std::string &odid, int32_t &count)
{
    APP_LOGD("GetOdidResetCount start, bundleName:%{public}s", bundleName.c_str());
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("bundle:%{public}s not found", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    infoItem->second.GetOdid(odid);
    FirstInstallBundleInfo lastOdidInfo;
    if (GetFirstInstallBundleInfo(bundleName, Constants::ALL_USERID, lastOdidInfo)) {
        count = lastOdidInfo.odidResetCount;
    } else {
        count = 0;
    }
    APP_LOGD("GetOdidResetCount success, bundleName:%{public}s, count:%{public}d", bundleName.c_str(), count);
    return ERR_OK;
}

void BundleDataMgr::HandleOTACodeEncryption()
{
    int32_t timerId =
        XCollieHelper::SetRecoveryTimer(FUNCATION_HANDLE_OTA_CODE_ENCRYPTION, OTA_CODE_ENCRYPTION_TIMEOUT);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    APP_LOGI("begin");
    std::vector<std::string> withoutKeyBundles;
    std::vector<std::string> withKeyBundles;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        for (const auto &item : bundleInfos_) {
            item.second.HandleOTACodeEncryption(withoutKeyBundles, withKeyBundles);
        }
    }
    for (const std::string &bundleName : withKeyBundles) {
        UpdateAppEncryptedStatus(bundleName, true, 0, true);
    }
    for (const std::string &bundleName : withoutKeyBundles) {
        UpdateAppEncryptedStatus(bundleName, false, 0, true);
    }
    APP_LOGI("end");
}

ErrCode BundleDataMgr::HandleDetermineCloneNumList(
    const std::vector<std::tuple<std::string, std::string, uint32_t>> &determineCloneNumList)
{
    APP_LOGI_NOFUNC("HandleDetermineCloneNumList begin");
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto& [bundleName, appIdentifier, cloneNum] : determineCloneNumList) {
        if (bundleName.empty()) {
            APP_LOGW_NOFUNC("determineClone bundleName empty");
            continue;
        }
        auto infoItem = bundleInfos_.find(bundleName);
        if (infoItem == bundleInfos_.end()) {
            APP_LOGW_NOFUNC("%{public}s does not exist", bundleName.c_str());
            continue;
        }
        if (infoItem->second.GetAppIdentifier() != appIdentifier) {
            APP_LOGW_NOFUNC("%{public}s check appIdentidier failed", bundleName.c_str());
            continue;
        }
        if (infoItem->second.GetMultiAppModeType() != MultiAppModeType::UNSPECIFIED &&
            infoItem->second.GetMultiAppModeType() != MultiAppModeType::APP_CLONE) {
            APP_LOGW_NOFUNC("%{public}s mutiAppMode is %{public}d",
                bundleName.c_str(), static_cast<int32_t>(infoItem->second.GetMultiAppModeType()));
            continue;
        }
        if (static_cast<uint32_t>(infoItem->second.GetMultiAppMaxCount()) >= cloneNum) {
            APP_LOGW_NOFUNC("%{public}s cloneNum is smaller no need to refresh", bundleName.c_str());
            continue;
        }
        MultiAppModeData multiAppMode;
        multiAppMode.multiAppModeType = MultiAppModeType::APP_CLONE;
        multiAppMode.maxCount = std::min(cloneNum, static_cast<uint32_t>(BundleFileUtil::GetCloneMaxCount()));
        infoItem->second.SetMultiAppMode(multiAppMode);
        if (!dataStorage_->SaveStorageBundleInfo(infoItem->second)) {
            APP_LOGW_NOFUNC("SaveStorageBundleInfo failed -n %{public}s", bundleName.c_str());
        }
        APP_LOGI_NOFUNC("DetermineClone %{public}s %{public}d", bundleName.c_str(), multiAppMode.maxCount);
    }
    APP_LOGI_NOFUNC("HandleDetermineCloneNumList end");
    return ERR_OK;
}

bool BundleDataMgr::GetMultiAppModeTypeByBundleName(const std::string &bundleName, MultiAppModeType &type)
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        return false;
    }
    type = item->second.GetMultiAppModeType();
    return true;
}

void BundleDataMgr::ProcessAllowedAcls(const InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo) const
{
    if (oldInfo.GetVersionCode() != newInfo.GetVersionCode()) {
        oldInfo.SetAllowedAcls(newInfo.GetAllowedAcls());
        return;
    }
    oldInfo.AddAllowedAcls(newInfo.GetAllowedAcls());
}

ErrCode BundleDataMgr::GetAllBundleInfoByDeveloperId(const std::string &developerId,
    std::vector<BundleInfo> &bundleInfos, int32_t userId)
{
    int32_t requestUserId = GetUserId(userId);
    APP_LOGI("requestUserId: %{public}d", requestUserId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &innerBundleInfo = item.second;
        if (innerBundleInfo.GetApplicationBundleType() == BundleType::SHARED ||
            innerBundleInfo.GetApplicationBundleType() == BundleType::APP_SERVICE_FWK ||
            innerBundleInfo.GetApplicationBundleType() == BundleType::SKILL) {
            APP_LOGD("app %{public}s is cross-app shared bundle or appService or skill bundle, ignore",
                innerBundleInfo.GetBundleName().c_str());
            continue;
        }

        int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
        auto flag = GET_BASIC_APPLICATION_INFO;
        ErrCode ret = CheckInnerBundleInfoWithFlags(innerBundleInfo, flag, responseUserId);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        int32_t queryAppIndex = Constants::MAIN_APP_INDEX;
        if (ret == ERR_BUNDLE_MANAGER_APPLICATION_DISABLED) {
            int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(innerBundleInfo, responseUserId);
            if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
                continue;
            }
            queryAppIndex = enableAppIndex;
        } else if (ret != ERR_OK) {
            continue;
        }
#else
        if (ret != ERR_OK) {
            continue;
        }
#endif

        // check developerId
        std::string developerIdExist;
        std::string odidExist;
        innerBundleInfo.GetDeveloperidAndOdid(developerIdExist, odidExist);
        if (developerIdExist != developerId) {
            continue;
        }

        BundleInfo bundleInfo;

#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        if (innerBundleInfo.GetBundleInfoV9(static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION),
            bundleInfo, responseUserId, queryAppIndex) != ERR_OK) {
            continue;
        }
#else
        if (innerBundleInfo.GetBundleInfoV9(static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION),
            bundleInfo, responseUserId) != ERR_OK) {
            continue;
        }
#endif
        bundleInfos.emplace_back(bundleInfo);
    }
    if (bundleInfos.empty()) {
        APP_LOGW("bundleInfos is empty");
        return ERR_BUNDLE_MANAGER_INVALID_DEVELOPERID;
    }
    APP_LOGI("have %{public}d applications, their developerId is %{public}s", requestUserId, developerId.c_str());
    return ERR_OK;
}

ErrCode BundleDataMgr::GetDeveloperIds(const std::string &appDistributionType,
    std::vector<std::string> &developerIdList, int32_t userId)
{
    int32_t requestUserId = GetUserId(userId);
    APP_LOGI("requestUserId: %{public}d", requestUserId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::set<std::string> developerIdSet;
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &innerBundleInfo = item.second;
        if (innerBundleInfo.GetApplicationBundleType() == BundleType::SHARED ||
            innerBundleInfo.GetApplicationBundleType() == BundleType::APP_SERVICE_FWK ||
            innerBundleInfo.GetApplicationBundleType() == BundleType::SKILL) {
            APP_LOGD("app %{public}s is cross-app shared bundle or appService or skill bundle, ignore",
                innerBundleInfo.GetBundleName().c_str());
            continue;
        }

        int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
        auto flag = GET_BASIC_APPLICATION_INFO;
        ErrCode ret = CheckInnerBundleInfoWithFlags(innerBundleInfo, flag, responseUserId);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        if (ret == ERR_BUNDLE_MANAGER_APPLICATION_DISABLED) {
            if (CloneForAccountUtil::GetEnabledCloneAppIndex(innerBundleInfo,
                responseUserId) == Constants::ALL_CLONE_APP_INDEX) {
                continue;
            }
        } else if (ret != ERR_OK) {
            continue;
        }
#else
        if (ret != ERR_OK) {
            continue;
        }
#endif
        // check appDistributionType
        if (!appDistributionType.empty() && innerBundleInfo.GetAppDistributionType() != appDistributionType) {
            continue;
        }
        std::string developerIdExist;
        std::string odidExist;
        innerBundleInfo.GetDeveloperidAndOdid(developerIdExist, odidExist);
        developerIdSet.emplace(developerIdExist);
    }
    for (const std::string &developerId : developerIdSet) {
        developerIdList.emplace_back(developerId);
    }
    APP_LOGI("have %{public}d developers, their appDistributionType is %{public}s",
        static_cast<int32_t>(developerIdList.size()), appDistributionType.c_str());
    return ERR_OK;
}

ErrCode BundleDataMgr::SwitchUninstallState(const std::string &bundleName, const bool &state,
    const bool isNeedSendNotify, bool &stateChange)
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGE("BundleName: %{public}s does not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleInfo &innerBundleInfo = infoItem->second;
    if (!innerBundleInfo.IsRemovable() && state) {
        APP_LOGW("the bundle : %{public}s is not removable", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_CAN_NOT_BE_UNINSTALLED;
    }
    if (innerBundleInfo.GetUninstallState() == state) {
        stateChange = false;
        return ERR_OK;
    }
    innerBundleInfo.SetUninstallState(state);
    innerBundleInfo.SetNeedSendNotify(isNeedSendNotify);
    if (!dataStorage_->SaveStorageBundleInfo(innerBundleInfo)) {
        APP_LOGW("update storage failed bundle:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    stateChange = true;
    return ERR_OK;
}

ErrCode BundleDataMgr::SwitchUninstallStateByUserId(const std::string &bundleName, const bool state,
    int32_t userId, bool &stateChange)
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("name %{public}s invalid userid :%{public}d", bundleName.c_str(), userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("BundleName: %{public}s does not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleInfo &innerBundleInfo = item->second;
    if (!innerBundleInfo.IsRemovable() && state) {
        APP_LOGW("the bundle : %{public}s is not removable", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_CAN_NOT_BE_UNINSTALLED;
    }

    auto ret = innerBundleInfo.SetCanUninstall(requestUserId, state, stateChange);
    if (ret != ERR_OK) {
        return ret;
    }
    if (!stateChange) {
        APP_LOGD("CanUninstall is not changed -n %{public}s -u %{public}d", bundleName.c_str(), userId);
        return ERR_OK;
    }
    if (!dataStorage_->SaveStorageBundleInfo(innerBundleInfo)) {
        APP_LOGW("update storage failed bundle:%{public}s", bundleName.c_str());
        innerBundleInfo.SetCanUninstall(requestUserId, !state, stateChange);
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::AddCloneBundle(const std::string &bundleName, const InnerBundleCloneInfo &attr)
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGE("BundleName: %{public}s does not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleInfo &innerBundleInfo = infoItem->second;
    ErrCode res = innerBundleInfo.AddCloneBundle(attr);
    if (res != ERR_OK) {
        APP_LOGE("innerBundleInfo addCloneBundleInfo fail");
        return res;
    }
    APP_LOGD("update bundle info in memory for add clone, userId: %{public}d, appIndex: %{public}d",
        attr.userId, attr.appIndex);
    auto nowBundleStatus = innerBundleInfo.GetBundleStatus();
    innerBundleInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    if (!dataStorage_->SaveStorageBundleInfo(innerBundleInfo)) {
        innerBundleInfo.SetBundleStatus(nowBundleStatus);
        innerBundleInfo.RemoveCloneBundle(attr.userId, attr.appIndex);
        APP_LOGW("update storage failed bundle:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    innerBundleInfo.SetBundleStatus(nowBundleStatus);
    APP_LOGD("update bundle info in storage for add clone, userId: %{public}d, appIndex: %{public}d",
        attr.userId, attr.appIndex);
    if (BundleSpmManager::IsEnabled() && attr.uid > 0) {
        // DB-persisted: refresh the reverse-lookup entry of the new clone
        // identity (under OFF the local allocator writes it via GenerateBundleId).
        InsertBundleIdMapEntry(attr.uid,
            BundleCloneCommonHelper::GetCloneBundleIdKey(bundleName, attr.appIndex));
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::RemoveCloneBundle(const std::string &bundleName, const int32_t userId, int32_t appIndex)
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGE("BundleName: %{public}s does not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleInfo &innerBundleInfo = infoItem->second;
    ErrCode res = innerBundleInfo.RemoveCloneBundle(userId, appIndex);
    if (res != ERR_OK) {
        APP_LOGE("innerBundleInfo RemoveCloneBundle fail");
        return res;
    }
    auto nowBundleStatus = innerBundleInfo.GetBundleStatus();
    innerBundleInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    if (!dataStorage_->SaveStorageBundleInfo(innerBundleInfo)) {
        innerBundleInfo.SetBundleStatus(nowBundleStatus);
        APP_LOGW("update storage failed bundle:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    innerBundleInfo.SetBundleStatus(nowBundleStatus);
    ErrCode deleteDesktopRes = DeleteDesktopShortcutInfo(bundleName, userId, appIndex);
    EventReport::SendDesktopShortcutEvent(DesktopShortcutOperation::DELETE, userId, bundleName,
        appIndex, Constants::EMPTY_STRING, IPCSkeleton::GetCallingUid(), deleteDesktopRes);
    if (DeleteShortcutVisibleInfo(bundleName, userId, appIndex) != ERR_OK) {
        APP_LOGE("DeleteShortcutVisibleInfo failed, bundleName: %{public}s, userId: %{public}d, appIndex: %{public}d",
            bundleName.c_str(), userId, appIndex);
    }
    // The base app and other clones stay installed: drop only this
    // (bundleName, userId, appIndex) stats-cache row.
    BundleStatsCacheMgr::OnBundleAppIndexRemoved(bundleName, userId, appIndex);
    return ERR_OK;
}

ErrCode BundleDataMgr::AddCliSandboxBundle(const std::string &bundleName, const InnerCliSandboxInfo &sandboxInfo)
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGE("BundleName: %{public}s does not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleInfo &innerBundleInfo = infoItem->second;
    ErrCode res = innerBundleInfo.AddCliSandboxBundle(sandboxInfo);
    if (res != ERR_OK) {
        APP_LOGE("innerBundleInfo AddCliSandboxBundle fail");
        return res;
    }
    if (dataStorage_ == nullptr) {
        APP_LOGE("dataStorage_ is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    APP_LOGD("update bundle info in memory for add cli sandbox, userId: %{public}d, appIndex: %{public}d",
        sandboxInfo.userId, sandboxInfo.appIndex);
    auto nowBundleStatus = innerBundleInfo.GetBundleStatus();
    innerBundleInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    if (!dataStorage_->SaveStorageBundleInfo(innerBundleInfo)) {
        innerBundleInfo.SetBundleStatus(nowBundleStatus);
        innerBundleInfo.RemoveCliSandboxBundle(sandboxInfo.userId, sandboxInfo.appIndex);
        APP_LOGW("update storage failed bundle:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    innerBundleInfo.SetBundleStatus(nowBundleStatus);
    if (BundleSpmManager::IsEnabled() && sandboxInfo.uid > 0) {
        // DB-persisted: refresh the reverse-lookup entry of the new CLI sandbox
        // identity (under OFF the pre-existing behavior keeps CLI identities
        // out of the allocation map).
        InsertBundleIdMapEntry(sandboxInfo.uid,
            BundleCloneCommonHelper::GetCloneBundleIdKey(bundleName, sandboxInfo.appIndex));
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::RemoveCliSandboxBundle(const std::string &bundleName, const int32_t userId, int32_t appIndex)
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGE("BundleName: %{public}s does not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleInfo &innerBundleInfo = infoItem->second;
    ErrCode res = innerBundleInfo.RemoveCliSandboxBundle(userId, appIndex);
    if (res != ERR_OK) {
        APP_LOGE("innerBundleInfo RemoveCliSandboxBundle fail");
        return res;
    }
    auto nowBundleStatus = innerBundleInfo.GetBundleStatus();
    innerBundleInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    if (dataStorage_ == nullptr) {
        APP_LOGE("dataStorage_ is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    if (!dataStorage_->SaveStorageBundleInfo(innerBundleInfo)) {
        innerBundleInfo.SetBundleStatus(nowBundleStatus);
        APP_LOGW("update storage failed bundle:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    innerBundleInfo.SetBundleStatus(nowBundleStatus);
    // The base app stays installed: drop only this (bundleName, userId,
    // appIndex) stats-cache row of the removed CLI sandbox app.
    BundleStatsCacheMgr::OnBundleAppIndexRemoved(bundleName, userId, appIndex);
    return ERR_OK;
}

ErrCode BundleDataMgr::AddCallerToCliSandbox(const std::string &bundleName, int32_t userId,
    int32_t appIndex, const std::string &creatorBundleName)
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGE("BundleName: %{public}s does not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleInfo &innerBundleInfo = infoItem->second;
    if (!innerBundleInfo.AddCallerToCliSandbox(userId, appIndex, creatorBundleName)) {
        APP_LOGE("AddCallerToCliSandbox fail");
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    auto nowBundleStatus = innerBundleInfo.GetBundleStatus();
    innerBundleInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    if (dataStorage_ == nullptr) {
        APP_LOGE("dataStorage_ is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    if (!dataStorage_->SaveStorageBundleInfo(innerBundleInfo)) {
        innerBundleInfo.SetBundleStatus(nowBundleStatus);
        APP_LOGW("update storage failed bundle:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    innerBundleInfo.SetBundleStatus(nowBundleStatus);
    return ERR_OK;
}

ErrCode BundleDataMgr::QuerySandboxCloneAbilityInfo(const std::string &creatorBundleName,
    const ElementName &element, int32_t flags, int32_t userId, int32_t appIndex, AbilityInfo &abilityInfo) const
{
    std::string bundleName = element.GetBundleName();
    std::string abilityName = element.GetAbilityName();
    std::string moduleName = element.GetModuleName();
    LOG_NOFUNC_I(BMS_TAG_QUERY, "QuerySandboxCloneAbilityInfo -c:%{public}s -n:%{public}s -m:%{public}s -a:%{public}s"
        "-f:%{public}d -u:%{public}d -i:%{public}d", creatorBundleName.c_str(), bundleName.c_str(),
        moduleName.c_str(), abilityName.c_str(), flags, userId, appIndex);
    if (appIndex < Constants::CLI_SANDBOX_APP_INDEX_MIN || appIndex > Constants::CLI_SANDBOX_APP_INDEX_MAX) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "query appIndex %{public}d is not in cli sandbox range", appIndex);
        return ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_INVALID_APP_INDEX;
    }
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        LOG_NOFUNC_W(BMS_TAG_QUERY, "QuerySandboxCloneAbilityInfo fail bundleName:%{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &innerBundleInfo = infoItem->second;
    if (!innerBundleInfo.IsCliSandboxCreator(requestUserId, appIndex, creatorBundleName)) {
        LOG_NOFUNC_W(BMS_TAG_QUERY, "creatorBundleName:%{public}s is not the creator of sandbox -n:%{public}s"
            "-i:%{public}d", creatorBundleName.c_str(), bundleName.c_str(), appIndex);
        return ERR_APPEXECFWK_CLI_SANDBOX_NOT_EXISTED;
    }

    int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
    auto ability = innerBundleInfo.FindAbilityInfoV9(moduleName, abilityName);
    if (!ability) {
        LOG_W(BMS_TAG_QUERY, "not found bundleName:%{public}s moduleName:%{public}s abilityName:%{public}s",
            bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    return QueryAbilityInfoWithFlagsV9(ability, flags, responseUserId, innerBundleInfo, abilityInfo, appIndex);
}

ErrCode BundleDataMgr::QueryAbilityInfoByContinueType(const std::string &bundleName,
    const std::string &continueType, AbilityInfo &abilityInfo, int32_t userId, int32_t appIndex) const
{
    int32_t requestUserId = GetUserId(userId);
    APP_LOGI("requestUserId: %{public}d", requestUserId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    const InnerBundleInfo* innerBundleInfo = nullptr;
    if (appIndex == 0) {
        ErrCode ret = GetInnerBundleInfoWithFlagsV9(bundleName, 0, innerBundleInfo, requestUserId);
        if (ret != ERR_OK) {
            APP_LOGD("QueryAbilityInfoByContinueType failed, bundleName:%{public}s", bundleName.c_str());
            return ret;
        }
    }
    InnerBundleInfo sandboxInfo;
    if (appIndex > 0) {
        if (sandboxAppHelper_ == nullptr) {
            APP_LOGW("sandboxAppHelper_ is nullptr");
            return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
        }
        auto ret = sandboxAppHelper_->GetSandboxAppInfo(bundleName, appIndex, requestUserId, sandboxInfo);
        if (ret != ERR_OK) {
            APP_LOGD("obtain innerBundleInfo of sandbox app failed due to errCode %{public}d, bundleName:%{public}s",
                ret, bundleName.c_str());
            return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
        }
        innerBundleInfo = &sandboxInfo;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by QueryAbilityInfoByContinueType is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto ability = innerBundleInfo->FindAbilityInfo(continueType, requestUserId);
    if (!ability) {
        APP_LOGW("ability not found, bundleName:%{public}s, coutinueType:%{public}s",
            bundleName.c_str(), continueType.c_str());
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    abilityInfo = (*ability);
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (innerBundleInfo->GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
        if (!innerBundleUserInfoPtr) {
            LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by QueryAbilityInfoByContinueType is null");
            return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
        }
        abilityInfo.uid = innerBundleUserInfoPtr->uid;
    }
    // dual-mode: a clone record always echoes DUAL_MODE_CLONE_APP_INDEX
    if (innerBundleInfo->IsDualModeCloneApp()) {
        abilityInfo.appIndex = innerBundleInfo->GetAppIndex();
    }
    return ERR_OK;
}

void BundleDataMgr::FilterAbilityInfosByAppLinking(const Want &want, int32_t flags,
    std::vector<AbilityInfo> &abilityInfos) const
{
#ifdef APP_DOMAIN_VERIFY_ENABLED
    APP_LOGD("FilterAbility start");
    if (abilityInfos.empty()) {
        APP_LOGD("abilityInfos is empty");
        return;
    }
    if (want.GetUriString().rfind(SCHEME_HTTPS, 0) != 0) {
        APP_LOGD("scheme is not https");
        if (HasAppLinkingFlag(static_cast<uint32_t>(flags))) {
            APP_LOGI("using app linking flag and scheme is not https, return empty list");
            abilityInfos.clear();
        }
        return;
    }
    std::vector<AbilityInfo> filteredAbilityInfos;
    // call FiltedAbilityInfos
    APP_LOGI("call FilterAbilities");
    std::string identity = IPCSkeleton::ResetCallingIdentity();
    if (!DelayedSingleton<AppDomainVerify::AppDomainVerifyMgrClient>::GetInstance()->FilterAbilities(
        want, abilityInfos, filteredAbilityInfos)) {
        APP_LOGE("FilterAbilities failed");
    }
    IPCSkeleton::SetCallingIdentity(identity);
    if (HasAppLinkingFlag(static_cast<uint32_t>(flags))) {
        APP_LOGD("return filteredAbilityInfos");
        abilityInfos = filteredAbilityInfos;
        for (auto &abilityInfo : abilityInfos) {
            abilityInfo.linkType = LinkType::APP_LINK;
        }
        return;
    }
    for (auto &filteredAbilityInfo : filteredAbilityInfos) {
        for (auto &abilityInfo : abilityInfos) {
            if (filteredAbilityInfo.bundleName == abilityInfo.bundleName &&
                filteredAbilityInfo.name == abilityInfo.name &&
                filteredAbilityInfo.appIndex == abilityInfo.appIndex) {
                abilityInfo.linkType = LinkType::APP_LINK;
                break;
            }
        }
    }
    return;
#else
    APP_LOGI("AppDomainVerify is not enabled");
    if (HasAppLinkingFlag(static_cast<uint32_t>(flags))) {
        APP_LOGI("has flag and return empty list");
        abilityInfos.clear();
    }
    return;
#endif
}

bool BundleDataMgr::HasAppLinkingFlag(uint32_t flags)
{
    return (flags & static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_APP_LINKING)) ==
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_APP_LINKING);
}

bool BundleDataMgr::HasOnlySharedModules(const InnerBundleInfo &innerBundleInfo)
{
    std::map<std::string, InnerModuleInfo> moduleInfos = innerBundleInfo.GetInnerModuleInfos();
    for (const auto &info : moduleInfos) {
        if (info.second.distro.moduleType != Profile::MODULE_TYPE_SHARED) {
            return false;
        }
    }
    return true;
}

ErrCode BundleDataMgr::QueryCloneAbilityInfo(const ElementName &element, int32_t flags, int32_t userId,
    int32_t appIndex, AbilityInfo &abilityInfo) const
{
    std::string bundleName = element.GetBundleName();
    std::string abilityName = element.GetAbilityName();
    std::string moduleName = element.GetModuleName();
    LOG_D(BMS_TAG_QUERY,
        "QueryCloneAbilityInfo bundleName:%{public}s moduleName:%{public}s abilityName:%{public}s",
        bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
    LOG_D(BMS_TAG_QUERY, "flags:%{public}d userId:%{public}d appIndex:%{public}d", flags, userId, appIndex);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;

    ErrCode ret = GetInnerBundleInfoWithFlagsV9(bundleName, flags, innerBundleInfo, requestUserId, appIndex);
    if (ret != ERR_OK) {
        LOG_D(BMS_TAG_QUERY, "QueryCloneAbilityInfo fail bundleName:%{public}s", bundleName.c_str());
        return ret;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by QueryCloneAbilityInfo is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
    auto ability = innerBundleInfo->FindAbilityInfoV9(moduleName, abilityName);
    if (!ability) {
        LOG_W(BMS_TAG_QUERY, "not found bundleName:%{public}s moduleName:%{public}s abilityName:%{public}s",
            bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    return QueryAbilityInfoWithFlagsV9(ability, flags, responseUserId, *innerBundleInfo, abilityInfo, appIndex);
}

bool BundleDataMgr::ExplicitQueryCloneAbilityInfo(const ElementName &element, int32_t flags, int32_t userId,
    int32_t appIndex, AbilityInfo &abilityInfo) const
{
    std::string bundleName = element.GetBundleName();
    std::string abilityName = element.GetAbilityName();
    std::string moduleName = element.GetModuleName();
    LOG_D(BMS_TAG_QUERY,
        "ExplicitQueryCloneAbilityInfo bundleName:%{public}s moduleName:%{public}s abilityName:%{public}s",
        bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
    LOG_D(BMS_TAG_QUERY, "flags:%{public}d userId:%{public}d appIndex:%{public}d", flags, userId, appIndex);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;

    bool ret = GetInnerBundleInfoWithFlags(bundleName, flags, innerBundleInfo, requestUserId, appIndex);
    if (!ret) {
        LOG_D(BMS_TAG_QUERY, "ExplicitQueryCloneAbilityInfo fail bundleName:%{public}s", bundleName.c_str());
        return false;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ExplicitQueryCloneAbilityInfo is null.");
        return false;
    }

    int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
    auto ability = innerBundleInfo->FindAbilityInfo(moduleName, abilityName, responseUserId);
    if (!ability) {
        LOG_W(BMS_TAG_QUERY, "not found bundleName:%{public}s moduleName:%{public}s abilityName:%{public}s",
            bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
        return false;
    }
    return QueryAbilityInfoWithFlags(ability, flags, responseUserId, *innerBundleInfo, abilityInfo, appIndex);
}

ErrCode BundleDataMgr::ExplicitQueryCloneAbilityInfoV9(const ElementName &element, int32_t flags, int32_t userId,
    int32_t appIndex, AbilityInfo &abilityInfo) const
{
    std::string bundleName = element.GetBundleName();
    std::string abilityName = element.GetAbilityName();
    std::string moduleName = element.GetModuleName();
    LOG_D(BMS_TAG_QUERY,
        "ExplicitQueryCloneAbilityInfoV9 bundleName:%{public}s moduleName:%{public}s abilityName:%{public}s",
        bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
    LOG_D(BMS_TAG_QUERY, "flags:%{public}d userId:%{public}d appIndex:%{public}d", flags, userId, appIndex);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;

    ErrCode ret = GetInnerBundleInfoWithFlagsV9(bundleName, flags, innerBundleInfo, requestUserId, appIndex);
    if (ret != ERR_OK) {
        LOG_D(BMS_TAG_QUERY, "ExplicitQueryCloneAbilityInfoV9 fail bundleName:%{public}s", bundleName.c_str());
        return ret;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ExplicitQueryCloneAbilityInfoV9 is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
    auto ability = innerBundleInfo->FindAbilityInfoV9(moduleName, abilityName);
    if (!ability) {
        LOG_W(BMS_TAG_QUERY, "not found bundleName:%{public}s moduleName:%{public}s abilityName:%{public}s",
            bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    return QueryAbilityInfoWithFlagsV9(ability, flags, responseUserId, *innerBundleInfo, abilityInfo, appIndex);
}

ErrCode BundleDataMgr::GetCloneBundleInfo(
    const std::string &bundleName, int32_t flags, int32_t appIndex, BundleInfo &bundleInfo, int32_t userId) const
{
    std::vector<InnerBundleUserInfo> innerBundleUserInfos;
    if (userId == Constants::ANY_USERID) {
        if (!GetInnerBundleUserInfos(bundleName, innerBundleUserInfos)) {
            LOG_W(BMS_TAG_QUERY, "no userInfos for this bundle(%{public}s)", bundleName.c_str());
            return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
        }
        userId = innerBundleUserInfos.begin()->bundleUserInfo.userId;
    }

    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;

    auto ret = GetInnerBundleInfoWithBundleFlagsV9(bundleName, flags, innerBundleInfo, requestUserId, appIndex);
    if (ret != ERR_OK) {
        LOG_D(BMS_TAG_QUERY, "GetCloneBundleInfo failed, error code: %{public}d, bundleName:%{public}s",
            ret, bundleName.c_str());
        return ret;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetCloneBundleInfo is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    int32_t responseUserId = innerBundleInfo->GetResponseUserId(requestUserId);
    innerBundleInfo->GetBundleInfoV9(flags, bundleInfo, responseUserId, appIndex);

    ProcessCertificate(bundleInfo, bundleName, flags);
    ProcessBundleMenu(bundleInfo, flags, true);
    ProcessBundleRouterMap(*innerBundleInfo, bundleInfo, flags, userId);
    LOG_D(BMS_TAG_QUERY, "get bundleInfo(%{public}s) successfully in user(%{public}d)",
        bundleName.c_str(), userId);
    return ERR_OK;
}

ErrCode BundleDataMgr::GetCliSandboxBundleInfo(
    const std::string &bundleName, int32_t flags, int32_t appIndex, BundleInfo &bundleInfo, int32_t userId) const
{
    if (appIndex < Constants::CLI_SANDBOX_APP_INDEX_MIN || appIndex > Constants::CLI_SANDBOX_APP_INDEX_MAX) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "appIndex %{public}d is not in cli sandbox range", appIndex);
        return ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_INVALID_APP_INDEX;
    }

    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);

    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        LOG_E(BMS_TAG_QUERY, "bundleName %{public}s not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &innerBundleInfo = item->second;
    if (innerBundleInfo.IsDisabled()) {
        LOG_E(BMS_TAG_QUERY, "bundleName %{public}s is disabled", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_DISABLED;
    }

    int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
    auto ret = innerBundleInfo.GetBundleInfoForCliSandbox(flags, bundleInfo, responseUserId, appIndex);
    if (ret != ERR_OK) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "GetCliSandboxBundleInfo failed, error code: %{public}d, bundleName:%{public}s",
            ret, bundleName.c_str());
        return ret;
    }

    ProcessCertificate(bundleInfo, bundleName, flags);
    ProcessBundleMenu(bundleInfo, flags, true);
    ProcessBundleRouterMap(innerBundleInfo, bundleInfo, flags, userId);
    LOG_D(BMS_TAG_QUERY, "GetCliSandboxBundleInfo(%{public}s) appIndex:%{public}d successfully in user(%{public}d)",
        bundleName.c_str(), appIndex, userId);
    return ERR_OK;
}

ErrCode BundleDataMgr::GetMainAndCloneBundleInfo(
    const std::string &bundleName, uint32_t flags, int32_t userId, std::vector<BundleInfo> &bundleInfos) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "GetMainAndCloneBundleInfo failed, invalid userId %{public}s %{public}d "
            "%{public}d", bundleName.c_str(), flags, userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "GetMainAndCloneBundleInfo failed, bundle not exist %{public}s",
            bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &info = item->second;
    if (info.IsDisabled()) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "GetMainAndCloneBundleInfo failed, bundle disabled %{public}s",
            bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_DISABLED;
    }
    int32_t responseUserId = info.GetResponseUserId(requestUserId);
    if (responseUserId == Constants::INVALID_USERID) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "GetMainAndCloneBundleInfo failed, user not exist %{public}s %{public}d",
            bundleName.c_str(), userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    bool withDisable = (flags &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE)) != 0;
    if (!AddBundleInfoIfEnabled(info, bundleName, flags, userId, bundleInfos, withDisable, 0, responseUserId)) {
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    const InnerBundleUserInfo *bundleUserInfoPtr = nullptr;
    (void)info.GetInnerBundleUserInfo(responseUserId, bundleUserInfoPtr);
    if (bundleUserInfoPtr != nullptr && !bundleUserInfoPtr->cloneInfos.empty()) {
        for (const auto &cloneItem : bundleUserInfoPtr->cloneInfos) {
            if (!AddBundleInfoIfEnabled(info, bundleName, flags, userId, bundleInfos, withDisable,
                cloneItem.second.appIndex, responseUserId)) {
                return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
            }
        }
    }
    if (bundleInfos.empty()) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "GetMainAndCloneBundleInfo failed, no available bundleInfo %{public}s",
            bundleName.c_str());
        return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
    }
    LOG_D(BMS_TAG_QUERY, "get main and clone bundleInfo(%{public}s) successfully in "
        "user(%{public}d), size: %{public}zu", bundleName.c_str(), userId, bundleInfos.size());
    return ERR_OK;
}

bool BundleDataMgr::AddBundleInfoIfEnabled(const InnerBundleInfo &info, const std::string &bundleName,
    uint32_t flags, int32_t userId, std::vector<BundleInfo> &bundleInfos, bool withDisable,
    int32_t appIndex, int32_t responseUserId) const
{
    bool isEnabled = false;
    ErrCode ret = info.GetApplicationEnabledV9(responseUserId, isEnabled, appIndex);
    if (ret != ERR_OK) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "GetApplicationEnabledV9 failed %{public}s %{public}d %{public}d",
            bundleName.c_str(), appIndex, ret);
        return false;
    }
    if (!withDisable && !isEnabled) {
        return true;
    }
    BundleInfo tmpInfo;
    ret = BuildBundleInfoWithProcess(info, bundleName, flags, userId, responseUserId, appIndex, tmpInfo);
    if (ret != ERR_OK) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "BuildBundleInfoWithProcess failed %{public}s %{public}d %{public}d",
            bundleName.c_str(), appIndex, ret);
        return false;
    }
    bundleInfos.emplace_back(std::move(tmpInfo));
    return true;
}

void BundleDataMgr::QueryAllCloneExtensionInfos(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &infos) const
{
    LOG_D(BMS_TAG_QUERY, "begin to ImplicitQueryAllCloneExtensionInfosV9");
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        LOG_D(BMS_TAG_QUERY, "invalid user");
        return;
    }

    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    std::string extensionName = element.GetAbilityName();
    LOG_D(BMS_TAG_QUERY, "bundle name:%{public}s, extension name:%{public}s",
        bundleName.c_str(), extensionName.c_str());

    if (!bundleName.empty() && !extensionName.empty()) {
        std::vector<int32_t> cloneAppIndexes = GetCloneAppIndexes(bundleName, userId);
        if (cloneAppIndexes.empty()) {
            LOG_D(BMS_TAG_QUERY, "explicit queryAllCloneExtensionInfo empty");
            return;
        }
        for (int32_t appIndex: cloneAppIndexes) {
            ExtensionAbilityInfo info;
            ErrCode ret = ExplicitQueryExtensionInfo(want, flags, requestUserId, info, appIndex);
            if (ret != ERR_OK) {
                LOG_D(BMS_TAG_QUERY, "explicit queryExtensionInfo error");
                continue;
            }
            infos.emplace_back(info);
        }
        return;
    } else if (!bundleName.empty()) {
        ImplicitQueryCurCloneExtensionAbilityInfos(want, flags, requestUserId, infos);
    } else {
        ImplicitQueryAllCloneExtensionAbilityInfos(want, flags, requestUserId, infos);
    }
}

void BundleDataMgr::QueryAllCloneExtensionInfosV9(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &infos) const
{
    LOG_D(BMS_TAG_QUERY, "begin to ImplicitQueryAllCloneExtensionInfosV9");
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        LOG_D(BMS_TAG_QUERY, "invalid user");
        return;
    }

    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    std::string extensionName = element.GetAbilityName();
    LOG_D(BMS_TAG_QUERY, "bundle name:%{public}s, extension name:%{public}s",
        bundleName.c_str(), extensionName.c_str());

    if (!bundleName.empty() && !extensionName.empty()) {
        std::vector<int32_t> cloneAppIndexes = GetCloneAppIndexes(bundleName, userId);
        if (cloneAppIndexes.empty()) {
            LOG_D(BMS_TAG_QUERY, "explicit queryAllCloneExtensionInfo empty");
            return;
        }
        for (int32_t appIndex: cloneAppIndexes) {
            ExtensionAbilityInfo info;
            ErrCode ret = ExplicitQueryExtensionInfoV9(want, flags, requestUserId, info, appIndex);
            if (ret != ERR_OK) {
                LOG_D(BMS_TAG_QUERY, "explicit queryExtensionInfo error");
                continue;
            }
            infos.emplace_back(info);
        }
        return;
    } else if (!bundleName.empty()) {
        ImplicitQueryCurCloneExtensionAbilityInfosV9(want, flags, requestUserId, infos);
    } else {
        ImplicitQueryAllCloneExtensionAbilityInfosV9(want, flags, requestUserId, infos);
    }
}

bool BundleDataMgr::ImplicitQueryCurCloneExtensionAbilityInfos(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &abilityInfos) const
{
    LOG_D(BMS_TAG_QUERY, "begin ImplicitQueryCurCloneExtensionAbilityInfos");
    std::string bundleName = want.GetElement().GetBundleName();

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;
    bool ret = GetInnerBundleInfoWithFlags(bundleName, flags, innerBundleInfo, userId);
    if (!ret) {
        LOG_D(BMS_TAG_QUERY, "ImplicitQueryCurCloneExtensionAbilityInfos failed");
        return false;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ImplicitQueryCurCloneExtensionAbilityInfos is null.");
        return false;
    }
    std::vector<int32_t> cloneAppIndexes = GetCloneAppIndexesNoLock(bundleName, userId);
    if (cloneAppIndexes.empty()) {
        LOG_D(BMS_TAG_QUERY, "explicit ImplicitQueryCurCloneExtensionAbilityInfos empty");
        return true;
    }
    int32_t responseUserId = innerBundleInfo->GetResponseUserId(userId);
    for (int32_t appIndex: cloneAppIndexes) {
        if (CheckInnerBundleInfoWithFlags(*innerBundleInfo, flags, responseUserId, appIndex) != ERR_OK) {
            LOG_D(BMS_TAG_QUERY,
                "failed, bundleName:%{public}s, responseUserId:%{public}d, appIndex:%{public}d",
                innerBundleInfo->GetBundleName().c_str(), responseUserId, appIndex);
            continue;
        }
        GetMatchExtensionInfos(want, flags, responseUserId, *innerBundleInfo, abilityInfos, appIndex);
    }
    LOG_D(BMS_TAG_QUERY, "end ImplicitQueryCurCloneExtensionAbilityInfos");
    return true;
}

ErrCode BundleDataMgr::ImplicitQueryCurCloneExtensionAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &abilityInfos) const
{
    LOG_D(BMS_TAG_QUERY, "begin ImplicitQueryCurCloneExtensionAbilityInfosV9");
    std::string bundleName = want.GetElement().GetBundleName();

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;
    ErrCode ret = GetInnerBundleInfoWithFlagsV9(bundleName, flags, innerBundleInfo, userId);
    if (ret != ERR_OK) {
        LOG_D(BMS_TAG_QUERY, "ImplicitQueryCurCloneExtensionAbilityInfosV9 failed");
        return ret;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by ImplicitQueryCurCloneExtensionAbilityInfosV9 is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::vector<int32_t> cloneAppIndexes = GetCloneAppIndexesNoLock(bundleName, userId);
    if (cloneAppIndexes.empty()) {
        LOG_D(BMS_TAG_QUERY, "explicit ImplicitQueryCurCloneExtensionAbilityInfosV9 empty");
        return ERR_OK;
    }
    int32_t responseUserId = innerBundleInfo->GetResponseUserId(userId);
    for (int32_t appIndex: cloneAppIndexes) {
        if (CheckInnerBundleInfoWithFlagsV9(*innerBundleInfo, flags, responseUserId, appIndex) != ERR_OK) {
            LOG_D(BMS_TAG_QUERY,
                "failed, bundleName:%{public}s, responseUserId:%{public}d, appIndex:%{public}d",
                innerBundleInfo->GetBundleName().c_str(), responseUserId, appIndex);
            continue;
        }
        GetMatchExtensionInfosV9(want, flags, responseUserId, *innerBundleInfo, abilityInfos, appIndex);
    }
    LOG_D(BMS_TAG_QUERY, "end ImplicitQueryCurCloneExtensionAbilityInfosV9");
    return ERR_OK;
}

bool BundleDataMgr::ImplicitQueryAllCloneExtensionAbilityInfos(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &infos) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &innerBundleInfo = item.second;
        std::vector<int32_t> cloneAppIndexes = GetCloneAppIndexesNoLock(innerBundleInfo.GetBundleName(), userId);
        if (cloneAppIndexes.empty()) {
            continue;
        }
        int32_t responseUserId = innerBundleInfo.GetResponseUserId(userId);
        for (int32_t appIndex: cloneAppIndexes) {
            if (CheckInnerBundleInfoWithFlags(innerBundleInfo, flags, responseUserId, appIndex) != ERR_OK) {
                LOG_D(BMS_TAG_QUERY,
                    "failed, bundleName:%{public}s, responseUserId:%{public}d, appIndex:%{public}d",
                    innerBundleInfo.GetBundleName().c_str(), responseUserId, appIndex);
                continue;
            }
            int32_t responseUserId = innerBundleInfo.GetResponseUserId(userId);
            GetMatchExtensionInfos(want, flags, responseUserId, innerBundleInfo, infos, appIndex);
        }
    }
    FilterExtensionAbilityInfosByModuleName(want.GetElement().GetModuleName(), infos);
    return true;
}

ErrCode BundleDataMgr::ImplicitQueryAllCloneExtensionAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &infos) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &innerBundleInfo = item.second;
        std::vector<int32_t> cloneAppIndexes = GetCloneAppIndexesNoLock(innerBundleInfo.GetBundleName(), userId);
        if (cloneAppIndexes.empty()) {
            continue;
        }
        int32_t responseUserId = innerBundleInfo.GetResponseUserId(userId);
        for (int32_t appIndex: cloneAppIndexes) {
            if (CheckInnerBundleInfoWithFlagsV9(innerBundleInfo, flags, responseUserId, appIndex) != ERR_OK) {
                LOG_D(BMS_TAG_QUERY,
                    "failed, bundleName:%{public}s, responseUserId:%{public}d, appIndex:%{public}d",
                    innerBundleInfo.GetBundleName().c_str(), responseUserId, appIndex);
                continue;
            }
            int32_t responseUserId = innerBundleInfo.GetResponseUserId(userId);
            GetMatchExtensionInfosV9(want, flags, responseUserId, innerBundleInfo, infos, appIndex);
        }
    }
    FilterExtensionAbilityInfosByModuleName(want.GetElement().GetModuleName(), infos);
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAppIdByBundleName(
    const std::string &bundleName, std::string &appId) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    appId = item->second.GetBaseBundleInfo().appId;
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAppIdAndAppIdentifierByBundleName(
    const std::string &bundleName, std::string &appId, std::string &appIdentifier) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    appId = item->second.GetAppId();
    appIdentifier = item->second.GetAppIdentifier();
    return ERR_OK;
}

std::string BundleDataMgr::AppIdAndAppIdentifierTransform(const std::string appIdOrAppIdentifier) const
{
    if (appIdOrAppIdentifier.empty()) {
        APP_LOGW("appIdOrAppIdentifier is empty");
        return Constants::EMPTY_STRING;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto it = std::find_if(bundleInfos_.cbegin(), bundleInfos_.cend(), [&appIdOrAppIdentifier](const auto &pair) {
        return (appIdOrAppIdentifier == pair.second.GetAppId() ||
            appIdOrAppIdentifier == pair.second.GetAppIdentifier());
    });
    if (it == bundleInfos_.cend()) {
        APP_LOGW("can't find appIdOrAppIdentifier in the installed bundle");
        return Constants::EMPTY_STRING;
    }
    if (appIdOrAppIdentifier == it->second.GetAppId()) {
        return it->second.GetAppIdentifier();
    }
    return it->second.GetAppId();
}

ErrCode BundleDataMgr::GetAllBundleNames(uint32_t flags, int32_t userId, std::vector<std::string> &bundleNames)
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("Input invalid userid, userId:%{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    bool ofAnyUserFlag = (flags & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ANY_USER)) != 0;
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &[bundleName, innerInfo] : bundleInfos_) {
        if (innerInfo.GetApplicationBundleType() == BundleType::SHARED ||
            innerInfo.GetApplicationBundleType() == BundleType::SKILL) {
            LOG_D(BMS_TAG_QUERY, "%{public}s is not app or atomic, ignore", bundleName.c_str());
            continue;
        }
        int32_t responseUserId = innerInfo.GetResponseUserId(requestUserId);
        auto flag = GET_BASIC_APPLICATION_INFO;
        if ((flags & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE))
            == static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE)) {
            flag = GET_APPLICATION_INFO_WITH_DISABLE;
        }
        if ((CheckInnerBundleInfoWithFlags(innerInfo, flag, responseUserId) != ERR_OK) &&
            (!ofAnyUserFlag || innerInfo.GetInnerBundleUserInfos().empty())) {
            continue;
        }
        uint32_t launchFlag = static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_ONLY_WITH_LAUNCHER_ABILITY);
        if (((static_cast<uint32_t>(flags) & launchFlag) == launchFlag) && (innerInfo.IsHideDesktopIcon())) {
            LOG_D(BMS_TAG_QUERY, "bundleName %{public}s is hide desktopIcon", bundleName.c_str());
            continue;
        }
        uint32_t cloudFlag = static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_CLOUD_KIT);
        if (((static_cast<uint32_t>(flags) & cloudFlag) == cloudFlag) &&
            !innerInfo.GetCloudFileSyncEnabled() &&
            !innerInfo.GetCloudStructuredDataSyncEnabled()) {
            APP_LOGD("bundle %{public}s does not enable cloud sync", bundleName.c_str());
            continue;
        }
        bundleNames.emplace_back(bundleName);
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetSignatureInfoByBundleName(const std::string &bundleName, SignatureInfo &signatureInfo) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        LOG_E(BMS_TAG_DEFAULT, "%{public}s not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &innerBundleInfo = item->second;
    signatureInfo.appId = innerBundleInfo.GetBaseBundleInfo().appId;
    signatureInfo.fingerprint = innerBundleInfo.GetBaseApplicationInfo().fingerprint;
    signatureInfo.appIdentifier = innerBundleInfo.GetAppIdentifier();
    return ERR_OK;
}

ErrCode BundleDataMgr::GetSignatureInfoByUid(const int32_t uid, SignatureInfo &signatureInfo) const
{
    InnerBundleInfo innerBundleInfo;
    ErrCode errCode = GetInnerBundleInfoWithSandboxByUid(uid, innerBundleInfo);
    if (errCode != ERR_OK) {
        APP_LOGE("Get innerBundleInfo failed, uid:%{public}d", uid);
        return errCode;
    }
    signatureInfo.appId = innerBundleInfo.GetBaseBundleInfo().appId;
    signatureInfo.fingerprint = innerBundleInfo.GetBaseApplicationInfo().fingerprint;
    signatureInfo.appIdentifier = innerBundleInfo.GetAppIdentifier();
    AppProvisionInfo appProvisionInfo;
    if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->
        GetAppProvisionInfo(innerBundleInfo.GetBundleName(), appProvisionInfo)) {
        APP_LOGW("bundleName:%{public}s GetAppProvisionInfo failed", innerBundleInfo.GetBundleName().c_str());
    } else {
        signatureInfo.certificate = appProvisionInfo.certificate;
        signatureInfo.validity = appProvisionInfo.validity;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetApiTargetVersionByUid(const int32_t uid, int32_t &apiTargetVersion) const
{
    std::string bundleName;
    int32_t appIndex = 0;
    ErrCode ret = GetBundleNameAndIndexForUid(uid, bundleName, appIndex);
    if (ret != ERR_OK) {
        return ret;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto bundleInfoIter = bundleInfos_.find(bundleName);
    if (bundleInfoIter == bundleInfos_.end()) {
        APP_LOGE("bundleName %{public}s is not existed in bundleInfos_", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }
    apiTargetVersion = bundleInfoIter->second.GetBaseApplicationInfo().apiTargetVersion;
    APP_LOGD("GetApiTargetVersionByUid success, uid: %{public}d, apiTargetVersion: %{public}d",
        uid, apiTargetVersion);
    return ERR_OK;
}

ErrCode BundleDataMgr::UpdateAppEncryptedStatus(
    const std::string &bundleName, bool isExisted, int32_t appIndex, bool needSaveStorage)
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    auto res = item->second.UpdateAppEncryptedStatus(bundleName, isExisted, appIndex);
    if (res != ERR_OK) {
        LOG_E(BMS_TAG_DEFAULT, "UpdateAppEncryptedStatus failed %{public}s %{public}d", bundleName.c_str(), res);
        return res;
    }
    if (dataStorage_ == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "dataStorage_ nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (needSaveStorage && !dataStorage_->SaveStorageBundleInfo(item->second)) {
        APP_LOGE("SaveStorageBundleInfo failed for bundle %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::AddDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId)
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGW("Input invalid userid, userId:%{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    bool isEnabled = false;
    ErrCode ret = IsApplicationEnabled(shortcutInfo.bundleName, shortcutInfo.appIndex, isEnabled, userId);
    if (ret != ERR_OK) {
        APP_LOGD("IsApplicationEnabled ret:%{public}d, bundleName:%{public}s, appIndex:%{public}d, userId:%{public}d",
            ret, shortcutInfo.bundleName.c_str(), shortcutInfo.appIndex, userId);
        return ret;
    }
    if (!isEnabled) {
        APP_LOGD("BundleName: %{public}s is disabled, appIndex:%{public}d, userId:%{public}d",
            shortcutInfo.bundleName.c_str(), shortcutInfo.appIndex, userId);
        return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
    }
    bool isIdIllegal = false;
    if (!shortcutStorage_->AddDesktopShortcutInfo(shortcutInfo, userId, isIdIllegal)) {
        if (isIdIllegal) {
            return ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL;
        }
        return ERR_SHORTCUT_MANAGER_INTERNAL_ERROR;
    }
    APP_LOGI_NOFUNC("AddDesktopShortcutInfo -n %{public}s -i %{public}d, -u %{public}d",
        shortcutInfo.bundleName.c_str(), shortcutInfo.appIndex, userId);
    return ERR_OK;
}

ErrCode BundleDataMgr::DeleteDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId)
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGW("Input invalid userid, userId:%{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (!shortcutStorage_->DeleteDesktopShortcutInfo(shortcutInfo, userId)) {
        return ERR_SHORTCUT_MANAGER_INTERNAL_ERROR;
    }
    APP_LOGI_NOFUNC("DeleteDesktopShortcutInfo -n %{public}s -i %{public}d, -u %{public}d",
        shortcutInfo.bundleName.c_str(), shortcutInfo.appIndex, userId);
    return ERR_OK;
}

ErrCode BundleDataMgr::UpdateDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId)
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGW_NOFUNC("Input invalid userid, userId:%{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    bool isEnabled = false;
    ErrCode ret = IsApplicationEnabled(shortcutInfo.bundleName, shortcutInfo.appIndex, isEnabled, userId);
    if (ret != ERR_OK) {
        APP_LOGI_NOFUNC(
            "IsApplicationEnabled ret:%{public}d, bundleName:%{public}s, appIndex:%{public}d, userId:%{public}d",
            ret, shortcutInfo.bundleName.c_str(), shortcutInfo.appIndex, userId);
        return ret;
    }
    if (!isEnabled) {
        APP_LOGI_NOFUNC("BundleName: %{public}s is disabled, appIndex:%{public}d, userId:%{public}d",
            shortcutInfo.bundleName.c_str(), shortcutInfo.appIndex, userId);
        return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
    }
    int32_t changedRows = 0;
    if (!shortcutStorage_->UpdateDesktopShortcutInfo(shortcutInfo, userId, changedRows)) {
        APP_LOGE_NOFUNC("UpdateDesktopShortcutInfo failed, bundleName:%{public}s, id:%{public}s",
            shortcutInfo.bundleName.c_str(), shortcutInfo.id.c_str());
        return ERR_SHORTCUT_MANAGER_INTERNAL_ERROR;
    }
    if (changedRows == 0) {
        APP_LOGI_NOFUNC("Shortcut not exist, bundleName:%{public}s, id:%{public}s, userId:%{public}d",
            shortcutInfo.bundleName.c_str(), shortcutInfo.id.c_str(), userId);
        return ERR_SHORTCUT_MANAGER_SHORTCUT_NOT_EXIST;
    }
    APP_LOGI_NOFUNC("UpdateDesktopShortcutInfo -n %{public}s -i %{public}d, -u %{public}d",
        shortcutInfo.bundleName.c_str(), shortcutInfo.appIndex, userId);
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAllDesktopShortcutInfo(int32_t userId, std::vector<ShortcutInfo> &shortcutInfos)
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGW("Input invalid userid, userId:%{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::vector<ShortcutInfo> datas;
    shortcutStorage_->GetAllDesktopShortcutInfo(userId, datas);
    for (const auto &data : datas) {
        bool isEnabled = false;
        ErrCode ret = IsApplicationEnabled(data.bundleName, data.appIndex, isEnabled, userId);
        if (ret != ERR_OK) {
            APP_LOGD(
                "IsApplicationEnabled ret:%{public}d, bundleName:%{public}s, appIndex:%{public}d, userId:%{public}d",
                ret, data.bundleName.c_str(), data.appIndex, userId);
            continue;
        }
        if (!isEnabled) {
            APP_LOGD("BundleName: %{public}s is disabled, appIndex:%{public}d, userId:%{public}d",
                data.bundleName.c_str(), data.appIndex, userId);
            continue;
        }
        shortcutInfos.emplace_back(data);
    }
    APP_LOGI_NOFUNC("GetAllDesktopShortcutInfo size:%{public}zu -u %{public}d", shortcutInfos.size(), userId);
    return ERR_OK;
}

ErrCode BundleDataMgr::DeleteDesktopShortcutInfo(const std::string &bundleName)
{
    APP_LOGD("DeleteDesktopShortcutInfo by uninstall, bundleName:%{public}s", bundleName.c_str());
    if (!shortcutStorage_->DeleteDesktopShortcutInfo(bundleName)) {
        return ERR_SHORTCUT_MANAGER_INTERNAL_ERROR;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::DeleteDesktopShortcutInfo(const std::string &bundleName, int32_t userId, int32_t appIndex)
{
    APP_LOGD(
        "DeleteDesktopShortcutInfo by remove cloneApp, bundleName:%{public}s, userId:%{public}d, appIndex:%{public}d",
        bundleName.c_str(), userId, appIndex);
    if (!shortcutStorage_->DeleteDesktopShortcutInfo(bundleName, userId, appIndex)) {
        return ERR_SHORTCUT_MANAGER_INTERNAL_ERROR;
    }
    return ERR_OK;
}

void BundleDataMgr::GetBundleInfosForContinuation(std::vector<BundleInfo> &bundleInfos) const
{
    if (bundleInfos.empty()) {
        APP_LOGD("bundleInfos is empty");
        return;
    }
    bundleInfos.erase(std::remove_if(bundleInfos.begin(), bundleInfos.end(), [](BundleInfo bundleInfo) {
        for (const auto &hapModuleInfo : bundleInfo.hapModuleInfos) {
            for (const auto &abilityInfo : hapModuleInfo.abilityInfos) {
                if (abilityInfo.continuable) {
                    return false;
                }
            }
        }
        return true;
        }), bundleInfos.end());
}

ErrCode BundleDataMgr::GetContinueBundleNames(
    const std::string &continueBundleName, std::vector<std::string> &bundleNames, int32_t userId)
{
    auto requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("Input invalid userid, userId:%{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (continueBundleName.empty()) {
        return ERR_BUNDLE_MANAGER_INVALID_PARAMETER;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &[key, innerInfo] : bundleInfos_) {
        int32_t responseUserId = innerInfo.GetResponseUserId(requestUserId);
        ErrCode ret = CheckInnerBundleInfoWithFlags(
            innerInfo, BundleFlag::GET_BUNDLE_WITH_ABILITIES, responseUserId);
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
        if (ret == ERR_BUNDLE_MANAGER_APPLICATION_DISABLED) {
            int32_t enableAppIndex = CloneForAccountUtil::GetEnabledCloneAppIndex(innerInfo, responseUserId);
            if (enableAppIndex == Constants::ALL_CLONE_APP_INDEX) {
                continue;
            }
        } else if (ret != ERR_OK) {
            continue;
        }
#else
        if (ret != ERR_OK) {
            continue;
        }
#endif
        for (const auto &[key, abilityInfo] : innerInfo.GetInnerAbilityInfos()) {
            if (abilityInfo.continueBundleNames.find(continueBundleName) != abilityInfo.continueBundleNames.end()) {
                bundleNames.emplace_back(abilityInfo.bundleName);
                break;
            }
        }
    }

    APP_LOGD("The number of found continue packs, size:[%{public}d]", static_cast<int32_t>(bundleNames.size()));
    return ERR_OK;
}

ErrCode BundleDataMgr::IsBundleInstalled(const std::string &bundleName, int32_t userId,
    int32_t appIndex, bool &isInstalled)
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("name %{public}s invalid userid :%{public}d", bundleName.c_str(), userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    bool isValidAppIndex = (appIndex >= Constants::MAIN_APP_INDEX &&
        appIndex <= BundleFileUtil::GetCloneMaxCount()) ||
        (appIndex >= Constants::CLI_SANDBOX_APP_INDEX_MIN &&
        appIndex <= Constants::CLI_SANDBOX_APP_INDEX_MAX) ||
        (appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    if (!isValidAppIndex) {
        APP_LOGE("name %{public}s invalid appIndex :%{public}d", bundleName.c_str(), appIndex);
        return ERR_APPEXECFWK_CLONE_INSTALL_INVALID_APP_INDEX;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        isInstalled = false;
        return ERR_OK;
    }
    if (item->second.GetInstallMark().status == InstallExceptionStatus::INSTALL_START) {
        APP_LOGW("name %{public}s is installing", bundleName.c_str());
        isInstalled = false;
        return ERR_OK;
    }
    if ((item->second.GetApplicationBundleType() == BundleType::SHARED) ||
        ((item->second.GetApplicationBundleType() == BundleType::APP_SERVICE_FWK) &&
        item->second.GetInnerBundleUserInfos().empty())) {
        isInstalled = true;
        return ERR_OK;
    }
    int32_t responseUserId = item->second.GetResponseUserId(requestUserId);
    if (responseUserId == Constants::INVALID_USERID) {
        isInstalled = false;
        return ERR_OK;
    }
    if (appIndex == 0) {
        isInstalled = true;
        return ERR_OK;
    }
    // dual-mode: clone app's uid is stored in userInfo itself, not in cloneInfos
    if (item->second.IsDualModeCloneApp() &&
        appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) {
        isInstalled = true;
        return ERR_OK;
    }
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (item->second.GetInnerBundleUserInfo(responseUserId, innerBundleUserInfoPtr)) {
        if (!innerBundleUserInfoPtr) {
            LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by IsBundleInstalled is null");
            return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
        }
        if (innerBundleUserInfoPtr->cloneInfos.find(InnerBundleUserInfo::AppIndexToKey(appIndex)) !=
            innerBundleUserInfoPtr->cloneInfos.end()) {
            isInstalled = true;
            return ERR_OK;
        }
        if (innerBundleUserInfoPtr->sandboxInfos.find(InnerBundleUserInfo::AppIndexToKey(appIndex)) !=
            innerBundleUserInfoPtr->sandboxInfos.end()) {
            isInstalled = true;
            return ERR_OK;
        }
    }
    isInstalled = false;
    return ERR_OK;
}

void BundleDataMgr::UpdateIsPreInstallApp(const std::string &bundleName, bool isPreInstallApp)
{
    APP_LOGD("UpdateIsPreInstallApp %{public}s", bundleName.c_str());
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return;
    }

    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("can not find bundle %{public}s", bundleName.c_str());
        return;
    }

    if (infoItem->second.IsPreInstallApp() != isPreInstallApp) {
        infoItem->second.SetIsPreInstallApp(isPreInstallApp);
        SaveInnerBundleInfo(infoItem->second);
    }
}

ErrCode BundleDataMgr::GetBundleNameByAppId(const std::string &appId, std::string &bundleName)
{
    APP_LOGD("start GetBundleNameByAppId %{private}s", appId.c_str());
    if (appId.empty()) {
        APP_LOGW("appId is empty");
        return ERR_APPEXECFWK_INSTALL_PARAM_ERROR;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &[key, innerInfo] : bundleInfos_) {
        if (innerInfo.GetAppId() == appId || innerInfo.GetAppIdentifier() == appId) {
            bundleName = key;
            return ERR_OK;
        }
    }
    APP_LOGI("get bundleName failed %{private}s", appId.c_str());
    return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
}

ErrCode BundleDataMgr::GetDirForAtomicService(const std::string &bundleName, std::string &dataDir) const
{
    APP_LOGD("start GetDirForAtomicService name: %{public}s", bundleName.c_str());
    AccountSA::OhosAccountInfo accountInfo;
    auto ret = AccountSA::OhosAccountKits::GetInstance().GetOhosAccountInfo(accountInfo);
    if (ret != ERR_OK) {
        APP_LOGE("GetOhosAccountInfo failed, errCode: %{public}d", ret);
        return ERR_BUNDLE_MANAGER_GET_ACCOUNT_INFO_FAILED;
    }
    dataDir = ATOMIC_SERVICE_DIR_PREFIX + accountInfo.uid_ + PLUS + bundleName;
    return ERR_OK;
}

ErrCode BundleDataMgr::GetDirForAtomicServiceByUserId(const std::string &bundleName, int32_t userId,
    AccountSA::OhosAccountInfo &accountInfo, std::string &dataDir) const
{
    APP_LOGD("start GetDirForAtomicServiceByUserId name: %{public}s userId: %{public}d", bundleName.c_str(), userId);
    if (accountInfo.uid_.empty()) {
        auto ret = AccountSA::OhosAccountKits::GetInstance().GetOsAccountDistributedInfo(userId, accountInfo);
        if (ret != ERR_OK) {
            APP_LOGE("GetOsAccountDistributedInfo failed, errCode: %{public}d", ret);
            return ERR_BUNDLE_MANAGER_GET_ACCOUNT_INFO_FAILED;
        }
    }
    dataDir = ATOMIC_SERVICE_DIR_PREFIX + accountInfo.uid_ + PLUS + bundleName;
    return ERR_OK;
}

std::string BundleDataMgr::GetDirForApp(const std::string &bundleName, const int32_t appIndex) const
{
    APP_LOGD("start GetDirForApp name: %{public}s appIndex: %{public}d", bundleName.c_str(), appIndex);
    if (appIndex == 0) {
        return bundleName;
    } else {
        return CLONE_APP_DIR_PREFIX + std::to_string(appIndex) + PLUS + bundleName;
    }
}

ErrCode BundleDataMgr::GetDirByBundleNameAndAppIndex(const std::string &bundleName, const int32_t appIndex,
    std::string &dataDir)
{
    APP_LOGD("start GetDir bundleName : %{public}s appIndex : %{public}d", bundleName.c_str(), appIndex);
    bool isValidCloneAppIndex = (appIndex >= Constants::MAIN_APP_INDEX &&
        appIndex <= BundleFileUtil::GetCloneMaxCount()) ||
        (appIndex >= Constants::CLI_SANDBOX_APP_INDEX_MIN && appIndex <= Constants::CLI_SANDBOX_APP_INDEX_MAX);
    if (!isValidCloneAppIndex) {
        if (DualModeHelper::IsDualModeDevice()) {
            // dual-mode: allow appIndex=10000 for dual-mode clone apps
            if (appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) {
                InnerBundleInfo info;
                isValidCloneAppIndex = FetchInnerBundleInfo(bundleName, info) && info.IsDualModeCloneApp();
            }
            if (!isValidCloneAppIndex) {
                return ERR_BUNDLE_MANAGER_GET_DIR_INVALID_APP_INDEX;
            }
        } else {
            return ERR_BUNDLE_MANAGER_GET_DIR_INVALID_APP_INDEX;
        }
        
    }
    if (!BundlePermissionMgr::IsNativeTokenType()) {
        int32_t callingUid = IPCSkeleton::GetCallingUid();
        int32_t userId = callingUid / Constants::BASE_USER_RANGE;
        bool isBundleInstalled = false;
        auto ret = IsBundleInstalled(bundleName, userId, appIndex, isBundleInstalled);
        if (ret != ERR_OK) {
            APP_LOGE("IsBundleInstalled failed, ret:%{public}d", ret);
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }
        if (!isBundleInstalled) {
            APP_LOGE("bundle %{public}s is not installed", bundleName.c_str());
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }
    }
    BundleType type = BundleType::APP;
    GetBundleType(bundleName, type);
    if (type == BundleType::ATOMIC_SERVICE) {
        return GetDirForAtomicService(bundleName, dataDir);
    }
    if (DualModeHelper::IsDualModeDevice()) {
        // dual-mode: clone app's data dir is keyed by the effective (prefixed) name.
        std::string effectiveName = bundleName;
        if (appIndex == Constants::MAIN_APP_INDEX) {
            InnerBundleInfo info;
            if (FetchInnerBundleInfo(bundleName, info) && info.IsDualModeCloneApp()) {
                effectiveName = DualModeHelper::GetDualModeBundleName(bundleName);
            }
        }
        dataDir = GetDirForApp(effectiveName, appIndex);
    } else {
        dataDir = GetDirForApp(bundleName, appIndex);
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetExtensionSandboxDataDir(const std::string &bundleName,
    const std::string &extensionName, int32_t appIndex, std::string &dir)
{
    dir.clear();
    const bool isDualModeCloneIndex = (appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    const bool isCloneIndex = !isDualModeCloneIndex && appIndex >= ServiceConstants::CLONE_APP_INDEX_MIN &&
        appIndex <= BundleFileUtil::GetCloneMaxCount();
    const bool isCliSandboxIndex = appIndex >= Constants::CLI_SANDBOX_APP_INDEX_MIN &&
        appIndex <= Constants::CLI_SANDBOX_APP_INDEX_MAX;
    const bool isValidAppIndex = appIndex == Constants::MAIN_APP_INDEX || isCloneIndex || isCliSandboxIndex ||
        (isDualModeCloneIndex && DualModeHelper::IsDualModeDevice());
    if (!isValidAppIndex) {
        APP_LOGE("invalid appIndex: %{public}d", appIndex);
        return ERR_BUNDLE_MANAGER_GET_DIR_INVALID_APP_INDEX;
    }
    if (isCloneIndex || isCliSandboxIndex) {
        APP_LOGE("extension sandbox dir unavailable for clone or CLI sandbox appIndex=%{public}d code=%{public}d",
            appIndex, ERR_BUNDLE_MANAGER_EXTENSION_SANDBOX_DIR_NOT_EXIST);
        return ERR_BUNDLE_MANAGER_EXTENSION_SANDBOX_DIR_NOT_EXIST;
    }
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    std::string dataDir;
    const auto ret = GetDirByBundleNameAndAppIndex(bundleName, appIndex, dataDir);
    if (ret != ERR_OK) {
        APP_LOGE("GetDirByBundleNameAndAppIndex failed appIndex=%{public}d code=%{public}d", appIndex, ret);
        return ret;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const auto infoItem = bundleInfos_.find(bundleName);
    // A missing dual-mode bundle can be reported as an invalid index by the directory lookup.
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("bundle not found");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const auto &info = infoItem->second;
    if (isDualModeCloneIndex) {
        if (!info.IsDualModeCloneApp()) {
            APP_LOGE("invalid dual-mode clone appIndex=%{public}d code=%{public}d", appIndex,
                ERR_BUNDLE_MANAGER_GET_DIR_INVALID_APP_INDEX);
            return ERR_BUNDLE_MANAGER_GET_DIR_INVALID_APP_INDEX;
        }
        APP_LOGE("extension sandbox dir unavailable for dual-mode clone appIndex=%{public}d code=%{public}d",
            appIndex, ERR_BUNDLE_MANAGER_EXTENSION_SANDBOX_DIR_NOT_EXIST);
        return ERR_BUNDLE_MANAGER_EXTENSION_SANDBOX_DIR_NOT_EXIST;
    }
    return info.GetExtensionSandboxDataDir(extensionName, dataDir, dir);
}

std::vector<int32_t> BundleDataMgr::GetCloneAppIndexesByInnerBundleInfo(const InnerBundleInfo &innerBundleInfo,
    int32_t userId) const
{
    std::vector<int32_t> cloneAppIndexes;
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!innerBundleInfo.GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
        return cloneAppIndexes;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetCloneAppIndexesByInnerBundleInfo is null");
        return cloneAppIndexes;
    }
    const std::map<std::string, InnerBundleCloneInfo> &cloneInfos = innerBundleUserInfoPtr->cloneInfos;
    if (cloneInfos.empty()) {
        return cloneAppIndexes;
    }
    for (const auto &cloneInfo : cloneInfos) {
        LOG_D(BMS_TAG_QUERY, "get cloneAppIndexes by inner bundle info: %{public}d", cloneInfo.second.appIndex);
        cloneAppIndexes.emplace_back(cloneInfo.second.appIndex);
    }
    return cloneAppIndexes;
}

std::vector<int32_t> BundleDataMgr::GetCliSandboxAppIndexesByInnerBundleInfo(const InnerBundleInfo &innerBundleInfo,
    int32_t userId) const
{
    std::vector<int32_t> cliSandboxAppIndexes;
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!innerBundleInfo.GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
        return cliSandboxAppIndexes;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo is null");
        return cliSandboxAppIndexes;
    }
    const std::map<std::string, InnerCliSandboxInfo> &cliSandboxInfos = innerBundleUserInfoPtr->sandboxInfos;
    if (cliSandboxInfos.empty()) {
        return cliSandboxAppIndexes;
    }
    for (const auto &cliSandboxInfo : cliSandboxInfos) {
        LOG_D(BMS_TAG_QUERY, "get cliSandboxAppIndexes by inner bundle info: %{public}d",
            cliSandboxInfo.second.appIndex);
        cliSandboxAppIndexes.emplace_back(cliSandboxInfo.second.appIndex);
    }
    return cliSandboxAppIndexes;
}

ErrCode BundleDataMgr::GetBundleDir(int32_t userId, BundleType type, AccountSA::OhosAccountInfo &accountInfo,
    BundleDir &bundleDir) const
{
    APP_LOGD("start GetBundleDir");
    if (type == BundleType::ATOMIC_SERVICE) {
        std::string dataDir;
        auto ret = GetDirForAtomicServiceByUserId(bundleDir.bundleName, userId, accountInfo, dataDir);
        if (ret != ERR_OK) {
            return ret;
        }
        bundleDir.dir = dataDir;
    } else {
        bundleDir.dir = GetDirForApp(bundleDir.bundleName, bundleDir.appIndex);
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAllBundleDirs(int32_t userId, std::vector<BundleDir> &bundleDirs) const
{
    APP_LOGD("start GetAllBundleDirs");
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("invalid userid :%{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    AccountSA::OhosAccountInfo accountInfo;
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        std::string bundleName = info.GetBundleName();
        int32_t responseUserId = info.GetResponseUserId(requestUserId);
        if (responseUserId == Constants::INVALID_USERID) {
            APP_LOGD("bundle %{public}s is not installed in user %{public}d or 0", bundleName.c_str(), userId);
            continue;
        }
        BundleType type = info.GetApplicationBundleType();
        if (type != BundleType::ATOMIC_SERVICE && type != BundleType::APP) {
            continue;
        }

        std::vector<int32_t> allAppIndexes = {0};
        if (info.IsDualModeCloneApp()) {
            // dual-mode: the visible clone record only owns the "+clone-10000+" data dir
            allAppIndexes = {ServiceConstants::DUAL_MODE_CLONE_APP_INDEX};
        } else if (type == BundleType::APP) {
            std::vector<int32_t> cloneAppIndexes = GetCloneAppIndexesByInnerBundleInfo(info, responseUserId);
            allAppIndexes.insert(allAppIndexes.end(), cloneAppIndexes.begin(), cloneAppIndexes.end());
        }
        for (int32_t appIndex: allAppIndexes) {
            BundleDir bundleDir;
            bundleDir.bundleName = bundleName;
            bundleDir.appIndex = appIndex;
            auto ret = GetBundleDir(responseUserId, type, accountInfo, bundleDir);
            if (ret != ERR_OK) {
                return ret;
            }
            bundleDirs.emplace_back(bundleDir);
        }
    }
    return ERR_OK;
}

void BundleDataMgr::RestoreUidAndGidFromUninstallInfo()
{
    std::unique_lock<std::shared_mutex> lock(bundleIdMapMutex_);
    std::map<std::string, UninstallBundleInfo> uninstallBundleInfos;
    if (!GetAllUninstallBundleInfo(uninstallBundleInfos)) {
        return;
    }
    std::map<int32_t, std::string> uninstallBundleIdMap;
    for (const auto &info : uninstallBundleInfos) {
        if (info.second.userInfos.empty()) {
            continue;
        }

        for (const auto &userInfoPair : info.second.userInfos) {
            const std::string &userKey = userInfoPair.first;
            const UninstallDataUserInfo &userInfo = userInfoPair.second;

            int32_t userId = -1;
            int32_t appIndex = 0;
            if (!ParseUserKey(userKey, userId, appIndex)) {
                continue;
            }
            // Same uid/userId validity guard as the main restore path: a corrupt
            // record (non-positive uid / negative user id) can derive a bundleId
            // that passes the [BASE_APP_UID, MAX_APP_UID) range check below
            // (e.g. uid=-190000 with userKey "-1_0" derives 10000) and poison
            // the id map and the fs config.
            if (userInfo.uid <= 0 || userId < 0) {
                APP_LOGW("invalid uninstall record, userId %{public}d uid %{public}d", userId,
                    userInfo.uid);
                continue;
            }

            int32_t bundleId = userInfo.uid - userId * Constants::BASE_USER_RANGE;
            if (bundleId < Constants::BASE_APP_UID || bundleId >= Constants::MAX_APP_UID) {
                APP_LOGW("invalid bundleId: %{public}d", bundleId);
                continue;
            }

            std::string bundleName;
            if (appIndex > 0) {
                bundleName = BundleCloneCommonHelper::GetCloneBundleIdKey(info.first, appIndex);
            } else {
                bundleName = info.first;
            }

            auto item = bundleIdMap_.find(bundleId);
            if (item == bundleIdMap_.end()) {
                uninstallBundleIdMap.emplace(bundleId, bundleName);
                BundleUtil::MakeFsConfig(bundleName, bundleId, ServiceConstants::HMDFS_CONFIG_PATH);
                BundleUtil::MakeFsConfig(bundleName, bundleId, ServiceConstants::SHAREFS_CONFIG_PATH);
                BundleUtil::MakeFsConfig(info.first, ServiceConstants::HMDFS_CONFIG_PATH,
                    info.second.appProvisionType, Constants::APP_PROVISION_TYPE_FILE_NAME);
            }
        }
    }
    for (const auto &item : uninstallBundleIdMap) {
        bundleIdMap_.emplace(item.first, item.second);
    }
}

bool BundleDataMgr::ParseUserKey(const std::string &userKey, int32_t &userId, int32_t &appIndex) const
{
    size_t underscorePos = userKey.find(ServiceConstants::UNDER_LINE);
    if (underscorePos != std::string::npos) {
        std::string userIdStr = userKey.substr(0, underscorePos);
        std::string appIndexStr = userKey.substr(underscorePos + 1);
        if (!OHOS::StrToInt(userIdStr, userId) ||
            !OHOS::StrToInt(appIndexStr, appIndex)) {
            APP_LOGW_NOFUNC("parse userKey fail: %{public}s", userKey.c_str());
            return false;
        }
    } else {
        if (!OHOS::StrToInt(userKey, userId)) {
            APP_LOGW_NOFUNC("parse userId fail: %{public}s", userKey.c_str());
            return false;
        }
    }
    return true;
}

ErrCode BundleDataMgr::GetAssetAccessGroups(const std::string &bundleName,
    std::vector<std::string> &assetAccessGroups) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("%{public}s not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    assetAccessGroups = item->second.GetAssetAccessGroups();
    return ERR_OK;
}

ErrCode BundleDataMgr::GetDeveloperId(const std::string &bundleName, std::string &developerId) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("%{public}s not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    developerId = item->second.GetDeveloperId();
    return ERR_OK;
}

bool BundleDataMgr::IsObtainAbilityInfo(const Want &want, int32_t userId, AbilityInfo &abilityInfo)
{
    APP_LOGI("IsObtainAbilityInfo");
    std::string bundleName = want.GetElement().GetBundleName();
    std::string abilityName = want.GetElement().GetAbilityName();
    std::string moduleName = want.GetElement().GetModuleName();
    if (bundleName.empty()) {
        APP_LOGE("bundle name empty");
        return false;
    }
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        const auto infoItem = bundleInfos_.find(bundleName);
        if (infoItem == bundleInfos_.end()) {
            APP_LOGE("%{public}s not found", bundleName.c_str());
            return false;
        }
        if (abilityName.empty()) {
            return true;
        }
    }
    int32_t flags = static_cast<int32_t>(GET_ABILITY_INFO_DEFAULT);
    return ExplicitQueryAbilityInfo(want, flags, userId, abilityInfo);
}

ErrCode BundleDataMgr::GetAllPluginInfo(const std::string &hostBundleName, int32_t userId,
    std::vector<PluginBundleInfo> &pluginBundleInfos) const
{
    APP_LOGD("start GetAllPluginInfo -n : %{public}s, -u : %{public}d", hostBundleName.c_str(), userId);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("invalid userid :%{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    return InnerGetAllPluginInfo(hostBundleName, requestUserId, pluginBundleInfos);
}

ErrCode BundleDataMgr::GetAllLocalPluginInfoForSelf(std::vector<PluginBundleInfo> &pluginBundleInfos) const
{
    APP_LOGD("start GetAllLocalPluginInfoForSelf");
    std::string callingBundleName;
    int32_t uid = IPCSkeleton::GetCallingUid();
    ErrCode ret = GetNameForUid(uid, callingBundleName);
    if (ret != ERR_OK) {
        APP_LOGE("get bundleName failed %{public}d %{public}d", ret, uid);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    int32_t userId = BundleUtil::GetUserIdByUid(uid);
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    return InnerGetAllPluginInfo(callingBundleName, userId, pluginBundleInfos, true);
}

ErrCode BundleDataMgr::InnerGetAllPluginInfo(const std::string &hostBundleName, int32_t userId,
    std::vector<PluginBundleInfo> &pluginBundleInfos, bool onlyGetDeveloperDistribution) const
{
    auto item = bundleInfos_.find(hostBundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("hostBundleName: %{public}s does not exist", hostBundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    return GetPluginInfosFromRecord(item->second, userId, pluginBundleInfos, onlyGetDeveloperDistribution);
}

ErrCode BundleDataMgr::GetPluginInfosFromRecord(const InnerBundleInfo &innerBundleInfo, int32_t userId,
    std::vector<PluginBundleInfo> &pluginBundleInfos, bool onlyGetDeveloperDistribution) const
{
    int32_t responseUserId = innerBundleInfo.GetResponseUserId(userId);
    if (responseUserId == Constants::INVALID_USERID) {
        APP_LOGE("-n : %{public}s is not installed in user %{public}d or 0",
            innerBundleInfo.GetBundleName().c_str(), userId);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    std::unordered_map<std::string, PluginBundleInfo> pluginInfoMap = innerBundleInfo.GetAllPluginBundleInfo();
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!innerBundleInfo.GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
        return ERR_OK;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetPluginInfosFromRecord is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    for (const auto &pluginName : innerBundleUserInfoPtr->installedPluginSet) {
        if (pluginInfoMap.find(pluginName) != pluginInfoMap.end()) {
            APP_LOGD("pluginName: %{public}s", pluginName.c_str());
            if (onlyGetDeveloperDistribution && !pluginInfoMap[pluginName].isDeveloperDistribution) {
                APP_LOGD("pluginName: %{public}s is not a developer distribution plugin, skip it",
                    pluginName.c_str());
                continue;
            }
            pluginBundleInfos.emplace_back(pluginInfoMap[pluginName]);
        }
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::AddPluginInfo(const std::string &bundleName,
    const PluginBundleInfo &pluginBundleInfo, const int32_t userId)
{
    APP_LOGD("start AddPluginInfo");
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("%{public}s not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleInfo newInfo = item->second;
    if (!newInfo.AddPluginBundleInfo(pluginBundleInfo, userId)) {
        APP_LOGE("%{public}s add plugin info failed", bundleName.c_str());
        return ERR_APPEXECFWK_ADD_PLUGIN_INFO_ERROR;
    }
    if (!dataStorage_->SaveStorageBundleInfo(newInfo)) {
        APP_LOGE("save InnerBundleInfo:%{public}s failed", bundleName.c_str());
        return ERR_APPEXECFWK_ADD_PLUGIN_INFO_ERROR;
    }
    bundleInfos_.at(bundleName) = newInfo;
    return ERR_OK;
}

ErrCode BundleDataMgr::RemovePluginInfo(const std::string &bundleName,
    const std::string &pluginBundleName, const int32_t userId)
{
    APP_LOGD("start RemovePluginInfo");
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("%{public}s not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleInfo newInfo = item->second;
    if (!newInfo.RemovePluginBundleInfo(pluginBundleName, userId)) {
        APP_LOGE("%{public}s remove plugin info failed", bundleName.c_str());
        return ERR_APPEXECFWK_REMOVE_PLUGIN_INFO_ERROR;
    }
    if (!dataStorage_->SaveStorageBundleInfo(newInfo)) {
        APP_LOGE("save InnerBundleInfo:%{public}s failed", bundleName.c_str());
        return ERR_APPEXECFWK_REMOVE_PLUGIN_INFO_ERROR;
    }
    bundleInfos_.at(bundleName) = newInfo;
    return ERR_OK;
}

bool BundleDataMgr::GetPluginBundleInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
    const int32_t userId, PluginBundleInfo &pluginBundleInfo)
{
    APP_LOGD("bundleName:%{public}s start GetPluginBundleInfo", hostBundleName.c_str());
    if (hostBundleName.empty() || pluginBundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    return InnerGetPluginBundleInfo(hostBundleName, pluginBundleName, userId, pluginBundleInfo);
}

bool BundleDataMgr::InnerGetPluginBundleInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
    const int32_t userId, PluginBundleInfo &pluginBundleInfo)
{
    auto infoItem = bundleInfos_.find(hostBundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW_NOFUNC("%{public}s GetPluginBundleInfo not found %{public}s", hostBundleName.c_str(),
            pluginBundleName.c_str());
        return false;
    }
    std::unordered_map<std::string, PluginBundleInfo> pluginBundleInfos;
    if (!infoItem->second.GetPluginBundleInfos(userId, pluginBundleInfos)) {
        APP_LOGE("bundleName:%{public}s can not find userId %{public}d", hostBundleName.c_str(), userId);
        return false;
    }
    auto it = pluginBundleInfos.find(pluginBundleName);
    if (it == pluginBundleInfos.end()) {
        APP_LOGE("bundleName:%{public}s can not find plugin info for %{public}s in user(%{public}d)",
            hostBundleName.c_str(), pluginBundleName.c_str(), userId);
        return false;
    }
    pluginBundleInfo = it->second;
    return true;
}

bool BundleDataMgr::FetchPluginBundleInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
    PluginBundleInfo &pluginBundleInfo)
{
    APP_LOGD("bundleName:%{public}s start FetchPluginBundleInfo, plugin:%{public}s",
        hostBundleName.c_str(), pluginBundleName.c_str());
    if (hostBundleName.empty() || pluginBundleName.empty()) {
        APP_LOGW("bundleName is empty");
        return false;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(hostBundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW_NOFUNC("%{public}s FetchPluginBundleInfo not found %{public}s", hostBundleName.c_str(),
            pluginBundleName.c_str());
        return false;
    }
    std::unordered_map<std::string, PluginBundleInfo> pluginInfoMap = infoItem->second.GetAllPluginBundleInfo();
    auto iter = pluginInfoMap.find(pluginBundleName);
    if (iter != pluginInfoMap.end()) {
        pluginBundleInfo = iter->second;
        return true;
    }
    APP_LOGE("bundleName:%{public}s can not find plugin info, plugin:%{public}s",
        hostBundleName.c_str(), pluginBundleName.c_str());
    return false;
}

ErrCode BundleDataMgr::UpdatePluginBundleInfo(const std::string &hostBundleName,
    const PluginBundleInfo &pluginBundleInfo)
{
    APP_LOGD("hostBundleName:%{public}s start UpdatePluginBundleInfo, plugin:%{public}s",
        hostBundleName.c_str(), pluginBundleInfo.pluginBundleName.c_str());
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(hostBundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("%{public}s not exist", hostBundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleInfo newInfo = item->second;
    if (!newInfo.UpdatePluginBundleInfo(pluginBundleInfo)) {
        APP_LOGE("%{public}s update plugin info failed", hostBundleName.c_str());
        return ERR_APPEXECFWK_ADD_PLUGIN_INFO_ERROR;
    }
    if (!dataStorage_->SaveStorageBundleInfo(newInfo)) {
        APP_LOGE("save InnerBundleInfo:%{public}s failed, plugin:%{public}s",
            hostBundleName.c_str(), pluginBundleInfo.pluginBundleName.c_str());
        return ERR_APPEXECFWK_ADD_PLUGIN_INFO_ERROR;
    }
    bundleInfos_.at(hostBundleName) = newInfo;
    return ERR_OK;
}

ErrCode BundleDataMgr::RemovePluginFromUserInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
    const int32_t userId)
{
    APP_LOGD("hostBundleName:%{public}s start RemovePluginFromUserInfo, plugin:%{public}s",
        hostBundleName.c_str(), pluginBundleName.c_str());
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(hostBundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("%{public}s not exist", hostBundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleInfo newInfo = item->second;
    if (!newInfo.RemovePluginFromUserInfo(pluginBundleName, userId)) {
        APP_LOGE("%{public}s reomve plugin info failed", hostBundleName.c_str());
        return ERR_APPEXECFWK_REMOVE_PLUGIN_INFO_ERROR;
    }
    if (!dataStorage_->SaveStorageBundleInfo(newInfo)) {
        APP_LOGE("save InnerBundleInfo:%{public}s failed, plugin:%{public}s",
            hostBundleName.c_str(), pluginBundleName.c_str());
        return ERR_APPEXECFWK_REMOVE_PLUGIN_INFO_ERROR;
    }
    bundleInfos_.at(hostBundleName) = newInfo;
    return ERR_OK;
}

ErrCode BundleDataMgr::GetPluginAbilityInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
    const std::string &pluginModuleName, const std::string &pluginAbilityName, const int32_t userId, AbilityInfo &abilityInfo)
{
    APP_LOGD("bundleName:%{public}s start GetPluginAbilityInfo, plugin:%{public}s, abilityName:%{public}s",
        hostBundleName.c_str(), pluginBundleName.c_str(), pluginAbilityName.c_str());
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(hostBundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("%{public}s not exist", hostBundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    std::unordered_map<std::string, PluginBundleInfo> pluginInfos;
    if (!item->second.GetPluginBundleInfos(userId, pluginInfos)) {
        APP_LOGE("bundleName:%{public}s GetPluginBundleInfos failed, plugin:%{public}s, user: %{public}d",
            hostBundleName.c_str(), pluginBundleName.c_str(), userId);
        return ERR_APPEXECFWK_GET_PLUGIN_INFO_ERROR;
    }
    auto it = pluginInfos.find(pluginBundleName);
    if (it == pluginInfos.end()) {
        APP_LOGE("bundleName: %{public}s can not find plugin: %{public}s",
            hostBundleName.c_str(), pluginBundleName.c_str());
        return ERR_APPEXECFWK_PLUGIN_NOT_FOUND;
    }
    if (!it->second.GetAbilityInfoByName(pluginAbilityName, pluginModuleName, abilityInfo)) {
        APP_LOGE("plugin: %{public}s can not find ability: %{public}s module: %{public}s",
            pluginBundleName.c_str(), pluginAbilityName.c_str(), pluginModuleName.c_str());
        return ERR_APPEXECFWK_PLUGIN_ABILITY_NOT_FOUND;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetPluginHapModuleInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
    const std::string &pluginModuleName, const int32_t userId, HapModuleInfo &hapModuleInfo)
{
    APP_LOGD("bundleName:%{public}s start GetPluginHapModuleInfo, plugin:%{public}s, moduleName:%{public}s",
        hostBundleName.c_str(), pluginBundleName.c_str(), pluginModuleName.c_str());
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("invalid userid :%{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    auto item = bundleInfos_.find(hostBundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("%{public}s not exist", hostBundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    std::unordered_map<std::string, PluginBundleInfo> pluginInfos;
    if (!item->second.GetPluginBundleInfos(requestUserId, pluginInfos)) {
        APP_LOGE("bundleName:%{public}s GetPluginBundleInfos failed, plugin:%{public}s, user: %{public}d",
            hostBundleName.c_str(), pluginBundleName.c_str(), requestUserId);
        return ERR_APPEXECFWK_GET_PLUGIN_INFO_ERROR;
    }
    auto it = pluginInfos.find(pluginBundleName);
    if (it == pluginInfos.end()) {
        APP_LOGE("bundleName: %{public}s can not find plugin: %{public}s",
            hostBundleName.c_str(), pluginBundleName.c_str());
        return ERR_APPEXECFWK_PLUGIN_NOT_FOUND;
    }
    if (!it->second.GetHapModuleInfo(pluginModuleName, hapModuleInfo)) {
        APP_LOGE("plugin: %{public}s can not find module: %{public}s",
            pluginBundleName.c_str(), pluginModuleName.c_str());
        return ERR_APPEXECFWK_PLUGIN_MODULE_NOT_FOUND;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::RegisterPluginEventCallback(const sptr<IBundleEventCallback> pluginEventCallback,
    const std::string callingBundleName)
{
    if (pluginEventCallback == nullptr) {
        APP_LOGW("pluginEventCallback is null");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    std::lock_guard lock(pluginCallbackMutex_);
    if (pluginEventCallback->AsObject() != nullptr) {
        sptr<BundleEventCallbackDeathRecipient> deathRecipient =
            new (std::nothrow) BundleEventCallbackDeathRecipient(callingBundleName);
        if (deathRecipient == nullptr) {
            APP_LOGW("deathRecipient is null");
            return ERR_APPEXECFWK_NULL_PTR;
        }
        pluginEventCallback->AsObject()->AddDeathRecipient(deathRecipient);
        pluginCallbackDeathRecipientMap_[pluginEventCallback->AsObject()] = deathRecipient;
    }

    auto &callbackList = pluginCallbackMap_[callingBundleName];
    if (callbackList.size() >= MAX_PLUGIN_CALLBACK_SIZE) {
        APP_LOGE("plugin callback list size exceeds limit for %{public}s", callingBundleName.c_str());
        return ERR_APPEXECFWK_PLUGIN_CALLBACK_LIST_FULL;
    }
    callbackList.emplace_back(pluginEventCallback);
    APP_LOGI("success");
    return ERR_OK;
}

ErrCode BundleDataMgr::UnregisterPluginEventCallback(const sptr<IBundleEventCallback> pluginEventCallback,
    const std::string &callingBundleName)
{
    if (pluginEventCallback == nullptr) {
        APP_LOGW("pluginEventCallback is null");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    std::lock_guard lock(pluginCallbackMutex_);
    auto remoteObject = pluginEventCallback->AsObject();
    if (remoteObject != nullptr) {
        auto it = pluginCallbackDeathRecipientMap_.find(remoteObject);
        if (it != pluginCallbackDeathRecipientMap_.end()) {
            remoteObject->RemoveDeathRecipient(it->second);
            pluginCallbackDeathRecipientMap_.erase(it);
        }
    }
    auto iter = pluginCallbackMap_.find(callingBundleName);
    if (iter != pluginCallbackMap_.end()) {
        auto &callbackList = iter->second;
        callbackList.erase(std::remove_if(callbackList.begin(), callbackList.end(),
        [&pluginEventCallback](const sptr<IBundleEventCallback> &callback) {
            return callback->AsObject() == pluginEventCallback->AsObject();
        }), callbackList.end());
        if (callbackList.empty()) {
            pluginCallbackMap_.erase(callingBundleName);
        }
    }
    APP_LOGI("success");
    return ERR_OK;
}

void BundleDataMgr::NotifyPluginEventCallback(const EventFwk::CommonEventData &eventData,
    const std::string &bundleName, bool isHsp)
{
    APP_LOGI("begin");
    std::vector<sptr<IBundleEventCallback>> callbackList;
    {
        std::lock_guard lock(pluginCallbackMutex_);
        if (!isHsp) {
            auto iter = pluginCallbackMap_.find(std::string(Constants::FOUNDATION_PROCESS_NAME));
            if (iter != pluginCallbackMap_.end()) {
                for (const auto &callback : iter->second) {
                    callbackList.push_back(callback);
                }
            }
        }
        auto bundleIter = pluginCallbackMap_.find(bundleName);
        if (bundleIter != pluginCallbackMap_.end()) {
            for (const auto &callback : bundleIter->second) {
                callbackList.push_back(callback);
            }
        }
    }
    for (const auto &callback : callbackList) {
        if (callback == nullptr) {
            continue;
        }
        callback->OnReceiveEvent(eventData);
    }
    APP_LOGI("end");
}

ErrCode BundleDataMgr::GetAllDynamicIconInfo(const int32_t userId, std::vector<DynamicIconInfo> &dynamicIconInfos)
{
    APP_LOGI("start userId %{public}d", userId);
    if (userId != Constants::UNSPECIFIED_USERID) {
        if (!HasUserId(userId)) {
            APP_LOGE("userId %{public}d not exist", userId);
            return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
        }
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &item : bundleInfos_) {
        item.second.GetAllDynamicIconInfo(userId, dynamicIconInfos);
    }
    return ERR_OK;
}

void BundleDataMgr::ProcessDynamicIconForOta()
{
    std::map<std::string, std::string> bundleNames;
    {
        // process all old curDynamicIconModule when first ota
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        for (const auto &item : bundleInfos_) {
            if (!item.second.GetCurDynamicIconModule().empty()) {
                bundleNames[item.first] = item.second.GetCurDynamicIconModule();
            }
        }
    }
    if (bundleNames.empty()) {
        return;
    }
    for (const auto &item : bundleNames) {
        UpateCurDynamicIconModule(item.first, item.second);
    }
}

ErrCode BundleDataMgr::GetDynamicIconInfo(const std::string &bundleName,
    std::vector<DynamicIconInfo> &dynamicIconInfos)
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW("bundleName: %{public}s not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    item->second.GetAllDynamicIconInfo(Constants::UNSPECIFIED_USERID, dynamicIconInfos);
    return ERR_OK;
}

std::string BundleDataMgr::GetCurDynamicIconModule(
    const std::string &bundleName, const int32_t userId, const int32_t appIndex)
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        return Constants::EMPTY_STRING;
    }
    return item->second.GetCurDynamicIconModule(userId, appIndex);
}

ErrCode BundleDataMgr::GetTargetShortcutInfo(const std::string &bundleName, const std::string &shortcutId,
    const std::vector<ShortcutInfo> &shortcutInfos, ShortcutInfo &targetShortcutInfo) const
{
    bool isEnabled = true;
    bool isShortcutIdExist = false;
    auto ret = shortcutEnabledStorage_->GetShortcutEnabledStatus(bundleName, shortcutId, isEnabled);
    if (ret != ERR_OK) {
        APP_LOGW("Get isEnabled status failed, shortcut id %{public}s", shortcutId.c_str());
    }
    for (const auto& shortcut : shortcutInfos) {
        if (shortcut.id == shortcutId) {
            if (shortcut.sourceType == Constants::ShortcutSourceType::STATIC_SHORTCUT && !isEnabled) {
                APP_LOGE("shortcut id %{public}s is disabled", shortcutId.c_str());
                return ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL;
            }
            isShortcutIdExist = true;
            targetShortcutInfo = shortcut;
            break;
        }
    }
    if (!isShortcutIdExist) {
        APP_LOGE("shortcut id %{public}s not exist", shortcutId.c_str());
        return ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::SetShortcutVisibleForSelf(const std::string &shortcutId, bool visible)
{
    APP_LOGD("SetShortcutVisibleForSelf begin");
    int32_t uid = IPCSkeleton::GetCallingUid();
    int32_t appIndex = 0;
    std::string bundleName;
    auto ret = GetBundleNameAndIndex(uid, bundleName, appIndex);
    if (ret != ERR_OK) {
        APP_LOGE("get bundleName failed uid %{public}d", uid);
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }
    int32_t userId = GetUserIdByCallingUid();
    std::vector<ShortcutInfo> shortcutInfos;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        auto iter = bundleInfos_.find(bundleName);
        if (iter != bundleInfos_.end()) {
            GetShortcutInfosByInnerBundleInfo(iter->second, shortcutInfos);
        } else {
            APP_LOGE("%{public}s not exist", bundleName.c_str());
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }
    }
    shortcutVisibleStorage_->GetStorageShortcutInfos(bundleName, appIndex, userId, shortcutInfos);
    RemoveInvalidShortcutInfo(shortcutInfos);
    ShortcutInfo targetShortcutInfo;
    ret = GetTargetShortcutInfo(bundleName, shortcutId, shortcutInfos, targetShortcutInfo);
    if (ret != ERR_OK) {
        return ret;
    }
    if (targetShortcutInfo.visible == visible) {
        return ERR_OK;
    }
    targetShortcutInfo.visible = visible;
    if (!shortcutVisibleStorage_->SaveStorageShortcutVisibleInfo(
        bundleName, shortcutId, appIndex, userId, targetShortcutInfo)) {
        APP_LOGE("SaveStorageShortcutVisibleInfo failed");
        return ERR_APPEXECFWK_DB_INSERT_ERROR;
    }
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    commonEventMgr->NotifyShortcutVisibleChanged(bundleName, shortcutId, userId, appIndex, visible);
    return ERR_OK;
}

ErrCode BundleDataMgr::DeleteShortcutVisibleInfo(const std::string &bundleName, int32_t userId, int32_t appIndex)
{
    APP_LOGD(
        "DeleteShortcutVisibleInfo by remove cloneApp, bundleName:%{public}s, userId:%{public}d, appIndex:%{public}d",
        bundleName.c_str(), userId, appIndex);
    if (!shortcutVisibleStorage_->DeleteShortcutVisibleInfo(bundleName, userId, appIndex)) {
        return ERR_APPEXECFWK_DB_DELETE_ERROR;
    }
    return ERR_OK;
}

bool BundleDataMgr::GreatOrEqualTargetAPIVersion(const int32_t platformVersion, const int32_t minorVersion, const int32_t patchVersion)
{
    if (platformVersion > ServiceConstants::API_VERSION_MAX || platformVersion < 1) {
        APP_LOGE("GreatOrEqualTargetAPIVersion Error, platformVersion is invalid: %{public}d", platformVersion);
        return false;
    }
    if (minorVersion > ServiceConstants::API_VERSION_MAX || minorVersion < 0) {
        APP_LOGE("GreatOrEqualTargetAPIVersion Error, minorVersion is invalid: %{public}d", minorVersion);
        return false;
    }
    if (patchVersion > ServiceConstants::API_VERSION_MAX || patchVersion < 0) {
        APP_LOGE("GreatOrEqualTargetAPIVersion Error, patchVersion is invalid: %{public}d", patchVersion);
        return false;
    }

    BundleInfo bundleInfo;
    auto ret = GetBundleInfoForSelf(static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_DEFAULT), bundleInfo);
    if (ret != ERR_OK) {
        APP_LOGE("GreatOrEqualTargetAPIVersion, GetBundleInfoForSelf fail");
        return false;
    }

    APP_LOGD("BundleDataMgr::GreatOrEqualTargetAPIVersion, name: %{public}s, major: %{public}d, minor: %{public}d, patch: %{public}d",
        bundleInfo.name.c_str(), (bundleInfo.targetVersion % ServiceConstants::API_VERSION_MOD),
        bundleInfo.targetMinorApiVersion, bundleInfo.targetPatchApiVersion);
    if (static_cast<uint32_t>(platformVersion) != (bundleInfo.targetVersion % ServiceConstants::API_VERSION_MOD)) {
        return static_cast<uint32_t>(platformVersion) < (bundleInfo.targetVersion % ServiceConstants::API_VERSION_MOD);
    }

    if (minorVersion != bundleInfo.targetMinorApiVersion) {
        return minorVersion < bundleInfo.targetMinorApiVersion;
    }
    return patchVersion <= bundleInfo.targetPatchApiVersion;
}

std::string BundleDataMgr::GenerateUuid() const
{
    auto currentTime = std::chrono::system_clock::now();
    auto timestampNanoseconds =
        std::chrono::duration_cast<std::chrono::nanoseconds>(currentTime.time_since_epoch()).count();

    // convert nanosecond timestamps to string
    std::string timeStr = std::to_string(timestampNanoseconds);

    char deviceId[UUID_LENGTH_MAX] = { 0 };
    auto ret = GetDevUdid(deviceId, UUID_LENGTH_MAX);
    std::string deviceUdid;
    if (ret != 0) {
        APP_LOGW("GetDevUdid failed");
    } else {
        deviceUdid = std::string{ deviceId };
    }

    std::string message = timeStr + deviceUdid;
    std::string uuid = OHOS::Security::Verify::GenerateUuidByKey(message);
    return uuid;
}

std::string BundleDataMgr::GenerateUuidByKey(const std::string &key) const
{
    char deviceId[UUID_LENGTH_MAX] = { 0 };
    auto ret = GetDevUdid(deviceId, UUID_LENGTH_MAX);
    std::string deviceUdid;
    if (ret != 0) {
        APP_LOGW("GetDevUdid failed");
    } else {
        deviceUdid = std::string{ deviceId };
    }

    std::string message = key + deviceUdid;
    return OHOS::Security::Verify::GenerateUuidByKey(message);
}

void BundleDataMgr::ProcessEmptyOdid()
{
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (auto &item : bundleInfos_) {
        std::string developerId;
        std::string odid;
        item.second.GetDeveloperidAndOdid(developerId, odid);
        if (!developerId.empty() && odid.empty()) {
            std::string newOdid = GenerateOdidNoLock(developerId);
            item.second.UpdateOdid(developerId, newOdid);
            if (!dataStorage_->SaveStorageBundleInfo(item.second)) {
                APP_LOGE_NOFUNC("ProcessEmptyOdid save %{public}s failed", item.first.c_str());
            }
            APP_LOGI_NOFUNC("ProcessEmptyOdid for %{public}s, odid:%{private}s",
                item.first.c_str(), newOdid.c_str());
        }
    }
}

void BundleDataMgr::FilterShortcutJson(nlohmann::json &jsonResult)
{
    if (!jsonResult.is_array()) {
        APP_LOGE("Invalid JSON format: expected array");
        return;
    }
    size_t originalSize = jsonResult.size();
    for (auto it = jsonResult.begin(); it != jsonResult.end();) {
        if (!it->contains(BUNDLE_NAME) || !it->at(BUNDLE_NAME).is_string()) {
            it = jsonResult.erase(it);
            continue;
        }
        if (!it->contains(SHORTCUT_ID) || !it->at(SHORTCUT_ID).is_string()) {
            it = jsonResult.erase(it);
            continue;
        }
        if (!it->contains(APP_INDEX) || !it->at(APP_INDEX).is_number()) {
            it = jsonResult.erase(it);
            continue;
        }
        if (!it->contains(USER_ID) || !it->at(USER_ID).is_number()) {
            it = jsonResult.erase(it);
            continue;
        }
        int32_t userId = (*it)[USER_ID].get<int>();
        if (userId != Constants::START_USERID) {
            std::string bundleName = (*it)[BUNDLE_NAME].get<std::string>();
            int32_t appIndex = (*it)[APP_INDEX].get<int>();
            APP_LOGW("userId %{public}d is not supported for clone %{public}s %{public}d",
                userId, bundleName.c_str(), appIndex);
            it = jsonResult.erase(it);
            continue;
        }
        ++it;
    }
    size_t dropped = originalSize - jsonResult.size();
    if (dropped > 0) {
        APP_LOGW_NOFUNC("FilterShortcutJson dropped %{public}zu entries (of %{public}zu)",
            dropped, originalSize);
    }
}

void BundleDataMgr::UpdateShortcutInfos(const std::string &bundleName)
{
    APP_LOGD("UpdateShortcutInfos begin");
    std::vector<ShortcutInfo> shortcutInfos;
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        auto iter = bundleInfos_.find(bundleName);
        if (iter != bundleInfos_.end()) {
            GetShortcutInfosByInnerBundleInfo(iter->second, shortcutInfos);
        } else {
            APP_LOGE("%{public}s not exist", bundleName.c_str());
            return;
        }
    }
    if (shortcutInfos.empty()) {
        shortcutEnabledStorage_->DeleteShortcutEnabledInfo(bundleName);
        return;
    } else {
        shortcutStorage_->UpdateDesktopShortcutInfo(bundleName, shortcutInfos);
        shortcutEnabledStorage_->UpdateShortcutEnabledInfo(bundleName, shortcutInfos);
    }
}

ErrCode BundleDataMgr::GetAllShortcutInfoForSelf(std::vector<ShortcutInfo> &shortcutInfos)
{
    APP_LOGD("GetAllShortcutInfoForSelf begin");
    int32_t uid = IPCSkeleton::GetCallingUid();
    int32_t appIndex = 0;
    std::string bundleName;
    auto ret = GetBundleNameAndIndex(uid, bundleName, appIndex);
    if (ret != ERR_OK) {
        APP_LOGE("get inner bundle info failed");
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }
    int32_t userId = GetUserIdByCallingUid();
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        auto iter = bundleInfos_.find(bundleName);
        if (iter != bundleInfos_.end()) {
            GetShortcutInfosByInnerBundleInfo(iter->second, shortcutInfos);
        } else {
            APP_LOGE("%{public}s not exist", bundleName.c_str());
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }
    }
    for (auto &info : shortcutInfos) {
        info.appIndex = appIndex;
    }

    shortcutVisibleStorage_->GetStorageShortcutInfos(bundleName, appIndex, userId, shortcutInfos);
    RemoveInvalidShortcutInfo(shortcutInfos);
    shortcutEnabledStorage_->FilterShortcutInfosEnabled(bundleName, shortcutInfos);
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAlternateIcons(std::vector<AlternateIconInfo> &alternateIcons)
{
    APP_LOGD("GetAlternateIcons begin");
    int32_t uid = IPCSkeleton::GetCallingUid();
    int32_t appIndex = 0;
    std::string bundleName;
    auto ret = GetBundleNameAndIndex(uid, bundleName, appIndex);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("GetAlternateIcons get bundle name failed");
        return ERR_EXT_RESOURCE_MANAGER_GET_ALTERNATE_ICONS_FAILED;
    }
    if (appIndex != Constants::INITIAL_APP_INDEX) {
        APP_LOGE_NOFUNC("GetAlternateIcons clone app is not supported");
        return ERR_EXT_RESOURCE_MANAGER_GET_ALTERNATE_ICONS_FAILED;
    }
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        auto iter = bundleInfos_.find(bundleName);
        if (iter == bundleInfos_.end()) {
            APP_LOGE_NOFUNC("GetAlternateIcons %{public}s not exist", bundleName.c_str());
            return ERR_EXT_RESOURCE_MANAGER_GET_ALTERNATE_ICONS_FAILED;
        }
        int32_t userId = uid / Constants::BASE_USER_RANGE;
        std::string curAlternateIconName = iter->second.GetCurAlternateIcon(userId);
        auto appInfo = iter->second.GetBaseApplicationInfo();
        for (const auto &icon : appInfo.alternateIcons) {
            AlternateIconInfo info;
            info.alternateIconName = icon.name;
            info.iconId = icon.iconId;
            if (icon.name == curAlternateIconName) {
                info.enabled = true;
            }
            alternateIcons.push_back(info);
        }
    }
    APP_LOGD("GetAlternateIcons end size:%{public}zu", alternateIcons.size());
    return ERR_OK;
}

ErrCode BundleDataMgr::CheckShortcutIdsUnique(const InnerBundleInfo &innerBundleInfo, const int32_t userId,
    const std::vector<ShortcutInfo> &shortcutInfos, std::vector<std::string> &ids) const
{
    std::unordered_set<std::string> staticShortcutIds;
    {
        std::vector<ShortcutInfo> staticShortcutInfos;
        GetShortcutInfosByInnerBundleInfo(innerBundleInfo, staticShortcutInfos);
        staticShortcutIds.reserve(staticShortcutInfos.size());
        for (const auto &shortcutInfo : staticShortcutInfos) {
            staticShortcutIds.insert(shortcutInfo.id);
        }
    }
    for (const auto &shortcut : shortcutInfos) {
        if (staticShortcutIds.count(shortcut.id) > 0) {
            APP_LOGE("Shortcut ID:%{public}s conflicts with static shortcut ids", shortcut.id.c_str());
            return ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL;
        }
    }

    std::unordered_set<std::string> storageShortcutIds;
    {
        std::vector<ShortcutInfo> storageShortcutInfos;
        shortcutVisibleStorage_->GetStorageShortcutInfos(
            shortcutInfos.begin()->bundleName, shortcutInfos.begin()->appIndex, userId, storageShortcutInfos, true);
        storageShortcutIds.reserve(storageShortcutInfos.size());
        for (const auto &shortcutInfo : storageShortcutInfos) {
            storageShortcutIds.insert(shortcutInfo.id);
        }
    }
    for (const auto &shortcut : shortcutInfos) {
        if (storageShortcutIds.count(shortcut.id) > 0) {
            APP_LOGE("Shortcut ID:%{public}s already exists in the database", shortcut.id.c_str());
            return ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL;
        }
        ids.emplace_back(shortcut.id);
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::CheckModuleNameAndAbilityName(const std::vector<ShortcutInfo>& shortcutInfos,
    const InnerBundleInfo &innerBundleInfo) const
{
    std::unordered_set<std::string> processedModules;
    std::set<std::pair<std::string, std::string>> processedAbilities;
    for (const auto &info : shortcutInfos) {
        if (processedModules.insert(info.moduleName).second) {
            if (!innerBundleInfo.GetInnerModuleInfoByModuleName(info.moduleName)) {
                APP_LOGE("moduleName:%{public}s is not found", info.moduleName.c_str());
                return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
            }
        }

        if (!info.hostAbility.empty() && processedAbilities.emplace(info.moduleName, info.hostAbility).second) {
            if (!innerBundleInfo.isAbilityNameExist(info.moduleName, info.hostAbility)) {
                APP_LOGE("abilityName:%{public}s is not found", info.hostAbility.c_str());
                return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
            }
        }
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::AddDynamicShortcutInfos(const std::vector<ShortcutInfo> &shortcutInfos, int32_t userId)
{
    APP_LOGD("AddDynamicShortcutInfos begin");
    if (!HasUserId(userId)) {
        APP_LOGW("input invalid userId, userId:%{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (shortcutInfos.empty()) {
        APP_LOGE("shortcutInfos is empty");
        return ERR_BUNDLE_MANAGER_INVALID_PARAMETER;
    }
    std::string bundleName = shortcutInfos.begin()->bundleName;
    int32_t appIndex = shortcutInfos.begin()->appIndex;
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;
    ErrCode ret = GetInnerBundleInfoWithFlagsV9(bundleName,
    BundleFlag::GET_BUNDLE_DEFAULT, innerBundleInfo, userId, appIndex);
    if (ret != ERR_OK) {
        APP_LOGD("GetInnerBundleInfoWithFlagsV9 failed, bundleName:%{public}s, userId:%{public}d",
            bundleName.c_str(), userId);
        return ret;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by AddDynamicShortcutInfos is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ret = CheckModuleNameAndAbilityName(shortcutInfos, *innerBundleInfo);
    if (ret != ERR_OK) {
        APP_LOGE("CheckModuleNameAndAbilityName failed");
        return ret;
    }
    std::vector<std::string> ids;
    ret = CheckShortcutIdsUnique(*innerBundleInfo, userId, shortcutInfos, ids);
    if (ret != ERR_OK) {
        APP_LOGE("CheckShortcutIdsUnique failed");
        return ret;
    }

    if (!shortcutVisibleStorage_->AddDynamicShortcutInfos(shortcutInfos, userId)) {
        APP_LOGE("rdb AddDynamicShortcutInfos failed");
        return ERR_APPEXECFWK_DB_BATCH_INSERT_ERROR;
    }
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    commonEventMgr->NotifyDynamicShortcutChanged(
        bundleName, ids, userId, appIndex, SHORTCUT_OPERATION_CREATE);
    EventReport::SendDynamicShortcutEvent(
        bundleName, userId, ids, SHORTCUT_OPERATION_CREATE, appIndex, IPCSkeleton::GetCallingUid());
    return ERR_OK;
}

ErrCode BundleDataMgr::DeleteDynamicShortcutInfos(const std::string &bundleName, const int32_t appIndex, int32_t userId,
    const std::vector<std::string> &ids)
{
    APP_LOGD("DeleteDynamicShortcutInfos begin");
    if (!HasUserId(userId)) {
        APP_LOGW("input invalid userId, userId:%{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    bool isEnabled = false;
    ErrCode ret = IsApplicationEnabled(bundleName, appIndex, isEnabled, userId);
    if (ret != ERR_OK) {
        APP_LOGE("IsApplicationEnabled failed");
        return ret;
    }
    if (!isEnabled) {
        APP_LOGE("application is disabled");
        return ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
    }

    if (!ids.empty()) {
        std::vector<ShortcutInfo> dynamicShortcutInfos;
        shortcutVisibleStorage_->GetStorageShortcutInfos(bundleName, appIndex, userId, dynamicShortcutInfos, true);
        std::unordered_set<std::string> dynamicShortcutIds;
        if (dynamicShortcutInfos.empty()) {
            APP_LOGE("no specified dynamic shortcutInfos in the database");
            return ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL;
        }
        dynamicShortcutIds.reserve(dynamicShortcutInfos.size());
        for (const auto &shortcutInfo : dynamicShortcutInfos) {
            dynamicShortcutIds.insert(shortcutInfo.id);
        }
        for (const auto &id : ids) {
            if (dynamicShortcutIds.find(id) == dynamicShortcutIds.end()) {
                APP_LOGE("shortcut id %{public}s not exists in the database", id.c_str());
                return ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL;
            }
        }
    }
    if (!shortcutVisibleStorage_->DeleteDynamicShortcutInfos(bundleName, appIndex, userId, ids)) {
        APP_LOGE("delete dynamic shortcutInfos failed");
        return ERR_APPEXECFWK_DB_DELETE_ERROR;
    }
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    commonEventMgr->NotifyDynamicShortcutChanged(bundleName, ids, userId, appIndex, SHORTCUT_OPERATION_DELETE);
    EventReport::SendDynamicShortcutEvent(
        bundleName, userId, ids, SHORTCUT_OPERATION_DELETE, appIndex, IPCSkeleton::GetCallingUid());
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAllCloneAppIndexesAndUidsByInnerBundleInfo(const int32_t userId,
    std::unordered_map<std::string, std::vector<std::pair<int32_t, int32_t>>> &cloneInfos) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        std::string bundleName = item.second.GetBundleName();
        if (bundleName.empty()) {
            continue;
        }
        std::vector<int32_t> allAppIndexes = {0};
        std::vector<int32_t> cloneAppIndexes = GetCloneAppIndexesByInnerBundleInfo(info, userId);
        allAppIndexes.insert(allAppIndexes.end(), cloneAppIndexes.begin(), cloneAppIndexes.end());
        for (int32_t appIndex: allAppIndexes) {
            int32_t uid = info.GetUid(userId, appIndex);
            cloneInfos[bundleName].push_back({appIndex, uid});
        }
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::SetShortcutsEnabled(const std::vector<ShortcutInfo> &shortcutInfos, bool isEnabled,
    std::map<std::string, std::vector<std::string>> &invalidShortcuts)
{
    APP_LOGD("SetShortcutsEnabled begin");
    std::string bundleName;
    std::string shortcutId;
    std::vector<ShortcutInfo> shortcutInfosInBundle;
    std::vector<ShortcutInfo> validShortcutInfos;
    bool isShortcutIdExist = false;
    for (const auto& shortcutinfo : shortcutInfos) {
        bundleName = shortcutinfo.bundleName;
        shortcutId = shortcutinfo.id;
        shortcutInfosInBundle.clear();
        {
            std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
            auto iter = bundleInfos_.find(bundleName);
            if (iter != bundleInfos_.end()) {
                GetShortcutInfosByInnerBundleInfo(iter->second, shortcutInfosInBundle);
            } else {
                APP_LOGE("%{public}s not exist", bundleName.c_str());
                return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
            }
        }
        isShortcutIdExist = false;
        for (const auto& shortcutInBundle : shortcutInfosInBundle) {
            if (shortcutInBundle.id == shortcutId) {
                isShortcutIdExist = true;
                break;
            }
        }
        if (!isShortcutIdExist) {
            APP_LOGE("shortcut id %{public}s not exist", shortcutId.c_str());
            invalidShortcuts[bundleName].push_back(shortcutId);
            continue;
        }
        validShortcutInfos.push_back(shortcutinfo);
    }

    if (!validShortcutInfos.empty()) {
        if (!(shortcutEnabledStorage_->SaveStorageShortcutEnabledInfos(validShortcutInfos, isEnabled))) {
            APP_LOGE("SaveStorageShortcutEnabledInfos failed");
            return ERR_APPEXECFWK_DB_INSERT_ERROR;
        }
        std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
        commonEventMgr->NotifyShortcutsEnabledChanged(validShortcutInfos, isEnabled);
    }
    if (!invalidShortcuts.empty()) {
        return ERR_SHORTCUT_MANAGER_SHORTCUT_ID_ILLEGAL;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::DeleteShortcutEnabledInfo(const std::string &bundleName)
{
    APP_LOGD("DeleteShortcutEnabledInfo by remove App, bundleName:%{public}s", bundleName.c_str());
    if (!shortcutEnabledStorage_->DeleteShortcutEnabledInfo(bundleName)) {
        return ERR_APPEXECFWK_DB_DELETE_ERROR;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::DeleteBundleStateByUserId(const std::string &bundleName, int32_t userId)
{
    APP_LOGD("DeleteBundleStateByUserId, bundleName:%{public}s, userId:%{public}d", bundleName.c_str(), userId);
    if (bundleStateStorage_ == nullptr) {
        APP_LOGE("bundleStateStorage is null");
        return ERR_APPEXECFWK_NULL_PTR;
    }

    if (!bundleStateStorage_->DeleteBundleState(bundleName, userId)) {
        APP_LOGW("DeleteBundleState failed, -n %{public}s -u %{public}d",
            bundleName.c_str(), userId);
        return ERR_APPEXECFWK_DB_DELETE_ERROR;
    }

    return ERR_OK;
}

ErrCode BundleDataMgr::GetPluginInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
    const int32_t userId, PluginBundleInfo &pluginBundleInfo)
{
    APP_LOGD("start GetPluginInfo -n %{public}s -u %{public}d", hostBundleName.c_str(), userId);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("invalid userid :%{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(hostBundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("-n %{public}s does not exist", hostBundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &innerBundleInfo = item->second;
    int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
    if (responseUserId == Constants::INVALID_USERID) {
        APP_LOGE("-n %{public}s is not installed in user %{public}d or 0", hostBundleName.c_str(), userId);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    std::unordered_map<std::string, PluginBundleInfo> pluginInfoMap = innerBundleInfo.GetAllPluginBundleInfo();
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    innerBundleInfo.GetInnerBundleUserInfo(responseUserId, innerBundleUserInfoPtr);
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetPluginInfo is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if ((pluginInfoMap.find(pluginBundleName) == pluginInfoMap.end()) ||
        (innerBundleUserInfoPtr->installedPluginSet.find(pluginBundleName) ==
        innerBundleUserInfoPtr->installedPluginSet.end())) {
        APP_LOGE("-p %{public}s -u %{public}d not exist", pluginBundleName.c_str(), userId);
        return ERR_APPEXECFWK_PLUGIN_NOT_FOUND;
    }
    pluginBundleInfo = pluginInfoMap.at(pluginBundleName);
    return ERR_OK;
}

bool BundleDataMgr::SetBundleUserInfoRemovable(const std::string bundleName, int32_t userId, bool removable)
{
    APP_LOGD("SetBundleUserInfoRemovable: %{public}s", bundleName.c_str());
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto infoItem = bundleInfos_.find(bundleName);
    if (infoItem == bundleInfos_.end()) {
        APP_LOGW("%{public}s bundle info not exist", bundleName.c_str());
        return false;
    }
    auto& info = bundleInfos_.at(bundleName);
    InnerBundleUserInfo userInfo;
    if (!info.GetInnerBundleUserInfo(userId, userInfo)) {
        LOG_W(BMS_TAG_DEFAULT, "-n %{public}s is not installed at -u %{public}d", bundleName.c_str(), userId);
        return false;
    }
    if (userInfo.isRemovable == removable) {
        APP_LOGI("-n %{public}s -u %{public}d no need to change", bundleName.c_str(), userId);
        return true;
    }
    userInfo.isRemovable = removable;
    info.AddInnerBundleUserInfo(userInfo);
    info.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    if (!dataStorage_->SaveStorageBundleInfo(info)) {
        APP_LOGW("update storage failed bundle:%{public}s", bundleName.c_str());
        return false;
    }
    return true;
}

ErrCode BundleDataMgr::GetTestRunner(const std::string &bundleName, const std::string &moduleName,
    ModuleTestRunner &testRunner)
{
    APP_LOGD("start GetTestRunner -n %{public}s -m %{public}s", bundleName.c_str(), moduleName.c_str());
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("-n %{public}s does not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    auto moduleInfo = item->second.GetInnerModuleInfoByModuleName(moduleName);
    if (!moduleInfo) {
        APP_LOGE("-m %{public}s is not found", moduleName.c_str());
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    BundleParser bundleParser;
    return bundleParser.ParseTestRunner(moduleInfo->hapPath, testRunner);
}
ErrCode BundleDataMgr::ImplicitQueryAbilityInfosWithDefault(const Want &want, int32_t flags, int32_t userId,
    std::vector<AbilityInfo> &abilityInfos, AbilityInfo &defaultAbilityInfo, bool &findDefaultApp)
{
    (void)ImplicitQueryAbilityInfos(want, flags, userId, abilityInfos);
    ImplicitQueryCloneAbilityInfos(want, flags, userId, abilityInfos);
    if(abilityInfos.empty()) {
        return ERR_BUNDLE_MANAGER_ABILITY_INFO_NOT_FOUND;
    }
#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
    std::string identity = IPCSkeleton::ResetCallingIdentity();
    std::vector<AbilityInfo> defaultAbilityInfos;
    std::vector<AbilityInfo> backupAbilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    if (DefaultAppMgr::GetInstance().GetDefaultApplication(want, userId, defaultAbilityInfos, extensionInfos)) {
        if (!defaultAbilityInfos.empty()) {
            APP_LOGI("find default ability");
            findDefaultApp = true;
            defaultAbilityInfo = defaultAbilityInfos[0];
            IPCSkeleton::SetCallingIdentity(identity);
            return ERR_OK;
        }
    }
    if (DefaultAppMgr::GetInstance().GetDefaultApplication(want, userId, backupAbilityInfos, extensionInfos, true)) {
        if (!backupAbilityInfos.empty()) {
            APP_LOGI("find backup default ability");
            findDefaultApp = true;
            defaultAbilityInfo = backupAbilityInfos[0];
            IPCSkeleton::SetCallingIdentity(identity);
            return ERR_OK;
        }
    }
    IPCSkeleton::SetCallingIdentity(identity);
#endif
    return ERR_OK;
}

void BundleDataMgr::AddInstallingBundleName(const std::string &bundleName, const int32_t userId)
{
    std::unique_lock<std::shared_mutex> lock(installingBundleNamesMutex_);
    installingBundleNames_[bundleName].insert(userId);
}

void BundleDataMgr::DeleteInstallingBundleName(const std::string &bundleName, const int32_t userId)
{
    std::unique_lock<std::shared_mutex> lock(installingBundleNamesMutex_);
    auto item = installingBundleNames_.find(bundleName);
    if (item == installingBundleNames_.end()) {
        return;
    }
    item->second.erase(userId);
    if (item->second.empty()) {
        installingBundleNames_.erase(bundleName);
    }
}

void BundleDataMgr::GetBundleInstallStatus(const std::string &bundleName, const int32_t userId,
    BundleInstallStatus &bundleInstallStatus)
{
    {
        std::shared_lock<std::shared_mutex> lock(installingBundleNamesMutex_);
        auto item = installingBundleNames_.find(bundleName);
        if (item != installingBundleNames_.end()) {
            if ((item->second.find(userId) != item->second.end()) ||
                (item->second.find(Constants::DEFAULT_USERID) != item->second.end()) ||
                (item->second.find(Constants::U1) != item->second.end())) {
                APP_LOGI("-n %{public}s -u %{public}d is installing", bundleName.c_str(), userId);
                bundleInstallStatus = BundleInstallStatus::BUNDLE_INSTALLING;
                return;
            }
        }
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        bundleInstallStatus = BundleInstallStatus::BUNDLE_NOT_EXIST;
        return;
    }
    int32_t responseUserId = item->second.GetResponseUserId(userId);
    if (responseUserId == Constants::INVALID_USERID) {
        APP_LOGW("-n %{public}s not exist in -u %{public}d", bundleName.c_str(), userId);
        bundleInstallStatus = BundleInstallStatus::BUNDLE_NOT_EXIST;
        return;
    }
    APP_LOGD("-n %{public}s -u %{public}d exist, bundle installed", bundleName.c_str(), responseUserId);
    bundleInstallStatus = BundleInstallStatus::BUNDLE_INSTALLED;
}

ErrCode BundleDataMgr::GetPluginBundlePathForSelf(const std::string &pluginBundleName, std::string &codePath)
{
    int32_t uid = IPCSkeleton::GetCallingUid();
    int32_t appIndex = 0;
    std::string bundleName;
    ErrCode ret = GetBundleNameAndIndex(uid, bundleName, appIndex);
    if (ret != ERR_OK) {
        APP_LOGW("uid: %{public}d invalid!", uid);
        return ret;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    const InnerBundleInfo* innerBundleInfo = nullptr;
    if (GetInnerBundleInfoNoLock(bundleName, uid, appIndex, innerBundleInfo) != ERR_OK) {
        APP_LOGE("get innerBundleInfo by uid :%{public}d failed", uid);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    if (!innerBundleInfo) {
        LOG_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetPluginBundlePathForSelf is null.");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    int32_t userId = GetUserIdByCallingUid();
    std::unordered_map<std::string, PluginBundleInfo> pluginBundleInfos;
    if (!innerBundleInfo->GetPluginBundleInfos(userId, pluginBundleInfos)) {
        APP_LOGE("pluginBundleName:%{public}s can not find pluginBundleInfo", pluginBundleName.c_str());
        return ERR_APPEXECFWK_GET_PLUGIN_INFO_ERROR;
    }
    auto it = pluginBundleInfos.find(pluginBundleName);
    if (it == pluginBundleInfos.end()) {
        APP_LOGE("can not find plugin info for %{public}s in user(%{public}d)", pluginBundleName.c_str(), userId);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    codePath = it->second.codePath;
    return ERR_OK;
}

ErrCode BundleDataMgr::AtomicProcessWithBundleInfo(const std::string &bundleName,
    const std::function<ErrCode(InnerBundleInfo&)>& callback)
{
    APP_LOGD("start to query innerBundleInfo");
    std::unique_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleInfo innerBundleInfo = item->second;
    ErrCode res = callback(innerBundleInfo);
    if (res != ERR_OK) {
        return res;
    }
    if (!dataStorage_->SaveStorageBundleInfo(innerBundleInfo)) {
        APP_LOGE("update storage failed bundle:%{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_UPDATE_BUNDLE_ERROR;
    }
    bundleInfos_.at(bundleName) = innerBundleInfo;
    return ERR_OK;
}

void BundleDataMgr::GetProfileDataList(ProfileType profileType, int32_t requestUserId,
    std::vector<BundleProfileData> &profileDataList) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        std::string bundleName = info.GetBundleName();
        if (info.GetApplicationBundleType() == BundleType::SHARED ||
            info.GetApplicationBundleType() == BundleType::SKILL) {
            APP_LOGD("app %{public}s is cross-app shared bundle or skill bundle, ignore", bundleName.c_str());
            continue;
        }
        int32_t responseUserId = info.GetResponseUserId(requestUserId);
        if (responseUserId == Constants::INVALID_USERID) {
            APP_LOGD("bundle %{public}s is not installed in user %{public}d", bundleName.c_str(), requestUserId);
            continue;
        }
        bool isEnabled = false;
        if (info.GetApplicationEnabledV9(responseUserId, isEnabled) != ERR_OK) {
            APP_LOGD("get application enabled failed, bundle: %{public}s", bundleName.c_str());
            continue;
        }
        if (!isEnabled) {
            APP_LOGD("bundle: %{public}s is disabled", bundleName.c_str());
            continue;
        }
        auto moduleInfo = info.GetInnerModuleInfoForEntry();
        if (!moduleInfo) {
            APP_LOGE("bundle %{public}s has no entry", bundleName.c_str());
            continue;
        }
        std::string profilePath = GetProfilePath(profileType, *moduleInfo);
        if (profilePath.empty()) {
            APP_LOGD("bundle: %{public}s profile: %{public}d not config", bundleName.c_str(), profileType);
            continue;
        }
        BundleProfileData bundleProfileData;
        bundleProfileData.bundleName = bundleName;
        bundleProfileData.moduleName = moduleInfo->moduleName;
        bundleProfileData.hapPath = moduleInfo->hapPath;
        bundleProfileData.profilePath = std::move(profilePath);
        profileDataList.emplace_back(std::move(bundleProfileData));
    }
}

ErrCode BundleDataMgr::GetAllJsonProfile(ProfileType profileType, int32_t userId,
    std::vector<JsonProfileInfo> &profileInfos) const
{
    APP_LOGD("start GetAllJsonProfile");
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("invalid userid :%{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (std::find(PROFILE_TYPES.begin(), PROFILE_TYPES.end(), profileType) == PROFILE_TYPES.end()) {
        APP_LOGE("profileType: %{public}d is invalid", profileType);
        return ERR_BUNDLE_MANAGER_PROFILE_NOT_EXIST;
    }
    std::vector<BundleProfileData> profileDataList;
    GetProfileDataList(profileType, requestUserId, profileDataList);
    if (profileDataList.empty()) {
        APP_LOGD("no bundle config profile: %{public}d", profileType);
        return ERR_OK;
    }
    profileInfos.reserve(profileDataList.size());
    size_t totalProfileSize = 0;
    size_t totalBudget = GetMaxProfileJsonSize();
    for (const auto &data : profileDataList) {
        std::string profile;
        if (GetJsonProfileByExtractor(data.hapPath, data.profilePath, profile,
            GetMaxProfileJsonSize()) != ERR_OK) {
            APP_LOGW("get json string from %{public}s failed -n %{public}s", data.profilePath.c_str(),
                data.bundleName.c_str());
            continue;
        }
        if ((totalBudget > 0) && (totalProfileSize + profile.size() > totalBudget)) {
            APP_LOGW("total profile size exceed budget %{public}zu, skip bundle %{public}s, size %{public}zu",
                totalBudget, data.bundleName.c_str(), profile.size());
            continue;
        }
        totalProfileSize += profile.size();
        JsonProfileInfo profileInfo;
        profileInfo.profileType = profileType;
        profileInfo.bundleName = data.bundleName;
        profileInfo.moduleName = data.moduleName;
        profileInfo.profile = std::move(profile);
        profileInfos.emplace_back(std::move(profileInfo));
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetPluginExtensionInfo(
    const std::string &hostBundleName, const Want &want, const int32_t userId, ExtensionAbilityInfo &extensionInfo)
{
    std::string pluginBundleName = want.GetElement().GetBundleName();
    std::string pluginAbilityName = want.GetElement().GetAbilityName();
    std::string pluginModuleName = want.GetElement().GetModuleName();
    APP_LOGD("bundleName:%{public}s start GetPluginAbilityInfo, plugin:%{public}s, abilityName:%{public}s",
        hostBundleName.c_str(), pluginBundleName.c_str(), pluginAbilityName.c_str());
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(hostBundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("%{public}s not exist", hostBundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    PluginBundleInfo pluginInfo;
    if (!item->second.GetPluginBundleInfoByName(userId, pluginBundleName, pluginInfo)) {
        APP_LOGE("bundleName: %{public}s can not find plugin: %{public}s",
            hostBundleName.c_str(), pluginBundleName.c_str());
        return ERR_APPEXECFWK_PLUGIN_NOT_FOUND;
    }
    if (!pluginInfo.GetExtensionInfoByName(pluginAbilityName, pluginModuleName, extensionInfo)) {
        APP_LOGE("plugin: %{public}s can not find ability: %{public}s module: %{public}s",
            pluginBundleName.c_str(), pluginAbilityName.c_str(), pluginModuleName.c_str());
        return ERR_APPEXECFWK_PLUGIN_ABILITY_NOT_FOUND;
    }
    const InnerBundleUserInfo *innerBundleUserInfoPtr = nullptr;
    if (!item->second.GetInnerBundleUserInfo(userId, innerBundleUserInfoPtr)) {
        APP_LOGE("can not find bundleUserInfo in userId: %{public}d, bundleName:%{public}s",
            userId, hostBundleName.c_str());
        return ERR_APPEXECFWK_USER_NOT_EXIST;
    }
    if (!innerBundleUserInfoPtr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "The InnerBundleInfo obtained by GetPluginExtensionInfo is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    extensionInfo.applicationInfo.uid = innerBundleUserInfoPtr->uid;
    extensionInfo.applicationInfo.appUid = innerBundleUserInfoPtr->appUid;
    return ERR_OK;
}

bool BundleDataMgr::CheckDeveloperIdSameWithDataGroupIds(const std::unordered_set<std::string> &dataGroupIds,
    const std::string &targetDeveloperId, int32_t userId) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &item : bundleInfos_) {
        const auto &dataGroupInfos = item.second.GetDataGroupInfos();
        for (const auto &dataGroupId: dataGroupIds) {
            auto dataGroupInfosIter = dataGroupInfos.find(dataGroupId);
            if (dataGroupInfosIter == dataGroupInfos.end()) {
                continue;
            }
            auto dataInUserIter = std::find_if(std::begin(dataGroupInfosIter->second),
                std::end(dataGroupInfosIter->second),
                [userId](const DataGroupInfo &info) { return info.userId == userId; });
            if (dataInUserIter != std::end(dataGroupInfosIter->second)) {
                std::string developerId = item.second.GetDeveloperId();
                if (developerId != targetDeveloperId) {
                    APP_LOGE("dataGroupid: %{public}s in both %{public}s and %{public}s",
                        dataGroupId.c_str(), developerId.c_str(), targetDeveloperId.c_str());
                    return false;
                }
            }
        }
    }
    return true;
}

std::vector<CreateDirParam> BundleDataMgr::GetAllExtensionDirsToUpdateSelinuxApl()
{
    std::vector<CreateDirParam> allExtensionDirsToUpdateSelinuxApl;
    std::set<int32_t> userIds = GetAllUser();
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (auto &infoPair : bundleInfos_) {
        auto &info = infoPair.second;
        std::string bundleName = infoPair.first;
        std::vector<std::string> extensionDirs = info.GetAllExtensionDirs();
        if (extensionDirs.empty()) {
            continue;
        }
        for (const auto &userId : userIds) {
            int32_t uid = info.GetUid(userId);
            if (uid == Constants::INVALID_UID) {
                continue;
            }
            CreateDirParam createDirParam;
            createDirParam.bundleName = bundleName;
            createDirParam.userId = userId;
            createDirParam.uid = uid;
            createDirParam.gid = uid;
            createDirParam.apl = info.GetAppPrivilegeLevel();
            createDirParam.isPreInstallApp = info.IsPreInstallApp();
            createDirParam.debug = info.GetBaseApplicationInfo().appProvisionType ==
                Constants::APP_PROVISION_TYPE_DEBUG;
            createDirParam.extensionDirs.assign(extensionDirs.begin(), extensionDirs.end());
            allExtensionDirsToUpdateSelinuxApl.emplace_back(createDirParam);
        }
    }

    return allExtensionDirsToUpdateSelinuxApl;
}

ErrCode BundleDataMgr::GetAllIndependentSKills(const int32_t userId, std::vector<std::string> &bundleNames)
{
    if (!HasUserId(userId)) {
        APP_LOGE("userId %{public}d not exist", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &item : bundleInfos_) {
        if (item.second.GetApplicationBundleType() != BundleType::SKILL) {
            continue;
        }
        if (item.second.HasInnerBundleUserInfo(userId)) {
            bundleNames.emplace_back(item.second.GetBundleName());
        }
    }
    return ERR_OK;
}

std::vector<std::string> BundleDataMgr::GetAppSkillBundleNames() const
{
    std::vector<std::string> bundleNames;
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &item : bundleInfos_) {
        if (item.second.HasAppSkill()) {
            bundleNames.emplace_back(item.second.GetBundleName());
        }
    }
    return bundleNames;
}

ErrCode BundleDataMgr::GetCreateDirParamByBundleOption(
    const BundleOptionInfo &optionInfo, CreateDirParam &createDirParam) const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(optionInfo.bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("%{public}s not exist", optionInfo.bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    InnerBundleUserInfo innerBundleUserInfo;
    if (!item->second.GetInnerBundleUserInfo(optionInfo.userId, innerBundleUserInfo)) {
        APP_LOGE("can not find bundleUserInfo in -u %{public}d -n %{public}s",
            optionInfo.userId, optionInfo.bundleName.c_str());
        return ERR_APPEXECFWK_USER_NOT_EXIST;
    }
    if (optionInfo.appIndex == 0) {
        createDirParam.uid = innerBundleUserInfo.uid;
    } else {
        auto cloneInfo = innerBundleUserInfo.cloneInfos.find(InnerBundleUserInfo::AppIndexToKey(optionInfo.appIndex));
        auto cliSandboxInfo =
            innerBundleUserInfo.sandboxInfos.find(InnerBundleUserInfo::AppIndexToKey(optionInfo.appIndex));
        if (cloneInfo != innerBundleUserInfo.cloneInfos.end()) {
            createDirParam.uid = cloneInfo->second.uid;
        } else if (cliSandboxInfo != innerBundleUserInfo.sandboxInfos.end()) {
            createDirParam.uid = cliSandboxInfo->second.uid;
        } else {
            APP_LOGE("can not find in -u %{public}d -i %{public}d -n%{public}s",
                optionInfo.userId, optionInfo.appIndex, optionInfo.bundleName.c_str());
            return ERR_BUNDLE_MANAGER_APPINDEX_NOT_EXIST;
        }
    }
    createDirParam.bundleName = item->second.GetBundleName();
    createDirParam.apl = item->second.GetAppPrivilegeLevel();
    createDirParam.isPreInstallApp = item->second.IsPreInstallApp();
    createDirParam.debug = item->second.GetBaseApplicationInfo().appProvisionType ==
        Constants::APP_PROVISION_TYPE_DEBUG;
    createDirParam.userId = optionInfo.userId;
    createDirParam.appIndex = optionInfo.appIndex;
    createDirParam.isContainsEl5Dir = item->second.NeedCreateEl5Dir();
    return ERR_OK;
}

int32_t BundleDataMgr::GetResponseUserId(const std::string &bundleName, const int32_t userId) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE_NOFUNC("check bundle invalid -u %{public}d", userId);
        return Constants::INVALID_USERID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE_NOFUNC("check bundle -n %{public}s not exist", bundleName.c_str());
        return Constants::INVALID_USERID;
    }
    return item->second.GetResponseUserId(requestUserId);
}

bool BundleDataMgr::ProcessIdleInfo() const
{
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty");
        return false;
    }

    std::vector<BundleOptionInfo> bundleOptionInfos;
    for (const auto &item : bundleInfos_) {
        const InnerBundleInfo &info = item.second;
        std::string bundleName = info.GetBundleName();
        if (info.GetApplicationBundleType() != BundleType::APP) {
            APP_LOGD("%{public}s is not app, ignore", bundleName.c_str());
            continue;
        }
        if (info.GetAppPrivilegeLevel() != ServiceConstants::APL_NORMAL) {
            APP_LOGD("%{public}s is not normal app, ignore", bundleName.c_str());
            continue;
        }
        auto &userInfos = info.GetInnerBundleUserInfos();
        if (userInfos.empty()) {
            APP_LOGW("%{public}s userInfo is empty, ignore", bundleName.c_str());
            continue;
        }
        for (const auto &userInfo : userInfos) {
            BundleOptionInfo bundleOptionInfo;
            bundleOptionInfo.bundleName = bundleName;
            bundleOptionInfo.userId = userInfo.second.bundleUserInfo.userId;
            bundleOptionInfos.emplace_back(bundleOptionInfo);
            auto cloneInfos = userInfo.second.cloneInfos;
            auto cliSandboxInfos = userInfo.second.sandboxInfos;
            if (cloneInfos.empty() && cliSandboxInfos.empty()) {
                continue;
            }
            for (const auto &cloneInfo : cloneInfos) {
                BundleOptionInfo bundleCloneInfo;
                bundleCloneInfo.bundleName = bundleName;
                bundleCloneInfo.userId = cloneInfo.second.userId;
                bundleCloneInfo.appIndex = cloneInfo.second.appIndex;
                bundleOptionInfos.emplace_back(bundleCloneInfo);
            }
            for (const auto &cliInfo : cliSandboxInfos) {
                BundleOptionInfo bundleCliInfo;
                bundleCliInfo.bundleName = bundleName;
                bundleCliInfo.userId = cliInfo.second.userId;
                bundleCliInfo.appIndex = cliInfo.second.appIndex;
                bundleOptionInfos.emplace_back(bundleCliInfo);
            }
        }
    }
    (void)ProcessUninstallBundle(bundleOptionInfos);
    if (DelayedSingleton<BmsUpdateSelinuxMgr>::GetInstance()->AddBundles(bundleOptionInfos) != ERR_OK) {
        return false;
    }
    return true;
}

bool BundleDataMgr::ProcessUninstallBundle(std::vector<BundleOptionInfo> &bundleOptionInfos) const
{
    std::map<std::string, UninstallBundleInfo> uninstallBundleInfos;
    if (!GetAllUninstallBundleInfo(uninstallBundleInfos)) {
        APP_LOGE("get all uninstall bundle info failed");
        return false;
    }
    for (const auto &item : uninstallBundleInfos) {
        const auto &userInfos = item.second.userInfos;
        if (userInfos.empty()) {
            APP_LOGW("%{public}s userInfo is empty, ignore", item.first.c_str());
            continue;
        }
        for (const auto &userInfo : userInfos) {
            BundleOptionInfo bundleOptionInfo;
            bundleOptionInfo.bundleName = item.first;
            std::string key = userInfo.first;
            auto pos = key.find(ServiceConstants::UNDER_LINE);
            if (pos == std::string::npos) {
                if (!OHOS::StrToInt(key, bundleOptionInfo.userId)) {
                    APP_LOGW("parse userId failed -n:%{public}s -u:%{public}s", item.first.c_str(), key.c_str());
                    continue;
                }
                bundleOptionInfos.emplace_back(bundleOptionInfo);
            } else {
                std::string userId = key.substr(0, pos);
                std::string appIndex = key.substr(pos + 1);
                if (!OHOS::StrToInt(userId, bundleOptionInfo.userId)) {
                    APP_LOGW("parse userId failed -n:%{public}s -u:%{public}s", item.first.c_str(), userId.c_str());
                    continue;
                }
                if (!OHOS::StrToInt(appIndex, bundleOptionInfo.appIndex)) {
                    APP_LOGW("parse appIndex failed -n:%{public}s -i:%{public}s", item.first.c_str(), appIndex.c_str());
                    continue;
                }
                bundleOptionInfos.emplace_back(bundleOptionInfo);
            }
        }
    }
    return true;
}

bool BundleDataMgr::IsCacheClearable(const std::string &bundleName, int32_t userId) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        return false;
    }
    const InnerBundleInfo &innerBundleInfo = item->second;
    return !innerBundleInfo.GetIsKeepAlive() &&
        innerBundleInfo.GetBaseApplicationInfo().userDataClearable;
}

ErrCode BundleDataMgr::CheckBundleExist(const std::string &bundleName, int32_t userId, int32_t appIndex) const
{
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE_NOFUNC("check bundle invalid -u %{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (appIndex < 0 || (appIndex > BundleFileUtil::GetCloneMaxCount() &&
        appIndex != ServiceConstants::DUAL_MODE_CLONE_APP_INDEX)) {
        APP_LOGE_NOFUNC("check bundle invalid appIndex -n %{public}s -a %{public}d", bundleName.c_str(), appIndex);
        return ERR_APPEXECFWK_CLONE_INSTALL_INVALID_APP_INDEX;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE_NOFUNC("check bundle -n %{public}s not exist", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &innerBundleInfo = item->second;
    int32_t responseUserId = innerBundleInfo.GetResponseUserId(requestUserId);
    if (responseUserId == Constants::INVALID_USERID) {
        APP_LOGE_NOFUNC("-n: %{public}s is not installed in user %{public}d", bundleName.c_str(), userId);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    if (appIndex > 0 &&
        !(innerBundleInfo.IsDualModeCloneApp() &&
          appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX)) {
        InnerBundleUserInfo innerBundleUserInfo;
        if (!innerBundleInfo.GetInnerBundleUserInfo(responseUserId, innerBundleUserInfo)) {
            APP_LOGE_NOFUNC("check bundle GetInnerBundleUserInfo failed");
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }
        auto cloneInfo = innerBundleUserInfo.cloneInfos.find(std::to_string(appIndex));
        if (cloneInfo == innerBundleUserInfo.cloneInfos.end()) {
            APP_LOGE_NOFUNC("check bundle invalid appIndex %{public}d", appIndex);
            return ERR_BUNDLE_MANAGER_APPINDEX_NOT_EXIST;
        }
    }
    return ERR_OK;
}

std::vector<std::string> BundleDataMgr::GetAllowListenBundleNames(
    const std::string &bundleName) const
{
    std::vector<std::string> bundleNames;
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE_NOFUNC("GetAllowListenBundleNames bundle -n %{public}s not exist", bundleName.c_str());
        return bundleNames;
    }
    std::vector<std::string> allowListenBundles = item->second.GetAllowListenBundleChangedEvent();
    if (allowListenBundles.empty()) {
        APP_LOGE_NOFUNC("bundle -n %{public}s allowListenBundleChangedEvent is empty", bundleName.c_str());
        return bundleNames;
    }
    for (const auto &info : bundleInfos_) {
        std::string appIdentidier = info.second.GetAppIdentifier();
        auto item = std::find(allowListenBundles.begin(), allowListenBundles.end(), appIdentidier);
        if (item != allowListenBundles.end()) {
            bundleNames.emplace_back(info.first);
        }
        if (bundleNames.size() == allowListenBundles.size()) {
            break;
        }
    }
    APP_LOGD("allowListenBundles size:%{public}zu", allowListenBundles.size());
    return bundleNames;
}

BundleDataMgr::SkillQueryAccessLevel BundleDataMgr::GetSkillQueryAccessLevel(
    const std::string &targetBundleName, const std::string &callingBundleName, bool isPrivilegedCaller)
{
    if (!targetBundleName.empty() && targetBundleName == callingBundleName) {
        return SkillQueryAccessLevel::ALL;
    }
    if (isPrivilegedCaller) {
        return SkillQueryAccessLevel::SYSTEM_AND_PUBLIC;
    }
    return SkillQueryAccessLevel::PUBLIC_ONLY;
}

bool BundleDataMgr::IsSkillVisibleForQuery(const SkillProfile &profile, SkillQueryAccessLevel accessLevel)
{
    if (accessLevel == SkillQueryAccessLevel::ALL) {
        return true;
    }
    if (profile.visibility == Profile::SKILL_PROFILE_VISIBILITY_PUBLIC) {
        return true;
    }
    return accessLevel == SkillQueryAccessLevel::SYSTEM_AND_PUBLIC &&
        profile.visibility == Profile::SKILL_PROFILE_VISIBILITY_SYSTEM;
}

ErrCode BundleDataMgr::FindSkillInfoFromAllBundles(const std::string &skillName, uint32_t flags,
    int32_t requestUserId, const std::string &callingBundleName, bool isPrivilegedCaller, SkillInfo &skillInfo)
{
    for (const auto &[bundleName, info] : bundleInfos_) {
        if (!info.HasInnerBundleUserInfo(requestUserId)) {
            continue;
        }
        SkillQueryAccessLevel accessLevel = GetSkillQueryAccessLevel(bundleName, callingBundleName,
            isPrivilegedCaller);
        for (const auto &[moduleName, moduleInfo] : info.GetInnerModuleInfos()) {
            for (const auto &profile : moduleInfo.skillProfiles) {
                if (profile.name == skillName && IsSkillVisibleForQuery(profile, accessLevel)) {
                    GetSkillInfoWithFlags(info, moduleInfo, profile, flags, skillInfo);
                    return ERR_OK;
                }
            }
        }
    }
    APP_LOGE("skill not found in all bundles, skillName:%{public}s", skillName.c_str());
    return ERR_BUNDLE_MANAGER_SKILL_INFO_NOT_EXIST;
}

ErrCode BundleDataMgr::GetSkillInfoForSpecialUser(const std::string &bundleName, int32_t &userId) const
{
    if (userId != Constants::ANY_USERID && userId != Constants::ALL_USERID) {
        return ERR_OK;
    }
    std::vector<InnerBundleUserInfo> innerBundleUserInfos;
    if (!GetInnerBundleUserInfos(bundleName, innerBundleUserInfos)) {
        APP_LOGE("no userInfos for bundle:%{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    userId = innerBundleUserInfos.begin()->bundleUserInfo.userId;
    return ERR_OK;
}

void BundleDataMgr::GetSkillInfoWithFlags(const InnerBundleInfo &info,
    const InnerModuleInfo &moduleInfo, const SkillProfile &profile,
    uint32_t flags, SkillInfo &skillInfo)
{
    skillInfo.bundleName = info.GetBundleName();
    // dual-mode: skill files live under the effective (prefixed) dir; the RDB description key and the
    // skill path use the effective name, while skillInfo.bundleName (Parcelable, returned to callers) keeps the
    // original name.
    std::string effectiveBundleName = info.IsDualModeCloneApp()
        ? DualModeHelper::GetDualModeBundleName(skillInfo.bundleName) : skillInfo.bundleName;
    skillInfo.moduleName = moduleInfo.moduleName;
    skillInfo.skillName = profile.name;
    skillInfo.skillType = (info.GetApplicationBundleType() == BundleType::SKILL) ?
        SkillType::INDEPENDENT_SKILL : SkillType::APP_SKILL;
    skillInfo.hapPath = moduleInfo.hapPath;
    skillInfo.abilityName = profile.abilityName;
    skillInfo.skillPath = std::string(Constants::BASE_SKILL_DIR) + ServiceConstants::PATH_SEPARATOR +
        effectiveBundleName + ServiceConstants::PATH_SEPARATOR + skillInfo.moduleName +
        ServiceConstants::PATH_SEPARATOR + ServiceConstants::SKILL_DIR + ServiceConstants::PATH_SEPARATOR +
        skillInfo.skillName;
    skillInfo.versionCode = info.GetVersionCode();
    skillInfo.version = profile.version;
    skillInfo.visibility = profile.visibility;

    if ((flags & static_cast<uint32_t>(SkillInfoFlag::GET_SKILL_INFO_WITH_SRC_ENTRIES)) ==
        static_cast<uint32_t>(SkillInfoFlag::GET_SKILL_INFO_WITH_SRC_ENTRIES)) {
        skillInfo.srcEntries = profile.srcEntries;
    }
    if ((flags & static_cast<uint32_t>(SkillInfoFlag::GET_SKILL_INFO_WITH_PERMISSIONS)) ==
        static_cast<uint32_t>(SkillInfoFlag::GET_SKILL_INFO_WITH_PERMISSIONS)) {
        skillInfo.permissions = profile.permissions;
    }
    if ((flags & static_cast<uint32_t>(SkillInfoFlag::GET_SKILL_INFO_WITH_REQUEST_PERMISSIONS)) ==
        static_cast<uint32_t>(SkillInfoFlag::GET_SKILL_INFO_WITH_REQUEST_PERMISSIONS)) {
        moduleInfo.bundlePermissions.AppendPermissionNames(skillInfo.requestPermissions);
    }
    if ((flags & static_cast<uint32_t>(SkillInfoFlag::GET_SKILL_INFO_WITH_DESCRIPTION)) ==
        static_cast<uint32_t>(SkillInfoFlag::GET_SKILL_INFO_WITH_DESCRIPTION)) {
        std::string description;
        auto ret = DelayedSingleton<SkillsDescriptionManager>::GetInstance()->GetSkillDescription(
            effectiveBundleName, skillInfo.moduleName, skillInfo.skillName, description);
        if (ret == ERR_OK) {
            skillInfo.description = description;
        }
    }
}

void BundleDataMgr::CollectVisibleSkillInfosFromBundle(const InnerBundleInfo &info,
    SkillQueryAccessLevel accessLevel, uint32_t flags, std::vector<SkillInfo> &skillInfos)
{
    for (const auto &[moduleName, moduleInfo] : info.GetInnerModuleInfos()) {
        for (const auto &profile : moduleInfo.skillProfiles) {
            if (!IsSkillVisibleForQuery(profile, accessLevel)) {
                continue;
            }
            SkillInfo skillInfo;
            GetSkillInfoWithFlags(info, moduleInfo, profile, flags, skillInfo);
            skillInfos.emplace_back(std::move(skillInfo));
        }
    }
}

ErrCode BundleDataMgr::GetSkillInfoForSelf(const std::string &moduleName,
    const std::string &skillName, int32_t userId, uint32_t flags, SkillInfo &skillInfo)
{
    APP_LOGD("get skill info for self, moduleName:%{public}s, skillName:%{public}s, flags:%{public}u",
        moduleName.c_str(), skillName.c_str(), flags);

    int32_t callingUid = IPCSkeleton::GetCallingUid();
    std::string bundleName;
    int32_t appIndex = 0;
    ErrCode err = GetBundleNameAndIndex(callingUid, bundleName, appIndex);
    if (err != ERR_OK) {
        APP_LOGE("GetBundleNameAndIndex failed, uid:%{public}d, err:%{public}d", callingUid, err);
        return err;
    }
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("bundleName:%{public}s not found", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &info = item->second;

    auto moduleInfo = info.GetInnerModuleInfoByModuleName(moduleName);
    if (!moduleInfo.has_value()) {
        APP_LOGE("module not found, moduleName:%{public}s", moduleName.c_str());
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    for (const auto &profile : moduleInfo->skillProfiles) {
        if (profile.name == skillName) {
            GetSkillInfoWithFlags(info, moduleInfo.value(), profile, flags, skillInfo);
            break;
        }
    }
    if (skillInfo.skillName.empty()) {
        APP_LOGE("skill not found, skillName:%{public}s", skillName.c_str());
        return ERR_BUNDLE_MANAGER_SKILL_INFO_NOT_EXIST;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetSkillInfosForSelf(uint32_t flags, int32_t userId,
    std::vector<SkillInfo> &skillInfos)
{
    APP_LOGD("get skill infos for self, flags:%{public}u, userId:%{public}d", flags, userId);

    int32_t callingUid = IPCSkeleton::GetCallingUid();
    std::string bundleName;
    int32_t appIndex = 0;
    ErrCode err = GetBundleNameAndIndex(callingUid, bundleName, appIndex);
    if (err != ERR_OK) {
        APP_LOGE("GetBundleNameAndIndex failed, uid:%{public}d, err:%{public}d", callingUid, err);
        return err;
    }
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("bundleName:%{public}s not found", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &info = item->second;
    for (const auto &[moduleName, moduleInfo] : info.GetInnerModuleInfos()) {
        for (const auto &profile : moduleInfo.skillProfiles) {
            SkillInfo skillInfo;
            GetSkillInfoWithFlags(info, moduleInfo, profile, flags, skillInfo);
            skillInfos.emplace_back(std::move(skillInfo));
        }
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetSkillInfo(const std::string &bundleName, const std::string &moduleName,
    const std::string &skillName, uint32_t flags, int32_t userId, SkillInfo &skillInfo)
{
    APP_LOGD("get skill info, bundleName:%{public}s, moduleName:%{public}s, skillName:%{public}s, flags:%{public}u",
        bundleName.c_str(), moduleName.c_str(), skillName.c_str(), flags);
    ErrCode err = GetSkillInfoForSpecialUser(bundleName, userId);
    if (err != ERR_OK) {
        return err;
    }
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::string callingBundleName;
    (void)GetNameForUid(IPCSkeleton::GetCallingUid(), callingBundleName);
    bool isPrivilegedCaller = BundlePermissionMgr::IsSystemApp() || BundlePermissionMgr::IsNativeTokenType();
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleName.empty() && moduleName.empty()) {
        return FindSkillInfoFromAllBundles(skillName, flags, requestUserId, callingBundleName,
            isPrivilegedCaller, skillInfo);
    }
    SkillQueryAccessLevel accessLevel = GetSkillQueryAccessLevel(bundleName, callingBundleName, isPrivilegedCaller);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("bundleName:%{public}s not found", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &info = item->second;
    int32_t responseUserId = info.GetResponseUserId(requestUserId);
    if (responseUserId == Constants::INVALID_USERID) {
        APP_LOGE("bundle %{public}s is not installed for user %{public}d", bundleName.c_str(), requestUserId);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    auto moduleInfo = info.GetInnerModuleInfoByModuleName(moduleName);
    if (!moduleInfo.has_value()) {
        APP_LOGE("module not found, moduleName:%{public}s", moduleName.c_str());
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    for (const auto &profile : moduleInfo->skillProfiles) {
        if (profile.name == skillName && IsSkillVisibleForQuery(profile, accessLevel)) {
            GetSkillInfoWithFlags(info, moduleInfo.value(), profile, flags, skillInfo);
            break;
        }
    }
    if (skillInfo.skillName.empty()) {
        APP_LOGE("skill not found, skillName:%{public}s", skillName.c_str());
        return ERR_BUNDLE_MANAGER_SKILL_INFO_NOT_EXIST;
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetSkillInfos(const std::string &bundleName, uint32_t flags,
    int32_t userId, std::vector<SkillInfo> &skillInfos)
{
    APP_LOGD("get skill infos, bundleName:%{public}s, flags:%{public}u, userId:%{public}d",
        bundleName.c_str(), flags, userId);
    if (userId == Constants::ANY_USERID || userId == Constants::ALL_USERID) {
        std::vector<InnerBundleUserInfo> innerBundleUserInfos;
        if (!GetInnerBundleUserInfos(bundleName, innerBundleUserInfos)) {
            APP_LOGE("no userInfos for bundle:%{public}s", bundleName.c_str());
            return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
        }
        userId = innerBundleUserInfos.begin()->bundleUserInfo.userId;
    }
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::string callingBundleName;
    (void)GetNameForUid(IPCSkeleton::GetCallingUid(), callingBundleName);
    bool isPrivilegedCaller = BundlePermissionMgr::IsSystemApp() || BundlePermissionMgr::IsNativeTokenType();
    SkillQueryAccessLevel accessLevel = GetSkillQueryAccessLevel(bundleName, callingBundleName, isPrivilegedCaller);
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGE("bundleName:%{public}s not found", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    const InnerBundleInfo &info = item->second;
    int32_t responseUserId = info.GetResponseUserId(requestUserId);
    if (responseUserId == Constants::INVALID_USERID) {
        APP_LOGE("bundle %{public}s is not installed for user %{public}d", bundleName.c_str(), requestUserId);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    CollectVisibleSkillInfosFromBundle(info, accessLevel, flags, skillInfos);
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAllSkillInfos(uint32_t flags, int32_t userId,
    std::vector<SkillInfo> &skillInfos)
{
    APP_LOGD("get all skill infos, flags:%{public}u, userId:%{public}d", flags, userId);
    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::string callingBundleName;
    (void)GetNameForUid(IPCSkeleton::GetCallingUid(), callingBundleName);
    bool isPrivilegedCaller = BundlePermissionMgr::IsSystemApp() || BundlePermissionMgr::IsNativeTokenType();
    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    for (const auto &[bundleName, info] : bundleInfos_) {
        int32_t responseUserId = info.GetResponseUserId(requestUserId);
        if (responseUserId == Constants::INVALID_USERID) {
            continue;
        }
        SkillQueryAccessLevel accessLevel = GetSkillQueryAccessLevel(bundleName, callingBundleName,
            isPrivilegedCaller);
        CollectVisibleSkillInfosFromBundle(info, accessLevel, flags, skillInfos);
    }
    return ERR_OK;
}

ErrCode BundleDataMgr::GetDualModeBundleInfo(const std::string &bundleName, int32_t userId,
    DualModeBundleInfo &dualModeBundleInfo)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bundleName.empty()) {
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    if (bundleInfos_.empty()) {
        APP_LOGW("bundleInfos_ data is empty, bundleName: %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto item = bundleInfos_.find(bundleName);
    if (item == bundleInfos_.end()) {
        APP_LOGW_NOFUNC("%{public}s not find", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    const InnerBundleInfo &innerBundleInfo = item->second;
    int32_t appIndex = (innerBundleInfo.GetAppIndex() / ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) == 0 ?
        0 : ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
    dualModeBundleInfo.bundleName = bundleName;
    dualModeBundleInfo.appIndex = appIndex;
    dualModeBundleInfo.deviceModeDistributionPolicy = innerBundleInfo.GetBaseBundleInfo().deviceModeDistributionPolicy;
    dualModeBundleInfo.appSandboxPolicy = innerBundleInfo.GetBaseBundleInfo().appSandboxPolicy;
    return ERR_OK;
}

ErrCode BundleDataMgr::GetAllBundleInfoInstances(const std::string &bundleName, int32_t flags,
    int32_t userId, std::vector<BundleInfo> &bundleInfos) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bundleName.empty()) {
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    int32_t requestUserId = GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    int32_t originalUserId = requestUserId;
    // ANY_USER: mirror GetBundleInfoV9 — auto-set WITH_DISABLE and fall back to
    // the first installed user; must run before locking (it takes the shared
    // bundleInfoMutex_ internally via GetInnerBundleUserInfos)
    PreProcessAnyUserFlag(bundleName, flags, requestUserId);

    bool withDisable = (static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE)) != 0;

    std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
    auto curIter = bundleInfos_.find(bundleName);
    auto tempIter = tempBundleInfos_.end();
    if (IsQueryAllDeviceMode(flags)) {
        tempIter = tempBundleInfos_.find(bundleName);
    }
    if (curIter == bundleInfos_.end() && tempIter == tempBundleInfos_.end()) {
        LOG_D(BMS_TAG_QUERY, "bundleName: %{public}s not exist in any device mode", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    // current-mode instance first
    if (curIter != bundleInfos_.end()) {
        AddBundleInfoInstanceIfEnabled(curIter->second, flags, requestUserId, originalUserId,
            withDisable, bundleInfos);
    }
    // other-mode instance (dual-mode devices only)
    if (tempIter != tempBundleInfos_.end()) {
        AddBundleInfoInstanceIfEnabled(tempIter->second, flags, requestUserId, originalUserId,
            withDisable, bundleInfos);
    }
    LOG_D(BMS_TAG_QUERY, "GetAllBundleInfoInstances(%{public}s) in user(%{public}d), instance size: %{public}zu",
        bundleName.c_str(), requestUserId, bundleInfos.size());
    return ERR_OK;
}

// dual-mode: append one instance if enabled (or WITH_DISABLE set); completely
// disabled records are never visible. With ANY_USER, fall back to the first
// installed user of this record when the request user has not installed it
// (covers temp records PreProcessAnyUserFlag cannot reach, it only checks
// bundleInfos_). Caller must hold bundleInfoMutex_ (shared)
void BundleDataMgr::AddBundleInfoInstanceIfEnabled(const InnerBundleInfo &info, int32_t flags,
    int32_t requestUserId, int32_t originalUserId, bool withDisable,
    std::vector<BundleInfo> &bundleInfos) const
{
    if (info.IsDisabled()) {
        LOG_D(BMS_TAG_QUERY, "instance of %{public}s is disabled", info.GetBundleName().c_str());
        return;
    }
    bool ofAnyUserFlag = (static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ANY_USER)) != 0;
    int32_t responseUserId = info.GetResponseUserId(requestUserId);
    bool isEnabled = false;
    if (info.GetApplicationEnabledV9(responseUserId, isEnabled, info.GetAppIndex()) != ERR_OK ||
        (!withDisable && !isEnabled)) {
        const auto &hp = info.GetInnerBundleUserInfos();
        if (ofAnyUserFlag && hp.size() > 0) {
            responseUserId = hp.begin()->second.bundleUserInfo.userId;
        } else {
            return;
        }
    }
    BundleInfo bundleInfo;
    if (BuildBundleInfoWithProcess(info, info.GetBundleName(), static_cast<uint32_t>(flags),
        requestUserId, responseUserId, info.GetAppIndex(), bundleInfo) == ERR_OK) {
        PostProcessAnyUserFlags(flags, responseUserId, originalUserId, bundleInfo, info);
        bundleInfos.emplace_back(std::move(bundleInfo));
    }
}
}  // namespace AppExecFwk
}  // namespace OHOS
