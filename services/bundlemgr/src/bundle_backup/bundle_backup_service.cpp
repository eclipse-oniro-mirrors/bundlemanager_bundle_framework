/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "bundle_backup_service.h"

#include <limits>
#include <mutex>
#include <shared_mutex>

#include "account_helper.h"
#include "app_log_wrapper.h"
#include "bundle_constants.h"
#include "bundle_mgr_service.h"
#include "default_app_mgr.h"
#include "enterprise_cert_backup_helper.h"
#include "parameters.h"
#include "shortcut_data_storage_rdb.h"

namespace OHOS {
namespace AppExecFwk {

BundleBackupService::BundleBackupService()
{
    shortcutStorage_ = std::make_shared<ShortcutDataStorageRdb>();
    dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
}

BundleBackupService::~BundleBackupService() {}

ErrCode BundleBackupService::OnBackup(nlohmann::json &jsonObject)
{
    // The backup file is a JSON array: the shortcut elements first, then one
    // {"enterpriseResignCerts": {...}} element per cert, then one
    // {"defaultApps": {...}} element for the default apps of the active user.
    // Segments run independently under one snapshot; the first failure in
    // shortcut -> cert -> default app order is returned as-is (the caller only checks OK/fail).
    // On non-ERR_OK the caller writes no file and returns no fd, so no partial backup.
    ErrCode shortcutRet = ERR_OK;
    jsonObject = nlohmann::json::array();
    if (!shortcutStorage_->GetAllTableDataToJson(jsonObject)) {
        APP_LOGE("Failed to get shortcuts from storage");
        shortcutRet = ERR_APPEXECFWK_DB_GET_DATA_ERROR;
    }
    // Mutual exclusion with EDM Add/Delete APIs (enterpriseCertMutex_) for an atomic snapshot.
    auto installer = DelayedSingleton<BundleMgrService>::GetInstance()->GetBundleInstaller();
    std::unique_lock<std::shared_mutex> certLock;
    if (installer != nullptr) {
        certLock = installer->AcquireEnterpriseCertLock();
    } else {
        APP_LOGW("get bundle installer failed, backup without cross-entry cert lock");
    }
    nlohmann::json certs = nlohmann::json::array();
    ErrCode certRet = ERR_OK;
    // Backup follows the per-user session model: each user backs up to their own
    // media, so only the foreground user's certs may enter this backup file.
    int32_t activeUserId = AccountHelper::GetCurrentActiveUserId();
    if (activeUserId == Constants::INVALID_USERID) {
        // Fail the backup instead of silently producing one without certs.
        APP_LOGE("get current active userId failed, skip enterprise cert backup");
        certRet = ERR_APPEXECFWK_BACKUP_INVALID_PARAMETER;
    } else {
        certRet = EnterpriseCertBackupHelper::BackupToJson(certs, {activeUserId});
    }
    if (certLock.owns_lock()) {
        certLock.unlock();
    }
    if (certRet != ERR_OK) {
        APP_LOGE("Backup enterprise resign certs failed, err is %{public}d", certRet);
    }
    // One element per cert, wrapped in the segment key.
    for (const auto &cert : certs) {
        nlohmann::json element = nlohmann::json::object();
        element[ServiceConstants::BACKUP_ENTERPRISE_CERTS_KEY] = cert;
        jsonObject.push_back(element);
    }
    ErrCode defaultAppRet = ERR_OK;
#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
    nlohmann::json defaultApps = nlohmann::json::array();
    defaultAppRet = BackupDefaultApps(activeUserId, defaultApps);
    if (defaultAppRet != ERR_OK) {
        APP_LOGE("Backup default apps failed, err is %{public}d", defaultAppRet);
    }
    for (const auto &item : defaultApps) {
        nlohmann::json element = nlohmann::json::object();
        element[ServiceConstants::BACKUP_DEFAULT_APPS_KEY] = item;
        jsonObject.push_back(element);
    }
#endif
    ErrCode backupRet = shortcutRet != ERR_OK ? shortcutRet : (certRet != ERR_OK ? certRet : defaultAppRet);
    APP_LOGI("OnBackup finish, shortcut: %{public}d, cert: %{public}d, defaultApp: %{public}d, ret: %{public}d",
        shortcutRet, certRet, defaultAppRet, backupRet);
    return backupRet;
}

ErrCode BundleBackupService::OnRestore(nlohmann::json &jsonObject)
{
    if (dataMgr_ == nullptr) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    if (jsonObject.is_array()) {
        return RestoreBackupArray(jsonObject);
    }
    return RestoreV2Object(jsonObject);
}

ErrCode BundleBackupService::RestoreBackupArray(nlohmann::json &jsonArray)
{
    // Pick the cert and default app elements out first: FilterShortcutJson erases every
    // element that is not a shortcut element.
    nlohmann::json certs = FilterEnterpriseCertsJson(jsonArray);
#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
    nlohmann::json defaultApps = FilterDefaultAppsJson(jsonArray);
#endif
    dataMgr_->FilterShortcutJson(jsonArray);
    ErrCode shortcutRet = ERR_OK;
    if (!shortcutStorage_->UpdateAllShortcuts(jsonArray)) {
        APP_LOGE("Failed to clear shortcut table");
        shortcutRet = ERR_APPEXECFWK_DB_UPDATE_ERROR;
    }
    // Segment-independent restore: a shortcut failure does not block the cert segment
    // (certs are a hard dependency of enterprise app install). The first failure in
    // shortcut -> cert -> default app order is returned as-is; the caller only checks OK/fail.
    ErrCode certRet = certs.empty() ? ERR_OK : RestoreEnterpriseCerts(certs);
    ErrCode defaultAppRet = ERR_OK;
#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
    if (!defaultApps.empty()) {
        int32_t activeUserId = AccountHelper::GetCurrentActiveUserId();
        defaultAppRet = RestoreDefaultApps(activeUserId, defaultApps);
    }
#endif
    ErrCode restoreRet = shortcutRet != ERR_OK ? shortcutRet : (certRet != ERR_OK ? certRet : defaultAppRet);
    APP_LOGI("OnRestore finish, shortcut: %{public}d, cert: %{public}d, defaultApp: %{public}d, ret: %{public}d",
        shortcutRet, certRet, defaultAppRet, restoreRet);
    return restoreRet;
}

nlohmann::json BundleBackupService::FilterEnterpriseCertsJson(const nlohmann::json &jsonArray) const
{
    // Keep the elements that carry the segment key with an object as its value, in the
    // same style as FilterShortcutJson, and return the inner cert objects.
    nlohmann::json certs = nlohmann::json::array();
    for (const auto &item : jsonArray) {
        if (!item.is_object() || !item.contains(ServiceConstants::BACKUP_ENTERPRISE_CERTS_KEY) ||
            !item.at(ServiceConstants::BACKUP_ENTERPRISE_CERTS_KEY).is_object()) {
            continue;
        }
        certs.push_back(item.at(ServiceConstants::BACKUP_ENTERPRISE_CERTS_KEY));
    }
    return certs;
}

nlohmann::json BundleBackupService::FilterDefaultAppsJson(const nlohmann::json &jsonArray) const
{
    // Keep the elements that carry the default app key with an object as its value, and
    // return the inner {userId, infos} objects. Every other element is skipped.
    nlohmann::json defaultApps = nlohmann::json::array();
    for (const auto &item : jsonArray) {
        if (!item.is_object() || !item.contains(ServiceConstants::BACKUP_DEFAULT_APPS_KEY) ||
            !item.at(ServiceConstants::BACKUP_DEFAULT_APPS_KEY).is_object()) {
            continue;
        }
        defaultApps.push_back(item.at(ServiceConstants::BACKUP_DEFAULT_APPS_KEY));
    }
    return defaultApps;
}

ErrCode BundleBackupService::RestoreV2Object(nlohmann::json &jsonObject)
{
    // Restore a backup in the v2 object format ({"version", "shortcuts",
    // "enterpriseResignCerts"}). Do not modify this function any more.
    if (!jsonObject.is_object() || !jsonObject.contains(ServiceConstants::BACKUP_VERSION_KEY) ||
        !jsonObject.at(ServiceConstants::BACKUP_VERSION_KEY).is_number_integer()) {
        APP_LOGE("Invalid backup json structure or unsupported version");
        return ERR_APPEXECFWK_BACKUP_INVALID_JSON_STRUCTURE;
    }
    int32_t version = jsonObject.at(ServiceConstants::BACKUP_VERSION_KEY).get<int32_t>();
    if (version < 1 || version > ServiceConstants::BACKUP_FORMAT_VERSION) {
        APP_LOGE("Unsupported backup version: %{public}d", version);
        return ERR_APPEXECFWK_BACKUP_INVALID_JSON_STRUCTURE;
    }
    // Segment-independent restore: a shortcut failure does not block the cert segment
    // (certs are a hard dependency of enterprise app install). The first failure in
    // shortcut -> cert order is returned as-is; the caller only checks OK/fail.
    ErrCode shortcutRet = ERR_OK;
    if (jsonObject.contains(ServiceConstants::BACKUP_SHORTCUTS_KEY) &&
        jsonObject.at(ServiceConstants::BACKUP_SHORTCUTS_KEY).is_array()) {
        nlohmann::json shortcuts = jsonObject.at(ServiceConstants::BACKUP_SHORTCUTS_KEY);
        dataMgr_->FilterShortcutJson(shortcuts);
        if (!shortcutStorage_->UpdateAllShortcuts(shortcuts)) {
            APP_LOGE("Failed to clear shortcut table");
            shortcutRet = ERR_APPEXECFWK_DB_UPDATE_ERROR;
        }
    }
    ErrCode certRet = ERR_OK;
    if (jsonObject.contains(ServiceConstants::BACKUP_ENTERPRISE_CERTS_KEY)) {
        certRet = RestoreEnterpriseCerts(jsonObject.at(ServiceConstants::BACKUP_ENTERPRISE_CERTS_KEY));
    }
    ErrCode restoreRet = shortcutRet != ERR_OK ? shortcutRet : certRet;
    APP_LOGI("OnRestore finish, shortcut: %{public}d, cert: %{public}d, ret: %{public}d",
        shortcutRet, certRet, restoreRet);
    return restoreRet;
}

ErrCode BundleBackupService::RestoreEnterpriseCerts(const nlohmann::json &certs)
{
    if (!certs.is_array()) {
        APP_LOGE("Invalid enterprise resign certs json structure");
        return ERR_APPEXECFWK_BACKUP_INVALID_JSON_STRUCTURE;
    }
    if (!OHOS::system::GetBoolParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, false)) {
        // Review decision 2026-08-19: skip cert restore on non-enterprise devices
        // instead of failing the whole system data restore.
        APP_LOGI("not enterprise device, skip enterprise resign certs restore");
        return ERR_OK;
    }
    // Mutual exclusion with EDM Add/Delete APIs (enterpriseCertMutex_) keeps
    // the cert set stable during restore.
    auto installer = DelayedSingleton<BundleMgrService>::GetInstance()->GetBundleInstaller();
    std::unique_lock<std::shared_mutex> certLock;
    if (installer != nullptr) {
        certLock = installer->AcquireEnterpriseCertLock();
    } else {
        APP_LOGW("get bundle installer failed, restore without cross-entry cert lock");
    }
    ErrCode certRet = ERR_OK;
    int32_t activeUserId = AccountHelper::GetCurrentActiveUserId();
    if (activeUserId == Constants::INVALID_USERID) {
        // Restoring certs without a user scope could touch the wrong user's dir;
        // fail the cert segment instead of reporting silent success.
        APP_LOGE("get current active userId failed, skip enterprise cert restore");
        certRet = ERR_APPEXECFWK_BACKUP_INVALID_PARAMETER;
    } else {
        certRet = EnterpriseCertBackupHelper::RestoreFromJson(
            FilterCertsByCurrentUser(certs, activeUserId));
    }
    if (certLock.owns_lock()) {
        certLock.unlock();
    }
    if (certRet != ERR_OK) {
        APP_LOGE("Restore enterprise resign certs failed, err is %{public}d", certRet);
    }
    return certRet;
}

nlohmann::json BundleBackupService::FilterCertsByCurrentUser(
    const nlohmann::json &certsArray, int32_t currentUserId) const
{
    nlohmann::json filtered = nlohmann::json::array();
    for (const auto &item : certsArray) {
        if (!item.is_object() || !item.contains(ServiceConstants::BACKUP_CERT_USER_ID_KEY) ||
            !item.at(ServiceConstants::BACKUP_CERT_USER_ID_KEY).is_number_integer()) {
            APP_LOGW("skip cert item without valid userId");
            continue;
        }
        int32_t userId = item.at(ServiceConstants::BACKUP_CERT_USER_ID_KEY).get<int32_t>();
        if (userId != currentUserId) {
            // Other users' certs are restored in their own sessions; a file from the
            // legacy all-user format is degraded gracefully by dropping them.
            APP_LOGW("userId %{public}d is not current user %{public}d, skip its certs", userId, currentUserId);
            continue;
        }
        filtered.push_back(item);
    }
    return filtered;
}

#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
ErrCode BundleBackupService::BackupDefaultApps(int32_t activeUserId, nlohmann::json &defaultApps) const
{
    if (activeUserId == Constants::INVALID_USERID) {
        // Fail the segment instead of producing a backup without default apps.
        APP_LOGE("get current active userId failed, skip default app backup");
        return ERR_APPEXECFWK_BACKUP_INVALID_PARAMETER;
    }
    std::map<std::string, Element> infos;
    ErrCode ret = DefaultAppMgr::GetInstance().GetDefaultApplicationBackupData(activeUserId, infos);
    if (ret != ERR_OK) {
        APP_LOGE("get default app data failed, err is %{public}d", ret);
        return ret;
    }
    if (infos.empty()) {
        APP_LOGI("no default app data to backup for userId %{public}d", activeUserId);
        return ERR_OK;
    }
    nlohmann::json item;
    item[ServiceConstants::BACKUP_DEFAULT_APP_USER_ID_KEY] = activeUserId;
    item[ServiceConstants::BACKUP_DEFAULT_APP_INFOS_KEY] = infos;
    defaultApps.push_back(item);
    APP_LOGI("backup default apps for userId %{public}d, size %{public}zu", activeUserId, infos.size());
    return ERR_OK;
}

ErrCode BundleBackupService::RestoreDefaultApps(int32_t activeUserId, const nlohmann::json &defaultApps) const
{
    if (!defaultApps.is_array()) {
        APP_LOGE("Invalid default apps json structure, not an array");
        return ERR_APPEXECFWK_BACKUP_INVALID_JSON_STRUCTURE;
    }
    if (activeUserId == Constants::INVALID_USERID) {
        APP_LOGE("get current active userId failed, skip default app restore");
        return ERR_APPEXECFWK_BACKUP_INVALID_PARAMETER;
    }
    nlohmann::json filtered = FilterDefaultAppsByCurrentUser(defaultApps, activeUserId);
    for (const auto &item : filtered) {
        if (!item.is_object() || !item.contains(ServiceConstants::BACKUP_DEFAULT_APP_INFOS_KEY)) {
            APP_LOGW("skip default app item without infos");
            continue;
        }
        if (!item.at(ServiceConstants::BACKUP_DEFAULT_APP_INFOS_KEY).is_object()) {
            APP_LOGW("skip default app item whose infos is not an object");
            continue;
        }
        std::map<std::string, Element> infos;
        for (const auto &infoItem : item.at(ServiceConstants::BACKUP_DEFAULT_APP_INFOS_KEY).items()) {
            Element element;
            if (!DefaultAppData::ParseElement(infoItem.value(), element)) {
                APP_LOGW("skip default app element for type %{public}s", infoItem.key().c_str());
                continue;
            }
            if (!DefaultAppMgr::VerifyElementFormat(element)) {
                APP_LOGW("skip invalid default app element for type %{public}s", infoItem.key().c_str());
                continue;
            }
            // The backup key is the authoritative type.
            element.type = infoItem.key();
            infos[infoItem.key()] = element;
        }
        ErrCode ret = DefaultAppMgr::GetInstance().SetDefaultApplicationRestoreData(activeUserId, infos);
        if (ret != ERR_OK) {
            APP_LOGE("restore default app data failed, err is %{public}d", ret);
            return ret;
        }
    }
    return ERR_OK;
}

nlohmann::json BundleBackupService::FilterDefaultAppsByCurrentUser(
    const nlohmann::json &defaultAppsArray, int32_t currentUserId) const
{
    nlohmann::json filtered = nlohmann::json::array();
    for (const auto &item : defaultAppsArray) {
        if (!item.is_object() || !item.contains(ServiceConstants::BACKUP_DEFAULT_APP_USER_ID_KEY)) {
            APP_LOGW("skip default app item without userId");
            continue;
        }
        const nlohmann::json& userIdJson = item.at(ServiceConstants::BACKUP_DEFAULT_APP_USER_ID_KEY);
        if (!userIdJson.is_number_integer() && !userIdJson.is_number_unsigned()) {
            APP_LOGW("skip default app item with non-integer userId");
            continue;
        }
        // Read as uint64_t (a plain static_cast); the range check below rejects
        // out-of-range values.
        uint64_t userIdValue = userIdJson.get<uint64_t>();
        if (userIdValue < static_cast<uint64_t>(Constants::START_USERID) ||
            userIdValue > static_cast<uint64_t>(std::numeric_limits<int32_t>::max())) {
            APP_LOGW("skip default app item with invalid userId %{public}llu",
                static_cast<unsigned long long>(userIdValue));
            continue;
        }
        int32_t userId = static_cast<int32_t>(userIdValue);
        if (userId != currentUserId) {
            // Other users' default apps are restored in their own sessions.
            APP_LOGW("userId %{public}d is not current user %{public}d, skip its default apps",
                userId, currentUserId);
            continue;
        }
        filtered.push_back(item);
    }
    return filtered;
}
#endif  // BUNDLE_FRAMEWORK_DEFAULT_APP
}  // namespace AppExecFwk
}  // namespace OHOS
