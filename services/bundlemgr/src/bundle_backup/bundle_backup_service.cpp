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

#include <mutex>
#include <shared_mutex>

#include "account_helper.h"
#include "app_log_wrapper.h"
#include "bundle_constants.h"
#include "bundle_mgr_service.h"
#include "enterprise_cert_backup_helper.h"
#include "parameters.h"
#include "shortcut_data_storage_rdb.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
// Const, type-checked key lookup used by the backup element shape checks.
bool HasStringKey(const nlohmann::json &item, const char *key)
{
    return item.contains(key) && item.at(key).is_string();
}

bool HasIntegerKey(const nlohmann::json &item, const char *key)
{
    return item.contains(key) && item.at(key).is_number_integer();
}
}  // namespace

BundleBackupService::BundleBackupService()
{
    shortcutStorage_ = std::make_shared<ShortcutDataStorageRdb>();
    dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
}

BundleBackupService::~BundleBackupService() {}

ErrCode BundleBackupService::OnBackup(nlohmann::json &jsonObject)
{
    // v3 marker-array envelope: [ {"__version__":3}, ...shortcut elements,
    // ...cert elements ]. The file stays a JSON array so that a device without the v2
    // object reader can still restore it: that device's FilterShortcutJson drops every
    // element without a BUNDLE_NAME string key (the marker and the cert elements carry
    // none), so it restores the shortcuts and skips the rest. The v2 object envelope
    // failed that restore outright.
    // Segments are appended independently; the first failure in shortcut -> cert order
    // is returned as-is (the caller only checks OK/fail). On non-ERR_OK the caller writes
    // no file and returns no fd, so no partial backup is produced.
    // Shortcut elements must keep their uppercase v1 keys byte-identical; see
    // BACKUP_SHORTCUT_ENTRY_*_KEY and IsValidShortcutBackupEntry.
    jsonObject = nlohmann::json::array();
    nlohmann::json marker = nlohmann::json::object();
    marker[ServiceConstants::BACKUP_MARKER_VERSION_KEY] = ServiceConstants::BACKUP_MARKER_FORMAT_VERSION;
    jsonObject.push_back(marker);
    ErrCode shortcutRet = AppendShortcutElements(jsonObject);
    ErrCode certRet = AppendCertElements(jsonObject);
    ErrCode backupRet = shortcutRet != ERR_OK ? shortcutRet : certRet;
    APP_LOGI("OnBackup finish, shortcut: %{public}d, cert: %{public}d, ret: %{public}d",
        shortcutRet, certRet, backupRet);
    return backupRet;
}

ErrCode BundleBackupService::AppendShortcutElements(nlohmann::json &jsonObject) const
{
    ErrCode shortcutRet = ERR_OK;
    nlohmann::json shortcuts = nlohmann::json::array();
    if (!shortcutStorage_->GetAllTableDataToJson(shortcuts)) {
        APP_LOGE("Failed to get shortcuts from storage");
        shortcutRet = ERR_APPEXECFWK_DB_GET_DATA_ERROR;
    }
    // Five-key guard: GetAllTableDataToJson writes a key only when its column read
    // succeeds, so a partially-read row must be dropped here.
    size_t droppedShortcuts = 0;
    for (auto it = shortcuts.begin(); it != shortcuts.end();) {
        if (!IsValidShortcutBackupEntry(*it)) {
            it = shortcuts.erase(it);
            ++droppedShortcuts;
            continue;
        }
        ++it;
    }
    if (droppedShortcuts > 0) {
        // Aggregate count only, never a per-element log inside the loop.
        APP_LOGW("drop incomplete shortcut backup entries, count: %{public}zu", droppedShortcuts);
    }
    for (const auto &shortcut : shortcuts) {
        jsonObject.push_back(shortcut);
    }
    return shortcutRet;
}

ErrCode BundleBackupService::AppendCertElements(nlohmann::json &jsonObject) const
{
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
    // One element per cert, wrapped in its segment key so that the restore side can
    // recognize it by that key instead of by the inner field names.
    for (const auto &cert : certs) {
        nlohmann::json element = nlohmann::json::object();
        element[ServiceConstants::BACKUP_ENTERPRISE_CERTS_KEY] = cert;
        jsonObject.push_back(element);
    }
    return certRet;
}

ErrCode BundleBackupService::OnRestore(nlohmann::json &jsonObject)
{
    if (dataMgr_ == nullptr) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    if (jsonObject.is_array()) {
        // Legacy v1 array or v3 marker-array envelope, told apart by the version marker.
        return RestoreBackupArray(jsonObject);
    }
    // v2 object envelope, written by devices that support the cert backup but not the
    // marker array: kept as a read branch so those already-produced backup files stay
    // restorable.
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

bool BundleBackupService::IsBackupVersionMarker(const nlohmann::json &item) const
{
    // Strict shape: exactly one integer member. A marker look-alike with extra keys is
    // treated as segment data or an unknown element, never as a generational tag.
    return item.is_object() && item.size() == 1 &&
        item.contains(ServiceConstants::BACKUP_MARKER_VERSION_KEY) &&
        item.at(ServiceConstants::BACKUP_MARKER_VERSION_KEY).is_number_integer();
}

bool BundleBackupService::IsValidShortcutBackupEntry(const nlohmann::json &item) const
{
    // Types mirror what UpdateAllShortcuts reads: BUNDLE_NAME/SHORTCUT_ID via
    // get<std::string>, USER_ID/APP_INDEX via get<int>, and SHORTCUT_INFO via dump()
    // (any JSON type is safe, presence is enough). At() is const access throughout;
    // operator[] would silently insert nulls.
    return item.is_object() &&
        HasStringKey(item, ServiceConstants::BACKUP_SHORTCUT_ENTRY_BUNDLE_NAME_KEY) &&
        HasStringKey(item, ServiceConstants::BACKUP_SHORTCUT_ENTRY_SHORTCUT_ID_KEY) &&
        HasIntegerKey(item, ServiceConstants::BACKUP_SHORTCUT_ENTRY_USER_ID_KEY) &&
        HasIntegerKey(item, ServiceConstants::BACKUP_SHORTCUT_ENTRY_APP_INDEX_KEY) &&
        item.contains(ServiceConstants::BACKUP_SHORTCUT_ENTRY_INFO_KEY);
}

bool BundleBackupService::IsEnterpriseCertBackupEntry(const nlohmann::json &item) const
{
    // Exactly one key, so that an element carrying other keys besides the cert is never
    // taken for a cert element.
    return item.is_object() && item.size() == 1 &&
        item.contains(ServiceConstants::BACKUP_ENTERPRISE_CERTS_KEY) &&
        item.at(ServiceConstants::BACKUP_ENTERPRISE_CERTS_KEY).is_object();
}

void BundleBackupService::SplitBackupArray(const nlohmann::json &jsonArray, nlohmann::json &shortcuts,
    nlohmann::json &certs) const
{
    shortcuts = nlohmann::json::array();
    certs = nlohmann::json::array();
    size_t droppedUnknown = 0;
    for (const auto &item : jsonArray) {
        if (IsBackupVersionMarker(item)) {
            continue;
        }
        if (IsValidShortcutBackupEntry(item)) {
            shortcuts.push_back(item);
            continue;
        }
        if (IsEnterpriseCertBackupEntry(item)) {
            certs.push_back(item.at(ServiceConstants::BACKUP_ENTERPRISE_CERTS_KEY));
            continue;
        }
        // Unknown shape: drop it for forward compatibility. An old device would erase
        // it too, because every element that matters to such a device carries BUNDLE_NAME.
        ++droppedUnknown;
    }
    if (droppedUnknown > 0) {
        // Aggregate count only, never a per-element log inside the loop.
        APP_LOGW("drop unknown backup elements, count: %{public}zu", droppedUnknown);
    }
}

ErrCode BundleBackupService::RestoreBackupArray(nlohmann::json &jsonArray)
{
    // Marker scan over the whole array: a repeated marker or an out-of-range version is
    // rejected with the same semantics as the v2 object path.
    bool hasMarker = false;
    for (const auto &item : jsonArray) {
        if (!IsBackupVersionMarker(item)) {
            continue;
        }
        if (hasMarker) {
            APP_LOGE("duplicate version marker element");
            return ERR_APPEXECFWK_BACKUP_INVALID_JSON_STRUCTURE;
        }
        hasMarker = true;
        // is_number_integer() is true for signed and unsigned values. Read as uint64_t
        // (a plain static_cast that cannot throw under -fno-exceptions) so that a
        // negative value or one beyond the int32 range is rejected instead of wrapping.
        uint64_t markerVersion = item.at(ServiceConstants::BACKUP_MARKER_VERSION_KEY).get<uint64_t>();
        if (markerVersion == 0 ||
            markerVersion > static_cast<uint64_t>(ServiceConstants::BACKUP_MARKER_FORMAT_VERSION)) {
            APP_LOGE("Unsupported backup version: %{public}llu",
                static_cast<unsigned long long>(markerVersion));
            return ERR_APPEXECFWK_BACKUP_INVALID_JSON_STRUCTURE;
        }
    }
    if (!hasMarker) {
        // Legacy v1 format: shortcuts only.
        dataMgr_->FilterShortcutJson(jsonArray);
        if (!shortcutStorage_->UpdateAllShortcuts(jsonArray)) {
            APP_LOGE("Failed to clear shortcut table");
            return ERR_APPEXECFWK_DB_UPDATE_ERROR;
        }
        return ERR_OK;
    }
    // v3 marker array: split by element shape, then restore each segment with the same
    // semantics as the v2 object path. A shortcut failure does not block the cert
    // segment; the first failure in shortcut -> cert order is returned as-is.
    nlohmann::json shortcuts = nlohmann::json::array();
    nlohmann::json certs = nlohmann::json::array();
    SplitBackupArray(jsonArray, shortcuts, certs);
    dataMgr_->FilterShortcutJson(shortcuts);
    ErrCode shortcutRet = ERR_OK;
    if (!shortcutStorage_->UpdateAllShortcuts(shortcuts)) {
        APP_LOGE("Failed to clear shortcut table");
        shortcutRet = ERR_APPEXECFWK_DB_UPDATE_ERROR;
    }
    ErrCode certRet = RestoreEnterpriseCerts(certs);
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
}  // namespace AppExecFwk
}  // namespace OHOS
