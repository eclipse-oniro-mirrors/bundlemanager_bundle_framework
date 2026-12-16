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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_BACKUP_SERVICE_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_BACKUP_SERVICE_H

#include "appexecfwk_errors.h"
#include "bundle_data_mgr.h"
#include "nlohmann/json.hpp"
#include "shortcut_data_storage_interface.h"
#include "singleton.h"

namespace OHOS {
namespace AppExecFwk {

class BundleBackupService : public DelayedSingleton<BundleBackupService> {
public:
    BundleBackupService();
    ~BundleBackupService();

    ErrCode OnBackup(nlohmann::json &jsonObject);
    ErrCode OnRestore(nlohmann::json &jsonObject);

private:
    // Shortcut segment of OnBackup: read the shortcut rows, drop the incomplete ones
    // and append the rest as shortcut elements.
    [[nodiscard]] ErrCode AppendShortcutElements(nlohmann::json &jsonObject) const;
    // Cert segment of OnBackup: cert lock, current-user snapshot, and each cert appended
    // as a {"enterpriseResignCerts": {...}} element.
    [[nodiscard]] ErrCode AppendCertElements(nlohmann::json &jsonObject) const;
    // Restore a top-level JSON array: without a version marker it is the legacy v1
    // shortcut-only array; with one it is the v3 marker-array envelope (see
    // BACKUP_MARKER_VERSION_KEY) and is split by element shape into segments.
    [[nodiscard]] ErrCode RestoreBackupArray(nlohmann::json &jsonArray);
    // True only for a strict version-marker element: an object with exactly one
    // integer member BACKUP_MARKER_VERSION_KEY. Anything else is segment data or an
    // unknown element, never a generational tag.
    [[nodiscard]] bool IsBackupVersionMarker(const nlohmann::json &item) const;
    // Five-key shortcut guard (BUNDLE_NAME/SHORTCUT_ID strings, USER_ID and APP_INDEX
    // integers, SHORTCUT_INFO present). GetAllTableDataToJson writes a key only when
    // its column read succeeds, so a partially-read row must be dropped at backup time:
    // it would otherwise reach an old device's UpdateAllShortcuts, which reads these
    // keys with get<T>() but without type checks.
    [[nodiscard]] bool IsValidShortcutBackupEntry(const nlohmann::json &item) const;
    // True for a cert element: an object with the single key BACKUP_ENTERPRISE_CERTS_KEY
    // whose value is an object.
    [[nodiscard]] bool IsEnterpriseCertBackupEntry(const nlohmann::json &item) const;
    // Split a v3 marker array into the shortcut and cert segment arrays by element
    // shape; unknown shapes are dropped (old devices erase them anyway).
    void SplitBackupArray(const nlohmann::json &jsonArray, nlohmann::json &shortcuts,
        nlohmann::json &certs) const;
    // Cert segment of OnRestore: structure check, enterprise-device gate, cert
    // lock and current-user scoped restore.
    ErrCode RestoreEnterpriseCerts(const nlohmann::json &certs);
    // Keep only cert items belonging to currentUserId (per-user backup model).
    nlohmann::json FilterCertsByCurrentUser(const nlohmann::json &certsArray, int32_t currentUserId) const;

    std::shared_ptr<IShortcutDataStorage> shortcutStorage_;
    std::shared_ptr<BundleDataMgr> dataMgr_;
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_BACKUP_SERVICE_H