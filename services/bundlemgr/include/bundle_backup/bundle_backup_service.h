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
    // Restore a backup in the v2 object format. Do not modify this function any more.
    ErrCode RestoreV2Object(nlohmann::json &jsonObject);
    // Restore a backup in the array format: shortcut elements, wrapped cert elements and
    // wrapped default app elements.
    ErrCode RestoreBackupArray(nlohmann::json &jsonArray);
    // Pick the cert elements out of a backup array and return the inner cert objects.
    nlohmann::json FilterEnterpriseCertsJson(const nlohmann::json &jsonArray) const;
    // Cert segment of OnRestore: structure check, enterprise-device gate, cert
    // lock and current-user scoped restore.
    ErrCode RestoreEnterpriseCerts(const nlohmann::json &certs);
    // Keep only cert items belonging to currentUserId (per-user backup model).
    nlohmann::json FilterCertsByCurrentUser(const nlohmann::json &certsArray, int32_t currentUserId) const;
    // Pick the default app elements out of a backup array and return the inner {userId, infos}
    // objects.
    nlohmann::json FilterDefaultAppsJson(const nlohmann::json &jsonArray) const;
    // Default app segment of OnBackup: put the default apps of activeUserId into defaultApps
    // as one {userId, infos} item.
    ErrCode BackupDefaultApps(int32_t activeUserId, nlohmann::json &defaultApps) const;
    // Default app segment of OnRestore: validate the items of the active user and merge them
    // into the default app settings.
    ErrCode RestoreDefaultApps(int32_t activeUserId, const nlohmann::json &defaultApps) const;
    // Keep only default app items belonging to currentUserId.
    nlohmann::json FilterDefaultAppsByCurrentUser(const nlohmann::json &defaultAppsArray, int32_t currentUserId) const;

    std::shared_ptr<IShortcutDataStorage> shortcutStorage_;
    std::shared_ptr<BundleDataMgr> dataMgr_;
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_BACKUP_SERVICE_H