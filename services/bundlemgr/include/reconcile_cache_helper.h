/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_RECONCILE_CACHE_HELPER_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_RECONCILE_CACHE_HELPER_H

#include <cstdint>
#include <string>

#include "inner_bundle_info.h"
#include "ipc/reconcile_cache_param.h"

namespace OHOS {
namespace AppExecFwk {
/**
 * @brief Assemble the bundle-level reconcile cache record from the persisted
 *        bundle info (install success hook and OTA rebuild share this mapping).
 *
 *        Field mapping (spec R-1, v2 field set):
 *        - bundleName: the effective bundle name (normal app: bundleName;
 *          dual-mode secondary clone app: +clone-10000+bundleName, derived
 *          from the persisted clone-app flag) — also the cache file name;
 *        - versionCode: InnerBundleInfo::GetVersionCode;
 *        - entry triple + visibility: InnerBundleInfo::GetMainAbilityInfo;
 *        - isSystemApp: InnerBundleInfo::IsSystemApp;
 *        - modules: InnerBundleInfo::GetInnerModuleInfos (name + hapPath).
 *
 *        The record content is bundle-level (no user-dimension field); v11
 *        stores a single shared copy per bundle under the public cache
 *        directory, so no user-dimension addressing exists on the write or
 *        remove path either.
 */
class ReconcileCacheHelper {
public:
    /**
     * @brief Build the cache record for one bundle.
     * @param info Indicates the persisted inner bundle info (post-install state).
     * @param param Output: the assembled bundle-level cache record.
     * @return Returns true on success; returns false if the info is invalid
     *         (empty bundle name).
     */
    static bool BuildParam(const InnerBundleInfo &info, ReconcileCacheParam &param);

    /**
     * @brief Create (or same-name replace) the single shared cache record
     *        for one bundle through the installd IPC (public directory,
     *        bundle-level addressing).
     *
     *        Shared write point for the per-bundle create hooks, e.g.
     *        BaseBundleInstaller::HandleReconcileCache (rebuild branch) and
     *        BundleMultiUserInstaller::InstallExistedApp. Best-effort:
     *        failures are only logged and never propagated to the caller; the
     *        install result is never touched.
     * @param info Indicates the persisted inner bundle info; the record
     *        content is bundle-level, so any up-to-date snapshot of the
     *        bundle works.
     */
    static void CreateCache(const InnerBundleInfo &info);

    /**
     * @brief Remove the cache record by the effective bundle name resolved
     *        from the info the same way BuildParam does (persisted clone-app
     *        flag wins), so a removal always addresses the file the write
     *        created. Best-effort (INV-3): failures are only logged.
     * @param info Indicates the bundle info of the removed record.
     */
    static void RemoveCache(const InnerBundleInfo &info);

    /**
     * @brief Remove the cache record by the explicit effective bundle name
     *        (the storage key the write used, e.g. the installer-context
     *        name on the rollback path where the in-flight info may not
     *        carry the final clone-app flag yet). Best-effort (INV-3):
     *        failures are only logged.
     * @param bundleName Indicates the effective cache bundle name.
     */
    static void RemoveCache(const std::string &bundleName);

    /**
     * @brief Update-failure rollback restore: rebuild the bundle's single
     *        shared cache record from the pre-update info (atomic same-name
     *        replace), so the file matches the DB state the rollback
     *        restores (v12, R-15). If the rebuild fails (or the info is
     *        invalid), fall back to removal — DB-old + cache-missing is the
     *        reconcile-repairable terminal state; a stale record of the
     *        failed update must not survive. Best-effort (INV-3).
     * @param oldInfo Indicates the pre-update bundle info the DB rollback
     *        restores.
     */
    static void RestoreCache(const InnerBundleInfo &oldInfo);

    /**
     * @brief Collapse the user set of the bundle's cache record on a
     *        per-user removal (v13, R-17): per-user uninstall and user
     *        deletion both land here. Remove the userId from the derived
     *        set, atomically rewrite the record when other users remain
     *        (the same-name replace the install path uses), drop the file
     *        when the set becomes empty — a record of a bundle no user has
     *        installed must not survive. Shared-bundle HSPs carry no user
     *        dimension: the call is a no-op for them. The info must still
     *        contain the removed user — call BEFORE the per-user DB removal
     *        (INV-8: cache before DB). Best-effort (INV-3): failures are
     *        only logged.
     * @param info Indicates the pre-removal bundle info (DB current state).
     * @param removedUserId Indicates the user being removed.
     */
    static void UpdateCacheOnUserRemoval(const InnerBundleInfo &info, int32_t removedUserId);
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_RECONCILE_CACHE_HELPER_H
