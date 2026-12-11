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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_RECONCILE_CACHE_PARAM_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_RECONCILE_CACHE_PARAM_H

#include <cstdint>
#include <string>
#include <vector>

#include "message_parcel.h"

namespace OHOS {
namespace AppExecFwk {
// One module record of the bundle: module name and its hap path.
struct ReconcileCacheModule {
    std::string moduleName;
    std::string hapPath;
};

// Reconcile cache record carried between BMS(SA 401) and installd(SA 511).
// Per-user record: the userId addressing parameter travels in the IPC method
// signature, not in this struct. bundleName holds the effective bundle name
// (normal app: bundleName; dual-mode secondary app: +clone-10000+bundleName),
// which is also the cache file name inside the user directory.
struct ReconcileCacheParam : public Parcelable {
    std::string bundleName;
    uint32_t versionCode = 0;
    // Entry ability pair: moduleName/abilityName. The entry bundle name is not
    // carried separately: it always equals bundleName, so it was removed from
    // the record (cache format v3).
    std::string entryModuleName;
    std::string entryAbilityName;
    // Visibility of the entry ability.
    bool entryVisible = true;
    bool isSystemApp = false;
    // Bundle type of the application: the raw int32 value of
    // ApplicationInfo::BundleType (APP=0/ATOMIC_SERVICE=1/SHARED=2/...),
    // kept as a plain basic type so the record stays self-describing
    // basic types only.
    int32_t bundleType = 0;
    // Module list of the bundle: name + hapPath (variable length).
    std::vector<ReconcileCacheModule> modules;
    // Users that have this bundle installed (v13): derived from the
    // persisted per-user bundle info map (sorted, unique, ascending);
    // shared-bundle HSPs (BundleType::SHARED — system-level and inter-app,
    // no user concept) always carry the empty array. File format v4.
    std::vector<int32_t> userIds;

    bool ReadFromParcel(Parcel &parcel);
    bool Marshalling(Parcel &parcel) const override;
    static ReconcileCacheParam *Unmarshalling(Parcel &parcel);
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_RECONCILE_CACHE_PARAM_H
