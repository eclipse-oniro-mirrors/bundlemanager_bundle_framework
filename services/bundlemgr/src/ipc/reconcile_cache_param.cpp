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

#include "ipc/reconcile_cache_param.h"

#include "app_log_wrapper.h"
#include "bundle_constants.h"
#include "parcel_macro.h"
#include "string_ex.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
// Container size limits against malicious parcel: userIds count (v13).
constexpr int32_t MAX_USER_ID_COUNT = 1024;
}  // namespace

bool ReconcileCacheParam::ReadFromParcel(Parcel &parcel)
{
    std::u16string bundleNameVal;
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, bundleNameVal);
    bundleName = Str16ToStr8(bundleNameVal);
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Uint32, parcel, versionCode);
    std::u16string entryModuleNameVal;
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, entryModuleNameVal);
    entryModuleName = Str16ToStr8(entryModuleNameVal);
    std::u16string entryAbilityNameVal;
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, entryAbilityNameVal);
    entryAbilityName = Str16ToStr8(entryAbilityNameVal);
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Bool, parcel, entryVisible);
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Bool, parcel, isSystemApp);
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, bundleType);

    int32_t moduleSize;
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, moduleSize);
    if (moduleSize < 0 || moduleSize > Constants::MAX_JSON_ARRAY_LENGTH) {
        APP_LOGE("invalid modules size %{public}d", moduleSize);
        return false;
    }
    CONTAINER_SECURITY_VERIFY(parcel, moduleSize, &modules);
    modules.resize(static_cast<size_t>(moduleSize));
    for (int32_t i = 0; i < moduleSize; ++i) {
        std::u16string moduleNameVal;
        READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, moduleNameVal);
        modules[i].moduleName = Str16ToStr8(moduleNameVal);
        std::u16string hapPathVal;
        READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, hapPathVal);
        modules[i].hapPath = Str16ToStr8(hapPathVal);
    }
    // v13: the user set rides after the module list (same field order as
    // file format v4).
    int32_t userIdSize;
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, userIdSize);
    if (userIdSize < 0 || userIdSize > MAX_USER_ID_COUNT) {
        APP_LOGE("invalid userIds size %{public}d", userIdSize);
        return false;
    }
    CONTAINER_SECURITY_VERIFY(parcel, userIdSize, &userIds);
    userIds.resize(static_cast<size_t>(userIdSize));
    for (int32_t i = 0; i < userIdSize; ++i) {
        READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, userIds[i]);
    }
    return true;
}

bool ReconcileCacheParam::Marshalling(Parcel &parcel) const
{
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, Str8ToStr16(bundleName));
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Uint32, parcel, versionCode);
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, Str8ToStr16(entryModuleName));
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, Str8ToStr16(entryAbilityName));
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Bool, parcel, entryVisible);
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Bool, parcel, isSystemApp);
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, bundleType);

    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, static_cast<int32_t>(modules.size()));
    for (const auto &module : modules) {
        WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, Str8ToStr16(module.moduleName));
        WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, Str8ToStr16(module.hapPath));
    }
    // v13: the user set rides after the module list (same field order as
    // file format v4).
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, static_cast<int32_t>(userIds.size()));
    for (int32_t userId : userIds) {
        WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, userId);
    }
    return true;
}

ReconcileCacheParam *ReconcileCacheParam::Unmarshalling(Parcel &parcel)
{
    ReconcileCacheParam *info = new (std::nothrow) ReconcileCacheParam();
    if (info != nullptr && !info->ReadFromParcel(parcel)) {
        APP_LOGE("read reconcile cache param from parcel failed");
        delete info;
        info = nullptr;
    }
    return info;
}
}  // namespace AppExecFwk
}  // namespace OHOS
