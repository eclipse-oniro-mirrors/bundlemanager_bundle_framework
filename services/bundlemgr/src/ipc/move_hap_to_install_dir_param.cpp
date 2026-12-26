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

#include "ipc/move_hap_to_install_dir_param.h"

#include <string>

#include "app_log_wrapper.h"
#include "parcel_macro.h"
#include "string_ex.h"

namespace OHOS {
namespace AppExecFwk {
bool MoveHapToInstallDirParam::ReadFromParcel(Parcel &parcel)
{
    std::u16string bundleNameVal;
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, bundleNameVal);
    bundleName = Str16ToStr8(bundleNameVal);
    std::u16string modulePackageVal;
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, modulePackageVal);
    modulePackage = Str16ToStr8(modulePackageVal);
    std::u16string hapFileNameVal;
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, hapFileNameVal);
    hapFileName = Str16ToStr8(hapFileNameVal);
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Bool, parcel, isUpdate);
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Bool, parcel, isFeatureNeedUninstall);
    return true;
}

bool MoveHapToInstallDirParam::Marshalling(Parcel &parcel) const
{
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, Str8ToStr16(bundleName));
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, Str8ToStr16(modulePackage));
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, Str8ToStr16(hapFileName));
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Bool, parcel, isUpdate);
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Bool, parcel, isFeatureNeedUninstall);
    return true;
}

MoveHapToInstallDirParam *MoveHapToInstallDirParam::Unmarshalling(Parcel &parcel)
{
    MoveHapToInstallDirParam *info = new (std::nothrow) MoveHapToInstallDirParam();
    if (info != nullptr && !info->ReadFromParcel(parcel)) {
        APP_LOGE("MoveHapToInstallDirParam read from parcel failed");
        delete info;
        info = nullptr;
    }
    return info;
}

std::string MoveHapToInstallDirParam::ToString() const
{
    return "[ bundleName = " + bundleName
            + ", modulePackage = " + modulePackage
            + ", hapFileName = " + hapFileName
            + ", isUpdate = " + (isUpdate ? "true" : "false")
            + ", isFeatureNeedUninstall = " + (isFeatureNeedUninstall ? "true" : "false") + "]";
}
}  // namespace AppExecFwk
}  // namespace OHOS
