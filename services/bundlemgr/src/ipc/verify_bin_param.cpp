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

#include "ipc/verify_bin_param.h"

#include "app_log_wrapper.h"
#include "bundle_constants.h"
#include "parcel_macro.h"
#include "string_ex.h"

namespace OHOS {
namespace AppExecFwk {
bool VerifyBinParam::ReadFromParcel(Parcel &parcel)
{
    bundleName = Str16ToStr8(parcel.ReadString16());
    appIdentifier = Str16ToStr8(parcel.ReadString16());
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, userId);
    int32_t binFilePathsSize;
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, binFilePathsSize);
    if (binFilePathsSize < 0 || binFilePathsSize > Constants::MAX_JSON_ARRAY_LENGTH) {
        return false;
    }
    CONTAINER_SECURITY_VERIFY(parcel, binFilePathsSize, &binFilePaths);
    for (int32_t i = 0; i < binFilePathsSize; ++i) {
        std::string binFilePath = Str16ToStr8(parcel.ReadString16());
        binFilePaths.emplace_back(binFilePath);
    }
    int32_t permissionControlModesSize = 0;
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, permissionControlModesSize);
    CONTAINER_SECURITY_VERIFY(parcel, permissionControlModesSize, &permissionControlModes);
    for (int32_t i = 0; i < permissionControlModesSize; ++i) {
        int32_t permissionControlModeValue = 0;
        READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, permissionControlModeValue);
        permissionControlModes.emplace_back(permissionControlModeValue);
    }
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Bool, parcel, isDebug);
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, sessionId);
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Bool, parcel, isUninstall);
    for (uint32_t i = 0; i < BMS_PERMISSION_BITMAP_WORD_NUM; ++i) {
        READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Uint32, parcel, permMap[i]);
    }
    return true;
}

bool VerifyBinParam::Marshalling(Parcel &parcel) const
{
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, Str8ToStr16(bundleName));
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, Str8ToStr16(appIdentifier));
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, userId);
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, binFilePaths.size());
    for (auto &item : binFilePaths) {
        WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(String16, parcel, Str8ToStr16(item));
    }
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, permissionControlModes.size());
    for (auto &item : permissionControlModes) {
        WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, item);
    }
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Bool, parcel, isDebug);
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, parcel, sessionId);
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Bool, parcel, isUninstall);
    for (uint32_t i = 0; i < BMS_PERMISSION_BITMAP_WORD_NUM; ++i) {
        WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Uint32, parcel, permMap[i]);
    }
    return true;
}

VerifyBinParam *VerifyBinParam::Unmarshalling(Parcel &parcel)
{
    VerifyBinParam *param = new (std::nothrow) VerifyBinParam();
    if (param != nullptr && !param->ReadFromParcel(parcel)) {
        APP_LOGE("read VerifyBinParam from parcel failed");
        delete param;
        param = nullptr;
    }
    return param;
}
}  // namespace AppExecFwk
}  // namespace OHOS
