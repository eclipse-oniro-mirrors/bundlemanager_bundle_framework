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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_VERIFY_BIN_PARAM_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_VERIFY_BIN_PARAM_H

#include <string>
#include <vector>

#include "message_parcel.h"
#include "permission_bitmap_helper.h"

namespace OHOS {
namespace AppExecFwk {
struct VerifyBinParam : public Parcelable {
    std::string bundleName;
    std::string appIdentifier;
    int32_t userId;
    std::vector<std::string> binFilePaths;
    std::vector<int32_t> permissionControlModes;
    bool isDebug = false;
    // SPM session id allocated by access token service; 0 means legacy mode (SPM OFF)
    int32_t sessionId = 0;
    // true: notify BSS uninstall (no bin paths); false: install/register bins
    bool isUninstall = false;
    // opcode bitmap of the bundle's requested permissions (all-zero means no
    // permission); fixed word count, no length field - mirrors HapBinInstallParam
    // of libsps_binary_security_sdk
    uint32_t permMap[BMS_PERMISSION_BITMAP_WORD_NUM] = {0};

    bool ReadFromParcel(Parcel &parcel);
    virtual bool Marshalling(Parcel &parcel) const override;
    static VerifyBinParam *Unmarshalling(Parcel &parcel);
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_VERIFY_BIN_PARAM_H
