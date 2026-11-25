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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_INSTALL_HNP_PARAM_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_INSTALL_HNP_PARAM_H

#include <string>

#include "message_parcel.h"
#include "permission_bitmap_helper.h"

namespace OHOS {
namespace AppExecFwk {
struct InstallHnpParam : public Parcelable {
    std::string userId;
    std::string hnpRootPath;
    std::string hapPath;
    std::string cpuAbi;
    std::string packageName;
    std::string appIdentifier;
    /**
    * vector of independentSign hnp path
    * type/package
    */
    std::vector<std::string> hnpPaths;
    // SPM session id allocated by access token service; 0 means legacy mode (SPM OFF)
    int32_t sessionId = 0;
    bool isSideloadApp = false;
    // opcode bitmap of the app's requested permissions; permissionBitmapLen
    // is the number of valid words (0 means no permission carried)
    uint32_t permissionBitmap[BMS_PERMISSION_BITMAP_WORD_NUM] = {0};
    uint32_t permissionBitmapLen = 0;

    bool ReadFromParcel(Parcel &parcel);
    virtual bool Marshalling(Parcel &parcel) const override;
    static InstallHnpParam *Unmarshalling(Parcel &parcel);
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_INSTALL_HNP_PARAM_H
