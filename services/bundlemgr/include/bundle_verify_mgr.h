/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_VERIFY_MGR_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_VERIFY_MGR_H

#include <cstdint>
#include <mutex>
#include <unordered_map>

#include "appexecfwk_errors.h"
#include "bundle_constants.h"
#include "interfaces/hap_verify.h"

namespace OHOS {
namespace AppExecFwk {

extern const std::unordered_map<Security::Verify::AppDistType, std::string> APP_DISTRIBUTION_TYPE_MAPS;

class BundleVerifyMgr {
public:
    static ErrCode HapVerify(const std::string &filePath, Security::Verify::HapVerifyResult &hapVerifyResult,
        bool readFile = false, const int32_t userId = Constants::INVALID_USERID);
    static void EnableDebug();
    static void DisableDebug();
    static ErrCode ParseHapProfile(const std::string &filePath, Security::Verify::HapVerifyResult &hapVerifyResult,
        bool readFile = false);
    static ErrCode GetHapSignTime(const std::string &bundlePath, int64_t &signTime);

    /**
     * @brief Convert the access token service error code returned by SPM sign
     *        verification (AccessTokenKit::CheckHapSignInfo) into a bundle
     *        framework error code.
     * @param verifyResultCode Indicates the raw error code from the access token service.
     * @return Returns the mapped ERR_APPEXECFWK_* code.
     */
    static ErrCode ConvertHapVerifyResultCode(int32_t verifyResultCode, int32_t ret = 0);

private:
    static std::mutex debugMutex_;
    static bool isDebug_;
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_VERIFY_MGR_H