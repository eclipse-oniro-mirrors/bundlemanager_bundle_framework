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
#ifdef BMS_USER_AUTH_FRAMEWORK_ENABLED
#include "migrate_data_user_auth_callback.h"

#include <chrono>

#include "appexecfwk_errors.h"

namespace OHOS {
namespace AppExecFwk {
static constexpr int32_t WAIT_TIME = 5;
static constexpr int32_t MS_PER_MINUTE = 60 * 1000;
using namespace OHOS::UserIam::UserAuth;
MigrateDataUserAuthCallback::MigrateDataUserAuthCallback()
    : result_(ERR_BUNDLE_MANAGER_MIGRATE_DATA_USER_AUTHENTICATION_TIME_OUT)
{}
MigrateDataUserAuthCallback::~MigrateDataUserAuthCallback() {}
void MigrateDataUserAuthCallback::OnAcquireInfo(int32_t module, uint32_t acquireInfo, const Attributes &extraInfo) {}

void MigrateDataUserAuthCallback::OnResult(int32_t result, const Attributes &extraInfo)
{
    if (isComplete_.load()) {
        return;
    }
    result_.store(result);
    if (isComplete_.exchange(true)) {
        return;
    }
    resultPromise_.set_value(result);
}

int32_t MigrateDataUserAuthCallback::GetUserAuthResult()
{
    if (isComplete_.load()) {
        return result_.load();
    }
    // timeout waiting for WAIT_TIME minutes, unless overridden by waitTimeoutMs_
    int32_t configuredTimeoutMs = waitTimeoutMs_.load();
    int32_t waitTimeoutMs = configuredTimeoutMs > 0 ? configuredTimeoutMs : WAIT_TIME * MS_PER_MINUTE;
    if (future_.wait_for(std::chrono::milliseconds(waitTimeoutMs)) == std::future_status::ready) {
        return future_.get();
    }
    return result_.load();
}
} // namespace AppExecFwk
} // namespace OHOS
#endif // BMS_USER_AUTH_FRAMEWORK_ENABLED