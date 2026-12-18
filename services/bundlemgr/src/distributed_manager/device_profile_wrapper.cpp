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

#include <cstdint>
#include <string>

#include "distributed_device_profile_client.h"

namespace OHOS {
namespace AppExecFwk {
extern "C" __attribute__((visibility("default")))
int32_t BmsGetDeviceProfileOsSysCap(const std::string& deviceId, std::string& osSysCap)
{
    DistributedDeviceProfile::DeviceProfile profile;
    int32_t result = DistributedDeviceProfile::DistributedDeviceProfileClient::GetInstance().GetDeviceProfile(
        deviceId, profile);
    if (result != 0) {
        return result;
    }
    osSysCap = profile.GetOsSysCap();
    return 0;
}
} // namespace AppExecFwk
} // namespace OHOS
