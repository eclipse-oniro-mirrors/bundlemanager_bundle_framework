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

#include "bundle_isolation_helper.h"

#include "bundle_service_constants.h"
#include "install_param.h"
#include "parameters.h"

namespace OHOS {
namespace AppExecFwk {
// First-call-initialized capability cache.
std::atomic<int8_t> BundleIsolationHelper::deviceIsolationCache_ = CACHE_UNSET;

bool BundleIsolationHelper::IsBundleIsolationEnabled()
{
    // Cache after first call: the switch is consumed only on low-frequency write
    // paths (install/update/new-user creation); query paths never read it. The first call
    // snapshots the system parameter; a missing or unreadable parameter defaults to
    // "false" (fail-closed). The strict equality with "true" locks the value
    // convention on both sides. Concurrent first calls each read the parameter and
    // publish a complete snapshot: the atomic load/store keeps the cache race-free
    // (release store / acquire load), last write wins, no torn or half states.
    int8_t cached = deviceIsolationCache_.load(std::memory_order_acquire);
    if (cached == CACHE_UNSET) {
        bool enabled = OHOS::system::GetParameter(ServiceConstants::PARAM_BUNDLE_ISOLATION, "false") ==
            ServiceConstants::BMS_TRUE;
        deviceIsolationCache_.store(enabled ? CACHE_ON : CACHE_OFF, std::memory_order_release);
        return enabled;
    }
    return cached == CACHE_ON;
}

bool BundleIsolationHelper::IsIsolationEffective(const InstallParam &installParam)
{
    // Capability gate AND intent gate: isolation takes effect only when the device
    // enables it and this request explicitly asks for it.
    return IsIsolationEffective(IsBundleIsolationEnabled(), installParam.IsUserIsolateInstall());
}

bool BundleIsolationHelper::IsIsolationEffective(bool deviceEnabled, bool markPresent)
{
    // The combination semantics live only here: the InstallParam overload above
    // and EvaluateIsolateInstallGate's truth table both consume this form, so a
    // rule change lands in exactly one place.
    return deviceEnabled && markPresent;
}
}  // namespace AppExecFwk
}  // namespace OHOS
