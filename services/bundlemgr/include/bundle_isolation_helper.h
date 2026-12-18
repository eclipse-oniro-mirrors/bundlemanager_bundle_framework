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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_ISOLATION_HELPER_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_ISOLATION_HELPER_H

#include <atomic>
#include <cstdint>

namespace OHOS {
namespace AppExecFwk {

struct InstallParam;  // forward declaration; the full type is only needed in the .cpp

// Helper for the user-isolate installation gating (dual-gate model):
// the device capability gate (system parameter const.bms.supportBundleIsolation) AND the
// per-request intent gate (the InstallParam marker) must both hold for isolation to take
// effect. Query paths never consult the gates - read compatibility is unconditional.
class BundleIsolationHelper {
public:
    // Whether the device enables user-isolate installation (capability gate).
    // The system parameter is read exactly once - on the first call - and the answer
    // is cached in deviceIsolationCache_; every later call reads the cache. A
    // missing or unreadable parameter means "false": the device does not support
    // isolation (fail-closed). The switch is consumed only on low-frequency write
    // paths (install/update/new-user creation); query paths never read it.
    // Tests do not set the system parameter: they write deviceIsolationCache_
    // directly (CACHE_ON/CACHE_OFF), or restore CACHE_UNSET to re-arm the one-shot
    // parameter read of the first call.
    static bool IsBundleIsolationEnabled();

    // Whether isolation takes effect for this install request:
    // IsBundleIsolationEnabled() AND installParam.IsUserIsolateInstall().
    static bool IsIsolationEffective(const InstallParam &installParam);

    // Raw-input form of the overload above: the single source of the
    // "capability gate AND intent gate" combination. EvaluateIsolateInstallGate
    // consumes it with its already-derived inputs (the truth-table tests drive
    // raw bool combinations), so the gate table and the InstallParam overload
    // can never fork into two sources of the same semantics.
    static bool IsIsolationEffective(bool deviceEnabled, bool markPresent);

private:
    // Cached device capability switch: the first
    // IsBundleIsolationEnabled() call reads the system parameter once and stores
    // the answer here; later calls read the cache. A const.* parameter is
    // read-only at runtime, so the snapshot cannot drift from the persisted
    // value. Tests verify the gate by writing this member directly instead of
    // setting the system parameter (the test TUs compile with private opened),
    // or by restoring CACHE_UNSET to re-arm the first-call parameter read.
    static std::atomic<int8_t> deviceIsolationCache_;

    // Cache states: UNSET arms the one-shot parameter read; OFF/ON are the
    // cached answers. int8_t (not bool) so the "not yet initialized" state is
    // distinguishable from a cached "false".
    static constexpr int8_t CACHE_UNSET = -1;
    static constexpr int8_t CACHE_OFF = 0;
    static constexpr int8_t CACHE_ON = 1;
};
}  // namespace AppExecFwk
}  // namespace OHOS

#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_ISOLATION_HELPER_H
