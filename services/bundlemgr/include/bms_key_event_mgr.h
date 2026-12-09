/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#ifndef FOUNDATION_BUNDLEMANAGER_BUNDLE_FRAMEWORK_SERVICES_BMS_KEY_EVENT_MGR_H
#define FOUNDATION_BUNDLEMANAGER_BUNDLE_FRAMEWORK_SERVICES_BMS_KEY_EVENT_MGR_H

#include <atomic>
#include <mutex>
#include <string>

namespace OHOS {
namespace AppExecFwk {
class BmsKeyEventMgr {
public:
    static bool IsMainBundle(const std::string &bundleName);
    static void ProcessMainBundleStatusFinally();

    // Send bootevent.bms.register.ready in cleanup mode (BMS is ready and can receive the SA clean callback).
    // Distinct from ProcessMainBundleStatusFinally's main.bundles.ready: cleanup mode does not load bundles, it only
    // sends register.ready so the SA clean framework can dispatch OnClean based on it.
    static void ProcessRegisterReady();

    static void ProcessMainBundleInstallFailed(const std::string &bundleName, int32_t errCode);

private:
    static std::atomic<bool> isMainBundleReady_;
    static std::mutex paramMutex_;
};
} // namespace AppExecFwk
} // namespace OHOS
#endif // FOUNDATION_BUNDLEMANAGER_BUNDLE_FRAMEWORK_SERVICES_BMS_KEY_EVENT_MGR_H
