/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#include "installd/installd_permission_mgr.h"

#include "app_log_tag_wrapper.h"
#include "ipc_skeleton.h"

namespace OHOS {
namespace AppExecFwk {
bool InstalldPermissionMgr::VerifyCallingPermission(int32_t uid)
{
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    if (callingUid == uid) {
        return true;
    }
    LOG_E(BMS_TAG_INSTALLD, "VerifyCallingPermission failed, uid = %{public}d, calling uid = %{public}d",
        uid, callingUid);
    return false;
}

// Production no-op stubs for the test injection knobs declared in the header.
// The real (non-mock) build never calls them; they exist so every target that
// links this TU (production + non-BUNDLE_FRAMEWORK_RETURN_FALSE tests) resolves
// the symbol. The mock installd_permission_mgr.cpp provides the real behavior
// under BUNDLE_FRAMEWORK_RETURN_FALSE.
void SetVerifyCallingPermissionResultForTest(bool result)
{
    (void)result;
}

void ResetVerifyCallingPermissionResultForTest() {}
} // AppExecFwk
} // OHOS