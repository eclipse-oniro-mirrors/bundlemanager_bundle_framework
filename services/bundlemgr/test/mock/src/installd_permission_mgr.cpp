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

#include "app_log_wrapper.h"
#include "ipc_skeleton.h"

namespace OHOS {
namespace AppExecFwk {
#ifdef BUNDLE_FRAMEWORK_RETURN_FALSE
// CC-25 fix: the bare `return false` made it impossible for any test in a
// BUNDLE_FRAMEWORK_RETURN_FALSE target to reach code past the permission gate
// (e.g. InstalldHostImpl::ResolveVnodePath's vnode==0 → PARAM_ERROR branch),
// because setuid(FOUNDATION_UID) is ignored by the mock. The existing
// SetXxxForTest injection pattern (see accesstoken_kit.h mock) is reused here:
// g_verifyResult defaults to false (preserving the historical deny-all behavior
// every other case in these targets relies on), and a case that needs to pass
// the gate calls SetVerifyCallingPermissionResultForTest(true) then restores
// false. g_isOverridden=false short-circuits to the default branch below.
namespace {
bool g_verifyResult = false;
bool g_isOverridden = false;
} // namespace

void SetVerifyCallingPermissionResultForTest(bool result)
{
    g_verifyResult = result;
    g_isOverridden = true;
}

void ResetVerifyCallingPermissionResultForTest()
{
    g_verifyResult = false;
    g_isOverridden = false;
}

bool InstalldPermissionMgr::VerifyCallingPermission(int32_t uid)
{
    if (g_isOverridden) {
        return g_verifyResult;
    }
    return false;
}
#else
void SetVerifyCallingPermissionResultForTest(bool result)
{
    (void)result;
}

void ResetVerifyCallingPermissionResultForTest() {}

bool InstalldPermissionMgr::VerifyCallingPermission(int32_t uid)
{
    return true;
}
#endif
} // AppExecFwk
} // OHOS