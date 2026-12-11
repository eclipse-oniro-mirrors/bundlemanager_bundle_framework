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

#include <shared_mutex>
#include <string>
#include <vector>

#include "appexecfwk_errors.h"
#include "bundle_constants.h"
#include "bundle_data_mgr.h"
#include "bundle_util.h"

namespace OHOS {
namespace AppExecFwk {

// Link-time stubs for BmsBundleCommonEventMgrTest: the target compiles
// bundle_common_event_mgr.cpp without the full BundleDataMgr/BundleUtil
// implementation. NotifyBundleStatus references these members, so the linker
// needs one definition each; the tests never execute them because they pass a
// null dataMgr and never take the enterprise branch.
int32_t BundleUtil::GetUserIdByUid(int32_t uid)
{
    if (uid <= Constants::INVALID_UID) {
        return Constants::INVALID_USERID;
    }
    return uid / Constants::BASE_USER_RANGE;
}

std::shared_mutex &BundleDataMgr::GetStatusCallbackMutex()
{
    static std::shared_mutex mutex;
    return mutex;
}

std::vector<sptr<IBundleStatusCallback>> BundleDataMgr::GetCallBackList() const
{
    return {};
}

std::vector<int32_t> BundleDataMgr::GetUserIds(const std::string &bundleName) const
{
    return {};
}

ErrCode BundleDataMgr::GetApplicationInfoV9(const std::string &appName, int32_t flags, int32_t userId,
    ApplicationInfo &appInfo, const int32_t appIndex) const
{
    return ERR_APPEXECFWK_SERVICE_NOT_READY;
}

std::vector<std::string> BundleDataMgr::GetAllowListenBundleNames(const std::string &bundleName) const
{
    return {};
}

void BundleDataMgr::NotifyBundleEventCallback(const EventFwk::CommonEventData &eventData) const
{
}

}  // namespace AppExecFwk
}  // namespace OHOS
