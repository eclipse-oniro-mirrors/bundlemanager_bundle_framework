/*
 * Copyright (c) 2022-2025 Huawei Device Co., Ltd.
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

#ifndef NAPI_JS_DEFAULT_APP_H
#define NAPI_JS_DEFAULT_APP_H

#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
#include "ability_info.h"
#include "bundle_info.h"
#include "want.h"
#endif
#include <map>
#include <string>
#include <vector>

#include "base_cb_info.h"
#include "napi/native_api.h"
#include "napi/native_common.h"
#include "napi/native_node_api.h"

namespace OHOS {
namespace AppExecFwk {
#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
struct DefaultAppCallbackInfo : public BaseCallbackInfo {
    explicit DefaultAppCallbackInfo(napi_env napiEnv) : BaseCallbackInfo(napiEnv) {}

    bool isDefaultApp = false;
    int32_t userId = 0;
    int32_t abilityFlags = 0;
    std::string type;
    OHOS::AAFwk::Want want;
    BundleInfo bundleInfo;
    std::vector<AbilityInfo> abilityInfos;
    std::map<std::string, BundleInfo> bundleInfos;
};
#endif

napi_value IsDefaultApplication(napi_env env, napi_callback_info info);
napi_value IsDefaultApplicationSync(napi_env env, napi_callback_info info);
napi_value GetDefaultApplication(napi_env env, napi_callback_info info);
napi_value GetDefaultApplicationSync(napi_env env, napi_callback_info info);
napi_value GetDefaultApplicationCandidates(napi_env env, napi_callback_info info);
napi_value GetPresetDefaultApplications(napi_env env, napi_callback_info info);
napi_value SetDefaultApplication(napi_env env, napi_callback_info info);
napi_value SetDefaultApplicationSync(napi_env env, napi_callback_info info);
napi_value ResetDefaultApplication(napi_env env, napi_callback_info info);
napi_value ResetDefaultApplicationSync(napi_env env, napi_callback_info info);
napi_value SetDefaultApplicationForAppClone(napi_env env, napi_callback_info info);
}
}
#endif
