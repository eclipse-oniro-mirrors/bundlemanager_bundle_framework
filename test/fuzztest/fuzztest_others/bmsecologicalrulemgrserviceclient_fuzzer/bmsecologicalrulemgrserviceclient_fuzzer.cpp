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

#include "bmsecologicalrulemgrserviceclient_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>

#define private public
#include "bms_ecological_rule_mgr_service_client.h"

using Want = OHOS::AAFwk::Want;
using namespace OHOS::AppExecFwk;
namespace OHOS {
constexpr size_t STRING_MAX_LENGTH = 128;

bool DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0) {
        return false;
    }
    FuzzedDataProvider fdp(data, size);
    BmsEcologicalRuleMgrServiceDeathRecipient bmsEcologicalRuleMgrServiceDeathRecipient;
    wptr<IRemoteObject> object = nullptr;
    bmsEcologicalRuleMgrServiceDeathRecipient.OnRemoteDied(object);
    sptr<IRemoteObject> object1;
    BmsEcologicalRuleMgrServiceProxy bmsEcologicalRuleMgrServiceProxy(object1);
    Want want;
    want.SetAction(fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH));
    BmsCallerInfo callerInfo;
    callerInfo.uid = fdp.ConsumeIntegral<int32_t>();
    BmsExperienceRule rule;
    bmsEcologicalRuleMgrServiceProxy.QueryFreeInstallExperience(want, callerInfo, rule);
    std::shared_ptr<BmsEcologicalRuleMgrServiceClient> bmsEcologicalRuleMgrServiceClient =
        DelayedSingleton<BmsEcologicalRuleMgrServiceClient>::GetInstance();
    if (bmsEcologicalRuleMgrServiceClient == nullptr) {
        return false;
    }
    bmsEcologicalRuleMgrServiceClient->CheckConnectService();
    return true;
}
} // namespace OHOS

// Fuzzer entry point.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr) {
        return 0;
    }
    OHOS::DoSomethingInterestingWithMyAPI(data, size);
    return 0;
}