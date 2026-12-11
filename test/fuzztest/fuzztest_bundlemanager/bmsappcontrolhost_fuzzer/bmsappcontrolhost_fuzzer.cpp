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

#define private public
#include "bmsappcontrolhost_fuzzer.h"

#include <cstddef>
#include <cstdint>
 #include <fuzzer/FuzzedDataProvider.h>

#include "app_control_host.h"
#include "securec.h"
 #include "bms_fuzztest_util.h"

using namespace OHOS::AppExecFwk;
namespace OHOS {
constexpr uint32_t CODE_MAX = 33;

bool DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
{
    AppControlHost appControlHost;
    MessageParcel datas;
    MessageParcel reply;
    appControlHost.HandleAddAppInstallControlRule(datas, reply);
    appControlHost.HandleDeleteAppInstallControlRule(datas, reply);
    appControlHost.HandleCleanAppRunningControlRule(datas, reply);
    appControlHost.HandleGetAppRunningControlRule(datas, reply);
    appControlHost.HandleGetAppRunningControlRuleResult(datas, reply);
    appControlHost.HandleAddAppRunningControlRule(datas, reply);
    appControlHost.HandleDeleteAppRunningControlRule(datas, reply);

    FuzzedDataProvider fdp(data, size);
    uint8_t code = fdp.ConsumeIntegralInRange<uint8_t>(0, CODE_MAX);
    std::u16string descriptor = AppControlHost::GetDescriptor();
    datas.WriteInterfaceToken(descriptor);
    datas.WriteBuffer(data, size);
    datas.RewindRead(0);
    MessageOption option;
    appControlHost.OnRemoteRequest(code, datas, reply, option);

    // Cover remaining Handle* IPC handlers directly with a fuzzed parcel.
    // Each handler reads its own parameters from the parcel; rewind before every
    // call so every handler is exercised with the full fuzzed buffer from offset 0.
    MessageParcel fuzzedData;
    MessageParcel fuzzedReply;
    std::u16string handleDescriptor = AppControlHost::GetDescriptor();
    fuzzedData.WriteInterfaceToken(handleDescriptor);
    fuzzedData.WriteBuffer(data, size);
    fuzzedData.RewindRead(0);
    appControlHost.HandleCleanAppInstallControlRule(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleGetAppInstallControlRule(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleConfirmAppJumpControlRule(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleAddAppJumpControlRule(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleDeleteAppJumpControlRule(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleDeleteRuleByCallerBundleName(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleDeleteRuleByTargetBundleName(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleGetAppJumpControlRule(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleSetDisposedStatus(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleGetDisposedStatus(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleDeleteDisposedStatus(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleSetDisposedRule(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleSetDisposedRules(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleDeleteDisposedRules(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleGetDisposedRule(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleGetDisposedRules(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleGetDisposedRulesBySetter(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleGetAbilityRunningControlRule(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleGetDisposedRuleForCloneApp(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleSetDisposedRuleForCloneApp(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleDeleteDisposedRuleForCloneApp(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleSetUninstallDisposedRule(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleGetUninstallDisposedRule(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleDeleteUninstallDisposedRule(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleSetRecoverDisposedRule(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleGetRecoverDisposedRule(fuzzedData, fuzzedReply);
    fuzzedData.RewindRead(0);
    appControlHost.HandleDeleteRecoverDisposedRule(fuzzedData, fuzzedReply);
    return true;
}
}

// Fuzzer entry point.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    if (data == nullptr) {
        return 0;
    }
    OHOS::DoSomethingInterestingWithMyAPI(data, size);
    return 0;
}