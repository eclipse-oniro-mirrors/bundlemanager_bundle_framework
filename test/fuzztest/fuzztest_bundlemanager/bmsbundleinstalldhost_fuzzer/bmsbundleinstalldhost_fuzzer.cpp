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
#include "bmsbundleinstalldhost_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>
#include "bundle_framework_services_ipc_interface_code.h"
#include "ipc/installd_host.h"
#include "ipc/reconcile_cache_param.h"
#include "bundle_mgr_service.h"
#include "message_parcel.h"
#include "securec.h"
#include "bms_fuzztest_util.h"

using namespace OHOS::AppExecFwk;
using namespace OHOS::AppExecFwk::BMSFuzzTestUtil;
namespace OHOS {
constexpr uint32_t CODE_MAX = 128;
static InstalldHost installdHost;

// Structured-parcel record builder shared by the single-create and
// batch-create reconcile codes: the field set mirrors the structured
// CREATE writer (userIds stays empty — a zero count is the legal minimum
// on the wire).
static ReconcileCacheParam GenReconcileCacheParam(FuzzedDataProvider &fdp)
{
    ReconcileCacheParam param;
    param.bundleName = GenAttackAwareString(fdp, ATTACK_PATH_TRAVERSAL);
    param.versionCode = fdp.ConsumeIntegral<uint32_t>();
    param.entryModuleName = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    param.entryAbilityName = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    param.entryVisible = fdp.ConsumeBool();
    param.isSystemApp = fdp.ConsumeBool();
    param.bundleType = fdp.ConsumeIntegral<int32_t>();
    uint8_t moduleCount = fdp.ConsumeIntegralInRange<uint8_t>(0, 7);
    for (uint8_t i = 0; i < moduleCount; i++) {
        ReconcileCacheModule module;
        module.moduleName = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
        module.hapPath = GenAttackAwareString(fdp, ATTACK_PATH_TRAVERSAL);
        param.modules.push_back(module);
    }
    return param;
}

bool DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
{
    for (uint32_t code = 0; code <= CODE_MAX; code++) {
        MessageParcel datas;
        std::u16string descriptor = InstalldHost::GetDescriptor();
        datas.WriteInterfaceToken(descriptor);
        datas.WriteBuffer(data, size);
        datas.RewindRead(0);
        MessageParcel reply;
        MessageOption option;
        DelayedSingleton<BundleMgrService>::GetInstance()->OnStop();
        installdHost.OnRemoteRequest(code, datas, reply, option);
    }
    // Reconcile cache codes (146-150) sit above CODE_MAX, so the generic
    // loop can never reach them: drive each one with a raw malformed parcel
    // and a structured parcel built in the handler's real read order.
    for (auto code : {InstalldInterfaceCode::CREATE_RECONCILE_CACHE,
        InstalldInterfaceCode::REMOVE_RECONCILE_CACHE,
        InstalldInterfaceCode::PARSE_RECONCILE_CACHE,
        InstalldInterfaceCode::QUERY_ALL_RECONCILE_CACHE,
        InstalldInterfaceCode::BATCH_CREATE_RECONCILE_CACHE}) {
        MessageParcel datas;
        std::u16string descriptor = InstalldHost::GetDescriptor();
        datas.WriteInterfaceToken(descriptor);
        datas.WriteBuffer(data, size);
        datas.RewindRead(0);
        MessageParcel reply;
        MessageOption option;
        DelayedSingleton<BundleMgrService>::GetInstance()->OnStop();
        installdHost.OnRemoteRequest(static_cast<uint32_t>(code), datas, reply, option);
        FuzzedDataProvider fdp(data, size);
        MessageParcel structured;
        structured.WriteInterfaceToken(descriptor);
        if (code == InstalldInterfaceCode::CREATE_RECONCILE_CACHE) {
            // HandleCreateReconcileCache reads ReconcileCacheParam (Parcelable)
            // only — the v11 single-copy layout carries no userId Int32.
            ReconcileCacheParam param = GenReconcileCacheParam(fdp);
            structured.WriteParcelable(&param);
        } else if (code == InstalldInterfaceCode::BATCH_CREATE_RECONCILE_CACHE) {
            // HandleBatchCreateReconcileCache reads Int32 count then count
            // Parcelable records — the structured parcel mirrors that read
            // order. The count stays small so one iteration stays fast; the
            // raw malformed parcel above already drives the count bound
            // validation with unbounded bytes.
            int32_t count = fdp.ConsumeIntegralInRange<int32_t>(0, 4);
            structured.WriteInt32(count);
            for (int32_t i = 0; i < count; i++) {
                ReconcileCacheParam param = GenReconcileCacheParam(fdp);
                structured.WriteParcelable(&param);
            }
        } else if (code == InstalldInterfaceCode::QUERY_ALL_RECONCILE_CACHE) {
            // HandleQueryAllReconcileCache reads no request payload: the
            // token alone is the faithful structured parcel (the reply is
            // driven by on-disk state, not fuzzer input).
        } else {
            // HandleRemoveReconcileCache and HandleParseReconcileCache read
            // bundleName (String16) only — the v11 single-copy layout carries
            // no userId Int32.
            WriteString16Field(structured, fdp);
        }
        MessageParcel structuredReply;
        DelayedSingleton<BundleMgrService>::GetInstance()->OnStop();
        installdHost.OnRemoteRequest(static_cast<uint32_t>(code), structured, structuredReply, option);
    }
    return true;
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    OHOS::DoSomethingInterestingWithMyAPI(data, size);
    return 0;
}