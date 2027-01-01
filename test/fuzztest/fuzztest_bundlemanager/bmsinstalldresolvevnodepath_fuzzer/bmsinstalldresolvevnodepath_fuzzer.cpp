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

#define private public
#include "bmsinstalldresolvevnodepath_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>

#include "ipc/installd_host.h"
#include "bms_fuzztest_util.h"
#include "message_parcel.h"

using namespace OHOS::AppExecFwk;
using namespace OHOS::AppExecFwk::BMSFuzzTestUtil;

namespace OHOS {

// HandleResolveVnodePath reads a single uint64 vnode from the parcel, then
// drives the privileged ResolveVnodePath chain (InstalldHostImpl →
// InstalldOperator::open_by_handle_at + fstat + readlink + IsUnderBundleCodeRoot).
// Fuzzing covers malformed vnode values (0, uint64 max, huge values) and the
// Parcel boundary — the IPC entry point is SA 511 InstalldInterfaceCode
// RESOLVE_VNODE_PATH = 168. Mirrors bmsinstalldlinkdedupedso_fuzzer pattern.
// N-001: corrected from the stale "166" — the enum value is 168 (see
// bundle_framework_services_ipc_interface_code.h:174).
void FuzzResolveVnodePath(InstalldHost& installdHost, FuzzedDataProvider& fdp)
{
    MessageParcel data;
    PrepareParcel<InstalldHost>(data);
    MessageParcel reply;
    // ConsumeIntegral<uint64_t> covers the full vnode domain the IPC handler
    // reads via data.ReadUint64(): 0 (rejected as PARAM_ERROR), uint64 max,
    // > uint32 max (rejected by ResolveVnodePath), and normal inode values.
    data.WriteUint64(fdp.ConsumeIntegral<uint64_t>());  // vnode
    FinishParcel(data);
    installdHost.HandleResolveVnodePath(data, reply);
}

bool DoSomethingInterestingWithMyAPI(const uint8_t* data, const size_t size)
{
    if (data == nullptr || size == 0) {
        return false;
    }
    FuzzedDataProvider fdp(data, size);
    static InstalldHost installdHost;
    FuzzResolveVnodePath(installdHost, fdp);
    return true;
}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    OHOS::DoSomethingInterestingWithMyAPI(data, size);
    return 0;
}
