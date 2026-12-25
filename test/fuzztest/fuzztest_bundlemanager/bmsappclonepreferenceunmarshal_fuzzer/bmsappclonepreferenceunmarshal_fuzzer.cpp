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

#include <cstddef>
#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>

#include "clone/app_clone_preference.h"
#include "parcel.h"

#include "bmsappclonepreferenceunmarshal_fuzzer.h"
#include "bms_fuzztest_util.h"

using namespace OHOS::AppExecFwk;
namespace OHOS {
bool Bmsappclonepreferenceunmarshal(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0) {
        return false;
    }
    Parcel dataParcel;
    FuzzedDataProvider fdp(data, size);
    if (!dataParcel.WriteInt32(fdp.ConsumeIntegral<int32_t>())) {
        return false;
    }
    if (!dataParcel.WriteInt32(fdp.ConsumeIntegral<int32_t>())) {
        return false;
    }
    dataParcel.RewindRead(0);
    auto *result = AppClonePreference::Unmarshalling(dataParcel);
    if (result == nullptr) {
        return false;
    }
    delete result;
    return true;
}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr) {
        return 0;
    }
    OHOS::Bmsappclonepreferenceunmarshal(data, size);
    return 0;
}
