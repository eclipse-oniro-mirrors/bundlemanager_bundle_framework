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

#include "plugin/plugin_module_info.h"
#include "parcel.h"

#include "nlohmann/json.hpp"
#include "json_serializer.h"

#include "bmspluginmoduleinfounmarshal_fuzzer.h"
#include "bms_fuzztest_util.h"

using namespace OHOS::AppExecFwk;
using namespace OHOS::AppExecFwk::BMSFuzzTestUtil;
namespace OHOS {
// BMS_PARCELABLE_UNMARSHAL_FUZZ(PluginModuleInfo, Bmspluginmoduleinfounmarshal)
// Expanded below so the uncovered PluginModuleInfo public methods can also be
// exercised before the return: Unmarshalling and to_json/from_json.
bool Bmspluginmoduleinfounmarshal(const uint8_t* data, size_t size)
{
    Parcel dataParcel;
    FuzzedDataProvider fdp(data, size);
    PluginModuleInfo obj;
    (void)fdp;
    if (!obj.Marshalling(dataParcel)) { return false; }
    dataParcel.RewindRead(0);
    PluginModuleInfo *result = new (std::nothrow) PluginModuleInfo();
    if (result == nullptr) { return false; }
    bool ret = result->ReadFromParcel(dataParcel);

    // Exercise the static Unmarshalling factory on the marshalled parcel.
    dataParcel.RewindRead(0);
    PluginModuleInfo *unmarshalled = PluginModuleInfo::Unmarshalling(dataParcel);

    // Build a populated object so the JSON serializers run with varied data.
    PluginModuleInfo populated;
    populated.moduleName = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    populated.description = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    populated.hapPath = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    populated.cpuAbi = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    populated.nativeLibraryPath = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    populated.packageName = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    populated.compileMode = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    populated.moduleArkTSMode = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    populated.descriptionId = fdp.ConsumeIntegral<uint32_t>();
    populated.compressNativeLibs = fdp.ConsumeBool();
    populated.isLibIsolated = fdp.ConsumeBool();
    populated.nativeLibraryFileNames = GenerateStringArray(fdp);

    // to_json / from_json round-trip.
    nlohmann::json jsonObj;
    to_json(jsonObj, populated);
    PluginModuleInfo fromJsonObj;
    from_json(jsonObj, fromJsonObj);

    delete unmarshalled;
    delete result;
    result = nullptr;
    return ret;
}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr) {
        return 0;
    }
    OHOS::Bmspluginmoduleinfounmarshal(data, size);
    return 0;
}
