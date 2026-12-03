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

#include "plugin/plugin_bundle_info.h"
#include "parcel.h"

#include "nlohmann/json.hpp"
#include "json_serializer.h"

#include "bmspluginbundleinfounmarshal_fuzzer.h"
#include "bms_fuzztest_util.h"

using namespace OHOS::AppExecFwk;
using namespace OHOS::AppExecFwk::BMSFuzzTestUtil;
namespace OHOS {
constexpr uint32_t MAX_SIZE = 2;
// BMS_PARCELABLE_UNMARSHAL_FUZZ(PluginBundleInfo, Bmspluginbundleinfounmarshal)
// Expanded below so the uncovered PluginBundleInfo public methods can also be
// exercised before the return: Unmarshalling, to_json/from_json,
// GetAbilityInfoByName, GetExtensionInfoByName, GetHapModuleInfo, ReadExtensionInfos.
bool Bmspluginbundleinfounmarshal(const uint8_t* data, size_t size)
{
    Parcel dataParcel;
    FuzzedDataProvider fdp(data, size);
    PluginBundleInfo obj;
    (void)fdp;
    if (!obj.Marshalling(dataParcel)) { return false; }
    dataParcel.RewindRead(0);
    PluginBundleInfo *result = new (std::nothrow) PluginBundleInfo();
    if (result == nullptr) { return false; }
    bool ret = result->ReadFromParcel(dataParcel);

    // Exercise the static Unmarshalling factory on the marshalled parcel.
    dataParcel.RewindRead(0);
    PluginBundleInfo *unmarshalled = PluginBundleInfo::Unmarshalling(dataParcel);

    // Build a populated object so the query helpers and JSON serializers run
    // their "found" branches as well as the empty / not-found ones.
    PluginBundleInfo populated;
    populated.pluginBundleName = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    populated.label = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    populated.icon = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    populated.versionName = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    populated.appIdentifier = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    populated.appId = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    populated.codePath = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    populated.nativeLibraryPath = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    populated.iconId = fdp.ConsumeIntegral<uint32_t>();
    populated.labelId = fdp.ConsumeIntegral<uint32_t>();
    populated.versionCode = fdp.ConsumeIntegral<uint32_t>();
    populated.isDeveloperDistribution = fdp.ConsumeBool();
    GenerateApplicationInfo(fdp, populated.appInfo);

    std::string moduleName = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    PluginModuleInfo moduleInfo;
    moduleInfo.moduleName = moduleName;
    moduleInfo.description = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    moduleInfo.hapPath = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    moduleInfo.cpuAbi = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    moduleInfo.nativeLibraryPath = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    moduleInfo.packageName = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    moduleInfo.compileMode = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    moduleInfo.descriptionId = fdp.ConsumeIntegral<uint32_t>();
    moduleInfo.isLibIsolated = fdp.ConsumeBool();
    moduleInfo.compressNativeLibs = fdp.ConsumeBool();
    populated.pluginModuleInfos.emplace_back(std::move(moduleInfo));

    std::string abilityName = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    AbilityInfo abilityInfo;
    GenerateAbilityInfo(fdp, abilityInfo);
    abilityInfo.name = abilityName;
    abilityInfo.moduleName = moduleName;
    std::string abilityKey = std::string(".") + moduleName + std::string(".") + abilityName;
    populated.abilityInfos.emplace(abilityKey, abilityInfo);

    std::string extensionName = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    ExtensionAbilityInfo extensionInfo;
    GenerateExtensionAbilityInfo(fdp, extensionInfo);
    extensionInfo.name = extensionName;
    extensionInfo.moduleName = moduleName;
    populated.extensionInfos.emplace(extensionName, extensionInfo);

    // to_json / from_json round-trip over the whole object graph.
    nlohmann::json jsonObj;
    to_json(jsonObj, populated);
    PluginBundleInfo fromJsonObj;
    from_json(jsonObj, fromJsonObj);

    // Query helpers: matching names hit the "found" branches.
    AbilityInfo foundAbility;
    populated.GetAbilityInfoByName(abilityName, moduleName, foundAbility);
    ExtensionAbilityInfo foundExtension;
    populated.GetExtensionInfoByName(extensionName, moduleName, foundExtension);
    HapModuleInfo hapInfo;
    populated.GetHapModuleInfo(moduleName, hapInfo);

    // Query helpers: arbitrary names hit the "not found" branches.
    AbilityInfo missAbility;
    populated.GetAbilityInfoByName(fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH),
        fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH), missAbility);
    ExtensionAbilityInfo missExtension;
    populated.GetExtensionInfoByName(fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH),
        fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH), missExtension);
    HapModuleInfo missHap;
    populated.GetHapModuleInfo(fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH), missHap);

    // ReadExtensionInfos driven by a fuzzed parcel (exercises size parsing/verify).
    Parcel extParcel;
    extParcel.WriteInt32(fdp.ConsumeIntegralInRange<int32_t>(0, MAX_SIZE));
    populated.ReadExtensionInfos(extParcel);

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
    OHOS::Bmspluginbundleinfounmarshal(data, size);
    return 0;
}
