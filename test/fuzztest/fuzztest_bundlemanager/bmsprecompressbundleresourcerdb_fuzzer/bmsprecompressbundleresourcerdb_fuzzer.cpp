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
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>
#include <fuzzer/FuzzedDataProvider.h>

#include "pre_compress_bundle_resource_rdb.h"
#include "bundle_resource/resource_info.h"
#include "bundle_resource_info.h"

#include "bmsprecompressbundleresourcerdb_fuzzer.h"
#include "bms_fuzztest_util.h"

using namespace OHOS::AppExecFwk;
using namespace OHOS::AppExecFwk::BMSFuzzTestUtil;
namespace OHOS {

bool DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);

    PreCompressBundleResourceRdb rdb;

    // Build a fuzzed ResourceInfo
    ResourceInfo resourceInfo;
    resourceInfo.bundleName_ = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    resourceInfo.moduleName_ = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    resourceInfo.abilityName_ = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    resourceInfo.label_ = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    resourceInfo.icon_ = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    resourceInfo.hapPath_ = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    resourceInfo.appIndex_ = fdp.ConsumeIntegral<int32_t>();
    resourceInfo.labelId_ = fdp.ConsumeIntegral<uint32_t>();
    resourceInfo.iconId_ = fdp.ConsumeIntegral<uint32_t>();

    // Build a fuzzed label map
    std::map<std::string, std::string> labelMap;
    uint8_t labelCount = fdp.ConsumeIntegral<uint8_t>() % 8;
    for (uint8_t i = 0; i < labelCount; ++i) {
        std::string lang = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
        std::string label = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
        labelMap[lang] = label;
    }

    // AddPreCompressBundleResource
    uint32_t versionCode = fdp.ConsumeIntegral<uint32_t>();
    rdb.AddPreCompressBundleResource(versionCode, labelMap, resourceInfo);

    // Add with empty label map
    std::map<std::string, std::string> emptyLabelMap;
    rdb.AddPreCompressBundleResource(versionCode, emptyLabelMap, resourceInfo);

    // Add with empty ResourceInfo
    ResourceInfo emptyInfo;
    rdb.AddPreCompressBundleResource(versionCode, labelMap, emptyInfo);

    // DeletePreCompressBundleResource
    std::string bundleName = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    rdb.DeletePreCompressBundleResource(bundleName);
    rdb.DeletePreCompressBundleResource(resourceInfo.bundleName_);
    rdb.DeletePreCompressBundleResource("");

    // GetPreCompressBundleResources with various flags
    std::vector<std::string> bundleNames;
    uint8_t nameCount = fdp.ConsumeIntegral<uint8_t>() % 8;
    for (uint8_t i = 0; i < nameCount; ++i) {
        bundleNames.push_back(fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH));
    }

    std::vector<BundleResourceInfo> bundleResourceInfos;
    uint32_t flags = fdp.ConsumeIntegral<uint32_t>();
    rdb.GetPreCompressBundleResources(bundleNames, flags, bundleResourceInfos);

    // Test with specific flag combinations
    rdb.GetPreCompressBundleResources(bundleNames,
        static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ALL), bundleResourceInfos);
    rdb.GetPreCompressBundleResources(bundleNames,
        static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_LABEL), bundleResourceInfos);
    rdb.GetPreCompressBundleResources(bundleNames,
        static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_ICON), bundleResourceInfos);
    rdb.GetPreCompressBundleResources(bundleNames, 0, bundleResourceInfos);

    // Test with empty bundleNames vector
    std::vector<std::string> emptyNames;
    rdb.GetPreCompressBundleResources(emptyNames, flags, bundleResourceInfos);

    // GetAllPreCompressBundleResourceVersion
    auto versions = rdb.GetAllPreCompressBundleResourceVersion();

    return true;
}
}

// Fuzzer entry point.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::DoSomethingInterestingWithMyAPI(data, size);
    return 0;
}
