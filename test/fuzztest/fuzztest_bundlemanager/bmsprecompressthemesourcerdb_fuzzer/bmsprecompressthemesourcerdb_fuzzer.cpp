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

#include "pre_compress_theme_resource_rdb.h"
#include "bundle_resource/resource_info.h"
#include "bundle_resource_info.h"

#include "bmsprecompressthemesourcerdb_fuzzer.h"
#include "bms_fuzztest_util.h"

using namespace OHOS::AppExecFwk;
using namespace OHOS::AppExecFwk::BMSFuzzTestUtil;
namespace OHOS {

bool DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);

    PreCompressThemeResourceRdb rdb;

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

    // Build fuzzed foreground/background blobs
    uint8_t blobSize = fdp.ConsumeIntegral<uint8_t>() % 32;
    for (uint8_t i = 0; i < blobSize; ++i) {
        resourceInfo.foreground_.push_back(fdp.ConsumeIntegral<uint8_t>());
        resourceInfo.background_.push_back(fdp.ConsumeIntegral<uint8_t>());
    }

    // AddPreCompressThemeResource
    int32_t userId = GenerateRandomUser(fdp);
    rdb.AddPreCompressThemeResource(userId, resourceInfo);

    // Add with empty ResourceInfo
    ResourceInfo emptyInfo;
    rdb.AddPreCompressThemeResource(userId, emptyInfo);

    // Add with Constants::START_USERID
    rdb.AddPreCompressThemeResource(Constants::START_USERID, resourceInfo);

    // DeletePreCompressThemeResource (bundleName + userId overload)
    std::string bundleName = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    rdb.DeletePreCompressThemeResource(bundleName, userId);
    rdb.DeletePreCompressThemeResource(resourceInfo.bundleName_, Constants::START_USERID);
    rdb.DeletePreCompressThemeResource("", userId);

    // DeletePreCompressThemeResource (bundleName only overload)
    rdb.DeletePreCompressThemeResource(bundleName);
    rdb.DeletePreCompressThemeResource(resourceInfo.bundleName_);
    rdb.DeletePreCompressThemeResource("");

    // DeletePreCompressThemeResourceForUser
    rdb.DeletePreCompressThemeResourceForUser(userId);
    rdb.DeletePreCompressThemeResourceForUser(Constants::START_USERID);

    // GetPreCompressThemeResources with various flags
    std::vector<std::string> bundleNames;
    uint8_t nameCount = fdp.ConsumeIntegral<uint8_t>() % 8;
    for (uint8_t i = 0; i < nameCount; ++i) {
        bundleNames.push_back(fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH));
    }

    std::map<std::string, BundleResourceInfo> themeResourceInfos;
    uint32_t flags = fdp.ConsumeIntegral<uint32_t>();
    rdb.GetPreCompressThemeResources(userId, bundleNames, flags, themeResourceInfos);

    // Test with specific flag combinations
    rdb.GetPreCompressThemeResources(userId, bundleNames,
        static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ALL), themeResourceInfos);
    rdb.GetPreCompressThemeResources(userId, bundleNames,
        static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_ICON), themeResourceInfos);
    rdb.GetPreCompressThemeResources(userId, bundleNames,
        static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_DRAWABLE_DESCRIPTOR), themeResourceInfos);
    rdb.GetPreCompressThemeResources(userId, bundleNames, 0, themeResourceInfos);

    // Test with empty bundleNames vector
    std::vector<std::string> emptyNames;
    rdb.GetPreCompressThemeResources(userId, emptyNames, flags, themeResourceInfos);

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
