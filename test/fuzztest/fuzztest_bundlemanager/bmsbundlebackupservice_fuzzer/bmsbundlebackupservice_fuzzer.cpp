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
#include <fuzzer/FuzzedDataProvider.h>

#include "bundle_backup_service.h"
#include "nlohmann/json.hpp"

#include "bmsbundlebackupservice_fuzzer.h"
#include "bms_fuzztest_util.h"

using namespace OHOS::AppExecFwk;
using namespace OHOS::AppExecFwk::BMSFuzzTestUtil;
namespace OHOS {

bool DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);

    auto backupService = DelayedSingleton<BundleBackupService>::GetInstance();
    if (backupService == nullptr) {
        return false;
    }

    // Build a structured JSON object matching OnRestore's expected format.
    // Format: { "version": <int>, "shortcuts": [...], "enterpriseCerts": [...] }
    nlohmann::json restoreJson;
    restoreJson["version"] = fdp.ConsumeIntegral<int32_t>();
    restoreJson["shortcuts"] = nlohmann::json::array();
    uint8_t shortcutCount = fdp.ConsumeIntegral<uint8_t>() % 5;
    for (uint8_t i = 0; i < shortcutCount; ++i) {
        nlohmann::json shortcut;
        shortcut["bundleName"] = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
        shortcut["id"] = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
        restoreJson["shortcuts"].push_back(shortcut);
    }
    // Enterprise certs array with userId/alias/content
    nlohmann::json certsArray = nlohmann::json::array();
    uint8_t certCount = fdp.ConsumeIntegral<uint8_t>() % 5;
    for (uint8_t i = 0; i < certCount; ++i) {
        nlohmann::json cert;
        cert["userId"] = fdp.ConsumeIntegral<int32_t>();
        cert["alias"] = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
        cert["content"] = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
        certsArray.push_back(cert);
    }
    restoreJson["enterpriseCerts"] = certsArray;

    // OnRestore — reads the JSON as input (HIGH-VALUE target).
    backupService->OnRestore(restoreJson);

    // OnBackup — overwrites jsonObject internally but still exercises code paths.
    nlohmann::json backupJson;
    backupService->OnBackup(backupJson);

    // Test OnRestore with legacy array format (not object).
    nlohmann::json legacyArray = nlohmann::json::array();
    uint8_t legacyCount = fdp.ConsumeIntegral<uint8_t>() % 5;
    for (uint8_t i = 0; i < legacyCount; ++i) {
        nlohmann::json item;
        item["bundleName"] = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
        legacyArray.push_back(item);
    }
    backupService->OnRestore(legacyArray);

    // Test OnRestore with the v3 marker-array envelope: version marker, shortcut elements
    // (uppercase keys), cert elements wrapped in "enterpriseResignCerts" and an unknown
    // element (HIGH-VALUE: exercises the three-generation dispatch and the segment split).
    nlohmann::json markerArray = nlohmann::json::array();
    nlohmann::json marker;
    marker["__version__"] = fdp.ConsumeIntegral<int32_t>();
    markerArray.push_back(marker);
    uint8_t v3ShortcutCount = fdp.ConsumeIntegral<uint8_t>() % 5;
    for (uint8_t i = 0; i < v3ShortcutCount; ++i) {
        nlohmann::json v3Shortcut;
        v3Shortcut["BUNDLE_NAME"] = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
        v3Shortcut["SHORTCUT_ID"] = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
        v3Shortcut["USER_ID"] = fdp.ConsumeIntegral<int32_t>();
        v3Shortcut["APP_INDEX"] = fdp.ConsumeIntegral<int32_t>();
        v3Shortcut["SHORTCUT_INFO"] = nlohmann::json::object();
        markerArray.push_back(v3Shortcut);
    }
    uint8_t v3CertCount = fdp.ConsumeIntegral<uint8_t>() % 3;
    for (uint8_t i = 0; i < v3CertCount; ++i) {
        nlohmann::json v3Cert;
        v3Cert["userId"] = fdp.ConsumeIntegral<int32_t>();
        v3Cert["certificateAlias"] = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
        v3Cert["certificateContent"] = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
        nlohmann::json v3CertElement;
        v3CertElement["enterpriseResignCerts"] = v3Cert;
        markerArray.push_back(v3CertElement);
    }
    markerArray.push_back(
        nlohmann::json {{"unknownElement", fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH)}});
    backupService->OnRestore(markerArray);

    // Test OnRestore with empty JSON object.
    nlohmann::json emptyJson = nlohmann::json::object();
    backupService->OnRestore(emptyJson);

    // Test OnRestore with null JSON.
    nlohmann::json nullJson = nullptr;
    backupService->OnRestore(nullJson);

    // Test OnRestore with a string (wrong type).
    nlohmann::json stringJson = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    backupService->OnRestore(stringJson);

    // Test OnRestore with enterprise certs but no version key.
    nlohmann::json noVersionJson;
    noVersionJson["shortcuts"] = nlohmann::json::array();
    nlohmann::json certsOnly = nlohmann::json::array();
    uint8_t certOnlyCount = fdp.ConsumeIntegral<uint8_t>() % 3;
    for (uint8_t i = 0; i < certOnlyCount; ++i) {
        nlohmann::json cert;
        cert["userId"] = fdp.ConsumeIntegral<int32_t>();
        cert["alias"] = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
        noVersionJson["enterpriseCerts"] = certsOnly;
        certsOnly.push_back(cert);
    }
    backupService->OnRestore(noVersionJson);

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
