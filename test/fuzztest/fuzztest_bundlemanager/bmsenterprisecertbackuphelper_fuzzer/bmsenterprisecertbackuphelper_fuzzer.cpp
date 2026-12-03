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
#include <set>
#include <string>
#include <vector>
#include <fuzzer/FuzzedDataProvider.h>

#include "enterprise_cert_backup_helper.h"
#include "nlohmann/json.hpp"

#include "bmsenterprisecertbackuphelper_fuzzer.h"
#include "bms_fuzztest_util.h"

using namespace OHOS::AppExecFwk;
using namespace OHOS::AppExecFwk::BMSFuzzTestUtil;
namespace OHOS {
namespace {
const std::string FUZZ_CERT_ROOT_DIR = "/data/test/fuzz_cert/";
}

bool DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);

    // Build a fuzzed JSON cert array for RestoreFromJson.
    // Each cert item: { "userId": <int>, "alias": <string>, "content": <string> }
    nlohmann::json certsArray = nlohmann::json::array();
    uint8_t itemCount = fdp.ConsumeIntegral<uint8_t>() % 8;
    for (uint8_t i = 0; i < itemCount; ++i) {
        nlohmann::json certItem;
        certItem["userId"] = fdp.ConsumeIntegral<int32_t>();
        certItem["alias"] = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
        certItem["content"] = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
        certsArray.push_back(certItem);
    }

    // RestoreFromJson with fuzzed cert array and injectable root dir.
    EnterpriseCertBackupHelper::RestoreFromJson(certsArray, FUZZ_CERT_ROOT_DIR);

    // Also test with an empty array.
    nlohmann::json emptyArray = nlohmann::json::array();
    EnterpriseCertBackupHelper::RestoreFromJson(emptyArray, FUZZ_CERT_ROOT_DIR);

    // Test with a non-array JSON (object) to exercise the validation branch.
    nlohmann::json jsonObj;
    jsonObj["userId"] = fdp.ConsumeIntegral<int32_t>();
    jsonObj["alias"] = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    EnterpriseCertBackupHelper::RestoreFromJson(jsonObj, FUZZ_CERT_ROOT_DIR);

    // Test with a string (wrong type) to exercise the type-check branch.
    nlohmann::json jsonString = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    EnterpriseCertBackupHelper::RestoreFromJson(jsonString, FUZZ_CERT_ROOT_DIR);

    // Test with null JSON.
    nlohmann::json nullJson = nullptr;
    EnterpriseCertBackupHelper::RestoreFromJson(nullJson, FUZZ_CERT_ROOT_DIR);

    // BackupToJson with fuzzed user IDs and injectable root dir.
    nlohmann::json backupCerts;
    std::set<int32_t> userIds;
    uint8_t userCount = fdp.ConsumeIntegral<uint8_t>() % 5;
    for (uint8_t i = 0; i < userCount; ++i) {
        userIds.insert(fdp.ConsumeIntegral<int32_t>());
    }
    EnterpriseCertBackupHelper::BackupToJson(backupCerts, userIds, FUZZ_CERT_ROOT_DIR);

    // BackupToJson with empty user set.
    nlohmann::json backupCertsEmpty;
    std::set<int32_t> emptyUserIds;
    EnterpriseCertBackupHelper::BackupToJson(backupCertsEmpty, emptyUserIds, FUZZ_CERT_ROOT_DIR);

    // Test with a fuzzed root directory path.
    std::string fuzzRootDir = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    EnterpriseCertBackupHelper::RestoreFromJson(certsArray, fuzzRootDir);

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
