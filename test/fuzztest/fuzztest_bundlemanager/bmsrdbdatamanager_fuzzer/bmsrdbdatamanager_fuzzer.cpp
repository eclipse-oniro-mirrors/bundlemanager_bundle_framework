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
#include <fuzzer/FuzzedDataProvider.h>

#include "rdb_data_manager.h"
#include "bms_rdb_config.h"
#include "event_report.h"

#include "rdb_predicates.h"

#include "bmsrdbdatamanager_fuzzer.h"
#include "bms_fuzztest_util.h"

using namespace OHOS::AppExecFwk;
using namespace OHOS::AppExecFwk::BMSFuzzTestUtil;
namespace OHOS {
namespace {
const std::string FUZZ_DB_PATH = "/data/test/";
const std::string FUZZ_DB_NAME = "fuzzRdbTestDb.db";
const std::string FUZZ_TABLE_NAME = "fuzzRdbTestTable";
const std::string FUZZ_CREATE_TABLE_SQL =
    "CREATE TABLE IF NOT EXISTS fuzzRdbTestTable (key TEXT PRIMARY KEY, value TEXT);";
constexpr uint8_t HIGH_RISK_OP_MAX = 14;
}

bool DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);

    BmsRdbConfig bmsRdbConfig;
    bmsRdbConfig.dbPath = FUZZ_DB_PATH;
    bmsRdbConfig.dbName = FUZZ_DB_NAME;
    bmsRdbConfig.tableName = FUZZ_TABLE_NAME;
    bmsRdbConfig.createTableSql = FUZZ_CREATE_TABLE_SQL;
    bmsRdbConfig.insertColumnSql = {"key", "value"};

    auto rdbManager = std::make_shared<RdbDataManager>(bmsRdbConfig);
    if (rdbManager == nullptr) {
        return false;
    }
    rdbManager->CreateTable();

    std::string key = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    std::string value = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    std::string emptyStr;

    // String-based CRUD operations
    rdbManager->InsertData(key, value);
    rdbManager->InsertDataWithCode(key, value);
    rdbManager->InsertData(emptyStr, emptyStr);
    rdbManager->InsertDataWithCode(emptyStr, emptyStr);

    std::string queryValue;
    rdbManager->QueryData(key, queryValue);
    rdbManager->QueryData(emptyStr, queryValue);

    rdbManager->UpdateData(key, value);
    rdbManager->UpdateData(emptyStr, emptyStr);

    rdbManager->DeleteData(key);
    rdbManager->DeleteData(emptyStr);

    // QueryAllData overloads
    std::map<std::string, std::string> allData;
    rdbManager->QueryAllData(allData);
    bool allowEmpty = fdp.ConsumeBool();
    rdbManager->QueryAllData(allData, allowEmpty);

    // ValuesBucket-based InsertData
    NativeRdb::ValuesBucket valuesBucket;
    valuesBucket.PutString("key", fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH));
    valuesBucket.PutString("value", fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH));
    rdbManager->InsertData(valuesBucket);

    // BatchInsert
    std::vector<NativeRdb::ValuesBucket> buckets;
    uint8_t count = fdp.ConsumeIntegral<uint8_t>() % 10;
    for (uint8_t i = 0; i < count; ++i) {
        NativeRdb::ValuesBucket bucket;
        bucket.PutString("key", fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH));
        bucket.PutString("value", fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH));
        buckets.push_back(bucket);
    }
    int64_t insertNum = 0;
    rdbManager->BatchInsert(insertNum, buckets);

    // AbsRdbPredicates-based operations
    NativeRdb::RdbPredicates predicates(FUZZ_TABLE_NAME);
    predicates.EqualTo("key", key);
    rdbManager->DeleteData(predicates);

    NativeRdb::ValuesBucket updateBucket;
    updateBucket.PutString("value", value);
    int32_t changedRows = 0;
    rdbManager->UpdateData(updateBucket, predicates);
    rdbManager->UpdateData(updateBucket, predicates, changedRows);
    rdbManager->UpdateOrInsertData(updateBucket, predicates);

    // Query with predicates
    std::vector<std::string> columns;
    auto resultSet = rdbManager->QueryData(predicates, columns);
    auto resultSetStep = rdbManager->QueryByStep(predicates);

    // Error event reporting
    std::string dbName = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    int32_t operationType = fdp.ConsumeIntegral<int32_t>();
    int32_t errorCode = fdp.ConsumeIntegral<int32_t>();
    rdbManager->SendDbErrorEvent(dbName, operationType, errorCode);

    std::string msg = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    rdbManager->SendDbHighRiskEvent(dbName, operationType, errorCode, msg);

    std::string path = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    std::string fileName = fdp.ConsumeRandomLengthString(STRING_MAX_LENGTH);
    rdbManager->CheckSystemSizeAndHisysEvent(path, fileName);

    // ReportRdbLostEvent with enum
    uint8_t opValue = fdp.ConsumeIntegral<uint8_t>() % HIGH_RISK_OP_MAX + 1;
    HighRiskOperationType operation = static_cast<HighRiskOperationType>(opValue);
    int32_t userId = fdp.ConsumeIntegral<int32_t>();
    rdbManager->ReportRdbLostEvent(operation, userId);

    // Callback and integrity check
    rdbManager->SetRebuildCallback([]() {});
    rdbManager->RdbIntegrityCheckNeedRestore();
    rdbManager->CheckIsSatisfyTime();
    rdbManager->CheckDbError();
    rdbManager->ExecuteSql();

    RdbDataManager::ClearCache();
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
