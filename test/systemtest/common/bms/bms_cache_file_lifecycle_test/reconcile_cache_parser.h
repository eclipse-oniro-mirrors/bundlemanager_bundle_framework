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

#ifndef TEST_SYSTEMTEST_BMS_CACHE_FILE_LIFECYCLE_TEST_RECONCILE_CACHE_PARSER_H
#define TEST_SYSTEMTEST_BMS_CACHE_FILE_LIFECYCLE_TEST_RECONCILE_CACHE_PARSER_H

#include <cstdint>
#include <string>
#include <vector>

namespace OHOS {
namespace AppExecFwk {

// Independent read-only parser of the reconcile cache file used by the
// systemtest suite (the test tool promised by the spec): it reads a cache
// file taken from the device bundle_cache/public/ directory (v11: the
// single shared copy per bundle, no user dimension) and decodes it
// for a field-by-field comparison with the BundleInfo from the System API.
//
// SYNC NOTE: this is a deliberately independent implementation of the binary
// layout written by InstalldOperator (services/bundlemgr/src/installd/
// installd_operator.cpp). The layout constants and the field order below
// must be kept in sync with EncodeReconcileCacheRecord/DecodeReconcileCacheRecord
// whenever the cache format changes; an independent copy is used on purpose
// so a drift between the writer and the on-disk format is caught here.
struct ReconcileCacheModule {
    std::string moduleName;
    std::string hapPath;
};

struct ReconcileCacheRecord {
    std::string bundleName;
    std::string entryModuleName;
    std::string entryAbilityName;
    uint32_t versionCode = 0;
    bool entryVisible = false;
    bool isSystemApp = false;
    // Bundle type (ApplicationInfo::BundleType value) since format v2.
    uint32_t bundleType = 0;
    std::vector<ReconcileCacheModule> modules;
    // Users the bundle is installed under since format v4 (v13): sorted
    // unique ascending; the empty array means no user dimension (shared
    // bundle HSPs and the cross-user APP_SERVICE_FWK type — v14 derives the
    // empty set for both, no per-user records to anchor a user id).
    std::vector<int32_t> userIds;
};

// Reads the file at path and decodes the record. On success returns true and
// fills record; on any structural violation returns false and fills error
// with a human readable reason (used by the failure messages of the suite).
bool ParseReconcileCacheFile(const std::string &path, ReconcileCacheRecord &record, std::string &error);

}  // namespace AppExecFwk
}  // namespace OHOS

#endif  // TEST_SYSTEMTEST_BMS_CACHE_FILE_LIFECYCLE_TEST_RECONCILE_CACHE_PARSER_H
