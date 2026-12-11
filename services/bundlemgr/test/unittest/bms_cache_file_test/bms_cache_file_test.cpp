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

#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <gtest/gtest.h>
#include <atomic>
#include <string>
#include <thread>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include "appexecfwk_errors.h"
#include "application_info.h"
#include "bundle_framework_services_ipc_interface_code.h"
#include "bundle_service_constants.h"
#include "installd/installd_host_impl.h"
#include "installd/installd_operator.h"
#include "ipc/reconcile_cache_param.h"
#include "message_parcel.h"
#include "string_ex.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;
namespace OHOS {
namespace {
// Per-test injected cache root (operator API accepts a rootDir override so the
// suite never touches the real /data/service/el1/public/bms/bundle_cache).
const std::string TEST_ROOT = "/data/local/tmp/bms_cache_file_test";
const std::string TEST_BUNDLE_NAME = "com.example.cachefile";
const std::string TEST_CLONE_NAME = "+clone-10000+com.example.cachefile";
const mode_t DIR_EXPECTED_MODE = 0700;
const mode_t FILE_EXPECTED_MODE = 0600;
// Mirrors of the operator-side on-disk format constants (file-local in
// installd_operator.cpp): the format tests below encode records, corrupt
// headers and probe the size limits at exactly these boundaries, so the
// values must stay in sync with the writer.
constexpr char CACHE_MAGIC[] = {'B', 'C', 'A', 'C'};
constexpr uint32_t CACHE_FORMAT_VERSION = 4;
// Little-endian u32 field assembly: 8 bits per byte of the wire format.
constexpr uint32_t BITS_PER_BYTE = 8;
constexpr uint32_t LEGACY_FORMAT_VERSION_V1 = 1;
constexpr uint32_t LEGACY_FORMAT_VERSION_V2 = 2;
// v13: format 3 (the pre-userIds layout) never shipped on any device — the
// feature launches with v4 — so a v3 record is rejected like v1/v2.
constexpr uint32_t LEGACY_FORMAT_VERSION_V3 = 3;
constexpr uint32_t UNKNOWN_FORMAT_VERSION = 0xFFFF;
constexpr uint32_t MAX_CACHE_STRING_BYTES = 64 * 1024;
constexpr uint32_t MAX_CACHE_MODULE_COUNT = 1024;
constexpr uint32_t MAX_CACHE_USER_COUNT = 1024;
constexpr int32_t WRITER_COUNT_ONE = 4;
constexpr int32_t ITERATIONS_ONE = 20;
constexpr int32_t WRITER_COUNT_TWO = 2;
constexpr int32_t REMOVER_COUNT = 2;
constexpr int32_t ITERATIONS_TWO = 15;
// User ids carried by every full record built via BuildFullParam: a sorted
// ascending multi-user set is the v13 record contract.
constexpr int32_t TEST_USER_ID = 100;
constexpr int32_t TEST_USER_ID2 = 101;
// Distinct version codes prove each batch record persists its own identity
// (v15 BatchWrite per-record semantics).
constexpr uint32_t BATCH_WRITE_VERSION_ONE = 100;
constexpr uint32_t BATCH_WRITE_VERSION_TWO = 200;
constexpr uint32_t BATCH_WRITE_VERSION_THREE = 300;
// Large-payload knobs for the concurrency tests: this many modules with
// 2KB hapPath strings push one record far past a single write(2) round, so
// the write loop spans multiple rounds (the pre-fix shared-tmp overlap).
constexpr uint32_t LARGE_PAYLOAD_MODULE_COUNT = 100;
constexpr size_t LARGE_PAYLOAD_HAP_PATH_BYTES = 2048;

void RemoveAllUnder(const std::string &dir)
{
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// Count regular files with a given extension under one directory level.
int CountFilesWithSuffix(const std::string &dir, const std::string &suffix)
{
    DIR *dp = opendir(dir.c_str());
    if (dp == nullptr) {
        return -1;
    }
    int count = 0;
    struct dirent *entry = nullptr;
    while ((entry = readdir(dp)) != nullptr) {
        std::string name = entry->d_name;
        if (name == "." || name == "..") {
            continue;
        }
        if (name.size() >= suffix.size() &&
            name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0) {
            ++count;
        }
    }
    closedir(dp);
    return count;
}

bool WriteRawFile(const std::string &path, const std::vector<uint8_t> &content)
{
    int fd = open(path.c_str(), O_CREAT | O_TRUNC | O_WRONLY, FILE_EXPECTED_MODE);
    if (fd < 0) {
        return false;
    }
    size_t written = 0;
    while (written < content.size()) {
        ssize_t ret = write(fd, content.data() + written, content.size() - written);
        if (ret <= 0) {
            close(fd);
            return false;
        }
        written += static_cast<size_t>(ret);
    }
    close(fd);
    return true;
}

ReconcileCacheParam BuildFullParam(const std::string &bundleName, uint32_t versionCode)
{
    ReconcileCacheParam param;
    param.bundleName = bundleName;
    param.versionCode = versionCode;
    param.entryModuleName = "entry";
    param.entryAbilityName = "EntryAbility";
    param.entryVisible = true;
    param.isSystemApp = false;
    // Non-default bundle type proves the field really survives the
    // encode/decode round trip.
    param.bundleType = static_cast<int32_t>(BundleType::ATOMIC_SERVICE);
    ReconcileCacheModule module1;
    module1.moduleName = "entry";
    module1.hapPath = "/data/app/el1/bundle/public/" + bundleName + "/entry.hap";
    param.modules.push_back(module1);
    ReconcileCacheModule module2;
    module2.moduleName = "feature";
    module2.hapPath = "/data/app/el1/bundle/public/" + bundleName + "/feature.hap";
    param.modules.push_back(module2);
    // v13: a multi-user set proves the user field survives the encode/decode
    // round trip; sorted unique ascending is the record contract.
    param.userIds = {TEST_USER_ID, TEST_USER_ID2};
    return param;
}
}  // namespace

class BmsCacheFileTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
        RemoveAllUnder(TEST_ROOT);
    }

    static void TearDownTestCase()
    {
        RemoveAllUnder(TEST_ROOT);
    }

    void SetUp()
    {
        RemoveAllUnder(TEST_ROOT);
        // TEST_ROOT is intentionally NOT pre-created: EnsureCacheDir's
        // ForceCreateDirectory must recursively recreate missing parents.
    }

    void TearDown()
    {
        RemoveAllUnder(TEST_ROOT);
    }
};

/**
 * @tc.number: EnsureCacheDir_0100
 * @tc.name: ensure the public cache directory with 0700 on both levels
 * @tc.desc: 1. EnsureCacheDir creates the root and <root>/public, both mode
 *              0700 (v11: the userId sub-level is gone, the record-level
 *              copy lives directly under the public dir)
 *           2. calling twice is idempotent (INV-4 permission bits re-asserted)
 */
HWTEST_F(BmsCacheFileTest, EnsureCacheDir_0100, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/ensure";
    ErrCode ret = InstalldOperator::EnsureCacheDir(root);
    ASSERT_EQ(ret, ERR_OK);
    struct stat st = {};
    ASSERT_EQ(stat(root.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 0777, DIR_EXPECTED_MODE);
    std::string publicDir = root + "/public";
    ASSERT_EQ(stat(publicDir.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 0777, DIR_EXPECTED_MODE);
    // Idempotent: second call keeps the same permission bits.
    EXPECT_EQ(InstalldOperator::EnsureCacheDir(root), ERR_OK);
    ASSERT_EQ(stat(publicDir.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 0777, DIR_EXPECTED_MODE);
}

/**
 * @tc.number: EnsureCacheDir_0200
 * @tc.name: empty root dir is rejected before any file operation
 * @tc.desc: 1. empty rootDir -> PARAM_ERROR (the only parameter left to
 *              validate after the v11 userId removal)
 *           2. nothing is created
 */
HWTEST_F(BmsCacheFileTest, EnsureCacheDir_0200, Function | SmallTest | Level1)
{
    EXPECT_EQ(InstalldOperator::EnsureCacheDir(""), ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: WriteParse_0100
 * @tc.name: full field roundtrip through the binary cache file
 * @tc.desc: 1. WriteReconcileCache persists the record, file mode 0600 (INV-4)
 *           2. ParseReconcileCacheFile returns ERR_OK with the identical record
 */
HWTEST_F(BmsCacheFileTest, WriteParse_0100, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/roundtrip";
    ReconcileCacheParam param = BuildFullParam(TEST_BUNDLE_NAME, 100);
    ASSERT_EQ(InstalldOperator::WriteReconcileCache(param, root), ERR_OK);

    std::string cachePath = InstalldOperator::GetReconcileCacheFilePath(TEST_BUNDLE_NAME, root);
    struct stat st = {};
    ASSERT_EQ(stat(cachePath.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 0777, FILE_EXPECTED_MODE);

    ReconcileCacheParam parsed;
    ASSERT_EQ(InstalldOperator::ParseReconcileCacheFile(TEST_BUNDLE_NAME, parsed, root),
        ERR_OK);
    EXPECT_EQ(parsed.bundleName, param.bundleName);
    EXPECT_EQ(parsed.versionCode, param.versionCode);
    EXPECT_EQ(parsed.entryModuleName, param.entryModuleName);
    EXPECT_EQ(parsed.entryAbilityName, param.entryAbilityName);
    EXPECT_EQ(parsed.entryVisible, param.entryVisible);
    EXPECT_EQ(parsed.isSystemApp, param.isSystemApp);
    EXPECT_EQ(parsed.bundleType, param.bundleType);
    ASSERT_EQ(parsed.modules.size(), param.modules.size());
    for (size_t i = 0; i < param.modules.size(); ++i) {
        EXPECT_EQ(parsed.modules[i].moduleName, param.modules[i].moduleName);
        EXPECT_EQ(parsed.modules[i].hapPath, param.modules[i].hapPath);
    }
    // v13: the user set round-trips after the module list (format v4).
    ASSERT_EQ(parsed.userIds.size(), param.userIds.size());
    for (size_t i = 0; i < param.userIds.size(); ++i) {
        EXPECT_EQ(parsed.userIds[i], param.userIds[i]);
    }
}

/**
 * @tc.number: WriteParse_0200
 * @tc.name: dual-mode clone effective bundle name is a valid cache file name
 * @tc.desc: 1. clone prefixed name (v2 effective bundle name) passes validation
 *           2. roundtrip keeps the clone name as both record field and file name
 */
HWTEST_F(BmsCacheFileTest, WriteParse_0200, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/clone";
    ReconcileCacheParam param = BuildFullParam(TEST_CLONE_NAME, 1);
    ASSERT_EQ(InstalldOperator::WriteReconcileCache(param, root), ERR_OK);
    ReconcileCacheParam parsed;
    ASSERT_EQ(InstalldOperator::ParseReconcileCacheFile(TEST_CLONE_NAME, parsed, root),
        ERR_OK);
    EXPECT_EQ(parsed.bundleName, TEST_CLONE_NAME);
}

/**
 * @tc.number: WriteParse_0300
 * @tc.name: the single shared copy is overwritten by the latest write (v11)
 * @tc.desc: 1. two writes for the same bundle (formerly the per-user copies
 *              of the v10 layout) land on the ONE public shared copy: the
 *              latest write wins
 *           2. exactly one .cache file exists under the public directory and
 *              parsing back returns the latest record
 */
HWTEST_F(BmsCacheFileTest, WriteParse_0300, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/users";
    ReconcileCacheParam first = BuildFullParam(TEST_BUNDLE_NAME, 10);
    ReconcileCacheParam second = BuildFullParam(TEST_BUNDLE_NAME, 20);
    ASSERT_EQ(InstalldOperator::WriteReconcileCache(first, root), ERR_OK);
    ASSERT_EQ(InstalldOperator::WriteReconcileCache(second, root), ERR_OK);

    std::string publicDir = root + "/public";
    EXPECT_EQ(CountFilesWithSuffix(publicDir, ".cache"), 1);

    ReconcileCacheParam parsed;
    ASSERT_EQ(InstalldOperator::ParseReconcileCacheFile(TEST_BUNDLE_NAME, parsed, root),
        ERR_OK);
    EXPECT_EQ(parsed.versionCode, 20u);
}

/**
 * @tc.number: Write_0200
 * @tc.name: invalid bundleName is rejected (path traversal protection)
 * @tc.desc: 1. empty, "/"-containing and ".."-containing names -> PARAM_ERROR
 *           2. no cache file is created for the invalid names
 */
HWTEST_F(BmsCacheFileTest, Write_0200, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/invalid_name";
    const std::vector<std::string> invalidNames = {
        "",            // empty
        "com/example", // '/' rejected by the charset rule
        "..",          // explicit traversal rejection
        "a/../b",      // "../" component rejection
        "1abcde",      // head char must be alpha
        "abc",         // shorter than MIN_BUNDLE_NAME (7)
    };
    for (const auto &name : invalidNames) {
        ReconcileCacheParam param = BuildFullParam(name, 1);
        EXPECT_EQ(InstalldOperator::WriteReconcileCache(param, root),
            ERR_APPEXECFWK_INSTALLD_PARAM_ERROR) << "case: " << name;
    }
    // Nothing created at all: the root itself was never created.
    EXPECT_EQ(access(root.c_str(), F_OK), -1);
}

/**
 * @tc.number: Write_0300
 * @tc.name: field size limits are enforced (R-1)
 * @tc.desc: 1. single string over the max length -> PARAM_ERROR
 *           2. modules over the max count -> PARAM_ERROR
 */
HWTEST_F(BmsCacheFileTest, Write_0300, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/size_limit";
    ReconcileCacheParam longString = BuildFullParam(TEST_BUNDLE_NAME, 1);
    longString.entryModuleName = std::string(MAX_CACHE_STRING_BYTES + 1, 'm');
    EXPECT_EQ(InstalldOperator::WriteReconcileCache(longString, root),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ReconcileCacheParam manyModules = BuildFullParam(TEST_BUNDLE_NAME, 1);
    manyModules.modules.resize(MAX_CACHE_MODULE_COUNT + 1);
    EXPECT_EQ(InstalldOperator::WriteReconcileCache(manyModules, root),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BatchWriteReconcileCache_0100
 * @tc.name: batch fan-out writes every record with single-record semantics (v15)
 * @tc.desc: 1. a mixed batch (plain and clone names) is fanned out onto the
 *              FFRT pool; the drained batch returns ERR_OK with zero failures
 *           2. every record parses back identical — the terminal state
 *              equals one single-record write per entry (AC-13.1)
 */
HWTEST_F(BmsCacheFileTest, BatchWriteReconcileCache_0100, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/batch_all";
    std::vector<ReconcileCacheParam> params;
    params.push_back(BuildFullParam(TEST_BUNDLE_NAME, BATCH_WRITE_VERSION_ONE));
    params.push_back(BuildFullParam(TEST_CLONE_NAME, BATCH_WRITE_VERSION_TWO));
    params.push_back(BuildFullParam("com.example.batchthird", BATCH_WRITE_VERSION_THREE));
    int32_t failedCount = -1;
    EXPECT_EQ(InstalldOperator::BatchWriteReconcileCache(params, failedCount, root), ERR_OK);
    EXPECT_EQ(failedCount, 0);

    for (const auto &param : params) {
        ReconcileCacheParam parsed;
        ASSERT_EQ(InstalldOperator::ParseReconcileCacheFile(param.bundleName, parsed, root),
            ERR_OK) << "case: " << param.bundleName;
        EXPECT_EQ(parsed.bundleName, param.bundleName);
        EXPECT_EQ(parsed.versionCode, param.versionCode);
        EXPECT_EQ(parsed.entryModuleName, param.entryModuleName);
        EXPECT_EQ(parsed.entryAbilityName, param.entryAbilityName);
        EXPECT_EQ(parsed.entryVisible, param.entryVisible);
        ASSERT_EQ(parsed.userIds.size(), param.userIds.size());
        for (size_t i = 0; i < param.userIds.size(); ++i) {
            EXPECT_EQ(parsed.userIds[i], param.userIds[i]);
        }
    }
}

/**
 * @tc.number: BatchWriteReconcileCache_0200
 * @tc.name: per-record failures are counted without blocking the batch (v15, INV-3)
 * @tc.desc: 1. one invalid-name record (rejected by the single-record
 *              validation with zero disk effects) is mixed into the batch
 *           2. the batch still completes ERR_OK: both legal records persist,
 *              failedCount counts exactly the invalid entry
 */
HWTEST_F(BmsCacheFileTest, BatchWriteReconcileCache_0200, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/batch_mixed";
    std::vector<ReconcileCacheParam> params;
    params.push_back(BuildFullParam(TEST_BUNDLE_NAME, BATCH_WRITE_VERSION_ONE));
    params.push_back(BuildFullParam("com/example", 1));
    params.push_back(BuildFullParam(TEST_CLONE_NAME, BATCH_WRITE_VERSION_THREE));
    int32_t failedCount = -1;
    EXPECT_EQ(InstalldOperator::BatchWriteReconcileCache(params, failedCount, root), ERR_OK);
    EXPECT_EQ(failedCount, 1);

    // Exactly the two legal records landed; the invalid one left no file.
    std::string publicDir = root + "/public";
    EXPECT_EQ(CountFilesWithSuffix(publicDir, ".cache"), 2);
    ReconcileCacheParam parsed;
    ASSERT_EQ(InstalldOperator::ParseReconcileCacheFile(TEST_BUNDLE_NAME, parsed, root), ERR_OK);
    ASSERT_EQ(InstalldOperator::ParseReconcileCacheFile(TEST_CLONE_NAME, parsed, root), ERR_OK);
}

/**
 * @tc.number: BatchWriteReconcileCache_0300
 * @tc.name: an empty list is a legal no-op (v15)
 * @tc.desc: 1. an empty batch returns ERR_OK with zero failures and touches
 *              no disk (the root directory itself is never created)
 */
HWTEST_F(BmsCacheFileTest, BatchWriteReconcileCache_0300, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/batch_empty";
    std::vector<ReconcileCacheParam> params;
    int32_t failedCount = -1;
    EXPECT_EQ(InstalldOperator::BatchWriteReconcileCache(params, failedCount, root), ERR_OK);
    EXPECT_EQ(failedCount, 0);
    EXPECT_EQ(access(root.c_str(), F_OK), -1);
}

/**
 * @tc.number: Parse_0200
 * @tc.name: missing record reports the dedicated NOT_EXIST code
 * @tc.desc: 1. no cache file for the bundle -> NOT_EXIST (AC-3.1; v12: the
 *              no-record state is a normal state carried by its own code,
 *              distinguishable from parse failure and IO failure)
 */
HWTEST_F(BmsCacheFileTest, Parse_0200, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/missing";
    ASSERT_EQ(InstalldOperator::EnsureCacheDir(root), ERR_OK);
    ReconcileCacheParam parsed;
    EXPECT_EQ(InstalldOperator::ParseReconcileCacheFile(TEST_BUNDLE_NAME, parsed, root),
        ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST);
}

/**
 * @tc.number: Parse_0300
 * @tc.name: corrupt header is rejected as PARSE_FAILED (INV-5)
 * @tc.desc: 1. bad magic / unknown formatVersion / wrong payloadSize / truncated
 *              payload -> PARSE_FAILED (v12: a present-but-unusable file is
 *              distinguishable from a missing file and from IO failure)
 */
HWTEST_F(BmsCacheFileTest, Parse_0300, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/corrupt";
    ASSERT_EQ(InstalldOperator::EnsureCacheDir(root), ERR_OK);
    std::string userDir = root + "/public";
    const std::string magic(CACHE_MAGIC, CACHE_MAGIC + sizeof(CACHE_MAGIC));
    auto appendU32 = [](std::vector<uint8_t> &buffer, uint32_t value) {
        for (uint32_t i = 0; i < sizeof(uint32_t); ++i) {
            buffer.push_back(static_cast<uint8_t>((value >> (i * BITS_PER_BYTE)) & 0xFF));
        }
    };

    // bad magic
    std::vector<uint8_t> badMagic = {'X', 'X', 'X', 'X'};
    appendU32(badMagic, CACHE_FORMAT_VERSION);
    appendU32(badMagic, 0);
    ASSERT_TRUE(WriteRawFile(userDir + "/corruptmagic.cache", badMagic));
    // unknown formatVersion
    std::vector<uint8_t> badVersion(magic.begin(), magic.end());
    appendU32(badVersion, UNKNOWN_FORMAT_VERSION);
    appendU32(badVersion, 0);
    ASSERT_TRUE(WriteRawFile(userDir + "/corruptversion.cache", badVersion));
    // wrong payloadSize (declared larger than actual content); the current
    // format version keeps this case on the payloadSize branch instead of
    // the version branch
    std::vector<uint8_t> badSize(magic.begin(), magic.end());
    appendU32(badSize, CACHE_FORMAT_VERSION);
    appendU32(badSize, 100);
    ASSERT_TRUE(WriteRawFile(userDir + "/corruptsize.cache", badSize));
    // truncated payload
    std::vector<uint8_t> truncated(magic.begin(), magic.end());
    appendU32(truncated, CACHE_FORMAT_VERSION);
    appendU32(truncated, 16);
    truncated.push_back(1);
    ASSERT_TRUE(WriteRawFile(userDir + "/truncated.cache", truncated));

    const std::vector<std::string> names = {"corruptmagic", "corruptversion", "corruptsize", "truncated"};
    for (const auto &name : names) {
        ReconcileCacheParam parsed;
        EXPECT_EQ(InstalldOperator::ParseReconcileCacheFile(name, parsed, root),
            ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_PARSE_FAILED) << "case: " << name;
    }
}

/**
 * @tc.number: Parse_0400
 * @tc.name: structurally complete v1/v2 legacy records are rejected (strict read)
 * @tc.desc: 1. hand-encode a complete v1 record (no bundleType field, format
 *              version 1) and a complete v2 record (still carrying the
 *              redundant entryBundleName, format version 2) so only the
 *              format version differs from the current format
 *           2. parse -> PARSE_FAILED: files written before
 *              the current format version are rejected by decision, a
 *              reinstall rewrites them in the current format
 */
HWTEST_F(BmsCacheFileTest, Parse_0400, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/legacy";
    ASSERT_EQ(InstalldOperator::EnsureCacheDir(root), ERR_OK);
    std::string userDir = root + "/public";
    auto appendU32 = [](std::vector<uint8_t> &buffer, uint32_t value) {
        for (uint32_t i = 0; i < sizeof(uint32_t); ++i) {
            buffer.push_back(static_cast<uint8_t>((value >> (i * BITS_PER_BYTE)) & 0xFF));
        }
    };
    auto appendStr = [&appendU32](std::vector<uint8_t> &buffer, const std::string &value) {
        appendU32(buffer, static_cast<uint32_t>(value.size()));
        buffer.insert(buffer.end(), value.begin(), value.end());
    };
    // v1 field area: 4 length-prefixed strings (still including the then
    // separate entryBundleName) + u32 versionCode + 2 bool bytes + u32
    // moduleCount(0)
    std::vector<uint8_t> v1Fields;
    appendStr(v1Fields, TEST_BUNDLE_NAME);
    appendStr(v1Fields, TEST_BUNDLE_NAME);
    appendStr(v1Fields, "entry");
    appendStr(v1Fields, "EntryAbility");
    appendU32(v1Fields, 100);
    v1Fields.push_back(1);
    v1Fields.push_back(0);
    appendU32(v1Fields, 0);
    // v2 field area: v1 layout + u32 bundleType before the module count (the
    // redundant entryBundleName was dropped only in v3).
    std::vector<uint8_t> v2Fields(v1Fields.begin(), v1Fields.end() - sizeof(uint32_t));
    appendU32(v2Fields, static_cast<uint32_t>(BundleType::ATOMIC_SERVICE));
    appendU32(v2Fields, 0);

    // v3 field area (v13): the v4 layout minus the trailing user set — 3
    // length-prefixed strings + u32 versionCode + 2 bool bytes + u32
    // bundleType + u32 moduleCount(0). Format 3 never shipped on any device
    // (the cache feature launches with v4), so a complete v3 record is
    // still a reject.
    std::vector<uint8_t> v3Fields;
    appendStr(v3Fields, TEST_BUNDLE_NAME);
    appendStr(v3Fields, "entry");
    appendStr(v3Fields, "EntryAbility");
    appendU32(v3Fields, 100);
    v3Fields.push_back(1);
    v3Fields.push_back(0);
    appendU32(v3Fields, static_cast<uint32_t>(BundleType::ATOMIC_SERVICE));
    appendU32(v3Fields, 0);
    const std::string legacyV2Name = "com.example.legacyv2";
    const std::string legacyV3Name = "com.example.legacyv3";
    const std::pair<std::string, uint32_t> legacyCases[] = {
        {TEST_BUNDLE_NAME, LEGACY_FORMAT_VERSION_V1},
        {legacyV2Name, LEGACY_FORMAT_VERSION_V2},
        {legacyV3Name, LEGACY_FORMAT_VERSION_V3},
    };
    for (const auto &legacyCase : legacyCases) {
        const std::vector<uint8_t> &fields =
            legacyCase.second == LEGACY_FORMAT_VERSION_V1 ? v1Fields
            : (legacyCase.second == LEGACY_FORMAT_VERSION_V2 ? v2Fields : v3Fields);
        std::vector<uint8_t> legacy(CACHE_MAGIC, CACHE_MAGIC + sizeof(CACHE_MAGIC));
        appendU32(legacy, legacyCase.second);
        appendU32(legacy, static_cast<uint32_t>(fields.size()));
        legacy.insert(legacy.end(), fields.begin(), fields.end());
        ASSERT_TRUE(WriteRawFile(userDir + "/" + legacyCase.first + ".cache", legacy));

        ReconcileCacheParam parsed;
        EXPECT_EQ(InstalldOperator::ParseReconcileCacheFile(
                      legacyCase.first, parsed, root),
            ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_PARSE_FAILED) << "version: " << legacyCase.second;
    }
}

/**
 * @tc.number: AtomicReplace_0100
 * @tc.name: update is a same-name atomic replace keeping a single file (INV-1/INV-2)
 * @tc.desc: 1. write v1 then v2 for the same bundleName (v11: the single
 *              shared copy, no user dimension)
 *           2. exactly one .cache file remains, content is v2, no tmp residue
 */
HWTEST_F(BmsCacheFileTest, AtomicReplace_0100, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/replace";
    ASSERT_EQ(InstalldOperator::WriteReconcileCache(BuildFullParam(TEST_BUNDLE_NAME, 1), root),
        ERR_OK);
    ASSERT_EQ(InstalldOperator::WriteReconcileCache(BuildFullParam(TEST_BUNDLE_NAME, 2), root),
        ERR_OK);

    std::string userDir = root + "/public";
    EXPECT_EQ(CountFilesWithSuffix(userDir, ".cache"), 1);
    EXPECT_EQ(CountFilesWithSuffix(userDir, ".tmp"), 0);

    ReconcileCacheParam parsed;
    ASSERT_EQ(InstalldOperator::ParseReconcileCacheFile(TEST_BUNDLE_NAME, parsed, root),
        ERR_OK);
    EXPECT_EQ(parsed.versionCode, 2u);
}

/**
 * @tc.number: AtomicReplace_0200
 * @tc.name: write-phase failure keeps the old complete content (INV-2)
 * @tc.desc: 1. write v1; occupy the fixed tmp path with a directory so the
 *              write phase fails at the tmp open (EISDIR) — an induction
 *              immune to EnsureCacheDir's 0700 re-assertion (INV-4) and to a
 *              root runner bypassing directory modes
 *           2. write v2 -> RW_FAILED; v1 still parses completely; no tmp residue
 */
HWTEST_F(BmsCacheFileTest, AtomicReplace_0200, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/writefail";
    ASSERT_EQ(InstalldOperator::WriteReconcileCache(BuildFullParam(TEST_BUNDLE_NAME, 1), root),
        ERR_OK);
    std::string userDir = root + "/public";
    std::string tmpPath = userDir + "/" + TEST_BUNDLE_NAME + ".cache.tmp";
    // A directory at the tmp path: open(tmp, O_CREAT|O_WRONLY) fails with
    // EISDIR before a single byte of v2 reaches the disk.
    ASSERT_EQ(mkdir(tmpPath.c_str(), DIR_EXPECTED_MODE), 0);
    EXPECT_EQ(InstalldOperator::WriteReconcileCache(BuildFullParam(TEST_BUNDLE_NAME, 2), root),
        ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED);
    ASSERT_EQ(rmdir(tmpPath.c_str()), 0);

    EXPECT_EQ(CountFilesWithSuffix(userDir, ".tmp"), 0);
    ReconcileCacheParam parsed;
    ASSERT_EQ(InstalldOperator::ParseReconcileCacheFile(TEST_BUNDLE_NAME, parsed, root),
        ERR_OK);
    EXPECT_EQ(parsed.versionCode, 1u);
}

/**
 * @tc.number: AtomicReplace_0300
 * @tc.name: rename-phase failure cleans the tmp file (INV-2 cleanup path)
 * @tc.desc: 1. occupy the target path with a directory so rename fails
 *           2. write -> RW_FAILED; no tmp residue remains
 */
HWTEST_F(BmsCacheFileTest, AtomicReplace_0300, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/renamefail";
    ASSERT_EQ(InstalldOperator::EnsureCacheDir(root), ERR_OK);
    std::string userDir = root + "/public";
    // rename(file -> existing directory path) fails with EISDIR: the tmp write
    // succeeds, the atomic replace point fails, cleanup must unlink the tmp.
    std::string target = userDir + "/" + TEST_BUNDLE_NAME + ".cache";
    ASSERT_EQ(mkdir(target.c_str(), DIR_EXPECTED_MODE), 0);
    EXPECT_EQ(InstalldOperator::WriteReconcileCache(BuildFullParam(TEST_BUNDLE_NAME, 2), root),
        ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_RW_FAILED);
    EXPECT_EQ(CountFilesWithSuffix(userDir, ".tmp"), 0);
    ASSERT_EQ(rmdir(target.c_str()), 0);
}

/**
 * @tc.number: ResidueTmp_0100
 * @tc.name: crash-residue tmp is cleared by the next write (O_TRUNC, ADR-5)
 * @tc.desc: 1. leave a large garbage tmp file (simulating a killed writer)
 *           2. next write succeeds; tmp is consumed by rename; parsed content is
 *              the new record, proving the stale tmp content was truncated
 */
HWTEST_F(BmsCacheFileTest, ResidueTmp_0100, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/residue";
    ASSERT_EQ(InstalldOperator::EnsureCacheDir(root), ERR_OK);
    std::string userDir = root + "/public";
    std::string tmpPath = userDir + "/" + TEST_BUNDLE_NAME + ".cache.tmp";
    // far larger than the real record written next, so stale bytes would show
    std::vector<uint8_t> garbage(MAX_CACHE_STRING_BYTES, 0x5A);
    ASSERT_TRUE(WriteRawFile(tmpPath, garbage));

    ASSERT_EQ(InstalldOperator::WriteReconcileCache(BuildFullParam(TEST_BUNDLE_NAME, 7), root),
        ERR_OK);
    EXPECT_EQ(CountFilesWithSuffix(userDir, ".tmp"), 0);
    ReconcileCacheParam parsed;
    ASSERT_EQ(InstalldOperator::ParseReconcileCacheFile(TEST_BUNDLE_NAME, parsed, root),
        ERR_OK);
    EXPECT_EQ(parsed.versionCode, 7u);
}

/**
 * @tc.number: Remove_0100
 * @tc.name: remove deletes the record and reports no-record afterwards (INV-6)
 * @tc.desc: 1. write then remove -> file gone, parse reports NOT_EXIST
 */
HWTEST_F(BmsCacheFileTest, Remove_0100, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/remove";
    ASSERT_EQ(InstalldOperator::WriteReconcileCache(BuildFullParam(TEST_BUNDLE_NAME, 1), root),
        ERR_OK);
    ASSERT_EQ(InstalldOperator::RemoveReconcileCacheFiles(TEST_BUNDLE_NAME, root), ERR_OK);
    std::string userDir = root + "/public";
    EXPECT_EQ(CountFilesWithSuffix(userDir, ".cache"), 0);
    ReconcileCacheParam parsed;
    ASSERT_EQ(InstalldOperator::ParseReconcileCacheFile(TEST_BUNDLE_NAME, parsed, root),
        ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST);
}

/**
 * @tc.number: Remove_0200
 * @tc.name: remove is idempotent and also cleans tmp residue (INV-6)
 * @tc.desc: 1. removing an absent record returns ERR_OK
 *           2. a crash-residue tmp of the bundle is removed together with the cache
 */
HWTEST_F(BmsCacheFileTest, Remove_0200, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/remove_idempotent";
    ASSERT_EQ(InstalldOperator::EnsureCacheDir(root), ERR_OK);
    EXPECT_EQ(InstalldOperator::RemoveReconcileCacheFiles(TEST_BUNDLE_NAME, root), ERR_OK);

    std::string userDir = root + "/public";
    std::string tmpPath = userDir + "/" + TEST_BUNDLE_NAME + ".cache.tmp";
    ASSERT_TRUE(WriteRawFile(tmpPath, {1, 2, 3}));
    ASSERT_EQ(InstalldOperator::RemoveReconcileCacheFiles(TEST_BUNDLE_NAME, root), ERR_OK);
    EXPECT_EQ(access(tmpPath.c_str(), F_OK), -1);
}

/**
 * @tc.number: Remove_0300
 * @tc.name: remove rejects invalid params
 * @tc.desc: 1. invalid bundleName -> PARAM_ERROR (write and parse paths)
 */
HWTEST_F(BmsCacheFileTest, Remove_0300, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/remove_invalid";
    EXPECT_EQ(InstalldOperator::RemoveReconcileCacheFiles("", root),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(InstalldOperator::RemoveReconcileCacheFiles("a/b", root),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ReconcileCacheParam parsed;
    EXPECT_EQ(InstalldOperator::ParseReconcileCacheFile("", parsed, root),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: HostImpl_Validate_0100
 * @tc.name: host impl rejects invalid bundleName after permission pass
 * @tc.desc: 1. CreateReconcileCache with empty, "/" and ".." names -> PARAM_ERROR
 *           2. clone effective name passes the validation stage
 */
HWTEST_F(BmsCacheFileTest, HostImpl_Validate_0100, Function | SmallTest | Level1)
{
    sptr<InstalldHostImpl> hostImpl = sptr<InstalldHostImpl>(new InstalldHostImpl());
    ASSERT_NE(hostImpl, nullptr);
    const std::vector<std::string> invalidNames = {"", "com/example", ".."};
    for (const auto &name : invalidNames) {
        ReconcileCacheParam param = BuildFullParam(name, 1);
        EXPECT_EQ(hostImpl->CreateReconcileCache(param),
            ERR_APPEXECFWK_INSTALLD_PARAM_ERROR) << "case: " << name;
    }
    EXPECT_EQ(hostImpl->RemoveReconcileCache("com/example"),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ReconcileCacheParam parsed;
    EXPECT_EQ(hostImpl->ParseReconcileCache("..", parsed),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    // Clone effective name passes the bundleName validation (v2 naming rule):
    // the call is not rejected as PARAM_ERROR/PERMISSION_DENIED at validation.
    ErrCode cloneRet = hostImpl->CreateReconcileCache(BuildFullParam(TEST_CLONE_NAME, 1));
    EXPECT_NE(cloneRet, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_NE(cloneRet, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: HostImpl_Dispatch_0100
 * @tc.name: OnRemoteRequest routes the three new codes to the handlers
 * @tc.desc: 1. CREATE/REMOVE/PARSE_RECONCILE_CACHE with an invalid bundleName
 *              reply PARAM_ERROR, proving the case dispatch reaches the handler
 *              and its validation
 */
HWTEST_F(BmsCacheFileTest, HostImpl_Dispatch_0100, Function | SmallTest | Level1)
{
    sptr<InstalldHostImpl> hostImpl = sptr<InstalldHostImpl>(new InstalldHostImpl());
    ASSERT_NE(hostImpl, nullptr);

    // CREATE_RECONCILE_CACHE: the param parcel; invalid bundleName inside.
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(hostImpl->GetDescriptor());
        ReconcileCacheParam invalid = BuildFullParam("", 1);
        ASSERT_TRUE(data.WriteParcelable(&invalid));
        auto ret = hostImpl->OnRemoteRequest(
            static_cast<uint32_t>(InstalldInterfaceCode::CREATE_RECONCILE_CACHE), data, reply, option);
        EXPECT_EQ(ret, OHOS::NO_ERROR);
        EXPECT_EQ(reply.ReadInt32(), ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    }
    // REMOVE_RECONCILE_CACHE: bundleName only; traversal name.
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(hostImpl->GetDescriptor());
        data.WriteString16(Str8ToStr16("a/../b"));
        auto ret = hostImpl->OnRemoteRequest(
            static_cast<uint32_t>(InstalldInterfaceCode::REMOVE_RECONCILE_CACHE), data, reply, option);
        EXPECT_EQ(ret, OHOS::NO_ERROR);
        EXPECT_EQ(reply.ReadInt32(), ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    }
    // PARSE_RECONCILE_CACHE: bundleName only; traversal name.
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        data.WriteInterfaceToken(hostImpl->GetDescriptor());
        data.WriteString16(Str8ToStr16("a/../b"));
        auto ret = hostImpl->OnRemoteRequest(
            static_cast<uint32_t>(InstalldInterfaceCode::PARSE_RECONCILE_CACHE), data, reply, option);
        EXPECT_EQ(ret, OHOS::NO_ERROR);
        EXPECT_EQ(reply.ReadInt32(), ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    }
}

/**
 * @tc.number: Parcel_0100
 * @tc.name: ReconcileCacheParam parcel roundtrip keeps the full field set
 * @tc.desc: 1. Marshalling/Unmarshalling roundtrip over all fields
 *           2. oversized modules list is rejected by the parcel codec
 */
HWTEST_F(BmsCacheFileTest, Parcel_0100, Function | SmallTest | Level1)
{
    ReconcileCacheParam param = BuildFullParam(TEST_BUNDLE_NAME, 42);
    param.entryVisible = false;
    param.isSystemApp = true;
    Parcel parcel;
    ASSERT_TRUE(param.Marshalling(parcel));
    ReconcileCacheParam *parsed = ReconcileCacheParam::Unmarshalling(parcel);
    ASSERT_NE(parsed, nullptr);
    EXPECT_EQ(parsed->bundleName, param.bundleName);
    EXPECT_EQ(parsed->versionCode, param.versionCode);
    EXPECT_EQ(parsed->entryModuleName, param.entryModuleName);
    EXPECT_EQ(parsed->entryAbilityName, param.entryAbilityName);
    EXPECT_EQ(parsed->entryVisible, param.entryVisible);
    EXPECT_EQ(parsed->isSystemApp, param.isSystemApp);
    ASSERT_EQ(parsed->modules.size(), param.modules.size());
    delete parsed;

    // Container limit: modules over the parcel codec cap must be rejected
    // on read (MAX_JSON_ARRAY_LENGTH, not the file-format module cap).
    ReconcileCacheParam many = BuildFullParam(TEST_BUNDLE_NAME, 1);
    many.modules.resize(static_cast<size_t>(Constants::MAX_JSON_ARRAY_LENGTH) + 1);
    Parcel bigParcel;
    ASSERT_TRUE(many.Marshalling(bigParcel));
    EXPECT_EQ(ReconcileCacheParam::Unmarshalling(bigParcel), nullptr);
}

/**
 * @tc.number: Parcel_0200
 * @tc.name: lying container counts are rejected against remaining parcel bytes
 * @tc.desc: 1. a modules count within the cap but far beyond the remaining
 *              payload must be rejected by CONTAINER_SECURITY_VERIFY instead
 *              of silently decoding empty modules (ReadString16 on an
 *              exhausted parcel returns an empty string with no failure
 *              signal, so per-element reads cannot catch it)
 *           2. a userIds count with no payload is rejected the same way
 */
HWTEST_F(BmsCacheFileTest, Parcel_0200, Function | SmallTest | Level1)
{
    Parcel lyingModules;
    ASSERT_TRUE(lyingModules.WriteString16(u"com.example.cache"));
    ASSERT_TRUE(lyingModules.WriteUint32(42));
    ASSERT_TRUE(lyingModules.WriteString16(u"entry"));
    ASSERT_TRUE(lyingModules.WriteString16(u"EntryAbility"));
    ASSERT_TRUE(lyingModules.WriteBool(true));
    ASSERT_TRUE(lyingModules.WriteBool(false));
    ASSERT_TRUE(lyingModules.WriteInt32(0));
    ASSERT_TRUE(lyingModules.WriteInt32(16));
    EXPECT_EQ(ReconcileCacheParam::Unmarshalling(lyingModules), nullptr);

    Parcel lyingUsers;
    ASSERT_TRUE(lyingUsers.WriteString16(u"com.example.cache"));
    ASSERT_TRUE(lyingUsers.WriteUint32(42));
    ASSERT_TRUE(lyingUsers.WriteString16(u"entry"));
    ASSERT_TRUE(lyingUsers.WriteString16(u"EntryAbility"));
    ASSERT_TRUE(lyingUsers.WriteBool(true));
    ASSERT_TRUE(lyingUsers.WriteBool(false));
    ASSERT_TRUE(lyingUsers.WriteInt32(0));
    ASSERT_TRUE(lyingUsers.WriteInt32(0));
    ASSERT_TRUE(lyingUsers.WriteInt32(16));
    EXPECT_EQ(ReconcileCacheParam::Unmarshalling(lyingUsers), nullptr);
}

/**
 * @tc.number: ConcurrentWrite_0100
 * @tc.name: concurrent writes of one record never leave a torn file (R3 CC-001)
 * @tc.desc: 1. four writer threads rewrite the same bundleName's single
 *              shared copy (v11: no user dimension) with ~200KB payloads so
 *              each write spans many write(2) rounds, maximizing the
 *              fixed-tmp-name overlap window that truncated peer writers
 *              before the record-lifecycle lock
 *           2. a reader thread parses the record continuously: every parse
 *              must return ERR_OK or NOT_EXIST (v12: a torn record fails the
 *              strict v3 decode with PARSE_FAILED, which counts as a
 *              failure; NOT_EXIST may only appear before the first rename
 *              lands), and every write must return ERR_OK
 *           3. after the writers join the final record decodes, its
 *              versionCode is one of the written versions, and exactly one
 *              .cache file with no tmp residue remains
 */
HWTEST_F(BmsCacheFileTest, ConcurrentWrite_0100, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/concurrent_write";
    // Large payload: 100 modules x 2KB hapPath -> ~200KB per write, far above
    // a single write(2), so the write loop spans multiple rounds and the
    // pre-fix shared-tmp overlap window was wide.
    auto buildBigParam = [](uint32_t versionCode) {
        ReconcileCacheParam param = BuildFullParam(TEST_BUNDLE_NAME, versionCode);
        param.modules.clear();
        for (uint32_t i = 0; i < LARGE_PAYLOAD_MODULE_COUNT; ++i) {
            ReconcileCacheModule module;
            module.moduleName = "module_" + std::to_string(i);
            module.hapPath = std::string(LARGE_PAYLOAD_HAP_PATH_BYTES, static_cast<char>('a' + (i % 26)));
            param.modules.push_back(module);
        }
        return param;
    };
    const ReconcileCacheParam paramA = buildBigParam(1);
    const ReconcileCacheParam paramB = buildBigParam(2);

    std::atomic<bool> stopReader(false);
    std::atomic<int32_t> parseFailures(0);
    std::atomic<int32_t> parsedRecords(0);
    std::atomic<int32_t> writeFailures(0);

    // Lock-free reader (rename atomicity must keep it seeing complete old or
    // new records); ERR_OK counts a parsed record, NOT_EXIST is the normal
    // no-record state (before the first rename lands) — any other code
    // means a torn record was promoted.
    std::thread reader([&]() {
        while (!stopReader.load()) {
            ReconcileCacheParam parsed;
            ErrCode ret = InstalldOperator::ParseReconcileCacheFile(
                TEST_BUNDLE_NAME, parsed, root);
            if (ret == ERR_OK) {
                parsedRecords.fetch_add(1);
            } else if (ret != ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST) {
                parseFailures.fetch_add(1);
            }
        }
    });

    std::vector<std::thread> writers;
    for (int32_t w = 0; w < WRITER_COUNT_ONE; ++w) {
        writers.emplace_back([&, w]() {
            for (int32_t i = 0; i < ITERATIONS_ONE; ++i) {
                const ReconcileCacheParam &param = ((w + i) % 2 == 0) ? paramA : paramB;
                // Pre-fix a peer rename could steal the shared tmp and make
                // this rename fail with ENOENT; post-fix writes are strict.
                if (InstalldOperator::WriteReconcileCache(param, root) != ERR_OK) {
                    writeFailures.fetch_add(1);
                }
            }
        });
    }
    for (auto &writer : writers) {
        writer.join();
    }
    stopReader.store(true);
    reader.join();

    EXPECT_EQ(writeFailures.load(), 0);
    EXPECT_EQ(parseFailures.load(), 0);
    EXPECT_GT(parsedRecords.load(), 0);

    ReconcileCacheParam parsed;
    ASSERT_EQ(InstalldOperator::ParseReconcileCacheFile(
                  TEST_BUNDLE_NAME, parsed, root),
        ERR_OK);
    EXPECT_TRUE(parsed.versionCode == 1u || parsed.versionCode == 2u);
    std::string userDir = root + "/public";
    EXPECT_EQ(CountFilesWithSuffix(userDir, ".cache"), 1);
    EXPECT_EQ(CountFilesWithSuffix(userDir, ".tmp"), 0);
    RemoveAllUnder(root);
}

/**
 * @tc.number: ConcurrentWriteRemove_0100
 * @tc.name: interleaved write/remove of one record stays consistent (R3 CC-001)
 * @tc.desc: 1. two writer threads and two remover threads hammer the same
 *              bundleName's single shared copy (v11: no user dimension):
 *              writers rewrite the big record, removers call
 *              RemoveReconcileCacheFiles (idempotent)
 *           2. invariant: every parse returns ERR_OK or NOT_EXIST (v12:
 *              never a torn record — PARSE_FAILED is a violation) and every
 *              write/remove returns ERR_OK — a remove that
 *              returned must not be silently resurrected by an in-flight
 *              writer's rename landing between the two unlinks
 *           3. after all threads join, one final remove completes and the
 *              record stays gone: no .cache file, no tmp residue
 */
HWTEST_F(BmsCacheFileTest, ConcurrentWriteRemove_0100, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/concurrent_write_remove";
    auto buildBigParam = [](uint32_t versionCode) {
        ReconcileCacheParam param = BuildFullParam(TEST_BUNDLE_NAME, versionCode);
        param.modules.clear();
        for (uint32_t i = 0; i < LARGE_PAYLOAD_MODULE_COUNT; ++i) {
            ReconcileCacheModule module;
            module.moduleName = "module_" + std::to_string(i);
            module.hapPath = std::string(LARGE_PAYLOAD_HAP_PATH_BYTES, static_cast<char>('a' + (i % 26)));
            param.modules.push_back(module);
        }
        return param;
    };
    const ReconcileCacheParam paramA = buildBigParam(1);

    std::atomic<bool> stopReader(false);
    std::atomic<int32_t> parseFailures(0);
    std::atomic<int32_t> opFailures(0);

    std::thread reader([&]() {
        while (!stopReader.load()) {
            ReconcileCacheParam parsed;
            // v12: NOT_EXIST is a normal racing state (the removers keep
            // deleting); only PARSE_FAILED/RW_FAILED (or param errors) are
            // consistency violations.
            ErrCode ret = InstalldOperator::ParseReconcileCacheFile(
                TEST_BUNDLE_NAME, parsed, root);
            if (ret != ERR_OK && ret != ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST) {
                parseFailures.fetch_add(1);
            }
        }
    });

    std::vector<std::thread> workers;
    for (int32_t w = 0; w < WRITER_COUNT_TWO; ++w) {
        workers.emplace_back([&]() {
            for (int32_t i = 0; i < ITERATIONS_TWO; ++i) {
                if (InstalldOperator::WriteReconcileCache(paramA, root) != ERR_OK) {
                    opFailures.fetch_add(1);
                }
            }
        });
    }
    for (int32_t r = 0; r < REMOVER_COUNT; ++r) {
        workers.emplace_back([&]() {
            for (int32_t i = 0; i < ITERATIONS_TWO; ++i) {
                if (InstalldOperator::RemoveReconcileCacheFiles(TEST_BUNDLE_NAME, root)
                    != ERR_OK) {
                    opFailures.fetch_add(1);
                }
            }
        });
    }
    for (auto &worker : workers) {
        worker.join();
    }
    stopReader.store(true);
    reader.join();

    EXPECT_EQ(opFailures.load(), 0);
    EXPECT_EQ(parseFailures.load(), 0);

    // A remove that completes after every writer must leave no record behind:
    // no in-flight rename can resurrect it once the lifecycle is serialized.
    ASSERT_EQ(InstalldOperator::RemoveReconcileCacheFiles(TEST_BUNDLE_NAME, root), ERR_OK);
    ReconcileCacheParam parsed;
    ASSERT_EQ(InstalldOperator::ParseReconcileCacheFile(
                  TEST_BUNDLE_NAME, parsed, root),
        ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_NOT_EXIST);
    std::string userDir = root + "/public";
    EXPECT_EQ(CountFilesWithSuffix(userDir, ".cache"), 0);
    EXPECT_EQ(CountFilesWithSuffix(userDir, ".tmp"), 0);
    RemoveAllUnder(root);
}

/**
 * @tc.number: UserIdSet_0100
 * @tc.name: empty and single-user sets round-trip (HSP / single-value shapes)
 * @tc.desc: 1. v13 format v4: the user set rides after the module list — an
 *              empty set (the no-user-concept shapes: inter-app and
 *              system-level HSPs, v14) and a single user 0 set (a codec
 *              shape probe — v14: no derivation produces {0} any more, the
 *              single-element round trip is still worth pinning) both
 *              survive the write/parse round trip
 */
HWTEST_F(BmsCacheFileTest, UserIdSet_0100, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/userset";
    // HSP shape: empty set.
    ReconcileCacheParam hsp = BuildFullParam(TEST_BUNDLE_NAME + ".hsp", 1);
    hsp.userIds.clear();
    ASSERT_EQ(InstalldOperator::WriteReconcileCache(hsp, root), ERR_OK);
    ReconcileCacheParam parsedHsp;
    ASSERT_EQ(InstalldOperator::ParseReconcileCacheFile(TEST_BUNDLE_NAME + ".hsp", parsedHsp, root),
        ERR_OK);
    EXPECT_TRUE(parsedHsp.userIds.empty());
    // Single-value shape: user 0 only (codec probe, v14: no derivation
    // produces {0} any more).
    ReconcileCacheParam fwk = BuildFullParam(TEST_BUNDLE_NAME + ".fwk", 1);
    fwk.userIds = {0};
    ASSERT_EQ(InstalldOperator::WriteReconcileCache(fwk, root), ERR_OK);
    ReconcileCacheParam parsedFwk;
    ASSERT_EQ(InstalldOperator::ParseReconcileCacheFile(TEST_BUNDLE_NAME + ".fwk", parsedFwk, root),
        ERR_OK);
    ASSERT_EQ(parsedFwk.userIds.size(), 1u);
    EXPECT_EQ(parsedFwk.userIds[0], 0);
    RemoveAllUnder(root);
}

/**
 * @tc.number: UserIdSet_0200
 * @tc.name: a negative user id is refused at encode time
 * @tc.desc: 1. v13: a derived set must only carry non-negative ids — a
 *              negative value is an invalid derived record, refused before
 *              anything is persisted (PARAM_ERROR, no file created)
 */
HWTEST_F(BmsCacheFileTest, UserIdSet_0200, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/neguser";
    ReconcileCacheParam param = BuildFullParam(TEST_BUNDLE_NAME, 1);
    param.userIds = {-1};
    EXPECT_EQ(InstalldOperator::WriteReconcileCache(param, root),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    // Nothing was persisted: the refusal happens before the first on-disk
    // effect of the record write.
    EXPECT_EQ(CountFilesWithSuffix(root + "/public", ".cache"), -1);
    RemoveAllUnder(root);
}

/**
 * @tc.number: UserIdSet_0300
 * @tc.name: an oversized user set is refused at encode time
 * @tc.desc: 1. v13: the user count shares the record ceiling (1024) — a set
 *              beyond it is refused before anything is persisted
 */
HWTEST_F(BmsCacheFileTest, UserIdSet_0300, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/biguser";
    ReconcileCacheParam param = BuildFullParam(TEST_BUNDLE_NAME, 1);
    param.userIds.assign(MAX_CACHE_USER_COUNT + 1, TEST_USER_ID);
    EXPECT_EQ(InstalldOperator::WriteReconcileCache(param, root),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(CountFilesWithSuffix(root + "/public", ".cache"), -1);
    RemoveAllUnder(root);
}

/**
 * @tc.number: UserIdDecode_0100
 * @tc.name: a user id beyond int32 in a v4 record is a corrupt record
 * @tc.desc: 1. v13: values beyond int32 are not user ids — a structurally
 *              complete v4 record carrying one is rejected as PARSE_FAILED
 */
HWTEST_F(BmsCacheFileTest, UserIdDecode_0100, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/overflowuser";
    ASSERT_EQ(InstalldOperator::EnsureCacheDir(root), ERR_OK);
    auto appendU32 = [](std::vector<uint8_t> &buffer, uint32_t value) {
        for (uint32_t i = 0; i < sizeof(uint32_t); ++i) {
            buffer.push_back(static_cast<uint8_t>((value >> (i * BITS_PER_BYTE)) & 0xFF));
        }
    };
    auto appendStr = [&appendU32](std::vector<uint8_t> &buffer, const std::string &value) {
        appendU32(buffer, static_cast<uint32_t>(value.size()));
        buffer.insert(buffer.end(), value.begin(), value.end());
    };
    // v4 field area with one user id beyond int32 (0x80000000).
    std::vector<uint8_t> fields;
    appendStr(fields, TEST_BUNDLE_NAME);
    appendStr(fields, "entry");
    appendStr(fields, "EntryAbility");
    appendU32(fields, 100);
    fields.push_back(1);
    fields.push_back(0);
    appendU32(fields, static_cast<uint32_t>(BundleType::ATOMIC_SERVICE));
    appendU32(fields, 0);
    appendU32(fields, 1);
    appendU32(fields, 0x80000000);
    std::vector<uint8_t> record(CACHE_MAGIC, CACHE_MAGIC + sizeof(CACHE_MAGIC));
    appendU32(record, CACHE_FORMAT_VERSION);
    appendU32(record, static_cast<uint32_t>(fields.size()));
    record.insert(record.end(), fields.begin(), fields.end());
    ASSERT_TRUE(WriteRawFile(root + "/public/" + TEST_BUNDLE_NAME + ".cache", record));
    ReconcileCacheParam parsed;
    EXPECT_EQ(InstalldOperator::ParseReconcileCacheFile(TEST_BUNDLE_NAME, parsed, root),
        ERR_APPEXECFWK_INSTALLD_RECONCILE_CACHE_PARSE_FAILED);
    RemoveAllUnder(root);
}

/**
 * @tc.number: QueryAll_0100
 * @tc.name: batch query over a missing or empty directory yields an empty list
 * @tc.desc: 1. v13: no cache root at all and an existing-but-empty root are
 *              both the normal empty state (ERR_OK, empty list); an empty
 *              rootDir argument is a param error
 */
HWTEST_F(BmsCacheFileTest, QueryAll_0100, Function | SmallTest | Level1)
{
    std::vector<ReconcileCacheParam> params;
    // Missing root: nothing was ever written.
    EXPECT_EQ(InstalldOperator::QueryAllReconcileCacheFiles(params, TEST_ROOT + "/never"),
        ERR_OK);
    EXPECT_TRUE(params.empty());
    // Existing but empty root.
    std::string root = TEST_ROOT + "/emptyroot";
    ASSERT_EQ(InstalldOperator::EnsureCacheDir(root), ERR_OK);
    EXPECT_EQ(InstalldOperator::QueryAllReconcileCacheFiles(params, root), ERR_OK);
    EXPECT_TRUE(params.empty());
    // Invalid argument.
    EXPECT_EQ(InstalldOperator::QueryAllReconcileCacheFiles(params, ""),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    RemoveAllUnder(root);
}

/**
 * @tc.number: QueryAll_0200
 * @tc.name: batch query returns every finished record in ascending order
 * @tc.desc: 1. v13: write three records (with user sets), walk the root —
 *              all parse, the result is deterministic (ascending
 *              bundleName, directory order is filesystem-defined)
 */
HWTEST_F(BmsCacheFileTest, QueryAll_0200, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/walkall";
    // Written out of lexicographic order to prove the sort.
    ASSERT_EQ(InstalldOperator::WriteReconcileCache(
        BuildFullParam("com.example.walkc", 3), root), ERR_OK);
    ASSERT_EQ(InstalldOperator::WriteReconcileCache(
        BuildFullParam("com.example.walka", 1), root), ERR_OK);
    ASSERT_EQ(InstalldOperator::WriteReconcileCache(
        BuildFullParam("com.example.walkb", 2), root), ERR_OK);
    std::vector<ReconcileCacheParam> params;
    ASSERT_EQ(InstalldOperator::QueryAllReconcileCacheFiles(params, root), ERR_OK);
    ASSERT_EQ(params.size(), 3u);
    EXPECT_EQ(params[0].bundleName, "com.example.walka");
    EXPECT_EQ(params[1].bundleName, "com.example.walkb");
    EXPECT_EQ(params[2].bundleName, "com.example.walkc");
    // The user set survives the walk (spot check on the middle record).
    ASSERT_EQ(params[1].userIds.size(), 2u);
    EXPECT_EQ(params[1].userIds[0], TEST_USER_ID);
    EXPECT_EQ(params[1].userIds[1], TEST_USER_ID2);
    RemoveAllUnder(root);
}

/**
 * @tc.number: QueryAll_0300
 * @tc.name: per-file failures are skipped, never failing the walk
 * @tc.desc: 1. v13: a corrupt record, a tmp residue and a malformed-name
 *              entry coexist with two good records — the walk returns
 *              ERR_OK with exactly the two good records
 */
HWTEST_F(BmsCacheFileTest, QueryAll_0300, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/walkskip";
    ASSERT_EQ(InstalldOperator::EnsureCacheDir(root), ERR_OK);
    std::string userDir = root + "/public";
    // Two good records.
    ASSERT_EQ(InstalldOperator::WriteReconcileCache(
        BuildFullParam("com.example.gooda", 1), root), ERR_OK);
    ASSERT_EQ(InstalldOperator::WriteReconcileCache(
        BuildFullParam("com.example.goodb", 2), root), ERR_OK);
    // A corrupt record (bad magic).
    std::vector<uint8_t> badMagic = {'X', 'X', 'X', 'X'};
    for (uint32_t i = 0; i < 2 * sizeof(uint32_t); ++i) {
        badMagic.push_back(0);
    }
    ASSERT_TRUE(WriteRawFile(userDir + "/corrupt.cache", badMagic));
    // A tmp residue from an interrupted write (never a finished record).
    ASSERT_TRUE(WriteRawFile(userDir + "/residue.cache.tmp", badMagic));
    // A malformed clone name (the app index is not an integer).
    ASSERT_TRUE(WriteRawFile(userDir + "/+clone-abc+com.example.bad.cache", badMagic));
    std::vector<ReconcileCacheParam> params;
    ASSERT_EQ(InstalldOperator::QueryAllReconcileCacheFiles(params, root), ERR_OK);
    ASSERT_EQ(params.size(), 2u);
    EXPECT_EQ(params[0].bundleName, "com.example.gooda");
    EXPECT_EQ(params[1].bundleName, "com.example.goodb");
    RemoveAllUnder(root);
}

/**
 * @tc.number: QueryAll_0400
 * @tc.name: a directory entry carrying the record suffix is skipped
 * @tc.desc: 1. v13: only regular files are records — a subdirectory named
 *              "*.cache" is skipped by the d_type/stat checks
 */
HWTEST_F(BmsCacheFileTest, QueryAll_0400, Function | SmallTest | Level1)
{
    std::string root = TEST_ROOT + "/walkdir";
    ASSERT_EQ(InstalldOperator::EnsureCacheDir(root), ERR_OK);
    ASSERT_EQ(InstalldOperator::WriteReconcileCache(
        BuildFullParam("com.example.only", 1), root), ERR_OK);
    std::error_code ec;
    std::filesystem::create_directory(root + "/public/subdir.cache", ec);
    std::vector<ReconcileCacheParam> params;
    ASSERT_EQ(InstalldOperator::QueryAllReconcileCacheFiles(params, root), ERR_OK);
    ASSERT_EQ(params.size(), 1u);
    EXPECT_EQ(params[0].bundleName, "com.example.only");
    RemoveAllUnder(root);
}
}  // namespace OHOS
