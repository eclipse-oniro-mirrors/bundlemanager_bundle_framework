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

#include <cstdlib>
#include <string>

#include <gtest/gtest.h>

#define private public
#include "bundle_stats/bundle_stats_cache_mgr.h"
#include "bundle_service_constants.h"
#include "bundle_util.h"
#include "parameter.h"
#include "parameters.h"

#undef private

using namespace testing::ext;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace {
constexpr int32_t TEST_USER_ID = 100;
constexpr const char* BMS_PARAM_TEST_DUAL_MODE = "persist.bms.test_dual_mode";
constexpr const char* BMS_PARAM_TEST_ISPCMODE = "persist.bms.ispcmode";
constexpr const char* BMS_PARAM_TEST_MAINMODE = "persist.bms.mainmode";

// Inject the PC-like state through the dual-mode test params only:
// dual-mode device + ispcmode=1 (2in1) makes IsPcLikeDevice() true on any
// device form. The real device type is never touched (const.* is read-only
// on real devices, so writing it never works — F-06).
void SetPcLikeMode(bool pcLike)
{
    OHOS::system::SetParameter(BMS_PARAM_TEST_DUAL_MODE, "true");
    OHOS::system::SetParameter(BMS_PARAM_TEST_MAINMODE, "0");
    OHOS::system::SetParameter(BMS_PARAM_TEST_ISPCMODE, pcLike ? "1" : "0");
}

void RestorePcLikeMode()
{
    OHOS::system::SetParameter(BMS_PARAM_TEST_DUAL_MODE, "false");
    // "0" (tablet) is the neutral value: it clears a leaked 2in1 state so no
    // other suite reading these persist params misjudges the device mode.
    OHOS::system::SetParameter(BMS_PARAM_TEST_MAINMODE, "0");
    OHOS::system::SetParameter(BMS_PARAM_TEST_ISPCMODE, "0");
}

// A real 2in1 device makes IsPcLikeDevice() unconditionally true through
// its first condition (GetDeviceType() == "2in1"), so the non-PC direction
// of the PC gate is not constructible there; those assertions are skipped.
bool IsRealPcDevice()
{
    return OHOS::system::GetDeviceType() == "2in1";
}

// Forget the in-memory last scan time so cooldown checks start from a
// clean state.
void ClearStatsCooldown()
{
    BundleStatsCacheMgr::ResetForTest();
}
} // namespace

class BmsBundleStatsCacheTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void BmsBundleStatsCacheTest::SetUpTestCase()
{}

void BmsBundleStatsCacheTest::TearDownTestCase()
{}

void BmsBundleStatsCacheTest::SetUp()
{
    BundleStatsCacheMgr::SetNeedStop(false);
    BundleStatsCacheMgr::OnUserRemoved(TEST_USER_ID);
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_STATS_CACHE_DISABLED_PARAM, "false");
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_STATS_SCAN_COOLDOWN_DISABLED_PARAM, "false");
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_SHARED_UID_PARAM, "false");
    OHOS::system::SetParameter(BMS_PARAM_TEST_DUAL_MODE, "false");
    OHOS::system::SetParameter(BMS_PARAM_TEST_MAINMODE, "0");
    OHOS::system::SetParameter(BMS_PARAM_TEST_ISPCMODE, "0");
}

void BmsBundleStatsCacheTest::TearDown()
{
    BundleStatsCacheMgr::SetNeedStop(false);
    BundleStatsCacheMgr::OnUserRemoved(TEST_USER_ID);
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_STATS_CACHE_DISABLED_PARAM, "false");
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_STATS_SCAN_COOLDOWN_DISABLED_PARAM, "false");
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_SHARED_UID_PARAM, "false");
    OHOS::system::SetParameter(BMS_PARAM_TEST_DUAL_MODE, "false");
    OHOS::system::SetParameter(BMS_PARAM_TEST_MAINMODE, "0");
    OHOS::system::SetParameter(BMS_PARAM_TEST_ISPCMODE, "0");
}

/**
 * @tc.number: BundleStatsCacheMgr_IsInCooldown_0100
 * @tc.name: IsInCooldown returns false when no scan has been made
 * @tc.desc: 1. no scan in memory (fresh process or ResetForTest)
 *           2. Should return false
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_IsInCooldown_0100, Function | SmallTest | Level0)
{
    ClearStatsCooldown();
    EXPECT_FALSE(BundleStatsCacheMgr::IsInCooldown());
}

/**
 * @tc.number: BundleStatsCacheMgr_IsInCooldown_0200
 * @tc.name: IsInCooldown returns true right after MarkScanCompleted
 * @tc.desc: 1. no scan in memory
 *           2. MarkScanCompleted stamps the current time
 *           3. IsInCooldown becomes true (within 7-day window)
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_IsInCooldown_0200, Function | SmallTest | Level0)
{
    ClearStatsCooldown();
    BundleStatsCacheMgr::MarkScanCompleted();
    EXPECT_TRUE(BundleStatsCacheMgr::IsInCooldown());
}

/**
 * @tc.number: BundleStatsCacheMgr_IsInCooldown_0300
 * @tc.name: IsInCooldown is bypassed in test mode
 * @tc.desc: 1. scan just completed so the scan is in cooldown
 *           2. With the cooldown test switch on, should return false
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_IsInCooldown_0300, Function | SmallTest | Level0)
{
    ClearStatsCooldown();
    BundleStatsCacheMgr::MarkScanCompleted();
    EXPECT_TRUE(BundleStatsCacheMgr::IsInCooldown());

    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_STATS_SCAN_COOLDOWN_DISABLED_PARAM, "true");
    EXPECT_FALSE(BundleStatsCacheMgr::IsInCooldown());
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_STATS_SCAN_COOLDOWN_DISABLED_PARAM, "false");

    ClearStatsCooldown();
}

/**
 * @tc.number: BundleStatsCacheMgr_MarkScanCompleted_0100
 * @tc.name: MarkScanCompleted stamps the in-memory cooldown
 * @tc.desc: 1. MarkScanCompleted stores the current time in memory
 *           2. IsInCooldown becomes true
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_MarkScanCompleted_0100, Function | SmallTest | Level0)
{
    ClearStatsCooldown();
    BundleStatsCacheMgr::MarkScanCompleted();
    EXPECT_TRUE(BundleStatsCacheMgr::IsInCooldown());
    ClearStatsCooldown();
}

/**
 * @tc.number: BundleStatsCacheMgr_IsCacheEnabled_0100
 * @tc.name: IsCacheEnabled follows the test switch
 * @tc.desc: 1. cache is enabled by default
 *           2. With persist.bms.test.stats_cache_disabled=true, returns false
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_IsCacheEnabled_0100, Function | SmallTest | Level0)
{
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_STATS_CACHE_DISABLED_PARAM, "false");
    EXPECT_TRUE(BundleStatsCacheMgr::IsCacheEnabled());

    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_STATS_CACHE_DISABLED_PARAM, "true");
    EXPECT_FALSE(BundleStatsCacheMgr::IsCacheEnabled());

    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_STATS_CACHE_DISABLED_PARAM, "false");
}

/**
 * @tc.number: BundleStatsCacheMgr_ScanAllSharedUidApps_0100
 * @tc.name: ScanAllSharedUidApps stamps the cooldown after a scan attempt
 * @tc.desc: 1. PC-like device, cooldown clear
 *           2. The scan attempt stamps the cooldown unconditionally (same
 *              pattern as FileCategory's StampScanTime), interrupted or not
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_ScanAllSharedUidApps_0100, Function | SmallTest | Level0)
{
    SetPcLikeMode(true);
    ClearStatsCooldown();

    BundleStatsCacheMgr::ScanAllSharedUidApps(TEST_USER_ID);
    EXPECT_TRUE(BundleStatsCacheMgr::IsInCooldown());

    ClearStatsCooldown();
    RestorePcLikeMode();
}

/**
 * @tc.number: BundleStatsCacheMgr_ScanAllSharedUidApps_0200
 * @tc.name: ScanAllSharedUidApps skips without stamping on a non-PC device
 * @tc.desc: 1. tablet mode injected (device type + dual mode + ispcmode=0)
 *           2. Scan skips and does not stamp the cooldown
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_ScanAllSharedUidApps_0200, Function | SmallTest | Level0)
{
    // On a real 2in1 device IsPcLikeDevice() is true regardless of the
    // injected params, so the skip-without-stamping path is unreachable.
    if (IsRealPcDevice()) {
        GTEST_SKIP() << "non-PC skip direction not constructible on a 2in1 device";
    }
    SetPcLikeMode(false);
    ClearStatsCooldown();

    BundleStatsCacheMgr::ScanAllSharedUidApps(TEST_USER_ID);
    EXPECT_FALSE(BundleStatsCacheMgr::IsInCooldown());

    ClearStatsCooldown();
    RestorePcLikeMode();
}

/**
 * @tc.number: BundleStatsCacheMgr_ScanAllSharedUidApps_0300
 * @tc.name: ScanAllSharedUidApps returns early while in cooldown
 * @tc.desc: 1. PC-like device and a recent completed scan (in cooldown)
 *           2. The cooldown precheck returns early
 *           3. A second call leaves the cooldown state unchanged
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_ScanAllSharedUidApps_0300, Function | SmallTest | Level0)
{
    SetPcLikeMode(true);
    ClearStatsCooldown();
    BundleStatsCacheMgr::MarkScanCompleted();
    EXPECT_TRUE(BundleStatsCacheMgr::IsInCooldown());

    // second scan attempt while in cooldown: early return, state unchanged
    BundleStatsCacheMgr::ScanAllSharedUidApps(TEST_USER_ID);
    EXPECT_TRUE(BundleStatsCacheMgr::IsInCooldown());

    ClearStatsCooldown();
    RestorePcLikeMode();
}

/**
 * @tc.number: BundleStatsCacheMgr_ShouldStartIdleScan_0100
 * @tc.name: ShouldStartIdleScan follows the PC-like device gate
 * @tc.desc: 1. cooldown clear: PC-like mode returns true
 *           2. tablet mode with the same cooldown state returns false
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_ShouldStartIdleScan_0100, Function | SmallTest | Level0)
{
    SetPcLikeMode(true);
    ClearStatsCooldown();
    EXPECT_TRUE(BundleStatsCacheMgr::ShouldStartIdleScan());

    // On a real 2in1 device IsPcLikeDevice() is true regardless of the
    // injected params, so the tablet-mode assertion is unreachable; clean
    // up before skipping so no params leak into later cases.
    SetPcLikeMode(false);
    ClearStatsCooldown();
    if (IsRealPcDevice()) {
        RestorePcLikeMode();
        GTEST_SKIP() << "non-PC direction not constructible on a 2in1 device";
    }
    EXPECT_FALSE(BundleStatsCacheMgr::ShouldStartIdleScan());

    ClearStatsCooldown();
    RestorePcLikeMode();
}

/**
 * @tc.number: BundleStatsCacheMgr_ShouldStartIdleScan_0200
 * @tc.name: ShouldStartIdleScan returns false while in cooldown
 * @tc.desc: 1. PC-like device, cooldown clear at first
 *           2. After a scan attempt (cooldown stamped) the precheck returns false
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_ShouldStartIdleScan_0200, Function | SmallTest | Level0)
{
    SetPcLikeMode(true);
    ClearStatsCooldown();
    EXPECT_TRUE(BundleStatsCacheMgr::ShouldStartIdleScan());

    BundleStatsCacheMgr::MarkScanCompleted();
    EXPECT_FALSE(BundleStatsCacheMgr::ShouldStartIdleScan());

    ClearStatsCooldown();
    RestorePcLikeMode();
}

/**
 * @tc.number: BundleStatsCacheData_Json_0100
 * @tc.name: BundleStatsCacheData ToJson/FromJson round trip
 * @tc.desc: 1. fill every field
 *           2. ToJson then FromJson restores all fields unchanged
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheData_Json_0100, Function | SmallTest | Level0)
{
    BundleStatsCacheData data;
    data.uid = 100;
    data.bundleStats = {1000, 2000, 3000, 0, 0, 5000};
    data.inodeCount = 12345;
    data.scanTime = 1762857600000;

    BundleStatsCacheData parsed;
    ASSERT_TRUE(BundleStatsCacheData::FromJson(data.ToJson(), parsed));
    EXPECT_EQ(parsed.uid, 100);
    ASSERT_EQ(parsed.bundleStats.size(), 6);
    EXPECT_EQ(parsed.bundleStats[0], 1000);
    EXPECT_EQ(parsed.bundleStats[1], 2000);
    EXPECT_EQ(parsed.bundleStats[2], 3000);
    EXPECT_EQ(parsed.bundleStats[3], 0);
    EXPECT_EQ(parsed.bundleStats[5], 5000);
    EXPECT_EQ(parsed.inodeCount, 12345);
    EXPECT_EQ(parsed.scanTime, 1762857600000);
}

/**
 * @tc.number: BundleStatsCacheData_Json_0200
 * @tc.name: BundleStatsCacheData FromJson tolerates malformed input
 * @tc.desc: 1. empty string / non-json input returns false
 *           2. a valid object without fields keeps the -1/0 defaults
 *           3. an oversized stats array is rejected as a whole;
 *              non-integer elements inside a valid array are skipped
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheData_Json_0200, Function | SmallTest | Level0)
{
    BundleStatsCacheData data;
    EXPECT_FALSE(BundleStatsCacheData::FromJson("", data));
    EXPECT_FALSE(BundleStatsCacheData::FromJson("not a json", data));

    ASSERT_TRUE(BundleStatsCacheData::FromJson("{}", data));
    EXPECT_EQ(data.uid, -1);
    EXPECT_TRUE(data.bundleStats.empty());
    EXPECT_EQ(data.inodeCount, -1);
    EXPECT_EQ(data.scanTime, 0);

    // more than 6 dims: the whole array is rejected, defaults are kept
    ASSERT_TRUE(BundleStatsCacheData::FromJson(R"({"bundleStats":[1,2,3,4,5,6,7]})", data));
    EXPECT_TRUE(data.bundleStats.empty());

    // non-integer elements are skipped, valid ones are kept
    ASSERT_TRUE(BundleStatsCacheData::FromJson(R"({"bundleStats":[1,"x",3]})", data));
    ASSERT_EQ(data.bundleStats.size(), 2);
    EXPECT_EQ(data.bundleStats[0], 1);
    EXPECT_EQ(data.bundleStats[1], 3);
}

/**
 * @tc.number: BundleStatsCacheRdb_UpsertAndGet_0100
 * @tc.name: BundleStatsCacheRdb upsert and query round trip
 * @tc.desc: 1. upsert a row then read it back unchanged
 *           2. a second upsert on the same key replaces the row
 *           3. an empty bundleName is rejected
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheRdb_UpsertAndGet_0100, Function | SmallTest | Level0)
{
    BundleStatsCacheRdb rdb;
    BundleStatsCacheData data;
    data.uid = 100;
    data.bundleStats = {100, 200, 300, 0, 0, 400};
    data.inodeCount = 7;
    data.scanTime = 111;
    ASSERT_TRUE(rdb.UpsertCache("com.example.stats.rdb", TEST_USER_ID, 0, data));

    BundleStatsCacheData got;
    ASSERT_TRUE(rdb.GetCacheData("com.example.stats.rdb", TEST_USER_ID, 0, got));
    EXPECT_EQ(got.uid, 100);
    ASSERT_EQ(got.bundleStats.size(), 6);
    EXPECT_EQ(got.bundleStats[1], 200);
    EXPECT_EQ(got.inodeCount, 7);

    data.scanTime = 222;
    ASSERT_TRUE(rdb.UpsertCache("com.example.stats.rdb", TEST_USER_ID, 0, data));
    ASSERT_TRUE(rdb.GetCacheData("com.example.stats.rdb", TEST_USER_ID, 0, got));
    EXPECT_EQ(got.scanTime, 222);

    EXPECT_FALSE(rdb.UpsertCache("", TEST_USER_ID, 0, data));
    EXPECT_FALSE(rdb.GetCacheData("", TEST_USER_ID, 0, got));
    EXPECT_FALSE(rdb.GetCacheData("com.example.stats.rdb.absent", TEST_USER_ID, 0, got));
}

/**
 * @tc.number: BundleStatsCacheRdb_Delete_0100
 * @tc.name: BundleStatsCacheRdb delete by bundle / by user
 * @tc.desc: 1. DeleteBundle removes every row of that bundleName
 *           2. DeleteUser removes every row of that userId
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheRdb_Delete_0100, Function | SmallTest | Level0)
{
    BundleStatsCacheRdb rdb;
    BundleStatsCacheData data;
    data.uid = 100;
    data.scanTime = 111;
    ASSERT_TRUE(rdb.UpsertCache("com.example.stats.delete.a", TEST_USER_ID, 0, data));
    ASSERT_TRUE(rdb.UpsertCache("com.example.stats.delete.b", TEST_USER_ID, 0, data));

    EXPECT_TRUE(rdb.DeleteBundle("com.example.stats.delete.a"));
    BundleStatsCacheData got;
    EXPECT_FALSE(rdb.GetCacheData("com.example.stats.delete.a", TEST_USER_ID, 0, got));
    EXPECT_TRUE(rdb.GetCacheData("com.example.stats.delete.b", TEST_USER_ID, 0, got));

    EXPECT_TRUE(rdb.DeleteUser(TEST_USER_ID));
    EXPECT_FALSE(rdb.GetCacheData("com.example.stats.delete.b", TEST_USER_ID, 0, got));
}

/**
 * @tc.number: BundleStatsCacheMgr_MergeAndWriteCache_0100
 * @tc.name: MergeAndWriteCache merges dimensions and keeps valid old values
 * @tc.desc: 1. first write covers some dims with inodeCount 0
 *           2. second write covers other dims with inodeCount -1
 *           3. merged row keeps: new valid dims, old dims the new write left
 *              at -1, the old inode 0 (a -1 never overwrites a scanned
 *              value), and the newest scanTime
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_MergeAndWriteCache_0100, Function | SmallTest | Level0)
{
    BundleStatsCacheData first;
    first.uid = 100;
    first.bundleStats = {-1, 2000, -1, -1, -1, -1};
    first.inodeCount = 0;
    first.scanTime = 111;
    BundleStatsCacheMgr::MergeAndWriteCache("com.example.stats.merge", TEST_USER_ID, 0, first);

    BundleStatsCacheData second;
    second.uid = 100;
    second.bundleStats = {1000, -1, -1, -1, -1, 5000};
    second.inodeCount = -1;
    second.scanTime = 222;
    BundleStatsCacheMgr::MergeAndWriteCache("com.example.stats.merge", TEST_USER_ID, 0, second);

    BundleStatsCacheRdb rdb;
    BundleStatsCacheData got;
    ASSERT_TRUE(rdb.GetCacheData("com.example.stats.merge", TEST_USER_ID, 0, got));
    ASSERT_EQ(got.bundleStats.size(), 6);
    EXPECT_EQ(got.bundleStats[0], 1000); // new valid dim wins
    EXPECT_EQ(got.bundleStats[1], 2000); // old dim kept when the new one is -1
    EXPECT_EQ(got.bundleStats[2], -1);   // never scanned by either write
    EXPECT_EQ(got.bundleStats[5], 5000); // new valid dim wins
    EXPECT_EQ(got.inodeCount, 0);        // a -1 never overwrites a scanned 0
    EXPECT_EQ(got.scanTime, 222);        // always the newest scan time
}

/**
 * @tc.number: BundleStatsCacheMgr_GetCachedData_0100
 * @tc.name: GetCachedData returns true on hit and false on miss
 * @tc.desc: 1. no cached row: GetCachedData returns false
 *           2. after MergeAndWriteCache: GetCachedData returns true with data
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_GetCachedData_0100, Function | SmallTest | Level0)
{
    BundleStatsCacheData data;
    EXPECT_FALSE(BundleStatsCacheMgr::GetCachedData("com.example.stats.hit", TEST_USER_ID, 0, data));

    BundleStatsCacheData write;
    write.uid = 100;
    write.bundleStats = {100, 200, 300, 0, 0, 400};
    write.inodeCount = 7;
    write.scanTime = 111;
    BundleStatsCacheMgr::MergeAndWriteCache("com.example.stats.hit", TEST_USER_ID, 0, write);

    BundleStatsCacheData got;
    ASSERT_TRUE(BundleStatsCacheMgr::GetCachedData("com.example.stats.hit", TEST_USER_ID, 0, got));
    EXPECT_EQ(got.uid, 100);
    EXPECT_EQ(got.inodeCount, 7);
}

/**
 * @tc.number: BundleStatsCacheMgr_OnBundleUninstalled_0100
 * @tc.name: OnBundleUninstalled removes rows of that bundleName
 * @tc.desc: 1. write two rows of different bundles
 *           2. OnBundleUninstalled removes only the specified bundle's rows
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_OnBundleUninstalled_0100, Function | SmallTest | Level0)
{
    BundleStatsCacheData write;
    write.uid = 100;
    write.scanTime = 111;
    BundleStatsCacheMgr::MergeAndWriteCache("com.example.stats.uninstall.a", TEST_USER_ID, 0, write);
    BundleStatsCacheMgr::MergeAndWriteCache("com.example.stats.uninstall.b", TEST_USER_ID, 0, write);

    BundleStatsCacheMgr::OnBundleUninstalled("com.example.stats.uninstall.a");

    BundleStatsCacheData got;
    EXPECT_FALSE(BundleStatsCacheMgr::GetCachedData("com.example.stats.uninstall.a", TEST_USER_ID, 0, got));
    ASSERT_TRUE(BundleStatsCacheMgr::GetCachedData("com.example.stats.uninstall.b", TEST_USER_ID, 0, got));
}

/**
 * @tc.number: BundleStatsCacheMgr_ShouldWriteCache_0100
 * @tc.name: ShouldWriteCache gates by shared-uid condition
 * @tc.desc: 1. uid == userId and >= START_USERID: true (shared-uid entry)
 *           2. uid != userId: false (non-shared entry)
 *           3. forceScan test mode: every uid >= 0 passes
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_ShouldWriteCache_0100, Function | SmallTest | Level0)
{
    // shared-uid: uid matches userId and >= START_USERID
    EXPECT_TRUE(BundleStatsCacheMgr::ShouldWriteCache(TEST_USER_ID, TEST_USER_ID));
    // non-shared: uid differs from userId
    EXPECT_FALSE(BundleStatsCacheMgr::ShouldWriteCache(TEST_USER_ID + 1, TEST_USER_ID));
    // forceScan: every uid >= 0 passes
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_SHARED_UID_PARAM, "true");
    EXPECT_TRUE(BundleStatsCacheMgr::ShouldWriteCache(TEST_USER_ID + 1, TEST_USER_ID));
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_SHARED_UID_PARAM, "false");
}

/**
 * @tc.number: BundleStatsCacheMgr_CollectSharedUidEntries_0100
 * @tc.name: CollectSharedUidEntries returns no entry on an empty install db
 * @tc.desc: 1. the unit-test service holds no installed bundles
 *           2. collecting entries for user 100 yields zero entries without crashing
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_CollectSharedUidEntries_0100, Function | SmallTest | Level0)
{
    std::vector<BundleStatsCacheMgr::SharedUidEntry> entries;
    BundleStatsCacheMgr::CollectSharedUidEntries(TEST_USER_ID, entries);
    EXPECT_TRUE(entries.empty());
}

/**
 * @tc.number: BundleStatsCacheMgr_MarkRefreshInFlight_0100
 * @tc.name: test MarkRefreshInFlight in-flight dedup
 * @tc.desc: 1. first mark of a key returns true (slot acquired)
 *           2. second mark of the same key returns false (already in-flight)
 *           3. UnmarkRefreshInFlight releases the slot
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_MarkRefreshInFlight_0100, Function | SmallTest | Level0)
{
    std::string key = "com.example.stats.inflight:100:0";
    EXPECT_TRUE(BundleStatsCacheMgr::MarkRefreshInFlight(key));
    EXPECT_FALSE(BundleStatsCacheMgr::MarkRefreshInFlight(key));
    BundleStatsCacheMgr::UnmarkRefreshInFlight(key);
}

/**
 * @tc.number: BundleStatsCacheMgr_MarkRefreshInFlight_0200
 * @tc.name: test UnmarkRefreshInFlight allows re-marking
 * @tc.desc: 1. mark a key, unmark it, mark the same key again
 *           2. the re-mark succeeds because the slot was released
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_MarkRefreshInFlight_0200, Function | SmallTest | Level0)
{
    std::string key = "com.example.stats.remark:100:0";
    EXPECT_TRUE(BundleStatsCacheMgr::MarkRefreshInFlight(key));
    BundleStatsCacheMgr::UnmarkRefreshInFlight(key);
    EXPECT_TRUE(BundleStatsCacheMgr::MarkRefreshInFlight(key));
    BundleStatsCacheMgr::UnmarkRefreshInFlight(key);
}

/**
 * @tc.number: BundleStatsCacheMgr_GetCachedData_0200
 * @tc.name: GetCachedData returns false when the cache is disabled
 * @tc.desc: 1. write a row and verify it is cached
 *           2. With the cache disabled switch on, GetCachedData returns false
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_GetCachedData_0200, Function | SmallTest | Level0)
{
    BundleStatsCacheData write;
    write.uid = 100;
    write.bundleStats = {100, 200, 300, 0, 0, 400};
    write.inodeCount = 7;
    write.scanTime = 111;
    BundleStatsCacheMgr::MergeAndWriteCache("com.example.stats.disabled", TEST_USER_ID, 0, write);

    BundleStatsCacheData got;
    ASSERT_TRUE(BundleStatsCacheMgr::GetCachedData("com.example.stats.disabled", TEST_USER_ID, 0, got));

    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_STATS_CACHE_DISABLED_PARAM, "true");
    EXPECT_FALSE(BundleStatsCacheMgr::GetCachedData("com.example.stats.disabled", TEST_USER_ID, 0, got));
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_STATS_CACHE_DISABLED_PARAM, "false");
}

/**
 * @tc.number: BundleStatsCacheMgr_ShouldWriteCache_0200
 * @tc.name: ShouldWriteCache gates by the cache enabled switch
 * @tc.desc: 1. shared-uid entry passes when the cache is enabled
 *           2. With the cache disabled switch on, even shared-uid entries are rejected
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_ShouldWriteCache_0200, Function | SmallTest | Level0)
{
    EXPECT_TRUE(BundleStatsCacheMgr::ShouldWriteCache(TEST_USER_ID, TEST_USER_ID));

    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_STATS_CACHE_DISABLED_PARAM, "true");
    EXPECT_FALSE(BundleStatsCacheMgr::ShouldWriteCache(TEST_USER_ID, TEST_USER_ID));
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_STATS_CACHE_DISABLED_PARAM, "false");
}

/**
 * @tc.number: BundleStatsCacheMgr_MergeAndWriteCache_0200
 * @tc.name: MergeAndWriteCache preserves -1 dims from a partial write
 * @tc.desc: 1. write full dims first
 *           2. write only [1] (all others -1): [0] and [4] keep the old values
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_MergeAndWriteCache_0200, Function | SmallTest | Level0)
{
    BundleStatsCacheData full;
    full.uid = 100;
    full.bundleStats = {1000, 2000, 3000, 0, 500, 600};
    full.inodeCount = 99;
    full.scanTime = 111;
    BundleStatsCacheMgr::MergeAndWriteCache("com.example.stats.partial", TEST_USER_ID, 0, full);

    BundleStatsCacheData partial;
    partial.uid = 100;
    partial.bundleStats = {-1, 2500, -1, -1, -1, -1};
    partial.inodeCount = -1;
    partial.scanTime = 222;
    BundleStatsCacheMgr::MergeAndWriteCache("com.example.stats.partial", TEST_USER_ID, 0, partial);

    BundleStatsCacheRdb rdb;
    BundleStatsCacheData got;
    ASSERT_TRUE(rdb.GetCacheData("com.example.stats.partial", TEST_USER_ID, 0, got));
    ASSERT_EQ(got.bundleStats.size(), 6);
    EXPECT_EQ(got.bundleStats[0], 1000);  // -1 keeps the old value
    EXPECT_EQ(got.bundleStats[1], 2500);  // valid new dim wins
    EXPECT_EQ(got.bundleStats[2], 3000);  // -1 keeps the old value
    EXPECT_EQ(got.bundleStats[4], 500);   // -1 keeps the old value
    EXPECT_EQ(got.inodeCount, 99);        // -1 keeps the old value
    EXPECT_EQ(got.scanTime, 222);         // always the newest
}

/**
 * @tc.number: BundleStatsCacheRdb_DeleteBundleForUser_0100
 * @tc.name: DeleteBundleForUser removes only that bundle's rows of that user
 * @tc.desc: 1. write one bundle's rows under two users and another bundle's row
 *           2. DeleteBundleForUser removes only the (bundleName, userId) rows
 *           3. rows of other users and other bundles stay untouched
 *           4. an empty bundleName or a negative userId is rejected
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheRdb_DeleteBundleForUser_0100, Function | SmallTest | Level0)
{
    BundleStatsCacheRdb rdb;
    BundleStatsCacheData data;
    data.uid = 100;
    data.scanTime = 111;
    const std::string nameA = "com.example.stats.delete.foruser.a";
    const std::string nameB = "com.example.stats.delete.foruser.b";
    const int32_t otherUserId = TEST_USER_ID + 1;
    ASSERT_TRUE(rdb.UpsertCache(nameA, TEST_USER_ID, 0, data));
    ASSERT_TRUE(rdb.UpsertCache(nameA, otherUserId, 0, data));
    ASSERT_TRUE(rdb.UpsertCache(nameB, TEST_USER_ID, 0, data));

    EXPECT_TRUE(rdb.DeleteBundleForUser(nameA, TEST_USER_ID));

    BundleStatsCacheData got;
    EXPECT_FALSE(rdb.GetCacheData(nameA, TEST_USER_ID, 0, got));
    EXPECT_TRUE(rdb.GetCacheData(nameA, otherUserId, 0, got));
    EXPECT_TRUE(rdb.GetCacheData(nameB, TEST_USER_ID, 0, got));

    EXPECT_FALSE(rdb.DeleteBundleForUser("", TEST_USER_ID));
    EXPECT_FALSE(rdb.DeleteBundleForUser(nameA, -1));

    rdb.DeleteBundle(nameA);
    rdb.DeleteBundle(nameB);
    rdb.DeleteUser(otherUserId);
}

/**
 * @tc.number: BundleStatsCacheMgr_OnBundleUserRemoved_0100
 * @tc.name: OnBundleUserRemoved removes only that user's rows of that bundle
 * @tc.desc: 1. write one bundle's rows under two users and another bundle's row
 *           2. OnBundleUserRemoved drops only the (bundleName, userId) entries
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_OnBundleUserRemoved_0100, Function | SmallTest | Level0)
{
    const std::string nameA = "com.example.stats.uninstall.user.a";
    const std::string nameB = "com.example.stats.uninstall.user.b";
    const int32_t otherUserId = TEST_USER_ID + 1;
    BundleStatsCacheData write;
    write.uid = 100;
    write.scanTime = 111;
    BundleStatsCacheMgr::MergeAndWriteCache(nameA, TEST_USER_ID, 0, write);
    BundleStatsCacheMgr::MergeAndWriteCache(nameA, otherUserId, 0, write);
    BundleStatsCacheMgr::MergeAndWriteCache(nameB, TEST_USER_ID, 0, write);

    BundleStatsCacheMgr::OnBundleUserRemoved(nameA, TEST_USER_ID);

    BundleStatsCacheData got;
    EXPECT_FALSE(BundleStatsCacheMgr::GetCachedData(nameA, TEST_USER_ID, 0, got));
    EXPECT_TRUE(BundleStatsCacheMgr::GetCachedData(nameA, otherUserId, 0, got));
    EXPECT_TRUE(BundleStatsCacheMgr::GetCachedData(nameB, TEST_USER_ID, 0, got));

    BundleStatsCacheMgr::OnBundleUninstalled(nameA);
    BundleStatsCacheMgr::OnBundleUninstalled(nameB);
    BundleStatsCacheMgr::OnUserRemoved(otherUserId);
}

/**
 * @tc.number: BundleStatsCacheRdb_DeleteBundleForUser_0200
 * @tc.name: the three-key DeleteBundleForUser removes only that appIndex row
 * @tc.desc: 1. write one bundle's rows under two appIndexes and two users
 *           2. the (bundleName, userId, appIndex) delete removes only that
 *              exact row
 *           3. a negative appIndex is rejected
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheRdb_DeleteBundleForUser_0200, Function | SmallTest | Level0)
{
    BundleStatsCacheRdb rdb;
    BundleStatsCacheData data;
    data.uid = 100;
    data.scanTime = 111;
    const std::string nameA = "com.example.stats.delete.foruser.index.a";
    const int32_t otherUserId = TEST_USER_ID + 1;
    ASSERT_TRUE(rdb.UpsertCache(nameA, TEST_USER_ID, 0, data));
    ASSERT_TRUE(rdb.UpsertCache(nameA, TEST_USER_ID, 1, data));
    ASSERT_TRUE(rdb.UpsertCache(nameA, otherUserId, 1, data));

    EXPECT_TRUE(rdb.DeleteBundleForUser(nameA, TEST_USER_ID, 1));

    BundleStatsCacheData got;
    EXPECT_FALSE(rdb.GetCacheData(nameA, TEST_USER_ID, 1, got));
    EXPECT_TRUE(rdb.GetCacheData(nameA, TEST_USER_ID, 0, got));
    EXPECT_TRUE(rdb.GetCacheData(nameA, otherUserId, 1, got));

    EXPECT_FALSE(rdb.DeleteBundleForUser(nameA, TEST_USER_ID, -1));

    rdb.DeleteBundle(nameA);
    rdb.DeleteUser(otherUserId);
}

/**
 * @tc.number: BundleStatsCacheMgr_OnBundleAppIndexRemoved_0100
 * @tc.name: OnBundleAppIndexRemoved removes only that appIndex row
 * @tc.desc: 1. write one bundle's rows under two appIndexes
 *           2. OnBundleAppIndexRemoved drops only the (bundle, user,
 *              appIndex) entry of the removed clone
 */
HWTEST_F(BmsBundleStatsCacheTest, BundleStatsCacheMgr_OnBundleAppIndexRemoved_0100, Function | SmallTest | Level0)
{
    const std::string nameA = "com.example.stats.uninstall.appindex.a";
    BundleStatsCacheData write;
    write.uid = 100;
    write.scanTime = 111;
    BundleStatsCacheMgr::MergeAndWriteCache(nameA, TEST_USER_ID, 0, write);
    BundleStatsCacheMgr::MergeAndWriteCache(nameA, TEST_USER_ID, 1, write);

    BundleStatsCacheMgr::OnBundleAppIndexRemoved(nameA, TEST_USER_ID, 1);

    BundleStatsCacheData got;
    EXPECT_FALSE(BundleStatsCacheMgr::GetCachedData(nameA, TEST_USER_ID, 1, got));
    EXPECT_TRUE(BundleStatsCacheMgr::GetCachedData(nameA, TEST_USER_ID, 0, got));

    BundleStatsCacheMgr::OnBundleUninstalled(nameA);
}

} // namespace OHOS
