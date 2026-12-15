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

#include <gtest/gtest.h>

#include <algorithm>
#include <utility>

#include "bundle_constants.h"
#include "bundle_info.h"
#include "bundle_mgr_service.h"
#include "dual_mode_helper.h"
#include "inner_bundle_info.h"
#include "user_record_key_helper.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace AppExecFwk {

namespace {
const std::string SHARED_NAME = "com.example.userisolate.shared";
const std::string ISOLATED_NAME = "com.example.userisolate.isolated";
const std::string DUAL_MODE_NAME = "com.example.userisolate.dualmode";
const std::string HSP_SHARED_NAME = "com.example.userisolate.hsps";
const std::string HSP_ISOLATED_NAME = "com.example.userisolate.hspi";
// A dual-mode-form KEY seeded through the mock storage: the mock keys records by
// GetBundleName(), so the bundle name itself carries the +clone- prefix and loads
// under a non-user-record prefixed key exactly like a real dual-mode clone row.
const std::string DUAL_MODE_KEY_PREFIX = "+clone-10000+";
// Fixture uids follow uid = userId * BASE_USER_RANGE + bundleId with bundleId in
// [BASE_APP_UID, MAX_APP_UID): user 101 shared records use bundleId 10000, the
// isolated owner-100 record uses the independently allocated bundleId 10001
// (isolated records never reuse a same-name shared bundleId).
constexpr int32_t SHARED_USER_ID = 101;
constexpr int32_t ISOLATED_USER_ID = 100;
constexpr int32_t SHARED_BUNDLE_ID = 10000;
constexpr int32_t ISOLATED_BUNDLE_ID = 10001;
// The uid of a planted zero-owner dirty row: owner 0 derives bundleId = uid, so
// the value itself must stay inside the boot-restore acceptance range
// [BASE_APP_UID, MAX_APP_UID) for the bare-name fallback to register it.
constexpr int32_t ZERO_OWNER_BUNDLE_ID = 10002;
// The mock-storage constructor row; it always loads through the shared layer.
const std::string PLACEHOLDER_KEY = "test.placeholder";
// A second isolated record name/user for the ApplyUserRecordStateNoLock
// absent-owner / absent-record skip cases.
const std::string CONTROL_ISOLATED_NAME = "com.example.userisolate.control";
constexpr int32_t CONTROL_USER_ID = 102;
// Second same-name isolated record owner (user 102) for the full-device
// snapshot test.
constexpr int32_t OTHER_ISOLATED_USER_ID = 102;
}  // namespace

class BmsUserIsolateDataMgrTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

protected:
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
    std::shared_ptr<BundleDataMgr> GetBundleDataMgr() const;
    InnerBundleInfo MakeRecordInfo(
        const std::string &bundleName, int32_t userId, int32_t uid) const;
    void SeedSharedRecord(const std::string &bundleName, int32_t userId, int32_t uid) const;
    void SeedIsolatedRecord(const std::string &bundleName, int32_t ownerUserId, int32_t uid) const;
    void ClearInMemoryCaches() const;
    void ClearMockStorage() const;
};

std::shared_ptr<BundleMgrService> BmsUserIsolateDataMgrTest::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();

void BmsUserIsolateDataMgrTest::SetUpTestCase()
{
    bundleMgrService_->InitFreeInstall();
    bundleMgrService_->InitBundleInstaller();
    bundleMgrService_->InitBundleDataMgr();
}

void BmsUserIsolateDataMgrTest::TearDownTestCase()
{
    bundleMgrService_->OnStop();
}

void BmsUserIsolateDataMgrTest::SetUp()
{
    ClearMockStorage();
    ClearInMemoryCaches();
}

void BmsUserIsolateDataMgrTest::TearDown()
{
    ClearMockStorage();
    ClearInMemoryCaches();
}

std::shared_ptr<BundleDataMgr> BmsUserIsolateDataMgrTest::GetBundleDataMgr() const
{
    return bundleMgrService_->GetDataMgr();
}

InnerBundleInfo BmsUserIsolateDataMgrTest::MakeRecordInfo(
    const std::string &bundleName, int32_t userId, int32_t uid) const
{
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo appInfo;
    appInfo.bundleName = bundleName;
    innerBundleInfo.SetBaseApplicationInfo(appInfo);
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.userId = userId;
    innerBundleUserInfo.uid = uid;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    return innerBundleInfo;
}

void BmsUserIsolateDataMgrTest::SeedSharedRecord(
    const std::string &bundleName, int32_t userId, int32_t uid) const
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    ASSERT_NE(dataMgr->dataStorage_, nullptr);
    EXPECT_TRUE(dataMgr->dataStorage_->SaveStorageBundleInfo(
        MakeRecordInfo(bundleName, userId, uid)));
}

void BmsUserIsolateDataMgrTest::SeedIsolatedRecord(
    const std::string &bundleName, int32_t ownerUserId, int32_t uid) const
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    ASSERT_NE(dataMgr->dataStorage_, nullptr);
    InnerBundleInfo innerBundleInfo = MakeRecordInfo(bundleName, ownerUserId, uid);
    innerBundleInfo.SetRecordUserId(ownerUserId);
    EXPECT_TRUE(dataMgr->dataStorage_->SaveStorageBundleInfo(innerBundleInfo));
}

void BmsUserIsolateDataMgrTest::ClearInMemoryCaches() const
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    dataMgr->userBundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    dataMgr->installStates_.clear();
    dataMgr->appServiceHspBundleName_.clear();
    dataMgr->bundleIdMap_.clear();
    dataMgr->multiUserIdsSet_.clear();
}

void BmsUserIsolateDataMgrTest::ClearMockStorage() const
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    ASSERT_NE(dataMgr->dataStorage_, nullptr);
    std::map<std::string, InnerBundleInfo> all;
    EXPECT_TRUE(dataMgr->dataStorage_->LoadAllData(all));
    for (const auto &item : all) {
        // The constructor placeholder (empty bundleName) cannot derive its own key and
        // is intentionally left in place: every case accounts for it as a legacy
        // shared-layer row, exactly like existing suites do.
        if (item.first == PLACEHOLDER_KEY) {
            continue;
        }
        // Each record deletes itself: the mock re-derives the same key it was saved
        // under (shared rows by bundleName, isolated rows by recordUserId + bundleName).
        dataMgr->dataStorage_->DeleteStorageBundleInfo(item.second);
    }
}

/**
 * @tc.number: LoadDataFromPersistentStorage_0100
 * @tc.name: shared-only dataset keeps the historical single-layer behavior
 * @tc.desc: 1. Seed only shared rows (no user-record keys, the parameter-off state)
 *           2. Load from persistent storage
 *           3. Records land in bundleInfos_ under their bare keys, installStates_
 *              registers the same keys, the isolated layer stays empty
 */
HWTEST_F(BmsUserIsolateDataMgrTest, LoadDataFromPersistentStorage_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    SeedSharedRecord(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID * Constants::BASE_USER_RANGE
        + SHARED_BUNDLE_ID);

    EXPECT_TRUE(dataMgr->LoadDataFromPersistentStorage());

    // Shared record: bare key, unchanged placement.
    auto infoItem = dataMgr->bundleInfos_.find(SHARED_NAME);
    ASSERT_NE(infoItem, dataMgr->bundleInfos_.end());
    // The mock-storage placeholder also loads through the shared layer, as before.
    EXPECT_EQ(dataMgr->bundleInfos_.size(), 2);
    EXPECT_TRUE(dataMgr->userBundleInfos_.empty());
    EXPECT_EQ(dataMgr->installStates_.size(), 2);
    auto stateItem = dataMgr->installStates_.find(SHARED_NAME);
    ASSERT_NE(stateItem, dataMgr->installStates_.end());
    EXPECT_EQ(stateItem->second, InstallState::INSTALL_SUCCESS);
    EXPECT_NE(dataMgr->installStates_.find(PLACEHOLDER_KEY), dataMgr->installStates_.end());
}

/**
 * @tc.number: LoadDataFromPersistentStorage_0200
 * @tc.name: mixed-key dataset splits shared and isolated records
 * @tc.desc: 1. Seed shared, dual-mode-form and user-record rows together
 *           2. Load from persistent storage
 *           3. Shared and dual-mode-form keys stay in bundleInfos_ unchanged; the
 *              user-record key routes to userBundleInfos_[owner][name]; installStates_
 *              registers every routed record under its raw DB key
 */
HWTEST_F(BmsUserIsolateDataMgrTest, LoadDataFromPersistentStorage_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    SeedSharedRecord(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID * Constants::BASE_USER_RANGE
        + SHARED_BUNDLE_ID);
    SeedIsolatedRecord(ISOLATED_NAME, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    // Dual-mode-form key: seeded by naming the record with the +clone- prefix (the mock
    // keys by bundleName), so the row loads under a prefixed non-user-record key.
    SeedSharedRecord(DUAL_MODE_KEY_PREFIX + DUAL_MODE_NAME, SHARED_USER_ID, SHARED_USER_ID
        * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID);

    EXPECT_TRUE(dataMgr->LoadDataFromPersistentStorage());

    // Shared layer keeps the shared record and the dual-mode-form key untouched.
    EXPECT_NE(dataMgr->bundleInfos_.find(SHARED_NAME), dataMgr->bundleInfos_.end());
    EXPECT_NE(dataMgr->bundleInfos_.find(DUAL_MODE_KEY_PREFIX + DUAL_MODE_NAME),
        dataMgr->bundleInfos_.end());
    EXPECT_EQ(dataMgr->bundleInfos_.size(), 3);  // + placeholder

    // Isolated record: in the per-user layer, never in the shared layer.
    ASSERT_EQ(dataMgr->userBundleInfos_.size(), 1);
    auto userItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(userItem, dataMgr->userBundleInfos_.end());
    ASSERT_EQ(userItem->second.size(), 1);
    EXPECT_NE(userItem->second.find(ISOLATED_NAME), userItem->second.end());
    EXPECT_EQ(dataMgr->bundleInfos_.find(ISOLATED_NAME), dataMgr->bundleInfos_.end());

    // installStates_ keys are the raw DB keys: bare shared, prefixed dual-mode-form,
    // user-record key for the isolated record.
    EXPECT_EQ(dataMgr->installStates_.size(), 4);  // 3 seeded + placeholder
    EXPECT_NE(dataMgr->installStates_.find(SHARED_NAME), dataMgr->installStates_.end());
    EXPECT_NE(dataMgr->installStates_.find(DUAL_MODE_KEY_PREFIX + DUAL_MODE_NAME),
        dataMgr->installStates_.end());
    std::string isolatedKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID, ISOLATED_NAME);
    auto stateItem = dataMgr->installStates_.find(isolatedKey);
    ASSERT_NE(stateItem, dataMgr->installStates_.end());
    EXPECT_EQ(stateItem->second, InstallState::INSTALL_SUCCESS);
}

/**
 * @tc.number: LoadDataFromPersistentStorage_0300
 * @tc.name: app-service HSP names are maintained from both layers by bare name
 * @tc.desc: 1. Seed a shared HSP row and an owner-isolated HSP row
 *           2. Load from persistent storage
 *           3. appServiceHspBundleName_ holds the parsed bare names of both records —
 *              the set is a bundleName set (consumed as a lookup key and erased by bare
 *              name), so the isolated record contributes its name, never its DB key
 */
HWTEST_F(BmsUserIsolateDataMgrTest, LoadDataFromPersistentStorage_0300, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo sharedHsp = MakeRecordInfo(HSP_SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID
        * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID);
    sharedHsp.SetApplicationBundleType(BundleType::APP_SERVICE_FWK);
    EXPECT_TRUE(dataMgr->dataStorage_->SaveStorageBundleInfo(sharedHsp));
    InnerBundleInfo isolatedHsp = MakeRecordInfo(HSP_ISOLATED_NAME, ISOLATED_USER_ID,
        ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    isolatedHsp.SetRecordUserId(ISOLATED_USER_ID);
    isolatedHsp.SetApplicationBundleType(BundleType::APP_SERVICE_FWK);
    EXPECT_TRUE(dataMgr->dataStorage_->SaveStorageBundleInfo(isolatedHsp));

    EXPECT_TRUE(dataMgr->LoadDataFromPersistentStorage());

    EXPECT_NE(dataMgr->appServiceHspBundleName_.find(HSP_SHARED_NAME),
        dataMgr->appServiceHspBundleName_.end());
    EXPECT_NE(dataMgr->appServiceHspBundleName_.find(HSP_ISOLATED_NAME),
        dataMgr->appServiceHspBundleName_.end());
    std::string isolatedKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID, HSP_ISOLATED_NAME);
    EXPECT_EQ(dataMgr->appServiceHspBundleName_.find(isolatedKey),
        dataMgr->appServiceHspBundleName_.end());
}

/**
 * @tc.number: LoadDataFromPersistentStorage_0400
 * @tc.name: uid/gid restore covers both layers with per-layer identity
 * @tc.desc: 1. Seed a shared record (user 101, bundleId 10000) and an isolated record
 *              (owner 100, independent bundleId 10001)
 *           2. Load from persistent storage
 *           3. bundleIdMap_ restores the shared record under its bare name and the
 *              isolated record under its user-record key; both
 *              record users register in the multi-user set
 */
HWTEST_F(BmsUserIsolateDataMgrTest, LoadDataFromPersistentStorage_0400, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    SeedSharedRecord(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID * Constants::BASE_USER_RANGE
        + SHARED_BUNDLE_ID);
    SeedIsolatedRecord(ISOLATED_NAME, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);

    EXPECT_TRUE(dataMgr->LoadDataFromPersistentStorage());

    auto sharedIdItem = dataMgr->bundleIdMap_.find(SHARED_BUNDLE_ID);
    ASSERT_NE(sharedIdItem, dataMgr->bundleIdMap_.end());
    EXPECT_EQ(sharedIdItem->second, SHARED_NAME);
    auto isolatedIdItem = dataMgr->bundleIdMap_.find(ISOLATED_BUNDLE_ID);
    ASSERT_NE(isolatedIdItem, dataMgr->bundleIdMap_.end());
    EXPECT_EQ(isolatedIdItem->second,
        UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID, ISOLATED_NAME));
    EXPECT_TRUE(dataMgr->HasUserId(SHARED_USER_ID));
    EXPECT_TRUE(dataMgr->HasUserId(ISOLATED_USER_ID));
}

/**
 * @tc.number: SplitLoadedData_0500
 * @tc.name: dirty user-record keys are skipped defensively
 * @tc.desc: 1. Hand-build a loaded map holding a dirty user-record key (u100+x: the
 *              shape check hits, strict parse fails on the name segment) plus a valid
 *              control record
 *           2. Split the map directly (the mock storage cannot seed dirty keys: the
 *              key helper refuses to build them)
 *           3. The dirty record is routed nowhere — neither layer, no installStates_
 *              entry — while the control record splits normally; no crash, no delete
 */
HWTEST_F(BmsUserIsolateDataMgrTest, SplitLoadedData_0500, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::map<std::string, InnerBundleInfo> loadedData;
    loadedData.emplace("u100+x", MakeRecordInfo("x", ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID));
    loadedData.emplace(SHARED_NAME, MakeRecordInfo(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID
        * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID));
    // Fixture sanity: the dirty key hits the shape check and fails the strict parse.
    EXPECT_TRUE(UserRecordKeyHelper::IsUserRecordKey("u100+x"));
    int32_t parsedUserId = 0;
    std::string parsedName;
    EXPECT_FALSE(UserRecordKeyHelper::ParseUserRecordKey("u100+x", parsedUserId, parsedName));

    dataMgr->SplitLoadedDataNoLock(loadedData);

    EXPECT_EQ(dataMgr->bundleInfos_.find("u100+x"), dataMgr->bundleInfos_.end());
    EXPECT_TRUE(dataMgr->userBundleInfos_.empty());
    EXPECT_EQ(dataMgr->installStates_.find("u100+x"), dataMgr->installStates_.end());
    EXPECT_EQ(dataMgr->appServiceHspBundleName_.find("u100+x"),
        dataMgr->appServiceHspBundleName_.end());
    // Control record still splits through the shared layer.
    EXPECT_NE(dataMgr->bundleInfos_.find(SHARED_NAME), dataMgr->bundleInfos_.end());
    EXPECT_NE(dataMgr->installStates_.find(SHARED_NAME), dataMgr->installStates_.end());
}

/**
 * @tc.number: SplitLoadedData_0600
 * @tc.name: record identity diverging from the key resolves in favor of the key
 * @tc.desc: 1. Hand-build a loaded map whose key says owner 100 while the record's
 *              recordUserId says 200 (a state the save path cannot produce; only a
 *              corrupted DB row can)
 *           2. Split the map directly
 *           3. The record lands in the owner-100 layer slot derived from the key —
 *              the key is the record identity; user 200 stays empty
 *           4. The loaded record's recordUserId is normalized to the key's user,
 *              so no stale owner rides into the in-memory layer
 */
HWTEST_F(BmsUserIsolateDataMgrTest, SplitLoadedData_0600, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string r4Name = "com.example.userisolate.r4";
    std::string r4Key = UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID, r4Name);
    std::map<std::string, InnerBundleInfo> loadedData;
    InnerBundleInfo r4Info = MakeRecordInfo(r4Name, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    r4Info.SetRecordUserId(ISOLATED_USER_ID + 100);
    loadedData.emplace(r4Key, r4Info);

    dataMgr->SplitLoadedDataNoLock(loadedData);

    auto keyOwnerItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(keyOwnerItem, dataMgr->userBundleInfos_.end());
    ASSERT_EQ(keyOwnerItem->second.size(), 1);
    EXPECT_NE(keyOwnerItem->second.find(r4Name), keyOwnerItem->second.end());
    EXPECT_EQ(keyOwnerItem->second.find(r4Name)->second.GetRecordUserId(), ISOLATED_USER_ID);
    EXPECT_EQ(dataMgr->userBundleInfos_.find(ISOLATED_USER_ID + 100),
        dataMgr->userBundleInfos_.end());
    EXPECT_EQ(dataMgr->bundleInfos_.find(r4Name), dataMgr->bundleInfos_.end());
    EXPECT_NE(dataMgr->installStates_.find(r4Key), dataMgr->installStates_.end());
}

/**
 * @tc.number: SplitLoadedData_0700
 * @tc.name: a u-KEY row whose record name diverges from the key name segment is skipped
 * @tc.desc: 1. Hand-build a loaded map keyed u100+<nameA> whose record bundleName is
 *              <nameB> (a state the save path cannot produce; only a corrupted row can)
 *           2. Split the map directly
 *           3. The record is skipped — routed into no layer, registered in no
 *              install state; nothing is deleted (the DB row stays for forensics)
 */
HWTEST_F(BmsUserIsolateDataMgrTest, SplitLoadedData_0700, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string keyName = "com.example.userisolate.r7";
    const std::string divergentName = "com.example.userisolate.r7.divergent";
    std::string r7Key = UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID, keyName);
    std::map<std::string, InnerBundleInfo> loadedData;
    loadedData.emplace(r7Key, MakeRecordInfo(divergentName, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID));

    dataMgr->SplitLoadedDataNoLock(loadedData);

    EXPECT_TRUE(dataMgr->userBundleInfos_.empty());
    EXPECT_EQ(dataMgr->bundleInfos_.count(divergentName), 0u);
    EXPECT_EQ(dataMgr->installStates_.count(r7Key), 0u);
}

/**
 * @tc.number: SplitLoadedData_0800
 * @tc.name: a bare-name row with a residual recordUserId is normalized to shared
 * @tc.desc: 1. Hand-build a loaded map with a bare-name key whose record carries a
 *              residual recordUserId (a state the save path cannot produce; only a
 *              corrupted DB row can — the u-KEY branch already normalizes via the
 *              key-wins rule, this locks the bare-name branch's mirror)
 *           2. Split the map directly
 *           3. The record lands in the shared layer with the identity normalized to
 *              INVALID — without it the residual owner would re-derive a u<userId>+
 *              storage key at the next direct save and fork a second row
 */
HWTEST_F(BmsUserIsolateDataMgrTest, SplitLoadedData_0800, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string residualName = "com.example.userisolate.r8";
    std::map<std::string, InnerBundleInfo> loadedData;
    InnerBundleInfo residualInfo = MakeRecordInfo(residualName, SHARED_USER_ID, SHARED_USER_ID
        * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID);
    residualInfo.SetRecordUserId(ISOLATED_USER_ID);
    loadedData.emplace(residualName, residualInfo);

    dataMgr->SplitLoadedDataNoLock(loadedData);

    auto sharedItem = dataMgr->bundleInfos_.find(residualName);
    ASSERT_NE(sharedItem, dataMgr->bundleInfos_.end());
    EXPECT_EQ(sharedItem->second.GetRecordUserId(), Constants::INVALID_USERID);
    // The residual owner never materializes a per-user layer entry.
    EXPECT_TRUE(dataMgr->userBundleInfos_.empty());
    EXPECT_NE(dataMgr->installStates_.find(residualName), dataMgr->installStates_.end());
}

/**
 * @tc.number: SplitLoadedData_SkipZeroOwnerRow_0900
 * @tc.name: a u0+ row is skipped on load (two-level posture)
 * @tc.desc: 1. Hand-build a loaded map with two "u0+<name>" rows (the shape a
 *              HEAD-era install could persist; the current save path can no
 *              longer produce it) plus one legitimate u100+ row as the control
 *           2. Split the map directly
 *           3. The u0 rows are skipped like a parse failure - routed into no
 *              layer, registered in no install state, never misrouted into the
 *              shared layer (the DB rows stay for forensics); the control row
 *              loads normally, so the same-name mutex never sees the u0 rows
 */
HWTEST_F(BmsUserIsolateDataMgrTest, SplitLoadedData_SkipZeroOwnerRow_0900,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string zeroNameA = "com.example.userisolate.z0a";
    const std::string zeroNameB = "com.example.userisolate.z0b";
    const std::string controlName = "com.example.userisolate.z0c";
    const std::string zeroKeyA = "u0+" + zeroNameA;
    const std::string zeroKeyB = "u0+" + zeroNameB;
    std::map<std::string, InnerBundleInfo> loadedData;
    InnerBundleInfo zeroInfoA = MakeRecordInfo(zeroNameA, Constants::DEFAULT_USERID,
        ZERO_OWNER_BUNDLE_ID);
    zeroInfoA.SetRecordUserId(Constants::DEFAULT_USERID);
    loadedData.emplace(zeroKeyA, zeroInfoA);
    InnerBundleInfo zeroInfoB = MakeRecordInfo(zeroNameB, Constants::DEFAULT_USERID,
        ZERO_OWNER_BUNDLE_ID + 1);
    zeroInfoB.SetRecordUserId(Constants::DEFAULT_USERID);
    loadedData.emplace(zeroKeyB, zeroInfoB);
    InnerBundleInfo controlInfo = MakeRecordInfo(controlName, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    controlInfo.SetRecordUserId(ISOLATED_USER_ID);
    loadedData.emplace(UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID, controlName),
        controlInfo);

    dataMgr->SplitLoadedDataNoLock(loadedData);

    // Containment-level skip: no per-user 0 bucket, no u0 install states (red
    // before the fix: both rows landed in userBundleInfos_[0] and keyed states).
    EXPECT_EQ(dataMgr->userBundleInfos_.count(Constants::DEFAULT_USERID), 0u);
    EXPECT_EQ(dataMgr->installStates_.count(zeroKeyA), 0u);
    EXPECT_EQ(dataMgr->installStates_.count(zeroKeyB), 0u);
    // The skip is total - not a misroute into the shared layer.
    EXPECT_EQ(dataMgr->bundleInfos_.count(zeroNameA), 0u);
    EXPECT_EQ(dataMgr->bundleInfos_.count(zeroNameB), 0u);
    // The control row loads normally.
    auto controlItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(controlItem, dataMgr->userBundleInfos_.end());
    EXPECT_NE(controlItem->second.find(controlName), controlItem->second.end());
    EXPECT_NE(dataMgr->installStates_.find(UserRecordKeyHelper::MakeUserRecordKey(
        ISOLATED_USER_ID, controlName)), dataMgr->installStates_.end());
}

/**
 * @tc.number: RestoreUidAndGid_0700
 * @tc.name: dual-mode clone shared records keep the prefixed restore name
 * @tc.desc: 1. Seed a shared-layer record flagged as a dual-mode clone
 *           2. Load from persistent storage
 *           3. bundleIdMap_ restores it under the prefixed dual-mode name (the
 *              historical behavior of the shared layer, regression-locked through
 *              the two-layer refactor)
 */
HWTEST_F(BmsUserIsolateDataMgrTest, RestoreUidAndGid_0700, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo dualModeInfo = MakeRecordInfo(DUAL_MODE_NAME, SHARED_USER_ID, SHARED_USER_ID
        * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID);
    dualModeInfo.SetDualModeCloneApp(true);
    EXPECT_TRUE(dataMgr->dataStorage_->SaveStorageBundleInfo(dualModeInfo));

    EXPECT_TRUE(dataMgr->LoadDataFromPersistentStorage());

    auto idItem = dataMgr->bundleIdMap_.find(SHARED_BUNDLE_ID);
    ASSERT_NE(idItem, dataMgr->bundleIdMap_.end());
    EXPECT_EQ(idItem->second, DualModeHelper::GetDualModeBundleName(DUAL_MODE_NAME));
    EXPECT_NE(idItem->second, DUAL_MODE_NAME);
}

/**
 * @tc.number: RestoreUidAndGid_0800
 * @tc.name: corrupt isolated uid records do not poison the id map
 * @tc.desc: 1. Seed an isolated record whose stored uid derives an out-of-range
 *              bundleId (uid <= 0 guard path)
 *           2. Load from persistent storage
 *           3. No bundleIdMap_ entry appears for the corrupt record; the record
 *              itself still splits into the isolated layer (guard only skips the
 *              identity registration, mirroring the shared-layer guard)
 */
HWTEST_F(BmsUserIsolateDataMgrTest, RestoreUidAndGid_0800, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    SeedIsolatedRecord(ISOLATED_NAME, ISOLATED_USER_ID, 0);

    EXPECT_TRUE(dataMgr->LoadDataFromPersistentStorage());

    EXPECT_EQ(dataMgr->bundleIdMap_.find(ISOLATED_BUNDLE_ID), dataMgr->bundleIdMap_.end());
    auto userItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(userItem, dataMgr->userBundleInfos_.end());
    EXPECT_NE(userItem->second.find(ISOLATED_NAME), userItem->second.end());
}

/**
 * @tc.number: RestoreUidAndGid_ZeroOwnerRowBareNameFallback_0900
 * @tc.name: a directly-planted u0 row skips the id-map refresh and restores
 *           under the bare name
 * @tc.desc: 1. Plant a u0 per-user row straight into the in-memory map (the
 *              loader skips such rows, so only direct map corruption can plant
 *              one) with a valid in-range uid
 *           2. Refresh the id-map entries, then run the boot restore
 *           3. The refresh fails closed on the unbuildable identity (no
 *              registration at all, never a ""-keyed one); the boot restore
 *              degrades the record to the bare-name registration so the uid
 *              stays queryable instead of becoming an ""-keyed orphan
 */
HWTEST_F(BmsUserIsolateDataMgrTest, RestoreUidAndGid_ZeroOwnerRowBareNameFallback_0900,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string zeroName = "com.example.userisolate.z0restore";
    InnerBundleInfo zeroInfo = MakeRecordInfo(zeroName, Constants::DEFAULT_USERID,
        ZERO_OWNER_BUNDLE_ID);
    zeroInfo.SetRecordUserId(Constants::DEFAULT_USERID);
    dataMgr->userBundleInfos_[Constants::DEFAULT_USERID][zeroName] = zeroInfo;

    // Id-map refresh: the identity cannot be built, so nothing registers.
    dataMgr->InsertBundleIdMapEntries(zeroInfo);
    EXPECT_TRUE(dataMgr->bundleIdMap_.empty());

    // Boot restore: the empty key degrades to the bare-name registration.
    EXPECT_TRUE(dataMgr->RestoreUidAndGid());
    auto idItem = dataMgr->bundleIdMap_.find(ZERO_OWNER_BUNDLE_ID);
    ASSERT_NE(idItem, dataMgr->bundleIdMap_.end());
    EXPECT_EQ(idItem->second, zeroName);
}

/**
 * @tc.number: GetAllInnerBundleInfos_0300
 * @tc.name: full-device snapshot carries every isolated record under its user-record key
 * @tc.desc: 1. Seed a shared record and two same-name isolated records (owners
 *              100 and 102)
 *           2. The snapshot keeps shared keys verbatim and adds each isolated
 *              record under u<userId>+<bundleName> (record granularity;
 *              consumers without record context — aging/AOT/OTA/permission
 *              scans — must skip user-record keys themselves)
 */
HWTEST_F(BmsUserIsolateDataMgrTest, GetAllInnerBundleInfos_0300, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    SeedSharedRecord(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID * Constants::BASE_USER_RANGE
        + SHARED_BUNDLE_ID);
    SeedIsolatedRecord(ISOLATED_NAME, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    SeedIsolatedRecord(ISOLATED_NAME, OTHER_ISOLATED_USER_ID, OTHER_ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    EXPECT_TRUE(dataMgr->LoadDataFromPersistentStorage());

    auto snapshot = dataMgr->GetAllInnerBundleInfos();
    // Shared row + mock placeholder + two isolated records.
    EXPECT_EQ(snapshot.size(), 4);
    EXPECT_NE(snapshot.find(SHARED_NAME), snapshot.end());
    EXPECT_NE(snapshot.find(PLACEHOLDER_KEY), snapshot.end());
    EXPECT_EQ(snapshot.find(ISOLATED_NAME), snapshot.end());
    EXPECT_NE(snapshot.find(UserRecordKeyHelper::MakeUserRecordKey(
        ISOLATED_USER_ID, ISOLATED_NAME)), snapshot.end());
    EXPECT_NE(snapshot.find(UserRecordKeyHelper::MakeUserRecordKey(
        OTHER_ISOLATED_USER_ID, ISOLATED_NAME)), snapshot.end());
}

/**
 * @tc.number: GetAllInnerBundleInfos_ZeroOwnerRowSkipped_0400
 * @tc.name: a directly-planted u0 row never surfaces in the snapshot
 * @tc.desc: 1. Plant two u0 per-user rows straight into the in-memory map (the
 *              loader skips such rows, so only direct map corruption can plant
 *              one) plus a legitimate u100 row as the control
 *           2. Take the full-device snapshot
 *           3. The u0 rows yield an unbuildable key and are skipped - no bogus
 *              ""-keyed entry, no folding of the two rows into one - while the
 *              control row surfaces under its user-record key
 */
HWTEST_F(BmsUserIsolateDataMgrTest, GetAllInnerBundleInfos_ZeroOwnerRowSkipped_0400,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string zeroName = "com.example.userisolate.z0snapshot";
    const std::string secondZeroName = "com.example.userisolate.z0snapshot2";
    InnerBundleInfo zeroInfo = MakeRecordInfo(zeroName, Constants::DEFAULT_USERID,
        ZERO_OWNER_BUNDLE_ID);
    zeroInfo.SetRecordUserId(Constants::DEFAULT_USERID);
    dataMgr->userBundleInfos_[Constants::DEFAULT_USERID][zeroName] = zeroInfo;
    InnerBundleInfo secondZeroInfo = MakeRecordInfo(secondZeroName, Constants::DEFAULT_USERID,
        ZERO_OWNER_BUNDLE_ID + 1);
    secondZeroInfo.SetRecordUserId(Constants::DEFAULT_USERID);
    dataMgr->userBundleInfos_[Constants::DEFAULT_USERID][secondZeroName] = secondZeroInfo;
    InnerBundleInfo controlInfo = MakeRecordInfo(ISOLATED_NAME, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    controlInfo.SetRecordUserId(ISOLATED_USER_ID);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][ISOLATED_NAME] = controlInfo;

    const std::map<std::string, InnerBundleInfo> snapshot = dataMgr->GetAllInnerBundleInfos();

    // Without the skip the two dirty rows would fold into one bogus "" entry.
    EXPECT_EQ(snapshot.find(""), snapshot.end());
    EXPECT_EQ(snapshot.size(), 1u);
    EXPECT_NE(snapshot.find(UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID,
        ISOLATED_NAME)), snapshot.end());
}

/**
 * @tc.number: GetAllInnerBundleInfos_WithUserId_0500
 * @tc.name: the per-user view carries the shared layer plus only that user's isolated records under bare keys
 * @tc.desc: 1. Seed a shared record (user 101) and same-name isolated records
 *              owned by 100 and 102, then load
 *           2. The user-100 view keeps the shared keys verbatim and joins the
 *              user-100 record under its bare bundleName (no user-record key
 *              ever appears); the user-102 record stays out of it and vice
 *              versa
 */
HWTEST_F(BmsUserIsolateDataMgrTest, GetAllInnerBundleInfos_WithUserId_0500, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    SeedSharedRecord(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID * Constants::BASE_USER_RANGE
        + SHARED_BUNDLE_ID);
    SeedIsolatedRecord(ISOLATED_NAME, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    SeedIsolatedRecord(ISOLATED_NAME, OTHER_ISOLATED_USER_ID, OTHER_ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    EXPECT_TRUE(dataMgr->LoadDataFromPersistentStorage());

    auto userView = dataMgr->GetAllInnerBundleInfos(ISOLATED_USER_ID);
    // Shared row + mock placeholder + only the user-100 isolated record.
    EXPECT_EQ(userView.size(), 3);
    EXPECT_NE(userView.find(SHARED_NAME), userView.end());
    EXPECT_NE(userView.find(PLACEHOLDER_KEY), userView.end());
    EXPECT_NE(userView.find(ISOLATED_NAME), userView.end());
    EXPECT_EQ(userView.find(UserRecordKeyHelper::MakeUserRecordKey(
        ISOLATED_USER_ID, ISOLATED_NAME)), userView.end());
    EXPECT_EQ(userView.at(ISOLATED_NAME).GetRecordUserId(), ISOLATED_USER_ID);

    auto otherView = dataMgr->GetAllInnerBundleInfos(OTHER_ISOLATED_USER_ID);
    EXPECT_EQ(otherView.size(), 3);
    EXPECT_EQ(otherView.at(ISOLATED_NAME).GetRecordUserId(), OTHER_ISOLATED_USER_ID);
}

/**
 * @tc.number: GetAllInnerBundleInfos_ZeroUserId_SharedOnly_0600
 * @tc.name: the 0-user view is the shared layer alone
 * @tc.desc: 1. Seed and load an isolated record (user 100), then plant a u0
 *              per-user row straight into the in-memory map (the loader skips
 *              such rows, so only direct map corruption can plant one)
 *           2. The 0-user view exposes neither the planted row nor the
 *              user-100 record - no ""-keyed entry, only the shared layer -
 *              while the user-100 view still carries its own record
 */
HWTEST_F(BmsUserIsolateDataMgrTest, GetAllInnerBundleInfos_ZeroUserId_SharedOnly_0600,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    SeedIsolatedRecord(ISOLATED_NAME, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    EXPECT_TRUE(dataMgr->LoadDataFromPersistentStorage());
    const std::string zeroName = "com.example.userisolate.z0view";
    InnerBundleInfo zeroInfo = MakeRecordInfo(zeroName, Constants::DEFAULT_USERID,
        ZERO_OWNER_BUNDLE_ID);
    zeroInfo.SetRecordUserId(Constants::DEFAULT_USERID);
    dataMgr->userBundleInfos_[Constants::DEFAULT_USERID][zeroName] = zeroInfo;

    auto zeroView = dataMgr->GetAllInnerBundleInfos(Constants::DEFAULT_USERID);
    // Mock placeholder only: the 0 user owns no isolated records.
    EXPECT_EQ(zeroView.size(), 1);
    EXPECT_EQ(zeroView.find(""), zeroView.end());
    EXPECT_EQ(zeroView.find(zeroName), zeroView.end());
    EXPECT_EQ(zeroView.find(ISOLATED_NAME), zeroView.end());

    auto userView = dataMgr->GetAllInnerBundleInfos(ISOLATED_USER_ID);
    EXPECT_EQ(userView.size(), 2);
    EXPECT_NE(userView.find(ISOLATED_NAME), userView.end());
}

/**
 * @tc.number: GetAllInnerBundleInfos_MutexViolation_SharedWins_0700
 * @tc.name: an isolated record planted with a shared record's name loses to the shared record
 * @tc.desc: 1. Seed and load a shared record, then plant a same-name isolated
 *              record straight into the user layer (the install-time
 *              shared-isolated same-name mutex makes this unreachable except
 *              by direct map corruption)
 *           2. The per-user view keeps the shared record under the bare key -
 *              the colliding isolated record is skipped fail-closed
 */
HWTEST_F(BmsUserIsolateDataMgrTest, GetAllInnerBundleInfos_MutexViolation_SharedWins_0700,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    SeedSharedRecord(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID * Constants::BASE_USER_RANGE
        + SHARED_BUNDLE_ID);
    EXPECT_TRUE(dataMgr->LoadDataFromPersistentStorage());
    InnerBundleInfo colliding = MakeRecordInfo(SHARED_NAME, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    colliding.SetRecordUserId(ISOLATED_USER_ID);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][SHARED_NAME] = colliding;

    auto userView = dataMgr->GetAllInnerBundleInfos(ISOLATED_USER_ID);
    ASSERT_NE(userView.find(SHARED_NAME), userView.end());
    EXPECT_NE(userView.at(SHARED_NAME).GetRecordUserId(), ISOLATED_USER_ID);
    // Shared row + mock placeholder; the colliding record joined nothing.
    EXPECT_EQ(userView.size(), 2);
}

/**
 * @tc.number: BuildExternalOverlayConnection_RecordScoped_0800
 * @tc.name: a user-isolated target scans only its own user layer for overlay carriers
 * @tc.desc: 1. Plant external-overlay carriers targeting the isolated record:
 *              one in the user-100 layer, one in the shared layer
 *           2. BuildExternalOverlayConnection with recordUserId 100 wires only
 *              the user-layer carrier into the target record
 */
HWTEST_F(BmsUserIsolateDataMgrTest, BuildExternalOverlayConnection_RecordScoped_0800,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string userCarrierName = "com.example.userisolate.ov.user";
    const std::string sharedCarrierName = "com.example.userisolate.ov.shared";
    const std::string targetModule = "entry";
    const std::string fingerprint = "ov_fingerprint";
    auto MakeCarrier = [&](const std::string &name) {
        InnerBundleInfo carrier = MakeRecordInfo(name, ISOLATED_USER_ID, ISOLATED_USER_ID
            * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
        carrier.SetTargetBundleName(ISOLATED_NAME);
        carrier.SetOverlayType(OVERLAY_EXTERNAL_BUNDLE);
        carrier.SetCertificateFingerprint(fingerprint);
        carrier.SetOverlayState(OverlayState::OVERLAY_ENABLE);
        InnerModuleInfo carrierModule;
        carrierModule.moduleName = "ov_entry";
        carrierModule.targetModuleName = targetModule;
        carrierModule.hapPath = "/data/app/el1/bundle/public/" + name + "/ov_entry.hap";
        carrier.innerModuleInfos_["ov_entry"] = carrierModule;
        return carrier;
    };
    InnerBundleInfo userCarrier = MakeCarrier(userCarrierName);
    userCarrier.SetRecordUserId(ISOLATED_USER_ID);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][userCarrierName] = userCarrier;
    dataMgr->bundleInfos_[sharedCarrierName] = MakeCarrier(sharedCarrierName);

    InnerBundleInfo target = MakeRecordInfo(ISOLATED_NAME, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    target.SetRecordUserId(ISOLATED_USER_ID);
    target.SetIsPreInstallApp(true);
    target.SetCertificateFingerprint(fingerprint);
    target.SetIsNewVersion(true);
    target.SetEntryInstallationFree(false);
    InnerModuleInfo targetModuleInfo;
    targetModuleInfo.moduleName = targetModule;
    target.innerModuleInfos_[targetModule] = targetModuleInfo;

    dataMgr->BuildExternalOverlayConnection(targetModule, target, ISOLATED_USER_ID, ISOLATED_USER_ID);

    const auto &wired = target.GetInnerModuleInfos().at(targetModule).overlayModuleInfo;
    ASSERT_EQ(wired.size(), 1u);
    EXPECT_EQ(wired.front().bundleName, userCarrierName);
}

/**
 * @tc.number: BuildExternalOverlayConnection_SharedScopeLegacy_0900
 * @tc.name: the legacy 3-arg call keeps the shared-layer carrier scope
 * @tc.desc: 1. Plant the same two carriers (user layer and shared layer) both
 *              targeting a shared record
 *           2. The default recordUserId keeps the historical behavior: only
 *              the shared-layer carrier is wired into the target record
 */
HWTEST_F(BmsUserIsolateDataMgrTest, BuildExternalOverlayConnection_SharedScopeLegacy_0900,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string userCarrierName = "com.example.userisolate.ov.user";
    const std::string sharedCarrierName = "com.example.userisolate.ov.shared";
    const std::string targetModule = "entry";
    const std::string fingerprint = "ov_fingerprint";
    auto MakeCarrier = [&](const std::string &name) {
        InnerBundleInfo carrier = MakeRecordInfo(name, SHARED_USER_ID, SHARED_USER_ID
            * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID);
        carrier.SetTargetBundleName(SHARED_NAME);
        carrier.SetOverlayType(OVERLAY_EXTERNAL_BUNDLE);
        carrier.SetCertificateFingerprint(fingerprint);
        carrier.SetOverlayState(OverlayState::OVERLAY_ENABLE);
        InnerModuleInfo carrierModule;
        carrierModule.moduleName = "ov_entry";
        carrierModule.targetModuleName = targetModule;
        carrierModule.hapPath = "/data/app/el1/bundle/public/" + name + "/ov_entry.hap";
        carrier.innerModuleInfos_["ov_entry"] = carrierModule;
        return carrier;
    };
    InnerBundleInfo userCarrier = MakeCarrier(userCarrierName);
    userCarrier.SetRecordUserId(ISOLATED_USER_ID);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][userCarrierName] = userCarrier;
    dataMgr->bundleInfos_[sharedCarrierName] = MakeCarrier(sharedCarrierName);

    InnerBundleInfo target = MakeRecordInfo(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID
        * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID);
    target.SetIsPreInstallApp(true);
    target.SetCertificateFingerprint(fingerprint);
    target.SetIsNewVersion(true);
    target.SetEntryInstallationFree(false);
    InnerModuleInfo targetModuleInfo;
    targetModuleInfo.moduleName = targetModule;
    target.innerModuleInfos_[targetModule] = targetModuleInfo;

    dataMgr->BuildExternalOverlayConnection(targetModule, target, SHARED_USER_ID);

    const auto &wired = target.GetInnerModuleInfos().at(targetModule).overlayModuleInfo;
    ASSERT_EQ(wired.size(), 1u);
    EXPECT_EQ(wired.front().bundleName, sharedCarrierName);
}

/**
 * @tc.number: BuildExternalOverlayConnection_FailClosed_1000
 * @tc.name: a non-preinstall target and an absent user layer both fail closed with nothing wired
 * @tc.desc: 1. Plant a user-layer carrier targeting a non-preinstall record:
 *              the pass aborts on the preinstall gate before wiring anything
 *           2. A recordUserId whose user layer does not exist is a no-op
 */
HWTEST_F(BmsUserIsolateDataMgrTest, BuildExternalOverlayConnection_FailClosed_1000,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string carrierName = "com.example.userisolate.ov.user";
    const std::string targetModule = "entry";
    const std::string fingerprint = "ov_fingerprint";
    InnerBundleInfo carrier = MakeRecordInfo(carrierName, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    carrier.SetRecordUserId(ISOLATED_USER_ID);
    carrier.SetTargetBundleName(ISOLATED_NAME);
    carrier.SetOverlayType(OVERLAY_EXTERNAL_BUNDLE);
    carrier.SetCertificateFingerprint(fingerprint);
    InnerModuleInfo carrierModule;
    carrierModule.moduleName = "ov_entry";
    carrierModule.targetModuleName = targetModule;
    carrier.innerModuleInfos_["ov_entry"] = carrierModule;
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][carrierName] = carrier;

    InnerBundleInfo target = MakeRecordInfo(ISOLATED_NAME, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    target.SetRecordUserId(ISOLATED_USER_ID);
    target.SetCertificateFingerprint(fingerprint);
    target.SetIsNewVersion(true);
    target.SetEntryInstallationFree(false);
    // Not SetIsPreInstallApp: the preinstall gate must abort the pass.
    InnerModuleInfo targetModuleInfo;
    targetModuleInfo.moduleName = targetModule;
    target.innerModuleInfos_[targetModule] = targetModuleInfo;

    dataMgr->BuildExternalOverlayConnection(targetModule, target, ISOLATED_USER_ID, ISOLATED_USER_ID);
    EXPECT_TRUE(target.GetInnerModuleInfos().at(targetModule).overlayModuleInfo.empty());

    // Absent user layer (user 999 never installed anything): guard no-op.
    dataMgr->BuildExternalOverlayConnection(targetModule, target, ISOLATED_USER_ID, 999);
    EXPECT_TRUE(target.GetInnerModuleInfos().at(targetModule).overlayModuleInfo.empty());
}

/**
 * @tc.number: RemoveOverlayInfoAndConnection_RecordScoped_1100
 * @tc.name: removing an isolated record invalidates only its own user-layer carriers
 * @tc.desc: 1. Plant enabled external-overlay carriers targeting the isolated
 *              record: one in the user-100 layer, one in the shared layer
 *           2. RemoveOverlayInfoAndConnection follows the removed record's
 *              identity: the user-layer carrier's state turns INVALID, the
 *              shared twin keeps ENABLE
 */
HWTEST_F(BmsUserIsolateDataMgrTest, RemoveOverlayInfoAndConnection_RecordScoped_1100,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string userCarrierName = "com.example.userisolate.ovcarrier.u";
    const std::string sharedCarrierName = "com.example.userisolate.ovcarrier.s";
    auto MakeCarrier = [&](const std::string &name, int32_t userId) {
        InnerBundleInfo carrier = MakeRecordInfo(name, userId, userId
            * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
        carrier.SetTargetBundleName(ISOLATED_NAME);
        carrier.SetOverlayType(OVERLAY_EXTERNAL_BUNDLE);
        InnerModuleInfo carrierModule;
        carrierModule.moduleName = "ov_module";
        carrier.innerModuleInfos_["ov_module"] = carrierModule;
        carrier.SetOverlayModuleState("ov_module", OverlayState::OVERLAY_ENABLE, userId);
        return carrier;
    };
    InnerBundleInfo userCarrier = MakeCarrier(userCarrierName, ISOLATED_USER_ID);
    userCarrier.SetRecordUserId(ISOLATED_USER_ID);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][userCarrierName] = userCarrier;
    dataMgr->bundleInfos_[sharedCarrierName] = MakeCarrier(sharedCarrierName, SHARED_USER_ID);

    InnerBundleInfo removed = MakeRecordInfo(ISOLATED_NAME, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    removed.SetRecordUserId(ISOLATED_USER_ID);

    dataMgr->RemoveOverlayInfoAndConnection(removed, ISOLATED_NAME);

    int32_t state = -1;
    EXPECT_TRUE(dataMgr->userBundleInfos_[ISOLATED_USER_ID].at(userCarrierName).GetOverlayModuleState(
        "ov_module", ISOLATED_USER_ID, state));
    EXPECT_EQ(state, OverlayState::OVERLAY_INVALID);
    EXPECT_TRUE(dataMgr->bundleInfos_.at(sharedCarrierName).GetOverlayModuleState(
        "ov_module", SHARED_USER_ID, state));
    EXPECT_EQ(state, OverlayState::OVERLAY_ENABLE);
}

/**
 * @tc.number: MockStorageEmptyKey_Permissive_0100
 * @tc.name: the mock storage keeps the master permissive save of nameless records
 * @tc.desc: 1. Both nameless shapes derive the "" key — the shared shape via the
 *              plain bundleName branch, the isolated shape because the key builder
 *              refuses an empty name segment — so every save lands on the same ""
 *              row and the last write wins
 *           2. Save/SaveWithCode succeed unconditionally: the mock deliberately keeps
 *              the master behavior that legacy fixtures (bms_data_mgr_test) rely on;
 *              the real storage's empty-key rejection is covered by
 *              SaveStorageBundleInfo_EmptyKeyRejected_1100 in bms_user_isolate_storage_test
 *           3. Delete erases the "" row once; the second nameless delete misses
 */
HWTEST_F(BmsUserIsolateDataMgrTest, MockStorageEmptyKey_Permissive_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    ASSERT_NE(dataMgr->dataStorage_, nullptr);

    InnerBundleInfo sharedEmpty = MakeRecordInfo("", SHARED_USER_ID, 0);
    InnerBundleInfo isolatedEmpty = MakeRecordInfo("", ISOLATED_USER_ID, 0);
    isolatedEmpty.SetRecordUserId(ISOLATED_USER_ID);
    // Both shapes serialize to a non-empty value; only their storage key is empty.
    ASSERT_FALSE(sharedEmpty.ToString().empty());
    ASSERT_FALSE(isolatedEmpty.ToString().empty());
    // The key builder refuses an empty name segment, so BOTH shapes derive the "" key.
    EXPECT_TRUE(UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID, "").empty());

    EXPECT_TRUE(dataMgr->dataStorage_->SaveStorageBundleInfo(sharedEmpty));
    EXPECT_TRUE(dataMgr->dataStorage_->SaveStorageBundleInfo(isolatedEmpty));
    EXPECT_EQ(dataMgr->dataStorage_->SaveStorageBundleInfoWithCode(sharedEmpty), ERR_OK);
    EXPECT_EQ(dataMgr->dataStorage_->SaveStorageBundleInfoWithCode(isolatedEmpty), ERR_OK);

    // All four writes collapse onto the single "" row; the last writer wins.
    std::map<std::string, InnerBundleInfo> all;
    EXPECT_TRUE(dataMgr->dataStorage_->LoadAllData(all));
    ASSERT_EQ(all.count(""), 1u);
    EXPECT_EQ(all.at("").GetRecordUserId(), ISOLATED_USER_ID);

    EXPECT_TRUE(dataMgr->dataStorage_->DeleteStorageBundleInfo(sharedEmpty));
    EXPECT_FALSE(dataMgr->dataStorage_->DeleteStorageBundleInfo(isolatedEmpty));
    EXPECT_TRUE(dataMgr->dataStorage_->LoadAllData(all));
    EXPECT_EQ(all.count(""), 0u);
}

namespace {
// Record builder for the write-dispatch tests: the fixture's MakeRecordInfo shape plus a
// versionCode, so the update-family merge is observable (IsUpdateInnerBundleInfoSatisified
// passes for entry-less records and UpdateBaseBundleInfoIntoOld copies the version).
InnerBundleInfo MakeVersionedRecord(
    const std::string &bundleName, int32_t userId, int32_t uid, uint32_t versionCode)
{
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo appInfo;
    appInfo.bundleName = bundleName;
    innerBundleInfo.SetBaseApplicationInfo(appInfo);
    BundleInfo bundleInfo;
    bundleInfo.name = bundleName;
    bundleInfo.versionCode = versionCode;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleName = bundleName;
    innerBundleUserInfo.bundleUserInfo.userId = userId;
    innerBundleUserInfo.uid = uid;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    return innerBundleInfo;
}

// Drive the install-state machine to a gate state through legal transitions only (fresh
// installStates_ entries can only be created as INSTALL_START; none of the states used
// here is a delete-data state).
void SeedInstallState(const std::shared_ptr<BundleDataMgr> &dataMgr,
    const std::string &stateKey, InstallState target)
{
    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(stateKey, InstallState::INSTALL_START));
    if (target == InstallState::UPDATING_SUCCESS) {
        EXPECT_TRUE(dataMgr->UpdateBundleInstallState(stateKey, InstallState::UPDATING_START));
        EXPECT_TRUE(dataMgr->UpdateBundleInstallState(stateKey, InstallState::UPDATING_SUCCESS));
        return;
    }
    if (target == InstallState::UNINSTALL_START) {
        EXPECT_TRUE(dataMgr->UpdateBundleInstallState(stateKey, InstallState::UNINSTALL_START));
    }
}
}  // namespace

/**
 * @tc.number: AddInnerBundleInfo_IsolatedDispatch_0100
 * @tc.name: an isolated add lands in the per-user layer with the identity pinned
 * @tc.desc: 1. Register INSTALL_START under the user-record key of the future record
 *           2. AddInnerBundleInfo with recordUserId=100
 *           3. The record lands in userBundleInfos_[100] with the identity pinned, the
 *              shared/temp layers never see the name, the reverse lookup registers the
 *              user-record key, and no storage row is written (the DB save is a separate
 *              later step)
 */
HWTEST_F(BmsUserIsolateDataMgrTest, AddInnerBundleInfo_IsolatedDispatch_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const int32_t isolatedUid = ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID;
    const std::string stateKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID, ISOLATED_NAME);
    SeedInstallState(dataMgr, stateKey, InstallState::INSTALL_START);

    InnerBundleInfo info = MakeRecordInfo(ISOLATED_NAME, ISOLATED_USER_ID, isolatedUid);
    EXPECT_TRUE(dataMgr->AddInnerBundleInfo(ISOLATED_NAME, info, true, false, ISOLATED_USER_ID));

    // Per-user layer: the record is stored under the bare name with the identity pinned.
    ASSERT_EQ(dataMgr->userBundleInfos_.size(), 1u);
    auto userItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(userItem, dataMgr->userBundleInfos_.end());
    auto storedItem = userItem->second.find(ISOLATED_NAME);
    ASSERT_NE(storedItem, userItem->second.end());
    EXPECT_EQ(storedItem->second.GetRecordUserId(), ISOLATED_USER_ID);
    // Shared and temp layers never see the name.
    EXPECT_EQ(dataMgr->bundleInfos_.find(ISOLATED_NAME), dataMgr->bundleInfos_.end());
    EXPECT_TRUE(dataMgr->tempBundleInfos_.empty());
    // Reverse lookup (install hook): the map keys by the bundleId derived from the uid.
    // This suite links the real BundleUtil, whose GetUserIdByUid divides by
    // BASE_USER_RANGE (only the user-0 fixtures, where uid == bundleId, coincide);
    // the value is the user-record key, the same value the boot restore rebuilds on
    // the load path.
    auto idItem = dataMgr->bundleIdMap_.find(ISOLATED_BUNDLE_ID);
    ASSERT_NE(idItem, dataMgr->bundleIdMap_.end());
    EXPECT_EQ(idItem->second, stateKey);
    // The raw uid encodes the owner and is never a map key (the key space is
    // bundleId-only, shared with the boot restore and the recycle path).
    EXPECT_EQ(dataMgr->bundleIdMap_.find(isolatedUid), dataMgr->bundleIdMap_.end());
    // The commit is in-memory only: the state entry is not consumed and no storage row
    // is written (SaveInnerBundleInfo is a later independent step).
    EXPECT_EQ(dataMgr->installStates_.size(), 1u);
    auto stateItem = dataMgr->installStates_.find(stateKey);
    ASSERT_NE(stateItem, dataMgr->installStates_.end());
    EXPECT_EQ(stateItem->second, InstallState::INSTALL_START);
    std::map<std::string, InnerBundleInfo> all;
    EXPECT_TRUE(dataMgr->dataStorage_->LoadAllData(all));
    EXPECT_EQ(all.size(), 1u);  // placeholder only
}

/**
 * @tc.number: AddInnerBundleInfo_SameNameMutexSharedTarget_0200
 * @tc.name: a shared add is refused while any user holds an isolated record of the name
 * @tc.desc: 1. Seed an owner-100 isolated record named like the incoming shared add
 *           2. AddInnerBundleInfo with the default (shared) target
 *           3. The add is refused with zero mutation: nothing lands in the shared layer,
 *              the isolated record is untouched and no state entry is created
 */
HWTEST_F(BmsUserIsolateDataMgrTest, AddInnerBundleInfo_SameNameMutexSharedTarget_0200,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo isolatedRecord = MakeRecordInfo(SHARED_NAME, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    isolatedRecord.SetRecordUserId(ISOLATED_USER_ID);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][SHARED_NAME] = isolatedRecord;

    InnerBundleInfo info = MakeRecordInfo(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID
        * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID);
    EXPECT_FALSE(dataMgr->AddInnerBundleInfo(SHARED_NAME, info));

    // Reject means create nothing, modify nothing.
    EXPECT_TRUE(dataMgr->bundleInfos_.empty());
    ASSERT_EQ(dataMgr->userBundleInfos_.size(), 1u);
    EXPECT_EQ(dataMgr->userBundleInfos_[ISOLATED_USER_ID].size(), 1u);
    EXPECT_TRUE(dataMgr->bundleIdMap_.empty());
    EXPECT_TRUE(dataMgr->installStates_.empty());  // the rejection precedes the state gate
}

/**
 * @tc.number: AddInnerBundleInfo_SameNameMutexIsolatedTarget_0300
 * @tc.name: an isolated add is refused while the shared layer holds the name
 * @tc.desc: 1. Seed a shared record named like the incoming isolated add
 *           2. AddInnerBundleInfo with recordUserId=100
 *           3. The add is refused; the per-user entry is never materialized (outer find,
 *              never operator[]) and the shared record is untouched
 */
HWTEST_F(BmsUserIsolateDataMgrTest, AddInnerBundleInfo_SameNameMutexIsolatedTarget_0300,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_[SHARED_NAME] = MakeRecordInfo(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID
        * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID);

    InnerBundleInfo info = MakeRecordInfo(SHARED_NAME, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    EXPECT_FALSE(dataMgr->AddInnerBundleInfo(SHARED_NAME, info, true, false, ISOLATED_USER_ID));

    // The refused isolated add never materializes the per-user entry.
    EXPECT_TRUE(dataMgr->userBundleInfos_.empty());
    ASSERT_EQ(dataMgr->bundleInfos_.size(), 1u);
    auto infoItem = dataMgr->bundleInfos_.find(SHARED_NAME);
    ASSERT_NE(infoItem, dataMgr->bundleInfos_.end());
    EXPECT_EQ(infoItem->second.GetRecordUserId(), Constants::INVALID_USERID);
    EXPECT_TRUE(dataMgr->bundleIdMap_.empty());
    EXPECT_TRUE(dataMgr->installStates_.empty());
}

/**
 * @tc.number: AddInnerBundleInfo_SameLayerDedup_0400
 * @tc.name: same-layer duplicates stay refused on both layers
 * @tc.desc: 1. Seed a shared record and an owner-100 isolated record of another name
 *           2. Re-add each record into its own layer
 *           3. Both adds are refused by the same-layer duplicate check (the historical
 *              shared behavior, regression-locked through the dispatch refactor)
 */
HWTEST_F(BmsUserIsolateDataMgrTest, AddInnerBundleInfo_SameLayerDedup_0400, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_[SHARED_NAME] = MakeRecordInfo(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID
        * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID);
    InnerBundleInfo isolatedRecord = MakeRecordInfo(ISOLATED_NAME, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    isolatedRecord.SetRecordUserId(ISOLATED_USER_ID);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][ISOLATED_NAME] = isolatedRecord;

    InnerBundleInfo info = MakeRecordInfo(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID
        * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID);
    EXPECT_FALSE(dataMgr->AddInnerBundleInfo(SHARED_NAME, info));

    InnerBundleInfo isolatedInfo = MakeRecordInfo(ISOLATED_NAME, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    EXPECT_FALSE(dataMgr->AddInnerBundleInfo(ISOLATED_NAME, isolatedInfo, true, false, ISOLATED_USER_ID));

    EXPECT_EQ(dataMgr->bundleInfos_.size(), 1u);
    EXPECT_EQ(dataMgr->userBundleInfos_[ISOLATED_USER_ID].size(), 1u);
}

/**
 * @tc.number: AddInnerBundleInfo_TempLayerExempt_0500
 * @tc.name: a dual-mode temp add ignores the same-name mutex
 * @tc.desc: 1. Seed the same name in the shared layer and in an owner-100 isolated record
 *           2. AddInnerBundleInfo with toTempBundle=true
 *           3. The temp add succeeds (dual-mode variants never compete with
 *              user-isolate records), lands in tempBundleInfos_ and refreshes no
 *              reverse-lookup entries
 */
HWTEST_F(BmsUserIsolateDataMgrTest, AddInnerBundleInfo_TempLayerExempt_0500, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const int32_t sharedUid = SHARED_USER_ID * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID;
    dataMgr->bundleInfos_[DUAL_MODE_NAME] = MakeRecordInfo(DUAL_MODE_NAME, SHARED_USER_ID, sharedUid);
    InnerBundleInfo isolatedRecord = MakeRecordInfo(DUAL_MODE_NAME, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    isolatedRecord.SetRecordUserId(ISOLATED_USER_ID);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][DUAL_MODE_NAME] = isolatedRecord;
    SeedInstallState(dataMgr, DUAL_MODE_NAME, InstallState::INSTALL_START);

    InnerBundleInfo info = MakeRecordInfo(DUAL_MODE_NAME, SHARED_USER_ID, sharedUid);
    EXPECT_TRUE(dataMgr->AddInnerBundleInfo(DUAL_MODE_NAME, info, true, true));

    ASSERT_EQ(dataMgr->tempBundleInfos_.size(), 1u);
    EXPECT_NE(dataMgr->tempBundleInfos_.find(DUAL_MODE_NAME), dataMgr->tempBundleInfos_.end());
    // Both other layers keep their original records; temp commits refresh no id entries.
    EXPECT_EQ(dataMgr->bundleInfos_.size(), 1u);
    EXPECT_EQ(dataMgr->userBundleInfos_[ISOLATED_USER_ID].size(), 1u);
    EXPECT_TRUE(dataMgr->bundleIdMap_.empty());
}

/**
 * @tc.number: AddInnerBundleInfo_SharedNormalizeResidual_0600
 * @tc.name: a shared add pins the record identity to INVALID
 * @tc.desc: 1. Seed INSTALL_START under the bare name; hand in a record carrying a
 *              residual recordUserId
 *           2. AddInnerBundleInfo with the default shared target
 *           3. The stored copy is normalized to the shared identity, keeping the storage
 *              key self-describing on every commit
 */
HWTEST_F(BmsUserIsolateDataMgrTest, AddInnerBundleInfo_SharedNormalizeResidual_0600,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    SeedInstallState(dataMgr, SHARED_NAME, InstallState::INSTALL_START);

    InnerBundleInfo info = MakeRecordInfo(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID
        * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID);
    info.SetRecordUserId(ISOLATED_USER_ID);  // a residual identity must not leak into the shared layer
    EXPECT_TRUE(dataMgr->AddInnerBundleInfo(SHARED_NAME, info));

    auto infoItem = dataMgr->bundleInfos_.find(SHARED_NAME);
    ASSERT_NE(infoItem, dataMgr->bundleInfos_.end());
    EXPECT_EQ(infoItem->second.GetRecordUserId(), Constants::INVALID_USERID);
    EXPECT_TRUE(dataMgr->userBundleInfos_.empty());
}

/**
 * @tc.number: AddInnerBundleInfo_SharedDefaultPath_0700
 * @tc.name: the default shared add keeps its historical placement
 * @tc.desc: 1. Seed INSTALL_START under the bare name
 *           2. AddInnerBundleInfo with all-default target parameters
 *           3. The record lands in bundleInfos_ under the bare key, the reverse lookup
 *              registers the bare name (unchanged install-hook value), the per-user and
 *              temp layers stay empty and no storage row is written
 */
HWTEST_F(BmsUserIsolateDataMgrTest, AddInnerBundleInfo_SharedDefaultPath_0700, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const int32_t sharedUid = SHARED_USER_ID * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID;
    SeedInstallState(dataMgr, SHARED_NAME, InstallState::INSTALL_START);

    InnerBundleInfo info = MakeRecordInfo(SHARED_NAME, SHARED_USER_ID, sharedUid);
    EXPECT_TRUE(dataMgr->AddInnerBundleInfo(SHARED_NAME, info));

    ASSERT_EQ(dataMgr->bundleInfos_.size(), 1u);
    EXPECT_NE(dataMgr->bundleInfos_.find(SHARED_NAME), dataMgr->bundleInfos_.end());
    EXPECT_TRUE(dataMgr->userBundleInfos_.empty());
    EXPECT_TRUE(dataMgr->tempBundleInfos_.empty());
    // The map keys by the derived bundleId (the real GetUserIdByUid divides by
    // BASE_USER_RANGE), never by the raw uid.
    auto idItem = dataMgr->bundleIdMap_.find(SHARED_BUNDLE_ID);
    ASSERT_NE(idItem, dataMgr->bundleIdMap_.end());
    EXPECT_EQ(idItem->second, SHARED_NAME);
    EXPECT_EQ(dataMgr->bundleIdMap_.find(sharedUid), dataMgr->bundleIdMap_.end());
    std::map<std::string, InnerBundleInfo> all;
    EXPECT_TRUE(dataMgr->dataStorage_->LoadAllData(all));
    EXPECT_EQ(all.size(), 1u);  // placeholder only
}

/**
 * @tc.number: AddInnerBundleInfo_TempWithIsolateRejected_0800
 * @tc.name: a temp target carrying a valid recordUserId is rejected
 * @tc.desc: 1. Request a dual-mode temp target together with a valid recordUserId
 *              (a combination the install gate never produces - a cross-mode
 *              clone-family record never carries an isolate identity)
 *           2. AddInnerBundleInfo with the temp target and the isolate identity
 *           3. The add is rejected: no layer materializes the record and no
 *              reverse-lookup entry is registered; the caller's record object is
 *              left untouched (reject means create nothing, modify nothing)
 */
HWTEST_F(BmsUserIsolateDataMgrTest, AddInnerBundleInfo_TempWithIsolateRejected_0800,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const int32_t sharedUid = SHARED_USER_ID * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID;

    InnerBundleInfo info = MakeRecordInfo(DUAL_MODE_NAME, SHARED_USER_ID, sharedUid);
    info.SetRecordUserId(ISOLATED_USER_ID);
    EXPECT_FALSE(dataMgr->AddInnerBundleInfo(DUAL_MODE_NAME, info, true, true, ISOLATED_USER_ID));

    // Reject means create nothing, modify nothing: every layer and the reverse-lookup
    // map stay empty, and the caller's record keeps its identity (no silent downgrade
    // to either the temp or the shared layer).
    EXPECT_TRUE(dataMgr->tempBundleInfos_.empty());
    EXPECT_TRUE(dataMgr->bundleInfos_.empty());
    EXPECT_TRUE(dataMgr->userBundleInfos_.empty());
    EXPECT_TRUE(dataMgr->bundleIdMap_.empty());
    EXPECT_EQ(info.GetRecordUserId(), ISOLATED_USER_ID);
}

/**
 * @tc.number: AddInnerBundleInfo_CloneFlagIsolateRejected_0900
 * @tc.name: a clone-flagged record never isolates; a regular record still does
 * @tc.desc: 1. Request an isolated add of a record carrying the dual-mode clone
 *              flag (the clone family never carries an isolate identity)
 *           2. The add is rejected with zero mutation: no layer materializes,
 *              no state row is created, no reverse lookup is registered
 *           3. The same record without the clone flag (an ordinary
 *              same-name-same-package app) still commits into the per-user
 *              layer - isolation is record-scoped, not device-scoped, so a
 *              dual-mode device isolates regular same-name-same-package apps
 */
HWTEST_F(BmsUserIsolateDataMgrTest, AddInnerBundleInfo_CloneFlagIsolateRejected_0900,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const int32_t isolatedUid = ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID;

    InnerBundleInfo cloneInfo = MakeRecordInfo(ISOLATED_NAME, ISOLATED_USER_ID, isolatedUid);
    cloneInfo.SetDualModeCloneApp(true);
    EXPECT_FALSE(dataMgr->AddInnerBundleInfo(ISOLATED_NAME, cloneInfo, true, false,
        ISOLATED_USER_ID));

    // Reject means create nothing, modify nothing.
    EXPECT_TRUE(dataMgr->userBundleInfos_.empty());
    EXPECT_TRUE(dataMgr->bundleInfos_.empty());
    EXPECT_TRUE(dataMgr->tempBundleInfos_.empty());
    EXPECT_TRUE(dataMgr->bundleIdMap_.empty());
    EXPECT_TRUE(dataMgr->installStates_.empty());

    // A regular same-name-same-package record isolates: only the clone family is
    // disjoint from isolation (the device mode is irrelevant).
    const std::string stateKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID,
        ISOLATED_NAME);
    SeedInstallState(dataMgr, stateKey, InstallState::INSTALL_START);
    InnerBundleInfo regularInfo = MakeRecordInfo(ISOLATED_NAME, ISOLATED_USER_ID, isolatedUid);
    EXPECT_TRUE(dataMgr->AddInnerBundleInfo(ISOLATED_NAME, regularInfo, true, false,
        ISOLATED_USER_ID));

    auto userItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(userItem, dataMgr->userBundleInfos_.end());
    auto storedItem = userItem->second.find(ISOLATED_NAME);
    ASSERT_NE(storedItem, userItem->second.end());
    EXPECT_EQ(storedItem->second.GetRecordUserId(), ISOLATED_USER_ID);
}

/**
 * @tc.number: AddInnerBundleInfo_OverlayIsolatedCarrierRejected_1000
 * @tc.name: an isolated overlay carrier targeting a shared bundle is rejected
 * @tc.desc: 1. Seed the carrier's INSTALL_START state row under its
 *              user-record key and a shared record as the overlay target
 *           2. AddInnerBundleInfo with an OVERLAY_EXTERNAL_BUNDLE carrier
 *              (recordUserId=100) whose target lives in the shared layer
 *           3. The add is rejected: no layer
 *              materializes, the seeded state row is not consumed, the shared
 *              target record stays intact and no reverse lookup is registered
 */
HWTEST_F(BmsUserIsolateDataMgrTest, AddInnerBundleInfo_OverlayIsolatedCarrierRejected_1000,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const int32_t isolatedUid = ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID;
    const std::string stateKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID,
        ISOLATED_NAME);
    SeedInstallState(dataMgr, stateKey, InstallState::INSTALL_START);
    dataMgr->bundleInfos_[SHARED_NAME] = MakeRecordInfo(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID
        * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID);

    InnerBundleInfo carrier = MakeRecordInfo(ISOLATED_NAME, ISOLATED_USER_ID, isolatedUid);
    carrier.SetOverlayType(OVERLAY_EXTERNAL_BUNDLE);
    carrier.SetTargetBundleName(SHARED_NAME);
    EXPECT_FALSE(dataMgr->AddInnerBundleInfo(ISOLATED_NAME, carrier, true, false,
        ISOLATED_USER_ID));

    // Reject means create nothing, modify nothing: no carrier entry in any
    // layer, the state row keeps INSTALL_START and the shared target record
    // is untouched (no overlay wiring was created against it).
    EXPECT_TRUE(dataMgr->userBundleInfos_.empty());
    auto stateItem = dataMgr->installStates_.find(stateKey);
    ASSERT_NE(stateItem, dataMgr->installStates_.end());
    EXPECT_EQ(stateItem->second, InstallState::INSTALL_START);
    ASSERT_EQ(dataMgr->bundleInfos_.size(), 1u);
    EXPECT_EQ(dataMgr->bundleInfos_.at(SHARED_NAME).GetBundleName(), SHARED_NAME);
    EXPECT_TRUE(dataMgr->bundleIdMap_.empty());
}

/**
 * @tc.number: AddNewModuleInfo_IsolatedDispatch_0800
 * @tc.name: an isolated module add writes back to the per-user layer
 * @tc.desc: 1. Seed an owner-100 v1 record in the per-user layer and drive its
 *              user-record-key state to UPDATING_SUCCESS
 *           2. AddNewModuleInfo with recordUserId=100
 *           3. The merged record writes back into userBundleInfos_[100] (merged version
 *              visible) and the shared dispatch cannot see the isolated record
 */
HWTEST_F(BmsUserIsolateDataMgrTest, AddNewModuleInfo_IsolatedDispatch_0800, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const int32_t isolatedUid = ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID;
    InnerBundleInfo isolatedRecord = MakeVersionedRecord(ISOLATED_NAME, ISOLATED_USER_ID, isolatedUid, 1u);
    isolatedRecord.SetRecordUserId(ISOLATED_USER_ID);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][ISOLATED_NAME] = isolatedRecord;
    const std::string stateKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID, ISOLATED_NAME);
    SeedInstallState(dataMgr, stateKey, InstallState::UPDATING_SUCCESS);

    InnerBundleInfo oldInfo = isolatedRecord;
    InnerBundleInfo newInfo = MakeVersionedRecord(ISOLATED_NAME, ISOLATED_USER_ID, isolatedUid, 2u);
    EXPECT_TRUE(dataMgr->AddNewModuleInfo(ISOLATED_NAME, newInfo, oldInfo, ISOLATED_USER_ID));

    auto userItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(userItem, dataMgr->userBundleInfos_.end());
    auto storedItem = userItem->second.find(ISOLATED_NAME);
    ASSERT_NE(storedItem, userItem->second.end());
    EXPECT_EQ(storedItem->second.GetVersionCode(), 2u);
    EXPECT_EQ(dataMgr->bundleInfos_.find(ISOLATED_NAME), dataMgr->bundleInfos_.end());
    // The default shared dispatch cannot see the isolated record (two-way dispatch).
    EXPECT_FALSE(dataMgr->AddNewModuleInfo(ISOLATED_NAME, newInfo, oldInfo));
}

/**
 * @tc.number: UpdateInnerBundleInfo_IsolatedDispatch_0900
 * @tc.name: an isolated update writes back to the per-user layer
 * @tc.desc: 1. Seed an owner-100 v1 record in the per-user layer and drive its
 *              user-record-key state to UPDATING_SUCCESS
 *           2. UpdateInnerBundleInfo with recordUserId=100
 *           3. The merged record writes back into userBundleInfos_[100] (merged version
 *              visible) and the shared dispatch cannot see the isolated record
 */
HWTEST_F(BmsUserIsolateDataMgrTest, UpdateInnerBundleInfo_IsolatedDispatch_0900, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const int32_t isolatedUid = ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID;
    InnerBundleInfo isolatedRecord = MakeVersionedRecord(ISOLATED_NAME, ISOLATED_USER_ID, isolatedUid, 1u);
    isolatedRecord.SetRecordUserId(ISOLATED_USER_ID);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][ISOLATED_NAME] = isolatedRecord;
    const std::string stateKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID, ISOLATED_NAME);
    SeedInstallState(dataMgr, stateKey, InstallState::UPDATING_SUCCESS);

    InnerBundleInfo oldInfo = isolatedRecord;
    InnerBundleInfo newInfo = MakeVersionedRecord(ISOLATED_NAME, ISOLATED_USER_ID, isolatedUid, 3u);
    EXPECT_TRUE(dataMgr->UpdateInnerBundleInfo(ISOLATED_NAME, newInfo, oldInfo, ISOLATED_USER_ID));

    auto userItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(userItem, dataMgr->userBundleInfos_.end());
    auto storedItem = userItem->second.find(ISOLATED_NAME);
    ASSERT_NE(storedItem, userItem->second.end());
    EXPECT_EQ(storedItem->second.GetVersionCode(), 3u);
    EXPECT_EQ(dataMgr->bundleInfos_.find(ISOLATED_NAME), dataMgr->bundleInfos_.end());
    // The default shared dispatch cannot see the isolated record (two-way dispatch).
    EXPECT_FALSE(dataMgr->UpdateInnerBundleInfo(ISOLATED_NAME, newInfo, oldInfo));
}

/**
 * @tc.number: RemoveModuleInfo_IsolatedDispatch_1000
 * @tc.name: an isolated module remove writes back and persists under the user-record key
 * @tc.desc: 1. Seed an owner-100 DISABLED record in the per-user layer and drive its
 *              user-record-key state to UNINSTALL_START
 *           2. RemoveModuleInfo with recordUserId=100 (needSaveStorage=true)
 *           3. The record writes back ENABLED into the per-user layer, the shared layer
 *              never sees the name, and the mock storage holds the merged record under
 *              its user-record key (self-describing storage key round-trip)
 */
HWTEST_F(BmsUserIsolateDataMgrTest, RemoveModuleInfo_IsolatedDispatch_1000, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const int32_t isolatedUid = ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID;
    InnerBundleInfo isolatedRecord = MakeVersionedRecord(ISOLATED_NAME, ISOLATED_USER_ID, isolatedUid, 1u);
    isolatedRecord.SetRecordUserId(ISOLATED_USER_ID);
    isolatedRecord.SetBundleStatus(InnerBundleInfo::BundleStatus::DISABLED);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][ISOLATED_NAME] = isolatedRecord;
    const std::string stateKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID, ISOLATED_NAME);
    SeedInstallState(dataMgr, stateKey, InstallState::UNINSTALL_START);

    InnerBundleInfo oldInfo = isolatedRecord;
    EXPECT_TRUE(dataMgr->RemoveModuleInfo(ISOLATED_NAME, "entry", oldInfo, true, ISOLATED_USER_ID));

    auto userItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(userItem, dataMgr->userBundleInfos_.end());
    auto storedItem = userItem->second.find(ISOLATED_NAME);
    ASSERT_NE(storedItem, userItem->second.end());
    EXPECT_EQ(storedItem->second.GetBundleStatus(), InnerBundleInfo::BundleStatus::ENABLED);
    EXPECT_EQ(dataMgr->bundleInfos_.find(ISOLATED_NAME), dataMgr->bundleInfos_.end());
    // needSaveStorage=true persisted the merged record under its user-record key.
    std::map<std::string, InnerBundleInfo> all;
    EXPECT_TRUE(dataMgr->dataStorage_->LoadAllData(all));
    auto storedRow = all.find(stateKey);
    ASSERT_NE(storedRow, all.end());
    EXPECT_EQ(storedRow->second.GetBundleStatus(), InnerBundleInfo::BundleStatus::ENABLED);
}

/**
 * @tc.number: UpdateFamily_SharedDefaultPath_1100
 * @tc.name: the update family keeps the historical shared path on default arguments
 * @tc.desc: 1. Seed a shared v1 record and drive the bare-name state to UPDATING_SUCCESS
 *           2. AddNewModuleInfo then UpdateInnerBundleInfo merge onto the shared record;
 *              then transition to UNINSTALL_START and RemoveModuleInfo
 *           3. Every step reads and writes bundleInfos_ only (existing callers see
 *              unchanged behavior) and the per-user layer stays empty
 */
HWTEST_F(BmsUserIsolateDataMgrTest, UpdateFamily_SharedDefaultPath_1100, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const int32_t sharedUid = SHARED_USER_ID * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID;
    dataMgr->bundleInfos_[SHARED_NAME] = MakeVersionedRecord(SHARED_NAME, SHARED_USER_ID, sharedUid, 1u);
    SeedInstallState(dataMgr, SHARED_NAME, InstallState::UPDATING_SUCCESS);

    InnerBundleInfo oldInfo = dataMgr->bundleInfos_.at(SHARED_NAME);
    InnerBundleInfo newInfo = MakeVersionedRecord(SHARED_NAME, SHARED_USER_ID, sharedUid, 2u);
    EXPECT_TRUE(dataMgr->AddNewModuleInfo(SHARED_NAME, newInfo, oldInfo));
    EXPECT_EQ(dataMgr->bundleInfos_.at(SHARED_NAME).GetVersionCode(), 2u);

    InnerBundleInfo updatedInfo = dataMgr->bundleInfos_.at(SHARED_NAME);
    InnerBundleInfo newerInfo = MakeVersionedRecord(SHARED_NAME, SHARED_USER_ID, sharedUid, 3u);
    EXPECT_TRUE(dataMgr->UpdateInnerBundleInfo(SHARED_NAME, newerInfo, updatedInfo));
    EXPECT_EQ(dataMgr->bundleInfos_.at(SHARED_NAME).GetVersionCode(), 3u);

    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(SHARED_NAME, InstallState::UNINSTALL_START));
    InnerBundleInfo removingInfo = dataMgr->bundleInfos_.at(SHARED_NAME);
    EXPECT_TRUE(dataMgr->RemoveModuleInfo(SHARED_NAME, "entry", removingInfo));
    EXPECT_EQ(dataMgr->bundleInfos_.at(SHARED_NAME).GetBundleStatus(),
        InnerBundleInfo::BundleStatus::ENABLED);
    EXPECT_TRUE(dataMgr->userBundleInfos_.empty());
}

/**
 * @tc.number: UpdateInnerBundleInfo_CommitOverloadIsolated_0800
 * @tc.name: the commit overload dispatches an isolated update to the per-user layer
 * @tc.desc: 1. Seed and load an isolated record (version 0, identity carried by the layer)
 *           2. Call the commit overload (info, needSaveStorage, toTempBundle,
 *              recordUserId=100) with a versioned staged copy whose own recordUserId is
 *              still default - the write pins the identity, mirroring AddInnerBundleInfo
 *           3. The per-user record is updated in place and persisted under the
 *              user-record key, the shared layer never sees the name and the reverse
 *              lookup refreshes the user-record key
 */
HWTEST_F(BmsUserIsolateDataMgrTest, UpdateInnerBundleInfo_CommitOverloadIsolated_0800,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const int32_t isolatedUid = ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID;
    const std::string stateKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID, ISOLATED_NAME);
    SeedIsolatedRecord(ISOLATED_NAME, ISOLATED_USER_ID, isolatedUid);
    ASSERT_TRUE(dataMgr->LoadDataFromPersistentStorage());

    InnerBundleInfo updated = MakeVersionedRecord(ISOLATED_NAME, ISOLATED_USER_ID, isolatedUid, 2u);
    EXPECT_TRUE(dataMgr->UpdateInnerBundleInfo(updated, true, false, ISOLATED_USER_ID));

    auto userItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(userItem, dataMgr->userBundleInfos_.end());
    auto storedItem = userItem->second.find(ISOLATED_NAME);
    ASSERT_NE(storedItem, userItem->second.end());
    EXPECT_EQ(storedItem->second.GetVersionCode(), 2u);
    EXPECT_EQ(dataMgr->bundleInfos_.find(ISOLATED_NAME), dataMgr->bundleInfos_.end());
    std::map<std::string, InnerBundleInfo> all;
    EXPECT_TRUE(dataMgr->dataStorage_->LoadAllData(all));
    auto storageItem = all.find(stateKey);
    ASSERT_NE(storageItem, all.end());
    EXPECT_EQ(storageItem->second.GetVersionCode(), 2u);
    // The entry was registered by the load-time boot restore and keys by the derived
    // bundleId (the real GetUserIdByUid divides by BASE_USER_RANGE); the value is the
    // user-record key (identity-aligned, the same value the refresh would write).
    auto bundleIdItem = dataMgr->bundleIdMap_.find(ISOLATED_BUNDLE_ID);
    ASSERT_NE(bundleIdItem, dataMgr->bundleIdMap_.end());
    EXPECT_EQ(bundleIdItem->second, stateKey);
}

/**
 * @tc.number: UpdateInnerBundleInfo_CommitOverloadSharedDefault_0900
 * @tc.name: the commit overload default parameter keeps the shared path
 * @tc.desc: 1. Seed a shared record directly (no isolated state anywhere)
 *           2. Call the commit overload with the default recordUserId
 *           3. The shared record is updated in place and persisted under the bare name;
 *              the per-user layer stays empty (regression lock)
 */
HWTEST_F(BmsUserIsolateDataMgrTest, UpdateInnerBundleInfo_CommitOverloadSharedDefault_0900,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const int32_t sharedUid = SHARED_USER_ID * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID;
    dataMgr->bundleInfos_[SHARED_NAME] = MakeVersionedRecord(SHARED_NAME, SHARED_USER_ID, sharedUid, 1u);

    InnerBundleInfo updated = MakeVersionedRecord(SHARED_NAME, SHARED_USER_ID, sharedUid, 2u);
    EXPECT_TRUE(dataMgr->UpdateInnerBundleInfo(updated, true, false));

    EXPECT_EQ(dataMgr->bundleInfos_.at(SHARED_NAME).GetVersionCode(), 2u);
    EXPECT_TRUE(dataMgr->userBundleInfos_.empty());
    std::map<std::string, InnerBundleInfo> all;
    EXPECT_TRUE(dataMgr->dataStorage_->LoadAllData(all));
    EXPECT_EQ(all.at(SHARED_NAME).GetVersionCode(), 2u);
}

/**
 * @tc.number: UpdateInnerBundleInfo_CommitOverloadTempIsolateRejected_1000
 * @tc.name: the commit overload rejects a temp target carrying a valid recordUserId
 * @tc.desc: 1. Seed a dual-mode temp record (version 1); stage a versioned copy
 *              carrying a residual isolate identity
 *           2. Call the commit overload with the temp target and recordUserId=100
 *              (a combination the install gate never produces - a cross-mode
 *              clone-family record never carries an isolate identity)
 *           3. The update is rejected: the temp record stays untouched, no other
 *              layer materializes, nothing persists and the staged copy keeps its
 *              identity (reject means update nothing, modify nothing)
 */
HWTEST_F(BmsUserIsolateDataMgrTest, UpdateInnerBundleInfo_CommitOverloadTempIsolateRejected_1000,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const int32_t sharedUid = SHARED_USER_ID * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID;
    dataMgr->tempBundleInfos_[DUAL_MODE_NAME] = MakeVersionedRecord(DUAL_MODE_NAME,
        SHARED_USER_ID, sharedUid, 1u);

    InnerBundleInfo updated = MakeVersionedRecord(DUAL_MODE_NAME, SHARED_USER_ID, sharedUid, 2u);
    updated.SetRecordUserId(ISOLATED_USER_ID);
    EXPECT_FALSE(dataMgr->UpdateInnerBundleInfo(updated, true, true, ISOLATED_USER_ID));

    // Reject means update nothing, modify nothing: the temp record keeps version 1,
    // no other layer materializes the name, nothing persists, and the staged copy
    // keeps its identity (no silent downgrade to either layer).
    EXPECT_EQ(dataMgr->tempBundleInfos_.at(DUAL_MODE_NAME).GetVersionCode(), 1u);
    EXPECT_TRUE(dataMgr->bundleInfos_.empty());
    EXPECT_TRUE(dataMgr->userBundleInfos_.empty());
    EXPECT_EQ(updated.GetRecordUserId(), ISOLATED_USER_ID);
    std::map<std::string, InnerBundleInfo> all;
    EXPECT_TRUE(dataMgr->dataStorage_->LoadAllData(all));
    EXPECT_EQ(all.find(DUAL_MODE_NAME), all.end());
}

/**
 * @tc.number: UpdateInnerBundleInfo_CommitOverloadCloneFlagIsolateRejected_1100
 * @tc.name: the commit overload rejects a clone-flagged record carrying a valid recordUserId
 * @tc.desc: 1. Seed and load an isolated record (version 0); stage a versioned
 *              copy carrying the dual-mode clone flag
 *           2. Call the commit overload with recordUserId=100 (a
 *              clone-family record never carries an isolate identity, on any
 *              device - the same call without the flag succeeds and writes
 *              version 2, see CommitOverloadIsolated_0800)
 *           3. The update is rejected: the per-user record and its storage row
 *              keep the seeded version, no other layer materializes and the
 *              staged copy keeps its flag (reject means update nothing,
 *              modify nothing)
 */
HWTEST_F(BmsUserIsolateDataMgrTest, UpdateInnerBundleInfo_CommitOverloadCloneFlagIsolateRejected_1100,
    Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const int32_t isolatedUid = ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID;
    const std::string stateKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID,
        ISOLATED_NAME);
    SeedIsolatedRecord(ISOLATED_NAME, ISOLATED_USER_ID, isolatedUid);
    ASSERT_TRUE(dataMgr->LoadDataFromPersistentStorage());

    InnerBundleInfo updated = MakeVersionedRecord(ISOLATED_NAME, ISOLATED_USER_ID, isolatedUid, 2u);
    updated.SetDualModeCloneApp(true);
    EXPECT_FALSE(dataMgr->UpdateInnerBundleInfo(updated, true, false, ISOLATED_USER_ID));

    // Reject means update nothing, modify nothing: the per-user record and its
    // storage row keep the seeded version 0, the shared/temp layers never see
    // the name, and the staged copy keeps its clone flag.
    auto userItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(userItem, dataMgr->userBundleInfos_.end());
    auto storedItem = userItem->second.find(ISOLATED_NAME);
    ASSERT_NE(storedItem, userItem->second.end());
    EXPECT_EQ(storedItem->second.GetVersionCode(), 0u);
    EXPECT_EQ(dataMgr->bundleInfos_.find(ISOLATED_NAME), dataMgr->bundleInfos_.end());
    EXPECT_EQ(dataMgr->tempBundleInfos_.find(ISOLATED_NAME), dataMgr->tempBundleInfos_.end());
    EXPECT_TRUE(updated.IsDualModeCloneApp());
    std::map<std::string, InnerBundleInfo> all;
    EXPECT_TRUE(dataMgr->dataStorage_->LoadAllData(all));
    auto storedRow = all.find(stateKey);
    ASSERT_NE(storedRow, all.end());
    EXPECT_EQ(storedRow->second.GetVersionCode(), 0u);
}

namespace {
// A disabled-state payload for the ApplyUserRecordStateNoLock cases: the
// record seeded by MakeRecordInfo starts with the default enabled=true, so
// enabled=false proves the state landed on the routed record (the
// disabledAbilities half needs baseAbilityInfos_, which the fixture records
// do not carry - the routing contract does not depend on it).
std::map<int32_t, BundleUserInfo> MakeDisabledUserState(int32_t userId)
{
    std::map<int32_t, BundleUserInfo> bundleUserStates;
    BundleUserInfo bundleUserInfo;
    bundleUserInfo.enabled = false;
    bundleUserInfo.setEnabledCaller = "test.setUserRecordState";
    bundleUserStates.emplace(userId, bundleUserInfo);
    return bundleUserStates;
}
}  // namespace

/**
 * @tc.number: ApplyUserRecordState_0100
 * @tc.name: a non-user-record key is not handled and the caller falls through
 * @tc.desc: 1. Seed an isolated record in the per-user layer
 *           2. Call ApplyUserRecordStateNoLock with a bare-name key
 *           3. Returns false; the record keeps its initial state
 */
HWTEST_F(BmsUserIsolateDataMgrTest, ApplyUserRecordState_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][ISOLATED_NAME] = MakeRecordInfo(ISOLATED_NAME,
        ISOLATED_USER_ID, ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);

    EXPECT_FALSE(dataMgr->ApplyUserRecordStateNoLock(ISOLATED_NAME,
        MakeDisabledUserState(ISOLATED_USER_ID)));

    auto userItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(userItem, dataMgr->userBundleInfos_.end());
    auto record = userItem->second.find(ISOLATED_NAME);
    ASSERT_NE(record, userItem->second.end());
    InnerBundleUserInfo userInfo;
    EXPECT_TRUE(record->second.GetInnerBundleUserInfo(ISOLATED_USER_ID, userInfo));
    EXPECT_TRUE(userInfo.bundleUserInfo.IsInitialState());
}

/**
 * @tc.number: ApplyUserRecordState_0200
 * @tc.name: a valid user-record key routes the state back onto its per-user record
 * @tc.desc: 1. Seed an isolated record in the per-user layer
 *           2. Call ApplyUserRecordStateNoLock with the record's u<userId>+<name> key
 *           3. Returns true; the persisted disabled state is applied to the record
 */
HWTEST_F(BmsUserIsolateDataMgrTest, ApplyUserRecordState_0200, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][ISOLATED_NAME] = MakeRecordInfo(ISOLATED_NAME,
        ISOLATED_USER_ID, ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    const std::string stateKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID, ISOLATED_NAME);

    EXPECT_TRUE(dataMgr->ApplyUserRecordStateNoLock(stateKey, MakeDisabledUserState(ISOLATED_USER_ID)));

    auto userItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(userItem, dataMgr->userBundleInfos_.end());
    auto record = userItem->second.find(ISOLATED_NAME);
    ASSERT_NE(record, userItem->second.end());
    InnerBundleUserInfo userInfo;
    EXPECT_TRUE(record->second.GetInnerBundleUserInfo(ISOLATED_USER_ID, userInfo));
    EXPECT_FALSE(userInfo.bundleUserInfo.enabled);
    EXPECT_EQ(userInfo.bundleUserInfo.setEnabledCaller, "test.setUserRecordState");
    EXPECT_FALSE(userInfo.bundleUserInfo.IsInitialState());
}

/**
 * @tc.number: ApplyUserRecordState_0300
 * @tc.name: a dirty user-record key is handled as a skip without guessing
 * @tc.desc: 1. Seed an isolated record in the per-user layer
 *           2. Call ApplyUserRecordStateNoLock with a key that hits the shape check
 *              but fails the strict parse ("u100+x")
 *           3. Returns true (row handled, nothing routed); the record keeps its
 *              initial state
 */
HWTEST_F(BmsUserIsolateDataMgrTest, ApplyUserRecordState_0300, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][ISOLATED_NAME] = MakeRecordInfo(ISOLATED_NAME,
        ISOLATED_USER_ID, ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);

    EXPECT_TRUE(dataMgr->ApplyUserRecordStateNoLock("u100+x",
        MakeDisabledUserState(ISOLATED_USER_ID)));

    auto userItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(userItem, dataMgr->userBundleInfos_.end());
    auto record = userItem->second.find(ISOLATED_NAME);
    ASSERT_NE(record, userItem->second.end());
    InnerBundleUserInfo userInfo;
    EXPECT_TRUE(record->second.GetInnerBundleUserInfo(ISOLATED_USER_ID, userInfo));
    EXPECT_TRUE(userInfo.bundleUserInfo.IsInitialState());
}

/**
 * @tc.number: ApplyUserRecordState_0400
 * @tc.name: a valid key whose owner is absent from the cache is handled as a skip
 * @tc.desc: 1. Seed an isolated record owned by user 100 only
 *           2. Call ApplyUserRecordStateNoLock with a user-102 key
 *           3. Returns true (row handled, nothing routed); the user-100 record
 *              keeps its initial state
 */
HWTEST_F(BmsUserIsolateDataMgrTest, ApplyUserRecordState_0400, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][ISOLATED_NAME] = MakeRecordInfo(ISOLATED_NAME,
        ISOLATED_USER_ID, ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    const std::string stateKey = UserRecordKeyHelper::MakeUserRecordKey(CONTROL_USER_ID, ISOLATED_NAME);

    EXPECT_TRUE(dataMgr->ApplyUserRecordStateNoLock(stateKey, MakeDisabledUserState(CONTROL_USER_ID)));

    auto userItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(userItem, dataMgr->userBundleInfos_.end());
    auto record = userItem->second.find(ISOLATED_NAME);
    ASSERT_NE(record, userItem->second.end());
    InnerBundleUserInfo userInfo;
    EXPECT_TRUE(record->second.GetInnerBundleUserInfo(ISOLATED_USER_ID, userInfo));
    EXPECT_TRUE(userInfo.bundleUserInfo.IsInitialState());
}

/**
 * @tc.number: ApplyUserRecordState_0500
 * @tc.name: a valid key whose record name is absent is handled as a skip
 * @tc.desc: 1. Seed an isolated record named ISOLATED_NAME for user 100 only
 *           2. Call ApplyUserRecordStateNoLock with a user-100 key naming a
 *              different bundle
 *           3. Returns true (row handled, nothing routed); the existing record
 *              keeps its initial state
 */
HWTEST_F(BmsUserIsolateDataMgrTest, ApplyUserRecordState_0500, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][ISOLATED_NAME] = MakeRecordInfo(ISOLATED_NAME,
        ISOLATED_USER_ID, ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    const std::string stateKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID,
        CONTROL_ISOLATED_NAME);

    EXPECT_TRUE(dataMgr->ApplyUserRecordStateNoLock(stateKey, MakeDisabledUserState(ISOLATED_USER_ID)));

    auto userItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(userItem, dataMgr->userBundleInfos_.end());
    auto record = userItem->second.find(ISOLATED_NAME);
    ASSERT_NE(record, userItem->second.end());
    InnerBundleUserInfo userInfo;
    EXPECT_TRUE(record->second.GetInnerBundleUserInfo(ISOLATED_USER_ID, userInfo));
    EXPECT_TRUE(userInfo.bundleUserInfo.IsInitialState());
}

/**
 * @tc.number: UpdateBundleInstallState_0100
 * @tc.name: a user-record state key routes the delete chain to the user layer
 * @tc.desc: 1. Seed a shared record and an owner-isolated record, load both
 *           2. Drive the isolated state row INSTALL_SUCCESS -> UNINSTALL_START
 *              -> UNINSTALL_SUCCESS (a delete state)
 *           3. DeleteUserBundleInfo ran: the per-owner layer entry is
 *              removed entirely (empty-layer cleanup), the storage row is
 *              gone and the state row is erased; the shared record and its
 *              storage row stay untouched
 */
HWTEST_F(BmsUserIsolateDataMgrTest, UpdateBundleInstallState_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    SeedSharedRecord(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID * Constants::BASE_USER_RANGE
        + SHARED_BUNDLE_ID);
    SeedIsolatedRecord(ISOLATED_NAME, ISOLATED_USER_ID, ISOLATED_USER_ID
        * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);
    EXPECT_TRUE(dataMgr->LoadDataFromPersistentStorage());

    const std::string isolatedKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID,
        ISOLATED_NAME);
    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(isolatedKey, InstallState::UNINSTALL_START));
    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(isolatedKey, InstallState::UNINSTALL_SUCCESS,
        false));

    EXPECT_EQ(dataMgr->userBundleInfos_.find(ISOLATED_USER_ID), dataMgr->userBundleInfos_.end());
    EXPECT_EQ(dataMgr->installStates_.find(isolatedKey), dataMgr->installStates_.end());
    std::map<std::string, InnerBundleInfo> all;
    EXPECT_TRUE(dataMgr->dataStorage_->LoadAllData(all));
    EXPECT_EQ(all.find(isolatedKey), all.end());
    EXPECT_NE(all.find(SHARED_NAME), all.end());
    EXPECT_NE(dataMgr->bundleInfos_.find(SHARED_NAME), dataMgr->bundleInfos_.end());
}

/**
 * @tc.number: DeleteUserBundleInfo_0100
 * @tc.name: non-positive owners and INSTALL_FAIL are no-ops, a valid delete clears the layer entry
 * @tc.desc: 1. Seed an isolated record directly in the per-user layer
 *           2. DeleteUserBundleInfo with owner 0 / -1 and with INSTALL_FAIL
 *              state: the record is untouched (the 0 user never isolates)
 *           3. A valid delete removes the record and the whole empty owner entry
 */
HWTEST_F(BmsUserIsolateDataMgrTest, DeleteUserBundleInfo_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][ISOLATED_NAME] = MakeRecordInfo(ISOLATED_NAME,
        ISOLATED_USER_ID, ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);

    dataMgr->DeleteUserBundleInfo(0, ISOLATED_NAME, InstallState::UNINSTALL_SUCCESS, false);
    dataMgr->DeleteUserBundleInfo(-1, ISOLATED_NAME, InstallState::UNINSTALL_SUCCESS, false);
    dataMgr->DeleteUserBundleInfo(ISOLATED_USER_ID, ISOLATED_NAME, InstallState::INSTALL_FAIL,
        false);
    auto userItem = dataMgr->userBundleInfos_.find(ISOLATED_USER_ID);
    ASSERT_NE(userItem, dataMgr->userBundleInfos_.end());
    EXPECT_NE(userItem->second.find(ISOLATED_NAME), userItem->second.end());

    dataMgr->DeleteUserBundleInfo(ISOLATED_USER_ID, ISOLATED_NAME, InstallState::UNINSTALL_SUCCESS,
        false);
    EXPECT_EQ(dataMgr->userBundleInfos_.find(ISOLATED_USER_ID), dataMgr->userBundleInfos_.end());
}

/**
 * @tc.number: ResetBundleStateData_0100
 * @tc.name: the state reset covers the isolate layer, not only the shared layer
 * @tc.desc: 1. Seed a shared record and an isolated record; apply a disabled
 *              user state to the isolated record (enabled=false, non-initial)
 *           2. ResetBundleStateData resets every user of both layers
 *           3. The isolated record reports the initial state again (the
 *              isolate layer previously kept its stale state)
 */
HWTEST_F(BmsUserIsolateDataMgrTest, ResetBundleStateData_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_[SHARED_NAME] = MakeRecordInfo(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID
        * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID);
    dataMgr->userBundleInfos_[ISOLATED_USER_ID][ISOLATED_NAME] = MakeRecordInfo(ISOLATED_NAME,
        ISOLATED_USER_ID, ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID);

    const std::string stateKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATED_USER_ID,
        ISOLATED_NAME);
    EXPECT_TRUE(dataMgr->ApplyUserRecordStateNoLock(stateKey,
        MakeDisabledUserState(ISOLATED_USER_ID)));
    InnerBundleUserInfo userInfo;
    ASSERT_TRUE(dataMgr->userBundleInfos_[ISOLATED_USER_ID][ISOLATED_NAME].GetInnerBundleUserInfo(
        ISOLATED_USER_ID, userInfo));
    EXPECT_FALSE(userInfo.bundleUserInfo.IsInitialState());

    dataMgr->ResetBundleStateData();

    EXPECT_TRUE(dataMgr->userBundleInfos_[ISOLATED_USER_ID][ISOLATED_NAME].GetInnerBundleUserInfo(
        ISOLATED_USER_ID, userInfo));
    EXPECT_TRUE(userInfo.bundleUserInfo.IsInitialState());
}

/**
 * @tc.number: SplitLoadedDataNoLock_0100
 * @tc.name: an empty storage key row is skipped on load
 * @tc.desc: 1. Build a loaded-data map holding a "" key row (a corrupted row the
 *              save path never produces) and a well-formed shared row
 *           2. SplitLoadedDataNoLock routes the shared row normally
 *           3. The "" row is not a record identity: routed into no layer
 *              and registered in no install state
 */
HWTEST_F(BmsUserIsolateDataMgrTest, SplitLoadedDataNoLock_0100, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    std::map<std::string, InnerBundleInfo> loadedData;
    loadedData.emplace(Constants::EMPTY_STRING, MakeRecordInfo(ISOLATED_NAME, ISOLATED_USER_ID,
        ISOLATED_USER_ID * Constants::BASE_USER_RANGE + ISOLATED_BUNDLE_ID));
    loadedData.emplace(SHARED_NAME, MakeRecordInfo(SHARED_NAME, SHARED_USER_ID, SHARED_USER_ID
        * Constants::BASE_USER_RANGE + SHARED_BUNDLE_ID));

    dataMgr->SplitLoadedDataNoLock(loadedData);

    EXPECT_EQ(dataMgr->bundleInfos_.find(Constants::EMPTY_STRING), dataMgr->bundleInfos_.end());
    EXPECT_TRUE(dataMgr->userBundleInfos_.empty());
    EXPECT_EQ(dataMgr->installStates_.find(Constants::EMPTY_STRING), dataMgr->installStates_.end());
    EXPECT_NE(dataMgr->bundleInfos_.find(SHARED_NAME), dataMgr->bundleInfos_.end());
    EXPECT_NE(dataMgr->installStates_.find(SHARED_NAME), dataMgr->installStates_.end());
}
}  // namespace AppExecFwk
}  // namespace OHOS
