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

// Storage-layer unit tests for user-isolate bundle records (design 2.8.4):
//   1. The RDB key is derived from record content in SaveStorageBundleInfo /
//      SaveStorageBundleInfoWithCode / DeleteStorageBundleInfo: dual-mode ->
//      user-record (u<userId>+<bundleName>) -> plain bundleName.
//   2. User-record keys (including dirty u-shaped keys) are exempt from the load-time
//      self-heal in TransResult/UpdateDataBase, so they are neither rewritten under the
//      plain bundleName nor deleted.
// Private members (rdbDataManager_, TransformStrToInfo, UpdateDataBase) are exposed via
// #define private public, mirroring bms_dual_mode_install_test; assertions observe the
// real RDB side effects. Every case cleans up the keys it writes.
#define private public
#define protected public
#include <gtest/gtest.h>
#include <map>
#include <memory>
#include <string>

#include "appexecfwk_errors.h"
#include "bundle_constants.h"
#include "bundle_data_storage_rdb.h"
#include "dual_mode_helper.h"
#include "inner_bundle_info.h"
#include "nlohmann/json.hpp"
#include "user_record_key_helper.h"

using namespace testing::ext;

namespace OHOS {
namespace AppExecFwk {
namespace {
const std::string ISOLATE_BUNDLE_NAME = "com.test.userisolate.storage";
const int32_t ISOLATE_USER_ID = 100;
// Not a legal bundleName (1 char, below MIN_BUNDLE_NAME): a user-record SHAPED key with a
// dirty name segment must still sit in the self-heal exemption zone (shape check only).
const std::string DIRTY_KEY_NAME = "x";
const std::string DIRTY_KEY = "u100+x";
// Plain stale key for the control case: self-heal must still fire for non-prefixed keys.
const std::string STALE_KEY = "com.test.userisolate.stale";
const std::string FRESH_NAME = "com.test.userisolate.fresh";

InnerBundleInfo MakeIsolateInfo(const std::string &bundleName, int32_t recordUserId)
{
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = bundleName;
    // INSTALL_FINISH keeps the record away from the exception-handling path during load.
    info.SetInstallMark(bundleName, "", InstallExceptionStatus::INSTALL_FINISH);
    info.SetRecordUserId(recordUserId);
    return info;
}

std::shared_ptr<BundleDataStorageRdb> MakeStorage()
{
    return std::make_shared<BundleDataStorageRdb>();
}
}  // namespace

class BmsUserIsolateStorageTest : public testing::Test {
public:
    static void SetUpTestCase() {};
    static void TearDownTestCase() {};
    void SetUp() {};
    void TearDown() {};
};

/**
 * @tc.number: SaveStorageBundleInfo_UserRecordKey_0100
 * @tc.name: An owner-user record is stored under the derived u<userId>+<bundleName> key
 * @tc.desc: 1. Save a record with recordUserId=100
 *           2. The u100+<name> key exists in the RDB, the plain <name> key does not
 */
HWTEST_F(BmsUserIsolateStorageTest, SaveStorageBundleInfo_UserRecordKey_0100, Function | SmallTest | Level0)
{
    auto storage = MakeStorage();
    ASSERT_NE(storage, nullptr);
    const std::string userKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATE_USER_ID, ISOLATE_BUNDLE_NAME);
    ASSERT_FALSE(userKey.empty());

    InnerBundleInfo info = MakeIsolateInfo(ISOLATE_BUNDLE_NAME, ISOLATE_USER_ID);
    EXPECT_TRUE(storage->SaveStorageBundleInfo(info));

    std::string value;
    EXPECT_TRUE(storage->rdbDataManager_->QueryData(userKey, value));
    EXPECT_FALSE(storage->rdbDataManager_->QueryData(ISOLATE_BUNDLE_NAME, value));
    storage->rdbDataManager_->DeleteData(userKey);  // cleanup
}

/**
 * @tc.number: SaveStorageBundleInfo_SharedDefaultKey_0200
 * @tc.name: A record without recordUserId keeps the plain bundleName storage key
 * @tc.desc: 1. Save a record with the default recordUserId (INVALID_USERID = shared record)
 *           2. The plain <name> key exists in the RDB - existing shared behavior unchanged
 */
HWTEST_F(BmsUserIsolateStorageTest, SaveStorageBundleInfo_SharedDefaultKey_0200, Function | SmallTest | Level0)
{
    auto storage = MakeStorage();
    ASSERT_NE(storage, nullptr);
    InnerBundleInfo info = MakeIsolateInfo(ISOLATE_BUNDLE_NAME, Constants::INVALID_USERID);
    EXPECT_TRUE(storage->SaveStorageBundleInfo(info));

    std::string value;
    EXPECT_TRUE(storage->rdbDataManager_->QueryData(ISOLATE_BUNDLE_NAME, value));
    storage->rdbDataManager_->DeleteData(ISOLATE_BUNDLE_NAME);  // cleanup
}

/**
 * @tc.number: SaveStorageBundleInfo_DualModePrecedence_0300
 * @tc.name: The dual-mode key takes precedence over the user-record key
 * @tc.desc: 1. Save a record that is both dual-mode clone and owner-user (recordUserId=100)
 *           2. Only the +clone- prefixed key exists; neither u100+<name> nor <name> is written
 */
HWTEST_F(BmsUserIsolateStorageTest, SaveStorageBundleInfo_DualModePrecedence_0300, Function | SmallTest | Level0)
{
    auto storage = MakeStorage();
    ASSERT_NE(storage, nullptr);
    const std::string dualModeKey = DualModeHelper::GetDualModeBundleName(ISOLATE_BUNDLE_NAME);
    const std::string userKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATE_USER_ID, ISOLATE_BUNDLE_NAME);

    InnerBundleInfo info = MakeIsolateInfo(ISOLATE_BUNDLE_NAME, ISOLATE_USER_ID);
    info.SetDualModeCloneApp(true);
    EXPECT_TRUE(storage->SaveStorageBundleInfo(info));

    std::string value;
    EXPECT_TRUE(storage->rdbDataManager_->QueryData(dualModeKey, value));
    EXPECT_FALSE(storage->rdbDataManager_->QueryData(userKey, value));
    EXPECT_FALSE(storage->rdbDataManager_->QueryData(ISOLATE_BUNDLE_NAME, value));
    storage->rdbDataManager_->DeleteData(dualModeKey);  // cleanup
}

/**
 * @tc.number: SaveStorageBundleInfoWithCode_UserRecordKey_0400
 * @tc.name: SaveStorageBundleInfoWithCode derives the same user-record key
 * @tc.desc: 1. Save an owner-user record through SaveStorageBundleInfoWithCode
 *           2. ERR_OK is returned and the u100+<name> key exists in the RDB
 */
HWTEST_F(BmsUserIsolateStorageTest, SaveStorageBundleInfoWithCode_UserRecordKey_0400,
    Function | SmallTest | Level0)
{
    auto storage = MakeStorage();
    ASSERT_NE(storage, nullptr);
    const std::string userKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATE_USER_ID, ISOLATE_BUNDLE_NAME);

    InnerBundleInfo info = MakeIsolateInfo(ISOLATE_BUNDLE_NAME, ISOLATE_USER_ID);
    EXPECT_EQ(storage->SaveStorageBundleInfoWithCode(info), ERR_OK);

    std::string value;
    EXPECT_TRUE(storage->rdbDataManager_->QueryData(userKey, value));
    storage->rdbDataManager_->DeleteData(userKey);  // cleanup
}

/**
 * @tc.number: DeleteStorageBundleInfo_UserRecordKey_0500
 * @tc.name: Deleting an owner-user record removes only its user-record key
 * @tc.desc: 1. Pre-write a shared row under the plain <name> key, save an owner-user record
 *           2. Delete the owner-user record: u<userId>+<name> is gone, <name> survives
 */
HWTEST_F(BmsUserIsolateStorageTest, DeleteStorageBundleInfo_UserRecordKey_0500, Function | SmallTest | Level0)
{
    auto storage = MakeStorage();
    ASSERT_NE(storage, nullptr);
    const std::string userKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATE_USER_ID, ISOLATE_BUNDLE_NAME);

    InnerBundleInfo sharedInfo = MakeIsolateInfo(ISOLATE_BUNDLE_NAME, Constants::INVALID_USERID);
    EXPECT_TRUE(storage->rdbDataManager_->InsertData(ISOLATE_BUNDLE_NAME, sharedInfo.ToString()));
    InnerBundleInfo isolateInfo = MakeIsolateInfo(ISOLATE_BUNDLE_NAME, ISOLATE_USER_ID);
    EXPECT_TRUE(storage->SaveStorageBundleInfo(isolateInfo));

    EXPECT_TRUE(storage->DeleteStorageBundleInfo(isolateInfo));
    std::string value;
    EXPECT_FALSE(storage->rdbDataManager_->QueryData(userKey, value));
    EXPECT_TRUE(storage->rdbDataManager_->QueryData(ISOLATE_BUNDLE_NAME, value));
    storage->rdbDataManager_->DeleteData(ISOLATE_BUNDLE_NAME);  // cleanup
}

/**
 * @tc.number: TransformStrToInfo_UserRecordKey_SkipSelfHeal_0600
 * @tc.name: A user-record key record loads under its key without self-heal rewrite
 * @tc.desc: 1. Feed a u100+<name> record through TransformStrToInfo
 *           2. It loads under the original key with recordUserId read back
 *           3. Nothing is rewritten under the plain <name> key
 */
HWTEST_F(BmsUserIsolateStorageTest, TransformStrToInfo_UserRecordKey_SkipSelfHeal_0600,
    Function | SmallTest | Level0)
{
    auto storage = MakeStorage();
    ASSERT_NE(storage, nullptr);
    const std::string userKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATE_USER_ID, ISOLATE_BUNDLE_NAME);

    std::map<std::string, std::string> datas;
    datas[userKey] = MakeIsolateInfo(ISOLATE_BUNDLE_NAME, ISOLATE_USER_ID).ToString();
    std::map<std::string, InnerBundleInfo> infos;
    storage->TransformStrToInfo(datas, infos);
    EXPECT_EQ(infos.count(userKey), 1u);
    EXPECT_EQ(infos[userKey].GetBundleName(), ISOLATE_BUNDLE_NAME);
    EXPECT_EQ(infos[userKey].GetRecordUserId(), ISOLATE_USER_ID);

    std::string value;
    EXPECT_FALSE(storage->rdbDataManager_->QueryData(ISOLATE_BUNDLE_NAME, value));  // no rewrite
}

/**
 * @tc.number: TransformStrToInfo_DirtyUserRecordKey_SkipSelfHeal_0700
 * @tc.name: A dirty u-shaped key is exempt from self-heal and never deleted on load
 * @tc.desc: 1. Pre-write a row under the dirty key u100+x (name segment not a legal bundleName)
 *           2. Feed it through TransformStrToInfo: it loads under the dirty key
 *           3. The dirty row is not deleted and nothing is rewritten under the plain name
 */
HWTEST_F(BmsUserIsolateStorageTest, TransformStrToInfo_DirtyUserRecordKey_SkipSelfHeal_0700,
    Function | SmallTest | Level0)
{
    auto storage = MakeStorage();
    ASSERT_NE(storage, nullptr);
    ASSERT_TRUE(UserRecordKeyHelper::IsUserRecordKey(DIRTY_KEY));

    EXPECT_TRUE(storage->rdbDataManager_->InsertData(DIRTY_KEY,
        MakeIsolateInfo(DIRTY_KEY_NAME, ISOLATE_USER_ID).ToString()));
    std::map<std::string, std::string> datas;
    datas[DIRTY_KEY] = MakeIsolateInfo(DIRTY_KEY_NAME, ISOLATE_USER_ID).ToString();
    std::map<std::string, InnerBundleInfo> infos;
    storage->TransformStrToInfo(datas, infos);
    EXPECT_EQ(infos.count(DIRTY_KEY), 1u);
    EXPECT_EQ(infos[DIRTY_KEY].GetBundleName(), DIRTY_KEY_NAME);

    std::string value;
    EXPECT_TRUE(storage->rdbDataManager_->QueryData(DIRTY_KEY, value));  // row not deleted
    EXPECT_FALSE(storage->rdbDataManager_->QueryData(DIRTY_KEY_NAME, value));  // no rewrite
    storage->rdbDataManager_->DeleteData(DIRTY_KEY);  // cleanup
}

/**
 * @tc.number: UpdateDataBase_UserRecordKey_SkipDelete_0800
 * @tc.name: UpdateDataBase skips user-record keys entirely (defense in depth)
 * @tc.desc: 1. Pre-write a row under u100+<name>, drive UpdateDataBase with that item
 *           2. The row is neither rewritten under the plain name nor deleted
 */
HWTEST_F(BmsUserIsolateStorageTest, UpdateDataBase_UserRecordKey_SkipDelete_0800,
    Function | SmallTest | Level0)
{
    auto storage = MakeStorage();
    ASSERT_NE(storage, nullptr);
    const std::string userKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATE_USER_ID, ISOLATE_BUNDLE_NAME);

    InnerBundleInfo info = MakeIsolateInfo(ISOLATE_BUNDLE_NAME, ISOLATE_USER_ID);
    EXPECT_TRUE(storage->rdbDataManager_->InsertData(userKey, info.ToString()));
    std::map<std::string, InnerBundleInfo> infos;
    infos[userKey] = info;
    storage->UpdateDataBase(infos);

    std::string value;
    EXPECT_TRUE(storage->rdbDataManager_->QueryData(userKey, value));  // row not deleted
    EXPECT_FALSE(storage->rdbDataManager_->QueryData(ISOLATE_BUNDLE_NAME, value));  // no rewrite
    storage->rdbDataManager_->DeleteData(userKey);  // cleanup
}

/**
 * @tc.number: TransformStrToInfo_SelfHeal_Control_0900
 * @tc.name: Self-heal still fires for plain stale keys (the exemption is not vacuous)
 * @tc.desc: 1. Feed a record whose DB key differs from its bundleName (no prefix)
 *           2. The record is rewritten under the plain bundleName key in the RDB
 */
HWTEST_F(BmsUserIsolateStorageTest, TransformStrToInfo_SelfHeal_Control_0900,
    Function | SmallTest | Level0)
{
    auto storage = MakeStorage();
    ASSERT_NE(storage, nullptr);

    std::map<std::string, std::string> datas;
    datas[STALE_KEY] = MakeIsolateInfo(FRESH_NAME, Constants::INVALID_USERID).ToString();
    std::map<std::string, InnerBundleInfo> infos;
    storage->TransformStrToInfo(datas, infos);
    EXPECT_EQ(infos.count(STALE_KEY), 1u);

    std::string value;
    EXPECT_TRUE(storage->rdbDataManager_->QueryData(FRESH_NAME, value));  // self-heal fired
    storage->rdbDataManager_->DeleteData(FRESH_NAME);  // cleanup
}

/**
 * @tc.number: TransformStrToInfo_ExceptionRecordSingleDelivery_1000
 * @tc.name: a u-KEY row on the exception path loads once, under its original key
 * @tc.desc: 1. Feed a u100+<name> record whose install mark is not INSTALL_FINISH,
 *              so loading routes it through the exception-handling branch
 *           2. It is delivered exactly once, under the original u-KEY
 *           3. Nothing is delivered under the bare bundleName slot
 */
HWTEST_F(BmsUserIsolateStorageTest, TransformStrToInfo_ExceptionRecordSingleDelivery_1000,
    Function | SmallTest | Level0)
{
    auto storage = MakeStorage();
    ASSERT_NE(storage, nullptr);
    const std::string userKey = UserRecordKeyHelper::MakeUserRecordKey(ISOLATE_USER_ID, ISOLATE_BUNDLE_NAME);

    InnerBundleInfo info = MakeIsolateInfo(ISOLATE_BUNDLE_NAME, ISOLATE_USER_ID);
    // UNKNOWN_STATUS keeps the record on the exception path (not INSTALL_FINISH)
    // without matching any recovery branch in the handler, so the case observes
    // pure delivery-key behavior with no directory side effects.
    info.SetInstallMark(ISOLATE_BUNDLE_NAME, "", InstallExceptionStatus::UNKNOWN_STATUS);
    ASSERT_FALSE(info.ToString().empty());
    std::map<std::string, std::string> datas;
    datas[userKey] = info.ToString();
    std::map<std::string, InnerBundleInfo> infos;
    storage->TransformStrToInfo(datas, infos);
    EXPECT_EQ(infos.size(), 1u);
    EXPECT_EQ(infos.count(userKey), 1u);
    EXPECT_EQ(infos.count(ISOLATE_BUNDLE_NAME), 0u);
}

/**
 * @tc.number: SaveStorageBundleInfo_EmptyKeyRejected_1100
 * @tc.name: a record deriving an empty storage key is rejected by save and delete
 * @tc.desc: 1. A shared-shaped record with an empty bundleName derives the empty key
 *           2. An isolated-shaped record with an empty bundleName derives it too
 *              (the key builder refuses a non-bundleName name segment)
 *           3. Save/SaveWithCode/Delete all reject both shapes; no "" row exists
 */
HWTEST_F(BmsUserIsolateStorageTest, SaveStorageBundleInfo_EmptyKeyRejected_1100,
    Function | SmallTest | Level0)
{
    auto storage = MakeStorage();
    ASSERT_NE(storage, nullptr);

    InnerBundleInfo sharedEmpty = MakeIsolateInfo("", Constants::INVALID_USERID);
    InnerBundleInfo isolatedEmpty = MakeIsolateInfo("", ISOLATE_USER_ID);
    isolatedEmpty.SetRecordUserId(ISOLATE_USER_ID);
    // Both shapes must fail on the empty key, not on an empty serialized value.
    ASSERT_FALSE(sharedEmpty.ToString().empty());
    ASSERT_FALSE(isolatedEmpty.ToString().empty());

    EXPECT_FALSE(storage->SaveStorageBundleInfo(sharedEmpty));
    EXPECT_FALSE(storage->SaveStorageBundleInfo(isolatedEmpty));
    EXPECT_EQ(storage->SaveStorageBundleInfoWithCode(sharedEmpty), ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR);
    EXPECT_EQ(storage->SaveStorageBundleInfoWithCode(isolatedEmpty), ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR);
    EXPECT_FALSE(storage->DeleteStorageBundleInfo(sharedEmpty));
    EXPECT_FALSE(storage->DeleteStorageBundleInfo(isolatedEmpty));

    std::string value;
    EXPECT_FALSE(storage->rdbDataManager_->QueryData("", value));  // no "" row ever written
}
}  // namespace AppExecFwk
}  // namespace OHOS
