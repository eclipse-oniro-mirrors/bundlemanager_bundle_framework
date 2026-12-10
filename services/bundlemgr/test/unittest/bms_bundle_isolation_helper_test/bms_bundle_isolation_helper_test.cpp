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
#include <string>

#include "bundle_constants.h"
#include "bundle_service_constants.h"
#include "bundle_util.h"
#include "bundle_isolation_helper.h"
#include "install_param.h"
#include "parameters.h"
#include "user_record_key_helper.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace {
const std::string VALID_BUNDLE_NAME = "com.example.userisolate";
const std::string INVALID_BUNDLE_NAME_SHORT = "a.b.c";
const std::string INVALID_BUNDLE_NAME_LONG = std::string(129, 'a');
const std::string INVALID_BUNDLE_NAME_DIGIT_HEAD = "1com.example.userisolate";
const std::string INVALID_BUNDLE_NAME_SLASH = "com/example/userisolate";
const std::string INVALID_BUNDLE_NAME_PLUS = "com.example+userisolate";
const std::string DUAL_MODE_CLONE_KEY = "+clone-10000+com.example.userisolate";
const std::string CLONE_KEY = "+clone-1+com.example.userisolate";
const std::string USER_RECORD_KEY_100 = "u100+com.example.userisolate";
const std::string USER_RECORD_KEY_OVERFLOW = "u2147483648+com.example.userisolate";
const std::string EXPECTED_CODE_PATH_100 = "/data/app/el1/bundle/public/100/com.example.userisolate";
}  // namespace

class BmsBundleIsolationHelperTest : public testing::Test {
public:
    BmsBundleIsolationHelperTest();
    ~BmsBundleIsolationHelperTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

BmsBundleIsolationHelperTest::BmsBundleIsolationHelperTest()
{}

BmsBundleIsolationHelperTest::~BmsBundleIsolationHelperTest()
{}

void BmsBundleIsolationHelperTest::SetUpTestCase()
{}

void BmsBundleIsolationHelperTest::TearDownTestCase()
{}

void BmsBundleIsolationHelperTest::SetUp()
{
    // each case starts from a clean switch state: the parameter is absent and the
    // cache is re-armed (CACHE_UNSET), so the first call re-reads the (absent)
    // parameter and caches false - exactly the parameter-off default of a cold start
    BundleIsolationHelper::deviceIsolationCache_ = BundleIsolationHelper::CACHE_UNSET;
    OHOS::system::RemoveParameter(ServiceConstants::PARAM_BUNDLE_ISOLATION);
}

void BmsBundleIsolationHelperTest::TearDown()
{
    // leave a deterministic cached "off" for anything that runs later in this process
    BundleIsolationHelper::deviceIsolationCache_ = BundleIsolationHelper::CACHE_OFF;
    OHOS::system::RemoveParameter(ServiceConstants::PARAM_BUNDLE_ISOLATION);
}

/**
 * @tc.number: IsolationParamKeyConvention_0100
 * @tc.name: test the parameter and marker key string conventions
 * @tc.desc: 1. device switch key is const.bms.supportBundleIsolation ("const." prefix:
 *              build-time product-defined, read-only at runtime)
 *           2. install marker key is ohos.bms.param.bundleUserIsolate
 */
HWTEST_F(BmsBundleIsolationHelperTest, IsolationParamKeyConvention_0100, Function | SmallTest | Level0)
{
    EXPECT_STREQ(ServiceConstants::PARAM_BUNDLE_ISOLATION, "const.bms.supportBundleIsolation");
    EXPECT_STREQ(InstallParam::USER_ISOLATE_INSTALL_KEY, "ohos.bms.param.bundleUserIsolate");
}

/**
 * @tc.number: IsBundleIsolationEnabled_0100
 * @tc.name: test IsBundleIsolationEnabled with parameter absent
 * @tc.desc: 1. the cache is re-armed (SetUp), so the first call reads the missing switch
 *              parameter and caches false (isolation not supported)
 *           2. a second call serves the cached answer - same result, no parameter read
 */
HWTEST_F(BmsBundleIsolationHelperTest, IsBundleIsolationEnabled_0100, Function | SmallTest | Level0)
{
    EXPECT_FALSE(BundleIsolationHelper::IsBundleIsolationEnabled());
    EXPECT_FALSE(BundleIsolationHelper::IsBundleIsolationEnabled());
}

/**
 * @tc.number: IsBundleIsolationEnabled_0200
 * @tc.name: test IsBundleIsolationEnabled with parameter set to true
 * @tc.desc: 1. with the cache re-armed (SetUp), a "true" switch parameter is snapshot
 *              on the first call and enables the capability gate
 */
HWTEST_F(BmsBundleIsolationHelperTest, IsBundleIsolationEnabled_0200, Function | SmallTest | Level0)
{
    EXPECT_TRUE(OHOS::system::SetParameter(ServiceConstants::PARAM_BUNDLE_ISOLATION, "true"));
    EXPECT_TRUE(BundleIsolationHelper::IsBundleIsolationEnabled());
}

/**
 * @tc.number: IsBundleIsolationEnabled_0300
 * @tc.name: test IsBundleIsolationEnabled with non-true parameter values
 * @tc.desc: 1. "false" disables the gate
 *           2. values other than the exact string "true" never enable the gate
 *           3. each probe re-arms the cache so the value is read fresh from the parameter
 */
HWTEST_F(BmsBundleIsolationHelperTest, IsBundleIsolationEnabled_0300, Function | SmallTest | Level0)
{
    OHOS::system::SetParameter(ServiceConstants::PARAM_BUNDLE_ISOLATION, "false");
    EXPECT_FALSE(BundleIsolationHelper::IsBundleIsolationEnabled());
    BundleIsolationHelper::deviceIsolationCache_ = BundleIsolationHelper::CACHE_UNSET;
    OHOS::system::SetParameter(ServiceConstants::PARAM_BUNDLE_ISOLATION, "1");
    EXPECT_FALSE(BundleIsolationHelper::IsBundleIsolationEnabled());
    BundleIsolationHelper::deviceIsolationCache_ = BundleIsolationHelper::CACHE_UNSET;
    OHOS::system::SetParameter(ServiceConstants::PARAM_BUNDLE_ISOLATION, "TRUE");
    EXPECT_FALSE(BundleIsolationHelper::IsBundleIsolationEnabled());
}

/**
 * @tc.number: IsBundleIsolationEnabled_0400
 * @tc.name: test the first-call cache semantics of IsBundleIsolationEnabled
 * @tc.desc: 1. the first call snapshots the parameter value into the cache
 *           2. a later parameter change never reaches the cached answer
 *           3. writing the cache member directly overrides the answer (the test path,
 *              no system parameter involved)
 *           4. restoring CACHE_UNSET re-arms the one-shot parameter read
 */
HWTEST_F(BmsBundleIsolationHelperTest, IsBundleIsolationEnabled_0400, Function | SmallTest | Level0)
{
    // 1. first call snapshots "true"
    EXPECT_TRUE(OHOS::system::SetParameter(ServiceConstants::PARAM_BUNDLE_ISOLATION, "true"));
    EXPECT_TRUE(BundleIsolationHelper::IsBundleIsolationEnabled());
    // 2. the parameter flips after the first call - the cache keeps its snapshot
    OHOS::system::SetParameter(ServiceConstants::PARAM_BUNDLE_ISOLATION, "false");
    EXPECT_TRUE(BundleIsolationHelper::IsBundleIsolationEnabled());
    // 3. direct member writes override the cache without touching any parameter
    OHOS::system::RemoveParameter(ServiceConstants::PARAM_BUNDLE_ISOLATION);
    BundleIsolationHelper::deviceIsolationCache_ = BundleIsolationHelper::CACHE_OFF;
    EXPECT_FALSE(BundleIsolationHelper::IsBundleIsolationEnabled());
    BundleIsolationHelper::deviceIsolationCache_ = BundleIsolationHelper::CACHE_ON;
    EXPECT_TRUE(BundleIsolationHelper::IsBundleIsolationEnabled());
    // 4. CACHE_UNSET re-arms the first-call read: the absent parameter caches false
    BundleIsolationHelper::deviceIsolationCache_ = BundleIsolationHelper::CACHE_UNSET;
    EXPECT_FALSE(BundleIsolationHelper::IsBundleIsolationEnabled());
    EXPECT_FALSE(BundleIsolationHelper::IsBundleIsolationEnabled());
}

/**
 * @tc.number: IsBundleIsolationInstall_0100
 * @tc.name: test IsUserIsolateInstall with marker present and value true
 * @tc.desc: 1. parameters[USER_ISOLATE_INSTALL_KEY] == "true" turns the intent marker on
 */
HWTEST_F(BmsBundleIsolationHelperTest, IsBundleIsolationInstall_0100, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.parameters[InstallParam::USER_ISOLATE_INSTALL_KEY] = "true";
    EXPECT_TRUE(installParam.IsUserIsolateInstall());
}

/**
 * @tc.number: IsBundleIsolationInstall_0200
 * @tc.name: test IsUserIsolateInstall with marker absent
 * @tc.desc: 1. a request without the marker key never expresses the isolate intent
 */
HWTEST_F(BmsBundleIsolationHelperTest, IsBundleIsolationInstall_0200, Function | SmallTest | Level0)
{
    InstallParam installParam;
    EXPECT_FALSE(installParam.IsUserIsolateInstall());
}

/**
 * @tc.number: IsBundleIsolationInstall_0300
 * @tc.name: test IsUserIsolateInstall with non-true values and unrelated keys
 * @tc.desc: 1. marker values other than the exact string "true" never turn it on
 *           2. other keys with value "true" never turn the marker on
 */
HWTEST_F(BmsBundleIsolationHelperTest, IsBundleIsolationInstall_0300, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.parameters[InstallParam::USER_ISOLATE_INSTALL_KEY] = "false";
    EXPECT_FALSE(installParam.IsUserIsolateInstall());
    installParam.parameters[InstallParam::USER_ISOLATE_INSTALL_KEY] = "TRUE";
    EXPECT_FALSE(installParam.IsUserIsolateInstall());
    installParam.parameters[InstallParam::USER_ISOLATE_INSTALL_KEY] = "1";
    EXPECT_FALSE(installParam.IsUserIsolateInstall());
    installParam.parameters.clear();
    installParam.parameters[InstallParam::RENAME_INSTALL_KEY] = "true";
    EXPECT_FALSE(installParam.IsUserIsolateInstall());
}

/**
 * @tc.number: IsIsolationEffective_0100
 * @tc.name: test IsIsolationEffective with both gates satisfied
 * @tc.desc: 1. device switch on (cache member written directly) AND request marker on:
 *              isolation takes effect
 */
HWTEST_F(BmsBundleIsolationHelperTest, IsIsolationEffective_0100, Function | SmallTest | Level0)
{
    BundleIsolationHelper::deviceIsolationCache_ = BundleIsolationHelper::CACHE_ON;
    InstallParam installParam;
    installParam.parameters[InstallParam::USER_ISOLATE_INSTALL_KEY] = "true";
    EXPECT_TRUE(BundleIsolationHelper::IsIsolationEffective(installParam));
}

/**
 * @tc.number: IsIsolationEffective_0200
 * @tc.name: test IsIsolationEffective with device gate on but marker off
 * @tc.desc: 1. device switch on (cache member written directly) AND marker absent:
 *              isolation does not take effect
 */
HWTEST_F(BmsBundleIsolationHelperTest, IsIsolationEffective_0200, Function | SmallTest | Level0)
{
    BundleIsolationHelper::deviceIsolationCache_ = BundleIsolationHelper::CACHE_ON;
    InstallParam installParam;
    EXPECT_FALSE(BundleIsolationHelper::IsIsolationEffective(installParam));
}

/**
 * @tc.number: IsIsolationEffective_0300
 * @tc.name: test IsIsolationEffective with device gate off but marker on
 * @tc.desc: 1. device switch off (cache member written directly) AND marker on:
 *              isolation does not take effect
 */
HWTEST_F(BmsBundleIsolationHelperTest, IsIsolationEffective_0300, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.parameters[InstallParam::USER_ISOLATE_INSTALL_KEY] = "true";
    // cached switch off
    BundleIsolationHelper::deviceIsolationCache_ = BundleIsolationHelper::CACHE_OFF;
    EXPECT_FALSE(BundleIsolationHelper::IsIsolationEffective(installParam));
}

/**
 * @tc.number: IsIsolationEffective_0400
 * @tc.name: test IsIsolationEffective with both gates off
 * @tc.desc: 1. device switch off (cache member written directly) AND marker absent:
 *              isolation does not take effect
 */
HWTEST_F(BmsBundleIsolationHelperTest, IsIsolationEffective_0400, Function | SmallTest | Level0)
{
    BundleIsolationHelper::deviceIsolationCache_ = BundleIsolationHelper::CACHE_OFF;
    InstallParam installParam;
    EXPECT_FALSE(BundleIsolationHelper::IsIsolationEffective(installParam));
}

/**
 * @tc.number: IsIsolationEffective_0500
 * @tc.name: the raw-input overload combines capability and intent only
 * @tc.desc: 1. the raw-bool form (consumed by EvaluateIsolateInstallGate's truth
 *              table) is effective only when both inputs hold
 *           2. locks the single source of the combination semantics shared with
 *              the InstallParam overload above
 */
HWTEST_F(BmsBundleIsolationHelperTest, IsIsolationEffective_0500, Function | SmallTest | Level0)
{
    EXPECT_TRUE(BundleIsolationHelper::IsIsolationEffective(true, true));
    EXPECT_FALSE(BundleIsolationHelper::IsIsolationEffective(true, false));
    EXPECT_FALSE(BundleIsolationHelper::IsIsolationEffective(false, true));
    EXPECT_FALSE(BundleIsolationHelper::IsIsolationEffective(false, false));
}

/**
 * @tc.number: MakeUserRecordKey_0100
 * @tc.name: test MakeUserRecordKey with valid inputs
 * @tc.desc: 1. key layout is "u" + decimal userId + "+" + bundleName
 *           2. user 100 builds the canonical key
 *           3. 0-user exemption (FR-24): DEFAULT_USERID(0) is outside the isolate
 *              domain - the key is unbuildable (empty return), never "u0+name"
 */
HWTEST_F(BmsBundleIsolationHelperTest, MakeUserRecordKey_0100, Function | SmallTest | Level0)
{
    EXPECT_EQ(UserRecordKeyHelper::MakeUserRecordKey(100, VALID_BUNDLE_NAME), USER_RECORD_KEY_100);
    // 0-user exemption (FR-24, design 2.2(2)): the 0 user always keeps the shared
    // layout (one copy, no userId segment) - the isolate key is never buildable.
    EXPECT_EQ(UserRecordKeyHelper::MakeUserRecordKey(Constants::DEFAULT_USERID, VALID_BUNDLE_NAME), "");
}

/**
 * @tc.number: MakeUserRecordKey_0200
 * @tc.name: test MakeUserRecordKey with non-positive userId
 * @tc.desc: 1. negative userId (incl. Constants::INVALID_USERID) never builds a key
 *           2. DEFAULT_USERID(0) never builds a key (FR-24: the 0 user never isolates)
 */
HWTEST_F(BmsBundleIsolationHelperTest, MakeUserRecordKey_0200, Function | SmallTest | Level0)
{
    EXPECT_EQ(UserRecordKeyHelper::MakeUserRecordKey(Constants::INVALID_USERID, VALID_BUNDLE_NAME), "");
    EXPECT_EQ(UserRecordKeyHelper::MakeUserRecordKey(-1, VALID_BUNDLE_NAME), "");
    EXPECT_EQ(UserRecordKeyHelper::MakeUserRecordKey(0, VALID_BUNDLE_NAME), "");
}

/**
 * @tc.number: MakeUserRecordKey_0300
 * @tc.name: test MakeUserRecordKey with invalid bundleName inputs
 * @tc.desc: 1. illegal names (empty/short/long/digit-head/slash/plus) never build a key
 *           2. a key-shaped string or dual-mode effective name is never a legal name
 *              (anti-collision: prefixed keys and bundleNames occupy disjoint spaces)
 */
HWTEST_F(BmsBundleIsolationHelperTest, MakeUserRecordKey_0300, Function | SmallTest | Level0)
{
    EXPECT_EQ(UserRecordKeyHelper::MakeUserRecordKey(100, ""), "");
    EXPECT_EQ(UserRecordKeyHelper::MakeUserRecordKey(100, INVALID_BUNDLE_NAME_SHORT), "");
    EXPECT_EQ(UserRecordKeyHelper::MakeUserRecordKey(100, INVALID_BUNDLE_NAME_LONG), "");
    EXPECT_EQ(UserRecordKeyHelper::MakeUserRecordKey(100, INVALID_BUNDLE_NAME_DIGIT_HEAD), "");
    EXPECT_EQ(UserRecordKeyHelper::MakeUserRecordKey(100, INVALID_BUNDLE_NAME_SLASH), "");
    EXPECT_EQ(UserRecordKeyHelper::MakeUserRecordKey(100, INVALID_BUNDLE_NAME_PLUS), "");
    // key-shaped string "u100+X" is never a legal bundleName: '+' is outside the charset
    EXPECT_EQ(UserRecordKeyHelper::MakeUserRecordKey(100, USER_RECORD_KEY_100), "");
    // dual-mode effective names stay in the shared layer and never build user-record keys
    EXPECT_EQ(UserRecordKeyHelper::MakeUserRecordKey(100, DUAL_MODE_CLONE_KEY), "");
}

/**
 * @tc.number: ParseUserRecordKey_0100
 * @tc.name: test ParseUserRecordKey with well-formed keys
 * @tc.desc: 1. "u100+name" parses back to (100, name)
 *           2. Make -> Parse roundtrip is lossless
 *           3. int32 max userId is accepted
 *           4. 0-user fail-safe (FR-24): "u0+name" still parses - the read side
 *              stays lenient so the row is classified as a user-record row (the
 *              loader's containment guard then skips it), not misread as a bare
 *              shared name
 */
HWTEST_F(BmsBundleIsolationHelperTest, ParseUserRecordKey_0100, Function | SmallTest | Level0)
{
    int32_t userId = -1;
    std::string bundleName;
    EXPECT_TRUE(UserRecordKeyHelper::ParseUserRecordKey(USER_RECORD_KEY_100, userId, bundleName));
    EXPECT_EQ(userId, 100);
    EXPECT_EQ(bundleName, VALID_BUNDLE_NAME);

    EXPECT_TRUE(UserRecordKeyHelper::ParseUserRecordKey(
        UserRecordKeyHelper::MakeUserRecordKey(101, VALID_BUNDLE_NAME), userId, bundleName));
    EXPECT_EQ(userId, 101);
    EXPECT_EQ(bundleName, VALID_BUNDLE_NAME);

    EXPECT_TRUE(UserRecordKeyHelper::ParseUserRecordKey(
        UserRecordKeyHelper::MakeUserRecordKey(2147483647, VALID_BUNDLE_NAME), userId, bundleName));
    EXPECT_EQ(userId, 2147483647);

    // 0-user fail-safe (FR-24, design 2.2(2) two-level posture): the read side
    // stays lenient - a "u0+name" row (uncreatable in production after the
    // Make-side foolproof, possible only as corrupt/historical data) still parses
    // so the row is classified as a user-record row (the loader's containment
    // guard then skips it) instead of being misclassified as a bare shared name.
    EXPECT_TRUE(UserRecordKeyHelper::ParseUserRecordKey("u0+com.example.userisolate", userId, bundleName));
    EXPECT_EQ(userId, 0);
    EXPECT_EQ(bundleName, VALID_BUNDLE_NAME);
}

/**
 * @tc.number: ParseUserRecordKey_0200
 * @tc.name: test ParseUserRecordKey with malformed keys
 * @tc.desc: 1. wrong prefix, empty digits, missing separator, int32 overflow,
 *              and illegal name segments all fail validation
 */
HWTEST_F(BmsBundleIsolationHelperTest, ParseUserRecordKey_0200, Function | SmallTest | Level0)
{
    int32_t userId = -1;
    std::string bundleName;
    EXPECT_FALSE(UserRecordKeyHelper::ParseUserRecordKey("100+com.example.userisolate", userId, bundleName));
    EXPECT_FALSE(UserRecordKeyHelper::ParseUserRecordKey("x100+com.example.userisolate", userId, bundleName));
    EXPECT_FALSE(UserRecordKeyHelper::ParseUserRecordKey("u+com.example.userisolate", userId, bundleName));
    EXPECT_FALSE(UserRecordKeyHelper::ParseUserRecordKey("u100com.example.userisolate", userId, bundleName));
    EXPECT_FALSE(UserRecordKeyHelper::ParseUserRecordKey(USER_RECORD_KEY_OVERFLOW, userId, bundleName));
    EXPECT_FALSE(UserRecordKeyHelper::ParseUserRecordKey("u100+", userId, bundleName));
    EXPECT_FALSE(UserRecordKeyHelper::ParseUserRecordKey("u100+X", userId, bundleName));
    EXPECT_FALSE(UserRecordKeyHelper::ParseUserRecordKey("u100+1abc123", userId, bundleName));
    EXPECT_FALSE(UserRecordKeyHelper::ParseUserRecordKey("u100+abc+def123", userId, bundleName));
}

/**
 * @tc.number: ParseUserRecordKey_0300
 * @tc.name: test ParseUserRecordKey with non-user-record keys and output contract
 * @tc.desc: 1. plain names, dual-mode keys and empty input are rejected
 *           2. outputs keep their previous values on failure
 */
HWTEST_F(BmsBundleIsolationHelperTest, ParseUserRecordKey_0300, Function | SmallTest | Level0)
{
    int32_t userId = 7;
    std::string bundleName = "untouched";
    EXPECT_FALSE(UserRecordKeyHelper::ParseUserRecordKey(VALID_BUNDLE_NAME, userId, bundleName));
    EXPECT_FALSE(UserRecordKeyHelper::ParseUserRecordKey(DUAL_MODE_CLONE_KEY, userId, bundleName));
    EXPECT_FALSE(UserRecordKeyHelper::ParseUserRecordKey("", userId, bundleName));
    EXPECT_EQ(userId, 7);
    EXPECT_EQ(bundleName, "untouched");
}

/**
 * @tc.number: IsUserRecordKey_0100
 * @tc.name: test IsUserRecordKey with prefix-shaped keys
 * @tc.desc: 1. "u" + digits + "+" shape is recognized for any valid and dirty segments:
 *              full segment validation belongs to ParseUserRecordKey
 */
HWTEST_F(BmsBundleIsolationHelperTest, IsUserRecordKey_0100, Function | SmallTest | Level0)
{
    EXPECT_TRUE(UserRecordKeyHelper::IsUserRecordKey(USER_RECORD_KEY_100));
    // 0-user fail-safe (FR-24): the shape check stays lenient for "u0+name" so a
    // corrupt/historical row is still classified as a user-record row; the
    // loader's containment guard then skips it (read side).
    EXPECT_TRUE(UserRecordKeyHelper::IsUserRecordKey("u0+com.example.userisolate"));
    // shape check only: dirty name segment and overflowing digits still match the shape
    EXPECT_TRUE(UserRecordKeyHelper::IsUserRecordKey("u100+X"));
    EXPECT_TRUE(UserRecordKeyHelper::IsUserRecordKey(USER_RECORD_KEY_OVERFLOW));
}

/**
 * @tc.number: IsUserRecordKey_0200
 * @tc.name: test IsUserRecordKey with non-user-record keys
 * @tc.desc: 1. plain bundleNames, dual-mode/clone prefixed keys (first-char mutual
 *              exclusion), empty digits, missing separator and empty input are rejected
 */
HWTEST_F(BmsBundleIsolationHelperTest, IsUserRecordKey_0200, Function | SmallTest | Level0)
{
    EXPECT_FALSE(UserRecordKeyHelper::IsUserRecordKey(VALID_BUNDLE_NAME));
    EXPECT_FALSE(UserRecordKeyHelper::IsUserRecordKey(DUAL_MODE_CLONE_KEY));
    EXPECT_FALSE(UserRecordKeyHelper::IsUserRecordKey(CLONE_KEY));
    EXPECT_FALSE(UserRecordKeyHelper::IsUserRecordKey("u+com.example.userisolate"));
    EXPECT_FALSE(UserRecordKeyHelper::IsUserRecordKey("u100"));
    EXPECT_FALSE(UserRecordKeyHelper::IsUserRecordKey("100+com.example.userisolate"));
    EXPECT_FALSE(UserRecordKeyHelper::IsUserRecordKey(""));
}

/**
 * @tc.number: IsLegacyRecordKey_0100
 * @tc.name: test IsLegacyRecordKey classification
 * @tc.desc: 1. a plain bundleName is a legacy shared-layer key
 *           2. user-record keys and dual-mode keys are not legacy keys
 */
HWTEST_F(BmsBundleIsolationHelperTest, IsLegacyRecordKey_0100, Function | SmallTest | Level0)
{
    EXPECT_TRUE(UserRecordKeyHelper::IsLegacyRecordKey(VALID_BUNDLE_NAME));
    EXPECT_FALSE(UserRecordKeyHelper::IsLegacyRecordKey(USER_RECORD_KEY_100));
    EXPECT_FALSE(UserRecordKeyHelper::IsLegacyRecordKey(DUAL_MODE_CLONE_KEY));
}

/**
 * @tc.number: GetUserBundleCodePath_0100
 * @tc.name: test GetUserBundleCodePath layout
 * @tc.desc: 1. path layout is /data/app/el1/bundle/public/<userId>/<bundleName>
 *           2. the path is built on the shared Constants::BUNDLE_CODE_DIR root
 *           3. 0-user exemption (FR-24): DEFAULT_USERID(0) keeps the shared layout -
 *              the isolate path is unbuildable (empty return), never "public/0/<name>"
 */
HWTEST_F(BmsBundleIsolationHelperTest, GetUserBundleCodePath_0100, Function | SmallTest | Level0)
{
    EXPECT_EQ(BundleUtil::GetUserBundleCodePath(100, VALID_BUNDLE_NAME), EXPECTED_CODE_PATH_100);
    // 0-user exemption (FR-24, design 2.2(3)): the 0 user has one shared copy with
    // no userId segment - the isolate layout is never buildable for it.
    EXPECT_EQ(BundleUtil::GetUserBundleCodePath(Constants::DEFAULT_USERID, VALID_BUNDLE_NAME), "");
    EXPECT_EQ(BundleUtil::GetUserBundleCodePath(100, VALID_BUNDLE_NAME),
        std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + "100" +
            ServiceConstants::PATH_SEPARATOR + VALID_BUNDLE_NAME);
}

/**
 * @tc.number: GetUserBundleCodePath_0200
 * @tc.name: test GetUserBundleCodePath with invalid segments
 * @tc.desc: 1. negative userId (incl. Constants::INVALID_USERID), DEFAULT_USERID(0)
 *              (FR-24), empty, ".", ".." and separator-containing names never build a path
 */
HWTEST_F(BmsBundleIsolationHelperTest, GetUserBundleCodePath_0200, Function | SmallTest | Level0)
{
    EXPECT_EQ(BundleUtil::GetUserBundleCodePath(Constants::INVALID_USERID, VALID_BUNDLE_NAME), "");
    EXPECT_EQ(BundleUtil::GetUserBundleCodePath(-1, VALID_BUNDLE_NAME), "");
    // 0-user exemption (FR-24): DEFAULT_USERID never builds an isolate path
    EXPECT_EQ(BundleUtil::GetUserBundleCodePath(0, VALID_BUNDLE_NAME), "");
    EXPECT_EQ(BundleUtil::GetUserBundleCodePath(100, ""), "");
    EXPECT_EQ(BundleUtil::GetUserBundleCodePath(100, "."), "");
    EXPECT_EQ(BundleUtil::GetUserBundleCodePath(100, ".."), "");
    EXPECT_EQ(BundleUtil::GetUserBundleCodePath(100, INVALID_BUNDLE_NAME_SLASH), "");
}

}  // namespace OHOS
