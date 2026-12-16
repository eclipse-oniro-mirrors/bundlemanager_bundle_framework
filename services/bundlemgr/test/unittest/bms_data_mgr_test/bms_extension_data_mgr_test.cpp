/*
 * Copyright (c) 2023-2026 Huawei Device Co., Ltd.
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

#include <tuple>
#define private public

#include <fstream>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "ability_manager_helper.h"
#include "app_log_wrapper.h"
#include "appexecfwk_errors.h"
#include "bms_extension_test_env.h"
#include "bundle_data_storage_interface.h"
#include "bundle_data_mgr.h"
#include "bundle_option.h"
#include "bms_extension_data_mgr.h"
#include "bms_extension_profile.h"
#include "bundle_mgr_service.h"
#include "bundle_mgr_ext_register.h"
#include "code_protect_bundle_info.h"
#include "json_constants.h"
#include "json_serializer.h"
#include "parcel.h"
#include "abs_rdb_predicates.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;
using OHOS::Parcel;
using OHOS::AAFwk::Want;

namespace OHOS {
namespace {
const int32_t USERID = 100;
const int32_t TEST_UID = 20065535;
const int32_t TEST_NUMBER_ONE = 1;
constexpr int32_t REMOTE_RESULT = 8585601;
const uint32_t API_VERSION_BASE = 1000;
const uint32_t SDK_VERSION = 10;
const uint32_t COMPATIBLE_VERSION = 11;
const std::string BMS_EXTENSION_PATH = "/system/etc/app/bms-extensions.json";
const std::string BMS_DATA_PATH = "data/data";
const std::string BUNDLE_EXT_NAME = "bundleExtName";
const std::string TEST_BUNDLE_NAME = "testBundleName";
const std::string TEST_EXTENSION_NAME = "testExtensionName";
const nlohmann::json EXTENSIONS_JSON_1 = R"(
{
    "bms-extensions": {
        "bundle-mgr": {
            "extension-name": "BundleMgrExt",
            "libpath":"system/lib/libappexecfwk_test.z.so",
            "lib64path":"system/lib64/libappexecfwk_test.z.so"
        }
    }
}
)"_json;
const nlohmann::json EXTENSIONS_JSON_3 = R"(
{
    "no_extensions": {
        "bundle-mgr": {
            "extension-name": "BundleMgrExt",
            "libpath":"system/lib/libappexecfwk_test.z.so",
            "lib64path":"system/lib64/libappexecfwk_test.z.so"
        }
    }
}
)"_json;
const nlohmann::json EXTENSIONS_JSON_4 = R"(
{
    "bms-extensions": "bms-extensions"
}
)"_json;
const nlohmann::json EXTENSIONS_JSON_5 = R"(
{
    "bms-extensions": {
        "bundle-mgr": "bundle-mgr"
    }
}
)"_json;
enum {
    ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM = 8585217,
    ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED = 8585218,
    ERR_BUNDLE_MANAGER_EXTENSION_PARCEL_FAILED = 8585219,
    ERR_BUNDLE_MANAGER_EXTENSION_SHORTCUT_DELETE_FAIL = 8585415,
    ERR_BUNDLE_MANAGER_EXTENSION_SHORTCUT_UPDATE_FAIL = 8585416,
    ERR_BUNDLE_MANAGER_EXTENSION_BUNDLE_NOT_EXIST = 8585601,
    ERR_BUNDLE_MANAGER_EXTENSION_QUERY_EMPTY = 8585602,
    ERR_BUNDLE_MANAGER_EXTENSION_INVALID_USER_ID = 8585605,
    ERR_BUNDLE_MANAGER_EXTENSION_SHORTCUT_NOT_EXIST = 8585612,
};
constexpr int32_t MAX_USERID_LIMIT = 1000;
}  // namespace

class BmsExtensionDataMgrTest : public testing::Test {
public:
    BmsExtensionDataMgrTest();
    ~BmsExtensionDataMgrTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
    const std::shared_ptr<BundleDataMgr> GetDataMgr() const;
    bool CheckBmsExtensionProfile();
private:
    std::shared_ptr<BundleDataMgr> dataMgr_ = std::make_shared<BundleDataMgr>();
    std::ostringstream pathStream_;
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
};

class BundleMgrExtTest : public BundleMgrExt {
public:
    bool CheckApiInfo(const BundleInfo& bundleInfo) override;
    bool IsRdDevice() override;
    void CheckBundleNameAndStratAbility(const std::string& bundleName, const std::string& appIdentifier) override;
    bool CheckBundleNameAndStratAbilityTest(const std::string& bundleName, const std::string& appIdentifier);
    bool BmsCheckBundleNameAndStratAbilityTest(const std::string& bundleName, const std::string& appIdentifier);
    std::string GetCompatibleDeviceType(const std::string& bundleName) override;
    ErrCode BatchGetCompatibleDeviceType(
        const std::vector<std::string> &bundleNames, std::vector<BundleCompatibleDeviceType> &compatibleDeviceTypes);
    bool IsTargetApp(const std::string &bundleName, const std::string &appIdentifier) override;
    bool IsTargetAppTest(const std::string &bundleName, const std::string &appIdentifier);
    bool BmsIsTargetAppTest(const std::string& bundleName, const std::string& appIdentifier);
    ErrCode GetShortcutInfos(const std::string &bundleName, int32_t userId,
        std::vector<ShortcutInfo> &shortcutInfos) override;
    ErrCode GetAllDesktopShortcutInfos(int32_t userId, std::vector<ShortcutInfo> &shortcutInfos) override;
    ErrCode AddDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId) override;
    ErrCode DeleteDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId) override;
};

class DefaultImplBundleMgrExt : public BundleMgrExt {
public:
    bool CheckApiInfo(const BundleInfo& bundleInfo) override
    {
        return true;
    }
};

std::shared_ptr<BundleMgrService> BmsExtensionDataMgrTest::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();

BmsExtensionDataMgrTest::BmsExtensionDataMgrTest()
{}

BmsExtensionDataMgrTest::~BmsExtensionDataMgrTest()
{}

void BmsExtensionDataMgrTest::SetUpTestCase()
{}

void BmsExtensionDataMgrTest::TearDownTestCase()
{
    bundleMgrService_->OnStop();
}

void BmsExtensionDataMgrTest::SetUp()
{}

void BmsExtensionDataMgrTest::TearDown()
{
    pathStream_.clear();
}

const std::shared_ptr<BundleDataMgr> BmsExtensionDataMgrTest::GetDataMgr() const
{
    return dataMgr_;
}

bool BundleMgrExtTest::CheckApiInfo(const BundleInfo& bundleInfo)
{
    return true;
}

bool BundleMgrExtTest::IsRdDevice()
{
    return true;
}

void BundleMgrExtTest::CheckBundleNameAndStratAbility(const std::string& bundleName, const std::string& appIdentifier)
{
    return;
}

bool BundleMgrExtTest::CheckBundleNameAndStratAbilityTest(
    const std::string& bundleName, const std::string& appIdentifier)
{
    if (bundleName == "bundleNameTest" && appIdentifier == "appIdentifierTest") {
        CheckBundleNameAndStratAbility(bundleName, appIdentifier);
        return true;
    }
    return false;
}

bool BundleMgrExtTest::BmsCheckBundleNameAndStratAbilityTest(
    const std::string& bundleName, const std::string& appIdentifier)
{
    if (bundleName == "bundleNameTest" && appIdentifier == "appIdentifierTest") {
        BmsExtensionDataMgr bmsExtensionDataMgrTest;
        bmsExtensionDataMgrTest.CheckBundleNameAndStratAbility(bundleName, appIdentifier);
        return true;
    }
    return false;
}

bool BundleMgrExtTest::IsTargetApp(
    const std::string& bundleName, const std::string& appIdentifier)
{
    return false;
}

bool BundleMgrExtTest::IsTargetAppTest(
    const std::string& bundleName, const std::string& appIdentifier)
{
    if (bundleName == "bundleNameTest" && appIdentifier == "appIdentifierTest") {
        IsTargetApp(bundleName, appIdentifier);
        return true;
    }
    return false;
}

bool BundleMgrExtTest::BmsIsTargetAppTest(const std::string& bundleName, const std::string& appIdentifier)
{
    if (bundleName == "bundleNameTest" && appIdentifier == "appIdentifierTest") {
        BmsExtensionDataMgr bmsExtensionDataMgrTest;
        bmsExtensionDataMgrTest.IsTargetApp(bundleName, appIdentifier);
        return true;
    }
    return false;
}

std::string BundleMgrExtTest::GetCompatibleDeviceType(const std::string& bundleName)
{
    std::string typeName = "";
    if (bundleName == "bundleNameTest") {
        typeName = "GetCompatibleDeviceTypetest";
    }
    return typeName;
}

ErrCode BundleMgrExtTest::BatchGetCompatibleDeviceType(
    const std::vector<std::string> &bundleNames, std::vector<BundleCompatibleDeviceType> &compatibleDeviceTypes)
{
    return ERR_OK;
}

ErrCode BundleMgrExtTest::GetShortcutInfos(const std::string &bundleName, int32_t userId,
    std::vector<ShortcutInfo> &shortcutInfos)
{
    if (bundleName.empty()) {
        return ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM;
    }
    if (bundleName == "com.test.permission.denied") {
        return ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED;
    }
    if (userId < 0 || userId > MAX_USERID_LIMIT) {
        return ERR_BUNDLE_MANAGER_EXTENSION_INVALID_USER_ID;
    }
    ShortcutInfo info;
    info.bundleName = bundleName;
    shortcutInfos.emplace_back(info);
    return ERR_OK;
}

ErrCode BundleMgrExtTest::GetAllDesktopShortcutInfos(int32_t userId, std::vector<ShortcutInfo> &shortcutInfos)
{
    if (userId < 0 || userId > MAX_USERID_LIMIT) {
        return ERR_BUNDLE_MANAGER_EXTENSION_INVALID_USER_ID;
    }
    ShortcutInfo info;
    info.bundleName = "test.bundle";
    shortcutInfos.emplace_back(info);
    return ERR_OK;
}

ErrCode BundleMgrExtTest::AddDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId)
{
    if (shortcutInfo.bundleName.empty()) {
        return ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM;
    }
    if (userId < 0 || userId > MAX_USERID_LIMIT) {
        return ERR_BUNDLE_MANAGER_EXTENSION_INVALID_USER_ID;
    }
    return ERR_OK;
}

ErrCode BundleMgrExtTest::DeleteDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId)
{
    if (shortcutInfo.bundleName.empty()) {
        return ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM;
    }
    if (userId < 0 || userId > MAX_USERID_LIMIT) {
        return ERR_BUNDLE_MANAGER_EXTENSION_INVALID_USER_ID;
    }
    return ERR_OK;
}

bool BmsExtensionDataMgrTest::CheckBmsExtensionProfile()
{
    BmsExtensionProfile bmsExtensionProfile;
    BmsExtension bmsExtension;
    auto res = bmsExtensionProfile.ParseBmsExtension(BMS_EXTENSION_PATH, bmsExtension);
    if (res != ERR_OK) {
        return false;
    }
    return true;
}

/**
 * @tc.number: BmsExtensionDataMgr_0001
 * @tc.name: CheckApiInfo
 * @tc.desc: CheckApiInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    BundleInfo bundleInfo;
    bundleInfo.compatibleVersion = COMPATIBLE_VERSION;
    bool res = bmsExtensionDataMgr.CheckApiInfo(bundleInfo, std::make_tuple(10, 0, 0));
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, true);
    } else {
        EXPECT_EQ(res, false);
    }
}

/**
 * @tc.number: BmsExtensionDataMgr_0002
 * @tc.name: CheckApiInfo
 * @tc.desc: CheckApiInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0002, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    bool res = bmsExtensionDataMgr.OpenHandler();
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, true);
    } else {
        EXPECT_EQ(res, false);
    }
}

/**
 * @tc.number: BmsExtensionDataMgr_0004
 * @tc.name: QueryAbilityInfosWithFlag
 * @tc.desc: QueryAbilityInfosWithFlag
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0004, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    Want want;
    int32_t userId = 0;
    std::vector<AbilityInfo> abilityInfos;
    ErrCode res = bmsExtensionDataMgr.QueryAbilityInfos(want, userId, abilityInfos);
    #ifdef USE_EXTENSION_DATA
    EXPECT_NE(res, ERR_OK);
    #else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
    #endif
}

/**
 * @tc.number: BmsExtensionDataMgr_0005
 * @tc.name: QueryAbilityInfosWithFlag
 * @tc.desc: QueryAbilityInfosWithFlag
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0005, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    Want want;
    int32_t flags = 0;
    int32_t userId = 0;
    std::vector<AbilityInfo> abilityInfos;
    ErrCode res = bmsExtensionDataMgr.QueryAbilityInfosWithFlag(want, flags, userId, abilityInfos);
    #ifdef USE_EXTENSION_DATA
    EXPECT_NE(res, ERR_OK);
    #else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
    #endif
}

/**
 * @tc.number: BmsExtensionDataMgr_0006
 * @tc.name: GetBundleInfos
 * @tc.desc: GetBundleInfos
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0006, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    int32_t flags = 0;
    int32_t userId = 0;
    std::vector<BundleInfo> bundleInfos;
    ErrCode res = bmsExtensionDataMgr.GetBundleInfos(flags, bundleInfos, userId);
    #ifdef USE_EXTENSION_DATA
    EXPECT_NE(res, ERR_OK);
    #else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
    #endif
}

/**
 * @tc.number: BmsExtensionDataMgr_0007
 * @tc.name: GetBundleInfo
 * @tc.desc: GetBundleInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0007, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    std::string bundleName;
    int32_t flags = 0;
    int32_t userId = 0;
    BundleInfo bundleInfo;
    ErrCode res = bmsExtensionDataMgr.GetBundleInfo(bundleName, flags, userId, bundleInfo);
    #ifdef USE_EXTENSION_DATA
    EXPECT_NE(res, ERR_OK);
    #else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
    #endif
}

/**
 * @tc.number: BmsExtensionDataMgr_0008
 * @tc.name: HapVerify
 * @tc.desc: HapVerify
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0008, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    std::string filePath;
    Security::Verify::HapVerifyResult hapVerifyResult;
    ErrCode res = bmsExtensionDataMgr.HapVerify(filePath, hapVerifyResult);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FAILED_INVALID_SIGNATURE_FILE_PATH);
    } else {
        EXPECT_EQ(res, ERR_BUNDLEMANAGER_INSTALL_FAILED_SIGNATURE_EXTENSION_NOT_EXISTED);
    }
}

/**
 * @tc.number: BmsExtensionDataMgr_0009
 * @tc.name: HapVerify
 * @tc.desc: HapVerify
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0009, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode res = bmsExtensionDataMgr.Uninstall("");
    #ifdef USE_EXTENSION_DATA
    EXPECT_NE(res, ERR_OK);
    #else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
    #endif
}

/**
 * @tc.number: BmsExtensionDataMgr_0010
 * @tc.name: Uninstall
 * @tc.desc: Uninstall
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0010, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    ErrCode res = bundleMgrExtTest.Uninstall("");
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
}

/**
 * @tc.number: BmsExtensionDataMgr_0011
 * @tc.name: GetBundleStats
 * @tc.desc: GetBundleStats
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0011, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    std::vector<int64_t> bundleStats;
    ErrCode res = bmsExtensionDataMgr.GetBundleStats("", USERID, bundleStats);
#if defined(USE_EXTENSION_DATA) && defined(CONTAIN_BROKER_CLIENT_ENABLED)
    EXPECT_THAT(res, testing::AnyOf(
        ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
        ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
        ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM,
        ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR));
#else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
#endif
}

/**
 * @tc.number: BmsExtensionDataMgr_0012
 * @tc.name: ClearData
 * @tc.desc: ClearData
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0012, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode res = bmsExtensionDataMgr.ClearData("", USERID);
#if defined(USE_EXTENSION_DATA) && defined(CONTAIN_BROKER_CLIENT_ENABLED)
    EXPECT_THAT(res, testing::AnyOf(
        ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
        ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
        ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM));
#else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
#endif
}

/**
 * @tc.number: BmsExtensionDataMgr_0013
 * @tc.name: ClearCache
 * @tc.desc: ClearCache
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0013, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode res = bmsExtensionDataMgr.ClearCache("", nullptr, USERID);
#if defined(USE_EXTENSION_DATA) && defined(CONTAIN_BROKER_CLIENT_ENABLED)
    EXPECT_THAT(res, testing::AnyOf(
        ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
        ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
        ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM));
#else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
#endif
}

/**
 * @tc.number: BmsExtensionDataMgr_0014
 * @tc.name: GetUidByBundleName
 * @tc.desc: GetUidByBundleName
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0014, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    int32_t userId = 100;
    int32_t uid = -1;
    ErrCode res = bmsExtensionDataMgr.GetUidByBundleName("", userId, uid);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}

/**
 * @tc.number: BmsExtensionDataMgr_0015
 * @tc.name: GetBundleNameByUid
 * @tc.desc: GetBundleNameByUid
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0015, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    std::string bundleName = "";
    ErrCode res = bmsExtensionDataMgr.GetBundleNameByUid(TEST_UID, bundleName);
#if defined(USE_EXTENSION_DATA) && defined(CONTAIN_BROKER_CLIENT_ENABLED)
    EXPECT_THAT(res, testing::AnyOf(
        ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
        ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
        ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM,
        ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR));
#else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
#endif
}

/**
 * @tc.number: BmsExtensionDataMgr_0016
 * @tc.name: GetBundleNameByUid
 * @tc.desc: GetBundleNameByUid
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0016, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    bool pass = false;
    ErrCode res = bmsExtensionDataMgr.VerifyActivationLock(pass);
    #ifdef USE_EXTENSION_DATA
    EXPECT_NE(res, ERR_OK);
    #else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    #endif
}

/**
 * @tc.number: BmsExtensionProfile_0001
 * @tc.name: TransformTo
 * @tc.desc: TransformTo
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionProfile_0001, Function | SmallTest | Level0)
{
    BmsExtensionProfile bmsExtensionProfile;
    BmsExtension bmsExtension;
    ErrCode res = bmsExtensionProfile.TransformTo(EXTENSIONS_JSON_1, bmsExtension);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: BmsExtensionProfile_0003
 * @tc.name: TransformTo
 * @tc.desc: TransformTo
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionProfile_0003, Function | SmallTest | Level0)
{
    BmsExtensionProfile bmsExtensionProfile;
    BmsExtension bmsExtension;
    ErrCode res = bmsExtensionProfile.TransformTo(EXTENSIONS_JSON_3, bmsExtension);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: BmsExtensionProfile_0004
 * @tc.name: TransformTo
 * @tc.desc: TransformTo
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionProfile_0004, Function | SmallTest | Level0)
{
    BmsExtensionProfile bmsExtensionProfile;
    BmsExtension bmsExtension;
    ErrCode res = bmsExtensionProfile.TransformTo(EXTENSIONS_JSON_4, bmsExtension);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: BmsExtensionProfile_0005
 * @tc.name: TransformTo
 * @tc.desc: TransformTo
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionProfile_0005, Function | SmallTest | Level0)
{
    BmsExtensionProfile bmsExtensionProfile;
    BmsExtension bmsExtension;
    ErrCode res = bmsExtensionProfile.TransformTo(EXTENSIONS_JSON_5, bmsExtension);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR);
}

/**
 * @tc.number: BmsExtensionProfile_0006
 * @tc.name: ParseBmsExtension
 * @tc.desc: ParseBmsExtension
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionProfile_0006, Function | SmallTest | Level0)
{
    BmsExtensionProfile bmsExtensionProfile;
    BmsExtension bmsExtension;
    ErrCode res = bmsExtensionProfile.ParseBmsExtension(BMS_EXTENSION_PATH, bmsExtension);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_FILE_FAILED);
    }
}

/**
 * @tc.number: BmsExtensionProfile_0007
 * @tc.name: ReadFileIntoJson
 * @tc.desc: ReadFileIntoJson
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionProfile_0007, Function | SmallTest | Level0)
{
    BmsExtensionProfile bmsExtensionProfile;
    nlohmann::json jsonBuf;
    bool res = bmsExtensionProfile.ReadFileIntoJson(BMS_DATA_PATH, jsonBuf);
    EXPECT_EQ(res, false);
}

/**
 * @tc.number: BundleMgrExtRegister_0001
 * @tc.name: ReadFileIntoJson
 * @tc.desc: ReadFileIntoJson
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExtRegister_0001, Function | SmallTest | Level0)
{
    auto res = BundleMgrExtRegister::GetInstance().GetBundleMgrExt(BUNDLE_EXT_NAME);
    EXPECT_EQ(res, nullptr);
}

/**
 * @tc.number: BundleMgrExt_0001
 * @tc.name: HapVerify
 * @tc.desc: HapVerify
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0001, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::string filePath;
    Security::Verify::HapVerifyResult hapVerifyResult;
    ErrCode res = bundleMgrExtTest.HapVerify(filePath, hapVerifyResult);
    EXPECT_EQ(res, ERR_BUNDLEMANAGER_INSTALL_FAILED_SIGNATURE_EXTENSION_NOT_EXISTED);
}

/**
 * @tc.number: BundleMgrExt_0002
 * @tc.name: QueryAbilityInfos
 * @tc.desc: QueryAbilityInfos
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0002, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    Want want;
    int32_t userId = 0;
    std::vector<AbilityInfo> abilityInfos;
    ErrCode res = bundleMgrExtTest.QueryAbilityInfos(want, userId, abilityInfos);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
}

/**
 * @tc.number: BundleMgrExt_0003
 * @tc.name: QueryAbilityInfosWithFlag
 * @tc.desc: QueryAbilityInfosWithFlag
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0003, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    Want want;
    int32_t flags = 0;
    int32_t userId = 0;
    std::vector<AbilityInfo> abilityInfos;
    ErrCode res = bundleMgrExtTest.QueryAbilityInfosWithFlag(want, flags, userId, abilityInfos);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
}

/**
 * @tc.number: BundleMgrExt_0004
 * @tc.name: GetBundleInfo
 * @tc.desc: GetBundleInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0004, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::string bundleName;
    int32_t flags = 0;
    int32_t userId = 0;
    BundleInfo bundleInfo;
    ErrCode res = bundleMgrExtTest.GetBundleInfo(bundleName, flags, userId, bundleInfo);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
}

/**
 * @tc.number: BundleMgrExt_0005
 * @tc.name: GetBundleInfos
 * @tc.desc: GetBundleInfos
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0005, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    int32_t flags = 0;
    int32_t userId = 0;
    std::vector<BundleInfo> bundleInfos;
    ErrCode res = bundleMgrExtTest.GetBundleInfos(flags, bundleInfos, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
}

/**
 * @tc.number: BundleMgrExt_0006
 * @tc.name: GetBundleStats
 * @tc.desc: GetBundleStats
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0006, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::vector<int64_t> bundleStats;
    ErrCode res = bundleMgrExtTest.GetBundleStats("", USERID, bundleStats);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_0007
 * @tc.name: ClearData
 * @tc.desc: ClearData
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0007, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    ErrCode res = bundleMgrExtTest.ClearData("", USERID);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_0008
 * @tc.name: ClearCache
 * @tc.desc: ClearCache
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0008, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    ErrCode res = bundleMgrExtTest.ClearCache("", nullptr, USERID);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_AllBundleCache_0001
 * @tc.name: GetAllBundleCacheSize
 * @tc.desc: default impl returns ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_AllBundleCache_0001, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    int64_t cacheSize = 0;
    ErrCode res = bundleMgrExtTest.GetAllBundleCacheSize(USERID, cacheSize);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_AllBundleCache_0002
 * @tc.name: ClearAllBundleCache
 * @tc.desc: default impl returns ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_AllBundleCache_0002, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    ErrCode res = bundleMgrExtTest.ClearAllBundleCache(USERID, nullptr);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_0009
 * @tc.name: GetUidByBundleName
 * @tc.desc: GetUidByBundleName
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0009, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    int32_t userId = 100;
    int32_t uid = -1;
    ErrCode res = bundleMgrExtTest.GetUidByBundleName("", userId, uid);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_0010
 * @tc.name: GetBundleNameByUid
 * @tc.desc: GetBundleNameByUid
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0010, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::string bundleName = "";
    ErrCode res = bundleMgrExtTest.GetBundleNameByUid(TEST_UID, bundleName);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_0011
 * @tc.name: VerifyActivationLock
 * @tc.desc: VerifyActivationLock
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0011, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    bool pass = false;
    ErrCode res = bundleMgrExtTest.VerifyActivationLock(pass);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_0012
 * @tc.name: OptimizeDisposedPredicates
 * @tc.desc: OptimizeDisposedPredicates
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0012, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    bool pass = false;
    std::string callingName = "";
    std::string appId = "";
    NativeRdb::AbsRdbPredicates absRdbPredicates("");
    ErrCode res = bundleMgrExtTest.OptimizeDisposedPredicates(callingName, appId, USERID, 0, absRdbPredicates);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_0013
 * @tc.name: GetBackupUninstallList
 * @tc.desc: GetBackupUninstallList
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0013, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    int32_t userId = 100;
    std::set<std::string> uninstallBundles;
    ErrCode res = bundleMgrExtTest.GetBackupUninstallList(userId, uninstallBundles);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_0014
 * @tc.name: ClearBackupUninstallFile
 * @tc.desc: ClearBackupUninstallFile
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0014, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    int32_t userId = 100;
    ErrCode res = bundleMgrExtTest.ClearBackupUninstallFile(userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_0015
 * @tc.name: AddResourceInfoByBundleName
 * @tc.desc: AddResourceInfoByBundleName
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0015, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::string bundleName{ "extension" };
    int32_t userId = 100;
    ErrCode res = bundleMgrExtTest.AddResourceInfoByBundleName(bundleName, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_0016
 * @tc.name: AddResourceInfoByAbility
 * @tc.desc: AddResourceInfoByAbility
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0016, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::string bundleName{ "extension" };
    std::string moduleName{ "extension-module" };
    std::string abilityName{ "extension-ability" };
    int32_t userId = 100;
    ErrCode res = bundleMgrExtTest.AddResourceInfoByAbility(bundleName, moduleName, abilityName, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_0017
 * @tc.name: DeleteResourceInfo
 * @tc.desc: DeleteResourceInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0017, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::string key{ "extension-key" };
    int32_t userId = 100;
    ErrCode res = bundleMgrExtTest.DeleteResourceInfo(key);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_0018
 * @tc.name: OptimizeDisposedPredicates
 * @tc.desc: OptimizeDisposedPredicates
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0018, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::string callingName{ "test" };
    std::string appId{ "20214524" };
    NativeRdb::AbsRdbPredicates absRdbPredicates("");
    int32_t userId = 100;
    ErrCode res = bundleMgrExtTest.OptimizeDisposedPredicates(callingName, appId, userId, 0, absRdbPredicates);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_0019
 * @tc.name: CheckAppBlackList
 * @tc.desc: CheckAppBlackList
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0019, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::string bundleName{ "extension" };
    auto res = bundleMgrExtTest.CheckAppBlackList(bundleName, 100);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: BundleMgrExt_0020
 * @tc.name: CheckWhetherCanBeUninstalled
 * @tc.desc: CheckWhetherCanBeUninstalled
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0020, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::string bundleName{ "extension" };
    auto res = bundleMgrExtTest.CheckWhetherCanBeUninstalled(bundleName, "0");
    EXPECT_TRUE(res);
}

/**
 * @tc.number: BmsExtensionDataMgr_0017
 * @tc.name: GetBackupUninstallList
 * @tc.desc: GetBackupUninstallList
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0017, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;

    int32_t userId = 100;
    std::set<std::string> uninstallBundles;
    ErrCode res = bmsExtensionDataMgr.GetBackupUninstallList(userId, uninstallBundles);
    if (CheckBmsExtensionProfile()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }
}

/**
 * @tc.number: BmsExtensionDataMgr_0018
 * @tc.name: ClearBackupUninstallFile
 * @tc.desc: ClearBackupUninstallFile
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0018, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;

    int32_t userId = 100;
    ErrCode res = bmsExtensionDataMgr.ClearBackupUninstallFile(userId);
    if (CheckBmsExtensionProfile()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }
}

/**
 * @tc.number: BmsExtensionDataMgr_0019
 * @tc.name: AddResourceInfoByBundleName
 * @tc.desc: AddResourceInfoByBundleName
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0019, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;

    std::string bundleName{ "extension" };
    int32_t userId = 100;
    ErrCode res = bmsExtensionDataMgr.AddResourceInfoByBundleName(bundleName, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}

/**
 * @tc.number: BmsExtensionDataMgr_0020
 * @tc.name: AddResourceInfoByAbility
 * @tc.desc: AddResourceInfoByAbility
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0020, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;

    std::string bundleName{ "extension" };
    std::string moduleName{ "extension-module" };
    std::string abilityName{ "extension-ability" };
    int32_t userId = 100;
    ErrCode res = bmsExtensionDataMgr.AddResourceInfoByAbility(bundleName, moduleName, abilityName, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}

/**
 * @tc.number: BmsExtensionDataMgr_0021
 * @tc.name: DeleteResourceInfo
 * @tc.desc: DeleteResourceInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0021, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;

    std::string key{ "10-15-26" };
    int32_t userId = 100;
    ErrCode res = bmsExtensionDataMgr.DeleteResourceInfo(key);
    if (CheckBmsExtensionProfile()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }
}

/**
 * @tc.number: BmsExtensionDataMgr_0022
 * @tc.name: CheckAppBlackList
 * @tc.desc: CheckAppBlackList
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0022, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;

    std::string bundleName{ "extension" };
    auto res = bmsExtensionDataMgr.CheckAppBlackList(bundleName, 100);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: BmsExtensionDataMgr_0023
 * @tc.name: CheckWhetherCanBeUninstalled
 * @tc.desc: CheckWhetherCanBeUninstalled
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0023, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;

    std::string bundleName{ "extension" };
    auto res = bmsExtensionDataMgr.CheckWhetherCanBeUninstalled(bundleName, "0");
    EXPECT_TRUE(res);
}

/**
 * @tc.number: BmsExtensionDataMgr_0024
 * @tc.name: Init
 * @tc.desc: Init
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0024, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode res = bmsExtensionDataMgr.Init();
    if (CheckBmsExtensionProfile()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_UNEXPECTED);
    }
}

/**
 * @tc.number: BmsExtensionKeyOperation_0001
 * @tc.name: KeyOperation
 * @tc.desc: KeyOperation
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionKeyOperation_0001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    std::vector<CodeProtectBundleInfo> codeProtectBundleInfos;
    auto res = bmsExtensionDataMgr.KeyOperation(codeProtectBundleInfos, 1);
    if (HasBmsExtensionConfig()) {
        EXPECT_NE(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_OK);
    }
}

/**
 * @tc.number: BmsExtensionKeyOperation_0002
 * @tc.name: KeyOperation
 * @tc.desc: KeyOperation
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionKeyOperation_0002, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::vector<CodeProtectBundleInfo> codeProtectBundleInfos;
    auto res = bundleMgrExtTest.KeyOperation(codeProtectBundleInfos, 1);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: BmsExtensionDetermineCloneNum_0001
 * @tc.name: DetermineCloneNum
 * @tc.desc: DetermineCloneNum
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDetermineCloneNum_0001, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::string bundleName = "com.tencent.qq";
    std::string appIdentifier = "appIdentifier";
    int32_t cloneNum = 0;
    auto res = bundleMgrExtTest.DetermineCloneNum(bundleName, appIdentifier, cloneNum);
    #ifdef USE_EXTENSION_DATA
    EXPECT_NE(res, true);
    #else
    EXPECT_EQ(res, false);
    #endif
}

/**
 * @tc.number: BundleMgrExt_0021
 * @tc.name: GetBundleResourceInfo
 * @tc.desc: GetBundleResourceInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0021, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    BundleResourceInfo bundleResourceInfo;

    ErrCode res = bundleMgrExtTest.GetBundleResourceInfo(TEST_BUNDLE_NAME,
        static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ALL), bundleResourceInfo);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_0022
 * @tc.name: GetLauncherAbilityResourceInfo
 * @tc.desc: GetLauncherAbilityResourceInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0022, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::vector<LauncherAbilityResourceInfo> infos;

    ErrCode res = bundleMgrExtTest.GetLauncherAbilityResourceInfo(TEST_BUNDLE_NAME,
        static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ALL), infos);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_0023
 * @tc.name: GetAllBundleResourceInfo
 * @tc.desc: GetAllBundleResourceInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0023, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::vector<BundleResourceInfo> infos;

    ErrCode res = bundleMgrExtTest.GetAllBundleResourceInfo(
        static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ALL), infos);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_0024
 * @tc.name: GetAllLauncherAbilityResourceInfo
 * @tc.desc: GetAllLauncherAbilityResourceInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0024, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::vector<LauncherAbilityResourceInfo> infos;

    ErrCode res = bundleMgrExtTest.GetAllLauncherAbilityResourceInfo(
        static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ALL), infos);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BmsExtensionDataMgr_0025
 * @tc.name: GetBundleResourceInfo
 * @tc.desc: GetBundleResourceInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0025, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    BundleResourceInfo bundleResourceInfo;

    ErrCode res = bmsExtensionDataMgr.GetBundleResourceInfo(TEST_BUNDLE_NAME,
        static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ALL), bundleResourceInfo);
    EXPECT_NE(res, ERR_OK);
}

/**
 * @tc.number: BmsExtensionDataMgr_0026
 * @tc.name: GetLauncherAbilityResourceInfo
 * @tc.desc: GetLauncherAbilityResourceInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0026, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    std::vector<LauncherAbilityResourceInfo> infos;

    ErrCode res = bmsExtensionDataMgr.GetLauncherAbilityResourceInfo(TEST_BUNDLE_NAME,
        static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ALL), infos);
    EXPECT_NE(res, ERR_OK);
}

/**
 * @tc.number: BmsExtensionDataMgr_0027
 * @tc.name: GetAllBundleResourceInfo
 * @tc.desc: GetAllBundleResourceInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0027, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    std::vector<BundleResourceInfo> infos;

    ErrCode res = bmsExtensionDataMgr.GetAllBundleResourceInfo(
        static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ALL), infos);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_NE(res, ERR_OK);
    }
}

/**
 * @tc.number: BmsExtensionDataMgr_0028
 * @tc.name: GetAllLauncherAbilityResourceInfo
 * @tc.desc: GetAllLauncherAbilityResourceInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_0028, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    std::vector<LauncherAbilityResourceInfo> infos;

    ErrCode res = bmsExtensionDataMgr.GetAllLauncherAbilityResourceInfo(
        static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ALL), infos);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_NE(res, ERR_OK);
    }
}

/**
 * @tc.number: BundleMgrExt_0029
 * @tc.name: IsRdDevice
 * @tc.desc: IsRdDevice
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0029, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    bool res = bundleMgrExtTest.IsRdDevice();
    EXPECT_TRUE(res);
}

/**
 * @tc.number: BundleMgrExt_0030
 * @tc.name: CheckBundleNameAndStratAbility
 * @tc.desc: CheckBundleNameAndStratAbility
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0030, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::string bundleName = "bundleNameTest";
    std::string appIdentifier = "appIdentifierTest";
    bool res = bundleMgrExtTest.CheckBundleNameAndStratAbilityTest(bundleName, appIdentifier);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: BundleMgrExt_0031
 * @tc.name: GetCompatibleDeviceType
 * @tc.desc: GetCompatibleDeviceType
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0031, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::string bundleName = "bundleNameTest";
    std::string res = bundleMgrExtTest.GetCompatibleDeviceType(bundleName);
    EXPECT_EQ(res, "GetCompatibleDeviceTypetest");
}

/**
 * @tc.number: BundleMgrExt_0031
 * @tc.name: BatchGetCompatibleDeviceType
 * @tc.desc: BatchGetCompatibleDeviceType
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_BatchGetCompatibleDeviceType_0001, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::vector<std::string> bundleNames = {"bundleNameTest"};
    std::vector<BundleCompatibleDeviceType> compatibleDeviceTypes;
    ErrCode res = bundleMgrExtTest.BatchGetCompatibleDeviceType(bundleNames, compatibleDeviceTypes);
    EXPECT_EQ(res, ERR_OK);
    EXPECT_EQ(compatibleDeviceTypes.size(), 0);
}

/**
 * @tc.number: BmsExtensionDataMgrTest_0032
 * @tc.name: IsRdDevice
 * @tc.desc: IsRdDevice
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgrTest_0032, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bool res = bmsExtensionDataMgrTest.IsRdDevice();
    if (HasBmsExtensionConfig()) {
        EXPECT_TRUE(res);
    } else {
        EXPECT_FALSE(res);
    }
}

/**
 * @tc.number: BmsExtensionDataMgrTest_0033
 * @tc.name: CheckBundleNameAndStratAbility
 * @tc.desc: CheckBundleNameAndStratAbility
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgrTest_0033, Function | SmallTest | Level0)
{
    BundleMgrExtTest bmsExtensionDataMgrTest;
    std::string bundleName = "bundleNameTest";
    std::string appIdentifier = "appIdentifierTest";
    bool res = bmsExtensionDataMgrTest.BmsCheckBundleNameAndStratAbilityTest(bundleName, appIdentifier);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: BmsExtensionDataMgrTest_0034
 * @tc.name: GetCompatibleDeviceType
 * @tc.desc: GetCompatibleDeviceType
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgrTest_0034, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    std::string bundleName = "bundleNameTest";
    std::string res = bmsExtensionDataMgrTest.GetCompatibleDeviceType(bundleName);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, "");
    } else {
        EXPECT_EQ(res, "default");
    }
}

/**
 * @tc.number: BmsExtensionDataMgrTest_BatchGetCompatibleDeviceType_0001
 * @tc.name: BatchGetCompatibleDeviceType
 * @tc.desc: BatchGetCompatibleDeviceType
 */
HWTEST_F(
    BmsExtensionDataMgrTest, BmsExtensionDataMgrTest_BatchGetCompatibleDeviceType_0001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    std::vector<std::string> bundleNames = {"bundleNameTest"};
    std::vector<BundleCompatibleDeviceType> compatibleDeviceTypes;
    ErrCode res = bmsExtensionDataMgrTest.BatchGetCompatibleDeviceType(bundleNames, compatibleDeviceTypes);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }
}

/**
 * @tc.number: BundleMgrExt_0035
 * @tc.name: IsNeedToSkipPreBundleInstall
 * @tc.desc: IsNeedToSkipPreBundleInstall
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0035, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    bool res = bundleMgrExtTest.IsNeedToSkipPreBundleInstall();
    EXPECT_FALSE(res);
}

/**
 * @tc.number: BundleMgrExt_0036
 * @tc.name: GetBundleNamesForUidExt
 * @tc.desc: GetBundleNamesForUidExt
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0036, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    int32_t uid = 1;
    std::vector<std::string> bundleNames;
    bundleMgrExtTest.GetBundleNamesForUidExt(uid, bundleNames);
    EXPECT_TRUE(bundleNames.empty());
}

/**
 * @tc.number: BundleMgrExt_0037
 * @tc.name: BmsExtensionInit
 * @tc.desc: BmsExtensionInit
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_0037, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    ErrCode res = bundleMgrExtTest.BmsExtensionInit();
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BmsExtensionDataMgr_Init_001
 * @tc.name: Init
 * @tc.desc: Init
 */
HWTEST_F(BmsExtensionDataMgrTest, Init_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    bmsExtensionDataMgrTest.bmsExtension_.bmsExtensionBundleMgr.extensionName = "test";
    ErrCode res = bmsExtensionDataMgrTest.Init();
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_UNEXPECTED);
    }
}

/**
 * @tc.number: CheckApiInfo_001
 * @tc.name: CheckApiInfo
 * @tc.desc: CheckApiInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, CheckApiInfo_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    BundleInfo bundleInfo;
    auto sdkVersion = std::make_tuple(3, 2, 1);

    bundleInfo.compatibleVersion = 3 + API_VERSION_BASE;
    bundleInfo.compatibleMinorVersion = 2;
    bundleInfo.compatiblePatchVersion = 1;
    auto ret = bmsExtensionDataMgrTest.CheckApiInfo(bundleInfo, sdkVersion);
    EXPECT_TRUE(ret);

    bundleInfo.compatibleVersion = 3 + API_VERSION_BASE;
    bundleInfo.compatibleMinorVersion = 2;
    bundleInfo.compatiblePatchVersion = 0;
    ret = bmsExtensionDataMgrTest.CheckApiInfo(bundleInfo, sdkVersion);
    EXPECT_TRUE(ret);

    bundleInfo.compatibleVersion = 3 + API_VERSION_BASE;
    bundleInfo.compatibleMinorVersion = 1;
    bundleInfo.compatiblePatchVersion = 2;
    ret = bmsExtensionDataMgrTest.CheckApiInfo(bundleInfo, sdkVersion);
    EXPECT_TRUE(ret);

    bundleInfo.compatibleVersion = 2 + API_VERSION_BASE;
    bundleInfo.compatibleMinorVersion = 3;
    bundleInfo.compatiblePatchVersion = 3;
    ret = bmsExtensionDataMgrTest.CheckApiInfo(bundleInfo, sdkVersion);
    EXPECT_TRUE(ret);

    bundleInfo.compatibleVersion = 4 + API_VERSION_BASE;
    bundleInfo.compatibleMinorVersion = 0;
    bundleInfo.compatiblePatchVersion = 0;
    ret = bmsExtensionDataMgrTest.CheckApiInfo(bundleInfo, sdkVersion);
    EXPECT_FALSE(ret);

    bundleInfo.compatibleVersion = 3 + API_VERSION_BASE;
    bundleInfo.compatibleMinorVersion = 3;
    bundleInfo.compatiblePatchVersion = 0;
    ret = bmsExtensionDataMgrTest.CheckApiInfo(bundleInfo, sdkVersion);
    EXPECT_FALSE(ret);

    bundleInfo.compatibleVersion = 3 + API_VERSION_BASE;
    bundleInfo.compatibleMinorVersion = 2;
    bundleInfo.compatiblePatchVersion = 2;
    ret = bmsExtensionDataMgrTest.CheckApiInfo(bundleInfo, sdkVersion);
    EXPECT_FALSE(ret);

    bundleInfo.compatibleVersion = 0;
    sdkVersion = std::make_tuple(1000, 0, 0);
    ErrCode res = bmsExtensionDataMgrTest.CheckApiInfo(bundleInfo, sdkVersion);
    EXPECT_TRUE(res);

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    bmsExtensionDataMgrTest.bmsExtension_.bmsExtensionBundleMgr.extensionName = "test";
    res = bmsExtensionDataMgrTest.CheckApiInfo(bundleInfo, sdkVersion);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HapVerify_001
 * @tc.name: HapVerify
 * @tc.desc: HapVerify
 */
HWTEST_F(BmsExtensionDataMgrTest, HapVerify_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    std::string filePath = "../test";
    Security::Verify::HapVerifyResult hapVerifyResult;
    ErrCode res = bmsExtensionDataMgrTest.HapVerify(filePath, hapVerifyResult);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FAILED_INVALID_SIGNATURE_FILE_PATH);
    } else {
        EXPECT_EQ(res, ERR_BUNDLEMANAGER_INSTALL_FAILED_SIGNATURE_EXTENSION_NOT_EXISTED);
    }

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.HapVerify(filePath, hapVerifyResult);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FAILED_INVALID_SIGNATURE_FILE_PATH);
    } else {
        EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    }
}

/**
 * @tc.number: IsRdDevice_001
 * @tc.name: IsRdDevice
 * @tc.desc: IsRdDevice
 */
HWTEST_F(BmsExtensionDataMgrTest, IsRdDevice_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    ErrCode res = bmsExtensionDataMgrTest.IsRdDevice();
    if (HasBmsExtensionConfig()) {
        EXPECT_TRUE(res);
    } else {
        EXPECT_FALSE(res);
    }

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.IsRdDevice();
    if (HasBmsExtensionConfig()) {
        EXPECT_TRUE(res);
    } else {
        EXPECT_FALSE(res);
    }
}

/**
 * @tc.number: QueryAbilityInfos_001
 * @tc.name: QueryAbilityInfos
 * @tc.desc: QueryAbilityInfos
 */
HWTEST_F(BmsExtensionDataMgrTest, QueryAbilityInfos_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    Want want;
    int32_t userId = 0;
    std::vector<AbilityInfo> abilityInfos;
    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    ErrCode res = bmsExtensionDataMgrTest.QueryAbilityInfos(want, userId, abilityInfos);
    if (HasBmsExtensionConfig()) {
#if defined(CONTAIN_BROKER_CLIENT_ENABLED)
        EXPECT_THAT(res, testing::AnyOf(
            ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
            ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
            ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM));
#else
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
#endif
    } else {
        EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    }

    bmsExtensionDataMgrTest.handler_ = nullptr;
    res = bmsExtensionDataMgrTest.QueryAbilityInfos(want, userId, abilityInfos);
#if defined(CONTAIN_BROKER_CLIENT_ENABLED)
    if (HasBmsExtensionConfig()) {
        EXPECT_THAT(res, testing::AnyOf(
            ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
            ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
            ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM));
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
    }
#else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
#endif
}

/**
 * @tc.number: QueryAbilityInfosWithFlag_001
 * @tc.name: QueryAbilityInfosWithFlag
 * @tc.desc: QueryAbilityInfosWithFlag
 */
HWTEST_F(BmsExtensionDataMgrTest, QueryAbilityInfosWithFlag_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    Want want;
    int32_t flags = 0;
    int32_t userId = 0;
    std::vector<AbilityInfo> abilityInfos;
    bool isNewVersion = true;
    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    ErrCode res = bmsExtensionDataMgrTest.QueryAbilityInfosWithFlag(want, flags, userId,
        abilityInfos, isNewVersion);
    if (HasBmsExtensionConfig()) {
#if defined(CONTAIN_BROKER_CLIENT_ENABLED)
        EXPECT_THAT(res, testing::AnyOf(
            ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
            ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
            ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM));
#else
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
#endif
    } else {
        EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    }

    bmsExtensionDataMgrTest.handler_ = nullptr;
    res = bmsExtensionDataMgrTest.QueryAbilityInfosWithFlag(want, flags, userId,
        abilityInfos, isNewVersion);
#if defined(CONTAIN_BROKER_CLIENT_ENABLED)
    if (HasBmsExtensionConfig()) {
        EXPECT_THAT(res, testing::AnyOf(
            ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
            ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
            ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM));
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
    }
#else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
#endif
}

/**
 * @tc.number: GetBundleInfos_001
 * @tc.name: GetBundleInfos
 * @tc.desc: GetBundleInfos
 */
HWTEST_F(BmsExtensionDataMgrTest, GetBundleInfos_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    int32_t flags = 0;
    std::vector<BundleInfo> bundleInfos;
    int32_t userId = 0;
    bool isNewVersion = true;
    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    ErrCode res = bmsExtensionDataMgrTest.GetBundleInfos(flags, bundleInfos, userId, isNewVersion);
    if (HasBmsExtensionConfig()) {
#if defined(CONTAIN_BROKER_CLIENT_ENABLED)
        EXPECT_THAT(res, testing::AnyOf(
            ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
            ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
            ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM));
#else
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
#endif
    } else {
        EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    }

    bmsExtensionDataMgrTest.handler_ = nullptr;
    res = bmsExtensionDataMgrTest.GetBundleInfos(flags, bundleInfos, userId, isNewVersion);
#if defined(CONTAIN_BROKER_CLIENT_ENABLED)
    if (HasBmsExtensionConfig()) {
        EXPECT_THAT(res, testing::AnyOf(
            ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
            ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
            ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM));
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
    }
#else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
#endif
}

/**
 * @tc.number: Uninstall_001
 * @tc.name: Uninstall
 * @tc.desc: Uninstall
 */
HWTEST_F(BmsExtensionDataMgrTest, Uninstall_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    std::string bundleName = "testname";
    ErrCode res = bmsExtensionDataMgrTest.Uninstall(bundleName);
#if defined(USE_EXTENSION_DATA) && defined(CONTAIN_BROKER_CLIENT_ENABLED)
    EXPECT_THAT(res, testing::AnyOf(
        ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
        ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
        ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM));
#else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
#endif
}

/**
 * @tc.number: GetBundleStats_001
 * @tc.name: GetBundleStats
 * @tc.desc: GetBundleStats
 */
HWTEST_F(BmsExtensionDataMgrTest, GetBundleStats_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    std::string bundleName = "testname";
    int32_t userId = 0;
    std::vector<int64_t> bundleStats;
    ErrCode res = bmsExtensionDataMgrTest.GetBundleStats(bundleName, userId, bundleStats);
#if defined(USE_EXTENSION_DATA) && defined(CONTAIN_BROKER_CLIENT_ENABLED)
    EXPECT_THAT(res, testing::AnyOf(
        ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
        ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
        ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM));
#else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
#endif

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.GetBundleStats(bundleName, userId, bundleStats);
#if defined(USE_EXTENSION_DATA) && defined(CONTAIN_BROKER_CLIENT_ENABLED)
    EXPECT_THAT(res, testing::AnyOf(
        ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
        ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
        ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM));
#else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
#endif
}

/**
 * @tc.number: ClearData_001
 * @tc.name: ClearData
 * @tc.desc: ClearData
 */
HWTEST_F(BmsExtensionDataMgrTest, ClearData_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    std::string bundleName = "testname";
    int32_t userId = 0;
    ErrCode res = bmsExtensionDataMgrTest.ClearData(bundleName, userId);
#if defined(USE_EXTENSION_DATA) && defined(CONTAIN_BROKER_CLIENT_ENABLED)
    EXPECT_THAT(res, testing::AnyOf(
        ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
        ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
        ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM));
#else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
#endif

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.ClearData(bundleName, userId);
#if defined(USE_EXTENSION_DATA) && defined(CONTAIN_BROKER_CLIENT_ENABLED)
    EXPECT_THAT(res, testing::AnyOf(
        ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
        ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
        ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM));
#else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
#endif
}

/**
 * @tc.number: ClearCache_001
 * @tc.name: ClearCache
 * @tc.desc: ClearCache
 */
HWTEST_F(BmsExtensionDataMgrTest, ClearCache_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    std::string bundleName = "testname";
    int32_t userId = 0;
    sptr<IRemoteObject> callback;
    ErrCode res = bmsExtensionDataMgrTest.ClearCache(bundleName, callback, userId);
#if defined(USE_EXTENSION_DATA) && defined(CONTAIN_BROKER_CLIENT_ENABLED)
    EXPECT_THAT(res, testing::AnyOf(
        ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
        ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
        ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM));
#else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
#endif

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.ClearCache(bundleName, callback, userId);
#if defined(USE_EXTENSION_DATA) && defined(CONTAIN_BROKER_CLIENT_ENABLED)
    EXPECT_THAT(res, testing::AnyOf(
        ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
        ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
        ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM));
#else
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
#endif
}

/**
 * @tc.number: GetUidByBundleName_001
 * @tc.name: GetUidByBundleName
 * @tc.desc: GetUidByBundleName
 */
HWTEST_F(BmsExtensionDataMgrTest, GetUidByBundleName_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    std::string bundleName = "testname";
    int32_t userId = 0;
    int32_t uid = 1;
    ErrCode res = bmsExtensionDataMgrTest.GetUidByBundleName(bundleName, userId, uid);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.GetUidByBundleName(bundleName, userId, uid);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}

/**
 * @tc.number: GetBundleNameByUid_001
 * @tc.name: GetBundleNameByUid
 * @tc.desc: GetBundleNameByUid
 */
HWTEST_F(BmsExtensionDataMgrTest, GetBundleNameByUid_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    std::string bundleName = "testname";
    int32_t uid = 0;
    ErrCode res = bmsExtensionDataMgrTest.GetBundleNameByUid(uid, bundleName);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.GetBundleNameByUid(uid, bundleName);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}

/**
 * @tc.number: VerifyActivationLock_001
 * @tc.name: VerifyActivationLock
 * @tc.desc: VerifyActivationLock
 */
HWTEST_F(BmsExtensionDataMgrTest, VerifyActivationLock_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    bool ress = true;
    ErrCode res = bmsExtensionDataMgrTest.VerifyActivationLock(ress);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.VerifyActivationLock(ress);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}

/**
 * @tc.number: GetBackupUninstallList_001
 * @tc.name: GetBackupUninstallList
 * @tc.desc: GetBackupUninstallList
 */
HWTEST_F(BmsExtensionDataMgrTest, GetBackupUninstallList_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    int32_t userId = 0;
    std::set<std::string> uninstallBundles;
    ErrCode res = bmsExtensionDataMgrTest.GetBackupUninstallList(userId, uninstallBundles);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.GetBackupUninstallList(userId, uninstallBundles);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }
}

/**
 * @tc.number: ClearBackupUninstallFile_001
 * @tc.name: ClearBackupUninstallFile
 * @tc.desc: ClearBackupUninstallFile
 */
HWTEST_F(BmsExtensionDataMgrTest, ClearBackupUninstallFile_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    int32_t userId = 0;
    ErrCode res = bmsExtensionDataMgrTest.ClearBackupUninstallFile(userId);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.ClearBackupUninstallFile(userId);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }
}

/**
 * @tc.number: CheckAppBlackList_001
 * @tc.name: CheckAppBlackList
 * @tc.desc: CheckAppBlackList
 */
HWTEST_F(BmsExtensionDataMgrTest, CheckAppBlackList_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    int32_t userId = 0;
    std::string bundleName = "testname";
    ErrCode res = bmsExtensionDataMgrTest.CheckAppBlackList(bundleName, userId);
    EXPECT_EQ(res, ERR_OK);

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.CheckAppBlackList(bundleName, userId);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: CheckWhetherCanBeUninstalled_001
 * @tc.name: CheckWhetherCanBeUninstalled
 * @tc.desc: CheckWhetherCanBeUninstalled
 */
HWTEST_F(BmsExtensionDataMgrTest, CheckWhetherCanBeUninstalled_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    std::string bundleName = "testname";
    std::string appIdentifier = "test";
    ErrCode res = bmsExtensionDataMgrTest.CheckWhetherCanBeUninstalled(bundleName, appIdentifier);
    EXPECT_TRUE(res);

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.CheckWhetherCanBeUninstalled(bundleName, appIdentifier);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: AddResourceInfoByBundleNameo_001
 * @tc.name: AddResourceInfoByBundleName
 * @tc.desc: AddResourceInfoByBundleName
 */
HWTEST_F(BmsExtensionDataMgrTest, AddResourceInfoByBundleName_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    int32_t userId = 0;
    std::string bundleName = "testname";
    ErrCode res = bmsExtensionDataMgrTest.AddResourceInfoByBundleName(bundleName, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.AddResourceInfoByBundleName(bundleName, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}

/**
 * @tc.number: AddResourceInfoByAbility_001
 * @tc.name: AddResourceInfoByAbility
 * @tc.desc: AddResourceInfoByAbility
 */
HWTEST_F(BmsExtensionDataMgrTest, AddResourceInfoByAbility_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    int32_t userId = 0;
    std::string bundleName = "testname";
    std::string moduleName = "test";
    std::string abilityName = "test";
    ErrCode res = bmsExtensionDataMgrTest.AddResourceInfoByAbility(bundleName, moduleName,
        abilityName, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.AddResourceInfoByAbility(bundleName, moduleName,
        abilityName, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}

/**
 * @tc.number: DeleteResourceInfo_001
 * @tc.name: DeleteResourceInfo
 * @tc.desc: DeleteResourceInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, DeleteResourceInfo_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    std::string key = "test";
    ErrCode res = bmsExtensionDataMgrTest.DeleteResourceInfo(key);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.DeleteResourceInfo(key);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }
}

/**
 * @tc.number: KeyOperation_001
 * @tc.name: KeyOperation
 * @tc.desc: KeyOperation
 */
HWTEST_F(BmsExtensionDataMgrTest, KeyOperation_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    std::vector<CodeProtectBundleInfo> codeProtectBundleInfos;
    int32_t type = 0;
    ErrCode res = bmsExtensionDataMgrTest.KeyOperation(codeProtectBundleInfos, type);
    if (HasBmsExtensionConfig()) {
        EXPECT_TRUE(res);
    } else {
        EXPECT_EQ(res, ERR_OK);
    }

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.KeyOperation(codeProtectBundleInfos, type);
    if (HasBmsExtensionConfig()) {
        EXPECT_TRUE(res);
    } else {
        EXPECT_EQ(res, ERR_OK);
    }
}

/**
 * @tc.number: GetBundleResourceInfo_001
 * @tc.name: GetBundleResourceInfo
 * @tc.desc: GetBundleResourceInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, GetBundleResourceInfo_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    std::string bundleName = "testname";
    BundleResourceInfo bundleResourceInfo;
    int32_t flags = 0;
    int32_t appIndex = 1;
    ErrCode res = bmsExtensionDataMgrTest.GetBundleResourceInfo(bundleName, flags,
        bundleResourceInfo, appIndex);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.GetBundleResourceInfo(bundleName, flags, bundleResourceInfo, appIndex);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}

/**
 * @tc.number: GetLauncherAbilityResourceInfo_001
 * @tc.name: GetLauncherAbilityResourceInfo
 * @tc.desc: GetLauncherAbilityResourceInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, GetLauncherAbilityResourceInfo_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    std::string bundleName = "testname";
    BundleResourceInfo bundleResourceInfo;
    int32_t flags = 0;
    std::vector<LauncherAbilityResourceInfo> launcherAbilityResourceInfo;
    int32_t appIndex = 1;
    ErrCode res = bmsExtensionDataMgrTest.GetLauncherAbilityResourceInfo(bundleName, flags,
        launcherAbilityResourceInfo, appIndex);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.GetLauncherAbilityResourceInfo(bundleName, flags,
        launcherAbilityResourceInfo, appIndex);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }
}

/**
 * @tc.number: GetAllBundleResourceInfo_001
 * @tc.name: GetAllBundleResourceInfo
 * @tc.desc: GetAllBundleResourceInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, GetAllBundleResourceInfo_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    int32_t flags = 0;
    std::vector<BundleResourceInfo> bundleResourceInfos;
    ErrCode res = bmsExtensionDataMgrTest.GetAllBundleResourceInfo(flags, bundleResourceInfos);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.GetAllBundleResourceInfo(flags, bundleResourceInfos);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }
}

/**
 * @tc.number: GetAllLauncherAbilityResourceInfo_001
 * @tc.name: GetAllLauncherAbilityResourceInfo
 * @tc.desc: GetAllLauncherAbilityResourceInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, GetAllLauncherAbilityResourceInfo_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    int32_t flags = 0;
    std::vector<LauncherAbilityResourceInfo> launcherAbilityResourceInfos;
    ErrCode res = bmsExtensionDataMgrTest.GetAllLauncherAbilityResourceInfo(flags, launcherAbilityResourceInfos);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.GetAllLauncherAbilityResourceInfo(flags, launcherAbilityResourceInfos);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }
}

/**
 * @tc.number: DetermineCloneNum_001
 * @tc.name: DetermineCloneNum
 * @tc.desc: DetermineCloneNum
 */
HWTEST_F(BmsExtensionDataMgrTest, DetermineCloneNum_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    std::string bundleName = "";
    std::string appIdentifier = "test";
    int32_t cloneNum = 1;
    std::vector<LauncherAbilityResourceInfo> launcherAbilityResourceInfos;
    ErrCode res = bmsExtensionDataMgrTest.DetermineCloneNum(bundleName, appIdentifier, cloneNum);
    EXPECT_FALSE(res);

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.DetermineCloneNum(bundleName, appIdentifier, cloneNum);
    EXPECT_FALSE(res);

    bundleName = "testname";
    res = bmsExtensionDataMgrTest.DetermineCloneNum(bundleName, appIdentifier, cloneNum);
    if (HasBmsExtensionConfig()) {
        EXPECT_TRUE(res);
    } else {
        EXPECT_FALSE(res);
    }
}

/**
 * @tc.number: GetCompatibleDeviceType_001
 * @tc.name: GetCompatibleDeviceType
 * @tc.desc: GetCompatibleDeviceType
 */
HWTEST_F(BmsExtensionDataMgrTest, GetCompatibleDeviceType_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    std::string bundleName = "testname";
    std::vector<LauncherAbilityResourceInfo> launcherAbilityResourceInfos;
    std::string res = bmsExtensionDataMgrTest.GetCompatibleDeviceType(bundleName);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, "");
    } else {
        EXPECT_EQ(res, "default");
    }
}

/**
 * @tc.number: BatchGetCompatibleDeviceType_001
 * @tc.name: BatchGetCompatibleDeviceType
 * @tc.desc: BatchGetCompatibleDeviceType
 */
HWTEST_F(BmsExtensionDataMgrTest, BatchGetCompatibleDeviceType_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    std::vector<std::string> bundleNames = {"bundleNameTest"};
    std::vector<BundleCompatibleDeviceType> compatibleDeviceTypes;
    ErrCode res = bmsExtensionDataMgrTest.BatchGetCompatibleDeviceType(bundleNames, compatibleDeviceTypes);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }
}

/**
 * @tc.number: IsNeedToSkipPreBundleInstall_001
 * @tc.name: IsNeedToSkipPreBundleInstall
 * @tc.desc: IsNeedToSkipPreBundleInstall
 */
HWTEST_F(BmsExtensionDataMgrTest, IsNeedToSkipPreBundleInstall_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    std::vector<LauncherAbilityResourceInfo> launcherAbilityResourceInfos;
    ErrCode res = bmsExtensionDataMgrTest.IsNeedToSkipPreBundleInstall();
    EXPECT_FALSE(res);

    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.IsNeedToSkipPreBundleInstall();
    EXPECT_FALSE(res);
}

/**
 * @tc.number: BmsExtensionInit_001
 * @tc.name: BmsExtensionInit
 * @tc.desc: BmsExtensionInit
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionInit_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    bmsExtensionDataMgrTest.handler_ = nullptr;
    ErrCode res = bmsExtensionDataMgrTest.BmsExtensionInit();
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }
    int16_t handleTest = 1;
    bmsExtensionDataMgrTest.handler_ = &handleTest;
    res = bmsExtensionDataMgrTest.BmsExtensionInit();
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }
}

/**
 * @tc.number: IsMCFlagSet_0100
 * @tc.name: IsMCFlagSet_0100
 * @tc.desc: test IsMCFlagSet
 */
HWTEST_F(BmsExtensionDataMgrTest, IsMCFlagSet_0100, Function | SmallTest | Level1)
{
    BundleMgrExtTest bundleMgrExtTest;
    bool ret = bundleMgrExtTest.IsMCFlagSet();
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: GetBundleNamesForUidExt_0100
 * @tc.name: GetBundleNamesForUidExt_0100
 * @tc.desc: test GetBundleNamesForUidExt
 */
HWTEST_F(BmsExtensionDataMgrTest, GetBundleNamesForUidExt_0100, Function | SmallTest | Level1)
{
    int32_t uid = 111;
    std::vector<std::string> bundleNames;
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode ret = bmsExtensionDataMgr.GetBundleNamesForUidExt(uid, bundleNames);

#if defined(USE_EXTENSION_DATA) && defined(CONTAIN_BROKER_CLIENT_ENABLED)
    EXPECT_THAT(ret, testing::AnyOf(
        ERR_APPEXECFWK_FAILED_GET_REMOTE_PROXY,
        ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
        ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM,
        REMOTE_RESULT));
#else
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
#endif
}

/**
 * @tc.number: IsMCFlagSet_0001
 * @tc.name: IsMCFlagSet_0001
 * @tc.desc: test IsMCFlagSet
 */
HWTEST_F(BmsExtensionDataMgrTest, IsMCFlagSet_0001, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    EXPECT_NO_THROW(bmsExtensionDataMgr.IsMCFlagSet());
}

/**
 * @tc.number: BundleMgrExt_IsTargetAppTest_0010
 * @tc.name: IsTargetApp
 * @tc.desc: IsTargetApp
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_IsTargetAppTest_0010, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::string bundleName = "bundleNameTest";
    std::string appIdentifier = "appIdentifierTest";
    bool res = bundleMgrExtTest.IsTargetAppTest(bundleName, appIdentifier);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: BundleMgrExt_IsTargetAppTest_0020
 * @tc.name: IsTargetAppTest
 * @tc.desc: IsTargetAppTest
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_IsTargetAppTest_0020, Function | SmallTest | Level0)
{
    BundleMgrExtTest bmsExtensionDataMgrTest;
    std::string bundleName = "bundleNameTest";
    std::string appIdentifier = "appIdentifierTest";
    bool res = bmsExtensionDataMgrTest.IsTargetAppTest(bundleName, appIdentifier);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: BundleMgrExt_IsTargetAppTest_0020
 * @tc.name: BmsIsTargetAppTest
 * @tc.desc: BmsIsTargetAppTest
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_IsTargetAppTest_0030, Function | SmallTest | Level0)
{
    BundleMgrExtTest bmsExtensionDataMgrTest;
    std::string bundleName = "bundleNameTest";
    std::string appIdentifier = "appIdentifierTest";
    bool res = bmsExtensionDataMgrTest.BmsIsTargetAppTest(bundleName, appIdentifier);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: BundleMgrExt_IsTargetAppTest_0030
 * @tc.name: IsTargetAppTest
 * @tc.desc: IsTargetAppTest
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_IsTargetAppTest_0040, Function | SmallTest | Level0)
{
    BundleMgrExtTest bmsExtensionDataMgrTest;
    std::string bundleName = "bundleNameTest1";
    std::string appIdentifier = "appIdentifierTest1";
    bool res = bmsExtensionDataMgrTest.IsTargetAppTest(bundleName, appIdentifier);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: BundleMgrExt_IsTargetAppTest_0040
 * @tc.name: BmsIsTargetAppTest
 * @tc.desc: BmsIsTargetAppTest
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_IsTargetAppTest_0050, Function | SmallTest | Level0)
{
    BundleMgrExtTest bmsExtensionDataMgrTest;
    std::string bundleName = "bundleNameTest1";
    std::string appIdentifier = "appIdentifierTest1";
    bool res = bmsExtensionDataMgrTest.BmsIsTargetAppTest(bundleName, appIdentifier);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: BackupBundleData_001
 * @tc.name: BackupBundleData
 * @tc.desc: BackupBundleData
 */
HWTEST_F(BmsExtensionDataMgrTest, BackupBundleData_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    std::string bundleName = "testname";
    int32_t userId = 100;
    int32_t appIndex = 0;
    auto res = bmsExtensionDataMgrTest.BackupBundleData(bundleName, userId, appIndex);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }
}

/**
 * @tc.number: BackupBundleData_002
 * @tc.name: BackupBundleData
 * @tc.desc: BackupBundleData
 */
HWTEST_F(BmsExtensionDataMgrTest, BackupBundleData_002, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::string bundleName = "testname";
    int32_t userId = 100;
    int32_t appIndex = 0;
    auto res = bundleMgrExtTest.BackupBundleData(bundleName, userId, appIndex);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: RecoverBackupBundleData_001
 * @tc.name: RecoverBackupBundleData
 * @tc.desc: RecoverBackupBundleData
 */
HWTEST_F(BmsExtensionDataMgrTest, RecoverBackupBundleData_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    std::string bundleName = "testname";
    int32_t userId = 100;
    int32_t appIndex = 0;
    auto res = bmsExtensionDataMgrTest.RecoverBackupBundleData(bundleName, userId, appIndex);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }
}

/**
 * @tc.number: RecoverBackupBundleData_002
 * @tc.name: RecoverBackupBundleData
 * @tc.desc: RecoverBackupBundleData
 */
HWTEST_F(BmsExtensionDataMgrTest, RecoverBackupBundleData_002, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::string bundleName = "testname";
    int32_t userId = 100;
    int32_t appIndex = 0;
    auto res = bundleMgrExtTest.RecoverBackupBundleData(bundleName, userId, appIndex);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: RemoveBackupBundleData_001
 * @tc.name: RemoveBackupBundleData
 * @tc.desc: RemoveBackupBundleData
 */
HWTEST_F(BmsExtensionDataMgrTest, RemoveBackupBundleData_001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgrTest;
    std::string bundleName = "testname";
    int32_t userId = 100;
    int32_t appIndex = 0;
    auto res = bmsExtensionDataMgrTest.RemoveBackupBundleData(bundleName, userId, appIndex);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(res, ERR_OK);
    } else {
        EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    }
}

/**
 * @tc.number: RemoveBackupBundleData_002
 * @tc.name: RemoveBackupBundleData
 * @tc.desc: RemoveBackupBundleData
 */
HWTEST_F(BmsExtensionDataMgrTest, RemoveBackupBundleData_002, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    std::string bundleName = "testname";
    int32_t userId = 100;
    int32_t appIndex = 0;
    auto res = bundleMgrExtTest.RemoveBackupBundleData(bundleName, userId, appIndex);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: GetLauncherAbilityResourceInfo_0001
 * @tc.name: GetLauncherAbilityResourceInfo
 * @tc.desc: GetLauncherAbilityResourceInfo
 */
HWTEST_F(BmsExtensionDataMgrTest, GetLauncherAbilityResourceInfo_0001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    LauncherAbilityResourceInfo launcherAbilityResourceInfo;
    BundleOptionInfo optiont;
    optiont.bundleName = "bundleNameTest";
    optiont.abilityName = "abilityNameTest";

    ErrCode res = bmsExtensionDataMgr.GetLauncherAbilityResourceInfo(
        optiont, static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ALL), launcherAbilityResourceInfo);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}

/**
 * @tc.number: GetDetermineCloneNumList_0001
 * @tc.name: GetDetermineCloneNumList
 * @tc.desc: GetDetermineCloneNumList
 */
HWTEST_F(BmsExtensionDataMgrTest, GetDetermineCloneNumList_0001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    std::vector<std::tuple<std::string, std::string, uint32_t>> determineCloneNumList;
    EXPECT_NO_THROW(bmsExtensionDataMgr.GetDetermineCloneNumList(determineCloneNumList));
}

/**
 * @tc.number: GetInstallAndRecoverList_0001
 * @tc.name: GetInstallAndRecoverList
 * @tc.desc: GetInstallAndRecoverList
 */
HWTEST_F(BmsExtensionDataMgrTest, GetInstallAndRecoverList_0001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    int32_t userId = USERID;
    std::vector<std::string> bundleList;
    std::vector<std::string> installList;
    std::vector<std::string> recoverList;
    bmsExtensionDataMgr.handler_ = nullptr;
    ErrCode res = bmsExtensionDataMgr.GetInstallAndRecoverList(userId, bundleList, installList, recoverList);
    if (HasBmsExtensionConfig()) {
        EXPECT_TRUE(res);
    } else {
        EXPECT_FALSE(res);
    }

    bmsExtensionDataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = TEST_EXTENSION_NAME;
    int32_t handleTest = TEST_NUMBER_ONE;
    bmsExtensionDataMgr.handler_ = &handleTest;
    res = bmsExtensionDataMgr.GetInstallAndRecoverList(userId, bundleList, installList, recoverList);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: BmsExtensionDataMgr_AllBundleCache_0001
 * @tc.name: GetAllBundleCacheSize
 * @tc.desc: ext unavailable -> ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_AllBundleCache_0001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    int64_t cacheSize = 0;
    ErrCode res = bmsExtensionDataMgr.GetAllBundleCacheSize(USERID, cacheSize);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}

/**
 * @tc.number: BmsExtensionDataMgr_AllBundleCache_0002
 * @tc.name: ClearAllBundleCache
 * @tc.desc: ext unavailable -> ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR
 */
HWTEST_F(BmsExtensionDataMgrTest, BmsExtensionDataMgr_AllBundleCache_0002, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode res = bmsExtensionDataMgr.ClearAllBundleCache(USERID, nullptr);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}
 
/**
* @tc.number: RebuildBundleResourceTable_0001
* @tc.name: RebuildBundleResourceTable
* @tc.desc: RebuildBundleResourceTable
*/
HWTEST_F(BmsExtensionDataMgrTest, RebuildBundleResourceTable_0001, Function | SmallTest | Level0)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    auto res = bmsExtensionDataMgr.RebuildBundleResourceTable();
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}

/**
 * @tc.number: RebuildBundleResourceTable_0002
 * @tc.name: RebuildBundleResourceTable
 * @tc.desc: RebuildBundleResourceTable
 */
HWTEST_F(BmsExtensionDataMgrTest, RebuildBundleResourceTable_0002, Function | SmallTest | Level0)
{
    BundleMgrExtTest bundleMgrExtTest;
    ErrCode res = bundleMgrExtTest.RebuildBundleResourceTable();
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: ConvertShortcutInfosErrCode_0001
 * @tc.name: ConvertShortcutInfosErrCode with ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM
 * @tc.desc: test ConvertShortcutInfosErrCode with ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM (8585217),
 *           triggered by empty bundle name, should return ERR_BUNDLE_MANAGER_PARAM_ERROR
 */
HWTEST_F(BmsExtensionDataMgrTest, ConvertShortcutInfosErrCode_0001, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode ret = bmsExtensionDataMgr.ConvertShortcutInfosErrCode(ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: ConvertShortcutInfosErrCode_0002
 * @tc.name: ConvertShortcutInfosErrCode with ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED
 * @tc.desc: test ConvertShortcutInfosErrCode with ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED (8585218),
 *           triggered by caller not using BMS_UID, should return ERR_BUNDLE_MANAGER_PERMISSION_DENIED
 */
HWTEST_F(BmsExtensionDataMgrTest, ConvertShortcutInfosErrCode_0002, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode ret = bmsExtensionDataMgr.ConvertShortcutInfosErrCode(ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
}

/**
 * @tc.number: ConvertShortcutInfosErrCode_0003
 * @tc.name: ConvertShortcutInfosErrCode with ERR_BUNDLE_MANAGER_EXTENSION_INVALID_USER_ID
 * @tc.desc: test ConvertShortcutInfosErrCode with ERR_BUNDLE_MANAGER_EXTENSION_INVALID_USER_ID (8585605),
 *           triggered by invalid userId, should return ERR_BUNDLE_MANAGER_INVALID_USER_ID
 */
HWTEST_F(BmsExtensionDataMgrTest, ConvertShortcutInfosErrCode_0003, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode ret = bmsExtensionDataMgr.ConvertShortcutInfosErrCode(ERR_BUNDLE_MANAGER_EXTENSION_INVALID_USER_ID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: ConvertShortcutInfosErrCode_0004
 * @tc.name: ConvertShortcutInfosErrCode with unknown error code
 * @tc.desc: test ConvertShortcutInfosErrCode with unknown error code,
 *           should return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsExtensionDataMgrTest, ConvertShortcutInfosErrCode_0004, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode ret = bmsExtensionDataMgr.ConvertShortcutInfosErrCode(9999999);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetShortcutInfos_0001
 * @tc.name: GetShortcutInfos with Init failed
 * @tc.desc: test GetShortcutInfos when Init failed,
 *           should return ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR or ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR
 *           or ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST (if extension returns unknown error)
 */
HWTEST_F(BmsExtensionDataMgrTest, GetShortcutInfos_0001, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    bmsExtensionDataMgr.handler_ = nullptr;
    std::string bundleName = "test.bundle";
    int32_t userId = USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = bmsExtensionDataMgr.GetShortcutInfos(bundleName, userId, shortcutInfos);
#ifdef USE_EXTENSION_DATA
    EXPECT_THAT(ret, testing::AnyOf(
        ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR,
        ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR,
        ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST,
        ERR_BUNDLE_MANAGER_PERMISSION_DENIED));
#else
    EXPECT_THAT(ret, testing::AnyOf(
        ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR,
        ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST));
#endif
}

/**
 * @tc.number: GetShortcutInfos_0002
 * @tc.name: GetShortcutInfos with bundleMgrExtPtr nullptr
 * @tc.desc: test GetShortcutInfos when bundleMgrExtPtr is nullptr,
 *           should return ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR
 */
HWTEST_F(BmsExtensionDataMgrTest, GetShortcutInfos_0002, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    int16_t handleTest = 1;
    bmsExtensionDataMgr.handler_ = &handleTest;
    bmsExtensionDataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = "nonexistent";
    std::string bundleName = "test.bundle";
    int32_t userId = USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = bmsExtensionDataMgr.GetShortcutInfos(bundleName, userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}

/**
 * @tc.number: GetShortcutInfos_ConvertErrCode_0001
 * @tc.name: GetShortcutInfos converts 8585217 to ERR_BUNDLE_MANAGER_PARAM_ERROR
 * @tc.desc: test GetShortcutInfos when bundleMgrExtPtr->GetShortcutInfos returns 8585217
 *           (triggered by empty bundle name), should convert to ERR_BUNDLE_MANAGER_PARAM_ERROR
 */
HWTEST_F(BmsExtensionDataMgrTest, GetShortcutInfos_ConvertErrCode_0001, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    int16_t handleTest = 1;
    bmsExtensionDataMgr.handler_ = &handleTest;
    bmsExtensionDataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = "BundleMgrExtTest";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt("BundleMgrExtTest",
        []() -> std::shared_ptr<BundleMgrExt> { return std::make_shared<BundleMgrExtTest>(); });
    std::string bundleName = "";
    int32_t userId = USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = bmsExtensionDataMgr.GetShortcutInfos(bundleName, userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: GetShortcutInfos_ConvertErrCode_0002
 * @tc.name: GetShortcutInfos converts 8585218 to ERR_BUNDLE_MANAGER_PERMISSION_DENIED
 * @tc.desc: test GetShortcutInfos when bundleMgrExtPtr->GetShortcutInfos returns 8585218
 *           (triggered by special bundle name), should convert to ERR_BUNDLE_MANAGER_PERMISSION_DENIED
 */
HWTEST_F(BmsExtensionDataMgrTest, GetShortcutInfos_ConvertErrCode_0002, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    int16_t handleTest = 1;
    bmsExtensionDataMgr.handler_ = &handleTest;
    bmsExtensionDataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = "BundleMgrExtTest";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt("BundleMgrExtTest",
        []() -> std::shared_ptr<BundleMgrExt> { return std::make_shared<BundleMgrExtTest>(); });
    std::string bundleName = "com.test.permission.denied";
    int32_t userId = USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = bmsExtensionDataMgr.GetShortcutInfos(bundleName, userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
}

/**
 * @tc.number: GetShortcutInfos_ConvertErrCode_0003
 * @tc.name: GetShortcutInfos converts 8585605 to ERR_BUNDLE_MANAGER_INVALID_USER_ID
 * @tc.desc: test GetShortcutInfos when bundleMgrExtPtr->GetShortcutInfos returns 8585605
 *           (triggered by invalid userId), should convert to ERR_BUNDLE_MANAGER_INVALID_USER_ID
 */
HWTEST_F(BmsExtensionDataMgrTest, GetShortcutInfos_ConvertErrCode_0003, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    int16_t handleTest = 1;
    bmsExtensionDataMgr.handler_ = &handleTest;
    bmsExtensionDataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = "BundleMgrExtTest";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt("BundleMgrExtTest",
        []() -> std::shared_ptr<BundleMgrExt> { return std::make_shared<BundleMgrExtTest>(); });
    std::string bundleName = "test.bundle";
    int32_t userId = -1;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = bmsExtensionDataMgr.GetShortcutInfos(bundleName, userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: GetShortcutInfos_ConvertErrCode_0004
 * @tc.name: GetShortcutInfos returns ERR_OK when bundleMgrExtPtr->GetShortcutInfos succeeds
 * @tc.desc: test GetShortcutInfos when bundleMgrExtPtr->GetShortcutInfos returns ERR_OK,
 *           should return ERR_OK and fill shortcutInfos
 */
HWTEST_F(BmsExtensionDataMgrTest, GetShortcutInfos_ConvertErrCode_0004, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    int16_t handleTest = 1;
    bmsExtensionDataMgr.handler_ = &handleTest;
    bmsExtensionDataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = "BundleMgrExtTest";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt("BundleMgrExtTest",
        []() -> std::shared_ptr<BundleMgrExt> { return std::make_shared<BundleMgrExtTest>(); });
    std::string bundleName = "test.bundle";
    int32_t userId = USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = bmsExtensionDataMgr.GetShortcutInfos(bundleName, userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(shortcutInfos.size(), 1u);
}

/**
 * @tc.number: GetShortcutInfos_0003
 * @tc.name: GetShortcutInfos with empty bundleName
 * @tc.desc: test GetShortcutInfos when bundleName is empty,
 *           should return ERR_BUNDLE_MANAGER_PARAM_ERROR
 */
HWTEST_F(BmsExtensionDataMgrTest, GetShortcutInfos_0003, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    int16_t handleTest = 1;
    bmsExtensionDataMgr.handler_ = &handleTest;
    bmsExtensionDataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = "BundleMgrExtTest";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt("BundleMgrExtTest",
        []() -> std::shared_ptr<BundleMgrExt> { return std::make_shared<BundleMgrExtTest>(); });
    std::string bundleName = "";
    int32_t userId = USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = bmsExtensionDataMgr.GetShortcutInfos(bundleName, userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: GetShortcutInfos_ConvertErrCode_0005
 * @tc.name: GetShortcutInfos converts unknown error code to ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST
 * @tc.desc: test GetShortcutInfos when bundleMgrExtPtr->GetShortcutInfos returns unknown error code,
 *           should convert to ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST (default branch)
 */
HWTEST_F(BmsExtensionDataMgrTest, GetShortcutInfos_ConvertErrCode_0005, Function | SmallTest | Level1)
{
    class MockBundleMgrExtUnknownErr : public AppExecFwk::BundleMgrExt {
    public:
        bool CheckApiInfo(const BundleInfo& bundleInfo) override
        {
            return true;
        }

        ErrCode GetShortcutInfos(const std::string &bundleName, int32_t userId,
            std::vector<ShortcutInfo> &shortcutInfos) override
        {
            return 9999999;
        }
    };

    BmsExtensionDataMgr bmsExtensionDataMgr;
    int16_t handleTest = 1;
    bmsExtensionDataMgr.handler_ = &handleTest;
    bmsExtensionDataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = "MockUnknownErrExt";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt("MockUnknownErrExt",
        []() -> std::shared_ptr<BundleMgrExt> { return std::make_shared<MockBundleMgrExtUnknownErr>(); });
    std::string bundleName = "test.bundle";
    int32_t userId = USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = bmsExtensionDataMgr.GetShortcutInfos(bundleName, userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: AddDesktopShortcutInfo_0001
 * @tc.name: AddDesktopShortcutInfo with empty bundleName
 * @tc.desc: test AddDesktopShortcutInfo when bundleName is empty,
 *           should return ERR_BUNDLE_MANAGER_PARAM_ERROR
 */
HWTEST_F(BmsExtensionDataMgrTest, AddDesktopShortcutInfo_0001, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ShortcutInfo shortcutInfo;
    shortcutInfo.bundleName = "";
    int32_t userId = USERID;
    ErrCode ret = bmsExtensionDataMgr.AddDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: AddDesktopShortcutInfo_0002
 * @tc.name: AddDesktopShortcutInfo with bundleMgrExtPtr nullptr
 * @tc.desc: test AddDesktopShortcutInfo when bundleMgrExtPtr is nullptr,
 *           should return ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR
 */
HWTEST_F(BmsExtensionDataMgrTest, AddDesktopShortcutInfo_0002, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    int16_t handleTest = 1;
    bmsExtensionDataMgr.handler_ = &handleTest;
    bmsExtensionDataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = "nonexistent";
    ShortcutInfo shortcutInfo;
    shortcutInfo.bundleName = "test.bundle";
    int32_t userId = USERID;
    ErrCode ret = bmsExtensionDataMgr.AddDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}

/**
 * @tc.number: AddDesktopShortcutInfo_0003
 * @tc.name: AddDesktopShortcutInfo with valid parameters
 * @tc.desc: test AddDesktopShortcutInfo with valid parameters,
 *           should return ERR_OK
 */
HWTEST_F(BmsExtensionDataMgrTest, AddDesktopShortcutInfo_0003, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    int16_t handleTest = 1;
    bmsExtensionDataMgr.handler_ = &handleTest;
    bmsExtensionDataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = "BundleMgrExtTest";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt("BundleMgrExtTest",
        []() -> std::shared_ptr<BundleMgrExt> { return std::make_shared<BundleMgrExtTest>(); });
    ShortcutInfo shortcutInfo;
    shortcutInfo.bundleName = "test.bundle";
    int32_t userId = USERID;
    ErrCode ret = bmsExtensionDataMgr.AddDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: DeleteDesktopShortcutInfo_0001
 * @tc.name: DeleteDesktopShortcutInfo with empty bundleName
 * @tc.desc: test DeleteDesktopShortcutInfo when bundleName is empty,
 *           should return ERR_BUNDLE_MANAGER_PARAM_ERROR
 */
HWTEST_F(BmsExtensionDataMgrTest, DeleteDesktopShortcutInfo_0001, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ShortcutInfo shortcutInfo;
    shortcutInfo.bundleName = "";
    int32_t userId = USERID;
    ErrCode ret = bmsExtensionDataMgr.DeleteDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: DeleteDesktopShortcutInfo_0002
 * @tc.name: DeleteDesktopShortcutInfo with bundleMgrExtPtr nullptr
 * @tc.desc: test DeleteDesktopShortcutInfo when bundleMgrExtPtr is nullptr,
 *           should return ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR
 */
HWTEST_F(BmsExtensionDataMgrTest, DeleteDesktopShortcutInfo_0002, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    int16_t handleTest = 1;
    bmsExtensionDataMgr.handler_ = &handleTest;
    bmsExtensionDataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = "nonexistent";
    ShortcutInfo shortcutInfo;
    shortcutInfo.bundleName = "test.bundle";
    int32_t userId = USERID;
    ErrCode ret = bmsExtensionDataMgr.DeleteDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}

/**
 * @tc.number: DeleteDesktopShortcutInfo_0003
 * @tc.name: DeleteDesktopShortcutInfo with valid parameters
 * @tc.desc: test DeleteDesktopShortcutInfo with valid parameters,
 *           should return ERR_OK
 */
HWTEST_F(BmsExtensionDataMgrTest, DeleteDesktopShortcutInfo_0003, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    int16_t handleTest = 1;
    bmsExtensionDataMgr.handler_ = &handleTest;
    bmsExtensionDataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = "BundleMgrExtTest";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt("BundleMgrExtTest",
        []() -> std::shared_ptr<BundleMgrExt> { return std::make_shared<BundleMgrExtTest>(); });
    ShortcutInfo shortcutInfo;
    shortcutInfo.bundleName = "test.bundle";
    int32_t userId = USERID;
    ErrCode ret = bmsExtensionDataMgr.DeleteDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetAllDesktopShortcutInfos_0002
 * @tc.name: GetAllDesktopShortcutInfos with bundleMgrExtPtr nullptr
 * @tc.desc: test GetAllDesktopShortcutInfos when bundleMgrExtPtr is nullptr,
 *           should return ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR
 */
HWTEST_F(BmsExtensionDataMgrTest, GetAllDesktopShortcutInfos_0002, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    int16_t handleTest = 1;
    bmsExtensionDataMgr.handler_ = &handleTest;
    bmsExtensionDataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = "nonexistent";
    int32_t userId = USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = bmsExtensionDataMgr.GetAllDesktopShortcutInfos(userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
}

/**
 * @tc.number: GetAllDesktopShortcutInfos_0003
 * @tc.name: GetAllDesktopShortcutInfos with valid parameters
 * @tc.desc: test GetAllDesktopShortcutInfos with valid parameters,
 *           should return ERR_OK and populate shortcutInfos with extension data
 */
HWTEST_F(BmsExtensionDataMgrTest, GetAllDesktopShortcutInfos_0003, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    int16_t handleTest = 1;
    bmsExtensionDataMgr.handler_ = &handleTest;
    bmsExtensionDataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = "BundleMgrExtTest";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt("BundleMgrExtTest",
        []() -> std::shared_ptr<BundleMgrExt> { return std::make_shared<BundleMgrExtTest>(); });
    int32_t userId = USERID;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = bmsExtensionDataMgr.GetAllDesktopShortcutInfos(userId, shortcutInfos);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(shortcutInfos.size(), 1u);
    EXPECT_EQ(shortcutInfos[0].bundleName, "test.bundle");
}

/**
 * @tc.number: BMSExtErrorCodeConsistency_0001
 * @tc.name: Verify BMSExt error codes are consistent between test and production
 * @tc.desc: static_assert to ensure test-defined BMSExt error codes match production values,
 *           catching any drift when BMSExt updates its error codes
 */
HWTEST_F(BmsExtensionDataMgrTest, BMSExtErrorCodeConsistency_0001, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    static_assert(ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM ==
        bmsExtensionDataMgr.ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM,
        "ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM mismatch with production");
    static_assert(ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED ==
        bmsExtensionDataMgr.ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED,
        "ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED mismatch with production");
    static_assert(ERR_BUNDLE_MANAGER_EXTENSION_INVALID_USER_ID ==
        bmsExtensionDataMgr.ERR_BUNDLE_MANAGER_EXTENSION_INVALID_USER_ID,
        "ERR_BUNDLE_MANAGER_EXTENSION_INVALID_USER_ID mismatch with production");
    static_assert(ERR_BUNDLE_MANAGER_EXTENSION_PARCEL_FAILED ==
        bmsExtensionDataMgr.ERR_BUNDLE_MANAGER_EXTENSION_PARCEL_FAILED,
        "ERR_BUNDLE_MANAGER_EXTENSION_PARCEL_FAILED mismatch with production");
    static_assert(ERR_BUNDLE_MANAGER_EXTENSION_SHORTCUT_DELETE_FAIL ==
        bmsExtensionDataMgr.ERR_BUNDLE_MANAGER_EXTENSION_SHORTCUT_DELETE_FAIL,
        "ERR_BUNDLE_MANAGER_EXTENSION_SHORTCUT_DELETE_FAIL mismatch with production");
    static_assert(ERR_BUNDLE_MANAGER_EXTENSION_SHORTCUT_UPDATE_FAIL ==
        bmsExtensionDataMgr.ERR_BUNDLE_MANAGER_EXTENSION_SHORTCUT_UPDATE_FAIL,
        "ERR_BUNDLE_MANAGER_EXTENSION_SHORTCUT_UPDATE_FAIL mismatch with production");
    static_assert(ERR_BUNDLE_MANAGER_EXTENSION_BUNDLE_NOT_EXIST ==
        bmsExtensionDataMgr.ERR_BUNDLE_MANAGER_EXTENSION_BUNDLE_NOT_EXIST,
        "ERR_BUNDLE_MANAGER_EXTENSION_BUNDLE_NOT_EXIST mismatch with production");
    static_assert(ERR_BUNDLE_MANAGER_EXTENSION_QUERY_EMPTY ==
        bmsExtensionDataMgr.ERR_BUNDLE_MANAGER_EXTENSION_QUERY_EMPTY,
        "ERR_BUNDLE_MANAGER_EXTENSION_QUERY_EMPTY mismatch with production");
    static_assert(ERR_BUNDLE_MANAGER_EXTENSION_SHORTCUT_NOT_EXIST ==
        bmsExtensionDataMgr.ERR_BUNDLE_MANAGER_EXTENSION_SHORTCUT_NOT_EXIST,
        "ERR_BUNDLE_MANAGER_EXTENSION_SHORTCUT_NOT_EXIST mismatch with production");
    SUCCEED();
}

/**
 * @tc.number: BundleMgrExt_CanOpenLink_Default_0001
 * @tc.name: CanOpenLink default impl returns ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR
 * @tc.desc: test CanOpenLink default implementation
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_CanOpenLink_Default_0001, Function | SmallTest | Level0)
{
    DefaultImplBundleMgrExt defaultBundleMgrExt;
    bool canOpen = false;
    ErrCode res = defaultBundleMgrExt.CanOpenLink("test.link", canOpen);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_GetShortcutInfos_Default_0001
 * @tc.name: GetShortcutInfos default impl returns ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR
 * @tc.desc: test GetShortcutInfos default implementation
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_GetShortcutInfos_Default_0001, Function | SmallTest | Level0)
{
    DefaultImplBundleMgrExt defaultBundleMgrExt;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode res = defaultBundleMgrExt.GetShortcutInfos("test.bundle", USERID, shortcutInfos);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_GetAllDesktopShortcutInfos_Default_0001
 * @tc.name: GetAllDesktopShortcutInfos default impl returns ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR
 * @tc.desc: test GetAllDesktopShortcutInfos default implementation
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_GetAllDesktopShortcutInfos_Default_0001, Function | SmallTest | Level0)
{
    DefaultImplBundleMgrExt defaultBundleMgrExt;
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode res = defaultBundleMgrExt.GetAllDesktopShortcutInfos(USERID, shortcutInfos);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_AddDesktopShortcutInfo_Default_0001
 * @tc.name: AddDesktopShortcutInfo default impl returns ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR
 * @tc.desc: test AddDesktopShortcutInfo default implementation
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_AddDesktopShortcutInfo_Default_0001, Function | SmallTest | Level0)
{
    DefaultImplBundleMgrExt defaultBundleMgrExt;
    ShortcutInfo shortcutInfo;
    ErrCode res = defaultBundleMgrExt.AddDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: BundleMgrExt_DeleteDesktopShortcutInfo_Default_0001
 * @tc.name: DeleteDesktopShortcutInfo default impl returns ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR
 * @tc.desc: test DeleteDesktopShortcutInfo default implementation
 */
HWTEST_F(BmsExtensionDataMgrTest, BundleMgrExt_DeleteDesktopShortcutInfo_Default_0001, Function | SmallTest | Level0)
{
    DefaultImplBundleMgrExt defaultBundleMgrExt;
    ShortcutInfo shortcutInfo;
    ErrCode res = defaultBundleMgrExt.DeleteDesktopShortcutInfo(shortcutInfo, USERID);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: ConvertAddDesktopShortcutErrCode_0001
 * @tc.name: ConvertAddDesktopShortcutErrCode with BMSBroker error codes
 * @tc.desc: test ConvertAddDesktopShortcutErrCode per BMSBroker error mapping:
 *           8585218 -> ERR_BUNDLE_MANAGER_PERMISSION_DENIED, 8585219 -> ERR_BUNDLE_MANAGER_PARAM_ERROR,
 *           8585605 -> ERR_BUNDLE_MANAGER_INVALID_USER_ID, 8585217 -> ERR_BUNDLE_MANAGER_PARAM_ERROR,
 *           8585601 -> ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST, 8585416 -> ERR_BUNDLE_MANAGER_PARAM_ERROR,
 *           unknown -> ERR_BUNDLE_MANAGER_PARAM_ERROR
 */
HWTEST_F(BmsExtensionDataMgrTest, ConvertAddDesktopShortcutErrCode_0001, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    EXPECT_EQ(bmsExtensionDataMgr.ConvertAddDesktopShortcutErrCode(ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED),
        ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    EXPECT_EQ(bmsExtensionDataMgr.ConvertAddDesktopShortcutErrCode(ERR_BUNDLE_MANAGER_EXTENSION_PARCEL_FAILED),
        ERR_BUNDLE_MANAGER_PARAM_ERROR);
    EXPECT_EQ(bmsExtensionDataMgr.ConvertAddDesktopShortcutErrCode(ERR_BUNDLE_MANAGER_EXTENSION_INVALID_USER_ID),
        ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    EXPECT_EQ(bmsExtensionDataMgr.ConvertAddDesktopShortcutErrCode(ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM),
        ERR_BUNDLE_MANAGER_PARAM_ERROR);
    EXPECT_EQ(bmsExtensionDataMgr.ConvertAddDesktopShortcutErrCode(
        ERR_BUNDLE_MANAGER_EXTENSION_BUNDLE_NOT_EXIST), ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_EQ(bmsExtensionDataMgr.ConvertAddDesktopShortcutErrCode(
        ERR_BUNDLE_MANAGER_EXTENSION_SHORTCUT_UPDATE_FAIL), ERR_BUNDLE_MANAGER_PARAM_ERROR);
    EXPECT_EQ(bmsExtensionDataMgr.ConvertAddDesktopShortcutErrCode(9999999),
        ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: ConvertDeleteDesktopShortcutErrCode_0001
 * @tc.name: ConvertDeleteDesktopShortcutErrCode with BMSBroker error codes
 * @tc.desc: test ConvertDeleteDesktopShortcutErrCode per BMSBroker error mapping:
 *           8585218 -> ERR_BUNDLE_MANAGER_PERMISSION_DENIED, 8585219 -> ERR_BUNDLE_MANAGER_PARAM_ERROR,
 *           8585605 -> ERR_BUNDLE_MANAGER_INVALID_USER_ID, 8585217 -> ERR_BUNDLE_MANAGER_PARAM_ERROR,
 *           8585612 -> ERR_BUNDLE_MANAGER_PARAM_ERROR, 8585415 -> ERR_BUNDLE_MANAGER_PARAM_ERROR,
 *           unknown -> ERR_BUNDLE_MANAGER_PARAM_ERROR
 */
HWTEST_F(BmsExtensionDataMgrTest, ConvertDeleteDesktopShortcutErrCode_0001, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    EXPECT_EQ(bmsExtensionDataMgr.ConvertDeleteDesktopShortcutErrCode(ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED),
        ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    EXPECT_EQ(bmsExtensionDataMgr.ConvertDeleteDesktopShortcutErrCode(ERR_BUNDLE_MANAGER_EXTENSION_PARCEL_FAILED),
        ERR_BUNDLE_MANAGER_PARAM_ERROR);
    EXPECT_EQ(bmsExtensionDataMgr.ConvertDeleteDesktopShortcutErrCode(ERR_BUNDLE_MANAGER_EXTENSION_INVALID_USER_ID),
        ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    EXPECT_EQ(bmsExtensionDataMgr.ConvertDeleteDesktopShortcutErrCode(ERR_BUNDLE_MANAGER_EXTENSION_INVALID_PARAM),
        ERR_BUNDLE_MANAGER_PARAM_ERROR);
    EXPECT_EQ(bmsExtensionDataMgr.ConvertDeleteDesktopShortcutErrCode(
        ERR_BUNDLE_MANAGER_EXTENSION_SHORTCUT_NOT_EXIST), ERR_BUNDLE_MANAGER_PARAM_ERROR);
    EXPECT_EQ(bmsExtensionDataMgr.ConvertDeleteDesktopShortcutErrCode(
        ERR_BUNDLE_MANAGER_EXTENSION_SHORTCUT_DELETE_FAIL), ERR_BUNDLE_MANAGER_PARAM_ERROR);
    EXPECT_EQ(bmsExtensionDataMgr.ConvertDeleteDesktopShortcutErrCode(9999999),
        ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: ConvertGetAllDesktopShortcutErrCode_0001
 * @tc.name: ConvertGetAllDesktopShortcutErrCode with BMSBroker error codes
 * @tc.desc: test ConvertGetAllDesktopShortcutErrCode per BMSBroker error mapping:
 *           8585218 -> ERR_BUNDLE_MANAGER_PERMISSION_DENIED, 8585219 -> ERR_BUNDLE_MANAGER_PARAM_ERROR,
 *           8585605 -> ERR_BUNDLE_MANAGER_INVALID_USER_ID, 8585602 (query empty) -> ERR_OK,
 *           unknown -> ERR_BUNDLE_MANAGER_PARAM_ERROR
 */
HWTEST_F(BmsExtensionDataMgrTest, ConvertGetAllDesktopShortcutErrCode_0001, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    EXPECT_EQ(bmsExtensionDataMgr.ConvertGetAllDesktopShortcutErrCode(ERR_BUNDLE_MANAGER_EXTENSION_PERMISSION_DENIED),
        ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
    EXPECT_EQ(bmsExtensionDataMgr.ConvertGetAllDesktopShortcutErrCode(ERR_BUNDLE_MANAGER_EXTENSION_PARCEL_FAILED),
        ERR_BUNDLE_MANAGER_PARAM_ERROR);
    EXPECT_EQ(bmsExtensionDataMgr.ConvertGetAllDesktopShortcutErrCode(ERR_BUNDLE_MANAGER_EXTENSION_INVALID_USER_ID),
        ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    EXPECT_EQ(bmsExtensionDataMgr.ConvertGetAllDesktopShortcutErrCode(ERR_BUNDLE_MANAGER_EXTENSION_QUERY_EMPTY),
        ERR_OK);
    EXPECT_EQ(bmsExtensionDataMgr.ConvertGetAllDesktopShortcutErrCode(9999999),
        ERR_BUNDLE_MANAGER_PARAM_ERROR);
}
} // OHOS
