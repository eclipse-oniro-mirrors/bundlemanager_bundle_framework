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

// access private members (handler_/bmsExtension_) of BmsExtensionDataMgr for testing
#define private public  // NOLINT(G.NAM.03-CPP)

#include <gtest/gtest.h>
#include <memory>
#include <string>
#include <unistd.h>

#include "app_log_wrapper.h"
#include "application_info.h"
#include "bms_extension_client.h"
#include "bms_extension_data_mgr.h"
#include "bms_extension_profile.h"
#include "bundle_mgr_ext.h"
#include "bundle_mgr_ext_register.h"
#include "bundle_mgr_service.h"
#include "inner_bundle_info.h"
#include "inner_bundle_user_info.h"
#include "scope_guard.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;
using OHOS::AAFwk::Want;

namespace {
const std::string MOCK_EXT_QUERY_NAME = "MockQueryExtensionExt";
const std::string MOCK_EXT_ERR_NAME = "MockQueryExtensionErrExt";
const std::string MOCK_EXT_EMPTY_NAME = "MockQueryExtensionEmptyExt";
const std::string MOCK_EXT_CLONE_NAME = "MockQueryExtensionCloneExt";
const std::string UNREGISTERED_EXT_NAME = "UnregisteredExt";
const std::string INLAKE_BUNDLE_NAME = "com.example.inlake";
const std::string INLAKE_EXTENSION_NAME = "InlakeExtAbility";
const std::string INLAKE_CLONE_BUNDLE_NAME = "com.example.inlake.clone";
const std::string INLAKE_CLONE_EXTENSION_NAME = "InlakeCloneExtAbility";
const std::string LOCAL_BUNDLE_NAME = "com.example.local";
const std::string LOCAL_EXTENSION_NAME = "LocalExtAbility";
// mirrors BMS_EXTENSION_PATH in bms_extension_data_mgr.cpp; used only to probe deployment
const std::string REAL_BMS_EXTENSION_PATH = "/system/etc/app/bms-extensions.json";
constexpr int32_t TEST_USERID = 100;
constexpr int32_t LOCAL_HIT_APP_INDEX = 1;
} // namespace

namespace OHOS {
class BmsExtensionQueryTest : public testing::Test {
public:
    BmsExtensionQueryTest();
    ~BmsExtensionQueryTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

BmsExtensionQueryTest::BmsExtensionQueryTest()
{}

BmsExtensionQueryTest::~BmsExtensionQueryTest()
{}

void BmsExtensionQueryTest::SetUpTestCase()
{}

void BmsExtensionQueryTest::TearDownTestCase()
{}

void BmsExtensionQueryTest::SetUp()
{}

void BmsExtensionQueryTest::TearDown()
{
    BmsExtensionDataMgr::handler_ = nullptr;
    BmsExtensionDataMgr::bmsExtension_ = BmsExtension();
}

// mock in-lake extension which returns fixed results
class MockQueryExtensionExt : public BundleMgrExt {
public:
    bool CheckApiInfo(const BundleInfo &bundleInfo) override
    {
        return true;
    }

    ErrCode QueryExtensionAbilityInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &extensionInfos) override
    {
        ExtensionAbilityInfo info;
        info.bundleName = INLAKE_BUNDLE_NAME;
        info.name = INLAKE_EXTENSION_NAME;
        info.appIndex = 0;
        extensionInfos.push_back(info);
        return ERR_OK;
    }
};

// mock in-lake extension which always fails
class MockQueryExtensionErrExt : public BundleMgrExt {
public:
    bool CheckApiInfo(const BundleInfo &bundleInfo) override
    {
        return true;
    }

    ErrCode QueryExtensionAbilityInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &extensionInfos) override
    {
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
};

// mock extension which returns a result with a fixed non-zero appIndex
class MockQueryExtensionCloneExt : public BundleMgrExt {
public:
    bool CheckApiInfo(const BundleInfo &bundleInfo) override
    {
        return true;
    }

    ErrCode QueryExtensionAbilityInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &extensionInfos) override
    {
        ExtensionAbilityInfo info;
        info.bundleName = INLAKE_CLONE_BUNDLE_NAME;
        info.name = INLAKE_CLONE_EXTENSION_NAME;
        info.appIndex = LOCAL_HIT_APP_INDEX;
        extensionInfos.push_back(info);
        return ERR_OK;
    }
};

// mock extension which succeeds but returns no result
class MockQueryExtensionEmptyExt : public BundleMgrExt {
public:
    bool CheckApiInfo(const BundleInfo &bundleInfo) override
    {
        return true;
    }

    ErrCode QueryExtensionAbilityInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &extensionInfos) override
    {
        return ERR_OK;
    }
};

// subclass which does not override the new stub method
class MockNotOverriddenExt : public BundleMgrExt {
public:
    bool CheckApiInfo(const BundleInfo &bundleInfo) override
    {
        return true;
    }
};

// flags received by the bms extension stub from the host fallback path
int32_t g_capturedExtQueryFlags = -1;

// mock extension which records flags passed by host and returns a fixed result
class MockFlagCaptureExt : public BundleMgrExt {
public:
    bool CheckApiInfo(const BundleInfo &bundleInfo) override
    {
        return true;
    }

    ErrCode QueryExtensionAbilityInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &extensionInfos) override
    {
        g_capturedExtQueryFlags = flags;
        ExtensionAbilityInfo info;
        info.bundleName = INLAKE_BUNDLE_NAME;
        info.name = INLAKE_EXTENSION_NAME;
        info.appIndex = 0;
        extensionInfos.push_back(info);
        return ERR_OK;
    }
};

static void ResetDataMgrState(BmsExtensionDataMgr &dataMgr)
{
    BmsExtensionDataMgr::handler_ = nullptr;
    dataMgr.bmsExtension_ = BmsExtension();
}

// point the bms-extension dispatch to the registered mock named extName
static void SetupBmsExtensionStub(const std::string &extName)
{
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = extName;
}

// swap in a fresh service dataMgr with TEST_USERID available; returns the old one for restore
static std::shared_ptr<BundleDataMgr> SwapServiceDataMgr()
{
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = service->dataMgr_;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    service->dataMgr_ = dataMgr;
    dataMgr->AddUserId(TEST_USERID);
    return oldDataMgr;
}

// inject a locally installed bundle with one extension matching LOCAL_EXTENSION_NAME
static void InstallLocalExtensionBundle(const std::shared_ptr<BundleDataMgr> &dataMgr)
{
    InnerBundleInfo innerInfo;
    innerInfo.baseApplicationInfo_ = std::make_shared<ApplicationInfo>();
    innerInfo.baseApplicationInfo_->bundleName = LOCAL_BUNDLE_NAME;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = LOCAL_BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = TEST_USERID;
    userInfo.bundleUserInfo.enabled = true;
    innerInfo.innerBundleUserInfos_[LOCAL_BUNDLE_NAME + Constants::FILE_UNDERLINE +
        std::to_string(TEST_USERID)] = userInfo;
    InnerExtensionInfo innerExt;
    innerExt.bundleName = LOCAL_BUNDLE_NAME;
    innerExt.moduleName = "entry";
    innerExt.name = LOCAL_EXTENSION_NAME;
    innerInfo.baseExtensionInfos_[LOCAL_EXTENSION_NAME] = innerExt;
    dataMgr->bundleInfos_[LOCAL_BUNDLE_NAME] = innerInfo;
}

// probe whether a real bms-extension library is deployed on this image; once deployed,
// Init() reloads it from the fixed profile path regardless of in-process static resets,
// and the dispatch target (which may or may not override the new stub method) is not
// controlled by the test
static bool IsRealBmsExtensionDeployed()
{
    BmsExtensionProfile profile;
    BmsExtension probeExtension;
    if (profile.ParseBmsExtension(REAL_BMS_EXTENSION_PATH, probeExtension) != ERR_OK) {
        return false;
    }
    return access(probeExtension.bmsExtensionBundleMgr.lib64Path.c_str(), F_OK) == 0 ||
        access(probeExtension.bmsExtensionBundleMgr.libPath.c_str(), F_OK) == 0;
}

/**
 * @tc.number: QueryExtensionAbilityInfosStubDefault_0100
 * @tc.name: QueryExtensionAbilityInfosStubDefault_0100
 * @tc.desc: test stub default implementation of QueryExtensionAbilityInfos
 */
HWTEST_F(BmsExtensionQueryTest, QueryExtensionAbilityInfosStubDefault_0100, Function | SmallTest | Level1)
{
    MockNotOverriddenExt ext;
    Want want;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto ret = ext.QueryExtensionAbilityInfos(want, 0, 0, extensionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
}

/**
 * @tc.number: QueryExtensionAbilityInfosDataMgr_0100
 * @tc.name: QueryExtensionAbilityInfosDataMgr_0100
 * @tc.desc: test QueryExtensionAbilityInfos when no bms-extension library is loadable;
 *           skipped when a real extension is deployed on the image
 */
HWTEST_F(BmsExtensionQueryTest, QueryExtensionAbilityInfosDataMgr_0100, Function | SmallTest | Level1)
{
    if (IsRealBmsExtensionDeployed()) {
        GTEST_SKIP() << "real bms-extension is deployed, not-loaded state cannot be constructed";
    }
    BmsExtensionDataMgr dataMgr;
    ResetDataMgrState(dataMgr);
    Want want;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto ret = dataMgr.QueryExtensionAbilityInfos(want, 0, 0, extensionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INSTALL_FAILED_BUNDLE_EXTENSION_NOT_EXISTED);
}

/**
 * @tc.number: QueryExtensionAbilityInfosDataMgr_0200
 * @tc.name: QueryExtensionAbilityInfosDataMgr_0200
 * @tc.desc: test QueryExtensionAbilityInfos dispatches to registered extension
 */
HWTEST_F(BmsExtensionQueryTest, QueryExtensionAbilityInfosDataMgr_0200, Function | SmallTest | Level1)
{
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(MOCK_EXT_QUERY_NAME,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockQueryExtensionExt>();
        });
    BmsExtensionDataMgr dataMgr;
    ResetDataMgrState(dataMgr);
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(1);
    dataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = MOCK_EXT_QUERY_NAME;

    Want want;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto ret = dataMgr.QueryExtensionAbilityInfos(want, 0, 0, extensionInfos);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(extensionInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(extensionInfos[0].bundleName, INLAKE_BUNDLE_NAME);
    EXPECT_EQ(extensionInfos[0].name, INLAKE_EXTENSION_NAME);
}

/**
 * @tc.number: QueryExtensionAbilityInfosDataMgr_0300
 * @tc.name: QueryExtensionAbilityInfosDataMgr_0300
 * @tc.desc: test QueryExtensionAbilityInfos propagates extension error code
 */
HWTEST_F(BmsExtensionQueryTest, QueryExtensionAbilityInfosDataMgr_0300, Function | SmallTest | Level1)
{
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(MOCK_EXT_ERR_NAME,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockQueryExtensionErrExt>();
        });
    BmsExtensionDataMgr dataMgr;
    ResetDataMgrState(dataMgr);
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(1);
    dataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = MOCK_EXT_ERR_NAME;

    Want want;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto ret = dataMgr.QueryExtensionAbilityInfos(want, 0, 0, extensionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: QueryExtensionAbilityInfosDataMgr_0400
 * @tc.name: QueryExtensionAbilityInfosDataMgr_0400
 * @tc.desc: test QueryExtensionAbilityInfos returns nullptr error when extension is not registered
 */
HWTEST_F(BmsExtensionQueryTest, QueryExtensionAbilityInfosDataMgr_0400, Function | SmallTest | Level1)
{
    BmsExtensionDataMgr dataMgr;
    ResetDataMgrState(dataMgr);
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(1);
    dataMgr.bmsExtension_.bmsExtensionBundleMgr.extensionName = UNREGISTERED_EXT_NAME;

    Want want;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto ret = dataMgr.QueryExtensionAbilityInfos(want, 0, 0, extensionInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: QueryExtensionAbilityInfosClient_0100
 * @tc.name: QueryExtensionAbilityInfosClient_0100
 * @tc.desc: test BmsExtensionClient::QueryExtensionAbilityInfos when service dataMgr is unavailable
 */
HWTEST_F(BmsExtensionQueryTest, QueryExtensionAbilityInfosClient_0100, Function | SmallTest | Level1)
{
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = service->dataMgr_;
    service->dataMgr_ = nullptr;
    ScopeGuard stateGuard([&] {
        service->dataMgr_ = oldDataMgr;
    });

    BmsExtensionClient client;
    Want want;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto ret = client.QueryExtensionAbilityInfos(want, 0, 0, extensionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: QueryExtensionAbilityInfoOptimalFlagConvert_0100
 * @tc.name: QueryExtensionAbilityInfoOptimalFlagConvert_0100
 * @tc.desc: host converts ExtensionAbilityInfoFlag to GetExtensionAbilityInfoFlag before bms ext query
 */
HWTEST_F(BmsExtensionQueryTest, QueryExtensionAbilityInfoOptimalFlagConvert_0100,
    Function | SmallTest | Level1)
{
    const std::string captureExtName = "MockFlagCaptureExt";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(captureExtName,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockFlagCaptureExt>();
        });
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = captureExtName;

    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = service->dataMgr_;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    service->dataMgr_ = dataMgr;
    dataMgr->AddUserId(100);
    setuid(Constants::FOUNDATION_UID);
    ScopeGuard stateGuard([&] {
        setuid(Constants::ROOT_UID);
        service->dataMgr_ = oldDataMgr;
    });

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    Want want;
    ExtensionAbilityInfo extensionInfo;
    int32_t oldFlag = GET_EXTENSION_INFO_WITH_PERMISSION | GET_EXTENSION_INFO_WITH_APPLICATION |
        GET_EXTENSION_INFO_WITH_METADATA | GET_EXTENSION_INFO_WITH_SKILL_URI | GET_EXTENSION_INFO_WITH_SKILL;
    g_capturedExtQueryFlags = -1;
    ErrCode ret = hostImpl->QueryExtensionAbilityInfoOptimal(want, oldFlag, 100, extensionInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(extensionInfo.bundleName, INLAKE_BUNDLE_NAME);
    uint32_t expectedFlag =
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_PERMISSION) |
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_APPLICATION) |
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_METADATA) |
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_SKILL_URI) |
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_SKILL);
    EXPECT_EQ(static_cast<uint32_t>(g_capturedExtQueryFlags), expectedFlag);
}

/**
 * @tc.number: QueryExtensionAbilityInfoOptimalFlagConvert_0200
 * @tc.name: QueryExtensionAbilityInfoOptimalFlagConvert_0200
 * @tc.desc: host converts no flag to GetExtensionAbilityInfoFlag default value
 */
HWTEST_F(BmsExtensionQueryTest, QueryExtensionAbilityInfoOptimalFlagConvert_0200,
    Function | SmallTest | Level1)
{
    const std::string captureExtName = "MockFlagCaptureExt";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(captureExtName,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockFlagCaptureExt>();
        });
    SetupBmsExtensionStub(captureExtName);

    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = SwapServiceDataMgr();
    setuid(Constants::FOUNDATION_UID);
    ScopeGuard stateGuard([&] {
        setuid(Constants::ROOT_UID);
        service->dataMgr_ = oldDataMgr;
    });

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    Want want;
    ExtensionAbilityInfo extensionInfo;
    g_capturedExtQueryFlags = -1;
    ErrCode ret = hostImpl->QueryExtensionAbilityInfoOptimal(want, 0, TEST_USERID, extensionInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(static_cast<uint32_t>(g_capturedExtQueryFlags),
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_DEFAULT));
}

/**
 * @tc.number: QueryExtensionAbilityInfoOptimalFlagConvert_0300
 * @tc.name: QueryExtensionAbilityInfoOptimalFlagConvert_0300
 * @tc.desc: host converts each single ExtensionAbilityInfoFlag bit to the mapped bit
 */
HWTEST_F(BmsExtensionQueryTest, QueryExtensionAbilityInfoOptimalFlagConvert_0300,
    Function | SmallTest | Level1)
{
    const std::string captureExtName = "MockFlagCaptureExt";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(captureExtName,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockFlagCaptureExt>();
        });
    SetupBmsExtensionStub(captureExtName);

    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = SwapServiceDataMgr();
    setuid(Constants::FOUNDATION_UID);
    ScopeGuard stateGuard([&] {
        setuid(Constants::ROOT_UID);
        service->dataMgr_ = oldDataMgr;
    });

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    Want want;
    ExtensionAbilityInfo extensionInfo;
    struct FlagCase {
        uint32_t input;
        GetExtensionAbilityInfoFlag mapped;
    };
    const std::vector<FlagCase> cases = {
        {GET_EXTENSION_INFO_WITH_PERMISSION,
            GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_PERMISSION},
        {GET_EXTENSION_INFO_WITH_APPLICATION,
            GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_APPLICATION},
        {GET_EXTENSION_INFO_WITH_METADATA,
            GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_METADATA},
        {GET_EXTENSION_INFO_WITH_SKILL_URI,
            GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_SKILL_URI},
        {GET_EXTENSION_INFO_WITH_SKILL,
            GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_SKILL},
    };
    for (const auto &flagCase : cases) {
        g_capturedExtQueryFlags = -1;
        ErrCode ret = hostImpl->QueryExtensionAbilityInfoOptimal(
            want, static_cast<int32_t>(flagCase.input), TEST_USERID, extensionInfo);
        EXPECT_EQ(ret, ERR_OK);
        uint32_t expectedFlag = static_cast<uint32_t>(
            GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_DEFAULT) |
            static_cast<uint32_t>(flagCase.mapped);
        EXPECT_EQ(static_cast<uint32_t>(g_capturedExtQueryFlags), expectedFlag);
    }
}

/**
 * @tc.number: QueryExtensionAbilityInfoOptimalLocalHit_0100
 * @tc.name: QueryExtensionAbilityInfoOptimalLocalHit_0100
 * @tc.desc: local query hit short-circuits the bms extension fallback
 */
HWTEST_F(BmsExtensionQueryTest, QueryExtensionAbilityInfoOptimalLocalHit_0100,
    Function | SmallTest | Level1)
{
    const std::string captureExtName = "MockFlagCaptureExt";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(captureExtName,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockFlagCaptureExt>();
        });
    SetupBmsExtensionStub(captureExtName);

    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = SwapServiceDataMgr();
    InstallLocalExtensionBundle(service->dataMgr_);
    setuid(Constants::FOUNDATION_UID);
    ScopeGuard stateGuard([&] {
        setuid(Constants::ROOT_UID);
        service->dataMgr_ = oldDataMgr;
    });

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    Want want;
    ElementName element;
    element.SetBundleName(LOCAL_BUNDLE_NAME);
    element.SetAbilityName(LOCAL_EXTENSION_NAME);
    want.SetElement(element);
    ExtensionAbilityInfo extensionInfo;
    g_capturedExtQueryFlags = -1;
    ErrCode ret = hostImpl->QueryExtensionAbilityInfoOptimal(want, 0, TEST_USERID, extensionInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(extensionInfo.bundleName, LOCAL_BUNDLE_NAME);
    EXPECT_EQ(extensionInfo.name, LOCAL_EXTENSION_NAME);
    // local hit: the bms extension stub must not be queried
    EXPECT_EQ(g_capturedExtQueryFlags, -1);
}

/**
 * @tc.number: QueryExtensionAbilityInfoOptimalFallback_0100
 * @tc.name: QueryExtensionAbilityInfoOptimalFallback_0100
 * @tc.desc: extension query error keeps the no-match result
 */
HWTEST_F(BmsExtensionQueryTest, QueryExtensionAbilityInfoOptimalFallback_0100,
    Function | SmallTest | Level1)
{
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(MOCK_EXT_ERR_NAME,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockQueryExtensionErrExt>();
        });
    SetupBmsExtensionStub(MOCK_EXT_ERR_NAME);

    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = SwapServiceDataMgr();
    setuid(Constants::FOUNDATION_UID);
    ScopeGuard stateGuard([&] {
        setuid(Constants::ROOT_UID);
        service->dataMgr_ = oldDataMgr;
    });

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    Want want;
    ExtensionAbilityInfo extensionInfo;
    ErrCode ret = hostImpl->QueryExtensionAbilityInfoOptimal(want, 0, TEST_USERID, extensionInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: QueryExtensionAbilityInfoOptimalFallback_0200
 * @tc.name: QueryExtensionAbilityInfoOptimalFallback_0200
 * @tc.desc: extension query returning empty result keeps the no-match result
 */
HWTEST_F(BmsExtensionQueryTest, QueryExtensionAbilityInfoOptimalFallback_0200,
    Function | SmallTest | Level1)
{
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(MOCK_EXT_EMPTY_NAME,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockQueryExtensionEmptyExt>();
        });
    SetupBmsExtensionStub(MOCK_EXT_EMPTY_NAME);

    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = SwapServiceDataMgr();
    setuid(Constants::FOUNDATION_UID);
    ScopeGuard stateGuard([&] {
        setuid(Constants::ROOT_UID);
        service->dataMgr_ = oldDataMgr;
    });

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    Want want;
    ExtensionAbilityInfo extensionInfo;
    ErrCode ret = hostImpl->QueryExtensionAbilityInfoOptimal(want, 0, TEST_USERID, extensionInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: QueryCloneExtensionAbilityInfoWithAppIndex_0100
 * @tc.name: QueryCloneExtensionAbilityInfoWithAppIndex_0100
 * @tc.desc: empty element name returns param error before any query
 */
HWTEST_F(BmsExtensionQueryTest, QueryCloneExtensionAbilityInfoWithAppIndex_0100,
    Function | SmallTest | Level1)
{
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = SwapServiceDataMgr();
    ScopeGuard stateGuard([&] {
        service->dataMgr_ = oldDataMgr;
    });

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    ElementName element;
    ExtensionAbilityInfo extensionInfo;
    ErrCode ret = hostImpl->QueryCloneExtensionAbilityInfoWithAppIndex(
        element, 0, 0, extensionInfo, TEST_USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: QueryCloneExtensionAbilityInfoWithAppIndexLocalHit_0100
 * @tc.name: QueryCloneExtensionAbilityInfoWithAppIndexLocalHit_0100
 * @tc.desc: local explicit query hit returns local result without bms extension fallback
 */
HWTEST_F(BmsExtensionQueryTest, QueryCloneExtensionAbilityInfoWithAppIndexLocalHit_0100,
    Function | SmallTest | Level1)
{
    const std::string captureExtName = "MockFlagCaptureExt";
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(captureExtName,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockFlagCaptureExt>();
        });
    SetupBmsExtensionStub(captureExtName);

    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = SwapServiceDataMgr();
    InstallLocalExtensionBundle(service->dataMgr_);
    ScopeGuard stateGuard([&] {
        service->dataMgr_ = oldDataMgr;
    });

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    ElementName element;
    element.SetBundleName(LOCAL_BUNDLE_NAME);
    element.SetAbilityName(LOCAL_EXTENSION_NAME);
    ExtensionAbilityInfo extensionInfo;
    g_capturedExtQueryFlags = -1;
    ErrCode ret = hostImpl->QueryCloneExtensionAbilityInfoWithAppIndex(
        element, 0, 0, extensionInfo, TEST_USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(extensionInfo.bundleName, LOCAL_BUNDLE_NAME);
    EXPECT_EQ(extensionInfo.name, LOCAL_EXTENSION_NAME);
    // local hit: the bms extension stub must not be queried
    EXPECT_EQ(g_capturedExtQueryFlags, -1);
}

/**
 * @tc.number: QueryCloneExtensionAbilityInfoWithAppIndexFallback_0100
 * @tc.name: QueryCloneExtensionAbilityInfoWithAppIndexFallback_0100
 * @tc.desc: local miss falls back to bms extension and matches the requested appIndex
 */
HWTEST_F(BmsExtensionQueryTest, QueryCloneExtensionAbilityInfoWithAppIndexFallback_0100,
    Function | SmallTest | Level1)
{
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(MOCK_EXT_CLONE_NAME,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockQueryExtensionCloneExt>();
        });
    SetupBmsExtensionStub(MOCK_EXT_CLONE_NAME);

    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = SwapServiceDataMgr();
    ScopeGuard stateGuard([&] {
        service->dataMgr_ = oldDataMgr;
    });

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    ElementName element;
    element.SetBundleName(INLAKE_CLONE_BUNDLE_NAME);
    element.SetAbilityName(INLAKE_CLONE_EXTENSION_NAME);
    ExtensionAbilityInfo extensionInfo;
    ErrCode ret = hostImpl->QueryCloneExtensionAbilityInfoWithAppIndex(
        element, 0, LOCAL_HIT_APP_INDEX, extensionInfo, TEST_USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(extensionInfo.bundleName, INLAKE_CLONE_BUNDLE_NAME);
    EXPECT_EQ(extensionInfo.name, INLAKE_CLONE_EXTENSION_NAME);
    EXPECT_EQ(extensionInfo.appIndex, LOCAL_HIT_APP_INDEX);
}

/**
 * @tc.number: QueryCloneExtensionAbilityInfoWithAppIndexFallback_0200
 * @tc.name: QueryCloneExtensionAbilityInfoWithAppIndexFallback_0200
 * @tc.desc: extension result with mismatched appIndex keeps the no-match result
 */
HWTEST_F(BmsExtensionQueryTest, QueryCloneExtensionAbilityInfoWithAppIndexFallback_0200,
    Function | SmallTest | Level1)
{
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(MOCK_EXT_CLONE_NAME,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockQueryExtensionCloneExt>();
        });
    SetupBmsExtensionStub(MOCK_EXT_CLONE_NAME);

    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = SwapServiceDataMgr();
    ScopeGuard stateGuard([&] {
        service->dataMgr_ = oldDataMgr;
    });

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    ElementName element;
    element.SetBundleName(INLAKE_CLONE_BUNDLE_NAME);
    element.SetAbilityName(INLAKE_CLONE_EXTENSION_NAME);
    ExtensionAbilityInfo extensionInfo;
    ErrCode ret = hostImpl->QueryCloneExtensionAbilityInfoWithAppIndex(
        element, 0, LOCAL_HIT_APP_INDEX + 1, extensionInfo, TEST_USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: QueryCloneExtensionAbilityInfoWithAppIndexFallback_0300
 * @tc.name: QueryCloneExtensionAbilityInfoWithAppIndexFallback_0300
 * @tc.desc: extension query error keeps the no-match result
 */
HWTEST_F(BmsExtensionQueryTest, QueryCloneExtensionAbilityInfoWithAppIndexFallback_0300,
    Function | SmallTest | Level1)
{
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(MOCK_EXT_ERR_NAME,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockQueryExtensionErrExt>();
        });
    SetupBmsExtensionStub(MOCK_EXT_ERR_NAME);

    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = SwapServiceDataMgr();
    ScopeGuard stateGuard([&] {
        service->dataMgr_ = oldDataMgr;
    });

    auto hostImpl = std::make_unique<BundleMgrHostImpl>();
    ElementName element;
    element.SetBundleName(INLAKE_CLONE_BUNDLE_NAME);
    element.SetAbilityName(INLAKE_CLONE_EXTENSION_NAME);
    ExtensionAbilityInfo extensionInfo;
    ErrCode ret = hostImpl->QueryCloneExtensionAbilityInfoWithAppIndex(
        element, 0, LOCAL_HIT_APP_INDEX, extensionInfo, TEST_USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: QueryExtensionAbilityInfosClient_0200
 * @tc.name: QueryExtensionAbilityInfosClient_0200
 * @tc.desc: invalid userId is rejected before the extension query
 */
HWTEST_F(BmsExtensionQueryTest, QueryExtensionAbilityInfosClient_0200, Function | SmallTest | Level1)
{
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = SwapServiceDataMgr();
    ScopeGuard stateGuard([&] {
        service->dataMgr_ = oldDataMgr;
    });

    BmsExtensionClient client;
    Want want;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto ret = client.QueryExtensionAbilityInfos(want, 0, TEST_USERID + 1, extensionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: QueryExtensionAbilityInfosClient_0300
 * @tc.name: QueryExtensionAbilityInfosClient_0300
 * @tc.desc: ALL_USERID skips user resolution and dispatches to the registered extension
 */
HWTEST_F(BmsExtensionQueryTest, QueryExtensionAbilityInfosClient_0300, Function | SmallTest | Level1)
{
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(MOCK_EXT_QUERY_NAME,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockQueryExtensionExt>();
        });
    SetupBmsExtensionStub(MOCK_EXT_QUERY_NAME);

    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = SwapServiceDataMgr();
    ScopeGuard stateGuard([&] {
        service->dataMgr_ = oldDataMgr;
    });

    BmsExtensionClient client;
    Want want;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto ret = client.QueryExtensionAbilityInfos(want, 0, Constants::ALL_USERID, extensionInfos);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(extensionInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(extensionInfos[0].bundleName, INLAKE_BUNDLE_NAME);
}

/**
 * @tc.number: QueryExtensionAbilityInfosClient_0400
 * @tc.name: QueryExtensionAbilityInfosClient_0400
 * @tc.desc: bundle existing locally is not queried from the bms extension
 */
HWTEST_F(BmsExtensionQueryTest, QueryExtensionAbilityInfosClient_0400, Function | SmallTest | Level1)
{
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = SwapServiceDataMgr();
    InstallLocalExtensionBundle(service->dataMgr_);
    ScopeGuard stateGuard([&] {
        service->dataMgr_ = oldDataMgr;
    });

    BmsExtensionClient client;
    Want want;
    ElementName element;
    element.SetBundleName(LOCAL_BUNDLE_NAME);
    want.SetElement(element);
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto ret = client.QueryExtensionAbilityInfos(want, 0, TEST_USERID, extensionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
}

/**
 * @tc.number: QueryExtensionAbilityInfosClient_0500
 * @tc.name: QueryExtensionAbilityInfosClient_0500
 * @tc.desc: extension error code is propagated by the client
 */
HWTEST_F(BmsExtensionQueryTest, QueryExtensionAbilityInfosClient_0500, Function | SmallTest | Level1)
{
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(MOCK_EXT_ERR_NAME,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockQueryExtensionErrExt>();
        });
    SetupBmsExtensionStub(MOCK_EXT_ERR_NAME);

    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto oldDataMgr = SwapServiceDataMgr();
    ScopeGuard stateGuard([&] {
        service->dataMgr_ = oldDataMgr;
    });

    BmsExtensionClient client;
    Want want;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto ret = client.QueryExtensionAbilityInfos(want, 0, TEST_USERID, extensionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}
} // namespace OHOS
