/*
 * Copyright (c) 2025-2026 Huawei Device Co., Ltd.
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
#define protected public

#include <gtest/gtest.h>

#include "bundle_mgr_client.h"
#include "bundle_mgr_client_impl.h"

#include <cerrno>
#include <cstdio>
#include <fstream>
#include <unistd.h>

#include "app_log_wrapper.h"
#include "app_log_tag_wrapper.h"
#include "bundle_constants.h"
#include "bundle_mgr_interface.h"
#include "bundle_mgr_proxy.h"
#include "bundle_mgr_service.h"
#include "bundle_mgr_service_death_recipient.h"
#include "iservice_registry.h"
#include "nlohmann/json.hpp"
#include "system_ability_definition.h"

using namespace testing::ext;

namespace OHOS {
namespace AppExecFwk {
const int32_t USERID = 100;

class BundleMgrClientImplTest : public testing::Test {
public:
    BundleMgrClientImplTest() = default;
    ~BundleMgrClientImplTest() = default;
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
    const std::shared_ptr<BundleDataMgr> GetBundleDataMgr() const;

private:
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
};

class MockEventCallback : public BundleEventCallbackHost {
public:
    MockEventCallback() = default;
    virtual ~MockEventCallback() = default;
    void OnReceiveEvent(const EventFwk::CommonEventData eventData) override;
    bool IsCalled() const { return isCalled_; }
    void Reset() { isCalled_ = false; }
private:
    bool isCalled_ = false;
};

void MockEventCallback::OnReceiveEvent(const EventFwk::CommonEventData eventData)
{
    isCalled_ = true;
    std::cout << "MockEventCallback::OnReceiveEvent" << std::endl;
}

const std::shared_ptr<BundleDataMgr> BundleMgrClientImplTest::GetBundleDataMgr() const
{
    EXPECT_NE(bundleMgrService_->GetDataMgr(), nullptr);
    return bundleMgrService_->GetDataMgr();
}

std::shared_ptr<BundleMgrService> BundleMgrClientImplTest::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();

void BundleMgrClientImplTest::SetUpTestCase()
{
    if (!bundleMgrService_->IsServiceReady()) {
        bundleMgrService_->OnStart();
        bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    }
}

void BundleMgrClientImplTest::TearDownTestCase()
{
    bundleMgrService_->OnStop();
    sleep(1);
}

void BundleMgrClientImplTest::SetUp()
{
}

void BundleMgrClientImplTest::TearDown()
{
}

/**
 * @tc.number: Bundle_Mgr_Client_Impl_Test_0100
 * @tc.name: test the CreateBundleDataDirWithEl
 * @tc.desc: 1. CreateBundleDataDirWithEl
 */
HWTEST_F(BundleMgrClientImplTest, Bundle_Mgr_Client_Impl_Test_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    int32_t userId = 0;
    DataDirEl dirEl = DataDirEl::EL5;
    auto ret = bundleMgrClientImpl->CreateBundleDataDirWithEl(userId, dirEl);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
}

/**
 * @tc.number: Bundle_Mgr_Client_Impl_Test_0200
 * @tc.name: test the GetBundlePackInfo
 * @tc.desc: 1. GetBundlePackInfo
 */
HWTEST_F(BundleMgrClientImplTest, Bundle_Mgr_Client_Impl_Test_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    std::string bundleName = "com.example.bundle.wrong";
    BundlePackFlag flag = BundlePackFlag::GET_PACK_INFO_ALL;
    BundlePackInfo bundlePackInfo;
    int32_t userId = 101;
    auto ret = bundleMgrClientImpl->GetBundlePackInfo(bundleName, flag, bundlePackInfo, userId);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: Bundle_Mgr_Client_Impl_Test_0300
 * @tc.name: test the GetHapModuleInfo
 * @tc.desc: 1. GetHapModuleInfo
 */
HWTEST_F(BundleMgrClientImplTest, Bundle_Mgr_Client_Impl_Test_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    std::string bundleName = "com.example.bundle.wrong";
    std::string hapName = "entry";
    HapModuleInfo hapModuleInfo;
    auto ret = bundleMgrClientImpl->GetHapModuleInfo(bundleName, hapName, hapModuleInfo);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: Bundle_Mgr_Client_Impl_Test_0400
 * @tc.name: test the GetProfileFromExtension
 * @tc.desc: 1. GetProfileFromExtension
 */
HWTEST_F(BundleMgrClientImplTest, Bundle_Mgr_Client_Impl_Test_0400, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    ExtensionAbilityInfo extensionInfo;
    std::string metadataName = "profile";
    std::vector<std::string> profileInfos;
    auto ret = bundleMgrClientImpl->GetProfileFromExtension(extensionInfo, metadataName, profileInfos);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: Bundle_Mgr_Client_Impl_Test_0500
 * @tc.name: test the GetProfileFromAbility
 * @tc.desc: 1. GetProfileFromAbility
 */
HWTEST_F(BundleMgrClientImplTest, Bundle_Mgr_Client_Impl_Test_0500, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    AbilityInfo abilityInfo;
    std::string metadataName = "profile";
    std::vector<std::string> profileInfos;
    auto ret = bundleMgrClientImpl->GetProfileFromAbility(abilityInfo, metadataName, profileInfos);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: Bundle_Mgr_Client_Impl_Test_0600
 * @tc.name: test the GetProfileFromHap
 * @tc.desc: 1. GetProfileFromHap
 */
HWTEST_F(BundleMgrClientImplTest, Bundle_Mgr_Client_Impl_Test_0600, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    HapModuleInfo hapModuleInfo;
    std::string metadataName = "profile";
    std::vector<std::string> profileInfos;
    auto ret = bundleMgrClientImpl->GetProfileFromHap(hapModuleInfo, metadataName, profileInfos);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: Bundle_Mgr_Client_Impl_Test_0700
 * @tc.name: test the CreateBundleDataDir
 * @tc.desc: 1. CreateBundleDataDir
 */
HWTEST_F(BundleMgrClientImplTest, Bundle_Mgr_Client_Impl_Test_0700, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    int32_t userId = 1111;
    auto ret = bundleMgrClientImpl->CreateBundleDataDir(userId);
    EXPECT_TRUE(ret == ERR_OK || ret == ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED);
}

/**
 * @tc.number: Bundle_Mgr_Client_Impl_Test_0800
 * @tc.name: test the GetDirByBundleNameAndAppIndex
 * @tc.desc: 1. GetDirByBundleNameAndAppIndex
 */
HWTEST_F(BundleMgrClientImplTest, Bundle_Mgr_Client_Impl_Test_0800, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    std::string bundleName;
    int32_t appIndex = -1;
    std::string dataDir;
    auto ret = bundleMgrClientImpl->GetDirByBundleNameAndAppIndex(bundleName, appIndex, dataDir);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetProfileFromSharedHap_0100
 * @tc.name: GetProfileFromSharedHap_0100
 * @tc.desc: Test GetProfileFromSharedHap with undef GLOBAL_RESMGR_ENABLE
 */
HWTEST_F(BundleMgrClientImplTest, GetProfileFromSharedHap_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    HapModuleInfo hapModuleInfo;
    ExtensionAbilityInfo extensionAbilityInfo;
    std::vector<std::string> profileInfos = {};
    EXPECT_FALSE(bundleMgrClientImpl->GetProfileFromSharedHap(hapModuleInfo, extensionAbilityInfo, profileInfos, true));
}

/**
 * @tc.number: RegisterAndUnregisterPluginEventCallback_0100
 * @tc.name: RegisterAndUnregisterPluginEventCallback_0100
 * @tc.desc: Test RegisterPluginEventCallback and UnregisterPluginEventCallback
 */
HWTEST_F(BundleMgrClientImplTest, RegisterAndUnregisterPluginEventCallback_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();

    auto ret = bundleMgrClientImpl->RegisterPluginEventCallback(nullptr);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);

    ret = bundleMgrClientImpl->UnregisterPluginEventCallback(nullptr);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);

    std::vector<BundleInfo> bundleInfos;
    ret = GetBundleDataMgr()->GetBundleInfosV9(1, bundleInfos, USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_GT(bundleInfos.size(), 0);
    int uid = getuid();
    std::cout << "current uid is " << getuid() << std::endl;
    if (bundleInfos.size() > 0) {
        setuid(bundleInfos[0].applicationInfo.uid);
        std::cout << "set uid to " << bundleInfos[0].applicationInfo.uid << std::endl;
    }

    sptr<MockEventCallback> mockCallback = new MockEventCallback();
    sptr<MockEventCallback> mockCallback2 = new MockEventCallback();

    ret = bundleMgrClientImpl->RegisterPluginEventCallback(mockCallback);
    EXPECT_EQ(ret, ERR_OK);

    ret = bundleMgrClientImpl->RegisterPluginEventCallback(mockCallback2);
    EXPECT_EQ(ret, ERR_OK);

    ret = bundleMgrClientImpl->UnregisterPluginEventCallback(mockCallback);
    EXPECT_EQ(ret, ERR_OK);

    ret = bundleMgrClientImpl->UnregisterPluginEventCallback(mockCallback2);
    EXPECT_EQ(ret, ERR_OK);

    ret = bundleMgrClientImpl->UnregisterPluginEventCallback(mockCallback2);
    EXPECT_EQ(ret, ERR_OK);

    setuid(uid);
}

/**
 * @tc.number: RegisterAndUnregisterPluginEventCallback_0200
 * @tc.name: RegisterAndUnregisterPluginEventCallback_0200
 * @tc.desc: Test RegisterPluginEventCallback and UnregisterPluginEventCallback
 */
HWTEST_F(BundleMgrClientImplTest, RegisterAndUnregisterPluginEventCallback_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClient> bundleMgrClient = std::make_shared<BundleMgrClient>();

    auto ret = bundleMgrClient->RegisterPluginEventCallback(nullptr);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);

    ret = bundleMgrClient->UnregisterPluginEventCallback(nullptr);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);

    std::vector<BundleInfo> bundleInfos;
    ret = GetBundleDataMgr()->GetBundleInfosV9(1, bundleInfos, USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_GT(bundleInfos.size(), 0);
    int uid = getuid();
    std::cout << "current uid is " << getuid() << std::endl;
    if (bundleInfos.size() > 0) {
        setuid(bundleInfos[0].applicationInfo.uid);
        std::cout << "set uid to " << bundleInfos[0].applicationInfo.uid << std::endl;
    }

    sptr<MockEventCallback> pluginCallback = new MockEventCallback();
    sptr<MockEventCallback> pluginCallback2 = new MockEventCallback();

    ret = bundleMgrClient->RegisterPluginEventCallback(pluginCallback);
    EXPECT_EQ(ret, ERR_OK);

    ret = bundleMgrClient->RegisterPluginEventCallback(pluginCallback2);
    EXPECT_EQ(ret, ERR_OK);

    ret = bundleMgrClient->UnregisterPluginEventCallback(pluginCallback);
    EXPECT_EQ(ret, ERR_OK);

    ret = bundleMgrClient->UnregisterPluginEventCallback(pluginCallback2);
    EXPECT_EQ(ret, ERR_OK);

    ret = bundleMgrClient->UnregisterPluginEventCallback(pluginCallback2);
    EXPECT_EQ(ret, ERR_OK);

    setuid(uid);
}

/**
 * @tc.number: OnPluginEventCallback_0100
 * @tc.name: OnPluginEventCallback_0100
 * @tc.desc: Test OnPluginEventCallback with empty callback list
 */
HWTEST_F(BundleMgrClientImplTest, OnPluginEventCallback_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();

    EventFwk::CommonEventData eventData;
    EXPECT_NO_THROW(bundleMgrClientImpl->OnPluginEventCallback(eventData));
}

/**
 * @tc.number: OnPluginEventCallback_0200
 * @tc.name: OnPluginEventCallback_0200
 * @tc.desc: Test OnPluginEventCallback with multiple callbacks
 */
HWTEST_F(BundleMgrClientImplTest, OnPluginEventCallback_0200, Function | SmallTest | Level0)
{
    std::vector<BundleInfo> bundleInfos;
    auto ret = GetBundleDataMgr()->GetBundleInfosV9(1, bundleInfos, USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_GT(bundleInfos.size(), 0);
    int uid = getuid();
    std::cout << "current uid is " << getuid() << std::endl;
    if (bundleInfos.size() > 0) {
        setuid(bundleInfos[0].applicationInfo.uid);
        std::cout << "set uid to " << bundleInfos[0].applicationInfo.uid << std::endl;
    }

    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();

    sptr<MockEventCallback> mockCallback1 = new MockEventCallback();
    sptr<MockEventCallback> mockCallback2 = new MockEventCallback();
    sptr<MockEventCallback> mockCallback3 = new MockEventCallback();

    ret = bundleMgrClientImpl->RegisterPluginEventCallback(mockCallback1);
    EXPECT_EQ(ret, ERR_OK);
    ret = bundleMgrClientImpl->RegisterPluginEventCallback(mockCallback2);
    EXPECT_EQ(ret, ERR_OK);
    ret = bundleMgrClientImpl->RegisterPluginEventCallback(mockCallback3);
    EXPECT_EQ(ret, ERR_OK);

    EventFwk::CommonEventData eventData;
    EXPECT_NO_THROW(bundleMgrClientImpl->OnPluginEventCallback(eventData));

    EXPECT_TRUE(mockCallback1->IsCalled());
    EXPECT_TRUE(mockCallback2->IsCalled());
    EXPECT_TRUE(mockCallback3->IsCalled());

    bundleMgrClientImpl->UnregisterPluginEventCallback(mockCallback1);
    bundleMgrClientImpl->UnregisterPluginEventCallback(mockCallback2);
    bundleMgrClientImpl->UnregisterPluginEventCallback(mockCallback3);
    setuid(uid);
}

/**
 * @tc.number: OnPluginEventCallback_0300
 * @tc.name: OnPluginEventCallback_0300
 * @tc.desc: Test PluginEventCallback::OnReceiveEvent with expired weak_ptr
 */
HWTEST_F(BundleMgrClientImplTest, OnPluginEventCallback_0300, Function | SmallTest | Level0)
{
    auto bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    sptr<PluginEventCallback> pluginEventCallback = new PluginEventCallback(bundleMgrClientImpl);

    bundleMgrClientImpl.reset();

    EventFwk::CommonEventData eventData;
    EXPECT_NO_THROW(pluginEventCallback->OnReceiveEvent(eventData));
}

/**
 * @tc.number: OnPluginEventCallback_0400
 * @tc.name: OnPluginEventCallback_0400
 * @tc.desc: Test OnPluginEventCallback with event data containing bundle name
 */
HWTEST_F(BundleMgrClientImplTest, OnPluginEventCallback_0400, Function | SmallTest | Level0)
{
    std::vector<BundleInfo> bundleInfos;
    auto ret = GetBundleDataMgr()->GetBundleInfosV9(1, bundleInfos, USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_GT(bundleInfos.size(), 0);
    int uid = getuid();
    std::cout << "current uid is " << getuid() << std::endl;
    if (bundleInfos.size() > 0) {
        setuid(bundleInfos[0].applicationInfo.uid);
        std::cout << "set uid to " << bundleInfos[0].applicationInfo.uid << std::endl;
    }

    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();

    sptr<MockEventCallback> mockCallback = new MockEventCallback();
    ret = bundleMgrClientImpl->RegisterPluginEventCallback(mockCallback);
    EXPECT_EQ(ret, ERR_OK);

    EventFwk::CommonEventData eventData;
    AAFwk::Want want;
    want.SetParam("bundleName", std::string("com.example.test"));
    eventData.SetWant(want);

    EXPECT_NO_THROW(bundleMgrClientImpl->OnPluginEventCallback(eventData));

    EXPECT_TRUE(mockCallback->IsCalled());

    bundleMgrClientImpl->UnregisterPluginEventCallback(mockCallback);
    setuid(uid);
}

/**
 * @tc.number: OnPluginEventCallback_0500
 * @tc.name: OnPluginEventCallback_0500
 * @tc.desc: Test OnPluginEventCallback concurrent calls
 */
HWTEST_F(BundleMgrClientImplTest, OnPluginEventCallback_0500, Function | SmallTest | Level0)
{
    std::vector<BundleInfo> bundleInfos;
    auto ret = GetBundleDataMgr()->GetBundleInfosV9(1, bundleInfos, USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_GT(bundleInfos.size(), 0);
    int uid = getuid();
    std::cout << "current uid is " << getuid() << std::endl;
    if (bundleInfos.size() > 0) {
        setuid(bundleInfos[0].applicationInfo.uid);
        std::cout << "set uid to " << bundleInfos[0].applicationInfo.uid << std::endl;
    }

    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();

    sptr<MockEventCallback> mockCallback = new MockEventCallback();
    ret = bundleMgrClientImpl->RegisterPluginEventCallback(mockCallback);
    EXPECT_EQ(ret, ERR_OK);

    EventFwk::CommonEventData eventData;
    EXPECT_NO_THROW(bundleMgrClientImpl->OnPluginEventCallback(eventData));
    EXPECT_NO_THROW(bundleMgrClientImpl->OnPluginEventCallback(eventData));
    EXPECT_NO_THROW(bundleMgrClientImpl->OnPluginEventCallback(eventData));

    EXPECT_TRUE(mockCallback->IsCalled());

    bundleMgrClientImpl->UnregisterPluginEventCallback(mockCallback);
    setuid(uid);
}

/**
 * @tc.number: OnPluginEventCallback_0600
 * @tc.name: OnPluginEventCallback_0600
 * @tc.desc: Test PluginEventCallback::OnReceiveEvent with valid weak_ptr
 */
HWTEST_F(BundleMgrClientImplTest, OnPluginEventCallback_0600, Function | SmallTest | Level0)
{
    std::vector<BundleInfo> bundleInfos;
    auto ret = GetBundleDataMgr()->GetBundleInfosV9(1, bundleInfos, USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_GT(bundleInfos.size(), 0);
    int uid = getuid();
    std::cout << "current uid is " << getuid() << std::endl;
    if (bundleInfos.size() > 0) {
        setuid(bundleInfos[0].applicationInfo.uid);
        std::cout << "set uid to " << bundleInfos[0].applicationInfo.uid << std::endl;
    }

    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    sptr<PluginEventCallback> pluginEventCallback = new PluginEventCallback(bundleMgrClientImpl);

    sptr<MockEventCallback> mockCallback = new MockEventCallback();
    ret = bundleMgrClientImpl->RegisterPluginEventCallback(mockCallback);
    EXPECT_EQ(ret, ERR_OK);

    EventFwk::CommonEventData eventData;
    EXPECT_NO_THROW(pluginEventCallback->OnReceiveEvent(eventData));

    EXPECT_TRUE(mockCallback->IsCalled());

    bundleMgrClientImpl->UnregisterPluginEventCallback(mockCallback);
    setuid(uid);
}

/**
 * @tc.number: Bundle_Mgr_Client_Impl_Test_0900
 * @tc.name: test the StartAppDetailAbility
 * @tc.desc: 1. the test process uid is not a registered no-icon bundle
 *           2. verify StartAppDetailAbility is rejected by the host and does not return success
 */
HWTEST_F(BundleMgrClientImplTest, Bundle_Mgr_Client_Impl_Test_0900, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    auto ret = bundleMgrClientImpl->StartAppDetailAbility();
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: Bundle_Mgr_Client_Impl_Test_1000
 * @tc.name: test the StartAppDetailAbility security path
 * @tc.desc: Impersonate an installed non-no-icon app and walk the full path
 *           client -> proxy -> host: the calling uid resolves to a bundle, the
 *           bundle is not a no-icon app, so the host must reject at the
 *           needAppDetail gate with ERR_APPEXECFWK_PERMISSION_DENIED. This is
 *           the security boundary added by the StartAppDetailAbility fix.
 *           NOTE: real coverage requires the host GetCallingUid() to honor the
 *           setuid impersonation; if it does not, this test fails loudly rather
 *           than silently passing.
 */
HWTEST_F(BundleMgrClientImplTest, Bundle_Mgr_Client_Impl_Test_1000, Function | SmallTest | Level0)
{
    // 1. enumerate installed bundles; fail loud when none are installed
    std::vector<BundleInfo> bundleInfos;
    auto ret = GetBundleDataMgr()->GetBundleInfosV9(1, bundleInfos, USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(bundleInfos.empty());
    if (bundleInfos.empty()) {
        return;
    }

    // 2. find a bundle we can impersonate: its uid must reverse-map to a bundle
    //    AND that bundle must NOT be a no-icon app (needAppDetail == false).
    //    Scan the whole list rather than only [0], so a single unsuitable entry
    //    cannot turn this test into a silent no-op.
    int32_t targetUid = -1;
    for (const auto &info : bundleInfos) {
        std::string mappedName;
        if (!GetBundleDataMgr()->GetBundleNameForUid(info.applicationInfo.uid, mappedName)) {
            continue;
        }
        bool needAppDetail = false;
        if (!GetBundleDataMgr()->GetNeedAppDetail(mappedName, needAppDetail) || needAppDetail) {
            continue;
        }
        targetUid = info.applicationInfo.uid;
        break;
    }
    // fail loud if no qualifying target exists, so coverage never silently drops
    EXPECT_NE(targetUid, -1);
    if (targetUid == -1) {
        return;
    }

    // 3. impersonate the installed app; skip if the harness lacks CAP_SETUID
    int savedUid = getuid();
    if (setuid(targetUid) != 0) {
        return;
    }
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    ret = bundleMgrClientImpl->StartAppDetailAbility();
    setuid(savedUid);

    // 4. host resolves the uid, finds the bundle, sees needAppDetail == false,
    //    and must reject at the needAppDetail gate with PERMISSION_DENIED
    EXPECT_EQ(ret, ERR_APPEXECFWK_PERMISSION_DENIED);
}

namespace {
// Controllable IRemoteObject double for driving RegisterDeathRecipient branches:
// isProxy selects the IsProxyObject short-circuit, addDeathResult drives AddDeathRecipient.
class MockDeathRemoteObject : public IRemoteObject {
public:
    MockDeathRemoteObject(bool isProxy, bool addDeathResult)
        : IRemoteObject(u"mock.death.recipient.test"), isProxy_(isProxy), addDeathResult_(addDeathResult) {}
    ~MockDeathRemoteObject() = default;
    int SendRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) override
    {
        return ERR_NONE;
    }
    sptr<IRemoteBroker> AsInterface() override { return nullptr; }
    int32_t GetObjectRefCount() override { return 0; }
    bool IsProxyObject() const override { return isProxy_; }
    bool AddDeathRecipient(const sptr<DeathRecipient> &recipient) override { return addDeathResult_; }
    bool RemoveDeathRecipient(const sptr<DeathRecipient> &recipient) override { return true; }
    int Dump(int fd, const std::vector<std::u16string> &args) override { return 0; }

private:
    bool isProxy_;
    bool addDeathResult_;
};
} // namespace

/**
 * @tc.number: Bundle_Mgr_Client_Impl_Test_2000
 * @tc.name: test RegisterDeathRecipient when AddDeathRecipient fails on a proxy object
 * @tc.desc: registration failure must reset bundleMgr_/deathRecipient_, return
 *           ERR_APPEXECFWK_SERVICE_NOT_CONNECTED, and leave a clean state so a retry
 *           on a healthy proxy succeeds (recovery after reset).
 */
HWTEST_F(BundleMgrClientImplTest, Bundle_Mgr_Client_Impl_Test_2000, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> impl = std::make_shared<BundleMgrClientImpl>();

    sptr<IRemoteObject> failingRemote = new MockDeathRemoteObject(true, false);
    impl->bundleMgr_ = new BundleMgrProxy(failingRemote);
    auto ret = impl->RegisterDeathRecipient();
    EXPECT_EQ(ret, ERR_APPEXECFWK_SERVICE_NOT_CONNECTED);
    EXPECT_EQ(impl->bundleMgr_, nullptr);
    EXPECT_EQ(impl->deathRecipient_, nullptr);

    // recovery: after the reset, registering on a healthy proxy must succeed
    sptr<IRemoteObject> healthyRemote = new MockDeathRemoteObject(true, true);
    impl->bundleMgr_ = new BundleMgrProxy(healthyRemote);
    ret = impl->RegisterDeathRecipient();
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_NE(impl->deathRecipient_, nullptr);
}

/**
 * @tc.number: Bundle_Mgr_Client_Impl_Test_2100
 * @tc.name: test RegisterDeathRecipient with a non-proxy (in-process) object
 * @tc.desc: for a local (non-proxy) object the registration step is skipped and ERR_OK
 *           is returned, matching the in-process short-circuit semantics.
 */
HWTEST_F(BundleMgrClientImplTest, Bundle_Mgr_Client_Impl_Test_2100, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> impl = std::make_shared<BundleMgrClientImpl>();

    sptr<IRemoteObject> localRemote = new MockDeathRemoteObject(false, true);
    impl->bundleMgr_ = new BundleMgrProxy(localRemote);
    auto ret = impl->RegisterDeathRecipient();
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_NE(impl->deathRecipient_, nullptr);
}

/**
 * @tc.number: Bundle_Mgr_Client_Impl_Test_2200
 * @tc.name: test RegisterDeathRecipient when bundleMgr_ is null
 * @tc.desc: a null proxy must fail fast with ERR_APPEXECFWK_SERVICE_NOT_CONNECTED and
 *           must not create a death recipient.
 */
HWTEST_F(BundleMgrClientImplTest, Bundle_Mgr_Client_Impl_Test_2200, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> impl = std::make_shared<BundleMgrClientImpl>();

    impl->bundleMgr_ = nullptr;
    auto ret = impl->RegisterDeathRecipient();
    EXPECT_EQ(ret, ERR_APPEXECFWK_SERVICE_NOT_CONNECTED);
    EXPECT_EQ(impl->deathRecipient_, nullptr);
}

namespace {
const char* TMP_PROFILE_DIR = "/data/local/tmp/";
// Nesting limit the client applies to a profile json (root = 1). Pinned here on purpose:
// the limit is internal to the client, and changing it is a behavior change this test
// must notice.
constexpr uint32_t PROFILE_DEPTH_LIMIT = 1000;
// Nesting used by the hostile file-based case: far beyond the limit, so the test
// process would die from a stack overflow inside dump() if the depth guard regressed.
constexpr uint32_t HOSTILE_PROFILE_DEPTH = 50000;
// Nesting of the "merely deep" case: far below the limit, so it must stay accepted.
constexpr uint32_t MERELY_DEEP_PROFILE_DEPTH = 100;
// shortcuts metadata sample written in dump() key order (nlohmann::json sorts keys),
// 7 levels deep at most: root -> array -> object -> array -> object -> object -> leaf
const char* SHORTCUTS_PROFILE =
    R"({"shortcuts":[{"icon":"$media:shortcut_icon","label":"$string:shortcut_label","shortcutId":"id",)"
    R"("wants":[{"abilityName":"MainAbility","bundleName":"com.example.bms","moduleName":"entry",)"
    R"("parameters":{"key":"value"}}]}]})";

// Builds depth nested arrays around leaf: with an empty leaf the innermost array
// sits at the requested depth, with a scalar leaf the leaf sits one level deeper.
std::string BuildNestedProfile(uint32_t depth, const std::string &leaf = "")
{
    std::string content;
    for (uint32_t i = 0; i < depth; ++i) {
        content += "[";
    }
    content += leaf;
    for (uint32_t i = 0; i < depth; ++i) {
        content += "]";
    }
    return content;
}

// Builds depth containers alternating between arrays and objects (the outermost
// is an array) around a scalar leaf, so the leaf sits at depth + 1.
std::string BuildAlternatingProfile(uint32_t depth)
{
    std::string open;
    std::string close;
    for (uint32_t i = 0; i < depth; ++i) {
        if (i % 2 == 0) {
            open += "[";
            close = "]" + close;
        } else {
            open += R"({"key":)";
            close = "}" + close;
        }
    }
    return open + "1" + close;
}

// The client rejects malformed input as well, so every reject case first checks here
// that its text is valid json: a broken case can never pass as "rejected by the guard".
bool IsParsableProfile(const std::string &text)
{
    return !nlohmann::json::parse(text, nullptr, false, true).is_discarded();
}

// Writes content under /data/local/tmp on construction and removes the file on
// destruction, so early ASSERT returns never leave temp files behind.
class TempProfileFile {
public:
    TempProfileFile(const std::string &name, const std::string &content) : path_(TMP_PROFILE_DIR + name)
    {
        std::ofstream out(path_, std::ios_base::out | std::ios_base::trunc);
        isWritten_ = out.is_open();
        if (isWritten_) {
            out << content;
            isWritten_ = static_cast<bool>(out);
        }
    }
    ~TempProfileFile()
    {
        remove(path_.c_str());
    }
    TempProfileFile(const TempProfileFile &) = delete;
    TempProfileFile &operator=(const TempProfileFile &) = delete;
    bool IsWritten() const
    {
        return isWritten_;
    }
    const std::string &Path() const
    {
        return path_;
    }
private:
    std::string path_;
    bool isWritten_ = false;
};
} // namespace

/**
 * @tc.number: TransformFileToJsonString_0100
 * @tc.name: test TransformFileToJsonString with a hostile over-deep profile
 * @tc.desc: a profile nested far beyond the limit must be rejected before dump()
 *           recurses: the caller gets false and the output stays untouched, while
 *           without the depth guard the test process would die from a stack overflow
 */
HWTEST_F(BundleMgrClientImplTest, TransformFileToJsonString_0100, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    std::string hostile = BuildNestedProfile(HOSTILE_PROFILE_DEPTH, "1");
    ASSERT_TRUE(IsParsableProfile(hostile));
    TempProfileFile profileFile("bms_profile_json_guard_hostile.json", hostile);
    ASSERT_TRUE(profileFile.IsWritten());
    std::string profile = "untouched";
    EXPECT_FALSE(bundleMgrClientImpl->TransformFileToJsonString(profileFile.Path(), profile));
    EXPECT_EQ(profile, "untouched");
}

/**
 * @tc.number: TransformFileToJsonString_0200
 * @tc.name: test TransformFileToJsonString at the depth boundary
 * @tc.desc: 1. the root counts as level 1, so a leaf or an empty container at exactly
 *           level 1000 is accepted and dumped as is
 *           2. a leaf or a container at level 1001 is rejected and nothing is dumped
 */
HWTEST_F(BundleMgrClientImplTest, TransformFileToJsonString_0200, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    const std::vector<std::pair<std::string, std::string>> accepted = {
        {"bms_profile_json_guard_boundary_leaf.json", BuildNestedProfile(PROFILE_DEPTH_LIMIT - 1, "1")},
        {"bms_profile_json_guard_boundary_container.json", BuildNestedProfile(PROFILE_DEPTH_LIMIT)},
    };
    for (const auto &[name, content] : accepted) {
        TempProfileFile profileFile(name, content);
        ASSERT_TRUE(profileFile.IsWritten());
        std::string profile;
        EXPECT_TRUE(bundleMgrClientImpl->TransformFileToJsonString(profileFile.Path(), profile)) << name;
        EXPECT_EQ(profile, content) << name;
    }
    const std::vector<std::pair<std::string, std::string>> rejected = {
        {"bms_profile_json_guard_over_boundary_leaf.json", BuildNestedProfile(PROFILE_DEPTH_LIMIT, "1")},
        {"bms_profile_json_guard_over_boundary_container.json", BuildNestedProfile(PROFILE_DEPTH_LIMIT + 1)},
    };
    for (const auto &[name, content] : rejected) {
        ASSERT_TRUE(IsParsableProfile(content)) << name;
        TempProfileFile profileFile(name, content);
        ASSERT_TRUE(profileFile.IsWritten());
        std::string profile;
        EXPECT_FALSE(bundleMgrClientImpl->TransformFileToJsonString(profileFile.Path(), profile)) << name;
        EXPECT_TRUE(profile.empty()) << name;
    }
}

/**
 * @tc.number: TransformFileToJsonString_0300
 * @tc.name: test TransformFileToJsonString keeps accepting ordinary profiles
 * @tc.desc: scalar roots, empty containers, bracket-like text inside strings, escaped
 *           quotes, bracket-like keys, a shortcuts-shaped profile and a merely deep
 *           profile are all within the depth limit and dump unchanged
 */
HWTEST_F(BundleMgrClientImplTest, TransformFileToJsonString_0300, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    const std::vector<std::pair<std::string, std::string>> cases = {
        {"bms_profile_json_guard_scalar.json", R"("plain text")"},
        {"bms_profile_json_guard_number.json", "123"},
        {"bms_profile_json_guard_null.json", "null"},
        {"bms_profile_json_guard_empty_object.json", "{}"},
        {"bms_profile_json_guard_empty_array.json", "[]"},
        {"bms_profile_json_guard_brackets.json",
            R"({"key":")" + std::string(static_cast<size_t>(PROFILE_DEPTH_LIMIT) * 2, '[') + R"("})"},
        {"bms_profile_json_guard_escaped_quotes.json", R"({"key":"a\"[[[b{\"c\":[[[[[["})"},
        {"bms_profile_json_guard_bracket_keys.json", R"({"[[[":{"]]]":"[[["}})"},
        {"bms_profile_json_guard_shortcuts.json", SHORTCUTS_PROFILE},
        {"bms_profile_json_guard_merely_deep.json", BuildAlternatingProfile(MERELY_DEEP_PROFILE_DEPTH)},
    };
    for (const auto &[name, content] : cases) {
        TempProfileFile profileFile(name, content);
        ASSERT_TRUE(profileFile.IsWritten());
        std::string profile;
        EXPECT_TRUE(bundleMgrClientImpl->TransformFileToJsonString(profileFile.Path(), profile)) << name;
        EXPECT_EQ(profile, content) << name;
    }
}

/**
 * @tc.number: TransformFileToJsonString_0400
 * @tc.name: test TransformFileToJsonString with unreadable or malformed input
 * @tc.desc: a missing file, an empty file and a malformed profile still fail as before
 *           the depth guard was added, and nothing is written to the output
 */
HWTEST_F(BundleMgrClientImplTest, TransformFileToJsonString_0400, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    std::string profile;
    EXPECT_FALSE(bundleMgrClientImpl->TransformFileToJsonString(
        TMP_PROFILE_DIR + std::string("bms_profile_json_guard_missing.json"), profile));
    EXPECT_TRUE(profile.empty());

    TempProfileFile emptyFile("bms_profile_json_guard_empty.json", "");
    ASSERT_TRUE(emptyFile.IsWritten());
    EXPECT_FALSE(bundleMgrClientImpl->TransformFileToJsonString(emptyFile.Path(), profile));
    EXPECT_TRUE(profile.empty());

    TempProfileFile malformedFile("bms_profile_json_guard_malformed.json", R"({"key":)");
    ASSERT_TRUE(malformedFile.IsWritten());
    EXPECT_FALSE(bundleMgrClientImpl->TransformFileToJsonString(malformedFile.Path(), profile));
    EXPECT_TRUE(profile.empty());
}

/**
 * @tc.number: TransformFileToJsonString_0500
 * @tc.name: test TransformFileToJsonString with mixed containers and wide input
 * @tc.desc: 1. brackets outside a string are real nesting and are rejected once deep enough
 *           2. arrays and objects nested interchangeably are accepted up to level 1000 and
 *              rejected one level deeper
 *           3. many siblings stay shallow no matter how many there are
 */
HWTEST_F(BundleMgrClientImplTest, TransformFileToJsonString_0500, Function | SmallTest | Level0)
{
    std::shared_ptr<BundleMgrClientImpl> bundleMgrClientImpl = std::make_shared<BundleMgrClientImpl>();
    std::string brackets(static_cast<size_t>(PROFILE_DEPTH_LIMIT), '[');
    const std::vector<std::pair<std::string, std::string>> rejected = {
        {"bms_profile_json_guard_nested_in_object.json",
            R"({"key":)" + brackets + "1" + std::string(static_cast<size_t>(PROFILE_DEPTH_LIMIT), ']') + "}"},
        {"bms_profile_json_guard_alternating_over_boundary.json",
            BuildAlternatingProfile(PROFILE_DEPTH_LIMIT)},
    };
    for (const auto &[name, content] : rejected) {
        ASSERT_TRUE(IsParsableProfile(content)) << name;
        TempProfileFile profileFile(name, content);
        ASSERT_TRUE(profileFile.IsWritten());
        std::string profile;
        EXPECT_FALSE(bundleMgrClientImpl->TransformFileToJsonString(profileFile.Path(), profile)) << name;
        EXPECT_TRUE(profile.empty()) << name;
    }
    // wide-but-flat input: 5000 scalar siblings only ever reach depth 2
    std::string wide = "[";
    for (int32_t i = 0; i < 5000; ++i) {
        wide += (i == 0) ? "1" : ",1";
    }
    wide += "]";
    const std::vector<std::pair<std::string, std::string>> accepted = {
        {"bms_profile_json_guard_alternating_boundary.json", BuildAlternatingProfile(PROFILE_DEPTH_LIMIT - 1)},
        {"bms_profile_json_guard_wide.json", wide},
    };
    for (const auto &[name, content] : accepted) {
        TempProfileFile profileFile(name, content);
        ASSERT_TRUE(profileFile.IsWritten());
        std::string profile;
        EXPECT_TRUE(bundleMgrClientImpl->TransformFileToJsonString(profileFile.Path(), profile)) << name;
        EXPECT_EQ(profile, content) << name;
    }
}
} // AppExecFwk
} // OHOS
