/*
 * Copyright (c) 2024-2026 Huawei Device Co., Ltd.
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

#include <fstream>
#include <future>
#include <gtest/gtest.h>

#include "bundle_event_callback_host.h"
#include "bundle_mgr_host.h"
#include "bundle_mgr_proxy.h"
#include "bundle_mgr_host.h"
#include "get_largest_items_callback_interface.h"
#include "if_system_ability_manager.h"
#include "ipc_types.h"
#include "iremote_stub.h"
#include "iservice_registry.h"
#include "mock/mock_proxy_test_callback.h"
#include "process_cache_callback_host.h"
#include "system_ability_definition.h"
#include "want.h"

using namespace testing::ext;

using OHOS::AAFwk::Want;

namespace OHOS {
namespace AppExecFwk {

namespace {
const int32_t ERR_CODE = 8388613;
const int32_t UNKNOWN_ERROR = -31;
const uint32_t ACCESS_TOKEN_ID = 1765341;
const int32_t MAX_SHORTCUT_INFOS = 101;
}

// stub whose OnRemoteRequest writes a prepared errCode (and optional info) for the
// optimal-query and clean-all-with-size codes, to cover the remote reply branches of the proxy
class MockOptimalQueryStub : public IRemoteStub<IBundleMgr> {
public:
    MockOptimalQueryStub() = default;
    ~MockOptimalQueryStub() override = default;

    ErrCode queryExtRet = ERR_OK;
    ErrCode sandboxRet = ERR_OK;
    ErrCode cleanAllCacheRet = ERR_OK;
    bool writeInfoParcelable = true;
    ExtensionAbilityInfo mockInfo;

    int OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) override
    {
        if (code == static_cast<uint32_t>(BundleMgrInterfaceCode::QUERY_EXTENSION_ABILITY_INFO_OPTIMAL)) {
            reply.WriteInt32(queryExtRet);
        } else if (code == static_cast<uint32_t>(BundleMgrInterfaceCode::CLEAN_ALL_BUNDLE_CACHE_WITH_SIZE)) {
            reply.WriteInt32(cleanAllCacheRet);
        } else {
            reply.WriteInt32(sandboxRet);
        }
        if (writeInfoParcelable) {
            reply.WriteParcelable(&mockInfo);
        }
        return 0;
    }
};

// remote object which records the parcel fields written by the proxy for
// RegisterBundleEventCallback, to verify the notifyAllUsers flag is sent
class MockEventCallbackRegisterRemoteObject : public IRemoteObject {
public:
    explicit MockEventCallbackRegisterRemoteObject(const std::u16string& descriptor = u"MockDescriptor")
        : IRemoteObject(descriptor) {}
    ~MockEventCallbackRegisterRemoteObject() = default;

    int32_t GetObjectRefCount()
    {
        return ERR_OK;
    }

    int32_t SendRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option)
    {
        if (code != static_cast<uint32_t>(BundleMgrInterfaceCode::REGISTER_BUNDLE_EVENT_CALLBACK)) {
            return ERR_OK;
        }
        isRegisterEventCallbackCode_ = true;
        (void)data.ReadInterfaceToken();
        receivedNotifyAllUsers_ = data.ReadBool();
        remoteObjectRead_ = data.ReadRemoteObject();
        reply.WriteBool(true);
        return ERR_OK;
    }

    bool AddDeathRecipient(const sptr<DeathRecipient>& recipient)
    {
        return true;
    }

    bool RemoveDeathRecipient(const sptr<DeathRecipient>& recipient)
    {
        return true;
    }

    int Dump(int fd, const std::vector<std::u16string>& args)
    {
        return ERR_OK;
    }

    sptr<IRemoteObject> remoteObjectRead_;
    bool receivedNotifyAllUsers_ = false;
    bool isRegisterEventCallbackCode_ = false;
};

class MockCheckBundleExistStub : public IRemoteStub<IBundleMgr> {
public:
    MockCheckBundleExistStub() = default;
    ~MockCheckBundleExistStub() override = default;

    ErrCode ret = ERR_OK;
    bool isExist = false;

    int OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) override
    {
        EXPECT_EQ(code, static_cast<uint32_t>(
            BundleMgrInterfaceCode::CHECK_BUNDLE_EXIST_BY_DEVELOPER_ID_AND_ASSET_GROUP));
        reply.WriteInt32(ret);
        if (ret == ERR_OK) {
            reply.WriteBool(isExist);
        }
        return 0;
    }
};

class MockExtensionSandboxDataDirHost : public BundleMgrHost {
public:
    std::string receivedExtensionName;
    bool called = false;
    ErrCode result = ERR_OK;
    const std::string sandboxDir = "+extension-entry-inputMethodExtAbility+com.example.sandbox";

    ErrCode GetExtensionSandboxDataDir(const std::string &extensionName, std::string &dir) override
    {
        receivedExtensionName = extensionName;
        called = true;
        if (result == ERR_OK) {
            dir = sandboxDir;
        }
        return result;
    }
};

class MockExtensionSandboxDataDirReplyHost : public BundleMgrHost {
public:
    bool writeStatus = false;
    bool writeEmptyDir = false;

    int OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) override
    {
        EXPECT_EQ(code, static_cast<uint32_t>(BundleMgrInterfaceCode::GET_EXTENSION_SANDBOX_DATA_DIR));
        if (writeStatus) {
            EXPECT_TRUE(reply.WriteInt32(ERR_OK));
        }
        if (writeEmptyDir) {
            EXPECT_TRUE(reply.WriteString(""));
        }
        return ERR_OK;
    }
};

class BmsBundleMgrProxyTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void BmsBundleMgrProxyTest::SetUpTestCase()
{}

void BmsBundleMgrProxyTest::TearDownTestCase()
{}

void BmsBundleMgrProxyTest::SetUp()
{}

void BmsBundleMgrProxyTest::TearDown()
{}

/**
 * @tc.number: GetApplicationInfo_0100
 * @tc.name: test the GetApplicationInfo
 * @tc.desc: 1. system running normally
 *           2. test GetApplicationInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, GetApplicationInfo_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    string appName = "";
    ApplicationFlag flag = ApplicationFlag::GET_BASIC_APPLICATION_INFO;
    int userId = 100;
    ApplicationInfo appInfo;
    EXPECT_TRUE(appName.empty());
    auto res = bundleMgrProxy.GetApplicationInfo(appName, flag, userId, appInfo);
    EXPECT_FALSE(res);
    appName = "appName";
    res = bundleMgrProxy.GetApplicationInfo(appName, flag, userId, appInfo);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetApplicationInfo_0200
 * @tc.name: test the GetApplicationInfo
 * @tc.desc: 1. system running normally
 *           2. test GetApplicationInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, GetApplicationInfo_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    string appName = "";
    int32_t flags = 1;
    int userId = 100;
    ApplicationInfo appInfo;
    EXPECT_TRUE(appName.empty());
    auto res = bundleMgrProxy.GetApplicationInfo(appName, flags, userId, appInfo);
    EXPECT_FALSE(res);
    appName = "appName";
    res = bundleMgrProxy.GetApplicationInfo(appName, flags, userId, appInfo);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetApplicationInfoV9_0100
 * @tc.name: test the GetApplicationInfoV9
 * @tc.desc: 1. system running normally
 *           2. test GetApplicationInfoV9
 */
HWTEST_F(BmsBundleMgrProxyTest, GetApplicationInfoV9_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    string appName = "";
    int32_t flags = 1;
    int userId = 100;
    ApplicationInfo appInfo;
    EXPECT_TRUE(appName.empty());
    auto res = bundleMgrProxy.GetApplicationInfoV9(appName, flags, userId, appInfo);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    appName = "appName";
    res = bundleMgrProxy.GetApplicationInfoV9(appName, flags, userId, appInfo);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetApplicationInfos_0100
 * @tc.name: test the GetApplicationInfos
 * @tc.desc: 1. system running normally
 *           2. test GetApplicationInfos
 */
HWTEST_F(BmsBundleMgrProxyTest, GetApplicationInfos_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    int userId = 100;
    ApplicationFlag flag = ApplicationFlag::GET_BASIC_APPLICATION_INFO;
    std::vector<ApplicationInfo> appInfos;
    auto res = bundleMgrProxy.GetApplicationInfos(flag, userId, appInfos);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetApplicationInfos_0200
 * @tc.name: test the GetApplicationInfos
 * @tc.desc: 1. system running normally
 *           2. test GetApplicationInfos
 */
HWTEST_F(BmsBundleMgrProxyTest, GetApplicationInfos_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    int userId = 100;
    int32_t flags = 1;
    std::vector<ApplicationInfo> appInfos;
    auto res = bundleMgrProxy.GetApplicationInfos(flags, userId, appInfos);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetApplicationInfosV9_0100
 * @tc.name: test the GetApplicationInfosV9
 * @tc.desc: 1. system running normally
 *           2. test GetApplicationInfosV9
 */
HWTEST_F(BmsBundleMgrProxyTest, GetApplicationInfosV9_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    int userId = 100;
    int32_t flags = 1;
    std::vector<ApplicationInfo> appInfos;
    auto res = bundleMgrProxy.GetApplicationInfosV9(flags, userId, appInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: BatchGetBundleInfo_0100
 * @tc.name: test the BatchGetBundleInfo
 * @tc.desc: 1. system running normally
 *           2. test BatchGetBundleInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, BatchGetBundleInfo_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<Want> wants;
    EXPECT_EQ(wants.size(), 0);
    int32_t flags = 1;
    std::vector<BundleInfo> bundleInfos;
    int32_t userId = 100;
    auto res = bundleMgrProxy.BatchGetBundleInfo(wants, flags, bundleInfos, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    Want want;
    std::string bundleName = "bundleName";
    want.GetElement().SetBundleName(bundleName);
    wants.emplace_back(want);
    res = bundleMgrProxy.BatchGetBundleInfo(wants, flags, bundleInfos, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: BatchGetBundleInfo_0200
 * @tc.name: test the BatchGetBundleInfo
 * @tc.desc: 1. system running normally
 *           2. test BatchGetBundleInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, BatchGetBundleInfo_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<std::string> bundleNames;
    EXPECT_EQ(bundleNames.size(), 0);
    int32_t flags = 1;
    std::vector<BundleInfo> bundleInfos;
    int32_t userId = 100;
    auto res = bundleMgrProxy.BatchGetBundleInfo(bundleNames, flags, bundleInfos, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    std::string bundleName = "bundleName";
    bundleNames.emplace_back(bundleName);
    res = bundleMgrProxy.BatchGetBundleInfo(bundleNames, flags, bundleInfos, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetBundlePackInfo_0100
 * @tc.name: test the GetBundlePackInfo
 * @tc.desc: 1. system running normally
 *           2. test GetBundlePackInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, GetBundlePackInfo_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    BundlePackFlag flag = BundlePackFlag::GET_PACK_INFO_ALL;
    BundlePackInfo bundlePackInfo;
    int32_t userId = 100;
    auto res = bundleMgrProxy.GetBundlePackInfo(bundleName, flag, bundlePackInfo, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    bundleName = "bundleName";
    res = bundleMgrProxy.GetBundlePackInfo(bundleName, flag, bundlePackInfo, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetBundlePackInfo_0200
 * @tc.name: test the GetBundlePackInfo
 * @tc.desc: 1. system running normally
 *           2. test GetBundlePackInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, GetBundlePackInfo_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    int32_t flags = 1;
    BundlePackInfo bundlePackInfo;
    int32_t userId = 100;
    auto res = bundleMgrProxy.GetBundlePackInfo(bundleName, flags, bundlePackInfo, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    bundleName = "bundleName";
    res = bundleMgrProxy.GetBundlePackInfo(bundleName, flags, bundlePackInfo, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetBundleInfos_0100
 * @tc.name: test the GetBundleInfos
 * @tc.desc: 1. system running normally
 *           2. test GetBundleInfos
 */
HWTEST_F(BmsBundleMgrProxyTest, GetBundleInfos_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    BundleFlag flag = BundleFlag::GET_BUNDLE_DEFAULT;
    std::vector<BundleInfo> bundleInfos;
    int32_t userId = 100;
    auto res = bundleMgrProxy.GetBundleInfos(flag, bundleInfos, userId);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetBundleInfos_0200
 * @tc.name: test the GetBundleInfos
 * @tc.desc: 1. system running normally
 *           2. test GetBundleInfos
 */
HWTEST_F(BmsBundleMgrProxyTest, GetBundleInfos_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    int32_t flag = 1;
    std::vector<BundleInfo> bundleInfos;
    int32_t userId = 100;
    auto res = bundleMgrProxy.GetBundleInfos(flag, bundleInfos, userId);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetBundleInfosV9_0100
 * @tc.name: test the GetBundleInfosV9
 * @tc.desc: 1. system running normally
 *           2. test GetBundleInfosV9
 */
HWTEST_F(BmsBundleMgrProxyTest, GetBundleInfosV9_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    BundleFlag flag = BundleFlag::GET_BUNDLE_DEFAULT;
    std::vector<BundleInfo> bundleInfos;
    int32_t userId = 100;
    auto res = bundleMgrProxy.GetBundleInfosV9(flag, bundleInfos, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetAllPluginInfo_0100
 * @tc.name: test the GetAllPluginInfo
 * @tc.desc: 1. system running normally
 *           2. test GetAllPluginInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAllPluginInfo_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<PluginBundleInfo> pluginBundleInfos;
    int32_t userId = 100;
    auto res = bundleMgrProxy.GetAllPluginInfo("", userId, pluginBundleInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetPluginInfosForSelf_0100
 * @tc.name: test the GetPluginInfosForSelf
 * @tc.desc: 1. system running normally
 *           2. test GetPluginInfosForSelf
 */
HWTEST_F(BmsBundleMgrProxyTest, GetPluginInfosForSelf_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<PluginBundleInfo> pluginBundleInfos;
    auto res = bundleMgrProxy.GetPluginInfosForSelf(pluginBundleInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetJsonProfileForSelf_0100
 * @tc.name: test the GetJsonProfileForSelf
 * @tc.desc: 1. system running normally
 *           2. test GetJsonProfileForSelf
 */
HWTEST_F(BmsBundleMgrProxyTest, GetJsonProfileForSelf_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string profile;
    auto res = bundleMgrProxy.GetJsonProfileForSelf(ProfileType::NETWORK_PROFILE, "moduleName", profile);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetUidByBundleName_0100
 * @tc.name: test the GetUidByBundleName
 * @tc.desc: 1. system running normally
 *           2. test GetUidByBundleName
 */
HWTEST_F(BmsBundleMgrProxyTest, GetUidByBundleName_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    int32_t userId = 100;
    auto res = bundleMgrProxy.GetUidByBundleName(bundleName, userId);
    EXPECT_EQ(res, Constants::INVALID_UID);
    bundleName = "bundleName";
    res = bundleMgrProxy.GetUidByBundleName(bundleName, userId);
    EXPECT_EQ(res, Constants::INVALID_UID);
}

/**
 * @tc.number: GetUidByBundleName_0200
 * @tc.name: test the GetUidByBundleName
 * @tc.desc: 1. system running normally
 *           2. test GetUidByBundleName
 */
HWTEST_F(BmsBundleMgrProxyTest, GetUidByBundleName_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    int32_t userId = 100;
    int32_t appIndex = 0;
    auto res = bundleMgrProxy.GetUidByBundleName(bundleName, userId, appIndex);
    EXPECT_EQ(res, Constants::INVALID_UID);
    bundleName = "bundleName";
    res = bundleMgrProxy.GetUidByBundleName(bundleName, userId, appIndex);
    EXPECT_EQ(res, Constants::INVALID_UID);
}

/**
 * @tc.number: GetUidByDebugBundleName_0100
 * @tc.name: test the GetUidByDebugBundleName
 * @tc.desc: 1. system running normally
 *           2. test GetUidByDebugBundleName
 */
HWTEST_F(BmsBundleMgrProxyTest, GetUidByDebugBundleName_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    int32_t userId = 100;
    auto res = bundleMgrProxy.GetUidByDebugBundleName(bundleName, userId);
    EXPECT_EQ(res, Constants::INVALID_UID);
    bundleName = "bundleName";
    res = bundleMgrProxy.GetUidByDebugBundleName(bundleName, userId);
    EXPECT_EQ(res, Constants::INVALID_UID);
}

/**
 * @tc.number: GetAppIdByBundleName_0100
 * @tc.name: test the GetAppIdByBundleName
 * @tc.desc: 1. system running normally
 *           2. test GetAppIdByBundleName
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAppIdByBundleName_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    int32_t userId = 100;
    auto res = bundleMgrProxy.GetAppIdByBundleName(bundleName, userId);
    EXPECT_EQ(res, Constants::EMPTY_STRING);
    bundleName = "bundleName";
    res = bundleMgrProxy.GetAppIdByBundleName(bundleName, userId);
    EXPECT_EQ(res, Constants::EMPTY_STRING);
}

/**
 * @tc.number: GetBundleNameForUid_0100
 * @tc.name: test the GetBundleNameForUid
 * @tc.desc: 1. system running normally
 *           2. test GetBundleNameForUid
 */
HWTEST_F(BmsBundleMgrProxyTest, GetBundleNameForUid_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    int uid = 100;
    auto res = bundleMgrProxy.GetBundleNameForUid(uid, bundleName);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetBundleNameForUid_0200
 * @tc.name: test the GetBundleNameForUid
 * @tc.desc: 1. system running normally
 *           2. test GetBundleNameForUid
 */
HWTEST_F(BmsBundleMgrProxyTest, GetBundleNameForUid_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    int uid = 100;
    std::string bundleName = "";
    auto res = bundleMgrProxy.GetBundleNameForUid(uid, bundleName);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetNameForUid_0100
 * @tc.name: test the GetNameForUid
 * @tc.desc: 1. system running normally
 *           2. test GetNameForUid
 */
HWTEST_F(BmsBundleMgrProxyTest, GetNameForUid_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    int uid = 100;
    std::string name;
    auto res = bundleMgrProxy.GetNameForUid(uid, name);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: GetNameAndIndexForUid_0100
 * @tc.name: test the GetNameAndIndexForUid
 * @tc.desc: 1. system running normally
 *           2. test GetNameAndIndexForUid
 */
HWTEST_F(BmsBundleMgrProxyTest, GetNameAndIndexForUid_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    int uid = 100;
    std::string bundleName = "";
    int32_t appIndex = 1;
    auto res = bundleMgrProxy.GetNameAndIndexForUid(uid, bundleName, appIndex);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetSimpleAppInfoForUid_0100
 * @tc.name: test the GetSimpleAppInfoForUid
 * @tc.desc: 1. system running normally
 *           2. test GetSimpleAppInfoForUid
 */
HWTEST_F(BmsBundleMgrProxyTest, GetSimpleAppInfoForUid_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);

    int uid = 100;
    std::vector<std::int32_t> uids;
    std::vector<SimpleAppInfo> simpleAppInfo;

    auto res = bundleMgrProxy.GetSimpleAppInfoForUid(uids, simpleAppInfo);
    EXPECT_EQ(res, ERR_APPEXECFWK_INVALID_UID);

    uids.emplace_back(uid);
    res = bundleMgrProxy.GetSimpleAppInfoForUid(uids, simpleAppInfo);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);

    for (int i = 0; i <= 1000; i++) {
        uids.emplace_back(uid + i);
    }
    res = bundleMgrProxy.GetSimpleAppInfoForUid(uids, simpleAppInfo);
    EXPECT_EQ(res, ERR_CODE);
}

/**
 * @tc.number: GetBundleGids_0100
 * @tc.name: test the GetBundleGids
 * @tc.desc: 1. system running normally
 *           2. test GetBundleGids
 */
HWTEST_F(BmsBundleMgrProxyTest, GetBundleGids_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<int> gids;
    std::string bundleName = "";
    auto res = bundleMgrProxy.GetBundleGids(bundleName, gids);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetBundleGidsByUid_0100
 * @tc.name: test the GetBundleGidsByUid
 * @tc.desc: 1. system running normally
 *           2. test GetBundleGidsByUid
 */
HWTEST_F(BmsBundleMgrProxyTest, GetBundleGidsByUid_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<int> gids;
    std::string bundleName = "";
    int uid = 100;
    auto res = bundleMgrProxy.GetBundleGidsByUid(bundleName, uid, gids);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetAppType_0100
 * @tc.name: test the GetAppType
 * @tc.desc: 1. system running normally
 *           2. test GetAppType
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAppType_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    auto res = bundleMgrProxy.GetAppType(bundleName);
    EXPECT_EQ(res, Constants::EMPTY_STRING);
    bundleName = "bundleName";
    res = bundleMgrProxy.GetAppType(bundleName);
    EXPECT_EQ(res, Constants::EMPTY_STRING);
}

/**
 * @tc.number: CheckIsSystemAppByUid_0100
 * @tc.name: test the CheckIsSystemAppByUid
 * @tc.desc: 1. system running normally
 *           2. test CheckIsSystemAppByUid
 */
HWTEST_F(BmsBundleMgrProxyTest, CheckIsSystemAppByUid_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    int uid = 100;
    auto res = bundleMgrProxy.CheckIsSystemAppByUid(uid);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetBundleInfosByMetaData_0100
 * @tc.name: test the GetBundleInfosByMetaData
 * @tc.desc: 1. system running normally
 *           2. test GetBundleInfosByMetaData
 */
HWTEST_F(BmsBundleMgrProxyTest, GetBundleInfosByMetaData_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string metaData;
    EXPECT_TRUE(metaData.empty());
    std::vector<BundleInfo> bundleInfos;
    auto res = bundleMgrProxy.GetBundleInfosByMetaData(metaData, bundleInfos);
    EXPECT_FALSE(res);
    metaData = "metaData";
    res = bundleMgrProxy.GetBundleInfosByMetaData(metaData, bundleInfos);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: QueryAbilityInfo_0100
 * @tc.name: test the QueryAbilityInfo
 * @tc.desc: 1. system running normally
 *           2. test QueryAbilityInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryAbilityInfo_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    Want want;
    AbilityInfo abilityInfo;
    auto res = bundleMgrProxy.QueryAbilityInfo(want, abilityInfo);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: QueryAbilityInfo_0200
 * @tc.name: test the QueryAbilityInfo
 * @tc.desc: 1. system running normally
 *           2. test QueryAbilityInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryAbilityInfo_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    Want want;
    AbilityInfo abilityInfo;
    int32_t flag = 1;
    int32_t userId = 100;
    sptr<IRemoteObject> callBack;
    auto res = bundleMgrProxy.QueryAbilityInfo(want, flag, userId, abilityInfo, callBack);
    EXPECT_FALSE(res);
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(systemAbilityManager, nullptr);
    callBack = systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    res = bundleMgrProxy.QueryAbilityInfo(want, flag, userId, abilityInfo, callBack);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: SilentInstall_0100
 * @tc.name: test the SilentInstall
 * @tc.desc: 1. system running normally
 *           2. test SilentInstall
 */
HWTEST_F(BmsBundleMgrProxyTest, SilentInstall_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    Want want;
    int32_t userId = 100;
    sptr<IRemoteObject> callBack;
    auto res = bundleMgrProxy.SilentInstall(want, userId, callBack);
    EXPECT_FALSE(res);
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(systemAbilityManager, nullptr);
    callBack = systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    res = bundleMgrProxy.SilentInstall(want, userId, callBack);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: QueryAbilityInfo_0300
 * @tc.name: test the QueryAbilityInfo
 * @tc.desc: 1. system running normally
 *           2. test QueryAbilityInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryAbilityInfo_0300, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    Want want;
    int32_t flags = 1;
    int32_t userId = 100;
    AbilityInfo abilityInfo;
    auto res = bundleMgrProxy.QueryAbilityInfo(want, flags, userId, abilityInfo);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: QueryAbilityInfos_0100
 * @tc.name: test the QueryAbilityInfos
 * @tc.desc: 1. system running normally
 *           2. test QueryAbilityInfos
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryAbilityInfos_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    Want want;
    std::vector<AbilityInfo> abilityInfos;
    auto res = bundleMgrProxy.QueryAbilityInfos(want, abilityInfos);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: QueryAbilityInfos_0200
 * @tc.name: test the QueryAbilityInfos
 * @tc.desc: 1. system running normally
 *           2. test QueryAbilityInfos
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryAbilityInfos_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    Want want;
    int32_t flags = 1;
    int32_t userId = 100;
    std::vector<AbilityInfo> abilityInfos;
    auto res = bundleMgrProxy.QueryAbilityInfos(want, flags, userId, abilityInfos);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: QueryAbilityInfosV9_0100
 * @tc.name: test the QueryAbilityInfosV9
 * @tc.desc: 1. system running normally
 *           2. test QueryAbilityInfosV9
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryAbilityInfosV9_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    Want want;
    int32_t flags = 1;
    int32_t userId = 100;
    std::vector<AbilityInfo> abilityInfos;
    auto res = bundleMgrProxy.QueryAbilityInfosV9(want, flags, userId, abilityInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: BatchQueryAbilityInfos_0100
 * @tc.name: test the BatchQueryAbilityInfos
 * @tc.desc: 1. system running normally
 *           2. test BatchQueryAbilityInfos
 */
HWTEST_F(BmsBundleMgrProxyTest, BatchQueryAbilityInfos_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<Want> wants;
    int32_t flags = 1;
    int32_t userId = 100;
    std::vector<AbilityInfo> abilityInfos;
    auto res = bundleMgrProxy.BatchQueryAbilityInfos(wants, flags, userId, abilityInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: QueryLauncherAbilityInfos_0100
 * @tc.name: test the QueryLauncherAbilityInfos
 * @tc.desc: 1. system running normally
 *           2. test QueryLauncherAbilityInfos
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryLauncherAbilityInfos_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    Want want;
    int32_t userId = 100;
    std::vector<AbilityInfo> abilityInfos;
    auto res = bundleMgrProxy.QueryLauncherAbilityInfos(want, userId, abilityInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetLauncherAbilityInfoSync_0100
 * @tc.name: test the GetLauncherAbilityInfoSync
 * @tc.desc: 1. system running normally
 *           2. test GetLauncherAbilityInfoSync
 */
HWTEST_F(BmsBundleMgrProxyTest, GetLauncherAbilityInfoSync_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    int32_t userId = 100;
    std::vector<AbilityInfo> abilityInfos;
    auto res = bundleMgrProxy.GetLauncherAbilityInfoSync(bundleName, userId, abilityInfos);
    EXPECT_NE(res, ERR_OK);
}

/**
 * @tc.number: QueryAllAbilityInfos_0100
 * @tc.name: test the QueryAllAbilityInfos
 * @tc.desc: 1. system running normally
 *           2. test QueryAllAbilityInfos
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryAllAbilityInfos_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    Want want;
    int32_t userId = 100;
    std::vector<AbilityInfo> abilityInfos;
    auto res = bundleMgrProxy.QueryAllAbilityInfos(want, userId, abilityInfos);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: QueryAbilityInfoByUri_0100
 * @tc.name: test the QueryAbilityInfoByUri
 * @tc.desc: 1. system running normally
 *           2. test QueryAbilityInfoByUri
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryAbilityInfoByUri_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string abilityUri = "abilityUri";
    AbilityInfo abilityInfos;
    auto res = bundleMgrProxy.QueryAbilityInfoByUri(abilityUri, abilityInfos);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: QueryAbilityInfosByUri_0100
 * @tc.name: test the QueryAbilityInfosByUri
 * @tc.desc: 1. system running normally
 *           2. test QueryAbilityInfosByUri
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryAbilityInfosByUri_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string abilityUri = "abilityUri";
    std::vector<AbilityInfo> abilityInfos;
    auto res = bundleMgrProxy.QueryAbilityInfosByUri(abilityUri, abilityInfos);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: QueryAbilityInfoByUri_0200
 * @tc.name: test the QueryAbilityInfoByUri
 * @tc.desc: 1. system running normally
 *           2. test QueryAbilityInfoByUri
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryAbilityInfoByUri_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string abilityUri = "abilityUri";
    AbilityInfo abilityInfos;
    int32_t userId = 100;
    auto res = bundleMgrProxy.QueryAbilityInfoByUri(abilityUri, userId, abilityInfos);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: QueryKeepAliveBundleInfos_0100
 * @tc.name: test the QueryKeepAliveBundleInfos
 * @tc.desc: 1. system running normally
 *           2. test QueryKeepAliveBundleInfos
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryKeepAliveBundleInfos_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<BundleInfo> bundleInfos;
    auto res = bundleMgrProxy.QueryKeepAliveBundleInfos(bundleInfos);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetAbilityLabel_0100
 * @tc.name: test the GetAbilityLabel
 * @tc.desc: 1. system running normally
 *           2. test GetAbilityLabel
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAbilityLabel_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    std::string abilityName = "abilityName";
    auto res = bundleMgrProxy.GetAbilityLabel(bundleName, abilityName);
    EXPECT_EQ(res, Constants::EMPTY_STRING);
    bundleName ="bundleName";
    res = bundleMgrProxy.GetAbilityLabel(bundleName, abilityName);
    EXPECT_EQ(res, Constants::EMPTY_STRING);
}

/**
 * @tc.number: GetAbilityLabel_0200
 * @tc.name: test the GetAbilityLabel
 * @tc.desc: 1. system running normally
 *           2. test GetAbilityLabel
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAbilityLabel_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    std::string moduleName = "moduleName";
    std::string abilityName = "abilityName";
    std::string label = "label";
    auto res = bundleMgrProxy.GetAbilityLabel(bundleName, moduleName, abilityName, label);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    bundleName ="bundleName";
    res = bundleMgrProxy.GetAbilityLabel(bundleName, moduleName, abilityName, label);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_IPC_TRANSACTION);
}

/**
 * @tc.number: GetApplicationLabel_0100
 * @tc.name: test the GetApplicationLabel
 * @tc.desc: 1. system running normally
 *           2. test GetApplicationLabel with empty bundleName
 */
HWTEST_F(BmsBundleMgrProxyTest, GetApplicationLabel_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    int32_t appIndex = 0;
    std::string label;
    auto res = bundleMgrProxy.GetApplicationLabel(bundleName, appIndex, label);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetApplicationLabel_0200
 * @tc.name: test the GetApplicationLabel
 * @tc.desc: 1. system running normally
 *           2. test GetApplicationLabel with valid bundleName
 */
HWTEST_F(BmsBundleMgrProxyTest, GetApplicationLabel_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "com.example.test";
    int32_t appIndex = 0;
    std::string label;
    auto res = bundleMgrProxy.GetApplicationLabel(bundleName, appIndex, label);
    // When impl is nullptr, SendTransactCmd fails and returns ERR_BUNDLE_MANAGER_IPC_TRANSACTION
    EXPECT_NE(res, ERR_OK);
}

/**
 * @tc.number: GetApplicationLabel_0300
 * @tc.name: test the GetApplicationLabel
 * @tc.desc: 1. system running normally
 *           2. test GetApplicationLabel with appIndex for clone app
 */
HWTEST_F(BmsBundleMgrProxyTest, GetApplicationLabel_0300, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "com.example.test";
    int32_t appIndex = 1;  // clone app index
    std::string label;
    auto res = bundleMgrProxy.GetApplicationLabel(bundleName, appIndex, label);
    // When impl is nullptr, SendTransactCmd fails and returns ERR_BUNDLE_MANAGER_IPC_TRANSACTION
    EXPECT_NE(res, ERR_OK);
}

/**
 * @tc.number: GetLaunchWantForBundle_0100
 * @tc.name: test the GetLaunchWantForBundle
 * @tc.desc: 1. system running normally
 *           2. test GetLaunchWantForBundle
 */
HWTEST_F(BmsBundleMgrProxyTest, GetLaunchWantForBundle_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    int32_t userId = 100;
    Want want;
    auto res = bundleMgrProxy.GetLaunchWantForBundle(bundleName, want, userId);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    bundleName = "com.example.bundleName.test";
    res = bundleMgrProxy.GetLaunchWantForBundle(bundleName, want, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetPermissionDef_0100
 * @tc.name: test the GetPermissionDef
 * @tc.desc: 1. system running normally
 *           2. test GetPermissionDef
 */
HWTEST_F(BmsBundleMgrProxyTest, GetPermissionDef_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string permissionName = "";
    PermissionDef permissionDef;
    auto res = bundleMgrProxy.GetPermissionDef(permissionName, permissionDef);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: CleanBundleCacheFilesAutomatic_0100
 * @tc.name: test the CleanBundleCacheFilesAutomatic
 * @tc.desc: 1. system running normally
 *           2. test CleanBundleCacheFilesAutomatic
 */
HWTEST_F(BmsBundleMgrProxyTest, CleanBundleCacheFilesAutomatic_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    uint64_t cacheSize = 0;
    auto res = bundleMgrProxy.CleanBundleCacheFilesAutomatic(cacheSize);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);
    cacheSize = 1;
    res = bundleMgrProxy.CleanBundleCacheFilesAutomatic(cacheSize);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_IPC_TRANSACTION);
}

/**
 * @tc.number: CleanBundleCacheFiles_0100
 * @tc.name: test the CleanBundleCacheFiles
 * @tc.desc: 1. system running normally
 *           2. test CleanBundleCacheFiles
 */
HWTEST_F(BmsBundleMgrProxyTest, CleanBundleCacheFiles_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    sptr<ICleanCacheCallback> cleanCacheCallback;
    int32_t userId = 100;
    int32_t appIndex = 1;
    auto res = bundleMgrProxy.CleanBundleCacheFiles(bundleName, cleanCacheCallback, userId, appIndex);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    bundleName = "bundleName";
    res = bundleMgrProxy.CleanBundleCacheFiles(bundleName, cleanCacheCallback, userId, appIndex);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    cleanCacheCallback =  new (std::nothrow) ICleanCacheCallbackTest();
    res = bundleMgrProxy.CleanBundleCacheFiles(bundleName, cleanCacheCallback, userId, appIndex);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_IPC_TRANSACTION);
}

/**
 * @tc.number: CleanBundleCacheFilesForSelf_0100
 * @tc.name: test the CleanBundleCacheFilesForSelf
 * @tc.desc: 1. system running normally
 *           2. test CleanBundleCacheFilesForSelf
 */
HWTEST_F(BmsBundleMgrProxyTest, CleanBundleCacheFilesForSelf_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    sptr<ICleanCacheCallback> cleanCacheCallback;
    auto res = bundleMgrProxy.CleanBundleCacheFilesForSelf(cleanCacheCallback);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    cleanCacheCallback =  new (std::nothrow) ICleanCacheCallbackTest();
    res = bundleMgrProxy.CleanBundleCacheFilesForSelf(cleanCacheCallback);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_IPC_TRANSACTION);
}

/**
 * @tc.number: CleanBundleCacheFilesWithSize_0100
 * @tc.name: test the CleanBundleCacheFilesWithSize
 * @tc.desc: 1. system running normally
 *           2. test CleanBundleCacheFilesWithSize
 */
HWTEST_F(BmsBundleMgrProxyTest, CleanBundleCacheFilesWithSize_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    sptr<ICleanCacheCallback> cleanCacheCallback;
    int32_t userId = 100;
    int32_t appIndex = 1;
    auto res = bundleMgrProxy.CleanBundleCacheFilesWithSize(bundleName, cleanCacheCallback, userId, appIndex);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    bundleName = "bundleName";
    res = bundleMgrProxy.CleanBundleCacheFilesWithSize(bundleName, cleanCacheCallback, userId, appIndex);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_PARAM_ERROR);
    cleanCacheCallback = new (std::nothrow) ICleanCacheCallbackTest();
    res = bundleMgrProxy.CleanBundleCacheFilesWithSize(bundleName, cleanCacheCallback, userId, appIndex);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_IPC_TRANSACTION);
}

/**
 * @tc.number: CleanAllBundleCacheWithSize_0100
 * @tc.name: test the CleanAllBundleCacheWithSize
 * @tc.desc: 1. system running normally
 *           2. test CleanAllBundleCacheWithSize
 */
HWTEST_F(BmsBundleMgrProxyTest, CleanAllBundleCacheWithSize_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    sptr<ProcessCacheCallbackImpl> delCache = new (std::nothrow) ProcessCacheCallbackImpl();
    auto ret = bundleMgrProxy.CleanAllBundleCacheWithSize(delCache);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: CleanAllBundleCacheWithSize_0200
 * @tc.name: test the CleanAllBundleCacheWithSize with null callback
 * @tc.desc: 1. system running normally
 *           2. processCacheCallback is nullptr
 *           3. expect PARAM_ERROR without transact
 */
HWTEST_F(BmsBundleMgrProxyTest, CleanAllBundleCacheWithSize_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    auto ret = bundleMgrProxy.CleanAllBundleCacheWithSize(nullptr);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: CleanAllBundleCacheWithSize_0300
 * @tc.name: test the CleanAllBundleCacheWithSize with error reply
 * @tc.desc: 1. remote replies with a non-zero error code
 *           2. test CleanAllBundleCacheWithSize returns the remote error code
 */
HWTEST_F(BmsBundleMgrProxyTest, CleanAllBundleCacheWithSize_0300, Function | MediumTest | Level1)
{
    sptr<MockOptimalQueryStub> stub = new MockOptimalQueryStub();
    stub->cleanAllCacheRet = ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    stub->writeInfoParcelable = false;
    BundleMgrProxy bundleMgrProxy(stub->AsObject());
    sptr<ProcessCacheCallbackImpl> delCache = new (std::nothrow) ProcessCacheCallbackImpl();
    auto ret = bundleMgrProxy.CleanAllBundleCacheWithSize(delCache);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PERMISSION_DENIED);
}

/**
 * @tc.number: HandleCleanBundleCacheFilesWithSize_0100
 * @tc.name: test the HandleCleanBundleCacheFilesWithSize with empty payload
 * @tc.desc: 1. system running normally
 *           2. dispatch via OnRemoteRequest (Handle is private), only interface token written
 */
HWTEST_F(BmsBundleMgrProxyTest, HandleCleanBundleCacheFilesWithSize_0100, Function | MediumTest | Level1)
{
    BundleMgrHost host;
    MessageParcel data;
    data.WriteInterfaceToken(BundleMgrHost::GetDescriptor());
    MessageParcel reply;
    MessageOption option;
    auto ret = host.OnRemoteRequest(
        static_cast<uint32_t>(BundleMgrInterfaceCode::CLEAN_BUNDLE_CACHE_FILES_WITH_SIZE), data, reply, option);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: HandleCleanBundleCacheFilesWithSize_0200
 * @tc.name: test the HandleCleanBundleCacheFilesWithSize with valid payload
 * @tc.desc: 1. system running normally
 *           2. dispatch via OnRemoteRequest (Handle is private), valid callback object written,
 *              base-class default impl returns SERVICE_INTERNAL_ERROR
 *           3. expect ERR_OK and reply carries the inner ErrCode
 */
HWTEST_F(BmsBundleMgrProxyTest, HandleCleanBundleCacheFilesWithSize_0200, Function | MediumTest | Level1)
{
    BundleMgrHost host;
    sptr<ICleanCacheCallback> cleanCacheCallback = new (std::nothrow) ICleanCacheCallbackTest();
    ASSERT_NE(cleanCacheCallback, nullptr);
    MessageParcel data;
    data.WriteInterfaceToken(BundleMgrHost::GetDescriptor());
    data.WriteString("bundleName");
    data.WriteRemoteObject(cleanCacheCallback->AsObject());
    data.WriteInt32(100);
    data.WriteInt32(0);
    MessageParcel reply;
    MessageOption option;
    auto ret = host.OnRemoteRequest(
        static_cast<uint32_t>(BundleMgrInterfaceCode::CLEAN_BUNDLE_CACHE_FILES_WITH_SIZE), data, reply, option);
    EXPECT_EQ(ret, ERR_OK);
    int32_t replyErr = ERR_OK;
    ASSERT_TRUE(reply.ReadInt32(replyErr));
    EXPECT_EQ(replyErr, ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR);
}

/**
 * @tc.number: HandleCleanAllBundleCacheWithSize_0100
 * @tc.name: test the HandleCleanAllBundleCacheWithSize with empty payload
 * @tc.desc: 1. system running normally
 *           2. dispatch via OnRemoteRequest (Handle is private), only interface token written
 *           3. expect PARCEL_ERROR
 */
HWTEST_F(BmsBundleMgrProxyTest, HandleCleanAllBundleCacheWithSize_0100, Function | MediumTest | Level1)
{
    BundleMgrHost host;
    MessageParcel data;
    data.WriteInterfaceToken(BundleMgrHost::GetDescriptor());
    MessageParcel reply;
    MessageOption option;
    auto ret = host.OnRemoteRequest(
        static_cast<uint32_t>(BundleMgrInterfaceCode::CLEAN_ALL_BUNDLE_CACHE_WITH_SIZE), data, reply, option);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: HandleCleanAllBundleCacheWithSize_0200
 * @tc.name: test the HandleCleanAllBundleCacheWithSize with valid payload
 * @tc.desc: 1. system running normally
 *           2. dispatch via OnRemoteRequest (Handle is private), valid process cache callback host
 *              object written, base-class default impl returns SERVICE_INTERNAL_ERROR
 *           3. expect ERR_OK and reply carries the inner ErrCode
 */
HWTEST_F(BmsBundleMgrProxyTest, HandleCleanAllBundleCacheWithSize_0200, Function | MediumTest | Level1)
{
    BundleMgrHost host;
    sptr<ProcessCacheCallbackImpl> processCacheCallback = new (std::nothrow) ProcessCacheCallbackImpl();
    ASSERT_NE(processCacheCallback, nullptr);
    MessageParcel data;
    data.WriteInterfaceToken(BundleMgrHost::GetDescriptor());
    data.WriteRemoteObject(processCacheCallback->AsObject());
    MessageParcel reply;
    MessageOption option;
    auto ret = host.OnRemoteRequest(
        static_cast<uint32_t>(BundleMgrInterfaceCode::CLEAN_ALL_BUNDLE_CACHE_WITH_SIZE), data, reply, option);
    EXPECT_EQ(ret, ERR_OK);
    int32_t replyErr = ERR_OK;
    ASSERT_TRUE(reply.ReadInt32(replyErr));
    EXPECT_EQ(replyErr, ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR);
}

/**
 * @tc.number: CleanBundleDataFiles_0100
 * @tc.name: test the CleanBundleDataFiles
 * @tc.desc: 1. system running normally
 *           2. test CleanBundleDataFiles
 */
HWTEST_F(BmsBundleMgrProxyTest, CleanBundleDataFiles_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    int32_t userId = 100;
    int32_t appIndex = 1;
    int32_t callerUid = 1001;
    auto res = bundleMgrProxy.CleanBundleDataFiles(bundleName, userId, appIndex, callerUid);
    EXPECT_FALSE(res);
    bundleName = "com.example.bundleName.test";
    res = bundleMgrProxy.CleanBundleDataFiles(bundleName, userId, appIndex, callerUid);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: RegisterBundleStatusCallback_0100
 * @tc.name: test the RegisterBundleStatusCallback
 * @tc.desc: 1. system running normally
 *           2. test RegisterBundleStatusCallback
 */
HWTEST_F(BmsBundleMgrProxyTest, RegisterBundleStatusCallback_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    sptr<IBundleStatusCallback> bundleStatusCallback = nullptr;
    auto res = bundleMgrProxy.RegisterBundleStatusCallback(bundleStatusCallback);
    EXPECT_FALSE(res);
    bundleStatusCallback = new (std::nothrow) IBundleStatusCallbackTest();
    res = bundleMgrProxy.RegisterBundleStatusCallback(bundleStatusCallback);
    EXPECT_FALSE(res);
    bundleStatusCallback->SetBundleName("com.example.bundleName.demo");
    EXPECT_FALSE(res);
}

/**
 * @tc.number: RegisterBundleEventCallback_0100
 * @tc.name: test the RegisterBundleEventCallback
 * @tc.desc: 1. system running normally
 *           2. test RegisterBundleEventCallback
 */
HWTEST_F(BmsBundleMgrProxyTest, RegisterBundleEventCallback_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    sptr<IBundleEventCallback> bundleEventCallback = nullptr;
    auto res = bundleMgrProxy.RegisterBundleEventCallback(bundleEventCallback);
    EXPECT_FALSE(res);
    bundleEventCallback = new (std::nothrow) IBundleEventCallbackTest();
    res = bundleMgrProxy.RegisterBundleEventCallback(bundleEventCallback);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: RegisterBundleEventCallback_0200
 * @tc.name: test the RegisterBundleEventCallback
 * @tc.desc: 1. system running normally
 *           2. proxy writes notifyAllUsers flag true before remote object
 */
HWTEST_F(BmsBundleMgrProxyTest, RegisterBundleEventCallback_0200, Function | MediumTest | Level1)
{
    sptr<MockEventCallbackRegisterRemoteObject> remote = new MockEventCallbackRegisterRemoteObject();
    BundleMgrProxy bundleMgrProxy(remote);
    sptr<MockBundleEventCallbackHost> bundleEventCallback = new (std::nothrow) MockBundleEventCallbackHost();
    ASSERT_NE(bundleEventCallback, nullptr);
    bundleEventCallback->SetNotifyAllUsers(true);
    auto res = bundleMgrProxy.RegisterBundleEventCallback(bundleEventCallback);
    EXPECT_TRUE(res);
    EXPECT_TRUE(remote->isRegisterEventCallbackCode_);
    EXPECT_NE(remote->remoteObjectRead_, nullptr);
    EXPECT_TRUE(remote->receivedNotifyAllUsers_);
}

/**
 * @tc.number: RegisterBundleEventCallback_0300
 * @tc.name: test the RegisterBundleEventCallback
 * @tc.desc: 1. system running normally
 *           2. proxy writes default notifyAllUsers flag false before remote object
 */
HWTEST_F(BmsBundleMgrProxyTest, RegisterBundleEventCallback_0300, Function | MediumTest | Level1)
{
    sptr<MockEventCallbackRegisterRemoteObject> remote = new MockEventCallbackRegisterRemoteObject();
    BundleMgrProxy bundleMgrProxy(remote);
    sptr<MockBundleEventCallbackHost> bundleEventCallback = new (std::nothrow) MockBundleEventCallbackHost();
    ASSERT_NE(bundleEventCallback, nullptr);
    auto res = bundleMgrProxy.RegisterBundleEventCallback(bundleEventCallback);
    EXPECT_TRUE(res);
    EXPECT_TRUE(remote->isRegisterEventCallbackCode_);
    EXPECT_NE(remote->remoteObjectRead_, nullptr);
    EXPECT_FALSE(remote->receivedNotifyAllUsers_);
}

/**
 * @tc.number: IsBundleInstalled_0100
 * @tc.name: test the IsBundleInstalled
 * @tc.desc: 1. system running normally
 *           2. test IsBundleInstalled
 */
HWTEST_F(BmsBundleMgrProxyTest, IsBundleInstalled_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    bool isBundleInstalled = false;
    ErrCode res = bundleMgrProxy.IsBundleInstalled("", 100, 0, isBundleInstalled);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_IPC_TRANSACTION);
    EXPECT_FALSE(isBundleInstalled);
}

/**
 * @tc.number: GetAbilityInfos_0100
 * @tc.name: test the GetAbilityInfos
 * @tc.desc: 1. system running normally
 *           2. test GetAbilityInfos
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAbilityInfos_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string uri = "https://";
    int32_t flags = 2;
    std::vector<AbilityInfo> abilityInfos;
    auto res = bundleMgrProxy.GetAbilityInfos(uri, flags, abilityInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetAppIdentifierAndAppIndex_0100
 * @tc.name: test the GetAppIdentifierAndAppIndex
 * @tc.desc: 1. system running normally
 *           2. test GetAppIdentifierAndAppIndex
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAppIdentifierAndAppIndex_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string appIdentifier;
    int32_t appIndex;
    auto res = bundleMgrProxy.GetAppIdentifierAndAppIndex(ACCESS_TOKEN_ID, appIdentifier, appIndex);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetAllFormsInfo_0100
 * @tc.name: test the GetAllFormsInfo
 * @tc.desc: 1. system running normally
 *           2. test GetAllFormsInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAllFormsInfo_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<FormInfo> formInfos;
    auto result = bundleMgrProxy.GetAllFormsInfo(formInfos);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: CleanAllBundleCache_0100
 * @tc.name: test the CleanAllBundleCache
 * @tc.desc: 1. system running normally
 *           2. test CleanAllBundleCache
 */
HWTEST_F(BmsBundleMgrProxyTest, CleanAllBundleCache_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    sptr<ProcessCacheCallbackImpl> delCache = new (std::nothrow) ProcessCacheCallbackImpl();
    auto ret = bundleMgrProxy.CleanAllBundleCache(delCache);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetLaunchWant_0100
 * @tc.name: test the GetLaunchWant
 * @tc.desc: 1. system running normally
 *           2. test GetLaunchWant
 */
HWTEST_F(BmsBundleMgrProxyTest, GetLaunchWant_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    AAFwk::Want want;
    auto ret = bundleMgrProxy.GetLaunchWant(want);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetPluginHapModuleInfo_0100
 * @tc.name: test the GetPluginHapModuleInfo
 * @tc.desc: 1. system running normally
 *           2. test GetPluginHapModuleInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, GetPluginHapModuleInfo_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string hostBundleName;
    std::string pluginBundleName;
    std::string pluginModuleName;
    int32_t userId = 100;
    HapModuleInfo hapModuleInfo;
    auto ret = bundleMgrProxy.GetPluginHapModuleInfo(hostBundleName, pluginBundleName, pluginModuleName, userId,
        hapModuleInfo);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: SetShortcutVisibleForSelf_0100
 * @tc.name: test the SetShortcutVisibleForSelf
 * @tc.desc: 1. system running normally
 *           2. test SetShortcutVisibleForSelf
 */
HWTEST_F(BmsBundleMgrProxyTest, SetShortcutVisibleForSelf_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string shortcutId;
    bool visible = true;
    auto ret = bundleMgrProxy.SetShortcutVisibleForSelf(shortcutId, visible);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetAllShortcutInfoForSelf_0100
 * @tc.name: test the GetAllShortcutInfoForSelf
 * @tc.desc: 1. system running normally
 *           2. test GetAllShortcutInfoForSelf
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAllShortcutInfoForSelf_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<ShortcutInfo> shortcutInfos;
    auto ret = bundleMgrProxy.GetAllShortcutInfoForSelf(shortcutInfos);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: UpdateDesktopShortcutInfoProxy_0001
 * @tc.name: test the UpdateDesktopShortcutInfo
 * @tc.desc: test UpdateDesktopShortcutInfo proxy IPC serialization with null remote
 */
HWTEST_F(BmsBundleMgrProxyTest, UpdateDesktopShortcutInfoProxy_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    ShortcutInfo shortcutInfo;
    shortcutInfo.id = "id_test_update";
    shortcutInfo.bundleName = "com.ohos.hello";
    shortcutInfo.appIndex = 0;
    int32_t userId = 100;
    auto ret = bundleMgrProxy.UpdateDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_NE(ret, ERR_OK);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_IPC_TRANSACTION);
}

/**
 * @tc.number: GreatOrEqualTargetAPIVersion_0100
 * @tc.name: test the GreatOrEqualTargetAPIVersion
 * @tc.desc: 1. system running normally
 *           2. test GreatOrEqualTargetAPIVersion
 */
HWTEST_F(BmsBundleMgrProxyTest, GreatOrEqualTargetAPIVersion_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    int32_t platformVersion = 1;
    int32_t minorVersion = 2;
    int32_t patchVersion = 3;
    auto ret = bundleMgrProxy.GreatOrEqualTargetAPIVersion(platformVersion, minorVersion, patchVersion);
    EXPECT_NE(ret, true);
}

/**
 * @tc.number: ProcessCacheCallbackHost_0100
 * @tc.name: test the ProcessCacheCallbackHost
 * @tc.desc: 1. test ProcessCacheCallbackHost
 */
HWTEST_F(BmsBundleMgrProxyTest, ProcessCacheCallbackHost_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    sptr<ProcessCacheCallbackHost> getCache = new (std::nothrow) ProcessCacheCallbackHost();
    EXPECT_NE(getCache, nullptr);

    // test finish
    getCache->OnGetAllBundleCacheFinished(2);
    uint64_t cacheSize = getCache->GetCacheStat();
    EXPECT_EQ(cacheSize, 2);

    // test no finish, wait timeout
    getCache->setAllComplete(false);
    cacheSize = getCache->GetCacheStat();
    EXPECT_EQ(cacheSize, 2);
}

/**
 * @tc.number: GetPluginInfo_0001
 * @tc.name: test the GetPluginInfo
 * @tc.desc: 1. system running normally
 *           2. test GetPluginInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, GetPluginInfo_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string hostBundleName = "bundle";
    std::string pluginBundleName = "plugin";
    int32_t userId = 100;
    PluginBundleInfo pluginBundleInfo;
    auto ret = bundleMgrProxy.GetPluginInfo(hostBundleName, pluginBundleName, userId, pluginBundleInfo);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetPluginBundlePathForSelf_0100
 * @tc.name: test the GetPluginBundlePathForSelf
 * @tc.desc: 1. system running normally
 *           2. test GetPluginBundlePathForSelf
 */
HWTEST_F(BmsBundleMgrProxyTest, GetPluginBundlePathForSelf_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string pluginBundleName = "plugin";
    std::string codePath;
    auto ret = bundleMgrProxy.GetPluginBundlePathForSelf(pluginBundleName, codePath);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: IsApplicationDisableForbidden_0001
 * @tc.name: test the IsApplicationDisableForbidden
 * @tc.desc: 1. system running normally
 *           2. test IsApplicationDisableForbidden
 */
HWTEST_F(BmsBundleMgrProxyTest, IsApplicationDisableForbidden_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "bundle_test";
    int32_t userId = 100;
    int32_t appIndex = 0;
    bool forbidden = false;
    auto ret = bundleMgrProxy.IsApplicationDisableForbidden(bundleName, userId, appIndex, forbidden);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: SetApplicationDisableForbidden_0001
 * @tc.name: test the SetApplicationDisableForbidden
 * @tc.desc: 1. system running normally
 *           2. test SetApplicationDisableForbidden
 */
HWTEST_F(BmsBundleMgrProxyTest, SetApplicationDisableForbidden_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "bundle_test";
    int32_t userId = 100;
    int32_t appIndex = 0;
    bool forbidden = false;
    auto ret = bundleMgrProxy.SetApplicationDisableForbidden(bundleName, userId, appIndex, forbidden);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetBundleInstallStatus_0001
 * @tc.name: test the GetBundleInstallStatus
 * @tc.desc: 1. system running normally
 *           2. test GetBundleInstallStatus
 */
HWTEST_F(BmsBundleMgrProxyTest, GetBundleInstallStatus_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "bundle";
    int32_t userId = 100;
    BundleInstallStatus status;
    auto ret = bundleMgrProxy.GetBundleInstallStatus(bundleName, userId, status);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetAllJsonProfile_0001
 * @tc.name: test the GetAllJsonProfile
 * @tc.desc: 1. system running normally
 *           2. test GetAllJsonProfile
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAllJsonProfile_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<JsonProfileInfo> profileInfos;
    int32_t userId = 100;
    auto ret = bundleMgrProxy.GetAllJsonProfile(ProfileType::EASY_GO_PROFILE, userId, profileInfos);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetAllAppProvisionInfo_0001
 * @tc.name: test the GetAllAppProvisionInfo
 * @tc.desc: 1. system running normally
 *           2. test GetAllAppProvisionInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAllAppProvisionInfo_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<AppProvisionInfo> appProvisionInfos;
    int32_t userId = 100;
    auto ret = bundleMgrProxy.GetAllAppProvisionInfo(userId, appProvisionInfos);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetAppProvisionInfoInDevice_0001
 * @tc.name: test the GetAppProvisionInfoInDevice
 * @tc.desc: 1. system running normally
 *           2. test GetAppProvisionInfoInDevice
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAppProvisionInfoInDevice_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<AppProvisionInfo> appProvisionInfos;
    std::string bundleName = "bundleName";
    int32_t userId = 100;
    auto ret = bundleMgrProxy.GetAppProvisionInfoInDevice(bundleName, userId, appProvisionInfos);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetAppProvisionInfoInDevice_0002
 * @tc.name: test the GetAppProvisionInfoInDevice with empty bundleName
 * @tc.desc: 1. system running normally
 *           2. test the proxy-level early return of GetAppProvisionInfoInDevice with empty
 *              bundleName, before any remote/IPC call, returns BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAppProvisionInfoInDevice_0002, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<AppProvisionInfo> appProvisionInfos;
    int32_t userId = 100;
    auto ret = bundleMgrProxy.GetAppProvisionInfoInDevice("", userId, appProvisionInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_TRUE(appProvisionInfos.empty());
}

/**
 * @tc.number: GetAllAppProvisionInfoInDevice_0001
 * @tc.name: test the GetAllAppProvisionInfoInDevice
 * @tc.desc: 1. system running normally
 *           2. test GetAllAppProvisionInfoInDevice
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAllAppProvisionInfoInDevice_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<AppProvisionInfo> appProvisionInfos;
    int32_t userId = 100;
    auto ret = bundleMgrProxy.GetAllAppProvisionInfoInDevice(userId, appProvisionInfos);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: RecoverBackupBundleData_0001
 * @tc.name: test the RecoverBackupBundleData
 * @tc.desc: 1. system running normally
 *           2. test RecoverBackupBundleData
 */
HWTEST_F(BmsBundleMgrProxyTest, RecoverBackupBundleData_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "bundle";
    int32_t userId = 100;
    int32_t appIndex = 0;
    auto ret = bundleMgrProxy.RecoverBackupBundleData(bundleName, userId, appIndex);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: RemoveBackupBundleData_0001
 * @tc.name: test the RemoveBackupBundleData
 * @tc.desc: 1. system running normally
 *           2. test RemoveBackupBundleData
 */
HWTEST_F(BmsBundleMgrProxyTest, RemoveBackupBundleData_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "bundle";
    int32_t userId = 100;
    int32_t appIndex = 0;
    auto ret = bundleMgrProxy.RemoveBackupBundleData(bundleName, userId, appIndex);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: CreateNewBundleEl5Dir_0001
 * @tc.name: test the CreateNewBundleDir
 * @tc.desc: 1. system running normally
 *           2. test CreateNewBundleDir
 */
HWTEST_F(BmsBundleMgrProxyTest, CreateNewBundleEl5Dir_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    int32_t userId = 100;
    auto ret = bundleMgrProxy.CreateNewBundleDir(userId);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: AddDynamicShortcutInfosProxy_0001
 * @tc.name: test the AddDynamicShortcutInfos
 * @tc.desc: test AddDynamicShortcutInfos
 */
HWTEST_F(BmsBundleMgrProxyTest, AddDynamicShortcutInfosProxy_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    ShortcutInfo shortcutInfo;
    std::vector<ShortcutInfo> shortcutInfos;
    shortcutInfos.push_back(shortcutInfo);
    int32_t userId = 100;
    auto ret = bundleMgrProxy.AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: AddDynamicShortcutInfosProxy_0002
 * @tc.name: test the AddDynamicShortcutInfos
 * @tc.desc: test AddDynamicShortcutInfos
 */
HWTEST_F(BmsBundleMgrProxyTest, AddDynamicShortcutInfosProxy_0002, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<ShortcutInfo> shortcutInfos;
    shortcutInfos.clear();
    int32_t userId = 100;
    auto ret = bundleMgrProxy.AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: AddDynamicShortcutInfosProxy_0003
 * @tc.name: test the AddDynamicShortcutInfos
 * @tc.desc: test AddDynamicShortcutInfos
 */
HWTEST_F(BmsBundleMgrProxyTest, AddDynamicShortcutInfosProxy_0003, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    ShortcutInfo shortcutInfo;
    std::vector<ShortcutInfo> shortcutInfos;
    shortcutInfos.reserve(MAX_SHORTCUT_INFOS);
    for (int i = 0; i < MAX_SHORTCUT_INFOS; ++i) {
        shortcutInfos.push_back(shortcutInfo);
    }
    int32_t userId = 100;
    auto ret = bundleMgrProxy.AddDynamicShortcutInfos(shortcutInfos, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: DeleteDynamicShortcutInfosProxy_0001
 * @tc.name: test the DeleteDynamicShortcutInfos
 * @tc.desc: test DeleteDynamicShortcutInfos
 */
HWTEST_F(BmsBundleMgrProxyTest, DeleteDynamicShortcutInfosProxy_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<std::string> ids;
    std::string bundleName = "bundle";
    int32_t userId = 100;
    int32_t appIndex = 0;
    auto ret = bundleMgrProxy.DeleteDynamicShortcutInfos(bundleName, appIndex, userId, ids);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: SetShortcutsEnabled_0001
 * @tc.name: test the SetShortcutsEnabled
 * @tc.desc: test SetShortcutsEnabled
 */
HWTEST_F(BmsBundleMgrProxyTest, SetShortcutsEnabled_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    ShortcutInfo shortcutInfo;
    std::vector<ShortcutInfo> shortcutInfos;
    shortcutInfos.push_back(shortcutInfo);
    bool isEnabled = false;
    std::map<std::string, std::vector<std::string>> invalidShortcuts;
    auto ret = bundleMgrProxy.SetShortcutsEnabled(shortcutInfos, isEnabled, invalidShortcuts);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: SetShortcutsEnabled_0002
 * @tc.name: test the SetShortcutsEnabled
 * @tc.desc: test SetShortcutsEnabled
 */
HWTEST_F(BmsBundleMgrProxyTest, SetShortcutsEnabled_0002, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<ShortcutInfo> shortcutInfos;
    shortcutInfos.clear();
    bool isEnabled = false;
    std::map<std::string, std::vector<std::string>> invalidShortcuts;
    auto ret = bundleMgrProxy.SetShortcutsEnabled(shortcutInfos, isEnabled, invalidShortcuts);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: SetShortcutsEnabled_0003
 * @tc.name: test the SetShortcutsEnabled
 * @tc.desc: test SetShortcutsEnabled
 */
HWTEST_F(BmsBundleMgrProxyTest, SetShortcutsEnabled_0003, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    ShortcutInfo shortcutInfo;
    std::vector<ShortcutInfo> shortcutInfos;
    shortcutInfos.reserve(MAX_SHORTCUT_INFOS);
    for (int i = 0; i < MAX_SHORTCUT_INFOS; ++i) {
        shortcutInfos.push_back(shortcutInfo);
    }
    bool isEnabled = false;
    std::map<std::string, std::vector<std::string>> invalidShortcuts;
    auto ret = bundleMgrProxy.SetShortcutsEnabled(shortcutInfos, isEnabled, invalidShortcuts);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: CleanBundleCacheFilesAutomatic_0200
 * @tc.name: test the CleanBundleCacheFilesAutomatic
 * @tc.desc: 1. system running normally
 *           2. test CleanBundleCacheFilesAutomatic
 */
HWTEST_F(BmsBundleMgrProxyTest, CleanBundleCacheFilesAutomatic_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    uint64_t cacheSize = 0;
    CleanType cleanType = CleanType::CACHE_SPACE;
    std::optional<uint64_t> cleanedSize;
    auto res = bundleMgrProxy.CleanBundleCacheFilesAutomatic(cacheSize, cleanType, cleanedSize);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);
    cacheSize = 1;
    res = bundleMgrProxy.CleanBundleCacheFilesAutomatic(cacheSize, cleanType, cleanedSize);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_IPC_TRANSACTION);
}

/**
 * @tc.number: GetAllAppInstallExtendedInfo_0100
 * @tc.name: test GetAllAppInstallExtendedInfo basic call
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify GetAllAppInstallExtendedInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAllAppInstallExtendedInfo_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<AppInstallExtendedInfo> appInstallExtendedInfos;
    ErrCode ret = bundleMgrProxy.GetAllAppInstallExtendedInfo(appInstallExtendedInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetOdidResetCount_0100
 * @tc.name: test GetOdidResetCount with null remote object
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify GetOdidResetCount returns error
 */
HWTEST_F(BmsBundleMgrProxyTest, GetOdidResetCount_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "com.example.test";
    int32_t count = 0;
    std::string odid;
    ErrCode ret = bundleMgrProxy.GetOdidResetCount(bundleName, odid, count);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetOdidResetCount_0200
 * @tc.name: test GetOdidResetCount with empty bundleName
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify GetOdidResetCount with empty bundleName
 */
HWTEST_F(BmsBundleMgrProxyTest, GetOdidResetCount_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    int32_t count = 0;
    std::string odid;
    ErrCode ret = bundleMgrProxy.GetOdidResetCount(bundleName, odid, count);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetOdidResetCount_0300
 * @tc.name: test GetOdidResetCount normal call
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify GetOdidResetCount returns parcel error when IPC fails
 */
HWTEST_F(BmsBundleMgrProxyTest, GetOdidResetCount_0300, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "com.example.testbundle";
    int32_t count = 0;
    std::string odid;
    ErrCode ret = bundleMgrProxy.GetOdidResetCount(bundleName, odid, count);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetInstalledBundleList_0100
 * @tc.name: test GetInstalledBundleList with null remote object
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify GetInstalledBundleList returns parcel error when IPC fails
 */
HWTEST_F(BmsBundleMgrProxyTest, GetInstalledBundleList_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    uint32_t flags = 0;
    int32_t userId = 100;
    std::vector<BundleInfo> bundleInfos;
    ErrCode ret = bundleMgrProxy.GetInstalledBundleList(flags, userId, bundleInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetInstalledBundleList_0200
 * @tc.name: test GetInstalledBundleList with different flags
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify GetInstalledBundleList with various flag values
 */
HWTEST_F(BmsBundleMgrProxyTest, GetInstalledBundleList_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    uint32_t flags = 0x00000001;
    int32_t userId = 0;
    std::vector<BundleInfo> bundleInfos;
    ErrCode ret = bundleMgrProxy.GetInstalledBundleList(flags, userId, bundleInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetInstalledBundleList_0300
 * @tc.name: test GetInstalledBundleList with negative userId
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify GetInstalledBundleList error handling
 */
HWTEST_F(BmsBundleMgrProxyTest, GetInstalledBundleList_0300, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    uint32_t flags = 0;
    int32_t userId = -1;
    std::vector<BundleInfo> bundleInfos;
    ErrCode ret = bundleMgrProxy.GetInstalledBundleList(flags, userId, bundleInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetTopNLargestItemsInAppDataDir_0100
 * @tc.name: test GetTopNLargestItemsInAppDataDir with null remote object
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify GetTopNLargestItemsInAppDataDir returns parcel error when IPC fails
 */
HWTEST_F(BmsBundleMgrProxyTest, GetTopNLargestItemsInAppDataDir_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);

    class MockGetLargestItemsCallback : public IGetLargestItemsCallback {
    public:
        void OnGetLargestItemsFinished(ErrCode errCode, const std::string &largestItems) override
        {
            resultErrCode = errCode;
            resultData = largestItems;
        }
        sptr<IRemoteObject> AsObject() override
        {
            return nullptr;
        }
        ErrCode resultErrCode = ERR_OK;
        std::string resultData;
    };

    sptr<MockGetLargestItemsCallback> callback = new (std::nothrow) MockGetLargestItemsCallback();
    ASSERT_NE(callback, nullptr);

    std::string bundleName = "com.example.test";
    int32_t appIndex = 0;
    int32_t userId = 100;

    ErrCode ret = bundleMgrProxy.GetTopNLargestItemsInAppDataDir(bundleName, appIndex, userId, callback);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetAlternateIcons_0100
 * @tc.name: test the GetAlternateIcons
 * @tc.desc: 1. system running normally
 *           2. test GetAlternateIcons
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAlternateIcons_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<AlternateIconInfo> alternateIcons;
    auto ret = bundleMgrProxy.GetAlternateIcons(alternateIcons);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: CleanBundlePartialCacheAutomatic_0100
 * @tc.name: test the CleanBundlePartialCacheAutomatic
 * @tc.desc: 1. system running normally
 *           2. test CleanBundlePartialCacheAutomatic
 */
HWTEST_F(BmsBundleMgrProxyTest, CleanBundlePartialCacheAutomatic_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    CleanCacheInfo cleanCacheInfo;
    cleanCacheInfo.bundleName = "";
    cleanCacheInfo.userId = 100;
    cleanCacheInfo.appIndex = 0;
    cleanCacheInfo.cacheThreshold = 0;
    uint64_t beforeCleanedSize = 0;
    uint64_t afterCleanedSize = 0;
    auto res = bundleMgrProxy.CleanBundlePartialCacheAutomatic(cleanCacheInfo, beforeCleanedSize, afterCleanedSize);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    cleanCacheInfo.bundleName = "com.example.test";
    res = bundleMgrProxy.CleanBundlePartialCacheAutomatic(cleanCacheInfo, beforeCleanedSize, afterCleanedSize);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_IPC_TRANSACTION);
}

/**
 * @tc.number: QuerySandboxCloneAbilityInfo_0100
 * @tc.name: test the QuerySandboxCloneAbilityInfo
 * @tc.desc: 1. creatorBundleName is empty
 *           2. test QuerySandboxCloneAbilityInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, QuerySandboxCloneAbilityInfo_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string creatorBundleName = "";
    ElementName element;
    element.SetBundleName("com.example.bundle");
    element.SetAbilityName("MainAbility");
    int32_t flags = 1;
    int32_t appIndex = 2000;
    AbilityInfo abilityInfo;
    auto res = bundleMgrProxy.QuerySandboxCloneAbilityInfo(
        creatorBundleName, element, flags, appIndex, abilityInfo, 100);
    EXPECT_EQ(res, ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_INVALID_CREATOR_BUNDLE_NAME);
}

/**
 * @tc.number: QuerySandboxCloneAbilityInfo_0200
 * @tc.name: test the QuerySandboxCloneAbilityInfo
 * @tc.desc: 1. appIndex below CLI_SANDBOX_APP_INDEX_MIN
 *           2. test QuerySandboxCloneAbilityInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, QuerySandboxCloneAbilityInfo_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string creatorBundleName = "com.example.creator";
    ElementName element;
    element.SetBundleName("com.example.bundle");
    element.SetAbilityName("MainAbility");
    int32_t flags = 1;
    int32_t appIndex = 100;
    AbilityInfo abilityInfo;
    auto res = bundleMgrProxy.QuerySandboxCloneAbilityInfo(
        creatorBundleName, element, flags, appIndex, abilityInfo, 100);
    EXPECT_EQ(res, ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_INVALID_APP_INDEX);
}

/**
 * @tc.number: QuerySandboxCloneAbilityInfo_0201
 * @tc.name: test the QuerySandboxCloneAbilityInfo
 * @tc.desc: 1. element bundleName is empty (creatorBundleName valid)
 *           2. test QuerySandboxCloneAbilityInfo returns param error
 */
HWTEST_F(BmsBundleMgrProxyTest, QuerySandboxCloneAbilityInfo_0201, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string creatorBundleName = "com.example.creator";
    ElementName element;
    element.SetAbilityName("MainAbility"); // bundleName left empty
    int32_t flags = 1;
    int32_t appIndex = 2000;
    AbilityInfo abilityInfo;
    auto res = bundleMgrProxy.QuerySandboxCloneAbilityInfo(
        creatorBundleName, element, flags, appIndex, abilityInfo, 100);
    EXPECT_EQ(res, ERR_APPEXECFWK_CLI_SANDBOX_QUERY_PARAM_ERROR);
}

/**
 * @tc.number: QuerySandboxCloneAbilityInfo_0202
 * @tc.name: test the QuerySandboxCloneAbilityInfo
 * @tc.desc: 1. element abilityName is empty (creatorBundleName valid)
 *           2. test QuerySandboxCloneAbilityInfo returns param error
 */
HWTEST_F(BmsBundleMgrProxyTest, QuerySandboxCloneAbilityInfo_0202, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string creatorBundleName = "com.example.creator";
    ElementName element;
    element.SetBundleName("com.example.bundle"); // abilityName left empty
    int32_t flags = 1;
    int32_t appIndex = 2000;
    AbilityInfo abilityInfo;
    auto res = bundleMgrProxy.QuerySandboxCloneAbilityInfo(
        creatorBundleName, element, flags, appIndex, abilityInfo, 100);
    EXPECT_EQ(res, ERR_APPEXECFWK_CLI_SANDBOX_QUERY_PARAM_ERROR);
}

/**
 * @tc.number: QuerySandboxCloneAbilityInfo_0300
 * @tc.name: test the QuerySandboxCloneAbilityInfo
 * @tc.desc: 1. appIndex above CLI_SANDBOX_APP_INDEX_MAX
 *           2. test QuerySandboxCloneAbilityInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, QuerySandboxCloneAbilityInfo_0300, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string creatorBundleName = "com.example.creator";
    ElementName element;
    element.SetBundleName("com.example.bundle");
    element.SetAbilityName("MainAbility");
    int32_t flags = 1;
    int32_t appIndex = 3001;
    AbilityInfo abilityInfo;
    auto res = bundleMgrProxy.QuerySandboxCloneAbilityInfo(
        creatorBundleName, element, flags, appIndex, abilityInfo, 100);
    EXPECT_EQ(res, ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_INVALID_APP_INDEX);
}

/**
 * @tc.number: QuerySandboxCloneAbilityInfo_0400
 * @tc.name: test the QuerySandboxCloneAbilityInfo
 * @tc.desc: 1. valid params but remote object unavailable
 *           2. test QuerySandboxCloneAbilityInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, QuerySandboxCloneAbilityInfo_0400, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string creatorBundleName = "com.example.creator";
    ElementName element;
    element.SetBundleName("com.example.bundle");
    element.SetAbilityName("MainAbility");
    int32_t flags = 1;
    int32_t appIndex = 2000;
    AbilityInfo abilityInfo;
    auto res = bundleMgrProxy.QuerySandboxCloneAbilityInfo(
        creatorBundleName, element, flags, appIndex, abilityInfo, 100);
    EXPECT_NE(res, ERR_OK);
}

/**
 * @tc.number: GetCliSandboxAppIndexes_0100
 * @tc.name: test the GetCliSandboxAppIndexes
 * @tc.desc: 1. remote object unavailable
 *           2. test GetCliSandboxAppIndexes
 */
HWTEST_F(BmsBundleMgrProxyTest, GetCliSandboxAppIndexes_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "com.example.bundle";
    std::vector<int32_t> appIndexes;
    auto res = bundleMgrProxy.GetCliSandboxAppIndexes(bundleName, appIndexes, 100);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetStringByIdListProxy_0100
 * @tc.name: test the GetStringByIdList
 * @tc.desc: 1. bundleName is empty
 *           2. test GetStringByIdList returns internal error
 */
HWTEST_F(BmsBundleMgrProxyTest, GetStringByIdListProxy_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "";
    std::string moduleName = "module";
    std::vector<uint32_t> resIdList = {1, 2, 3};
    std::vector<std::string> labelList;
    int32_t userId = 100;
    std::string localeInfo = "";
    auto res = bundleMgrProxy.GetStringByIdList(bundleName, moduleName, resIdList, labelList, userId, localeInfo);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: GetStringByIdListProxy_0200
 * @tc.name: test the GetStringByIdList
 * @tc.desc: 1. moduleName is empty
 *           2. test GetStringByIdList returns internal error
 */
HWTEST_F(BmsBundleMgrProxyTest, GetStringByIdListProxy_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "bundle";
    std::string moduleName = "";
    std::vector<uint32_t> resIdList = {1, 2, 3};
    std::vector<std::string> labelList;
    int32_t userId = 100;
    std::string localeInfo = "";
    auto res = bundleMgrProxy.GetStringByIdList(bundleName, moduleName, resIdList, labelList, userId, localeInfo);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: GetStringByIdListProxy_0300
 * @tc.name: test the GetStringByIdList
 * @tc.desc: 1. resIdList is empty
 *           2. test GetStringByIdList returns internal error
 */
HWTEST_F(BmsBundleMgrProxyTest, GetStringByIdListProxy_0300, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "bundle";
    std::string moduleName = "module";
    std::vector<uint32_t> resIdList;
    std::vector<std::string> labelList;
    int32_t userId = 100;
    std::string localeInfo = "";
    auto res = bundleMgrProxy.GetStringByIdList(bundleName, moduleName, resIdList, labelList, userId, localeInfo);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: GetStringByIdListProxy_0400
 * @tc.name: test the GetStringByIdList
 * @tc.desc: 1. resIdList size exceeds MAX_RES_ID_LIST_SIZE
 *           2. test GetStringByIdList returns internal error
 */
HWTEST_F(BmsBundleMgrProxyTest, GetStringByIdListProxy_0400, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "bundle";
    std::string moduleName = "module";
    std::vector<uint32_t> resIdList;
    for (int32_t i = 0; i < 1001; ++i) {
        resIdList.push_back(i);
    }
    std::vector<std::string> labelList;
    int32_t userId = 100;
    std::string localeInfo = "";
    auto res = bundleMgrProxy.GetStringByIdList(bundleName, moduleName, resIdList, labelList, userId, localeInfo);
    EXPECT_EQ(res, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: GetStringByIdListProxy_0500
 * @tc.name: test the GetStringByIdList
 * @tc.desc: 1. remote object is nullptr
 *           2. test GetStringByIdList returns parcel error
 */
HWTEST_F(BmsBundleMgrProxyTest, GetStringByIdListProxy_0500, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "bundle";
    std::string moduleName = "module";
    std::vector<uint32_t> resIdList = {1, 2, 3};
    std::vector<std::string> labelList;
    int32_t userId = 100;
    std::string localeInfo = "";
    auto res = bundleMgrProxy.GetStringByIdList(bundleName, moduleName, resIdList, labelList, userId, localeInfo);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetStringByIdListProxy_0600
 * @tc.name: test the GetStringByIdList
 * @tc.desc: 1. all params valid but remote object unavailable
 *           2. test GetStringByIdList returns parcel error
 */
HWTEST_F(BmsBundleMgrProxyTest, GetStringByIdListProxy_0600, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "bundle";
    std::string moduleName = "module";
    std::vector<uint32_t> resIdList = {1, 2, 3};
    std::vector<std::string> labelList;
    int32_t userId = 100;
    std::string localeInfo = "en_US";
    auto res = bundleMgrProxy.GetStringByIdList(bundleName, moduleName, resIdList, labelList, userId, localeInfo);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetDualModeBundleInfo_0001
 * @tc.name: test the GetDualModeBundleInfo
 * @tc.desc: 1. remote object unavailable
 *           2. test GetDualModeBundleInfo
 */
HWTEST_F(BmsBundleMgrProxyTest, GetDualModeBundleInfo_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "com.example.bundle";
    DualModeBundleInfo info;
    auto res = bundleMgrProxy.GetDualModeBundleInfo(bundleName, Constants::START_USERID, info);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: GetDualModeBundleInfo_0003
 * @tc.name: test the GetDualModeBundleInfo with negative userId
 * @tc.desc: 1. remote object unavailable
 *           2. test GetDualModeBundleInfo with negative userId
 */
HWTEST_F(BmsBundleMgrProxyTest, GetDualModeBundleInfo_0003, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "com.example.bundle";
    DualModeBundleInfo info;
    int32_t negativeUserId = -1;
    auto res = bundleMgrProxy.GetDualModeBundleInfo(bundleName, negativeUserId, info);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: GetAllBundleInfoInstances_0001
 * @tc.name: test the GetAllBundleInfoInstances
 * @tc.desc: 1. remote object unavailable
 *           2. test GetAllBundleInfoInstances
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAllBundleInfoInstances_0001, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "com.example.bundle";
    std::vector<BundleInfo> bundleInfos;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ALL_DEVICE_MODE);
    auto res = bundleMgrProxy.GetAllBundleInfoInstances(bundleName, flags, bundleInfos,
        Constants::START_USERID);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetAllBundleInfoInstances_0002
 * @tc.name: test the GetAllBundleInfoInstances with default flags
 * @tc.desc: 1. remote object unavailable
 *           2. test GetAllBundleInfoInstances with default flags
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAllBundleInfoInstances_0002, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "com.example.bundle";
    std::vector<BundleInfo> bundleInfos;
    auto res = bundleMgrProxy.GetAllBundleInfoInstances(bundleName, 0, bundleInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: FilterBundleListByDeviceModeDistributionPolicies_0100
 * @tc.name: test FilterBundleListByDeviceModeDistributionPolicies with null remote object
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify FilterBundleListByDeviceModeDistributionPolicies returns null ptr
 *              when IPC fails
 */
HWTEST_F(BmsBundleMgrProxyTest, FilterBundleListByDeviceModeDistributionPolicies_0100,
    Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);

    std::set<DeviceModeDistributionPolicy> policies = {
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE,
        DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_DIFFERENT_PACKAGE,
        DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE,
    };

    ErrCode ret = bundleMgrProxy.FilterBundleListByDeviceModeDistributionPolicies(policies);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: FilterBundleListByDeviceModeDistributionPolicies_0200
 * @tc.name: test FilterBundleListByDeviceModeDistributionPolicies with empty policy set
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify FilterBundleListByDeviceModeDistributionPolicies returns the dual-mode
 *              policy-invalid error before any IPC when the policy set is empty
 */
HWTEST_F(BmsBundleMgrProxyTest, FilterBundleListByDeviceModeDistributionPolicies_0200,
    Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);

    std::set<DeviceModeDistributionPolicy> policies;
    ErrCode ret = bundleMgrProxy.FilterBundleListByDeviceModeDistributionPolicies(policies);
    EXPECT_EQ(ret, ERR_APPEXECFWK_DUAL_MODE_POLICY_INVALID);
}

/**
 * @tc.number: FilterBundleListByDeviceModeDistributionPolicies_0300
 * @tc.name: test FilterBundleListByDeviceModeDistributionPolicies with oversized policy set
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify FilterBundleListByDeviceModeDistributionPolicies returns the dual-mode
 *              policy-invalid error when the policy set exceeds the enum value-range bound
 *              (9 distinct values, 0~8) before any IPC
 */
HWTEST_F(BmsBundleMgrProxyTest, FilterBundleListByDeviceModeDistributionPolicies_0300,
    Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);

    // 11 distinct values (> 9 enum values, 0~8): 0~8 plus two out-of-range casts
    std::set<DeviceModeDistributionPolicy> policies;
    for (int32_t value = 0; value <= 10; ++value) {
        policies.insert(static_cast<DeviceModeDistributionPolicy>(value));
    }
    ASSERT_EQ(policies.size(), 11u);

    ErrCode ret = bundleMgrProxy.FilterBundleListByDeviceModeDistributionPolicies(policies);
    EXPECT_EQ(ret, ERR_APPEXECFWK_DUAL_MODE_POLICY_INVALID);
}

/**
 * @tc.number: FilterBundleListByDeviceModeDistributionPolicies_0350
 * @tc.name: test FilterBundleListByDeviceModeDistributionPolicies at the size boundary
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify a 10-value set (one more than the 9 distinct enum values 0~8) is
 *              rejected with the dual-mode policy-invalid error before any IPC
 *              (enum-derived size bound)
 */
HWTEST_F(BmsBundleMgrProxyTest, FilterBundleListByDeviceModeDistributionPolicies_0350,
    Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);

    // 10 distinct values (one more than the 9 enum values 0~8): 0~8 plus one out-of-range cast
    std::set<DeviceModeDistributionPolicy> policies;
    for (int32_t value = 0; value <= 9; ++value) {
        policies.insert(static_cast<DeviceModeDistributionPolicy>(value));
    }
    ASSERT_EQ(policies.size(), 10u);

    ErrCode ret = bundleMgrProxy.FilterBundleListByDeviceModeDistributionPolicies(policies);
    EXPECT_EQ(ret, ERR_APPEXECFWK_DUAL_MODE_POLICY_INVALID);
}

/**
 * @tc.number: QueryExtensionAbilityInfoOptimal_0100
 * @tc.name: test the QueryExtensionAbilityInfoOptimal
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. test QueryExtensionAbilityInfoOptimal returns parcel error (SendTransactCmd fails)
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryExtensionAbilityInfoOptimal_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    Want want;
    ExtensionAbilityInfo extensionInfo;
    ErrCode ret = bundleMgrProxy.QueryExtensionAbilityInfoOptimal(want, 0, 100, extensionInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
    want.SetAction("action.test.optimal");
    ret = bundleMgrProxy.QueryExtensionAbilityInfoOptimal(want, 0, 100, extensionInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: QueryExtensionAbilityInfoOptimal_0200
 * @tc.name: test the QueryExtensionAbilityInfoOptimal
 * @tc.desc: 1. remote replies with an error code
 *           2. test QueryExtensionAbilityInfoOptimal returns the remote error code
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryExtensionAbilityInfoOptimal_0200, Function | MediumTest | Level1)
{
    sptr<MockOptimalQueryStub> stub = new MockOptimalQueryStub();
    stub->queryExtRet = ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    BundleMgrProxy bundleMgrProxy(stub->AsObject());
    Want want;
    ExtensionAbilityInfo extensionInfo;
    ErrCode ret = bundleMgrProxy.QueryExtensionAbilityInfoOptimal(want, 0, 100, extensionInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST);
    EXPECT_EQ(extensionInfo.bundleName, "");
}

/**
 * @tc.number: QueryExtensionAbilityInfoOptimal_0300
 * @tc.name: test the QueryExtensionAbilityInfoOptimal
 * @tc.desc: 1. remote replies ERR_OK with a valid ExtensionAbilityInfo
 *           2. test QueryExtensionAbilityInfoOptimal returns ERR_OK and fills the info
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryExtensionAbilityInfoOptimal_0300, Function | MediumTest | Level1)
{
    sptr<MockOptimalQueryStub> stub = new MockOptimalQueryStub();
    stub->mockInfo.bundleName = "com.example.optimal";
    BundleMgrProxy bundleMgrProxy(stub->AsObject());
    Want want;
    ExtensionAbilityInfo extensionInfo;
    ErrCode ret = bundleMgrProxy.QueryExtensionAbilityInfoOptimal(want, 0, 100, extensionInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(extensionInfo.bundleName, "com.example.optimal");
}

/**
 * @tc.number: QueryExtensionAbilityInfoOptimal_0400
 * @tc.name: test the QueryExtensionAbilityInfoOptimal
 * @tc.desc: 1. remote replies ERR_OK without a parcelable info
 *           2. test QueryExtensionAbilityInfoOptimal returns parcel error (read info fails)
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryExtensionAbilityInfoOptimal_0400, Function | MediumTest | Level1)
{
    sptr<MockOptimalQueryStub> stub = new MockOptimalQueryStub();
    stub->writeInfoParcelable = false;
    BundleMgrProxy bundleMgrProxy(stub->AsObject());
    Want want;
    ExtensionAbilityInfo extensionInfo;
    ErrCode ret = bundleMgrProxy.QueryExtensionAbilityInfoOptimal(want, 0, 100, extensionInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_EQ(extensionInfo.bundleName, "");
}

/**
 * @tc.number: GetSandboxExtAbilityInfoOptimal_0100
 * @tc.name: test the GetSandboxExtAbilityInfoOptimal
 * @tc.desc: 1. appIndex out of the valid sandbox range
 *           2. test GetSandboxExtAbilityInfoOptimal returns error without IPC
 */
HWTEST_F(BmsBundleMgrProxyTest, GetSandboxExtAbilityInfoOptimal_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    Want want;
    ExtensionAbilityInfo info;
    ErrCode ret = bundleMgrProxy.GetSandboxExtAbilityInfoOptimal(
        want, Constants::INITIAL_SANDBOX_APP_INDEX, 0, 100, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR);
    ret = bundleMgrProxy.GetSandboxExtAbilityInfoOptimal(
        want, Constants::MAX_SANDBOX_APP_INDEX + 1, 0, 100, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR);
}

/**
 * @tc.number: GetSandboxExtAbilityInfoOptimal_0200
 * @tc.name: test the GetSandboxExtAbilityInfoOptimal
 * @tc.desc: 1. valid appIndex, BundleMgrProxy constructed with null IRemoteObject
 *           2. test GetSandboxExtAbilityInfoOptimal returns parcel error (SendTransactCmd fails)
 */
HWTEST_F(BmsBundleMgrProxyTest, GetSandboxExtAbilityInfoOptimal_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    Want want;
    ExtensionAbilityInfo info;
    int32_t appIndex = Constants::INITIAL_SANDBOX_APP_INDEX + 1;
    ErrCode ret = bundleMgrProxy.GetSandboxExtAbilityInfoOptimal(want, appIndex, 0, 100, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
    want.SetAction("action.test.optimal");
    ret = bundleMgrProxy.GetSandboxExtAbilityInfoOptimal(want, appIndex, 0, 100, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: GetSandboxExtAbilityInfoOptimal_0300
 * @tc.name: test the GetSandboxExtAbilityInfoOptimal
 * @tc.desc: 1. remote replies with an error code
 *           2. test GetSandboxExtAbilityInfoOptimal returns the remote error code
 */
HWTEST_F(BmsBundleMgrProxyTest, GetSandboxExtAbilityInfoOptimal_0300, Function | MediumTest | Level1)
{
    sptr<MockOptimalQueryStub> stub = new MockOptimalQueryStub();
    stub->sandboxRet = ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR;
    BundleMgrProxy bundleMgrProxy(stub->AsObject());
    Want want;
    ExtensionAbilityInfo info;
    int32_t appIndex = Constants::INITIAL_SANDBOX_APP_INDEX + 1;
    ErrCode ret = bundleMgrProxy.GetSandboxExtAbilityInfoOptimal(want, appIndex, 0, 100, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR);
    EXPECT_EQ(info.bundleName, "");
}

/**
 * @tc.number: GetSandboxExtAbilityInfoOptimal_0400
 * @tc.name: test the GetSandboxExtAbilityInfoOptimal
 * @tc.desc: 1. remote replies ERR_OK with a valid ExtensionAbilityInfo
 *           2. test GetSandboxExtAbilityInfoOptimal returns ERR_OK and fills the info
 */
HWTEST_F(BmsBundleMgrProxyTest, GetSandboxExtAbilityInfoOptimal_0400, Function | MediumTest | Level1)
{
    sptr<MockOptimalQueryStub> stub = new MockOptimalQueryStub();
    stub->mockInfo.bundleName = "com.example.sandbox.optimal";
    BundleMgrProxy bundleMgrProxy(stub->AsObject());
    Want want;
    ExtensionAbilityInfo info;
    int32_t appIndex = Constants::INITIAL_SANDBOX_APP_INDEX + 1;
    ErrCode ret = bundleMgrProxy.GetSandboxExtAbilityInfoOptimal(want, appIndex, 0, 100, info);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(info.bundleName, "com.example.sandbox.optimal");
}

HWTEST_F(BmsBundleMgrProxyTest, CheckBundleExistByDeveloperIdAndAssetGroup_0100,
    Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl;
    BundleMgrProxy bundleMgrProxy(impl);
    bool isExist = true;
    EXPECT_EQ(ERR_BUNDLE_MANAGER_PARAM_ERROR, bundleMgrProxy.CheckBundleExistByDeveloperIdAndAssetGroup(
        "", "assetGroup", 100, isExist));
    EXPECT_FALSE(isExist);
    isExist = true;
    EXPECT_EQ(ERR_BUNDLE_MANAGER_PARAM_ERROR, bundleMgrProxy.CheckBundleExistByDeveloperIdAndAssetGroup(
        "developerId", "", 100, isExist));
    EXPECT_FALSE(isExist);
    isExist = true;
    EXPECT_EQ(ERR_BUNDLE_MANAGER_IPC_TRANSACTION, bundleMgrProxy.CheckBundleExistByDeveloperIdAndAssetGroup(
        "developerId", "assetGroup", 100, isExist));
    EXPECT_FALSE(isExist);
}

HWTEST_F(BmsBundleMgrProxyTest, CheckBundleExistByDeveloperIdAndAssetGroup_0200,
    Function | MediumTest | Level1)
{
    sptr<MockCheckBundleExistStub> stub = new MockCheckBundleExistStub();
    stub->ret = ERR_OK;
    stub->isExist = true;
    BundleMgrProxy bundleMgrProxy(stub->AsObject());
    bool isExist = false;
    ErrCode ret = bundleMgrProxy.CheckBundleExistByDeveloperIdAndAssetGroup(
        "developerId", "assetGroup", 100, isExist);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(isExist);

    stub->ret = ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    isExist = true;
    ret = bundleMgrProxy.CheckBundleExistByDeveloperIdAndAssetGroup(
        "developerId", "assetGroup", 100, isExist);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
    EXPECT_FALSE(isExist);
}

namespace {
class AlternateModuleTestHost : public BundleMgrHost {
public:
    bool enabled = false;
    int64_t lastVersion = 0;
    ErrCode SetAlternateModuleEnabled(const std::string &bundleName, const std::string &moduleName,
        int64_t versionCode, bool isEnabled) override
    {
        if (bundleName != "provider") {
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }
        if (moduleName != "library") {
            return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
        }
        lastVersion = versionCode;
        enabled = isEnabled;
        return ERR_OK;
    }
    ErrCode GetAlternateModuleState(const std::string &bundleName, const std::string &moduleName,
        int64_t versionCode, bool &state) override
    {
        state = false;
        if (bundleName != "provider") {
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }
        if (moduleName != "library") {
            return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
        }
        lastVersion = versionCode;
        state = enabled;
        return ERR_OK;
    }
};
} // namespace

HWTEST_F(BmsBundleMgrProxyTest, AlternateModuleIpc_0001, Function | SmallTest | Level1)
{
    sptr<AlternateModuleTestHost> host = new AlternateModuleTestHost();
    BundleMgrProxy proxy(host->AsObject());
    bool enabled = true;
    EXPECT_EQ(proxy.GetAlternateModuleState("provider", "library", 1, enabled), ERR_OK);
    EXPECT_FALSE(enabled);
    EXPECT_EQ(proxy.SetAlternateModuleEnabled("provider", "library", 1, true), ERR_OK);
    EXPECT_EQ(proxy.GetAlternateModuleState("provider", "library", 1, enabled), ERR_OK);
    EXPECT_TRUE(enabled);
    EXPECT_EQ(proxy.SetAlternateModuleEnabled("provider", "missing", 1, true), ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST);
    EXPECT_EQ(proxy.SetAlternateModuleEnabled("provider", "missing", 1, false), ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST);
    EXPECT_TRUE(host->enabled);
    EXPECT_EQ(proxy.SetAlternateModuleEnabled("provider", "library", 1, false), ERR_OK);
    EXPECT_EQ(proxy.GetAlternateModuleState("provider", "library", 1, enabled), ERR_OK);
    EXPECT_FALSE(enabled);
    for (int64_t versionCode : std::vector<int64_t> {0, 2, 4294967295LL, -1, 4294967297LL, INT64_MIN, INT64_MAX}) {
        EXPECT_EQ(proxy.SetAlternateModuleEnabled("provider", "library", versionCode, true), ERR_OK);
        EXPECT_EQ(host->lastVersion, versionCode);
        host->lastVersion = 1;
        EXPECT_EQ(proxy.GetAlternateModuleState("provider", "library", versionCode, enabled), ERR_OK);
        EXPECT_EQ(host->lastVersion, versionCode);
        EXPECT_TRUE(enabled);
    }
    EXPECT_EQ(proxy.SetAlternateModuleEnabled("", "library", 1, true), ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_EQ(proxy.SetAlternateModuleEnabled("provider", "", 1, false), ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST);
}

HWTEST_F(BmsBundleMgrProxyTest, AlternateModuleEmptyNames_0001, Function | SmallTest | Level1)
{
    sptr<AlternateModuleTestHost> host = new AlternateModuleTestHost();
    BundleMgrProxy proxy(host->AsObject());
    ASSERT_EQ(proxy.SetAlternateModuleEnabled("provider", "library", 1, true), ERR_OK);
    struct ErrorCase {
        std::string bundleName;
        std::string moduleName;
        ErrCode expected;
    };
    for (const auto &item : std::vector<ErrorCase> {
        {"", "library", ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST},
        {"", "", ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST},
        {"missing", "", ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST},
        {"provider", "", ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST},
        {"provider", "missing", ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST}}) {
        SCOPED_TRACE(testing::Message() << "bundle=" << item.bundleName << ", module=" << item.moduleName);
        for (bool enable : {false, true}) {
            EXPECT_EQ(proxy.SetAlternateModuleEnabled(item.bundleName, item.moduleName, 1, enable), item.expected);
            EXPECT_TRUE(host->enabled);
        }
        bool enabled = true;
        EXPECT_EQ(proxy.GetAlternateModuleState(item.bundleName, item.moduleName, 1, enabled), item.expected);
        EXPECT_FALSE(enabled);
        EXPECT_TRUE(host->enabled);
    }
}

HWTEST_F(BmsBundleMgrProxyTest, AlternateModuleIpc_0002, Function | SmallTest | Level1)
{
    sptr<AlternateModuleTestHost> host = new AlternateModuleTestHost();
    for (auto code : {BundleMgrInterfaceCode::SET_ALTERNATE_MODULE_ENABLED,
        BundleMgrInterfaceCode::GET_ALTERNATE_MODULE_STATE}) {
        MessageParcel request;
        MessageParcel reply;
        MessageOption option;
        ASSERT_TRUE(request.WriteInterfaceToken(IBundleMgr::GetDescriptor()));
        ASSERT_TRUE(request.WriteString("provider"));
        ASSERT_TRUE(request.WriteString("library"));
        EXPECT_EQ(host->OnRemoteRequest(static_cast<uint32_t>(code), request, reply, option),
            UNKNOWN_ERROR);
        EXPECT_FALSE(host->enabled);
    }
}

// A truncated setter request must not turn an enabled alternate module off.
HWTEST_F(BmsBundleMgrProxyTest, AlternateModuleIpc_0003, Function | SmallTest | Level1)
{
    sptr<AlternateModuleTestHost> host = new AlternateModuleTestHost();
    host->enabled = true;
    MessageParcel request;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(request.WriteInterfaceToken(IBundleMgr::GetDescriptor()));
    ASSERT_TRUE(request.WriteString("provider"));
    ASSERT_TRUE(request.WriteString("library"));
    ASSERT_TRUE(request.WriteInt64(1));
    EXPECT_EQ(host->OnRemoteRequest(static_cast<uint32_t>(BundleMgrInterfaceCode::SET_ALTERNATE_MODULE_ENABLED),
        request, reply, option), UNKNOWN_ERROR);
    EXPECT_TRUE(host->enabled);
}

/**
 * @tc.number: GetExtensionSandboxDataDir_0100
 * @tc.name: test GetExtensionSandboxDataDir parameter transmission
 * @tc.desc: Verify the proxy and host transmit only the extension name.
 */
HWTEST_F(BmsBundleMgrProxyTest, GetExtensionSandboxDataDir_0100, Function | MediumTest | Level1)
{
    sptr<MockExtensionSandboxDataDirHost> host = new MockExtensionSandboxDataDirHost();
    BundleMgrProxy bundleMgrProxy(host->AsObject());
    std::string dir;
    EXPECT_EQ(bundleMgrProxy.GetExtensionSandboxDataDir("inputMethodExtAbility", dir), ERR_OK);
    EXPECT_TRUE(host->called);
    EXPECT_EQ(host->receivedExtensionName, "inputMethodExtAbility");
    EXPECT_EQ(dir, host->sandboxDir);
}

/**
 * @tc.number: GetExtensionSandboxDataDir_0200
 * @tc.name: test GetExtensionSandboxDataDir error reply
 * @tc.desc: Preserve the service error and clear stale output on failure.
 */
HWTEST_F(BmsBundleMgrProxyTest, GetExtensionSandboxDataDir_0200, Function | MediumTest | Level1)
{
    sptr<MockExtensionSandboxDataDirHost> host = new MockExtensionSandboxDataDirHost();
    host->result = ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    BundleMgrProxy bundleMgrProxy(host->AsObject());
    std::string dir = "stale-dir";
    EXPECT_EQ(bundleMgrProxy.GetExtensionSandboxDataDir("inputMethodExtAbility", dir),
        ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    EXPECT_TRUE(host->called);
    EXPECT_TRUE(dir.empty());
}

/**
 * @tc.number: GetExtensionSandboxDataDir_0300
 * @tc.name: test GetExtensionSandboxDataDir missing extension name
 * @tc.desc: Reject incomplete parcels before calling the service.
 */
HWTEST_F(BmsBundleMgrProxyTest, GetExtensionSandboxDataDir_0300, Function | MediumTest | Level1)
{
    MockExtensionSandboxDataDirHost host;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(data.WriteInterfaceToken(IBundleMgr::GetDescriptor()));
    EXPECT_EQ(host.OnRemoteRequest(static_cast<uint32_t>(BundleMgrInterfaceCode::GET_EXTENSION_SANDBOX_DATA_DIR),
        data, reply, option), UNKNOWN_ERROR);
    EXPECT_TRUE(host.receivedExtensionName.empty());
    EXPECT_FALSE(host.called);
}

/**
 * @tc.number: GetExtensionSandboxDataDir_0400
 * @tc.name: test GetExtensionSandboxDataDir complete parcel
 * @tc.desc: Accept an extension name without a bundle name, app index or user ID.
 */
HWTEST_F(BmsBundleMgrProxyTest, GetExtensionSandboxDataDir_0400, Function | MediumTest | Level1)
{
    MockExtensionSandboxDataDirHost host;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(data.WriteInterfaceToken(IBundleMgr::GetDescriptor()));
    ASSERT_TRUE(data.WriteString("inputMethodExtAbility"));
    EXPECT_EQ(host.OnRemoteRequest(static_cast<uint32_t>(BundleMgrInterfaceCode::GET_EXTENSION_SANDBOX_DATA_DIR),
        data, reply, option), ERR_OK);
    EXPECT_TRUE(host.called);
    EXPECT_EQ(host.receivedExtensionName, "inputMethodExtAbility");
    EXPECT_EQ(reply.ReadInt32(), ERR_OK);
    EXPECT_EQ(reply.ReadString(), host.sandboxDir);
}

/**
 * @tc.number: GetExtensionSandboxDataDir_0500
 * @tc.name: test GetExtensionSandboxDataDir ignores supplied app index
 * @tc.desc: An extra caller-supplied index is not forwarded to the service.
 */
HWTEST_F(BmsBundleMgrProxyTest, GetExtensionSandboxDataDir_0500, Function | MediumTest | Level1)
{
    MockExtensionSandboxDataDirHost host;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    ASSERT_TRUE(data.WriteInterfaceToken(IBundleMgr::GetDescriptor()));
    ASSERT_TRUE(data.WriteString("inputMethodExtAbility"));
    ASSERT_TRUE(data.WriteInt32(1));
    EXPECT_EQ(host.OnRemoteRequest(static_cast<uint32_t>(BundleMgrInterfaceCode::GET_EXTENSION_SANDBOX_DATA_DIR),
        data, reply, option), ERR_OK);
    EXPECT_TRUE(host.called);
    EXPECT_EQ(reply.ReadInt32(), ERR_OK);
    EXPECT_EQ(reply.ReadString(), host.sandboxDir);
}

/**
 * @tc.number: GetExtensionSandboxDataDir_0600
 * @tc.name: test GetExtensionSandboxDataDir incomplete reply
 * @tc.desc: Reject replies with missing status or with a missing or empty directory on success.
 */
HWTEST_F(BmsBundleMgrProxyTest, GetExtensionSandboxDataDir_0600, Function | MediumTest | Level1)
{
    sptr<MockExtensionSandboxDataDirReplyHost> host = new MockExtensionSandboxDataDirReplyHost();
    BundleMgrProxy bundleMgrProxy(host->AsObject());
    std::string dir = "stale-dir";
    EXPECT_EQ(bundleMgrProxy.GetExtensionSandboxDataDir("inputMethodExtAbility", dir), ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(dir.empty());
    host->writeStatus = true;
    dir = "stale-dir";
    EXPECT_EQ(bundleMgrProxy.GetExtensionSandboxDataDir("inputMethodExtAbility", dir), ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(dir.empty());
    host->writeEmptyDir = true;
    dir = "stale-dir";
    EXPECT_EQ(bundleMgrProxy.GetExtensionSandboxDataDir("inputMethodExtAbility", dir), ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(dir.empty());
}

namespace {
constexpr int32_t LARGE_INFO_COUNT = 300; // serialized size exceeds the 200K default parcel capacity
const std::string LONG_FIELD_VALUE(1024, 'a'); // 1 KB per field

AbilityInfo MakeAbilityInfo(int32_t index)
{
    AbilityInfo info;
    info.bundleName = "com.example.roundtrip_" + std::to_string(index);
    info.name = "MainAbility_" + std::to_string(index);
    info.label = LONG_FIELD_VALUE;
    info.description = LONG_FIELD_VALUE;
    return info;
}

ExtensionAbilityInfo MakeExtensionAbilityInfo(int32_t index)
{
    ExtensionAbilityInfo info;
    info.bundleName = "com.example.roundtrip_" + std::to_string(index);
    info.name = "ExtAbility_" + std::to_string(index);
    info.label = LONG_FIELD_VALUE;
    return info;
}
}

// mock host for WriteParcelableVector / GetParcelableInfos / GetParcelableInfosWithErrCode /
// ImplicitQueryInfos round-trip tests over the raw-data vector channel
class MockVectorRoundTripHost : public BundleMgrHost {
public:
    bool QueryAbilityInfos(const Want &want, std::vector<AbilityInfo> &abilityInfos) override
    {
        abilityInfos = mockAbilityInfos;
        return queryRet;
    }

    ErrCode GetAllSharedBundleInfo(std::vector<SharedBundleInfo> &sharedBundles) override
    {
        sharedBundles = mockSharedBundles;
        return sharedRet;
    }

    ErrCode GetBaseSharedBundleInfos(const std::string &bundleName,
        std::vector<BaseSharedBundleInfo> &baseSharedBundleInfos, GetDependentBundleInfoFlag flag) override
    {
        baseSharedBundleInfos = mockBaseSharedBundles;
        return baseSharedRet;
    }

    bool ImplicitQueryInfos(const Want &want, int32_t flags, int32_t userId, bool withDefault,
        std::vector<AbilityInfo> &abilityInfos, std::vector<ExtensionAbilityInfo> &extensionInfos,
        bool &findDefaultApp) override
    {
        abilityInfos = mockAbilityInfos;
        extensionInfos = mockExtensionInfos;
        findDefaultApp = mockFindDefaultApp;
        return implicitRet;
    }

    std::vector<AbilityInfo> mockAbilityInfos;
    std::vector<ExtensionAbilityInfo> mockExtensionInfos;
    std::vector<SharedBundleInfo> mockSharedBundles;
    std::vector<BaseSharedBundleInfo> mockBaseSharedBundles;
    bool queryRet = true;
    bool implicitRet = true;
    bool mockFindDefaultApp = true;
    ErrCode sharedRet = ERR_OK;
    ErrCode baseSharedRet = ERR_OK;
};

/**
 * @tc.number: QueryAbilityInfosRoundTrip_0100
 * @tc.name: test QueryAbilityInfos small payload round-trip
 * @tc.desc: Verify the host WriteParcelableVector channel and the proxy
 *           GetParcelableInfos(bool) template round-trip with a small payload.
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryAbilityInfosRoundTrip_0100, Function | MediumTest | Level1)
{
    sptr<MockVectorRoundTripHost> host = sptr<MockVectorRoundTripHost>::MakeSptr();
    for (int32_t i = 0; i < 3; i++) {
        host->mockAbilityInfos.push_back(MakeAbilityInfo(i));
    }
    BundleMgrProxy bundleMgrProxy(host->AsObject());
    Want want;
    std::vector<AbilityInfo> abilityInfos;
    EXPECT_TRUE(bundleMgrProxy.QueryAbilityInfos(want, abilityInfos));
    ASSERT_EQ(static_cast<int32_t>(abilityInfos.size()), 3);
    for (int32_t i = 0; i < 3; i++) {
        EXPECT_EQ(abilityInfos[i].bundleName, host->mockAbilityInfos[i].bundleName);
        EXPECT_EQ(abilityInfos[i].name, host->mockAbilityInfos[i].name);
    }
}

/**
 * @tc.number: QueryAbilityInfosRoundTrip_0200
 * @tc.name: test QueryAbilityInfos payload beyond 200K round-trip
 * @tc.desc: The serialized vector exceeds the 200K default parcel capacity; verify the
 *           raw-data channel delivers it without write failure (regression of the 200K fix).
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryAbilityInfosRoundTrip_0200, Function | MediumTest | Level1)
{
    sptr<MockVectorRoundTripHost> host = sptr<MockVectorRoundTripHost>::MakeSptr();
    for (int32_t i = 0; i < LARGE_INFO_COUNT; i++) {
        host->mockAbilityInfos.push_back(MakeAbilityInfo(i));
    }
    BundleMgrProxy bundleMgrProxy(host->AsObject());
    Want want;
    std::vector<AbilityInfo> abilityInfos;
    EXPECT_TRUE(bundleMgrProxy.QueryAbilityInfos(want, abilityInfos));
    ASSERT_EQ(static_cast<int32_t>(abilityInfos.size()), LARGE_INFO_COUNT);
    EXPECT_EQ(abilityInfos[0].bundleName, host->mockAbilityInfos[0].bundleName);
    EXPECT_EQ(abilityInfos[LARGE_INFO_COUNT - 1].name, host->mockAbilityInfos[LARGE_INFO_COUNT - 1].name);
    EXPECT_EQ(abilityInfos[LARGE_INFO_COUNT - 1].label, LONG_FIELD_VALUE);
}

/**
 * @tc.number: QueryAbilityInfosRoundTrip_0300
 * @tc.name: test QueryAbilityInfos host failure
 * @tc.desc: The host query returns false; the proxy must keep returning false.
 */
HWTEST_F(BmsBundleMgrProxyTest, QueryAbilityInfosRoundTrip_0300, Function | MediumTest | Level1)
{
    sptr<MockVectorRoundTripHost> host = sptr<MockVectorRoundTripHost>::MakeSptr();
    host->queryRet = false;
    BundleMgrProxy bundleMgrProxy(host->AsObject());
    Want want;
    std::vector<AbilityInfo> abilityInfos;
    EXPECT_FALSE(bundleMgrProxy.QueryAbilityInfos(want, abilityInfos));
    EXPECT_TRUE(abilityInfos.empty());
}

/**
 * @tc.number: GetAllSharedBundleInfoRoundTrip_0100
 * @tc.name: test GetAllSharedBundleInfo round-trip
 * @tc.desc: Verify the host WriteParcelableVector channel and the proxy
 *           GetParcelableInfosWithErrCode template round-trip, including an empty vector.
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAllSharedBundleInfoRoundTrip_0100, Function | MediumTest | Level1)
{
    sptr<MockVectorRoundTripHost> host = sptr<MockVectorRoundTripHost>::MakeSptr();
    SharedBundleInfo sharedInfo;
    sharedInfo.name = "com.example.share_roundtrip";
    host->mockSharedBundles.push_back(sharedInfo);
    BundleMgrProxy bundleMgrProxy(host->AsObject());
    std::vector<SharedBundleInfo> sharedBundles;
    EXPECT_EQ(bundleMgrProxy.GetAllSharedBundleInfo(sharedBundles), ERR_OK);
    ASSERT_EQ(static_cast<int32_t>(sharedBundles.size()), 1);
    EXPECT_EQ(sharedBundles[0].name, sharedInfo.name);
}

/**
 * @tc.number: GetAllSharedBundleInfoRoundTrip_0200
 * @tc.name: test GetAllSharedBundleInfo empty vector
 * @tc.desc: An empty vector is serialized as a zero count; the proxy must return
 *           ERR_OK with an empty vector (same as before the raw-data channel).
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAllSharedBundleInfoRoundTrip_0200, Function | MediumTest | Level1)
{
    sptr<MockVectorRoundTripHost> host = sptr<MockVectorRoundTripHost>::MakeSptr();
    BundleMgrProxy bundleMgrProxy(host->AsObject());
    std::vector<SharedBundleInfo> sharedBundles;
    EXPECT_EQ(bundleMgrProxy.GetAllSharedBundleInfo(sharedBundles), ERR_OK);
    EXPECT_TRUE(sharedBundles.empty());
}

/**
 * @tc.number: GetAllSharedBundleInfoRoundTrip_0300
 * @tc.name: test GetAllSharedBundleInfo error passthrough
 * @tc.desc: The host returns a non-ERR_OK code; the proxy must return the same code
 *           without touching the output vector (return-value compatibility).
 */
HWTEST_F(BmsBundleMgrProxyTest, GetAllSharedBundleInfoRoundTrip_0300, Function | MediumTest | Level1)
{
    sptr<MockVectorRoundTripHost> host = sptr<MockVectorRoundTripHost>::MakeSptr();
    host->sharedRet = ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    BundleMgrProxy bundleMgrProxy(host->AsObject());
    std::vector<SharedBundleInfo> sharedBundles;
    EXPECT_EQ(bundleMgrProxy.GetAllSharedBundleInfo(sharedBundles), ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
    EXPECT_TRUE(sharedBundles.empty());
}

/**
 * @tc.number: GetBaseSharedBundleInfosRoundTrip_0100
 * @tc.name: test GetBaseSharedBundleInfos round-trip
 * @tc.desc: Verify the host WriteParcelableVector channel and the proxy
 *           GetParcelableInfosWithErrCode(MessageOption) overload round-trip.
 */
HWTEST_F(BmsBundleMgrProxyTest, GetBaseSharedBundleInfosRoundTrip_0100, Function | MediumTest | Level1)
{
    sptr<MockVectorRoundTripHost> host = sptr<MockVectorRoundTripHost>::MakeSptr();
    BaseSharedBundleInfo baseInfo;
    baseInfo.bundleName = "com.example.base_shared_roundtrip";
    host->mockBaseSharedBundles.push_back(baseInfo);
    BundleMgrProxy bundleMgrProxy(host->AsObject());
    std::vector<BaseSharedBundleInfo> baseSharedBundleInfos;
    EXPECT_EQ(bundleMgrProxy.GetBaseSharedBundleInfos("com.example.base_shared_roundtrip",
        baseSharedBundleInfos, GetDependentBundleInfoFlag::GET_ALL_DEPENDENT_BUNDLE_INFO), ERR_OK);
    ASSERT_EQ(static_cast<int32_t>(baseSharedBundleInfos.size()), 1);
    EXPECT_EQ(baseSharedBundleInfos[0].bundleName, baseInfo.bundleName);
}

/**
 * @tc.number: GetBaseSharedBundleInfosRoundTrip_0200
 * @tc.name: test GetBaseSharedBundleInfos error passthrough
 * @tc.desc: The host returns a non-ERR_OK code; the proxy must return the same code
 *           through the MessageOption overload (return-value compatibility).
 */
HWTEST_F(BmsBundleMgrProxyTest, GetBaseSharedBundleInfosRoundTrip_0200, Function | MediumTest | Level1)
{
    sptr<MockVectorRoundTripHost> host = sptr<MockVectorRoundTripHost>::MakeSptr();
    host->baseSharedRet = ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    BundleMgrProxy bundleMgrProxy(host->AsObject());
    std::vector<BaseSharedBundleInfo> baseSharedBundleInfos;
    EXPECT_EQ(bundleMgrProxy.GetBaseSharedBundleInfos("com.example.base_shared_roundtrip",
        baseSharedBundleInfos, GetDependentBundleInfoFlag::GET_ALL_DEPENDENT_BUNDLE_INFO),
        ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
    EXPECT_TRUE(baseSharedBundleInfos.empty());
}

/**
 * @tc.number: ImplicitQueryInfosRoundTrip_0100
 * @tc.name: test ImplicitQueryInfos round-trip
 * @tc.desc: Verify the two vector payloads and the trailing bool survive the raw-data
 *           channel round-trip, including a large payload beyond 200K.
 */
HWTEST_F(BmsBundleMgrProxyTest, ImplicitQueryInfosRoundTrip_0100, Function | MediumTest | Level1)
{
    sptr<MockVectorRoundTripHost> host = sptr<MockVectorRoundTripHost>::MakeSptr();
    for (int32_t i = 0; i < LARGE_INFO_COUNT; i++) {
        host->mockAbilityInfos.push_back(MakeAbilityInfo(i));
        host->mockExtensionInfos.push_back(MakeExtensionAbilityInfo(i));
    }
    host->mockFindDefaultApp = true;
    BundleMgrProxy bundleMgrProxy(host->AsObject());
    Want want;
    int32_t flags = 1;
    int32_t userId = 100;
    std::vector<AbilityInfo> abilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    bool findDefaultApp = false;
    EXPECT_TRUE(bundleMgrProxy.ImplicitQueryInfos(want, flags, userId, true,
        abilityInfos, extensionInfos, findDefaultApp));
    ASSERT_EQ(static_cast<int32_t>(abilityInfos.size()), LARGE_INFO_COUNT);
    ASSERT_EQ(static_cast<int32_t>(extensionInfos.size()), LARGE_INFO_COUNT);
    EXPECT_EQ(abilityInfos[LARGE_INFO_COUNT - 1].bundleName, host->mockAbilityInfos[LARGE_INFO_COUNT - 1].bundleName);
    EXPECT_EQ(extensionInfos[LARGE_INFO_COUNT - 1].name, host->mockExtensionInfos[LARGE_INFO_COUNT - 1].name);
    EXPECT_TRUE(findDefaultApp);
}

/**
 * @tc.number: ImplicitQueryInfosRoundTrip_0200
 * @tc.name: test ImplicitQueryInfos host failure
 * @tc.desc: The host query returns false; the proxy must keep returning false.
 */
HWTEST_F(BmsBundleMgrProxyTest, ImplicitQueryInfosRoundTrip_0200, Function | MediumTest | Level1)
{
    sptr<MockVectorRoundTripHost> host = sptr<MockVectorRoundTripHost>::MakeSptr();
    host->implicitRet = false;
    BundleMgrProxy bundleMgrProxy(host->AsObject());
    Want want;
    std::vector<AbilityInfo> abilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    bool findDefaultApp = false;
    EXPECT_FALSE(bundleMgrProxy.ImplicitQueryInfos(want, 0, 100, false,
        abilityInfos, extensionInfos, findDefaultApp));
    EXPECT_TRUE(abilityInfos.empty());
    EXPECT_TRUE(extensionInfos.empty());
}

/**
 * @tc.number: ImplicitQueryInfosRoundTrip_0300
 * @tc.name: test ImplicitQueryInfos large first vector and empty second vector
 * @tc.desc: Regression for the 32K single-raw-block limitation: when the first vector
 *           exceeds MIN_RAWDATA_SIZE (32K) the reply must still carry the second
 *           (empty) vector and the trailing bool, matching the real home-query shape.
 */
HWTEST_F(BmsBundleMgrProxyTest, ImplicitQueryInfosRoundTrip_0300, Function | MediumTest | Level1)
{
    sptr<MockVectorRoundTripHost> host = sptr<MockVectorRoundTripHost>::MakeSptr();
    for (int32_t i = 0; i < LARGE_INFO_COUNT; i++) {
        host->mockAbilityInfos.push_back(MakeAbilityInfo(i));
    }
    host->mockFindDefaultApp = true;
    BundleMgrProxy bundleMgrProxy(host->AsObject());
    Want want;
    int32_t flags = 1;
    int32_t userId = 100;
    std::vector<AbilityInfo> abilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    bool findDefaultApp = false;
    EXPECT_TRUE(bundleMgrProxy.ImplicitQueryInfos(want, flags, userId, true,
        abilityInfos, extensionInfos, findDefaultApp));
    ASSERT_EQ(static_cast<int32_t>(abilityInfos.size()), LARGE_INFO_COUNT);
    EXPECT_TRUE(extensionInfos.empty());
    EXPECT_EQ(abilityInfos[LARGE_INFO_COUNT - 1].bundleName,
        host->mockAbilityInfos[LARGE_INFO_COUNT - 1].bundleName);
    EXPECT_TRUE(findDefaultApp);
}

/**
 * @tc.number: ImplicitQueryInfosRoundTrip_0400
 * @tc.name: test ImplicitQueryInfos empty vectors round-trip
 * @tc.desc: Both vectors are empty while the query still succeeds; the trailing bool
 *           must survive (same shape as ActsBmsKitSystemTest.ImplicitQueryInfos_0200).
 */
HWTEST_F(BmsBundleMgrProxyTest, ImplicitQueryInfosRoundTrip_0400, Function | MediumTest | Level1)
{
    sptr<MockVectorRoundTripHost> host = sptr<MockVectorRoundTripHost>::MakeSptr();
    host->mockFindDefaultApp = false;
    BundleMgrProxy bundleMgrProxy(host->AsObject());
    Want want;
    int32_t flags = 0;
    int32_t userId = 100;
    std::vector<AbilityInfo> abilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    bool findDefaultApp = true;
    EXPECT_TRUE(bundleMgrProxy.ImplicitQueryInfos(want, flags, userId, true,
        abilityInfos, extensionInfos, findDefaultApp));
    EXPECT_TRUE(abilityInfos.empty());
    EXPECT_TRUE(extensionInfos.empty());
    EXPECT_FALSE(findDefaultApp);
}

}
}