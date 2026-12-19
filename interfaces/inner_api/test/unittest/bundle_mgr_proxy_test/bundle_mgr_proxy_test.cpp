/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "bundle_mgr_proxy.h"

#include <numeric>
#include <set>
#include <unistd.h>
#include <cstdlib>
#include <cstring>

#include "ashmem.h"
#include "ipc_types.h"
#include "message_option.h"
#include "parcel.h"
#include "string_ex.h"
#include "parcel_macro.h"

#include "app_log_wrapper.h"
#include "app_log_tag_wrapper.h"
#include "appexecfwk_errors.h"
#include "bundle_constants.h"
#include "bundle_mgr_ext_proxy.h"
#include "bundle_mgr_host.h"
#include "bundle_user_mgr_proxy.h"
#include "bundle_storage_stats.h"
#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
#include "default_app_proxy.h"
#endif
#include "hitrace_meter.h"
#include "json_util.h"
#ifdef BUNDLE_FRAMEWORK_QUICK_FIX
#include "quick_fix_manager_proxy.h"
#endif
#include "process_cache_callback_host.h"
#include "securec.h"

using namespace testing::ext;
using OHOS::AAFwk::Want;

namespace OHOS {
namespace AppExecFwk {
const int32_t MAX_WAITING_TIME = 600;
class ProcessCacheCallbackImpl : public ProcessCacheCallbackHost {
public:
    ProcessCacheCallbackImpl() : cacheStat_(std::make_shared<std::promise<uint64_t>>()),
        cleanResult_(std::make_shared<std::promise<int32_t>>()) {}
    ~ProcessCacheCallbackImpl() override
    {}
    void OnGetAllBundleCacheFinished(uint64_t cacheStat) override;
    void OnCleanAllBundleCacheFinished(int32_t result) override;
    uint64_t GetCacheStat() override;
    int32_t GetDelRet();
private:
    std::shared_ptr<std::promise<uint64_t>> cacheStat_;
    std::shared_ptr<std::promise<int32_t>> cleanResult_;
    DISALLOW_COPY_AND_MOVE(ProcessCacheCallbackImpl);
};

void ProcessCacheCallbackImpl::OnGetAllBundleCacheFinished(uint64_t cacheStat)
{
    if (cacheStat_ != nullptr) {
        cacheStat_->set_value(cacheStat);
    }
}

void ProcessCacheCallbackImpl::OnCleanAllBundleCacheFinished(int32_t result)
{
    if (cleanResult_ != nullptr) {
        cleanResult_->set_value(result);
    }
}

uint64_t ProcessCacheCallbackImpl::GetCacheStat()
{
    if (cacheStat_ != nullptr) {
        auto future = cacheStat_->get_future();
        std::chrono::milliseconds span(MAX_WAITING_TIME);
        if (future.wait_for(span) == std::future_status::timeout) {
            return 0;
        }
        return future.get();
    }
    return 0;
};

int32_t ProcessCacheCallbackImpl::GetDelRet()
{
    if (cleanResult_ != nullptr) {
        auto future = cleanResult_->get_future();
        std::chrono::milliseconds span(MAX_WAITING_TIME);
        if (future.wait_for(span) == std::future_status::timeout) {
            return -1;
        }
        return future.get();
    }
    return -1;
};

class BundleMgrProxyTest : public testing::Test {
public:
    BundleMgrProxyTest() = default;
    ~BundleMgrProxyTest() = default;
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

private:
};

void BundleMgrProxyTest::SetUpTestCase()
{}

void BundleMgrProxyTest::TearDownTestCase()
{}

void BundleMgrProxyTest::SetUp()
{}

void BundleMgrProxyTest::TearDown()
{}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_0100
 * @tc.name: test the GetBundleArchiveInfoV9
 * @tc.desc: 1. hapFilePath is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_0100, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string hapFilePath;
    int32_t flags = 0;
    BundleInfo bundleInfo;
    auto ret = bundleMgrProxy.GetBundleArchiveInfoV9(hapFilePath, flags, bundleInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_HAP_PATH);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_0200
 * @tc.name: test the IsCloneApplicationEnabled
 * @tc.desc: 1. bundleName is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_0200, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    int32_t appIndex = 0;
    bool isEnable = true;
    auto ret = bundleMgrProxy.IsCloneApplicationEnabled(bundleName, appIndex, isEnable);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_0300
 * @tc.name: test the SetCloneApplicationEnabled
 * @tc.desc: 1. bundleName is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_0300, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    int32_t appIndex = 0;
    bool isEnable = true;
    int32_t userId = 0;
    auto ret = bundleMgrProxy.SetCloneApplicationEnabled(bundleName, appIndex, isEnable, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_0400
 * @tc.name: test the IsAbilityEnabled
 * @tc.desc: 1. abilityInfo.bundleName is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_0400, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    AbilityInfo abilityInfo;
    bool isEnable = true;
    auto ret = bundleMgrProxy.IsAbilityEnabled(abilityInfo, isEnable);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_0500
 * @tc.name: test the IsCloneAbilityEnabled
 * @tc.desc: 1. abilityInfo.bundleName is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_0500, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    AbilityInfo abilityInfo;
    int32_t appIndex = 0;
    bool isEnable = true;
    auto ret = bundleMgrProxy.IsCloneAbilityEnabled(abilityInfo, appIndex, isEnable);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_0600
 * @tc.name: test the SetAbilityEnabled
 * @tc.desc: 1. abilityInfo.bundleName is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_0600, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    AbilityInfo abilityInfo;
    bool isEnable = true;
    int32_t userId = 0;
    auto ret = bundleMgrProxy.SetAbilityEnabled(abilityInfo, isEnable, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_0700
 * @tc.name: test the SetCloneAbilityEnabled
 * @tc.desc: 1. abilityInfo.bundleName is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_0700, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    AbilityInfo abilityInfo;
    int32_t appIndex = 0;
    bool isEnable = true;
    int32_t userId = 0;
    auto ret = bundleMgrProxy.SetCloneAbilityEnabled(abilityInfo, appIndex, isEnable, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_0800
 * @tc.name: test the GetBundleUserMgr
 * @tc.desc: 1. GetBundleUserMgr
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_0800, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    auto ret = bundleMgrProxy.GetBundleUserMgr();
    EXPECT_EQ(ret, nullptr);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_0900
 * @tc.name: test the GetAppPrivilegeLevel
 * @tc.desc: 1. bundleName is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_0900, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    int32_t userId = 0;
    auto ret = bundleMgrProxy.GetAppPrivilegeLevel(bundleName, userId);
    EXPECT_EQ(ret, Constants::EMPTY_STRING);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_1000
 * @tc.name: test the IsModuleRemovable
 * @tc.desc: 1. bundleName is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_1000, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    std::string moduleName;
    bool isRemovable = true;
    auto ret = bundleMgrProxy.IsModuleRemovable(bundleName, moduleName, isRemovable);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_1100
 * @tc.name: test the GetAllDependentModuleNames
 * @tc.desc: 1. bundleName is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_1100, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    std::string moduleName;
    std::vector<std::string> dependentModuleNames;
    auto ret = bundleMgrProxy.GetAllDependentModuleNames(bundleName, moduleName, dependentModuleNames);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_1200
 * @tc.name: test the GetModuleUpgradeFlag
 * @tc.desc: 1. bundleName is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_1200, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    std::string moduleName;
    auto ret = bundleMgrProxy.GetModuleUpgradeFlag(bundleName, moduleName);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_1300
 * @tc.name: test the SetModuleUpgradeFlag
 * @tc.desc: 1. bundleName is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_1300, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    std::string moduleName;
    int32_t upgradeFlag = 0;
    auto ret = bundleMgrProxy.SetModuleUpgradeFlag(bundleName, moduleName, upgradeFlag);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_1400
 * @tc.name: test the ObtainCallingBundleName
 * @tc.desc: 1. bundleName is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_1400, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    auto ret = bundleMgrProxy.ObtainCallingBundleName(bundleName);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_1500
 * @tc.name: test the GetAllBundleCacheStat
 * @tc.desc: 1. processCacheCallback is nullptr
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_1500, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    sptr<IProcessCacheCallback> processCacheCallback = nullptr;
    auto ret = bundleMgrProxy.GetAllBundleCacheStat(processCacheCallback);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_1600
 * @tc.name: test the GetExtendResourceManager
 * @tc.desc: 1. GetExtendResourceManager
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_1600, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    auto ret = bundleMgrProxy.GetExtendResourceManager();
    EXPECT_EQ(ret, nullptr);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_1700
 * @tc.name: test the CheckAbilityEnableInstall
 * @tc.desc: 1. CheckAbilityEnableInstall
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_1700, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    Want want;
    int32_t missionId = 0;
    int32_t userId = 0;
    sptr<IRemoteObject> callback = nullptr;
    auto ret = bundleMgrProxy.CheckAbilityEnableInstall(want, missionId, userId, callback);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_1800
 * @tc.name: test the GetIconById
 * @tc.desc: 1. bundleName is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_1800, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    std::string moduleName;
    uint32_t resId = 0;
    uint32_t density = 0;
    int32_t userId = 0;
    auto ret = bundleMgrProxy.GetIconById(bundleName, moduleName, resId, density, userId);
    EXPECT_EQ(ret, Constants::EMPTY_STRING);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_1900
 * @tc.name: test the GetAllSharedBundleInfo
 * @tc.desc: 1. GetAllSharedBundleInfo
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_1900, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<SharedBundleInfo> sharedBundles;
    auto ret = bundleMgrProxy.GetAllSharedBundleInfo(sharedBundles);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_2000
 * @tc.name: test the GetSharedBundleInfo
 * @tc.desc: 1. GetSharedBundleInfo
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_2000, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    std::string moduleName;
    std::vector<SharedBundleInfo> sharedBundles;
    auto ret = bundleMgrProxy.GetSharedBundleInfo(bundleName, moduleName, sharedBundles);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_2100
 * @tc.name: test the GetAllProxyDataInfos
 * @tc.desc: 1. GetAllProxyDataInfos
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_2100, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<ProxyData> proxyDatas;
    int32_t userId = 0;
    auto ret = bundleMgrProxy.GetAllProxyDataInfos(proxyDatas, userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_2200
 * @tc.name: test the GetProxyDataInfos
 * @tc.desc: 1. bundleName is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_2200, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    std::string moduleName;
    std::vector<ProxyData> proxyDatas;
    int32_t userId = 0;
    auto ret = bundleMgrProxy.GetProxyDataInfos(bundleName, moduleName, proxyDatas, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_2300
 * @tc.name: test the QueryExtensionAbilityInfosWithTypeName
 * @tc.desc: 1. QueryExtensionAbilityInfosWithTypeName
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_2300, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    Want want;
    std::string extensionTypeName;
    int32_t flag = 0;
    int32_t userId = 0;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto ret = bundleMgrProxy.QueryExtensionAbilityInfosWithTypeName(
        want, extensionTypeName, flag, userId, extensionInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_2400
 * @tc.name: test the ResetAOTCompileStatus
 * @tc.desc: 1. bundleName is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_2400, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    std::string moduleName;
    int32_t triggerMode = 0;
    auto ret = bundleMgrProxy.ResetAOTCompileStatus(bundleName, moduleName, triggerMode);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_PARAMETER);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_2500
 * @tc.name: test the UpdateAppEncryptedStatus
 * @tc.desc: 1. UpdateAppEncryptedStatus
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_2500, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    bool isExisted = true;
    int32_t appIndex = 0;
    auto ret = bundleMgrProxy.UpdateAppEncryptedStatus(bundleName, isExisted, appIndex);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_IPC_TRANSACTION);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_2600
 * @tc.name: test the GetOdid
 * @tc.desc: 1. GetOdid
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_2600, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string odid;
    auto ret = bundleMgrProxy.GetOdid(odid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_2700
 * @tc.name: test the QueryAbilityInfoByContinueType
 * @tc.desc: 1. QueryAbilityInfoByContinueType
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_2700, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    std::string continueType;
    AbilityInfo abilityInfo;
    int32_t userId = 0;
    auto ret = bundleMgrProxy.QueryAbilityInfoByContinueType(bundleName, continueType, abilityInfo, userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_2800
 * @tc.name: test the GetOdidByBundleName
 * @tc.desc: 1. GetOdidByBundleName
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_2800, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    std::string odid;
    auto ret = bundleMgrProxy.GetOdidByBundleName(bundleName, odid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_2900
 * @tc.name: test the GetCompatibleDeviceType
 * @tc.desc: 1. GetCompatibleDeviceType
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_2900, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    std::string deviceType;
    auto ret = bundleMgrProxy.GetCompatibleDeviceType(bundleName, deviceType);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_IPC_TRANSACTION);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_2901
 * @tc.name: test the GetCompatibleDeviceType
 * @tc.desc: 1. GetCompatibleDeviceType
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_2901, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::vector<std::string> bundleNames;
    std::vector<BundleCompatibleDeviceType> compatibleDeviceTypes;
    auto ret = bundleMgrProxy.BatchGetCompatibleDeviceType(bundleNames, compatibleDeviceTypes);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3000
 * @tc.name: test the GetBundleNameByAppId
 * @tc.desc: 1. appId is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3000, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string appId;
    std::string bundleName;
    auto ret = bundleMgrProxy.GetBundleNameByAppId(appId, bundleName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3300
 * @tc.name: test the GetBundleArchiveInfoExt
 * @tc.desc: 1. hapPath is empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3300, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrExtProxy bundleMgrExtProxy(impl);
    int32_t uid = -1;
    std::vector<std::string> bundleNames;
    int32_t funcResult = ERR_APPEXECFWK_IDL_GET_RESULT_ERROR;
    auto result = bundleMgrExtProxy.GetBundleNamesForUidExt(uid, bundleNames, funcResult);
    EXPECT_EQ(result, ERR_INVALID_DATA);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3600
 * @tc.name: test the GetParcelInfoFromAshMem
 * @tc.desc: 1. empty reply with a normal dataSize, ReadAshmem returns nullptr
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3600, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    void *data = nullptr;
    // dataSize passes the entry guard, but the empty reply has no ashmem object,
    // so ReadAshmem returns nullptr and the call is rejected
    auto result = bundleMgrProxy.GetParcelInfoFromAshMem(reply, 100, data);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_EQ(data, nullptr);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3601
 * @tc.name: test the GetParcelInfoFromAshMem
 * @tc.desc: 1. dataSize is 0, rejected by the entry guard
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3601, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    void *data = nullptr;
    // dataSize == 0 must be rejected before any ashmem access
    auto result = bundleMgrProxy.GetParcelInfoFromAshMem(reply, 0, data);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_EQ(data, nullptr);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3602
 * @tc.name: test the GetParcelInfoFromAshMem
 * @tc.desc: 1. dataSize is larger than MAX_PARCEL_CAPACITY_OF_ASHMEM (1GB), rejected by the entry guard
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3602, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    void *data = nullptr;
    // dataSize > 1GB must be rejected by the entry guard; no allocation happens
    const size_t oversizedDataSize = 1024ULL * 1024 * 1024 + 1;
    auto result = bundleMgrProxy.GetParcelInfoFromAshMem(reply, oversizedDataSize, data);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_EQ(data, nullptr);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3603
 * @tc.name: test the GetParcelInfoFromAshMem
 * @tc.desc: 1. valid ashmem whose size matches dataSize, data is copied out with dataSize bytes
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3603, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    const std::string payload = "GetParcelInfoFromAshMem valid ashmem payload";
    const size_t ashmemSize = payload.size();
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem("test_ashmem_3603", static_cast<int32_t>(ashmemSize));
    if (ashmem == nullptr) {
        // /dev/ashmem is unavailable in this environment, skip instead of hard-failing
        GTEST_SKIP() << "ashmem is not supported in this environment";
    }
    ASSERT_TRUE(ashmem->MapReadAndWriteAshmem());
    ASSERT_TRUE(ashmem->WriteToAshmem(payload.data(), static_cast<int32_t>(ashmemSize), 0));
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteAshmem(ashmem));
    void *data = nullptr;
    // ashMemSize == dataSize, so the copy succeeds and returns dataSize bytes
    auto result = bundleMgrProxy.GetParcelInfoFromAshMem(reply, ashmemSize, data);
    ASSERT_EQ(result, ERR_OK);
    ASSERT_NE(data, nullptr);
    EXPECT_EQ(memcmp(data, payload.data(), ashmemSize), 0);
    free(data);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3604
 * @tc.name: test the GetParcelInfoFromAshMem
 * @tc.desc: 1. valid ashmem whose size does NOT match dataSize, rejected by the size consistency check
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3604, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    const std::string payload = "GetParcelInfoFromAshMem size mismatch payload";
    const size_t ashmemSize = payload.size();
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem("test_ashmem_3604", static_cast<int32_t>(ashmemSize));
    if (ashmem == nullptr) {
        // /dev/ashmem is unavailable in this environment, skip instead of hard-failing
        GTEST_SKIP() << "ashmem is not supported in this environment";
    }
    ASSERT_TRUE(ashmem->MapReadAndWriteAshmem());
    ASSERT_TRUE(ashmem->WriteToAshmem(payload.data(), static_cast<int32_t>(ashmemSize), 0));
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteAshmem(ashmem));
    void *data = nullptr;
    // dataSize(64) > ashMemSize(payload size): the ashMemSize < dataSize check
    // must reject the call to prevent an out-of-bounds read
    const size_t mismatchedDataSize = 64;
    ASSERT_NE(ashmemSize, mismatchedDataSize);
    auto result = bundleMgrProxy.GetParcelInfoFromAshMem(reply, mismatchedDataSize, data);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_EQ(data, nullptr);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3605
 * @tc.name: test the InnerGetVectorFromParcelIntelligent
 * @tc.desc: 1. negative rawDataSize is rejected before any data access
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3605, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(-1));
    std::vector<BundleInfo> bundleInfos;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleInfo>(reply, bundleInfos);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(bundleInfos.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3606
 * @tc.name: test the InnerGetVectorFromParcelIntelligent
 * @tc.desc: 1. rawDataSize larger than MAX_PARCEL_CAPACITY_OF_ASHMEM (1GB) is rejected
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3606, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    const int32_t oversizedDataSize = 1024 * 1024 * 1024 + 1;
    ASSERT_TRUE(reply.WriteInt32(oversizedDataSize));
    std::vector<BundleInfo> bundleInfos;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleInfo>(reply, bundleInfos);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(bundleInfos.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3607
 * @tc.name: test the GetParcelInfoFromAshMem
 * @tc.desc: 1. fd that cannot be mapped (pipe) makes MapReadOnlyAshmem fail
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3607, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    int pipeFds[2] = {-1, -1};
    if (pipe(pipeFds) != 0) {
        GTEST_SKIP() << "pipe is not available in this environment";
    }
    // sanity: the hand-built parcel (WriteFileDescriptor + WriteInt32) has the same layout as
    // WriteAshmem, so ReadAshmem must return a non-null handle. This rules out a false green
    // caused by a format mismatch.
    bool formatOk = false;
    {
        MessageParcel probe;
        formatOk = probe.WriteFileDescriptor(pipeFds[0]) && probe.WriteInt32(100) &&
            (probe.ReadAshmem() != nullptr);
    }
    MessageParcel reply;
    bool setupOk = reply.WriteFileDescriptor(pipeFds[0]) && reply.WriteInt32(100);
    void *data = nullptr;
    ErrCode result = ERR_APPEXECFWK_PARCEL_ERROR;
    if (formatOk && setupOk) {
        // a pipe fd is not mappable, so MapReadOnlyAshmem fails deterministically
        result = bundleMgrProxy.GetParcelInfoFromAshMem(reply, 100, data);
    }
    // close the raw pipe fds before any ASSERT so an assertion failure cannot leak them
    close(pipeFds[0]);
    close(pipeFds[1]);
    ASSERT_TRUE(formatOk);
    ASSERT_TRUE(setupOk);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_EQ(data, nullptr);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3608
 * @tc.name: test the GetParcelInfoFromAshMem
 * @tc.desc: 1. parcel-declared size smaller than the real ashmem size makes ReadFromAshmem fail
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3608, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    const int32_t ashmemSize = 100;
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem("test_ashmem_3608", ashmemSize);
    if (ashmem == nullptr) {
        // /dev/ashmem is unavailable in this environment, skip instead of hard-failing
        GTEST_SKIP() << "ashmem is not supported in this environment";
    }
    // sanity: the hand-built parcel must be parseable by ReadAshmem (no format mismatch)
    bool formatOk = false;
    {
        MessageParcel probe;
        formatOk = probe.WriteFileDescriptor(ashmem->GetAshmemFd()) &&
            probe.WriteInt32(ashmemSize / 2) && (probe.ReadAshmem() != nullptr);
    }
    MessageParcel reply;
    bool setupOk = reply.WriteFileDescriptor(ashmem->GetAshmemFd()) &&
        reply.WriteInt32(ashmemSize / 2);
    void *data = nullptr;
    ErrCode result = ERR_APPEXECFWK_PARCEL_ERROR;
    if (formatOk && setupOk) {
        // declare a smaller size than the real ashmem size: map succeeds, but ReadFromAshmem
        // rejects the read because the requested size exceeds the declared memory size
        result = bundleMgrProxy.GetParcelInfoFromAshMem(reply, static_cast<size_t>(ashmemSize), data);
    }
    ASSERT_TRUE(formatOk);
    ASSERT_TRUE(setupOk);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_EQ(data, nullptr);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3609
 * @tc.name: test the InnerGetVectorFromParcelIntelligent
 * @tc.desc: 1. valid ashmem (> MAX_IPC_REWDATA_SIZE) with malformed parcel content,
 *           the buffer is freed exactly once and the call returns ERR_APPEXECFWK_PARCEL_ERROR
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3609, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    // malformed content: outer count = 1, followed by a valid ApplicationInfo and a
    // garbage abilityInfosSize, so ReadParcelable<BundleInfo> fails safely inside
    // CONTAINER_SECURITY_VERIFY without touching any invalid string length
    MessageParcel content;
    ASSERT_TRUE(content.WriteInt32(1));
    ApplicationInfo appInfo;
    ASSERT_TRUE(content.WriteParcelable(&appInfo));
    ASSERT_TRUE(content.WriteInt32(0x7FFFFFFF));
    const size_t contentSize = content.GetDataSize();
    // dataSize > MAX_IPC_REWDATA_SIZE (120MB) forces the ashmem branch
    const int32_t dataSize = 120 * 1024 * 1024 + 4096;
    ASSERT_LT(contentSize, static_cast<size_t>(dataSize));
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem("test_ashmem_3609", dataSize);
    if (ashmem == nullptr) {
        // /dev/ashmem is unavailable in this environment, skip instead of hard-failing
        GTEST_SKIP() << "ashmem is not supported in this environment";
    }
    ASSERT_TRUE(ashmem->MapReadAndWriteAshmem());
    ASSERT_TRUE(ashmem->WriteToAshmem(reinterpret_cast<uint8_t *>(content.GetData()), static_cast<int32_t>(
        contentSize), 0));
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(dataSize));
    ASSERT_TRUE(reply.WriteAshmem(ashmem));
    std::vector<BundleInfo> bundleInfos;
    // reaching the expectations without a heap corruption proves the failure path
    // frees the buffer exactly once, i.e. no double-free of the ashmem copy
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleInfo>(reply, bundleInfos);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(bundleInfos.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3610
 * @tc.name: test the InnerGetVectorFromParcelIntelligent
 * @tc.desc: 1. valid ashmem (> MAX_IPC_REWDATA_SIZE) with well-formed BundleInfo content,
 *           the ashmem path succeeds end to end and returns ERR_OK
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3610, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    // well-formed content mirroring the host-side serialization:
    // outer count = 1, followed by one marshalled BundleInfo
    MessageParcel content;
    BundleInfo bundleInfo;
    bundleInfo.name = "ashmem_success_bundle_info";
    const int32_t infoSize = 1;
    ASSERT_TRUE(content.WriteInt32(infoSize));
    ASSERT_TRUE(content.WriteParcelable(&bundleInfo));
    const size_t contentSize = content.GetDataSize();
    // dataSize > MAX_IPC_REWDATA_SIZE (120MB) forces the ashmem branch
    const int32_t dataSize = 120 * 1024 * 1024 + 4096;
    ASSERT_LT(contentSize, static_cast<size_t>(dataSize));
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem("test_ashmem_3610", dataSize);
    if (ashmem == nullptr) {
        // /dev/ashmem is unavailable in this environment, skip instead of hard-failing
        GTEST_SKIP() << "ashmem is not supported in this environment";
    }
    ASSERT_TRUE(ashmem->MapReadAndWriteAshmem());
    ASSERT_TRUE(ashmem->WriteToAshmem(reinterpret_cast<uint8_t *>(content.GetData()), static_cast<int32_t>(
        contentSize), 0));
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(dataSize));
    ASSERT_TRUE(reply.WriteAshmem(ashmem));
    std::vector<BundleInfo> bundleInfos;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleInfo>(reply, bundleInfos);
    ASSERT_EQ(result, ERR_OK);
    ASSERT_EQ(bundleInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfos[0].name, "ashmem_success_bundle_info");
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3611
 * @tc.name: test the GetParcelInfoFromAshMem
 * @tc.desc: 1. valid ashmem larger than dataSize (forward compatibility, e.g. page-aligned
 *           allocation), the call succeeds and copies exactly dataSize bytes
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3611, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    const std::string payload = "GetParcelInfoFromAshMem forward compat payload";
    const size_t ashmemSize = 4096; // deliberately larger than dataSize
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem("test_ashmem_3611", static_cast<int32_t>(ashmemSize));
    if (ashmem == nullptr) {
        // /dev/ashmem is unavailable in this environment, skip instead of hard-failing
        GTEST_SKIP() << "ashmem is not supported in this environment";
    }
    ASSERT_GT(ashmemSize, payload.size());
    ASSERT_TRUE(ashmem->MapReadAndWriteAshmem());
    ASSERT_TRUE(ashmem->WriteToAshmem(payload.data(), static_cast<int32_t>(payload.size()), 0));
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteAshmem(ashmem));
    void *data = nullptr;
    // ashMemSize(4096) > dataSize(payload size): accepted for forward compatibility and
    // exactly dataSize bytes are copied out
    auto result = bundleMgrProxy.GetParcelInfoFromAshMem(reply, payload.size(), data);
    ASSERT_EQ(result, ERR_OK);
    ASSERT_NE(data, nullptr);
    EXPECT_EQ(memcmp(data, payload.data(), payload.size()), 0);
    free(data);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3612
 * @tc.name: test the InnerGetVectorFromParcelIntelligent raw-data success path
 * @tc.desc: 1. rawDataSize is small so the raw-data branch is taken
 *           2. reply carries a well-formed count + BundleInfo payload
 *           3. returns ERR_OK and the BundleInfo is read back with matching fields
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3612, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    BundleInfo bundleInfo;
    bundleInfo.name = "raw_success_bundle_info";
    ASSERT_TRUE(content.WriteInt32(1));
    ASSERT_TRUE(content.WriteParcelable(&bundleInfo));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    std::vector<BundleInfo> bundleInfos;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleInfo>(reply, bundleInfos);
    ASSERT_EQ(result, ERR_OK);
    ASSERT_EQ(bundleInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfos[0].name, "raw_success_bundle_info");
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3613
 * @tc.name: test the InnerGetVectorFromParcelIntelligent raw-data failure path
 * @tc.desc: 1. rawDataSize is small but the reply carries no raw data
 *           2. ReadRawData returns nullptr so GetData fails
 *           3. returns ERR_APPEXECFWK_PARCEL_ERROR and the vector stays empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3613, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(100));
    std::vector<BundleInfo> bundleInfos;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleInfo>(reply, bundleInfos);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(bundleInfos.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3614
 * @tc.name: test the InnerGetVectorFromParcelIntelligent container security verify failure
 * @tc.desc: 1. declared count is larger than the readable bytes
 *           2. CONTAINER_SECURITY_VERIFY returns false, which converts to ERR_OK
 *           3. returns ERR_OK with an empty vector
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3614, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    ASSERT_TRUE(content.WriteInt32(0x7FFFFFFF));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    std::vector<BundleInfo> bundleInfos;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleInfo>(reply, bundleInfos);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_TRUE(bundleInfos.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3615
 * @tc.name: test the InnerGetVectorFromParcelIntelligent zero count
 * @tc.desc: 1. declared count is 0 so the read loop executes zero times
 *           2. returns ERR_OK with an empty vector
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3615, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    ASSERT_TRUE(content.WriteInt32(0));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    std::vector<BundleInfo> bundleInfos;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleInfo>(reply, bundleInfos);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_TRUE(bundleInfos.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3616
 * @tc.name: test the InnerGetVectorFromParcelIntelligent malformed payload (info == nullptr)
 * @tc.desc: 1. count is 1 but the marshalled BundleInfo is malformed
 *           2. ReadParcelable returns nullptr
 *           3. returns ERR_APPEXECFWK_PARCEL_ERROR and the vector stays empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3616, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    ASSERT_TRUE(content.WriteInt32(1));
    ApplicationInfo appInfo;
    ASSERT_TRUE(content.WriteParcelable(&appInfo));
    ASSERT_TRUE(content.WriteInt32(0x7FFFFFFF));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    std::vector<BundleInfo> bundleInfos;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleInfo>(reply, bundleInfos);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(bundleInfos.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3617
 * @tc.name: test the InnerGetVectorFromParcelIntelligent zero data size
 * @tc.desc: 1. rawDataSize is 0 so the function returns early
 *           2. returns ERR_OK with an empty vector
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3617, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(0));
    std::vector<BundleInfo> bundleInfos;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleInfo>(reply, bundleInfos);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_TRUE(bundleInfos.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3618
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<BundleStorageStats> raw-data success
 * @tc.desc: 1. raw-data branch with a well-formed count + BundleStorageStats payload
 *           2. returns ERR_OK and the stats are read back with matching fields
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3618, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    BundleStorageStats stats;
    stats.bundleName = "raw_stats_bundle";
    stats.bundleStats = {10, 20};
    stats.errCode = 0;
    ASSERT_TRUE(content.WriteInt32(1));
    ASSERT_TRUE(content.WriteParcelable(&stats));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    std::vector<BundleStorageStats> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleStorageStats>(reply, out);
    ASSERT_EQ(result, ERR_OK);
    ASSERT_EQ(out.size(), static_cast<size_t>(1));
    EXPECT_EQ(out[0].bundleName, "raw_stats_bundle");
    ASSERT_EQ(out[0].bundleStats.size(), static_cast<size_t>(2));
    EXPECT_EQ(out[0].bundleStats[0], 10);
    EXPECT_EQ(out[0].bundleStats[1], 20);
    EXPECT_EQ(out[0].errCode, 0);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3619
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<BundleStorageStats> zero data size
 * @tc.desc: 1. rawDataSize is 0 so the function returns early for this instantiation
 *           2. returns ERR_OK with an empty vector
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3619, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(0));
    std::vector<BundleStorageStats> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleStorageStats>(reply, out);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3620
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<BundleStorageStats> malformed payload
 * @tc.desc: 1. count is 1 but the marshalled BundleStorageStats is malformed
 *           2. ReadParcelable returns nullptr
 *           3. returns ERR_APPEXECFWK_PARCEL_ERROR and the vector stays empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3620, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    ASSERT_TRUE(content.WriteInt32(1));
    // The element is missing the mandatory int32 meta prefix required by
    // Parcel::ReadParcelable: the first int32 of the payload is read as the
    // element meta, which is 0 here, so ReadParcelable returns nullptr.
    ASSERT_TRUE(content.WriteString16(u""));
    ASSERT_TRUE(content.WriteInt32(0x7FFFFFFF));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    std::vector<BundleStorageStats> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleStorageStats>(reply, out);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3621
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<BundleStorageStats> container verify failure
 * @tc.desc: 1. declared count is larger than the readable bytes
 *           2. CONTAINER_SECURITY_VERIFY returns false, which converts to ERR_OK
 *           3. returns ERR_OK with an empty vector
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3621, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    ASSERT_TRUE(content.WriteInt32(0x7FFFFFFF));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    std::vector<BundleStorageStats> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleStorageStats>(reply, out);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3622
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<BundleStorageStats> raw-data failure
 * @tc.desc: 1. rawDataSize is small but the reply carries no raw data
 *           2. returns ERR_APPEXECFWK_PARCEL_ERROR and the vector stays empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3622, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(100));
    std::vector<BundleStorageStats> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleStorageStats>(reply, out);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3623
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<StringParcelable> raw-data success
 * @tc.desc: 1. raw-data branch with a well-formed count + StringParcelable payload
 *           2. returns ERR_OK and the value is read back
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3623, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    // Mirror the host writer: count first, then one element written via
    // WriteParcelable (int32 meta prefix + StringParcelable::Marshalling).
    StringParcelable label;
    label.value = "hello_label";
    ASSERT_TRUE(content.WriteInt32(1));
    ASSERT_TRUE(content.WriteParcelable(&label));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    std::vector<StringParcelable> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<StringParcelable>(reply, out);
    ASSERT_EQ(result, ERR_OK);
    ASSERT_EQ(out.size(), static_cast<size_t>(1));
    EXPECT_EQ(out[0].value, "hello_label");
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3624
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<StringParcelable> zero data size
 * @tc.desc: 1. rawDataSize is 0 so the function returns early for this instantiation
 *           2. returns ERR_OK with an empty vector
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3624, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(0));
    std::vector<StringParcelable> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<StringParcelable>(reply, out);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3625
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<StringParcelable> malformed payload
 * @tc.desc: 1. count is 1 but the marshalled StringParcelable holds an empty string
 *           2. Unmarshalling returns nullptr
 *           3. returns ERR_APPEXECFWK_PARCEL_ERROR and the vector stays empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3625, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    ASSERT_TRUE(content.WriteInt32(1));
    ASSERT_TRUE(content.WriteString(""));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    std::vector<StringParcelable> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<StringParcelable>(reply, out);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3626
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<StringParcelable> container verify failure
 * @tc.desc: 1. declared count is larger than the readable bytes
 *           2. CONTAINER_SECURITY_VERIFY returns false, which converts to ERR_OK
 *           3. returns ERR_OK with an empty vector
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3626, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    ASSERT_TRUE(content.WriteInt32(0x7FFFFFFF));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    std::vector<StringParcelable> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<StringParcelable>(reply, out);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3627
 * @tc.name: test the GetParcelInfoFromAshMem with a zero-sized ashmem
 * @tc.desc: 1. ashmem reports a size <= 0 while dataSize is positive
 *           2. the ashMemSize <= 0 guard rejects the call
 *           3. returns ERR_APPEXECFWK_PARCEL_ERROR and data stays nullptr
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3627, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem("test_ashmem_3627", 0);
    if (ashmem == nullptr) {
        // /dev/ashmem is unavailable or refuses a zero-sized region in this environment
        GTEST_SKIP() << "zero-sized ashmem is not supported in this environment";
    }
    MessageParcel reply;
    if (!reply.WriteAshmem(ashmem)) {
        GTEST_SKIP() << "cannot serialize a zero-sized ashmem in this environment";
    }
    void *data = nullptr;
    auto result = bundleMgrProxy.GetParcelInfoFromAshMem(reply, 1, data);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_EQ(data, nullptr);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3628
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<BundleStorageStats> negative data size
 * @tc.desc: 1. negative rawDataSize is rejected before any data access for this instantiation
 *           2. returns ERR_APPEXECFWK_PARCEL_ERROR and the vector stays empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3628, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(-1));
    std::vector<BundleStorageStats> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleStorageStats>(reply, out);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3629
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<BundleStorageStats> oversized data size
 * @tc.desc: 1. rawDataSize larger than MAX_PARCEL_CAPACITY_OF_ASHMEM (1GB) is rejected
 *           2. returns ERR_APPEXECFWK_PARCEL_ERROR and the vector stays empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3629, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    const int32_t oversizedDataSize = 1024 * 1024 * 1024 + 1;
    ASSERT_TRUE(reply.WriteInt32(oversizedDataSize));
    std::vector<BundleStorageStats> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleStorageStats>(reply, out);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3630
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<BundleStorageStats> ashmem branch failure
 * @tc.desc: 1. dataSize is larger than MAX_IPC_REWDATA_SIZE (120MB) so the ashmem branch is taken
 *           2. the reply carries no ashmem object, ReadAshmem returns nullptr
 *           3. returns ERR_APPEXECFWK_PARCEL_ERROR and the vector stays empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3630, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    // dataSize > MAX_IPC_REWDATA_SIZE (120MB) forces the ashmem branch, and the
    // missing ashmem object makes GetParcelInfoFromAshMem fail deterministically
    const int32_t dataSize = 120 * 1024 * 1024 + 4096;
    ASSERT_TRUE(reply.WriteInt32(dataSize));
    std::vector<BundleStorageStats> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleStorageStats>(reply, out);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3631
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<BundleStorageStats> ashmem success
 * @tc.desc: 1. valid ashmem (> MAX_IPC_REWDATA_SIZE) with well-formed BundleStorageStats content
 *           2. the ashmem path succeeds end to end and returns ERR_OK
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3631, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    // well-formed content mirroring the host-side serialization:
    // outer count = 1, followed by one marshalled BundleStorageStats
    MessageParcel content;
    BundleStorageStats stats;
    stats.bundleName = "ashmem_success_stats";
    stats.bundleStats = {10, 20};
    stats.errCode = 0;
    ASSERT_TRUE(content.WriteInt32(1));
    ASSERT_TRUE(content.WriteParcelable(&stats));
    const size_t contentSize = content.GetDataSize();
    // dataSize > MAX_IPC_REWDATA_SIZE (120MB) forces the ashmem branch
    const int32_t dataSize = 120 * 1024 * 1024 + 4096;
    ASSERT_LT(contentSize, static_cast<size_t>(dataSize));
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem("test_ashmem_3631", dataSize);
    if (ashmem == nullptr) {
        // /dev/ashmem is unavailable in this environment, skip instead of hard-failing
        GTEST_SKIP() << "ashmem is not supported in this environment";
    }
    ASSERT_TRUE(ashmem->MapReadAndWriteAshmem());
    ASSERT_TRUE(ashmem->WriteToAshmem(reinterpret_cast<uint8_t *>(content.GetData()), static_cast<int32_t>(
        contentSize), 0));
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(dataSize));
    ASSERT_TRUE(reply.WriteAshmem(ashmem));
    std::vector<BundleStorageStats> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleStorageStats>(reply, out);
    ASSERT_EQ(result, ERR_OK);
    ASSERT_EQ(out.size(), static_cast<size_t>(1));
    EXPECT_EQ(out[0].bundleName, "ashmem_success_stats");
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3632
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<StringParcelable> negative data size
 * @tc.desc: 1. negative rawDataSize is rejected before any data access for this instantiation
 *           2. returns ERR_APPEXECFWK_PARCEL_ERROR and the vector stays empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3632, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(-1));
    std::vector<StringParcelable> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<StringParcelable>(reply, out);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3633
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<StringParcelable> oversized data size
 * @tc.desc: 1. rawDataSize larger than MAX_PARCEL_CAPACITY_OF_ASHMEM (1GB) is rejected
 *           2. returns ERR_APPEXECFWK_PARCEL_ERROR and the vector stays empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3633, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    const int32_t oversizedDataSize = 1024 * 1024 * 1024 + 1;
    ASSERT_TRUE(reply.WriteInt32(oversizedDataSize));
    std::vector<StringParcelable> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<StringParcelable>(reply, out);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3634
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<StringParcelable> raw-data failure path
 * @tc.desc: 1. rawDataSize is small but the reply carries no raw data
 *           2. ReadRawData returns nullptr so GetData fails
 *           3. returns ERR_APPEXECFWK_PARCEL_ERROR and the vector stays empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3634, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(100));
    std::vector<StringParcelable> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<StringParcelable>(reply, out);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3635
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<StringParcelable> ashmem branch failure
 * @tc.desc: 1. dataSize is larger than MAX_IPC_REWDATA_SIZE (120MB) so the ashmem branch is taken
 *           2. the reply carries no ashmem object, ReadAshmem returns nullptr
 *           3. returns ERR_APPEXECFWK_PARCEL_ERROR and the vector stays empty
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3635, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    // dataSize > MAX_IPC_REWDATA_SIZE (120MB) forces the ashmem branch, and the
    // missing ashmem object makes GetParcelInfoFromAshMem fail deterministically
    const int32_t dataSize = 120 * 1024 * 1024 + 4096;
    ASSERT_TRUE(reply.WriteInt32(dataSize));
    std::vector<StringParcelable> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<StringParcelable>(reply, out);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3636
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<StringParcelable> ashmem success
 * @tc.desc: 1. valid ashmem (> MAX_IPC_REWDATA_SIZE) with well-formed StringParcelable content
 *           2. the ashmem path succeeds end to end and returns ERR_OK
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3636, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    // well-formed content mirroring the host writer: count first, then one element
    // written via WriteParcelable (int32 meta prefix + StringParcelable::Marshalling)
    MessageParcel content;
    StringParcelable label;
    label.value = "ashmem_success_label";
    ASSERT_TRUE(content.WriteInt32(1));
    ASSERT_TRUE(content.WriteParcelable(&label));
    const size_t contentSize = content.GetDataSize();
    // dataSize > MAX_IPC_REWDATA_SIZE (120MB) forces the ashmem branch
    const int32_t dataSize = 120 * 1024 * 1024 + 4096;
    ASSERT_LT(contentSize, static_cast<size_t>(dataSize));
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem("test_ashmem_3636", dataSize);
    if (ashmem == nullptr) {
        // /dev/ashmem is unavailable in this environment, skip instead of hard-failing
        GTEST_SKIP() << "ashmem is not supported in this environment";
    }
    ASSERT_TRUE(ashmem->MapReadAndWriteAshmem());
    ASSERT_TRUE(ashmem->WriteToAshmem(reinterpret_cast<uint8_t *>(content.GetData()), static_cast<int32_t>(
        contentSize), 0));
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(dataSize));
    ASSERT_TRUE(reply.WriteAshmem(ashmem));
    std::vector<StringParcelable> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<StringParcelable>(reply, out);
    ASSERT_EQ(result, ERR_OK);
    ASSERT_EQ(out.size(), static_cast<size_t>(1));
    EXPECT_EQ(out[0].value, "ashmem_success_label");
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3637
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<BundleStorageStats> zero count
 * @tc.desc: 1. declared count is 0 so the read loop executes zero times for this instantiation
 *           2. returns ERR_OK with an empty vector
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3637, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    ASSERT_TRUE(content.WriteInt32(0));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    std::vector<BundleStorageStats> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<BundleStorageStats>(reply, out);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3638
 * @tc.name: test the InnerGetVectorFromParcelIntelligent<StringParcelable> zero count
 * @tc.desc: 1. declared count is 0 so the read loop executes zero times for this instantiation
 *           2. returns ERR_OK with an empty vector
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3638, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    ASSERT_TRUE(content.WriteInt32(0));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    std::vector<StringParcelable> out;
    auto result = bundleMgrProxy.InnerGetVectorFromParcelIntelligent<StringParcelable>(reply, out);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3639
 * @tc.name: test the GetParcelInfoFromAshMem with an oversized declared ashmem size
 * @tc.desc: 1. the real ashmem is small but the parcel declares a size larger than
 *              MAX_PARCEL_CAPACITY_OF_ASHMEM (1GB)
 *           2. mmap beyond the file length succeeds without committing memory, and the
 *              ashMemSize > MAX_PARCEL_CAPACITY_OF_ASHMEM guard rejects the call before
 *              any data access, so no out-of-bounds access can happen
 *           3. returns ERR_APPEXECFWK_PARCEL_ERROR and data stays nullptr
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3639, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    const int32_t realAshmemSize = 100;
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem("test_ashmem_3639", realAshmemSize);
    if (ashmem == nullptr) {
        // /dev/ashmem is unavailable in this environment, skip instead of hard-failing
        GTEST_SKIP() << "ashmem is not supported in this environment";
    }
    // the parcel declares INT32_MAX as the ashmem size: ReadAshmem accepts any positive
    // size, and mmap of a size beyond the file length succeeds (POSIX), committing no
    // physical memory; only an actual access past EOF would fault, and the guard below
    // rejects the call before any access
    const int32_t oversizedAshmemSize = 0x7FFFFFFF;
    ASSERT_GT(oversizedAshmemSize, 1024 * 1024 * 1024);
    // sanity: the hand-built parcel must be parseable by ReadAshmem (no format mismatch)
    bool formatOk = false;
    {
        MessageParcel probe;
        formatOk = probe.WriteFileDescriptor(ashmem->GetAshmemFd()) &&
            probe.WriteInt32(oversizedAshmemSize) && (probe.ReadAshmem() != nullptr);
    }
    MessageParcel reply;
    bool setupOk = reply.WriteFileDescriptor(ashmem->GetAshmemFd()) &&
        reply.WriteInt32(oversizedAshmemSize);
    void *data = nullptr;
    ErrCode result = ERR_APPEXECFWK_PARCEL_ERROR;
    if (formatOk && setupOk) {
        // ashMemSize (declared INT32_MAX) > MAX_PARCEL_CAPACITY_OF_ASHMEM (1GB): the call
        // must be rejected before ReadFromAshmem/memcpy touch any memory
        result = bundleMgrProxy.GetParcelInfoFromAshMem(reply, 100, data);
    }
    ASSERT_TRUE(formatOk);
    ASSERT_TRUE(setupOk);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_EQ(data, nullptr);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3640
 * @tc.name: test the InnerGetTwoVectorsFromParcelIntelligent raw-data success
 * @tc.desc: 1. raw-data branch with a well-formed [1][AbilityInfo][1][ExtensionAbilityInfo] payload
 *           2. returns ERR_OK and both vectors are restored with matching fields
 *           3. the trailing bool is still readable from the reply afterwards, proving the
 *              stream position matches the host-side [bool][block][bool] layout
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3640, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    AbilityInfo abilityInfo;
    abilityInfo.bundleName = "two_vector_bundle";
    abilityInfo.name = "MainAbility";
    ExtensionAbilityInfo extensionInfo;
    extensionInfo.bundleName = "two_vector_bundle";
    extensionInfo.name = "ExtAbility";
    ASSERT_TRUE(content.WriteInt32(1));
    ASSERT_TRUE(content.WriteParcelable(&abilityInfo));
    ASSERT_TRUE(content.WriteInt32(1));
    ASSERT_TRUE(content.WriteParcelable(&extensionInfo));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    ASSERT_TRUE(reply.WriteBool(true));
    std::vector<AbilityInfo> abilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto result = bundleMgrProxy.InnerGetTwoVectorsFromParcelIntelligent<AbilityInfo,
        ExtensionAbilityInfo>(reply, abilityInfos, extensionInfos);
    ASSERT_EQ(result, ERR_OK);
    ASSERT_EQ(abilityInfos.size(), static_cast<size_t>(1));
    ASSERT_EQ(extensionInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(abilityInfos[0].bundleName, "two_vector_bundle");
    EXPECT_EQ(abilityInfos[0].name, "MainAbility");
    EXPECT_EQ(extensionInfos[0].bundleName, "two_vector_bundle");
    EXPECT_EQ(extensionInfos[0].name, "ExtAbility");
    EXPECT_TRUE(reply.ReadBool());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3641
 * @tc.name: test the InnerGetTwoVectorsFromParcelIntelligent negative data size
 * @tc.desc: 1. negative rawDataSize is rejected before any data access
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3641, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(-1));
    std::vector<AbilityInfo> abilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto result = bundleMgrProxy.InnerGetTwoVectorsFromParcelIntelligent<AbilityInfo,
        ExtensionAbilityInfo>(reply, abilityInfos, extensionInfos);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(abilityInfos.empty());
    EXPECT_TRUE(extensionInfos.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3642
 * @tc.name: test the InnerGetTwoVectorsFromParcelIntelligent oversized data size
 * @tc.desc: 1. rawDataSize larger than MAX_PARCEL_CAPACITY_OF_ASHMEM (1GB) is rejected
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3642, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    const int32_t oversizedDataSize = 1024 * 1024 * 1024 + 1;
    ASSERT_TRUE(reply.WriteInt32(oversizedDataSize));
    std::vector<AbilityInfo> abilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto result = bundleMgrProxy.InnerGetTwoVectorsFromParcelIntelligent<AbilityInfo,
        ExtensionAbilityInfo>(reply, abilityInfos, extensionInfos);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(abilityInfos.empty());
    EXPECT_TRUE(extensionInfos.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3643
 * @tc.name: test the InnerGetTwoVectorsFromParcelIntelligent raw-data failure path
 * @tc.desc: 1. rawDataSize is small but the reply carries no raw data
 *           2. ReadRawData returns nullptr so GetData fails
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3643, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(100));
    std::vector<AbilityInfo> abilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto result = bundleMgrProxy.InnerGetTwoVectorsFromParcelIntelligent<AbilityInfo,
        ExtensionAbilityInfo>(reply, abilityInfos, extensionInfos);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(abilityInfos.empty());
    EXPECT_TRUE(extensionInfos.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3644
 * @tc.name: test the InnerGetTwoVectorsFromParcelIntelligent first count invalid
 * @tc.desc: 1. declared first count is larger than the readable bytes
 *           2. unlike CONTAINER_SECURITY_VERIFY, the explicit check returns
 *              ERR_APPEXECFWK_PARCEL_ERROR instead of converting false to ERR_OK
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3644, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    ASSERT_TRUE(content.WriteInt32(0x7FFFFFFF));
    ASSERT_TRUE(content.WriteInt32(0));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    std::vector<AbilityInfo> abilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto result = bundleMgrProxy.InnerGetTwoVectorsFromParcelIntelligent<AbilityInfo,
        ExtensionAbilityInfo>(reply, abilityInfos, extensionInfos);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(abilityInfos.empty());
    EXPECT_TRUE(extensionInfos.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3645
 * @tc.name: test the InnerGetTwoVectorsFromParcelIntelligent second count invalid
 * @tc.desc: 1. the first vector is well-formed but the declared second count is larger
 *              than the readable bytes
 *           2. the first vector is already consumed, the second stays empty and the
 *              call returns ERR_APPEXECFWK_PARCEL_ERROR
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3645, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    AbilityInfo abilityInfo;
    abilityInfo.bundleName = "two_vector_first_only";
    ASSERT_TRUE(content.WriteInt32(1));
    ASSERT_TRUE(content.WriteParcelable(&abilityInfo));
    ASSERT_TRUE(content.WriteInt32(0x7FFFFFFF));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    std::vector<AbilityInfo> abilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto result = bundleMgrProxy.InnerGetTwoVectorsFromParcelIntelligent<AbilityInfo,
        ExtensionAbilityInfo>(reply, abilityInfos, extensionInfos);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(extensionInfos.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3646
 * @tc.name: test the InnerGetTwoVectorsFromParcelIntelligent zero counts
 * @tc.desc: 1. both declared counts are 0 so both read loops execute zero times
 *           2. returns ERR_OK with both vectors empty (same as an empty query result)
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3646, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    ASSERT_TRUE(content.WriteInt32(0));
    ASSERT_TRUE(content.WriteInt32(0));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    std::vector<AbilityInfo> abilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto result = bundleMgrProxy.InnerGetTwoVectorsFromParcelIntelligent<AbilityInfo,
        ExtensionAbilityInfo>(reply, abilityInfos, extensionInfos);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_TRUE(abilityInfos.empty());
    EXPECT_TRUE(extensionInfos.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3647
 * @tc.name: test the InnerGetTwoVectorsFromParcelIntelligent malformed first item
 * @tc.desc: 1. the first count is 1 but the marshalled AbilityInfo is malformed
 *           2. ReadParcelable returns nullptr so the call fails safely
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3647, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    // malformed content: first count = 1, followed by a truncated AbilityInfo (a large
    // declared string length cannot be fulfilled) and a garbage second count
    MessageParcel content;
    ASSERT_TRUE(content.WriteInt32(1));
    ASSERT_TRUE(content.WriteInt32(0x7FFFFFF0));
    const size_t dataSize = content.GetDataSize();
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(static_cast<int32_t>(dataSize)));
    ASSERT_TRUE(reply.WriteRawData(reinterpret_cast<uint8_t *>(content.GetData()), dataSize));
    std::vector<AbilityInfo> abilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto result = bundleMgrProxy.InnerGetTwoVectorsFromParcelIntelligent<AbilityInfo,
        ExtensionAbilityInfo>(reply, abilityInfos, extensionInfos);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(abilityInfos.empty());
    EXPECT_TRUE(extensionInfos.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3648
 * @tc.name: test the InnerGetTwoVectorsFromParcelIntelligent ashmem success
 * @tc.desc: 1. valid ashmem (> MAX_IPC_REWDATA_SIZE) with a well-formed
 *              [1][AbilityInfo][1][ExtensionAbilityInfo] content
 *           2. the ashmem path succeeds end to end and returns ERR_OK
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3648, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    AbilityInfo abilityInfo;
    abilityInfo.bundleName = "two_vector_ashmem_bundle";
    ExtensionAbilityInfo extensionInfo;
    extensionInfo.bundleName = "two_vector_ashmem_bundle";
    ASSERT_TRUE(content.WriteInt32(1));
    ASSERT_TRUE(content.WriteParcelable(&abilityInfo));
    ASSERT_TRUE(content.WriteInt32(1));
    ASSERT_TRUE(content.WriteParcelable(&extensionInfo));
    const size_t contentSize = content.GetDataSize();
    // dataSize > MAX_IPC_REWDATA_SIZE (120MB) forces the ashmem branch
    const int32_t dataSize = 120 * 1024 * 1024 + 4096;
    ASSERT_LT(contentSize, static_cast<size_t>(dataSize));
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem("test_ashmem_3648", dataSize);
    if (ashmem == nullptr) {
        // /dev/ashmem is unavailable in this environment, skip instead of hard-failing
        GTEST_SKIP() << "ashmem is not supported in this environment";
    }
    ASSERT_TRUE(ashmem->MapReadAndWriteAshmem());
    ASSERT_TRUE(ashmem->WriteToAshmem(reinterpret_cast<uint8_t *>(content.GetData()), static_cast<int32_t>(
        contentSize), 0));
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(dataSize));
    ASSERT_TRUE(reply.WriteAshmem(ashmem));
    std::vector<AbilityInfo> abilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto result = bundleMgrProxy.InnerGetTwoVectorsFromParcelIntelligent<AbilityInfo,
        ExtensionAbilityInfo>(reply, abilityInfos, extensionInfos);
    ASSERT_EQ(result, ERR_OK);
    ASSERT_EQ(abilityInfos.size(), static_cast<size_t>(1));
    ASSERT_EQ(extensionInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(abilityInfos[0].bundleName, "two_vector_ashmem_bundle");
    EXPECT_EQ(extensionInfos[0].bundleName, "two_vector_ashmem_bundle");
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3649
 * @tc.name: test the InnerGetTwoVectorsFromParcelIntelligent ashmem malformed
 * @tc.desc: 1. valid ashmem (> MAX_IPC_REWDATA_SIZE) with a malformed content whose
 *              first count is oversized
 *           2. the container check rejects the call and returns ERR_APPEXECFWK_PARCEL_ERROR
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3649, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel content;
    ASSERT_TRUE(content.WriteInt32(0x7FFFFFFF));
    const size_t contentSize = content.GetDataSize();
    // dataSize > MAX_IPC_REWDATA_SIZE (120MB) forces the ashmem branch
    const int32_t dataSize = 120 * 1024 * 1024 + 4096;
    ASSERT_LT(contentSize, static_cast<size_t>(dataSize));
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem("test_ashmem_3649", dataSize);
    if (ashmem == nullptr) {
        // /dev/ashmem is unavailable in this environment, skip instead of hard-failing
        GTEST_SKIP() << "ashmem is not supported in this environment";
    }
    ASSERT_TRUE(ashmem->MapReadAndWriteAshmem());
    ASSERT_TRUE(ashmem->WriteToAshmem(reinterpret_cast<uint8_t *>(content.GetData()), static_cast<int32_t>(
        contentSize), 0));
    MessageParcel reply;
    ASSERT_TRUE(reply.WriteInt32(dataSize));
    ASSERT_TRUE(reply.WriteAshmem(ashmem));
    std::vector<AbilityInfo> abilityInfos;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    auto result = bundleMgrProxy.InnerGetTwoVectorsFromParcelIntelligent<AbilityInfo,
        ExtensionAbilityInfo>(reply, abilityInfos, extensionInfos);
    EXPECT_EQ(result, ERR_APPEXECFWK_PARCEL_ERROR);
    EXPECT_TRUE(abilityInfos.empty());
    EXPECT_TRUE(extensionInfos.empty());
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3700
 * @tc.name: test the RegisterPluginEventCallback
 * @tc.desc: 1. callback is nullptr
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3700, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    auto result = bundleMgrProxy.RegisterPluginEventCallback(nullptr);
    EXPECT_EQ(result, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3800
 * @tc.name: test the UnregisterPluginEventCallback
 * @tc.desc: 1. callback is nullptr
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3800, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    auto result = bundleMgrProxy.UnregisterPluginEventCallback(nullptr);
    EXPECT_EQ(result, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_3900
 * @tc.name: test the CreateBundleDataDir
 * @tc.desc: 1. CreateBundleDataDir
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_3900, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    int32_t userId = 11111;
    auto result = bundleMgrProxy.CreateBundleDataDir(userId);
    EXPECT_NE(result, ERR_OK);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_4000
 * @tc.name: test the RemoveUser
 * @tc.desc: 1. callback is nullptr
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_4000, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleUserMgrProxy bundleUserMgrProxy(impl);
    auto result = bundleUserMgrProxy.RemoveUser(11111);
    EXPECT_NE(result, ERR_OK);
}

/**
 * @tc.number: GetBundleInodeCount_0100
 * @tc.name: test GetBundleInodeCount basic call
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify GetBundleInodeCount returns error when no service
 */
HWTEST_F(BundleMgrProxyTest, GetBundleInodeCount_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "com.example.test";
    int32_t appIndex = 0;
    int32_t userId = 100;
    uint64_t inodeCount = 0;
    ErrCode ret = bundleMgrProxy.GetBundleInodeCount(bundleName, appIndex, userId, inodeCount);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_IPC_TRANSACTION);
}

/**
 * @tc.number: SetBundleFirstLaunch_0100
 * @tc.name: test SetBundleFirstLaunch with empty bundleName
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify SetBundleFirstLaunch returns error when bundleName is empty
 */
HWTEST_F(BundleMgrProxyTest, SetBundleFirstLaunch_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName;
    int32_t userId = 100;
    int32_t appIndex = 0;
    bool isBundleFirstLaunched = true;
    ErrCode ret = bundleMgrProxy.SetBundleFirstLaunch(bundleName, userId, appIndex, isBundleFirstLaunched);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_PARAM_ERROR);
}

/**
 * @tc.number: SetBundleFirstLaunch_0200
 * @tc.name: test SetBundleFirstLaunch with null remote object
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify SetBundleFirstLaunch returns IPC error when remote is null
 */
HWTEST_F(BundleMgrProxyTest, SetBundleFirstLaunch_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "com.example.test";
    int32_t userId = 100;
    int32_t appIndex = 0;
    bool isBundleFirstLaunched = true;
    ErrCode ret = bundleMgrProxy.SetBundleFirstLaunch(bundleName, userId, appIndex, isBundleFirstLaunched);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_IPC_TRANSACTION);
}

/**
 * @tc.number: CreateBundleDataDirByBundleName_0100
 * @tc.name: test the CreateBundleDataDirByBundleName
 * @tc.desc: 1. CreateBundleDataDirByBundleName with empty bundleName
 */
HWTEST_F(BundleMgrProxyTest, CreateBundleDataDirByBundleName_0100, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    int32_t userId = 100;
    int32_t appIndex = 0;
    auto result = bundleMgrProxy.CreateBundleDataDirByBundleName("", userId, appIndex);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: CreateBundleDataDirByBundleName_0200
 * @tc.name: test the CreateBundleDataDirByBundleName
 * @tc.desc: 1. CreateBundleDataDirByBundleName with null remote object
 */
HWTEST_F(BundleMgrProxyTest, CreateBundleDataDirByBundleName_0200, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    int32_t userId = 100;
    int32_t appIndex = 0;
    auto result = bundleMgrProxy.CreateBundleDataDirByBundleName("com.example.test", userId, appIndex);
    EXPECT_NE(result, ERR_OK);
}

/**
 * @tc.number: BundleMgrProxy_SendTransactCmdWithOption_0100
 * @tc.name: test SendTransactCmd overload with MessageOption
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify the TF_IMAGE option overload returns false when remote is null
 */
HWTEST_F(BundleMgrProxyTest, BundleMgrProxy_SendTransactCmdWithOption_0100, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option(MessageOption::TF_SYNC | MessageOption::TF_IMAGE);
    auto ret = bundleMgrProxy.SendTransactCmd(BundleMgrInterfaceCode::GET_ODID, data, reply, option);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BundleMgrProxy_SendTransactCmdWithErrCodeWithOption_0100
 * @tc.name: test SendTransactCmdWithErrCode overload with MessageOption
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify the TF_IMAGE option overload returns ERR_APPEXECFWK_NULL_PTR when remote is null
 */
HWTEST_F(BundleMgrProxyTest, BundleMgrProxy_SendTransactCmdWithErrCodeWithOption_0100, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option(MessageOption::TF_SYNC | MessageOption::TF_IMAGE);
    auto ret = bundleMgrProxy.SendTransactCmdWithErrCode(BundleMgrInterfaceCode::GET_ODID, data, reply, option);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: BundleMgrProxy_GetParcelableInfoWithErrCodeWithOption_0100
 * @tc.name: test GetParcelableInfoWithErrCode overload with MessageOption
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. GetDependentBundleInfo exercises the TF_IMAGE option overload
 *           3. verify it returns ERR_APPEXECFWK_PARCEL_ERROR when remote is null
 */
HWTEST_F(BundleMgrProxyTest, BundleMgrProxy_GetParcelableInfoWithErrCodeWithOption_0100, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "com.example.test";
    BundleInfo bundleInfo;
    auto ret = bundleMgrProxy.GetDependentBundleInfo(bundleName, bundleInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: BundleMgrProxy_GetParcelableInfosWithErrCodeWithOption_0100
 * @tc.name: test GetParcelableInfosWithErrCode overload with MessageOption
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. GetBaseSharedBundleInfos exercises the TF_IMAGE option overload
 *           3. verify it returns ERR_APPEXECFWK_PARCEL_ERROR when remote is null
 */
HWTEST_F(BundleMgrProxyTest, BundleMgrProxy_GetParcelableInfosWithErrCodeWithOption_0100, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string bundleName = "com.example.test";
    std::vector<BaseSharedBundleInfo> baseSharedBundleInfos;
    auto ret = bundleMgrProxy.GetBaseSharedBundleInfos(bundleName, baseSharedBundleInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: BundleMgrProxy_GetParcelInfoIntelligentWithOption_0100
 * @tc.name: test GetParcelInfoIntelligent overload with MessageOption
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. GetBundleInfoForSelf exercises the TF_IMAGE option overload
 *           3. verify it returns ERR_APPEXECFWK_NULL_PTR when remote is null
 */
HWTEST_F(BundleMgrProxyTest, BundleMgrProxy_GetParcelInfoIntelligentWithOption_0100, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    int32_t flags = 0;
    BundleInfo bundleInfo;
    auto ret = bundleMgrProxy.GetBundleInfoForSelf(flags, bundleInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: BundleMgrProxy_GetBigStringWithOption_0100
 * @tc.name: test GetBigString overload with MessageOption
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. verify the TF_IMAGE option overload returns ERR_APPEXECFWK_PARCEL_ERROR when remote is null
 */
HWTEST_F(BundleMgrProxyTest, BundleMgrProxy_GetBigStringWithOption_0100, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    MessageParcel data;
    std::string profile;
    MessageOption option(MessageOption::TF_SYNC | MessageOption::TF_IMAGE);
    auto ret = bundleMgrProxy.GetBigString(BundleMgrInterfaceCode::GET_JSON_PROFILE, data, profile, option);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARCEL_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_4100
 * @tc.name: test the StartAppDetailAbility
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. SendTransactCmd returns false when remote object is null
 *           3. verify StartAppDetailAbility returns ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_4100, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    auto ret = bundleMgrProxy.StartAppDetailAbility();
    EXPECT_EQ(ret, ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_4200
 * @tc.name: test the BatchSetApplicationEnabled with default parameters
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. SendTransactCmd returns false when remote object is null
 *           3. verify BatchSetApplicationEnabled returns ERR_BUNDLE_MANAGER_IPC_TRANSACTION
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_4200, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    int32_t userId = 0;
    int32_t enableAppIndex = 0;
    int32_t disableAppIndex = 0;
    bool killProcess = false;
    bool needSendEvent = false;
    auto ret = bundleMgrProxy.BatchSetApplicationEnabled(userId, enableAppIndex, disableAppIndex,
        killProcess, needSendEvent);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_IPC_TRANSACTION);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_4300
 * @tc.name: test the BatchSetApplicationEnabled with killProcess true
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. SendTransactCmd returns false when remote object is null
 *           3. verify BatchSetApplicationEnabled returns ERR_BUNDLE_MANAGER_IPC_TRANSACTION
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_4300, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    int32_t userId = 100;
    int32_t enableAppIndex = 1;
    int32_t disableAppIndex = 2;
    bool killProcess = true;
    bool needSendEvent = true;
    auto ret = bundleMgrProxy.BatchSetApplicationEnabled(userId, enableAppIndex, disableAppIndex,
        killProcess, needSendEvent);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_IPC_TRANSACTION);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_4400
 * @tc.name: test the BatchSetApplicationEnabled with negative index
 * @tc.desc: 1. BundleMgrProxy constructed with null IRemoteObject
 *           2. SendTransactCmd returns false when remote object is null
 *           3. verify BatchSetApplicationEnabled returns ERR_BUNDLE_MANAGER_IPC_TRANSACTION
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_4400, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    int32_t userId = -1;
    int32_t enableAppIndex = -1;
    int32_t disableAppIndex = -1;
    bool killProcess = false;
    bool needSendEvent = true;
    auto ret = bundleMgrProxy.BatchSetApplicationEnabled(userId, enableAppIndex, disableAppIndex,
        killProcess, needSendEvent);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_IPC_TRANSACTION);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_4500
 * @tc.name: test GetBundleResourceArchiveInfo with empty filePath
 * @tc.desc: 1. filePath is empty
 *           2. verify returns ERR_BUNDLE_MANAGER_INVALID_HAP_PATH
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_4500, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string filePath;
    uint32_t flags = static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ALL);
    BundleResourceInfo resourceInfo;
    auto ret = bundleMgrProxy.GetBundleResourceArchiveInfo(filePath, flags, resourceInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_HAP_PATH);
}

/**
 * @tc.number: Bundle_Mgr_Proxy_Test_4600
 * @tc.name: test GetBundleResourceArchiveInfo with valid filePath but null remote
 * @tc.desc: 1. filePath is valid, remote object is null
 *           2. WriteInterfaceToken, WriteString, WriteUint32 succeed
 *           3. GetParcelInfoIntelligent fails due to null remote
 *           4. verify returns ERR_APPEXECFWK_NULL_PTR
 */
HWTEST_F(BundleMgrProxyTest, Bundle_Mgr_Proxy_Test_4600, Function | SmallTest | Level0)
{
    sptr<IRemoteObject> impl = nullptr;
    BundleMgrProxy bundleMgrProxy(impl);
    std::string filePath = "/data/test.hap";
    uint32_t flags = static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ALL);
    BundleResourceInfo resourceInfo;
    auto ret = bundleMgrProxy.GetBundleResourceArchiveInfo(filePath, flags, resourceInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
}
} // AppExecFwk
} // OHOS
