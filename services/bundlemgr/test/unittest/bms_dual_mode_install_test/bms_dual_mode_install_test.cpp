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

// Unified unit tests for dual-mode app install: DualModeHelper utility + BaseBundleInstaller
// dual-mode hooks. Expose private/protected members so we can drive every branch directly.
// Mode is driven through the test-injection system parameters (persist.bms.test_dual_mode
// switches DualModeHelper to the persist.bms.* test keys); DualModeHelper reads these
// directly each call (no cache), so no refresh step is needed.
#define private public
#define protected public
#include <gtest/gtest.h>
#include <atomic>
#include <chrono>
#include <future>
#include <functional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "appexecfwk_errors.h"
#include "application_info.h"
#include "accesstoken_kit.h"
#include "asset_dl_wrapper.h"
#include "bundle_info.h"
#include "preinstall_data_storage_interface.h"
#include "base_bundle_installer.h"
#include "bundle_data_mgr.h"
#include "bundle_data_storage_rdb.h"
#include "bundle_installer.h"
#include "bundle_mgr_service.h"
#include "bms_param.h"
#include "bundle_mgr_service_event_handler.h"
#include "bundle_permission_mgr.h"
#include "bundle_service_constants.h"
#include "data_group_info.h"
#include "dual_mode_helper.h"
#include "inner_bundle_info.h"
#include "install_param.h"
#include "pre_install_bundle_info.h"
#include "message_parcel.h"
#include "mock_status_receiver.h"
#include "nlohmann/json.hpp"
#include "parameters.h"
#include "preinstall_data_storage_interface.h"
#include "bundle_data_storage_interface.h"
#include "scope_guard.h"
#include "bundle_resource/bundle_resource_process.h"
#include "bundle_resource/bundle_resource_manager.h"
#include "bundle_resource_helper.h"
#include "interfaces/hap_verify.h"
#include "installd/installd_service.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace {
const std::string BUNDLE_NAME = "com.example.test";
const std::string PREFIXED_NAME = "+clone-10000+" + BUNDLE_NAME;
const std::string CLONE_APP_NAME = "+clone-1+" + BUNDLE_NAME;  // regular clone (appIndex 1..5), not dual-mode
const std::string MODULE_NAME = "module1";
const std::string DUAL_MODE_DATA_GROUP_ID = "dual-mode-data-group-id";
const std::string DUAL_MODE_DATA_GROUP_UUID = "3105e98a-12ae-4a4f-8ed1-fc32e5f45416";
// Legal data group uid seed encoding: userId(0) * BASE_USER_RANGE + uniqueId(1) + offset(100000)
constexpr int32_t DUAL_MODE_SEED_GROUP_UID =
    Constants::DEFAULT_USERID * Constants::BASE_USER_RANGE + 1 + 100000;
const int32_t TEST_USERID = 100;
// SPM ON: the isAppExist_ flows of these cases run InitToken, whose
// PrepareHapIdentity takes the identity from the mocked AT boundary —
// without the knobs the mock returns uid 0 and InitToken fails fast with
// ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED.
constexpr int32_t TEST_SPM_SESSION_ID = 4242;
constexpr uint64_t TEST_SPM_TOKEN_ID = 101;
// The AT-allocated uid must fall inside TEST_USERID's uid segment.
constexpr int32_t TEST_SPM_UID = TEST_USERID * Constants::BASE_USER_RANGE + 102;
constexpr const char *TEST_DUAL_MODE_PARAM = "persist.bms.test_dual_mode";
constexpr const char *TEST_ISPCMODE_PARAM = "persist.bms.ispcmode";
constexpr const char *TEST_MAINMODE_PARAM = "persist.bms.mainmode";

// Forward declaration of EnsureBmsParam (defined later at :3256): SetUp calls it to
// reset the dual-mode policy key, so it must be visible here. The definition stays
// in its original location (it uses DelayedSingleton<BundleMgrService> which is
// fully declared by the includes above).
std::shared_ptr<BmsParam> EnsureBmsParam();
}  // namespace

class BmsDualModeInstallTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp();
    void TearDown() {}
};

// Reset mode params before each case so cases do not affect each other. Both params set to
// invalid (-1) so IsDualModeDevice() returns false unless a case explicitly sets a valid mode.
void BmsDualModeInstallTest::SetUp()
{
    OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "true");
    OHOS::system::SetParameter(TEST_ISPCMODE_PARAM,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_INVALID));
    OHOS::system::SetParameter(TEST_MAINMODE_PARAM,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_INVALID));
    // Reset the persisted dual-mode policy set per case: IsPolicyVisibleInCurrentMode
    // (the install-time routing and boot classification source) reads it from the
    // BmsParam singleton — a leftover value from a prior case (or a null bmsParam_)
    // would flip the gate and break the policy-shape assertions.
    EnsureBmsParam()->DeleteBmsParam(
        ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY);
    // Feed the mocked AT boundary the identity knobs before every case (some
    // flows call CheckSignAndInitSession too, and the shared session id keeps
    // them on the same session).
    Security::AccessToken::SetSpmCheckHapSignInfoSessionIdForTest(TEST_SPM_SESSION_ID);
    Security::AccessToken::SetSpmPrepareIdentityForTest(TEST_SPM_TOKEN_ID, TEST_SPM_UID);
}

// Drive DualModeHelper mode judgment by setting test-injection system parameters.
// ispcmode: 0=tablet, 1=2in1 (current mode); mainmode: 0=main tablet, 1=main 2in1; -1=invalid (non-dual-mode).
// DualModeHelper reads these directly each call (no cache, no refresh needed).
static void SetDualModeCache(int ispcmode, int mainmode)
{
    OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "true");
    OHOS::system::SetParameter(TEST_ISPCMODE_PARAM, std::to_string(ispcmode));
    OHOS::system::SetParameter(TEST_MAINMODE_PARAM, std::to_string(mainmode));
}

static void EnableSecondaryMode()
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_2IN1, ServiceConstants::DUAL_MODE_VALUE_TABLET);
}

// Primary mode: ispcmode == mainmode (both tablet), so IsSecondaryMode() == false.
static void EnablePrimaryMode()
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_TABLET, ServiceConstants::DUAL_MODE_VALUE_TABLET);
}

// Current-mode policy-set fixtures for the IsPolicyVisibleInCurrentMode-driven paths (the set is
// persisted in the in-memory BmsParam mock). FULL displays every policy type; NO_MAIN_ONLY /
// NO_SUB_ONLY drop exactly one single-mode policy while staying valid (4/6/8 all present).
constexpr const char *FULL_POLICY_SET_CSV = "0,1,2,3,4,5,6,7,8";
constexpr const char *NO_MAIN_ONLY_SET_CSV = "0,2,3,4,5,6,7,8";
constexpr const char *NO_SUB_ONLY_SET_CSV = "0,1,3,4,5,6,7,8";

// Persist the current mode's DualModeDeviceModeDistributionPolicies (lazily installs the BmsParam
// mock, mirroring EnsureBmsParam below — declared later in this file, hence the inline install).
static void SaveCurrentModePolicySet(const std::string &csv)
{
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    if (service->bmsParam_ == nullptr) {
        service->bmsParam_ = std::make_shared<BmsParam>();
    }
    (void)service->bmsParam_->SaveBmsParam(
        ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY, csv);
}

// Drop the persisted policy set: IsPolicyVisibleInCurrentMode then reports "not displayed",
// matching the mode-based classification fallback direction.
static void ClearCurrentModePolicySet()
{
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    if (service->bmsParam_ != nullptr) {
        (void)service->bmsParam_->DeleteBmsParam(
            ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY);
    }
}

// Build a different-package (UNIVERSAL_DIFFERENT_PACKAGE) InnerBundleInfo; mark as dual-mode clone if needed.
static InnerBundleInfo MakeCat7Info(bool isClone)
{
    InnerBundleInfo info;
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    if (isClone) {
        info.SetDualModeCloneApp(true);
    }
    return info;
}

static InnerBundleInfo MakeBundleInfoWithUser(DeviceModeDistributionPolicy policy)
{
    InnerBundleInfo info;
    info.SetDeviceModeDistributionPolicy(policy);
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = TEST_USERID;
    info.AddInnerBundleUserInfo(userInfo);
    return info;
}

// Build an APP-type InnerBundleInfo (bundleName set) so GetBundleResourceInfo returns true without
// a real hap (ConvertToBundleResourceInfo yields one bundle-level ResourceInfo; GetAbilityResourceInfos
// returns empty for an info with no abilities). isClone drives the dual-mode flag carried onto each
// ResourceInfo; type drives the SHARED/SKILL/APP_SERVICE_FWK skip branches; name="" drives
// the GetBundleResourceInfo empty-name failure branch.
static InnerBundleInfo MakeResourceInfo(bool isClone, BundleType type = BundleType::APP,
    const std::string &name = BUNDLE_NAME)
{
    InnerBundleInfo info;
    ApplicationInfo appInfo;
    appInfo.bundleName = name;
    appInfo.bundleType = type;
    info.SetBaseApplicationInfo(appInfo);
    if (isClone) {
        info.SetDualModeCloneApp(true);
    }
    return info;
}

// APP_SERVICE_FWK bundle whose IsHsp() is true (single MODULE_TYPE_SHARED module) — exercises the
// (APP_SERVICE_FWK && IsHsp) skip branch of GetAllResourceInfo.
static InnerBundleInfo MakeHspAppServiceFwkInfo()
{
    InnerBundleInfo info = MakeResourceInfo(false, BundleType::APP_SERVICE_FWK);
    InnerModuleInfo moduleInfo;
    moduleInfo.distro.moduleType = Profile::MODULE_TYPE_SHARED;
    info.innerModuleInfos_["module1"] = moduleInfo;
    return info;
}

// Build a fresh BundleDataMgr, register userId (so HasUserId is true) and install it into the global
// BundleMgrService — which is where the static BundleResourceProcess::GetAllResourceInfo fetches its
// dataMgr. Caller fills bundleInfos_/tempBundleInfos_ on the returned manager.
static std::shared_ptr<BundleDataMgr> InstallTestDataMgr(int32_t userId)
{
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->multiUserIdsSet_.insert(userId);
    service->dataMgr_ = dataMgr;
    return dataMgr;
}

static UninstallBundleInfo MakeUninstallBundleInfo(DeviceModeDistributionPolicy policy,
    int32_t userId = TEST_USERID)
{
    UninstallBundleInfo info;
    info.deviceModeDistributionPolicy = policy;
    info.userInfos[std::to_string(userId)].uid =
        userId * Constants::BASE_USER_RANGE + Constants::BASE_APP_UID;
    info.userInfos[std::to_string(userId)].accessTokenId = 1;
    info.userInfos[std::to_string(userId)].accessTokenIdEx = 1;
    return info;
}

static void DeleteUninstallBundleInfoForTest(const std::shared_ptr<BundleDataMgr> &dataMgr,
    const std::vector<std::string> &bundleNames)
{
    if (dataMgr == nullptr || dataMgr->uninstallDataMgr_ == nullptr) {
        return;
    }
    for (const auto &bundleName : bundleNames) {
        (void)dataMgr->uninstallDataMgr_->DeleteUninstallBundleInfo(bundleName);
    }
}

class PreInstallStorageSpy final : public IPreInstallDataStorage {
public:
    bool SavePreInstallStorageBundleInfo(const PreInstallBundleInfo &) override
    {
        return false;
    }

    bool LoadAllPreInstallBundleInfos(std::vector<PreInstallBundleInfo> &) override
    {
        return false;
    }

    bool DeletePreInstallStorageBundleInfo(const PreInstallBundleInfo &) override
    {
        return false;
    }

    bool LoadPreInstallBundleInfo(const std::string &bundleName, PreInstallBundleInfo &preInstallBundleInfo) override
    {
        queriedBundleNames.emplace_back(bundleName);
        auto it = injectedInfos.find(bundleName);
        if (it == injectedInfos.end()) {
            return false;
        }
        preInstallBundleInfo = it->second;
        return true;
    }

    std::vector<std::string> queriedBundleNames;
    std::unordered_map<std::string, PreInstallBundleInfo> injectedInfos;
};

static std::shared_ptr<PreInstallStorageSpy> InstallPreInstallStorageSpy(const std::shared_ptr<BundleDataMgr> &dataMgr)
{
    auto storageSpy = std::make_shared<PreInstallStorageSpy>();
    dataMgr->preInstallDataStorage_ = storageSpy;
    return storageSpy;
}

// Deterministic IBundleDataStorage stub: deep install flows persist through
// UpdateInnerBundleInfo/GenerateNewUserDataGroupInfos, and a real RDB write is neither needed
// nor reliable in the unit-test sandbox.
class BundleDataStorageSpy final : public IBundleDataStorage {
public:
    bool LoadAllData(std::map<std::string, InnerBundleInfo> &) override
    {
        return false;
    }

    bool SaveStorageBundleInfo(const InnerBundleInfo &) override
    {
        return true;
    }

    ErrCode SaveStorageBundleInfoWithCode(const InnerBundleInfo &) override
    {
        return ERR_OK;
    }

    bool DeleteStorageBundleInfo(const InnerBundleInfo &) override
    {
        return true;
    }
};

// Start the in-process installd service (mock SA wrapper + real host) once for deep install-flow
// tests (CreateBundleUserData reaches real directory operations); it stays up for the remainder
// of the binary. Lazy start keeps earlier cases independent of it.
static void EnsureInstalldService()
{
    static std::shared_ptr<InstalldService> installdService = std::make_shared<InstalldService>();
    if (!installdService->IsServiceReady()) {
        installdService->Start();
    }
}

// ====================== DualModeHelper::GetMainmode ======================

HWTEST_F(BmsDualModeInstallTest, GetMainmode_0100, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_TABLET, ServiceConstants::DUAL_MODE_VALUE_TABLET);
    EXPECT_EQ(DualModeHelper::GetMainmode(), ServiceConstants::DUAL_MODE_VALUE_TABLET);
}

HWTEST_F(BmsDualModeInstallTest, GetMainmode_0200, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_TABLET, ServiceConstants::DUAL_MODE_VALUE_2IN1);
    EXPECT_EQ(DualModeHelper::GetMainmode(), ServiceConstants::DUAL_MODE_VALUE_2IN1);
}

HWTEST_F(BmsDualModeInstallTest, GetMainmode_0300, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_TABLET, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    EXPECT_EQ(DualModeHelper::GetMainmode(), ServiceConstants::DUAL_MODE_VALUE_INVALID);
}

// ====================== DualModeHelper::MapDeviceTypeToMode ======================

HWTEST_F(BmsDualModeInstallTest, MapDeviceTypeToMode_0100, Function | SmallTest | Level0)
{
    EXPECT_EQ(DualModeHelper::MapDeviceTypeToMode("tablet"), ServiceConstants::DUAL_MODE_VALUE_TABLET);
}

HWTEST_F(BmsDualModeInstallTest, MapDeviceTypeToMode_0200, Function | SmallTest | Level0)
{
    EXPECT_EQ(DualModeHelper::MapDeviceTypeToMode("2in1"), ServiceConstants::DUAL_MODE_VALUE_2IN1);
}

HWTEST_F(BmsDualModeInstallTest, MapDeviceTypeToMode_0300, Function | SmallTest | Level0)
{
    EXPECT_EQ(DualModeHelper::MapDeviceTypeToMode("unknown"), ServiceConstants::DUAL_MODE_VALUE_INVALID);
}

HWTEST_F(BmsDualModeInstallTest, MapDeviceTypeToMode_0400, Function | SmallTest | Level0)
{
    EXPECT_EQ(DualModeHelper::MapDeviceTypeToMode(""), ServiceConstants::DUAL_MODE_VALUE_INVALID);
}

// ====================== DualModeHelper::IsDualModeDevice ======================

HWTEST_F(BmsDualModeInstallTest, IsDualModeDevice_0100, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    EXPECT_FALSE(DualModeHelper::IsDualModeDevice());
}

HWTEST_F(BmsDualModeInstallTest, IsDualModeDevice_0200, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_2IN1, ServiceConstants::DUAL_MODE_VALUE_TABLET);
    EXPECT_TRUE(DualModeHelper::IsDualModeDevice());
}

// ====================== DualModeHelper::IsDualModeDevice (production cache) ======================
// These tests verify the production cache path (test_dual_mode not set). In the test environment
// the production params (const.sceneboard.mainmode / persist.sceneboard.ispcmode) are absent,
// so the cached result is false (non-dual-mode device).

// Production cache correctness: IsDualModeDevice() returns false and populates cached values.
HWTEST_F(BmsDualModeInstallTest, IsDualModeDevice_ProductionCache_0100, Function | SmallTest | Level0)
{
    OHOS::system::RemoveParameter(TEST_DUAL_MODE_PARAM);
    EXPECT_FALSE(DualModeHelper::IsDualModeDevice());
    EXPECT_FALSE(DualModeHelper::cachedIsDualMode_);
    EXPECT_EQ(DualModeHelper::cachedMainmode_, ServiceConstants::DUAL_MODE_VALUE_INVALID);
}

// Production cache is used, not re-read: after call_once initializes cachedIsDualMode_ to
// false, directly setting it to true causes IsDualModeDevice() to return true. If the cache
// were broken (re-reading params every call), it would return false despite the tampered value.
HWTEST_F(BmsDualModeInstallTest, IsDualModeDevice_ProductionCache_0200, Function | SmallTest | Level0)
{
    OHOS::system::RemoveParameter(TEST_DUAL_MODE_PARAM);
    DualModeHelper::IsDualModeDevice();
    DualModeHelper::cachedIsDualMode_ = true;
    ScopeGuard cacheGuard([&] { DualModeHelper::cachedIsDualMode_ = false; });
    EXPECT_TRUE(DualModeHelper::IsDualModeDevice());
}

// Test mode bypass: changing params between calls produces different results, proving the
// test mode (persist.bms.test_dual_mode=true) bypasses the cache entirely.
HWTEST_F(BmsDualModeInstallTest, IsDualModeDevice_TestModeBypass_0100, Function | SmallTest | Level0)
{
    SetDualModeCache(
        ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    EXPECT_FALSE(DualModeHelper::IsDualModeDevice());
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_2IN1, ServiceConstants::DUAL_MODE_VALUE_TABLET);
    EXPECT_TRUE(DualModeHelper::IsDualModeDevice());
    SetDualModeCache(
        ServiceConstants::DUAL_MODE_VALUE_TABLET, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    EXPECT_FALSE(DualModeHelper::IsDualModeDevice());
}

// ====================== DualModeHelper::GetMainmode (production cache) ======================

// Production cache: GetMainmode() returns cached INVALID when const param is absent.
HWTEST_F(BmsDualModeInstallTest, GetMainmode_ProductionCache_0100, Function | SmallTest | Level0)
{
    OHOS::system::RemoveParameter(TEST_DUAL_MODE_PARAM);
    EXPECT_EQ(DualModeHelper::GetMainmode(), ServiceConstants::DUAL_MODE_VALUE_INVALID);
}

// ====================== DualModeHelper::IsSecondaryMode (production cache) ======================

// Production cache: IsSecondaryMode() returns false on non-dual-mode device without reading
// ispcmode (cachedIsDualMode_ false -> early return, zero IPC).
HWTEST_F(BmsDualModeInstallTest, IsSecondaryMode_ProductionCache_0100, Function | SmallTest | Level0)
{
    OHOS::system::RemoveParameter(TEST_DUAL_MODE_PARAM);
    EXPECT_FALSE(DualModeHelper::IsSecondaryMode());
}

// ====================== DualModeHelper::IsSecondaryMode ======================

HWTEST_F(BmsDualModeInstallTest, IsSecondaryMode_0100, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_TABLET);
    EXPECT_FALSE(DualModeHelper::IsSecondaryMode());
}

HWTEST_F(BmsDualModeInstallTest, IsSecondaryMode_0200, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_2IN1, ServiceConstants::DUAL_MODE_VALUE_TABLET);
    EXPECT_TRUE(DualModeHelper::IsSecondaryMode());
}

HWTEST_F(BmsDualModeInstallTest, IsSecondaryMode_0300, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_TABLET, ServiceConstants::DUAL_MODE_VALUE_2IN1);
    EXPECT_TRUE(DualModeHelper::IsSecondaryMode());
}

HWTEST_F(BmsDualModeInstallTest, IsSecondaryMode_0400, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_2IN1, ServiceConstants::DUAL_MODE_VALUE_2IN1);
    EXPECT_FALSE(DualModeHelper::IsSecondaryMode());
}

HWTEST_F(BmsDualModeInstallTest, IsSecondaryMode_0500, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_TABLET, ServiceConstants::DUAL_MODE_VALUE_TABLET);
    EXPECT_FALSE(DualModeHelper::IsSecondaryMode());
}

HWTEST_F(BmsDualModeInstallTest, IsSecondaryMode_0600, Function | SmallTest | Level0)
{
    // ispcmode=2 is illegal (not in {0,1}) -> treated as invalid -> non-dual-mode (AC-33 value check)
    SetDualModeCache(2, ServiceConstants::DUAL_MODE_VALUE_TABLET);
    EXPECT_FALSE(DualModeHelper::IsSecondaryMode());
}

// ====================== DualModeHelper::IsDiffPackageCategory ======================

HWTEST_F(BmsDualModeInstallTest, IsDiffPackageCategory_0100, Function | SmallTest | Level0)
{
    EXPECT_TRUE(DualModeHelper::IsDiffPackageCategory(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
}

HWTEST_F(BmsDualModeInstallTest, IsDiffPackageCategory_0200, Function | SmallTest | Level0)
{
    // New enum values are mutually exclusive (no bitwise-or). All three *_DIFFERENT_PACKAGE
    // values are different-package categories.
    EXPECT_TRUE(DualModeHelper::IsDiffPackageCategory(
        DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_DIFFERENT_PACKAGE));
    EXPECT_TRUE(DualModeHelper::IsDiffPackageCategory(
        DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE));
}

HWTEST_F(BmsDualModeInstallTest, IsDiffPackageCategory_0300, Function | SmallTest | Level0)
{
    EXPECT_FALSE(DualModeHelper::IsDiffPackageCategory(DeviceModeDistributionPolicy::UNSPECIFIED));
}

HWTEST_F(BmsDualModeInstallTest, IsDiffPackageCategory_0400, Function | SmallTest | Level0)
{
    EXPECT_FALSE(DualModeHelper::IsDiffPackageCategory(DeviceModeDistributionPolicy::MAIN_ONLY));
}

// ====================== DualModeHelper::IsSingleModePolicy ======================

HWTEST_F(BmsDualModeInstallTest, IsSingleModePolicy_0100, Function | SmallTest | Level0)
{
    // Single-mode policies: the app belongs to exactly one device mode (MAIN_ONLY/SUB_ONLY).
    EXPECT_TRUE(DualModeHelper::IsSingleModePolicy(DeviceModeDistributionPolicy::MAIN_ONLY));
    EXPECT_TRUE(DualModeHelper::IsSingleModePolicy(DeviceModeDistributionPolicy::SUB_ONLY));
}

// ====================== DualModeHelper::IsPolicyVisibleInCurrentMode ======================
// The single source of the set-driven visibility rule: the persisted current-mode policy set
// decides per single-mode policy whether the type is displayed; every other input (non-dual-mode
// device, non-single-mode policy, missing/corrupted set, null BmsParam) reports not displayed.

HWTEST_F(BmsDualModeInstallTest, IsPolicyVisibleInCurrentMode_SetMember_0100, Function | SmallTest | Level0)
{
    // Full set displays both single-mode types.
    EnableSecondaryMode();
    SaveCurrentModePolicySet(FULL_POLICY_SET_CSV);
    EXPECT_TRUE(DualModeHelper::IsPolicyVisibleInCurrentMode(DeviceModeDistributionPolicy::MAIN_ONLY));
    EXPECT_TRUE(DualModeHelper::IsPolicyVisibleInCurrentMode(DeviceModeDistributionPolicy::SUB_ONLY));
    ClearCurrentModePolicySet();
}

HWTEST_F(BmsDualModeInstallTest, IsPolicyVisibleInCurrentMode_SetDropsPolicy_0200, Function | SmallTest | Level0)
{
    // Set without 1: MAIN_ONLY hidden, SUB_ONLY still displayed.
    EnableSecondaryMode();
    SaveCurrentModePolicySet(NO_MAIN_ONLY_SET_CSV);
    EXPECT_FALSE(DualModeHelper::IsPolicyVisibleInCurrentMode(DeviceModeDistributionPolicy::MAIN_ONLY));
    EXPECT_TRUE(DualModeHelper::IsPolicyVisibleInCurrentMode(DeviceModeDistributionPolicy::SUB_ONLY));
    ClearCurrentModePolicySet();
}

HWTEST_F(BmsDualModeInstallTest, IsPolicyVisibleInCurrentMode_SetAbsent_0300, Function | SmallTest | Level0)
{
    // No persisted set: not displayed (fallback direction of the classification).
    EnableSecondaryMode();
    ClearCurrentModePolicySet();
    EXPECT_FALSE(DualModeHelper::IsPolicyVisibleInCurrentMode(DeviceModeDistributionPolicy::MAIN_ONLY));
}

HWTEST_F(BmsDualModeInstallTest, IsPolicyVisibleInCurrentMode_SetInvalid_0400, Function | SmallTest | Level0)
{
    // Corrupted set (non-numeric token): ParsePersistedPolicies rejects -> not displayed.
    EnableSecondaryMode();
    SaveCurrentModePolicySet("abc");
    EXPECT_FALSE(DualModeHelper::IsPolicyVisibleInCurrentMode(DeviceModeDistributionPolicy::MAIN_ONLY));
    ClearCurrentModePolicySet();
}

HWTEST_F(BmsDualModeInstallTest, IsPolicyVisibleInCurrentMode_NonDualModeDevice_0500, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    EXPECT_FALSE(DualModeHelper::IsPolicyVisibleInCurrentMode(DeviceModeDistributionPolicy::MAIN_ONLY));
}

HWTEST_F(BmsDualModeInstallTest, IsPolicyVisibleInCurrentMode_NonSingleModePolicy_0600,
    Function | SmallTest | Level0)
{
    // Non-single-mode policies are out of scope for the set rule: not displayed.
    EnableSecondaryMode();
    SaveCurrentModePolicySet(FULL_POLICY_SET_CSV);
    EXPECT_FALSE(DualModeHelper::IsPolicyVisibleInCurrentMode(DeviceModeDistributionPolicy::UNSPECIFIED));
    EXPECT_FALSE(DualModeHelper::IsPolicyVisibleInCurrentMode(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
    EXPECT_FALSE(DualModeHelper::IsPolicyVisibleInCurrentMode(
        DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE));
    ClearCurrentModePolicySet();
}

HWTEST_F(BmsDualModeInstallTest, IsPolicyVisibleInCurrentMode_NullBmsParam_0700, Function | SmallTest | Level0)
{
    // bmsParam null (service not Init()ed): defensive false; restored afterwards.
    EnableSecondaryMode();
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto saved = service->bmsParam_;
    service->bmsParam_ = nullptr;
    EXPECT_FALSE(DualModeHelper::IsPolicyVisibleInCurrentMode(DeviceModeDistributionPolicy::MAIN_ONLY));
    service->bmsParam_ = saved;
}

HWTEST_F(BmsDualModeInstallTest, IsSingleModePolicy_0200, Function | SmallTest | Level0)
{
    // Every non-single-mode policy is rejected: unspecified, universal/compatible identical
    // package and all different-package categories.
    EXPECT_FALSE(DualModeHelper::IsSingleModePolicy(DeviceModeDistributionPolicy::UNSPECIFIED));
    EXPECT_FALSE(DualModeHelper::IsSingleModePolicy(
        DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE));
    EXPECT_FALSE(DualModeHelper::IsSingleModePolicy(
        DeviceModeDistributionPolicy::FULL_COMPATIBLE_IDENTICAL_PACKAGE));
    EXPECT_FALSE(DualModeHelper::IsSingleModePolicy(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
    EXPECT_FALSE(DualModeHelper::IsSingleModePolicy(
        DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE));
}

// ====================== DualModeHelper::NeedDualModeHandle ======================

HWTEST_F(BmsDualModeInstallTest, NeedDualModeHandle_0100, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    EXPECT_TRUE(DualModeHelper::NeedDualModeHandle(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
}

HWTEST_F(BmsDualModeInstallTest, NeedDualModeHandle_0200, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    EXPECT_FALSE(DualModeHelper::NeedDualModeHandle(DeviceModeDistributionPolicy::MAIN_ONLY));
}

HWTEST_F(BmsDualModeInstallTest, NeedDualModeHandle_0300, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    EXPECT_FALSE(DualModeHelper::NeedDualModeHandle(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
}

HWTEST_F(BmsDualModeInstallTest, NeedDualModeHandle_0400, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    EXPECT_FALSE(DualModeHelper::NeedDualModeHandle(DeviceModeDistributionPolicy::UNSPECIFIED));
}

// ====================== DualModeHelper::GetDualModeBundleName ======================

HWTEST_F(BmsDualModeInstallTest, GetDualModeBundleName_0100, Function | SmallTest | Level0)
{
    std::string cloneName = DualModeHelper::GetDualModeBundleName(BUNDLE_NAME);
    std::string expectedPrefix = std::string(ServiceConstants::CLONE_PREFIX) +
        std::to_string(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) + "+";
    EXPECT_EQ(cloneName.find(expectedPrefix), 0u);
    EXPECT_NE(cloneName.find(BUNDLE_NAME), std::string::npos);
}

// ====================== DualModeHelper::ParseDualModeBundleName ======================

HWTEST_F(BmsDualModeInstallTest, ParseDualModeBundleName_0100, Function | SmallTest | Level0)
{
    std::string cloneName = DualModeHelper::GetDualModeBundleName(BUNDLE_NAME);
    std::string origin;
    EXPECT_TRUE(DualModeHelper::ParseDualModeBundleName(cloneName, origin));
    EXPECT_EQ(origin, BUNDLE_NAME);
}

HWTEST_F(BmsDualModeInstallTest, ParseDualModeBundleName_0200, Function | SmallTest | Level0)
{
    std::string origin;
    EXPECT_FALSE(DualModeHelper::ParseDualModeBundleName(CLONE_APP_NAME, origin));
}

HWTEST_F(BmsDualModeInstallTest, ParseDualModeBundleName_0300, Function | SmallTest | Level0)
{
    std::string origin;
    EXPECT_FALSE(DualModeHelper::ParseDualModeBundleName(BUNDLE_NAME, origin));
}

// ====================== DualModeHelper::GetOriginalBundleName ======================

HWTEST_F(BmsDualModeInstallTest, GetOriginalBundleName_0100, Function | SmallTest | Level0)
{
    // dual-mode clone name: parsed back to the original bundle name
    std::string cloneName = DualModeHelper::GetDualModeBundleName(BUNDLE_NAME);
    EXPECT_EQ(DualModeHelper::GetOriginalBundleName(cloneName), BUNDLE_NAME);
}

HWTEST_F(BmsDualModeInstallTest, GetOriginalBundleName_0200, Function | SmallTest | Level0)
{
    // plain bundle name: no dual-mode prefix, returned unchanged
    EXPECT_EQ(DualModeHelper::GetOriginalBundleName(BUNDLE_NAME), BUNDLE_NAME);
}

HWTEST_F(BmsDualModeInstallTest, GetOriginalBundleName_0300, Function | SmallTest | Level0)
{
    // regular clone name (appIndex 1..5): not a dual-mode name, returned unchanged
    EXPECT_EQ(DualModeHelper::GetOriginalBundleName(CLONE_APP_NAME), CLONE_APP_NAME);
}

HWTEST_F(BmsDualModeInstallTest, GetOriginalBundleName_0400, Function | SmallTest | Level0)
{
    // malformed dual-mode name without the trailing bundle name part: returned unchanged
    std::string malformed = std::string(ServiceConstants::CLONE_PREFIX) +
        std::to_string(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(DualModeHelper::GetOriginalBundleName(malformed), malformed);
}

HWTEST_F(BmsDualModeInstallTest, GetOriginalBundleName_0500, Function | SmallTest | Level0)
{
    // empty name: returned unchanged
    EXPECT_EQ(DualModeHelper::GetOriginalBundleName(""), "");
}

// ====================== DualModeHelper::IsDualModeCloneKey ======================

HWTEST_F(BmsDualModeInstallTest, IsDualModeCloneKey_0100, Function | SmallTest | Level0)
{
    EXPECT_TRUE(DualModeHelper::IsDualModeCloneKey(DualModeHelper::GetDualModeBundleName(BUNDLE_NAME)));
}

HWTEST_F(BmsDualModeInstallTest, IsDualModeCloneKey_0200, Function | SmallTest | Level0)
{
    EXPECT_FALSE(DualModeHelper::IsDualModeCloneKey(CLONE_APP_NAME));
}

HWTEST_F(BmsDualModeInstallTest, IsDualModeCloneKey_0300, Function | SmallTest | Level0)
{
    EXPECT_FALSE(DualModeHelper::IsDualModeCloneKey(BUNDLE_NAME));
}

HWTEST_F(BmsDualModeInstallTest, IsDualModeCloneKey_0400, Function | SmallTest | Level0)
{
    EXPECT_FALSE(DualModeHelper::IsDualModeCloneKey(""));
}

// ====================== PreInstallBundleInfo dual-mode fields ======================

HWTEST_F(BmsDualModeInstallTest, PreInstallBundleInfo_DualModeCloneApp_0100, Function | SmallTest | Level0)
{
    PreInstallBundleInfo info;
    EXPECT_FALSE(info.IsDualModeCloneApp());
    info.SetIsDualModeCloneApp(true);
    EXPECT_TRUE(info.IsDualModeCloneApp());
    info.SetIsDualModeCloneApp(false);
    EXPECT_FALSE(info.IsDualModeCloneApp());
}

HWTEST_F(BmsDualModeInstallTest, PreInstallBundleInfo_DistributionPolicy_0200, Function | SmallTest | Level0)
{
    PreInstallBundleInfo info;
    EXPECT_EQ(info.GetDeviceModeDistributionPolicy(), DeviceModeDistributionPolicy::UNSPECIFIED);
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    EXPECT_EQ(info.GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_EQ(info.GetDeviceModeDistributionPolicy(), DeviceModeDistributionPolicy::MAIN_ONLY);
}

// ====================== BaseBundleInstaller::GetEffectiveBundleName ======================

HWTEST_F(BmsDualModeInstallTest, GetEffectiveBundleName_0100, Function | SmallTest | Level0)
{
    // no-arg, dualModeBundleName_ empty -> returns bundleName_
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.dualModeBundleName_.clear();
    EXPECT_EQ(installer.GetEffectiveBundleName(), BUNDLE_NAME);
}

HWTEST_F(BmsDualModeInstallTest, GetEffectiveBundleName_0200, Function | SmallTest | Level0)
{
    // no-arg, dualModeBundleName_ non-empty -> returns dualModeBundleName_
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.dualModeBundleName_ = PREFIXED_NAME;
    EXPECT_EQ(installer.GetEffectiveBundleName(), PREFIXED_NAME);
}

HWTEST_F(BmsDualModeInstallTest, GetEffectiveBundleName_0300, Function | SmallTest | Level0)
{
    // InnerBundleInfo overload, dualModeBundleName_ empty + non-clone -> returns original name
    BaseBundleInstaller installer;
    installer.dualModeBundleName_.clear();
    InnerBundleInfo info;
    EXPECT_EQ(installer.GetEffectiveBundleName(info), info.GetBundleName());
}

HWTEST_F(BmsDualModeInstallTest, GetEffectiveBundleName_0400, Function | SmallTest | Level0)
{
    // InnerBundleInfo overload, dualModeBundleName_ non-empty -> returns dualModeBundleName_ (ignores info)
    BaseBundleInstaller installer;
    installer.dualModeBundleName_ = PREFIXED_NAME;
    InnerBundleInfo info;
    EXPECT_EQ(installer.GetEffectiveBundleName(info), PREFIXED_NAME);
}

HWTEST_F(BmsDualModeInstallTest, GetEffectiveBundleName_0500, Function | SmallTest | Level0)
{
    // InnerBundleInfo overload, dualModeBundleName_ empty + clone app -> returns prefixed name.
    // This is the cross-flow (uninstall/recover) path where dualModeBundleName_ is unset on a fresh
    // installer instance; the persisted IsDualModeCloneApp flag must still resolve to the isolated
    // name instead of the original.
    BaseBundleInstaller installer;
    installer.dualModeBundleName_.clear();
    InnerBundleInfo info = MakeCat7Info(true);  // UNIVERSAL_DIFFERENT_PACKAGE + IsDualModeCloneApp=true
    EXPECT_EQ(installer.GetEffectiveBundleName(info), DualModeHelper::GetDualModeBundleName(info.GetBundleName()));
    EXPECT_NE(installer.GetEffectiveBundleName(info), info.GetBundleName());
}

// ====================== BaseBundleInstaller::InitDualModeBundleName ======================

HWTEST_F(BmsDualModeInstallTest, InitDualModeBundleName_0100, Function | SmallTest | Level0)
{
    // secondary mode + different-package -> set prefixed name
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    installer.InitDualModeBundleName(installParam);
    EXPECT_EQ(installer.dualModeBundleName_, DualModeHelper::GetDualModeBundleName(BUNDLE_NAME));
    EXPECT_NE(installer.dualModeBundleName_.find("10000"), std::string::npos);
}

HWTEST_F(BmsDualModeInstallTest, InitDualModeBundleName_0200, Function | SmallTest | Level0)
{
    // primary mode + different-package -> clear
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.dualModeBundleName_ = "stale";
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    installer.InitDualModeBundleName(installParam);
    EXPECT_TRUE(installer.dualModeBundleName_.empty());
}

HWTEST_F(BmsDualModeInstallTest, InitDualModeBundleName_0300, Function | SmallTest | Level0)
{
    // secondary mode + non-different-package -> clear
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.dualModeBundleName_ = "stale";
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;
    installer.InitDualModeBundleName(installParam);
    EXPECT_TRUE(installer.dualModeBundleName_.empty());
}

HWTEST_F(BmsDualModeInstallTest, InitDualModeBundleName_ForceCloneInstall_0400, Function | SmallTest | Level0)
{
    // forceDualModeCloneInstall sets role to SECONDARY even in primary mode (OTA retry),
    // so ShouldUseDualModeCloneName returns true and the clone name is used.
    EnablePrimaryMode();
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    InstallParam installParam;
    installParam.forceDualModeCloneInstall = true;
    installer.InitDualModeBundleName(installParam);
    EXPECT_EQ(installer.dualModeInstallRole_, DualModeInstallRole::SECONDARY);
    EXPECT_EQ(installer.dualModeBundleName_, DualModeHelper::GetDualModeBundleName(BUNDLE_NAME));
}

HWTEST_F(BmsDualModeInstallTest, InitDualModeBundleNameByInfo_0100, Function | SmallTest | Level0)
{
    // Uninstall must derive the physical identity from the persisted clone flag instead of current mode.
    BaseBundleInstaller installer;
    InnerBundleInfo secondaryInfo = MakeResourceInfo(true);
    secondaryInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    installer.InitDualModeBundleName(secondaryInfo);
    EXPECT_EQ(installer.GetEffectiveBundleName(), DualModeHelper::GetDualModeBundleName(secondaryInfo.GetBundleName()));

    InnerBundleInfo primaryInfo = MakeResourceInfo(false);
    installer.InitDualModeBundleName(primaryInfo);
    EXPECT_TRUE(installer.dualModeBundleName_.empty());
    EXPECT_EQ(installer.GetEffectiveBundleName(), primaryInfo.GetBundleName());
}

HWTEST_F(BmsDualModeInstallTest, DualModeUninstallEventFields_0100, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    ASSERT_TRUE(OHOS::system::SetParameter(ServiceConstants::DUAL_MODE_ISPCMODE_PARAM_KEY,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_2IN1)));

    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo = MakeResourceInfo(true);
    oldInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    oldInfo.SetAppSandboxPolicy(AppSandboxPolicy::ISOLATED_SANDBOX);
    oldInfo.SetAppIndex(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    installer.SaveDualModeUninstallEventFields(oldInfo);

    NotifyBundleEvents uninstallEvent;
    installer.FillDualModeUninstallEventFields(uninstallEvent);
    EXPECT_EQ(uninstallEvent.deviceModeDistributionPolicy,
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    EXPECT_EQ(uninstallEvent.currentMode, ServiceConstants::DUAL_MODE_VALUE_2IN1);
    EXPECT_EQ(uninstallEvent.appSandboxPolicy, AppSandboxPolicy::ISOLATED_SANDBOX);
    EXPECT_EQ(uninstallEvent.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    OHOS::system::RemoveParameter(ServiceConstants::DUAL_MODE_ISPCMODE_PARAM_KEY);
}

HWTEST_F(BmsDualModeInstallTest, DualModeUninstallEventFields_0200, Function | SmallTest | Level0)
{
    // A non-dual-mode device must not overwrite event fields which are populated by the common path.
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo = MakeResourceInfo(true);
    oldInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    oldInfo.SetAppSandboxPolicy(AppSandboxPolicy::ISOLATED_SANDBOX);
    oldInfo.SetAppIndex(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    installer.SaveDualModeUninstallEventFields(oldInfo);
    NotifyBundleEvents uninstallEvent;
    uninstallEvent.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::SUB_ONLY;
    uninstallEvent.currentMode = 99;
    uninstallEvent.appSandboxPolicy = AppSandboxPolicy::ISOLATED_SANDBOX;

    installer.FillDualModeUninstallEventFields(uninstallEvent);

    EXPECT_EQ(uninstallEvent.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::SUB_ONLY);
    EXPECT_EQ(uninstallEvent.currentMode, 99);
    EXPECT_EQ(uninstallEvent.appSandboxPolicy, AppSandboxPolicy::ISOLATED_SANDBOX);
    EXPECT_EQ(uninstallEvent.appIndex, Constants::DEFAULT_APP_INDEX);
}

HWTEST_F(BmsDualModeInstallTest, DualModeUninstallEventFields_0300, Function | SmallTest | Level0)
{
    // A same-package app in the primary mode reports the current mode and shared-sandbox policy.
    EnablePrimaryMode();
    ASSERT_TRUE(OHOS::system::SetParameter(ServiceConstants::DUAL_MODE_ISPCMODE_PARAM_KEY,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_TABLET)));

    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo = MakeResourceInfo(false);
    oldInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    oldInfo.SetAppSandboxPolicy(AppSandboxPolicy::SHARED_SANDBOX);
    installer.SaveDualModeUninstallEventFields(oldInfo);
    NotifyBundleEvents uninstallEvent;
    installer.FillDualModeUninstallEventFields(uninstallEvent);

    EXPECT_EQ(uninstallEvent.deviceModeDistributionPolicy,
        DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    EXPECT_EQ(uninstallEvent.currentMode, ServiceConstants::DUAL_MODE_VALUE_TABLET);
    EXPECT_EQ(uninstallEvent.appSandboxPolicy, AppSandboxPolicy::SHARED_SANDBOX);
    EXPECT_EQ(uninstallEvent.appIndex, Constants::DEFAULT_APP_INDEX);
    OHOS::system::RemoveParameter(ServiceConstants::DUAL_MODE_ISPCMODE_PARAM_KEY);
}

HWTEST_F(BmsDualModeInstallTest, DualModeUninstallEventFields_SecondarySharedApp_0400,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    InnerBundleInfo secondaryInfo = MakeResourceInfo(true);
    secondaryInfo.SetAppIndex(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    installer.SaveDualModeUninstallEventFields(secondaryInfo);

    // Reusing the installer for a shared-package app must replace the previous secondary app index.
    InnerBundleInfo sharedInfo = MakeResourceInfo(false);
    sharedInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    installer.SaveDualModeUninstallEventFields(sharedInfo);
    NotifyBundleEvents uninstallEvent;
    installer.FillDualModeUninstallEventFields(uninstallEvent);
    EXPECT_EQ(uninstallEvent.appIndex, Constants::DEFAULT_APP_INDEX);
}

HWTEST_F(BmsDualModeInstallTest, DualModeUninstallEventFields_ResetAppIndex_0500,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.needSendEvent = false;
    installParam.isKeepData = true;

    // Both entry points must reset the snapshot even when no installed record can be loaded.
    installer.uninstallAppIndex_ = ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
    EXPECT_EQ(installer.UninstallBundle(Constants::EMPTY_STRING, installParam),
        ERR_APPEXECFWK_UNINSTALL_INVALID_NAME);
    NotifyBundleEvents bundleEvent;
    installer.FillDualModeUninstallEventFields(bundleEvent);
    EXPECT_EQ(bundleEvent.appIndex, Constants::DEFAULT_APP_INDEX);

    installer.uninstallAppIndex_ = ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
    EXPECT_EQ(installer.UninstallBundle(Constants::EMPTY_STRING, MODULE_NAME, installParam),
        ERR_APPEXECFWK_UNINSTALL_INVALID_NAME);
    NotifyBundleEvents moduleEvent;
    installer.FillDualModeUninstallEventFields(moduleEvent);
    EXPECT_EQ(moduleEvent.appIndex, Constants::DEFAULT_APP_INDEX);
}

HWTEST_F(BmsDualModeInstallTest, DualModeFullUninstallDefaultParamEvent_0100, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    ASSERT_TRUE(OHOS::system::SetParameter(ServiceConstants::DUAL_MODE_ISPCMODE_PARAM_KEY,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_2IN1)));
    ScopeGuard parameterGuard([] {
        OHOS::system::RemoveParameter(ServiceConstants::DUAL_MODE_ISPCMODE_PARAM_KEY);
    });
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto savedDataMgr = service->dataMgr_;
    ScopeGuard dataMgrGuard([service, savedDataMgr] { service->dataMgr_ = savedDataMgr; });
    auto dataMgr = InstallTestDataMgr(Constants::UNSPECIFIED_USERID);
    InnerBundleInfo oldInfo = MakeResourceInfo(true);
    oldInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    oldInfo.SetAppSandboxPolicy(AppSandboxPolicy::ISOLATED_SANDBOX);
    oldInfo.SetAppIndex(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    dataMgr->bundleInfos_[BUNDLE_NAME] = oldInfo;

    BaseBundleInstaller installer;
    InstallParam installParam;
    ASSERT_EQ(installParam.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNSPECIFIED);
    ASSERT_EQ(installParam.userId, Constants::UNSPECIFIED_USERID);
    int32_t uid = Constants::INVALID_UID;
    EXPECT_EQ(installer.ProcessBundleUninstall(BUNDLE_NAME, installParam, uid),
        ERR_APPEXECFWK_USER_NOT_INSTALL_HAP);

    // Event assembly must use the snapshot even after the application record is removed.
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    NotifyBundleEvents uninstallEvent;
    uninstallEvent.type = NotifyType::UNINSTALL_BUNDLE;
    installer.FillDualModeUninstallEventFields(uninstallEvent);
    EXPECT_EQ(uninstallEvent.deviceModeDistributionPolicy,
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    EXPECT_EQ(uninstallEvent.currentMode, ServiceConstants::DUAL_MODE_VALUE_2IN1);
    EXPECT_EQ(uninstallEvent.appSandboxPolicy, AppSandboxPolicy::ISOLATED_SANDBOX);
    EXPECT_EQ(uninstallEvent.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    BundleCommonEventMgr eventMgr;
    OHOS::AAFwk::Want want;
    eventMgr.SetNotifyWant(want, uninstallEvent);
    EXPECT_EQ(want.GetIntParam(Constants::APP_INDEX, Constants::DEFAULT_APP_INDEX),
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeInstallTest, DualModeModuleUninstallDefaultParamEvent_0100, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    ASSERT_TRUE(OHOS::system::SetParameter(ServiceConstants::DUAL_MODE_ISPCMODE_PARAM_KEY,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_2IN1)));
    ScopeGuard parameterGuard([] {
        OHOS::system::RemoveParameter(ServiceConstants::DUAL_MODE_ISPCMODE_PARAM_KEY);
    });
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto savedDataMgr = service->dataMgr_;
    ScopeGuard dataMgrGuard([service, savedDataMgr] { service->dataMgr_ = savedDataMgr; });
    auto dataMgr = InstallTestDataMgr(Constants::UNSPECIFIED_USERID);
    InnerBundleInfo oldInfo = MakeResourceInfo(true);
    oldInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    oldInfo.SetAppSandboxPolicy(AppSandboxPolicy::ISOLATED_SANDBOX);
    oldInfo.SetAppIndex(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    dataMgr->bundleInfos_[BUNDLE_NAME] = oldInfo;

    BaseBundleInstaller installer;
    InstallParam installParam;
    ASSERT_EQ(installParam.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNSPECIFIED);
    ASSERT_EQ(installParam.userId, Constants::UNSPECIFIED_USERID);
    int32_t uid = Constants::INVALID_UID;
    EXPECT_EQ(installer.ProcessBundleUninstall(BUNDLE_NAME, "entry", installParam, uid),
        ERR_APPEXECFWK_USER_NOT_INSTALL_HAP);

    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
    NotifyBundleEvents uninstallEvent;
    uninstallEvent.type = NotifyType::UNINSTALL_MODULE;
    installer.FillDualModeUninstallEventFields(uninstallEvent);
    EXPECT_EQ(uninstallEvent.deviceModeDistributionPolicy,
        DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    EXPECT_EQ(uninstallEvent.currentMode, ServiceConstants::DUAL_MODE_VALUE_2IN1);
    EXPECT_EQ(uninstallEvent.appSandboxPolicy, AppSandboxPolicy::ISOLATED_SANDBOX);
    EXPECT_EQ(uninstallEvent.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    BundleCommonEventMgr eventMgr;
    OHOS::AAFwk::Want want;
    eventMgr.SetNotifyWant(want, uninstallEvent);
    EXPECT_EQ(want.GetIntParam(Constants::APP_INDEX, Constants::DEFAULT_APP_INDEX),
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

// ====================== BaseBundleInstaller::GetEffectiveDualModePolicy ======================

HWTEST_F(BmsDualModeInstallTest, GetEffectiveDualModePolicy_CallerSetWins_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.resolvedDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::MAIN_ONLY;
    InstallParam installParam;
    installParam.isPreInstallApp = true;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    EXPECT_EQ(installer.GetEffectiveDualModePolicy(installParam),
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
}

HWTEST_F(BmsDualModeInstallTest, GetEffectiveDualModePolicy_PreInstallFallback_0200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.resolvedDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::SUB_ONLY;
    InstallParam installParam;
    installParam.isPreInstallApp = true;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNSPECIFIED;
    EXPECT_EQ(installer.GetEffectiveDualModePolicy(installParam), DeviceModeDistributionPolicy::SUB_ONLY);
}

HWTEST_F(BmsDualModeInstallTest, GetEffectiveDualModePolicy_NonPreInstallUsesCaller_0300, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.resolvedDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::MAIN_ONLY;
    InstallParam installParam;
    installParam.isPreInstallApp = false;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNSPECIFIED;
    EXPECT_EQ(installer.GetEffectiveDualModePolicy(installParam), DeviceModeDistributionPolicy::UNSPECIFIED);
}

// ====================== BaseBundleInstaller::ShouldUseDualModeCloneName ======================

HWTEST_F(BmsDualModeInstallTest, ShouldUseDualModeCloneName_NonDualMode_0100, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    BaseBundleInstaller installer;
    InstallParam installParam;
    EXPECT_FALSE(installer.ShouldUseDualModeCloneName(installParam));
}

HWTEST_F(BmsDualModeInstallTest, ShouldUseDualModeCloneName_SecondaryRole_0200, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::SECONDARY;
    InstallParam installParam;
    EXPECT_TRUE(installer.ShouldUseDualModeCloneName(installParam));
}

HWTEST_F(BmsDualModeInstallTest, ShouldUseDualModeCloneName_PrimaryRole_0300, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::PRIMARY;
    InstallParam installParam;
    EXPECT_FALSE(installer.ShouldUseDualModeCloneName(installParam));
}

HWTEST_F(BmsDualModeInstallTest, ShouldUseDualModeCloneName_PreInstallNoneFollowsMode_0400,
    Function | SmallTest | Level0)
{
    // role=NONE: preinstall apps follow NeedDualModeHandle like normal installs since the
    // isPreInstallApp early-return was removed (OTA sub-mode install fix): secondary mode +
    // caller-set different-package policy (caller wins for preinstall) -> clone name.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::NONE;
    InstallParam installParam;
    installParam.isPreInstallApp = true;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    EXPECT_TRUE(installer.ShouldUseDualModeCloneName(installParam));
}

HWTEST_F(BmsDualModeInstallTest, ShouldUseDualModeCloneName_NoneNormalInstallFollowsMode_0500,
    Function | SmallTest | Level0)
{
    // role=NONE, non-preinstall: NeedDualModeHandle (secondary + different-package -> clone name).
    // For non-preinstall, GetEffectiveDualModePolicy returns the caller-set policy, so set it to a
    // different-package category to drive NeedDualModeHandle true in secondary mode.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::NONE;
    InstallParam installParam;
    installParam.isPreInstallApp = false;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    EXPECT_TRUE(installer.ShouldUseDualModeCloneName(installParam));
}

HWTEST_F(BmsDualModeInstallTest, ShouldUseDualModeCloneName_PreInstallNoneSingleModeKeepsOriginal_0600,
    Function | SmallTest | Level0)
{
    // role=NONE + preinstall + non-different-package policy: NeedDualModeHandle stays false even in
    // secondary mode, so the preset app keeps the original name.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::NONE;
    InstallParam installParam;
    installParam.isPreInstallApp = true;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;
    EXPECT_FALSE(installer.ShouldUseDualModeCloneName(installParam));
}

HWTEST_F(BmsDualModeInstallTest, ShouldUseDualModeCloneName_PreInstallNoneUnspecifiedPolicyResolves_0700,
    Function | SmallTest | Level0)
{
    // role=NONE + preinstall + UNSPECIFIED param policy: GetEffectiveDualModePolicy falls back to the
    // resolved preinstall policy, which drives NeedDualModeHandle.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::NONE;
    installer.resolvedDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    InstallParam installParam;
    installParam.isPreInstallApp = true;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNSPECIFIED;
    EXPECT_TRUE(installer.ShouldUseDualModeCloneName(installParam));
}

// ====================== BaseBundleInstaller::IsCrossModeInstall ======================

HWTEST_F(BmsDualModeInstallTest, IsCrossModeInstall_NonDualMode_0100, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    BaseBundleInstaller installer;
    EXPECT_FALSE(installer.IsCrossModeInstall());
}

HWTEST_F(BmsDualModeInstallTest, IsCrossModeInstall_SecondaryRoleInSecondary_0200, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::SECONDARY;
    EXPECT_FALSE(installer.IsCrossModeInstall());
}

HWTEST_F(BmsDualModeInstallTest, IsCrossModeInstall_SecondaryRoleInPrimary_0300, Function | SmallTest | Level0)
{
    EnablePrimaryMode();
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::SECONDARY;
    EXPECT_TRUE(installer.IsCrossModeInstall());
}

HWTEST_F(BmsDualModeInstallTest, IsCrossModeInstall_PrimaryRoleInSecondary_0400, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::PRIMARY;
    EXPECT_TRUE(installer.IsCrossModeInstall());
}

HWTEST_F(BmsDualModeInstallTest, IsCrossModeInstall_MainOnlyInSecondary_0500, Function | SmallTest | Level0)
{
    // MAIN_ONLY while the current mode's set does not display it (set absent): cross.
    EnableSecondaryMode();
    ClearCurrentModePolicySet();
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::NONE;
    installer.resolvedDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::MAIN_ONLY;
    EXPECT_TRUE(installer.IsCrossModeInstall());
}

HWTEST_F(BmsDualModeInstallTest, IsCrossModeInstall_SubOnlyInPrimary_0600, Function | SmallTest | Level0)
{
    // SUB_ONLY while the current mode's set does not display it (set absent): cross.
    EnablePrimaryMode();
    ClearCurrentModePolicySet();
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::NONE;
    installer.resolvedDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::SUB_ONLY;
    EXPECT_TRUE(installer.IsCrossModeInstall());
}

HWTEST_F(BmsDualModeInstallTest, IsCrossModeInstall_MainOnlyInSecondarySetVisible_0650,
    Function | SmallTest | Level0)
{
    // PC secondary mode displaying MAIN_ONLY (set contains 1): NOT a cross-mode install —
    // the app installs into bundleInfos_ and stays queryable in the PC mode.
    EnableSecondaryMode();
    SaveCurrentModePolicySet(FULL_POLICY_SET_CSV);
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::NONE;
    installer.resolvedDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::MAIN_ONLY;
    EXPECT_FALSE(installer.IsCrossModeInstall());
    ClearCurrentModePolicySet();
}

HWTEST_F(BmsDualModeInstallTest, IsCrossModeInstall_SubOnlyInSecondarySetHidden_0660,
    Function | SmallTest | Level0)
{
    // Secondary mode whose set drops SUB_ONLY (no 2): still cross despite matching the shape.
    EnableSecondaryMode();
    SaveCurrentModePolicySet(NO_SUB_ONLY_SET_CSV);
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::NONE;
    installer.resolvedDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::SUB_ONLY;
    EXPECT_TRUE(installer.IsCrossModeInstall());
    ClearCurrentModePolicySet();
}

// ====================== BaseBundleInstaller::SetDualModeAppInfo ======================

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_0100, Function | SmallTest | Level0)
{
    // not a dual-mode device -> early return, no mutation
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = InnerBundleInfo();
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    installer.SetDualModeAppInfo(installParam, infos);
    EXPECT_FALSE(infos[BUNDLE_NAME].IsDualModeCloneApp());
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_0200, Function | SmallTest | Level0)
{
    // dual-mode device but empty infos -> early return, no crash
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;  // empty
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    installer.SetDualModeAppInfo(installParam, infos);
    EXPECT_TRUE(infos.empty());
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_0300, Function | SmallTest | Level0)
{
    // dual-mode device + different-package (clone) + system app -> clone flag set,
    // deviceModeDistributionPolicy set, ERR_OK
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo systemInfo;
    ApplicationInfo appInfo;
    appInfo.isSystemApp = true;
    systemInfo.SetBaseApplicationInfo(appInfo);
    infos[BUNDLE_NAME] = systemInfo;
    InstallParam installParam;
    installParam.isOTA = true;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos), OHOS::ERR_OK);
    EXPECT_TRUE(infos[BUNDLE_NAME].IsDualModeCloneApp());
    EXPECT_EQ(infos[BUNDLE_NAME].GetAppIndex(), ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(infos[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_0400, Function | SmallTest | Level0)
{
    // dual-mode device + non-different-package (non-mode-exclusive) -> deviceModeDistributionPolicy set,
    // isDualModeCloneApp stays false. UNIVERSAL_IDENTICAL_PACKAGE is neither a different-package category
    // nor a mode-exclusive policy, so it is admissible in either mode.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = InnerBundleInfo();
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE;
    installer.SetDualModeAppInfo(installParam, infos);
    EXPECT_FALSE(infos[BUNDLE_NAME].IsDualModeCloneApp());
    EXPECT_EQ(infos[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_0500, Function | SmallTest | Level0)
{
    // dual-mode device + different-package (clone) + non-system app -> rejected with
    // ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT, no mutation
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo normalInfo;  // isSystemApp defaults to false
    normalInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    infos[BUNDLE_NAME] = normalInfo;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos),
        OHOS::ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT);
    // rejected before the set-loop: clone flag stays false, deviceModeDistributionPolicy unchanged
    EXPECT_FALSE(infos[BUNDLE_NAME].IsDualModeCloneApp());
    EXPECT_EQ(infos[BUNDLE_NAME].GetDeviceModeDistributionPolicy(), DeviceModeDistributionPolicy::UNSPECIFIED);
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_0600, Function | SmallTest | Level0)
{
    // dual-mode device + different-package (clone) + mixed (system + non-system) -> rejected, no partial mutation
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo systemInfo;
    ApplicationInfo systemAppInfo;
    systemAppInfo.isSystemApp = true;
    systemInfo.SetBaseApplicationInfo(systemAppInfo);
    InnerBundleInfo normalInfo;  // isSystemApp = false
    normalInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    infos["com.system.app"] = systemInfo;
    infos["com.normal.app"] = normalInfo;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos),
        OHOS::ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT);
    // rejected before the set-loop regardless of iteration order: neither info mutated
    EXPECT_FALSE(infos["com.system.app"].IsDualModeCloneApp());
    EXPECT_FALSE(infos["com.normal.app"].IsDualModeCloneApp());
    EXPECT_EQ(infos["com.normal.app"].GetDeviceModeDistributionPolicy(), DeviceModeDistributionPolicy::UNSPECIFIED);
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_0700, Function | SmallTest | Level0)
{
    // primary mode + different-package + system app -> policy set, clone flag NOT set (primary mode is not
    // clone), ERR_OK. The system-app check now applies to different-package regardless of mode.
    EnablePrimaryMode();
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo systemInfo;
    ApplicationInfo appInfo;
    appInfo.isSystemApp = true;
    systemInfo.SetBaseApplicationInfo(appInfo);
    infos[BUNDLE_NAME] = systemInfo;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos), OHOS::ERR_OK);
    EXPECT_FALSE(infos[BUNDLE_NAME].IsDualModeCloneApp());
    EXPECT_EQ(infos[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_0800, Function | SmallTest | Level0)
{
    // primary mode + different-package + non-system app -> not rejected.
    EnablePrimaryMode();
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo normalInfo;  // isSystemApp defaults to false
    normalInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    infos[BUNDLE_NAME] = normalInfo;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos), OHOS::ERR_OK);
    EXPECT_FALSE(infos[BUNDLE_NAME].IsDualModeCloneApp());
    EXPECT_EQ(infos[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_0900, Function | SmallTest | Level0)
{
    // Sync-27: a successful dual-mode install persists appSandboxPolicy on the info (the sticky-isolation
    // source of truth) via ComputeCurrentAppSandboxPolicy. diff-package -> ISOLATED; non-diff -> SHARED.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo systemInfo;
    ApplicationInfo appInfo;
    appInfo.isSystemApp = true;
    systemInfo.SetBaseApplicationInfo(appInfo);
    infos[BUNDLE_NAME] = systemInfo;
    InstallParam installParam;
    installParam.isOTA = true;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos), OHOS::ERR_OK);
    EXPECT_EQ(infos[BUNDLE_NAME].GetAppSandboxPolicy(), AppSandboxPolicy::ISOLATED_SANDBOX);

    // non-diff policy persists SHARED (derived from the policy; before stays default SHARED -> not sticky)
    std::unordered_map<std::string, InnerBundleInfo> infos2;
    InnerBundleInfo systemInfo2;
    ApplicationInfo appInfo2;
    appInfo2.isSystemApp = true;
    systemInfo2.SetBaseApplicationInfo(appInfo2);
    infos2[BUNDLE_NAME] = systemInfo2;
    InstallParam installParam2;
    installParam2.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE;
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam2, infos2), OHOS::ERR_OK);
    EXPECT_EQ(infos2[BUNDLE_NAME].GetAppSandboxPolicy(), AppSandboxPolicy::SHARED_SANDBOX);
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_1000, Function | SmallTest | Level0)
{
    // MAIN_ONLY is primary-mode-only; installing it in secondary mode is rejected (the policy is not
    // supported in the current device mode) and no info is mutated (the check runs before the set-loop).
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo normalInfo;
    normalInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    infos[BUNDLE_NAME] = normalInfo;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos),
        OHOS::ERR_APPEXECFWK_INSTALL_DUAL_MODE_POLICY_NOT_SUPPORTED);
    EXPECT_FALSE(infos[BUNDLE_NAME].IsDualModeCloneApp());
    EXPECT_EQ(infos[BUNDLE_NAME].GetDeviceModeDistributionPolicy(), DeviceModeDistributionPolicy::UNSPECIFIED);
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_1100, Function | SmallTest | Level0)
{
    // SUB_ONLY is secondary-mode-only; installing it in primary mode is rejected (the policy is not
    // supported in the current device mode) and no info is mutated.
    EnablePrimaryMode();
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo normalInfo;
    normalInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    infos[BUNDLE_NAME] = normalInfo;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::SUB_ONLY;
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos),
        OHOS::ERR_APPEXECFWK_INSTALL_DUAL_MODE_POLICY_NOT_SUPPORTED);
    EXPECT_FALSE(infos[BUNDLE_NAME].IsDualModeCloneApp());
    EXPECT_EQ(infos[BUNDLE_NAME].GetDeviceModeDistributionPolicy(), DeviceModeDistributionPolicy::UNSPECIFIED);
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_1200, Function | SmallTest | Level0)
{
    // MAIN_ONLY in primary mode is admissible; policy is set, clone flag stays false (primary mode
    // is not a clone), sandbox policy derives SHARED (non-different-package).
    EnablePrimaryMode();
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = InnerBundleInfo();
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos), OHOS::ERR_OK);
    EXPECT_FALSE(infos[BUNDLE_NAME].IsDualModeCloneApp());
    EXPECT_EQ(infos[BUNDLE_NAME].GetDeviceModeDistributionPolicy(), DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_EQ(infos[BUNDLE_NAME].GetAppSandboxPolicy(), AppSandboxPolicy::SHARED_SANDBOX);
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_1300, Function | SmallTest | Level0)
{
    // SUB_ONLY in secondary mode is admissible; policy is set, clone flag stays false (SUB_ONLY is
    // not a different-package category so it does not trigger clone isolation), sandbox policy SHARED.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = InnerBundleInfo();
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::SUB_ONLY;
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos), OHOS::ERR_OK);
    EXPECT_FALSE(infos[BUNDLE_NAME].IsDualModeCloneApp());
    EXPECT_EQ(infos[BUNDLE_NAME].GetDeviceModeDistributionPolicy(), DeviceModeDistributionPolicy::SUB_ONLY);
    EXPECT_EQ(infos[BUNDLE_NAME].GetAppSandboxPolicy(), AppSandboxPolicy::SHARED_SANDBOX);
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_ForceCloneInstallPrimaryMode_1400,
    Function | SmallTest | Level0)
{
    // forceDualModeCloneInstall sets role to SECONDARY even in primary mode (OTA retry),
    // so clone flag is set though IsSecondaryMode() is false.
    EnablePrimaryMode();
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo systemInfo;
    ApplicationInfo appInfo;
    appInfo.isSystemApp = true;
    systemInfo.SetBaseApplicationInfo(appInfo);
    infos[BUNDLE_NAME] = systemInfo;
    InstallParam installParam;
    installParam.forceDualModeCloneInstall = true;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos), OHOS::ERR_OK);
    EXPECT_EQ(installer.dualModeInstallRole_, DualModeInstallRole::SECONDARY);
    EXPECT_TRUE(infos[BUNDLE_NAME].IsDualModeCloneApp());
    EXPECT_EQ(infos[BUNDLE_NAME].GetAppIndex(), ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

// ====================== BaseBundleInstaller::ProcessBundleInstallNative (dual-mode HNP gate) ======================

HWTEST_F(BmsDualModeInstallTest, ProcessBundleInstallNative_HnpNotSupported_0100, Function | SmallTest | Level0)
{
    // Secondary-variant install + module with hnpPackages -> rejected before any InstalldClient
    // call; isHnpInstalled_ stays false so rollback skips the HNP cleanup.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.dualModeBundleName_ = DualModeHelper::GetDualModeBundleName(BUNDLE_NAME);
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    HnpPackage pkg;
    pkg.package = "example.hnp";
    pkg.type = "public";
    moduleInfo.hnpPackages.push_back(pkg);
    moduleInfo.moduleHnpsPath = "/tmp/entry/hnps";
    info.innerModuleInfos_.try_emplace("entry", moduleInfo);
    info.SetCurrentModulePackage("entry");
    EXPECT_EQ(installer.ProcessBundleInstallNative(info, TEST_USERID, false),
        OHOS::ERR_APPEXECFWK_INSTALL_DUAL_MODE_POLICY_NOT_SUPPORTED);
    EXPECT_FALSE(installer.isHnpInstalled_);
}

// ====================== BaseBundleInstaller::CheckDualModeCategoryConsistency ======================

HWTEST_F(BmsDualModeInstallTest, CheckDualModeCategoryConsistency_0100, Function | SmallTest | Level0)
{
    // not a dual-mode device -> ERR_OK even if category crosses 7
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    BaseBundleInstaller installer;
    installer.isAppExist_ = true;
    InnerBundleInfo oldInfo;
    oldInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;
    EXPECT_EQ(installer.CheckDualModeCategoryConsistency(oldInfo, installParam), OHOS::ERR_OK);
}

HWTEST_F(BmsDualModeInstallTest, CheckDualModeCategoryConsistency_0200, Function | SmallTest | Level0)
{
    // app does not exist -> ERR_OK (no consistency to check)
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.isAppExist_ = false;
    InnerBundleInfo oldInfo;
    oldInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;
    EXPECT_EQ(installer.CheckDualModeCategoryConsistency(oldInfo, installParam), OHOS::ERR_OK);
}

HWTEST_F(BmsDualModeInstallTest, CheckDualModeCategoryConsistency_0300, Function | SmallTest | Level0)
{
    // dual-mode + app exists + cross 7<->non-7 -> ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.isAppExist_ = true;
    InnerBundleInfo oldInfo;
    oldInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;
    EXPECT_EQ(installer.CheckDualModeCategoryConsistency(oldInfo, installParam),
        OHOS::ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT);
}

HWTEST_F(BmsDualModeInstallTest, CheckDualModeCategoryConsistency_0400, Function | SmallTest | Level0)
{
    // dual-mode + both different-package -> consistent -> ERR_OK
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.isAppExist_ = true;
    InnerBundleInfo oldInfo;
    oldInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    EXPECT_EQ(installer.CheckDualModeCategoryConsistency(oldInfo, installParam), OHOS::ERR_OK);
}

HWTEST_F(BmsDualModeInstallTest, CheckDualModeCategoryConsistency_0500, Function | SmallTest | Level0)
{
    // dual-mode + both non-different-package -> consistent -> ERR_OK
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.isAppExist_ = true;
    InnerBundleInfo oldInfo;
    oldInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::MAIN_ONLY);
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::SUB_ONLY;
    EXPECT_EQ(installer.CheckDualModeCategoryConsistency(oldInfo, installParam), OHOS::ERR_OK);
}

// IsPreInstallDiffPackage branch: a preinstalled different-package app (stored under the clone-prefixed
// name) cannot be downgraded to a same-package policy on update. Covers the new branch added alongside
// IsPreInstallDiffPackage/IsSingleModePolicy (base_bundle_installer.cpp:6675-6682). Conditions: non-OTA,
// neither old nor new policy is single-mode (MAIN_ONLY/SUB_ONLY), IsPreInstallDiffPackage=true, and the
// new policy is non-different-package -> ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT.
HWTEST_F(BmsDualModeInstallTest, CheckDualModeCategoryConsistency_0600, Function | SmallTest | Level0)
{
    // dual-mode + non-OTA + old/new both non-single-mode + preinstalled diff-package + new non-diff
    // -> IsPreInstallDiffPackage branch rejects the diff->same downgrade.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.isAppExist_ = true;
    installer.bundleName_ = BUNDLE_NAME;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    auto spy = InstallPreInstallStorageSpy(dataMgr);
    installer.dataMgr_ = dataMgr;
    // Inject a PreInstallBundleInfo keyed by the clone-prefixed name with a different-package policy,
    // mirroring how the secondary fan-out pass persists (GetEffectiveBundleName -> clone prefix).
    PreInstallBundleInfo preInstallInfo;
    preInstallInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    spy->injectedInfos[DualModeHelper::GetDualModeBundleName(BUNDLE_NAME)] = preInstallInfo;
    // old/new both UNIVERSAL_IDENTICAL_PACKAGE (non-single-mode, non-diff-package): enters the new branch.
    InnerBundleInfo oldInfo;
    oldInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE;
    EXPECT_EQ(installer.CheckDualModeCategoryConsistency(oldInfo, installParam),
        OHOS::ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT);
}
 
// IsPreInstallDiffPackage=false counterpart: same shape as 0600 but no preinstalled diff-package entry
// -> the new branch falls through to return ERR_OK (no downgrade to reject).
HWTEST_F(BmsDualModeInstallTest, CheckDualModeCategoryConsistency_0700, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.isAppExist_ = true;
    installer.bundleName_ = BUNDLE_NAME;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    InstallPreInstallStorageSpy(dataMgr); // spy with empty injectedInfos -> IsPreInstse
    installer.dataMgr_ = dataMgr;
    InnerBundleInfo oldInfo;
    oldInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE;
    EXPECT_EQ(installer.CheckDualModeCategoryConsistency(oldInfo, installParam), OHOS::ERR_OK);
}

// ====================== BaseBundleInstaller::CheckDualModeCategoryConsistencyInTemp ======================
// Cross-map (tempBundleInfos_) different-package consistency — the other-mode variant of the same bundleName.
// dataMgr_ + bundleName_ + tempBundleInfos_ entry drive FetchTempBundleInfo; different-package-ness mismatch
// between the temp variant and the current install returns ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT.

HWTEST_F(BmsDualModeInstallTest, CheckDualModeCategoryConsistencyInTemp_0100, Function | SmallTest | Level0)
{
    // not a dual-mode device -> early return ERR_OK (dataMgr_ not touched)
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    EXPECT_EQ(installer.CheckDualModeCategoryConsistencyInTemp(installParam), OHOS::ERR_OK);
}

HWTEST_F(BmsDualModeInstallTest, CheckDualModeCategoryConsistencyInTemp_0200, Function | SmallTest | Level0)
{
    // dual-mode device but bundleName_ absent from tempBundleInfos_ -> FetchTempBundleInfo false -> ERR_OK
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    installer.dataMgr_ = dataMgr;  // tempBundleInfos_ empty -> not found
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    EXPECT_EQ(installer.CheckDualModeCategoryConsistencyInTemp(installParam), OHOS::ERR_OK);
}

HWTEST_F(BmsDualModeInstallTest, CheckDualModeCategoryConsistencyInTemp_0300, Function | SmallTest | Level0)
{
    // dual-mode + temp variant is different-package + new install is different-package -> consistent -> ERR_OK
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeCat7Info(false);  // existing temp variant, diff-package
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    // new install is different-package
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    EXPECT_EQ(installer.CheckDualModeCategoryConsistencyInTemp(installParam), OHOS::ERR_OK);
}

HWTEST_F(BmsDualModeInstallTest, CheckDualModeCategoryConsistencyInTemp_0400, Function | SmallTest | Level0)
{
    // dual-mode + temp variant is different-package + new install is non-different-package -> mismatch -> CONFLICT
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeCat7Info(false);  // existing temp diff-package
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;  // new non-diff-package
    EXPECT_EQ(installer.CheckDualModeCategoryConsistencyInTemp(installParam),
        OHOS::ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT);
}

HWTEST_F(BmsDualModeInstallTest, CheckDualModeCategoryConsistencyInTemp_0500, Function | SmallTest | Level0)
{
    // dual-mode + temp variant is non-different-package + new install is different-package
    // -> mismatch (other dir) -> CONFLICT
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    InnerBundleInfo nonCat7Temp;
    // existing temp variant is non-diff-package
    nonCat7Temp.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::MAIN_ONLY);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = nonCat7Temp;
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    // new install is different-package
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    EXPECT_EQ(installer.CheckDualModeCategoryConsistencyInTemp(installParam),
        OHOS::ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT);
}

// isAppExist_ short-circuit: when the app already exists in the current-mode bundleInfos_, the cross-map
// (tempBundleInfos_) consistency check is skipped — CheckDualModeCategoryConsistency already covers the
// current-mode entry, so a mismatched temp variant must NOT trigger CONFLICT here. Covers the new
// || isAppExist_ guard added in base_bundle_installer.cpp:6694.
HWTEST_F(BmsDualModeInstallTest, CheckDualModeCategoryConsistencyInTemp_0600, Function | SmallTest | Level0)
{
    // dual-mode + isAppExist_=true + temp variant mismatched (would CONFLICT without the guard)
    // -> short-circuit returns ERR_OK, tempBundleInfos_ not consulted.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true; // short-circuit guard
    auto dataMgr = std::make_shared<BundleDataMgr>();
    // temp variant is diff-package while new install is non-diff-package: a normally mismatched pair.
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeCat7Info(false);
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY; // non-diff-package
    EXPECT_EQ(installer.CheckDualModeCategoryConsistencyInTemp(installParam), OHOS::ERR_OK);
}

// ====================== BaseBundleInstaller::AdoptHiddenSingleModeInfo ======================
// Same-name update of a hidden single-mode app: when the install is not a cross-mode install and
// bundleInfos_ has no record (the same-name MAIN_ONLY/SUB_ONLY app is hidden in tempBundleInfos_
// because the current mode is the one it does not belong to), the hidden record is adopted as the
// old info and moved to bundleInfos_ so the whole install takes the normal update path. Guards:
// non-dual-mode device, OTA installs, app already found, temp record missing or not single-mode,
// same-name occupant in bundleInfos_.

static InnerBundleInfo MakeHiddenSingleModeInfo(DeviceModeDistributionPolicy policy)
{
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info.SetDeviceModeDistributionPolicy(policy);
    return info;
}

HWTEST_F(BmsDualModeInstallTest, AdoptHiddenSingleModeInfo_NonDualModeDevice_0100,
    Function | SmallTest | Level0)
{
    // not a dual-mode device -> no adoption even though a same-name record sits in tempBundleInfos_;
    // the record stays where it was (legacy fresh-install behavior).
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] =
        MakeHiddenSingleModeInfo(DeviceModeDistributionPolicy::MAIN_ONLY);
    installer.dataMgr_ = dataMgr;
    InnerBundleInfo oldInfo;
    EXPECT_FALSE(installer.AdoptHiddenSingleModeInfo(oldInfo, InstallParam()));
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 0u);
    EXPECT_FALSE(installer.isAppExist_);
}

HWTEST_F(BmsDualModeInstallTest, AdoptHiddenSingleModeInfo_OtaExcluded_0200,
    Function | SmallTest | Level0)
{
    // OTA installs re-apply the stored policy themselves; adoption must not interfere -> false
    // and the hidden record is untouched.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] =
        MakeHiddenSingleModeInfo(DeviceModeDistributionPolicy::MAIN_ONLY);
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    installParam.isOTA = true;
    InnerBundleInfo oldInfo;
    EXPECT_FALSE(installer.AdoptHiddenSingleModeInfo(oldInfo, installParam));
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
}

HWTEST_F(BmsDualModeInstallTest, AdoptHiddenSingleModeInfo_NotSingleModeRecord_0300,
    Function | SmallTest | Level0)
{
    // temp record absent / different-package / universal -> not a hidden single-mode app -> false.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    installer.dataMgr_ = dataMgr;
    InnerBundleInfo oldInfo;
    EXPECT_FALSE(installer.AdoptHiddenSingleModeInfo(oldInfo, InstallParam()));  // nothing in temp
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeCat7Info(false);  // different-package variant
    EXPECT_FALSE(installer.AdoptHiddenSingleModeInfo(oldInfo, InstallParam()));
    dataMgr->tempBundleInfos_[BUNDLE_NAME] =
        MakeHiddenSingleModeInfo(DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    EXPECT_FALSE(installer.AdoptHiddenSingleModeInfo(oldInfo, InstallParam()));
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_FALSE(installer.isAppExist_);
}

HWTEST_F(BmsDualModeInstallTest, AdoptHiddenSingleModeInfo_Adopted_0400,
    Function | SmallTest | Level0)
{
    // dual-mode + secondary mode + same-name MAIN_ONLY record hidden in tempBundleInfos_ ->
    // adopted: the record moves to bundleInfos_ (update path target), oldInfo is filled with the
    // hidden content, isAppExist_ is set and tempInfo_ is armed for the later commit/rollback.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] =
        MakeHiddenSingleModeInfo(DeviceModeDistributionPolicy::MAIN_ONLY);
    installer.dataMgr_ = dataMgr;
    InnerBundleInfo oldInfo;
    EXPECT_TRUE(installer.AdoptHiddenSingleModeInfo(oldInfo, InstallParam()));
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 0u);
    EXPECT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_TRUE(installer.isAppExist_);
    EXPECT_FALSE(installer.crossModeFetchTruth_);  // update writes target bundleInfos_
    EXPECT_EQ(oldInfo.GetDeviceModeDistributionPolicy(), DeviceModeDistributionPolicy::MAIN_ONLY);
    InnerBundleInfo tempOut;
    EXPECT_TRUE(installer.GetTempBundleInfo(tempOut));
    EXPECT_EQ(tempOut.GetBundleName(), BUNDLE_NAME);
}

HWTEST_F(BmsDualModeInstallTest, AdoptHiddenSingleModeInfo_AlreadyExist_0500,
    Function | SmallTest | Level0)
{
    // the bundle was found in bundleInfos_ by the normal fetch (isAppExist_ already true) ->
    // nothing to adopt.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] =
        MakeHiddenSingleModeInfo(DeviceModeDistributionPolicy::SUB_ONLY);
    installer.dataMgr_ = dataMgr;
    InnerBundleInfo oldInfo;
    EXPECT_FALSE(installer.AdoptHiddenSingleModeInfo(oldInfo, InstallParam()));
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
}

HWTEST_F(BmsDualModeInstallTest, AdoptHiddenSingleModeInfo_SameNameOccupant_0600,
    Function | SmallTest | Level0)
{
    // a same-name record already occupies bundleInfos_ -> the move is refused and both maps keep
    // their records (no overwrite of the current-mode variant).
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_[BUNDLE_NAME] =
        MakeHiddenSingleModeInfo(DeviceModeDistributionPolicy::SUB_ONLY);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] =
        MakeHiddenSingleModeInfo(DeviceModeDistributionPolicy::MAIN_ONLY);
    installer.dataMgr_ = dataMgr;
    InnerBundleInfo oldInfo;
    EXPECT_FALSE(installer.AdoptHiddenSingleModeInfo(oldInfo, InstallParam()));
    EXPECT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_FALSE(installer.isAppExist_);
}

HWTEST_F(BmsDualModeInstallTest, AdoptHiddenSingleModeInfo_OtaInstallFlagExcluded_0700,
    Function | SmallTest | Level0)
{
    // otaInstall_ member flag alone (installParam.isOTA=false): SystemBundleInstaller OTA
    // entries (OTAInstallSystemBundle*, app_temp recovery, boot patch install) set the member
    // without isOTA — adoption must stay excluded so the OTA re-application path stays untouched.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.otaInstall_ = true;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] =
        MakeHiddenSingleModeInfo(DeviceModeDistributionPolicy::MAIN_ONLY);
    installer.dataMgr_ = dataMgr;
    InnerBundleInfo oldInfo;
    EXPECT_FALSE(installer.AdoptHiddenSingleModeInfo(oldInfo, InstallParam()));
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 0u);
    EXPECT_FALSE(installer.isAppExist_);
}

HWTEST_F(BmsDualModeInstallTest, AdoptHiddenSingleModeInfo_MarkInstallFinish_0800,
    Function | SmallTest | Level0)
{
    // Adoption -> update commit routing: with the adopted record armed (isAppExist_=true,
    // crossModeFetchTruth_=false), MarkInstallFinish commits on the CURRENT-mode map
    // (bundleInfos_) and drains tempBundleInfos_ — the commit-point side of the guard's
    // Dismiss semantics (past MarkInstallFinish the adopted record stays in bundleInfos_).
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->dataStorage_ = std::make_shared<BundleDataStorageSpy>();
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    installer.bundleName_ = BUNDLE_NAME;
    dataMgr->tempBundleInfos_[BUNDLE_NAME] =
        MakeHiddenSingleModeInfo(DeviceModeDistributionPolicy::MAIN_ONLY);
    InnerBundleInfo oldInfo;
    EXPECT_TRUE(installer.AdoptHiddenSingleModeInfo(oldInfo, InstallParam()));
    EXPECT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_TRUE(installer.isAppExist_);
    EXPECT_FALSE(installer.crossModeFetchTruth_);

    // empty module path map: no SPM session is started in this test, so the session commit is a
    // no-op returning ERR_OK (same environment as MarkInstallFinish_CrossMode_0100)
    std::map<std::string, std::string> modulePathMap;
    EXPECT_EQ(installer.MarkInstallFinish(modulePathMap), ERR_OK);
    EXPECT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 0u);
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetBundleStatus(),
        InnerBundleInfo::BundleStatus::ENABLED);
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::MAIN_ONLY);
    // cleanup: InstallTestDataMgr installs this dataMgr into the global service singleton —
    // remove the committed entry so later cases are not polluted (EXPECT is non-fatal, the
    // assertions above cannot skip this).
    dataMgr->bundleInfos_.erase(BUNDLE_NAME);
}

// ====================== BaseBundleInstaller::RestoreAdoptedHiddenRecord ======================
// Failure-guard body: moves the adopted record back to tempBundleInfos_ (pre-install placement)
// and re-enables it there. Branches: happy path (restores ENABLED even from a DISABLED mid-install
// record), null dataMgr / empty bundleName early return, bundleInfos_ miss (move fails -> no-op).

HWTEST_F(BmsDualModeInstallTest, RestoreAdoptedHiddenRecord_RestoresEnabled_0100,
    Function | SmallTest | Level0)
{
    // Failure-guard body: after a successful adoption, RestoreAdoptedHiddenRecord moves the
    // record back to tempBundleInfos_ (pre-install placement) and re-enables it there — even
    // when the mid-install record carried DISABLED, the hidden variant stays usable for the
    // next mode switch (EnableBundle only addresses bundleInfos_).
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] =
        MakeHiddenSingleModeInfo(DeviceModeDistributionPolicy::MAIN_ONLY);
    installer.dataMgr_ = dataMgr;
    InnerBundleInfo oldInfo;
    EXPECT_TRUE(installer.AdoptHiddenSingleModeInfo(oldInfo, InstallParam()));
    // worst case for the failure window: the mid-install record is disabled when the guard fires
    dataMgr->bundleInfos_[BUNDLE_NAME].SetBundleStatus(InnerBundleInfo::BundleStatus::DISABLED);

    installer.RestoreAdoptedHiddenRecord();
    EXPECT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 0u);
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(dataMgr->tempBundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_EQ(dataMgr->tempBundleInfos_[BUNDLE_NAME].GetBundleStatus(),
        InnerBundleInfo::BundleStatus::ENABLED);
}

HWTEST_F(BmsDualModeInstallTest, RestoreAdoptedHiddenRecord_NothingToMove_0200,
    Function | SmallTest | Level0)
{
    // Degraded branches of the failure guard: a null dataMgr_, an empty bundleName_ and a
    // bundleInfos_ miss (the record is not there to move) must degrade gracefully — no crash,
    // temp map untouched.
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.dataMgr_ = nullptr;
    installer.RestoreAdoptedHiddenRecord();  // early return, no crash

    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] =
        MakeHiddenSingleModeInfo(DeviceModeDistributionPolicy::MAIN_ONLY);
    installer.dataMgr_ = dataMgr;
    installer.bundleName_ = "";
    installer.RestoreAdoptedHiddenRecord();  // empty name early return, no crash
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 0u);

    installer.bundleName_ = BUNDLE_NAME;
    installer.RestoreAdoptedHiddenRecord();  // bundleInfos_ miss -> move fails -> no-op
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 0u);
}

// ====================== BundleInstaller::InitUninstallAndRecoverInfo ======================

HWTEST_F(BmsDualModeInstallTest, InitUninstallAndRecoverInfo_0100, Function | SmallTest | Level0)
{
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    ASSERT_NE(service, nullptr);
    auto oldDataMgr = service->dataMgr_;
    ScopeGuard dataMgrGuard([&service, &oldDataMgr] { service->dataMgr_ = oldDataMgr; });
    service->dataMgr_ = nullptr;
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    ASSERT_NE(receiver, nullptr);
    BundleInstaller installer(0, receiver);
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;
    std::vector<int32_t> userIds;

    EXPECT_TRUE(installer.InitUninstallAndRecoverInfo(BUNDLE_NAME, installParam, userIds));
    EXPECT_TRUE(userIds.empty());
    EXPECT_EQ(installParam.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::MAIN_ONLY);
}

HWTEST_F(BmsDualModeInstallTest, InitUninstallAndRecoverInfo_0200, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] =
        MakeBundleInfoWithUser(DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE);
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    ASSERT_NE(receiver, nullptr);
    BundleInstaller installer(0, receiver);
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;
    std::vector<int32_t> userIds;

    EXPECT_TRUE(installer.InitUninstallAndRecoverInfo(BUNDLE_NAME, installParam, userIds));
    ASSERT_EQ(userIds.size(), 1u);
    EXPECT_EQ(userIds.front(), TEST_USERID);
    EXPECT_EQ(installParam.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::MAIN_ONLY);
}

HWTEST_F(BmsDualModeInstallTest, InitUninstallAndRecoverInfo_0300, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    InstallTestDataMgr(TEST_USERID);
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    ASSERT_NE(receiver, nullptr);
    BundleInstaller installer(0, receiver);
    InstallParam installParam;
    std::vector<int32_t> userIds;

    EXPECT_FALSE(installer.InitUninstallAndRecoverInfo(BUNDLE_NAME, installParam, userIds));
    EXPECT_TRUE(userIds.empty());
    EXPECT_EQ(receiver->GetResultCode(), ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);
}

HWTEST_F(BmsDualModeInstallTest, InitUninstallAndRecoverInfo_0400, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    InstallTestDataMgr(TEST_USERID);
    sptr<IStatusReceiver> receiver;
    BundleInstaller installer(0, receiver);
    InstallParam installParam;
    std::vector<int32_t> userIds;

    EXPECT_FALSE(installer.InitUninstallAndRecoverInfo(BUNDLE_NAME, installParam, userIds));
    EXPECT_TRUE(userIds.empty());
}

HWTEST_F(BmsDualModeInstallTest, InitUninstallAndRecoverInfo_0500, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] =
        MakeBundleInfoWithUser(DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE);
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    ASSERT_NE(receiver, nullptr);
    BundleInstaller installer(0, receiver);
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;
    std::vector<int32_t> userIds;

    EXPECT_TRUE(installer.InitUninstallAndRecoverInfo(BUNDLE_NAME, installParam, userIds));
    ASSERT_EQ(userIds.size(), 1u);
    EXPECT_EQ(userIds.front(), TEST_USERID);
    EXPECT_EQ(installParam.deviceModeDistributionPolicy,
        DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE);
}

// ====================== BundleInstaller::UninstallAndRecover ======================

HWTEST_F(BmsDualModeInstallTest, UninstallAndRecover_0100, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    InstallTestDataMgr(TEST_USERID);
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    ASSERT_NE(receiver, nullptr);
    BundleInstaller installer(0, receiver);
    InstallParam installParam;
    installParam.isOTA = true;

    installer.UninstallAndRecover(BUNDLE_NAME, installParam);

    EXPECT_EQ(receiver->GetResultCode(), ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);
}

HWTEST_F(BmsDualModeInstallTest, UninstallAndRecover_0200, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    InstallTestDataMgr(TEST_USERID);
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    ASSERT_NE(receiver, nullptr);
    BundleInstaller installer(0, receiver);
    InstallParam installParam;
    installParam.isOTA = true;

    installer.UninstallAndRecover(BUNDLE_NAME, installParam);

    EXPECT_EQ(receiver->GetResultCode(), ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);
}

HWTEST_F(BmsDualModeInstallTest, UninstallAndRecover_UsesEffectivePreInstallKey_0200,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto savedDataMgr = service->dataMgr_;
    ScopeGuard dataMgrGuard([service, savedDataMgr] { service->dataMgr_ = savedDataMgr; });
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    auto storageSpy = InstallPreInstallStorageSpy(dataMgr);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeResourceInfo(true);

    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.userId = TEST_USERID;
    installParam.isUninstallAndRecover = true;
    int32_t uid = Constants::INVALID_UID;

    EXPECT_EQ(installer.ProcessBundleUninstall(BUNDLE_NAME, installParam, uid),
        ERR_APPEXECFWK_UNINSTALL_AND_RECOVER_NOT_PREINSTALLED_BUNDLE);
    ASSERT_EQ(storageSpy->queriedBundleNames.size(), 1u);
    EXPECT_EQ(storageSpy->queriedBundleNames.front(), PREFIXED_NAME);
}

// ====================== BaseBundleInstaller::InnerProcessInstallByPreInstallInfo ======================

HWTEST_F(BmsDualModeInstallTest, InnerProcessInstallByPreInstallInfo_0100, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    const std::vector<DeviceModeDistributionPolicy> differentPackagePolicies = {
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE,
        DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_DIFFERENT_PACKAGE,
        DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE,
    };
    for (const auto policy : differentPackagePolicies) {
        auto dataMgr = std::make_shared<BundleDataMgr>();
        dataMgr->multiUserIdsSet_.insert(TEST_USERID);
        auto storageSpy = InstallPreInstallStorageSpy(dataMgr);
        BaseBundleInstaller installer;
        installer.dataMgr_ = dataMgr;
        InstallParam installParam;
        installParam.userId = TEST_USERID;
        installParam.deviceModeDistributionPolicy = policy;
        int32_t uid = Constants::INVALID_UID;

        EXPECT_EQ(installer.InnerProcessInstallByPreInstallInfo(BUNDLE_NAME, installParam, uid),
            ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME);
        ASSERT_EQ(storageSpy->queriedBundleNames.size(), 1u);
        EXPECT_EQ(storageSpy->queriedBundleNames.front(), PREFIXED_NAME);
    }
}

HWTEST_F(BmsDualModeInstallTest, InnerProcessInstallByPreInstallInfo_0200, Function | SmallTest | Level0)
{
    EnablePrimaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    auto storageSpy = InstallPreInstallStorageSpy(dataMgr);
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    installParam.userId = TEST_USERID;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    int32_t uid = Constants::INVALID_UID;

    EXPECT_EQ(installer.InnerProcessInstallByPreInstallInfo(BUNDLE_NAME, installParam, uid),
        ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME);
    ASSERT_EQ(storageSpy->queriedBundleNames.size(), 1u);
    EXPECT_EQ(storageSpy->queriedBundleNames.front(), BUNDLE_NAME);
}

HWTEST_F(BmsDualModeInstallTest, InnerProcessInstallByPreInstallInfo_0300, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    auto storageSpy = InstallPreInstallStorageSpy(dataMgr);
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    installParam.userId = TEST_USERID;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    int32_t uid = Constants::INVALID_UID;

    EXPECT_EQ(installer.InnerProcessInstallByPreInstallInfo(BUNDLE_NAME, installParam, uid),
        ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME);
    ASSERT_EQ(storageSpy->queriedBundleNames.size(), 1u);
    EXPECT_EQ(storageSpy->queriedBundleNames.front(), BUNDLE_NAME);
}

HWTEST_F(BmsDualModeInstallTest, InnerProcessInstallByPreInstallInfo_0400, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    auto storageSpy = InstallPreInstallStorageSpy(dataMgr);
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    installParam.userId = TEST_USERID;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;
    int32_t uid = Constants::INVALID_UID;

    EXPECT_EQ(installer.InnerProcessInstallByPreInstallInfo(BUNDLE_NAME, installParam, uid),
        ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME);
    ASSERT_EQ(storageSpy->queriedBundleNames.size(), 1u);
    EXPECT_EQ(storageSpy->queriedBundleNames.front(), BUNDLE_NAME);
}

HWTEST_F(BmsDualModeInstallTest, InnerProcessInstallByPreInstallInfo_0500, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    auto storageSpy = InstallPreInstallStorageSpy(dataMgr);
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    installParam.userId = TEST_USERID;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    int32_t uid = Constants::INVALID_UID;

    EXPECT_EQ(installer.InnerProcessInstallByPreInstallInfo(PREFIXED_NAME, installParam, uid),
        ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME);
    ASSERT_EQ(storageSpy->queriedBundleNames.size(), 1u);
    EXPECT_EQ(storageSpy->queriedBundleNames.front(), PREFIXED_NAME);
}

/**
 * @tc.number: InnerProcessInstallByPreInstallInfo_0600
 * @tc.name: test preinstall recovery expands data group infos on the hidden variant
 * @tc.desc: 1.Primary mode + clone-key input: the fetch routes to tempBundleInfos_ and captures
 *           the routing truth; the new user's bundle info and data group infos must both land on
 *           the hidden clone variant (toTempBundle wiring of UpdateInnerBundleInfo and
 *           GenerateNewUserDataGroupInfos)
 */
HWTEST_F(BmsDualModeInstallTest, InnerProcessInstallByPreInstallInfo_0600, Function | SmallTest | Level0)
{
    EnsureInstalldService();
    EnablePrimaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->dataStorage_ = std::make_shared<BundleDataStorageSpy>();
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    // hidden clone variant holding one data group entry for user 0; TEST_USERID not present yet
    InnerBundleInfo cloneInfo = MakeCat7Info(true);
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    cloneInfo.SetBaseApplicationInfo(appInfo);
    DataGroupInfo seedGroup;
    seedGroup.dataGroupId = DUAL_MODE_DATA_GROUP_ID;
    seedGroup.uuid = DUAL_MODE_DATA_GROUP_UUID;
    seedGroup.userId = Constants::DEFAULT_USERID;
    seedGroup.uid = DUAL_MODE_SEED_GROUP_UID;
    seedGroup.gid = seedGroup.uid;
    cloneInfo.AddDataGroupInfo(DUAL_MODE_DATA_GROUP_ID, seedGroup);
    dataMgr->tempBundleInfos_.emplace(BUNDLE_NAME, cloneInfo);
    ScopeGuard bundleInfoGuard([&] { dataMgr->tempBundleInfos_.erase(BUNDLE_NAME); });

    InstallParam installParam;
    installParam.userId = TEST_USERID;
    installParam.isPreInstallApp = true;
    int32_t uid = Constants::INVALID_UID;
    ErrCode ret = installer.InnerProcessInstallByPreInstallInfo(PREFIXED_NAME, installParam, uid);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(installer.crossModeFetchTruth_);
    // the new user's bundle info was committed on the hidden variant (:3073, same truth as the
    // data group expansion below)
    EXPECT_TRUE(dataMgr->tempBundleInfos_[BUNDLE_NAME].HasInnerBundleUserInfo(TEST_USERID));

    auto tempInfos = dataMgr->tempBundleInfos_[BUNDLE_NAME].GetDataGroupInfos();
    ASSERT_NE(tempInfos.find(DUAL_MODE_DATA_GROUP_ID), tempInfos.end());
    bool hasNewUser = false;
    for (const auto &info : tempInfos[DUAL_MODE_DATA_GROUP_ID]) {
        if (info.userId == TEST_USERID) {
            hasNewUser = true;
            EXPECT_EQ(info.uuid, DUAL_MODE_DATA_GROUP_UUID);
        }
    }
    EXPECT_TRUE(hasNewUser);
}

/**
 * @tc.number: InnerProcessInstallByPreInstallInfo_0610
 * @tc.name: test preinstall recovery re-fetch routes the primary variant in secondary mode
 * @tc.desc: 1.Secondary mode + original-name input: the generic fetch hits the visible clone in
 *           bundleInfos_, the re-fetch picks the hidden primary from tempBundleInfos_ and
 *           updates the captured truth to true; the new user's bundle info and data group
 *           infos land on the primary (temp side), while the visible clone stays untouched
 */
HWTEST_F(BmsDualModeInstallTest, InnerProcessInstallByPreInstallInfo_0610, Function | SmallTest | Level0)
{
    EnsureInstalldService();
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->dataStorage_ = std::make_shared<BundleDataStorageSpy>();
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    // secondary mode: clone visible in bundleInfos_, primary hidden in tempBundleInfos_
    InnerBundleInfo cloneInfo = MakeCat7Info(true);
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    cloneInfo.SetBaseApplicationInfo(appInfo);
    InnerBundleInfo primaryInfo = MakeCat7Info(false);
    primaryInfo.SetBaseApplicationInfo(appInfo);
    DataGroupInfo seedGroup;
    seedGroup.dataGroupId = DUAL_MODE_DATA_GROUP_ID;
    seedGroup.uuid = DUAL_MODE_DATA_GROUP_UUID;
    seedGroup.userId = Constants::DEFAULT_USERID;
    seedGroup.uid = DUAL_MODE_SEED_GROUP_UID;
    seedGroup.gid = seedGroup.uid;
    primaryInfo.AddDataGroupInfo(DUAL_MODE_DATA_GROUP_ID, seedGroup);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, cloneInfo);
    dataMgr->tempBundleInfos_.emplace(BUNDLE_NAME, primaryInfo);
    ScopeGuard bundleInfoGuard([&] {
        dataMgr->bundleInfos_.erase(BUNDLE_NAME);
        dataMgr->tempBundleInfos_.erase(BUNDLE_NAME);
    });

    InstallParam installParam;
    installParam.userId = TEST_USERID;
    installParam.isPreInstallApp = true;
    int32_t uid = Constants::INVALID_UID;
    ErrCode ret = installer.InnerProcessInstallByPreInstallInfo(BUNDLE_NAME, installParam, uid);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(installer.crossModeFetchTruth_);
    // the new user's bundle info was committed on the re-fetched primary (temp side)
    EXPECT_TRUE(dataMgr->tempBundleInfos_[BUNDLE_NAME].HasInnerBundleUserInfo(TEST_USERID));

    auto hiddenInfos = dataMgr->tempBundleInfos_[BUNDLE_NAME].GetDataGroupInfos();
    ASSERT_NE(hiddenInfos.find(DUAL_MODE_DATA_GROUP_ID), hiddenInfos.end());
    bool hasNewUser = false;
    for (const auto &info : hiddenInfos[DUAL_MODE_DATA_GROUP_ID]) {
        if (info.userId == TEST_USERID) {
            hasNewUser = true;
            EXPECT_EQ(info.uuid, DUAL_MODE_DATA_GROUP_UUID);
        }
    }
    EXPECT_TRUE(hasNewUser);
    EXPECT_TRUE(dataMgr->bundleInfos_[BUNDLE_NAME].GetDataGroupInfos().empty());
}

/**
 * @tc.number: InnerProcessInstallByPreInstallInfo_0620
 * @tc.name: test preinstall recovery falls back to fresh install when the primary is absent
 * @tc.desc: 1.Secondary mode + original-name input with the clone visible but no primary in
 *           tempBundleInfos_: the re-fetch fails and the flow must treat the app as not
 *           installed (fallback to fresh install) instead of silently creating the new user's
 *           data on the clone; with no preinstall paths available the fresh-install branch
 *           reports RECOVER_INVALID_BUNDLE_NAME
 */
HWTEST_F(BmsDualModeInstallTest, InnerProcessInstallByPreInstallInfo_0620, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->dataStorage_ = std::make_shared<BundleDataStorageSpy>();
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    // clone visible, primary absent from tempBundleInfos_
    InnerBundleInfo cloneInfo = MakeCat7Info(true);
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    cloneInfo.SetBaseApplicationInfo(appInfo);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, cloneInfo);
    ScopeGuard bundleInfoGuard([&] { dataMgr->bundleInfos_.erase(BUNDLE_NAME); });

    InstallParam installParam;
    installParam.userId = TEST_USERID;
    installParam.isPreInstallApp = true;
    int32_t uid = Constants::INVALID_UID;
    // the fallback branch must be taken (not the update path on the clone): without preinstall
    // bundle paths the fresh-install lookup fails with RECOVER_INVALID_BUNDLE_NAME
    EXPECT_EQ(installer.InnerProcessInstallByPreInstallInfo(BUNDLE_NAME, installParam, uid),
        ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME);
    // no user data was created on the visible clone
    EXPECT_FALSE(dataMgr->bundleInfos_[BUNDLE_NAME].HasInnerBundleUserInfo(TEST_USERID));
}

/**
 * @tc.number: CreateDataGroupDirs_CrossMode_0100
 * @tc.name: test CreateDataGroupDirs generates data group infos on the hidden variant
 * @tc.desc: 1.Fan-out secondary pass (role=SECONDARY) in primary mode: the fetch routes to
 *           tempBundleInfos_ and captures the truth; CreateDataGroupDirs reuses it so the data
 *           group infos from the provision dataGroupIds land on the hidden clone variant, and
 *           the visible primary variant is not polluted
 */
HWTEST_F(BmsDualModeInstallTest, CreateDataGroupDirs_CrossMode_0100, Function | SmallTest | Level0)
{
    EnablePrimaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->dataStorage_ = std::make_shared<BundleDataStorageSpy>();
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    installer.dualModeInstallRole_ = DualModeInstallRole::SECONDARY;
    installer.userId_ = TEST_USERID;
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, MakeCat7Info(false));
    dataMgr->tempBundleInfos_.emplace(BUNDLE_NAME, MakeCat7Info(true));
    ScopeGuard bundleInfoGuard([&] {
        dataMgr->bundleInfos_.erase(BUNDLE_NAME);
        dataMgr->tempBundleInfos_.erase(BUNDLE_NAME);
    });

    // fetch: role=SECONDARY in primary mode is cross-mode; truth is captured for the task
    InnerBundleInfo oldInfo;
    bool isAppExist = false;
    EXPECT_TRUE(installer.InitTempBundleFromCache(oldInfo, isAppExist, BUNDLE_NAME));
    EXPECT_TRUE(isAppExist);
    EXPECT_TRUE(oldInfo.IsDualModeCloneApp());
    EXPECT_TRUE(installer.crossModeFetchTruth_);

    // commit segment: CreateDataGroupDirs reuses the captured truth
    Security::Verify::HapVerifyResult verifyResult;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.bundleInfo.bundleName = BUNDLE_NAME;
    provisionInfo.bundleInfo.dataGroupIds = { DUAL_MODE_DATA_GROUP_ID };
    verifyResult.SetProvisionInfo(provisionInfo);
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults = { verifyResult };
    InnerBundleInfo emptyOldInfo;
    EXPECT_EQ(installer.CreateDataGroupDirs(hapVerifyResults, emptyOldInfo), ERR_OK);

    // the data group infos land on the hidden clone variant with a legal uid encoding
    // (fresh dataMgr: the first free uniqueId is 1)
    auto tempInfos = dataMgr->tempBundleInfos_[BUNDLE_NAME].GetDataGroupInfos();
    ASSERT_NE(tempInfos.find(DUAL_MODE_DATA_GROUP_ID), tempInfos.end());
    ASSERT_FALSE(tempInfos[DUAL_MODE_DATA_GROUP_ID].empty());
    const auto &generated = tempInfos[DUAL_MODE_DATA_GROUP_ID][0];
    EXPECT_EQ(generated.userId, TEST_USERID);
    EXPECT_EQ(generated.uid, TEST_USERID * Constants::BASE_USER_RANGE + 1 + 100000);
    EXPECT_EQ(generated.uid, generated.gid);
    EXPECT_FALSE(generated.uuid.empty());
    EXPECT_TRUE(dataMgr->bundleInfos_[BUNDLE_NAME].GetDataGroupInfos().empty());
}

/**
 * @tc.number: MarkInstallFinish_CrossMode_0100
 * @tc.name: test MarkInstallFinish commits the bundle info on the hidden variant
 * @tc.desc: 1.Cross-mode update: with the captured truth=true, MarkInstallFinish routes
 *           UpdateInnerBundleInfo to tempBundleInfos_; the hidden variant is committed ENABLED
 *           and the visible map stays untouched
 */
HWTEST_F(BmsDualModeInstallTest, MarkInstallFinish_CrossMode_0100, Function | SmallTest | Level0)
{
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->dataStorage_ = std::make_shared<BundleDataStorageSpy>();
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    installer.crossModeFetchTruth_ = true;  // simulate a cross-mode fetch
    InnerBundleInfo cloneInfo = MakeCat7Info(true);
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    cloneInfo.SetBaseApplicationInfo(appInfo);
    cloneInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::DISABLED);
    dataMgr->tempBundleInfos_.emplace(BUNDLE_NAME, cloneInfo);
    ScopeGuard bundleInfoGuard([&] { dataMgr->tempBundleInfos_.erase(BUNDLE_NAME); });
    installer.tempInfo_.SetTempBundleInfo(cloneInfo);

    // empty module path map: no SPM session is started in this test, so the session commit is a
    // no-op returning ERR_OK and the assertion still pins the routing behavior
    std::map<std::string, std::string> modulePathMap;
    EXPECT_EQ(installer.MarkInstallFinish(modulePathMap), ERR_OK);
    EXPECT_EQ(dataMgr->tempBundleInfos_[BUNDLE_NAME].GetBundleStatus(),
        InnerBundleInfo::BundleStatus::ENABLED);
    EXPECT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 0u);
}

/**
 * @tc.number: MarkInstallFinish_CrossMode_0200
 * @tc.name: test MarkInstallFinish fresh-install commit lands on the hidden variant
 * @tc.desc: 1.Cross-mode fresh install (isAppExist_=false + truth=true): AddInnerBundleInfo
 *           must route to tempBundleInfos_ (install state keyed by the clone-prefixed name)
 */
HWTEST_F(BmsDualModeInstallTest, MarkInstallFinish_CrossMode_0200, Function | SmallTest | Level0)
{
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->dataStorage_ = std::make_shared<BundleDataStorageSpy>();
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = false;
    installer.crossModeFetchTruth_ = true;  // simulate a cross-mode fresh install
    InnerBundleInfo cloneInfo = MakeCat7Info(true);
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    cloneInfo.SetBaseApplicationInfo(appInfo);
    cloneInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::DISABLED);
    installer.tempInfo_.SetTempBundleInfo(cloneInfo);
    // AddInnerBundleInfo requires the install state; a clone info keys it by the prefixed name
    dataMgr->installStates_[PREFIXED_NAME] = InstallState::INSTALL_START;
    ScopeGuard stateGuard([&] { dataMgr->installStates_.erase(PREFIXED_NAME); });
    // the committed entry lands in tempBundleInfos_ during the call; clean it up like every
    // other seeded map entry in this file
    ScopeGuard bundleInfoGuard([&] { dataMgr->tempBundleInfos_.erase(BUNDLE_NAME); });

    // empty module path map: no SPM session is started in this test, so the session commit is a
    // no-op returning ERR_OK and the assertion still pins the Add-branch routing behavior
    std::map<std::string, std::string> modulePathMap;
    EXPECT_EQ(installer.MarkInstallFinish(modulePathMap), ERR_OK);
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(dataMgr->tempBundleInfos_[BUNDLE_NAME].GetBundleStatus(),
        InnerBundleInfo::BundleStatus::ENABLED);
    EXPECT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 0u);
}

/**
 * @tc.number: RemoveDataGroupDirs_DualMode_0100
 * @tc.name: test uninstall data group cleanup follows the fetch routing truth
 * @tc.desc: 1.Secondary mode, original-name uninstall: the fetch hits the visible clone variant
 *           in bundleInfos_ (truth=false); the group cleanup driven by the same truth removes
 *           the clone's per-user entries while the hidden primary variant keeps its own
 */
HWTEST_F(BmsDualModeInstallTest, RemoveDataGroupDirs_DualMode_0100, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->dataStorage_ = std::make_shared<BundleDataStorageSpy>();
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    // secondary mode: clone visible in bundleInfos_, primary hidden in tempBundleInfos_,
    // both variants legitimately hold the same data group
    DataGroupInfo sharedGroup;
    sharedGroup.dataGroupId = DUAL_MODE_DATA_GROUP_ID;
    sharedGroup.uuid = DUAL_MODE_DATA_GROUP_UUID;
    sharedGroup.userId = TEST_USERID;
    sharedGroup.uid = TEST_USERID * Constants::BASE_USER_RANGE + 1 + 100000;
    sharedGroup.gid = sharedGroup.uid;
    InnerBundleInfo cloneInfo = MakeCat7Info(true);
    cloneInfo.AddDataGroupInfo(DUAL_MODE_DATA_GROUP_ID, sharedGroup);
    InnerBundleInfo primaryInfo = MakeCat7Info(false);
    primaryInfo.AddDataGroupInfo(DUAL_MODE_DATA_GROUP_ID, sharedGroup);
    dataMgr->bundleInfos_.emplace(BUNDLE_NAME, cloneInfo);
    dataMgr->tempBundleInfos_.emplace(BUNDLE_NAME, primaryInfo);
    ScopeGuard bundleInfoGuard([&] {
        dataMgr->bundleInfos_.erase(BUNDLE_NAME);
        dataMgr->tempBundleInfos_.erase(BUNDLE_NAME);
    });

    InnerBundleInfo oldInfo;
    bool isAppExist = false;
    EXPECT_TRUE(installer.InitTempBundleFromCache(oldInfo, isAppExist, BUNDLE_NAME));
    EXPECT_TRUE(isAppExist);
    EXPECT_TRUE(oldInfo.IsDualModeCloneApp());
    EXPECT_FALSE(installer.crossModeFetchTruth_);

    // the same truth drives the uninstall group cleanup (ProcessBundleUninstall wiring)
    EXPECT_EQ(installer.RemoveDataGroupDirs(BUNDLE_NAME, TEST_USERID, false,
        installer.crossModeFetchTruth_), ERR_OK);

    auto visibleInfos = dataMgr->bundleInfos_[BUNDLE_NAME].GetDataGroupInfos();
    ASSERT_NE(visibleInfos.find(DUAL_MODE_DATA_GROUP_ID), visibleInfos.end());
    EXPECT_TRUE(visibleInfos[DUAL_MODE_DATA_GROUP_ID].empty());
    auto hiddenInfos = dataMgr->tempBundleInfos_[BUNDLE_NAME].GetDataGroupInfos();
    ASSERT_NE(hiddenInfos.find(DUAL_MODE_DATA_GROUP_ID), hiddenInfos.end());
    EXPECT_FALSE(hiddenInfos[DUAL_MODE_DATA_GROUP_ID].empty());
}

// ====================== BaseBundleInstaller::InitTempBundleFromCache ======================
// Clone-key input (+clone-10000+X) is parsed back to the original name for the storage lookup.
// crossMode is decided by IsCrossModeInstall() (fan-out) or, for the user-100 path (role=NONE +
// policy=UNSPECIFIED), by the second branch: a clone-named secondary variant is cross (hidden in
// tempBundleInfos_) when the device is NOT in secondary mode. The second branch is guarded by
// IsDualModeDevice() so a stray clone key on a non-dual-mode device falls through to
// FetchInnerBundleInfo (tempBundleInfos_ is empty there).

static InnerBundleInfo MakeNamedInfo(const std::string &name)
{
    InnerBundleInfo info;
    ApplicationInfo appInfo;
    appInfo.bundleName = name;
    info.SetBaseApplicationInfo(appInfo);
    return info;
}

HWTEST_F(BmsDualModeInstallTest, InitTempBundleFromCache_0100, Function | SmallTest | Level0)
{
    // Non-dual-mode device + clone key (data residue) + package in bundleInfos_ (original name):
    // must fall through to FetchInnerBundleInfo. Before the IsDualModeDevice() guard,
    // !IsSecondaryMode() (always true on non-dual-mode) wrongly set crossMode=true and queried the
    // empty tempBundleInfos_, returning isAppExist=false.
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    BaseBundleInstaller installer;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeNamedInfo(BUNDLE_NAME);
    installer.dataMgr_ = dataMgr;
    InnerBundleInfo info;
    bool isAppExist = false;
    EXPECT_TRUE(installer.InitTempBundleFromCache(info, isAppExist, PREFIXED_NAME));
    EXPECT_TRUE(isAppExist);                         // found via FetchInnerBundleInfo(lookupKey)
    EXPECT_EQ(installer.bundleName_, BUNDLE_NAME);  // clone key parsed back to original name
}

HWTEST_F(BmsDualModeInstallTest, InitTempBundleFromCache_0200, Function | SmallTest | Level0)
{
    // Non-dual-mode device + clone key + package absent: crossMode stays false (not wrongly true),
    // isAppExist=false, bundleName_ normalized to the original name.
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    BaseBundleInstaller installer;
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();  // both maps empty
    InnerBundleInfo info;
    bool isAppExist = true;  // poisoned to detect the pre-fix misclassification
    EXPECT_TRUE(installer.InitTempBundleFromCache(info, isAppExist, PREFIXED_NAME));
    EXPECT_FALSE(isAppExist);
    EXPECT_EQ(installer.bundleName_, BUNDLE_NAME);
}

HWTEST_F(BmsDualModeInstallTest, InitTempBundleFromCache_0300, Function | SmallTest | Level0)
{
    // Dual-mode primary device + clone key: secondary variant is hidden in tempBundleInfos_
    // (original-name key); the second branch sets crossMode=true (NOT secondary mode) ->
    // FetchTempBundleInfo finds it.
    EnablePrimaryMode();
    BaseBundleInstaller installer;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeNamedInfo(BUNDLE_NAME);
    installer.dataMgr_ = dataMgr;
    InnerBundleInfo info;
    bool isAppExist = false;
    EXPECT_TRUE(installer.InitTempBundleFromCache(info, isAppExist, PREFIXED_NAME));
    EXPECT_TRUE(isAppExist);
    EXPECT_EQ(installer.bundleName_, BUNDLE_NAME);
}

HWTEST_F(BmsDualModeInstallTest, InitTempBundleFromCache_0400, Function | SmallTest | Level0)
{
    // Dual-mode secondary device + clone key: secondary variant is visible in bundleInfos_
    // (original-name key); the second branch leaves crossMode=false (IS secondary mode) ->
    // FetchInnerBundleInfo finds it.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeNamedInfo(BUNDLE_NAME);
    installer.dataMgr_ = dataMgr;
    InnerBundleInfo info;
    bool isAppExist = false;
    EXPECT_TRUE(installer.InitTempBundleFromCache(info, isAppExist, PREFIXED_NAME));
    EXPECT_TRUE(isAppExist);
    EXPECT_EQ(installer.bundleName_, BUNDLE_NAME);
}

// ====================== BaseBundleInstaller::DeliveryProfileToCodeSign ======================
// Lines 8530-8532 (dual-mode effective-name selection for DeliverySignProfile):
//   deliveryBundleName = dualModeBundleName_.empty() ? provisionInfo.bundleInfo.bundleName
//                                                     : dualModeBundleName_;
// The mock InstalldClient::DeliverySignProfile returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR for an
// empty bundleName before reaching the service, ERR_OK/error otherwise. By leaving
// provisionInfo.bundleInfo.bundleName empty and toggling dualModeBundleName_, the two ternary
// branches yield distinguishable results without depending on the installd service.

HWTEST_F(BmsDualModeInstallTest, DeliveryProfileToCodeSign_0100, Function | SmallTest | Level0)
{
    // dualModeBundleName_ empty -> true branch -> deliveryBundleName = provision name (empty)
    // -> DeliverySignProfile gets empty name -> mock returns INSTALLD_PARAM_ERROR
    BaseBundleInstaller installer;
    installer.dualModeBundleName_.clear();
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.type = Security::Verify::ProvisionType::DEBUG;  // enter the delivery if-block
    provisionInfo.profileBlockLength = 1;
    provisionInfo.bundleInfo.bundleName = "";  // empty
    provisionInfo.profileBlock = std::make_unique<unsigned char[]>(provisionInfo.profileBlockLength);
    installer.verifyRes_.SetProvisionInfo(provisionInfo);
    EXPECT_EQ(installer.DeliveryProfileToCodeSign(), OHOS::ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

HWTEST_F(BmsDualModeInstallTest, DeliveryProfileToCodeSign_0200, Function | SmallTest | Level0)
{
    // dualModeBundleName_ non-empty -> false branch -> deliveryBundleName = dualModeBundleName_
    // (prefixed, non-empty; the empty provision name must NOT be used) -> name reaches the service
    BaseBundleInstaller installer;
    installer.dualModeBundleName_ = PREFIXED_NAME;  // non-empty
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.type = Security::Verify::ProvisionType::DEBUG;
    provisionInfo.profileBlockLength = 1;
    provisionInfo.bundleInfo.bundleName = "";  // empty, but the false branch must skip it
    provisionInfo.profileBlock = std::make_unique<unsigned char[]>(provisionInfo.profileBlockLength);
    installer.verifyRes_.SetProvisionInfo(provisionInfo);
    // non-empty name reached DeliverySignProfile (not the empty-name PARAM_ERROR path) -> false branch
    EXPECT_NE(installer.DeliveryProfileToCodeSign(), OHOS::ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

// ====================== BundleDataMgr::ClassifyDualModeAppsNoLock ======================
// dataMgr is a process-wide singleton obtained via BundleMgrService; clear bundleInfos_ /
// tempBundleInfos_ before each case to avoid cross-case residue.

HWTEST_F(BmsDualModeInstallTest, ClassifyDualModeAppsNoLock_0100, Function | SmallTest | Level0)
{
    // not a dual-mode device -> early return, bundleInfos_ unchanged
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    std::shared_ptr<BundleDataMgr> dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    dataMgr->bundleInfos_[DualModeHelper::GetDualModeBundleName(BUNDLE_NAME)] = MakeCat7Info(true);
    dataMgr->ClassifyDualModeAppsNoLock();
    EXPECT_EQ(dataMgr->bundleInfos_.size(), 1u);
    EXPECT_TRUE(dataMgr->tempBundleInfos_.empty());
}

HWTEST_F(BmsDualModeInstallTest, ClassifyDualModeAppsNoLock_0200, Function | SmallTest | Level0)
{
    // primary mode (pc + 2in1): prefixed clone app -> moved to tempBundleInfos_ (original-name key)
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_2IN1, ServiceConstants::DUAL_MODE_VALUE_2IN1);
    std::shared_ptr<BundleDataMgr> dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    dataMgr->bundleInfos_[DualModeHelper::GetDualModeBundleName(BUNDLE_NAME)] = MakeCat7Info(true);
    dataMgr->ClassifyDualModeAppsNoLock();
    EXPECT_TRUE(dataMgr->bundleInfos_.empty());
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
}

HWTEST_F(BmsDualModeInstallTest, ClassifyDualModeAppsNoLock_0300, Function | SmallTest | Level0)
{
    // secondary mode (pc + tablet) with both primary (original key) and clone (prefixed key):
    // clone goes to bundleInfos_ (visible), primary swapped to tempBundleInfos_ (hidden)
    EnableSecondaryMode();
    std::shared_ptr<BundleDataMgr> dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeCat7Info(false);  // primary install, original key
    dataMgr->bundleInfos_[DualModeHelper::GetDualModeBundleName(BUNDLE_NAME)] = MakeCat7Info(true);
    dataMgr->ClassifyDualModeAppsNoLock();
    ASSERT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_TRUE(dataMgr->bundleInfos_[BUNDLE_NAME].IsDualModeCloneApp());  // clone visible
    ASSERT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_FALSE(dataMgr->tempBundleInfos_[BUNDLE_NAME].IsDualModeCloneApp());  // primary hidden
}

HWTEST_F(BmsDualModeInstallTest, ClassifyDualModeAppsNoLock_0400, Function | SmallTest | Level0)
{
    // non-different-package app is never classified, stays in bundleInfos_
    EnableSecondaryMode();
    std::shared_ptr<BundleDataMgr> dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    InnerBundleInfo normal;
    normal.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::MAIN_ONLY);
    dataMgr->bundleInfos_[BUNDLE_NAME] = normal;
    dataMgr->ClassifyDualModeAppsNoLock();
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_TRUE(dataMgr->bundleInfos_.empty());
}

HWTEST_F(BmsDualModeInstallTest, ClassifyDualModeAppsNoLock_0500, Function | SmallTest | Level0)
{
    // primary mode: different-package app under original key (non-prefixed) is NOT moved
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_2IN1, ServiceConstants::DUAL_MODE_VALUE_2IN1);
    std::shared_ptr<BundleDataMgr> dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeCat7Info(false);  // original key, not clone
    dataMgr->ClassifyDualModeAppsNoLock();
    EXPECT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_TRUE(dataMgr->tempBundleInfos_.empty());
}

HWTEST_F(BmsDualModeInstallTest, ClassifyDualModeAppsNoLock_0600, Function | SmallTest | Level0)
{
    // secondary mode: different-package primary (original key, non-clone) with NO clone counterpart in
    // tempBundleInfos_. The swap pass (bundle_data_mgr.cpp:386-395) skips it because there is no
    // temp peer to swap with; the tail guard (:397-408) must hide it in tempBundleInfos_.
    // Without that guard the primary would wrongly stay visible in secondary mode.
    EnableSecondaryMode();
    std::shared_ptr<BundleDataMgr> dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeCat7Info(false);  // primary only, no clone installed
    dataMgr->ClassifyDualModeAppsNoLock();
    EXPECT_TRUE(dataMgr->bundleInfos_.empty());  // primary hidden in secondary mode
    ASSERT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_FALSE(dataMgr->tempBundleInfos_[BUNDLE_NAME].IsDualModeCloneApp());  // the hidden primary
}


// ====================== helpers for OTA refresh (driver + persist) tests ======================

// Minimal IBundleDataStorage stub whose SaveStorageBundleInfo always fails, to drive the
// UpdateAppCategoryAndPersist / RefreshStockAppCategories failure (marker-not-set) path without
// touching the real RDB. The other methods are never reached by the refresh path.
class FailingDataStorage : public IBundleDataStorage {
public:
    bool LoadAllData(std::map<std::string, InnerBundleInfo> &infos) override { return false; }
    bool SaveStorageBundleInfo(const InnerBundleInfo &innerBundleInfo) override { return false; }
    ErrCode SaveStorageBundleInfoWithCode(const InnerBundleInfo &innerBundleInfo) override { return 1; }
    bool DeleteStorageBundleInfo(const InnerBundleInfo &innerBundleInfo) override { return false; }
};

// Build an InnerBundleInfo whose single module "entry" has the given deviceTypes and hapPath.
// hapPath drives the erms query dir (architect rule: hapPath minus the file name), so cases that
// assert the queried dir must seed it; empty default keeps dir-agnostic cases unchanged.
static InnerBundleInfo MakeInfoWithDeviceTypes(const std::vector<std::string> &deviceTypes,
    const std::string &hapPath = "")
{
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.deviceTypes = deviceTypes;
    moduleInfo.hapPath = hapPath;
    info.InsertInnerModuleInfo("entry", moduleInfo);
    return info;
}

// Build a BundleDataMgr for refresh tests: real maps, dataStorage_ nulled so
// UpdateAppCategoryAndPersist updates memory and returns true without touching the RDB (matches
// the established pattern in bms_bundle_data_mgr_test_two.cpp / bms_data_mgr_test.cpp).
static std::shared_ptr<BundleDataMgr> MakeRefreshDataMgr()
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->dataStorage_ = nullptr;
    return dataMgr;
}

// An erms query stub that never reports a policy (simulates erms miss / interface failure:
// production falls back to the default policy UNSPECIFIED per requirement).
static DualModeHelper::ErmsCategoryQueryFunc ErmsAlwaysMiss()
{
    return [](const std::string &, const std::string &,
        const std::string &) -> DeviceModeDistributionPolicy {
        return DeviceModeDistributionPolicy::UNSPECIFIED;
    };
}

// Recording IBundleDataStorage stub: SaveStorageBundleInfo records the (bundleName, policy) pair it
// was handed and returns the controllable saveResult. Lets tests observe BOTH that a persist happened
// at all (the explicit-UNSPECIFIED-write contract) and which value was persisted, without the real RDB.
class RecordingDataStorage : public IBundleDataStorage {
public:
    bool LoadAllData(std::map<std::string, InnerBundleInfo> &infos) override { return false; }
    bool SaveStorageBundleInfo(const InnerBundleInfo &innerBundleInfo) override
    {
        savedNames.push_back(innerBundleInfo.GetBundleName());
        savedPolicies.push_back(innerBundleInfo.GetDeviceModeDistributionPolicy());
        return saveResult;
    }
    ErrCode SaveStorageBundleInfoWithCode(const InnerBundleInfo &innerBundleInfo) override { return 1; }
    bool DeleteStorageBundleInfo(const InnerBundleInfo &innerBundleInfo) override { return false; }

    std::vector<std::string> savedNames;
    std::vector<DeviceModeDistributionPolicy> savedPolicies;
    bool saveResult = true;
};

/**
 * @tc.number: QueryAppCategoryFromErms_0100
 * @tc.name: test QueryAppCategoryFromErms guards empty input
 * @tc.desc: erms query is skipped (default policy UNSPECIFIED) when bundleName/bundleDir is
 *           empty; the real dlopen path only behaves deterministically on a device that ships
 *           the erms so, which unit tests must not assume, so only the guard is asserted here.
 */
HWTEST_F(BmsDualModeInstallTest, QueryAppCategoryFromErms_0100, Function | SmallTest | Level0)
{
    EXPECT_EQ(DualModeHelper::QueryAppCategoryFromErms("",
        "/data/app/el1/bundle/public/com.example.app",
        Constants::APP_DISTRIBUTION_TYPE_APP_GALLERY),
        DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_EQ(DualModeHelper::QueryAppCategoryFromErms("com.example.app", "",
        Constants::APP_DISTRIBUTION_TYPE_APP_GALLERY),
        DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_EQ(DualModeHelper::QueryAppCategoryFromErms("", "", ""),
        DeviceModeDistributionPolicy::UNSPECIFIED);
}

/**
 * @tc.number: ToDeviceModePolicy_0100
 * @tc.name: test erms int policy to DeviceModeDistributionPolicy conversion
 * @tc.desc: valid erms values (0..8) map to the enum; out-of-range values (-1, 9) fall back to
 *           UNSPECIFIED (requirement: erms failure/invalid -> default policy 0).
 */
HWTEST_F(BmsDualModeInstallTest, ToDeviceModePolicy_0100, Function | SmallTest | Level0)
{
    EXPECT_EQ(DualModeHelper::ToDeviceModePolicy(0), DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_EQ(DualModeHelper::ToDeviceModePolicy(1), DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_EQ(DualModeHelper::ToDeviceModePolicy(3),
        DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    EXPECT_EQ(DualModeHelper::ToDeviceModePolicy(8),
        DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE);
    EXPECT_EQ(DualModeHelper::ToDeviceModePolicy(-1), DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_EQ(DualModeHelper::ToDeviceModePolicy(9), DeviceModeDistributionPolicy::UNSPECIFIED);
}

/**
 * @tc.number: ResolveStockAppCategory_0100
 * @tc.name: test ResolveStockAppCategory three-way classification (erms-primary, no deviceType)
 * @tc.desc: preinstall+erms-hit -> erms policy; preinstall+erms-miss -> UNSPECIFIED(default);
 *           in-house(enterprise)+erms-hit -> erms policy; other(app_gallery) -> UNSPECIFIED,
 *           erms NOT consulted (performance).
 */
HWTEST_F(BmsDualModeInstallTest, ResolveStockAppCategory_0100, Function | SmallTest | Level0)
{
    // erms-hit stub returns a definitive policy and records the bundleDir it was queried with;
    // erms-miss stub returns UNSPECIFIED.
    std::string seenBundleDir;
    DualModeHelper::ErmsCategoryQueryFunc hitMain = [&seenBundleDir](const std::string &,
        const std::string &bundleDir, const std::string &) -> DeviceModeDistributionPolicy {
        seenBundleDir = bundleDir;
        return DeviceModeDistributionPolicy::MAIN_ONLY;
    };
    DualModeHelper::ErmsCategoryQueryFunc miss = [](const std::string &, const std::string &,
        const std::string &) -> DeviceModeDistributionPolicy {
        return DeviceModeDistributionPolicy::UNSPECIFIED;
    };

    // 1) preinstall + erms hit (MAIN_ONLY) -> MAIN_ONLY; bundleDir = hapPath parent = preset root
    //    (preinstall apps are installed in place, hapPath points at /system/app/<dir>/<x>.hap)
    InnerBundleInfo preInfo = MakeInfoWithDeviceTypes({ "tablet" },
        "/system/app/ExampleApp/Entry-default.hap");
    preInfo.SetIsPreInstallApp(true);
    preInfo.SetAppCodePath("/data/app/el1/bundle/public/com.example.app");
    EXPECT_EQ(DualModeHelper::ResolveStockAppCategory(preInfo, hitMain),
        DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_EQ(seenBundleDir, "/system/app/ExampleApp");

    // 2) preinstall + erms miss -> UNSPECIFIED (default 0)
    EXPECT_EQ(DualModeHelper::ResolveStockAppCategory(preInfo, miss),
        DeviceModeDistributionPolicy::UNSPECIFIED);

    // 3) in-house (enterprise) + erms hit -> erms policy (SUB_ONLY); bundleDir = hapPath parent =
    //    install root (non-preinstall hapPath points at the copy under codePath)
    InnerBundleInfo inHouseInfo = MakeInfoWithDeviceTypes({ "2in1" },
        "/data/app/el1/bundle/public/com.example.inhouse/entry.hap");
    inHouseInfo.SetIsPreInstallApp(false);
    inHouseInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE);
    std::string seenInHouseDir;
    DualModeHelper::ErmsCategoryQueryFunc hitSub = [&seenInHouseDir](const std::string &,
        const std::string &bundleDir, const std::string &) -> DeviceModeDistributionPolicy {
        seenInHouseDir = bundleDir;
        return DeviceModeDistributionPolicy::SUB_ONLY;
    };
    EXPECT_EQ(DualModeHelper::ResolveStockAppCategory(inHouseInfo, hitSub),
        DeviceModeDistributionPolicy::SUB_ONLY);
    EXPECT_EQ(seenInHouseDir, "/data/app/el1/bundle/public/com.example.inhouse");

    // 4) other app (app_gallery, non-preinstall) -> UNSPECIFIED, erms NOT called
    InnerBundleInfo otherInfo = MakeInfoWithDeviceTypes({ "tablet" });
    otherInfo.SetIsPreInstallApp(false);
    otherInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_APP_GALLERY);
    bool ermsCalled = false;
    DualModeHelper::ErmsCategoryQueryFunc mustNotCall = [&](const std::string &, const std::string &,
        const std::string &) -> DeviceModeDistributionPolicy {
        ermsCalled = true;
        return DeviceModeDistributionPolicy::MAIN_ONLY;
    };
    EXPECT_EQ(DualModeHelper::ResolveStockAppCategory(otherInfo, mustNotCall),
        DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_FALSE(ermsCalled);
}

// ResolveStockAppCategory injectable-erms branches (preinstall erms-hit, other-app skip-erms) are
// covered by ResolveStockAppCategory_0100 above, so no separate injectable-only cases are needed.

/**
 * @tc.number: ResolveStockAppCategory_0200
 * @tc.name: test production ResolveStockAppCategory wiring for non-eligible app
 * @tc.desc: production overload (no injected query) on a non-preinstall app_gallery app resolves to
 *           UNSPECIFIED without consulting erms — deterministic regardless of erms availability,
 *           because the eligibility gate runs before the (real) erms query is ever invoked.
 */
HWTEST_F(BmsDualModeInstallTest, ResolveStockAppCategory_0200, Function | SmallTest | Level0)
{
    InnerBundleInfo otherInfo = MakeInfoWithDeviceTypes({ "tablet" });
    otherInfo.SetIsPreInstallApp(false);
    otherInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_APP_GALLERY);
    EXPECT_EQ(DualModeHelper::ResolveStockAppCategory(otherInfo),
        DeviceModeDistributionPolicy::UNSPECIFIED);
}

/**
 * @tc.number: ResolveStockAppCategory_0400
 * @tc.name: test ResolveStockAppCategory with null erms query
 * @tc.desc: eligible (preinstall) app but a null ErmsCategoryQueryFunc -> the !ermsQuery guard
 *           returns UNSPECIFIED instead of invoking the callable (defensive, mirrors production
 *           callers always wiring a non-null query).
 */
HWTEST_F(BmsDualModeInstallTest, ResolveStockAppCategory_0400, Function | SmallTest | Level0)
{
    InnerBundleInfo preInfo = MakeInfoWithDeviceTypes({ "tablet" });
    preInfo.SetIsPreInstallApp(true);
    preInfo.SetAppCodePath("/data/app/el1/bundle/public/com.example.app");
    DualModeHelper::ErmsCategoryQueryFunc nullQuery;  // default-constructed std::function == null
    EXPECT_EQ(DualModeHelper::ResolveStockAppCategory(preInfo, nullQuery),
        DeviceModeDistributionPolicy::UNSPECIFIED);

    // null query is also safe for the non-eligible path (same guard short-circuits on eligibility)
    InnerBundleInfo otherInfo = MakeInfoWithDeviceTypes({ "tablet" });
    otherInfo.SetIsPreInstallApp(false);
    otherInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_APP_GALLERY);
    EXPECT_EQ(DualModeHelper::ResolveStockAppCategory(otherInfo, nullQuery),
        DeviceModeDistributionPolicy::UNSPECIFIED);
}

/**
 * @tc.number: ResolveStockAppCategory_0500
 * @tc.name: test near-miss distribution types are not in-house
 * @tc.desc: only plain "enterprise" counts as in-house (team decision): enterprise_normal /
 *           enterprise_mdm / internaltesting / crowdtesting on a non-preinstall app are NOT
 *           erms-eligible -> UNSPECIFIED and erms is never consulted for them.
 */
HWTEST_F(BmsDualModeInstallTest, ResolveStockAppCategory_0500, Function | SmallTest | Level0)
{
    const std::vector<std::string> notInHouse = { "enterprise_normal", "enterprise_mdm",
        "internaltesting", "crowdtesting" };
    for (const auto &type : notInHouse) {
        InnerBundleInfo info = MakeInfoWithDeviceTypes({ "tablet" });
        info.SetIsPreInstallApp(false);
        info.SetAppDistributionType(type);
        bool ermsCalled = false;
        DualModeHelper::ErmsCategoryQueryFunc mustNotCall = [&](const std::string &,
            const std::string &, const std::string &) -> DeviceModeDistributionPolicy {
            ermsCalled = true;
            return DeviceModeDistributionPolicy::MAIN_ONLY;
        };
        EXPECT_EQ(DualModeHelper::ResolveStockAppCategory(info, mustNotCall),
            DeviceModeDistributionPolicy::UNSPECIFIED) << "type: " << type;
        EXPECT_FALSE(ermsCalled) << "type: " << type;
    }
}

/**
 * @tc.number: ResolveStockAppCategory_0600
 * @tc.name: test erms dir selection across mixed-partition hapPaths
 * @tc.desc: dir = hapPath parent; a preinstall app partially updated online must take its first
 *           hap outside BUNDLE_CODE_DIR (preset partition) regardless of module order; a fully
 *           updated preinstall app and in-house apps take the first hap's parent (install root).
 */
HWTEST_F(BmsDualModeInstallTest, ResolveStockAppCategory_0600, Function | SmallTest | Level0)
{
    auto makeInfo = [](bool isPreInstall, const std::vector<std::string> &hapPaths) {
        InnerBundleInfo info;
        int32_t idx = 0;
        for (const auto &hapPath : hapPaths) {
            InnerModuleInfo moduleInfo;
            moduleInfo.modulePackage = "m" + std::to_string(idx);
            moduleInfo.hapPath = hapPath;
            info.InsertInnerModuleInfo(moduleInfo.modulePackage, moduleInfo);
            idx++;
        }
        info.SetIsPreInstallApp(isPreInstall);
        return info;
    };
    std::string seenDir;
    DualModeHelper::ErmsCategoryQueryFunc record = [&seenDir](const std::string &,
        const std::string &bundleDir, const std::string &) -> DeviceModeDistributionPolicy {
        seenDir = bundleDir;
        return DeviceModeDistributionPolicy::MAIN_ONLY;
    };

    // 1) preinstall partially updated: entry(updated, /data, first in map order) + retained hsp
    //    (/system) -> preset root wins despite the /data module sorting first
    InnerBundleInfo mixed = makeInfo(true, {
        "/data/app/el1/bundle/public/com.example.mix/entry.hap",
        "/system/app/MixApp/zz_feature.hsp" });
    EXPECT_EQ(DualModeHelper::ResolveStockAppCategory(mixed, record),
        DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_EQ(seenDir, "/system/app/MixApp");

    // 2) preinstall fully updated online (all haps under BUNDLE_CODE_DIR) -> accepted
    //    degradation: the /data install root
    InnerBundleInfo updated = makeInfo(true, {
        "/data/app/el1/bundle/public/com.example.upd/entry.hap" });
    EXPECT_EQ(DualModeHelper::ResolveStockAppCategory(updated, record),
        DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_EQ(seenDir, "/data/app/el1/bundle/public/com.example.upd");

    // 3) in-house (non-preinstall): first hap's parent == install root
    InnerBundleInfo inHouse = makeInfo(false, {
        "/data/app/el1/bundle/public/com.example.inhouse/entry.hap",
        "/data/app/el1/bundle/public/com.example.inhouse/feature.hsp" });
    inHouse.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE);
    EXPECT_EQ(DualModeHelper::ResolveStockAppCategory(inHouse, record),
        DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_EQ(seenDir, "/data/app/el1/bundle/public/com.example.inhouse");
}

// ====================== BundleDataMgr::UpdateAppCategoryAndPersist ==========================
// Sets policy on the bundleInfos_ entry; dataStorage_ null -> persist skipped, returns true.
HWTEST_F(BmsDualModeInstallTest, UpdateAppCategoryAndPersist_BundleInfos_0100, Function | SmallTest | Level0)
{
    auto dataMgr = MakeRefreshDataMgr();
    InnerBundleInfo info;
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;

    EXPECT_TRUE(dataMgr->UpdateAppCategoryAndPersist(BUNDLE_NAME, DeviceModeDistributionPolicy::MAIN_ONLY));
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::MAIN_ONLY);
}

// tempBundleInfos_ entry is also updatable (driver currently only feeds bundleInfos_, but the
// method must handle both maps).
HWTEST_F(BmsDualModeInstallTest, UpdateAppCategoryAndPersist_TempBundleInfos_0200, Function | SmallTest | Level0)
{
    auto dataMgr = MakeRefreshDataMgr();
    InnerBundleInfo info;
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = info;

    EXPECT_TRUE(dataMgr->UpdateAppCategoryAndPersist(BUNDLE_NAME, DeviceModeDistributionPolicy::SUB_ONLY));
    EXPECT_EQ(dataMgr->tempBundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::SUB_ONLY);
}

// Unknown bundleName -> false, nothing changes.
HWTEST_F(BmsDualModeInstallTest, UpdateAppCategoryAndPersist_NotFound_0300, Function | SmallTest | Level0)
{
    auto dataMgr = MakeRefreshDataMgr();
    EXPECT_FALSE(dataMgr->UpdateAppCategoryAndPersist("no.such.app",
        DeviceModeDistributionPolicy::MAIN_ONLY));
}

// Empty bundleName -> false.
HWTEST_F(BmsDualModeInstallTest, UpdateAppCategoryAndPersist_EmptyName_0400, Function | SmallTest | Level0)
{
    auto dataMgr = MakeRefreshDataMgr();
    EXPECT_FALSE(dataMgr->UpdateAppCategoryAndPersist("",
        DeviceModeDistributionPolicy::MAIN_ONLY));
}

// SaveStorageBundleInfo failure (FailingDataStorage) -> returns false.
HWTEST_F(BmsDualModeInstallTest, UpdateAppCategoryAndPersist_PersistFail_0500, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->dataStorage_ = std::make_shared<FailingDataStorage>();
    InnerBundleInfo info;
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;

    EXPECT_FALSE(dataMgr->UpdateAppCategoryAndPersist(BUNDLE_NAME,
        DeviceModeDistributionPolicy::MAIN_ONLY));
}

// Persist success (RecordingDataStorage, save -> true) -> returns true, the saved info carries the
// NEW policy, and the in-memory entry is updated (both effects observable via the recording stub).
HWTEST_F(BmsDualModeInstallTest, UpdateAppCategoryAndPersist_PersistSuccess_0600, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    auto storage = std::make_shared<RecordingDataStorage>();
    dataMgr->dataStorage_ = storage;
    InnerBundleInfo info = MakeNamedInfo(BUNDLE_NAME);
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;

    EXPECT_TRUE(dataMgr->UpdateAppCategoryAndPersist(BUNDLE_NAME,
        DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE));
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE);
    ASSERT_EQ(storage->savedNames.size(), 1u);
    EXPECT_EQ(storage->savedNames.front(), BUNDLE_NAME);
    EXPECT_EQ(storage->savedPolicies.front(), DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE);
}

// tempBundleInfos_ entry + failing storage -> false (temp-map persist-failure branch).
HWTEST_F(BmsDualModeInstallTest, UpdateAppCategoryAndPersist_TempPersistFail_0700, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->dataStorage_ = std::make_shared<FailingDataStorage>();
    InnerBundleInfo info;
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = info;

    EXPECT_FALSE(dataMgr->UpdateAppCategoryAndPersist(BUNDLE_NAME,
        DeviceModeDistributionPolicy::MAIN_ONLY));
}

// tempBundleInfos_ entry + succeeding storage -> true and the temp entry's policy is persisted.
HWTEST_F(BmsDualModeInstallTest, UpdateAppCategoryAndPersist_TempPersistSuccess_0800, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    auto storage = std::make_shared<RecordingDataStorage>();
    dataMgr->dataStorage_ = storage;
    InnerBundleInfo info = MakeNamedInfo(BUNDLE_NAME);
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = info;

    EXPECT_TRUE(dataMgr->UpdateAppCategoryAndPersist(BUNDLE_NAME,
        DeviceModeDistributionPolicy::SUB_ONLY));
    EXPECT_EQ(dataMgr->tempBundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::SUB_ONLY);
    ASSERT_EQ(storage->savedNames.size(), 1u);
    EXPECT_EQ(storage->savedNames.front(), BUNDLE_NAME);
    EXPECT_EQ(storage->savedPolicies.front(), DeviceModeDistributionPolicy::SUB_ONLY);
}

// ====================== BMSEventHandler OTA stock-app category refresh (12079) ======================
// Covers the reboot-mounted refresh end-to-end via the singleton (mock BmsParam is an in-memory
// map). Private methods are reachable via #define private public; EnsureBmsParam lazily installs
// the mock; RefreshHandler is process-lifetime; each case clears the process-global marker key.

namespace {
const std::string STOCK_CATEGORY_MARKER = "dualModeStockCategoryRefreshedV2";
const int64_t REFRESH_WAIT_MS = 5000;      // generous poll deadline for the detached thread
const int64_t REFRESH_SETTLE_MS = 500;     // bounded wait on the "must NOT run" paths

// Lazily install and return the singleton service's (mocked) BmsParam.
std::shared_ptr<BmsParam> EnsureBmsParam()
{
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    if (service->bmsParam_ == nullptr) {
        service->bmsParam_ = std::make_shared<BmsParam>();
    }
    return service->bmsParam_;
}

// Process-lifetime BMSEventHandler for the detached-thread cases (captured `this` stays valid).
std::shared_ptr<BMSEventHandler> RefreshHandler()
{
    static auto handler = std::make_shared<BMSEventHandler>();
    return handler;
}

void ClearStockCategoryMarker()
{
    EnsureBmsParam()->DeleteBmsParam(STOCK_CATEGORY_MARKER);
}

// Poll cond() every 20ms until true or the deadline elapses; returns the final cond() value.
bool PollUntil(const std::function<bool()> &cond, int64_t timeoutMs)
{
    constexpr int64_t stepMs = 20;
    for (int64_t waited = 0; waited < timeoutMs; waited += stepMs) {
        if (cond()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(stepMs));
    }
    return cond();
}

}  // namespace

// ====================== BMSEventHandler::IsStockCategoryRefreshed / SaveStockCategoryRefreshedFlag =====

HWTEST_F(BmsDualModeInstallTest, IsStockCategoryRefreshed_0100, Function | SmallTest | Level0)
{
    // marker key absent -> false (pass has not run yet)
    ClearStockCategoryMarker();
    EXPECT_FALSE(RefreshHandler()->IsStockCategoryRefreshed());
}

HWTEST_F(BmsDualModeInstallTest, IsStockCategoryRefreshed_0200, Function | SmallTest | Level0)
{
    // marker key present -> true (any value counts: GetBmsParam only fails when the key is absent)
    ClearStockCategoryMarker();
    ASSERT_TRUE(EnsureBmsParam()->SaveBmsParam(STOCK_CATEGORY_MARKER, "true"));
    EXPECT_TRUE(RefreshHandler()->IsStockCategoryRefreshed());
    ClearStockCategoryMarker();
}

HWTEST_F(BmsDualModeInstallTest, IsStockCategoryRefreshed_NullBmsParam_0300, Function | SmallTest | Level0)
{
    // bmsParam_ null (service not Init()ed) -> defensive false; restored afterwards
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto saved = service->bmsParam_;
    service->bmsParam_ = nullptr;
    EXPECT_FALSE(RefreshHandler()->IsStockCategoryRefreshed());
    service->bmsParam_ = saved;
}

HWTEST_F(BmsDualModeInstallTest, SaveStockCategoryRefreshedFlag_0100, Function | SmallTest | Level0)
{
    // save succeeds (mock) -> true, and the round trip IsStockCategoryRefreshed observes it
    ClearStockCategoryMarker();
    EXPECT_TRUE(RefreshHandler()->SaveStockCategoryRefreshedFlag());
    EXPECT_TRUE(RefreshHandler()->IsStockCategoryRefreshed());
    ClearStockCategoryMarker();
}

HWTEST_F(BmsDualModeInstallTest, SaveStockCategoryRefreshedFlag_NullBmsParam_0200, Function | SmallTest | Level0)
{
    // bmsPara null -> defensive false; restored afterwards
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto saved = service->bmsParam_;
    service->bmsParam_ = nullptr;
    EXPECT_FALSE(RefreshHandler()->SaveStockCategoryRefreshedFlag());
    service->bmsParam_ = saved;
}

// ====================== BMSEventHandler::ProcessRefreshStockAppCategory ======================
// Each case wires service->dataMgr_ / bmsParam_ / the DualModeHelper cache first (the detached
// thread re-reads the singleton). "Must NOT run" cases hold their gate open for the whole case, so
// assertions hold under any scheduling; the settle wait only covers thread startup.

HWTEST_F(BmsDualModeInstallTest, ProcessRefreshStockAppCategory_NullDataMgr_0100, Function | SmallTest | Level0)
{
    // dataMgr null -> thread exits at the first guard; nothing refreshed, marker untouched
    ClearStockCategoryMarker();
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto saved = service->dataMgr_;
    service->dataMgr_ = nullptr;
    RefreshHandler()->ProcessRefreshStockAppCategory();
    std::this_thread::sleep_for(std::chrono::milliseconds(REFRESH_SETTLE_MS));
    EXPECT_FALSE(RefreshHandler()->IsStockCategoryRefreshed());
    service->dataMgr_ = saved;
    ClearStockCategoryMarker();
}

HWTEST_F(BmsDualModeInstallTest, ProcessRefreshStockAppCategory_NonDualMode_0200, Function | SmallTest | Level0)
{
    // not a dual-mode device (SetUp cleared the cache) -> fast-path gate returns before the preset
    // map is even built; pending app untouched and marker NOT set (a later single->dual OTA retriggers)
    ClearStockCategoryMarker();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    InnerBundleInfo pending = MakeNamedInfo("com.example.refresh.pending");
    pending.SetIsPreInstallApp(true);
    pending.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->bundleInfos_["com.example.refresh.pending"] = pending;
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto saved = service->dataMgr_;
    service->dataMgr_ = dataMgr;

    RefreshHandler()->ProcessRefreshStockAppCategory();
    std::this_thread::sleep_for(std::chrono::milliseconds(REFRESH_SETTLE_MS));
    EXPECT_EQ(dataMgr->bundleInfos_["com.example.refresh.pending"].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNSPECIFIED);  // untouched
    EXPECT_FALSE(RefreshHandler()->IsStockCategoryRefreshed());

    service->dataMgr_ = saved;
    ClearStockCategoryMarker();
}

HWTEST_F(BmsDualModeInstallTest, ProcessRefreshStockAppCategory_MarkerAlreadySet_0300, Function | SmallTest | Level0)
{
    // dual-mode device but the pass already completed (marker set) -> gate returns; pending app
    // untouched (idempotence across reboots)
    EnableSecondaryMode();
    ClearStockCategoryMarker();
    ASSERT_TRUE(EnsureBmsParam()->SaveBmsParam(STOCK_CATEGORY_MARKER, "true"));
    auto dataMgr = std::make_shared<BundleDataMgr>();
    InnerBundleInfo pending = MakeNamedInfo("com.example.refresh.pending");
    pending.SetIsPreInstallApp(true);
    pending.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->bundleInfos_["com.example.refresh.pending"] = pending;
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto saved = service->dataMgr_;
    service->dataMgr_ = dataMgr;

    RefreshHandler()->ProcessRefreshStockAppCategory();
    std::this_thread::sleep_for(std::chrono::milliseconds(REFRESH_SETTLE_MS));
    EXPECT_EQ(dataMgr->bundleInfos_["com.example.refresh.pending"].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNSPECIFIED);  // untouched
    EXPECT_TRUE(RefreshHandler()->IsStockCategoryRefreshed());  // marker still set

    service->dataMgr_ = saved;
    ClearStockCategoryMarker();
}

// ====================== DualModeHelper::RefreshStockAppCategories (driver) ==================
// Drives the OTA refresh loop with injected marker funcs + erms lambda (no BmsParam / real erms).

// Non-dual-mode device -> no-op (no apps touched, marker not set).
HWTEST_F(BmsDualModeInstallTest, Refresh_NonDualModeDevice_NoOp_0100, Function | SmallTest | Level0)
{
    // SetUp() cleared the cache -> not a dual-mode device.
    auto dataMgr = MakeRefreshDataMgr();
    InnerBundleInfo info = MakeInfoWithDeviceTypes({ "tablet" });
    info.SetIsPreInstallApp(true);
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    bool markerSet = false;
    DualModeHelper::RefreshStockAppCategories(*dataMgr,
        [&]() { return markerSet; }, [&]() { markerSet = true; },
        [](const std::string &, const std::string &, const std::string &) -> DeviceModeDistributionPolicy {
            return DeviceModeDistributionPolicy::MAIN_ONLY;
        });
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_FALSE(markerSet);
}

// Dual-mode + marker already set -> no-op (skip whole pass).
HWTEST_F(BmsDualModeInstallTest, Refresh_MarkerSet_NoOp_0200, Function | SmallTest | Level0)
{
    EnableSecondaryMode();  // dual-mode device
    auto dataMgr = MakeRefreshDataMgr();
    InnerBundleInfo info = MakeInfoWithDeviceTypes({ "tablet" });
    info.SetIsPreInstallApp(true);
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    DualModeHelper::RefreshStockAppCategories(*dataMgr,
        []() { return true; }, []() {},  // marker already set
        ErmsAlwaysMiss());
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNSPECIFIED);
}

// Dual-mode, fresh, preinstall + erms hit -> persist real policy + set marker.
HWTEST_F(BmsDualModeInstallTest, Refresh_PreInstallErmsHit_Persist_SetMarker_0300, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = MakeRefreshDataMgr();
    InnerBundleInfo info = MakeInfoWithDeviceTypes({ "tablet" });
    info.SetIsPreInstallApp(true);
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    bool markerSet = false;
    DualModeHelper::RefreshStockAppCategories(*dataMgr,
        [&]() { return markerSet; }, [&]() { markerSet = true; },
        [](const std::string &, const std::string &, const std::string &) -> DeviceModeDistributionPolicy {
            return DeviceModeDistributionPolicy::MAIN_ONLY;  // erms hit
        });
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_TRUE(markerSet);
}

// Dual-mode, fresh, preinstall + erms miss (erms unavailable) -> resolves the default 0, which is
// NOT persisted (value-equals the never-touched default), marker set.
HWTEST_F(BmsDualModeInstallTest, Refresh_PreInstallErmsMiss_Default_SetMarker_0400, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    auto storage = std::make_shared<RecordingDataStorage>();
    dataMgr->dataStorage_ = storage;
    InnerBundleInfo info = MakeInfoWithDeviceTypes({ "tablet" });
    info.SetIsPreInstallApp(true);
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    bool markerSet = false;
    DualModeHelper::RefreshStockAppCategories(*dataMgr,
        [&]() { return markerSet; }, [&]() { markerSet = true; },
        ErmsAlwaysMiss());
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNSPECIFIED);  // erms miss -> default 0, memory untouched
    EXPECT_EQ(storage->savedNames.size(), 0u);  // default resolution -> NO persist at all
    EXPECT_TRUE(markerSet);
}

// Dual-mode, fresh, other app (non-preinstall, app_gallery) -> default 0 resolved but NOT
// persisted, erms NOT called, marker set (decided default is not a failure).
HWTEST_F(BmsDualModeInstallTest, Refresh_OtherApp_Default_NoErms_SetMarker_0500, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    auto storage = std::make_shared<RecordingDataStorage>();
    dataMgr->dataStorage_ = storage;
    InnerBundleInfo info = MakeInfoWithDeviceTypes({ "tablet" });
    info.SetIsPreInstallApp(false);
    info.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_APP_GALLERY);
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    bool markerSet = false;
    bool ermsCalled = false;
    DualModeHelper::RefreshStockAppCategories(*dataMgr,
        [&]() { return markerSet; }, [&]() { markerSet = true; },
        [&](const std::string &, const std::string &, const std::string &) -> DeviceModeDistributionPolicy {
            ermsCalled = true;
            return DeviceModeDistributionPolicy::MAIN_ONLY;
        });
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNSPECIFIED);  // default 0, not overwritten by a real policy
    EXPECT_FALSE(ermsCalled);  // other app must NOT trigger erms (performance)
    EXPECT_EQ(storage->savedNames.size(), 0u);  // default resolution -> NO persist at all
    EXPECT_TRUE(markerSet);
}

// Resume after interrupt: marker unset, one app already has a real policy (skipped), one
// preinstall+erms-hit still UNSPECIFIED -> only the latter is persisted, then marker set.
HWTEST_F(BmsDualModeInstallTest, Refresh_Resume_AfterInterrupt_0600, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = MakeRefreshDataMgr();
    InnerBundleInfo done = MakeInfoWithDeviceTypes({ "tablet" });
    done.SetIsPreInstallApp(true);
    done.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::MAIN_ONLY);  // already refreshed
    InnerBundleInfo todo = MakeInfoWithDeviceTypes({ "tablet" });
    todo.SetIsPreInstallApp(true);
    todo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);  // still pending
    dataMgr->bundleInfos_["com.example.done"] = done;
    dataMgr->bundleInfos_["com.example.todo"] = todo;
    bool markerSet = false;
    DualModeHelper::RefreshStockAppCategories(*dataMgr,
        [&]() { return markerSet; }, [&]() { markerSet = true; },
        [](const std::string &, const std::string &, const std::string &) -> DeviceModeDistributionPolicy {
            return DeviceModeDistributionPolicy::MAIN_ONLY;
        });
    EXPECT_EQ(dataMgr->bundleInfos_["com.example.done"].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::MAIN_ONLY);  // untouched
    EXPECT_EQ(dataMgr->bundleInfos_["com.example.todo"].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::MAIN_ONLY);  // refreshed this boot
    EXPECT_TRUE(markerSet);
}

// Persist failure -> marker NOT set (will retry next reboot).
HWTEST_F(BmsDualModeInstallTest, Refresh_PersistFail_MarkerNotSet_0700, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->dataStorage_ = std::make_shared<FailingDataStorage>();  // persist always fails
    InnerBundleInfo info = MakeInfoWithDeviceTypes({ "tablet" });
    info.SetIsPreInstallApp(true);
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    bool markerSet = false;
    DualModeHelper::RefreshStockAppCategories(*dataMgr,
        [&]() { return markerSet; }, [&]() { markerSet = true; },
        [](const std::string &, const std::string &, const std::string &) -> DeviceModeDistributionPolicy {
            return DeviceModeDistributionPolicy::MAIN_ONLY;  // erms hit, but persist fails
        });
    EXPECT_FALSE(markerSet);  // persist failed -> marker NOT set -> retries next boot
}

// Null marker funcs: isMarkerSet=null proceeds with the refresh (guard is `isMarkerSet && ...`);
// markDone=null on an all-Ok pass must not crash (guarded by `allOk && markDone`).
HWTEST_F(BmsDualModeInstallTest, Refresh_NullMarkerFuncs_0800, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = MakeRefreshDataMgr();
    InnerBundleInfo info = MakeInfoWithDeviceTypes({ "tablet" });
    info.SetIsPreInstallApp(true);
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    DualModeHelper::RefreshStockAppCategories(*dataMgr,
        nullptr, nullptr,  // both marker funcs null
        [](const std::string &, const std::string &, const std::string &) -> DeviceModeDistributionPolicy {
            return DeviceModeDistributionPolicy::MAIN_ONLY;
        });
    // refresh ran to completion despite the null marker funcs
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::MAIN_ONLY);
}

// App vanished before its Fetch (empty-string map key: GetAllBundleName yields it, FetchInnerBundleInfo
// rejects it) -> skipped WITHOUT failing allOk, so the pass still completes and sets the marker.
HWTEST_F(BmsDualModeInstallTest, Refresh_VanishedApp_EmptyKey_Skipped_0900, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = MakeRefreshDataMgr();
    dataMgr->bundleInfos_[""] = MakeInfoWithDeviceTypes({ "tablet" });  // "vanished" entry
    InnerBundleInfo pending = MakeInfoWithDeviceTypes({ "tablet" });
    pending.SetIsPreInstallApp(true);
    pending.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->bundleInfos_["com.example.pending"] = pending;
    bool markerSet = false;
    DualModeHelper::RefreshStockAppCategories(*dataMgr,
        [&]() { return markerSet; }, [&]() { markerSet = true; },
        [](const std::string &, const std::string &, const std::string &) -> DeviceModeDistributionPolicy {
            return DeviceModeDistributionPolicy::MAIN_ONLY;
        });
    EXPECT_EQ(dataMgr->bundleInfos_["com.example.pending"].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::MAIN_ONLY);  // healthy app still refreshed
    EXPECT_TRUE(markerSet);  // vanished app is terminal, NOT a refresh failure
}

// Persist contract (decided 2026-08-29): only NON-default resolutions are persisted; default (0)
// resolutions for erms misses / non-eligible apps are value-equal to the untouched default and are
// skipped. Driven with a RecordingDataStorage so the persist/no-persist split is observable;
// already-categorized apps are not re-saved.
HWTEST_F(BmsDualModeInstallTest, Refresh_OnlyNonDefaultPersisted_1000, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    auto storage = std::make_shared<RecordingDataStorage>();
    dataMgr->dataStorage_ = storage;

    InnerBundleInfo preMiss = MakeNamedInfo("com.example.preinstall.miss");
    preMiss.SetIsPreInstallApp(true);
    preMiss.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->bundleInfos_["com.example.preinstall.miss"] = preMiss;

    InnerBundleInfo preHit = MakeNamedInfo("com.example.preinstall.hit");
    preHit.SetIsPreInstallApp(true);
    preHit.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->bundleInfos_["com.example.preinstall.hit"] = preHit;

    InnerBundleInfo other = MakeNamedInfo("com.example.other");
    other.SetIsPreInstallApp(false);
    other.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_APP_GALLERY);
    other.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->bundleInfos_["com.example.other"] = other;

    InnerBundleInfo done = MakeNamedInfo("com.example.done");
    done.SetIsPreInstallApp(true);
    done.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::MAIN_ONLY);  // already set
    dataMgr->bundleInfos_["com.example.done"] = done;

    bool markerSet = false;
    DualModeHelper::RefreshStockAppCategories(*dataMgr,
        [&]() { return markerSet; }, [&]() { markerSet = true; },
        [](const std::string &bundleName, const std::string &, const std::string &) ->
            DeviceModeDistributionPolicy {
            return bundleName == "com.example.preinstall.hit"
                ? DeviceModeDistributionPolicy::SUB_ONLY      // erms hit
                : DeviceModeDistributionPolicy::UNSPECIFIED;  // erms miss
        });

    // hit -> erms value persisted; miss & other -> default resolved, NOT persisted; done -> untouched
    EXPECT_EQ(dataMgr->bundleInfos_["com.example.preinstall.hit"].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::SUB_ONLY);
    EXPECT_EQ(dataMgr->bundleInfos_["com.example.preinstall.miss"].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_EQ(dataMgr->bundleInfos_["com.example.other"].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_EQ(dataMgr->bundleInfos_["com.example.done"].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::MAIN_ONLY);
    // exactly the erms-hit app was persisted; miss / other resolved the default and produced no
    // save at all; the already-categorized app was not re-saved
    ASSERT_EQ(storage->savedNames.size(), 1u);
    EXPECT_EQ(storage->savedNames[0], "com.example.preinstall.hit");
    EXPECT_EQ(storage->savedPolicies[0], DeviceModeDistributionPolicy::SUB_ONLY);
    EXPECT_TRUE(markerSet);
}

// Loop scope contract: only bundleInfos_ is iterated (tempBundleInfos_ holds already-categorized
// apps of the other mode). A temp-only app is never touched by the OTA pass.
HWTEST_F(BmsDualModeInstallTest, Refresh_TempOnlyApp_NotRefreshed_1100, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = MakeRefreshDataMgr();
    InnerBundleInfo tempOnly = MakeInfoWithDeviceTypes({ "tablet" });
    tempOnly.SetIsPreInstallApp(true);
    tempOnly.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNSPECIFIED);
    dataMgr->tempBundleInfos_["com.example.temponly"] = tempOnly;
    bool markerSet = false;
    DualModeHelper::RefreshStockAppCategories(*dataMgr,
        [&]() { return markerSet; }, [&]() { markerSet = true; },
        [](const std::string &, const std::string &, const std::string &) -> DeviceModeDistributionPolicy {
            return DeviceModeDistributionPolicy::MAIN_ONLY;
        });
    EXPECT_EQ(dataMgr->tempBundleInfos_["com.example.temponly"].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNSPECIFIED);  // untouched
    EXPECT_TRUE(markerSet);  // empty bundleInfos_ -> trivially complete
}

// ====================== ResourceInfo::GetOriginalKey (extensionAbilityType branch, resource_info.cpp:70-72) =====
// GetOriginalKey mirrors GetKey()'s assembly (bundleName[/module/ability], optional "_index"
// prefix, optional "+extensionType" suffix) but NEVER prepends the "+clone-10000+" clone prefix —
// BundleResourceIconRdb keeps keys on the original bundleName. Cases focus on the
// extensionAbilityType_ append (lines 70-72) and the no-prefix guarantee for clone apps.

HWTEST_F(BmsDualModeInstallTest, ResourceInfo_GetOriginalKey_0100, Function | SmallTest | Level0)
{
    // Bundle-level key: bundleName only.
    ResourceInfo info;
    info.bundleName_ = BUNDLE_NAME;
    EXPECT_EQ(info.GetOriginalKey(), BUNDLE_NAME);
}

HWTEST_F(BmsDualModeInstallTest, ResourceInfo_GetOriginalKey_0200, Function | SmallTest | Level0)
{
    // extensionAbilityType_ >= 0 branch (resource_info.cpp:70-72): appends "+" + type at the end.
    ResourceInfo info;
    info.bundleName_ = BUNDLE_NAME;
    info.extensionAbilityType_ = 3;
    EXPECT_EQ(info.GetOriginalKey(), BUNDLE_NAME + "+3");
}

HWTEST_F(BmsDualModeInstallTest, ResourceInfo_GetOriginalKey_0300, Function | SmallTest | Level0)
{
    // Core contract: a dual-mode clone app does NOT get the "+clone-10000+" prefix in GetOriginalKey,
    // while GetKey() still isolates it. This is why BundleResourceIconRdb uses GetOriginalKey.
    ResourceInfo info;
    info.bundleName_ = BUNDLE_NAME;
    info.isDualModeCloneApp_ = true;
    EXPECT_EQ(info.GetOriginalKey(), BUNDLE_NAME);   // original name, no prefix
    EXPECT_EQ(info.GetKey(), PREFIXED_NAME);         // GetKey still isolates the clone
}

HWTEST_F(BmsDualModeInstallTest, ResourceInfo_GetOriginalKey_0400, Function | SmallTest | Level0)
{
    // Full assembly with the extension suffix (lines 70-72): index_bundle/module/ability+type.
    // Clone flag is set but ignored by GetOriginalKey, so no prefix is prepended.
    ResourceInfo info;
    info.bundleName_ = BUNDLE_NAME;
    info.moduleName_ = "m";
    info.abilityName_ = "a";
    info.appIndex_ = 2;
    info.extensionAbilityType_ = 5;
    info.isDualModeCloneApp_ = true;
    EXPECT_EQ(info.GetOriginalKey(), "2_" + BUNDLE_NAME + "/m/a+5");
}

// ====================== ResourceInfo::ParseKey (dual-mode clone-key strip branch, resource_info.cpp:82-88) ======
// ParseKey reverses GetKey(): it first strips a leading "+clone-10000+" prefix (lines 82-88 —
// reusing '+' would otherwise corrupt extension-type parsing), then splits "+extensionType",
// "_index" and "/module/ability". Cases focus on the clone-prefix strip and isDualModeCloneApp_ latch.

HWTEST_F(BmsDualModeInstallTest, ResourceInfo_ParseKey_0100, Function | SmallTest | Level0)
{
    // Dual-mode clone key (resource_info.cpp:82-88): prefix stripped, isDualModeCloneApp_ latched true.
    ResourceInfo info;
    info.ParseKey(PREFIXED_NAME);
    EXPECT_TRUE(info.isDualModeCloneApp_);
    EXPECT_EQ(info.bundleName_, BUNDLE_NAME);
    EXPECT_EQ(info.extensionAbilityType_, -1);
    EXPECT_EQ(info.appIndex_, 0);
}

HWTEST_F(BmsDualModeInstallTest, ResourceInfo_ParseKey_0200, Function | SmallTest | Level0)
{
    // Plain key (no "+clone-10000+" prefix): IsDualModeCloneKey guard is false, so the clone flag
    // stays false and bundleName_ is parsed verbatim.
    ResourceInfo info;
    info.ParseKey(BUNDLE_NAME);
    EXPECT_FALSE(info.isDualModeCloneApp_);
    EXPECT_EQ(info.bundleName_, BUNDLE_NAME);
}

HWTEST_F(BmsDualModeInstallTest, ResourceInfo_ParseKey_0300, Function | SmallTest | Level0)
{
    // Trailing "+type" suffix is parsed as extensionAbilityType_ after the (absent) clone strip.
    ResourceInfo info;
    info.ParseKey(BUNDLE_NAME + "+3");
    EXPECT_FALSE(info.isDualModeCloneApp_);
    EXPECT_EQ(info.bundleName_, BUNDLE_NAME);
    EXPECT_EQ(info.extensionAbilityType_, 3);
}

HWTEST_F(BmsDualModeInstallTest, ResourceInfo_ParseKey_0400, Function | SmallTest | Level0)
{
    // Composite key with module/ability: split on "/" into moduleName_/abilityName_.
    ResourceInfo info;
    info.ParseKey(BUNDLE_NAME + "/m/a");
    EXPECT_FALSE(info.isDualModeCloneApp_);
    EXPECT_EQ(info.bundleName_, BUNDLE_NAME);
    EXPECT_EQ(info.moduleName_, "m");
    EXPECT_EQ(info.abilityName_, "a");
}

// ====================== BundleResourceProcess::GetAllResourceInfo (allTempBundleNames) ======================
// Drive the tempBundleInfos_ loop (bundle_resource_process.cpp:105-120) plus the joint-emptiness guard
// (:75-78), userId guard (:69-72) and null-dataMgr guard (:65-68). GetBundleResourceInfo succeeds for
// any non-empty bundleName with bundleType != SHARED/SKILL (no real hap needed), so the append /
// same-name merge / clone-flag branches are all reachable. The FetchTempBundleInfo-fail branch (:107-109)
// is defensive — the key comes from GetAllTempBundleName over the same map under the same lock, so it
// cannot fail in a single-threaded test; left uncovered by design.

HWTEST_F(BmsDualModeInstallTest, GetAllResourceInfo_0100, Function | SmallTest | Level0)
{
    // both bundleInfos_ and tempBundleInfos_ empty -> early return false (allTempBundleNames.empty()
    // branch of the joint guard, :75-78)
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    std::map<std::string, std::vector<ResourceInfo>> resourceInfos;
    EXPECT_FALSE(BundleResourceProcess::GetAllResourceInfo(TEST_USERID, resourceInfos));
    EXPECT_TRUE(resourceInfos.empty());
}

HWTEST_F(BmsDualModeInstallTest, GetAllResourceInfo_0200, Function | SmallTest | Level0)
{
    // userId not registered -> return false (:69-72); tempBundleInfos_ content never reached
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeResourceInfo(true);
    std::map<std::string, std::vector<ResourceInfo>> resourceInfos;
    EXPECT_FALSE(BundleResourceProcess::GetAllResourceInfo(TEST_USERID + 1, resourceInfos));
    EXPECT_TRUE(resourceInfos.empty());
}

HWTEST_F(BmsDualModeInstallTest, GetAllResourceInfo_0300, Function | SmallTest | Level0)
{
    // tempBundleInfos_ has a clone that exists ONLY in temp (no bundleInfos_ peer). The
    // allTempBundleNames loop (:105-120) must reach it — iterating bundleInfos_ names would miss it
    // Clone -> every ResourceInfo carries isDualModeCloneApp_=true so GetKey()
    // yields the prefixed key.
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeResourceInfo(true);
    std::map<std::string, std::vector<ResourceInfo>> resourceInfos;
    EXPECT_TRUE(BundleResourceProcess::GetAllResourceInfo(TEST_USERID, resourceInfos));
    ASSERT_EQ(resourceInfos.count(BUNDLE_NAME), 1u);
    EXPECT_FALSE(resourceInfos[BUNDLE_NAME].empty());
    EXPECT_TRUE(resourceInfos[BUNDLE_NAME].front().isDualModeCloneApp_);
}

HWTEST_F(BmsDualModeInstallTest, GetAllResourceInfo_0400, Function | SmallTest | Level0)
{
    // same-name merge: bundleInfos_[primary] + tempBundleInfos_[clone] both processed; the temp result
    // is appended at the end of the same resourceInfosMap[bundleName] (:117-118). Each MakeResourceInfo
    // yields exactly one bundle-level ResourceInfo, so the merged vector has size 2: primary first
    // (bundleInfos_ loop), clone second (temp loop).
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeResourceInfo(false);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeResourceInfo(true);
    std::map<std::string, std::vector<ResourceInfo>> resourceInfos;
    EXPECT_TRUE(BundleResourceProcess::GetAllResourceInfo(TEST_USERID, resourceInfos));
    ASSERT_EQ(resourceInfos.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(resourceInfos[BUNDLE_NAME].size(), 2u);
    EXPECT_FALSE(resourceInfos[BUNDLE_NAME].front().isDualModeCloneApp_);  // primary (bundleInfos_)
    EXPECT_TRUE(resourceInfos[BUNDLE_NAME].back().isDualModeCloneApp_);   // clone (temp, appended)
}

HWTEST_F(BmsDualModeInstallTest, GetAllResourceInfo_0500, Function | SmallTest | Level0)
{
    // temp entry BundleType::SHARED -> skipped by temp loop (:111-114), not added
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeResourceInfo(false, BundleType::SHARED);
    std::map<std::string, std::vector<ResourceInfo>> resourceInfos;
    EXPECT_TRUE(BundleResourceProcess::GetAllResourceInfo(TEST_USERID, resourceInfos));
    EXPECT_EQ(resourceInfos.count(BUNDLE_NAME), 0u);
}

HWTEST_F(BmsDualModeInstallTest, GetAllResourceInfo_0600, Function | SmallTest | Level0)
{
    // temp entry BundleType::SKILL -> skipped by temp loop (:111-112), not added
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeResourceInfo(false, BundleType::SKILL);
    std::map<std::string, std::vector<ResourceInfo>> resourceInfos;
    EXPECT_TRUE(BundleResourceProcess::GetAllResourceInfo(TEST_USERID, resourceInfos));
    EXPECT_EQ(resourceInfos.count(BUNDLE_NAME), 0u);
}

HWTEST_F(BmsDualModeInstallTest, GetAllResourceInfo_0700, Function | SmallTest | Level0)
{
    // temp entry APP_SERVICE_FWK && IsHsp() -> skipped by temp loop (:112); IsHsp() is true when every
    // InnerModuleInfo is MODULE_TYPE_SHARED (inner_bundle_info.cpp:4698-4706).
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeHspAppServiceFwkInfo();
    std::map<std::string, std::vector<ResourceInfo>> resourceInfos;
    EXPECT_TRUE(BundleResourceProcess::GetAllResourceInfo(TEST_USERID, resourceInfos));
    EXPECT_EQ(resourceInfos.count(BUNDLE_NAME), 0u);
}

HWTEST_F(BmsDualModeInstallTest, GetAllResourceInfo_0800, Function | SmallTest | Level0)
{
    // temp entry APP type but empty bundleName -> GetBundleResourceInfo fails (:45-48) ->
    // InnerGetResourceInfo returns false -> not added (:116 guard). Key is non-empty so the entry is
    // reached, but its ResourceInfo assembly fails.
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->tempBundleInfos_["empty-name"] = MakeResourceInfo(false, BundleType::APP, "");
    std::map<std::string, std::vector<ResourceInfo>> resourceInfos;
    EXPECT_TRUE(BundleResourceProcess::GetAllResourceInfo(TEST_USERID, resourceInfos));
    EXPECT_TRUE(resourceInfos.empty());
}

HWTEST_F(BmsDualModeInstallTest, GetAllResourceInfo_0900, Function | SmallTest | Level0)
{
    // dataMgr null -> return false (:65-68). Restore afterwards so later cases see a valid dataMgr.
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto saved = service->dataMgr_;
    service->dataMgr_ = nullptr;
    std::map<std::string, std::vector<ResourceInfo>> resourceInfos;
    EXPECT_FALSE(BundleResourceProcess::GetAllResourceInfo(TEST_USERID, resourceInfos));
    EXPECT_TRUE(resourceInfos.empty());
    service->dataMgr_ = saved;
}

// ====================== BundleResourceProcess::GetResourceInfoByBundleName (findInTempBundle) ======================
// The findInTempBundle flag (added for dual-mode icon fix) selects which map to fetch from:
// findInTempBundle=true -> tempBundleInfos_ only; findInTempBundle=false -> bundleInfos_ only.
// No fallback: a miss in the preferred map returns false, exposing storage inconsistencies
// rather than silently fetching the wrong-mode variant. The preferred-map selection matters
// when the same bundleName exists in both maps (cross-mode clone): true yields the clone
// variant (isDualModeCloneApp_=true), false yields the primary variant (isDualModeCloneApp_=false).
// appIndex=0 / needParseDynamic=false match the production call site in AddResourceInfoByBundleNameWhenInstall.

HWTEST_F(BmsDualModeInstallTest, GetResourceInfoByBundleName_FindTemp_FoundInTemp_0100, Function | SmallTest | Level0)
{
    // findInTempBundle=true, bundle lives ONLY in tempBundleInfos_ -> fetched from temp, returns true;
    // the clone flag propagates onto the ResourceInfo.
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeResourceInfo(true);
    std::vector<ResourceInfo> resourceInfos;
    EXPECT_TRUE(BundleResourceProcess::GetResourceInfoByBundleName(
        BUNDLE_NAME, TEST_USERID, resourceInfos, 0, false, true));
    ASSERT_FALSE(resourceInfos.empty());
    EXPECT_TRUE(resourceInfos.front().isDualModeCloneApp_);
}

HWTEST_F(BmsDualModeInstallTest, GetResourceInfoByBundleName_FindTemp_NotInTemp_0200,
    Function | SmallTest | Level0)
{
    // findInTempBundle=true but bundle absent from temp, present only in bundleInfos_ -> strict
    // miss: returns false (no fallback to wrong-mode variant).
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeResourceInfo(false);
    dataMgr->tempBundleInfos_.clear();
    std::vector<ResourceInfo> resourceInfos;
    EXPECT_FALSE(BundleResourceProcess::GetResourceInfoByBundleName(
        BUNDLE_NAME, TEST_USERID, resourceInfos, 0, false, true));
    EXPECT_TRUE(resourceInfos.empty());
}

HWTEST_F(BmsDualModeInstallTest, GetResourceInfoByBundleName_FindTemp_NotFound_0300,
    Function | SmallTest | Level0)
{
    // findInTempBundle=true, bundle in neither map -> false.
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    std::vector<ResourceInfo> resourceInfos;
    EXPECT_FALSE(BundleResourceProcess::GetResourceInfoByBundleName(
        BUNDLE_NAME, TEST_USERID, resourceInfos, 0, false, true));
    EXPECT_TRUE(resourceInfos.empty());
}

HWTEST_F(BmsDualModeInstallTest, GetResourceInfoByBundleName_Default_FoundInBundleInfos_0400,
    Function | SmallTest | Level0)
{
    // findInTempBundle=false (default), bundle lives ONLY in bundleInfos_ -> fetched directly, returns true.
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeResourceInfo(false);
    dataMgr->tempBundleInfos_.clear();
    std::vector<ResourceInfo> resourceInfos;
    EXPECT_TRUE(BundleResourceProcess::GetResourceInfoByBundleName(
        BUNDLE_NAME, TEST_USERID, resourceInfos, 0, false, false));
    ASSERT_FALSE(resourceInfos.empty());
    EXPECT_FALSE(resourceInfos.front().isDualModeCloneApp_);
}

HWTEST_F(BmsDualModeInstallTest, GetResourceInfoByBundleName_Default_NotInBundleInfos_0500,
    Function | SmallTest | Level0)
{
    // findInTempBundle=false but bundle absent from bundleInfos_, present only in tempBundleInfos_ ->
    // strict miss: returns false (no fallback to wrong-mode variant).
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeResourceInfo(true);
    std::vector<ResourceInfo> resourceInfos;
    EXPECT_FALSE(BundleResourceProcess::GetResourceInfoByBundleName(
        BUNDLE_NAME, TEST_USERID, resourceInfos, 0, false, false));
    EXPECT_TRUE(resourceInfos.empty());
}

HWTEST_F(BmsDualModeInstallTest, GetResourceInfoByBundleName_Default_NotFound_0600,
    Function | SmallTest | Level0)
{
    // findInTempBundle=false, bundle in neither map -> false.
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    std::vector<ResourceInfo> resourceInfos;
    EXPECT_FALSE(BundleResourceProcess::GetResourceInfoByBundleName(
        BUNDLE_NAME, TEST_USERID, resourceInfos, 0, false, false));
    EXPECT_TRUE(resourceInfos.empty());
}

HWTEST_F(BmsDualModeInstallTest, GetResourceInfoByBundleName_BothMaps_PrefersTemp_0700,
    Function | SmallTest | Level0)
{
    // Same bundleName in both maps: findInTempBundle=true -> temp (clone) wins; the returned
    // ResourceInfo carries isDualModeCloneApp_=true.
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeResourceInfo(false);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeResourceInfo(true);
    std::vector<ResourceInfo> resourceInfos;
    EXPECT_TRUE(BundleResourceProcess::GetResourceInfoByBundleName(
        BUNDLE_NAME, TEST_USERID, resourceInfos, 0, false, true));
    ASSERT_FALSE(resourceInfos.empty());
    EXPECT_TRUE(resourceInfos.front().isDualModeCloneApp_);
}

HWTEST_F(BmsDualModeInstallTest, GetResourceInfoByBundleName_BothMaps_PrefersBundleInfos_0800,
    Function | SmallTest | Level0)
{
    // Same bundleName in both maps: findInTempBundle=false -> bundleInfos_ (primary) wins; the
    // returned ResourceInfo carries isDualModeCloneApp_=false.
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeResourceInfo(false);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeResourceInfo(true);
    std::vector<ResourceInfo> resourceInfos;
    EXPECT_TRUE(BundleResourceProcess::GetResourceInfoByBundleName(
        BUNDLE_NAME, TEST_USERID, resourceInfos, 0, false, false));
    ASSERT_FALSE(resourceInfos.empty());
    EXPECT_FALSE(resourceInfos.front().isDualModeCloneApp_);
}

HWTEST_F(BmsDualModeInstallTest, GetResourceInfoByBundleName_FindTemp_SharedType_Skipped_0900,
    Function | SmallTest | Level0)
{
    // findInTempBundle=true, temp entry BundleType::SHARED -> fetched from temp but the SHARED/SKILL
    // guard returns false.
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeResourceInfo(false, BundleType::SHARED);
    std::vector<ResourceInfo> resourceInfos;
    EXPECT_FALSE(BundleResourceProcess::GetResourceInfoByBundleName(
        BUNDLE_NAME, TEST_USERID, resourceInfos, 0, false, true));
    EXPECT_TRUE(resourceInfos.empty());
}

HWTEST_F(BmsDualModeInstallTest, GetResourceInfoByBundleName_FindTemp_UserIdNotFound_1000,
    Function | SmallTest | Level0)
{
    // findInTempBundle=true but userId not registered -> false before any map lookup.
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeResourceInfo(true);
    std::vector<ResourceInfo> resourceInfos;
    EXPECT_FALSE(BundleResourceProcess::GetResourceInfoByBundleName(
        BUNDLE_NAME, TEST_USERID + 1, resourceInfos, 0, false, true));
    EXPECT_TRUE(resourceInfos.empty());
}

HWTEST_F(BmsDualModeInstallTest, GetResourceInfoByBundleName_FindTemp_DataMgrNull_1100,
    Function | SmallTest | Level0)
{
    // dataMgr null -> false. Restore afterwards so later cases see a valid dataMgr.
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto saved = service->dataMgr_;
    service->dataMgr_ = nullptr;
    std::vector<ResourceInfo> resourceInfos;
    EXPECT_FALSE(BundleResourceProcess::GetResourceInfoByBundleName(
        BUNDLE_NAME, TEST_USERID, resourceInfos, 0, false, true));
    EXPECT_TRUE(resourceInfos.empty());
    service->dataMgr_ = saved;
}

// ============== BaseBundleInstaller::ComputeToTempBundle (P1: toTempBundle call-site logic) =================
// ComputeToTempBundle is the extracted toTempBundle decision logic from InnerProcessInstallByPreInstallInfo.
// It decides whether a pre-install recovery stores the bundle into tempBundleInfos_ (cross-mode variant).
// Truth table: non-dual-mode → false; DiffPackage clone in primary → true; DiffPackage non-clone in
// secondary → true; MAIN_ONLY in secondary → true; SUB_ONLY in primary → true; else → false.

HWTEST_F(BmsDualModeInstallTest, ComputeToTempBundle_NonDualMode_0100, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    InnerBundleInfo info;
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    EXPECT_FALSE(BaseBundleInstaller::ComputeToTempBundle(info));
}

HWTEST_F(BmsDualModeInstallTest, ComputeToTempBundle_DiffCloneInPrimary_0200, Function | SmallTest | Level0)
{
    EnablePrimaryMode();
    InnerBundleInfo info = MakeCat7Info(true); // clone + UNIVERSAL_DIFFERENT_PACKAGE
    EXPECT_TRUE(BaseBundleInstaller::ComputeToTempBundle(info));
}

HWTEST_F(BmsDualModeInstallTest, ComputeToTempBundle_DiffCloneInSecondary_0300, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    InnerBundleInfo info = MakeCat7Info(true); // clone + UNIVERSAL_DIFFERENT_PACKAGE
    EXPECT_FALSE(BaseBundleInstaller::ComputeToTempBundle(info));
}

HWTEST_F(BmsDualModeInstallTest, ComputeToTempBundle_DiffNonCloneInSecondary_0400, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    InnerBundleInfo info = MakeCat7Info(false); // non-clone + UNIVERSAL_DIFFERENT_PACKAGE
    EXPECT_TRUE(BaseBundleInstaller::ComputeToTempBundle(info));
}

HWTEST_F(BmsDualModeInstallTest, ComputeToTempBundle_DiffNonCloneInPrimary_0500, Function | SmallTest | Level0)
{
    EnablePrimaryMode();
    InnerBundleInfo info = MakeCat7Info(false); // non-clone + UNIVERSAL_DIFFERENT_PACKAGE
    EXPECT_FALSE(BaseBundleInstaller::ComputeToTempBundle(info));
}

HWTEST_F(BmsDualModeInstallTest, ComputeToTempBundle_MainOnlyInSecondary_0600, Function | SmallTest | Level0)
{
    // MAIN_ONLY not displayed by the current mode's set (absent): to-temp.
    EnableSecondaryMode();
    ClearCurrentModePolicySet();
    InnerBundleInfo info;
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_TRUE(BaseBundleInstaller::ComputeToTempBundle(info));
}

HWTEST_F(BmsDualModeInstallTest, ComputeToTempBundle_MainOnlyInPrimary_0700, Function | SmallTest | Level0)
{
    // MAIN_ONLY displayed by the current mode's set: not to-temp.
    EnablePrimaryMode();
    SaveCurrentModePolicySet(FULL_POLICY_SET_CSV);
    InnerBundleInfo info;
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_FALSE(BaseBundleInstaller::ComputeToTempBundle(info));
    ClearCurrentModePolicySet();
}

HWTEST_F(BmsDualModeInstallTest, ComputeToTempBundle_SubOnlyInPrimary_0800, Function | SmallTest | Level0)
{
    // SUB_ONLY not displayed by the current mode's set (absent): to-temp.
    EnablePrimaryMode();
    ClearCurrentModePolicySet();
    InnerBundleInfo info;
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::SUB_ONLY);
    EXPECT_TRUE(BaseBundleInstaller::ComputeToTempBundle(info));
}

HWTEST_F(BmsDualModeInstallTest, ComputeToTempBundle_SubOnlyInSecondary_0900, Function | SmallTest | Level0)
{
    // SUB_ONLY displayed by the current mode's set: not to-temp.
    EnableSecondaryMode();
    SaveCurrentModePolicySet(FULL_POLICY_SET_CSV);
    InnerBundleInfo info;
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::SUB_ONLY);
    EXPECT_FALSE(BaseBundleInstaller::ComputeToTempBundle(info));
    ClearCurrentModePolicySet();
}

HWTEST_F(BmsDualModeInstallTest, ComputeToTempBundle_MainOnlyInSecondarySetVisible_1000,
    Function | SmallTest | Level0)
{
    // PC secondary mode displaying MAIN_ONLY (set contains 1): not to-temp — the truth table
    // mirrors IsCrossModeInstall's set-driven routing.
    EnableSecondaryMode();
    SaveCurrentModePolicySet(FULL_POLICY_SET_CSV);
    InnerBundleInfo info;
    info.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_FALSE(BaseBundleInstaller::ComputeToTempBundle(info));
    ClearCurrentModePolicySet();
}

// ====================== IsCrossModeInstall supplementary (P1: false-return combos) ======================

HWTEST_F(BmsDualModeInstallTest, IsCrossModeInstall_MainOnlyInPrimary_0700, Function | SmallTest | Level0)
{
    // MAIN_ONLY displayed by the current mode's set: visible, not cross.
    EnablePrimaryMode();
    SaveCurrentModePolicySet(FULL_POLICY_SET_CSV);
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::NONE;
    installer.resolvedDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::MAIN_ONLY;
    EXPECT_FALSE(installer.IsCrossModeInstall());
    ClearCurrentModePolicySet();
}

HWTEST_F(BmsDualModeInstallTest, IsCrossModeInstall_SubOnlyInSecondary_0800, Function | SmallTest | Level0)
{
    // SUB_ONLY displayed by the current mode's set: visible, not cross.
    EnableSecondaryMode();
    SaveCurrentModePolicySet(FULL_POLICY_SET_CSV);
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::NONE;
    installer.resolvedDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::SUB_ONLY;
    EXPECT_FALSE(installer.IsCrossModeInstall());
    ClearCurrentModePolicySet();
}

HWTEST_F(BmsDualModeInstallTest, IsCrossModeInstall_SetMissingDegradesToCross_0750,
    Function | SmallTest | Level0)
{
    // Missing set (lazily-installed BmsParam without the key): not displayed -> cross, on both
    // single-mode policies and both mode shapes (fallback direction of the classification).
    EnablePrimaryMode();
    ClearCurrentModePolicySet();
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::NONE;
    installer.resolvedDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::MAIN_ONLY;
    EXPECT_TRUE(installer.IsCrossModeInstall());
    installer.resolvedDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::SUB_ONLY;
    EXPECT_TRUE(installer.IsCrossModeInstall());
}

HWTEST_F(BmsDualModeInstallTest, IsCrossModeInstall_PrimaryRoleInPrimary_0900, Function | SmallTest | Level0)
{
    EnablePrimaryMode();
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::PRIMARY;
    EXPECT_FALSE(installer.IsCrossModeInstall());
}

// ====================== BundleResourceHelper/Manager findInTempBundle pass-through (P2) ======================
// These cases verify that helper and manager accept findInTempBundle=true and route through the
// manager → GetResourceInfoByBundleName chain without crashing. With empty dataMgr maps the leaf
// GetResourceInfoByBundleName returns false (strict miss), so the manager method returns false
// before reaching RDB/PrepareSysRes — safe for unit-test scope. Full end-to-end pass-through
// (data in tempBundleInfos_ → resource written to RDB) requires system-level RDB initialization
// (see bms_bundle_resource_manager_test.cpp) and is out of scope for this unit test file.

HWTEST_F(BmsDualModeInstallTest, HelperAddResource_FindTemp_EmptyMaps_NoCrash_0100, Function | SmallTest | Level0)
{
    // helper::AddResourceInfoByBundleName with findInTempBundle=true over INSTALL_BUNDLE:
    // empty maps → GetResourceInfoByBundleName fails → manager returns false → helper logs warn, no crash.
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    EXPECT_NO_THROW(BundleResourceHelper::AddResourceInfoByBundleName(
        BUNDLE_NAME, TEST_USERID, ADD_RESOURCE_TYPE::INSTALL_BUNDLE, true, true));
    EXPECT_NO_THROW(BundleResourceHelper::AddResourceInfoByBundleName(
        BUNDLE_NAME, TEST_USERID, ADD_RESOURCE_TYPE::UPDATE_BUNDLE, true, true));
    EXPECT_NO_THROW(BundleResourceHelper::AddResourceInfoByBundleName(
        BUNDLE_NAME, TEST_USERID, ADD_RESOURCE_TYPE::CREATE_USER, true, true));
    // No crash = pass. The three ADD_RESOURCE_TYPE values exercise all switch branches in helper.
}

// ====================== BundlePermissionMgr::CreateHapInfoParams ======================
// CreateHapInfoParams is static; exposed via #define private public. It propagates
// InnerBundleInfo.GetAppIndex() directly to hapInfo.instIndex; a dual-mode clone app carries
// appIndex = DUAL_MODE_CLONE_APP_INDEX (set by SetDualModeAppInfo), yielding an independent hap token.

HWTEST_F(BmsDualModeInstallTest, CreateHapInfoParams_0100, Function | SmallTest | Level0)
{
    // dual-mode clone app: appIndex is set to DUAL_MODE_CLONE_APP_INDEX (10000) by SetDualModeAppInfo;
    // CreateHapInfoParams propagates GetAppIndex() directly to instIndex (10000) for an independent hap token.
    InnerBundleInfo info;
    info.SetDualModeCloneApp(true);
    info.SetAppIndex(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    auto hapInfo = BundlePermissionMgr::CreateHapInfoParams(info, 0, 0);
    EXPECT_EQ(hapInfo.instIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeInstallTest, CreateHapInfoParams_0200, Function | SmallTest | Level0)
{
    // dual-mode clone app + non-default appIndex -> instIndex = appIndex (propagated directly)
    InnerBundleInfo info;
    info.SetDualModeCloneApp(true);
    info.SetAppIndex(1);
    auto hapInfo = BundlePermissionMgr::CreateHapInfoParams(info, 0, 0);
    EXPECT_EQ(hapInfo.instIndex, 1);
}

HWTEST_F(BmsDualModeInstallTest, CreateHapInfoParams_0300, Function | SmallTest | Level0)
{
    // non-clone app + appIndex 0 -> instIndex = 0 (propagated directly)
    InnerBundleInfo info;
    info.SetDualModeCloneApp(false);
    info.SetAppIndex(0);
    auto hapInfo = BundlePermissionMgr::CreateHapInfoParams(info, 0, 0);
    EXPECT_EQ(hapInfo.instIndex, 0);
}

HWTEST_F(BmsDualModeInstallTest, CreateHapInfoParams_0400, Function | SmallTest | Level0)
{
    // non-clone app + appIndex != 0 -> instIndex = appIndex (propagated directly)
    InnerBundleInfo info;
    info.SetDualModeCloneApp(false);
    info.SetAppIndex(2);
    auto hapInfo = BundlePermissionMgr::CreateHapInfoParams(info, 0, 0);
    EXPECT_EQ(hapInfo.instIndex, 2);
}

// ====================== BundleDataStorageRdb dual-mode storageKey ======================
// Real RDB (no mock): BundleDataStorageRdb computes storageKey from IsDualModeCloneApp.
// Verify the key landed in the DB via rdbDataManager_->QueryData. dataMgr->dataStorage_ is the
// BMS storage instance (real RdbDataManager + real DB). Each case cleans up its own key.

HWTEST_F(BmsDualModeInstallTest, SaveStorageBundleInfo_DualModeClone_0100, Function | SmallTest | Level0)
{
    // clone app -> stored under prefixed key (+clone-10000+name)
    std::shared_ptr<BundleDataMgr> dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto storage = std::static_pointer_cast<BundleDataStorageRdb>(dataMgr->dataStorage_);
    ASSERT_NE(storage, nullptr);
    const std::string name = "com.test.dm.save.clone";
    InnerBundleInfo info = MakeCat7Info(true);
    info.baseApplicationInfo_->bundleName = name;
    ASSERT_TRUE(storage->SaveStorageBundleInfo(info));
    std::string value;
    EXPECT_TRUE(storage->rdbDataManager_->QueryData(DualModeHelper::GetDualModeBundleName(name), value));
    storage->DeleteStorageBundleInfo(info);  // cleanup
}

HWTEST_F(BmsDualModeInstallTest, SaveStorageBundleInfo_Normal_0200, Function | SmallTest | Level0)
{
    // non-clone app -> stored under original key (name)
    std::shared_ptr<BundleDataMgr> dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto storage = std::static_pointer_cast<BundleDataStorageRdb>(dataMgr->dataStorage_);
    ASSERT_NE(storage, nullptr);
    const std::string name = "com.test.dm.save.normal";
    InnerBundleInfo info = MakeCat7Info(false);
    info.baseApplicationInfo_->bundleName = name;
    ASSERT_TRUE(storage->SaveStorageBundleInfo(info));
    std::string value;
    EXPECT_TRUE(storage->rdbDataManager_->QueryData(name, value));
    storage->DeleteStorageBundleInfo(info);  // cleanup
}

HWTEST_F(BmsDualModeInstallTest, SaveStorageBundleInfoWithCode_DualModeClone_0100, Function | SmallTest | Level0)
{
    // clone app -> stored under prefixed key via SaveStorageBundleInfoWithCode
    std::shared_ptr<BundleDataMgr> dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto storage = std::static_pointer_cast<BundleDataStorageRdb>(dataMgr->dataStorage_);
    ASSERT_NE(storage, nullptr);
    const std::string name = "com.test.dm.code.clone";
    InnerBundleInfo info = MakeCat7Info(true);
    info.baseApplicationInfo_->bundleName = name;
    ASSERT_EQ(storage->SaveStorageBundleInfoWithCode(info), OHOS::ERR_OK);
    std::string value;
    EXPECT_TRUE(storage->rdbDataManager_->QueryData(DualModeHelper::GetDualModeBundleName(name), value));
    storage->DeleteStorageBundleInfo(info);  // cleanup
}

HWTEST_F(BmsDualModeInstallTest, SaveStorageBundleInfoWithCode_Normal_0200, Function | SmallTest | Level0)
{
    // non-clone app -> stored under original key via SaveStorageBundleInfoWithCode
    std::shared_ptr<BundleDataMgr> dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto storage = std::static_pointer_cast<BundleDataStorageRdb>(dataMgr->dataStorage_);
    ASSERT_NE(storage, nullptr);
    const std::string name = "com.test.dm.code.normal";
    InnerBundleInfo info = MakeCat7Info(false);
    info.baseApplicationInfo_->bundleName = name;
    ASSERT_EQ(storage->SaveStorageBundleInfoWithCode(info), OHOS::ERR_OK);
    std::string value;
    EXPECT_TRUE(storage->rdbDataManager_->QueryData(name, value));
    storage->DeleteStorageBundleInfo(info);  // cleanup
}

HWTEST_F(BmsDualModeInstallTest, DeleteStorageBundleInfo_DualModeClone_0100, Function | SmallTest | Level0)
{
    // clone app -> delete removes the prefixed key
    std::shared_ptr<BundleDataMgr> dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto storage = std::static_pointer_cast<BundleDataStorageRdb>(dataMgr->dataStorage_);
    ASSERT_NE(storage, nullptr);
    const std::string name = "com.test.dm.del.clone";
    InnerBundleInfo info = MakeCat7Info(true);
    info.baseApplicationInfo_->bundleName = name;
    ASSERT_TRUE(storage->SaveStorageBundleInfo(info));  // pre-populate prefixed key
    ASSERT_TRUE(storage->DeleteStorageBundleInfo(info));
    std::string value;
    EXPECT_FALSE(storage->rdbDataManager_->QueryData(DualModeHelper::GetDualModeBundleName(name), value));
}

HWTEST_F(BmsDualModeInstallTest, DeleteStorageBundleInfo_Normal_0200, Function | SmallTest | Level0)
{
    // non-clone app -> delete removes the original key
    std::shared_ptr<BundleDataMgr> dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto storage = std::static_pointer_cast<BundleDataStorageRdb>(dataMgr->dataStorage_);
    ASSERT_NE(storage, nullptr);
    const std::string name = "com.test.dm.del.normal";
    InnerBundleInfo info = MakeCat7Info(false);
    info.baseApplicationInfo_->bundleName = name;
    ASSERT_TRUE(storage->SaveStorageBundleInfo(info));  // pre-populate original key
    ASSERT_TRUE(storage->DeleteStorageBundleInfo(info));
    std::string value;
    EXPECT_FALSE(storage->rdbDataManager_->QueryData(name, value));
}

// ====================== BundleInfo.deviceModeDistributionPolicy persistence contract ======================
// DeviceModeDistributionPolicy serialization contract (enum int value / default value drift). Default value is
// UNSPECIFIED (0); the field must survive Parcel + JSON round trips and legacy (field-absent)
// deserialization. Round-trip cases use non-default values (4 / 1) so a broken or no-op marshal
// is caught instead of masked by default-in/default-out.

HWTEST_F(BmsDualModeInstallTest, DeviceModeDistributionPolicy_Default_0100, Function | SmallTest | Level0)
{
    // BundleInfo default deviceModeDistributionPolicy == UNSPECIFIED (value 0)
    BundleInfo bundleInfo;
    EXPECT_EQ(bundleInfo.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_EQ(static_cast<int32_t>(bundleInfo.deviceModeDistributionPolicy), 0);
}

HWTEST_F(BmsDualModeInstallTest, DeviceModeDistributionPolicy_Default_0200, Function | SmallTest | Level0)
{
    // InstallParam default deviceModeDistributionPolicy == UNSPECIFIED (value 0)
    InstallParam installParam;
    EXPECT_EQ(installParam.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_EQ(static_cast<int32_t>(installParam.deviceModeDistributionPolicy), 0);
}

HWTEST_F(BmsDualModeInstallTest, DeviceModeDistributionPolicy_Parcel_0100, Function | SmallTest | Level0)
{
    // different-package value (4) survives Parcel Marshalling/ReadFromParcel round trip
    OHOS::MessageParcel parcel;
    BundleInfo src;
    src.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    ASSERT_TRUE(src.Marshalling(parcel));
    BundleInfo dst;
    ASSERT_TRUE(dst.ReadFromParcel(parcel));
    EXPECT_EQ(dst.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    EXPECT_EQ(static_cast<int32_t>(dst.deviceModeDistributionPolicy), 4);
}

HWTEST_F(BmsDualModeInstallTest, DeviceModeDistributionPolicy_Parcel_0200, Function | SmallTest | Level0)
{
    // New enum values are mutually exclusive (no bitwise-or). A non-different-package value
    // (MAIN_ONLY = 1) also survives Parcel round trip, covering the non-isolation serialization branch.
    OHOS::MessageParcel parcel;
    BundleInfo src;
    src.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;
    ASSERT_TRUE(src.Marshalling(parcel));
    BundleInfo dst;
    ASSERT_TRUE(dst.ReadFromParcel(parcel));
    EXPECT_EQ(dst.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_EQ(static_cast<int32_t>(dst.deviceModeDistributionPolicy), 1);
}

HWTEST_F(BmsDualModeInstallTest, DeviceModeDistributionPolicy_JsonRoundTrip_0100, Function | SmallTest | Level0)
{
    // different-package value (4) survives to_json/from_json round trip
    BundleInfo src;
    src.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    nlohmann::json jsonObject;
    to_json(jsonObject, src);
    BundleInfo dst;
    from_json(jsonObject, dst);
    EXPECT_EQ(dst.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    EXPECT_EQ(static_cast<int32_t>(dst.deviceModeDistributionPolicy), 4);
}

HWTEST_F(BmsDualModeInstallTest, DeviceModeDistributionPolicy_LegacyDefault_0100, Function | SmallTest | Level0)
{
    // legacy stored JSON without a deviceModeDistributionPolicy field deserializes to the default
    // UNSPECIFIED (0) — from_json's GetValueIfFindKey must not mutate the field when absent
    nlohmann::json legacyJson = {{"name", "com.test.legacy"}};  // intentionally no deviceModeDistributionPolicy key
    BundleInfo dst;
    from_json(legacyJson, dst);
    EXPECT_EQ(dst.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_EQ(static_cast<int32_t>(dst.deviceModeDistributionPolicy), 0);
}

// ====================== InstallParam::RefreshDeviceModeDistributionPolicy (TS parameters passthrough) =====
// TS install interfaces pass the policy through the existing installParam.parameters channel as the
// reserved key Constants::DEVICE_MODE_DISTRIBUTION_POLICY_KEY with a decimal-string enum value; the
// install adapters (NAPI installer.cpp Install / ANI ani_bundle_installer.cpp AniInstall path) invoke
// this method right after CheckInstallParam. Contract: an absent key leaves the field untouched
// (zero regression for existing callers), a valid decimal string within [0,8] refreshes the field
// before the IPC hop, and any other value is rejected (adapters log a warning and continue with the
// default policy, per the 2026-08-17 ruling: no BusinessError 401) without mutating the field.

HWTEST_F(BmsDualModeInstallTest, RefreshDeviceModeDistributionPolicy_0100, Function | SmallTest | Level0)
{
    // key present with valid value "4" -> field refreshed to UNIVERSAL_DIFFERENT_PACKAGE (4)
    InstallParam installParam;
    installParam.parameters[Constants::DEVICE_MODE_DISTRIBUTION_POLICY_KEY] = "4";
    EXPECT_TRUE(installParam.RefreshDeviceModeDistributionPolicy());
    EXPECT_EQ(installParam.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    EXPECT_EQ(static_cast<int32_t>(installParam.deviceModeDistributionPolicy), 4);
}

HWTEST_F(BmsDualModeInstallTest, RefreshDeviceModeDistributionPolicy_0200, Function | SmallTest | Level0)
{
    // key absent -> true (accepted, nothing to refresh) and a pre-set field is NOT overwritten,
    // covering both the fresh default and an already-populated IPC value
    InstallParam installParam;
    EXPECT_TRUE(installParam.RefreshDeviceModeDistributionPolicy());
    EXPECT_EQ(installParam.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNSPECIFIED);
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;
    EXPECT_TRUE(installParam.RefreshDeviceModeDistributionPolicy());
    EXPECT_EQ(installParam.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::MAIN_ONLY);
}

HWTEST_F(BmsDualModeInstallTest, RefreshDeviceModeDistributionPolicy_0300, Function | SmallTest | Level0)
{
    // range boundaries "0"/"8" and leading-zero decimal "04" are accepted
    InstallParam installParam;
    installParam.parameters[Constants::DEVICE_MODE_DISTRIBUTION_POLICY_KEY] = "0";
    EXPECT_TRUE(installParam.RefreshDeviceModeDistributionPolicy());
    EXPECT_EQ(installParam.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNSPECIFIED);
    installParam.parameters[Constants::DEVICE_MODE_DISTRIBUTION_POLICY_KEY] = "8";
    EXPECT_TRUE(installParam.RefreshDeviceModeDistributionPolicy());
    EXPECT_EQ(installParam.deviceModeDistributionPolicy,
        DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE);
    installParam.parameters[Constants::DEVICE_MODE_DISTRIBUTION_POLICY_KEY] = "04";
    EXPECT_TRUE(installParam.RefreshDeviceModeDistributionPolicy());
    EXPECT_EQ(installParam.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
}

HWTEST_F(BmsDualModeInstallTest, RefreshDeviceModeDistributionPolicy_0400, Function | SmallTest | Level0)
{
    // invalid values (non-digit / sign / space / trailing char / above range / empty / overflow-long)
    // are rejected with false and must not mutate the field from its pre-set value
    const std::vector<std::string> invalidValues = {"abc", "-1", " 4", "4x", "9", "", "99999999999999"};
    for (const auto &value : invalidValues) {
        InstallParam installParam;
        installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;  // sentinel
        installParam.parameters[Constants::DEVICE_MODE_DISTRIBUTION_POLICY_KEY] = value;
        EXPECT_FALSE(installParam.RefreshDeviceModeDistributionPolicy()) << "value: " << value;
        EXPECT_EQ(installParam.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::MAIN_ONLY)
            << "value: " << value;
    }
}

HWTEST_F(BmsDualModeInstallTest, RefreshDeviceModeDistributionPolicy_0500, Function | SmallTest | Level0)
{
    // refreshed field survives the existing Parcel hop so the value reaches the service side intact
    InstallParam installParam;
    installParam.parameters[Constants::DEVICE_MODE_DISTRIBUTION_POLICY_KEY] = "6";
    ASSERT_TRUE(installParam.RefreshDeviceModeDistributionPolicy());
    OHOS::MessageParcel parcel;
    ASSERT_TRUE(installParam.Marshalling(parcel));
    InstallParam dst;
    ASSERT_TRUE(dst.ReadFromParcel(parcel));
    EXPECT_EQ(dst.deviceModeDistributionPolicy,
        DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_DIFFERENT_PACKAGE);
    EXPECT_EQ(static_cast<int32_t>(dst.deviceModeDistributionPolicy), 6);
}

HWTEST_F(BmsDualModeInstallTest, RefreshDeviceModeDistributionPolicy_0600, Function | SmallTest | Level0)
{
    // an out-of-range int32 on the wire (native caller bypassing the kit-layer value check) is
    // degraded to UNSPECIFIED by the server-side ReadFromParcel value-range whitelist, so the
    // overflow value never reaches the broadcast event fields (codecheck F-P2-01 hardening)
    for (const int32_t invalidPolicy : {999, -5}) {
        InstallParam installParam;
        installParam.deviceModeDistributionPolicy = static_cast<DeviceModeDistributionPolicy>(invalidPolicy);
        OHOS::MessageParcel parcel;
        ASSERT_TRUE(installParam.Marshalling(parcel));
        InstallParam dst;
        ASSERT_TRUE(dst.ReadFromParcel(parcel));
        EXPECT_EQ(dst.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNSPECIFIED)
            << "policy: " << invalidPolicy;
    }
    // whitelist boundaries pass through the same hop untouched
    for (const int32_t validPolicy : {0, 8}) {
        InstallParam installParam;
        installParam.deviceModeDistributionPolicy = static_cast<DeviceModeDistributionPolicy>(validPolicy);
        OHOS::MessageParcel parcel;
        ASSERT_TRUE(installParam.Marshalling(parcel));
        InstallParam dst;
        ASSERT_TRUE(dst.ReadFromParcel(parcel));
        EXPECT_EQ(static_cast<int32_t>(dst.deviceModeDistributionPolicy), validPolicy)
            << "policy: " << validPolicy;
    }
}

// ====================== BundleDataStorageRdb::TransformStrToInfo (TransResult self-heal branch) =====
// TransResult is an anonymous-namespace free function driven (multi-threaded) by the private
// TransformStrToInfo. Its 74-78 branch marks a record for self-heal rewrite when the DB key differs
// from bundleName AND the key is not a dual-mode clone key:
//   if (key != bundleName && !DualModeHelper::IsDualModeCloneKey(key)) needUpdateInfos.emplace_back(...)
// needUpdateInfos feeds UpdateDataBase, which writes the bundleName key into the real RDB. We drive
// the branch via TransformStrToInfo (exposed by #define private public) with a crafted datas map and
// tell the true/false branches apart by that RDB side effect. InstallMark is forced to INSTALL_FINISH
// so records skip the exception-handling path (default UNKNOWN_STATUS would otherwise change the
// resulting infos key and add unrelated side effects). Each case cleans up the keys it touches.

static std::string MakeTransResultInfoJson(const std::string &bundleName)
{
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = bundleName;
    info.SetInstallMark(bundleName, "", InstallExceptionStatus::INSTALL_FINISH);
    return info.ToString();
}

HWTEST_F(BmsDualModeInstallTest, TransformStrToInfo_SelfHeal_0100, Function | SmallTest | Level0)
{
    // DB key != bundleName and NOT a dual-mode clone key -> branch fires: record marked for
    // self-heal rewrite, UpdateDataBase writes the bundleName key into the RDB.
    std::shared_ptr<BundleDataMgr> dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto storage = std::static_pointer_cast<BundleDataStorageRdb>(dataMgr->dataStorage_);
    ASSERT_NE(storage, nullptr);
    const std::string key = "com.test.trans.selfheal.stale";
    const std::string bundleName = "com.test.trans.selfheal.real";
    std::map<std::string, std::string> datas;
    datas[key] = MakeTransResultInfoJson(bundleName);
    std::map<std::string, InnerBundleInfo> infos;
    storage->TransformStrToInfo(datas, infos);
    // record still loaded under the original DB key, with the JSON bundleName preserved
    EXPECT_EQ(infos.count(key), 1u);
    EXPECT_EQ(infos[key].GetBundleName(), bundleName);
    // self-heal side effect: bundleName key rewritten into the RDB
    std::string value;
    EXPECT_TRUE(storage->rdbDataManager_->QueryData(bundleName, value));
    storage->rdbDataManager_->DeleteData(bundleName);  // cleanup
}

HWTEST_F(BmsDualModeInstallTest, TransformStrToInfo_KeyEqualsBundleName_0200, Function | SmallTest | Level0)
{
    // DB key == bundleName -> short-circuits at the first operand, branch does NOT fire: no
    // self-heal rewrite and no RDB write.
    std::shared_ptr<BundleDataMgr> dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto storage = std::static_pointer_cast<BundleDataStorageRdb>(dataMgr->dataStorage_);
    ASSERT_NE(storage, nullptr);
    const std::string key = "com.test.trans.normal";
    std::map<std::string, std::string> datas;
    datas[key] = MakeTransResultInfoJson(key);
    std::map<std::string, InnerBundleInfo> infos;
    storage->TransformStrToInfo(datas, infos);
    EXPECT_EQ(infos.count(key), 1u);
    EXPECT_EQ(infos[key].GetBundleName(), key);
    // no self-heal: nothing written under bundleName (== key) since input never reached the RDB
    std::string value;
    EXPECT_FALSE(storage->rdbDataManager_->QueryData(key, value));
}

HWTEST_F(BmsDualModeInstallTest, TransformStrToInfo_DualModeCloneKey_0300, Function | SmallTest | Level0)
{
    // DB key is a dual-mode clone key (+clone-10000+name), differs from bundleName but is exempt
    // from self-healing -> branch does NOT fire: no RDB write.
    std::shared_ptr<BundleDataMgr> dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto storage = std::static_pointer_cast<BundleDataStorageRdb>(dataMgr->dataStorage_);
    ASSERT_NE(storage, nullptr);
    const std::string bundleName = "com.test.trans.clone";
    const std::string key = DualModeHelper::GetDualModeBundleName(bundleName);
    ASSERT_TRUE(DualModeHelper::IsDualModeCloneKey(key));
    std::map<std::string, std::string> datas;
    datas[key] = MakeTransResultInfoJson(bundleName);
    std::map<std::string, InnerBundleInfo> infos;
    storage->TransformStrToInfo(datas, infos);
    EXPECT_EQ(infos.count(key), 1u);
    EXPECT_EQ(infos[key].GetBundleName(), bundleName);
    // no self-heal: bundleName key not rewritten into the RDB
    std::string value;
    EXPECT_FALSE(storage->rdbDataManager_->QueryData(bundleName, value));
}

// ====================== BaseBundleInstaller::FillDualModeEventFields ======================
// Single branch: extended fields are filled only on a dual-mode device. Cover both arms via the
// DualModeHelper cache (no system parameter): true -> deviceModeDistributionPolicy / currentMode /
// appSandboxPolicy + beforeDeviceModeDistributionPolicy / beforeAppSandboxPolicy populated; false ->
// pre-set fields left untouched. BaseBundleInstaller is default-constructed and the private method
// (and before_* members) are reached through #define private public.

HWTEST_F(BmsDualModeInstallTest, FillDualModeEventFields_0100, Function | SmallTest | Level0)
{
    // dual-mode device (cache valid) + fresh install (before members stay default) + different-package:
    // current appSandboxPolicy = ISOLATED (derived from policy); before fields keep defaults.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    NotifyBundleEvents installRes;
    installer.FillDualModeEventFields(installParam, installRes);
    EXPECT_EQ(installRes.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    EXPECT_EQ(installRes.currentMode, DualModeHelper::GetSysMode());
    // different-package (not sticky, before shared) => isolated sandbox
    EXPECT_EQ(installRes.appSandboxPolicy, AppSandboxPolicy::ISOLATED_SANDBOX);
    // fresh install: before values are defaults
    EXPECT_EQ(installRes.beforeDeviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_EQ(installRes.beforeAppSandboxPolicy, AppSandboxPolicy::SHARED_SANDBOX);
}

HWTEST_F(BmsDualModeInstallTest, FillDualModeEventFields_0200, Function | SmallTest | Level0)
{
    // non-dual-mode device (cache invalid) -> branch skipped, pre-set markers preserved
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;
    NotifyBundleEvents installRes;
    installRes.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::SUB_ONLY;  // non-default marker
    installRes.currentMode = 999;
    installRes.appSandboxPolicy = AppSandboxPolicy::ISOLATED_SANDBOX;  // flip default to prove not rewritten
    installRes.beforeAppSandboxPolicy = AppSandboxPolicy::ISOLATED_SANDBOX;  // non-default marker
    installer.FillDualModeEventFields(installParam, installRes);
    EXPECT_EQ(installRes.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::SUB_ONLY);
    EXPECT_EQ(installRes.currentMode, 999);
    EXPECT_EQ(installRes.appSandboxPolicy, AppSandboxPolicy::ISOLATED_SANDBOX);
    EXPECT_EQ(installRes.beforeAppSandboxPolicy, AppSandboxPolicy::ISOLATED_SANDBOX);
}

HWTEST_F(BmsDualModeInstallTest, FillDualModeEventFields_0300, Function | SmallTest | Level0)
{
    // Sticky isolation (Sync-27): before was ISOLATED, new policy is same-package (non-diff) which would
    // normally yield SHARED, but isolation is sticky -> current stays ISOLATED, independent of new policy.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.beforeAppSandboxPolicy_ = AppSandboxPolicy::ISOLATED_SANDBOX;  // prior state: isolated
    installer.beforeDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE;
    NotifyBundleEvents installRes;
    installer.FillDualModeEventFields(installParam, installRes);
    // sticky: isolated before + same-package now -> still ISOLATED (not SHARED)
    EXPECT_EQ(installRes.appSandboxPolicy, AppSandboxPolicy::ISOLATED_SANDBOX);
    EXPECT_EQ(installRes.beforeAppSandboxPolicy, AppSandboxPolicy::ISOLATED_SANDBOX);
    EXPECT_EQ(installRes.beforeDeviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    EXPECT_EQ(installRes.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
}

HWTEST_F(BmsDualModeInstallTest, FillDualModeEventFields_0400, Function | SmallTest | Level0)
{
    // dual-mode device + clone install (dualModeBundleName_ set) -> event carries clone appIndex (10000)
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.dualModeBundleName_ = PREFIXED_NAME;  // dual-mode clone variant present
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    NotifyBundleEvents installRes;
    installer.FillDualModeEventFields(installParam, installRes);
    EXPECT_EQ(installRes.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeInstallTest, FillDualModeEventFields_0500, Function | SmallTest | Level0)
{
    // dual-mode device but non-clone (dualModeBundleName_ empty) -> appIndex is not modified
    EnableSecondaryMode();
    BaseBundleInstaller installer;  // dualModeBundleName_ defaults empty
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;
    NotifyBundleEvents installRes;
    installRes.appIndex = 7;  // pre-set marker to prove it is not overwritten
    installer.FillDualModeEventFields(installParam, installRes);
    EXPECT_EQ(installRes.appIndex, 7);
}

// ====================== BaseBundleInstaller::FillDualModeSysEventFields ======================
// HiSysEvent counterpart of FillDualModeEventFields: the install/uninstall/update behavior and
// fault events carry CURRENT_MODE + DEVICE_MODE_DISTRIBUTION_POLICY and mark the secondary (clone)
// variant with APP_INDEX=10000 so the same-name-different-package app's primary/secondary package
// body is distinguishable; on a non-dual-mode device the fields reset to the non-dual-mode defaults
// so a reused installer instance never leaks a previous dual-mode report.

HWTEST_F(BmsDualModeInstallTest, FillDualModeSysEventFields_0100, Function | SmallTest | Level0)
{
    // non-dual-mode device (cache invalid) -> reset arm: pre-set markers are cleared, no stale leak
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    BaseBundleInstaller installer;
    installer.sysEventInfo_.appIndex = 5;
    installer.sysEventInfo_.currentMode = 9;
    installer.sysEventInfo_.deviceModeDistributionPolicy = 7;
    InstallParam installParam;
    installer.FillDualModeSysEventFields(BundleEventType::INSTALL, installParam);
    EXPECT_EQ(installer.sysEventInfo_.appIndex, 0);
    EXPECT_EQ(installer.sysEventInfo_.currentMode, -1);
    EXPECT_EQ(installer.sysEventInfo_.deviceModeDistributionPolicy,
        static_cast<int32_t>(DeviceModeDistributionPolicy::UNSPECIFIED));
}

HWTEST_F(BmsDualModeInstallTest, FillDualModeSysEventFields_0200, Function | SmallTest | Level0)
{
    // dual-mode device + install + non-clone (primary pass) -> mode/policy filled, appIndex main (0)
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    installer.FillDualModeSysEventFields(BundleEventType::INSTALL, installParam);
    EXPECT_EQ(installer.sysEventInfo_.currentMode, DualModeHelper::GetSysMode());
    EXPECT_EQ(installer.sysEventInfo_.deviceModeDistributionPolicy,
        static_cast<int32_t>(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
    EXPECT_EQ(installer.sysEventInfo_.appIndex, 0);
}

HWTEST_F(BmsDualModeInstallTest, FillDualModeSysEventFields_0300, Function | SmallTest | Level0)
{
    // dual-mode device + clone variant (dualModeBundleName_ set) -> event marks APP_INDEX=10000
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.dualModeBundleName_ = PREFIXED_NAME;  // dual-mode clone variant present
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    installer.FillDualModeSysEventFields(BundleEventType::UPDATE, installParam);
    EXPECT_EQ(installer.sysEventInfo_.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(installer.sysEventInfo_.currentMode, DualModeHelper::GetSysMode());
    EXPECT_EQ(installer.sysEventInfo_.deviceModeDistributionPolicy,
        static_cast<int32_t>(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
}

HWTEST_F(BmsDualModeInstallTest, FillDualModeSysEventFields_0400, Function | SmallTest | Level0)
{
    // uninstall: policy comes from the record captured by SaveDualModeUninstallEventFields,
    // not from InstallParam (uninstall requests normally carry an UNSPECIFIED policy)
    EnablePrimaryMode();
    BaseBundleInstaller installer;
    installer.uninstallDeviceModeDistributionPolicy_ =
        DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE;
    installer.dualModeBundleName_ = PREFIXED_NAME;  // uninstalling the secondary clone variant
    InstallParam installParam;
    installer.FillDualModeSysEventFields(BundleEventType::UNINSTALL, installParam);
    EXPECT_EQ(installer.sysEventInfo_.deviceModeDistributionPolicy,
        static_cast<int32_t>(DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE));
    EXPECT_EQ(installer.sysEventInfo_.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(installer.sysEventInfo_.currentMode, DualModeHelper::GetSysMode());
}

HWTEST_F(BmsDualModeInstallTest, FillDualModeSysEventFields_0500, Function | SmallTest | Level0)
{
    // preinstall with caller policy UNSPECIFIED -> ERMS-resolved policy is reported
    // (GetEffectiveDualModePolicy: resolvedDeviceModeDistributionPolicy_ branch)
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.resolvedDeviceModeDistributionPolicy_ =
        DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_DIFFERENT_PACKAGE;
    InstallParam installParam;
    installParam.isPreInstallApp = true;
    installer.FillDualModeSysEventFields(BundleEventType::INSTALL, installParam);
    EXPECT_EQ(installer.sysEventInfo_.deviceModeDistributionPolicy,
        static_cast<int32_t>(DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_DIFFERENT_PACKAGE));
}

HWTEST_F(BmsDualModeInstallTest, FillDualModeSysEventFields_0600, Function | SmallTest | Level0)
{
    // recover with request policy UNSPECIFIED -> the record-resolved policy filled by
    // GetInstallEventInfo is preserved instead of being overwritten with UNSPECIFIED
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.sysEventInfo_.deviceModeDistributionPolicy =
        static_cast<int32_t>(DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE);
    InstallParam installParam;
    installer.FillDualModeSysEventFields(BundleEventType::RECOVER, installParam);
    EXPECT_EQ(installer.sysEventInfo_.deviceModeDistributionPolicy,
        static_cast<int32_t>(DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE));
}

HWTEST_F(BmsDualModeInstallTest, FillDualModeSysEventFields_0700, Function | SmallTest | Level0)
{
    // recover with caller-carried policy (e.g. UninstallAndRecover) -> caller policy wins
    // over the record-resolved value
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.sysEventInfo_.deviceModeDistributionPolicy =
        static_cast<int32_t>(DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE);
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    installer.FillDualModeSysEventFields(BundleEventType::RECOVER, installParam);
    EXPECT_EQ(installer.sysEventInfo_.deviceModeDistributionPolicy,
        static_cast<int32_t>(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
}

// ====================== BaseBundleInstaller sandbox policy & reset (Sync-27) ======================
// ComputeCurrentAppSandboxPolicy applies the sticky-isolation rule: an app that was already isolated
// stays isolated regardless of the new policy; otherwise the policy is derived (diff-package -> ISOLATED,
// same/other -> SHARED). Shared by SetDualModeAppInfo (persist) and FillDualModeEventFields (broadcast).

HWTEST_F(BmsDualModeInstallTest, ComputeCurrentAppSandboxPolicy_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    // before = SHARED (fresh-install default): derive from the new policy
    installer.beforeAppSandboxPolicy_ = AppSandboxPolicy::SHARED_SANDBOX;
    EXPECT_EQ(installer.ComputeCurrentAppSandboxPolicy(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE), AppSandboxPolicy::ISOLATED_SANDBOX);
    EXPECT_EQ(installer.ComputeCurrentAppSandboxPolicy(
        DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE), AppSandboxPolicy::SHARED_SANDBOX);
    // before = ISOLATED: sticky, isolated regardless of the new policy
    installer.beforeAppSandboxPolicy_ = AppSandboxPolicy::ISOLATED_SANDBOX;
    EXPECT_EQ(installer.ComputeCurrentAppSandboxPolicy(
        DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE), AppSandboxPolicy::ISOLATED_SANDBOX);
    EXPECT_EQ(installer.ComputeCurrentAppSandboxPolicy(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE), AppSandboxPolicy::ISOLATED_SANDBOX);
}

// ResetInstallProperties must clear the Sync-27 before-values so a reused installer instance does not
// leak the prior install's sandbox / distribution policy into the next fresh install. Before the fix they
// were not reset, so a second install on a reused instance broadcast stale before-values and could trip
// the sticky-isolation rule in ComputeCurrentAppSandboxPolicy.

HWTEST_F(BmsDualModeInstallTest, ResetInstallProperties_BeforeDualModeFields_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    // leftover state from a previous install on the same (reused) instance
    installer.beforeDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    installer.beforeAppSandboxPolicy_ = AppSandboxPolicy::ISOLATED_SANDBOX;
    installer.ResetInstallProperties();
    EXPECT_EQ(installer.beforeDeviceModeDistributionPolicy_, DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_EQ(installer.beforeAppSandboxPolicy_, AppSandboxPolicy::SHARED_SANDBOX);
}

HWTEST_F(BmsDualModeInstallTest, ResetInstallProperties_ClearsStickySandbox_0200, Function | SmallTest | Level0)
{
    // ComputeCurrentAppSandboxPolicy depends only on beforeAppSandboxPolicy_ + the new policy, not on the
    // mode cache; the point is that Reset clears the stale before-value so the sticky rule cannot fire.
    BaseBundleInstaller installer;
    installer.beforeAppSandboxPolicy_ = AppSandboxPolicy::ISOLATED_SANDBOX;  // stale from a prior install
    installer.ResetInstallProperties();
    // same-package policy normally yields SHARED; a stale ISOLATED before-value would force ISOLATED
    EXPECT_EQ(installer.ComputeCurrentAppSandboxPolicy(
        DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE), AppSandboxPolicy::SHARED_SANDBOX);
    // different-package still derives ISOLATED from the policy (not from a sticky before-value)
    EXPECT_EQ(installer.ComputeCurrentAppSandboxPolicy(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE), AppSandboxPolicy::ISOLATED_SANDBOX);
}

HWTEST_F(BmsDualModeInstallTest, ResetInstallProperties_ClearsDualModeState_0300, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dualModeInstallRole_ = DualModeInstallRole::SECONDARY;
    installer.resolvedDeviceModeDistributionPolicy_ = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    installer.dualModeErmsCache_.isDifferentPackage = true;
    installer.dualModeErmsCache_.policy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    installer.dualModeErmsCache_.bundleName = "stale";
    installer.dualModeErmsCache_.secondaryHaps = {"hap1", "hap2"};
    installer.tempInfo_.bundleInit_ = true;
    installer.ResetInstallProperties();
    EXPECT_EQ(installer.dualModeInstallRole_, DualModeInstallRole::NONE);
    EXPECT_EQ(installer.resolvedDeviceModeDistributionPolicy_, DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_FALSE(installer.dualModeErmsCache_.isDifferentPackage);
    EXPECT_EQ(installer.dualModeErmsCache_.policy, DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_TRUE(installer.dualModeErmsCache_.bundleName.empty());
    EXPECT_TRUE(installer.dualModeErmsCache_.secondaryHaps.empty());
    EXPECT_FALSE(installer.tempInfo_.bundleInit_);
}

// InnerBundleInfo sandbox-policy accessor (Sync-27): default SHARED_SANDBOX + round-trip.

HWTEST_F(BmsDualModeInstallTest, AppSandboxPolicy_InnerBundleInfo_0100, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    EXPECT_EQ(info.GetAppSandboxPolicy(), AppSandboxPolicy::SHARED_SANDBOX);  // default
    info.SetAppSandboxPolicy(AppSandboxPolicy::ISOLATED_SANDBOX);
    EXPECT_EQ(info.GetAppSandboxPolicy(), AppSandboxPolicy::ISOLATED_SANDBOX);
    info.SetAppSandboxPolicy(AppSandboxPolicy::SHARED_SANDBOX);
    EXPECT_EQ(info.GetAppSandboxPolicy(), AppSandboxPolicy::SHARED_SANDBOX);
}

// Dual-mode system parameter keys: ispcmode stays persist.sceneboard.*; mainmode is a read-only boot
// constant under const.sceneboard.*. Both are read via GetIntParameter, which is prefix-agnostic.

HWTEST_F(BmsDualModeInstallTest, DualModeParamKeys_0100, Function | SmallTest | Level0)
{
    EXPECT_STREQ(ServiceConstants::DUAL_MODE_ISPCMODE_PARAM_KEY, "persist.sceneboard.ispcmode");
    EXPECT_STREQ(ServiceConstants::DUAL_MODE_MAINMODE_PARAM_KEY, "const.sceneboard.mainmode");
}

// ====================== BundleDataMgr::GetSkillInfoWithFlags ======================
// skills description data layer: skillPath uses the effective (prefixed) name for clone apps so it
// points at the isolated skill dir; skillInfo.bundleName (Parcelable) keeps the original name.
// flags=0 skips the description (RDB) branch, so each case asserts only path/bundleName assignment.
// The delete-path effective-name derivation is covered by GetEffectiveBundleName_0300~0500 above.

HWTEST_F(BmsDualModeInstallTest, GetSkillInfoWithFlags_DualModeClone_0100, Function | SmallTest | Level0)
{
    // clone app: skillPath uses prefixed name; bundleName keeps original (Parcelable contract)
    InnerBundleInfo info = MakeCat7Info(true);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    SkillProfile profile;
    profile.name = "skill1";
    profile.abilityName = "MainAbility";
    SkillInfo skillInfo;
    BundleDataMgr::GetSkillInfoWithFlags(info, moduleInfo, profile, 0, skillInfo);
    EXPECT_EQ(skillInfo.bundleName, BUNDLE_NAME);
    EXPECT_NE(skillInfo.skillPath.find(PREFIXED_NAME), std::string::npos);
}

HWTEST_F(BmsDualModeInstallTest, GetSkillInfoWithFlags_Normal_0200, Function | SmallTest | Level0)
{
    // primary (non-clone): skillPath uses original name, no prefix; zero behavior change
    InnerBundleInfo info = MakeCat7Info(false);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    SkillProfile profile;
    profile.name = "skill1";
    profile.abilityName = "MainAbility";
    SkillInfo skillInfo;
    BundleDataMgr::GetSkillInfoWithFlags(info, moduleInfo, profile, 0, skillInfo);
    EXPECT_EQ(skillInfo.bundleName, BUNDLE_NAME);
    EXPECT_NE(skillInfo.skillPath.find(BUNDLE_NAME), std::string::npos);
    EXPECT_EQ(skillInfo.skillPath.find(PREFIXED_NAME), std::string::npos);
}

// ====================== Router ======================
// Router insert/update pass the effective (prefixed) name for clone apps. A mock
// IRouterDataStorage captures the bundleName handed downstream to assert the key, without needing
// real hap/router.json files (FindRouterHapPath yields an empty map when no module routerMap is set).
namespace {
class MockRouterStorage : public IRouterDataStorage {
public:
    std::string insertedKey;
    std::string updatedKey;
    std::string queriedKey;
    bool InsertRouterInfo(const std::string &bundleName,
        const std::map<std::string, std::string> &, const uint32_t) override
    {
        insertedKey = bundleName;
        return true;
    }
    bool UpdateRouterInfo(const std::string &bundleName,
        const std::map<std::string, std::string> &, const uint32_t) override
    {
        updatedKey = bundleName;
        return true;
    }
    bool GetRouterInfo(const std::string &bundleName, const std::string &,
        const uint32_t, std::vector<RouterItem> &) override
    {
        queriedKey = bundleName;
        return false;
    }
    void GetAllBundleNames(std::set<std::string> &) override {}
    bool DeleteRouterInfo(const std::string &) override { return true; }
    bool DeleteRouterInfo(const std::string &, const std::string &) override { return true; }
    bool DeleteRouterInfo(const std::string &, const std::string &, const uint32_t) override { return true; }
    bool UpdateDB() override { return true; }
};

constexpr int32_t ROUTER_QUERY_FLAGS =
    static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE) |
    static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ROUTER_MAP);

// BundleInfo carrying one module whose routerMap points at a $profile: entry, so
// ProcessBundleRouterMap reaches the routerStorage_->GetRouterInfo call.
BundleInfo MakeRouterBundleInfo()
{
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bundleInfo.versionCode = 1;
    HapModuleInfo hapModuleInfo;
    hapModuleInfo.moduleName = MODULE_NAME;
    hapModuleInfo.routerMap = "$profile:router_map";
    bundleInfo.hapModuleInfos.emplace_back(hapModuleInfo);
    return bundleInfo;
}

// SHARED-type record resolvable through GetBaseSharedBundleInfo: one shared module
// version registered under innerSharedModuleInfos_.
InnerBundleInfo MakeHspRecord(const std::string &bundleName, const std::string &moduleName)
{
    InnerBundleInfo info;
    ApplicationInfo appInfo;
    appInfo.bundleName = bundleName;
    appInfo.bundleType = BundleType::SHARED;
    info.SetBaseApplicationInfo(appInfo);
    info.baseBundleInfo_->name = bundleName;
    InnerModuleInfo sharedModule;
    sharedModule.moduleName = moduleName;
    sharedModule.bundleType = BundleType::SHARED;
    sharedModule.versionCode = 1;
    info.innerSharedModuleInfos_[moduleName] = {sharedModule};
    return info;
}
}  // namespace

HWTEST_F(BmsDualModeInstallTest, InsertRouterInfo_DualModeClone_0100, Function | SmallTest | Level0)
{
    // clone app: InsertRouterInfo passes the prefixed name downstream
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto mockStorage = std::make_shared<MockRouterStorage>();
    dataMgr->routerStorage_ = mockStorage;
    InnerBundleInfo cloneInfo = MakeCat7Info(true);
    cloneInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    dataMgr->InsertRouterInfo(cloneInfo);
    EXPECT_EQ(mockStorage->insertedKey, PREFIXED_NAME);
}

HWTEST_F(BmsDualModeInstallTest, InsertRouterInfo_Normal_0200, Function | SmallTest | Level0)
{
    // non-clone: InsertRouterInfo passes the original name; zero change
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto mockStorage = std::make_shared<MockRouterStorage>();
    dataMgr->routerStorage_ = mockStorage;
    InnerBundleInfo info = MakeCat7Info(false);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    dataMgr->InsertRouterInfo(info);
    EXPECT_EQ(mockStorage->insertedKey, BUNDLE_NAME);
}

HWTEST_F(BmsDualModeInstallTest, UpdateRouterInfo_ByBundleName_DualModeClone_0300, Function | SmallTest | Level0)
{
    // clone under original-name key (post ClassifyDualModeAppsNoLock): UpdateRouterInfo(original)
    // finds the clone and passes the prefixed name downstream
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto mockStorage = std::make_shared<MockRouterStorage>();
    dataMgr->routerStorage_ = mockStorage;
    InnerBundleInfo cloneInfo = MakeCat7Info(true);
    cloneInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    dataMgr->bundleInfos_[BUNDLE_NAME] = cloneInfo;
    dataMgr->UpdateRouterInfo(BUNDLE_NAME);
    EXPECT_EQ(mockStorage->updatedKey, PREFIXED_NAME);
}

HWTEST_F(BmsDualModeInstallTest, UpdateRouterInfo_ByBundleName_Normal_0400, Function | SmallTest | Level0)
{
    // non-clone: UpdateRouterInfo(original) keeps the original name; zero change
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto mockStorage = std::make_shared<MockRouterStorage>();
    dataMgr->routerStorage_ = mockStorage;
    InnerBundleInfo info = MakeCat7Info(false);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    dataMgr->UpdateRouterInfo(BUNDLE_NAME);
    EXPECT_EQ(mockStorage->updatedKey, BUNDLE_NAME);
}

// ====================== ProcessBundleRouterMap (query side) ======================
// The write side (InsertRouterInfo/UpdateRouterInfo) stores a clone app's router rows
// under the prefixed effective name; the query side must use the same key, and the
// HSP/plugin router sources must come from the record being processed (the temp
// other-mode variant), not from a same-name bundleInfos_ lookup.

HWTEST_F(BmsDualModeInstallTest, ProcessBundleRouterMap_DualModeClone_0100, Function | SmallTest | Level0)
{
    // clone record: the per-module router query uses the prefixed effective name
    // (mirrors InsertRouterInfo's write-side key).
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto mockStorage = std::make_shared<MockRouterStorage>();
    dataMgr->routerStorage_ = mockStorage;
    InnerBundleInfo cloneInfo = MakeCat7Info(true);
    cloneInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    BundleInfo bundleInfo = MakeRouterBundleInfo();
    dataMgr->ProcessBundleRouterMap(cloneInfo, bundleInfo, ROUTER_QUERY_FLAGS, TEST_USERID);
    EXPECT_EQ(mockStorage->queriedKey, PREFIXED_NAME);
}

HWTEST_F(BmsDualModeInstallTest, ProcessBundleRouterMap_Normal_0200, Function | SmallTest | Level0)
{
    // non-clone: the per-module router query keeps the original name; zero change
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto mockStorage = std::make_shared<MockRouterStorage>();
    dataMgr->routerStorage_ = mockStorage;
    InnerBundleInfo info = MakeCat7Info(false);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    BundleInfo bundleInfo = MakeRouterBundleInfo();
    dataMgr->ProcessBundleRouterMap(info, bundleInfo, ROUTER_QUERY_FLAGS, TEST_USERID);
    EXPECT_EQ(mockStorage->queriedKey, BUNDLE_NAME);
}

HWTEST_F(BmsDualModeInstallTest, ProcessBundleRouterMap_FlagNotSet_0300, Function | SmallTest | Level0)
{
    // without GET_BUNDLE_INFO_WITH_ROUTER_MAP the router storage is never queried
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto mockStorage = std::make_shared<MockRouterStorage>();
    dataMgr->routerStorage_ = mockStorage;
    InnerBundleInfo cloneInfo = MakeCat7Info(true);
    cloneInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    BundleInfo bundleInfo = MakeRouterBundleInfo();
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE);
    dataMgr->ProcessBundleRouterMap(cloneInfo, bundleInfo, flags, TEST_USERID);
    EXPECT_TRUE(mockStorage->queriedKey.empty());
}

HWTEST_F(BmsDualModeInstallTest, GetRouterInfoForSharedBundle_RecordDriven_0400, Function | SmallTest | Level0)
{
    // HSP dependencies come from the record being processed: the temp variant depends
    // on hspA while the same-name current-mode record depends on hspB — a name-based
    // bundleInfos_ lookup would query hspB instead.
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto mockStorage = std::make_shared<MockRouterStorage>();
    dataMgr->routerStorage_ = mockStorage;

    InnerBundleInfo tempHost = MakeCat7Info(true);
    tempHost.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerModuleInfo tempModule;
    Dependency tempDep;
    tempDep.bundleName = "hspA";
    tempDep.moduleName = "hspA_module";
    tempDep.versionCode = 1;
    tempModule.moduleName = MODULE_NAME;
    tempModule.dependencies.emplace_back(tempDep);
    tempHost.innerModuleInfos_[MODULE_NAME] = tempModule;

    InnerBundleInfo currentHost = MakeCat7Info(false);
    currentHost.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerModuleInfo currentModule;
    Dependency currentDep;
    currentDep.bundleName = "hspB";
    currentDep.moduleName = "hspB_module";
    currentDep.versionCode = 1;
    currentModule.moduleName = MODULE_NAME;
    currentModule.dependencies.emplace_back(currentDep);
    currentHost.innerModuleInfos_[MODULE_NAME] = currentModule;
    dataMgr->bundleInfos_[BUNDLE_NAME] = currentHost;
    dataMgr->bundleInfos_["hspA"] = MakeHspRecord("hspA", "hspA_module");
    dataMgr->bundleInfos_["hspB"] = MakeHspRecord("hspB", "hspB_module");

    std::vector<RouterItem> routerInfos;
    dataMgr->GetRouterInfoForSharedBundle(tempHost, routerInfos);
    EXPECT_EQ(mockStorage->queriedKey, "hspA");
}

HWTEST_F(BmsDualModeInstallTest, GetRouterInfoForPlugin_RecordDriven_0500, Function | SmallTest | Level0)
{
    // The installed-plugin list comes from the record being processed: the temp variant
    // carries pluginA while the same-name current-mode record carries pluginB — a
    // name-based bundleInfos_ lookup would query pluginB instead.
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto mockStorage = std::make_shared<MockRouterStorage>();
    dataMgr->routerStorage_ = mockStorage;
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);

    InnerBundleInfo tempHost = MakeCat7Info(true);
    tempHost.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = TEST_USERID;
    tempHost.AddInnerBundleUserInfo(userInfo);
    PluginBundleInfo pluginInfo;
    pluginInfo.pluginBundleName = "pluginA";
    pluginInfo.versionCode = 1;
    PluginModuleInfo pluginModule;
    pluginModule.moduleName = "pluginA_module";
    pluginInfo.pluginModuleInfos.emplace_back(pluginModule);
    ASSERT_TRUE(tempHost.AddPluginBundleInfo(pluginInfo, TEST_USERID));

    InnerBundleInfo currentHost = MakeCat7Info(false);
    currentHost.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo currentUserInfo;
    currentUserInfo.bundleName = BUNDLE_NAME;
    currentUserInfo.bundleUserInfo.userId = TEST_USERID;
    currentHost.AddInnerBundleUserInfo(currentUserInfo);
    PluginBundleInfo currentPlugin;
    currentPlugin.pluginBundleName = "pluginB";
    currentPlugin.versionCode = 1;
    PluginModuleInfo currentPluginModule;
    currentPluginModule.moduleName = "pluginB_module";
    currentPlugin.pluginModuleInfos.emplace_back(currentPluginModule);
    ASSERT_TRUE(currentHost.AddPluginBundleInfo(currentPlugin, TEST_USERID));
    dataMgr->bundleInfos_[BUNDLE_NAME] = currentHost;

    std::vector<RouterItem> routerInfos;
    dataMgr->GetRouterInfoForPlugin(tempHost, TEST_USERID, routerInfos);
    EXPECT_EQ(mockStorage->queriedKey, "pluginA");
}

// ====================== BundleDataMgr::GenerateOdidNoLock ======================
// Cross-mode odid reuse relies on GenerateOdidNoLock scanning BOTH bundleInfos_ and tempBundleInfos_.
// In secondary mode ClassifyDualModeAppsNoLock hides the primary-mode variant (same developerId) in
// tempBundleInfos_; scanning only bundleInfos_ would miss it and generate a fresh odid for
// the clone, breaking cross-mode odid consistency.

HWTEST_F(BmsDualModeInstallTest, GenerateOdid_ReuseFromTempBundleInfos_0100, Function | SmallTest | Level0)
{
    // primary-mode variant sits in tempBundleInfos_ (hidden by classification); clone install
    // for the same developerId must reuse its odid, not generate a new one.
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();

    const std::string developerId = "com.example.developer";
    const std::string primaryOdid = "odid-from-primary";
    InnerBundleInfo primaryInfo;
    primaryInfo.UpdateOdid(developerId, primaryOdid);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = primaryInfo;

    std::string odid;
    dataMgr->GenerateOdid(developerId, odid);
    EXPECT_EQ(odid, primaryOdid);
}

HWTEST_F(BmsDualModeInstallTest, GenerateOdid_ReuseFromBundleInfos_0200, Function | SmallTest | Level0)
{
    // Regression: same-groupId odid already in bundleInfos_ is reused (pre-existing behavior).
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();

    const std::string developerId = "com.example.developer";
    const std::string existingOdid = "existing-odid";
    InnerBundleInfo info;
    info.UpdateOdid(developerId, existingOdid);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;

    std::string odid;
    dataMgr->GenerateOdid(developerId, odid);
    EXPECT_EQ(odid, existingOdid);
}

HWTEST_F(BmsDualModeInstallTest, GenerateOdid_BothMapsBundleInfosFirst_0300, Function | SmallTest | Level0)
{
    // When both maps hold the groupId, bundleInfos_ wins (scanned first), preserving prior behavior.
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();

    const std::string developerId = "com.example.developer";
    InnerBundleInfo cloneInfo;
    cloneInfo.UpdateOdid(developerId, "odid-in-bundleinfos");
    dataMgr->bundleInfos_[PREFIXED_NAME] = cloneInfo;
    InnerBundleInfo primaryInfo;
    primaryInfo.UpdateOdid(developerId, "odid-in-temp");
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = primaryInfo;

    std::string odid;
    dataMgr->GenerateOdid(developerId, odid);
    EXPECT_EQ(odid, "odid-in-bundleinfos");
}

HWTEST_F(BmsDualModeInstallTest, GenerateOdid_NoMatchGenerateNew_0400, Function | SmallTest | Level0)
{
    // Neither map has the groupId -> a fresh uuid odid is generated.
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();

    std::string odid;
    dataMgr->GenerateOdid("com.example.fresh", odid);
    EXPECT_FALSE(odid.empty());
}

// ====================== BundleDataMgr::installStates_ state machine ====
// Callers pass the effective name (prefixed for clone apps, original otherwise); it is used directly
// as the installStates_ key. The old GetInstallStateKey lookup and the INSTALL_START info overload
// were removed.

HWTEST_F(BmsDualModeInstallTest, UpdateBundleInstallState_InstallStartClonePrefixed_0100, Function | SmallTest | Level0)
{
    // Fresh install of a clone app: caller passes the prefixed effective name; it becomes the state
    // key directly, matching the post-restart installStates_ initialization (prefixed DB key).
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(PREFIXED_NAME, InstallState::INSTALL_START, false));
    EXPECT_EQ(dataMgr->installStates_.count(PREFIXED_NAME), 1u);
    EXPECT_EQ(dataMgr->installStates_[PREFIXED_NAME], InstallState::INSTALL_START);
    EXPECT_EQ(dataMgr->installStates_.count(BUNDLE_NAME), 0u);
}

HWTEST_F(BmsDualModeInstallTest, UpdateBundleInstallState_InstallStartNonCloneOriginal_0200,
    Function | SmallTest | Level0)
{
    // Non-clone fresh install: caller passes the original name; emplaces under the original name.
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START, false));
    EXPECT_EQ(dataMgr->installStates_.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(dataMgr->installStates_.count(PREFIXED_NAME), 0u);
}

HWTEST_F(BmsDualModeInstallTest, UpdateBundleInstallState_RestartUpdateClone_0300, Function | SmallTest | Level0)
{
    // after restart installStates_ is keyed by the prefixed name; the runtime update
    // passes the prefixed effective name so UPDATING_START lands on the same key as INSTALL_SUCCESS
    // (previously two truth sources mismatched and the transition returned false).
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->installStates_[PREFIXED_NAME] = InstallState::INSTALL_SUCCESS;
    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(PREFIXED_NAME, InstallState::UPDATING_START));
    EXPECT_EQ(dataMgr->installStates_[PREFIXED_NAME], InstallState::UPDATING_START);
}

HWTEST_F(BmsDualModeInstallTest, UpdateBundleInstallState_RollbackClone_0400, Function | SmallTest | Level0)
{
    // Rollback: caller passes the prefixed effective name; ROLL_BACK transitions on the prefixed key.
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->installStates_[PREFIXED_NAME] = InstallState::UPDATING_START;
    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(PREFIXED_NAME, InstallState::ROLL_BACK));
    EXPECT_EQ(dataMgr->installStates_.count(PREFIXED_NAME), 1u);
}

HWTEST_F(BmsDualModeInstallTest, UpdateBundleInstallState_RestartNonCloneRegression_0500, Function | SmallTest | Level0)
{
    // non-clone uses the original name end-to-end, zero behavioral change.
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->installStates_[BUNDLE_NAME] = InstallState::INSTALL_SUCCESS;
    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UPDATING_START));
    EXPECT_EQ(dataMgr->installStates_[BUNDLE_NAME], InstallState::UPDATING_START);
    EXPECT_EQ(dataMgr->installStates_.count(PREFIXED_NAME), 0u);
}

// ====================== BundleDataMgr::FetchTempBundleInfo ======================
// dual-mode: the same-name counterpart of a dual-mode app lives in tempBundleInfos_
// (the non-current-mode variant). Mirrors FetchInnerBundleInfo. Branches: empty name (false),
// not found in tempBundleInfos_ (false), found (true + copy out param).

HWTEST_F(BmsDualModeInstallTest, FetchTempBundleInfo_EmptyName_0100, Function | SmallTest | Level0)
{
    // bundleName empty -> early return false before the lock; out param left untouched.
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo sentinel = MakeResourceInfo(true);
    InnerBundleInfo out = sentinel;
    EXPECT_FALSE(dataMgr->FetchTempBundleInfo("", out));
    EXPECT_TRUE(out.IsDualModeCloneApp());  // unchanged, same as sentinel
}

HWTEST_F(BmsDualModeInstallTest, FetchTempBundleInfo_NotFound_0200, Function | SmallTest | Level0)
{
    // bundleName non-empty but absent from tempBundleInfos_ -> return false.
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->tempBundleInfos_.clear();
    InnerBundleInfo out;
    EXPECT_FALSE(dataMgr->FetchTempBundleInfo(BUNDLE_NAME, out));
}

HWTEST_F(BmsDualModeInstallTest, FetchTempBundleInfo_FoundAssign_0300, Function | SmallTest | Level0)
{
    // tempBundleInfos_ holds the dual-mode same-name counterpart -> return true and copy it out.
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeResourceInfo(true);  // clone variant lives in temp
    InnerBundleInfo out;
    EXPECT_TRUE(dataMgr->FetchTempBundleInfo(BUNDLE_NAME, out));
    EXPECT_EQ(out.GetBundleName(), BUNDLE_NAME);
    EXPECT_TRUE(out.IsDualModeCloneApp());
}

// ====================== BundleDataMgr::MoveTempBundleInfoToCurrent ======================
// In-memory move of the other-mode record back to the current-mode map, symmetric to
// MoveBundleInfoToTemp. Branches: empty name (false), absent from temp (false), normal move
// (true + content preserved + temp entry gone), same-name occupant in bundleInfos_ (false).

HWTEST_F(BmsDualModeInstallTest, MoveTempBundleInfoToCurrent_EmptyName_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    EXPECT_FALSE(dataMgr->MoveTempBundleInfoToCurrent(""));
}

HWTEST_F(BmsDualModeInstallTest, MoveTempBundleInfoToCurrent_NotInTemp_0200, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->tempBundleInfos_.clear();
    EXPECT_FALSE(dataMgr->MoveTempBundleInfoToCurrent(BUNDLE_NAME));
}

HWTEST_F(BmsDualModeInstallTest, MoveTempBundleInfoToCurrent_Moved_0300, Function | SmallTest | Level0)
{
    // normal move: the record leaves tempBundleInfos_ and lands in bundleInfos_ with its
    // content (policy) preserved; a round trip with MoveBundleInfoToTemp restores the placement.
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo hiddenInfo;
    hiddenInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    hiddenInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::MAIN_ONLY);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = hiddenInfo;
    EXPECT_TRUE(dataMgr->MoveTempBundleInfoToCurrent(BUNDLE_NAME));
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 0u);
    EXPECT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::MAIN_ONLY);
    // round trip back (the install-failure guard path)
    EXPECT_TRUE(dataMgr->MoveBundleInfoToTemp(BUNDLE_NAME));
    EXPECT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 0u);
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(dataMgr->tempBundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::MAIN_ONLY);
}

HWTEST_F(BmsDualModeInstallTest, MoveTempBundleInfoToCurrent_SameNameOccupant_0400,
    Function | SmallTest | Level0)
{
    // bundleInfos_ already holds a same-name record -> refuse the move, both maps unchanged.
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo currentInfo;
    currentInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    currentInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::SUB_ONLY);
    dataMgr->bundleInfos_[BUNDLE_NAME] = currentInfo;
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = currentInfo;
    EXPECT_FALSE(dataMgr->MoveTempBundleInfoToCurrent(BUNDLE_NAME));
    EXPECT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
}

// ====================== BundleDataMgr::EnableTempBundleInfo ======================
// Temp-side counterpart of EnableBundle: re-enable a hidden record so a later mode swap brings
// back a usable variant. Branches: empty name / not in temp (false), DISABLED -> ENABLED (true).

HWTEST_F(BmsDualModeInstallTest, EnableTempBundleInfo_NotInTemp_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->tempBundleInfos_.clear();
    EXPECT_FALSE(dataMgr->EnableTempBundleInfo(""));
    EXPECT_FALSE(dataMgr->EnableTempBundleInfo(BUNDLE_NAME));
}

HWTEST_F(BmsDualModeInstallTest, EnableTempBundleInfo_Reenabled_0200, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo hiddenInfo;
    hiddenInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    hiddenInfo.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::MAIN_ONLY);
    hiddenInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::DISABLED);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = hiddenInfo;
    EXPECT_TRUE(dataMgr->EnableTempBundleInfo(BUNDLE_NAME));
    EXPECT_EQ(dataMgr->tempBundleInfos_[BUNDLE_NAME].GetBundleStatus(),
        InnerBundleInfo::BundleStatus::ENABLED);
    // idempotent on an already-enabled record
    EXPECT_TRUE(dataMgr->EnableTempBundleInfo(BUNDLE_NAME));
    EXPECT_EQ(dataMgr->tempBundleInfos_[BUNDLE_NAME].GetBundleStatus(),
        InnerBundleInfo::BundleStatus::ENABLED);
}

// ====================== BaseBundleInstaller::SetDualModeAppInfo ======================
// Sets deviceModeDistributionPolicy / isDualModeCloneApp / appIndex / appSandboxPolicy on each info.
// Guards: non-dual-mode device (no-op), invalid policy value (range check -> PARAM_ERROR), non-system
// app + different-package (NOT_SYSTEM_APP). isCloneApp (clone flag + appIndex=10000) is set only in
// secondary mode + different-package. BaseBundleInstaller is default-constructed and the private method
// is reached through #define private public, like FillDualModeEventFields above.

static InnerBundleInfo MakeDualModeInstallInfo(bool isSystemApp)
{
    InnerBundleInfo info;
    info.baseApplicationInfo_->isSystemApp = isSystemApp;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    return info;
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_NonDualModeDevice_Guard_0100, Function | SmallTest | Level0)
{
    // non-dual-mode device (cache invalid) -> guard returns ERR_OK before touching any info; the
    // policy/clone flag stay at their defaults, proving dual-mode handling is fully skipped.
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = MakeDualModeInstallInfo(true);
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos), ERR_OK);
    EXPECT_FALSE(infos[BUNDLE_NAME].IsDualModeCloneApp());
    EXPECT_EQ(infos[BUNDLE_NAME].GetDeviceModeDistributionPolicy(), DeviceModeDistributionPolicy::UNSPECIFIED);
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_InvalidPolicy_RangeCheck_0200, Function | SmallTest | Level0)
{
    // out-of-range policy (native IPC caller bypassing the kit-layer value check) is rejected before
    // any flag is persisted, so the overflow value never reaches the broadcast event fields.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = static_cast<DeviceModeDistributionPolicy>(999);
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = MakeDualModeInstallInfo(true);
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos),
        ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_NonSystemApp_DiffPackage_Rejected_0300,
    Function | SmallTest | Level0)
{
    // different-package is a system-level capability: a non-system app is rejected with
    // ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT before the clone flag is set, and the check runs
    // before isCloneApp so a failed non-system app leaves no isDualModeCloneApp=true side effect.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = MakeDualModeInstallInfo(false);  // non-system app
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos),
        ERR_APPEXECFWK_INSTALL_DUAL_MODE_CATEGORY_CONFLICT);
    EXPECT_FALSE(infos[BUNDLE_NAME].IsDualModeCloneApp());  // no side effect on failure
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_Secondary_DiffPackage_CloneFlagSet_0400,
    Function | SmallTest | Level0)
{
    // secondary mode + different-package + system app -> isCloneApp=true: clone flag set, appIndex=10000,
    // policy persisted, sandbox derived ISOLATED (diff-package, before=SHARED fresh install).
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.beforeAppSandboxPolicy_ = AppSandboxPolicy::SHARED_SANDBOX;  // fresh-install default
    InstallParam installParam;
    installParam.isOTA = true;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = MakeDualModeInstallInfo(true);
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos), ERR_OK);
    EXPECT_TRUE(infos[BUNDLE_NAME].IsDualModeCloneApp());
    EXPECT_EQ(infos[BUNDLE_NAME].GetAppIndex(), ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(infos[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    EXPECT_EQ(infos[BUNDLE_NAME].GetAppSandboxPolicy(), AppSandboxPolicy::ISOLATED_SANDBOX);
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_Primary_DiffPackage_NoCloneFlag_0500,
    Function | SmallTest | Level0)
{
    // primary mode (ispcmode==mainmode) + different-package -> isCloneApp=false (NeedDualModeHandle is
    // secondary-only): the policy is still persisted and sandbox derived, but no clone flag/appIndex.
    EnablePrimaryMode();
    BaseBundleInstaller installer;
    installer.beforeAppSandboxPolicy_ = AppSandboxPolicy::SHARED_SANDBOX;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = MakeDualModeInstallInfo(true);
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos), ERR_OK);
    EXPECT_FALSE(infos[BUNDLE_NAME].IsDualModeCloneApp());
    EXPECT_EQ(infos[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    EXPECT_EQ(infos[BUNDLE_NAME].GetAppSandboxPolicy(), AppSandboxPolicy::ISOLATED_SANDBOX);
}

HWTEST_F(BmsDualModeInstallTest, SetDualModeAppInfo_NonDiffPackage_NoCloneFlag_0600,
    Function | SmallTest | Level0)
{
    // non-different-package (same-package) policy -> isCloneApp=false and no system-app gate; sandbox
    // derives SHARED (same-package, before=SHARED). Proves the clone flag is gated on diff-package.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    installer.beforeAppSandboxPolicy_ = AppSandboxPolicy::SHARED_SANDBOX;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = MakeDualModeInstallInfo(false);  // non-system app, but non-diff -> no gate
    EXPECT_EQ(installer.SetDualModeAppInfo(installParam, infos), ERR_OK);
    EXPECT_FALSE(infos[BUNDLE_NAME].IsDualModeCloneApp());
    EXPECT_EQ(infos[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    EXPECT_EQ(infos[BUNDLE_NAME].GetAppSandboxPolicy(), AppSandboxPolicy::SHARED_SANDBOX);
}

// ====================== bundleInfos_ key contract (ADR-4 / P1 regression guard) ======================
// bundleInfos_ is keyed by the ORIGINAL bundleName (clone apps are classified in at load time, key
// stays original). The P1 fix split SaveInstallInfoToCache so FetchInnerBundleInfo/AddInnerBundleInfo
// receive the original name while directories/installStates_ use the effective name. This guards the
// data-layer contract the fix relies on: a clone app is findable by its original name and NOT by the
// effective (prefixed) name, so passing the effective name to these lookups (the original bug) would miss.

HWTEST_F(BmsDualModeInstallTest, FetchInnerBundleInfo_DualModeClone_OriginalNameKey_0100,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo cloneInfo = MakeCat7Info(true);
    cloneInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    dataMgr->bundleInfos_[BUNDLE_NAME] = cloneInfo;  // ADR-4: keyed by original name
    InnerBundleInfo out;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(BUNDLE_NAME, out));       // original key -> found
    EXPECT_TRUE(out.IsDualModeCloneApp());
    EXPECT_FALSE(dataMgr->FetchInnerBundleInfo(PREFIXED_NAME, out));   // effective key -> not found
}

// ====================== UninstallBundleInfo dual-mode keep-data ======================

HWTEST_F(BmsDualModeInstallTest, UninstallBundleInfoJson_NewField_0100, Function | SmallTest | Level0)
{
    UninstallBundleInfo source = MakeUninstallBundleInfo(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    nlohmann::json jsonObject = nlohmann::json::parse(source.ToString());
    UninstallBundleInfo target;
    from_json(jsonObject, target);
    EXPECT_EQ(target.deviceModeDistributionPolicy,
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
}

HWTEST_F(BmsDualModeInstallTest, UninstallBundleInfoJson_OldJson_0200, Function | SmallTest | Level0)
{
    nlohmann::json oldJson = {
        {"appId", "old-app-id"},
        {"bundleType", BundleType::APP}
    };
    UninstallBundleInfo info;
    info.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    from_json(oldJson, info);
    EXPECT_EQ(info.appId, "old-app-id");
    EXPECT_EQ(info.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNSPECIFIED);
}

HWTEST_F(BmsDualModeInstallTest, UninstallBundleInfoJson_PolicyFallback_0300, Function | SmallTest | Level0)
{
    nlohmann::json jsonObject = {
        {"deviceModeDistributionPolicy", 100}
    };
    UninstallBundleInfo info;
    from_json(jsonObject, info);
    EXPECT_EQ(static_cast<int32_t>(info.deviceModeDistributionPolicy), 100);

    jsonObject["deviceModeDistributionPolicy"] = "invalid";
    info.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    from_json(jsonObject, info);
    EXPECT_EQ(info.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNSPECIFIED);
}

HWTEST_F(BmsDualModeInstallTest, UninstallBundleInfoInit_Policy_0100, Function | SmallTest | Level0)
{
    UninstallBundleInfo info = MakeUninstallBundleInfo(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    info.Init();
    EXPECT_EQ(info.deviceModeDistributionPolicy, DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_TRUE(info.userInfos.empty());
}

HWTEST_F(BmsDualModeInstallTest, GetUninstallBundleInfo_Policy_0100, Function | SmallTest | Level0)
{
    InnerBundleInfo oldInfo;
    oldInfo.SetDeviceModeDistributionPolicy(
        DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_DIFFERENT_PACKAGE);
    BaseBundleInstaller installer;
    UninstallBundleInfo uninstallBundleInfo;
    installer.GetUninstallBundleInfo(true, TEST_USERID, oldInfo, uninstallBundleInfo);
    EXPECT_EQ(uninstallBundleInfo.deviceModeDistributionPolicy,
        DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_DIFFERENT_PACKAGE);
}

HWTEST_F(BmsDualModeInstallTest, UpdateUninstallBundleInfo_MergePolicy_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    const std::string bundleName = "com.example.keepdata.merge.policy";
    DeleteUninstallBundleInfoForTest(dataMgr, {bundleName});
    ScopeGuard cleanup([dataMgr, bundleName] {
        DeleteUninstallBundleInfoForTest(dataMgr, {bundleName});
    });

    UninstallBundleInfo oldInfo = MakeUninstallBundleInfo(DeviceModeDistributionPolicy::UNSPECIFIED,
        TEST_USERID);
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(bundleName, oldInfo));
    UninstallBundleInfo newInfo = MakeUninstallBundleInfo(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE, TEST_USERID + 1);
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(bundleName, newInfo));

    UninstallBundleInfo mergedInfo;
    ASSERT_TRUE(dataMgr->GetUninstallBundleInfo(bundleName, mergedInfo));
    EXPECT_EQ(mergedInfo.userInfos.size(), 2u);
    EXPECT_EQ(mergedInfo.deviceModeDistributionPolicy,
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
}

HWTEST_F(BmsDualModeInstallTest, DeleteUninstallBundleInfoFromDb_Effective_0100,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    const std::string bundleName = "com.example.keepdata.effective";
    const std::string effectiveName = DualModeHelper::GetDualModeBundleName(bundleName);
    DeleteUninstallBundleInfoForTest(dataMgr, {bundleName, effectiveName});
    ScopeGuard cleanup([dataMgr, bundleName, effectiveName] {
        DeleteUninstallBundleInfoForTest(dataMgr, {bundleName, effectiveName});
    });
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(effectiveName, MakeUninstallBundleInfo(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE)));
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(bundleName, MakeUninstallBundleInfo(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE)));

    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    installer.userId_ = TEST_USERID;
    EXPECT_TRUE(installer.DeleteUninstallBundleInfoFromDb(bundleName));

    UninstallBundleInfo info;
    EXPECT_FALSE(dataMgr->GetUninstallBundleInfo(effectiveName, info));
    EXPECT_TRUE(dataMgr->GetUninstallBundleInfo(bundleName, info));
}

HWTEST_F(BmsDualModeInstallTest, DeleteUninstallBundleInfoFromDb_EffectivePolicyMismatch_0200,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    const std::string bundleName = "com.example.keepdata.mismatch";
    const std::string effectiveName = DualModeHelper::GetDualModeBundleName(bundleName);
    DeleteUninstallBundleInfoForTest(dataMgr, {bundleName, effectiveName});
    ScopeGuard cleanup([dataMgr, bundleName, effectiveName] {
        DeleteUninstallBundleInfoForTest(dataMgr, {bundleName, effectiveName});
    });
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(effectiveName, MakeUninstallBundleInfo(
        DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE)));
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(bundleName, MakeUninstallBundleInfo(
        DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE)));

    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    installer.userId_ = TEST_USERID;
    EXPECT_FALSE(installer.DeleteUninstallBundleInfoFromDb(bundleName));

    UninstallBundleInfo info;
    EXPECT_TRUE(dataMgr->GetUninstallBundleInfo(effectiveName, info));
    EXPECT_TRUE(dataMgr->GetUninstallBundleInfo(bundleName, info));
}

HWTEST_F(BmsDualModeInstallTest, DeleteUninstallBundleInfoFromDb_ProtectPrimary_0300,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    const std::string bundleName = "com.example.keepdata.primary";
    const std::string effectiveName = DualModeHelper::GetDualModeBundleName(bundleName);
    DeleteUninstallBundleInfoForTest(dataMgr, {bundleName, effectiveName});
    ScopeGuard cleanup([dataMgr, bundleName, effectiveName] {
        DeleteUninstallBundleInfoForTest(dataMgr, {bundleName, effectiveName});
    });
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(bundleName, MakeUninstallBundleInfo(
        DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE)));

    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    installer.userId_ = TEST_USERID;
    EXPECT_FALSE(installer.DeleteUninstallBundleInfoFromDb(bundleName));

    UninstallBundleInfo info;
    EXPECT_TRUE(dataMgr->GetUninstallBundleInfo(bundleName, info));
}

HWTEST_F(BmsDualModeInstallTest, DeleteUninstallBundleInfoFromDb_NormalInSecondary_0400,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    const std::string bundleName = "com.example.keepdata.normal";
    DeleteUninstallBundleInfoForTest(dataMgr, {bundleName});
    ScopeGuard cleanup([dataMgr, bundleName] {
        DeleteUninstallBundleInfoForTest(dataMgr, {bundleName});
    });
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(bundleName, MakeUninstallBundleInfo(
        DeviceModeDistributionPolicy::UNSPECIFIED)));

    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    installer.userId_ = TEST_USERID;
    EXPECT_TRUE(installer.DeleteUninstallBundleInfoFromDb(bundleName));

    UninstallBundleInfo info;
    EXPECT_FALSE(dataMgr->GetUninstallBundleInfo(bundleName, info));
}

HWTEST_F(BmsDualModeInstallTest, DeleteUninstallBundleInfoFromDb_UserMismatch_0500,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    const std::string bundleName = "com.example.keepdata.user.mismatch";
    const std::string effectiveName = DualModeHelper::GetDualModeBundleName(bundleName);
    DeleteUninstallBundleInfoForTest(dataMgr, {bundleName, effectiveName});
    ScopeGuard cleanup([dataMgr, bundleName, effectiveName] {
        DeleteUninstallBundleInfoForTest(dataMgr, {bundleName, effectiveName});
    });
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(effectiveName, MakeUninstallBundleInfo(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE, TEST_USERID + 1)));
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(bundleName, MakeUninstallBundleInfo(
        DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE, TEST_USERID)));

    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    installer.userId_ = TEST_USERID;
    EXPECT_FALSE(installer.DeleteUninstallBundleInfoFromDb(bundleName));

    UninstallBundleInfo info;
    EXPECT_TRUE(dataMgr->GetUninstallBundleInfo(effectiveName, info));
    EXPECT_TRUE(dataMgr->GetUninstallBundleInfo(bundleName, info));
}

HWTEST_F(BmsDualModeInstallTest, DeleteUninstallBundleInfoFromDb_PrimaryMode_0600,
    Function | SmallTest | Level0)
{
    EnablePrimaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    const std::string bundleName = "com.example.keepdata.primary.mode";
    DeleteUninstallBundleInfoForTest(dataMgr, {bundleName});
    ScopeGuard cleanup([dataMgr, bundleName] {
        DeleteUninstallBundleInfoForTest(dataMgr, {bundleName});
    });
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(bundleName, MakeUninstallBundleInfo(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE)));

    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    installer.userId_ = TEST_USERID;
    EXPECT_TRUE(installer.DeleteUninstallBundleInfoFromDb(bundleName));

    UninstallBundleInfo info;
    EXPECT_FALSE(dataMgr->GetUninstallBundleInfo(bundleName, info));
}

HWTEST_F(BmsDualModeInstallTest, DeleteUninstallBundleInfoFromDb_InvalidPolicy_0700,
    Function | SmallTest | Level0)
{
    EnablePrimaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    const std::string bundleName = "com.example.keepdata.invalid.policy";
    DeleteUninstallBundleInfoForTest(dataMgr, {bundleName});
    ScopeGuard cleanup([dataMgr, bundleName] {
        DeleteUninstallBundleInfoForTest(dataMgr, {bundleName});
    });
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(bundleName, MakeUninstallBundleInfo(
        static_cast<DeviceModeDistributionPolicy>(100))));

    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    installer.userId_ = TEST_USERID;
    EXPECT_FALSE(installer.DeleteUninstallBundleInfoFromDb(bundleName));

    UninstallBundleInfo info;
    EXPECT_TRUE(dataMgr->GetUninstallBundleInfo(bundleName, info));
}

HWTEST_F(BmsDualModeInstallTest, DeleteUninstallBundleInfoFromDb_MultiUser_0800,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    const std::string bundleName = "com.example.keepdata.multi.user";
    const std::string effectiveName = DualModeHelper::GetDualModeBundleName(bundleName);
    constexpr int32_t otherUserId = TEST_USERID + 1;
    DeleteUninstallBundleInfoForTest(dataMgr, {bundleName, effectiveName});
    ScopeGuard cleanup([dataMgr, bundleName, effectiveName] {
        DeleteUninstallBundleInfoForTest(dataMgr, {bundleName, effectiveName});
    });

    UninstallBundleInfo effectiveInfo = MakeUninstallBundleInfo(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    effectiveInfo.userInfos[std::to_string(otherUserId)].uid =
        otherUserId * Constants::BASE_USER_RANGE + Constants::BASE_APP_UID;
    effectiveInfo.userInfos[std::to_string(otherUserId)].accessTokenId = 2;
    effectiveInfo.userInfos[std::to_string(otherUserId)].accessTokenIdEx = 2;
    ASSERT_TRUE(dataMgr->UpdateUninstallBundleInfo(effectiveName, effectiveInfo));

    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    installer.userId_ = TEST_USERID;
    EXPECT_TRUE(installer.DeleteUninstallBundleInfoFromDb(bundleName));

    UninstallBundleInfo info;
    ASSERT_TRUE(dataMgr->GetUninstallBundleInfo(effectiveName, info));
    EXPECT_EQ(info.userInfos.count(std::to_string(TEST_USERID)), 0);
    EXPECT_EQ(info.userInfos.count(std::to_string(otherUserId)), 1);
    EXPECT_EQ(info.deviceModeDistributionPolicy,
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
}

// ====================== Dual-mode OTA (commit 9ec40fa45) ======================
// The OTA fan-out lives in BMSEventHandler (ParseDualModePackageInfo / HandleDualModeNewInstall /
// ProcessDualModeCrossUpdateIfNeeded / IsSkipNormalOtaFlow / OTAInstallSystemBundleForDualApp) and in
// BaseBundleInstaller::ResolveCrossModeInstall (role/policy resolution for the cross-mode OTA pass).
// DualModeHelper is driven through the cache like above. Two dependencies are injected:
// - ERMS: DualModeHelper::ermsGetPolicyFunc_ (exposed by #define private public) is swapped for a fake
//   so ParseDualModePackageInfo's split logic runs without liberms_sdk.z.so.
// - preinstall storage: dataMgr->preInstallDataStorage_ is swapped for an in-memory mock so the
//   legacy-upgrade uninstall judgment of ProcessDualModeCrossUpdateIfNeeded is deterministic.

namespace {
constexpr const char *OTA_SCAN_PATH = "/system/app/com.example.test";
constexpr uint32_t HAP_VERSION = 3;
constexpr uint32_t CROSS_VERSION_NEWER = 5;
constexpr uint32_t CROSS_VERSION_SAME = 3;
constexpr uint32_t CROSS_VERSION_OLDER = 1;

// In-memory stand-in for PreInstallDataStorageRdb so the legacy-upgrade branch of
// ProcessDualModeCrossUpdateIfNeeded (GetPreInstallBundleInfo miss/hit) is deterministic without
// touching the real RDB. Seed via preInstallRecords_.
class MockPreInstallDataStorage : public IPreInstallDataStorage {
public:
    std::map<std::string, PreInstallBundleInfo> preInstallRecords_;

    bool SavePreInstallStorageBundleInfo(const PreInstallBundleInfo &preInstallBundleInfo) override
    {
        preInstallRecords_[preInstallBundleInfo.GetBundleName()] = preInstallBundleInfo;
        return true;
    }

    bool LoadAllPreInstallBundleInfos(std::vector<PreInstallBundleInfo> &preInstallBundleInfos) override
    {
        for (const auto &item : preInstallRecords_) {
            preInstallBundleInfos.emplace_back(item.second);
        }
        return true;
    }

    bool DeletePreInstallStorageBundleInfo(const PreInstallBundleInfo &preInstallBundleInfo) override
    {
        return preInstallRecords_.erase(preInstallBundleInfo.GetBundleName()) > 0;
    }

    bool LoadPreInstallBundleInfo(const std::string &bundleName,
        PreInstallBundleInfo &preInstallBundleInfo) override
    {
        auto it = preInstallRecords_.find(bundleName);
        if (it == preInstallRecords_.end()) {
            return false;
        }
        preInstallBundleInfo = it->second;
        return true;
    }
};

// In-memory stand-in for BundleDataStorageRdb so UpdateBundleInfoPolicy's save path succeeds
// deterministically (this target links the real storage, whose RDB write must not be exercised
// from unit tests). Records every saved bundle name so callers can assert both saves.
class MockBundleDataStorage : public IBundleDataStorage {
public:
    bool LoadAllData(std::map<std::string, InnerBundleInfo> &infos) override
    {
        return true;
    }

    bool SaveStorageBundleInfo(const InnerBundleInfo &innerBundleInfo) override
    {
        savedBundleNames.emplace_back(innerBundleInfo.GetBundleName());
        return true;
    }

    ErrCode SaveStorageBundleInfoWithCode(const InnerBundleInfo &innerBundleInfo) override
    {
        savedBundleNames.emplace_back(innerBundleInfo.GetBundleName());
        return ERR_OK;
    }

    bool DeleteStorageBundleInfo(const InnerBundleInfo &innerBundleInfo) override
    {
        return true;
    }

    std::vector<std::string> savedBundleNames;
};

// A parsed hap info with one module named MODULE_NAME so GetModuleNameVec() is non-empty
// (ProcessDualModeCrossUpdateIfNeeded skips empty-module infos).
static InnerBundleInfo MakeHapModuleInfo(bool isEntry = true)
{
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.modulePackage = MODULE_NAME;
    moduleInfo.moduleName = MODULE_NAME;
    moduleInfo.isEntry = isEntry;
    info.InsertInnerModuleInfo(MODULE_NAME, moduleInfo);
    return info;
}

// Build the DualModePackageInfo for a same-name-different-package app with one hap per side.
static DualModePackageInfo MakeDiffPackageInfo()
{
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    pkgInfo.isDiffPackage = true;
    pkgInfo.mainModeHaps = { std::string(OTA_SCAN_PATH) + "/main.hap" };
    pkgInfo.subModeHaps = { std::string(OTA_SCAN_PATH) + "/sub.hap" };
    return pkgInfo;
}

// Register a fresh BundleDataMgr into the global service and swap its preinstall storage for the
// in-memory mock, so GetPreInstallBundleInfo answers from preInstallRecords_ instead of the real RDB.
static std::shared_ptr<BundleDataMgr> InstallOtaTestDataMgr()
{
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_.clear();
    dataMgr->tempBundleInfos_.clear();
    dataMgr->preInstallDataStorage_ = std::make_shared<MockPreInstallDataStorage>();
    service->dataMgr_ = dataMgr;
    return dataMgr;
}

// Build the hidden-side (tempBundleInfos_) InnerBundleInfo the version comparison runs against.
// The fields mirror the pieces ProcessDualModeCrossUpdateIfNeeded reads:
// - versionCode                            -> GetVersionCode()
// - applicationInfo.accessTokenIdEx != 0   -> avoids the "legacy app" always-update branch
// - hapModuleInfos[].package/hapPath       -> IsPathExistInInstalledBundleInfo (hapPath must exist so
//                                            the "module missing" branch does not fire)
// - hapModuleInfos[].buildHash             -> UpdateModuleByHash compares this against the parsed
//                                            info's innerModuleInfos_ buildHash
// - hapModuleNames                         -> the "module installed" membership check
// - InstallMark = INSTALL_FINISH           -> avoids the "status error" always-update branch
static InnerBundleInfo MakeHiddenSideInfo(uint32_t versionCode, const std::string &buildHash)
{
    InnerBundleInfo info = MakeHapModuleInfo();
    BundleInfo baseInfo;
    baseInfo.name = BUNDLE_NAME;
    baseInfo.versionCode = versionCode;
    baseInfo.applicationInfo.accessTokenIdEx = 12345;  // non-zero: not a legacy app
    HapModuleInfo hapModuleInfo;
    hapModuleInfo.package = MODULE_NAME;
    hapModuleInfo.hapPath = OTA_SCAN_PATH;  // matches the parsed-info key -> IsPathExistInInstalledBundleInfo true
    hapModuleInfo.buildHash = buildHash;    // UpdateModuleByHash compares against this
    baseInfo.hapModuleInfos.emplace_back(hapModuleInfo);
    baseInfo.hapModuleNames.emplace_back(MODULE_NAME);
    info.SetBaseBundleInfo(baseInfo);
    info.SetInstallMark(BUNDLE_NAME, MODULE_NAME, InstallExceptionStatus::INSTALL_FINISH);
    InnerModuleInfo &moduleInfo = info.innerModuleInfos_[MODULE_NAME];
    moduleInfo.buildHash = buildHash;
    return info;
}

// The parsed OTA hap for the current pass, carrying the same module + buildHash as the hidden side
// when hashes must match (no update) and a different hash when an update must be triggered.
static InnerBundleInfo MakeParsedInfoWithHash(const std::string &buildHash)
{
    InnerBundleInfo info = MakeHapModuleInfo();
    InnerModuleInfo &moduleInfo = info.innerModuleInfos_[MODULE_NAME];
    moduleInfo.buildHash = buildHash;
    return info;
}
}  // namespace

// ====================== BaseBundleInstaller::ResolveCrossModeInstall ======================
// Cross-mode OTA pass: forceCrossModeOTAInstall maps the package side onto dualModeInstallRole_
// (PRIMARY haps in secondary mode -> PRIMARY role; SECONDARY haps in primary mode -> SECONDARY role)
// and adopts the explicit policy into resolvedDeviceModeDistributionPolicy_ so IsCrossModeInstall()
// and the tempBundleInfos_ storage decision work without ResolveDualModePolicy/ERMS.

HWTEST_F(BmsDualModeInstallTest, ResolveCrossModeInstall_NonDualModeDevice_0100, Function | SmallTest | Level0)
{
    // Non-dual-mode device: the method returns before touching role AND resolved policy — both stay
    // at their defaults, and IsCrossModeInstall() is false (non-dual-mode guard inside).
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    installParam.forceCrossModeOTAInstall = true;
    installer.ResolveCrossModeInstall(installParam);
    EXPECT_EQ(installer.dualModeInstallRole_, DualModeInstallRole::NONE);
    EXPECT_EQ(installer.resolvedDeviceModeDistributionPolicy_, DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_FALSE(installer.IsCrossModeInstall());
}

HWTEST_F(BmsDualModeInstallTest, ResolveCrossModeInstall_SecondaryInstallsPrimary_0200, Function | SmallTest | Level0)
{
    // Secondary mode installing the PRIMARY-side different-package haps: role=PRIMARY ->
    // IsCrossModeInstall() is true (package primary != current secondary) and the clone name is NOT used.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    installParam.forceCrossModeOTAInstall = true;
    installer.ResolveCrossModeInstall(installParam);
    EXPECT_EQ(installer.dualModeInstallRole_, DualModeInstallRole::PRIMARY);
    EXPECT_EQ(installer.resolvedDeviceModeDistributionPolicy_,
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    EXPECT_TRUE(installer.IsCrossModeInstall());
    EXPECT_FALSE(installer.ShouldUseDualModeCloneName(installParam));
}

HWTEST_F(BmsDualModeInstallTest, ResolveCrossModeInstall_PrimaryInstallsSecondary_0300, Function | SmallTest | Level0)
{
    // Primary mode installing the SECONDARY-side different-package haps: role=SECONDARY ->
    // IsCrossModeInstall() is true and the clone name IS used (hidden tempBundleInfos_ variant).
    EnablePrimaryMode();
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    installParam.forceCrossModeOTAInstall = true;
    installer.ResolveCrossModeInstall(installParam);
    EXPECT_EQ(installer.dualModeInstallRole_, DualModeInstallRole::SECONDARY);
    EXPECT_TRUE(installer.IsCrossModeInstall());
    EXPECT_TRUE(installer.ShouldUseDualModeCloneName(installParam));
}

HWTEST_F(BmsDualModeInstallTest, ResolveCrossModeInstall_SameModeRoleNoCross_0400, Function | SmallTest | Level0)
{
    // Secondary mode installing the SECONDARY-side haps (task produced by the legacy-upgrade path):
    // role=SECONDARY == current mode -> not a cross-mode install even though the policy is diff-package.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    installParam.forceCrossModeOTAInstall = true;
    installer.ResolveCrossModeInstall(installParam);
    EXPECT_EQ(installer.dualModeInstallRole_, DualModeInstallRole::PRIMARY);
    EXPECT_TRUE(installer.IsCrossModeInstall());
}

HWTEST_F(BmsDualModeInstallTest, ResolveCrossModeInstall_SingleModePolicy_0500, Function | SmallTest | Level0)
{
    // MAIN_ONLY installed from secondary mode (cross-mode OTA of a single-mode app): no role change
    // (MAIN_ONLY is not diff-package and is stored under the original name); the resolved policy drives
    // IsCrossModeInstall -> true.
    EnableSecondaryMode();
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::MAIN_ONLY;
    installParam.forceCrossModeOTAInstall = true;
    installer.ResolveCrossModeInstall(installParam);
    EXPECT_EQ(installer.dualModeInstallRole_, DualModeInstallRole::NONE);
    EXPECT_EQ(installer.resolvedDeviceModeDistributionPolicy_, DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_TRUE(installer.IsCrossModeInstall());
    EXPECT_FALSE(installer.ShouldUseDualModeCloneName(installParam));
}

HWTEST_F(BmsDualModeInstallTest, ResolveCrossModeInstall_SubOnlyInPrimary_0600, Function | SmallTest | Level0)
{
    // SUB_ONLY resolved in primary mode: no role change (not diff-package); IsCrossModeInstall reads
    // the resolved policy -> target secondary, current primary -> cross.
    EnablePrimaryMode();
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::SUB_ONLY;
    installParam.forceCrossModeOTAInstall = true;
    installer.ResolveCrossModeInstall(installParam);
    EXPECT_EQ(installer.dualModeInstallRole_, DualModeInstallRole::NONE);
    EXPECT_TRUE(installer.IsCrossModeInstall());
}

// ====================== BMSEventHandler::ParseDualModePackageInfo ======================
// The fake ERMS function (see ErmsFake below) is injected via DualModeHelper::ermsGetPolicyFunc_ +
// ermsHandle_ so the query succeeds and the different-package split (mainmode-based classification,
// joinPath assembly) is covered without liberms_sdk.z.so. OpenErmsHandle short-circuits when both
// statics are set, so a non-null handle + function pointer makes the injection effective.

namespace {
// Fake ERMS answers configured per test. Non-OK default code exercises the query-failure fallback.
int32_t g_ermsFakeCode = 1;  // non-zero -> GetDeviceModelDistributionPolicy returns false
int32_t g_ermsFakePolicy = 0;
std::map<std::string, std::vector<std::string>> g_ermsFakeModeHapMap;
std::string g_ermsFakeBundleDir;

int32_t ErmsFake(std::string, std::string bundleDir, std::string, int32_t &policy,
    std::map<std::string, std::vector<std::string>> &modeHapMap)
{
    g_ermsFakeBundleDir = bundleDir;  // capture: the scan path must be forwarded as the query dir
    policy = g_ermsFakePolicy;
    modeHapMap = g_ermsFakeModeHapMap;
    return g_ermsFakeCode;
}

// Inject the fake ERMS and mark the dual-mode helper handle as "open" so OpenErmsHandle's
// short-circuit branch (`ermsHandle_ != nullptr && ermsGetPolicyFunc_ != nullptr`) takes effect.
// The capture buffer is cleared here so a "fake was not invoked" assertion stays valid regardless
// of test execution order.
static void InjectErmsFake()
{
    g_ermsFakeBundleDir.clear();
    DualModeHelper::ermsGetPolicyFunc_ = &ErmsFake;
    DualModeHelper::ermsHandle_ = reinterpret_cast<void *>(1);  // non-null sentinel
}

// Restore: only clears what the test env can safely reset (the sentinel handle + fake pointer).
static void ResetErmsFake()
{
    DualModeHelper::ermsHandle_ = nullptr;
    DualModeHelper::ermsGetPolicyFunc_ = nullptr;
    g_ermsFakeCode = 1;
    g_ermsFakePolicy = 0;
    g_ermsFakeModeHapMap.clear();
    g_ermsFakeBundleDir.clear();
}
}  // namespace

HWTEST_F(BmsDualModeInstallTest, ParseDualModePackageInfo_NonDualModeDevice_0100, Function | SmallTest | Level0)
{
    // Non-dual-mode device: ERMS is never queried, defaults returned even with the fake injected.
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    InjectErmsFake();
    BMSEventHandler handler;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = MakeHapModuleInfo();
    auto pkgInfo = handler.ParseDualModePackageInfo(BUNDLE_NAME, OTA_SCAN_PATH, infos);
    EXPECT_EQ(pkgInfo.policy, DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_FALSE(pkgInfo.isDiffPackage);
    EXPECT_TRUE(pkgInfo.mainModeHaps.empty());
    EXPECT_TRUE(pkgInfo.subModeHaps.empty());
    EXPECT_TRUE(g_ermsFakeBundleDir.empty());  // the fake was not invoked
    ResetErmsFake();
}

HWTEST_F(BmsDualModeInstallTest, ParseDualModePackageInfo_ErmsQueryFailed_0200, Function | SmallTest | Level0)
{
    // Dual-mode device + ERMS returns non-OK -> UNSPECIFIED fallback, the caller keeps the original flow.
    EnablePrimaryMode();
    InjectErmsFake();  // g_ermsFakeCode defaults non-OK
    BMSEventHandler handler;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = MakeHapModuleInfo();
    auto pkgInfo = handler.ParseDualModePackageInfo(BUNDLE_NAME, OTA_SCAN_PATH, infos);
    EXPECT_EQ(pkgInfo.policy, DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_FALSE(pkgInfo.isDiffPackage);
    ResetErmsFake();
}

HWTEST_F(BmsDualModeInstallTest, ParseDualModePackageInfo_IdenticalNoSplit_0300, Function | SmallTest | Level0)
{
    // IDENTICAL policy: policy parsed, but the scan path stays the hap source (both lists empty) —
    // the caller feeds scanPathIter into needInstallSysMap.
    EnablePrimaryMode();
    InjectErmsFake();
    g_ermsFakeCode = 0;
    g_ermsFakePolicy = static_cast<int32_t>(DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    g_ermsFakeModeHapMap = { { "tablet", { "whatever.hap" } } };  // must be ignored for identical
    BMSEventHandler handler;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = MakeHapModuleInfo();
    auto pkgInfo = handler.ParseDualModePackageInfo(BUNDLE_NAME, OTA_SCAN_PATH, infos);
    EXPECT_EQ(pkgInfo.policy, DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    EXPECT_FALSE(pkgInfo.isDiffPackage);
    EXPECT_TRUE(pkgInfo.mainModeHaps.empty());
    EXPECT_TRUE(pkgInfo.subModeHaps.empty());
    ResetErmsFake();
}

HWTEST_F(BmsDualModeInstallTest, ParseDualModePackageInfo_0400, Function | SmallTest | Level0)
{
    // DIFFERENT_PACKAGE + mainmode=tablet (primary device): the tablet deviceType's haps land in
    // mainModeHaps, the 2in1 haps in subModeHaps, each joined under the scan path; the scan path is
    // forwarded to ERMS as the query dir.
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_TABLET, ServiceConstants::DUAL_MODE_VALUE_TABLET);
    InjectErmsFake();
    g_ermsFakeCode = 0;
    g_ermsFakePolicy = static_cast<int32_t>(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    g_ermsFakeModeHapMap = {
        { "tablet", { "main.hap" } },
        { "2in1", { "sub.hap", "sub2.hap" } },
    };
    BMSEventHandler handler;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = MakeHapModuleInfo();
    auto pkgInfo = handler.ParseDualModePackageInfo(BUNDLE_NAME, OTA_SCAN_PATH, infos);
    EXPECT_EQ(pkgInfo.policy, DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    EXPECT_TRUE(pkgInfo.isDiffPackage);
    EXPECT_EQ(pkgInfo.mainModeHaps, std::vector<std::string>({ std::string(OTA_SCAN_PATH) + "/main.hap" }));
    EXPECT_EQ(pkgInfo.subModeHaps, (std::vector<std::string>(
        { std::string(OTA_SCAN_PATH) + "/sub.hap", std::string(OTA_SCAN_PATH) + "/sub2.hap" })));
    EXPECT_EQ(g_ermsFakeBundleDir, OTA_SCAN_PATH);  // the directory itself is the query dir
    ResetErmsFake();
}

HWTEST_F(BmsDualModeInstallTest, ParseDualModePackageInfo_0500, Function | SmallTest | Level0)
{
    // mainmode=2in1 (primary is the 2in1 device): the 2in1 side becomes mainModeHaps even though the
    // current ispcmode is tablet — the split follows mainmode, not the current mode.
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_TABLET, ServiceConstants::DUAL_MODE_VALUE_2IN1);
    InjectErmsFake();
    g_ermsFakeCode = 0;
    g_ermsFakePolicy = static_cast<int32_t>(DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_DIFFERENT_PACKAGE);
    g_ermsFakeModeHapMap = {
        { "tablet", { "pad.hap" } },
        { "2in1", { "pc.hap" } },
    };
    BMSEventHandler handler;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = MakeHapModuleInfo();
    auto pkgInfo = handler.ParseDualModePackageInfo(BUNDLE_NAME, OTA_SCAN_PATH, infos);
    EXPECT_EQ(pkgInfo.policy, DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_DIFFERENT_PACKAGE);
    EXPECT_TRUE(pkgInfo.isDiffPackage);
    EXPECT_EQ(pkgInfo.mainModeHaps, std::vector<std::string>({ std::string(OTA_SCAN_PATH) + "/pc.hap" }));
    EXPECT_EQ(pkgInfo.subModeHaps, std::vector<std::string>({ std::string(OTA_SCAN_PATH) + "/pad.hap" }));
    ResetErmsFake();
}

HWTEST_F(BmsDualModeInstallTest, ParseDualModePackageInfo_DiffPackageUnknownDeviceType_0600,
    Function | SmallTest | Level0)
{
    // An unrecognized deviceType maps to INVALID != mainmode -> haps fall to the subMode (secondary)
    // bucket; the function must not crash and must not drop them.
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_TABLET, ServiceConstants::DUAL_MODE_VALUE_TABLET);
    InjectErmsFake();
    g_ermsFakeCode = 0;
    g_ermsFakePolicy = static_cast<int32_t>(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    g_ermsFakeModeHapMap = { { "unknownType", { "x.hap" } } };
    BMSEventHandler handler;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = MakeHapModuleInfo();
    auto pkgInfo = handler.ParseDualModePackageInfo(BUNDLE_NAME, OTA_SCAN_PATH, infos);
    EXPECT_TRUE(pkgInfo.isDiffPackage);
    EXPECT_TRUE(pkgInfo.mainModeHaps.empty());
    EXPECT_EQ(pkgInfo.subModeHaps, std::vector<std::string>({ std::string(OTA_SCAN_PATH) + "/x.hap" }));
    ResetErmsFake();
}

// ====================== BMSEventHandler::HandleDualModeNewInstall ======================
// Pure decision function (no dataMgr): asserts the routing of a NEW install into needInstallSysMap
// (current-mode side) vs crossModeOtaTasks (other-mode side) per policy and current mode.

HWTEST_F(BmsDualModeInstallTest, HandleDualModeNewInstall_DiffPackageCurrentSide_0100, Function | SmallTest | Level0)
{
    // Primary mode + diff-package: current side (main haps) goes to needInstallSysMap + policy map,
    // the other side becomes a cross task.
    EnablePrimaryMode();
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo = MakeDiffPackageInfo();
    std::unordered_map<std::string, std::pair<std::vector<std::string>, bool>> needInstallSysMap;
    std::unordered_map<std::string, DeviceModeDistributionPolicy> policyMap;
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.HandleDualModeNewInstall(pkgInfo, BUNDLE_NAME, OTA_SCAN_PATH, true,
        needInstallSysMap, policyMap, crossTasks);
    ASSERT_EQ(needInstallSysMap.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(needInstallSysMap[BUNDLE_NAME].first, pkgInfo.mainModeHaps);  // main side = current side
    EXPECT_EQ(needInstallSysMap[BUNDLE_NAME].second, true);                // removable propagated
    EXPECT_EQ(policyMap[BUNDLE_NAME], pkgInfo.policy);
    ASSERT_EQ(crossTasks.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(crossTasks[BUNDLE_NAME].filePaths, pkgInfo.subModeHaps);     // sub side = cross side
    EXPECT_EQ(crossTasks[BUNDLE_NAME].policy, pkgInfo.policy);
    EXPECT_TRUE(crossTasks[BUNDLE_NAME].forceCrossModeOTAInstall);
    EXPECT_EQ(crossTasks[BUNDLE_NAME].removable, true);
}

HWTEST_F(BmsDualModeInstallTest, HandleDualModeNewInstall_DiffPackageSecondarySide_0200, Function | SmallTest | Level0)
{
    // Secondary mode + diff-package: subModeHaps become the current-mode install, mainModeHaps the task.
    EnableSecondaryMode();
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo = MakeDiffPackageInfo();
    std::unordered_map<std::string, std::pair<std::vector<std::string>, bool>> needInstallSysMap;
    std::unordered_map<std::string, DeviceModeDistributionPolicy> policyMap;
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.HandleDualModeNewInstall(pkgInfo, BUNDLE_NAME, OTA_SCAN_PATH, false,
        needInstallSysMap, policyMap, crossTasks);
    ASSERT_EQ(needInstallSysMap.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(needInstallSysMap[BUNDLE_NAME].first, pkgInfo.subModeHaps);
    EXPECT_EQ(needInstallSysMap[BUNDLE_NAME].second, false);
    ASSERT_EQ(crossTasks.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(crossTasks[BUNDLE_NAME].filePaths, pkgInfo.mainModeHaps);
}

HWTEST_F(BmsDualModeInstallTest, HandleDualModeNewInstall_DiffPackageNoCurrentHaps_0300, Function | SmallTest | Level0)
{
    // ERMS returned no hap for the current mode: nothing is queued for the current mode, but the other
    // side still becomes a cross task.
    EnablePrimaryMode();
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo = MakeDiffPackageInfo();
    pkgInfo.mainModeHaps.clear();
    std::unordered_map<std::string, std::pair<std::vector<std::string>, bool>> needInstallSysMap;
    std::unordered_map<std::string, DeviceModeDistributionPolicy> policyMap;
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.HandleDualModeNewInstall(pkgInfo, BUNDLE_NAME, OTA_SCAN_PATH, true,
        needInstallSysMap, policyMap, crossTasks);
    EXPECT_TRUE(needInstallSysMap.empty());
    EXPECT_TRUE(policyMap.empty());
    ASSERT_EQ(crossTasks.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(crossTasks[BUNDLE_NAME].filePaths, pkgInfo.subModeHaps);
}

HWTEST_F(BmsDualModeInstallTest, HandleDualModeNewInstall_MainOnlyMatchCurrent_0400, Function | SmallTest | Level0)
{
    // MAIN_ONLY displayed by the current mode's set: direct current-mode install with the scan
    // path, no cross task.
    EnablePrimaryMode();
    SaveCurrentModePolicySet(FULL_POLICY_SET_CSV);
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::MAIN_ONLY;
    std::unordered_map<std::string, std::pair<std::vector<std::string>, bool>> needInstallSysMap;
    std::unordered_map<std::string, DeviceModeDistributionPolicy> policyMap;
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.HandleDualModeNewInstall(pkgInfo, BUNDLE_NAME, OTA_SCAN_PATH, true,
        needInstallSysMap, policyMap, crossTasks);
    ASSERT_EQ(needInstallSysMap.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(needInstallSysMap[BUNDLE_NAME].first,
        std::vector<std::string>({ OTA_SCAN_PATH }));  // the directory itself is the hap
    EXPECT_EQ(policyMap[BUNDLE_NAME], DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_TRUE(crossTasks.empty());
    ClearCurrentModePolicySet();
}

HWTEST_F(BmsDualModeInstallTest, HandleDualModeNewInstall_MainOnlyVisibleInSecondary_0450,
    Function | SmallTest | Level0)
{
    // PC secondary mode displaying MAIN_ONLY (set contains 1): current-mode install into
    // needInstallSysMap — the stock-upgrade visibility rule; no cross task is queued.
    EnableSecondaryMode();
    SaveCurrentModePolicySet(FULL_POLICY_SET_CSV);
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::MAIN_ONLY;
    std::unordered_map<std::string, std::pair<std::vector<std::string>, bool>> needInstallSysMap;
    std::unordered_map<std::string, DeviceModeDistributionPolicy> policyMap;
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.HandleDualModeNewInstall(pkgInfo, BUNDLE_NAME, OTA_SCAN_PATH, true,
        needInstallSysMap, policyMap, crossTasks);
    ASSERT_EQ(needInstallSysMap.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(policyMap[BUNDLE_NAME], DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_TRUE(crossTasks.empty());
    ClearCurrentModePolicySet();
}

HWTEST_F(BmsDualModeInstallTest, HandleDualModeNewInstall_SubOnlyMismatchCross_0500, Function | SmallTest | Level0)
{
    // SUB_ONLY not displayed by the current mode's set (absent): the whole package becomes a
    // cross task, nothing is installed in the current mode.
    EnablePrimaryMode();
    ClearCurrentModePolicySet();
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::SUB_ONLY;
    std::unordered_map<std::string, std::pair<std::vector<std::string>, bool>> needInstallSysMap;
    std::unordered_map<std::string, DeviceModeDistributionPolicy> policyMap;
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.HandleDualModeNewInstall(pkgInfo, BUNDLE_NAME, OTA_SCAN_PATH, true,
        needInstallSysMap, policyMap, crossTasks);
    EXPECT_TRUE(needInstallSysMap.empty());
    EXPECT_TRUE(policyMap.empty());
    ASSERT_EQ(crossTasks.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(crossTasks[BUNDLE_NAME].filePaths, std::vector<std::string>({ OTA_SCAN_PATH }));
    EXPECT_EQ(crossTasks[BUNDLE_NAME].policy, DeviceModeDistributionPolicy::SUB_ONLY);
    EXPECT_TRUE(crossTasks[BUNDLE_NAME].forceCrossModeOTAInstall);
}

HWTEST_F(BmsDualModeInstallTest, HandleDualModeNewInstall_IdenticalPackage_0600, Function | SmallTest | Level0)
{
    // IDENTICAL (3/5/7): single package for both modes -> current-mode install only, no cross task,
    // policy still propagated.
    EnableSecondaryMode();
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE;
    std::unordered_map<std::string, std::pair<std::vector<std::string>, bool>> needInstallSysMap;
    std::unordered_map<std::string, DeviceModeDistributionPolicy> policyMap;
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.HandleDualModeNewInstall(pkgInfo, BUNDLE_NAME, OTA_SCAN_PATH, true,
        needInstallSysMap, policyMap, crossTasks);
    ASSERT_EQ(needInstallSysMap.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(needInstallSysMap[BUNDLE_NAME].first, std::vector<std::string>({ OTA_SCAN_PATH }));
    EXPECT_EQ(policyMap[BUNDLE_NAME], DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    EXPECT_TRUE(crossTasks.empty());
}

// ====================== BMSEventHandler::IsSkipNormalOtaFlow ======================

HWTEST_F(BmsDualModeInstallTest, IsSkipNormalOtaFlow_MainOnlyInSecondary_0100, Function | SmallTest | Level0)
{
    // MAIN_ONLY not displayed by the current mode's set (absent): the normal flow is skipped.
    EnableSecondaryMode();
    ClearCurrentModePolicySet();
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::MAIN_ONLY;
    EXPECT_TRUE(handler.IsSkipNormalOtaFlow(pkgInfo));
}

HWTEST_F(BmsDualModeInstallTest, IsSkipNormalOtaFlow_SubOnlyInPrimary_0200, Function | SmallTest | Level0)
{
    // SUB_ONLY not displayed by the current mode's set (absent): the normal flow is skipped.
    EnablePrimaryMode();
    ClearCurrentModePolicySet();
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::SUB_ONLY;
    EXPECT_TRUE(handler.IsSkipNormalOtaFlow(pkgInfo));
}

HWTEST_F(BmsDualModeInstallTest, IsSkipNormalOtaFlow_SingleModeMatch_0300, Function | SmallTest | Level0)
{
    // MAIN_ONLY / SUB_ONLY displayed by the current mode's set: normal OTA update flow continues.
    SaveCurrentModePolicySet(FULL_POLICY_SET_CSV);
    EnablePrimaryMode();
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::MAIN_ONLY;
    EXPECT_FALSE(handler.IsSkipNormalOtaFlow(pkgInfo));

    EnableSecondaryMode();
    DualModePackageInfo subOnlyInfo;
    subOnlyInfo.policy = DeviceModeDistributionPolicy::SUB_ONLY;
    EXPECT_FALSE(handler.IsSkipNormalOtaFlow(subOnlyInfo));
    ClearCurrentModePolicySet();
}

HWTEST_F(BmsDualModeInstallTest, IsSkipNormalOtaFlow_MainOnlyVisibleInSecondary_0350,
    Function | SmallTest | Level0)
{
    // PC secondary mode displaying MAIN_ONLY (set contains 1): the normal OTA update flow runs —
    // the MAIN_ONLY app updates in the current mode into bundleInfos_.
    EnableSecondaryMode();
    SaveCurrentModePolicySet(FULL_POLICY_SET_CSV);
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::MAIN_ONLY;
    EXPECT_FALSE(handler.IsSkipNormalOtaFlow(pkgInfo));
    ClearCurrentModePolicySet();
}

HWTEST_F(BmsDualModeInstallTest, IsSkipNormalOtaFlow_SubOnlyInSecondarySetHidden_0360,
    Function | SmallTest | Level0)
{
    // Secondary mode whose set drops SUB_ONLY: skipped despite matching the mode shape.
    EnableSecondaryMode();
    SaveCurrentModePolicySet(NO_SUB_ONLY_SET_CSV);
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::SUB_ONLY;
    EXPECT_TRUE(handler.IsSkipNormalOtaFlow(pkgInfo));
    ClearCurrentModePolicySet();
}

HWTEST_F(BmsDualModeInstallTest, IsSkipNormalOtaFlow_DiffPackageAndIdentical_0400, Function | SmallTest | Level0)
{
    // Different-package and IDENTICAL policies are never skipped by the guard (the diff-package flow
    // splits haps itself; IDENTICAL is mode-agnostic).
    EnableSecondaryMode();
    BMSEventHandler handler;
    DualModePackageInfo diffInfo = MakeDiffPackageInfo();
    EXPECT_FALSE(handler.IsSkipNormalOtaFlow(diffInfo));
    DualModePackageInfo identicalInfo;
    identicalInfo.policy = DeviceModeDistributionPolicy::FULL_COMPATIBLE_IDENTICAL_PACKAGE;
    EXPECT_FALSE(handler.IsSkipNormalOtaFlow(identicalInfo));
}

HWTEST_F(BmsDualModeInstallTest, IsSkipNormalOtaFlow_NonDualModeDevice_0500, Function | SmallTest | Level0)
{
    // Non-dual-mode device: never skip (the guard must not depend on an invalid cache).
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::MAIN_ONLY;
    EXPECT_FALSE(handler.IsSkipNormalOtaFlow(pkgInfo));
}

// ====================== BMSEventHandler::ProcessDualModeCrossUpdateIfNeeded ======================
// The hidden-side (tempBundleInfos_) update decision. Guards, the legacy-upgrade branch (hidden side
// missing + preinstall record present/absent), the version comparison against the hidden side, and the
// IDENTICAL early-out. dataMgr + the in-memory preinstall mock are installed into the global service.

HWTEST_F(BmsDualModeInstallTest, ProcessDualModeCrossUpdate_UnspecifiedPolicy_0100, Function | SmallTest | Level0)
{
    // UNSPECIFIED policy (ERMS fallback / non-dual-mode): no cross-mode judgment at all.
    auto dataMgr = InstallOtaTestDataMgr();
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = MakeHapModuleInfo();
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.ProcessDualModeCrossUpdateIfNeeded(pkgInfo, infos, BUNDLE_NAME, true, HAP_VERSION, crossTasks);
    EXPECT_TRUE(crossTasks.empty());
}

HWTEST_F(BmsDualModeInstallTest, ProcessDualModeCrossUpdate_IdenticalSkipped_0200, Function | SmallTest | Level0)
{
    // IDENTICAL (3/5/7): no counterpart package exists; the current-mode flow covers the update.
    auto dataMgr = InstallOtaTestDataMgr();
    EnableSecondaryMode();
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = MakeHapModuleInfo();
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.ProcessDualModeCrossUpdateIfNeeded(pkgInfo, infos, BUNDLE_NAME, true, HAP_VERSION, crossTasks);
    EXPECT_TRUE(crossTasks.empty());
}

HWTEST_F(BmsDualModeInstallTest, ProcessDualModeCrossUpdate_SingleModeMatch_0300, Function | SmallTest | Level0)
{
    // MAIN_ONLY displayed by the current mode's set: normal current-mode update, no cross task.
    auto dataMgr = InstallOtaTestDataMgr();
    EnablePrimaryMode();
    SaveCurrentModePolicySet(FULL_POLICY_SET_CSV);
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::MAIN_ONLY;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = MakeHapModuleInfo();
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.ProcessDualModeCrossUpdateIfNeeded(pkgInfo, infos, BUNDLE_NAME, true, HAP_VERSION, crossTasks);
    EXPECT_TRUE(crossTasks.empty());
    ClearCurrentModePolicySet();
}

HWTEST_F(BmsDualModeInstallTest, ProcessDualModeCrossUpdate_MainOnlyVisibleInSecondary_0350,
    Function | SmallTest | Level0)
{
    // PC secondary mode displaying MAIN_ONLY (set contains 1): even a hidden temp-side record of
    // an older version gets NO cross task — the current-mode flow updates bundleInfos_ and the
    // hidden record is left to the next mode switch / explicit switch to converge.
    auto dataMgr = InstallOtaTestDataMgr();
    EnableSecondaryMode();
    SaveCurrentModePolicySet(FULL_POLICY_SET_CSV);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeHiddenSideInfo(CROSS_VERSION_OLDER, "hashA");
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::MAIN_ONLY;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[OTA_SCAN_PATH] = MakeParsedInfoWithHash("hashB");
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.ProcessDualModeCrossUpdateIfNeeded(pkgInfo, infos, BUNDLE_NAME, true, HAP_VERSION, crossTasks);
    EXPECT_TRUE(crossTasks.empty());
    ClearCurrentModePolicySet();
}

HWTEST_F(BmsDualModeInstallTest, ProcessDualModeCrossUpdate_SingleModeNoHiddenSide_0400, Function | SmallTest | Level0)
{
    // MAIN_ONLY not displayed by the current mode's set (absent) with no hidden variant
    // installed: the current-mode flow (IsCrossModeInstall) will store it cross-mode; no cross
    // task is queued.
    auto dataMgr = InstallOtaTestDataMgr();
    EnableSecondaryMode();
    ClearCurrentModePolicySet();
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::MAIN_ONLY;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = MakeHapModuleInfo();
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.ProcessDualModeCrossUpdateIfNeeded(pkgInfo, infos, BUNDLE_NAME, true, HAP_VERSION, crossTasks);
    EXPECT_TRUE(crossTasks.empty());
}

HWTEST_F(BmsDualModeInstallTest, ProcessDualModeCrossUpdate_SingleModeHiddenOlderVersion_0500,
    Function | SmallTest | Level0)
{
    // MAIN_ONLY not displayed by the current mode's set (absent) with a hidden variant of an
    // older version: a cross-mode update task is queued with the whole parsed package as haps.
    auto dataMgr = InstallOtaTestDataMgr();
    EnableSecondaryMode();
    ClearCurrentModePolicySet();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeHiddenSideInfo(CROSS_VERSION_OLDER, "hashA");

    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::MAIN_ONLY;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[OTA_SCAN_PATH] = MakeParsedInfoWithHash("hashB");
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.ProcessDualModeCrossUpdateIfNeeded(pkgInfo, infos, BUNDLE_NAME, true, HAP_VERSION, crossTasks);
    ASSERT_EQ(crossTasks.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(crossTasks[BUNDLE_NAME].filePaths, std::vector<std::string>({ OTA_SCAN_PATH }));
    EXPECT_EQ(crossTasks[BUNDLE_NAME].policy, DeviceModeDistributionPolicy::MAIN_ONLY);
    EXPECT_TRUE(crossTasks[BUNDLE_NAME].forceCrossModeOTAInstall);
}

HWTEST_F(BmsDualModeInstallTest, ProcessDualModeCrossUpdate_SingleModeHiddenSameVersion_0600,
    Function | SmallTest | Level0)
{
    // Hidden variant already up to date (same versionCode, INSTALL_FINISH, same module + hash,
    // non-zero accessTokenIdEx): no cross task. This pins the full no-update path of the comparison.
    auto dataMgr = InstallOtaTestDataMgr();
    EnableSecondaryMode();
    ClearCurrentModePolicySet();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeHiddenSideInfo(CROSS_VERSION_SAME, "hashA");

    BMSEventHandler handler;
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::MAIN_ONLY;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[OTA_SCAN_PATH] = MakeParsedInfoWithHash("hashA");  // same hash -> no update
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.ProcessDualModeCrossUpdateIfNeeded(pkgInfo, infos, BUNDLE_NAME, true, CROSS_VERSION_SAME,
        crossTasks);
    EXPECT_FALSE(crossTasks.empty());
}

HWTEST_F(BmsDualModeInstallTest, ProcessDualModeCrossUpdate_DiffPackageLegacyNoPreinstallRecord_0700,
    Function | SmallTest | Level0)
{
    // Different-package in secondary mode, the primary side was never installed AND no preinstall
    // record exists (fresh legacy device) -> re-install cross task with the primary (main) haps.
    auto dataMgr = InstallOtaTestDataMgr();
    EnableSecondaryMode();
    // MockPreInstallDataStorage has no record for BUNDLE_NAME -> GetPreInstallBundleInfo misses.

    BMSEventHandler handler;
    DualModePackageInfo pkgInfo = MakeDiffPackageInfo();
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[OTA_SCAN_PATH] = MakeParsedInfoWithHash("hashA");
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.ProcessDualModeCrossUpdateIfNeeded(pkgInfo, infos, BUNDLE_NAME, true, HAP_VERSION, crossTasks);
    ASSERT_EQ(crossTasks.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(crossTasks[BUNDLE_NAME].filePaths, pkgInfo.mainModeHaps);
    EXPECT_EQ(crossTasks[BUNDLE_NAME].policy, DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    EXPECT_TRUE(crossTasks[BUNDLE_NAME].forceCrossModeOTAInstall);
}

HWTEST_F(BmsDualModeInstallTest, ProcessDualModeCrossUpdate_DiffPackagePreinstallRecordSkips_0800,
    Function | SmallTest | Level0)
{
    // Different-package in secondary mode, no hidden side, but a preinstall record exists under the
    // ORIGINAL name (uninstall judgment key in secondary mode): the record marks the side as known —
    // user already uninstalled it (or it is tracked) -> NO re-install task.
    auto dataMgr = InstallOtaTestDataMgr();
    EnableSecondaryMode();
    PreInstallBundleInfo record;
    record.SetBundleName(BUNDLE_NAME);
    dataMgr->preInstallDataStorage_->SavePreInstallStorageBundleInfo(record);

    BMSEventHandler handler;
    DualModePackageInfo pkgInfo = MakeDiffPackageInfo();
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[OTA_SCAN_PATH] = MakeParsedInfoWithHash("hashA");
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.ProcessDualModeCrossUpdateIfNeeded(pkgInfo, infos, BUNDLE_NAME, true, HAP_VERSION, crossTasks);
    EXPECT_TRUE(crossTasks.empty());
}

HWTEST_F(BmsDualModeInstallTest, ProcessDualModeCrossUpdate_DiffPackageOtherSideCurrent_0900,
    Function | SmallTest | Level0)
{
    // Mirror of 0700 in primary mode: the never-installed side is the secondary side and the
    // preinstall judgment key is the clone-prefixed name; the task carries the sub haps.
    auto dataMgr = InstallOtaTestDataMgr();
    EnablePrimaryMode();
    // Record exists under the ORIGINAL name only — in primary mode the judgment key is the prefixed
    // name, so the lookup misses and the re-install task is queued.
    PreInstallBundleInfo record;
    record.SetBundleName(BUNDLE_NAME);
    dataMgr->preInstallDataStorage_->SavePreInstallStorageBundleInfo(record);

    BMSEventHandler handler;
    DualModePackageInfo pkgInfo = MakeDiffPackageInfo();
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[OTA_SCAN_PATH] = MakeParsedInfoWithHash("hashA");
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.ProcessDualModeCrossUpdateIfNeeded(pkgInfo, infos, BUNDLE_NAME, true, HAP_VERSION, crossTasks);
    ASSERT_EQ(crossTasks.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(crossTasks[BUNDLE_NAME].filePaths, pkgInfo.subModeHaps);
    EXPECT_TRUE(crossTasks[BUNDLE_NAME].forceCrossModeOTAInstall);
}

HWTEST_F(BmsDualModeInstallTest, ProcessDualModeCrossUpdate_DiffPackageHiddenNewerVersion_1000,
    Function | SmallTest | Level0)
{
    // Hidden primary variant exists in tempBundleInfos_ with an OLDER versionCode -> cross update task.
    auto dataMgr = InstallOtaTestDataMgr();
    EnableSecondaryMode();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeHiddenSideInfo(CROSS_VERSION_OLDER, "hashA");

    BMSEventHandler handler;
    DualModePackageInfo pkgInfo = MakeDiffPackageInfo();
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[OTA_SCAN_PATH] = MakeParsedInfoWithHash("hashB");
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.ProcessDualModeCrossUpdateIfNeeded(pkgInfo, infos, BUNDLE_NAME, true, HAP_VERSION, crossTasks);
    ASSERT_EQ(crossTasks.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(crossTasks[BUNDLE_NAME].filePaths, pkgInfo.mainModeHaps);
    EXPECT_TRUE(crossTasks[BUNDLE_NAME].forceCrossModeOTAInstall);
}

HWTEST_F(BmsDualModeInstallTest, ProcessDualModeCrossUpdate_DiffPackageHiddenSameVersion_1100,
    Function | SmallTest | Level0)
{
    // Hidden variant up to date (same versionCode, INSTALL_FINISH, same hash): no cross task.
    auto dataMgr = InstallOtaTestDataMgr();
    EnableSecondaryMode();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeHiddenSideInfo(CROSS_VERSION_SAME, "hashA");

    BMSEventHandler handler;
    DualModePackageInfo pkgInfo = MakeDiffPackageInfo();
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[OTA_SCAN_PATH] = MakeParsedInfoWithHash("hashA");
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.ProcessDualModeCrossUpdateIfNeeded(pkgInfo, infos, BUNDLE_NAME, true, CROSS_VERSION_SAME,
        crossTasks);
    EXPECT_FALSE(crossTasks.empty());
}

HWTEST_F(BmsDualModeInstallTest, ProcessDualModeCrossUpdate_DiffPackageHiddenDowngrade_1200,
    Function | SmallTest | Level0)
{
    // Hidden variant has a HIGHER versionCode than the OTA haps: no downgrade, no cross task.
    auto dataMgr = InstallOtaTestDataMgr();
    EnableSecondaryMode();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeHiddenSideInfo(CROSS_VERSION_NEWER, "hashA");

    BMSEventHandler handler;
    DualModePackageInfo pkgInfo = MakeDiffPackageInfo();
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[OTA_SCAN_PATH] = MakeParsedInfoWithHash("hashB");
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.ProcessDualModeCrossUpdateIfNeeded(pkgInfo, infos, BUNDLE_NAME, true, HAP_VERSION, crossTasks);
    EXPECT_FALSE(crossTasks.empty());
}

HWTEST_F(BmsDualModeInstallTest, ProcessDualModeCrossUpdate_DiffPackageHiddenNewModule_1300,
    Function | SmallTest | Level0)
{
    // Equal versionCode: the OTA package carries a module (its own hap entry, as one infos item per
    // hap in the real flow) that the hidden side lacks -> new-module update task.
    auto dataMgr = InstallOtaTestDataMgr();
    EnableSecondaryMode();
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeHiddenSideInfo(CROSS_VERSION_SAME, "hashA");

    BMSEventHandler handler;
    DualModePackageInfo pkgInfo = MakeDiffPackageInfo();
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[OTA_SCAN_PATH] = MakeParsedInfoWithHash("hashA");  // existing module, same hash -> continue
    InnerBundleInfo newHap;                                   // new module in a separate hap
    InnerModuleInfo newModule;
    newModule.modulePackage = "module2";
    newModule.moduleName = "module2";
    newHap.InsertInnerModuleInfo("module2", newModule);
    infos["/system/app/com.example.test/new.hap"] = newHap;
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.ProcessDualModeCrossUpdateIfNeeded(pkgInfo, infos, BUNDLE_NAME, true, CROSS_VERSION_SAME,
        crossTasks);
    ASSERT_EQ(crossTasks.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(crossTasks[BUNDLE_NAME].filePaths, pkgInfo.mainModeHaps);
}

HWTEST_F(BmsDualModeInstallTest, ProcessDualModeCrossUpdate_NoDataMgr_1400, Function | SmallTest | Level0)
{
    // Defensive: dataMgr missing -> no task, no crash (guard before the temp lookup).
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto saved = service->dataMgr_;
    service->dataMgr_ = nullptr;
    EnableSecondaryMode();
    BMSEventHandler handler;
    DualModePackageInfo pkgInfo = MakeDiffPackageInfo();
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[OTA_SCAN_PATH] = MakeParsedInfoWithHash("hashA");
    std::unordered_map<std::string, CrossModeOtaTask> crossTasks;
    handler.ProcessDualModeCrossUpdateIfNeeded(pkgInfo, infos, BUNDLE_NAME, true, HAP_VERSION, crossTasks);
    EXPECT_TRUE(crossTasks.empty());
    service->dataMgr_ = saved;
}

// ====================== BMSEventHandler::OTAInstallSystemBundleForDualApp ======================
// Empty-path guard only: any real install would need installd. Assert the guard returns false without
// touching the installer stack.

HWTEST_F(BmsDualModeInstallTest, OTAInstallSystemBundleForDualApp_EmptyPaths_0100, Function | SmallTest | Level0)
{
    BMSEventHandler handler;
    CrossModeOtaTask task;
    task.filePaths = {};
    task.policy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    task.forceCrossModeOTAInstall = true;
    EXPECT_FALSE(handler.OTAInstallSystemBundleForDualApp(task.filePaths, task,
        Constants::AppType::SYSTEM_APP));
}

// ====================== BMSEventHandler::CheckDualModeCrossInstall ======================
// Route predicate of HandlePreInstallBundleNamesException's dual-mode branch: the exception
// reinstall goes through OTAInstallSystemBundleForDualApp only for a different-package app whose
// stored variant belongs to the mode that is NOT the current one (secondary + non-clone primary
// variant, primary + clone-named secondary variant).

HWTEST_F(BmsDualModeInstallTest, CheckDualModeCrossInstall_NonDualMode_0100, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    BMSEventHandler handler;
    EXPECT_FALSE(handler.CheckDualModeCrossInstall(false, DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
    EXPECT_FALSE(handler.CheckDualModeCrossInstall(true, DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
}

HWTEST_F(BmsDualModeInstallTest, CheckDualModeCrossInstall_NonDiffPackagePolicy_0200, Function | SmallTest | Level0)
{
    // Different-package category is a precondition: single-mode policies never take the cross path.
    EnableSecondaryMode();
    BMSEventHandler handler;
    EXPECT_FALSE(handler.CheckDualModeCrossInstall(false, DeviceModeDistributionPolicy::MAIN_ONLY));
    EXPECT_FALSE(handler.CheckDualModeCrossInstall(true, DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE));
    EXPECT_FALSE(handler.CheckDualModeCrossInstall(false, DeviceModeDistributionPolicy::UNSPECIFIED));
}

HWTEST_F(BmsDualModeInstallTest, CheckDualModeCrossInstall_SecondaryMode_0300, Function | SmallTest | Level0)
{
    // Secondary mode: the primary-side (non-clone) variant is cross and must reinstall through the
    // dual-app path; the clone-named secondary variant is the current side and stays on the normal path.
    EnableSecondaryMode();
    BMSEventHandler handler;
    EXPECT_TRUE(handler.CheckDualModeCrossInstall(false, DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
    EXPECT_FALSE(handler.CheckDualModeCrossInstall(true, DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
}

HWTEST_F(BmsDualModeInstallTest, CheckDualModeCrossInstall_PrimaryMode_0400, Function | SmallTest | Level0)
{
    // Primary mode mirrors it: only the clone-named secondary variant takes the cross path.
    EnablePrimaryMode();
    BMSEventHandler handler;
    EXPECT_TRUE(handler.CheckDualModeCrossInstall(true, DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
    EXPECT_FALSE(handler.CheckDualModeCrossInstall(false, DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
}

// ====================== BMSEventHandler::ProcessUpdateDualPolicy ======================
// Policy sync runs BEFORE the not-updated early return (commit cba09c2a4): an app whose cross
// variant is absent still gets its deviceModeDistributionPolicy/appSandboxPolicy refreshed, and
// UpdateBundleInfoPolicy keeps the hidden tempBundleInfos_ side in sync when it exists.

static DualModePackageInfo MakeSamePackageInfo()
{
    DualModePackageInfo pkgInfo;
    pkgInfo.policy = DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE;
    pkgInfo.isDiffPackage = false;
    return pkgInfo;
}

// Fresh InnerBundleInfo whose dual-mode fields are still at the defaults, so a refresh is observable.
static InnerBundleInfo MakePolicyTargetInfo()
{
    InnerBundleInfo info = MakeHapModuleInfo();
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(appInfo);
    BundleInfo baseInfo;
    baseInfo.name = BUNDLE_NAME;
    baseInfo.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNSPECIFIED;
    baseInfo.appSandboxPolicy = AppSandboxPolicy::SHARED_SANDBOX;
    info.SetBaseBundleInfo(baseInfo);
    return info;
}

HWTEST_F(BmsDualModeInstallTest, ProcessUpdateDualPolicy_NonDualMode_0100, Function | SmallTest | Level0)
{
    // Non-dual-mode device: guard returns first, nothing is read or mutated.
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    auto dataMgr = InstallOtaTestDataMgr();
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakePolicyTargetInfo();

    BMSEventHandler handler;
    handler.ProcessUpdateDualPolicy(MakeDiffPackageInfo(), BUNDLE_NAME);
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetAppSandboxPolicy(), AppSandboxPolicy::SHARED_SANDBOX);
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 0u);
}

HWTEST_F(BmsDualModeInstallTest, ProcessUpdateDualPolicy_NonDiffPackage_0200, Function | SmallTest | Level0)
{
    // Same-package apps have no per-mode split: guard returns before any dataMgr access.
    EnableSecondaryMode();
    auto dataMgr = InstallOtaTestDataMgr();
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakePolicyTargetInfo();

    BMSEventHandler handler;
    handler.ProcessUpdateDualPolicy(MakeSamePackageInfo(), BUNDLE_NAME);
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 0u);
}

HWTEST_F(BmsDualModeInstallTest, ProcessUpdateDualPolicy_NotUpdatedSecondaryMovesToTemp_0300,
    Function | SmallTest | Level0)
{
    // App not updated (no temp copy, no preinstall clone record) + secondary mode: the policy update
    // runs BEFORE the early return (commit fix), then the current variant moves to tempBundleInfos_
    // so the sub-mode OTA pass can install the other side.
    EnableSecondaryMode();
    auto dataMgr = InstallOtaTestDataMgr();
    auto dataStorage = std::make_shared<MockBundleDataStorage>();
    dataMgr->dataStorage_ = dataStorage;
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakePolicyTargetInfo();

    BMSEventHandler handler;
    handler.ProcessUpdateDualPolicy(MakeDiffPackageInfo(), BUNDLE_NAME);
    ASSERT_EQ(dataStorage->savedBundleNames.size(), 1u);  // main side saved; temp side absent
    EXPECT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 0u);
    ASSERT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(dataMgr->tempBundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    EXPECT_EQ(dataMgr->tempBundleInfos_[BUNDLE_NAME].GetAppSandboxPolicy(), AppSandboxPolicy::ISOLATED_SANDBOX);
}

HWTEST_F(BmsDualModeInstallTest, ProcessUpdateDualPolicy_NotUpdatedPrimaryKeepsInBundleInfos_0500,
    Function | SmallTest | Level0)
{
    // App not updated + primary mode: the current side is refreshed in place (UpdateBundleInfoPolicy
    // reports false because no temp copy exists, but the main-side update is already persisted) and
    // no move happens outside secondary mode.
    EnablePrimaryMode();
    auto dataMgr = InstallOtaTestDataMgr();
    auto dataStorage = std::make_shared<MockBundleDataStorage>();
    dataMgr->dataStorage_ = dataStorage;
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakePolicyTargetInfo();

    BMSEventHandler handler;
    handler.ProcessUpdateDualPolicy(MakeDiffPackageInfo(), BUNDLE_NAME);
    ASSERT_EQ(dataStorage->savedBundleNames.size(), 1u);  // main side saved; temp side absent
    ASSERT_EQ(dataMgr->bundleInfos_.count(BUNDLE_NAME), 1u);
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    EXPECT_EQ(dataMgr->bundleInfos_[BUNDLE_NAME].GetAppSandboxPolicy(), AppSandboxPolicy::ISOLATED_SANDBOX);
    EXPECT_EQ(dataMgr->tempBundleInfos_.count(BUNDLE_NAME), 0u);
}

// ====================== InnerBundleInfo::UpdateBaseBundleInfo dual-mode fields ======================
// The OTA update path rewrites the stored baseBundleInfo; deviceModeDistributionPolicy /
// appSandboxPolicy must follow the new BundleInfo (this commit added the two copy lines), so an OTA
// install that persists the policy keeps classification/sticky-isolation working across updates.

HWTEST_F(BmsDualModeInstallTest, UpdateBaseBundleInfo_OverwritesDualModeFields_0100, Function | SmallTest | Level0)
{
    // Prior state carries a policy + isolated sandbox; the update BundleInfo carries the defaults —
    // the copy must overwrite both fields (contract fixed by this commit).
    InnerBundleInfo info = MakeCat7Info(true);  // policy=UNIVERSAL_DIFFERENT_PACKAGE, clone
    info.SetAppSandboxPolicy(AppSandboxPolicy::ISOLATED_SANDBOX);

    BundleInfo update;
    update.versionCode = CROSS_VERSION_NEWER;
    info.UpdateBaseBundleInfo(update, true);
    EXPECT_EQ(info.GetVersionCode(), CROSS_VERSION_NEWER);
    EXPECT_EQ(info.GetDeviceModeDistributionPolicy(), DeviceModeDistributionPolicy::UNSPECIFIED);
    EXPECT_EQ(info.GetAppSandboxPolicy(), AppSandboxPolicy::SHARED_SANDBOX);
}

HWTEST_F(BmsDualModeInstallTest, UpdateBaseBundleInfo_CarriesDualModeFields_0200, Function | SmallTest | Level0)
{
    // An OTA cross-mode install parses a BundleInfo with the policy + sandbox set; the stored info
    // must adopt them, keeping the hidden side classifiable after the update.
    InnerBundleInfo info;
    BundleInfo update;
    update.versionCode = CROSS_VERSION_NEWER;
    update.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_DIFFERENT_PACKAGE;
    update.appSandboxPolicy = AppSandboxPolicy::ISOLATED_SANDBOX;
    info.UpdateBaseBundleInfo(update, false);
    EXPECT_EQ(info.GetDeviceModeDistributionPolicy(),
        DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_DIFFERENT_PACKAGE);
    EXPECT_EQ(info.GetAppSandboxPolicy(), AppSandboxPolicy::ISOLATED_SANDBOX);
}

// ====================== BaseBundleInstaller::ProcessRecover dual-mode routing ======================
// Recovery only targets the app visible in the current mode. In secondary mode a recover request
// by the original name (the JS recover API carries no distribution policy) must be routed to the
// clone record — the secondary package is installed, and the force-uninstall marker recorded
// under the effective (clone) name is honored. Callers that already carry a different-package
// policy (UninstallAndRecover) or pass the clone key themselves keep their own routing.

namespace {
// Count how many storage lookups hit the given key (PreInstallStorageSpy records them).
static size_t CountSpyQueries(const std::shared_ptr<PreInstallStorageSpy> &spy, const std::string &key)
{
    size_t count = 0;
    for (const auto &query : spy->queriedBundleNames) {
        if (query == key) {
            ++count;
        }
    }
    return count;
}

// Seed the fan-out records of a different-package app into the spy: the primary record (with a
// bundle path, so the pre-fix primary-record selection would have gone past the paths check into
// the deep install flow) and the clone record (no paths, so the routed flow stops deterministically
// at the empty-paths check). Both records carry the original bundle name in the value field.
// seedPrimaryPath=false drops the primary record's path: use it in cases that (correctly) resolve
// to the primary record and assert the empty-paths exit — a path there sends the flow into the
// real install chain, which ends at the host-only stat of /system/app/... (8522644), not at the
// deterministic RECOVER_INVALID_BUNDLE_NAME the routing group standardizes on.
static std::shared_ptr<PreInstallStorageSpy> SeedRecoverRecords(
    const std::shared_ptr<BundleDataMgr> &dataMgr, bool seedPrimaryPath = true)
{
    auto spy = InstallPreInstallStorageSpy(dataMgr);
    PreInstallBundleInfo primary;
    primary.SetBundleName(BUNDLE_NAME);
    primary.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    if (seedPrimaryPath) {
        primary.AddBundlePath("/system/app/" + BUNDLE_NAME + "/main.hap");
    }
    spy->injectedInfos[BUNDLE_NAME] = primary;
    PreInstallBundleInfo clone;
    clone.SetBundleName(BUNDLE_NAME);
    clone.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    clone.SetIsDualModeCloneApp(true);
    spy->injectedInfos[PREFIXED_NAME] = clone;
    return spy;
}
}  // namespace

// Secondary mode, no caller policy: routed to the clone record. All storage lookups (the diff-package
// probe, the force-uninstall check and the preinstall record fetch) address the clone key; the
// primary record with its bundle path is never consulted (pre-fix: primary haps installed as the
// clone variant). The clone record carries no paths -> deterministic RECOVER_INVALID_BUNDLE_NAME.
HWTEST_F(BmsDualModeInstallTest, ProcessRecover_DualMode_0100, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    auto spy = SeedRecoverRecords(dataMgr);
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    installParam.userId = TEST_USERID;
    int32_t uid = Constants::INVALID_UID;

    EXPECT_EQ(installer.ProcessRecover(BUNDLE_NAME, installParam, uid),
        ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME);
    ASSERT_FALSE(spy->queriedBundleNames.empty());
    EXPECT_EQ(spy->queriedBundleNames.front(), PREFIXED_NAME);
    EXPECT_EQ(CountSpyQueries(spy, BUNDLE_NAME), static_cast<size_t>(0));
}

// Primary mode: no routing, the primary record governs; the clone key is never queried.
// The primary seed carries no path: this case (correctly) resolves to the primary record, so a
// seeded path would leave the routing group's deterministic empty-paths exit and end at the
// host-only stat failure inside the real install chain instead.
HWTEST_F(BmsDualModeInstallTest, ProcessRecover_DualMode_0200, Function | SmallTest | Level0)
{
    EnablePrimaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    auto spy = SeedRecoverRecords(dataMgr, false);
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    installParam.userId = TEST_USERID;
    int32_t uid = Constants::INVALID_UID;

    EXPECT_EQ(installer.ProcessRecover(BUNDLE_NAME, installParam, uid),
        ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME);
    ASSERT_FALSE(spy->queriedBundleNames.empty());
    EXPECT_EQ(spy->queriedBundleNames.front(), BUNDLE_NAME);
    EXPECT_EQ(CountSpyQueries(spy, PREFIXED_NAME), static_cast<size_t>(0));
}

// Secondary mode but the caller carries a different-package policy (UninstallAndRecover shape):
// ProcessRecover must not pre-route — the force-uninstall check addresses the original name and
// the inner fresh-install pass does its own clone-key routing.
HWTEST_F(BmsDualModeInstallTest, ProcessRecover_DualMode_0300, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    auto spy = SeedRecoverRecords(dataMgr);
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    installParam.userId = TEST_USERID;
    installParam.deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE;
    int32_t uid = Constants::INVALID_UID;

    EXPECT_EQ(installer.ProcessRecover(BUNDLE_NAME, installParam, uid),
        ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME);
    ASSERT_FALSE(spy->queriedBundleNames.empty());
    EXPECT_EQ(spy->queriedBundleNames.front(), BUNDLE_NAME);
    EXPECT_EQ(CountSpyQueries(spy, PREFIXED_NAME), static_cast<size_t>(1));
}

// Secondary mode, force-uninstall marker on the clone record: the routed name's marker governs —
// recover is rejected (pre-fix the check addressed the primary record's marker and passed).
HWTEST_F(BmsDualModeInstallTest, ProcessRecover_DualMode_0400, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    auto spy = SeedRecoverRecords(dataMgr);
    spy->injectedInfos[PREFIXED_NAME].AddForceUnisntalledUser(TEST_USERID);
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    installParam.userId = TEST_USERID;
    int32_t uid = Constants::INVALID_UID;

    EXPECT_EQ(installer.ProcessRecover(BUNDLE_NAME, installParam, uid),
        ERR_APPEXECFWK_INSTALL_FORCE_UNINSTALLED_BUNDLE_NOT_ALLOW_RECOVER);
    ASSERT_FALSE(spy->queriedBundleNames.empty());
    EXPECT_EQ(spy->queriedBundleNames.front(), PREFIXED_NAME);
    EXPECT_EQ(CountSpyQueries(spy, BUNDLE_NAME), static_cast<size_t>(0));
}

// Secondary mode, clone variant already installed for the user: the isAppExist_ flow must process
// the CLONE variant (current mode). With routing the clone-key input skips the re-fetch-primary
// branch (which pre-fix adopted the hidden primary variant and misrouted the new user's data to
// the primary), so the clone variant's existing user is seen -> RECOVER_INVALID_BUNDLE_NAME.
HWTEST_F(BmsDualModeInstallTest, ProcessRecover_DualMode_0500, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    auto spy = SeedRecoverRecords(dataMgr);
    // current-mode clone variant (bundleInfos_, keyed by the original name) with the user
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeBundleInfoWithUser(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    dataMgr->bundleInfos_[BUNDLE_NAME].SetDualModeCloneApp(true);
    // hidden primary variant without this user — must NOT be adopted as old info
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = BUNDLE_NAME;
    userInfo.bundleUserInfo.userId = Constants::DEFAULT_USERID;
    InnerBundleInfo primaryVariant;
    primaryVariant.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    primaryVariant.AddInnerBundleUserInfo(userInfo);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = primaryVariant;
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    installParam.userId = TEST_USERID;
    int32_t uid = Constants::INVALID_UID;

    EXPECT_EQ(installer.ProcessRecover(BUNDLE_NAME, installParam, uid),
        ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME);
    ASSERT_FALSE(spy->queriedBundleNames.empty());
    EXPECT_EQ(spy->queriedBundleNames.front(), PREFIXED_NAME);
    EXPECT_EQ(CountSpyQueries(spy, BUNDLE_NAME), static_cast<size_t>(0));
}

// Non-dual-mode device: routing never applies, the original name governs (compatibility guard).
// Same no-path primary seed as _0200: this case also resolves to the primary record, and the
// asserted exit is the empty-paths RECOVER_INVALID_BUNDLE_NAME, not the real install chain.
HWTEST_F(BmsDualModeInstallTest, ProcessRecover_NonDualMode_0600, Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    auto spy = SeedRecoverRecords(dataMgr, false);
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    installParam.userId = TEST_USERID;
    int32_t uid = Constants::INVALID_UID;

    EXPECT_EQ(installer.ProcessRecover(BUNDLE_NAME, installParam, uid),
        ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME);
    ASSERT_FALSE(spy->queriedBundleNames.empty());
    EXPECT_EQ(spy->queriedBundleNames.front(), BUNDLE_NAME);
    EXPECT_EQ(CountSpyQueries(spy, PREFIXED_NAME), static_cast<size_t>(0));
}

// Secondary mode, caller passes the clone key itself (user-100 flow shape): no re-routing —
// the routing guards skip a clone-key input, so every storage lookup keeps addressing the
// clone key (never the original name, never a double-prefixed key) and the clone record
// without paths ends the flow deterministically.
HWTEST_F(BmsDualModeInstallTest, ProcessRecover_DualMode_0700, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    auto spy = SeedRecoverRecords(dataMgr);
    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    installParam.userId = TEST_USERID;
    int32_t uid = Constants::INVALID_UID;

    EXPECT_EQ(installer.ProcessRecover(PREFIXED_NAME, installParam, uid),
        ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME);
    ASSERT_FALSE(spy->queriedBundleNames.empty());
    EXPECT_EQ(spy->queriedBundleNames.front(), PREFIXED_NAME);
    EXPECT_EQ(CountSpyQueries(spy, BUNDLE_NAME), static_cast<size_t>(0));
    EXPECT_EQ(CountSpyQueries(spy, "+clone-10000+" + PREFIXED_NAME), static_cast<size_t>(0));
}

// F-001: the per-bundle mutex inside InnerProcessInstallByPreInstallInfo must key on the
// ORIGINAL name, not the routed/passed clone key. While an external writer holds the
// original-name bundle mutex (the install-by-path upgrade shape, ProcessBundleInstall), a
// recover-style call addressed by the clone key must block on that same mutex instead of
// racing the isAppExist_ read-modify-write of bundleInfos_[original] under a different key.
// Pre-fix the clone-key input locked GetBundleMutex("+clone-10000+X"), did not block, and
// finished while the upgrade lock was still held.
HWTEST_F(BmsDualModeInstallTest, ProcessRecover_DualModeMutexKey_0800, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    InstallPreInstallStorageSpy(dataMgr);
    // clone variant installed WITH the request user: once the mutex is acquired the
    // isAppExist_ branch returns deterministically at the has-user check.
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeBundleInfoWithUser(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    dataMgr->bundleInfos_[BUNDLE_NAME].SetDualModeCloneApp(true);

    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    InstallParam installParam;
    installParam.userId = TEST_USERID;
    int32_t uid = Constants::INVALID_UID;

    // "Upgrade" thread shape: hold the ORIGINAL-name bundle mutex.
    auto &mtx = dataMgr->GetBundleMutex(BUNDLE_NAME);
    std::unique_lock<std::mutex> upgradeLock(mtx);
    std::atomic<bool> finished {false};
    ErrCode ret = ERR_OK;
    std::promise<void> entered;
    auto enteredFuture = entered.get_future();
    std::thread recoverThread([&] {
        entered.set_value();
        ret = installer.InnerProcessInstallByPreInstallInfo(PREFIXED_NAME, installParam, uid);
        finished = true;
    });
    // F-009: EXPECT (not ASSERT): on a wait timeout this must still fall through to the
    // join below — an ASSERT early-return would destruct the still-joinable recoverThread
    // (std::terminate) and abort the whole test binary.
    EXPECT_EQ(enteredFuture.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    // The call is pure in-memory work up to its deterministic return, so if it is NOT
    // blocked on the held original-name mutex it finishes far inside this window.
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    EXPECT_FALSE(finished.load());
    upgradeLock.unlock();
    recoverThread.join();
    EXPECT_TRUE(finished.load());
    EXPECT_EQ(ret, ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME);
}

namespace {
// Test-seam support for the NotifyAssetAppIdUpdate cross-mode cases: one
// record per call that reached the injected asset function.
struct AssetUpdateAppIdCall {
    int32_t userId = 0;
    int32_t appIndex = 0;
};
std::vector<AssetUpdateAppIdCall> g_assetCalls;

int32_t MockAssetUpdateAppId(const char *newAppId, const AssetOldAppIdList *oldAppIds,
    int32_t userId, const char *bundleName, int32_t appIndex)
{
    AssetUpdateAppIdCall call;
    call.userId = userId;
    call.appIndex = appIndex;
    g_assetCalls.push_back(call);
    return 0;
}

// A temp/committed record shape for NotifyAssetAppIdUpdate: appId history plus
// per-user records and the record's own app index.
InnerBundleInfo MakeAssetMigrationRecord(const std::vector<int32_t> &userIds, int32_t appIndex,
    bool dualModeClone)
{
    InnerBundleInfo info;
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(appInfo);
    BundleInfo bundleInfo;
    bundleInfo.appId = "oldAppId";
    info.SetBaseBundleInfo(bundleInfo);
    info.SetAppIndex(appIndex);
    info.AddOldAppId("histAppId");
    if (dualModeClone) {
        info.SetDualModeCloneApp(true);
    }
    for (int32_t userId : userIds) {
        InnerBundleUserInfo userInfo;
        userInfo.bundleUserInfo.userId = userId;
        info.AddInnerBundleUserInfo(userInfo);
    }
    return info;
}
} // namespace

/**
 * @tc.number: NotifyAssetAppIdUpdate_CrossModeUsers_0100
 * @tc.name: test NotifyAssetAppIdUpdate takes users from the fetched record in cross mode
 * @tc.desc: 1.crossModeFetchTruth_ is true, users come from the temp record, not GetUserIds
 */
HWTEST_F(BmsDualModeInstallTest, NotifyAssetAppIdUpdate_CrossModeUsers_0100, Function | SmallTest | Level0)
{
    g_assetCalls.clear();
    AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(&MockAssetUpdateAppId);
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    installer.crossModeFetchTruth_ = true;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    installer.dataMgr_ = dataMgr;
    // The regular table carries a different user set; a GetUserIds-based source
    // would migrate the wrong users.
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAssetMigrationRecord({TEST_USERID + 1}, 0, false);
    InnerBundleInfo oldInfo = MakeAssetMigrationRecord({TEST_USERID}, 0, false);
    installer.NotifyAssetAppIdUpdate(oldInfo, "oldAppId", "newAppId");
    ASSERT_EQ(g_assetCalls.size(), static_cast<size_t>(1));
    EXPECT_EQ(g_assetCalls[0].userId, TEST_USERID);
}

/**
 * @tc.number: NotifyAssetAppIdUpdate_SeedAppIndex_0100
 * @tc.name: test NotifyAssetAppIdUpdate seeds with the record's own app index
 * @tc.desc: 1.a dual-mode clone variant record seeds the migration with DUAL_MODE_CLONE_APP_INDEX
 */
HWTEST_F(BmsDualModeInstallTest, NotifyAssetAppIdUpdate_SeedAppIndex_0100, Function | SmallTest | Level0)
{
    g_assetCalls.clear();
    AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(&MockAssetUpdateAppId);
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    installer.dataMgr_ = dataMgr;
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAssetMigrationRecord({TEST_USERID}, 0, false);
    InnerBundleInfo oldInfo = MakeAssetMigrationRecord({}, Constants::DUAL_MODE_CLONE_APP_INDEX, false);
    installer.NotifyAssetAppIdUpdate(oldInfo, "oldAppId", "newAppId");
    // GetUserIds returns the seeded user; the record has no users of its own.
    ASSERT_EQ(g_assetCalls.size(), static_cast<size_t>(1));
    EXPECT_EQ(g_assetCalls[0].appIndex, Constants::DUAL_MODE_CLONE_APP_INDEX);
}

/**
 * @tc.number: NotifyAssetAppIdUpdate_FalsePathCloneRecord_0100
 * @tc.name: test NotifyAssetAppIdUpdate with a clone record fetched from bundleInfos_
 * @tc.desc: 1.a same-mode secondary update fetches a clone record with fetch truth false, the
 *           migration still runs on the record's own app index
 */
HWTEST_F(BmsDualModeInstallTest, NotifyAssetAppIdUpdate_FalsePathCloneRecord_0100,
    Function | SmallTest | Level0)
{
    g_assetCalls.clear();
    AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(&MockAssetUpdateAppId);
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    installer.crossModeFetchTruth_ = false;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    installer.dataMgr_ = dataMgr;
    InnerBundleInfo cloneRecord = MakeAssetMigrationRecord({TEST_USERID}, Constants::DUAL_MODE_CLONE_APP_INDEX, true);
    dataMgr->bundleInfos_[BUNDLE_NAME] = cloneRecord;
    installer.NotifyAssetAppIdUpdate(cloneRecord, "oldAppId", "newAppId");
    ASSERT_EQ(g_assetCalls.size(), static_cast<size_t>(1));
    EXPECT_EQ(g_assetCalls[0].appIndex, Constants::DUAL_MODE_CLONE_APP_INDEX);
}

/**
 * @tc.number: NotifyAssetAppIdUpdate_CrossModeNoUsers_0100
 * @tc.name: test NotifyAssetAppIdUpdate with an empty cross-mode user list
 * @tc.desc: 1.the fetched record has no users, nothing is migrated even though GetUserIds is non-empty
 */
HWTEST_F(BmsDualModeInstallTest, NotifyAssetAppIdUpdate_CrossModeNoUsers_0100, Function | SmallTest | Level0)
{
    g_assetCalls.clear();
    AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(&MockAssetUpdateAppId);
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    installer.crossModeFetchTruth_ = true;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    installer.dataMgr_ = dataMgr;
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAssetMigrationRecord({TEST_USERID + 1}, 0, false);
    InnerBundleInfo oldInfo = MakeAssetMigrationRecord({}, 0, false);
    installer.NotifyAssetAppIdUpdate(oldInfo, "oldAppId", "newAppId");
    EXPECT_TRUE(g_assetCalls.empty());
}
} // OHOS
