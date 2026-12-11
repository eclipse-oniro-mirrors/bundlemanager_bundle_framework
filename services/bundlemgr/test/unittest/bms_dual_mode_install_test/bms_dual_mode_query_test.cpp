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

// Dual-mode appIndex=0/10000 query-side unit tests, split from bms_dual_mode_install_test.cpp.
// Same white-box approach: drive private members directly. Mode is driven through the
// test-injection system parameters (persist.bms.test_dual_mode switches DualModeHelper to the
// persist.bms.* test keys); DualModeHelper reads these directly each call (no cache).
#define private public
#define protected public
#include <gtest/gtest.h>
#include <string>
#include <unordered_map>
#include <vector>

#include "appexecfwk_errors.h"
#include "application_info.h"
#include "bundle_constants.h"
#include "bundle_dir.h"
#include "bundle_info.h"
#include "base_bundle_installer.h"
#include "bms_param.h"
#include "bundle_data_mgr.h"
#include "bundle_data_storage_rdb.h"
#include "bundle_mgr_service.h"
#include "bundle_permission_mgr.h"
#include "bundle_service_constants.h"
#include "dual_mode_helper.h"
#include "extend_resource/extend_resource_manager_host_impl.h"
#include "inner_bundle_info.h"
#include "install_param.h"
#include "message_parcel.h"
#include "nlohmann/json.hpp"
#include "parameters.h"
#include "pre_install_bundle_info.h"
#include "preinstall_data_storage_interface.h"
#include "shortcut_info.h"
#include "scope_guard.h"
#include "bundle_resource/bundle_resource_host_impl.h"
#include "bundle_resource/bundle_resource_manager.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace {
const std::string BUNDLE_NAME = "com.example.test";
const std::string PREFIXED_NAME = "+clone-10000+" + BUNDLE_NAME;
const std::string CLONE_APP_NAME = "+clone-1+" + BUNDLE_NAME;  // regular clone (appIndex 1..5), not dual-mode
const int32_t TEST_USERID = 100;
constexpr const char *TEST_DUAL_MODE_PARAM = "persist.bms.test_dual_mode";
constexpr const char *TEST_ISPCMODE_PARAM = "persist.bms.ispcmode";
constexpr const char *TEST_MAINMODE_PARAM = "persist.bms.mainmode";
}  // namespace

class BmsDualModeQueryTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp();
    void TearDown() {}
};

// Reset the mode params so cases do not affect each other. Both params set to invalid (-1) so
// IsDualModeDevice() returns false unless a case explicitly sets a valid mode.
void BmsDualModeQueryTest::SetUp()
{
    OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, "true");
    OHOS::system::SetParameter(TEST_ISPCMODE_PARAM,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_INVALID));
    OHOS::system::SetParameter(TEST_MAINMODE_PARAM,
        std::to_string(ServiceConstants::DUAL_MODE_VALUE_INVALID));
}

// Drive DualModeHelper mode judgment via the test-injection system parameters.
// ispcmode: 0=tablet, 1=2in1 (current mode); mainmode: 0=main tablet, 1=main 2in1; -1=invalid.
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

// Build a fresh BundleDataMgr, register userId and install it into the global BundleMgrService.
static std::shared_ptr<BundleDataMgr> InstallTestDataMgr(int32_t userId)
{
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->multiUserIdsSet_.insert(userId);
    service->dataMgr_ = dataMgr;
    return dataMgr;
}

// ====================== InnerBundleInfo::GetApplicationEnabledV9 dual-mode ======================

static InnerBundleUserInfo MakeUserInfo(const std::string &name, int32_t userId, bool enabled)
{
    InnerBundleUserInfo userInfo;
    userInfo.bundleName = name;
    userInfo.bundleUserInfo.userId = userId;
    userInfo.bundleUserInfo.enabled = enabled;
    return userInfo;
}

static InnerBundleInfo MakeIdentityBundleInfo(const std::string &bundleName, int32_t userId,
    const std::string &developerId, const std::string &assetAccessGroup)
{
    ApplicationInfo appInfo;
    appInfo.bundleName = bundleName;
    appInfo.assetAccessGroups.push_back(assetAccessGroup);
    InnerBundleInfo info;
    info.SetBaseApplicationInfo(appInfo);
    info.UpdateDeveloperId(developerId);
    info.AddInnerBundleUserInfo(MakeUserInfo(bundleName, userId, true));
    return info;
}

HWTEST_F(BmsDualModeQueryTest, GetApplicationEnabledV9_DualModeClone_0100, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(true);
    info.SetAppIndex(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    auto userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    std::string key = BUNDLE_NAME + "_" + std::to_string(TEST_USERID);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    bool isEnabled = false;
    auto ret = info.GetApplicationEnabledV9(TEST_USERID, isEnabled, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(isEnabled);
}

HWTEST_F(BmsDualModeQueryTest, GetApplicationEnabledV9_DualModeCloneAppIndex0_0200, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(true);
    info.SetAppIndex(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    auto userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, false);
    std::string key = BUNDLE_NAME + "_" + std::to_string(TEST_USERID);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    bool isEnabled = true;
    auto ret = info.GetApplicationEnabledV9(TEST_USERID, isEnabled, 0);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(isEnabled);
}

HWTEST_F(BmsDualModeQueryTest, GetApplicationEnabledV9_NonCloneReject10000_0300, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(false);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    auto userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    std::string key = BUNDLE_NAME + "_" + std::to_string(TEST_USERID);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    bool isEnabled = false;
    auto ret = info.GetApplicationEnabledV9(TEST_USERID, isEnabled, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(ret, ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE);
}

// ====================== InnerBundleInfo::GetApplicationInfoAdaptBundleClone dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, GetApplicationInfoAdaptBundleClone_DualModeClone_0100, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(true);
    info.SetAppIndex(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    auto userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    ApplicationInfo appInfo;
    EXPECT_TRUE(info.GetApplicationInfoAdaptBundleClone(userInfo,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, appInfo));
    EXPECT_EQ(appInfo.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, GetApplicationInfoAdaptBundleClone_DualModeCloneAppIndex0_0200,
    Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(true);
    info.SetAppIndex(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    auto userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    ApplicationInfo appInfo;
    EXPECT_TRUE(info.GetApplicationInfoAdaptBundleClone(userInfo, 0, appInfo));
    EXPECT_EQ(appInfo.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, GetApplicationInfoAdaptBundleClone_NonCloneReject10000_0300,
    Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(false);
    auto userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    ApplicationInfo appInfo;
    EXPECT_FALSE(info.GetApplicationInfoAdaptBundleClone(userInfo,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, appInfo));
}

// ====================== InnerBundleInfo::GetBundleInfoAdaptBundleClone dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, GetBundleInfoAdaptBundleClone_NonCloneReject10000_0100,
    Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(false);
    auto userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    BundleInfo bundleInfo;
    EXPECT_FALSE(info.GetBundleInfoAdaptBundleClone(userInfo,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, bundleInfo));
}

// ====================== InnerBundleInfo::GetUid dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, GetUid_DualModeClone_0100, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(true);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    userInfo.uid = 200000;
    std::string key = BUNDLE_NAME + "_" + std::to_string(TEST_USERID);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    EXPECT_EQ(info.GetUid(TEST_USERID, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX), 200000);
}

HWTEST_F(BmsDualModeQueryTest, GetUid_DualModeCloneAppIndex0_0200, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(true);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    userInfo.uid = 200000;
    std::string key = BUNDLE_NAME + "_" + std::to_string(TEST_USERID);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    EXPECT_EQ(info.GetUid(TEST_USERID, 0), 200000);
}

HWTEST_F(BmsDualModeQueryTest, GetUid_NonCloneAppIndex10000_0300, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(false);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    userInfo.uid = 200000;
    std::string key = BUNDLE_NAME + "_" + std::to_string(TEST_USERID);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    EXPECT_EQ(info.GetUid(TEST_USERID, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX), Constants::INVALID_UID);
}

// ====================== BundleDataMgr::GetBundleNameAndIndex dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, GetBundleNameAndIndex_DualModeCloneKey_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    int32_t bundleId = 10001;
    dataMgr->bundleIdMap_.emplace(bundleId, PREFIXED_NAME);
    // SPM ON: GetBundleNameAndIndex cross-checks the map hit against the
    // persisted user info — seed the dual-mode clone record owning the uid
    // (10001 lives in user 0's segment) so the hit resolves like on a real
    // device (the OFF path trusts the map alone and is unaffected).
    InnerBundleInfo info;
    info.SetDualModeCloneApp(true);
    info.SetAppIndex(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerBundleUserInfo userInfo = MakeUserInfo(BUNDLE_NAME, 0, true);
    userInfo.uid = bundleId;
    info.innerBundleUserInfos_.try_emplace(BUNDLE_NAME + "_" + std::to_string(0), userInfo);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    std::string bundleName;
    int32_t appIndex = 0;
    auto ret = dataMgr->GetBundleNameAndIndex(bundleId, bundleName, appIndex);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(bundleName, BUNDLE_NAME);
    EXPECT_EQ(appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

// ====================== BundleDataMgr::CheckBundleExist dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, CheckBundleExist_DualModeClone_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    InnerBundleInfo info;
    info.SetDualModeCloneApp(true);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    auto userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    std::string key = BUNDLE_NAME + "_" + std::to_string(TEST_USERID);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    auto ret = dataMgr->CheckBundleExist(BUNDLE_NAME, TEST_USERID,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(ret, ERR_OK);
}

HWTEST_F(BmsDualModeQueryTest, CheckBundleExist_NonCloneAppIndex10000_0200, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    InnerBundleInfo info;
    info.SetDualModeCloneApp(false);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    auto userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    std::string key = BUNDLE_NAME + "_" + std::to_string(TEST_USERID);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    auto ret = dataMgr->CheckBundleExist(BUNDLE_NAME, TEST_USERID,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_APPINDEX_NOT_EXIST);
}

HWTEST_F(BmsDualModeQueryTest, CheckBundleExistByDeveloperIdAndAssetGroup_Hidden_0100,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeIdentityBundleInfo(
        BUNDLE_NAME, TEST_USERID, "hiddenDeveloper", "hiddenGroup");

    // Keep the uninstall query independent of an empty database and unrelated installed identities.
    const std::string keptBundle = "com.example.check.hidden.kept";
    ASSERT_NE(dataMgr->uninstallDataMgr_, nullptr);
    ScopeGuard cleanup([&] { dataMgr->uninstallDataMgr_->DeleteUninstallBundleInfo(keptBundle); });
    UninstallBundleInfo keptInfo;
    keptInfo.developerId = "unrelatedDeveloper";
    keptInfo.assetAccessGroups = {"unrelatedGroup"};
    keptInfo.userInfos[std::to_string(TEST_USERID)] = UninstallDataUserInfo();
    EXPECT_TRUE(dataMgr->UpdateUninstallBundleInfo(keptBundle, keptInfo));

    bool isExist = true;
    auto ret = dataMgr->CheckBundleExistByDeveloperIdAndAssetGroup(
        "hiddenDeveloper", "hiddenGroup", TEST_USERID, isExist);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(isExist);
}

HWTEST_F(BmsDualModeQueryTest, CheckBundleExistByDeveloperIdAndAssetGroup_CurrentModeOnly_0200,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeIdentityBundleInfo(
        BUNDLE_NAME, TEST_USERID, "currentDeveloper", "currentGroup");
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeIdentityBundleInfo(
        BUNDLE_NAME, TEST_USERID, "hiddenDeveloper", "hiddenGroup");

    // Keep the uninstall query independent of an empty database and unrelated installed identities.
    const std::string keptBundle = "com.example.check.currentmode.kept";
    ASSERT_NE(dataMgr->uninstallDataMgr_, nullptr);
    ScopeGuard cleanup([&] { dataMgr->uninstallDataMgr_->DeleteUninstallBundleInfo(keptBundle); });
    UninstallBundleInfo keptInfo;
    keptInfo.developerId = "unrelatedDeveloper";
    keptInfo.assetAccessGroups = {"unrelatedGroup"};
    keptInfo.userInfos[std::to_string(TEST_USERID)] = UninstallDataUserInfo();
    EXPECT_TRUE(dataMgr->UpdateUninstallBundleInfo(keptBundle, keptInfo));

    bool isExist = false;
    EXPECT_EQ(ERR_OK, dataMgr->CheckBundleExistByDeveloperIdAndAssetGroup(
        "currentDeveloper", "currentGroup", TEST_USERID, isExist));
    EXPECT_TRUE(isExist);
    isExist = true;
    EXPECT_EQ(ERR_OK, dataMgr->CheckBundleExistByDeveloperIdAndAssetGroup(
        "hiddenDeveloper", "hiddenGroup", TEST_USERID, isExist));
    EXPECT_FALSE(isExist);
}

class BmsUninstallIdentityQueryTest : public BmsDualModeQueryTest {
public:
    void SetUp() override
    {
        oldTestMode_ = OHOS::system::GetParameter(TEST_DUAL_MODE_PARAM, "false");
        oldCurrentMode_ = OHOS::system::GetParameter(TEST_ISPCMODE_PARAM, "-1");
        oldMainMode_ = OHOS::system::GetParameter(TEST_MAINMODE_PARAM, "-1");
        BmsDualModeQueryTest::SetUp();
        auto service = DelayedSingleton<BundleMgrService>::GetInstance();
        oldBmsParam_ = service->bmsParam_;
        bmsParam_ = std::make_shared<BmsParam>();
        ASSERT_NE(bmsParam_, nullptr);
        hadPolicies_ = bmsParam_->GetBmsParam(
            ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY, oldPolicies_);
        EXPECT_TRUE(bmsParam_->DeleteBmsParam(
            ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY));
        service->bmsParam_ = bmsParam_;
        dataMgr_ = std::make_shared<BundleDataMgr>();
        ASSERT_NE(dataMgr_, nullptr);
    }

    void TearDown() override
    {
        if (bmsParam_ != nullptr) {
            if (hadPolicies_) {
                EXPECT_TRUE(bmsParam_->SaveBmsParam(
                    ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY, oldPolicies_));
            } else {
                EXPECT_TRUE(bmsParam_->DeleteBmsParam(
                    ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY));
            }
        }
        DelayedSingleton<BundleMgrService>::GetInstance()->bmsParam_ = oldBmsParam_;
        EXPECT_TRUE(OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, oldTestMode_));
        EXPECT_TRUE(OHOS::system::SetParameter(TEST_ISPCMODE_PARAM, oldCurrentMode_));
        EXPECT_TRUE(OHOS::system::SetParameter(TEST_MAINMODE_PARAM, oldMainMode_));
    }

    void SavePolicies(const std::string &policies)
    {
        EXPECT_TRUE(bmsParam_->SaveBmsParam(
            ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY, policies));
    }

    bool MatchesPolicy(DeviceModeDistributionPolicy policy, const std::string &bundleKey = BUNDLE_NAME)
    {
        UninstallBundleInfo info;
        info.deviceModeDistributionPolicy = policy;
        info.developerId = "retainedDeveloper";
        info.assetAccessGroups = {"retainedGroup"};
        info.userInfos[std::to_string(TEST_USERID)] = UninstallDataUserInfo();
        return dataMgr_->MatchUninstallBundleInfo({{bundleKey, info}},
            info.developerId, info.assetAccessGroups.front(), TEST_USERID);
    }

protected:
    std::shared_ptr<BundleDataMgr> dataMgr_;
    std::shared_ptr<BmsParam> bmsParam_;
    std::shared_ptr<BmsParam> oldBmsParam_;
    bool hadPolicies_ = false;
    std::string oldPolicies_;
    std::string oldTestMode_;
    std::string oldCurrentMode_;
    std::string oldMainMode_;
};

HWTEST_F(BmsUninstallIdentityQueryTest, MatchUninstallBundleInfo_NonDualMode_0100,
    Function | SmallTest | Level0)
{
    // A saved policy set must not filter ordinary records on a non-dual-mode device.
    SavePolicies("4,6,8");
    EXPECT_FALSE(DualModeHelper::IsDualModeDevice());
    for (auto policy : {DeviceModeDistributionPolicy::UNSPECIFIED, DeviceModeDistributionPolicy::MAIN_ONLY,
        DeviceModeDistributionPolicy::SUB_ONLY, DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE,
        DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_IDENTICAL_PACKAGE,
        DeviceModeDistributionPolicy::FULL_COMPATIBLE_IDENTICAL_PACKAGE,
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE}) {
        EXPECT_TRUE(MatchesPolicy(policy)) << static_cast<int32_t>(policy);
    }
    EXPECT_FALSE(MatchesPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE, PREFIXED_NAME));
}

HWTEST_F(BmsUninstallIdentityQueryTest, MatchUninstallBundleInfo_DefaultModePolicy_0200,
    Function | SmallTest | Level0)
{
    for (bool secondary : {false, true}) {
        if (secondary) {
            EnableSecondaryMode();
        } else {
            EnablePrimaryMode();
        }
        EXPECT_TRUE(DualModeHelper::IsDualModeDevice());
        EXPECT_EQ(MatchesPolicy(DeviceModeDistributionPolicy::MAIN_ONLY), !secondary);
        EXPECT_EQ(MatchesPolicy(DeviceModeDistributionPolicy::SUB_ONLY), secondary);
        for (auto policy : {DeviceModeDistributionPolicy::UNSPECIFIED,
            DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE,
            DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_IDENTICAL_PACKAGE,
            DeviceModeDistributionPolicy::FULL_COMPATIBLE_IDENTICAL_PACKAGE}) {
            EXPECT_TRUE(MatchesPolicy(policy)) << static_cast<int32_t>(policy);
        }
    }
}

HWTEST_F(BmsUninstallIdentityQueryTest, MatchUninstallBundleInfo_DifferentPackage_0300,
    Function | SmallTest | Level0)
{
    SavePolicies("2,4,6,8");
    for (auto policy : {DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE,
        DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_DIFFERENT_PACKAGE,
        DeviceModeDistributionPolicy::FULL_COMPATIBLE_DIFFERENT_PACKAGE}) {
        EnablePrimaryMode();
        EXPECT_TRUE(MatchesPolicy(policy));
        EXPECT_FALSE(MatchesPolicy(policy, PREFIXED_NAME));
        EnableSecondaryMode();
        EXPECT_FALSE(MatchesPolicy(policy));
        EXPECT_TRUE(MatchesPolicy(policy, PREFIXED_NAME));
    }
    // Old prefixed records without a persisted policy still belong to secondary mode.
    EnablePrimaryMode();
    EXPECT_FALSE(MatchesPolicy(DeviceModeDistributionPolicy::UNSPECIFIED, PREFIXED_NAME));
    EnableSecondaryMode();
    EXPECT_TRUE(MatchesPolicy(DeviceModeDistributionPolicy::UNSPECIFIED, PREFIXED_NAME));
}

HWTEST_F(BmsUninstallIdentityQueryTest, MatchUninstallBundleInfo_CurrentPolicySet_0400,
    Function | SmallTest | Level0)
{
    for (bool secondary : {false, true}) {
        if (secondary) {
            EnableSecondaryMode();
        } else {
            EnablePrimaryMode();
        }
        // A valid set takes precedence over MAIN_ONLY/SUB_ONLY mode defaults.
        SavePolicies("2,4,5,6,8");
        EXPECT_TRUE(MatchesPolicy(DeviceModeDistributionPolicy::UNSPECIFIED));
        EXPECT_FALSE(MatchesPolicy(DeviceModeDistributionPolicy::MAIN_ONLY));
        EXPECT_TRUE(MatchesPolicy(DeviceModeDistributionPolicy::SUB_ONLY));
        EXPECT_FALSE(MatchesPolicy(DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE));
        EXPECT_TRUE(MatchesPolicy(DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_IDENTICAL_PACKAGE));
        EXPECT_FALSE(MatchesPolicy(DeviceModeDistributionPolicy::FULL_COMPATIBLE_IDENTICAL_PACKAGE));

        // The next query must use the updated policy set rather than a cached result.
        SavePolicies("1,3,4,6,7,8");
        EXPECT_TRUE(MatchesPolicy(DeviceModeDistributionPolicy::MAIN_ONLY));
        EXPECT_FALSE(MatchesPolicy(DeviceModeDistributionPolicy::SUB_ONLY));
        EXPECT_TRUE(MatchesPolicy(DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE));
        EXPECT_FALSE(MatchesPolicy(DeviceModeDistributionPolicy::PARTIAL_COMPATIBLE_IDENTICAL_PACKAGE));
        EXPECT_TRUE(MatchesPolicy(DeviceModeDistributionPolicy::FULL_COMPATIBLE_IDENTICAL_PACKAGE));
    }
}

HWTEST_F(BmsUninstallIdentityQueryTest, MatchUninstallBundleInfo_NullBmsParam_0600,
    Function | SmallTest | Level0)
{
    DelayedSingleton<BundleMgrService>::GetInstance()->bmsParam_ = nullptr;
    EnablePrimaryMode();
    EXPECT_TRUE(MatchesPolicy(DeviceModeDistributionPolicy::MAIN_ONLY));
    EXPECT_FALSE(MatchesPolicy(DeviceModeDistributionPolicy::SUB_ONLY));
    EnableSecondaryMode();
    EXPECT_FALSE(MatchesPolicy(DeviceModeDistributionPolicy::MAIN_ONLY));
    EXPECT_TRUE(MatchesPolicy(DeviceModeDistributionPolicy::SUB_ONLY));
}

// ====================== BundleDataMgr::IsBundleInstalled dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, IsBundleInstalled_DualModeClone_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    InnerBundleInfo info;
    info.SetDualModeCloneApp(true);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    auto userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    std::string key = BUNDLE_NAME + "_" + std::to_string(TEST_USERID);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    bool isInstalled = false;
    auto ret = dataMgr->IsBundleInstalled(BUNDLE_NAME, TEST_USERID,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, isInstalled);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(isInstalled);
}

HWTEST_F(BmsDualModeQueryTest, IsBundleInstalled_NonCloneAppIndex10000_0200, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    InnerBundleInfo info;
    info.SetDualModeCloneApp(false);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    auto userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    std::string key = BUNDLE_NAME + "_" + std::to_string(TEST_USERID);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    bool isInstalled = true;
    auto ret = dataMgr->IsBundleInstalled(BUNDLE_NAME, TEST_USERID,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, isInstalled);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(isInstalled);
}

// ====================== BundleDataMgr::GetDirByBundleNameAndAppIndex dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, GetDirByBundleNameAndAppIndex_InvalidAppIndex_0100,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    std::string dataDir;
    auto ret = dataMgr->GetDirByBundleNameAndAppIndex(BUNDLE_NAME, 9999, dataDir);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_GET_DIR_INVALID_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, GetDirByBundleNameAndAppIndex_NonCloneAppIndex10000_0200,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo info;
    info.SetDualModeCloneApp(false);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    std::string dataDir;
    auto ret = dataMgr->GetDirByBundleNameAndAppIndex(BUNDLE_NAME,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, dataDir);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_GET_DIR_INVALID_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, GetDirByBundleNameAndAppIndex_DualModeCloneAppIndex10000_0300,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo info;
    info.SetDualModeCloneApp(true);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    std::string dataDir;
    auto ret = dataMgr->GetDirByBundleNameAndAppIndex(BUNDLE_NAME,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, dataDir);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(dataDir, PREFIXED_NAME);
}

HWTEST_F(BmsDualModeQueryTest, GetDirByBundleNameAndAppIndex_DualModeCloneAppIndex0_0400,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo info;
    info.SetDualModeCloneApp(true);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    std::string dataDir;
    auto ret = dataMgr->GetDirByBundleNameAndAppIndex(BUNDLE_NAME, 0, dataDir);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(dataDir, PREFIXED_NAME);
}

HWTEST_F(BmsDualModeQueryTest, GetDirByBundleNameAndAppIndex_NormalAppAppIndex0_0500,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo info;
    info.SetDualModeCloneApp(false);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    std::string dataDir;
    auto ret = dataMgr->GetDirByBundleNameAndAppIndex(BUNDLE_NAME, 0, dataDir);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(dataDir, BUNDLE_NAME);
}

HWTEST_F(BmsDualModeQueryTest, HostImplGetDirByBundleNameAndAppIndex_NonCloneAppIndex10000_0600,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo info;
    info.SetDualModeCloneApp(false);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    service->RegisterDataMgr(dataMgr);
    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    std::string dataDir;
    auto ret = hostImpl->GetDirByBundleNameAndAppIndex(BUNDLE_NAME,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, dataDir);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_GET_DIR_INVALID_APP_INDEX);
    service->RegisterDataMgr(nullptr);
}

HWTEST_F(BmsDualModeQueryTest, HostImplGetDirByBundleNameAndAppIndex_DualModeCloneAppIndex10000_0700,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo info;
    info.SetDualModeCloneApp(true);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    service->RegisterDataMgr(dataMgr);
    auto hostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(hostImpl, nullptr);
    std::string dataDir;
    auto ret = hostImpl->GetDirByBundleNameAndAppIndex(BUNDLE_NAME,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, dataDir);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(dataDir, PREFIXED_NAME);
    service->RegisterDataMgr(nullptr);
}

// ====================== BundleDataMgr::GetShortcutInfoByAppIndex dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, GetShortcutInfoByAppIndex_DualModeClone_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    std::vector<ShortcutInfo> shortcutInfos;
    auto ret = dataMgr->GetShortcutInfoByAppIndex(BUNDLE_NAME,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, shortcutInfos);
    EXPECT_NE(ret, ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE);
}

// ====================== BundleDataMgr::GetShortcutInfoByAbility dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, GetShortcutInfoByAbility_DualModeClone_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    std::vector<ShortcutInfo> shortcutInfos;
    auto ret = dataMgr->GetShortcutInfoByAbility(BUNDLE_NAME, "module1", "ability1", TEST_USERID,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, shortcutInfos);
    EXPECT_NE(ret, ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE);
}

// ====================== InnerBundleInfo::IsAbilityEnabledV9 dual-mode ======================

static AbilityInfo MakeAbilityInfo(const std::string &bundleName, const std::string &abilityName)
{
    AbilityInfo abilityInfo;
    abilityInfo.bundleName = bundleName;
    abilityInfo.name = abilityName;
    abilityInfo.moduleName = "entry";
    return abilityInfo;
}

HWTEST_F(BmsDualModeQueryTest, IsAbilityEnabledV9_DualModeClone_0100, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(true);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    auto userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    std::string key = BUNDLE_NAME + "_" + std::to_string(TEST_USERID);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    bool isEnable = false;
    auto ret = info.IsAbilityEnabledV9(MakeAbilityInfo(BUNDLE_NAME, "MainAbility"),
        TEST_USERID, isEnable, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(isEnable);
}

HWTEST_F(BmsDualModeQueryTest, IsAbilityEnabledV9_DualModeCloneAppIndex0_0200, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(true);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    auto userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    userInfo.bundleUserInfo.disabledAbilities.push_back("MainAbility");
    std::string key = BUNDLE_NAME + "_" + std::to_string(TEST_USERID);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    bool isEnable10000 = true;
    bool isEnable0 = true;
    auto ret10000 = info.IsAbilityEnabledV9(MakeAbilityInfo(BUNDLE_NAME, "MainAbility"),
        TEST_USERID, isEnable10000, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    auto ret0 = info.IsAbilityEnabledV9(MakeAbilityInfo(BUNDLE_NAME, "MainAbility"),
        TEST_USERID, isEnable0, 0);
    EXPECT_EQ(ret10000, ERR_OK);
    EXPECT_EQ(ret0, ERR_OK);
    EXPECT_FALSE(isEnable10000);
    EXPECT_FALSE(isEnable0);
    EXPECT_EQ(isEnable10000, isEnable0);
}

HWTEST_F(BmsDualModeQueryTest, IsAbilityEnabledV9_NonCloneReject10000_0300, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(false);
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    auto userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    std::string key = BUNDLE_NAME + "_" + std::to_string(TEST_USERID);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    bool isEnable = false;
    auto ret = info.IsAbilityEnabledV9(MakeAbilityInfo(BUNDLE_NAME, "MainAbility"),
        TEST_USERID, isEnable, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(ret, ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE);
}

// ====================== BundleDataMgr::IsAbilityEnabled dual-mode ======================

// InnerBundleInfo with one ability and one userInfo entry.
static InnerBundleInfo MakeAbilityEnabledInfo(bool isClone, const std::string &bundleName, int32_t userId)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(isClone);
    info.baseApplicationInfo_->bundleName = bundleName;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.bundleName = bundleName;
    innerAbilityInfo.name = "MainAbility";
    innerAbilityInfo.moduleName = "entry";
    info.baseAbilityInfos_.emplace("entry_MainAbility", innerAbilityInfo);
    auto userInfo = MakeUserInfo(bundleName, userId, true);
    std::string key = bundleName + "_" + std::to_string(userId);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    return info;
}

HWTEST_F(BmsDualModeQueryTest, DataMgrIsAbilityEnabled_DualModeClone10000_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    // IsAbilityEnabled resolves the user from the calling uid (0 in unit tests).
    dataMgr->multiUserIdsSet_.insert(0);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(true, BUNDLE_NAME, 0);
    bool isEnable = true;
    auto ret = dataMgr->IsAbilityEnabled(MakeAbilityInfo(BUNDLE_NAME, "MainAbility"),
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, isEnable);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(isEnable);
}

HWTEST_F(BmsDualModeQueryTest, DataMgrIsAbilityEnabled_NonClone10000_0200, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(false, BUNDLE_NAME, TEST_USERID);
    bool isEnable = false;
    auto ret = dataMgr->IsAbilityEnabled(MakeAbilityInfo(BUNDLE_NAME, "MainAbility"),
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, isEnable);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_INSTALL_INVALID_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, DataMgrIsAbilityEnabled_OtherInvalidIndex_0300, Function | SmallTest | Level0)
{
    // regression: appIndex=6 is outside clone range and not 10000
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(false, BUNDLE_NAME, TEST_USERID);
    bool isEnable = false;
    auto ret = dataMgr->IsAbilityEnabled(MakeAbilityInfo(BUNDLE_NAME, "MainAbility"), 6, isEnable);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_INSTALL_INVALID_APP_INDEX);
}

// ====================== BundleDataMgr::SetAbilityEnabled dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, DataMgrSetAbilityEnabled_DualModeClone10000_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(true, BUNDLE_NAME, TEST_USERID);
    bool stateChanged = false;
    auto ret = dataMgr->SetAbilityEnabled(MakeAbilityInfo(BUNDLE_NAME, "MainAbility"),
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, false, TEST_USERID, stateChanged);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(stateChanged);
    const auto &userInfo = dataMgr->bundleInfos_[BUNDLE_NAME]
        .innerBundleUserInfos_.at(BUNDLE_NAME + "_" + std::to_string(TEST_USERID));
    EXPECT_FALSE(userInfo.bundleUserInfo.disabledAbilities.empty());
    EXPECT_TRUE(userInfo.cloneInfos.empty());
}

HWTEST_F(BmsDualModeQueryTest, DataMgrSetAbilityEnabled_DualModeCloneRepeat_0200, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(true, BUNDLE_NAME, TEST_USERID);
    bool stateChanged = false;
    auto ret = dataMgr->SetAbilityEnabled(MakeAbilityInfo(BUNDLE_NAME, "MainAbility"),
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, false, TEST_USERID, stateChanged);
    ASSERT_EQ(ret, ERR_OK);
    EXPECT_TRUE(stateChanged);
    stateChanged = true;
    ret = dataMgr->SetAbilityEnabled(MakeAbilityInfo(BUNDLE_NAME, "MainAbility"),
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, false, TEST_USERID, stateChanged);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(stateChanged);
}

HWTEST_F(BmsDualModeQueryTest, DataMgrSetAbilityEnabled_NonClone10000_0300, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(false, BUNDLE_NAME, TEST_USERID);
    bool stateChanged = false;
    auto ret = dataMgr->SetAbilityEnabled(MakeAbilityInfo(BUNDLE_NAME, "MainAbility"),
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, false, TEST_USERID, stateChanged);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_INSTALL_INVALID_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, DataMgrSetAbilityEnabled_DualModeCloneAppIndex0_0400, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(true, BUNDLE_NAME, TEST_USERID);
    bool stateChanged = false;
    auto ret = dataMgr->SetAbilityEnabled(MakeAbilityInfo(BUNDLE_NAME, "MainAbility"),
        0, false, TEST_USERID, stateChanged);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(stateChanged);
    const auto &userInfo = dataMgr->bundleInfos_[BUNDLE_NAME]
        .innerBundleUserInfos_.at(BUNDLE_NAME + "_" + std::to_string(TEST_USERID));
    EXPECT_FALSE(userInfo.bundleUserInfo.disabledAbilities.empty());
}

// ====================== BundleDataMgr::SetApplicationEnabled dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, DataMgrSetApplicationEnabled_DualModeClone10000_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(true, BUNDLE_NAME, TEST_USERID);
    bool stateChanged = false;
    auto ret = dataMgr->SetApplicationEnabled(BUNDLE_NAME,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, false, "caller", TEST_USERID, stateChanged);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(stateChanged);
    const auto &userInfo = dataMgr->bundleInfos_[BUNDLE_NAME]
        .innerBundleUserInfos_.at(BUNDLE_NAME + "_" + std::to_string(TEST_USERID));
    EXPECT_FALSE(userInfo.bundleUserInfo.enabled);
}

// ====================== BundleDataMgr::ApplyDualModeCloneBundleState ======================

HWTEST_F(BmsDualModeQueryTest, ApplyDualModeCloneBundleState_NotDualModeKey_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(true, BUNDLE_NAME, TEST_USERID);
    std::map<int32_t, BundleUserInfo> states;
    BundleUserInfo state;
    state.userId = TEST_USERID;
    state.enabled = false;
    states[TEST_USERID] = state;
    dataMgr->ApplyDualModeCloneBundleState(CLONE_APP_NAME, states);
    const auto &userInfo = dataMgr->bundleInfos_[BUNDLE_NAME]
        .innerBundleUserInfos_.at(BUNDLE_NAME + "_" + std::to_string(TEST_USERID));
    EXPECT_TRUE(userInfo.bundleUserInfo.enabled);
}

HWTEST_F(BmsDualModeQueryTest, ApplyDualModeCloneBundleState_SecondaryMode_0200, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(true, BUNDLE_NAME, TEST_USERID);
    std::map<int32_t, BundleUserInfo> states;
    BundleUserInfo state;
    state.userId = TEST_USERID;
    state.enabled = false;
    state.disabledAbilities.push_back("MainAbility");
    states[TEST_USERID] = state;
    dataMgr->ApplyDualModeCloneBundleState(PREFIXED_NAME, states);
    const auto &userInfo = dataMgr->bundleInfos_[BUNDLE_NAME]
        .innerBundleUserInfos_.at(BUNDLE_NAME + "_" + std::to_string(TEST_USERID));
    EXPECT_FALSE(userInfo.bundleUserInfo.enabled);
    EXPECT_FALSE(userInfo.bundleUserInfo.disabledAbilities.empty());
}

HWTEST_F(BmsDualModeQueryTest, ApplyDualModeCloneBundleState_PrimaryModeIsolated_0300, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(false, BUNDLE_NAME, TEST_USERID);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(true, BUNDLE_NAME, TEST_USERID);
    std::map<int32_t, BundleUserInfo> states;
    BundleUserInfo state;
    state.userId = TEST_USERID;
    state.enabled = false;
    state.disabledAbilities.push_back("MainAbility");
    states[TEST_USERID] = state;
    dataMgr->ApplyDualModeCloneBundleState(PREFIXED_NAME, states);
    const auto &primaryUserInfo = dataMgr->bundleInfos_[BUNDLE_NAME]
        .innerBundleUserInfos_.at(BUNDLE_NAME + "_" + std::to_string(TEST_USERID));
    EXPECT_TRUE(primaryUserInfo.bundleUserInfo.enabled);
    EXPECT_TRUE(primaryUserInfo.bundleUserInfo.disabledAbilities.empty());
    const auto &cloneUserInfo = dataMgr->tempBundleInfos_[BUNDLE_NAME]
        .innerBundleUserInfos_.at(BUNDLE_NAME + "_" + std::to_string(TEST_USERID));
    EXPECT_FALSE(cloneUserInfo.bundleUserInfo.enabled);
    EXPECT_FALSE(cloneUserInfo.bundleUserInfo.disabledAbilities.empty());
}

HWTEST_F(BmsDualModeQueryTest, ApplyDualModeCloneBundleState_NoCloneRecord_0400, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(false, BUNDLE_NAME, TEST_USERID);
    std::map<int32_t, BundleUserInfo> states;
    BundleUserInfo state;
    state.userId = TEST_USERID;
    state.enabled = false;
    state.disabledAbilities.push_back("MainAbility");
    states[TEST_USERID] = state;
    dataMgr->ApplyDualModeCloneBundleState(PREFIXED_NAME, states);
    const auto &primaryUserInfo = dataMgr->bundleInfos_[BUNDLE_NAME]
        .innerBundleUserInfos_.at(BUNDLE_NAME + "_" + std::to_string(TEST_USERID));
    EXPECT_TRUE(primaryUserInfo.bundleUserInfo.enabled);
    EXPECT_TRUE(primaryUserInfo.bundleUserInfo.disabledAbilities.empty());
}

// ====================== BundleDataMgr::ResetBundleStateData dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, ResetBundleStateData_CoversTempBundleInfos_0100, Function | SmallTest | Level0)
{
    EnablePrimaryMode();
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo cloneInfo = MakeAbilityEnabledInfo(true, BUNDLE_NAME, TEST_USERID);
    cloneInfo.innerBundleUserInfos_.at(BUNDLE_NAME + "_" + std::to_string(TEST_USERID))
        .bundleUserInfo.enabled = false;
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = cloneInfo;
    dataMgr->ResetBundleStateData();
    const auto &userInfo = dataMgr->tempBundleInfos_[BUNDLE_NAME]
        .innerBundleUserInfos_.at(BUNDLE_NAME + "_" + std::to_string(TEST_USERID));
    EXPECT_TRUE(userInfo.bundleUserInfo.enabled);
}

// ====================== BundleDataMgr::IsApplicationEnabled legacy error-code compat ======================

HWTEST_F(BmsDualModeQueryTest, DataMgrIsApplicationEnabled_LegacyCloneNotInstalled_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(false, BUNDLE_NAME, TEST_USERID);
    bool isEnabled = false;
    auto ret = dataMgr->IsApplicationEnabled(BUNDLE_NAME, 3, isEnabled, TEST_USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_INSTALL_INVALID_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, DataMgrIsApplicationEnabled_LegacyCliSandboxRejected_0200, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(false, BUNDLE_NAME, TEST_USERID);
    bool isEnabled = false;
    auto ret = dataMgr->IsApplicationEnabled(BUNDLE_NAME, 2000, isEnabled, TEST_USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_INSTALL_INVALID_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, DataMgrIsApplicationEnabled_UserInfoMissing_NonZeroIndex_0300,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    InnerBundleInfo info = MakeAbilityEnabledInfo(false, BUNDLE_NAME, TEST_USERID);
    info.innerBundleUserInfos_.clear();
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    bool isEnabled = false;
    auto ret = dataMgr->IsApplicationEnabled(BUNDLE_NAME, 1, isEnabled, TEST_USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

HWTEST_F(BmsDualModeQueryTest, DataMgrIsApplicationEnabled_UserInfoMissing_Index0_0400,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    InnerBundleInfo info = MakeAbilityEnabledInfo(false, BUNDLE_NAME, TEST_USERID);
    info.innerBundleUserInfos_.clear();
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    bool isEnabled = false;
    auto ret = dataMgr->IsApplicationEnabled(BUNDLE_NAME, 0, isEnabled, TEST_USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

HWTEST_F(BmsDualModeQueryTest, DataMgrIsApplicationEnabled_NonClone10000_0500, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(false, BUNDLE_NAME, TEST_USERID);
    bool isEnabled = false;
    auto ret = dataMgr->IsApplicationEnabled(
        BUNDLE_NAME, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, isEnabled, TEST_USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_SANDBOX_INSTALL_INVALID_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, DataMgrIsApplicationEnabled_DualModeClone10000_0600, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(true, BUNDLE_NAME, TEST_USERID);
    bool isEnabled = false;
    auto ret = dataMgr->IsApplicationEnabled(
        BUNDLE_NAME, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, isEnabled, TEST_USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(isEnabled);
}

HWTEST_F(BmsDualModeQueryTest, DataMgrIsApplicationEnabled_DualModeCloneIndex0_0700, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeAbilityEnabledInfo(true, BUNDLE_NAME, TEST_USERID);
    bool isEnabled = false;
    auto ret = dataMgr->IsApplicationEnabled(BUNDLE_NAME, 0, isEnabled, TEST_USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(isEnabled);
}

HWTEST_F(BmsDualModeQueryTest, DataMgrIsApplicationEnabled_LegacyCloneInstalled_0800, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    InnerBundleInfo info = MakeAbilityEnabledInfo(false, BUNDLE_NAME, TEST_USERID);
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.appIndex = 1;
    cloneInfo.enabled = false;
    info.innerBundleUserInfos_.at(BUNDLE_NAME + "_" + std::to_string(TEST_USERID))
        .cloneInfos.emplace("1", cloneInfo);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    bool isEnabled = true;
    auto ret = dataMgr->IsApplicationEnabled(BUNDLE_NAME, 1, isEnabled, TEST_USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(isEnabled);
}

// ====================== BundleDataMgr::QueryCloneAbilityInfo dual-mode ======================

// InnerBundleInfo with one ability and one userInfo entry (uid set, optional disabledAbilities).
static InnerBundleInfo MakeQueryCloneInfo(bool isClone, int32_t userId, int32_t uid, bool disableAbility)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(isClone);
    if (isClone) {
        info.SetAppIndex(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    }
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerAbilityInfo innerAbilityInfo;
    innerAbilityInfo.bundleName = BUNDLE_NAME;
    innerAbilityInfo.name = "MainAbility";
    innerAbilityInfo.moduleName = "entry";
    info.baseAbilityInfos_.emplace("entry_MainAbility", innerAbilityInfo);
    auto userInfo = MakeUserInfo(BUNDLE_NAME, userId, true);
    userInfo.uid = uid;
    if (disableAbility) {
        userInfo.bundleUserInfo.disabledAbilities.emplace_back("MainAbility");
    }
    std::string key = BUNDLE_NAME + "_" + std::to_string(userId);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    return info;
}

static ElementName MakeQueryCloneElement()
{
    ElementName element;
    element.SetBundleName(BUNDLE_NAME);
    element.SetModuleName("entry");
    element.SetAbilityName("MainAbility");
    return element;
}

static Want MakeQueryCloneWant()
{
    Want want;
    want.SetElement(MakeQueryCloneElement());
    return want;
}

HWTEST_F(BmsDualModeQueryTest, QueryCloneAbilityInfo_DualModeClone10000_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    AbilityInfo abilityInfo;
    auto ret = dataMgr->QueryCloneAbilityInfo(MakeQueryCloneElement(), 0, TEST_USERID,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, abilityInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(abilityInfo.uid, 200000);
    EXPECT_EQ(abilityInfo.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, QueryCloneAbilityInfo_DualModeClone10000Disabled_0200,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfo(true, TEST_USERID, 200000, true);
    AbilityInfo abilityInfo;
    auto ret = dataMgr->QueryCloneAbilityInfo(MakeQueryCloneElement(), 0, TEST_USERID,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, abilityInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_ABILITY_DISABLED);
}

HWTEST_F(BmsDualModeQueryTest, QueryCloneAbilityInfo_DualModeCloneIndex0_0300,
    Function | SmallTest | Level0)
{
    // regression: appIndex=0 path unchanged
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    AbilityInfo abilityInfo;
    auto ret = dataMgr->QueryCloneAbilityInfo(MakeQueryCloneElement(), 0, TEST_USERID, 0, abilityInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(abilityInfo.uid, 200000);
    // dual-mode: a clone record echoes DUAL_MODE_CLONE_APP_INDEX even when requested with 0
    EXPECT_EQ(abilityInfo.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, QueryCloneAbilityInfo_NonClone10000_0400, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfo(false, TEST_USERID, 200000, false);
    AbilityInfo abilityInfo;
    auto ret = dataMgr->QueryCloneAbilityInfo(MakeQueryCloneElement(), 0, TEST_USERID,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, abilityInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE);
}

HWTEST_F(BmsDualModeQueryTest, QueryCloneAbilityInfo_DualModeClone10000WithApplication_0500,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    AbilityInfo abilityInfo;
    int32_t flags = static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_APPLICATION);
    auto ret = dataMgr->QueryCloneAbilityInfo(MakeQueryCloneElement(), flags, TEST_USERID,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, abilityInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(abilityInfo.applicationInfo.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(abilityInfo.uid, 200000);
}

HWTEST_F(BmsDualModeQueryTest, GetCloneBundleInfo_DualModeClone10000Abilities_0600,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    InnerBundleInfo info = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    InnerModuleInfo moduleInfo;
    moduleInfo.modulePackage = "entry";
    moduleInfo.moduleName = "entry";
    moduleInfo.name = "entry";
    info.innerModuleInfos_.emplace("entry", moduleInfo);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    BundleInfo bundleInfo;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE) |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY);
    auto ret = dataMgr->GetCloneBundleInfo(BUNDLE_NAME, flags,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, bundleInfo, TEST_USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(bundleInfo.hapModuleInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfo.hapModuleInfos[0].abilityInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfo.hapModuleInfos[0].abilityInfos[0].name, "MainAbility");
    EXPECT_EQ(bundleInfo.hapModuleInfos[0].abilityInfos[0].appIndex,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

// ====================== BundleDataMgr::ExplicitQueryExtensionInfoV9 dual-mode ======================

// InnerBundleInfo with one extension and one userInfo entry (uid set).
static InnerBundleInfo MakeQueryCloneExtensionInfo(bool isClone, int32_t userId, int32_t uid)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(isClone);
    if (isClone) {
        info.SetAppIndex(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    }
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.bundleName = BUNDLE_NAME;
    innerExtensionInfo.name = "MainExtension";
    innerExtensionInfo.moduleName = "entry";
    info.baseExtensionInfos_.emplace("entry_MainExtension", innerExtensionInfo);
    auto userInfo = MakeUserInfo(BUNDLE_NAME, userId, true);
    userInfo.uid = uid;
    std::string key = BUNDLE_NAME + "_" + std::to_string(userId);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    return info;
}

static Want MakeQueryCloneExtensionWant()
{
    ElementName element;
    element.SetBundleName(BUNDLE_NAME);
    element.SetModuleName("entry");
    element.SetAbilityName("MainExtension");
    Want want;
    want.SetElement(element);
    return want;
}

HWTEST_F(BmsDualModeQueryTest, ExplicitQueryExtensionInfoV9_DualModeClone10000_0100,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneExtensionInfo(true, TEST_USERID, 200000);
    ExtensionAbilityInfo extensionInfo;
    auto ret = dataMgr->ExplicitQueryExtensionInfoV9(MakeQueryCloneExtensionWant(), 0, TEST_USERID,
        extensionInfo, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(extensionInfo.uid, 200000);
    EXPECT_EQ(extensionInfo.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, ExplicitQueryExtensionInfoV9_NonClone10000_0200,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneExtensionInfo(false, TEST_USERID, 200000);
    ExtensionAbilityInfo extensionInfo;
    auto ret = dataMgr->ExplicitQueryExtensionInfoV9(MakeQueryCloneExtensionWant(), 0, TEST_USERID,
        extensionInfo, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(ret, ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE);
}

HWTEST_F(BmsDualModeQueryTest, ExplicitQueryExtensionInfoV9_DualModeCloneIndex0_0300,
    Function | SmallTest | Level0)
{
    // regression: appIndex=0 path unchanged
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneExtensionInfo(true, TEST_USERID, 200000);
    ExtensionAbilityInfo extensionInfo;
    auto ret = dataMgr->ExplicitQueryExtensionInfoV9(MakeQueryCloneExtensionWant(), 0, TEST_USERID,
        extensionInfo, 0);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(extensionInfo.uid, 200000);
    // dual-mode: a clone record echoes DUAL_MODE_CLONE_APP_INDEX even when requested with 0
    EXPECT_EQ(extensionInfo.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, ExplicitQueryExtensionInfoV9_DualModeClone10000WithApplication_0400,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneExtensionInfo(true, TEST_USERID, 200000);
    ExtensionAbilityInfo extensionInfo;
    int32_t flags = static_cast<int32_t>(
        GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_APPLICATION);
    auto ret = dataMgr->ExplicitQueryExtensionInfoV9(MakeQueryCloneExtensionWant(), flags, TEST_USERID,
        extensionInfo, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(extensionInfo.applicationInfo.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(extensionInfo.uid, 200000);
}

// ====================== BundleResourceManager::GetDualModeQueryRoute dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, GetDualModeQueryRoute_DualModeClone10000_0100, Function | SmallTest | Level0)
{
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    auto manager = std::make_shared<BundleResourceManager>();
    ASSERT_NE(manager, nullptr);
    std::string queryName;
    int32_t queryAppIndex = ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
    EXPECT_EQ(manager->GetDualModeQueryRoute(BUNDLE_NAME, queryAppIndex, queryName),
        BundleResourceManager::DualModeQueryRoute::CLONE_ROW);
    EXPECT_EQ(queryName, DualModeHelper::GetDualModeBundleName(BUNDLE_NAME));
    EXPECT_EQ(queryAppIndex, 0);
}

HWTEST_F(BmsDualModeQueryTest, GetDualModeQueryRoute_DualModeCloneIndex0_0200, Function | SmallTest | Level0)
{
    // dual-mode: appIndex 0 and 10000 are equivalent for the clone record
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    auto manager = std::make_shared<BundleResourceManager>();
    ASSERT_NE(manager, nullptr);
    std::string queryName;
    int32_t queryAppIndex = 0;
    EXPECT_EQ(manager->GetDualModeQueryRoute(BUNDLE_NAME, queryAppIndex, queryName),
        BundleResourceManager::DualModeQueryRoute::CLONE_ROW);
    EXPECT_EQ(queryName, DualModeHelper::GetDualModeBundleName(BUNDLE_NAME));
    EXPECT_EQ(queryAppIndex, 0);
}

HWTEST_F(BmsDualModeQueryTest, GetDualModeQueryRoute_DualModeCloneOtherIndex_0500, Function | SmallTest | Level0)
{
    // dual-mode clone rows refuse appIndex values other than 0 and 10000
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    auto manager = std::make_shared<BundleResourceManager>();
    ASSERT_NE(manager, nullptr);
    std::string queryName;
    int32_t queryAppIndex = 3; // regular clone index never addresses a dual-mode clone row
    EXPECT_EQ(manager->GetDualModeQueryRoute(BUNDLE_NAME, queryAppIndex, queryName),
        BundleResourceManager::DualModeQueryRoute::REFUSED);
    EXPECT_EQ(queryName, BUNDLE_NAME);
    EXPECT_EQ(queryAppIndex, 3);
}

HWTEST_F(BmsDualModeQueryTest, GetDualModeQueryRoute_NonClone_0300, Function | SmallTest | Level0)
{
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfo(false, TEST_USERID, 200000, false);
    auto manager = std::make_shared<BundleResourceManager>();
    ASSERT_NE(manager, nullptr);
    std::string queryName;
    int32_t queryAppIndex = ServiceConstants::DUAL_MODE_CLONE_APP_INDEX;
    EXPECT_EQ(manager->GetDualModeQueryRoute(BUNDLE_NAME, queryAppIndex, queryName),
        BundleResourceManager::DualModeQueryRoute::NOT_DUAL_MODE);
    EXPECT_EQ(queryName, BUNDLE_NAME);
    EXPECT_EQ(queryAppIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, GetDualModeQueryRoute_BundleNotExist_0400, Function | SmallTest | Level0)
{
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    (void)dataMgr;
    auto manager = std::make_shared<BundleResourceManager>();
    ASSERT_NE(manager, nullptr);
    std::string queryName;
    int32_t queryAppIndex = 0;
    EXPECT_EQ(manager->GetDualModeQueryRoute(BUNDLE_NAME, queryAppIndex, queryName),
        BundleResourceManager::DualModeQueryRoute::NOT_DUAL_MODE);
    EXPECT_EQ(queryName, BUNDLE_NAME);
    EXPECT_EQ(queryAppIndex, 0);
}

// ====================== BundleResourceHostImpl::GetElementLauncherAbilityResourceInfo dual-mode ======================

static LauncherAbilityResourceInfo MakeListResourceInfo(int32_t appIndex)
{
    LauncherAbilityResourceInfo info;
    info.bundleName = BUNDLE_NAME;
    info.moduleName = "entry";
    info.abilityName = "MainAbility";
    info.appIndex = appIndex;
    info.label = "label_" + std::to_string(appIndex);
    return info;
}

HWTEST_F(BmsDualModeQueryTest, GetElementLauncherAbilityResourceInfo_Index0MatchesCloneRow_0100,
    Function | SmallTest | Level0)
{
    // dual-mode: request appIndex 0 matches the clone row and echoes appIndex 10000
    BundleResourceHostImpl impl;
    std::vector<LauncherAbilityResourceInfo> allResources;
    allResources.emplace_back(MakeListResourceInfo(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX));
    LauncherAbilityResourceInfo resourceInfo;
    ErrCode ret = impl.GetElementLauncherAbilityResourceInfo(
        allResources, "entry", "MainAbility", Constants::MAIN_APP_INDEX, resourceInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(resourceInfo.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(resourceInfo.label, "label_10000");
}

HWTEST_F(BmsDualModeQueryTest, GetElementLauncherAbilityResourceInfo_Index10000MatchesCloneRow_0200,
    Function | SmallTest | Level0)
{
    // request appIndex 10000 still matches the clone row directly
    BundleResourceHostImpl impl;
    std::vector<LauncherAbilityResourceInfo> allResources;
    allResources.emplace_back(MakeListResourceInfo(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX));
    LauncherAbilityResourceInfo resourceInfo;
    ErrCode ret = impl.GetElementLauncherAbilityResourceInfo(
        allResources, "entry", "MainAbility", ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, resourceInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(resourceInfo.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, GetElementLauncherAbilityResourceInfo_OtherIndexRefused_0300,
    Function | SmallTest | Level0)
{
    // a regular clone appIndex never addresses a dual-mode clone row
    BundleResourceHostImpl impl;
    std::vector<LauncherAbilityResourceInfo> allResources;
    allResources.emplace_back(MakeListResourceInfo(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX));
    LauncherAbilityResourceInfo resourceInfo;
    ErrCode ret = impl.GetElementLauncherAbilityResourceInfo(allResources, "entry", "MainAbility", 5,
        resourceInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_APPINDEX_NOT_EXIST);
}

HWTEST_F(BmsDualModeQueryTest, GetElementLauncherAbilityResourceInfo_Index0KeepsLegacyRow_0400,
    Function | SmallTest | Level0)
{
    // non-dual-mode regression: request 0 matches the normal row; 10000 does not
    BundleResourceHostImpl impl;
    std::vector<LauncherAbilityResourceInfo> allResources;
    allResources.emplace_back(MakeListResourceInfo(Constants::MAIN_APP_INDEX));
    LauncherAbilityResourceInfo resourceInfo;
    ErrCode ret = impl.GetElementLauncherAbilityResourceInfo(
        allResources, "entry", "MainAbility", Constants::MAIN_APP_INDEX, resourceInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(resourceInfo.appIndex, Constants::MAIN_APP_INDEX);
    ret = impl.GetElementLauncherAbilityResourceInfo(
        allResources, "entry", "MainAbility", ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, resourceInfo);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_APPINDEX_NOT_EXIST);
}

// ====================== BundleDataMgr::GetBundleNameAndIndexByName dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, GetBundleNameAndIndexByName_DualModeCloneKey_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName;
    int32_t appIndex = -1;
    dataMgr->GetBundleNameAndIndexByName(PREFIXED_NAME, bundleName, appIndex);
    EXPECT_EQ(bundleName, BUNDLE_NAME);
    EXPECT_EQ(appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, GetBundleNameAndIndexByName_RegularCloneKey_0200, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    // regular clone key format: "{index}clone_{bundleName}", must keep the legacy parse result
    std::string bundleName;
    int32_t appIndex = -1;
    dataMgr->GetBundleNameAndIndexByName("1clone_" + BUNDLE_NAME, bundleName, appIndex);
    EXPECT_EQ(bundleName, BUNDLE_NAME);
    EXPECT_EQ(appIndex, 1);
}

HWTEST_F(BmsDualModeQueryTest, GetBundleNameAndIndexByName_PlainName_0300, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    std::string bundleName;
    int32_t appIndex = -1;
    dataMgr->GetBundleNameAndIndexByName(BUNDLE_NAME, bundleName, appIndex);
    EXPECT_EQ(bundleName, BUNDLE_NAME);
    EXPECT_EQ(appIndex, 0);
}

// ====================== BundleDataMgr::GetInnerBundleInfoAndIndexByUid dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, GetInnerBundleInfoAndIndexByUid_DualModeCloneUid_0100,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    const int32_t bundleId = 99;
    const int32_t cloneUid = TEST_USERID * Constants::BASE_USER_RANGE + bundleId;
    dataMgr->bundleIdMap_.emplace(bundleId, PREFIXED_NAME);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfo(true, TEST_USERID, cloneUid, false);
    InnerBundleInfo resultInfo;
    int32_t appIndex = 0;
    EXPECT_EQ(dataMgr->GetInnerBundleInfoAndIndexByUid(cloneUid, resultInfo, appIndex), ERR_OK);
    EXPECT_EQ(appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(resultInfo.GetBundleName(), BUNDLE_NAME);
}

HWTEST_F(BmsDualModeQueryTest, GetInnerBundleInfoAndIndexByUid_NonCloneRecordRejectsCloneUid_0200,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    const int32_t bundleId = 99;
    const int32_t cloneUid = TEST_USERID * Constants::BASE_USER_RANGE + bundleId;
    dataMgr->bundleIdMap_.emplace(bundleId, PREFIXED_NAME);
    // main-mode (non-clone) record holds the uid itself, but appIndex 10000 must be rejected
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfo(false, TEST_USERID, cloneUid, false);
    InnerBundleInfo resultInfo;
    int32_t appIndex = 0;
    EXPECT_EQ(dataMgr->GetInnerBundleInfoAndIndexByUid(cloneUid, resultInfo, appIndex),
        ERR_BUNDLE_MANAGER_INVALID_UID);
}

// ====================== BundleDataMgr::GetAllBundleDirs dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, GetAllBundleDirs_DualModeCloneRecord_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    std::vector<BundleDir> bundleDirs;
    EXPECT_EQ(dataMgr->GetAllBundleDirs(TEST_USERID, bundleDirs), ERR_OK);
    ASSERT_EQ(bundleDirs.size(), 1u);
    EXPECT_EQ(bundleDirs[0].bundleName, BUNDLE_NAME);
    EXPECT_EQ(bundleDirs[0].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(bundleDirs[0].dir, PREFIXED_NAME);
}

HWTEST_F(BmsDualModeQueryTest, GetAllBundleDirs_NonCloneRecordKeepsMainIndex_0200,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfo(false, TEST_USERID, 200000, false);
    std::vector<BundleDir> bundleDirs;
    EXPECT_EQ(dataMgr->GetAllBundleDirs(TEST_USERID, bundleDirs), ERR_OK);
    ASSERT_EQ(bundleDirs.size(), 1u);
    EXPECT_EQ(bundleDirs[0].bundleName, BUNDLE_NAME);
    EXPECT_EQ(bundleDirs[0].appIndex, 0);
    EXPECT_EQ(bundleDirs[0].dir, BUNDLE_NAME);
}

// ====================== InnerBundleInfo curDynamicIconModule dual-mode ======================

static InnerBundleInfo MakeDynamicIconCloneInfo(bool isClone)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(isClone);
    if (isClone) {
        info.SetAppIndex(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    }
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    auto userInfo = MakeUserInfo(BUNDLE_NAME, TEST_USERID, true);
    std::string key = BUNDLE_NAME + "_" + std::to_string(TEST_USERID);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    return info;
}

HWTEST_F(BmsDualModeQueryTest, CurDynamicIconModule_DualModeClone10000Roundtrip_0100,
    Function | SmallTest | Level0)
{
    auto info = MakeDynamicIconCloneInfo(true);
    EXPECT_TRUE(info.SetCurDynamicIconModule("dyn_module", TEST_USERID,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX));
    EXPECT_EQ(info.GetCurDynamicIconModule(TEST_USERID, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX),
        "dyn_module");
    // appIndex 0 addresses the same base slot on the clone record
    EXPECT_EQ(info.GetCurDynamicIconModule(TEST_USERID, 0), "dyn_module");
    EXPECT_TRUE(info.SetCurDynamicIconModule("dyn_module_zero", TEST_USERID, 0));
    EXPECT_EQ(info.GetCurDynamicIconModule(TEST_USERID, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX),
        "dyn_module_zero");
}

HWTEST_F(BmsDualModeQueryTest, CurDynamicIconModule_NonCloneReject10000_0200,
    Function | SmallTest | Level0)
{
    auto info = MakeDynamicIconCloneInfo(false);
    EXPECT_FALSE(info.SetCurDynamicIconModule("dyn_module", TEST_USERID,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX));
    EXPECT_TRUE(info.GetCurDynamicIconModule(TEST_USERID,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX).empty());
}

// ====================== ExtendResourceManagerHostImpl::CheckParamInvalid dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, CheckParamInvalid_DualModeClone10000_0100, Function | SmallTest | Level0)
{
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeDynamicIconCloneInfo(true);
    ExtendResourceManagerHostImpl impl;
    InnerBundleInfo info = dataMgr->bundleInfos_[BUNDLE_NAME];
    EXPECT_EQ(impl.CheckParamInvalid(info, TEST_USERID, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX),
        ERR_OK);
    DelayedSingleton<BundleMgrService>::GetInstance()->RegisterDataMgr(nullptr);
}

HWTEST_F(BmsDualModeQueryTest, CheckParamInvalid_NonCloneReject10000_0200, Function | SmallTest | Level0)
{
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeDynamicIconCloneInfo(false);
    ExtendResourceManagerHostImpl impl;
    InnerBundleInfo info = dataMgr->bundleInfos_[BUNDLE_NAME];
    EXPECT_EQ(impl.CheckParamInvalid(info, TEST_USERID, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX),
        ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE);
    DelayedSingleton<BundleMgrService>::GetInstance()->RegisterDataMgr(nullptr);
}

// ====================== BundleDataMgr::GetShortcutInfosByInnerBundleInfo dual-mode ======================

HWTEST_F(BmsDualModeQueryTest, GetShortcutInfosByInnerBundleInfo_DualModeClone_0100,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto info = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    // old version branch (default isNewVersion_ = false)
    ShortcutInfo shortcut;
    shortcut.bundleName = BUNDLE_NAME;
    shortcut.id = "id_test";
    shortcut.sourceType = 1;
    info.shortcutInfos_.emplace("id_test", shortcut);
    std::vector<ShortcutInfo> shortcutInfos;
    EXPECT_TRUE(dataMgr->GetShortcutInfosByInnerBundleInfo(info, shortcutInfos));
    ASSERT_EQ(shortcutInfos.size(), 1u);
    EXPECT_EQ(shortcutInfos[0].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, GetShortcutInfosByInnerBundleInfo_NonCloneKeepsIndex0_0200,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    auto info = MakeQueryCloneInfo(false, TEST_USERID, 200000, false);
    ShortcutInfo shortcut;
    shortcut.bundleName = BUNDLE_NAME;
    shortcut.id = "id_test";
    shortcut.sourceType = 1;
    info.shortcutInfos_.emplace("id_test", shortcut);
    std::vector<ShortcutInfo> shortcutInfos;
    EXPECT_TRUE(dataMgr->GetShortcutInfosByInnerBundleInfo(info, shortcutInfos));
    ASSERT_EQ(shortcutInfos.size(), 1u);
    EXPECT_EQ(shortcutInfos[0].appIndex, 0);
}

HWTEST_F(BmsDualModeQueryTest, GetShortcutInfoByAbility_DualModeCloneIndex0Echoes10000_0100,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    auto info = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    // old version branch: static shortcut from the base shortcutInfos_ map
    ShortcutInfo shortcut;
    shortcut.bundleName = BUNDLE_NAME;
    shortcut.moduleName = "entry";
    shortcut.hostAbility = "MainAbility";
    shortcut.id = "id_test";
    shortcut.sourceType = 1;
    info.shortcutInfos_.emplace("id_test", shortcut);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    std::vector<ShortcutInfo> shortcutInfos;
    EXPECT_EQ(dataMgr->GetShortcutInfoByAbility(BUNDLE_NAME, "entry", "MainAbility",
        TEST_USERID, 0, shortcutInfos), ERR_OK);
    ASSERT_EQ(shortcutInfos.size(), 1u);
    EXPECT_EQ(shortcutInfos[0].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

// ====================== InnerBundleInfo::GetMainAbilityInfo dual-mode ======================

static void AddEntryModule(InnerBundleInfo &info)
{
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    moduleInfo.isEntry = true;
    moduleInfo.entryAbilityKey = "entry_MainAbility";
    info.innerModuleInfos_.emplace("entry", moduleInfo);
}

HWTEST_F(BmsDualModeQueryTest, GetMainAbilityInfo_DualModeClone_0100, Function | SmallTest | Level0)
{
    auto info = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    AddEntryModule(info);
    AbilityInfo abilityInfo;
    info.GetMainAbilityInfo(abilityInfo);
    EXPECT_EQ(abilityInfo.name, "MainAbility");
    EXPECT_EQ(abilityInfo.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, GetMainAbilityInfo_NonCloneKeepsIndex0_0200, Function | SmallTest | Level0)
{
    auto info = MakeQueryCloneInfo(false, TEST_USERID, 200000, false);
    AddEntryModule(info);
    AbilityInfo abilityInfo;
    info.GetMainAbilityInfo(abilityInfo);
    EXPECT_EQ(abilityInfo.name, "MainAbility");
    EXPECT_EQ(abilityInfo.appIndex, 0);
}

// ====================== BundleDataMgr::QueryAbilityInfo / QueryAbilityInfos dual-mode ======================

static constexpr const char* IMPLICIT_ACTION = "action.test.dual";

// Clone info whose abilities carry a skill matching the implicit want action.
static InnerBundleInfo MakeQueryCloneInfoWithSkills(bool isClone, int32_t userId, int32_t uid)
{
    auto info = MakeQueryCloneInfo(isClone, userId, uid, false);
    for (auto &item : info.baseAbilityInfos_) {
        Skill skill;
        skill.actions.emplace_back(IMPLICIT_ACTION);
        item.second.skills.emplace_back(skill);
    }
    return info;
}

static Want MakeImplicitWant()
{
    Want want;
    want.SetAction(IMPLICIT_ACTION);
    return want;
}

HWTEST_F(BmsDualModeQueryTest, QueryAbilityInfo_ExplicitIndex0Echoes10000_0100, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    AbilityInfo abilityInfo;
    EXPECT_TRUE(dataMgr->QueryAbilityInfo(MakeQueryCloneWant(), 0, TEST_USERID, abilityInfo));
    EXPECT_EQ(abilityInfo.uid, 200000);
    EXPECT_EQ(abilityInfo.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, QueryAbilityInfosV9_ExplicitIndex0Echoes10000_0200, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    std::vector<AbilityInfo> abilityInfos;
    EXPECT_EQ(dataMgr->QueryAbilityInfosV9(MakeQueryCloneWant(), 0, TEST_USERID, abilityInfos), ERR_OK);
    ASSERT_EQ(abilityInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(abilityInfos[0].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, QueryAbilityInfos_ImplicitEchoes10000_0300, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfoWithSkills(true, TEST_USERID, 200000);
    std::vector<AbilityInfo> abilityInfos;
    EXPECT_TRUE(dataMgr->QueryAbilityInfos(MakeImplicitWant(), 0, TEST_USERID, abilityInfos));
    ASSERT_EQ(abilityInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(abilityInfos[0].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, QueryAbilityInfosV9_ImplicitEchoes10000_0400, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfoWithSkills(true, TEST_USERID, 200000);
    std::vector<AbilityInfo> abilityInfos;
    EXPECT_EQ(dataMgr->QueryAbilityInfosV9(MakeImplicitWant(), 0, TEST_USERID, abilityInfos), ERR_OK);
    ASSERT_EQ(abilityInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(abilityInfos[0].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, QueryAbilityInfo_NonCloneKeepsIndex0_0500, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneInfo(false, TEST_USERID, 200000, false);
    AbilityInfo abilityInfo;
    EXPECT_TRUE(dataMgr->QueryAbilityInfo(MakeQueryCloneWant(), 0, TEST_USERID, abilityInfo));
    EXPECT_EQ(abilityInfo.appIndex, 0);
}

HWTEST_F(BmsDualModeQueryTest, QueryAbilityInfoByContinueType_Echoes10000_0600, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    auto info = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    info.baseAbilityInfos_.begin()->second.continueType.emplace_back("continue.test");
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    AbilityInfo abilityInfo;
    EXPECT_EQ(dataMgr->QueryAbilityInfoByContinueType(
        BUNDLE_NAME, "continue.test", abilityInfo, TEST_USERID), ERR_OK);
    EXPECT_EQ(abilityInfo.uid, 200000);
    EXPECT_EQ(abilityInfo.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, QueryAbilityInfoByUri_Echoes10000_0700, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    auto info = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    info.baseAbilityInfos_.begin()->second.uri = "dataability://testuri";
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    AbilityInfo abilityInfo;
    EXPECT_TRUE(dataMgr->QueryAbilityInfoByUri(
        "dataability://" + BUNDLE_NAME + "/testuri", TEST_USERID, abilityInfo));
    EXPECT_EQ(abilityInfo.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

// ====================== BundleDataMgr::QueryExtensionAbilityInfos dual-mode ======================

static InnerBundleInfo MakeQueryCloneExtensionInfoWithSkills(bool isClone, int32_t userId, int32_t uid)
{
    auto info = MakeQueryCloneExtensionInfo(isClone, userId, uid);
    for (auto &item : info.baseExtensionInfos_) {
        Skill skill;
        skill.actions.emplace_back(IMPLICIT_ACTION);
        item.second.skills.emplace_back(skill);
    }
    return info;
}

HWTEST_F(BmsDualModeQueryTest, QueryExtensionAbilityInfos_ExplicitIndex0Echoes10000_0100,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneExtensionInfo(true, TEST_USERID, 200000);
    std::vector<ExtensionAbilityInfo> extensionInfos;
    EXPECT_TRUE(dataMgr->QueryExtensionAbilityInfos(
        MakeQueryCloneExtensionWant(), 0, TEST_USERID, extensionInfos));
    ASSERT_EQ(extensionInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(extensionInfos[0].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, QueryExtensionAbilityInfosV9_ExplicitIndex0Echoes10000_0200,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneExtensionInfo(true, TEST_USERID, 200000);
    std::vector<ExtensionAbilityInfo> extensionInfos;
    EXPECT_EQ(dataMgr->QueryExtensionAbilityInfosV9(
        MakeQueryCloneExtensionWant(), 0, TEST_USERID, extensionInfos), ERR_OK);
    ASSERT_EQ(extensionInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(extensionInfos[0].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, QueryExtensionAbilityInfos_ImplicitEchoes10000_0300,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneExtensionInfoWithSkills(true, TEST_USERID, 200000);
    std::vector<ExtensionAbilityInfo> extensionInfos;
    EXPECT_TRUE(dataMgr->QueryExtensionAbilityInfos(
        MakeImplicitWant(), 0, TEST_USERID, extensionInfos));
    ASSERT_EQ(extensionInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(extensionInfos[0].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, QueryExtensionAbilityInfosV9_ImplicitEchoes10000_0400,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeQueryCloneExtensionInfoWithSkills(true, TEST_USERID, 200000);
    std::vector<ExtensionAbilityInfo> extensionInfos;
    EXPECT_EQ(dataMgr->QueryExtensionAbilityInfosV9(
        MakeImplicitWant(), 0, TEST_USERID, extensionInfos), ERR_OK);
    ASSERT_EQ(extensionInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(extensionInfos[0].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, QueryExtensionAbilityInfosByType_Echoes10000_0500, Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    auto info = MakeQueryCloneExtensionInfo(true, TEST_USERID, 200000);
    info.baseExtensionInfos_.begin()->second.type = ExtensionAbilityType::FORM;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    EXPECT_TRUE(dataMgr->QueryExtensionAbilityInfos(
        ExtensionAbilityType::FORM, TEST_USERID, extensionInfos));
    ASSERT_EQ(extensionInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(extensionInfos[0].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, QueryExtensionAbilityInfosByType_NonCloneKeepsIndex0_0600,
    Function | SmallTest | Level0)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.insert(TEST_USERID);
    auto info = MakeQueryCloneExtensionInfo(false, TEST_USERID, 200000);
    info.baseExtensionInfos_.begin()->second.type = ExtensionAbilityType::FORM;
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    EXPECT_TRUE(dataMgr->QueryExtensionAbilityInfos(
        ExtensionAbilityType::FORM, TEST_USERID, extensionInfos));
    ASSERT_EQ(extensionInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(extensionInfos[0].appIndex, 0);
}

// ====================== InnerBundleInfo::GetBundleInfoV9 / GetBundleInfo nested dual-mode ======================

// Module info matching the V9 nested-array path (modulePackage keyed, moduleName matched by field).
static void AddQueryCloneModule(InnerBundleInfo &info)
{
    InnerModuleInfo moduleInfo;
    moduleInfo.modulePackage = "entry";
    moduleInfo.moduleName = "entry";
    moduleInfo.name = "entry";
    info.innerModuleInfos_.emplace("entry", moduleInfo);
}

HWTEST_F(BmsDualModeQueryTest, GetBundleInfoV9_NestedAbilitiesIndex0Echoes10000_0100,
    Function | SmallTest | Level0)
{
    auto info = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    AddQueryCloneModule(info);
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.bundleName = BUNDLE_NAME;
    innerExtensionInfo.name = "MainExtension";
    innerExtensionInfo.moduleName = "entry";
    info.baseExtensionInfos_.emplace(BUNDLE_NAME + ".entry.MainExtension", innerExtensionInfo);
    BundleInfo bundleInfo;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE) |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY) |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_EXTENSION_ABILITY);
    EXPECT_EQ(info.GetBundleInfoV9(flags, bundleInfo, TEST_USERID, 0), ERR_OK);
    ASSERT_EQ(bundleInfo.hapModuleInfos.size(), static_cast<size_t>(1));
    ASSERT_EQ(bundleInfo.hapModuleInfos[0].abilityInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfo.hapModuleInfos[0].abilityInfos[0].appIndex,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    ASSERT_EQ(bundleInfo.hapModuleInfos[0].extensionInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfo.hapModuleInfos[0].extensionInfos[0].appIndex,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    // top-level applicationInfo stays consistent with the nested arrays
    EXPECT_EQ(bundleInfo.applicationInfo.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, GetBundleInfoV9_NonCloneNestedKeepsIndex0_0200,
    Function | SmallTest | Level0)
{
    auto info = MakeQueryCloneInfo(false, TEST_USERID, 200000, false);
    AddQueryCloneModule(info);
    BundleInfo bundleInfo;
    int32_t flags = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE) |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY);
    EXPECT_EQ(info.GetBundleInfoV9(flags, bundleInfo, TEST_USERID, 0), ERR_OK);
    ASSERT_EQ(bundleInfo.hapModuleInfos.size(), static_cast<size_t>(1));
    ASSERT_EQ(bundleInfo.hapModuleInfos[0].abilityInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfo.hapModuleInfos[0].abilityInfos[0].appIndex, 0);
}

HWTEST_F(BmsDualModeQueryTest, GetBundleInfo_OldPathNestedEchoes10000_0300,
    Function | SmallTest | Level0)
{
    // old BundleFlag path: ability/extension keys must use the dotted format
    // "{bundleName}.{moduleName}.{name}" for FindHapModuleInfo key matching
    auto info = MakeQueryCloneInfo(true, TEST_USERID, 200000, false);
    info.baseAbilityInfos_.begin()->second.skills.clear();
    AddQueryCloneModule(info);
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.bundleName = BUNDLE_NAME;
    innerExtensionInfo.name = "MainExtension";
    innerExtensionInfo.moduleName = "entry";
    innerExtensionInfo.enabled = true;
    info.baseExtensionInfos_.clear();
    info.baseExtensionInfos_.emplace(BUNDLE_NAME + ".entry.MainExtension", innerExtensionInfo);
    // rebuild the ability key in dotted format
    auto innerAbility = info.baseAbilityInfos_.begin()->second;
    info.baseAbilityInfos_.clear();
    info.baseAbilityInfos_.emplace(BUNDLE_NAME + ".entry.MainAbility", innerAbility);
    BundleInfo bundleInfo;
    int32_t flags = GET_BUNDLE_WITH_ABILITIES | GET_BUNDLE_WITH_EXTENSION_INFO;
    EXPECT_TRUE(info.GetBundleInfo(flags, bundleInfo, TEST_USERID, 0));
    ASSERT_EQ(bundleInfo.abilityInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfo.abilityInfos[0].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    ASSERT_EQ(bundleInfo.extensionInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfo.extensionInfos[0].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    // old path also fills hapModuleInfos via FindHapModuleInfo
    ASSERT_EQ(bundleInfo.hapModuleInfos.size(), static_cast<size_t>(1));
    ASSERT_EQ(bundleInfo.hapModuleInfos[0].abilityInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfo.hapModuleInfos[0].abilityInfos[0].appIndex,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    ASSERT_EQ(bundleInfo.hapModuleInfos[0].extensionInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfo.hapModuleInfos[0].extensionInfos[0].appIndex,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, GetBundleInfo_OldPathNonCloneNestedKeepsIndex0_0400,
    Function | SmallTest | Level0)
{
    auto info = MakeQueryCloneInfo(false, TEST_USERID, 200000, false);
    AddQueryCloneModule(info);
    auto innerAbility = info.baseAbilityInfos_.begin()->second;
    info.baseAbilityInfos_.clear();
    info.baseAbilityInfos_.emplace(BUNDLE_NAME + ".entry.MainAbility", innerAbility);
    BundleInfo bundleInfo;
    int32_t flags = GET_BUNDLE_WITH_ABILITIES;
    EXPECT_TRUE(info.GetBundleInfo(flags, bundleInfo, TEST_USERID, 0));
    ASSERT_EQ(bundleInfo.abilityInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfo.abilityInfos[0].appIndex, 0);
    ASSERT_EQ(bundleInfo.hapModuleInfos.size(), static_cast<size_t>(1));
    ASSERT_EQ(bundleInfo.hapModuleInfos[0].abilityInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfo.hapModuleInfos[0].abilityInfos[0].appIndex, 0);
}

// ====================== NormalizeDualModeUninstallResourceInfos (uninstall rows) ======================

HWTEST_F(BmsDualModeQueryTest, NormalizeDualModeUninstallResourceInfos_BothModeRows_0100,
    Function | SmallTest | Level0)
{
    // clone row stored under the prefixed name with appIndex 0 is normalized to the logical
    // bundleName + DUAL_MODE_CLONE_APP_INDEX; the primary row stays untouched
    std::vector<BundleResourceInfo> infos;
    BundleResourceInfo primary;
    primary.bundleName = BUNDLE_NAME;
    primary.appIndex = 0;
    BundleResourceInfo clone;
    clone.bundleName = PREFIXED_NAME;
    clone.appIndex = 0;
    infos.push_back(primary);
    infos.push_back(clone);
    BundleResourceManager::NormalizeDualModeUninstallResourceInfos(infos);
    ASSERT_EQ(infos.size(), static_cast<size_t>(2));
    EXPECT_EQ(infos[0].bundleName, BUNDLE_NAME);
    EXPECT_EQ(infos[0].appIndex, 0);
    EXPECT_EQ(infos[1].bundleName, BUNDLE_NAME);
    EXPECT_EQ(infos[1].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

HWTEST_F(BmsDualModeQueryTest, NormalizeDualModeUninstallResourceInfos_RegularCloneKept_0200,
    Function | SmallTest | Level0)
{
    // regular clone (appIndex 1..5) keep-data rows stay untouched
    std::vector<BundleResourceInfo> infos;
    BundleResourceInfo clone;
    clone.bundleName = BUNDLE_NAME;
    clone.appIndex = 1;
    infos.push_back(clone);
    BundleResourceManager::NormalizeDualModeUninstallResourceInfos(infos);
    ASSERT_EQ(infos.size(), static_cast<size_t>(1));
    EXPECT_EQ(infos[0].bundleName, BUNDLE_NAME);
    EXPECT_EQ(infos[0].appIndex, 1);
}

HWTEST_F(BmsDualModeQueryTest, NormalizeDualModeUninstallResourceInfos_RegularClonePrefixKept_0300,
    Function | SmallTest | Level0)
{
    // "+clone-1+" is a regular clone storage name, not a dual-mode one; it must NOT be
    // normalized (ParseDualModeBundleName only accepts appIndex==10000)
    std::vector<BundleResourceInfo> infos;
    BundleResourceInfo clone;
    clone.bundleName = CLONE_APP_NAME;
    clone.appIndex = 1;
    infos.push_back(clone);
    BundleResourceManager::NormalizeDualModeUninstallResourceInfos(infos);
    ASSERT_EQ(infos.size(), static_cast<size_t>(1));
    EXPECT_EQ(infos[0].bundleName, CLONE_APP_NAME);
    EXPECT_EQ(infos[0].appIndex, 1);
}

HWTEST_F(BmsDualModeQueryTest, NormalizeDualModeUninstallResourceInfos_Empty_0400,
    Function | SmallTest | Level0)
{
    std::vector<BundleResourceInfo> infos;
    BundleResourceManager::NormalizeDualModeUninstallResourceInfos(infos);
    EXPECT_TRUE(infos.empty());
}

// ====================== BundleDataMgr::IsQueryAllDeviceMode ======

HWTEST_F(BmsDualModeQueryTest, IsQueryAllDeviceMode_FlagUnset_0100, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    // flag unset never means all-device-mode, even on a dual-mode device
    EXPECT_FALSE(BundleDataMgr::IsQueryAllDeviceMode(0));
    EXPECT_FALSE(BundleDataMgr::IsQueryAllDeviceMode(
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION)));
}

HWTEST_F(BmsDualModeQueryTest, IsQueryAllDeviceMode_FlagSetDualModeDevice_0200, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    EXPECT_TRUE(BundleDataMgr::IsQueryAllDeviceMode(
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ALL_DEVICE_MODE)));
    // combined with other flags
    EXPECT_TRUE(BundleDataMgr::IsQueryAllDeviceMode(
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION) |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ALL_DEVICE_MODE)));
}

HWTEST_F(BmsDualModeQueryTest, IsQueryAllDeviceMode_FlagSetNonDualModeDevice_0300, Function | SmallTest | Level0)
{
    // SetUp leaves both mode params invalid, so the device is not a dual-mode device
    EXPECT_FALSE(BundleDataMgr::IsQueryAllDeviceMode(
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ALL_DEVICE_MODE)));
}

// ====================== BundleDataMgr::GetBundleInfosV9 all-device-mode ======

namespace {
const std::string NORMAL_BUNDLE_NAME = "com.example.normal";
const std::string TEMP_ONLY_BUNDLE_NAME = "com.example.temponly";
constexpr int32_t FLAG_ALL_DEVICE_MODE =
    static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ALL_DEVICE_MODE);
constexpr int32_t FLAG_ANY_USER =
    static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ANY_USER);
constexpr int32_t FLAG_WITH_APPLICATION =
    static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION);
const int32_t ANOTHER_USERID = 101;

// One device-mode instance record: clone (appIndex 10000) or primary (appIndex 0).
static InnerBundleInfo MakeModeInstanceInfo(const std::string &bundleName, int32_t userId,
    bool isDualModeClone, bool enabled = true)
{
    InnerBundleInfo info;
    info.SetDualModeCloneApp(isDualModeClone);
    info.SetAppIndex(isDualModeClone ? ServiceConstants::DUAL_MODE_CLONE_APP_INDEX : 0);
    info.baseApplicationInfo_->bundleName = bundleName;
    info.baseBundleInfo_->name = bundleName;
    auto userInfo = MakeUserInfo(bundleName, userId, enabled);
    std::string key = bundleName + "_" + std::to_string(userId);
    info.innerBundleUserInfos_.try_emplace(key, userInfo);
    return info;
}

static int32_t CountBundleInfo(const std::vector<BundleInfo> &bundleInfos,
    const std::string &bundleName, int32_t appIndex)
{
    int32_t count = 0;
    for (const auto &info : bundleInfos) {
        if (info.name == bundleName && info.appIndex == appIndex) {
            ++count;
        }
    }
    return count;
}
}  // namespace

// secondary mode: current = clone (10000) in bundleInfos_; other = primary (0)
// in tempBundleInfos_ plus a temp-only app
HWTEST_F(BmsDualModeQueryTest, GetBundleInfosV9_AllDeviceMode_Secondary_0100, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, true);
    dataMgr->bundleInfos_[NORMAL_BUNDLE_NAME] = MakeModeInstanceInfo(NORMAL_BUNDLE_NAME, TEST_USERID, false);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);
    dataMgr->tempBundleInfos_[TEMP_ONLY_BUNDLE_NAME] =
        MakeModeInstanceInfo(TEMP_ONLY_BUNDLE_NAME, TEST_USERID, false);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetBundleInfosV9(FLAG_ALL_DEVICE_MODE, bundleInfos, TEST_USERID);
    EXPECT_EQ(ret, ERR_OK);
    // both modes: current clone (10000) + normal app, other-mode primary (0) + temp-only app
    EXPECT_EQ(bundleInfos.size(), static_cast<size_t>(4));
    EXPECT_EQ(CountBundleInfo(bundleInfos, BUNDLE_NAME, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX), 1);
    EXPECT_EQ(CountBundleInfo(bundleInfos, BUNDLE_NAME, 0), 1);
    EXPECT_EQ(CountBundleInfo(bundleInfos, NORMAL_BUNDLE_NAME, 0), 1);
    EXPECT_EQ(CountBundleInfo(bundleInfos, TEMP_ONLY_BUNDLE_NAME, 0), 1);
}

// flag unset: only current-mode apps, tempBundleInfos_ stays invisible
HWTEST_F(BmsDualModeQueryTest, GetBundleInfosV9_AllDeviceMode_FlagUnset_0200, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, true);
    dataMgr->bundleInfos_[NORMAL_BUNDLE_NAME] = MakeModeInstanceInfo(NORMAL_BUNDLE_NAME, TEST_USERID, false);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);
    dataMgr->tempBundleInfos_[TEMP_ONLY_BUNDLE_NAME] =
        MakeModeInstanceInfo(TEMP_ONLY_BUNDLE_NAME, TEST_USERID, false);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetBundleInfosV9(0, bundleInfos, TEST_USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(bundleInfos.size(), static_cast<size_t>(2));
    EXPECT_EQ(CountBundleInfo(bundleInfos, BUNDLE_NAME, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX), 1);
    EXPECT_EQ(CountBundleInfo(bundleInfos, NORMAL_BUNDLE_NAME, 0), 1);
}

// non-dual-mode device: the flag is ignored, behavior unchanged
HWTEST_F(BmsDualModeQueryTest, GetBundleInfosV9_AllDeviceMode_NonDualModeDevice_0300, Function | SmallTest | Level0)
{
    // SetUp leaves mode params invalid -> non-dual-mode device
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, true);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetBundleInfosV9(FLAG_ALL_DEVICE_MODE, bundleInfos, TEST_USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(bundleInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(CountBundleInfo(bundleInfos, BUNDLE_NAME, 0), 1);
}

// primary mode: current = primary (0) in bundleInfos_; other = clone (10000)
// in tempBundleInfos_
HWTEST_F(BmsDualModeQueryTest, GetBundleInfosV9_AllDeviceMode_Primary_0400, Function | SmallTest | Level0)
{
    EnablePrimaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, true);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetBundleInfosV9(FLAG_ALL_DEVICE_MODE, bundleInfos, TEST_USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(bundleInfos.size(), static_cast<size_t>(2));
    EXPECT_EQ(CountBundleInfo(bundleInfos, BUNDLE_NAME, 0), 1);
    EXPECT_EQ(CountBundleInfo(bundleInfos, BUNDLE_NAME, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX), 1);
}

// temp SHARED bundle is skipped, mirroring the current-mode loop
HWTEST_F(BmsDualModeQueryTest, GetBundleInfosV9_AllDeviceMode_TempSharedSkipped_0500, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, true);
    auto sharedInfo = MakeModeInstanceInfo(TEMP_ONLY_BUNDLE_NAME, TEST_USERID, false);
    sharedInfo.SetApplicationBundleType(BundleType::SHARED);
    dataMgr->tempBundleInfos_[TEMP_ONLY_BUNDLE_NAME] = sharedInfo;

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetBundleInfosV9(FLAG_ALL_DEVICE_MODE, bundleInfos, TEST_USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(bundleInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(CountBundleInfo(bundleInfos, BUNDLE_NAME, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX), 1);
}

// record-disabled temp variant is always skipped, mirroring the current-mode loop
HWTEST_F(BmsDualModeQueryTest, GetBundleInfosV9_AllDeviceMode_TempDisabled_0600, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, true);
    auto tempInfo = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);
    tempInfo.SetBundleStatus(InnerBundleInfo::BundleStatus::DISABLED);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = tempInfo;

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetBundleInfosV9(FLAG_ALL_DEVICE_MODE, bundleInfos, TEST_USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(bundleInfos.size(), static_cast<size_t>(1));

    bundleInfos.clear();
    int32_t flags = FLAG_ALL_DEVICE_MODE |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE);
    ret = dataMgr->GetBundleInfosV9(flags, bundleInfos, TEST_USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(bundleInfos.size(), static_cast<size_t>(1));
}

// application-disabled (user-level) temp variant: skipped by default,
// returned with WITH_DISABLE
HWTEST_F(BmsDualModeQueryTest, GetBundleInfosV9_AllDeviceMode_TempApplicationDisabled_0650,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, true);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false, false);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetBundleInfosV9(FLAG_ALL_DEVICE_MODE, bundleInfos, TEST_USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(bundleInfos.size(), static_cast<size_t>(1));

    bundleInfos.clear();
    int32_t flags = FLAG_ALL_DEVICE_MODE |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE);
    ret = dataMgr->GetBundleInfosV9(flags, bundleInfos, TEST_USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(bundleInfos.size(), static_cast<size_t>(2));
    EXPECT_EQ(CountBundleInfo(bundleInfos, BUNDLE_NAME, 0), 1);
}

// ALL_USERID path also appends the other-mode variants
HWTEST_F(BmsDualModeQueryTest, GetBundleInfosV9_AllDeviceMode_AllUserId_0700, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, true);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);
    dataMgr->tempBundleInfos_[TEMP_ONLY_BUNDLE_NAME] =
        MakeModeInstanceInfo(TEMP_ONLY_BUNDLE_NAME, TEST_USERID, false);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetBundleInfosV9(FLAG_ALL_DEVICE_MODE, bundleInfos, Constants::ALL_USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(bundleInfos.size(), static_cast<size_t>(3));
    EXPECT_EQ(CountBundleInfo(bundleInfos, BUNDLE_NAME, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX), 1);
    EXPECT_EQ(CountBundleInfo(bundleInfos, BUNDLE_NAME, 0), 1);
    EXPECT_EQ(CountBundleInfo(bundleInfos, TEMP_ONLY_BUNDLE_NAME, 0), 1);
}

// only other-mode apps exist: current map empty, temp map non-empty
HWTEST_F(BmsDualModeQueryTest, GetBundleInfosV9_AllDeviceMode_OnlyTempApps_0800, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->tempBundleInfos_[TEMP_ONLY_BUNDLE_NAME] =
        MakeModeInstanceInfo(TEMP_ONLY_BUNDLE_NAME, TEST_USERID, false);

    std::vector<BundleInfo> bundleInfos;
    // flag unset keeps the existing behavior: empty current map -> internal error
    auto ret = dataMgr->GetBundleInfosV9(0, bundleInfos, TEST_USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);

    // flag set returns the other-mode apps
    bundleInfos.clear();
    ret = dataMgr->GetBundleInfosV9(FLAG_ALL_DEVICE_MODE, bundleInfos, TEST_USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(bundleInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(CountBundleInfo(bundleInfos, TEMP_ONLY_BUNDLE_NAME, 0), 1);
}

// ====================== BundleDataMgr::GetAllBundleInfoInstances ======

// secondary mode + flag: current instance (clone, 10000) first, then the
// other-mode instance (primary, 0)
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_SecondaryBothModes_0100, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, true);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, FLAG_ALL_DEVICE_MODE, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleInfos.size(), static_cast<size_t>(2));
    // the current-mode instance is placed first
    EXPECT_EQ(bundleInfos[0].name, BUNDLE_NAME);
    EXPECT_EQ(bundleInfos[0].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_EQ(bundleInfos[1].name, BUNDLE_NAME);
    EXPECT_EQ(bundleInfos[1].appIndex, 0);
}

// flag unset: only the current-mode instance, the temp variant is ignored
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_FlagUnsetCurrentOnly_0200, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, true);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, 0, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfos[0].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

// non-dual-mode device: flag ignored, only the current-mode instance
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_NonDualModeDevice_0300, Function | SmallTest | Level0)
{
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, true);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, FLAG_ALL_DEVICE_MODE, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfos[0].appIndex, 0);
}

// app exists only in the other mode: flag set returns the temp instance
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_TempOnlyWithFlag_0400, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, FLAG_ALL_DEVICE_MODE, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfos[0].name, BUNDLE_NAME);
    EXPECT_EQ(bundleInfos[0].appIndex, 0);
}

// app exists only in the other mode: flag unset keeps the not-exist error
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_TempOnlyFlagUnset_0500, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, 0, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_TRUE(bundleInfos.empty());
}

// neither mode has the bundle
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_NotExist_0600, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[NORMAL_BUNDLE_NAME] = MakeModeInstanceInfo(NORMAL_BUNDLE_NAME, TEST_USERID, false);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, FLAG_ALL_DEVICE_MODE, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
    EXPECT_TRUE(bundleInfos.empty());
}

// empty bundle name
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_EmptyBundleName_0700, Function | SmallTest | Level0)
{
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances("", FLAG_ALL_DEVICE_MODE, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

// invalid user id
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_InvalidUserId_0800, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, FLAG_ALL_DEVICE_MODE,
        Constants::INVALID_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
    EXPECT_TRUE(bundleInfos.empty());
}

// record-disabled instance: never returned (ERR_OK + empty since the bundle exists)
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_DisabledInstance_0900, Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    auto info = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);
    info.SetBundleStatus(InnerBundleInfo::BundleStatus::DISABLED);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, FLAG_ALL_DEVICE_MODE, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(bundleInfos.empty());

    bundleInfos.clear();
    int32_t flags = FLAG_ALL_DEVICE_MODE |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE);
    ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, flags, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(bundleInfos.empty());
}

// application-disabled (user-level) instance: skipped by default, returned with WITH_DISABLE
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_ApplicationDisabledInstance_0950,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false, false);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, FLAG_ALL_DEVICE_MODE, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfos[0].appIndex, 0);

    bundleInfos.clear();
    int32_t flags = FLAG_ALL_DEVICE_MODE |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE);
    ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, flags, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(bundleInfos.size(), static_cast<size_t>(2));
}

// primary mode + flag: current instance (primary, 0) first, then the
// other-mode instance (clone, 10000)
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_PrimaryBothModes_1000, Function | SmallTest | Level0)
{
    EnablePrimaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, true);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, FLAG_ALL_DEVICE_MODE, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleInfos.size(), static_cast<size_t>(2));
    EXPECT_EQ(bundleInfos[0].appIndex, 0);
    EXPECT_EQ(bundleInfos[1].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
}

// ====================== GetAllBundleInfoInstances GET_BUNDLE_INFO_OF_ANY_USER ======

// request user not installed, record only installed by another user:
// skipped without ANY_USER, returned (first installed user) with ANY_USER
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_AnyUserFallback_1100,
    Function | SmallTest | Level0)
{
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, ANOTHER_USERID, false);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, 0, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(bundleInfos.empty());

    bundleInfos.clear();
    ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, FLAG_ANY_USER, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfos[0].name, BUNDLE_NAME);
}

// ANY_USER together with WITH_APPLICATION marks FLAG_OTHER_INSTALLED on the
// returned instance (request user not installed)
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_AnyUserOtherInstalled_1101,
    Function | SmallTest | Level0)
{
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, ANOTHER_USERID, false);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME,
        FLAG_ANY_USER | FLAG_WITH_APPLICATION, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleInfos.size(), static_cast<size_t>(1));
    EXPECT_NE(static_cast<uint32_t>(bundleInfos[0].applicationInfo.applicationFlags) &
        static_cast<uint32_t>(ApplicationInfoFlag::FLAG_OTHER_INSTALLED), 0);
}

// ANY_USER auto-sets WITH_DISABLE: an application-disabled instance installed
// by the request user is returned with ANY_USER, skipped without it
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_AnyUserAutoWithDisable_1200,
    Function | SmallTest | Level0)
{
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] =
        MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false, false);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, 0, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(bundleInfos.empty());

    bundleInfos.clear();
    ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, FLAG_ANY_USER, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleInfos.size(), static_cast<size_t>(1));
}

// temp-only record: PreProcessAnyUserFlag only checks bundleInfos_, the
// per-record fallback in AddBundleInfoInstanceIfEnabled covers the temp record
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_AnyUserTempOnly_1300,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, ANOTHER_USERID, false);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME,
        FLAG_ALL_DEVICE_MODE | FLAG_ANY_USER, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleInfos.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleInfos[0].name, BUNDLE_NAME);
    EXPECT_EQ(bundleInfos[0].appIndex, 0);
}

// record-disabled instance is never returned, even with ANY_USER
// (mirrors GetBundleInfoV9: IsDisabled is rejected regardless of flags)
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_AnyUserRecordDisabled_1400,
    Function | SmallTest | Level0)
{
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    auto info = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);
    info.SetBundleStatus(InnerBundleInfo::BundleStatus::DISABLED);
    dataMgr->bundleInfos_[BUNDLE_NAME] = info;

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME, FLAG_ANY_USER, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(bundleInfos.empty());
}

// both device modes with different installed users: current instance from the
// request user (no OTHER_INSTALLED), temp instance falls back to its first
// installed user (OTHER_INSTALLED marked with WITH_APPLICATION)
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_AnyUserBothModes_1500,
    Function | SmallTest | Level0)
{
    EnablePrimaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, ANOTHER_USERID, true);

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME,
        FLAG_ALL_DEVICE_MODE | FLAG_ANY_USER | FLAG_WITH_APPLICATION, TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleInfos.size(), static_cast<size_t>(2));
    // current-mode instance: installed by the request user, not marked
    EXPECT_EQ(bundleInfos[0].appIndex, 0);
    EXPECT_EQ(static_cast<uint32_t>(bundleInfos[0].applicationInfo.applicationFlags) &
        static_cast<uint32_t>(ApplicationInfoFlag::FLAG_OTHER_INSTALLED), 0);
    // other-mode instance: falls back to its first installed user, marked
    EXPECT_EQ(bundleInfos[1].appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_NE(static_cast<uint32_t>(bundleInfos[1].applicationInfo.applicationFlags) &
        static_cast<uint32_t>(ApplicationInfoFlag::FLAG_OTHER_INSTALLED), 0);
}

// both device modes + REQUESTED_PERMISSION: every returned instance must carry the
// requested-permission fields; the other-mode clone instance (appIndex 10000) resolves
// its token from the record itself, not cloneInfos (regression: states/details of the
// clone instance were empty before the fix)
HWTEST_F(BmsDualModeQueryTest, GetAllBundleInfoInstances_DualModeReqPermissions_1600,
    Function | SmallTest | Level0)
{
    EnablePrimaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    auto primaryInfo = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);
    auto cloneInfo = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, true);
    InnerModuleInfo moduleInfo;
    moduleInfo.modulePackage = "entry";
    moduleInfo.moduleName = "entry";
    moduleInfo.name = "entry";
    RequestPermission requestPermission;
    requestPermission.name = "ohos.permission.INTERNET";
    moduleInfo.bundlePermissions.AddPermission(requestPermission);
    primaryInfo.innerModuleInfos_.emplace("entry", moduleInfo);
    cloneInfo.innerModuleInfos_.emplace("entry", moduleInfo);
    dataMgr->bundleInfos_[BUNDLE_NAME] = primaryInfo;
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = cloneInfo;

    std::vector<BundleInfo> bundleInfos;
    auto ret = dataMgr->GetAllBundleInfoInstances(BUNDLE_NAME,
        FLAG_ALL_DEVICE_MODE |
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_REQUESTED_PERMISSION),
        TEST_USERID, bundleInfos);
    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(bundleInfos.size(), static_cast<size_t>(2));
    EXPECT_EQ(CountBundleInfo(bundleInfos, BUNDLE_NAME, 0), 1);
    EXPECT_EQ(CountBundleInfo(bundleInfos, BUNDLE_NAME, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX), 1);
    for (const auto &instance : bundleInfos) {
        ASSERT_EQ(instance.reqPermissions.size(), static_cast<size_t>(1));
        EXPECT_EQ(instance.reqPermissions[0], "ohos.permission.INTERNET");
        EXPECT_EQ(instance.reqPermissionStates.size(), instance.reqPermissions.size());
        EXPECT_FALSE(instance.reqPermissionDetails.empty());
    }
}

// ====================== BundleDataMgr::GetRecoverablePreInstallBundleInfos dual-mode ======================
// Recovery only targets apps visible in the current mode. The preinstall fan-out of a
// different-package app persists two records (primary under the original key, clone under the
// clone-prefixed key, both carrying the original bundle name in the value), which the legacy
// loop consulted both by the same name — producing cross-mode false positives and duplicates.

namespace {
// In-memory stand-in for PreInstallDataStorageRdb so GetAllPreInstallBundleInfos is
// deterministic without touching the real RDB. Seed via preInstallRecords_ (key = storage key).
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

// Count how many recoverable entries reference the given bundle name.
static size_t CountRecoverableEntries(const std::vector<PreInstallBundleInfo> &infos,
    const std::string &bundleName)
{
    size_t count = 0;
    for (const auto &info : infos) {
        if (info.GetBundleName() == bundleName) {
            ++count;
        }
    }
    return count;
}

// Seed one different-package app's fan-out records the way the preinstall fan-out persists
// them: primary record under the original key, clone record under the clone-prefixed key,
// both records carrying the original bundle name in the value field.
static std::shared_ptr<MockPreInstallDataStorage> SeedDiffPackageRecords(
    const std::shared_ptr<BundleDataMgr> &dataMgr)
{
    auto storage = std::make_shared<MockPreInstallDataStorage>();
    PreInstallBundleInfo primary;
    primary.SetBundleName(BUNDLE_NAME);
    primary.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    storage->preInstallRecords_[BUNDLE_NAME] = primary;
    PreInstallBundleInfo clone = primary;
    clone.SetIsDualModeCloneApp(true);
    storage->preInstallRecords_[PREFIXED_NAME] = clone;
    dataMgr->preInstallDataStorage_ = storage;
    return storage;
}

// Seed one single record (key = bundleName) with the given policy.
static std::shared_ptr<MockPreInstallDataStorage> SeedSingleRecord(
    const std::shared_ptr<BundleDataMgr> &dataMgr, const std::string &bundleName,
    DeviceModeDistributionPolicy policy)
{
    auto storage = std::make_shared<MockPreInstallDataStorage>();
    PreInstallBundleInfo record;
    record.SetBundleName(bundleName);
    record.SetDeviceModeDistributionPolicy(policy);
    storage->preInstallRecords_[bundleName] = record;
    dataMgr->preInstallDataStorage_ = storage;
    return storage;
}
}  // namespace

// Secondary mode: only the clone record is visible; with the app not installed the list keeps
// exactly one entry for it (the legacy loop returned both records -> duplicate entries).
HWTEST_F(BmsDualModeQueryTest, GetRecoverablePreInstallBundleInfos_DualMode_0100,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    SeedDiffPackageRecords(dataMgr);
    // neither variant installed
    auto infos = dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID);
    EXPECT_EQ(CountRecoverableEntries(infos, BUNDLE_NAME), static_cast<size_t>(1));
}

// Primary mode: only the primary record is visible; same deduplication from the other side.
HWTEST_F(BmsDualModeQueryTest, GetRecoverablePreInstallBundleInfos_DualMode_0200,
    Function | SmallTest | Level0)
{
    EnablePrimaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    SeedDiffPackageRecords(dataMgr);
    auto infos = dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID);
    EXPECT_EQ(CountRecoverableEntries(infos, BUNDLE_NAME), static_cast<size_t>(1));
}

// MAIN_ONLY: recoverable in its own (primary) mode; not recoverable in secondary mode. In
// secondary mode the mode filter (IsPreInstallRecordVisibleInMode) skips the record
// before the installed-state check, so the result does not depend on tempBundleInfos_ (the
// hidden-state branch itself is covered by _0500 below). No persisted policy set is seeded
// here, so the filter applies the mode-based defaults; the policy-set-driven behavior
// (in-set visible in BOTH modes) is covered by GetRecoverablePreInstallBundleInfos_PolicySet_*.
HWTEST_F(BmsDualModeQueryTest, GetRecoverablePreInstallBundleInfos_DualMode_0300,
    Function | SmallTest | Level0)
{
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    SeedSingleRecord(dataMgr, BUNDLE_NAME, DeviceModeDistributionPolicy::MAIN_ONLY);
    EnablePrimaryMode();
    // not installed at all: recoverable in primary mode
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(1));
    // secondary mode: MAIN_ONLY is not visible in the current mode (mode filter short-circuits
    // before the tempBundleInfos_ hidden check), not recoverable
    EnableSecondaryMode();
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(0));
}

// SUB_ONLY: visible (and recoverable) in secondary mode only.
HWTEST_F(BmsDualModeQueryTest, GetRecoverablePreInstallBundleInfos_DualMode_0400,
    Function | SmallTest | Level0)
{
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    SeedSingleRecord(dataMgr, BUNDLE_NAME, DeviceModeDistributionPolicy::SUB_ONLY);
    EnablePrimaryMode();
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(0));
    EnableSecondaryMode();
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(1));
}

// Same-package filterable app (policy 3/5/7) hidden by the policy set: statically visible in
// both modes (passes the mode filter), but the policy-set classification moved the installed
// record to tempBundleInfos_ -> installed yet hidden -> not visible, not recoverable (legacy
// loop reported it; a recover would reinstall it into bundleInfos_ and bypass the hiding).
HWTEST_F(BmsDualModeQueryTest, GetRecoverablePreInstallBundleInfos_DualMode_0500,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    SeedSingleRecord(dataMgr, BUNDLE_NAME, DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(0));
}

// Same policy as _0500 but genuinely uninstalled (neither map): still recoverable. The pair
// guards both bundleInfos_-miss meanings — the only variable is tempBundleInfos_ membership.
HWTEST_F(BmsDualModeQueryTest, GetRecoverablePreInstallBundleInfos_DualMode_0600,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    SeedSingleRecord(dataMgr, BUNDLE_NAME, DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(1));
}

// Variant record must not consult tempBundleInfos_: in secondary mode the temp entry under the
// same name is the primary (other-mode) package; the secondary variant stays recoverable.
HWTEST_F(BmsDualModeQueryTest, GetRecoverablePreInstallBundleInfos_DualMode_0700,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    SeedDiffPackageRecords(dataMgr);
    // primary variant installed (hidden) with the user; secondary variant not installed
    dataMgr->tempBundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, false);
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(1));
}

// Secondary mode, clone variant installed with the request user: not recoverable.
HWTEST_F(BmsDualModeQueryTest, GetRecoverablePreInstallBundleInfos_DualMode_0800,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    SeedDiffPackageRecords(dataMgr);
    dataMgr->bundleInfos_[BUNDLE_NAME] = MakeModeInstanceInfo(BUNDLE_NAME, TEST_USERID, true);
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(0));
}

// Secondary mode, clone variant present but without any user: recoverable via the existing
// multi-user predicate, exactly one entry (dedup).
HWTEST_F(BmsDualModeQueryTest, GetRecoverablePreInstallBundleInfos_DualMode_0900,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    SeedDiffPackageRecords(dataMgr);
    InnerBundleInfo cloneVariant;
    cloneVariant.SetDualModeCloneApp(true);
    dataMgr->bundleInfos_[BUNDLE_NAME] = cloneVariant;
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(1));
}

// Force-uninstall marker is per record: in secondary mode the clone record's marker governs
// (the primary record is invisible and must not surface as recoverable).
HWTEST_F(BmsDualModeQueryTest, GetRecoverablePreInstallBundleInfos_DualMode_1000,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    auto storage = SeedDiffPackageRecords(dataMgr);
    storage->preInstallRecords_[PREFIXED_NAME].AddForceUnisntalledUser(TEST_USERID);
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(0));
}

// Non-dual-mode device: legacy behavior unchanged (both records are considered).
HWTEST_F(BmsDualModeQueryTest, GetRecoverablePreInstallBundleInfos_NonDualMode_1100,
    Function | SmallTest | Level0)
{
    SetDualModeCache(ServiceConstants::DUAL_MODE_VALUE_INVALID, ServiceConstants::DUAL_MODE_VALUE_INVALID);
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    SeedDiffPackageRecords(dataMgr);
    auto infos = dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID);
    EXPECT_EQ(CountRecoverableEntries(infos, BUNDLE_NAME), static_cast<size_t>(2));
}

// Dual-mode policy-set fixture: swaps the service's BmsParam for an in-memory instance so the
// policy-set cases seed the persisted policy CSV deterministically (SavePolicies writes the
// key; SetUp deletes it first, TearDown restores the original value or deletes it again) and
// never leak state into other cases. Self-contained by design: the recovery-adaptation change
// must compile on the dual-mode recovery feature line, which does not necessarily carry the
// uninstall-keep-data test fixture — so this class only relies on the BmsDualModeQueryTest
// base, the BmsParam API and the test-injection system parameters.
class BmsDualModePolicySetQueryTest : public BmsDualModeQueryTest {
public:
    void SetUp() override
    {
        oldTestMode_ = OHOS::system::GetParameter(TEST_DUAL_MODE_PARAM, "false");
        oldCurrentMode_ = OHOS::system::GetParameter(TEST_ISPCMODE_PARAM, "-1");
        oldMainMode_ = OHOS::system::GetParameter(TEST_MAINMODE_PARAM, "-1");
        BmsDualModeQueryTest::SetUp();
        auto service = DelayedSingleton<BundleMgrService>::GetInstance();
        oldBmsParam_ = service->bmsParam_;
        bmsParam_ = std::make_shared<BmsParam>();
        ASSERT_NE(bmsParam_, nullptr);
        hadPolicies_ = bmsParam_->GetBmsParam(
            ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY, oldPolicies_);
        EXPECT_TRUE(bmsParam_->DeleteBmsParam(
            ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY));
        service->bmsParam_ = bmsParam_;
    }

    void TearDown() override
    {
        if (bmsParam_ != nullptr) {
            if (hadPolicies_) {
                EXPECT_TRUE(bmsParam_->SaveBmsParam(
                    ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY, oldPolicies_));
            } else {
                EXPECT_TRUE(bmsParam_->DeleteBmsParam(
                    ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY));
            }
        }
        DelayedSingleton<BundleMgrService>::GetInstance()->bmsParam_ = oldBmsParam_;
        EXPECT_TRUE(OHOS::system::SetParameter(TEST_DUAL_MODE_PARAM, oldTestMode_));
        EXPECT_TRUE(OHOS::system::SetParameter(TEST_ISPCMODE_PARAM, oldCurrentMode_));
        EXPECT_TRUE(OHOS::system::SetParameter(TEST_MAINMODE_PARAM, oldMainMode_));
    }

    void SavePolicies(const std::string &policies)
    {
        EXPECT_TRUE(bmsParam_->SaveBmsParam(
            ServiceConstants::DUAL_MODE_DEVICE_MODE_DISTRIBUTION_POLICIES_KEY, policies));
    }

protected:
    std::shared_ptr<BmsParam> bmsParam_;
    std::shared_ptr<BmsParam> oldBmsParam_;
    bool hadPolicies_ = false;
    std::string oldPolicies_;
    std::string oldTestMode_;
    std::string oldCurrentMode_;
    std::string oldMainMode_;
};

// ====================== GetRecoverablePreInstallBundleInfos dual-mode policy set ======================
// The recovery visibility follows the persisted policy set (the same source the installed-app
// classification ClassifyDualModeAppsByPolicyNoLock consults), not the static mode defaults:
// in-set filterable policies are visible in BOTH modes, out-of-set ones in neither. The cases
// run under BmsDualModePolicySetQueryTest (above) for deterministic policy-set seeding.

// MAIN_ONLY uninstalled, policy set contains MAIN_ONLY: recoverable in secondary mode (the
// user uninstalled it there — the recovery entry must exist there too) and in primary mode.
HWTEST_F(BmsDualModePolicySetQueryTest, GetRecoverablePreInstallBundleInfos_PolicySet_1200,
    Function | SmallTest | Level0)
{
    SavePolicies("1,4,6,8");
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    SeedSingleRecord(dataMgr, BUNDLE_NAME, DeviceModeDistributionPolicy::MAIN_ONLY);
    EnableSecondaryMode();
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(1));
    EnablePrimaryMode();
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(1));
}

// MAIN_ONLY uninstalled, valid policy set WITHOUT MAIN_ONLY: hidden in the current mode, so
// not recoverable in either mode (recovering it would reinstall an app the mode hides).
HWTEST_F(BmsDualModePolicySetQueryTest, GetRecoverablePreInstallBundleInfos_PolicySet_1300,
    Function | SmallTest | Level0)
{
    SavePolicies("4,6,8");
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    SeedSingleRecord(dataMgr, BUNDLE_NAME, DeviceModeDistributionPolicy::MAIN_ONLY);
    EnablePrimaryMode();
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(0));
    EnableSecondaryMode();
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(0));
}

// SUB_ONLY uninstalled, policy set contains SUB_ONLY: recoverable in primary mode (the
// mirrored case of _1200) and in secondary mode.
HWTEST_F(BmsDualModePolicySetQueryTest, GetRecoverablePreInstallBundleInfos_PolicySet_1400,
    Function | SmallTest | Level0)
{
    SavePolicies("2,4,6,8");
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    SeedSingleRecord(dataMgr, BUNDLE_NAME, DeviceModeDistributionPolicy::SUB_ONLY);
    EnablePrimaryMode();
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(1));
    EnableSecondaryMode();
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(1));
}

// Identical-package filterable policy (UNIVERSAL_IDENTICAL_PACKAGE) uninstalled: out-of-set ->
// not recoverable; in-set -> recoverable. Recovery visibility tracks the set on both sides.
HWTEST_F(BmsDualModePolicySetQueryTest, GetRecoverablePreInstallBundleInfos_PolicySet_1500,
    Function | SmallTest | Level0)
{
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    SeedSingleRecord(dataMgr, BUNDLE_NAME, DeviceModeDistributionPolicy::UNIVERSAL_IDENTICAL_PACKAGE);
    SavePolicies("4,6,8");
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(0));
    SavePolicies("3,4,6,8");
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(1));
}

// Invalid persisted policy set (value out of the enum range): falls back to the mode-based
// defaults — MAIN_ONLY not recoverable in secondary mode, SUB_ONLY recoverable there.
HWTEST_F(BmsDualModePolicySetQueryTest, GetRecoverablePreInstallBundleInfos_PolicySet_1600,
    Function | SmallTest | Level0)
{
    const std::string subOnlyName = "com.example.policyset.subonly";
    SavePolicies("9");
    EnableSecondaryMode();
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    auto storage = SeedSingleRecord(dataMgr, BUNDLE_NAME, DeviceModeDistributionPolicy::MAIN_ONLY);
    PreInstallBundleInfo subOnly;
    subOnly.SetBundleName(subOnlyName);
    subOnly.SetDeviceModeDistributionPolicy(DeviceModeDistributionPolicy::SUB_ONLY);
    storage->preInstallRecords_[subOnlyName] = subOnly;
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(0));
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        subOnlyName), static_cast<size_t>(1));
}

// UNSPECIFIED uninstalled with a valid policy set that excludes UNSPECIFIED itself: the record
// stays visible (hence recoverable) in both modes. The policy-set membership check must never
// apply to UNSPECIFIED records — the query-side contract keeps them always visible
// (ClassifyDualModeAppsByPolicyNoLock). Pins the UNSPECIFIED early-return branch in
// IsPreInstallRecordVisibleInMode against reordering regressions: moving the policy-set check
// before the early return would hide this record under "4,6,8" and fail both assertions.
HWTEST_F(BmsDualModePolicySetQueryTest, GetRecoverablePreInstallBundleInfos_PolicySet_1700,
    Function | SmallTest | Level0)
{
    SavePolicies("4,6,8");
    auto dataMgr = InstallTestDataMgr(TEST_USERID);
    SeedSingleRecord(dataMgr, BUNDLE_NAME, DeviceModeDistributionPolicy::UNSPECIFIED);
    EnableSecondaryMode();
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(1));
    EnablePrimaryMode();
    EXPECT_EQ(CountRecoverableEntries(dataMgr->GetRecoverablePreInstallBundleInfos(TEST_USERID),
        BUNDLE_NAME), static_cast<size_t>(1));
}
} // OHOS
