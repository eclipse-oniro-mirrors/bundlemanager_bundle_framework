/*
 * Copyright (c) 2021-2026 Huawei Device Co., Ltd.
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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_DATA_MGR_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_DATA_MGR_H

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <shared_mutex>
#include <string>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

#include "bundle_dir.h"
#include "want.h"

#include "ability_info.h"
#include "alternate_icon_info.h"
#include "aot/aot_args.h"
#include "application_info.h"
#include "app_install_extended_info.h"
#include "app_provision_info.h"
#ifdef ABILITY_RUNTIME_ENABLE
#include "app_mgr_interface.h"
#include "running_process_info.h"
#endif
#include "bundle_data_storage_interface.h"
#include "user_record_key_helper.h"
#include "bundle_event_callback_interface.h"
#include "bundle_option.h"
#include "bundle_promise.h"
#include "bundle_sandbox_app_helper.h"
#include "bundle_state_storage.h"
#include "bundle_status_callback_interface.h"
#include "bundle_storage_stats.h"
#include "common_event_data.h"
#include "dynamic_icon_info.h"
#include "ffrt.h"
#include "first_install_data_mgr_storage_rdb.h"
#include "inner_bundle_clone_info.h"
#include "inner_bundle_info.h"
#include "inner_bundle_user_info.h"
#include "bundle_skill/skill_info.h"
#include "ipc/create_dir_param.h"
#include "launch_service.h"
#include "uninstall_data_mgr_storage_rdb.h"
#include "module_info.h"
#include "module_test_runner.h"
#include "preinstall_data_storage_interface.h"
#include "router_data_storage_interface.h"
#include "shortcut_data_storage_interface.h"
#include "shortcut_enabled_data_storage_rdb.h"
#include "shortcut_visible_data_storage_rdb.h"
#ifdef GLOBAL_RESMGR_ENABLE
#include "resource_manager.h"
#endif
#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
#include "element.h"
#endif
#include "ohos_account_kits.h"

namespace OHOS {
namespace AppExecFwk {
struct NotifyBundleEvents;
enum class InstallState {
    INSTALL_START = 1,
    INSTALL_SUCCESS,
    INSTALL_FAIL,
    UNINSTALL_START,
    UNINSTALL_SUCCESS,
    UNINSTALL_FAIL,
    UPDATING_START,
    UPDATING_SUCCESS,
    UPDATING_FAIL,
    ROLL_BACK,
    USER_CHANGE,
};

// Recovery entry for access token database lost: one per (bundleName, userId, appIndex)
// that holds a persisted accessTokenIdEx. tempBundleInfos_ (dual-mode) is out of scope.
struct AccessTokenRestoreInfo {
    std::string bundleName;
    int32_t userId = Constants::INVALID_USERID;
    int32_t appIndex = 0;
    uint64_t accessTokenIdEx = 0;
};

// Minimal info for print service dir check: one per (bundleName, userId, appIndex)
// of driver applications and their clones. Extracted under bundleInfoMutex_ so the
// OTA scan path does not copy the whole InnerBundleInfo map.
struct PrintServiceDirInfo {
    std::string bundleName;
    int32_t userId = Constants::INVALID_USERID;
    int32_t appIndex = Constants::INITIAL_APP_INDEX;
    int32_t uid = Constants::INVALID_UID;
};

class BundleDataMgr {
public:
    using Want = OHOS::AAFwk::Want;

    // init state transfer map data.
    BundleDataMgr();
    virtual ~BundleDataMgr();

    /**
     * @brief Boot query persistent storage.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool LoadDataFromPersistentStorage();

    /**
     * @brief Split a freshly loaded DB map into the shared layer (bundleInfos_) and the
     *        per-user isolate layer (userBundleInfos_) by key form: user-record keys
     *        (u<userId>+<bundleName>) route to the isolate layer, everything else keeps
     *        the historical shared-layer placement under its raw key. Per routed record
     *        it also registers the install state under the raw DB key (record identity,
     *        R9) and feeds the app-service HSP name set (bare bundleName for isolate
     *        records — the set is consumed and erased by bare name).
     *        A user-record key that hits the shape check but fails the strict parse is
     *        skipped with a warning: not routed into any layer, not registered in
     *        installStates_, never deleted (the DB row stays; the storage-layer
     *        self-heal is exempted from user-record keys). A record whose
     *        recordUserId diverges from its key resolves in favor of the key (R4).
     * Note: This function does not lock bundleInfoMutex_, caller must hold the lock.
     */
    void SplitLoadedDataNoLock(std::map<std::string, InnerBundleInfo> &loadedData);

    bool IsBopdModeEnabled();

    // Cleanup-mode predicate (ohos.boot.cleanup.mode == "true"). When set by the SA clean framework, OnBmsStarting
    // uses this to skip the install/rebuild paths (see BMSEventHandler::OnBmsStarting).
    bool IsCleanupModeEnabled();

    /**
     * @brief Classify dual-mode apps into queryable and non-queryable based on current mode.
     * This function should be called after RestoreUidAndGid() to ensure proper classification.
     * Note: This function does not lock bundleInfoMutex_, caller must hold the lock.
     */
    void ClassifyDualModeAppsNoLock();

    /**
     * @brief Seed the default device-mode distribution policies on a dual-mode device when
     * DualModeDeviceModeDistributionPolicies was never persisted. Reads the system parameter
     * const.bms.devicemodedistributionpolicy ("pcmode:<policy csv>;padmode:<policy csv>;"),
     * picks the policy CSV of the current system mode (DualModeHelper::GetSysMode: 0=tablet
     * -> padmode, 1=2in1 -> pcmode; an unclear mode skips the seeding with a log) and
     * persists it. An existing persisted value is never overwritten; a missing parameter,
     * an unparseable format, an unclear mode or an invalid policy CSV only logs and leaves
     * the key absent, so the boot classification falls back to the mode-based logic and a
     * later explicit switch works as usual. Called at the START of
     * LoadDataFromPersistentStorage, before its empty-storage early return, so the default
     * is seeded from the FIRST boot on (a fresh device has an empty DB and never reaches
     * the boot classification); on later boots the dual-mode classification in the same
     * call applies the value. The dual-mode device gate lives in the caller, mirroring the
     * sibling classification bodies.
     * Note: This function does not lock bundleInfoMutex_, caller must hold the lock.
     */
    void InitDualModeDefaultPoliciesNoLock();

    /**
     * @brief Policy-driven part of dual-mode classification (requirement 2, ADR-7). Reads the
     * persisted DualModeDeviceModeDistributionPolicies; if present and valid, hides
     * filterable-policy (1/2/3/5/7) apps whose policy is NOT in the set. UNSPECIFIED (0) stays
     * visible; different-package policies (4/6/8) are NOT touched (handled by mode-based
     * classification). On absent/invalid value returns false so the caller falls back to
     * requirement-1 logic.
     * Note: This function does not lock bundleInfoMutex_, caller must hold the lock.
     * @return true if a valid policy set was read and applied, false otherwise.
     */
    bool ClassifyDualModeAppsByPolicyNoLock();

    /**
     * @brief Mode-based part of dual-mode classification (requirement 1 fallback, shared since
     * change r16). Places MAIN_ONLY/SUB_ONLY single-mode apps by the given mode: MAIN_ONLY
     * visible in main mode, SUB_ONLY visible in secondary mode; the mismatched side moves to
     * tempBundleInfos_. Symmetric hide/show passes converge from any starting state. Called
     * whenever the persisted DualModeDeviceModeDistributionPolicies is absent or fails to
     * parse: at boot classification (fallback after ClassifyDualModeAppsByPolicyNoLock
     * returns false) and at switch rollback (SaveBmsParam failed with no valid baseline —
     * single-mode apps return to the initialization-time placement; different-package and
     * filterable entries are not touched and converge on the next successful switch/reboot).
     * Note: This function does not lock bundleInfoMutex_, caller must hold the lock.
     * @param isSecondaryMode current live mode, read once by the caller.
     */
    void ClassifyDualModeAppsByDeviceModeNoLock(bool isSecondaryMode);

    /**
     * @brief Switch application visibility by device mode distribution policies (dual-mode
     * requirement 2). Validates the set, migrates apps between bundleInfos_ (queryable) and
     * tempBundleInfos_ (hidden) per policy set, then persists the set to bms_param; if the
     * persist fails, the migration is re-run with the previously persisted set (rollback
     * baseline), restoring the pre-switch memory state. A switch whose set equals the
     * persisted value is a no-op: ERR_OK is returned without migration or persist. Mutually
     * exclusive with queued
     * install/update/uninstall tasks via dualModeSwitchMutex_: the switch takes the exclusive
     * lock with try_to_lock and fails fast with ERR_APPEXECFWK_DUAL_MODE_SWITCH_BUSY when any
     * task is running (or another switch is in flight); bundle operations try the shared lock
     * (TryLockForBundleOperation) and fail fast with the same error while a switch is in
     * flight (change r13: both sides fast-fail, first holder proceeds). Lock order:
     * dualModeSwitchMutex_ -> bundleInfoMutex_ -> stateMutex_.
     * @param policies set of DeviceModeDistributionPolicy values (0~8). MUST be non-empty, all
     *        values in range, and contain all different-package policies (4/6/8).
     * @return ERR_OK / ERR_APPEXECFWK_DUAL_MODE_DEVICE_NOT_SUPPORTED (non-dual-mode device) /
     *         ERR_APPEXECFWK_DUAL_MODE_SWITCH_BUSY (an install/update/uninstall task or another
     *         switch is running; no state is touched) / ERR_APPEXECFWK_DUAL_MODE_PERSIST_FAILED
     *         (memory is rolled back to the pre-switch state when a valid baseline exists;
     *         without one — first switch, or corrupted baseline — single-mode apps fall back
     *         to the mode-based placement and the other entries keep the switched placement
     *         until the next successful switch or reboot) /
     *         ERR_APPEXECFWK_DUAL_MODE_POLICY_INVALID (unified dual-mode parameter error, same
     *         code as the proxy-side size pre-check).
     */
    ErrCode FilterBundleListByDeviceModeDistributionPolicies(
        const std::set<DeviceModeDistributionPolicy> &policies);

    /**
     * @brief Try to acquire the shared side of the dual-mode switch mutex for a bundle
     * operation (install/update/uninstall task body or direct synchronous entry). Uses
     * try_lock_shared: while a mode switch holds the exclusive side the acquisition fails
     * immediately — the caller must fail fast with ERR_APPEXECFWK_DUAL_MODE_SWITCH_BUSY
     * (change r13: operations no longer wait for an in-flight switch; shared holders keep
     * running concurrently with each other, install parallelism is kept). Multiple
     * operations may hold the shared side concurrently. The returned guard must be kept
     * alive for the whole operation body. Lock order: dualModeSwitchMutex_ ->
     * bundleInfoMutex_ -> stateMutex_ (never acquire in reverse).
     * @return RAII shared guard, or nullptr when a switch is in flight (caller fails fast;
     *         the degraded non-dual-mode / missing-data-manager cases are resolved by the
     *         caller BEFORE calling this, so nullptr only means "switch in flight").
     */
    std::unique_ptr<std::shared_lock<std::shared_mutex>> TryLockForBundleOperation();

    /**
     * @brief Lock-free body of FilterBundleListByDeviceModeDistributionPolicies: migrate apps
     * between bundleInfos_ (queryable) and tempBundleInfos_ (hidden) per policy set, WITHOUT
     * sensing primary/secondary mode (the caller flips the device mode and triggers one switch
     * per flip). UNSPECIFIED never migrates; filterable policies (1/2/3/5/7) follow set
     * membership (in the set -> bundleInfos_, else -> tempBundleInfos_, idempotent per set);
     * different-package policies (4/6/8) rotate once per call regardless of side — a same-name
     * pair swaps, a single variant on either side crosses over. Every bundle name moves at
     * most once per call.
     * Note: This function does not lock bundleInfoMutex_, caller must hold the lock.
     * @param policySet validated set of DeviceModeDistributionPolicy values (contains 4/6/8).
     */
    void FilterBundleListByDeviceModeDistributionPoliciesNoLock(
        const std::set<DeviceModeDistributionPolicy> &policySet);

    /**
     * @brief Update internal state for whole bundle.
     *        Dual-mode: the caller passes the effective bundle name (prefixed for clone apps,
     *        original name otherwise); it is used directly as the installStates_ key.
     * @param bundleName Indicates the effective bundle name (prefixed for clone apps).
     * @param state Indicates the install state to be set.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool UpdateBundleInstallState(const std::string &bundleName,
        const InstallState state, const bool isKeepData = false);
    /**
     * @brief Add new InnerBundleInfo.
     * @param bundleName Indicates the bundle name.
     * @param info Indicates the InnerBundleInfo object to be save.
     * @param checkStatus Indicates whether the install state is checked before saving.
     * @param toTempBundle Indicates whether to save into tempBundleInfos_ (dual-mode
     *        cross-mode install); it never combines with a valid recordUserId - the R6
     *        disjoint-features rule (user-isolate installs are not supported on
     *        dual-mode devices) rejects the combination.
     * @param recordUserId Indicates the owner user of a user-isolate record: the record is
     *        written into the per-user layer (userBundleInfos_), pinned with this identity
     *        and registered in installStates_ under its user-record key. Also enables the
     *        device-wide same-name mutex (a shared target is refused when any user already
     *        holds an isolated record of the same name, and vice versa).
     *        A shared target normalizes a residual identity on the info to invalid so
     *        the storage key stays self-describing.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool AddInnerBundleInfo(const std::string &bundleName, InnerBundleInfo &info, bool checkStatus = true,
        bool toTempBundle = false, int32_t recordUserId = Constants::INVALID_USERID);
    /**
     * @brief Add new module info to an exist InnerBundleInfo.
     * @param bundleName Indicates the bundle name.
     * @param newInfo Indicates the new InnerBundleInfo object.
     * @param oldInfo Indicates the old InnerBundleInfo object.
     * @param recordUserId Indicates the owner user of a user-isolate record; the module is
     *        added to the per-user layer (userBundleInfos_) instead of the shared layer.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool AddNewModuleInfo(const std::string &bundleName, const InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo,
        int32_t recordUserId = Constants::INVALID_USERID);
    bool AddNewModuleInfo(const InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo);

    /**
     * @brief Remove module info from an exist InnerBundleInfo.
     * @param bundleName Indicates the bundle name.
     * @param modulePackage Indicates the module Package.
     * @param oldInfo Indicates the old InnerBundleInfo object.
     * @param needSaveStorage Indicates whether to persist the updated record.
     * @param recordUserId Indicates the owner user of a user-isolate record; the module is
     *        removed from the per-user layer (userBundleInfos_) instead of the shared layer.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool RemoveModuleInfo(const std::string &bundleName, const std::string &modulePackage, InnerBundleInfo &oldInfo,
        bool needSaveStorage = true, int32_t recordUserId = Constants::INVALID_USERID);

    bool RemoveHspModuleByVersionCode(int32_t versionCode, InnerBundleInfo &info);
    /**
     * @brief Update module info of an exist module.
     * @param bundleName Indicates the bundle name.
     * @param newInfo Indicates the new InnerBundleInfo object.
     * @param oldInfo Indicates the old InnerBundleInfo object.
     * @param recordUserId Indicates the owner user of a user-isolate record; the update is
     *        applied to the per-user layer (userBundleInfos_) instead of the shared layer.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool UpdateInnerBundleInfo(const std::string &bundleName, InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo,
        int32_t recordUserId = Constants::INVALID_USERID);
    bool UpdateInnerBundleInfo(InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo);
    void UpdateBaseBundleInfoIntoOld(const InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo);
    /**
     * @brief Update an existing InnerBundleInfo in its owning layer.
     * @param innerBundleInfo Indicates the staged InnerBundleInfo to write back.
     * @param needSaveStorage Indicates whether the update is persisted to storage.
     * @param toTempBundle Indicates whether the target record lives in tempBundleInfos_
     *        (dual-mode cross-mode install); it never combines with a valid recordUserId -
     *        the R6 disjoint-features rule (user-isolate installs are not supported on
     *        dual-mode devices) rejects the combination.
     * @param recordUserId Indicates the owner user of a user-isolate record: the update
     *        is applied to the per-user layer (userBundleInfos_) instead of the shared
     *        layer, pinning this identity before persisting. A shared target normalizes
     *        a residual identity on the info to invalid so the storage key stays
     *        self-describing.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool UpdateInnerBundleInfo(InnerBundleInfo &innerBundleInfo, bool needSaveStorage = true,
        bool toTempBundle = false, int32_t recordUserId = Constants::INVALID_USERID);
    // Update ONLY the device mode distribution policy and persist. No ODID side-effect
    // (unlike UpdateInnerBundleInfo), which is why OTA policy refresh uses it.
    bool UpdateAppCategoryAndPersist(const std::string &bundleName,
        DeviceModeDistributionPolicy deviceModeDistributionPolicy);
    bool UpdatePartialInnerBundleInfo(const InnerBundleInfo &info);
    /**
     * @brief Generate UID and GID for a bundle.
     * @param innerBundleUserInfo Indicates the InnerBundleUserInfo object.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    ErrCode GenerateUidAndGid(InnerBundleUserInfo &innerBundleUserInfo);
    ErrCode UpdateBundleUid(const std::string &bundleName, int32_t userId,
        int32_t appIndex, int32_t oldUid, int32_t newUid, bool isDualModeClone = false);
    ErrCode UpdateSandboxBundleUid(const std::string &bundleName, int32_t userId,
        int32_t appIndex, int32_t oldUid, int32_t newUid);
    void UpdateBundleIdMapForUid(int32_t oldBundleId, int32_t newBundleId,
        const std::string &effectiveName, bool &needRemoveOld, bool &needSaveBundleId);
    void UpdateFsConfigForUid(const std::string &effectiveName, int32_t newBundleId,
        bool needRemoveOld, bool needSaveBundleId);
    /**
     * @brief Recycle uid and gid .
     * @param info Indicates the InnerBundleInfo object.
     */
    void RecycleUidAndGid(const InnerBundleInfo &info);
    /**
     * @brief Query the AbilityInfo by the given Want.
     * @param want Indicates the information of the ability.
     * @param flags Indicates the information contained in the AbilityInfo object to be returned.
     * @param userId Indicates the user ID.
     * @param abilityInfo Indicates the obtained AbilityInfo object.
     * @return Returns true if the AbilityInfo is successfully obtained; returns false otherwise.
     */
    bool QueryAbilityInfo(const Want &want, int32_t flags, int32_t userId, AbilityInfo &abilityInfo,
        int32_t appIndex = 0) const;
    /**
     * @brief Query a AbilityInfo of list by the given Want.
     * @param want Indicates the information of the ability.
     * @param flags Indicates the information contained in the AbilityInfo object to be returned.
     * @param userId Indicates the user ID.
     * @param abilityInfos Indicates the obtained AbilityInfo of list.
     * @return Returns true if the AbilityInfo is successfully obtained; returns false otherwise.
     */
    bool QueryAbilityInfos(
        const Want &want, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos) const;
    /**
     * @brief Query a AbilityInfo of list by the given Want.
     * @param want Indicates the information of the ability.
     * @param flags Indicates the information contained in the AbilityInfo object to be returned.
     * @param userId Indicates the user ID.
     * @param abilityInfos Indicates the obtained AbilityInfo of list.
     * @return Returns ERR_OK if the AbilityInfo is successfully obtained; returns errCode otherwise.
     */
    ErrCode QueryAbilityInfosV9(
        const Want &want, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos) const;
    /**
     * @brief Query a AbilityInfo of list by the given Want.
     * @param want Indicates the information of the ability.
     * @param flags Indicates the information contained in the AbilityInfo object to be returned.
     * @param userId Indicates the user ID.
     * @param abilityInfos Indicates the obtained AbilityInfo of list.
     * @return Returns ERR_OK if the AbilityInfo is successfully obtained; returns errCode otherwise.
     */
    ErrCode BatchQueryAbilityInfos(
        const std::vector<Want> &wants, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos) const;
    /**
     * @brief Query Launcher AbilityInfo of list by the given Want.
     * @param want Indicates the information of the ability.
     * @param userId Indicates the user ID.
     * @param abilityInfos Indicates the obtained AbilityInfo of list.
     * @return Returns ERR_OK if the AbilityInfo is successfully obtained; returns errCode otherwise.
     */
    ErrCode QueryLauncherAbilityInfos(
        const Want &want, int32_t userId, std::vector<AbilityInfo> &abilityInfos) const;
    /**
     * @brief Query Launcher AbilityInfo of list by the given Want.
     * @param bundleName Indicates the information of the ability.
     * @param userId Indicates the user ID.
     * @param abilityInfos Indicates the obtained AbilityInfo of list.
     * @return Returns ERR_OK if the AbilityInfo is successfully obtained; returns errCode otherwise.
     */
    ErrCode GetLauncherAbilityInfoSync(
        const Want &want, int32_t userId, std::vector<AbilityInfo> &abilityInfos) const;
    /**
     * @brief Query all match launcher ability infos by given wants.
     * @param want Indicates the match infomation for abilities.
     * @param info Indicates the bundleInfo.
     * @param abilityInfo Indicates the obtained AbilityInfo of list.
     * @param userId Indicates the user ID.
     * @return Returns true if the AbilityInfo is successfully obtained; returns false otherwise.
     */
    void GetMatchLauncherAbilityInfos(const Want& want, const InnerBundleInfo& info,
        std::vector<AbilityInfo>& abilityInfos, int64_t installTime,
        int32_t userId = Constants::UNSPECIFIED_USERID) const;
    /**
     * @brief Query the AbilityInfo by ability.uri in config.json.
     * @param abilityUri Indicates the uri of the ability.
     * @param abilityInfos Indicates the obtained AbilityInfos object.
     * @return Returns true if the AbilityInfo is successfully obtained; returns false otherwise.
     */
    bool QueryAbilityInfosByUri(const std::string &abilityUri, std::vector<AbilityInfo> &abilityInfos);
    /**
     * @brief Query the AbilityInfo by ability.uri in config.json.
     * @param abilityUri Indicates the uri of the ability.
     * @param userId Indicates the user ID.
     * @param abilityInfo Indicates the obtained AbilityInfo object.
     * @return Returns true if the AbilityInfo is successfully obtained; returns false otherwise.
     */
    bool QueryAbilityInfoByUri(
        const std::string &abilityUri, int32_t userId, AbilityInfo &abilityInfo) const;
    /**
     * @brief Obtains the ApplicationInfo based on a given bundle name.
     * @param appName Indicates the application bundle name to be queried.
     * @param flags Indicates the flag used to specify information contained
     *             in the ApplicationInfo object that will be returned.
     * @param userId Indicates the user ID.
     * @param appInfo Indicates the obtained ApplicationInfo object.
     * @return Returns true if the application is successfully obtained; returns false otherwise.
     */
    bool GetApplicationInfo(
        const std::string &appName, int32_t flags, const int userId, ApplicationInfo &appInfo) const;
    /**
     * @brief Obtains the ApplicationInfo based on a given bundle name.
     * @param appName Indicates the application bundle name to be queried.
     * @param flags Indicates the flag used to specify information contained
     *             in the ApplicationInfo object that will be returned.
     * @param userId Indicates the user ID.
     * @param appInfo Indicates the obtained ApplicationInfo object.
     * @return Returns ERR_OK if the application is successfully obtained; returns error code otherwise.
     */
    ErrCode GetApplicationInfoV9(
        const std::string &appName, int32_t flags, int32_t userId,
        ApplicationInfo &appInfo, const int32_t appIndex = 0) const;
    /**
     * @brief Obtains the ApplicationInfo based on a given bundle name.
     * @param appName Indicates the application bundle name to be queried.
     * @param flags Indicates the flag used to specify information contained
     *             in the ApplicationInfo object that will be returned.
     * @param userId Indicates the user ID.
     * @param appInfo Indicates the obtained ApplicationInfo object.
     * @return Returns ERR_OK if the application is successfully obtained; returns error code otherwise.
     */
    ErrCode GetApplicationInfoWithResponseId(
        const std::string &appName, int32_t flags, int32_t &userId, ApplicationInfo &appInfo) const;
    /**
     * @brief Obtains information about all installed applications of a specified user.
     * @param flags Indicates the flag used to specify information contained
     *             in the ApplicationInfo objects that will be returned.
     * @param userId Indicates the user ID.
     * @param appInfos Indicates all of the obtained ApplicationInfo objects.
     * @return Returns true if the application is successfully obtained; returns false otherwise.
     */
    bool GetApplicationInfos(
        int32_t flags, const int userId, std::vector<ApplicationInfo> &appInfos) const;
    /**
     * @brief Obtains information about all installed applications of a specified user.
     * @param flags Indicates the flag used to specify information contained
     *             in the ApplicationInfo objects that will be returned.
     * @param userId Indicates the user ID.
     * @param appInfos Indicates all of the obtained ApplicationInfo objects.
     * @return Returns ERR_OK if the application is successfully obtained; returns error code otherwise.
     */
    ErrCode GetApplicationInfosV9(
        int32_t flags, int32_t userId, std::vector<ApplicationInfo> &appInfos) const;
    /**
     * @brief Obtains BundleInfo of all bundles available in the system.
     * @param flags Indicates the flag used to specify information contained in the BundleInfo that will be returned.
     * @param bundleInfos Indicates all of the obtained BundleInfo objects.
     * @param userId Indicates the user ID.
     * @return Returns true if the BundleInfos is successfully obtained; returns false otherwise.
     */
    bool GetBundleInfos(int32_t flags,
        std::vector<BundleInfo> &bundleInfos, int32_t userId = Constants::UNSPECIFIED_USERID) const;
    /**
     * @brief dual-mode: counterpart of GetBundleInfos over tempBundleInfos_ (the other-mode
     *        hidden variants), with the same flags/enabled/clone-expansion semantics so the
     *        other mode stays symmetric with the current mode. Used by the unlock rebuild pass
     *        (UpdateAppDataMgr::UpdateTempModeAppDataDirs) to recreate the data dirs whose
     *        OTA-time creation failed on locked encrypted dirs.
     * @param flags Indicates the flag used to specify information contained in the BundleInfo that will be returned.
     * @param bundleInfos Indicates all of the obtained BundleInfo objects of the other-mode variants.
     * @param userId Indicates a concrete user ID (ALL_USERID/ANY_USERID are not supported).
     * @return Returns true if at least one variant is obtained; returns false with an empty
     *         output on non-dual-mode devices (tempBundleInfos_ never populated there).
     */
    bool GetTempBundleInfos(int32_t flags,
        std::vector<BundleInfo> &bundleInfos, int32_t userId = Constants::UNSPECIFIED_USERID) const;
    /**
     * @brief Obtains BundleInfo of all bundles available in the system.
     * @param flags Indicates the flag used to specify information contained in the BundleInfo that will be returned.
     * @param bundleInfos Indicates all of the obtained BundleInfo objects.
     * @param userId Indicates the user ID.
     * @return Returns ERR_OK if the BundleInfos is successfully obtained; returns error code otherwise.
     */
    ErrCode GetBundleInfosV9(int32_t flags, std::vector<BundleInfo> &bundleInfos, int32_t userId) const;
    /**
     * @brief Obtains the BundleInfo based on a given bundle name.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param flags Indicates the information contained in the BundleInfo object to be returned.
     * @param bundleInfo Indicates the obtained BundleInfo object.
     * @param userId Indicates the user ID.
     * @return Returns true if the BundleInfo is successfully obtained; returns false otherwise.
     */
    bool GetBundleInfo(const std::string &bundleName, int32_t flags, BundleInfo &bundleInfo,
        int32_t userId = Constants::UNSPECIFIED_USERID) const;
    /**
     * @brief Obtains the BundleInfo based on a given bundle name.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param flags Indicates the information contained in the BundleInfo object to be returned.
     * @param bundleInfo Indicates the obtained BundleInfo object.
     * @param userId Indicates the user ID.
     * @param appIndex Indicates the app index.
     * @return Returns ERR_OK if the BundleInfo is successfully obtained; returns error code otherwise.
     */
    ErrCode GetBundleInfoV9(const std::string &bundleName, int32_t flags, BundleInfo &bundleInfo,
        int32_t userId = Constants::UNSPECIFIED_USERID, int32_t appIndex = 0) const;
    /**
     * @brief Obtains the BundleInfo based on a given bundle name.
     * @param uid Indicates the uid.
     * @param assetGroupInfo Indicates the obtained AssetGroupInfo object.
     * @return Returns ERR_OK if the AssetGroupInfo is successfully obtained; returns error code otherwise.
     */
    ErrCode GetAssetGroupsInfo(const int32_t uid, AssetGroupInfo &assetGroupInfo) const;
    /**
     * @brief Batch obtains the BundleInfos based on a given bundle name list.
     * @param bundleNames Indicates the application bundle name list to be queried.
     * @param flags Indicates the information contained in the BundleInfo object to be returned.
     * @param bundleInfos Indicates the obtained BundleInfo list object.
     * @param userId Indicates the user ID.
     * @return Returns ERR_OK if the BundleInfo is successfully obtained; returns error code otherwise.
     */
    void BatchGetBundleInfo(const std::vector<std::string> &bundleNames, int32_t flags,
        std::vector<BundleInfo> &bundleInfos, int32_t userId = Constants::UNSPECIFIED_USERID) const;
    /**
     * @brief Obtains the BundlePackInfo based on a given bundle name.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param flags Indicates the information contained in the BundleInfo object to be returned.
     * @param BundlePackInfo Indicates the obtained BundlePackInfo object.
     * @return Returns ERR_OK if the BundlePackInfo is successfully obtained; returns other ErrCode otherwise.
     */
    ErrCode GetBundlePackInfo(const std::string &bundleName, int32_t flags, BundlePackInfo &bundleInfo,
        int32_t userId = Constants::UNSPECIFIED_USERID) const;
    /**
     * @brief Obtains the BundleInfo of application bundles based on the specified metaData.
     * @param metaData Indicates the metadata to get in the bundle.
     * @param bundleInfos Indicates all of the obtained BundleInfo objects.
     * @return Returns true if the BundleInfos is successfully obtained; returns false otherwise.
     */
    bool GetBundleInfosByMetaData(const std::string &metaData, std::vector<BundleInfo> &bundleInfos) const;
    /**
     * @brief Obtains the bundle name of a specified application based on the given UID.
     * @param uid Indicates the uid.
     * @param bundleName Indicates the obtained bundle name.
     * @return Returns true if the bundle name is successfully obtained; returns false otherwise.
     */
    bool GetBundleNameForUid(const int32_t uid, std::string &bundleName) const;
    /**
     * @brief Query whether the app identified by bundleName needs the app detail page
     *        (i.e. is a no-icon app). Reads InnerBundleInfo.needAppDetail directly.
     * @param bundleName Indicates the bundle name.
     * @param needAppDetail Output the needAppDetail flag.
     * @return Returns true if the bundle exists; returns false otherwise.
     */
    bool GetNeedAppDetail(const std::string &bundleName, bool &needAppDetail) const;
    /**
     * @brief Obtains all bundle names of a specified application based on the given application UID.
     * @param uid Indicates the uid.
     * @param bundleNames Indicates the obtained bundle names.
     * @return Returns true if the bundle names is successfully obtained; returns false otherwise.
     */
    bool GetBundlesForUid(const int uid, std::vector<std::string> &bundleNames) const;
    /**
     * @brief Obtains the formal name associated with the given UID.
     * @param uid Indicates the uid.
     * @param name Indicates the obtained formal name.
     * @return Returns ERR_OK if called successfully; returns error code otherwise.
     */
    ErrCode GetNameForUid(const int uid, std::string &name) const;
    /**
     * @brief Obtains the appIdentifier and appIndex with the given access tokenId.
     * @param accessTokenId Indicates the access tokenId of the application.
     * @param appIdentifier Indicates the app identifier of the application.
     * @param appIndex Indicates the app index of the application.
     * @return Returns ERR_OK if execute success; returns errCode otherwise.
     */
    ErrCode GetAppIdentifierAndAppIndex(const uint32_t accessTokenId,
        std::string &appIdentifier, int32_t &appIndex);
    /**
     * @brief Obtains an array of all group IDs associated with a specified bundle.
     * @param bundleName Indicates the bundle name.
     * @param gids Indicates the group IDs associated with the specified bundle.
     * @return Returns true if the gids is successfully obtained; returns false otherwise.
     */
    bool GetBundleGids(const std::string &bundleName, std::vector<int> &gids) const;
    /**
     * @brief Obtains an array of all group IDs associated with the given bundle name and UID.
     * @param bundleName Indicates the bundle name.
     * @param uid Indicates the uid.
     * @param gids Indicates the group IDs associated with the specified bundle.
     * @return Returns true if the gids is successfully obtained; returns false otherwise.
     */
    virtual bool GetBundleGidsByUid(const std::string &bundleName, const int &uid, std::vector<int> &gids) const;
    /**
     * @brief Obtains the BundleInfo of all keep-alive applications in the system.
     * @param bundleInfos Indicates all of the obtained BundleInfo objects.
     * @return Returns true if the BundleInfos is successfully obtained; returns false otherwise.
     */
    bool QueryKeepAliveBundleInfos(std::vector<BundleInfo> &bundleInfos) const;
    /**
     * @brief Obtains the label of a specified ability.
     * @param bundleName Indicates the bundle name.
     * @param moduleName Indicates the module name.
     * @param abilityName Indicates the ability name.
     * @param label Indicates the obtained label.
     * @return Returns ERR_OK if the ability label is successfully obtained; returns errCode otherwise.
     */
    ErrCode GetAbilityLabel(const std::string &bundleName, const std::string &moduleName,
        const std::string &abilityName, std::string &label) const;
    /**
     * @brief Obtains the Want for starting the main ability of an application based on the given bundle name.
     * @param bundleName Indicates the bundle name.
     * @param want Indicates the obtained launch Want object.
     * @param userId Indicates the user ID.
     * @return Returns ERR_OK if this function is successfully called; returns errCode otherwise.
     */
    ErrCode GetLaunchWantForBundle(
        const std::string &bundleName, Want &want, int32_t userId = Constants::UNSPECIFIED_USERID) const;
    /**
     * @brief Obtains the Want for starting the main ability of an application based on the given bundle name sync.
     * @param bundleName Indicates the bundle name.
     * @param want Indicates the obtained launch Want object.
     * @param userId Indicates the user ID.
     * @return Returns ERR_OK if this function is successfully called; returns errCode otherwise.
     */
    ErrCode GetLaunchWantForBundleSync(
        const std::string &bundleName, Want &want, int32_t userId = Constants::UNSPECIFIED_USERID) const;
    /**
     * @brief Obtain the HAP module info of a specific ability.
     * @param abilityInfo Indicates the ability.
     * @param userId Indicates the user ID.
     * @param hapModuleInfo Indicates the obtained HapModuleInfo object.
     * @return Returns true if the HapModuleInfo is successfully obtained; returns false otherwise.
     */
    bool GetHapModuleInfo(const AbilityInfo &abilityInfo,
        HapModuleInfo &hapModuleInfo, int32_t userId = Constants::UNSPECIFIED_USERID) const;
    /**
     * @brief Check whether the app is system app by it's UID.
     * @param uid Indicates the uid.
     * @return Returns true if the bundle is a system application; returns false otherwise.
     */
    bool CheckIsSystemAppByUid(const int uid) const;
    /**
     * @brief Obtains all bundle names installed.
     * @param bundleNames Indicates the bundle Names.
     * @param userId Indicates the user ID.
     * @param flags Indicates the flag to get bundle list.
     * @return Returns true if have bundle installed; returns false otherwise.
     */
    bool GetBundleList(std::vector<std::string> &bundleNames,
        int32_t userId = Constants::UNSPECIFIED_USERID, int32_t flags = BundleFlag::GET_BUNDLE_DEFAULT) const;
    /**
     * @brief Obtains debug bundle names installed.
     * @param bundleNames Indicates the debug bundle Names.
     * @param userId Indicates the user ID.
     * @return Returns true if have debug bundle installed; returns false otherwise.
     */
    bool GetDebugBundleList(
        std::vector<std::string> &bundleNames, int32_t userId) const;
    /**
     * @brief Set the bundle status disable.
     * @param bundleName Indicates the bundle name.
     * @return Returns true if the bundle status successfully set; returns false otherwise.
     */
    bool DisableBundle(const std::string &bundleName);
    /**
     * @brief Set the bundle status enable.
     * @param bundleName Indicates the bundle name.
     * @return Returns true if the bundle status successfully set; returns false otherwise.
     */
    bool EnableBundle(const std::string &bundleName);
    /**
     * @brief Get whether the application is a debug applicaiton.
     * @param bundleName Indicates the bundle name.
     * @param isDebuggable Indicates the application is a debug applicaiton.
     * @return Returns result of the operation.
     */
    ErrCode IsDebuggableApplication(const std::string &bundleName, bool &isDebuggable) const;
    /**
     * @brief Get whether the application status is enabled.
     * @param bundleName Indicates the bundle name.
     * @param isEnable Indicates the application status is enabled.
     * @return Returns result of the operation.
     */
    ErrCode IsApplicationEnabled(const std::string &bundleName,
        int32_t appIndex, bool &isEnable, int32_t userId = Constants::UNSPECIFIED_USERID) const;
    /**
     * @brief Set the application status.
     * @param bundleName Indicates the bundle name.
     * @param appIndex Indicates the application index.
     * @param isEnable Indicates the status to set.
     * @param caller Indicates the caller name.
     * @param userId Indicates the user id.
     * @param stateChanged Output parameter indicating whether the state actually changed.
     * @return Returns result of the operation.
     */
    ErrCode SetApplicationEnabled(const std::string &bundleName, int32_t appIndex, bool isEnable,
        const std::string &caller, int32_t userId, bool &stateChanged);
    /**
     * @brief Batch set application enabled status for clone apps under a specific user.
     * @param userId Indicates the user id.
     * @param enableAppIndex Indicates the app index to enable.
     * @param disableAppIndex Indicates the app index to disable. If set to Constants::ALL_CLONE_APP_INDEX (-1),
     *        all clone app indexes except enableAppIndex will be disabled.
     * @param caller Indicates the caller name.
     * @param killProcess Indicates whether to kill the process when disabling.
     * @param needSendEvent Indicates whether to send broadcast events.
     * @param skipDisableForbidden Indicates whether to skip the disable forbidden check.
     * @return Returns ERR_OK if successful; returns error code otherwise.
     */
    ErrCode BatchSetApplicationEnabled(int32_t userId, int32_t enableAppIndex,
        int32_t disableAppIndex, const std::string &caller, bool killProcess, bool needSendEvent,
        bool skipDisableForbidden);
    /**
     * @brief Sets whether the bundle is first launch.
     * @param bundleName Indicates the bundle name.
     * @param userId Indicates the user id.
     * @param appIndex Indicates the app index, 0 for normal app, > 0 for clone app.
     * @param isBundleFirstLaunched Specifies whether the bundle is first launch.
     * @return Returns ERR_OK if successful; returns error code otherwise.
     */
    ErrCode SetBundleFirstLaunch(const std::string &bundleName, int32_t userId,
        int32_t appIndex, bool isBundleFirstLaunched);
    /**
     * @brief Sets whether to enable a specified ability through the proxy object.
     * @param abilityInfo Indicates information about the ability to check.
     * @param isEnable Indicates the ability status is enabled.
     * @return Returns result of the operation.
     */
    ErrCode IsAbilityEnabled(const AbilityInfo &abilityInfo, int32_t appIndex, bool &isEnable) const;
    /**
     * @brief Sets whether to enable a specified ability through the proxy object.
     * @param abilityInfo Indicates information about the ability.
     * @param appIndex Indicates the application index.
     * @param isEnabled Specifies whether to enable the ability.
     *                 The value true means to enable it, and the value false means to disable it.
     * @param userId Indicates the user id.
     * @param stateChanged Output parameter indicating whether the state actually changed.
     * @return Returns result of the operation.
     */
    ErrCode SetAbilityEnabled(const AbilityInfo &abilityInfo, int32_t appIndex, bool isEnabled,
        int32_t userId, bool &stateChanged);
    ErrCode SetAbilityFileTypes(const std::string &bundleName, const std::string &moduleName,
        const std::string &abilityName, const std::vector<std::string> &fileTypes);
    /**
     * @brief Register the bundle status callback function.
     * @param bundleStatusCallback Indicates the callback object that using for notifing the bundle status.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool RegisterBundleStatusCallback(const sptr<IBundleStatusCallback> &bundleStatusCallback);

    bool RegisterBundleEventCallback(const sptr<IBundleEventCallback> &bundleEventCallback);

    bool UnregisterBundleEventCallback(const sptr<IBundleEventCallback> &bundleEventCallback);
    /**
     * @brief Clear the specific bundle status callback.
     * @param bundleStatusCallback Indicates the callback to be cleared.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool ClearBundleStatusCallback(const sptr<IBundleStatusCallback> &bundleStatusCallback);
    /**
     * @brief Unregister all the callbacks of status changed.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool UnregisterBundleStatusCallback();
    /**
     * @brief Get a mutex for locking by bundle name.
     * @param bundleName Indicates the bundle name.
     * @return Returns a reference of mutex that for locing by bundle name.
     */
    std::mutex &GetBundleMutex(const std::string &bundleName);
    /**
     * @brief Obtains the provision Id based on a given bundle name.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param provisionId Indicates the provision Id to be returned.
     * @return Returns true if the provision Id is successfully obtained; returns false otherwise.
     */
    bool GetProvisionId(const std::string &bundleName, std::string &provisionId) const;
    /**
     * @brief Obtains the app feature based on a given bundle name.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param provisionId Indicates the app feature to be returned.
     * @return Returns true if the app feature is successfully obtained; returns false otherwise.
     */
    bool GetAppFeature(const std::string &bundleName, std::string &appFeature) const;
    /**
     * @brief Set the flag that indicates whether initial user create successfully.
     * @param flag Indicates the flag to be set.
     * @return
     */
    void SetInitialUserFlag(bool flag);
    /**
     * @brief Get a shared pointer to the IBundleDataStorage object.
     * @return Returns the pointer of IBundleDataStorage object.
     */
    std::shared_ptr<IBundleDataStorage> GetDataStorage() const;
    /**
     * @brief Obtains the FormInfo objects provided by all applications on the device.
     * @param formInfos List of FormInfo objects if obtained;
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool GetAllFormsInfo(std::vector<FormInfo> &formInfos) const;
    /**
     * @brief Obtains the FormInfo objects provided by a specified application on the device.
     * @param bundleName Indicates the bundle name of the  application.
     * @param formInfos List of FormInfo objects if obtained;
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool GetFormsInfoByApp(const std::string &bundleName, std::vector<FormInfo> &formInfos) const;
    /**
     * @brief Obtains the FormInfo objects provided by a specified module name.
     * @param formInfos List of FormInfo objects if obtained;
     * @param moduleName Indicates the module name of the application.
     * @param bundleName Indicates the bundle name of the application.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool GetFormsInfoByModule(
        const std::string &bundleName, const std::string &moduleName, std::vector<FormInfo> &formInfos) const;
    /**
     * @brief Obtains the ShortcutInfo objects provided by a specified application on the device.
     * @param bundleName Indicates the bundle name of the application.
     * @param userId Indicates the user ID.
     * @param shortcutInfos List of ShortcutInfo objects if obtained.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool GetShortcutInfos(
        const std::string &bundleName, int32_t userId, std::vector<ShortcutInfo> &shortcutInfos) const;
    /**
     * @brief Obtains the ShortcutInfo objects provided by a specified application on the device.
     * @param bundleName Indicates the bundle name of the application.
     * @param userId Indicates the user ID.
     * @param shortcutInfos List of ShortcutInfo objects if obtained.
     * @return Returns errcode of the result.
     */
    ErrCode GetShortcutInfoV9(
        const std::string &bundleName, int32_t userId, std::vector<ShortcutInfo> &shortcutInfos) const;
    /**
     * @brief Obtains the ShortcutInfo objects provided by a specified application on the device.
     * @param bundleName Indicates the bundle name of the application.
     * @param appIndex Indicates the app index of clone applications.
     * @param userId Indicates the user ID.
     * @param shortcutInfos List of ShortcutInfo objects if obtained.
     * @return Returns errcode of the result.
     */
    ErrCode GetShortcutInfoByAppIndex(const std::string &bundleName, const int32_t appIndex,
        std::vector<ShortcutInfo> &shortcutInfos) const;
    /**
     * @brief Obtains the ShortcutInfo objects provided by a specified ability.
     * @param bundleName Indicates the bundle name of the application.
     * @param moduleName Indicates the module name.
     * @param abilityName Indicates the host ability name.
     * @param userId Indicates the user ID.
     * @param appIndex Indicates the app index of clone applications.
     * @param shortcutInfos List of ShortcutInfo objects if obtained.
     * @return Returns errcode of the result.
     */
    ErrCode GetShortcutInfoByAbility(const std::string &bundleName,
        const std::string &moduleName, const std::string &abilityName,
        int32_t userId, int32_t appIndex, std::vector<ShortcutInfo> &shortcutInfos) const;
    /**
     * @brief Obtains the CommonEventInfo objects provided by an event key on the device.
     * @param eventKey Indicates the event of the subscribe.
     * @param commonEventInfos List of CommonEventInfo objects if obtained.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool GetAllCommonEventInfo(const std::string &eventKey, std::vector<CommonEventInfo> &commonEventInfos) const;
    /**
     * @brief Obtains the PreInstallBundleInfo objects provided by bundleName.
     * @param bundleName Indicates the bundle name of the application.
     * @param preInstallBundleInfo Indicates information about the PreInstallBundleInfo.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool GetPreInstallBundleInfo(const std::string &bundleName, PreInstallBundleInfo &preInstallBundleInfo);
    /**
     * @brief Save new PreInstallBundleInfo.
     * @param bundleName Indicates the bundle name.
     * @param preInstallBundleInfo Indicates the PreInstallBundleInfo object to be save.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool SavePreInstallBundleInfo(const std::string &bundleName, const PreInstallBundleInfo &preInstallBundleInfo);
    /**
     * @brief Obtains the PreInstallBundleInfo objects provided by bundleName.
     * @param preInstallBundleInfo Indicates information about the PreInstallBundleInfo.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool LoadAllPreInstallBundleInfos(std::vector<PreInstallBundleInfo> &preInstallBundleInfos);
    /**
     * @brief Save new PreInstallBundleInfo.
     * @param bundleName Indicates the bundle name.
     * @param preInstallBundleInfo Indicates the PreInstallBundleInfo object to be save.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool DeletePreInstallBundleInfo(
        const std::string &bundleName, const PreInstallBundleInfo &preInstallBundleInfo);
    /**
     * @brief Save installation mark to datebase storage.
     * @param info Indicates the innerBundleInfo of the bundle which needs to save installation mark.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool SaveInnerBundleInfo(const InnerBundleInfo &info) const;
    /**
     * @brief GetInnerBundleUserInfoByUserId.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param userId Indicates the user ID.
     * @param innerBundleUserInfo Indicates the obtained InnerBundleUserInfo object.
     * @return Returns true if the application is successfully obtained; returns false otherwise.
     */
    bool GetInnerBundleUserInfoByUserId(
        const std::string &bundleName, int32_t userId, InnerBundleUserInfo &innerBundleUserInfo) const;
    /**
     * @brief save all created users.
     * @param userId Indicates the user ID.
     */
    void AddUserId(int32_t userId);
    /**
     * @brief remove userId.
     * @param userId Indicates the user ID.
     */
    void RemoveUserId(int32_t userId);
    /**
     * @brief query users.
     * @param userId Indicates the user ID.
     * @return Returns true when query user success; returns false otherwise.
     */
    bool HasUserId(int32_t userId) const;
    /**
     * @brief Get userId by calling uid.
     * @return Returns userId.
     */
    int32_t GetUserIdByCallingUid() const;
    /**
     * @brief Get all user.
     * @return Returns all userId.
     */
    std::set<int32_t> GetAllUser() const;
    /**
     * @brief Has initial user created.
     * @return Returns initial user flag.
     */
    bool HasInitialUserCreated() const
    {
        return initialUserFlag_;
    }
    /**
     * @brief Set bundlePromise.
     * @param bundlePromise Indicates the bundlePromise.
     */
    void SetBundlePromise(const std::shared_ptr<BundlePromise>& bundlePromise)
    {
        bundlePromise_ = bundlePromise;
    }
    /**
     * @brief Get bundleUserInfos by bundleName.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param innerBundleUserInfo Indicates the obtained InnerBundleUserInfo object.
     * @return Returns true if the application is successfully obtained; returns false otherwise.
     */
    bool GetInnerBundleUserInfos(
        const std::string &bundleName, std::vector<InnerBundleUserInfo> &innerBundleUserInfos) const;
    /**
     * @brief Get app privilege level.
     * @param bundleName Indicates the bundle name of the app privilege level.
     * @param userId Indicates the user id.
     * @return Returns app privilege level.
     */
    std::string GetAppPrivilegeLevel(
        const std::string &bundleName, int32_t userId = Constants::UNSPECIFIED_USERID);
    /**
     * @brief Query a ExtensionAbilityInfo of list by the given Want.
     * @param want Indicates the information of the ability.
     * @param flags Indicates the information contained in the AbilityInfo object to be returned.
     * @param userId Indicates the user ID.
     * @param extensionInfos Indicates the obtained ExtensionAbilityInfo of list.
     * @return Returns true if the ExtensionAbilityInfo is successfully obtained; returns false otherwise.
     */
    bool QueryExtensionAbilityInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &extensionInfos, int32_t appIndex = 0) const;
    /**
     * @brief Query a ExtensionAbilityInfo of list by the given Want.
     * @param want Indicates the information of the ability.
     * @param flags Indicates the information contained in the AbilityInfo object to be returned.
     * @param userId Indicates the user ID.
     * @param extensionInfos Indicates the obtained ExtensionAbilityInfo of list.
     * @return Returns ERR_OK if the ExtensionAbilityInfo is successfully obtained; returns errCode otherwise.
     */
    ErrCode QueryExtensionAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &extensionInfos, int32_t appIndex = 0) const;

    /**
     * @brief Query a ExtensionAbilityInfo without want.
     * @param want Indicates the information of the ability.
     * @param flags Indicates the information contained in the AbilityInfo object to be returned.
     * @param userId Indicates the user ID.
     * @param extensionInfos Indicates the obtained ExtensionAbilityInfo of list.
     * @return Returns ERR_OK if the ExtensionAbilityInfo is successfully obtained; returns errCode otherwise.
     */
    ErrCode QueryExtensionAbilityInfos(uint32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &extensionInfos, int32_t appIndex = 0) const;

    ErrCode QueryExtensionAbilityInfosByExtensionTypeName(const std::string &typeName, uint32_t flags,
        int32_t userId, std::vector<ExtensionAbilityInfo> &extensionInfos, int32_t appIndex = 0) const;
    /**
     * @brief Obtains the PreInstallBundleInfo objects in Cache.
     * @return Returns PreInstallBundleInfos.
     */
    const std::vector<PreInstallBundleInfo> GetAllPreInstallBundleInfos();
    /**
     * @brief Restore uid and gid .
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool RestoreUidAndGid();
    /**
     * @brief Restore the uid/gid identities of one record into bundleIdMap_ and the fs
     *        config. Shared-layer records pass an empty userRecordKey and keep the
     *        historical restore name (dual-mode clones restore under the prefixed name);
     *        isolate records pass their user-record key (u<userId>+<bundleName>) so the
     *        main identity registers under the record identity (design 2.8.6-4, the
     *        dual-mode prefixed-restoreName precedent). Clone/cli-sandbox identities
     *        keep deriving from the bare bundleName (identity-structure follow-ups).
     * Note: This function does not lock bundleInfoMutex_, caller must hold the lock
     *       (bundleIdMapMutex_ is taken internally, as the historical code did).
     */
    void RestoreUidAndGidForRecordNoLock(const InnerBundleInfo &innerBundleInfo,
        const std::string &userRecordKey);
    /**
     * @brief Load all bundle state data from jsonDb .
     * @return
     */
    void LoadAllBundleStateDataFromJsonDb();
    void LoadAllBundleStateDataFromJsonDbDualMode();
    /**
     * @brief Apply a dual-mode clone app's persisted state (prefixed state key) onto its
     *        InnerBundleInfo record only, so the state never leaks onto the primary variant.
     * @param stateKey Indicates the prefixed state key (+clone-10000+{bundleName}).
     * @param bundleUserStates Indicates the persisted per-user bundle states.
     * @return
     */
    void ApplyDualModeCloneBundleState(const std::string &stateKey,
        const std::map<int32_t, BundleUserInfo> &bundleUserStates);
    /**
     * @brief Route a persisted user-record state key (u<userId>+<bundleName>) back onto
     *        its per-user layer record: parse the key, locate the isolate-layer record
     *        and apply the per-user states. A dirty key, a missing owner or a missing
     *        record is skipped with a warning (never guessed), still reported as handled.
     * @param stateKey Indicates the raw state row key.
     * @param bundleUserStates Indicates the persisted per-user bundle states.
     * @return true if the key is a user-record key and the row is handled (routed or
     *         skipped); false if the key is not a user-record key (caller falls through).
     * Note: This function does not lock bundleInfoMutex_, caller must hold the lock.
     */
    bool ApplyUserRecordStateNoLock(const std::string &stateKey,
        const std::map<int32_t, BundleUserInfo> &bundleUserStates);

    bool QueryExtensionAbilityInfos(const ExtensionAbilityType &extensionType, const int32_t &userId,
        std::vector<ExtensionAbilityInfo> &extensionInfos) const;

    bool QueryExtensionAbilityInfoByUri(const std::string &uri, int32_t userId,
        ExtensionAbilityInfo &extensionAbilityInfo) const;

    bool QueryExtensionAbilityInfoByUriOptimal(const std::string &uri, int32_t userId,
        ExtensionAbilityInfo &extensionAbilityInfo) const;

    /**
     * @brief Sort ExtensionAbilityInfos in place: system apps first, then ascending by
     *        bundleName in each group. Items with the same key keep their relative order.
     * @param extensionInfos Indicates the ExtensionAbilityInfos to be sorted.
     */
    void SortExtensionAbilityInfos(std::vector<ExtensionAbilityInfo> &extensionInfos) const;

    ErrCode AddInnerBundleUserInfo(const std::string &bundleName, const InnerBundleUserInfo& newUserInfo);

    bool RemoveInnerBundleUserInfo(const std::string &bundleName, int32_t userId);

    bool ImplicitQueryInfoByPriority(const Want &want, int32_t flags, int32_t userId,
        AbilityInfo &abilityInfo, ExtensionAbilityInfo &extensionInfo) const;

    bool ImplicitQueryInfos(const Want &want, int32_t flags, int32_t userId, bool withDefault,
        std::vector<AbilityInfo> &abilityInfos, std::vector<ExtensionAbilityInfo> &extensionInfos,
        bool &findDefaultApp);
    bool UpdateExtResources(const std::string &bundleName,
        const std::vector<ExtendResourceInfo> &extendResourceInfos);
    bool RemoveExtResources(const std::string &bundleName,
        const std::vector<std::string> &moduleNames);

    bool UpateCurDynamicIconModule(
        const std::string &bundleName, const std::string &moduleName,
        const int32_t userId = Constants::UNSPECIFIED_USERID, const int32_t appIndex = Constants::DEFAULT_APP_INDEX);
    void UpdateCurAlternateIcon(const std::string &bundleName, const std::string &alternateIconName,
        const int32_t userId);
    ErrCode GetAlternateIconInfoByName(const std::string &bundleName, const std::string &alternateIconName,
        ExtendResourceInfo &extendResourceInfo);
    bool IsDynamicIconModuleExist(const std::string &bundleName);
    void CreateAppInstallDir(int32_t userId);
    void RemoveAppInstallDir(int32_t userId);
    /**
     * @brief Purge every user-isolate record of one user (FR-10, design 2.2(9)):
     * the per-record delete chain (storage row, uid/gid recycle, shortcut, HSP
     * reverse set) per record, then the whole per-owner layer entry and every
     * installStates_ row keyed "u<userId>+<name>". Unconditional by design:
     * residue created before a capability switch-off must still be purged.
     * No-op when the user owns no isolate record (never materializes an entry).
     * @param userId Indicates the owner user being removed.
     */
    void RemoveUserBundleInfos(const int32_t userId);
    bool IsObtainAbilityInfo(const Want &want, int32_t userId, AbilityInfo &abilityInfo);
    ErrCode GetExtendResourceInfo(const std::string &bundleName, const std::string &moduleName,
        ExtendResourceInfo &extendResourceInfos);

    /**
     * @brief Sets whether to enable isRemovable based on given bundle name, module name and isEnable.
     * @param bundleName Indicates the bundleName.
     * @param moduleName Indicates the moduleName.
     * @param isEnable Set module isRemovable is enable.
     * @param userId Indicates the user ID.
     * @param callingUid Indicates the  calling uid.
     * @return Returns true if the module isRemovable is set success; returns false otherwise.
     */
    bool SetModuleRemovable(const std::string &bundleName, const std::string &moduleName, bool isEnable,
        const int32_t userId, const int32_t callingUid);
    /**
     * @brief Get Module isRemovable by bundleName and moduleName.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param moduleName Indicates the moduleName.
     * @param isRemovable Indicates the module whether is removable.
     * @param userId Indicates the user ID.
     * @return Returns ERR_OK if the module isRemovable is successfully obtained; returns other ErrCode otherwise.
     */
    ErrCode IsModuleRemovable(const std::string &bundleName, const std::string &moduleName, bool &isRemovable,
        int32_t userId) const;

#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
    int64_t GetBundleSpaceSize(const std::string &bundleName) const;
    int64_t GetBundleSpaceSize(const std::string &bundleName, int32_t userId) const;
    int64_t GetAllFreeInstallBundleSpaceSize() const;
    bool GetFreeInstallModules(
        std::map<std::string, std::vector<std::string>> &freeInstallModules) const;
#endif

#ifdef ABILITY_RUNTIME_ENABLE
    std::vector<int32_t> GetNoRunningBundleCloneIndexes(const sptr<IAppMgr> appMgrProxy, const std::string &bundleName,
        int32_t userId, const std::vector<int32_t> &cloneAppIndexes) const;
#endif
    void GetBundleCacheInfos(
        const int32_t userId, std::vector<std::tuple<std::string, std::vector<std::string>,
        std::vector<int32_t>>> &validBundles, bool isClean = false) const;
    void GetBundleCacheInfo(
        std::function<std::vector<int32_t>(std::string&, std::vector<int32_t>&)> idxFilter,
        const InnerBundleInfo &info,
        std::vector<std::tuple<std::string, std::vector<std::string>, std::vector<int32_t>>> &validBundles,
        const int32_t userId, bool isClean) const;
    bool GetBundleStats(const std::string &bundleName,
        const int32_t userId, std::vector<int64_t> &bundleStats,
        const int32_t appIndex = 0, const uint32_t statFlag = 0) const;
    bool ScanBundleStats(const std::string &bundleName,
        const int32_t userId, std::vector<int64_t> &bundleStats,
        const int32_t appIndex, int32_t &uid,
        int64_t *inodeCount = nullptr, const uint32_t statFlag = 0) const;
    int32_t ResolveScanTarget(const std::string &bundleName, const int32_t userId,
        const int32_t appIndex, int32_t &uid, std::string &effectiveName,
        bool &isDualModeClone, std::vector<std::string> &moduleNameList) const;
    void CollectSaUidsIfMainApp(const std::string &bundleName, const int32_t userId,
        const int32_t appIndex, std::unordered_set<int32_t> &uids) const;
    void ResolveStatsCacheUid(const std::string &bundleName, const int32_t userId,
        const int32_t appIndex, int32_t &uid) const;
    bool ReadStatsCacheOnHit(const std::string &bundleName, const int32_t userId,
        const int32_t appIndex, const uint32_t statFlag, std::vector<int64_t> &bundleStats) const;
    void WriteStatsCacheAfterMiss(const std::string &bundleName, const int32_t userId,
        const int32_t appIndex, const int32_t uid, const uint32_t statFlag, const int64_t scannedInode,
        const std::vector<int64_t> &bundleStats) const;
    ErrCode BatchGetBundleStats(const std::vector<std::string> &bundleNames, const int32_t userId,
        std::vector<BundleStorageStats> &bundleStats) const;
    void GetBundleModuleNames(const std::string &bundleName, std::vector<std::string> &moduleNameList) const;
    bool GetAllBundleStats(const int32_t userId, std::vector<int64_t> &bundleStats) const;
    void CollectAllBundleUids(int32_t userId, int32_t requestUserId,
        std::unordered_set<int32_t> &uids) const;
    bool AssembleBatchResult(std::vector<int32_t> &uidVec,
        std::vector<std::string> &bundleNamesVec, int32_t requestUserId,
        int64_t cachedAppDataSize, int64_t cachedUserDataSize, bool anyCacheHit,
        std::vector<int64_t> &bundleStats) const;
    std::vector<std::string> BuildParallelBundleNames(
        const std::vector<int32_t> &uidVec, int32_t requestUserId) const;
    void FilterCachedEntriesFromBatch(std::vector<int32_t> &uidVec,
        std::vector<std::string> &bundleNamesVec, int32_t requestUserId,
        int64_t &cachedAppDataSize, int64_t &cachedUserDataSize, bool &anyCacheHit) const;
    void PopulateCacheAfterBatchMiss(const std::vector<int32_t> &uidVec,
        const std::vector<std::string> &bundleNamesVec, int32_t requestUserId) const;
    void PopulateCacheAfterBatchMissWithStats(const std::vector<std::string> &bundleNameList,
        const std::unordered_map<std::string, int32_t> &mainUidMap, int32_t userId,
        const std::vector<BundleStorageStats> &bundleStats) const;
    bool GetAllUnisntallBundleUids(const int32_t requestUserId,
        const std::map<std::string, UninstallBundleInfo> &uninstallBundleInfos,
        std::unordered_set<int32_t> &uids) const;
    bool HasUserInstallInBundle(const std::string &bundleName, const int32_t userId) const;
    bool GetAllDependentModuleNames(const std::string &bundleName, const std::string &moduleName,
        std::vector<std::string> &dependentModuleNames);
    ErrCode SetAlternateModuleState(const std::string &bundleName, const std::string &moduleName,
        int64_t versionCode, bool enabled);
    ErrCode GetAlternateModuleState(const std::string &bundleName, const std::string &moduleName,
        int64_t versionCode, bool &enabled) const;

    ErrCode SetModuleUpgradeFlag(const std::string &bundleName, const std::string &moduleName, int32_t upgradeFlag);
    int32_t GetModuleUpgradeFlag(const std::string &bundleName, const std::string &moduleName) const;
    /**
     * @brief Get the Inner Bundle Info With Flags object
     * @param bundleName Indicates the application bundle name to be queried.
     * @param flags Indicates the information contained in the AbilityInfo object to be returned.
     * @param info Indicates the innerBundleInfo of the bundle.
     * @param userId Indicates the user ID.
     * @return Returns true if get inner bundle info is successfully obtained; returns false otherwise.
     */
    bool GetInnerBundleInfoWithFlags(const std::string &bundleName, const int32_t flags,
        const InnerBundleInfo *&info, int32_t userId = Constants::UNSPECIFIED_USERID, int32_t appIndex = 0) const;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    ErrCode GetInnerBundleInfoForClone(const std::string &bundleName, const int32_t flags,
        const InnerBundleInfo *&info, int32_t userId = Constants::UNSPECIFIED_USERID, int32_t appIndex = 0) const;
#endif
    bool GetInnerBundleInfoWithFlags(const std::string &bundleName, const int32_t flags,
        int32_t userId = Constants::UNSPECIFIED_USERID, int32_t appIndex = 0) const;
    bool GetInnerBundleInfoWithBundleFlagsAndLock(const std::string &bundleName, int32_t flags,
        InnerBundleInfo &info, int32_t userId = Constants::UNSPECIFIED_USERID) const;
    // Two-layer lookup (design 2.2(6)): isolated layer (userBundleInfos_[userId])
    // first, shared layer fallback — same resolution order as the overloads above.
    ErrCode GetInnerBundleInfoWithFlagsV9(const std::string &bundleName, int32_t flags,
        const InnerBundleInfo *&info, int32_t userId = Constants::UNSPECIFIED_USERID, int32_t appIndex = 0) const;
    ErrCode GetInnerBundleInfoWithBundleFlagsV9(const std::string &bundleName, int32_t flags,
        const InnerBundleInfo *&info, int32_t userId = Constants::UNSPECIFIED_USERID, int32_t appIndex = 0) const;
    std::shared_ptr<BundleSandboxAppHelper> GetSandboxAppHelper() const;
    ErrCode GetBundleInfoForSelf(int32_t flags, BundleInfo &bundleInfo);

#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
    bool QueryInfoAndSkillsByElement(int32_t userId, const Element& element,
        AbilityInfo& abilityInfo, ExtensionAbilityInfo& extensionInfo, std::vector<Skill>& skills) const;

    bool GetElement(int32_t userId, const int32_t appIndex, const ElementName& elementName,
        Element& element) const;
#endif

    int32_t GetUserId(int32_t userId = Constants::UNSPECIFIED_USERID) const;

    ErrCode GetMediaData(const std::string &bundleName, const std::string &moduleName, const std::string &abilityName,
        std::unique_ptr<uint8_t[]> &mediaDataPtr, size_t &len, int32_t userId) const;

    std::shared_mutex &GetStatusCallbackMutex();

    std::vector<sptr<IBundleStatusCallback>> GetCallBackList() const;

    std::string GetStringById(const std::string &bundleName, const std::string &moduleName,
        uint32_t resId, int32_t userId, const std::string &localeInfo);

    std::string GetStringByIdForSharedBundle(const std::string &bundleName, const std::string &moduleName,
        uint32_t resId) const;

    ErrCode GetStringByIdList(const std::string &bundleName, const std::string &moduleName,
        const std::vector<uint32_t> &resIdList, std::vector<std::string> &labelList,
        int32_t userId, const std::string &localeInfo);

    std::string GetIconById(
        const std::string &bundleName, const std::string &moduleName, uint32_t resId, uint32_t density, int32_t userId);
    void UpdateRemovable(const std::string &bundleName, bool removable);
    void UpdatePrivilegeCapability(
        const std::string &bundleName, const ApplicationInfo &appInfo);
    bool FetchInnerBundleInfo(
        const std::string &bundleName, InnerBundleInfo &innerBundleInfo);
    void GetAccessTokenRestoreInfos(std::vector<AccessTokenRestoreInfo> &restoreInfos);
    // dual-mode: fetch the other-mode counterpart of a dual-mode
    // same-name app from tempBundleInfos_ (mirrors FetchInnerBundleInfo). Used by resource
    // refresh (language/theme) to rebuild both modes' resources.
    bool FetchTempBundleInfo(const std::string &bundleName, InnerBundleInfo &innerBundleInfo);
    bool IsHideDesktopIconForEvent(const std::string &bundleName) const;
    bool GetInnerBundleInfoUsers(const std::string &bundleName, std::set<int32_t> &userIds);
    bool IsSystemHsp(const std::string &bundleName);

    /**
     * @brief Checks whether an installed bundle or retained uninstall record matches the identity.
     * @param developerId Indicates the developer id.
     * @param assetAccessGroup Indicates the asset access group.
     * @param userId Indicates the user id.
     * @param isExist Indicates whether a matching bundle or retained data exists.
     * @return Returns ERR_OK if the query succeeds; returns an error code otherwise.
     */
    ErrCode CheckBundleExistByDeveloperIdAndAssetGroup(const std::string &developerId,
        const std::string &assetAccessGroup, int32_t userId, bool &isExist) const;
    bool UpdateUninstallBundleInfo(const std::string &bundleName, const UninstallBundleInfo &uninstallBundleInfo);
    bool UpdateUninstallBundleCheckBySpm(const std::string &bundleName, bool checkBySpm);
    bool GetUninstallBundleInfo(const std::string &bundleName, UninstallBundleInfo &uninstallBundleInfo) const;
    bool GetUninstallBundleInfoWithUserAndAppIndex(const std::string &bundleName,
        int32_t userId, int32_t appIndex) const;
    bool DeleteUninstallBundleInfo(const std::string &bundleName, int32_t userId);
    bool RemoveUninstalledBundleinfos(int32_t userId);
    bool DeleteUninstallCloneBundleInfo(const std::string &bundleName, int32_t userId, int32_t appIndex);
    bool GetAllUninstallBundleInfo(std::map<std::string, UninstallBundleInfo> &uninstallBundleInfos) const;
    bool QueryAllUninstallBundleInfo(std::map<std::string, UninstallBundleInfo> &uninstallBundleInfos) const;

    bool AddFirstInstallBundleInfo(const std::string &bundleName, const int32_t userId,
        const FirstInstallBundleInfo &firstInstallBundleInfo);
    bool GetFirstInstallBundleInfo(const std::string &bundleName, const int32_t userId,
        FirstInstallBundleInfo &firstInstallBundleInfo);
    bool DeleteFirstInstallBundleInfo(int32_t userId);

    bool UpdateQuickFixInnerBundleInfo(const std::string &bundleName, const InnerBundleInfo &innerBundleInfo);

    // Note: must not be called while holding bundleInfoMutex_; the fan-out path
    // (GetEventsForOtherUsers) acquires it via GetUserIds/GetApplicationInfoV9
    void NotifyBundleEventCallback(const EventFwk::CommonEventData &eventData) const;

    // Full-device snapshot, record granularity (FR-20): the shared layer keeps
    // its bare/prefixed keys; every isolated record joins under its user-record
    // key (u<userId>+<bundleName>). The key is the record identity: consumers
    // needing the bare bundleName must read it from info.GetBundleName(),
    // never from the map key; boot-time consumers without record context
    // (aging/AOT/OTA/permission-restore scans) must skip user-record keys via
    // UserRecordKeyHelper::IsUserRecordKey — per-user handling arrives with
    // the user-isolate install matrix. Same-name mutex keeps isolated keys
    // from ever colliding with shared ones (bundleName charset excludes '+').
    const std::map<std::string, InnerBundleInfo> GetAllInnerBundleInfos() const;

    // Per-user view: the shared layer (bare and clone-prefixed keys verbatim)
    // plus exactly the given user's isolated records, each joined under its
    // bare bundleName key — within one user's scope there is no cross-user
    // ambiguity to encode, so unlike the full snapshot every entry's key
    // equals info.GetBundleName(). The 0 user is outside the isolate domain
    // (FR-24 0-user exemption): its view is the shared layer alone, which also
    // fail-closes planted u0 rows. The same-name mutex (R1) keeps isolated
    // keys from colliding with shared ones; a collision means corrupted state
    // and the isolated record is skipped fail-closed (the shared record wins).
    const std::map<std::string, InnerBundleInfo> GetAllInnerBundleInfos(int32_t userId) const;

    // dual-mode: counterpart of GetAllInnerBundleInfos over tempBundleInfos_
    // (the other-mode hidden variants, keyed by the original bundle name).
    // Empty on non-dual-mode devices (tempBundleInfos_ is never populated
    // there). Used by the OTA reconcile-cache rebuild walk to cover the other
    // mode's stock apps.
    const std::map<std::string, InnerBundleInfo> GetAllTempInnerBundleInfos() const
    {
        std::shared_lock<std::shared_mutex> lock(bundleInfoMutex_);
        return tempBundleInfos_;
    }

    void DefragMemory();

    bool QueryOverlayInnerBundleInfo(const std::string &bundleName, InnerBundleInfo &info);

    void SaveOverlayInfo(const std::string &bundleName, InnerBundleInfo &innerBundleInfo);

    ErrCode GetAppProvisionInfo(const std::string &bundleName, int32_t userId,
        AppProvisionInfo &appProvisionInfo);
    void GetBundleNameList(const int32_t userId, std::vector<std::string>& bundleNameList);
    // Only bundleInfos_ (the visible mode) participates. Install state changes invalidate
    // the name until this boot pass ends, including an uninstall followed by a reinstall.
    std::shared_ptr<std::set<std::string>> BeginBootReconcile(std::vector<std::string> &names);
    bool ReadBootReconcileInfo(const std::string &name, InnerBundleInfo &info) const;
    bool IsBootReconcileEligible(const std::string &name) const;
    bool SaveBootReconcileIdentity(const std::string &name, int32_t userId, const InnerBundleUserInfo &expected,
        int32_t uid, int32_t appUid, Security::AccessToken::AccessTokenIDEx token);
    std::vector<std::string> GetSystemAppNames(int32_t userId) const;
    /**
     * @brief Collects PrintServiceDirInfo of all driver applications and their clones.
     *        Only extracts minimal fields under bundleInfoMutex_ to avoid copying the
     *        whole InnerBundleInfo map on the OTA scan path.
     * @param printDirInfos Indicates the extracted print service dir infos.
     */
    void GetDriverBundlePrintDirInfos(std::vector<PrintServiceDirInfo> &printDirInfos) const;
    ErrCode GetAllAppProvisionInfo(const int32_t userId, std::vector<AppProvisionInfo> &appProvisionInfos);
    ErrCode GetAppProvisionInfoInDevice(const std::string &bundleName, int32_t userId,
        std::vector<AppProvisionInfo> &appProvisionInfos);
    ErrCode GetAllAppProvisionInfoInDevice(const int32_t userId, std::vector<AppProvisionInfo> &appProvisionInfos);
    virtual ErrCode GetProvisionMetadata(const std::string &bundleName, int32_t userId,
        std::vector<Metadata> &provisionMetadatas) const;

    ErrCode GetBaseSharedBundleInfos(const std::string &bundleName,
        std::vector<BaseSharedBundleInfo> &baseSharedBundleInfos,
        GetDependentBundleInfoFlag flag = GetDependentBundleInfoFlag::GET_APP_CROSS_HSP_BUNDLE_INFO) const;

    bool GetBaseSharedBundleInfo(const Dependency &dependency, BaseSharedBundleInfo &baseSharedBundleInfo) const;

    ErrCode GetAllSharedBundleInfo(std::vector<SharedBundleInfo> &sharedBundles) const;

    ErrCode GetSharedBundleInfo(const std::string &bundleName, const std::string &moduleName,
        std::vector<SharedBundleInfo> &sharedBundles);

    bool DeleteSharedBundleInfo(const std::string &bundleName);

    ErrCode GetSharedBundleInfoBySelf(const std::string &bundleName, SharedBundleInfo &sharedBundleInfo);

    ErrCode GetSharedBundleInfoBySelfNoLock(const std::string &bundleName, SharedBundleInfo &sharedBundleInfo);

    ErrCode GetSharedDependencies(const std::string &bundleName, const std::string &moduleName,
        std::vector<Dependency> &dependencies);

    bool CheckHspVersionIsRelied(int32_t versionCode, const InnerBundleInfo &info) const;
    bool CheckHspBundleIsRelied(const std::string &hspBundleName) const;
    bool IsPreInstallApp(const std::string &bundleName);
    bool GetBundleType(const std::string &bundleName, BundleType &bundleType)const;

    ErrCode GetSharedBundleInfo(const std::string &bundleName, int32_t flags, BundleInfo &bundleInfo);
    ErrCode GetSpecifiedDistributionType(const std::string &bundleName, std::string &specifiedDistributionType);
    ErrCode GetAdditionalInfo(const std::string &bundleName, std::string &additionalInfo);
    ErrCode GetAdditionalInfoForAllUser(const std::string &bundleName, std::string &additionalInfo);
    /**
     * @brief Generate AppInstallExtendedInfo from InnerBundleInfo.
     * @param innerBundleInfo Indicates the InnerBundleInfo object.
     * @param appInstallExtendedInfo Indicates the generated AppInstallExtendedInfo object.
     * @return Returns ERR_OK if successfully generated; returns error code otherwise.
     */
    ErrCode GenerateAppInstallExtendedInfo(const InnerBundleInfo &innerBundleInfo,
        AppInstallExtendedInfo &appInstallExtendedInfo);

    ErrCode GetAllAppInstallExtendedInfo(std::vector<AppInstallExtendedInfo> &appInstallExtendedInfos);

    ErrCode GetProxyDataInfos(const std::string &bundleName, const std::string &moduleName, int32_t userId,
        std::vector<ProxyData> &proxyDatas) const;

    ErrCode GetAllProxyDataInfos(int32_t userId, std::vector<ProxyData> &proxyDatas) const;

    std::string GetBundleNameByAppId(const std::string &appId) const;

    void SetAOTCompileStatus(const std::string &bundleName, const std::string &moduleName,
        AOTCompileStatus aotCompileStatus, uint32_t versionCode);
    void ResetAllBundleAOTFlags();
    void ResetAOTFlags(const std::string &bundleName);
    ErrCode ResetAOTCompileStatus(const std::string &bundleName, const std::string &moduleName,
        int32_t triggerMode);
    std::vector<std::string> GetAllBundleName() const;
    // dual-mode: enumerate tempBundleInfos_ keys (the other-mode
    // variants), mirroring GetAllBundleName. Used by resource refresh to process ALL dual-mode
    // apps, including those that live only in tempBundleInfos_ (e.g. primary-mode clone with no
    // primary variant installed).
    std::vector<std::string> GetAllTempBundleName() const;
    std::vector<std::string> GetAllSystemHspCodePaths() const;
    std::vector<std::string> GetAllExtensionBundleNames(const std::vector<ExtensionAbilityType> &types) const;
    /**
     * @brief Get lite bundleInfo of all bundles under the specified user
     * @param userId Indicates the user ID
     * @return Returns lite bundleInfo list, tuple format : {bundleName, uid, gid}
     */
    std::vector<std::tuple<std::string, int32_t, int32_t>> GetAllLiteBundleInfo(const int32_t userId) const;
    std::vector<std::string> GetBundleNamesForNewUser() const;
    bool IsBundleExist(const std::string &bundleName) const;
    bool QueryInnerBundleInfo(const std::string &bundleName, InnerBundleInfo &info) const;
    std::vector<int32_t> GetUserIds(const std::string &bundleName) const;
    ErrCode SetExtNameOrMIMEToApp(const std::string &bundleName, const std::string &moduleName,
        const std::string &abilityName, const std::string &extName, const std::string &mimeType);
    ErrCode DelExtNameOrMIMEToApp(const std::string &bundleName, const std::string &moduleName,
        const std::string &abilityName, const std::string &extName, const std::string &mimeType);
    bool QueryAppGalleryAbilityName(std::string &bundleName, std::string &abilityName);
    void ScanAllBundleGroupInfo();
    void HandleGroupIdAndIndex(const std::set<std::string> errorGroupIds,
        std::map<int32_t, std::string> &indexMap, std::map<std::string, int32_t> &groupIdMap);
    bool HandleErrorDataGroupInfos(
        const std::map<std::string, int32_t> &groupIdMap,
        const std::map<std::string, std::set<std::string>> &needProcessGroupInfoBundleNames);
    bool QueryDataGroupInfos(const std::string &bundleName, int32_t userId, std::vector<DataGroupInfo> &infos) const;
    bool GetGroupDir(const std::string &dataGroupId, std::string &dir, int32_t userId) const;
    void GenerateDataGroupUuidAndUid(DataGroupInfo &dataGroupInfo, int32_t userId,
        std::unordered_set<int32_t> &uniqueIdSet) const;
    void GenerateDataGroupInfos(const std::string &bundleName,
        const std::unordered_set<std::string> &dataGroupIdList, int32_t userId,
        bool needSaveStorage = false, bool toTempBundle = false);
    bool CreateAppGroupDir(const std::string &bundleName, int32_t userId, bool toTempBundle = false);
    bool CreateAppGroupDir(const std::unordered_map<std::string, std::vector<DataGroupInfo>> &dataGroupInfoMap,
        int32_t userId, bool needCreateEl5Dir, DataDirEl dirEl, bool hasInputMethodExtension = false);
    void CreateAppEl5GroupDir(const std::string &bundleName, int32_t userId, bool toTempBundle = false);
    void GetDataGroupIndexMap(std::map<std::string, std::pair<int32_t, std::string>> &dataGroupIndexMap,
        std::unordered_set<int32_t> &uniqueIdSet) const;
    bool IsShareDataGroupIdNoLock(const std::string &dataGroupId, int32_t userId) const;
    void GenerateNewUserDataGroupInfos(const std::string &bundleName, int32_t userId,
        bool toTempBundle = false);
    void DeleteUserDataGroupInfos(const std::string &bundleName, int32_t userId, bool keepData,
        bool toTempBundle = false);
    void GenerateNewUserIpcGroupInfos(const std::string &bundleName, int32_t userId,
        bool toTempBundle = false);
    bool IsDataGroupIdExistNoLock(const std::string &dataGroupId, int32_t userId) const;
    void ProcessAllUserDataGroupInfosWhenBundleUpdate(InnerBundleInfo &innerBundleInfo);
    void DeleteGroupDirsForException(const InnerBundleInfo &oldInfo, int32_t userId) const;
    ErrCode QueryIpcGroupInfos(const std::string &bundleName, int32_t userId, std::vector<IpcGroupInfo> &infos) const;
    ErrCode GenerateIpcGroupInfos(const std::string &bundleName,
        const std::unordered_set<std::string> &ipcGroupIdList, int32_t userId,
        bool needSaveStorage = false, bool toTempBundle = false);
    void AllocateIpcGroupInfos(InnerBundleInfo &innerBundleInfo);
    ErrCode ScanAllBundleIpcGroupInfo();
    ErrCode GetJsonProfile(ProfileType profileType, const std::string &bundleName, const std::string &moduleName,
        std::string &profile, int32_t userId) const;
    ErrCode GetLaunchServices(const std::string &bundleName, const std::string &moduleName, int32_t userId,
        LaunchServicesResult &result) const;
    ErrCode GetShareFilesJsonFromHap(const std::string &hapPath, const InnerModuleInfo &moduleInfo,
        std::string &jsonContent) const;
    ErrCode GetJsonProfileByExtractor(const std::string &hapPath, const std::string &profilePath,
        std::string &profile) const;
    bool GetOldAppIds(const std::string &bundleName, std::vector<std::string> &appIds) const;
    ErrCode GetInnerBundleInfoByUid(const int32_t uid, InnerBundleInfo &innerBundleInfo) const;
    ErrCode GetInnerBundleInfoAndIndexByUid(const int32_t uid, InnerBundleInfo &innerBundleInfo,
        int32_t &appIndex) const;
    std::string GetModuleNameByBundleAndAbility(const std::string& bundleName, const std::string& abilityName);
    const std::vector<PreInstallBundleInfo> GetRecoverablePreInstallBundleInfos(int32_t userId);
    ErrCode SetAdditionalInfo(const std::string& bundleName,
        const std::string& additionalInfo) const;
    ErrCode SetAdditionalInfoByIndex(const std::string& bundleName,
        const std::string& additionalInfo, int32_t appIndex) const;
    ErrCode GetAppServiceHspBundleInfo(const std::string &bundleName, BundleInfo &bundleInfo);
    ErrCode CreateBundleDataDir(int32_t userId);
    ErrCode CreateBundleDataDirWithEl(int32_t userId, DataDirEl dirEl);
    ErrCode CreateBundleDataDirByBundleName(const std::string &bundleName, int32_t userId, int32_t appIndex);
    void GenerateOdid(const std::string &developerId, std::string &odid) const;
    std::string GenerateOdidNoLock(const std::string &developerId) const;
    ErrCode GetOdid(std::string &odid) const;
    ErrCode GetOdidByBundleName(const std::string &bundleName, std::string &odid) const;
    ErrCode GetOdidResetCount(const std::string &bundleName, std::string &odid, int32_t &count);
    void UpdateRouterInfo(const std::string &bundleName);
    void UpdateRouterInfo(InnerBundleInfo &innerBundleInfo);
    void FindRouterHapPath(const InnerBundleInfo &innerBundleInfo,
        std::map<std::string, std::pair<std::string, std::string>> &hapPathMap);
    void UpdateRouterInfo(const std::string &bundleName,
        std::map<std::string, std::pair<std::string, std::string>> &hapPathMap, const uint32_t versionCode);
    bool UpdateRouterDB();
    void InsertRouterInfo(const InnerBundleInfo &innerBundleInfo);
    bool HasPluginInstalledByOtherBundle(const std::string &hostBundleName,
        const std::string &pluginBundleName, const uint32_t versionCode);

    bool DeleteRouterInfo(const std::string &bundleName);
    bool DeleteRouterInfo(const std::string &bundleName, const std::string &moduleName);
    void DeleteRouterInfoForPlugin(const std::string &hostBundleName, const PluginBundleInfo &pluginInfo);
    void GetAllBundleNames(std::set<std::string> &bundleNames);
    void GetRouterInfoForPlugin(const InnerBundleInfo &hostInfo, int32_t userId,
        std::vector<RouterItem> &routerInfos) const;

    void UpdateIsPreInstallApp(const std::string &bundleName, bool isPreInstallApp);

    int32_t GetResponseUserId(const std::string &bundleName, const int32_t userId) const;

    /**
     * @brief Check whether the link can be opened.
     * @param link Indicates the link to be opened.
     * @param canOpen Indicates whether the link can be opened.
     * @return  Returns result of the operation.
     */
    ErrCode CanOpenLink(
        const std::string &link, bool &canOpen) const;
    ErrCode FindMatchedAbilityForLink(
        const std::string &link, int32_t flags, int32_t userId, bool &found) const;
    bool IsMatchedAbilityExist(const Want &want, const InnerBundleInfo &info,
        int32_t userId, const std::vector<std::string> &paramMimeTypes) const;
    /**
    * @brief Obtains all bundle names of a specified user.
    * @param flags Indicates the flags to control the bundle list.
    * @param userId Indicates the user ID.
    * @param bundleNames Indicates the vector of the bundle names.
    * @return Returns ERR_OK if successfully obtained; returns error code otherwise.
    */
    ErrCode GetAllBundleNames(uint32_t flags, int32_t userId, std::vector<std::string> &bundleNames);
    ErrCode GetAllBundleInfoByDeveloperId(const std::string &developerId,
        std::vector<BundleInfo> &bundleInfos, int32_t userId);
    ErrCode GetDeveloperIds(const std::string &appDistributionType,
        std::vector<std::string> &developerIdList, int32_t userId);
    ErrCode SwitchUninstallState(const std::string &bundleName, const bool &state,
        const bool isNeedSendNotify, bool &stateChange);

    ErrCode AddCloneBundle(const std::string &bundleName, const InnerBundleCloneInfo &attr);
    ErrCode RemoveCloneBundle(const std::string &bundleName, const int32_t userId, int32_t appIndex);
    // CLI sandbox methods
    ErrCode AddCliSandboxBundle(const std::string &bundleName, const InnerCliSandboxInfo &sandboxInfo);
    ErrCode RemoveCliSandboxBundle(const std::string &bundleName, const int32_t userId, int32_t appIndex);
    ErrCode AddCallerToCliSandbox(const std::string &bundleName, int32_t userId,
        int32_t appIndex, const std::string &creatorBundleName);
    ErrCode QuerySandboxCloneAbilityInfo(const std::string &creatorBundleName, const ElementName &element,
        int32_t flags, int32_t userId, int32_t appIndex, AbilityInfo &abilityInfo) const;
    ErrCode QueryAbilityInfoByContinueType(const std::string &bundleName, const std::string &continueType,
        AbilityInfo &abilityInfo, int32_t userId, int32_t appIndex = 0) const;
    ErrCode GetBundleNameAndIndex(const int32_t uid, std::string &bundleName, int32_t &appIndex) const;
    ErrCode GetBundleNameAndIndexForUid(const int32_t uid, std::string &bundleName, int32_t &appIndex) const;

    ErrCode QueryCloneAbilityInfo(const ElementName &element, int32_t flags, int32_t userId,
        int32_t appIndex, AbilityInfo &abilityInfo) const;
    ErrCode GetCloneBundleInfo(const std::string &bundleName, int32_t flags, int32_t appIndex,
        BundleInfo &bundleInfo, int32_t userId) const;
    ErrCode GetMainAndCloneBundleInfo(const std::string &bundleName, uint32_t flags,
        int32_t userId, std::vector<BundleInfo> &bundleInfos) const;
    std::vector<int32_t> GetCloneAppIndexes(const std::string &bundleName, int32_t userId) const;
    std::set<int32_t> GetCloneAppIndexes(const std::string &bundleName) const;
    /**
     * @brief Get all CLI sandbox app indexes for the specified bundle and user.
     * @param bundleName Indicates the bundle name.
     * @param userId Indicates the user ID.
     * @return Returns the vector of CLI sandbox app indexes.
     */
    std::vector<int32_t> GetCliSandboxAppIndexes(const std::string &bundleName, int32_t userId) const;
    ErrCode GetCliSandboxBundleInfo(const std::string &bundleName, int32_t flags, int32_t appIndex,
        BundleInfo &bundleInfo, int32_t userId) const;
    int32_t GetCliSandboxCountByCreator(const std::string &bundleName, int32_t userId,
        const std::string &creatorBundleName) const;

    ErrCode ExplicitQueryExtensionInfoV9(const Want &want, int32_t flags, int32_t userId,
        ExtensionAbilityInfo &extensionInfo, int32_t appIndex = 0) const;

    void QueryAllCloneExtensionInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &infos) const;
    void QueryAllCloneExtensionInfosV9(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &infos) const;
    ErrCode GetAppIdByBundleName(const std::string &bundleName, std::string &appId) const;

    // Shared-layer-only semantics: bare-bundleName lookup that never sees the
    // isolated layer. Dispose-rule query entries with a user context must use
    // the userId overload below (R12-3 layer awareness).
    ErrCode GetAppIdAndAppIdentifierByBundleName(const std::string &bundleName, std::string &appId,
        std::string &appIdentifier) const;
    // Layer-aware variant (R12-3, AMS dispose query entries): isolated layer
    // (userBundleInfos_[userId]) first, shared layer fallback unchanged.
    ErrCode GetAppIdAndAppIdentifierByBundleName(const std::string &bundleName, int32_t userId,
        std::string &appId, std::string &appIdentifier) const;

    std::string AppIdAndAppIdentifierTransform(const std::string appIdOrAppIdentifier) const;

    ErrCode GetSignatureInfoByBundleName(const std::string &bundleName, SignatureInfo &signatureInfo) const;

    ErrCode GetSignatureInfoByUid(const int32_t uid, SignatureInfo &signatureInfo) const;

    /**
     * @brief Obtains the apiTargetVersion based on a given uid.
     * @param uid Indicates the uid of the application.
     * @param apiTargetVersion Indicates the obtained apiTargetVersion value.
     * @return Returns ERR_OK if successfully obtained; returns error code otherwise.
     */
    ErrCode GetApiTargetVersionByUid(const int32_t uid, int32_t &apiTargetVersion) const;

    ErrCode GetInnerBundleInfoWithSandboxByUid(const int uid, InnerBundleInfo &innerBundleInfo) const;

    ErrCode UpdateAppEncryptedStatus(const std::string &bundleName, bool isExisted,
        int32_t appIndex = 0, bool needSaveStorage = true);

    ErrCode AddDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId);
    ErrCode DeleteDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId);
    ErrCode UpdateDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId);
    ErrCode GetAllDesktopShortcutInfo(int32_t userId, std::vector<ShortcutInfo> &shortcutInfos);
    ErrCode DeleteDesktopShortcutInfo(const std::string &bundleName);
    ErrCode DeleteDesktopShortcutInfo(const std::string &bundleName, int32_t userId, int32_t appIndex);

    void GetBundleInfosForContinuation(std::vector<BundleInfo> &bundleInfos) const;

    void AddInstallingBundleName(const std::string &bundleName, const int32_t userId);
    void DeleteInstallingBundleName(const std::string &bundleName, const int32_t userId);
    void GetBundleInstallStatus(const std::string &bundleName, const int32_t userId,
        BundleInstallStatus &bundleInstallStatus);
    /**
     * @brief Get a list of application package names that continue the specified package name.
     * @param continueBundleName The package name that is being continued.
     * @param bundleNames Continue the list of specified package names.
     * @param userId Indicates the user ID.
     * @return Returns ERR_OK if successfully obtained; returns error code otherwise.
     */
    ErrCode GetContinueBundleNames(
        const std::string &continueBundleName, std::vector<std::string> &bundleNames, int32_t userId);
    void HandleOTACodeEncryption();
    ErrCode HandleDetermineCloneNumList(
        const std::vector<std::tuple<std::string, std::string, uint32_t>> &determineCloneNumList);
    bool GetMultiAppModeTypeByBundleName(const std::string &bundleName, MultiAppModeType &type);
    bool HasAppOrAtomicServiceInUser(const std::string &bundleName, int32_t userId) const;
    bool GetAllAppAndAtomicServiceInUser(int32_t userId, std::vector<std::string> &bundleList) const;

    ErrCode IsBundleInstalled(const std::string &bundleName, int32_t userId, int32_t appIndex, bool &isInstalled);
    void CreateEl5Dir(const std::vector<CreateDirParam> &el5Params, bool needSaveStorage = false,
        bool toTempBundle = false);
    void CreateEl5DirNoCache(const std::vector<CreateDirParam> &el5Params, InnerBundleInfo &info);
    int32_t GetUidByBundleName(const std::string &bundleName, int32_t userId, int32_t appIndex) const;
    ErrCode GetBundleNameByAppId(const std::string &appId, std::string &bundleName);
    ErrCode GetAllPluginInfo(const std::string &hostBundleName, int32_t userId,
        std::vector<PluginBundleInfo> &pluginBundleInfos) const;
    ErrCode InnerGetAllPluginInfo(const std::string &hostBundleName, int32_t userId,
        std::vector<PluginBundleInfo> &pluginBundleInfos, bool onlyGetDeveloperDistribution = false) const;
    ErrCode GetPluginInfosFromRecord(const InnerBundleInfo &innerBundleInfo, int32_t userId,
        std::vector<PluginBundleInfo> &pluginBundleInfos, bool onlyGetDeveloperDistribution) const;
    ErrCode GetAllLocalPluginInfoForSelf(std::vector<PluginBundleInfo> &pluginBundleInfos) const;
    ErrCode GetDirForAtomicService(const std::string &bundleName, std::string &dataDir) const;
    ErrCode GetDirForAtomicServiceByUserId(const std::string &bundleName, int32_t userId,
        AccountSA::OhosAccountInfo &accountInfo, std::string &dataDir) const;
    std::string GetDirForApp(const std::string &bundleName, const int32_t appIndex) const;
    ErrCode GetDirByBundleNameAndAppIndex(const std::string &bundleName, const int32_t appIndex,
        std::string &dataDir);
    ErrCode GetExtensionSandboxDataDir(const std::string &bundleName,
        const std::string &extensionName, int32_t appIndex, std::string &dir);
    std::vector<int32_t> GetCloneAppIndexesByInnerBundleInfo(const InnerBundleInfo &innerBundleInfo,
        int32_t userId) const;
    std::vector<int32_t> GetCliSandboxAppIndexesByInnerBundleInfo(const InnerBundleInfo &innerBundleInfo,
        int32_t userId) const;
    ErrCode GetBundleDir(int32_t userId, BundleType type, AccountSA::OhosAccountInfo &accountInfo,
        BundleDir &bundleDir) const;
    ErrCode GetAllBundleDirs(int32_t userId, std::vector<BundleDir> &bundleDirs) const;
    ErrCode GetAssetAccessGroups(const std::string &bundleName, std::vector<std::string> &assetAccessGroups) const;
    ErrCode GetDeveloperId(const std::string &bundleName, std::string &developerId) const;
    ErrCode AddPluginInfo(const std::string &bundleName, const PluginBundleInfo &pluginBundleInfo,
        const int32_t userId);
    ErrCode RemovePluginInfo(const std::string &bundleName, const std::string &pluginBundleName,
        const int32_t userId);
    bool GetPluginBundleInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
        const int32_t userId, PluginBundleInfo &pluginBundleInfo);
    bool InnerGetPluginBundleInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
        const int32_t userId, PluginBundleInfo &pluginBundleInfo);
    bool FetchPluginBundleInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
        PluginBundleInfo &pluginBundleInfo);
    ErrCode UpdatePluginBundleInfo(const std::string &hostBundleName, const PluginBundleInfo &pluginBundleInfo);
    ErrCode RemovePluginFromUserInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
        const int32_t userId);
    ErrCode GetPluginAbilityInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
        const std::string &pluginModuleName, const std::string &pluginAbilityName,
        const int32_t userId, AbilityInfo &abilityInfo);
    ErrCode GetPluginHapModuleInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
        const std::string &pluginModuleName, const int32_t userId, HapModuleInfo &hapModuleInfo);
    ErrCode RegisterPluginEventCallback(const sptr<IBundleEventCallback> pluginEventCallback,
        const std::string callingBundleName);
    ErrCode UnregisterPluginEventCallback(const sptr<IBundleEventCallback> pluginEventCallback,
        const std::string &callingBundleName);
    void NotifyPluginEventCallback(const EventFwk::CommonEventData &eventData,
        const std::string &bundleName, bool isHsp = false);
    ErrCode GetDynamicIconInfo(const std::string &bundleName, std::vector<DynamicIconInfo> &dynamicIconInfos);
    void ProcessDynamicIconForOta();
    ErrCode GetAlternateIconInfoWhenUpdate(const std::string &bundleName,
        std::vector<AlternateIconInfo> &alternateIconInfos);
    ErrCode GetAllDynamicIconInfo(const int32_t userId, std::vector<DynamicIconInfo> &dynamicIconInfos);
    std::string GetCurDynamicIconModule(const std::string &bundleName, const int32_t userId, const int32_t appIndex);
    ErrCode SetShortcutVisibleForSelf(const std::string &shortcutId, bool visible);
    ErrCode DeleteShortcutVisibleInfo(const std::string &bundleName, int32_t userId, int32_t appIndex);
    bool GreatOrEqualTargetAPIVersion(const int32_t platformVersion, const int32_t minorVersion,
        const int32_t patchVersion);
    void FilterShortcutJson(nlohmann::json &jsonResult);
    ErrCode GetAllShortcutInfoForSelf(std::vector<ShortcutInfo> &shortcutInfos);
    ErrCode GetAlternateIcons(std::vector<AlternateIconInfo> &alternateIcons);
    ErrCode AddDynamicShortcutInfos(const std::vector<ShortcutInfo> &shortcutInfos, int32_t userId);
    ErrCode DeleteDynamicShortcutInfos(const std::string &bundleName, const int32_t appIndex, int32_t userId,
        const std::vector<std::string> &ids);
    void UpdateShortcutInfoResId(const std::string &bundleName, const int32_t userId);
    void RemoveInvalidShortcutInfo(std::vector<ShortcutInfo> &shortcutInfos) const;
    ErrCode SetShortcutsEnabled(const std::vector<ShortcutInfo> &shortcutInfos, bool isEnabled,
        std::map<std::string, std::vector<std::string>> &invalidShortcuts);
    ErrCode DeleteShortcutEnabledInfo(const std::string &bundleName);
    /**
     * @brief Delete bundle state for a specific user.
     * @param bundleName Indicates the bundle name.
     * @param userId Indicates the user id.
     * @return Returns ERR_OK if successful; returns error code otherwise.
     */
    ErrCode DeleteBundleStateByUserId(const std::string &bundleName, int32_t userId);
    ErrCode GetAllCloneAppIndexesAndUidsByInnerBundleInfo(const int32_t userId, std::unordered_map<std::string,
        std::vector<std::pair<int32_t, int32_t>>> &cloneInfos) const;
    void UpdateShortcutInfos(const std::string &bundleName);
    ErrCode GetPluginInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
        const int32_t userId, PluginBundleInfo &pluginBundleInfo);
    bool SetBundleUserInfoRemovable(const std::string bundleName, int32_t userId, bool removable);
    ErrCode GetTestRunner(const std::string &bundleName, const std::string &moduleName, ModuleTestRunner &testRunner);
    ErrCode ImplicitQueryAbilityInfosWithDefault(const Want &want, int32_t flags, int32_t userId,
        std::vector<AbilityInfo> &abilityInfos, AbilityInfo &defaultAbilityInfo, bool &findDefaultApp);
    ErrCode IsSystemApp(const std::string &bundleName, bool &isSystemApp);
    ErrCode SwitchUninstallStateByUserId(const std::string &bundleName, const bool state,
        int32_t userId, bool &stateChange);
    ErrCode GetPluginBundlePathForSelf(const std::string &pluginBundleName, std::string &codePath);
    ErrCode AtomicProcessWithBundleInfo(const std::string &bundleName,
        const std::function<ErrCode(InnerBundleInfo&)>& callback);
    std::string GetProfilePath(ProfileType profileType, const InnerModuleInfo &innerModuleInfo) const;
    void GetProfileDataList(ProfileType profileType, int32_t requestUserId,
        std::vector<BundleProfileData> &profileDataList) const;
    ErrCode GetAllJsonProfile(ProfileType profileType, int32_t userId,
        std::vector<JsonProfileInfo> &profileInfos) const;
    ErrCode GetAllIndependentSKills(const int32_t userId, std::vector<std::string> &bundleNames);
    std::vector<std::string> GetAppSkillBundleNames() const;
    ErrCode GetPluginExtensionInfo(const std::string &hostBundleName,
        const Want &want, const int32_t userId, ExtensionAbilityInfo &extensionInfo);
    bool CheckDeveloperIdSameWithDataGroupIds(const std::unordered_set<std::string> &dataGroupIds,
        const std::string &targetDeveloperId, int32_t userId) const;
    std::vector<CreateDirParam> GetAllExtensionDirsToUpdateSelinuxApl();
    ErrCode GetCreateDirParamByBundleOption(const BundleOptionInfo &optionInfo, CreateDirParam &dirParam) const;
    bool ProcessIdleInfo() const;
    ErrCode CheckBundleExist(const std::string &bundleName, int32_t userId, int32_t appIndex) const;
    bool IsCacheClearable(const std::string &bundleName, int32_t userId) const;
    bool DeleteRouterInfoForSharedBundle(const InnerBundleInfo &info, const int32_t versionCode);
    std::vector<std::string> GetAllowListenBundleNames(const std::string &bundleName) const;
    ErrCode GetSkillInfoForSelf(const std::string &moduleName, const std::string &skillName,
        int32_t userId, uint32_t flags, SkillInfo &skillInfo);
    ErrCode GetSkillInfosForSelf(uint32_t flags, int32_t userId,
        std::vector<SkillInfo> &skillInfos);
    ErrCode GetSkillInfo(const std::string &bundleName, const std::string &moduleName,
        const std::string &skillName, uint32_t flags, int32_t userId, SkillInfo &skillInfo);
    ErrCode GetSkillInfos(const std::string &bundleName, uint32_t flags,
        int32_t userId, std::vector<SkillInfo> &skillInfos);
    ErrCode GetAllSkillInfos(uint32_t flags, int32_t userId,
        std::vector<SkillInfo> &skillInfos);
    void ProcessEmptyOdid();
    bool MoveBundleInfoToTemp(const std::string &bundleName);
    // Dual-mode: move the other-mode (tempBundleInfos_) record of the given bundle name to
    // the current-mode map (bundleInfos_) in memory. Fails when the name is absent from
    // tempBundleInfos_ or already present in bundleInfos_ (same-name occupant). No DB write.
    bool MoveTempBundleInfoToCurrent(const std::string &bundleName);
    // Dual-mode: set the hidden (tempBundleInfos_) record's bundle status to ENABLED — the
    // temp-side counterpart of EnableBundle (which only addresses bundleInfos_). Memory-only,
    // no DB write, mirroring EnableBundle.
    bool EnableTempBundleInfo(const std::string &bundleName);
    bool UpdateBundleInfoPolicy(const std::string &bundleName,
        DeviceModeDistributionPolicy deviceModeDistributionPolicy, AppSandboxPolicy appSandboxPolicy);
    ErrCode GetDualModeBundleInfo(const std::string &bundleName, int32_t userId,
        DualModeBundleInfo &dualModeBundleInfo);
    /**
     * @brief Obtains the bundle info instances of the given bundle name: the
     * current-mode instance first, then the other-mode instance (only when
     * GET_BUNDLE_INFO_OF_ALL_DEVICE_MODE is set on a dual-mode device).
     * When GET_BUNDLE_INFO_OF_ANY_USER is set, an instance installed by any
     * user is returned (WITH_DISABLE is auto-set and the request user falls
     * back to the first installed user; used together with
     * GET_BUNDLE_INFO_WITH_APPLICATION, applicationFlags marks
     * FLAG_OTHER_INSTALLED and clears FLAG_INSTALLED accordingly).
     * @param bundleName Indicates the bundle name to be queried.
     * @param flags Indicates the information contained in the BundleInfo objects.
     * @param userId Indicates the user ID.
     * @param bundleInfos Indicates the obtained BundleInfo objects.
     * @return Returns ERR_OK if the bundle is found; returns error code otherwise.
     */
    ErrCode GetAllBundleInfoInstances(const std::string &bundleName, int32_t flags,
        int32_t userId, std::vector<BundleInfo> &bundleInfos) const;
    ErrCode GetMetadataByBundleName(const std::string &bundleName,
        std::vector<ModuleMetadata> &metadataInfos, int32_t userId) const;

private:
    /**
     * @brief Matches an installed bundle in the given cache by developerId, assetAccessGroup and userId.
     * @param bundleInfos Indicates the bundle info cache to search.
     * @param developerId Indicates the developer id.
     * @param assetAccessGroup Indicates the asset access group.
     * @param userId Indicates the user id.
     * @return Returns true if a matching installed bundle is found.
     */
    bool MatchInstalledBundle(const std::map<std::string, InnerBundleInfo> &bundleInfos,
        const std::string &developerId, const std::string &assetAccessGroup, int32_t userId) const;
    /**
     * @brief Matches a retained uninstall record of the current device mode by developerId,
     *        assetAccessGroup and userId.
     * @param uninstallBundleInfos Indicates the uninstall records to search.
     * @param developerId Indicates the developer id.
     * @param assetAccessGroup Indicates the asset access group.
     * @param userId Indicates the user id.
     * @return Returns true if a matching uninstall record is found.
     */
    bool MatchUninstallBundleInfo(const std::map<std::string, UninstallBundleInfo> &uninstallBundleInfos,
        const std::string &developerId, const std::string &assetAccessGroup, int32_t userId) const;
    /**
     * @brief Checks whether an uninstall record is visible in the current mode on a dual-mode device.
     * @param bundleKey Indicates the uninstall record key.
     * @param policy Indicates the record's device mode distribution policy.
     * @param isSecondaryMode Indicates whether the current mode is secondary.
     * @param policySet Indicates the configured policies, or an empty set for default rules.
     * @return Returns true if the uninstall record is visible in the current mode.
     */
    bool IsUninstallRecordVisible(const std::string &bundleKey, DeviceModeDistributionPolicy policy,
        bool isSecondaryMode, const std::set<DeviceModeDistributionPolicy> &policySet) const;
    // Caller must hold bundleInfoMutex_. Gives every declared ipc group id the same index for all users.
    void SyncIpcGroupInfos(InnerBundleInfo &info, const std::unordered_set<std::string> &validIds);
    /**
     * @brief Init transferStates.
     * @return
     */
    void InitStateTransferMap();
    /**
     * @brief Determine whether to delete the data status.
     * @param state Indicates the InstallState object.
     * @return Returns true if state is INSTALL_FAIL，UNINSTALL_FAIL，UNINSTALL_SUCCESS，or UPDATING_FAIL; returns false
     * otherwise.
     */
    bool IsDeleteDataState(const InstallState state) const;
    /**
     * @brief Determine whether it is disable.
     * @param state Indicates the InstallState object.
     * @return Returns true if install state is UPDATING_START or UNINSTALL_START; returns false otherwise.
     */
    bool IsDisableState(const InstallState state) const;
    /**
     * @brief Delete bundle info if InstallState is not INSTALL_FAIL.
     * @param bundleName Indicates the bundle Names.
     * @param state Indicates the InstallState object.
     * @return Returns true if install state is UPDATING_START or UNINSTALL_START; returns false otherwise.
     */
    void DeleteBundleInfo(const std::string &bundleName, const InstallState state, const bool isKeepData = false);
    /**
     * @brief Delete a user-isolate record from the per-user layer, the mirror of
     *        DeleteBundleInfo for userBundleInfos_ (reached through the install-state
     *        deletion routing when the state key is a user-record key).
     * @param recordUserId Indicates the owner user of the user-isolate record.
     * @param bundleName Indicates the bundle name.
     * @param state Indicates the InstallState object.
     * @param isKeepData Indicates whether to keep the uid reserved for a keep-data reinstall.
     */
    void DeleteUserBundleInfo(const int32_t recordUserId, const std::string &bundleName,
        const InstallState state, const bool isKeepData = false);
    /**
     * @brief Implicit query abilityInfos by the given Want.
     * @param want Indicates the information of the ability.
     * @param flags Indicates the information contained in the AbilityInfo object to be returned.
     * @param userId Indicates the user ID.
     * @param abilityInfos Indicates the obtained AbilityInfo of list.
     * @return Returns true if the AbilityInfo is successfully obtained; returns false otherwise.
     */
    bool ImplicitQueryAbilityInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<AbilityInfo> &abilityInfos, int32_t appIndex = 0) const;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    bool ImplicitQueryAbilityInfosForClone(const Want &want, int32_t flags, int32_t userId,
        std::vector<AbilityInfo> &abilityInfos, int32_t appIndex = 0) const;
#endif
    ErrCode ImplicitQueryAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
        std::vector<AbilityInfo> &abilityInfos, int32_t appIndex = 0) const;
    bool CheckAbilityInfoFlagExist(int32_t flags, AbilityInfoFlag abilityInfoFlag) const;
    void GetMatchAbilityInfos(const Want &want, int32_t flags, const InnerBundleInfo &info,
        int32_t userId, std::vector<AbilityInfo> &abilityInfos,
        const std::vector<std::string> &paramMimeTypes, int32_t appIndex = 0) const;
    void AddSkillUrisInfo(const std::vector<Skill> &skills, std::vector<SkillUriForAbilityAndExtension> &skillUris,
        std::optional<size_t> matchSkillIndex, std::optional<size_t> matchUriIndex) const;
    void GetMatchAbilityInfosV9(const Want &want, int32_t flags, const InnerBundleInfo &info,
        int32_t userId, std::vector<AbilityInfo> &abilityInfos,
        const std::vector<std::string> &paramMimeTypes, int32_t appIndex = 0) const;
    bool ExplicitQueryAbilityInfo(const Want &want, int32_t flags, int32_t userId, AbilityInfo &abilityInfo,
        int32_t appIndex = 0) const;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    bool ExplicitQueryAbilityInfoForClone(const Want &want, int32_t flags, int32_t userId, AbilityInfo &abilityInfo,
        int32_t appIndex = 0) const;
#endif
    ErrCode ExplicitQueryAbilityInfoV9(const Want &want, int32_t flags, int32_t userId, AbilityInfo &abilityInfo,
        int32_t appIndex = 0) const;
    ErrCode GenerateBundleId(const std::string &bundleName, int32_t &bundleId);
    /**
     * @brief Parse a bundleIdMap_ key into the original bundle name and app index.
     * @param keyName Indicates the map key: sandbox "\d+_name", clone "\d+clone_name",
     *                dual-mode "+clone-10000+name" or a plain bundle name.
     * @param bundleName Indicates the parsed original bundle name.
     * @param appIndex Indicates the parsed app index (0 for plain and dual-mode rules).
     * @return Returns true on a parseable key; false only for malformed numeric keys.
     */
    static bool ParseBundleIdKey(const std::string &keyName, std::string &bundleName, int32_t &appIndex);
    // Inserts the bundleIdMap_ entries for every identity of the info (main
    // users, clones, CLI sandboxes) at the DB-persistence point of an install —
    // no session-time staging, a failed install never pollutes the map.
    // Entries are deduplicated per derived bundleId (the same id keeps a
    // single entry). SPM ON only: under OFF the local allocator
    // (GenerateBundleId) and the boot restore maintain the map.
    void InsertBundleIdMapEntries(const InnerBundleInfo &info);
    // Primitive: derives the bundleId from the uid and inserts one entry. An
    // absent key is inserted directly; an existing key with the SAME name is a
    // no-op; an existing key mapped to a DIFFERENT name (a contract violation —
    // bundleIds are globally unique) is warned and overwritten with the latest
    // name (the query cross-check rejects a wrong-bundle hit anyway).
    // Takes bundleIdMapMutex_ internally; the caller must NOT hold it (the
    // boot-restore paths inline their locked writes instead).
    void InsertBundleIdMapEntry(int32_t uid, const std::string &keyName);
    void SaveLastAllocatedBundleId();
    int32_t GetUserIdByUid(int32_t uid) const;
    bool GetAllBundleInfos(int32_t flags, std::vector<BundleInfo> &bundleInfos) const;
    ErrCode GetAllBundleInfosV9(int32_t flags, std::vector<BundleInfo> &bundleInfos) const;
    // dual-mode: whether to query the other mode's variants; flag checked
    // first so flag-unset queries never read dual-mode system parameters
    static bool IsQueryAllDeviceMode(int32_t flags);
    // dual-mode: append other-mode variants for GetBundleInfosV9 (variants
    // only, no clones). Caller must hold bundleInfoMutex_ (shared)
    void GetTempBundleInfosV9(int32_t flags, int32_t requestUserId, bool ofAnyUserFlag,
        std::vector<BundleInfo> &bundleInfos) const;
    // dual-mode: append other-mode variants for GetAllBundleInfosV9.
    // Caller must hold bundleInfoMutex_ (shared)
    void GetAllTempBundleInfosV9(int32_t flags, std::vector<BundleInfo> &bundleInfos) const;
    bool ExplicitQueryExtensionInfo(const Want &want, int32_t flags, int32_t userId,
        ExtensionAbilityInfo &extensionInfo, int32_t appIndex = 0) const;
    bool ImplicitQueryExtensionInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &extensionInfos, int32_t appIndex = 0) const;
    ErrCode ImplicitQueryExtensionInfosV9(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &extensionInfos, int32_t appIndex = 0) const;
    ErrCode GetInnerBundleInfoNoLock(const std::string bundleName, const int32_t uid, const int32_t appIndex,
        const InnerBundleInfo *&innerBundleInfo) const;
    void GetMatchExtensionInfos(const Want &want, int32_t flags, const int32_t &userId, const InnerBundleInfo &info,
        std::vector<ExtensionAbilityInfo> &einfos, int32_t appIndex = 0) const;
    void GetMatchExtensionInfosV9(const Want &want, int32_t flags, int32_t userId, const InnerBundleInfo &info,
        std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex = 0) const;
    void GetAllExtensionInfos(uint32_t flags, int32_t userId, const InnerBundleInfo &info,
        std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex = 0) const;
    void GetOneExtensionInfosByExtensionTypeName(const std::string &typeName, uint32_t flags, int32_t userId,
        const InnerBundleInfo &info, std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex = 0) const;
    bool MatchUtd(Skill &skill, const std::string &utd, int32_t count) const;
    bool MatchUtd(const std::string &skillUtd, const std::string &wantUtd) const;
    bool MatchTypeWithUtd(const std::string &mimeType, const std::string &wantUtd) const;
    std::vector<int32_t> GetCloneAppIndexesNoLock(const std::string &bundleName, int32_t userId) const;
    // Two-layer lookups (design 2.2(6)). Callers must hold bundleInfoMutex_ (the
    // lock covering both layers); the NoLock suffix follows the existing convention.
    // Cross-layer variant for user-less queries: bundle-level invariants (type,
    // appId, signature, ...) are identical across isolated owners, so any isolated
    // hit is authoritative; shared layer keeps its historical behavior as fallback.
    const InnerBundleInfo *GetInnerBundleInfoCrossLayerNoLock(const std::string &bundleName) const;
    // Isolated-layer-only variant for request-user-scoped queries: an exact
    // (userId, bundleName) hit, nullptr otherwise; the shared layer fallback stays
    // in the caller so its historical miss behavior is kept verbatim.
    const InnerBundleInfo *GetIsolatedInnerBundleInfoByUserNoLock(
        int32_t userId, const std::string &bundleName) const;
    ErrCode ProcessDisableForBundle(InnerBundleInfo &innerBundleInfo,
        const InnerBundleUserInfo *innerBundleUserInfoPtr, const std::string &bundleName,
        int32_t disableAppIndex, const std::string &caller, int32_t requestUserId,
        bool needSendEvent, bool skipDisableForbidden,
        std::vector<NotifyBundleEvents> &eventsToSend,
        std::vector<std::tuple<std::string, int32_t, int32_t, int32_t>> &disabledBundles,
        std::vector<std::tuple<std::string, int32_t, bool, std::string>> &rollbackList,
        std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> &sysEventsToSend,
        std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> &exceptionEventsToSend);
    ErrCode ProcessEnableForBundle(InnerBundleInfo &innerBundleInfo,
        const InnerBundleUserInfo *innerBundleUserInfoPtr, const std::string &bundleName,
        int32_t enableAppIndex, const std::string &caller, int32_t requestUserId,
        bool needSendEvent,
        std::vector<NotifyBundleEvents> &eventsToSend,
        std::vector<std::tuple<std::string, int32_t, bool, std::string>> &rollbackList,
        std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> &sysEventsToSend,
        std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> &exceptionEventsToSend);
    ErrCode CheckDisableForbidden(const std::string &bundleName, int32_t requestUserId,
        int32_t disableAppIndex, bool skipDisableForbidden);
    NotifyBundleEvents BuildBatchNotifyEvent(const InnerBundleInfo &innerBundleInfo,
        const InnerBundleUserInfo &userInfo, const std::string &bundleName,
        int32_t appIndex, int32_t userId);
    void RollbackBatchSetEnabled(
        const std::vector<std::tuple<std::string, int32_t, bool, std::string>> &rollbackList,
        int32_t userId,
        std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> &exceptionEventsToSend);
    ErrCode ValidateBatchSetAppIndex(int32_t enableAppIndex, int32_t disableAppIndex);
    void ReportErrorAndRollback(const std::string &bundleName, int32_t userId, bool isEnable,
        int32_t appIndex, const std::string &caller, int32_t deviceModeDistributionPolicy,
        std::vector<std::tuple<std::string, int32_t, bool, std::string>> &rollbackList,
        std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> &exceptionEventsToSend);
    ErrCode ProcessBatchForAllBundles(int32_t requestUserId, int32_t enableAppIndex,
        int32_t disableAppIndex, const std::string &caller, bool needSendEvent,
        bool skipDisableForbidden,
        std::vector<NotifyBundleEvents> &eventsToSend,
        std::vector<std::tuple<std::string, int32_t, int32_t, int32_t>> &disabledBundles,
        std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> &sysEventsToSend,
        std::vector<std::tuple<std::string, int32_t, bool, int32_t, std::string, int32_t>> &exceptionEventsToSend);
    void KillDisabledBundleProcesses(
        const std::vector<std::tuple<std::string, int32_t, int32_t, int32_t>> &disabledBundles,
        const std::string &caller);
    void SendBatchNotifyEventsAsync(std::vector<NotifyBundleEvents> &&eventsToSend);
    void GetCloneAppInfo(const InnerBundleInfo &info, int32_t userId, int32_t flags,
        std::vector<ApplicationInfo> &appInfos) const;
    void GetCloneAppInfoV9(const InnerBundleInfo &info, int32_t userId, int32_t flags,
        std::vector<ApplicationInfo> &appInfos) const;
    void GetListForBundleInfo(const int32_t userId,
        bool isCurrentMode, std::vector<std::pair<std::string, bool>>& bundleInfoList);
    void GetBundleInfoList(const std::string &bundleName, std::vector<InnerBundleInfo>& bundleInfoList);
    ErrCode GetAllAppProvisionInfoForDualMode(const int32_t userId, std::vector<AppProvisionInfo> &appProvisionInfos);
#ifdef GLOBAL_RESMGR_ENABLE
    std::shared_ptr<Global::Resource::ResourceManager> GetResourceManager(const std::string &bundleName,
        const std::string &moduleName, int32_t userId, const std::string &localeInfo = Constants::EMPTY_STRING) const;
    std::shared_ptr<Global::Resource::ResourceManager> GetResourceManager(const std::string &hapPath) const;
#endif

    void FilterAbilityInfosByModuleName(const std::string &moduleName, std::vector<AbilityInfo> &abilityInfos) const;
    void InnerCreateEl5Dir(const CreateDirParam &el5Param);
    void SetEl5DirPolicy(const CreateDirParam &el5Param, bool needSaveStorage,
        bool toTempBundle = false);
    void SetEl5DirPolicy(const CreateDirParam &el5Param, InnerBundleInfo &info, std::string &keyId);

    // helpers of CreateBundleDataDirByBundleName: validate and fetch the target,
    // build the dir param, and create the el5 / data group dirs
    ErrCode GetBundleDataDirInfo(const std::string &bundleName, int32_t userId, int32_t appIndex,
        InnerBundleInfo &innerBundleInfo, int32_t &uid);
    CreateDirParam MakeBundleDataDirParam(const InnerBundleInfo &innerBundleInfo, const std::string &bundleName,
        int32_t userId, int32_t appIndex, int32_t uid);
    void CreateEl5AndDataGroupDirs(const InnerBundleInfo &innerBundleInfo, const CreateDirParam &createDirParam,
        int32_t userId, int32_t appIndex, int32_t uid);

    void FilterExtensionAbilityInfosByModuleName(const std::string &moduleName,
        std::vector<ExtensionAbilityInfo> &extensionInfos) const;
    void CompatibleOldBundleStateInKvDb();
    void ResetBundleStateData();
    bool QueryAbilityInfoWithFlags(const std::optional<AbilityInfo> &option, int32_t flags, int32_t userId,
        const InnerBundleInfo &innerBundleInfo, AbilityInfo &info, int32_t appIndex = 0) const;
    ErrCode QueryAbilityInfoWithFlagsV9(const std::optional<AbilityInfo> &option, int32_t flags, int32_t userId,
        const InnerBundleInfo &innerBundleInfo, AbilityInfo &info,
        int32_t appIndex = 0) const;
    bool ImplicitQueryCurAbilityInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<AbilityInfo> &abilityInfos, int32_t appIndex) const;
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    bool ImplicitQueryCurAbilityInfosForClone(const Want &want, int32_t flags, int32_t userId,
        std::vector<AbilityInfo> &abilityInfos, int32_t appIndex) const;
#endif
    ErrCode ImplicitQueryCurAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
        std::vector<AbilityInfo> &abilityInfos, int32_t appIndex) const;
    void ImplicitQueryAllAbilityInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<AbilityInfo> &abilityInfos, int32_t appIndex) const;
    void ImplicitQueryAllAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
        std::vector<AbilityInfo> &abilityInfos, int32_t appIndex) const;
    bool ImplicitQueryCurExtensionInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex) const;
    ErrCode ImplicitQueryCurExtensionInfosV9(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex) const;
    void ImplicitQueryAllExtensionInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex) const;
    void ImplicitQueryAllExtensionInfosV9(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex) const;
    ErrCode ImplicitQueryAllExtensionInfos(uint32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &infos, int32_t appIndex, const std::string &typeName = "") const;
    void GetMatchLauncherAbilityInfosForCloneInfos(const InnerBundleInfo& info, const AbilityInfo &abilityInfo,
        const InnerBundleUserInfo &bundleUserInfo, std::vector<AbilityInfo>& abilityInfos) const;
    void ModifyApplicationInfoByCloneInfo(const InnerBundleCloneInfo &cloneInfo,
        ApplicationInfo &applicationInfo) const;
    void ModifyBundleInfoByCloneInfo(const InnerBundleCloneInfo &cloneInfo, BundleInfo &bundleInfo) const;
    void GetCloneBundleInfos(const InnerBundleInfo &info, int32_t flags, int32_t userId,
        std::vector<BundleInfo> &bundleInfos) const;
    // Shared loop core of GetBundleInfos/GetTempBundleInfos: converts the variants of the
    // given map (bundleInfos_ or tempBundleInfos_) into BundleInfo for requestUserId with the
    // same type/enabled filters and clone expansion. Caller must hold bundleInfoMutex_ (shared).
    bool InnerGetBundleInfos(const std::map<std::string, InnerBundleInfo> &infos,
        int32_t flags, int32_t requestUserId, std::vector<BundleInfo> &bundleInfos) const;
    bool AddBundleInfoIfEnabled(const InnerBundleInfo &info, const std::string &bundleName, uint32_t flags,
        int32_t userId, std::vector<BundleInfo> &bundleInfos, bool withDisable,
        int32_t appIndex, int32_t responseUserId) const;
    // dual-mode: append one instance if enabled (or WITH_DISABLE set);
    // completely disabled records are never visible. With ANY_USER, fall back
    // to the first installed user of this record when the request user has
    // not installed it. Caller must hold bundleInfoMutex_ (shared)
    void AddBundleInfoInstanceIfEnabled(const InnerBundleInfo &info, int32_t flags,
        int32_t requestUserId, int32_t originalUserId, bool withDisable,
        std::vector<BundleInfo> &bundleInfos) const;
    ErrCode BuildBundleInfoWithProcess(const InnerBundleInfo &info, const std::string &bundleName, uint32_t flags,
        int32_t userId, int32_t responseUserId, int32_t appIndex, BundleInfo &bundleInfo) const;
    void GetBundleNameAndIndexByName(const std::string &keyName, std::string &bundleName, int32_t &appIndex) const;
    void GetCloneAbilityInfos(std::vector<AbilityInfo> &abilityInfos,
        const ElementName &element, int32_t flags, int32_t userId) const;
    void GetCloneAbilityInfosV9(std::vector<AbilityInfo> &abilityInfos,
        const ElementName &element, int32_t flags, int32_t userId) const;
    bool ExplicitQueryCloneAbilityInfo(const ElementName &element, int32_t flags, int32_t userId,
        int32_t appIndex, AbilityInfo &abilityInfo) const;
    ErrCode ExplicitQueryCloneAbilityInfoV9(const ElementName &element, int32_t flags, int32_t userId,
        int32_t appIndex, AbilityInfo &abilityInfo) const;
    void ImplicitQueryCloneAbilityInfos(
        const Want &want, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos) const;
    bool ImplicitQueryCurCloneAbilityInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<AbilityInfo> &abilityInfos) const;
    void ImplicitQueryAllCloneAbilityInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<AbilityInfo> &abilityInfos) const;
    void ImplicitQueryCloneAbilityInfosV9(
        const Want &want, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos) const;
    bool ImplicitQueryCurCloneAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
        std::vector<AbilityInfo> &abilityInfos) const;
    void ImplicitQueryAllCloneAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
        std::vector<AbilityInfo> &abilityInfos) const;
    bool ImplicitQueryCurCloneExtensionAbilityInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &abilityInfos) const;
    ErrCode ImplicitQueryCurCloneExtensionAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &abilityInfos) const;
    bool ImplicitQueryAllCloneExtensionAbilityInfos(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &infos) const;
    ErrCode ImplicitQueryAllCloneExtensionAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &abilityInfos) const;
    ErrCode CheckInnerBundleInfoWithFlags(
        const InnerBundleInfo &innerBundleInfo, const int32_t flags, int32_t userId, int32_t appIndex = 0) const;
    ErrCode CheckInnerBundleInfoWithFlagsV9(
        const InnerBundleInfo &innerBundleInfo, const int32_t flags, int32_t userId, int32_t appIndex = 0) const;
    ErrCode CheckBundleAndAbilityDisabled(const InnerBundleInfo &info, int32_t flags, int32_t userId) const;
    void AddAppDetailAbilityInfo(InnerBundleInfo &info) const;
    void GetAllLauncherAbility(const Want &want, std::vector<AbilityInfo> &abilityInfos,
        const int32_t userId, const int32_t requestUserId) const;
    ErrCode GetLauncherAbilityByBundleName(const Want &want, std::vector<AbilityInfo> &abilityInfos,
        const int32_t userId, const int32_t requestUserId) const;
    void ModifyLauncherAbilityInfo(bool isStage, AbilityInfo &abilityInfo) const;
    bool MatchPrivateType(const Want &want, const std::vector<std::string> &supportExtNames,
        const std::vector<std::string> &supportMimeTypes, const std::vector<std::string> &paramMimeTypes) const;
    bool UpdateOverlayInfo(const InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo);
    void ResetExternalOverlayModuleState(const std::string &bundleName, const std::string &modulePackage);
    // The record identity scopes the carrier scan (CC-001 fix); the default
    // keeps the shared-target scope for legacy 3-arg callers (tests).
    void BuildExternalOverlayConnection(const std::string &moduleName, InnerBundleInfo &oldInfo,
        int32_t userId, int32_t recordUserId = Constants::INVALID_USERID);
    void RemoveOverlayInfoAndConnection(const InnerBundleInfo &innerBundleInfo, const std::string &bundleName);
    // User-isolate (CC-001 fix): per-map scan bodies shared by the layered overlay
    // connection/removal passes; a false return mirrors the historical
    // whole-function early exits on validation failures.
    bool ProcessExternalOverlayCarriers(std::map<std::string, InnerBundleInfo> &carriers,
        const std::string &moduleName, InnerBundleInfo &oldInfo, const char *layer);
    void InvalidateOverlayCarrierStates(std::map<std::string, InnerBundleInfo> &carriers,
        const std::string &bundleName);
    ErrCode FindAbilityInfoInBundleInfo(const InnerBundleInfo &innerBundleInfo, const std::string &moduleName,
        const std::string &abilityName, AbilityInfo &abilityInfo) const;
    void RestoreSandboxUidAndGid(std::map<int32_t, std::string> &bundleIdMap);
    bool IsUpdateInnerBundleInfoSatisified(const InnerBundleInfo &oldInfo, const InnerBundleInfo &newInfo) const;
    ErrCode ProcessBundleMenu(BundleInfo& bundleInfo, int32_t flag, bool clearData) const;
    bool MatchShare(const Want &want, const std::vector<Skill> &skills) const;
    std::vector<Skill> FindSkillsContainShareAction(const std::vector<Skill> &skills) const;
    void SetLaunchWantActionAndEntity(const InnerBundleInfo *innerBundleInfo, Want &want) const;
    void EmplaceExtensionInfo(const InnerBundleInfo &info, const std::vector<Skill> &skills,
        ExtensionAbilityInfo &extensionInfo, int32_t flags, int32_t userId, std::vector<ExtensionAbilityInfo> &infos,
        std::optional<size_t> matchSkillIndex, std::optional<size_t> matchUriIndex, int32_t appIndex = 0) const;
    void EmplaceAbilityInfo(const InnerBundleInfo &info, const std::vector<Skill> &skills, AbilityInfo &abilityInfo,
        int32_t flags, int32_t userId, std::vector<AbilityInfo> &infos,
        std::optional<size_t> matchSkillIndex, std::optional<size_t> matchUriIndex, int32_t appIndex = 0) const;
    void AddAppHspBundleName(const BundleType type, const std::string &bundleName);
    void ConvertServiceHspToSharedBundleInfo(const InnerBundleInfo &innerBundleInfo,
        std::vector<BaseSharedBundleInfo> &baseSharedBundleInfos) const;
    void ProcessBundleRouterMap(const InnerBundleInfo &innerBundleInfo,
        BundleInfo& bundleInfo, int32_t flag, int32_t userId) const;
    void ProcessAllowedAcls(const InnerBundleInfo &newInfo, InnerBundleInfo &oldInfo) const;
    void ProcessCertificate(BundleInfo& bundleInfo, const std::string &bundleName, int32_t flags) const;
    void FilterAbilityInfosByAppLinking(const Want &want, int32_t flags,
        std::vector<AbilityInfo> &abilityInfos) const;
    void GetMultiLauncherAbilityInfo(const Want& want,
        const InnerBundleInfo& info, const InnerBundleUserInfo &bundleUserInfo,
        int64_t installTime, std::vector<AbilityInfo>& abilityInfos) const;
    void CreateNewDataGroupInfo(const std::string &groupId, const int32_t userId,
        const DataGroupInfo &oldDataGroupInfo, DataGroupInfo &newDataGroupInfo);
    ErrCode CreateEl5GroupDirs(const std::vector<DataGroupInfo> &dataGroupInfos, int32_t userId,
        bool hasInputMethodExtension = false);
    ErrCode CreateGroupDirs(const std::vector<DataGroupInfo> &dataGroupInfos, int32_t userId,
        bool needCreateEl5Dir, DataDirEl dirEl, bool hasInputMethodExtension = false);

    void PreProcessAnyUserFlag(const std::string &bundleName, int32_t& flags, int32_t &userId) const;
    void PostProcessAnyUserFlags(int32_t flags, int32_t userId,
        int32_t originalUserId, BundleInfo &bundleInfo, const InnerBundleInfo &innerBundleInfo) const;
    void GetExtensionAbilityInfoByTypeName(uint32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &infos, const std::string &typeName) const;
    bool ProcessShortcutInfo(const AbilityInfo &abilityInfo, ShortcutJson &shortcutJson) const;
    bool GetShortcutInfosByInnerBundleInfo(
        const InnerBundleInfo &info, std::vector<ShortcutInfo> &shortcutInfos) const;
    void SetDualModeCloneShortcutAppIndex(
        const InnerBundleInfo &info, std::vector<ShortcutInfo> &shortcutInfos) const;
    bool GetShortcutInfosByAbilityInfo(const InnerBundleInfo &info, const AbilityInfo &abilityInfo,
        std::vector<ShortcutInfo> &shortcutInfos) const;
    std::string TryGetRawDataByExtractor(const std::string &hapPath, const std::string &profileName,
        const AbilityInfo &abilityInfo) const;
    void RestoreUidAndGidFromUninstallInfo();
    std::string GenerateUuid() const;
    std::string GenerateUuidByKey(const std::string &key) const;
    bool CheckUpdateTimeWithBmsParam(const int64_t updateTime) const;
    bool InnerProcessShortcutId(const int64_t updateTime, const std::string &hapPath,
        std::vector<ShortcutInfo> &shortcutInfos) const;
    void GetPreBundleSize(const std::string &name, std::vector<BundleStorageStats> &bundleStats) const;
    bool GetAdaptBaseShareBundleInfo(const InnerBundleInfo &innerBundleInfo, const Dependency &dependency,
        BaseSharedBundleInfo &baseSharedBundleInfo) const;
    ErrCode CheckShortcutIdsUnique(const InnerBundleInfo &innerBundleInfo, const int32_t userId,
        const std::vector<ShortcutInfo> &shortcutInfos, std::vector<std::string> &ids) const;
    ErrCode CheckModuleNameAndAbilityName(const std::vector<ShortcutInfo>& shortcutInfos,
        const InnerBundleInfo &innerBundleInfo) const;
    ErrCode GetTargetShortcutInfo(const std::string &bundleName, const std::string &shortcutId,
        const std::vector<ShortcutInfo> &shortcutInfos, ShortcutInfo &targetShortcutInfo) const;
    std::string GetRelationPath() const;
    void LoadSaUidMap(std::map<std::string, std::set<int32_t>> &saUidMap) const;
    std::set<int32_t> GetBindingSAUidsByBundleName(const std::string &bundleName,
        const std::map<std::string, std::set<int32_t>> &saUidMap) const;
    void CalculatePreInstalledBundleSize(const std::string &bundleName, const int32_t appIndex,
        std::vector<int64_t> &bundleStats) const;
    ErrCode BatchGetBundleStats(const std::vector<std::string> &bundleNames, const int32_t userId,
        std::unordered_map<std::string, std::unordered_set<int32_t>> &uidMap,
        std::vector<BundleStorageStats> &bundleStats) const;
    ErrCode BatchGetBundleStatsDualMode(const std::vector<std::string> &bundleNames,
        const std::unordered_map<std::string, std::unordered_set<int32_t>> &uidMap,
        std::vector<BundleStorageStats> &bundleStats, const int32_t userId) const;
    void GetAllInstallBundleUids(const int32_t userId, const int32_t requestUserId, int32_t &responseUserId,
        std::unordered_set<int32_t> &uids, std::vector<std::string> &bundleNames) const;
    bool ProcessUninstallBundle(std::vector<BundleOptionInfo> &bundleOptionInfos) const;
    void ProcessShortcutInfos(const InnerBundleInfo &info, const std::string moduleName, const std::string abilityName,
        const int32_t appIndex, const int32_t requestUserId, std::vector<ShortcutInfo> &shortcutInfos) const;
    void GetRouterInfoForSharedBundle(const InnerBundleInfo &innerBundleInfo,
        std::vector<RouterItem> &routerInfos) const;
    void MergeRouterItems(const std::vector<RouterItem>& sharedBundleRouterInfos,
        std::vector<RouterItem>& pluginRouterInfos) const;
    bool ParseUserKey(const std::string &userKey, int32_t &userId, int32_t &appIndex) const;

private:
    enum class SkillQueryAccessLevel {
        ALL,
        SYSTEM_AND_PUBLIC,
        PUBLIC_ONLY,
    };

    std::vector<EventFwk::CommonEventData> GetEventsForOtherUsers(
        const EventFwk::CommonEventData &eventData) const;

    ErrCode FindSkillInfoFromAllBundles(const std::string &skillName, uint32_t flags,
        int32_t requestUserId, const std::string &callingBundleName, bool isPrivilegedCaller,
        SkillInfo &skillInfo);
    ErrCode GetSkillInfoForSpecialUser(const std::string &bundleName, int32_t &userId) const;

    static void GetSkillInfoWithFlags(const InnerBundleInfo &info, const InnerModuleInfo &moduleInfo,
        const SkillProfile &profile, uint32_t flags, SkillInfo &skillInfo);
    static void CollectVisibleSkillInfosFromBundle(const InnerBundleInfo &info, SkillQueryAccessLevel accessLevel,
        uint32_t flags, std::vector<SkillInfo> &skillInfos);
    static SkillQueryAccessLevel GetSkillQueryAccessLevel(const std::string &targetBundleName,
        const std::string &callingBundleName, bool isPrivilegedCaller);
    static bool IsSkillVisibleForQuery(const SkillProfile &profile, SkillQueryAccessLevel accessLevel);

    bool initialUserFlag_ = false;
    int32_t baseAppUid_ = Constants::BASE_APP_UID;
    int32_t lastAllocatedBundleId_ = Constants::BASE_APP_UID;  // monotonic cursor to avoid immediate reuse of freed ids
    mutable std::mutex stateMutex_;
    mutable std::mutex multiUserIdSetMutex_;
    mutable std::mutex hspBundleNameMutex_;
    mutable std::mutex pluginCallbackMutex_;
    mutable std::mutex eventCallbackMutex_;
    mutable std::shared_mutex bundleInfoMutex_;
    std::weak_ptr<std::set<std::string>> bootReconcileNames_; // protected by bundleInfoMutex_
    // === DUAL_MODE: switch <-> install/update/uninstall mutual exclusion ===
    // Switch takes the exclusive side with try_to_lock (BUSY fast-fail, 8519944); bundle
    // operations (queued tasks via the BundleInstallerManager::AddTask wrapper, plus the
    // direct BundleInstallerHost entries) try the shared side without blocking and fail
    // fast with the same error while a switch is in flight (r13: both sides fast-fail).
    // Lock order (one-way, no deadlock): dualModeSwitchMutex_ -> bundleInfoMutex_ -> stateMutex_.
    mutable std::shared_mutex dualModeSwitchMutex_;
    mutable std::shared_mutex bundleIdMapMutex_;
    mutable std::shared_mutex callbackMutex_;
    mutable std::shared_mutex bundleMutex_;
    mutable std::shared_mutex installingBundleNamesMutex_;
    std::shared_ptr<IBundleDataStorage> dataStorage_;
    std::shared_ptr<IPreInstallDataStorage> preInstallDataStorage_;
    std::shared_ptr<BundleStateStorage> bundleStateStorage_;
    std::shared_ptr<BundlePromise> bundlePromise_ = nullptr;
    std::shared_ptr<BundleSandboxAppHelper> sandboxAppHelper_;
    std::shared_ptr<IShortcutDataStorage> shortcutStorage_;
    std::shared_ptr<IRouterDataStorage> routerStorage_;
    std::shared_ptr<UninstallDataMgrStorageRdb> uninstallDataMgr_;
    std::shared_ptr<FirstInstallDataMgrStorageRdb> firstInstallDataMgr_;
    std::shared_ptr<ShortcutVisibleDataStorageRdb> shortcutVisibleStorage_;
    std::shared_ptr<ShortcutEnabledDataStorageRdb> shortcutEnabledStorage_;
    // use vector because these functions using for IPC, the bundleName may duplicate
    std::vector<sptr<IBundleStatusCallback>> callbackList_;
    // common event callback
    std::vector<sptr<IBundleEventCallback>> eventCallbackList_;
    // using for locking by bundleName
    std::unordered_map<std::string, std::mutex> bundleMutexMap_;
    // using for generating bundleId
    // key:bundleId
    // value:bundleName
    std::map<int32_t, std::string> bundleIdMap_;
    // all installed bundles
    // key:bundleName
    // value:innerbundleInfo
    std::map<std::string, InnerBundleInfo> bundleInfos_;
    // === USER_ISOLATE: per-user isolate records, split from the shared layer on load by
    // user-record keys (u<userId>+<bundleName>). Same lock domain as bundleInfos_
    // (bundleInfoMutex_); invariant R1: a (userId, bundleName) lives in at most one layer
    // and same-name shared/isolate records never coexist device-wide.
    // key:userId (record owner)
    // value:bundleName -> innerbundleInfo
    std::map<int32_t, std::map<std::string, InnerBundleInfo>> userBundleInfos_;
    // === USER_ISOLATE END ===
    // === DUAL_MODE: Apps not queryable in current mode ===
    // Secondary mode: different-package apps (stored in DB with +clone-10000+ prefix, loaded as original bundleName)
    // Primary mode: different-package apps (stored with original bundleName, but not queryable)
    // key:bundleName (original, without prefix)
    // value:innerbundleInfo
    std::map<std::string, InnerBundleInfo> tempBundleInfos_;
    // === DUAL_MODE END ===
    // key:bundle name
    std::map<std::string, InstallState> installStates_;
    // current-status:previous-statue pair
    std::multimap<InstallState, InstallState> transferStates_;
    // save all created users.
    std::set<int32_t> multiUserIdsSet_;
    std::set<std::string> appServiceHspBundleName_;
    // using for plugin event callback
    std::map<std::string, std::vector<sptr<IBundleEventCallback>>> pluginCallbackMap_;
    // using for bundle status
    std::unordered_map<std::string, std::set<int32_t>> installingBundleNames_;
    // death recipient maps
    std::map<sptr<IRemoteObject>, sptr<IRemoteObject::DeathRecipient>> callbackDeathRecipientMap_;
    std::map<sptr<IRemoteObject>, sptr<IRemoteObject::DeathRecipient>> eventCallbackDeathRecipientMap_;
    std::map<sptr<IRemoteObject>, sptr<IRemoteObject::DeathRecipient>> pluginCallbackDeathRecipientMap_;

    static bool HasAppLinkingFlag(uint32_t flags);
    static bool HasOnlySharedModules(const InnerBundleInfo &innerBundleInfo);
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_DATA_MGR_H
