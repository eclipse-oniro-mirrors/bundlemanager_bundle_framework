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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_MGR_SERVICE_EVENT_HANDLER_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_MGR_SERVICE_EVENT_HANDLER_H

#include <list>
#include <map>
#include <set>
#include <unordered_map>
#include <unordered_set>

#include "bundle_constants.h"
#include "bundle_data_mgr.h"
#include "bundle_mgr_host_impl.h"
#include "bundle_verify_mgr.h"
#include "accesstoken_kit.h"
#include "common_event_manager.h"
#include "common_event_subscriber.h"
#include "common_event_support.h"
#include "hap_token_info.h"
#include "pre_install_bundle_info.h"
#include "pre_install_exception_mgr.h"
#include "pre_scan_info.h"
#include "nlohmann/json.hpp"

namespace OHOS {
namespace AppExecFwk {
class BundleMgrService;
enum class ScanMode : uint8_t;
enum class ResultMode : uint8_t;

enum class ResultCode : uint8_t {
    RECOVER_OK = 0,
    REINSTALL_OK,
    NO_INSTALLED_DATA,
    SYSTEM_ERROR,
};

enum OTAFlag : uint32_t {
    CHECK_ELDIR = 0x00000001,
    UPDATE_NATIVE_CHILD_PROCESS_PRELOAD_SO_LIST = 0x00000004,
    CHECK_LOG_DIR = 0x00000010,
    // Free low bit: no OTAFlag member has ever used it across the full git
    // history, and unlike the top bit its decimal value stays <= INT32_MAX
    // so the existing signed parsing in CheckOtaFlag/UpdateOtaFlag carries
    // it without change.
    REBUILD_RECONCILE_CACHE = 0x00000020,
    CHECK_FILE_MANAGER_DIR = 0x00000100,
    CHECK_SHADER_CAHCE_DIR = 0x00000200,  // deprecated: no longer used
    CHECK_PREINSTALL_DATA = 0x00000400,
    CHECK_CLOUD_SHADER_DIR = 0x00000800,  // deprecated: no longer used
    CHECK_BACK_UP_DIR = 0x00001000,
    CHECK_RECOVERABLE_APPLICATION_INFO = 0x00002000,
    CHECK_INSTALL_SOURCE = 0x00004000,
    DELETE_DEPRECATED_ARK_PATHS = 0x00008000,
    CHECK_EXTENSION_ABILITY = 0x00010000,
    PROCESS_DYNAMIC_ICON = 0x00020000,
    PROCESS_THEME_AND_DYNAMIC_ICON = 0x00040000,
    CHECK_SYSTEM_OPTIMIZE_SHADER_CAHCE_DIR = 0x00080000,
    UPDATE_MODULE_JSON = 0x00100000,
    PROCESS_ROUTER_MAP = 0x00200000,
    UPDATE_EXTENSION_DIRS_SELINUX_APL = 0x00400000,
    ADD_IDLE_INFO = 0x00800000,
    UPDATE_ALTERNATE_ICONS = 0x01000000,
    UPDATE_MODULE_JSON_EXTEND_FIELDS = 0x02000000,
    DELETE_RESOURCE_SLAVE_DB = 0x04000000,
    MIGRATE_UNINSTALL_BUNDLE_RESOURCE = 0x08000000,
    CHECK_PRINT_SERVICE_DIR = 0x10000000,
    MIGRATE_SKILL_DIR = 0x20000000,
    MIGRATE_UID_TO_ATM = 0x40000000,
    UPDATE_KEEP_DATA_ON_UNINSTALL = 0x00000002,
};

enum class ScanResultCode : uint8_t {
    SCAN_HAS_DATA_PARSE_SUCCESS,
    SCAN_HAS_DATA_PARSE_FAILED,
    SCAN_NO_DATA,
};

enum class ModuleUpdateStatus : uint8_t {
    DEFAULT = 1,
    UPDATE = 2,
    REVERT = 3
};

struct HmpBundlePathInfo {
    std::string bundleName;
    std::string hmpName;
    std::string bundleDir;
    std::string hspDir;
};

// Parsed result of the preinstall dir scan of the guard recovery: the preinstall
// source dir and the per-hap parse results of one bundle, kept so the
// preinstalled_bundle rows lost from a salvaged db can be rebuilt.
struct PreInstallParsedInfo {
    std::string bundleDir;                                      // preinstall source dir
    std::unordered_map<std::string, InnerBundleInfo> hapInfos;  // hapPath -> parsed info
};

// === Dual-mode OTA support ===
// Dual-mode information of a package (the step-1 parse result).
// Same-name-same-package (IDENTICAL policies): the haps are the scan path itself; same-name-different-package
// (policies 4/6/8): haps are split into two groups by mode.
struct DualModePackageInfo {
    DeviceModeDistributionPolicy policy = DeviceModeDistributionPolicy::UNSPECIFIED;
    bool isDiffPackage = false;             // policy is 4/6/8 (same-name different-package)
    std::vector<std::string> mainModeHaps;  // absolute hap paths of the primary-mode side
    std::vector<std::string> subModeHaps;   // absolute hap paths of the secondary-mode side
};

// A pending cross-mode install/update task.
struct CrossModeOtaTask {
    std::vector<std::string> filePaths;
    bool removable = false;
    DeviceModeDistributionPolicy policy = DeviceModeDistributionPolicy::UNSPECIFIED;
    bool forceCrossModeOTAInstall = false;
};

class BMSEventHandler {
public:
    BMSEventHandler();
    ~BMSEventHandler();
    bool IsBootReconcileReady() const { return reconcileCacheReadyAtBoot_; }
    static std::vector<PreScanInfo> GetBootReconcilePreinstalledSources();
    static bool IsPreInstallCompressed(const std::string &path);
    /**
     * @brief Get preInstall root dir list,
     *        which the catalog of production has higher priority.
     * @param rootDirList Indicates the root dir list.
     * @return
     */
    static void GetPreInstallRootDirList(std::vector<std::string> &rootDirList);
    /**
     * @brief Load all preInstall infos from proFile.
     * @return Returns true if get the preInstall list successfully; returns false otherwise.
     */
    static bool LoadPreInstallProFile();
    /**
     * @brief Clear all preInstall infos cache.
     * @return
     */
    static void ClearPreInstallCache();
    /**
     * @brief Get the preInstall capability.
     * @param preBundleConfigInfo Indicates the preBundleConfigInfo.
     * @return Returns true if get the preInstall capability successfully; returns false otherwise.
     */
    static bool GetPreInstallCapability(PreBundleConfigInfo &preBundleConfigInfo);
    /**
     * @brief Check extension type name in the configuration file.
     * @param extensionTypeName Indicates the extensionTypeName to check in the configuration file.
     * @return Returns true if the extensionTypeName is in the configuration file; returns false otherwise.
     */
    static bool CheckExtensionTypeInConfig(const std::string &extensionTypeName);
    /**
     * @brief Has preInstall profile or not.
     * @return Returns result.
     */
    static bool HasPreInstallProfile();
    /**
     * @brief Bms start event.
     * @return
     */
    void BmsStartEvent();

    static void ProcessRebootQuickFixBundleInstall(const std::string &path, bool isOta);

    static void ProcessRebootQuickFixUnInstallAndRecover(const std::string &path);

    static void SavePreInstallException(const std::string &bundleDir);

    static void SavePreInstallExceptionBundleName(const std::string &bundleName);

    static void ProcessSystemBundleInstall(
        const PreScanInfo &preScanInfo,
        Constants::AppType appType,
        int32_t userId = Constants::UNSPECIFIED_USERID);

    static bool CheckOtaFlag(OTAFlag flag, bool &result);

    static void ReportInfosLossedEvent(HighRiskOperationType operation, int32_t userId);

    static bool UpdateOtaFlag(OTAFlag flag);

    static bool SaveBmsSystemTimeForShortcut();
    ErrCode CheckSystemOptimizeBundleShaderCache(const std::string &bundleName,
        int32_t appIndex, int32_t userId, int32_t uid);
    ErrCode CheckSystemOptimizeShaderCache();
    ErrCode CleanSystemOptimizeBundleShaderCache(const std::string &bundleName,
        int32_t appIndex, int32_t userId);
    ErrCode CleanSystemOptimizeShaderCache();
private:
    static std::shared_ptr<BundleDataMgr> GetDataMgrFromService();
    /**
     * @brief Before Bms start.
     * @return
     */
    void BeforeBmsStart();
    /**
     * @brief On Bms starting.
     * @return
     */
    void OnBmsStarting();
    /**
     * @brief After Bms start.
     * @return
     */
    void AfterBmsStart();
    /**
     * @brief Load install infos from db.
     * @return Returns true if load successfully; returns false otherwise.
     */
    bool LoadInstallInfosFromDb();
    /**
     * @brief Judge whether the db must be distrusted: either the last rebuild was
     *        interrupted (the dbRebuildMark mark survives) or the rdb salvage
     *        recovery gave up on this db (the .recover.failed file survives).
     * @return Returns true if the db must be rebuilt from the install dirs.
     */
    bool IsRebuildInterrupted();
    /**
     * @brief Overload with an explicit failed salvage snapshot path; the
     *        parameterless version checks the main bms db path.
     * @param failedSnapshotPath Full path of the failed salvage snapshot file.
     * @return Returns true if the db must be rebuilt from the install dirs.
     */
    bool IsRebuildInterrupted(const std::string &failedSnapshotPath);
    /**
     * @brief Persist the "rebuilding" mark before any bundle info is written into db,
     *        so an interrupted rebuild can be detected and redone on next boot even if
     *        part of the bundles have already been written into db.
     * @return
     */
    void MarkRebuildStart();
    /**
     * @brief Remove the "rebuilding" mark and the leftover failed salvage
     *        snapshot, only called when rebuild finished and every bundle info
     *        was verified written into db completely.
     */
    void MarkRebuildFinish();
    /**
     * @brief Overload with an explicit failed salvage snapshot path; the
     *        parameterless version removes the main bms db one.
     * @param failedSnapshotPath Full path of the failed salvage snapshot file.
     */
    void MarkRebuildFinish(const std::string &failedSnapshotPath);
    /**
     * @brief Guard against install infos lossed strategy.
     * @return Returns ResultCode for recover install infos.
     */
    ResultCode GuardAgainstInstallInfosLossedStrategy();
    /**
     * @brief Rebuild the preinstalled_bundle rows lost from a salvaged db: for
     *        every preinstall dir parsed during the guard recovery, save a fresh
     *        PreInstallBundleInfo when no row exists in the db. Existing rows
     *        (survived the salvage or written earlier in this recovery) are
     *        handled the way the first-boot preinstall does: the fields derived
     *        from the current preinstall source are refreshed and the paths of
     *        the possibly several preinstall dirs accumulate, while the runtime
     *        state (force uninstalled users etc.) is kept.
     * @param preInstallParsedInfos Indicates the parsed preinstall dir results.
     * @param userInfoMaps Indicates the scanned user infos.
     * @return Returns true when every lost row was saved successfully.
     */
    bool RebuildPreInstallBundleInfos(
        const std::map<std::string, PreInstallParsedInfo> &preInstallParsedInfos,
        const std::map<std::string, std::vector<InnerBundleUserInfo>> &userInfoMaps);
    /**
     * @brief Refresh an existing preinstalled_bundle row following the
     *        first-boot preinstall logic, keeping its runtime state.
     * @param dataMgr Indicates the BundleDataMgr.
     * @param bundleName Indicates the bundle name.
     * @param parsedInfo Indicates the parsed preinstall dir results.
     * @param currentInfo Indicates the current row read from db, refreshed in
     *        place from the parse result.
     * @return Returns true when the row was saved successfully (or the
     *         refreshed content is identical to the row read from db).
     */
    bool RefreshPreInstallBundleInfo(const std::shared_ptr<BundleDataMgr> &dataMgr,
        const std::string &bundleName, const PreInstallParsedInfo &parsedInfo,
        PreInstallBundleInfo &currentInfo);
    /**
     * @brief Populate the fields derived from the current preinstall source
     *        onto the row, mirroring the install-time needSavePreInstallInfo
     *        block of the first-boot preinstall: the hap paths accumulate and
     *        the source-derived fields (appType, versionCode, removable,
     *        label/icon/description/moduleName, systemApp, bundleType,
     *        u1Enable) are refreshed in place. Fields only a real install may
     *        change (isUninstalled, force uninstalled users, ota new install
     *        users) are left untouched. The hapInfos must
     *        not be empty, both call sites filter it beforehand.
     * @param parsedInfo Indicates the parsed preinstall dir results.
     * @param preInstallBundleInfo Indicates the row to populate in place.
     */
    void PopulatePreInstallInfoFromParse(const PreInstallParsedInfo &parsedInfo,
        PreInstallBundleInfo &preInstallBundleInfo);
    /**
     * @brief Scan and analyze install infos.
     * @param installInfos Indicates the install infos.
     * @param preInstallParsedInfos Indicates the parsed preinstall dir results.
     * @return
     */
    void ScanAndAnalyzeInstallInfos(
        std::map<std::string, std::vector<InnerBundleInfo>> &installInfos,
        std::map<std::string, PreInstallParsedInfo> &preInstallParsedInfos);
    /**
     * @brief Scan and analyze common install dir.
     * @param installInfos Indicates the install infos.
     * @return
     */
    void ScanInstallDir(
        std::map<std::string, std::vector<std::string>> &hapPathsMap);
    /**
     * @brief Get preInstall haps.
     * @param bundleDirs Indicates preInstall hapPath.
     * @return
     */
    void GetPreInstallDir(std::vector<std::string> &bundleDirs);
    /**
     * @brief Analyze hap to InnerBundleInfo.
     * @param isPreInstallApp Indicates is preInstallApp or not.
     * @param hapPathsMap Indicates the hapPathsMap which will be analyzed.
     * @param installInfos Indicates the install infos.
     * @return
     */
    void AnalyzeHaps(
        bool isPreInstallApp,
        const std::map<std::string, std::vector<std::string>> &hapPathsMap,
        std::map<std::string, std::vector<InnerBundleInfo>> &installInfos);
    /**
     * @brief Analyze hap to InnerBundleInfo.
     * @param isPreInstallApp Indicates is preInstallApp or not.
     * @param bundleDirs Indicates the bundleDirs which will be analyzed.
     * @param installInfos Indicates the install infos.
     * @param preInstallParsedInfos Indicates the parsed preinstall dir results,
     *        only filled when isPreInstallApp is true.
     * @return
     */
    void AnalyzeHaps(
        bool isPreInstallApp,
        const std::vector<std::string> &bundleDirs,
        std::map<std::string, std::vector<InnerBundleInfo>> &installInfos,
        std::map<std::string, PreInstallParsedInfo> &preInstallParsedInfos);
    /**
     * @brief Collect the parsed preinstall hap infos of one dir into the
     *        preInstallParsedInfos map, grouped by bundle name: a second dir
     *        of the same bundle merges its hap paths into the existing entry
     *        while the first dir is kept for the removable lookup.
     * @param bundleDir Indicates the preinstall dir the haps were parsed from.
     * @param hapInfos Indicates the parsed hap infos of the dir, moved from.
     * @param preInstallParsedInfos Indicates the collected results.
     * @return
     */
    static void CollectPreInstallParsedInfos(const std::string &bundleDir,
        std::unordered_map<std::string, InnerBundleInfo> &hapInfos,
        std::map<std::string, PreInstallParsedInfo> &preInstallParsedInfos);
    /**
     * @brief Get preBundle install dir.
     * @param bundleDirs Indicates the bundleDirs.
     * @return
     */
    void GetPreBundleDir(std::list<std::string> &bundleDirs);
    /**
     * @brief Check scaned hapPath whether end with .hap.
     * @param hapPaths Indicates the hapPaths.
     * @return Returns the checked hapPaths.
     */
    std::vector<std::string> CheckHapPaths(const std::vector<std::string> &hapPaths);
    /**
     * @brief Collect install infos from parse result.
     * @param hapInfos Indicates the parse result.
     * @param installInfos Indicates the saved installInfos.
     * @return.
     */
    void CollectInstallInfos(
        const std::unordered_map<std::string, InnerBundleInfo> &hapInfos,
        std::map<std::string, std::vector<InnerBundleInfo>> &installInfos);
    /**
     * @brief Scan and analyze userDatas.
     * @param userMaps Indicates the userMaps to save userInfo.
     * @return Returns ScanResultCode if Scan and analyze infos successfully; returns false otherwise.
     */
    ScanResultCode ScanAndAnalyzeUserDatas(
        std::map<std::string, std::vector<InnerBundleUserInfo>> &userMaps);
    /**
     * @brief Analyze userDatas.
     * @param userId Indicates the userId.
     * @param userDataDir Indicates the userDataDir.
     * @param userDataBundleName Indicates the userDataBundleName.
     * @param userMaps Indicates the userMaps to save userInfo.
     * @return Returns true if analyze infos successfully; returns false otherwise.
     */
    bool AnalyzeUserData(
        int32_t userId, const std::string &userDataDir, const std::string &userDataBundleName,
        std::map<std::string, std::vector<InnerBundleUserInfo>> &userMaps);
    /**
     * @brief Analyze clone user data dir (+clone-{appIndex}+{bundleName}) and merge the
     *        recovered InnerBundleCloneInfo into the main app's user record.
     * @param userId Indicates the userId.
     * @param userDataDir Indicates the userDataDir.
     * @param userDataBundleName Indicates the clone dir name.
     * @param userMaps Indicates the userMaps to save userInfo.
     * @return Returns true if analyze infos successfully; returns false otherwise.
     */
    bool AnalyzeCloneUserData(
        int32_t userId, const std::string &userDataDir, const std::string &userDataBundleName,
        std::map<std::string, std::vector<InnerBundleUserInfo>> &userMaps);
    /**
     * @brief ReInstall all Apps from installDir.
     * @return Returns the ResultCode indicates the result of this action.
     */
    ResultCode ReInstallAllInstallDirApps();
    /**
     * @brief Combine install infos and userInfos.
     * @param installInfos Indicates the installInfos.
     * @param userInfoMaps Indicates the userInfoMaps.
     * @return Returns true if combine infos successfully; returns false otherwise.
     */
    bool CombineBundleInfoAndUserInfo(
        const std::map<std::string, std::vector<InnerBundleInfo>> &installInfos,
        const std::map<std::string, std::vector<InnerBundleUserInfo>> &userInfoMaps);
    /**
     * @brief Save recover info to cache.
     * @param info Indicates the InnerBundleInfo.
     * @return
     */
    void SaveInstallInfoToCache(InnerBundleInfo &info);
    /**
     * @brief Scan dir by scanMode and resultMode, this function will perform
     *        scan through installd because installd has higher permissions.
     * @param scanMode Indicates the scanMode,
     *        which maybe SUB_FILE_ALL SUB_FILE_DIR or SUB_FILE_FILE.
     * @param resultMode Indicates the resultMode,
     *        which maybe ABSOLUTE_PATH or RELATIVE_PATH.
     * @param resultList Indicates the scan resultList.
     * @return Returns true if Scan successfully; returns false otherwise.
     */
    bool ScanDir(const std::string& dir, ScanMode scanMode,
        ResultMode resultMode, std::vector<std::string> &resultList);
    /**
     * @brief Bundle boot start event.
     * @return
     */
    void BundleBootStartEvent();
    /**
     * @brief Bundle reboot start event.
     * @return
     */
    void BundleRebootStartEvent();
    /**
     * @brief start boot scan.
     * @param userId Indicates the userId.
     * @return
     */
    void OnBundleBootStart(int32_t userId = Constants::UNSPECIFIED_USERID);
    /**
     * @brief Process boot bundle install from scan.
     * @param userId Indicates the userId.
     * @return
     */
    void ProcessBootBundleInstallFromScan(int32_t userId);
    /**
     * @brief Process bundle install by scanInfos.
     * @param userId Indicates the userId.
     * @return
     */
    void InnerProcessBootPreBundleProFileInstall(int32_t userId);
    /**
     * @brief Install bundles by scanDir.
     * @param scanDir Indicates the scanDir.
     * @param appType Indicates the bundle type.
     * @param userId Indicates userId.
     * @return
     */
    void ProcessSystemBundleInstall(
        const std::string &scanDir,
        Constants::AppType appType,
        int32_t userId = Constants::UNSPECIFIED_USERID);
    /**
     * @brief Install system shared bundle.
     * @param sharedBundlePath Indicates the path of shared bundle.
     * @param appType Indicates the bundle type.
     * @return
     */
    void ProcessSystemSharedBundleInstall(const std::string &sharedBundlePath, Constants::AppType appType);
    /**
     * @brief start reboot scan.
     * @return
     */
    void OnBundleRebootStart();
    /**
     * @brief Process reboot bundle.
     * @return
     */
    void ProcessRebootBundle();
    /**
     * @brief Obtains the PreInstallBundleInfo objects.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    bool LoadAllPreInstallBundleInfos();
    /**
     * @brief Process reboot bundle install.
     * @return
     */
    void ProcessRebootBundleInstall();
    /**
     * @brief Process reboot bundle install by scanInfos.
     * @return
     */
    void ProcessReBootPreBundleProFileInstall();
    /**
     * @brief Process reboot bundle install from scan.
     * @return
     */
    void ProcessRebootBundleInstallFromScan();
    /**
     * @brief Process reboot install bundles by bundleList.
     * @param bundleList Indicates store bundle list.
     * @param appType Indicates the bundle type.
     * @return
     */
    void InnerProcessRebootBundleInstall(
        const std::list<std::string> &bundleList, Constants::AppType appType);
    /**
     * @brief Process reboot install shared bundles by bundleList.
     * @param bundleList Indicates store bundle list.
     * @param appType Indicates the bundle type.
     * @return
     */
    void InnerProcessRebootSharedBundleInstall(const std::list<std::string> &bundleList, Constants::AppType appType);
    /**
     * @brief Process reboot install system hsp by bundleList.
     * @param scanPathList Indicates store bundle list.
     * @return
     */
    void InnerProcessRebootSystemHspInstall(const std::list<std::string> &scanPathList);
    /**
     * @brief Process reboot install skills by bundleList.
     * @param scanPathList Indicates store bundle list.
     * @return
     */
    void InnerProcessRebootSkillsInstall(const std::list<std::string> &scanPathList);
    /**
     * @brief Reboot uninstall system and system vendor bundles.
     * @return
     */
    void ProcessRebootBundleUninstall();
    /**
     * @brief Reboot uninstall appFwkService bundles.
     * @return
     */
    void ProcessRebootAppServiceUninstall();
    /**
     * @brief Reboot uninstall skills bundles.
     * @return
     */
    void ProcessRebootSkillsUninstall();
    /**
     * @brief Get bundle dir by scan.
     * @param bundleDirs Indicates the return bundleDirs.
     * @return
     */
    void GetBundleDirFromScan(std::list<std::string> &bundleDirs);
    /**
     * @brief Process scan dir.
     * @param dir Indicates the dir.
     * @param bundleDirs Indicates the return bundleDirs.
     * @return
     */
    static void ProcessScanDir(const std::string &dir, std::list<std::string> &bundleDirs);
    /**
     * @brief Process parse pre bundle profile.
     * @param dir Indicates the dir.
     * @return
     */
    static void ParsePreBundleProFile(const std::string &dir);
    static void FilterVersionSpecialCustomApps(std::set<PreScanInfo> &installList);
    /**
     * @brief Set the flag indicates that all system and vendor applications installed.
     * @return
     */
    void CreateAppInstallDir() const;
    void SetAllInstallFlag() const;
    /**
     * @brief Check and parse hap.
     * @param hapFilePath Indicates the absolute file path of the HAP.
     * @param isPreInstallApp Indicates the hap is preInstallApp or not.
     * @param infos Indicates the obtained BundleInfo object.
     * @return Returns true if the BundleInfo is successfully obtained; returns false otherwise.
     */
    bool CheckAndParseHapFiles(const std::string &hapFilePath,
        bool isPreInstallApp, std::unordered_map<std::string, InnerBundleInfo> &infos);
    bool CheckAndParseHapFiles(const std::vector<std::string> &realPaths,
        bool isPreInstallApp, std::unordered_map<std::string, InnerBundleInfo> &infos);
    /**
     * @brief Parse hap.
     * @param hapFilePath Indicates the absolute file path of the HAP.
     * @param infos Indicates the obtained BundleInfo object.
     * @return Returns true if the BundleInfo is successfully obtained; returns false otherwise.
     */
    static bool ParseHapFiles(
        const std::string &hapFilePath,
        std::unordered_map<std::string, InnerBundleInfo> &infos);
    /**
     * @brief OTA Install system app and system vendor bundles.
     * @param filePaths Indicates the filePaths.
     * @param appType Indicates the bundle type.
     * @param removable Indicates whether it can be removed.
     * @param deviceModeDistributionPolicy Dual-mode distribution policy; UNSPECIFIED keeps original behavior.
     * @return Returns true if this function called successfully; returns false otherwise.
     */
    bool OTAInstallSystemBundle(
        const std::vector<std::string> &filePaths,
        Constants::AppType appType,
        bool removable,
        bool forceDualModeCloneInstall = false,
        DeviceModeDistributionPolicy deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNSPECIFIED);

    /**
     * @brief OTA Install system app and system vendor bundles.
     * @param filePaths Indicates the filePaths.
     * @param bundleName Indicates the bundleName.
     * @param appType Indicates the bundle type.
     * @param removable Indicates whether it can be removed.
     * @param deviceModeDistributionPolicy Dual-mode distribution policy; UNSPECIFIED keeps original behavior.
     * @return Returns true if this function called successfully; returns false otherwise.
     */
    static bool OTAInstallSystemBundleNeedCheckUser(
        const std::vector<std::string> &filePaths,
        const std::string &bundleName,
        Constants::AppType appType,
        bool removable,
        DeviceModeDistributionPolicy deviceModeDistributionPolicy =
            DeviceModeDistributionPolicy::UNSPECIFIED);
    /**
     * @brief OTA Install system app and system vendor bundles.
     * @param filePaths Indicates the filePaths.
     * @param bundleName Indicates the bundleName.
     * @param appType Indicates the bundle type.
     * @param removable Indicates whether it can be removed.
     * @param userIds Indicates the user to which the app needs to be installed.
     * @param isPatchDowngrade Indicates whether this is a patch app downgrade install.
     * @return Returns true if this function called successfully; returns false otherwise.
     */
    static bool OTAInstallSystemBundleTargetUser(
        const std::vector<std::string> &filePaths,
        const std::string &bundleName,
        Constants::AppType appType,
        bool removable,
        const std::vector<int32_t> &userIds,
        bool isPatchDowngrade = false,
        bool forceDualModeCloneInstall = false,
        DeviceModeDistributionPolicy deviceModeDistributionPolicy = DeviceModeDistributionPolicy::UNSPECIFIED);
    /**
     * @brief OTA Install system app and system vendor shared bundles.
     * @param filePaths Indicates the filePaths.
     * @param appType Indicates the bundle type.
     * @param removable Indicates whether it can be removed.
     * @return Returns true if this function called successfully; returns false otherwise.
     */
    bool OTAInstallSystemSharedBundle(
        const std::vector<std::string> &filePaths,
        Constants::AppType appType,
        bool removable);
    /**
     * @brief OTA Install system hsp.
     * @param filePaths Indicates the filePaths.
     * @return Returns ERR_OK if this function called successfully; returns false otherwise.
     */
    ErrCode OTAInstallSystemHsp(const std::vector<std::string> &filePaths);
    /**
     * @brief OTA Install system skills.
     * @param filePaths Indicates the filePaths.
     * @param userIds Indicates the userIds to install for.
     * @return Returns ERR_OK if this function called successfully; returns false otherwise.
     */
    ErrCode OTAInstallSystemSkills(const std::vector<std::string> &filePaths,
        const std::set<int32_t> &userIds);
    /**
     * @brief Used to determine whether the module has been installed. If the installation has
     *        been uninstalled, OTA install and upgrade will not be allowed.
     * @param bundleName Indicates the bundleName.
     * @param bundlePath Indicates the bundlePath.
     * @return Returns true if this function called successfully; returns false otherwise.
     */
    bool HasModuleSavedInPreInstalledDb(
        const std::string &bundleName, const std::string &bundlePath);
    /**
     * @brief Delete preInstallInfo to Db.
     * @param bundleName Indicates the bundleName.
     * @param bundlePath Indicates the bundlePath.
     */
    void DeletePreInfoInDb(
        const std::string &bundleName, const std::string &bundlePath, bool bundleLevel);
    /**
     * @brief Add parseInfos to map.
     * @param bundleName Indicates the bundleName.
     * @param infos Indicates the infos.
     */
    void AddParseInfosToMap(const std::string &bundleName,
        const std::unordered_map<std::string, InnerBundleInfo> &infos);
    /**
     * @brief Clear cache.
     */
    void ClearCache();
    /**
     * @brief Judge whether the preInstall app can be removable.
     * @param path Indicates the path.
     * @return Returns true if the preInstall is removable; returns false otherwise.
     */
    bool IsPreInstallRemovable(const std::string &path);
    /**
     * @brief Judge whether the preInstall packages under a path ship compressed.
     * @param path Indicates the path.
     * @return Returns true if the configuration marks the entry as compressed.
     */

    void AddTasks(const std::map<int32_t, std::vector<PreScanInfo>,
        std::greater<int32_t>> &taskMap, int32_t userId);
    void AddTaskParallel(
        int32_t taskPriority, const std::vector<PreScanInfo> &tasks, int32_t userId);

    bool InnerMultiProcessBundleInstall(
        const std::unordered_map<std::string, std::pair<std::vector<std::string>, bool>> &otaMultiProcessUpgradeMap,
        Constants::AppType appType,
        const std::unordered_map<std::string, DeviceModeDistributionPolicy> &dualModePolicyForNewMap);

    static bool InstallSystemBundleNeedCheckUserForPatch(const std::vector<std::string> &filePaths,
        const std::string &bundleName, bool isOta);

    static bool InnerMultiProcessBundleInstallForPatch(
        const std::unordered_map<std::string, std::vector<std::string>> &patchInstallPathMap, bool isOta);

    void ProcessCheckAppDataDir();
    void InnerProcessCheckAppDataDir();

    void ProcessCheckAppLogDir();
    void InnerProcessCheckAppLogDir();
    void ProcessCheckAppFileManagerDir();
    void InnerProcessCheckAppFileManagerDir();
    void ProcessCheckPrintServiceDir();
    bool InnerProcessCheckPrintServiceDir();
    void ProcessCheckPreinstallData();
    void InnerProcessCheckPreinstallData();
    void ProcessCheckSystemOptimizeShaderCacheDir();
    void ProcessNewBackupDir();
    void ProcessCheckRecoverableApplicationInfo();
    void InnerProcessCheckRecoverableApplicationInfo();
    void ProcessCheckInstallSource();
    void InnerProcessCheckInstallSource();
    std::string ConvertApplicationFlagToInstallSource(int32_t flag);

    bool InnerProcessUninstallForExistPreBundle(const BundleInfo &installedInfo);

    void PrepareBundleDirQuota(const std::string &bundleName, const int32_t uid,
        const std::string &bundleDataDirPath, const int32_t limitSize) const;
    void ParseSizeFromProvision(const std::string &bundleName, const int32_t uid, int32_t &sizeMb) const;
    void RefreshQuotaForAllUid();
    void InnerProcessStockBundleRouterInfo();

    bool InnerProcessUninstallModule(const BundleInfo &bundleInfo,
        const std::unordered_map<std::string, InnerBundleInfo> &infos, bool &isDownGrade);
    bool InnerProcessUninstallAppServiceModule(const InnerBundleInfo &innerBundleInfo,
        const std::unordered_map<std::string, InnerBundleInfo> &infos, bool &isDownGrade);

    void ProcessCheckAppExtensionAbility();
    void InnerProcessCheckAppExtensionAbility();
    void ProcessRouterMap();
    void InnerProcessRouterMap();
    void ProcessEmptyOdid();
    void ProcessRefreshStockAppCategory();
    bool IsSystemUpgrade();
    bool IsTestSystemUpgrade();
    bool IsSystemFingerprintChanged();
    std::string GetCurSystemFingerprint();
    static std::string GetOldSystemFingerprint();
    bool GetSystemParameter(const std::string &key, std::string &value);
    void SaveSystemFingerprint();
    // Cleanup recovery flag (bms_param.bmsCleanRecovery, written by OnClean).
    bool IsCleanupRecoveryFlagSet();
    void ClearCleanupRecoveryFlag();
    // Clears the DB row and resets the member so a later real OTA does not re-trigger.
    void ClearCleanupRecoveryIfNeeded();
    bool cleanupRecoveryFlagSet_ = false;
    void HandlePreInstallException(bool needDeleteRecord = true);
    static bool IsHapPathExist(const BundleInfo &bundleInfo);
    static bool IsHspPathExist(const InnerBundleInfo &innerBundleInfo);

    bool FetchInnerBundleInfo(const std::string &bundleName, InnerBundleInfo &innerBundleInfo);
    void GetPreInstallDirFromLoadProFile(std::vector<std::string> &bundleDirs);
    void GetPreInstallDirFromScan(std::vector<std::string> &bundleDirs);

    void InnerProcessBootSystemHspInstall();
    void ProcessSystemHspInstall(const PreScanInfo &preScanInfo);
    bool ProcessSystemHspInstall(const std::string &systemHspDir);
    void InnerProcessBootSkillsInstall(int32_t userId);
    void ProcessSystemSkillsInstall(const PreScanInfo &preScanInfo, int32_t userId = Constants::UNSPECIFIED_USERID);

    static void AddStockAppProvisionInfoByOTA(const std::string &bundleName, const std::string &filePath);
    void UpdateAppDataSelinuxLabel(const std::string &bundleName, const std::string &apl,
        bool isPreInstall, bool debug);
    static bool IsQuickfixPatchApp(const std::string &bundleName, uint32_t versionCode);
    bool HotPatchAppProcessing(const std::string &bundleName, uint32_t hasInstallVersionCode, uint32_t hapVersionCode,
        std::vector<int32_t> &userIds);
    static bool GetValueFromJson(nlohmann::json &jsonObject);
    static void PatchSystemHspInstall(const std::string &path, bool isOta);
    static void PatchSharedHspInstall(const std::string &path);
    static void PatchSystemBundleInstall(const std::string &path, bool isOta);
    void HandleOTACodeEncryption();
    void HandleDetermineCloneNumList();
    void SaveCodeProtectFlag();
#ifdef USE_PRE_BUNDLE_PROFILE
    void UpdateRemovable(const std::string &bundleName, bool removable);
    void UpdateAllPrivilegeCapability();
    void UpdatePrivilegeCapability(const PreBundleConfigInfo &preBundleConfigInfo);
    bool MatchSignature(const PreBundleConfigInfo &configInfo, const std::string &signature);
    bool MatchOldSignatures(const PreBundleConfigInfo &configInfo, const std::vector<std::string> &appSignatures);
    void UpdateTrustedPrivilegeCapability(const PreBundleConfigInfo &preBundleConfigInfo);
#endif
    void DeletePreInstallExceptionAppService(const std::string &bundleDir);
    void SavePreInstallExceptionAppService(const std::string &bundleDir);
    void DeletePreInstallExceptionShared(const std::string &bundleDir);
    void HandlePreInstallSharedBundlePathsException(std::shared_ptr<PreInstallExceptionMgr> preInstallExceptionMgr,
        const std::set<std::string> &exceptionSharedPaths);
    void SavePreInstallExceptionShared(const std::string &bundleDir);
    void HandlePreInstallAppServicePathsException(std::shared_ptr<PreInstallExceptionMgr> preInstallExceptionMgr,
        const std::set<std::string> &exceptionAppServicePaths);
    void HandlePreInstallAppPathsException(std::shared_ptr<PreInstallExceptionMgr> preInstallExceptionMgr,
        const std::set<std::string> &exceptionPaths, bool needDeleteRecord = true);
    void HandlePreInstallAppServiceBundleNamesException(std::shared_ptr<PreInstallExceptionMgr> preInstallExceptionMgr,
        const std::set<std::string> &exceptionAppServiceBundleNames, bool needDeleteRecord = true);
    void HandlePreInstallBundleNamesException(std::shared_ptr<PreInstallExceptionMgr> preInstallExceptionMgr,
        const std::set<std::string> &exceptionBundleNames, bool needDeleteRecord = true);
    bool IsModuleUpdate();
    void HandleModuleUpdate();
    bool GetModuleUpdatePathList(
        std::map<std::string, std::vector<std::string>> &moduleUpdateAppServiceMap,
        std::map<std::string, std::vector<std::string>> &moduleUpdateNotAppServiceMap);
    bool HandleInstallHmp(
        const std::map<std::string, std::vector<std::string>> &moduleUpdateAppServiceMap,
        const std::map<std::string, std::vector<std::string>> &moduleUpdateNotAppServiceMap);
    bool HandleInstallModuleUpdateSystemHsp(const std::vector<std::string> &appDirList);
    bool HandleInstallModuleUpdateNormalApp(const std::vector<std::string> &appDirList);
    bool CheckIsModuleUpdate(const std::string &str);
    bool CheckAppIsUpdatedByUser(const std::string& appDir);
    void FilterModuleUpdate(const std::vector<std::string> &preInstallDirs,
        std::map<std::string, std::vector<std::string>> &moduleUpdateMap, bool isAppService);
    std::string GetBundleNameByPreInstallPath(const std::string& path);
    bool GetRemovableInfo(const std::string& bundleDir);
    void GetHmpList(std::vector<std::string> &hmpList,
        std::map<std::string, std::vector<std::string>> &moduleUpdateAppServiceMap,
        std::map<std::string, std::vector<std::string>> &moduleUpdateNotAppServiceMap);
    void ModuleUpdateRollBack();
    void ProcessModuleUpdateSystemParameters();
    void HandleHmpUninstall();
    void SaveHmpBundlePathInfo(const std::string &hmpName,
        const std::string &bundleName, const std::string bundlePath, bool isAppService);
    void ListeningUserUnlocked() const;
    void RegisterOobeAgreeTermsEvent() const;
    void RemoveUnreservedSandbox() const;
    void HandleSceneBoard() const;
    static void InnerProcessStockBundleProvisionInfo();
    bool UpdateModuleByHash(const BundleInfo &oldBundleInfo, const InnerBundleInfo &newInfo) const;
    void CheckALLResourceInfo();
    void InnerProcessAllDynamicIconInfoWhenOta();
    void InnerProcessAllThemeAndDynamicIconInfoWhenOta(
        const std::unordered_map<std::string, std::pair<std::vector<std::string>, bool>> &otaMultiProcessUpgradeMap);
    // Used to add bundle resource Info that does not exist in rdb when OTA.
    void static ProcessBundleResourceInfo();
    // Used to keep the factory resource of compressed pre install apps in step with the image
    void static ProcessPreCompressBundleResource();
    // scan all bundle data group info
    void ProcessAllBundleDataGroupInfo();
    void ProcessAllBundleIpcGroupInfo();
    // Used to send update failed event
    void SendBundleUpdateFailedEvent(const BundleInfo &bundleInfo);
    void SendBundleUpdateFailedEvent(const BundleInfo &bundleInfo, const int32_t errorCode);
    static void SendBundleUpdateFailedEvent(const BundleInfo &bundleInfo, const int32_t errorCode, bool isPatch);
    static void SendBundleUpdateFailedEvent(const InnerBundleInfo &innerBundleInfo, const int32_t errorCode,
        bool isPatch);
    void ProcessAppTmpPath();
    void UpdatePreinstallDB(
        const std::unordered_map<std::string, std::pair<std::vector<std::string>, bool>> &otaMultiProcessUpgradeMap);
    void UpdatePreinstallDBForNotUpdatedBundle(const std::string &bundleName,
        const std::unordered_map<std::string, InnerBundleInfo> &innerBundleInfos);
    void InnerProcessRebootUninstallWrongBundle();
    bool InnerCheckSingletonBundleUserInfo(const InnerBundleInfo &bundleInfo);
    bool IsPathExistInInstalledBundleInfo(const std::string &path, const BundleInfo &bundleInfo);
    void ProcessCheckAppEl1Dir();
    void static ProcessCheckAppEl1DirTask();
    void ProcessMigrateSkillDir();
    static void ExtractAppSkills(const std::shared_ptr<BundleDataMgr> dataMgr, const std::string &bundleName);
    void ProcessCheckAppSkillDir();
    static void CheckAppSkillDir();
    // check el2 data dir for all userids's bundleinfos
    void CheckAndCreateShareFilesSubDataDirs();
    void CleanTempDir() const;
    bool CheckIsBundleUpdatedByHapPath(const BundleInfo &bundleInfo);
    void CheckBundleProvisionInfo();

    void InnerProcessBootCheckOnDemandBundle();
    void ProcessRebootCheckOnDemandBundle();
    bool ParseOnDemandHapFiles(const std::string &hapFilePath,
        std::vector<Security::Verify::HapVerifyResult> &hapVerifyResults,
        std::unordered_map<std::string, InnerBundleInfo> &infos);
    void ConvertToOnDemandInstallBundleInfo(const std::unordered_map<std::string, InnerBundleInfo> &infos,
        PreInstallBundleInfo &preInstallBundleInfo);
    void SavePreloadAppUninstallInfo(const PreInstallBundleInfo &info,
        std::vector<std::string> &preloadBundleNames);
    void SaveUninstalledPreloadAppToFile(const std::vector<std::string> &preloadBundleNames);
    void CreateUninstalledPreloadDir();
    void RemoveUninstalledPreloadFile();
    void ProcessUpdatePermissions();
    bool IsPermissionsUpdated();
    bool SaveUpdatePermissionsFlag();
    bool IsStockCategoryRefreshed();
    bool SaveStockCategoryRefreshedFlag();
    void ProcessUpdateExtensionDirsApl();
    bool CleanAllBundleEl1ArkStartupCacheLocal();
    bool ProcessCheckSystemOptimizeDir();
#ifdef WEBVIEW_ENABLE
    void NotifyFWKAfterBmsStart();
#endif

    bool IsRecoverListEmpty(const std::string &bundleName, std::vector<int32_t> &userIds);
    void ProcessRecoverList(const std::string &bundleName, const std::string &filePath, bool removable,
        Constants::AppType appType, const std::vector<int32_t> userIds,
        const std::unordered_map<std::string, InnerBundleInfo> &infos);
    void GetInstallAndRecoverListForAllUser(std::unordered_map<int32_t,
        std::pair<std::vector<std::string>, std::vector<std::string>>> &installAndRecoverList);
    bool IsForceInstallListEmpty(const std::string &bundleName);
    static std::vector<std::string> ObtainRealPath(const std::vector<std::string> &paths);
    void RegisterIdleConditionEvent();
    bool ProcessIdleInfo();
    void ProcessDeleteResourceSlaveDb();
    void ProcessMigrateUninstallBundleResource();
    void ProcessReconcileCacheForOTA();
    static void InnerProcessReconcileCacheForOTA();
    void PrepareBootReconcile(BundleDataMgr &dataMgr);
    static bool GetBundleNameAndUserIdFromPath(const std::string &path, std::vector<int32_t> &userIds,
        std::string &bundleName);
    void LoadPreInstallWhiteList();
    void LoadOtaNewInstallWhitelist();
    bool NeedProcessOtaNewPreloadInstall(const std::string &bundleName,
        const std::string &scanPath) const;
    void ReInstallSystemHspAndSharedBundles();
    bool ProcessNewInstallForBlackList(const std::string &bundleName, const std::set<int32_t> &allUsers,
        std::vector<int32_t> &userIds);

    DualModePackageInfo ParseDualModePackageInfo(
        const std::string &bundleName,
        const std::string &scanPathIter,
        const std::unordered_map<std::string, InnerBundleInfo> &infos);

    void HandleDualModeNewInstall(
        const DualModePackageInfo &pkgInfo,
        const std::string &bundleName,
        const std::string &scanPathIter,
        bool removable,
        std::unordered_map<std::string, std::pair<std::vector<std::string>, bool>> &needInstallSysMap,
        std::unordered_map<std::string, DeviceModeDistributionPolicy> &dualModePolicyForNewMap,
        std::unordered_map<std::string, CrossModeOtaTask> &crossModeOtaTasks);

    // Judge whether the OTA update should also cover the other mode's side. Two scenarios:
    // a) same-name-different-package (policies 4/6/8): the other side is the clone-/original-named
    //    counterpart package;
    // b) MAIN_ONLY/SUB_ONLY apps of the same-name-same-package kind: when the policy does not match
    //    the current mode, the hidden side needs a cross-mode update too.
    void ProcessDualModeCrossUpdateIfNeeded(
        const DualModePackageInfo &pkgInfo,
        const std::unordered_map<std::string, InnerBundleInfo> &infos,
        const std::string &bundleName,
        bool removable,
        uint32_t hapVersionCode,
        std::unordered_map<std::string, CrossModeOtaTask> &crossModeOtaTasks);

    // skip the current-mode flow for MAIN_ONLY/SUB_ONLY apps whose policy does not
    // match the current mode (their cross-mode install/update is decided separately).
    bool IsSkipNormalOtaFlow(const DualModePackageInfo &pkgInfo);

    // Cross-mode install entry. Unlike OTAInstallSystemBundle, installParam carries
    // forceCrossModeOTAInstall and deviceModeDistributionPolicy.
    bool OTAInstallSystemBundleForDualApp(
        const std::vector<std::string> &filePaths,
        const CrossModeOtaTask &task,
        Constants::AppType appType);
    
    // For existing dual‑mode devices upgraded to the new‑version dual‑mode in the sub‑mode:
    // different packages bundle need to be installed separately under the sub‑mode,
    // main mode bundle info should switch to tempBundleInfos_ accordingly.
    void ProcessUpdateDualPolicy(const DualModePackageInfo &pkgInfo, const std::string &bundleName);

    bool CheckDualModeCrossInstall(bool isDualCloneApp, DeviceModeDistributionPolicy policy);
    
    // Used to mark Whether trigger OTA check
    bool needRebootOta_ = false;
    // Used to notify bundle scan status
    bool needNotifyBundleScanStatus_ = false;
    bool reconcileCacheReadyAtBoot_ = false;

    int64_t scanStartTime_ = 0;

    bool hasLoadAllPreInstallBundleInfosFromDb_ = false;
    // Used to mark module update status depend on system parameter
    ModuleUpdateStatus moduleUpdateStatus_ = ModuleUpdateStatus::DEFAULT;
    // Used to save the information parsed by Hap in the scanned directory.
    std::map<std::string, std::unordered_map<std::string, InnerBundleInfo>> hapParseInfoMap_;
    // Used to save application information that already exists in the Db.
    std::map<std::string, PreInstallBundleInfo> loadExistData_;
    // Used to mark every hmp install result
    std::map<std::string, bool> moduleUpdateInstallResults_;
    // Used to indicates not appService bundleName in hmp
    std::map<std::string, std::set<std::string>> moduleUpdateNormalApp_;
    // Used to indicates appService bundleName in hmp
    std::map<std::string, std::set<std::string>> moduleUpdateAppService_;
    // key is bundleName, value is HmpBundlePathInfo
    std::map<std::string, HmpBundlePathInfo> hmpBundlePathInfos_;
    std::unordered_map<int32_t,
        std::pair<std::vector<std::string>, std::vector<std::string>>> userInstallAndRecoverMap_;

    // Used to control OTA new preload install by whitelist.
    bool otaNewInstallEnable_ = false;
    bool otaNewInstallWhitelistLoaded_ = false;
    bool multiUserInstallThirdPreloadApp_ = true;
    std::unordered_set<std::string> otaNewInstallWhitelist_;

    // ── Access Token Migration ──
    void ProcessAccessTokenMigration();
    bool InnerProcessAccessTokenMigration();
    void FinishAccessTokenMigration();
    bool IsAccessTokenMigrationFinished();
    void CleanDirtyUninstallData();
    bool IsSystemAppMigration(const Security::AccessToken::MigratedInfo &migratedInfo,
        const std::shared_ptr<BundleDataMgr> &dataMgr);

    // Migration data building
    void BuildMigrationData(const std::shared_ptr<BundleDataMgr> &dataMgr,
        std::vector<Security::AccessToken::MigratedInfo> &migratedList,
        std::set<int32_t> &allUidSet,
        std::unordered_map<int32_t, Security::AccessToken::HapBaseInfo> &allUidToHapInfo);
    void BuildFromInstalledBundles(const std::vector<std::string> &bundleNames,
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        std::map<std::string, Security::AccessToken::MigratedInfo> &migratedMap);
    void BuildFromTempBundles(const std::shared_ptr<BundleDataMgr> &dataMgr,
        std::map<std::string, Security::AccessToken::MigratedInfo> &migratedMap);
    void BuildFromSandbox(const std::shared_ptr<BundleDataMgr> &dataMgr,
        std::map<std::string, Security::AccessToken::MigratedInfo> &migratedMap);
    void BuildFromUninstallData(
        const std::map<std::string, UninstallBundleInfo> &uninstallBundleInfos,
        std::map<std::string, Security::AccessToken::MigratedInfo> &migratedMap);
    void BuildAllUidSet(const std::map<std::string, Security::AccessToken::MigratedInfo> &migratedMap,
        std::set<int32_t> &allUidSet,
        std::unordered_map<int32_t, Security::AccessToken::HapBaseInfo> &allUidToHapInfo);

    void ExecuteMigrationWithRetry(const std::shared_ptr<BundleDataMgr> &dataMgr,
        std::vector<Security::AccessToken::MigratedInfo> &migratedList,
        std::vector<bool> &successFlags,
        const std::set<int32_t> &allUidSet,
        const std::unordered_map<int32_t, Security::AccessToken::HapBaseInfo> &allUidToHapInfo,
        std::vector<Security::AccessToken::HapBaseInfo> &failedHapList,
        std::vector<int32_t> &failedUidList,
        std::vector<int32_t> &failedErrCodeList);
    void SplitSystemAndNonSystem(const std::vector<Security::AccessToken::MigratedInfo> &migratedList,
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        std::vector<Security::AccessToken::MigratedInfo> &systemApps,
        std::vector<Security::AccessToken::MigratedInfo> &nonSystemApps,
        std::vector<size_t> &systemIndices,
        std::vector<size_t> &nonSystemIndices);
    void ProcessMigrationBatch(const std::shared_ptr<BundleDataMgr> &dataMgr,
        std::vector<Security::AccessToken::MigratedInfo> &apps,
        const std::vector<size_t> &indices,
        std::vector<bool> &successFlags,
        std::vector<int32_t> &migratedErrCodes);
    void CollectFailedFromHandshake(const std::set<int32_t> &allUidSet,
        const std::unordered_map<int32_t, Security::AccessToken::HapBaseInfo> &allUidToHapInfo,
        std::vector<Security::AccessToken::HapBaseInfo> &failedHapList,
        std::vector<int32_t> &failedUidList,
        std::vector<int32_t> &failedErrCodeList);
    void CollectFailedFromBatches(
        const std::vector<Security::AccessToken::MigratedInfo> &migratedList,
        const std::vector<bool> &successFlags,
        const std::vector<int32_t> &migratedErrCodes,
        std::vector<Security::AccessToken::HapBaseInfo> &failedHapList,
        std::vector<int32_t> &failedUidList,
        std::vector<int32_t> &failedErrCodeList);
    void RecheckSuccessFlags(
        const std::vector<Security::AccessToken::MigratedInfo> &migratedList,
        std::vector<bool> &successFlags,
        const std::vector<Security::AccessToken::HapBaseInfo> &failedHapList);

    // Retry
    void RetryMigrationForFailedEntries(
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        std::vector<Security::AccessToken::HapBaseInfo> &failedHapList,
        std::vector<int32_t> &failedUidList,
        std::vector<int32_t> &failedErrCodeList,
        std::vector<bool> &successFlags,
        const std::vector<Security::AccessToken::MigratedInfo> &migratedList);
    void BuildRetryList(
        const std::vector<Security::AccessToken::HapBaseInfo> &failedHapList,
        const std::vector<int32_t> &failedUidList,
        const std::vector<Security::AccessToken::MigratedInfo> &migratedList,
        std::vector<Security::AccessToken::MigratedInfo> &retryList);
    void ProcessRetryBatches(const std::shared_ptr<BundleDataMgr> &dataMgr,
        const std::vector<Security::AccessToken::MigratedInfo> &retryList,
        const std::vector<Security::AccessToken::HapBaseInfo> &failedHapList,
        std::vector<bool> &retryResolved);
    void UpdateRetrySuccessFlags(
        const std::vector<Security::AccessToken::MigratedInfo> &migratedList,
        std::vector<bool> &successFlags,
        const std::vector<Security::AccessToken::HapBaseInfo> &failedHapList,
        const std::vector<bool> &retryResolved);

    // Shared helpers
    void MarkMigratedBundles(const std::shared_ptr<BundleDataMgr> &dataMgr,
        const std::vector<Security::AccessToken::MigratedInfo> &migratedList,
        const std::vector<bool> &successFlags);
    void UpdateTokenIdIfChanged(const std::shared_ptr<BundleDataMgr> &dataMgr,
        const Security::AccessToken::MigratedInfo &migratedInfo,
        const Security::AccessToken::BundleMigrateResult &result);
    void ReportMigrationEvent(
        const std::vector<Security::AccessToken::HapBaseInfo> &hapList,
        const std::vector<int32_t> &uidList,
        const std::vector<int32_t> &errorCodeList,
        int32_t errCode);
    static bool IsBundleAllResolved(
        const Security::AccessToken::MigratedInfo &m,
        const std::vector<Security::AccessToken::HapBaseInfo> &failedHapList,
        const std::vector<bool> &resolved);
    static bool HasFailedEntry(
        const Security::AccessToken::MigratedInfo &m,
        const std::vector<Security::AccessToken::HapBaseInfo> &failedHapList);
    static void CompactFailedList(
        std::vector<Security::AccessToken::HapBaseInfo> &failedHapList,
        std::vector<int32_t> &failedUidList,
        std::vector<int32_t> &failedErrCodeList,
        const std::vector<bool> &resolved);

    // SPM fallback
    void FallbackWithSpmSession(
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        std::vector<Security::AccessToken::HapBaseInfo> &failedHapList,
        std::vector<int32_t> &failedUidList,
        std::vector<int32_t> &failedErrCodeList,
        std::vector<bool> &successFlags,
        const std::vector<Security::AccessToken::MigratedInfo> &migratedList);
    void ProcessBundleFallback(
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        const std::string &bundleName,
        const std::vector<size_t> &indices,
        std::vector<Security::AccessToken::HapBaseInfo> &failedHapList,
        std::vector<int32_t> &failedUidList,
        std::vector<bool> &resolved,
        const std::vector<Security::AccessToken::MigratedInfo> &migratedList);
    bool GetExistingTokenId(const std::shared_ptr<BundleDataMgr> &dataMgr,
        const InnerBundleInfo &info,
        const Security::AccessToken::HapBaseInfo &hapInfo,
        const InnerBundleUserInfo &userInfo,
        uint32_t &existingTokenId,
        uint64_t &existingTokenIdEx,
        int32_t &dlpType);
    void UpdateBundleInfoAfterFallback(
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        const std::string &bundleName,
        const Security::AccessToken::HapBaseInfo &hapInfo,
        int32_t resolvedUid,
        uint32_t existingTokenId,
        uint64_t existingTokenIdEx,
        bool uidChanged);
    void UpdateSuccessFlagsAndCheckBySpm(
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        const std::vector<Security::AccessToken::MigratedInfo> &migratedList,
        std::vector<bool> &successFlags,
        const std::vector<Security::AccessToken::HapBaseInfo> &failedHapList,
        const std::vector<bool> &resolved);

    struct FallbackResult {
        size_t idx;
        Security::AccessToken::HapBaseInfo hapInfo;
        int32_t resolvedUid;
        uint32_t existingTokenId;
        uint64_t existingTokenIdEx;
        bool uidChanged;
    };
    bool PrepareFallbackEntryContext(
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        const InnerBundleInfo &info,
        const Security::AccessToken::HapBaseInfo &hapInfo,
        InnerBundleInfo &entryInfo,
        InnerBundleUserInfo &userInfo,
        uint32_t &existingTokenId,
        uint64_t &existingTokenIdEx,
        int32_t &dlpType);
    bool ExecuteFallbackPolicyUpdate(
        const InnerBundleInfo &entryInfo,
        const Security::AccessToken::HapBaseInfo &hapInfo,
        int32_t oldUid, int32_t sessionId, int32_t dlpType,
        uint32_t existingTokenId, uint64_t existingTokenIdEx,
        size_t idx, FallbackResult &result);
    bool FetchFallbackInfo(
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        const std::string &bundleName,
        const std::vector<size_t> &indices,
        const std::vector<Security::AccessToken::HapBaseInfo> &failedHapList,
        InnerBundleInfo &info, bool &expectClone);
    bool PrepareAndExecuteFallback(
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        const InnerBundleInfo &info,
        const Security::AccessToken::HapBaseInfo &hapInfo,
        int32_t oldUid, size_t idx, int32_t sessionId,
        FallbackResult &result);
    bool CommitSingleFallbackEntry(
        const Security::AccessToken::MigratedInfo *migratedInfo,
        int32_t sessionId, const FallbackResult &result,
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        const std::string &bundleName,
        std::vector<int32_t> &failedUidList,
        std::vector<bool> &resolved);
    bool ProcessSingleFallbackEntry(
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        const InnerBundleInfo &info,
        const Security::AccessToken::MigratedInfo *migratedInfo,
        const Security::AccessToken::HapBaseInfo &hapInfo,
        int32_t oldUid, size_t idx,
        std::vector<int32_t> &failedUidList,
        std::vector<bool> &resolved,
        const std::string &bundleName);
    void ApplySingleFallbackResult(
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        const std::string &bundleName,
        const FallbackResult &r,
        std::vector<int32_t> &failedUidList,
        std::vector<bool> &resolved);

    // OTA fallback collection
    void CheckAndFallbackUnmigratedBundles();
    void CollectUnmigratedMainAndClone(
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        std::vector<Security::AccessToken::HapBaseInfo> &failedHapList,
        std::vector<int32_t> &failedUidList,
        std::vector<int32_t> &failedErrCodeList,
        std::map<std::string, Security::AccessToken::MigratedInfo> &failedMigratedMap);
    void CollectUnmigratedFromTemp(
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        size_t &skippedCount,
        std::vector<Security::AccessToken::HapBaseInfo> &failedHapList,
        std::vector<int32_t> &failedUidList,
        std::vector<int32_t> &failedErrCodeList,
        std::map<std::string, Security::AccessToken::MigratedInfo> &failedMigratedMap);
    void CollectUnmigratedSandbox(
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        std::vector<Security::AccessToken::HapBaseInfo> &failedHapList,
        std::vector<int32_t> &failedUidList,
        std::vector<int32_t> &failedErrCodeList,
        std::map<std::string, Security::AccessToken::MigratedInfo> &failedMigratedMap);
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_MGR_SERVICE_EVENT_HANDLER_H
