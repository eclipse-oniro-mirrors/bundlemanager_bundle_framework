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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_MGR_HOST_IMPL_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_MGR_HOST_IMPL_H

#include <atomic>
#include <chrono>
#include <mutex>
#include "bundle_cache_mgr.h"
#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
#include "bundle_connect_ability_mgr.h"
#endif
#include "bundle_common_event_mgr.h"
#include "bundle_data_mgr.h"
#include "bundle_mgr_host.h"
#include "event_report.h"
#include "inner_bundle_user_info.h"
#include "resource_info.h"

namespace OHOS {
namespace AppExecFwk {
struct QueryEventInfo {
    int32_t errCode = ERR_OK;
    int64_t lastReportEventTime = 0;
    int32_t funcId = 0;
    int32_t uid = 0;
    int32_t userId = -1;
    int32_t appIndex = -1;
    int32_t callingUid = -1;
    int32_t flag = -1;
    std::string bundleName = "";
    std::string callingAppId = "";
    std::string callingBundleName = "";

    bool operator==(const QueryEventInfo& other) const
    {
        return funcId == other.funcId &&
               uid == other.uid &&
               userId == other.userId &&
               appIndex == other.appIndex &&
               flag == other.flag &&
               bundleName == other.bundleName &&
               callingUid == other.callingUid &&
               callingAppId == other.callingAppId &&
               callingBundleName == other.callingBundleName;
    }
};
class BundleMgrHostImpl : public BundleMgrHost {
public:
    BundleMgrHostImpl() = default;
    virtual ~BundleMgrHostImpl() = default;
    /**
     * @brief Obtains the ApplicationInfo based on a given bundle name.
     * @param appName Indicates the application bundle name to be queried.
     * @param flag Indicates the flag used to specify information contained
     *             in the ApplicationInfo object that will be returned.
     * @param userId Indicates the user ID.
     * @param appInfo Indicates the obtained ApplicationInfo object.
     * @return Returns true if the application is successfully obtained; returns false otherwise.
     */
    virtual bool GetApplicationInfo(
        const std::string &appName, const ApplicationFlag flag, const int userId, ApplicationInfo &appInfo) override;
    /**
     * @brief Obtains the ApplicationInfo based on a given bundle name.
     * @param appName Indicates the application bundle name to be queried.
     * @param flags Indicates the flag used to specify information contained
     *             in the ApplicationInfo object that will be returned.
     * @param userId Indicates the user ID.
     * @param appInfo Indicates the obtained ApplicationInfo object.
     * @return Returns true if the application is successfully obtained; returns false otherwise.
     */
    virtual bool GetApplicationInfo(
        const std::string &appName, int32_t flags, int32_t userId, ApplicationInfo &appInfo) override;
    /**
     * @brief Obtains the ApplicationInfo based on a given bundle name.
     * @param appName Indicates the application bundle name to be queried.
     * @param flags Indicates the flag used to specify information contained
     *             in the ApplicationInfo object that will be returned.
     * @param userId Indicates the user ID.
     * @param appInfo Indicates the obtained ApplicationInfo object.
     * @return Returns ERR_OK if the application is successfully obtained; returns error code otherwise.
     */
    virtual ErrCode GetApplicationInfoV9(
        const std::string &appName, int32_t flags, int32_t userId, ApplicationInfo &appInfo) override;
    /**
     * @brief Obtains information about all installed applications of a specified user.
     * @param flag Indicates the flag used to specify information contained
     *             in the ApplicationInfo objects that will be returned.
     * @param userId Indicates the user ID.
     * @param appInfos Indicates all of the obtained ApplicationInfo objects.
     * @return Returns true if the applications is successfully obtained; returns false otherwise.
     */
    virtual bool GetApplicationInfos(
        const ApplicationFlag flag, const int userId, std::vector<ApplicationInfo> &appInfos) override;
    /**
     * @brief Obtains information about all installed applications of a specified user.
     * @param flags Indicates the flag used to specify information contained
     *             in the ApplicationInfo objects that will be returned.
     * @param userId Indicates the user ID.
     * @param appInfos Indicates all of the obtained ApplicationInfo objects.
     * @return Returns true if the applications is successfully obtained; returns false otherwise.
     */
    virtual bool GetApplicationInfos(
        int32_t flags, int32_t userId, std::vector<ApplicationInfo> &appInfos) override;
    /**
     * @brief Obtains information about all installed applications of a specified user.
     * @param flags Indicates the flag used to specify information contained
     *             in the ApplicationInfo objects that will be returned.
     * @param userId Indicates the user ID.
     * @param appInfos Indicates all of the obtained ApplicationInfo objects.
     * @return Returns ERR_OK if the applications is successfully obtained; returns error code otherwise.
     */
    virtual ErrCode GetApplicationInfosV9(
        int32_t flags, int32_t userId, std::vector<ApplicationInfo> &appInfos) override;
    /**
     * @brief Obtains the BundleInfo based on a given bundle name.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param flag Indicates the information contained in the BundleInfo object to be returned.
     * @param bundleInfo Indicates the obtained BundleInfo object.
     * @param userId Indicates the user ID.
     * @return Returns true if the BundleInfo is successfully obtained; returns false otherwise.
     */
    virtual bool GetBundleInfo(const std::string &bundleName,
        const BundleFlag flag, BundleInfo &bundleInfo, int32_t userId = Constants::UNSPECIFIED_USERID) override;
    /**
     * @brief Obtains the BundleInfo based on a given bundle name.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param flags Indicates the information contained in the BundleInfo object to be returned.
     * @param bundleInfo Indicates the obtained BundleInfo object.
     * @param userId Indicates the user ID.
     * @return Returns true if the BundleInfo is successfully obtained; returns false otherwise.
     */
    virtual bool GetBundleInfo(const std::string &bundleName,
        int32_t flags, BundleInfo &bundleInfo, int32_t userId = Constants::UNSPECIFIED_USERID) override;
    /**
     * @brief Obtains the BundleInfo based on a given bundle name.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param flags Indicates the information contained in the BundleInfo object to be returned.
     * @param bundleInfo Indicates the obtained BundleInfo object.
     * @param userId Indicates the user ID.
     * @return Returns ERR_OK if the BundleInfo is successfully obtained; returns error code otherwise.
     */
    virtual ErrCode GetBundleInfoV9(const std::string &bundleName,
        int32_t flags, BundleInfo &bundleInfo, int32_t userId) override;
    /**
     * @brief Obtains the BundleInfo based on a given bundle name through the proxy object.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param bundleInfoForException Indicates the obtained BundleInfo object.
     * @param userId Indicates the user ID.
     * @param catchSoNum Indicates the num of catched hash values of so.
     * @param catchSoMaxSize Indicates the max size of catched so.
     * @return Returns ERR_OK if the BundleInfo is successfully obtained; returns error code otherwise.
     */
    virtual ErrCode GetBundleInfoForException(const std::string &bundleName,
        int32_t userId, uint32_t catchSoNum, uint64_t catchSoMaxSize, BundleInfoForException &bundleInfoForException) override;
    /**
     * @brief Batch obtains the BundleInfos based on a given bundle name list.
     * @param bundleNames Indicates the application bundle name list to be queried.
     * @param flags Indicates the information contained in the BundleInfo object to be returned.
     * @param bundleInfos Indicates the obtained BundleInfos object.
     * @param userId Indicates the user ID.
     * @return Returns ERR_OK if the BundleInfo is successfully obtained; returns error code otherwise.
     */
    virtual ErrCode BatchGetBundleInfo(const std::vector<std::string> &bundleNames,
        int32_t flags, std::vector<BundleInfo> &bundleInfos, int32_t userId) override;
    /**
     * @brief Obtains the BundleInfo based on a given bundle name.
     * @param flags Indicates the information contained in the BundleInfo object to be returned.
     * @param bundleInfo Indicates the obtained BundleInfo object.
     * @return Returns ERR_OK if the BundleInfo is successfully obtained; returns error code otherwise.
     */
    virtual ErrCode GetBundleInfoForSelf(int32_t flags, BundleInfo &bundleInfo) override;
    /**
     * @brief Obtains the BundleInfo based on a given bundle name, which the calling app depends on.
     * @param sharedBundleName Indicates the bundle name to be queried.
     * @param sharedBundleInfo Indicates the obtained BundleInfo object.
     * @param flag Indicates the flag, GetDependentBundleInfoFlag.
     * @return Returns ERR_OK if the BundleInfo is successfully obtained; returns error code otherwise.
     */
    virtual ErrCode GetDependentBundleInfo(const std::string &sharedBundleName, BundleInfo &sharedBundleInfo,
        GetDependentBundleInfoFlag flag = GetDependentBundleInfoFlag::GET_APP_CROSS_HSP_BUNDLE_INFO) override;
    /**
     * @brief Obtains the BundlePackInfo based on a given bundle name.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param flags Indicates the information contained in the BundleInfo object to be returned.
     * @param BundlePackInfo Indicates the obtained BundlePackInfo object.
     * @param userId Indicates the user ID.
     * @return Returns ERR_OK if the BundlePackInfo is successfully obtained; returns other ErrCode otherwise.
     */
    virtual ErrCode GetBundlePackInfo(const std::string &bundleName, const BundlePackFlag flag,
        BundlePackInfo &bundlePackInfo, int32_t userId = Constants::UNSPECIFIED_USERID) override;

    /**
     * @brief Obtains the BundlePackInfo based on a given bundle name.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param flags Indicates the information contained in the BundleInfo object to be returned.
     * @param BundlePackInfo Indicates the obtained BundlePackInfo object.
     * @param userId Indicates the user ID.
     * @return Returns ERR_OK if the BundlePackInfo is successfully obtained; returns other ErrCode otherwise.
     */
    virtual ErrCode GetBundlePackInfo(const std::string &bundleName, int32_t flags, BundlePackInfo &bundlePackInfo,
        int32_t userId = Constants::UNSPECIFIED_USERID) override;

    /**
     * @brief Obtains BundleInfo of all bundles available in the system.
     * @param flag Indicates the flag used to specify information contained in the BundleInfo that will be returned.
     * @param bundleInfos Indicates all of the obtained BundleInfo objects.
     * @param userId Indicates the user ID.
     * @return Returns true if the BundleInfos is successfully obtained; returns false otherwise.
     */
    virtual bool GetBundleInfos(const BundleFlag flag,
        std::vector<BundleInfo> &bundleInfos, int32_t userId = Constants::UNSPECIFIED_USERID) override;
    /**
     * @brief Obtains BundleInfo of all bundles available in the system.
     * @param flags Indicates the flag used to specify information contained in the BundleInfo that will be returned.
     * @param bundleInfos Indicates all of the obtained BundleInfo objects.
     * @param userId Indicates the user ID.
     * @return Returns true if the BundleInfos is successfully obtained; returns false otherwise.
     */
    virtual bool GetBundleInfos(int32_t flags,
        std::vector<BundleInfo> &bundleInfos, int32_t userId = Constants::UNSPECIFIED_USERID) override;
    /**
     * @brief Obtains BundleInfo of all bundles available in the system.
     * @param flags Indicates the flag used to specify information contained in the BundleInfo that will be returned.
     * @param bundleInfos Indicates all of the obtained BundleInfo objects.
     * @param userId Indicates the user ID.
     * @return Returns ERR_OK if the BundleInfos is successfully obtained; returns error code otherwise.
     */
    virtual ErrCode GetBundleInfosV9(int32_t flags, std::vector<BundleInfo> &bundleInfos, int32_t userId) override;
    /**
     * @brief Obtains BundleInfo of all bundles with only permission check.
     * @param flags Indicates the flag used to specify information contained in the BundleInfo.
     * @param bundleInfos Indicates all of the obtained BundleInfo objects.
     * @param userId Indicates the user ID.
     * @return Returns ERR_OK if the BundleInfos is successfully obtained; returns error code otherwise.
     */
    virtual ErrCode GetInstalledBundleList(uint32_t flags, int32_t userId,
        std::vector<BundleInfo> &bundleInfos) override;
    /**
     * @brief Obtains the application UID based on the given bundle name and user ID.
     * @param bundleName Indicates the bundle name of the application.
     * @param userId Indicates the user ID.
     * @return Returns the uid if successfully obtained; returns -1 otherwise.
     */
    virtual bool GetBundleNameForUid(const int uid, std::string &bundleName) override;

    virtual ErrCode StartAppDetailAbility() override;
    /**
     * @brief Obtains all bundle names of a specified application based on the given application UID.
     * @param uid Indicates the uid.
     * @param bundleNames Indicates the obtained bundle names.
     * @return Returns true if the bundle names is successfully obtained; returns false otherwise.
     */
    virtual bool GetBundlesForUid(const int uid, std::vector<std::string> &bundleNames) override;
    /**
     * @brief Obtains the formal name associated with the given UID.
     * @param uid Indicates the uid.
     * @param name Indicates the obtained formal name.
     * @return Returns ERR_OK if execute success; returns errCode otherwise.
     */
    virtual ErrCode GetNameForUid(const int uid, std::string &name) override;
    /**
     * @brief Obtains the formal name associated with the given UID.
     * @param uid Indicates the uid.
     * @param name Indicates the obtained formal bundleName.
     * @param appIndex Indicates the obtained appIndex.
     * @return Returns ERR_OK if execute success; returns errCode otherwise.
     */
    virtual ErrCode GetNameAndIndexForUid(const int uid, std::string &bundleName, int32_t &appIndex) override;
    /**
     * @brief Obtains the appIdentifier and appIndex with the given access tokenId.
     * @param accessTokenId Indicates the access tokenId of the application.
     * @param appIdentifier Indicates the app identifier of the application.
     * @param appIndex Indicates the app index of the application.
     * @return Returns ERR_OK if execute success; returns errCode otherwise.
     */
    virtual ErrCode GetAppIdentifierAndAppIndex(const uint32_t accessTokenId,
        std::string &appIdentifier, int32_t &appIndex) override;
    /**
     * @brief Obtains the formal name associated with the given UID.
     * @param uids Indicates the uid list.
     * @param simpleAppInfo Indicates all of the obtained SimpleAppInfo objects.
     * @return Returns ERR_OK if execute success; returns errCode otherwise.
     */
    virtual ErrCode GetSimpleAppInfoForUid(
        const std::vector<std::int32_t> &uids, std::vector<SimpleAppInfo> &simpleAppInfo) override;
    /**
     * @brief Obtains an array of all group IDs associated with a specified bundle.
     * @param bundleName Indicates the bundle name.
     * @param gids Indicates the group IDs associated with the specified bundle.
     * @return Returns true if the gids is successfully obtained; returns false otherwise.
     */
    virtual bool GetBundleGids(const std::string &bundleName, std::vector<int> &gids) override;
    /**
     * @brief Obtains an array of all group IDs associated with the given bundle name and UID.
     * @param bundleName Indicates the bundle name.
     * @param uid Indicates the uid.
     * @param gids Indicates the group IDs associated with the specified bundle.
     * @return Returns true if the gids is successfully obtained; returns false otherwise.
     */
    virtual bool GetBundleGidsByUid(const std::string &bundleName, const int &uid, std::vector<int> &gids) override;
    /**
     * @brief Check whether the app is system app by it's UID.
     * @param uid Indicates the uid.
     * @return Returns true if the bundle is a system application; returns false otherwise.
     */
    virtual bool CheckIsSystemAppByUid(const int uid) override;
    /**
     * @brief Obtains the BundleInfo of application bundles based on the specified metaData.
     * @param metaData Indicates the metadata to get in the bundle.
     * @param bundleInfos Indicates all of the obtained BundleInfo objects.
     * @return Returns true if the BundleInfos is successfully obtained; returns false otherwise.
     */
    virtual bool GetBundleInfosByMetaData(const std::string &metaData, std::vector<BundleInfo> &bundleInfos) override;
    /**
     * @brief Query the AbilityInfo by the given Want.
     * @param want Indicates the information of the ability.
     * @param abilityInfo Indicates the obtained AbilityInfo object.
     * @return Returns true if the AbilityInfo is successfully obtained; returns false otherwise.
     */
    virtual bool QueryAbilityInfo(const Want &want, AbilityInfo &abilityInfo) override;

    /**
     * @brief Query the AbilityInfo by the given Want.
     * @param want Indicates the information of the ability.
     * @param abilityInfo Indicates the obtained AbilityInfo object.
     * @return Returns true if the AbilityInfo is successfully obtained; returns false otherwise.
     */
    virtual bool QueryAbilityInfo(const Want &want, int32_t flags, int32_t userId,
        AbilityInfo &abilityInfo, const sptr<IRemoteObject> &callBack) override;

#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
    /**
     * @brief Silent install by the given Want.
     * @param want Indicates the information of the want.
     * @param userId Indicates the user ID.
     * @param callBack Indicates the callback to be invoked for return the operation result.
     * @return Returns true if silent install successfully; returns false otherwise.
     */
    virtual bool SilentInstall(const Want &want, int32_t userId, const sptr<IRemoteObject> &callBack) override;

    virtual bool CheckAbilityEnableInstall(
        const Want &want, int32_t missionId, int32_t userId, const sptr<IRemoteObject> &callback) override;
#endif
    /**
     * @brief Obtains the AbilityInfo based on a given bundle name through the proxy object.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param abilityName Indicates the application ability name to be queried.
     * @param abilityInfo Indicates the obtained AbilityInfo object.
     * @return Returns true if the application is successfully obtained; returns false otherwise.
     */
    virtual bool GetAbilityInfo(
        const std::string &bundleName, const std::string &abilityName, AbilityInfo &abilityInfo) override;
    /**
     * @brief Obtains the AbilityInfo based on a given bundle name through the proxy object.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param moduleName Indicates the module name to be queried.
     * @param abilityName Indicates the application ability name to be queried.
     * @param abilityInfo Indicates the obtained AbilityInfo object.
     * @return Returns true if the application is successfully obtained; returns false otherwise.
     */
    virtual bool GetAbilityInfo(
        const std::string &bundleName, const std::string &moduleName,
        const std::string &abilityName, AbilityInfo &abilityInfo) override;
    /**
     * @brief Query the AbilityInfo by the given Want.
     * @param want Indicates the information of the ability.
     * @param flags Indicates the information contained in the AbilityInfo object to be returned.
     * @param userId Indicates the user ID.
     * @param abilityInfo Indicates the obtained AbilityInfo object.
     * @return Returns true if the AbilityInfo is successfully obtained; returns false otherwise.
     */
    virtual bool QueryAbilityInfo(const Want &want, int32_t flags, int32_t userId, AbilityInfo &abilityInfo) override;
#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
    /**
     * @brief Upgrade atomic service
     * @param want Indicates the information of the ability.
     * @param userId Indicates the user ID.
     */
    virtual void UpgradeAtomicService(const Want &want, int32_t userId) override;

    virtual bool ProcessPreload(const Want &want) override;
#endif
    /**
     * @brief Query the AbilityInfo of list by the given Want.
     * @param want Indicates the information of the ability.
     * @param abilityInfos Indicates the obtained AbilityInfos object.
     * @return Returns true if the AbilityInfos is successfully obtained; returns false otherwise.
     */
    virtual bool QueryAbilityInfos(const Want &want, std::vector<AbilityInfo> &abilityInfos) override;
    /**
     * @brief Query the AbilityInfo of list by the given Want.
     * @param want Indicates the information of the ability.
     * @param flags Indicates the information contained in the AbilityInfo object to be returned.
     * @param userId Indicates the user ID.
     * @param abilityInfos Indicates the obtained AbilityInfos object.
     * @return Returns true if the AbilityInfos is successfully obtained; returns false otherwise.
     */
    virtual bool QueryAbilityInfos(
        const Want &want, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos) override;
    /**
     * @brief Query the AbilityInfo of list by the given Want.
     * @param want Indicates the information of the ability.
     * @param flags Indicates the information contained in the AbilityInfo object to be returned.
     * @param userId Indicates the user ID.
     * @param abilityInfos Indicates the obtained AbilityInfos object.
     * @return Returns ERR_OK if the AbilityInfos is successfully obtained; returns errCode otherwise.
     */
    virtual ErrCode QueryAbilityInfosV9(
        const Want &want, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos) override;
    /**
     * @brief Get the AbilityInfo of list by the given Uri.
     * @param uri Indicates the information of the ability.
     * @param flags Indicates the information contained in the AbilityInfo object to be returned.
     * @param abilityInfos Indicates the obtained AbilityInfos object.
     * @return Returns ERR_OK if the AbilityInfos is successfully obtained; returns errCode otherwise.
     */
    virtual ErrCode GetAbilityInfos(
        const std::string &uri, uint32_t flags, std::vector<AbilityInfo> &abilityInfos) override;
    /**
     * @brief Batch query the AbilityInfo of list by the given Wants.
     * @param wants Indicates the information of the abilities.
     * @param flags Indicates the information contained in the AbilityInfo object to be returned.
     * @param userId Indicates the user ID.
     * @param abilityInfos Indicates the obtained AbilityInfos object.
     * @return Returns ERR_OK if the AbilityInfos is successfully obtained; returns errCode otherwise.
     */
    virtual ErrCode BatchQueryAbilityInfos(
        const std::vector<Want> &wants, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos) override;
    /**
     * @brief Query the launcher AbilityInfo of list by the given Want.
     * @param want Indicates the information of the ability.
     * @param userId Indicates the user ID.
     * @param abilityInfos Indicates the obtained AbilityInfos object.
     * @return Returns ERR_OK if the AbilityInfos is successfully obtained; returns errCode otherwise.
     */
    virtual ErrCode QueryLauncherAbilityInfos(const Want &want,
        int32_t userId, std::vector<AbilityInfo> &abilityInfos) override;
    /**
     * @brief Public interface query the launcher AbilityInfo of list by the given Want.
     * @param bundleName Indicates the bundle name.
     * @param userId Indicates the user ID.
     * @param abilityInfos Indicates the obtained AbilityInfos object.
     * @return Returns ERR_OK if the AbilityInfos is successfully obtained; returns errCode otherwise.
     */
    virtual ErrCode GetLauncherAbilityInfoSync(const std::string &bundleName,
        int32_t userId, std::vector<AbilityInfo> &abilityInfos) override;
    /**
     * @brief Query the AbilityInfo of list of all service on launcher.
     * @param userId Indicates the information of the user.
     * @param abilityInfos Indicates the obtained AbilityInfos object.
     * @return Returns true if the AbilityInfos is successfully obtained; returns false otherwise.
     */
    virtual bool QueryAllAbilityInfos(
        const Want &want, int32_t userId, std::vector<AbilityInfo> &abilityInfos) override;
    /**
     * @brief Query the AbilityInfo by ability.uri in config.json.
     * @param abilityUri Indicates the uri of the ability.
     * @param abilityInfo Indicates the obtained AbilityInfo object.
     * @return Returns true if the AbilityInfo is successfully obtained; returns false otherwise.
     */
    virtual bool QueryAbilityInfoByUri(const std::string &abilityUri, AbilityInfo &abilityInfo) override;
    /**
     * @brief Query the AbilityInfo by ability.uri in config.json.
     * @param abilityUri Indicates the uri of the ability.
     * @param abilityInfos Indicates the obtained AbilityInfos object.
     * @return Returns true if the AbilityInfo is successfully obtained; returns false otherwise.
     */
    virtual bool QueryAbilityInfosByUri(
        const std::string &abilityUri, std::vector<AbilityInfo> &abilityInfos) override;
    /**
     * @brief Query the AbilityInfo by ability.uri in config.json through the proxy object.
     * @param abilityUri Indicates the uri of the ability.
     * @param userId Indicates the user ID.
     * @param abilityInfo Indicates the obtained AbilityInfo object.
     * @return Returns true if the AbilityInfo is successfully obtained; returns false otherwise.
     */
    virtual bool QueryAbilityInfoByUri(
        const std::string &abilityUri, int32_t userId, AbilityInfo &abilityInfo) override;
    /**
     * @brief Obtains the BundleInfo of all keep-alive applications in the system.
     * @param bundleInfos Indicates all of the obtained BundleInfo objects.
     * @return Returns true if the BundleInfos is successfully obtained; returns false otherwise.
     */
    virtual bool QueryKeepAliveBundleInfos(std::vector<BundleInfo> &bundleInfos) override;
    /**
     * @brief Obtains the label of a specified ability.
     * @param bundleName Indicates the bundle name.
     * @param abilityName Indicates the ability name.
     * @return Returns the label of the ability if exist; returns empty string otherwise.
     */
    virtual std::string GetAbilityLabel(const std::string &bundleName, const std::string &abilityName) override;
    /**
     * @brief Obtains the label of a specified ability.
     * @param bundleName Indicates the bundle name.
     * @param moduleName Indicates the module name.
     * @param abilityName Indicates the ability name.
     * @param label Indicates the obtained label.
     * @return Returns ERR_OK if called successfully; returns error code otherwise.
     */
    virtual ErrCode GetAbilityLabel(const std::string &bundleName, const std::string &moduleName,
        const std::string &abilityName, std::string &label) override;
    /**
     * @brief Obtains the label of a specified application.
     * @param bundleName Indicates the bundle name.
     * @param appIndex Indicates the app index for clone apps, 0 for main app.
     * @param label Indicates the obtained label.
     * @return Returns ERR_OK if called successfully; returns error code otherwise.
     */
    virtual ErrCode GetApplicationLabel(const std::string &bundleName, int32_t appIndex, std::string &label) override;
    /**
     * @brief Sets whether the application is first launch.
     * @param bundleName Indicates the bundle name of the application.
     * @param userId Indicates the user ID.
     * @param appIndex Indicates the app index, 0 for normal app, > 0 for clone app.
     * @param isBundleFirstLaunched Specifies whether the application is first launch.
     * @return Returns ERR_OK if successful; returns error code otherwise.
     */
    virtual ErrCode SetBundleFirstLaunch(const std::string &bundleName, int32_t userId,
        int32_t appIndex, bool isBundleFirstLaunched) override;
    /**
     * @brief Obtains information about an application bundle contained in an ohos Ability Package (HAP).
     * @param hapFilePath Indicates the absolute file path of the HAP.
     * @param flag Indicates the information contained in the BundleInfo object to be returned.
     * @param bundleInfo Indicates the obtained BundleInfo object.
     * @return Returns true if the BundleInfo is successfully obtained; returns false otherwise.
     */
    virtual bool GetBundleArchiveInfo(
        const std::string &hapFilePath, const BundleFlag flag, BundleInfo &bundleInfo) override;
    /**
     * @brief Obtains information about an application bundle contained in an ohos Ability Package (HAP).
     * @param hapFilePath Indicates the absolute file path of the HAP.
     * @param flags Indicates the information contained in the BundleInfo object to be returned.
     * @param bundleInfo Indicates the obtained BundleInfo object.
     * @return Returns true if the BundleInfo is successfully obtained; returns false otherwise.
     */
    virtual bool GetBundleArchiveInfo(
        const std::string &hapFilePath, int32_t flags, BundleInfo &bundleInfo) override;
    /**
     * @brief Obtains information about an application bundle contained in an ohos Ability Package (HAP).
     * @param hapFilePath Indicates the absolute file path of the HAP.
     * @param flags Indicates the information contained in the BundleInfo object to be returned.
     * @param bundleInfo Indicates the obtained BundleInfo object.
     * @return Returns ERR_OK if this function is successfully called; returns errCode otherwise.
     */
    virtual ErrCode GetBundleArchiveInfoV9(
        const std::string &hapFilePath, int32_t flags, BundleInfo &bundleInfo) override;
    /**
     * @brief Obtains the application icon and label from an ohos Ability Package (HAP) file.
     * @param filePath Indicates the absolute file path of the HAP or APP file.
     * @param flags Indicates the resource info to be returned, see ResourceFlag.
     * @param bundleResourceInfo Indicates the obtained BundleResourceInfo object.
     * @return Returns ERR_OK if this function is successfully called; returns errCode otherwise.
     */
    virtual ErrCode GetBundleResourceArchiveInfo(const std::string &filePath, const uint32_t flags,
        BundleResourceInfo &bundleResourceInfo) override;
    /**
     * @brief Obtain the HAP module info of a specific ability.
     * @param abilityInfo Indicates the ability.
     * @param hapModuleInfo Indicates the obtained HapModuleInfo object.
     * @return Returns ERR_OK if the HapModuleInfo is successfully obtained; returns errCode otherwise.
     */
    virtual ErrCode GetHapModuleInfo(const AbilityInfo &abilityInfo, HapModuleInfo &hapModuleInfo) override;
    /**
     * @brief Obtain the HAP module info of a specific ability through the proxy object.
     * @param abilityInfo Indicates the ability.
     * @param userId Indicates the userId.
     * @param hapModuleInfo Indicates the obtained HapModuleInfo object.
     * @return Returns ERR_OK if the HapModuleInfo is successfully obtained; returns errCode otherwise.
     */
    virtual ErrCode GetHapModuleInfo(
        const AbilityInfo &abilityInfo, int32_t userId, HapModuleInfo &hapModuleInfo) override;
    /**
     * @brief Obtains the Want for starting the main ability of an application based on the given bundle name.
     * @param bundleName Indicates the bundle name.
     * @param want Indicates the obtained launch Want object.
     * @param userId Indicates the userId.
     * @return Returns ERR_OK if this function is successfully called; returns errCode otherwise.
     */
    virtual ErrCode GetLaunchWantForBundle(
        const std::string &bundleName, Want &want, int32_t userId = Constants::UNSPECIFIED_USERID,
        bool isSync = false) override;
    /**
     * @brief Obtains detailed information about a specified permission.
     * @param permissionName Indicates the name of the ohos permission.
     * @param permissionDef Indicates the object containing detailed information about the given ohos permission.
     * @return Returns true if the PermissionDef object is successfully obtained; returns false otherwise.
     */
    virtual ErrCode GetPermissionDef(const std::string &permissionName, PermissionDef &permissionDef) override;
    /**
     * @brief Clears cache data of a specified size.
     * @param cacheSize Indicates the size of the cache data is to be cleared.
     * @return Returns ERR_OK if this function is successfully called; returns other ErrCode otherwise.
     */
    virtual ErrCode CleanBundleCacheFilesAutomatic(uint64_t cacheSize) override;
    /**
     * @brief Clears cache data of a specified size.
     * @param cacheSize Indicates the size of the cache data is to be cleared.
     * @param cleanType Indicates the type of cache data to be cleared.
     * @param cleanedSize Indicates the size of the cache data that is actually cleared.
     * @return Returns ERR_OK if this function is successfully called; returns other ErrCode otherwise.
     */
    virtual ErrCode CleanBundleCacheFilesAutomatic(uint64_t cacheSize, CleanType cleanType,
        std::optional<uint64_t>& cleanedSize) override;
    /**
     * @brief Clears cache data of a specified application.
     * @param bundleName Indicates the bundle name of the application whose cache data is to be cleared.
     * @param cleanCacheCallback Indicates the callback to be invoked for returning the operation result.
     * @param userId description the user id.
     * @param appIndex Indicates the app index.
     * @return Returns ERR_OK if this function is successfully called; returns other ErrCode otherwise.
     */
    virtual ErrCode CleanBundleCacheFiles(
        const std::string &bundleName, const sptr<ICleanCacheCallback> cleanCacheCallback,
        int32_t userId = Constants::UNSPECIFIED_USERID, int32_t appIndex = 0) override;
    /**
     * @brief Clears cache data of a specified application and returns the cleaned size.
     * @param bundleName Indicates the bundle name of the application whose cache data is to be cleared.
     * @param cleanCacheCallback Indicates the callback for returning the operation result and the cleaned size.
     * @param userId description the user id.
     * @param appIndex Indicates the app index.
     * @return Returns ERR_OK if this function is successfully called; returns other ErrCode otherwise.
     */
    virtual ErrCode CleanBundleCacheFilesWithSize(
        const std::string &bundleName, const sptr<ICleanCacheCallback> cleanCacheCallback,
        int32_t userId = Constants::UNSPECIFIED_USERID, int32_t appIndex = 0) override;
    /**
     * @brief Clears cache data of the current application.
     * @param cleanCacheCallback Indicates the callback to be invoked for returning the operation result.
     * @return Returns ERR_OK if this function is successfully called; returns other ErrCode otherwise.
     */
    virtual ErrCode CleanBundleCacheFilesForSelf(const sptr<ICleanCacheCallback> cleanCacheCallback) override;
    /**
     * @brief Clears partial cache data of a specified application.
     * @param cleanCacheInfo Indicates the information about the cache to be cleared.
     * @param beforeCleanedSize Indicates the size of the cache data before clearing.
     * @param afterCleanedSize Indicates the size of the cache data after clearing.
     * @return Returns ERR_OK if this function is successfully called; returns other ErrCode otherwise.
     */
    virtual ErrCode CleanBundlePartialCacheAutomatic(
        const CleanCacheInfo &cleanCacheInfo, uint64_t &beforeCleanedSize, uint64_t &afterCleanedSize) override;
    /**
     * @brief Clears application running data of a specified application.
     * @param bundleName Indicates the bundle name of the application whose data is to be cleared.
     * @param userId Indicates the user id.
     * @param appIndex Indicates the app index.
     * @return Returns true if the data cleared successfully; returns false otherwise.
     */
    virtual bool CleanBundleDataFiles(const std::string &bundleName,
        const int userId = Constants::UNSPECIFIED_USERID, const int appIndex = 0, const int callerUid = -1) override;
    /**
     * @brief Register the specific bundle status callback.
     * @param bundleStatusCallback Indicates the callback to be invoked for returning the bundle status changed result.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    virtual bool RegisterBundleStatusCallback(const sptr<IBundleStatusCallback> &bundleStatusCallback) override;

    virtual bool RegisterBundleEventCallback(const sptr<IBundleEventCallback> &bundleEventCallback) override;

    virtual bool UnregisterBundleEventCallback(const sptr<IBundleEventCallback> &bundleEventCallback) override;
    /**
     * @brief Clear the specific bundle status callback.
     * @param bundleStatusCallback Indicates the callback to be cleared.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    virtual bool ClearBundleStatusCallback(const sptr<IBundleStatusCallback> &bundleStatusCallback) override;
    /**
     * @brief Unregister all the callbacks of status changed.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    virtual bool UnregisterBundleStatusCallback() override;
    /**
     * @brief Dump the bundle informations with specific flags.
     * @param flag Indicates the information contained in the dump result.
     * @param bundleName Indicates the bundle name if needed.
     * @param userId Indicates the user ID.
     * @param result Indicates the dump information result.
     * @return Returns true if the dump result is successfully obtained; returns false otherwise.
     */
    virtual bool DumpInfos(
        const DumpFlag flag, const std::string &bundleName, int32_t userId, std::string &result) override;
    /**
     * @brief Compile the bundle informations with specific flags.
     * @param bundleName Indicates the bundle name if needed.
     * @param compileMode Indicates the mode name.
     * @param isAllBundle Does it represent all bundlenames.
     * @return Returns true if the compile result is successfully obtained; returns false otherwise.
     */
    virtual ErrCode CompileProcessAOT(const std::string &bundleName, const std::string &compileMode,
        bool isAllBundle, std::vector<std::string> &compileResults) override;
    /**
     * @brief Compile the bundle informations with specific flags.
     * @param bundleName Indicates the bundle name if needed.
     * @param isAllBundle Does it represent all bundlenames.
     * @return Returns true if the compile result is successfully obtained; returns false otherwise.
     */
    virtual ErrCode CompileReset(const std::string &bundleName, bool isAllBundle) override;
    /**
     * @brief Reset the bundle informations.
     * @return Returns ERR_OK if the reset result is successfully obtained; returns error code otherwise.
     */
    virtual ErrCode ResetAllAOT() override;
    /**
     * @brief copy ap file to /data/local/pgo.
     * @param bundleName Indicates the bundle name if needed.
     * @param isAllBundle Does it represent all bundlenames.
     * @param result Indicates the copy ap information result.
     * @return Returns ERR_OK if called successfully; returns error code otherwise.
     */
    virtual ErrCode CopyAp(const std::string &bundleName, bool isAllBundle, std::vector<std::string> &results) override;
    /**
     * @brief Checks whether a specified application is a debug application.
     * @param bundleName Indicates the bundle name of the application.
     * @param isDebuggable Indicates the application is a debug application.
     * @return Returns result of the operation.
     */
    virtual ErrCode IsDebuggableApplication(const std::string &bundleName, bool &isDebuggable) override;
    /**
     * @brief Checks whether a specified application is enabled.
     * @param bundleName Indicates the bundle name of the application.
     * @param isEnable Indicates the application status is enabled.
     * @return Returns result of the operation.
     */
    virtual ErrCode IsApplicationEnabled(const std::string &bundleName, bool &isEnable) override;
    /**
     * @brief Checks whether a specified clone application is enabled.
     * @param bundleName Indicates the bundle name of the application.
     * @param appIndex Indicates the app index of clone applications.
     * @param isEnable Indicates the application status is enabled.
     * @return Returns result of the operation.
     */
    virtual ErrCode IsCloneApplicationEnabled(
        const std::string &bundleName, int32_t appIndex, bool &isEnable) override;
    /**
     * @brief Sets whether to enable a specified application.
     * @param bundleName Indicates the bundle name of the application.
     * @param isEnable Specifies whether to enable the application.
     *                 The value true means to enable it, and the value false means to disable it.
     * @param userId description the user id.
     * @return Returns result of the operation.
     */
    virtual ErrCode SetApplicationEnabled(const std::string &bundleName, bool isEnable,
        int32_t userId = Constants::UNSPECIFIED_USERID, bool killProcess = false) override;
    /**
     * @brief Sets whether to enable a specified clone application.
     * @param bundleName Indicates the bundle name of the application.
     * @param appIndex Indicates the app index of clone applications.
     * @param isEnable Specifies whether to enable the application.
     *                 The value true means to enable it, and the value false means to disable it.
     * @param userId description the user id.
     * @return Returns result of the operation.
     */
    virtual ErrCode SetCloneApplicationEnabled(const std::string &bundleName, int32_t appIndex, bool isEnable,
        int32_t userId = Constants::UNSPECIFIED_USERID, bool killProcess = false) override;
    /**
     * @brief Batch set application enabled status for clone apps under a specific user.
     * @param userId Indicates the user id.
     * @param enableAppIndex Indicates the app index to enable.
     * @param disableAppIndex Indicates the app index to disable.
     * @param killProcess Indicates whether to kill the process when disabling.
     * @param needSendEvent Indicates whether to send broadcast events.
     * @return Returns ERR_OK if successful; returns error code otherwise.
     */
    virtual ErrCode BatchSetApplicationEnabled(int32_t userId, int32_t enableAppIndex,
        int32_t disableAppIndex, bool killProcess, bool needSendEvent) override;
    /**
     * @brief Sets whether to enable a specified ability through the proxy object.
     * @param abilityInfo Indicates information about the ability to check.
     * @param isEnable Indicates the ability status is enabled.
     * @return Returns result of the operation.
     */
    virtual ErrCode IsAbilityEnabled(const AbilityInfo &abilityInfo, bool &isEnable) override;
    /**
     * @brief Sets whether to enable a specified ability.
     * @param abilityInfo Indicates information about the ability to check.
     * @param appIndex Indicates the app index of clone applications.
     * @param isEnable Indicates the ability status is enabled.
     * @return Returns result of the operation.
     */
    virtual ErrCode IsCloneAbilityEnabled(const AbilityInfo &abilityInfo, int32_t appIndex, bool &isEnable) override;
    /**
     * @brief Sets whether to enable a specified ability through the proxy object.
     * @param abilityInfo Indicates information about the ability.
     * @param isEnabled Specifies whether to enable the ability.
     *                 The value true means to enable it, and the value false means to disable it.
     * @param userId description the user id.
     * @return Returns result of the operation.
     */
    virtual ErrCode SetAbilityEnabled(const AbilityInfo &abilityInfo, bool isEnabled,
        int32_t userId = Constants::UNSPECIFIED_USERID) override;
    /**
     * @brief Sets whether to enable a specified ability through the proxy object.
     * @param abilityInfo Indicates information about the ability.
     * @param appIndex Indicates the app index of clone applications.
     * @param isEnabled Specifies whether to enable the ability.
     *                 The value true means to enable it, and the value false means to disable it.
     * @param userId description the user id.
     * @return Returns result of the operation.
     */
    virtual ErrCode SetCloneAbilityEnabled(const AbilityInfo &abilityInfo, int32_t appIndex, bool isEnabled,
        int32_t userId = Constants::UNSPECIFIED_USERID) override;
    virtual ErrCode SetAbilityFileTypesForSelf(const std::string &moduleName, const std::string &abilityName,
        const std::vector<std::string> &fileTypes) override;
    /**
     * @brief Obtains the interface used to install and uninstall bundles.
     * @return Returns a pointer to IBundleInstaller class if exist; returns nullptr otherwise.
     */
    virtual sptr<IBundleInstaller> GetBundleInstaller() override;
    /**
     * @brief Obtains the interface used to install and uninstall local plugins.
     * @return Returns a pointer to ILocalPluginInstaller class if exist; returns nullptr otherwise.
     */
    virtual sptr<ILocalPluginInstaller> GetLocalPluginInstaller() override;
    /**
     * @brief Obtains the interface used to create or delete user.
     * @return Returns a pointer to IBundleUserMgr class if exist; returns nullptr otherwise.
     */
    virtual sptr<IBundleUserMgr> GetBundleUserMgr() override;
    /**
     * @brief Obtains the IVerifyManager.
     * @return Returns a pointer to IVerifyManager class if exist; returns nullptr otherwise.
     */
    virtual sptr<IVerifyManager> GetVerifyManager() override;
    /**
     * @brief Obtains the FormInfo objects provided by all applications on the device.
     * @param formInfos List of FormInfo objects if obtained; returns an empty List if no FormInfo is available on the
     * device.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    virtual bool GetAllFormsInfo(std::vector<FormInfo> &formInfos) override;
    /**
     * @brief Obtains the FormInfo objects provided by a specified application on the device.
     * @param bundleName Indicates the bundle name of the application.
     * @param formInfos List of FormInfo objects if obtained; returns an empty List if no FormInfo is available on the
     * device.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    virtual bool GetFormsInfoByApp(const std::string &bundleName, std::vector<FormInfo> &formInfos) override;
    /**
     * @brief Obtains the FormInfo objects provided by a specified module name.
     * @param bundleName Indicates the bundle name of the application.
     * @param moduleName Indicates the module name of the application.
     * @param formInfos List of FormInfo objects if obtained; returns an empty List if no FormInfo is available on the
     * device.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    virtual bool GetFormsInfoByModule(
        const std::string &bundleName, const std::string &moduleName, std::vector<FormInfo> &formInfos) override;
    /**
     * @brief Obtains the ShortcutInfo objects provided by a specified application on the device.
     * @param bundleName Indicates the bundle name of the application.
     * @param shortcutInfos List of ShortcutInfo objects if obtained.
     * @return Returns true if GetShortcutInfos successfully; returns false otherwise.
     */
    virtual bool GetShortcutInfos(const std::string &bundleName, std::vector<ShortcutInfo> &shortcutInfos) override;

    /**
     * @brief Obtains the ShortcutInfo objects provided by a specified application on the device.
     * @param bundleName Indicates the bundle name of the application.
     * @param shortcutInfos List of ShortcutInfo objects if obtained.
     * @return Returns errCode of result.
     */
    virtual ErrCode GetShortcutInfoV9(const std::string &bundleName,
        std::vector<ShortcutInfo> &shortcutInfos, int32_t userId = Constants::UNSPECIFIED_USERID) override;
    ErrCode QueryShortcutInfosFromExtension(const std::string &bundleName, int32_t userId,
        std::vector<ShortcutInfo> &shortcutInfos);
    /**
     * @brief Obtains all desktop shortcut infos from the BMS extension.
     * @param userId Indicates the user ID.
     * @param shortcutInfos List of ShortcutInfo objects if obtained.
     * @return Returns errCode of result.
     */
    ErrCode GetAllDesktopShortcutInfoFromExtension(int32_t userId, std::vector<ShortcutInfo> &shortcutInfos);
    /**
     * @brief Adds a desktop shortcut info through the BMS extension.
     * @param shortcutInfo Indicates the shortcut info to be added.
     * @param userId Indicates the user ID.
     * @return Returns errCode of result.
     */
    ErrCode AddDesktopShortcutInfoFromExtension(const ShortcutInfo &shortcutInfo, int32_t userId);
    /**
     * @brief Deletes a desktop shortcut info through the BMS extension.
     * @param shortcutInfo Indicates the shortcut info to be deleted.
     * @param userId Indicates the user ID.
     * @return Returns errCode of result.
     */
    ErrCode DeleteDesktopShortcutInfoFromExtension(const ShortcutInfo &shortcutInfo, int32_t userId);
    /**
     * @brief Obtains the ShortcutInfo objects provided by a specified application on the device.
     * @param bundleName Indicates the bundle name of the application.
     * @param shortcutInfos List of ShortcutInfo objects if obtained.
     * @param appIndex Indicates the app index of clone applications.
     * @return Returns errCode of result.
     */
    virtual ErrCode GetShortcutInfoByAppIndex(const std::string &bundleName, const int32_t appIndex,
        std::vector<ShortcutInfo> &shortcutInfos) override;
    /**
     * @brief Obtains the ShortcutInfo objects provided by a specified ability.
     * @param bundleName Indicates the bundle name of the application.
     * @param moduleName Indicates the module name.
     * @param abilityName Indicates the host ability name.
     * @param userId Indicates the user ID.
     * @param appIndex Indicates the app index of clone applications.
     * @param shortcutInfos List of ShortcutInfo objects if obtained.
     * @return Returns errCode of result.
     */
    virtual ErrCode GetShortcutInfoByAbility(const std::string &bundleName,
        const std::string &moduleName, const std::string &abilityName,
        int32_t userId, int32_t appIndex, std::vector<ShortcutInfo> &shortcutInfos) override;
    /**
     * @brief Obtains the CommonEventInfo objects provided by an event key on the device.
     * @param eventKey Indicates the event of the subscribe.
     * @param commonEventInfos List of CommonEventInfo objects if obtained.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    virtual bool GetAllCommonEventInfo(const std::string &eventKey,
        std::vector<CommonEventInfo> &commonEventInfos) override;
    /**
     * @brief Obtains the DistributedBundleInfo based on a given bundle name and networkId.
     * @param networkId Indicates the networkId of remote device.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param distributedBundleInfo Indicates the obtained DistributedBundleInfo object.
     * @return Returns true if the DistributedBundleInfo is successfully obtained; returns false otherwise.
     */
    virtual bool GetDistributedBundleInfo(const std::string &networkId, const std::string &bundleName,
        DistributedBundleInfo &distributedBundleInfo) override;
    /**
     * @brief Get app privilege level.
     * @param bundleName Indicates the bundle name of the app privilege level.
     * @param userId Indicates the user id.
     * @return Returns app privilege level.
     */
    virtual std::string GetAppPrivilegeLevel(
        const std::string &bundleName, int32_t userId = Constants::UNSPECIFIED_USERID) override;
    /**
     * @brief Query extension info.
     * @param Want Indicates the information of extension info.
     * @param flag Indicates the query flag which will fliter any specified stuff in the extension info.
     * @param userId Indicates the userId in the system.
     * @param extensionInfos Indicates the obtained extensions.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    virtual bool QueryExtensionAbilityInfos(const Want &want, const int32_t &flag, const int32_t &userId,
        std::vector<ExtensionAbilityInfo> &extensionInfos) override;

    /**
     * @brief Query the optimal extension info by the given Want, system app first then
     *        ascending by bundleName.
     * @param want Indicates the information of extension info.
     * @param flag Indicates the query flag which will filter any specified stuff in the extension info.
     * @param userId Indicates the userId in the system.
     * @param extensionInfo Indicates the obtained optimal extension.
     * @return Returns ERR_OK if this function is successfully called; returns errCode otherwise.
     */
    virtual ErrCode QueryExtensionAbilityInfoOptimal(const Want &want, const int32_t &flag,
        const int32_t &userId, ExtensionAbilityInfo &extensionInfo) override;
    /**
     * @brief Query extension info.
     * @param Want Indicates the information of extension info.
     * @param flag Indicates the query flag which will filter any specified stuff in the extension info.
     * @param userId Indicates the userId in the system.
     * @param extensionInfos Indicates the obtained extensions.
     * @return Returns ERR_OK if this function is successfully called; returns errCode otherwise.
     */
    virtual ErrCode QueryExtensionAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &extensionInfos) override;
    /**
     * @brief Query extension info.
     * @param Want Indicates the information of extension info.
     * @param extensionType Indicates the type of the extension.
     * @param flag Indicates the query flag which will fliter any specified stuff in the extension info.
     * @param userId Indicates the userId in the system.
     * @param extensionInfos Indicates the obtained extensions.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    virtual bool QueryExtensionAbilityInfos(const Want &want, const ExtensionAbilityType &extensionType,
        const int32_t &flag, const int32_t &userId, std::vector<ExtensionAbilityInfo> &extensionInfos) override;
    /**
     * @brief Query extension info.
     * @param Want Indicates the information of extension info.
     * @param extensionType Indicates the type of the extension.
     * @param flag Indicates the query flag which will filter any specified stuff in the extension info.
     * @param userId Indicates the userId in the system.
     * @param extensionInfos Indicates the obtained extensions.
     * @return Returns ERR_OK if this function is successfully called; returns errCode otherwise.
     */
    virtual ErrCode QueryExtensionAbilityInfosV9(const Want &want, const ExtensionAbilityType &extensionType,
        int32_t flags, int32_t userId, std::vector<ExtensionAbilityInfo> &extensionInfos) override;
    /**
     * @brief Process hidump.
     * @param fd Indicates the fd.
     * @param args Indicates the params.
     * @return Returns the dump result.
     */
    int Dump(int fd, const std::vector<std::u16string> &args) override;

    virtual bool QueryExtensionAbilityInfos(const ExtensionAbilityType &extensionType, const int32_t &userId,
        std::vector<ExtensionAbilityInfo> &extensionInfos) override;

    virtual bool VerifyCallingPermission(const std::string &permission) override;

    virtual sptr<IExtendResourceManager> GetExtendResourceManager() override;

    virtual bool VerifySystemApi(int32_t beginApiVersion = Constants::INVALID_API_VERSION) override;

    virtual bool QueryExtensionAbilityInfoByUri(const std::string &uri, int32_t userId,
        ExtensionAbilityInfo &extensionAbilityInfo) override;

    virtual bool QueryExtensionAbilityInfoByUriOptimal(const std::string &uri, int32_t userId,
        ExtensionAbilityInfo &extensionAbilityInfo) override;

    virtual std::string GetAppIdByBundleName(const std::string &bundleName, const int userId) override;

    virtual std::string GetAppType(const std::string &bundleName) override;

    virtual int32_t GetUidByBundleName(const std::string &bundleName, const int32_t userId) override;

    virtual int32_t GetUidByBundleName(const std::string &bundleName, const int32_t userId,
        int32_t appIndex) override;

    virtual int GetUidByDebugBundleName(const std::string &bundleName, const int userId) override;

    virtual bool ImplicitQueryInfoByPriority(const Want &want, int32_t flags, int32_t userId,
        AbilityInfo &abilityInfo, ExtensionAbilityInfo &extensionInfo) override;

    virtual bool ImplicitQueryInfos(const Want &want, int32_t flags, int32_t userId, bool withDefault,
        std::vector<AbilityInfo> &abilityInfos, std::vector<ExtensionAbilityInfo> &extensionInfos,
        bool &findDefaultApp) override;

    /**
     * @brief Obtains the value of isRemovable based on a given bundle name and module name.
     * @param bundleName Indicates the bundle name to be queried.
     * @param moduleName Indicates the module name to be queried.
     * @param isRemovable Indicates the module whether is removable.
     * @return Returns ERR_OK if the isRemovable is successfully obtained; returns other ErrCode otherwise.
     */
    virtual ErrCode IsModuleRemovable(const std::string &bundleName, const std::string &moduleName,
        bool &isRemovable) override;
    /**
     * @brief Sets whether to enable isRemovable based on a given bundle name and module name.
     * @param bundleName Indicates the bundle name to be queried.
     * @param moduleName Indicates the module name to be queried.
     * @param isEnable Specifies whether to enable the isRemovable of InnerModuleInfo.
     *                 The value true means to enable it, and the value false means to disable it
     * @return Returns true if the isRemovable is successfully obtained; returns false otherwise.
     */
    virtual bool SetModuleRemovable(
        const std::string &bundleName, const std::string &moduleName, bool isEnable) override;
    /**
     * @brief Obtains the dependent module names.
     *
     * @param bundleName Indicates the bundle name to be queried.
     * @param moduleName Indicates the module name to be queried.
     * @param dependentModuleNames Indicates the obtained dependent module names.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    virtual bool GetAllDependentModuleNames(const std::string &bundleName, const std::string &moduleName,
        std::vector<std::string> &dependentModuleNames) override;
    /**
     * @brief Obtains the value of upgradeFlag based on a given bundle name and module name.
     * @param bundleName Indicates the bundle name to be queried.
     * @param moduleName Indicates the module name to be queried.
     * @return Returns true if the upgradeFlag is successfully obtained; returns false otherwise.
     */
    virtual bool GetModuleUpgradeFlag(const std::string &bundleName, const std::string &moduleName) override;
    /**
     * @brief Sets whether to enable upgradeFlag based on a given bundle name and module name.
     * @param bundleName Indicates the bundle name to be queried.
     * @param moduleName Indicates the module name to be queried.
     * @param isEnable Specifies whether to enable the upgradeFlag of InnerModuleInfo.
     *                 The value true means to enable it, and the value false means to disable it
     * @return Returns ERR_OK if the UpgradeFlag is successfully obtained; returns other ErrCode otherwise.
     */
    virtual ErrCode SetModuleUpgradeFlag(
        const std::string &bundleName, const std::string &moduleName, int32_t upgradeFlag) override;
    virtual ErrCode GetSandboxBundleInfo(
        const std::string &bundleName, int32_t appIndex, int32_t userId, BundleInfo &info) override;

    /**
     * @brief Obtains sandbox data directory by bundleName and appIndex.
     * @param bundleName Indicates the bundle name of the sandbox application to be install.
     * @param appIndex Indicates application index of the sandbox application.
     * @return Returns ERR_OK if the get sandbox data dir successfully; returns errcode otherwise.
     */
    virtual ErrCode GetSandboxDataDir(
        const std::string &bundleName, int32_t appIndex, std::string &sandboxDataDir) override;

    virtual bool ObtainCallingBundleName(std::string &bundleName) override;

    virtual bool GetBundleStats(const std::string &bundleName, int32_t userId,
        std::vector<int64_t> &bundleStats, int32_t appIndex = 0, uint32_t statFlag = 0) override;

    virtual ErrCode GetTopNLargestItemsInAppDataDir(const std::string &bundleName, const int32_t appIndex,
        const int32_t userId, const sptr<IGetLargestItemsCallback> getLargestItemsCallback) override;

    virtual ErrCode BatchGetBundleStats(const std::vector<std::string> &bundleNames, int32_t userId,
        std::vector<BundleStorageStats> &bundleStats) override;

    virtual bool GetAllBundleStats(int32_t userId, std::vector<int64_t> &bundleStats) override;

    virtual ErrCode GetBundleInodeCount(const std::string &bundleName, int32_t appIndex, int32_t userId,
        uint64_t &inodeCount) override;

    bool VerifyInodeCountPermission(const std::string &bundleName);

    bool ReadInodeCacheOnHit(const std::string &bundleName, int32_t userId, int32_t appIndex,
        uint64_t &inodeCount);

    void WriteInodeCacheAfterMiss(const std::string &bundleName, int32_t userId, int32_t appIndex,
        int32_t uid, uint64_t inodeCount);

    virtual ErrCode GetAllBundleCacheStat(const sptr<IProcessCacheCallback> processCacheCallback) override;

    virtual ErrCode CleanAllBundleCache(const sptr<IProcessCacheCallback> processCacheCallback) override;

    /**
     * @brief Clears cache data of all applications and returns the cleaned size.
     * @param processCacheCallback Indicates the callback for returning the operation result and the cleaned size.
     * @return Returns ERR_OK if this function is successfully called; returns other ErrCode otherwise.
     */
    virtual ErrCode CleanAllBundleCacheWithSize(
        const sptr<IProcessCacheCallback> processCacheCallback) override;

    virtual ErrCode SetShortcutVisibleForSelf(const std::string &shortcutId, bool visible) override;

    virtual ErrCode AddDynamicShortcutInfos(const std::vector<ShortcutInfo> &shortcutInfos, int32_t userId) override;

    virtual ErrCode DeleteDynamicShortcutInfos(const std::string &bundleName, const int32_t appIndex,
        const int32_t userId, const std::vector<std::string> &ids) override;

    virtual ErrCode SetShortcutsEnabled(const std::vector<ShortcutInfo> &shortcutInfos, bool isEnabled,
        std::map<std::string, std::vector<std::string>> &invalidShortcuts) override;

#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
    virtual sptr<IDefaultApp> GetDefaultAppProxy() override;
#endif

#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
    virtual sptr<IAppControlMgr> GetAppControlProxy() override;
#endif

    virtual sptr<IBundleMgrExt> GetBundleMgrExtProxy() override;

    virtual ErrCode GetSandboxAbilityInfo(const Want &want, int32_t appIndex, int32_t flags, int32_t userId,
        AbilityInfo &info) override;
    virtual ErrCode GetSandboxExtAbilityInfos(const Want &want, int32_t appIndex, int32_t flags, int32_t userId,
        std::vector<ExtensionAbilityInfo> &infos) override;

    /**
     * @brief Obtains the optimal ExtensionAbilityInfo of a sandbox app, system app first
     *        then ascending by bundleName.
     * @param want Indicates the information of the ability.
     * @param appIndex Indicates the app index of the sandbox app.
     * @param flags Indicates the information contained in the info object to be returned.
     * @param userId Indicates the user ID.
     * @param info Indicates the obtained optimal ExtensionAbilityInfo object.
     * @return Returns ERR_OK if this function is successfully called; returns errCode otherwise.
     */
    virtual ErrCode GetSandboxExtAbilityInfoOptimal(const Want &want, int32_t appIndex, int32_t flags,
        int32_t userId, ExtensionAbilityInfo &info) override;
    virtual ErrCode GetSandboxHapModuleInfo(const AbilityInfo &abilityInfo, int32_t appIndex, int32_t userId,
        HapModuleInfo &info) override;

    virtual ErrCode GetMediaData(const std::string &bundleName, const std::string &moduleName,
        const std::string &abilityName, std::unique_ptr<uint8_t[]> &mediaDataPtr, size_t &len, int32_t userId) override;

    virtual sptr<IQuickFixManager> GetQuickFixManagerProxy() override;
    virtual std::string GetStringById(const std::string &bundleName, const std::string &moduleName,
        uint32_t resId, int32_t userId, const std::string &localeInfo) override;

    virtual ErrCode GetStringByIdList(const std::string &bundleName, const std::string &moduleName,
        const std::vector<uint32_t> &resIdList, std::vector<std::string> &labelList,
        int32_t userId, const std::string &localeInfo = Constants::EMPTY_STRING) override;

    virtual std::string GetIconById(const std::string &bundleName, const std::string &moduleName,
        uint32_t resId, uint32_t density, int32_t userId) override;
    virtual ErrCode SetDebugMode(bool isDebug) override;
    virtual sptr<IOverlayManager> GetOverlayManagerProxy() override;
    virtual ErrCode GetAppProvisionInfo(const std::string &bundleName, int32_t userId,
        AppProvisionInfo &appProvisionInfo) override;
    virtual ErrCode GetAllAppProvisionInfo(const int32_t userId,
        std::vector<AppProvisionInfo> &appProvisionInfos) override;
    virtual ErrCode GetAppProvisionInfoInDevice(const std::string &bundleName, int32_t userId,
        std::vector<AppProvisionInfo> &appProvisionInfos) override;
    virtual ErrCode GetAllAppProvisionInfoInDevice(const int32_t userId,
        std::vector<AppProvisionInfo> &appProvisionInfos) override;
    virtual ErrCode GetAllAppInstallExtendedInfo(
        std::vector<AppInstallExtendedInfo> &appInstallExtendedInfos) override;
    virtual ErrCode GetProvisionMetadata(const std::string &bundleName, int32_t userId,
        std::vector<Metadata> &provisionMetadatas) override;
    virtual ErrCode GetBaseSharedBundleInfos(const std::string &bundleName,
        std::vector<BaseSharedBundleInfo> &baseSharedBundleInfos,
        GetDependentBundleInfoFlag flag = GetDependentBundleInfoFlag::GET_APP_CROSS_HSP_BUNDLE_INFO) override;
    virtual ErrCode GetAllSharedBundleInfo(std::vector<SharedBundleInfo> &sharedBundles) override;
    ErrCode SetAlternateModuleEnabled(const std::string &bundleName, const std::string &moduleName,
        int64_t versionCode, bool isEnabled) override;
    ErrCode GetAlternateModuleState(const std::string &bundleName, const std::string &moduleName,
        int64_t versionCode, bool &enabled) override;
    /**
     * @brief Transfers the bundleName reconcile-cache query to installd and writes
     *        the whole reply stream: Int32(result) + param marshalling (only when
     *        the result is ERR_OK), mirroring the installd PARSE reply protocol.
     *        v12: the state set is fully encoded in the result code — the no-record
     *        state arrives as the installd NOT_EXIST code, parse/IO failures carry
     *        their own codes; the former isExist bool is retired.
     * @note The reply parcel is written here because ReconcileCacheParam lives in the
     *       service-internal ipc layer which is not visible to the host layer declaration.
     */
    ErrCode QueryReconcileCache(const std::string &bundleName, MessageParcel &reply) override;

    virtual ErrCode GetSharedBundleInfo(const std::string &bundleName, const std::string &moduleName,
        std::vector<SharedBundleInfo> &sharedBundles) override;
    virtual ErrCode GetSharedBundleInfoBySelf(const std::string &bundleName,
        SharedBundleInfo &sharedBundleInfo) override;
    virtual ErrCode GetSharedDependencies(const std::string &bundleName, const std::string &moduleName,
        std::vector<Dependency> &dependencies) override;
    virtual ErrCode GetProxyDataInfos(const std::string &bundleName, const std::string &moduleName,
        std::vector<ProxyData> &proxyDatas, int32_t userId = Constants::UNSPECIFIED_USERID) override;
    virtual ErrCode GetAllProxyDataInfos(
        std::vector<ProxyData> &proxyDatas, int32_t userId = Constants::UNSPECIFIED_USERID) override;
    virtual ErrCode GetSpecifiedDistributionType(const std::string &bundleName,
        std::string &specifiedDistributionType) override;
    virtual ErrCode BatchGetSpecifiedDistributionType(const std::vector<std::string> &bundleNames,
        std::vector<BundleDistributionType> &specifiedDistributionTypes) override;
    virtual ErrCode GetAdditionalInfo(const std::string &bundleName,
        std::string &additionalInfo) override;
    virtual ErrCode BatchGetAdditionalInfo(const std::vector<std::string> &bundleNames,
        std::vector<BundleAdditionalInfo> &additionalInfos) override;
    virtual ErrCode GetAdditionalInfoForAllUser(const std::string &bundleName,
        std::string &additionalInfo) override;
    virtual ErrCode SetExtNameOrMIMEToApp(const std::string &bundleName, const std::string &moduleName,
        const std::string &abilityName, const std::string &extName, const std::string &mimeType) override;
    virtual ErrCode DelExtNameOrMIMEToApp(const std::string &bundleName, const std::string &moduleName,
        const std::string &abilityName, const std::string &extName, const std::string &mimeType) override;
    virtual bool QueryDataGroupInfos(const std::string &bundleName, int32_t userId,
        std::vector<DataGroupInfo> &infos) override;
    virtual ErrCode QueryIpcGroupInfos(const std::string &bundleName, int32_t userId,
        std::vector<IpcGroupInfo> &infos) override;
    virtual bool GetGroupDir(const std::string &dataGroupId, std::string &dir) override;
    virtual bool QueryAppGalleryBundleName(std::string &bundleName) override;
    virtual ErrCode ResetAOTCompileStatus(const std::string &bundleName, const std::string &moduleName,
        int32_t triggerMode) override;

    /**
     * @brief Query extension info with type name.
     * @param Want Indicates the information of extension info.
     * @param extensionTypeName Indicates the type of the extension.
     * @param flag Indicates the query flag which will fliter any specified stuff in the extension info.
     * @param userId Indicates the userId in the system.
     * @param extensionInfos Indicates the obtained extensions.
     * @return Returns ERR_OK if this function is successfully called; returns other ErrCode otherwise.
     */
    virtual ErrCode QueryExtensionAbilityInfosWithTypeName(const Want &want, const std::string &extensionTypeName,
        const int32_t flag, const int32_t userId, std::vector<ExtensionAbilityInfo> &extensionInfos) override;

    /**
     * @brief Query extension info only with type name.
     * @param extensionTypeName Indicates the type of the extension.
     * @param flag Indicates the query flag which will fliter any specified stuff in the extension info.
     * @param userId Indicates the userId in the system.
     * @param extensionInfos Indicates the obtained extensions.
     * @return Returns ERR_OK if this function is successfully called; returns other ErrCode otherwise.
     */
    virtual ErrCode QueryExtensionAbilityInfosOnlyWithTypeName(const std::string &extensionTypeName,
        const uint32_t flag, const int32_t userId, std::vector<ExtensionAbilityInfo> &extensionInfos) override;

    virtual ErrCode GetJsonProfile(ProfileType profileType, const std::string &bundleName,
        const std::string &moduleName, std::string &profile, int32_t userId = Constants::UNSPECIFIED_USERID) override;

    virtual ErrCode GetJsonProfileForSelf(ProfileType profileType, const std::string &moduleName,
        std::string &profile) override;

    virtual ErrCode GetLaunchServices(const std::string &bundleName, const std::string &moduleName,
        int32_t userId, LaunchServicesResult &result) override;

    virtual sptr<IBundleResource> GetBundleResourceProxy() override;

    virtual sptr<IBundleSkillManager> GetSkillManagerProxy() override;

    virtual ErrCode GetRecoverableApplicationInfo(
        std::vector<RecoverableApplicationInfo> &recoverableApplicaitons) override;

    virtual ErrCode GetUninstalledBundleInfo(const std::string bundleName, BundleInfo &bundleInfo) override;

    virtual ErrCode SetAdditionalInfo(const std::string &bundleName,
        const std::string &additionalInfo) override;

    virtual ErrCode SetAdditionalInfoByIndex(const std::string &bundleName,
        const std::string &additionalInfo, int32_t appIndex) override;

    virtual ErrCode CreateBundleDataDir(int32_t userId) override;

    virtual ErrCode MigrateData(
        const std::vector<std::string> &sourcePaths, const std::string &destinationPath) override;

    virtual ErrCode CreateBundleDataDirWithEl(int32_t userId, DataDirEl dirEl) override;

    virtual ErrCode CreateBundleDataDirByBundleName(
        const std::string &bundleName, int32_t userId, int32_t appIndex) override;

    /**
     * @brief Check whether the link can be opened.
     * @param link Indicates the link to be opened.
     * @param canOpen Indicates whether the link can be opened.
     * @return  Returns result of the operation.
     */
    virtual ErrCode CanOpenLink(
        const std::string &link, bool &canOpen) override;

    void QueryCanOpenLinkByExtension(const std::string &link, bool &canOpen);

    virtual ErrCode GetOdid(std::string &odid) override;

    /**
     * @brief Get preinstalled application infos.
     * @param preinstalledApplicationInfos Indicates all of the obtained PreinstalledApplicationInfo objects.
     * @return Returns ERR_OK if this function is successfully called; returns other ErrCode otherwise.
     */
    virtual ErrCode GetAllPreinstalledApplicationInfos(
        std::vector<PreinstalledApplicationInfo> &preinstalledApplicationInfos) override;

    virtual ErrCode GetAllNewPreinstalledApplicationInfos(
        std::vector<PreinstalledApplicationInfo> &preinstalledApplicationInfos) override;

    virtual ErrCode GetAllBundleInfoByDeveloperId(const std::string &developerId,
        std::vector<BundleInfo> &bundleInfos, int32_t userId) override;

    virtual ErrCode CheckBundleExistByDeveloperIdAndAssetGroup(const std::string &developerId,
        const std::string &assetAccessGroup, int32_t userId, bool &isExist) override;

    virtual ErrCode GetDeveloperIds(const std::string &appDistributionType,
        std::vector<std::string> &developerIdList, int32_t userId) override;

    virtual ErrCode SwitchUninstallState(const std::string &bundleName, const bool &state,
        bool isNeedSendNotify) override;

    virtual ErrCode QueryAbilityInfoByContinueType(const std::string &bundleName, const std::string &continueType,
        AbilityInfo &abilityInfo, int32_t userId = Constants::UNSPECIFIED_USERID) override;

    virtual ErrCode QueryCloneAbilityInfo(const ElementName &element,
        int32_t flags, int32_t appIndex, AbilityInfo &abilityInfo, int32_t userId) override;

    virtual ErrCode QuerySandboxCloneAbilityInfo(const std::string &creatorBundleName,
        const ElementName &element, int32_t flags, int32_t appIndex,
        AbilityInfo &abilityInfo, int32_t userId) override;

    virtual ErrCode GetCloneBundleInfo(const std::string &bundleName, int32_t flags, int32_t appIndex,
        BundleInfo &bundleInfo, int32_t userId = Constants::UNSPECIFIED_USERID) override;

    virtual ErrCode GetCloneBundleInfoExt(const std::string &bundleName, uint32_t flags, int32_t appIndex,
        int32_t userId, BundleInfo &bundleInfo) override;

    virtual ErrCode GetMainAndCloneBundleInfo(const std::string &bundleName, uint32_t flags,
        int32_t userId, std::vector<BundleInfo> &bundleInfos) override;

    virtual ErrCode GetCloneAppIndexes(const std::string &bundleName, std::vector<int32_t> &appIndexes,
        int32_t userId = Constants::UNSPECIFIED_USERID) override;

    virtual ErrCode GetCliSandboxAppIndexes(const std::string &bundleName, std::vector<int32_t> &appIndexes,
        int32_t userId = Constants::UNSPECIFIED_USERID) override;

    virtual ErrCode GetAppClonePreference(const std::string &bundleName,
        int32_t userId, AppClonePreference &preference) override;

    virtual ErrCode SetAppClonePreference(const std::string &bundleName,
        int32_t userId, const AppClonePreference &preference) override;

    virtual ErrCode FilterBundleListByDeviceModeDistributionPolicies(
        const std::set<DeviceModeDistributionPolicy> &policies) override;

    virtual ErrCode GetLaunchWant(Want &want) override;

    virtual ErrCode QueryCloneExtensionAbilityInfoWithAppIndex(const ElementName &elementName, int32_t flags,
        int32_t appIndex, ExtensionAbilityInfo &extensionAbilityInfo,
        int32_t userId = Constants::UNSPECIFIED_USERID) override;

    virtual ErrCode GetOdidByBundleName(const std::string &bundleName, std::string &odid) override;

    virtual ErrCode GetOdidResetCount(const std::string &bundleName, std::string &odid, int32_t &count) override;

    virtual ErrCode GetSignatureInfoByBundleName(const std::string &bundleName, SignatureInfo &signatureInfo) override;

    virtual ErrCode GetSignatureInfoByUid(const int32_t uid, SignatureInfo &signatureInfo) override;

    /**
     * @brief Obtains the apiTargetVersion based on a given uid.
     * @param uid Indicates the uid of the application.
     * @param apiTargetVersion Indicates the obtained apiTargetVersion value.
     * @return Returns ERR_OK if successfully obtained; returns error code otherwise.
     */
    virtual ErrCode GetApiTargetVersionByUid(const int32_t uid, int32_t &apiTargetVersion) override;

    virtual ErrCode AddDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId) override;

    virtual ErrCode DeleteDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId) override;

    virtual ErrCode UpdateDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId) override;

    virtual ErrCode GetAllDesktopShortcutInfo(int32_t userId, std::vector<ShortcutInfo> &shortcutInfos) override;

    virtual ErrCode UpdateAppEncryptedStatus(const std::string &bundleName,
        bool isExisted, int32_t appIndex = 0) override;
    virtual bool GreatOrEqualTargetAPIVersion(int32_t platformVersion, int32_t minorVersion,
        int32_t patchVersion) override;
    /**
     * @brief Obtains all bundle names of a specified user.
     * @param flags Indicates the flags to control the bundle list.
     * @param userId Indicates the user ID.
     * @param bundleNames Indicates the vector of the bundle names.
     * @param withExtBundle Indicates whether to include extension bundles.
     * @return Returns ERR_OK if successfully obtained; returns error code otherwise.
     */
    virtual ErrCode GetAllBundleNames(const uint32_t flags, int32_t userId, bool withExtBundle,
        std::vector<std::string> &bundleNames) override;

    /**
     * @brief Obtains continuable BundleInfo of all bundles available in the system.
     * @param flags Indicates the flag used to specify information contained in the BundleInfo that will be returned.
     * @param bundleInfos Indicates all of the obtained BundleInfo objects.
     * @param userId Indicates the user ID.
     * @return Returns true if the BundleInfos is successfully obtained; returns false otherwise.
     */
    virtual bool GetBundleInfosForContinuation(int32_t flags,
        std::vector<BundleInfo> &bundleInfos, int32_t userId = Constants::UNSPECIFIED_USERID) override;

    /**
     * @brief Get a list of application package names that continue the specified package name.
     * @param continueBundleName The package name that is being continued.
     * @param bundleNames Continue the list of specified package names.
     * @param userId Indicates the user ID.
     * @return Returns ERR_OK if successfully obtained; returns error code otherwise.
     */
    virtual ErrCode GetContinueBundleNames(const std::string &continueBundleName, std::vector<std::string> &bundleNames,
        int32_t userId = Constants::UNSPECIFIED_USERID) override;

    virtual ErrCode IsBundleInstalled(const std::string &bundleName, int32_t userId,
        int32_t appIndex, bool &isInstalled) override;

    virtual ErrCode GetCompatibleDeviceTypeNative(std::string &deviceType) override;
    virtual ErrCode GetCompatibleDeviceType(const std::string &bundleName, std::string &deviceType) override;
    virtual ErrCode BatchGetCompatibleDeviceType(const std::vector<std::string> &bundleNames,
        std::vector<BundleCompatibleDeviceType> &compatibleDeviceTypes) override;
    virtual ErrCode GetBundleNameByAppId(const std::string &appId, std::string &bundleName) override;
    virtual ErrCode GetAllPluginInfo(const std::string &hostBundleName, int32_t userId,
        std::vector<PluginBundleInfo> &pluginBundleInfos) override;
    virtual ErrCode GetPluginInfosForSelf(std::vector<PluginBundleInfo> &pluginBundleInfos) override;
    virtual ErrCode GetAllLocalPluginInfoForSelf(std::vector<PluginBundleInfo> &pluginBundleInfos) override;
    virtual ErrCode GetDirByBundleNameAndAppIndex(const std::string &bundleName, const int32_t appIndex,
        std::string &dataDir) override;
    virtual ErrCode GetAllBundleDirs(int32_t userId, std::vector<BundleDir> &bundleDirs) override;
    virtual ErrCode GetExtensionSandboxDataDir(const std::string &extensionName, std::string &dir) override;
    virtual ErrCode SetAppDistributionTypes(std::set<AppDistributionTypeEnum> &appDistributionTypeEnums) override;
    virtual ErrCode GetPluginAbilityInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
        const std::string &pluginModuleName, const std::string &pluginAbilityName,
        const int32_t userId, AbilityInfo &abilityInfo) override;
    virtual ErrCode GetPluginHapModuleInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
        const std::string &pluginModuleName, const int32_t userId, HapModuleInfo &hapModuleInfo) override;
    virtual ErrCode RegisterPluginEventCallback(const sptr<IBundleEventCallback> pluginEventCallback) override;
    virtual ErrCode UnregisterPluginEventCallback(const sptr<IBundleEventCallback> pluginEventCallback) override;
    virtual ErrCode GetAllShortcutInfoForSelf(std::vector<ShortcutInfo> &shortcutInfos) override;
    virtual ErrCode GetAlternateIcons(std::vector<AlternateIconInfo> &alternateIcons) override;
    virtual ErrCode GetPluginInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
        const int32_t userId, PluginBundleInfo &pluginBundleInfo) override;
    virtual ErrCode GetTestRunner(const std::string &bundleName, const std::string &moduleName,
        ModuleTestRunner &testRunner) override;
    virtual ErrCode GetAbilityResourceInfo(const std::string &fileType,
        std::vector<LauncherAbilityResourceInfo> &launcherAbilityResourceInfos) override;
    virtual ErrCode SwitchUninstallStateByUserId(const std::string &bundleName, const bool state,
        int32_t userId) override;
    virtual ErrCode GetPluginBundlePathForSelf(const std::string &pluginBundleName, std::string &codePath) override;
    virtual ErrCode RecoverBackupBundleData(const std::string &bundleName,
        const int32_t userId, const int32_t appIndex) override;
    virtual ErrCode RemoveBackupBundleData(const std::string &bundleName,
        const int32_t userId, const int32_t appIndex) override;
    virtual ErrCode CreateNewBundleDir(int32_t userId) override;
    virtual ErrCode GetAllJsonProfile(ProfileType profileType, int32_t userId,
        std::vector<JsonProfileInfo> &profileInfos) override;
    virtual ErrCode GetBundleInstallStatus(const std::string &bundleName, const int32_t userId,
        BundleInstallStatus &bundleInstallStatus) override;
    /**
     * @brief Obtains the BundleInfo based on a given bundle name.
     * @param uid Indicates the uid.
     * @param assetGroupInfo Indicates the obtained AssetGroupInfo object.
     * @return Returns ERR_OK if the AssetGroupInfo is successfully obtained; returns error code otherwise.
     */
    virtual ErrCode GetAssetGroupsInfo(const int32_t uid, AssetGroupInfo &assetGroupInfo) override;
    virtual ErrCode GetPluginExtensionInfo(const std::string &hostBundleName,
        const Want &want, const int32_t userId, ExtensionAbilityInfo &extensionInfo) override;
    virtual ErrCode IsApplicationDisableForbidden(const std::string &bundleName, int32_t userId, int32_t appIndex,
        bool &forbidden) override;
    virtual ErrCode SetApplicationDisableForbidden(const std::string &bundleName, int32_t userId, int32_t appIndex,
        bool forbidden) override;
    /**
     * @brief Obtains the DualModeBundleInfo based on a given bundle name.
     * @param bundleName Indicates the application bundle name to be queried.
     * @param userId Indicates the user ID.
     * @param dualModeBundleInfo Indicates the obtained DualModeBundleInfo object.
     * @return Returns true if the DualModeBundleInfo is successfully obtained; returns false otherwise.
     */
    virtual ErrCode GetDualModeBundleInfo(const std::string &bundleName, int32_t userId,
        DualModeBundleInfo &dualModeBundleInfo) override;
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
     * @param bundleInfos Indicates the obtained BundleInfo objects.
     * @param userId Indicates the user ID.
     * @return Returns ERR_OK if the bundle is found; returns error code otherwise.
     */
    virtual ErrCode GetAllBundleInfoInstances(const std::string &bundleName, int32_t flags,
        std::vector<BundleInfo> &bundleInfos, int32_t userId) override;
    virtual ErrCode GetMetadataByBundleName(const std::string &bundleName,
        std::vector<ModuleMetadata> &metadataInfos) override;

private:
    bool GetLabelByBundleName(const std::string &bundleName, int32_t userId, std::string &label);
    bool GetAllBundleLabel(int32_t userId, std::string &labels);
    ErrCode MigrateDataUserAuthentication();
    ErrCode MigrateDataParameterCheck(std::vector<std::string> &sourcePaths, std::string &destinationPath);
    ErrCode CheckSandboxPath(std::vector<std::string> &sourcePaths, std::string &destinationPath);
    const std::shared_ptr<BundleDataMgr> GetDataMgrFromService();
    int32_t GetDualModePolicyForEvent(const std::string &bundleName);
#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
    const std::shared_ptr<BundleConnectAbilityMgr> GetConnectAbilityMgrFromService(
        int32_t userId = Constants::UNSPECIFIED_USERID);
#endif
    bool GetBundleUserInfo(
        const std::string &bundleName, int32_t userId, InnerBundleUserInfo &innerBundleUserInfo);
    bool GetBundleUserInfos(
        const std::string &bundleName, std::vector<InnerBundleUserInfo> &innerBundleUserInfos);
    bool GetShortcutInfos(
        const std::string &bundleName, int32_t userId, std::vector<ShortcutInfo> &shortcutInfos);
    bool DumpAllBundleInfoNames(int32_t userId, std::string &result);
    bool DumpAllBundleInfoNamesByUserId(int32_t userId, std::string &result);
    bool DumpDebugBundleInfoNames(int32_t userId, std::string &result);
    bool DumpDebugBundleInfoNamesByUserId(int32_t userId, std::string &result);
    bool GetBundleInfoForDump(const std::shared_ptr<BundleDataMgr> &dataMgr,
        const std::string &bundleName, int32_t flags, BundleInfo &bundleInfo, int32_t userId);
    bool GetShortcutInfosForDump(
        const std::string &bundleName, int32_t userId, std::vector<ShortcutInfo> &shortcutInfos);
    bool DumpBundleInfo(const std::string &bundleName, int32_t userId, std::string &result);
    bool DumpShortcutInfo(const std::string &bundleName, int32_t userId, std::string &result);
    std::set<int32_t> GetExistsCommonUserIs();
    bool VerifyDependency(const std::string &sharedBundleName);
    void CleanBundleCacheTask(const std::string &bundleName, const sptr<ICleanCacheCallback> cleanCacheCallback,
        const std::shared_ptr<BundleDataMgr> &dataMgr,
        int32_t userId, int32_t appIndex = 0);
    void CleanBundleCacheTaskWithSize(const std::string &bundleName,
        const sptr<ICleanCacheCallback> cleanCacheCallback,
        const std::shared_ptr<BundleDataMgr> &dataMgr, int32_t userId, int32_t appIndex = 0);
    static std::string GetCleanCacheCallerApp(const std::string &bundleName, int32_t callingUid);
    // Publish the clean cache event via BundleCommonEventMgr; drops the call when
    // cleanedSize == 0 or when the singleton instance is not ready.
    void NotifyCleanCacheEvent(const CleanCacheEventParams &params);
    void NotifyCleanCacheStatus(const std::string &bundleName, int32_t userId, int32_t appIndex,
        const std::shared_ptr<BundleDataMgr> &dataMgr);
    ErrCode CleanBundleCacheFilesGetCleanSize(const std::string &bundleName,
        int32_t userId, CleanType cleanType, int32_t appIndex, uint64_t &cleanCacheSize);
    void CleanBundleCacheTaskGetCleanSize(const std::string &bundleName, int32_t userId, CleanType cleanType,
        int32_t appIndex, int32_t callingUid, const std::string &callingBundleName, uint64_t &cleanCacheSize);
    ErrCode CleanBundlePartialCacheGetCleanSize(const std::string &bundleName, const int32_t userId,
        const int32_t appIndex, const std::string &path, uint64_t &cleanCacheSize);
    void GetTopNLargestItemsTask(const std::string &bundleName, int32_t appIndex, int32_t userId,
        const sptr<IGetLargestItemsCallback> getLargestItemsCallback);
    bool CleanBundleCacheByInodeCount(const std::string &bundleName, int32_t userId,
        int32_t appIndex, const std::vector<std::string> &moduleNames, uint64_t &cleanCacheSize);
    void NotifyBundleStatus(const NotifyBundleEvents &installRes);
    ErrCode GetBundleArchiveInfoBySandBoxPath(
        const std::string &hapFilePath, int32_t flags, BundleInfo &bundleInfo, bool fromV9 = false);
#ifdef BUNDLE_FRAMEWORK_BUNDLE_RESOURCE
    ErrCode GetBundleResourceArchiveInfoBySandBoxPath(
        const std::string &filePath, const uint32_t flags, BundleResourceInfo &bundleResourceInfo);
    ErrCode ParseAndExtractResourceInfo(
        const std::string &filePath, const uint32_t flags,
        int32_t userId, BundleResourceInfo &bundleResourceInfo);
    ErrCode ParseHapFileForArchiveInfo(
        const std::string &filePath, InnerBundleInfo &innerBundleInfo, std::string &realHapPath,
        std::string &outTempDir);
    ErrCode ParseAppFileForArchiveInfo(
        const std::string &appFilePath, InnerBundleInfo &innerBundleInfo, std::string &realHapPath,
        std::string &outTempDir);
    void PrepareResourceInfoForArchive(
        const InnerBundleInfo &innerBundleInfo, const std::string &realHapPath,
        const uint32_t flags, ResourceInfo &resourceInfo);
#endif
    ErrCode GetBundleArchiveInfoFromApp(
        const std::string &appFilePath, int32_t flags, BundleInfo &bundleInfo,
        const std::string &externalTempDir = "");
    bool IsPreInstallApp(const std::string &bundleName);
    static bool PrepareAppTempDir(
        const std::string &externalTempDir, std::string &tempDir);
    static bool DecompressAppFile(
        const std::string &appFilePath, const std::string &tempDir, std::vector<std::string> &hapPaths);
    static ErrCode ParseAndFilterHaps(
        const std::vector<std::string> &hapPaths,
        std::unordered_map<std::string, InnerBundleInfo> &infos);
    static ErrCode MergeInnerBundleInfos(
        const std::unordered_map<std::string, InnerBundleInfo> &infos, InnerBundleInfo &mergedInfo);
    static void FindEntryHapPath(
        const std::unordered_map<std::string, InnerBundleInfo> &infos,
        const std::vector<std::string> &hapPaths,
        std::string &realHapPath);
    static void UpdateBaseAppInfoIfNoEntry(
        const std::unordered_map<std::string, InnerBundleInfo> &infos,
        InnerBundleInfo &innerBundleInfo);
    bool GetPreferableBundleInfoFromHapPaths(const std::vector<std::string> &hapPaths,
        BundleInfo &bundleInfo);
    bool IsBundleExist(const std::string &bundleName);
    ErrCode ClearCache(const std::string &bundleName, const sptr<ICleanCacheCallback> cleanCacheCallback,
        int32_t userId, int32_t callingUid, const std::string &callingBundleName);
    void FilterAbilityInfos(std::vector<AbilityInfo> &abilityInfos);
    void SetProvisionInfoToInnerBundleInfo(const std::string &hapPath, InnerBundleInfo &info);
    bool CheckCanSetEnable(const std::string &bundleName);
    bool IsAppLinking(int32_t flags) const;
    bool CheckAppIndex(const std::string &bundleName, int32_t userId, int32_t appIndex);
    bool CheckCliSandboxAppIndex(const std::string &bundleName, int32_t userId, int32_t appIndex);
    std::string GetCallerName();
    void CallAbilityManager(int32_t resultCode, const Want &want, int32_t userId, const sptr<IRemoteObject> &callBack);
    bool GetPluginBundleInfo(const std::string &bundleName, const int32_t userId,
        std::unordered_map<std::string, PluginBundleInfo> &pluginBundleInfos);
    void AddPreinstalledApplicationInfo(PreInstallBundleInfo &preInstallBundleInfo,
        std::vector<PreinstalledApplicationInfo> &preinstalledApplicationInfos);

    void GetAbilityLabelInfo(std::vector<AbilityInfo> &abilityInfos);
    void GetApplicationLabelInfo(std::vector<AbilityInfo> &abilityInfos);
    bool GetLabelFromCache(const std::string &cacheKey, const std::string &abilityName,
        const std::unordered_map<std::string, std::vector<LauncherAbilityResourceInfo>> &resourceCache,
        std::string &label);
    bool SendQueryBundleInfoEvent(QueryEventInfo &query, int64_t intervalTime, bool reportNow);
    bool GetCallingInfo(int32_t callingUid, std::string &callingBundleName, std::string &callingAppId);
    void RemoveSameAbilityResourceInfo(std::vector<LauncherAbilityResourceInfo> &launcherAbilityResourceInfos);
    bool GetSpecificResourceInfo(const std::string &bundleName, const std::string &moduleName,
        const std::string &abilityName, int32_t appIndex,
        const std::vector<LauncherAbilityResourceInfo> &launcherAbilityResourceInfos,
        LauncherAbilityResourceInfo &resultAbilityResourceInfo);
    ErrCode ImplicitQueryAbilityInfosWithDefault(const Want &want,
        std::vector<LauncherAbilityResourceInfo> &launcherAbilityResourceInfos);
    void SetAtomicServiceRemovable(const ShortcutInfo &shortcutInfo, bool isEnable, int32_t userId);
    bool CheckAcrossUserPermission(const int32_t userId);
    bool VerifyGetBundleStatsPermission(const std::string &bundleName, int32_t userId);

    ErrCode CheckAppDisableForbidden(const std::string &bundleName, int32_t userId, int32_t appIndex, bool isEnabled);

    ErrCode HandleKillProcess(const std::string &bundleName, int32_t userId, int32_t appIndex,
        bool isEnable, bool killProcess);

    ErrCode CheckBatchSetPermission(int32_t userId);

    // Check frequency limit for GetTopNLargestItemsInAppDataDir
    ErrCode CheckGetTopNLargestItemsFrequencyLimit();

    ErrCode CheckCallingUid();
    ErrCode IsAppRunning(const std::string &bundleName, const int32_t userId);
    ErrCode CheckIsDebugAppProvisionType(const std::string& bundleName, bool isAllBundle);
    bool CheckBundleExistInCurrentUser(const std::string &bundleName);
    bool VerifyCleanBundleCacheFilesPermission(const std::string &bundleName, int32_t appIndex, bool &isCheckDebugApp);
    bool VerifyCleanBundleDataFilesPermission(bool &isCheckDebugApp);
    ErrCode CheckCleanBundleCachePermission(const std::string &bundleName, int32_t userId,
        int32_t appIndex);
    ErrCode CheckCleanCacheTargetApp(const std::string &bundleName, int32_t userId, int32_t appIndex,
        const ApplicationInfo &applicationInfo);

    // Frequency limit for GetTopNLargestItemsInAppDataDir
    std::mutex lastSuccessCallTimeMutex_;
    std::chrono::steady_clock::time_point lastSuccessCallTime_ = std::chrono::steady_clock::time_point{};
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_MGR_HOST_IMPL_H
