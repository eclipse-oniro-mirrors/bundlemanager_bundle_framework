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

#include "bundle_mgr_host_impl.h"
#include <atomic>
#include <cinttypes>
#include "ability_manager_client.h"
#include "ability_manager_helper.h"
#include "want.h"
#include "account_helper.h"
#include "app_disable_forbidden/app_disable_forbidden_mgr.h"
#include "app_log_tag_wrapper.h"
#include "app_mgr_client.h"
#include "exception_util.h"
#include "app_mgr_interface.h"
#include "appexecfwk_errors.h"
#include "aot/aot_handler.h"
#include "bms_extension_client.h"
#include "bms_extension_data_mgr.h"
#include "bundle_file_util.h"
#include "bundle_hitrace_chain.h"
#include "bundle_install_checker.h"
#include "bundle_parser.h"
#include "bundle_permission_mgr.h"
#ifdef BUNDLE_FRAMEWORK_BUNDLE_RESOURCE
#include "bundle_resource_manager.h"
#include "bundle_resource_parser.h"
#endif
#include "bundle_service_constants.h"
#include "bundle_util.h"
#include "bundle_resource_helper.h"
#ifdef DISTRIBUTED_BUNDLE_FRAMEWORK
#include "distributed_bms_proxy.h"
#include "distributed_bundle_mgr_client.h"
#endif
#include "hitrace_meter.h"
#include "installd_client.h"
#include "bundle_stats/bundle_stats_cache_mgr.h"
#include "app_data_monitor/app_data_monitor.h"
#include "idle_condition_mgr/idle_condition_mgr.h"
#include "ipc_skeleton.h"
#include "iservice_registry.h"
#include "new_bundle_data_dir_mgr.h"
#include "parameter.h"
#include "parameters.h"
#include "on_demand_install_data_mgr.h"
#include "param_validator.h"
#include "pre_compress_handler.h"
#include "system_ability_helper.h"
#include "inner_bundle_clone_common.h"
#include "dual_mode_helper.h"
#ifdef DEVICE_USAGE_STATISTICS_ENABLED
#include "bundle_active_client.h"
#include "bundle_active_period_stats.h"
#endif
#include "directory_ex.h"
#ifdef BMS_USER_AUTH_FRAMEWORK_ENABLED
#include "migrate_data_user_auth_callback.h"
#endif
#include "system_ability_definition.h"
#include "scope_guard.h"
#ifdef BMS_USER_AUTH_FRAMEWORK_ENABLED
#include "user_auth_client_impl.h"
#endif
#include "xcollie_helper.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
std::atomic<uint32_t> g_tempDirUniqueCounter{0};
constexpr const char* SYSTEM_APP = "system";
constexpr const char* THIRD_PARTY_APP = "third-party";
constexpr const char* APP_LINKING = "applinking";
constexpr const char* EMPTY_ABILITY_NAME = "";
constexpr const char* VALUE_STRING_PREFIX = "$string:";
const std::string FUNCATION_GET_ASSET_GROUPS_INFO = "BundleMgrHostImpl::GetAssetGroupsInfo";
const std::string FUNCTION_GET_NAME_FOR_UID = "BundleMgrHostImpl::GetNameForUid";
const std::string FUNCTION_GET_OVERLAY_MANAGER_PROXY = "BundleMgrHostImpl::GetOverlayManagerProxy";
const std::string FUNCTION_GET_BUNDLE_RESOURCE_PROXY = "BundleMgrHostImpl::GetBundleResourceProxy";
const std::string FUNCTION_VERIFY_SYSTEM_API = "BundleMgrHostImpl::VerifySystemApi";
const std::string FUNCTION_VERIFY_CALLING_PERMISSION = "BundleMgrHostImpl::VerifyCallingPermission";
const std::string FUNCTION_GET_CLONE_BUNDLE_INFO = "BundleMgrHostImpl::GetCloneBundleInfo";
const std::string FUNCTION_GET_CLONE_BUNDLE_INFO_Ext = "BundleMgrHostImpl::GetCloneBundleInfoExt";
const std::string FUNCTION_GET_MAIN_AND_CLONE_BUNDLE_INFO = "BundleMgrHostImpl::GetMainAndCloneBundleInfo";
const std::string FUNCTION_GET_SHARED_BUNDLE_INFO_BY_SELF = "BundleMgrHostImpl::GetSharedBundleInfoBySelf";
const std::string FUNCTION_GET_HAP_MODULE_INFO = "BundleMgrHostImpl::GetHapModuleInfo";
const std::string FUNCTION_BATCH_BUNDLE_INFO = "BundleMgrHostImpl::BatchGetBundleInfo";
const std::string FUNCTION_GET_BUNDLE_INFO = "BundleMgrHostImpl::GetBundleInfo";
const std::string FUNCTION_GET_DUAL_MODE_BUNDLE_INFO = "BundleMgrHostImpl::GetDualModeBundleInfo";
const std::string FUNCTION_GET_ALL_BUNDLE_INFO_INSTANCES = "BundleMgrHostImpl::GetAllBundleInfoInstances";
const std::string FUNCTION_GET_BUNDLE_INFO_V9 = "BundleMgrHostImpl::GetBundleInfoV9";
const std::string FUNCTION_GET_BUNDLE_INFO_FOR_SELF = "BundleMgrHostImpl::GetBundleInfoForSelf";
const std::string FUNCTION_GREAT_OR_EQUAL_API_TARGET_VERSION = "BundleMgrHostImpl::GreatOrEqualTargetAPIVersion";
const std::string FUNCATION_GET_BUNDLE_INFO_FOR_EXCEPTION = "BundleMgrHostImpl::GetBundleInfoForException";
const std::string CLONE_APP_DIR_PREFIX = "+clone-";
const std::u16string ATOMIC_SERVICE_STATUS_CALLBACK_TOKEN = u"ohos.IAtomicServiceStatusCallback";
const std::string PLUS = "+";
const std::string AUTH_TITLE = "      ";
const std::string BUNDLE_NAME = "bundleName";
const std::string LABEL = "label";
const std::string NEW_LINE = "\n";
const std::string RESOURCE_NOT_SUPPORT =
    "warning: dump label failed due to the device not supporting bundle resource!";
const std::string FILE_URI = "file";
const uint8_t JSON_INDENTATION = 4;
const uint64_t BAD_CONTEXT_ID = 0;
const uint64_t VECTOR_SIZE_MAX = 200;
const size_t MAX_QUERY_EVENT_REPORT_ONCE = 100;
const int64_t ONE_DAY =  86400;
const std::string APP_DATA_PREFIX = "/data/app/el1/bundle/public/";
const std::string STORAGE_PREFIX = "/data/storage/el1/bundle/";
const std::string KILL_PROCESS_FAILED_MSG = "kill process fail";
const std::unordered_map<std::string, int32_t> QUERY_FUNC_MAP = {
    {"GetNameForUid", 1},
    {"GetBundleNameForUid", 2},
    {"GetBundleInfoV9", 3},
    {"GetBundleInfo", 4},
    {"GetAppProvisionInfo", 5},
    {"GetDualModeBundleInfo", 6},
    {"GetAllBundleInfoInstances", 7}
};
const std::vector<int32_t> QUERY_EXPECTED_ERR = {
    ERR_OK,
    ERR_BUNDLE_MANAGER_PERMISSION_DENIED,
    ERR_BUNDLE_MANAGER_INVALID_USER_ID,
    ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST,
    ERR_BUNDLE_MANAGER_BUNDLE_DISABLED,
    ERR_BUNDLE_MANAGER_APPLICATION_DISABLED,
    ERR_BUNDLE_MANAGER_INVALID_UID,
    ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED,
};

// QueryExtensionAbilityInfoOptimal receives ExtensionAbilityInfoFlag while the bms-extension stub
// contract uses GetExtensionAbilityInfoFlag; the two enums carry the same semantics on different bits.
uint32_t ConvertToGetExtensionAbilityInfoFlag(uint32_t flag)
{
    uint32_t convertedFlag =
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_DEFAULT);
    if ((flag & GET_EXTENSION_INFO_WITH_PERMISSION) != 0) {
        convertedFlag |= static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_PERMISSION);
    }
    if ((flag & GET_EXTENSION_INFO_WITH_APPLICATION) != 0) {
        convertedFlag |=
            static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_APPLICATION);
    }
    if ((flag & GET_EXTENSION_INFO_WITH_METADATA) != 0) {
        convertedFlag |= static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_METADATA);
    }
    if ((flag & GET_EXTENSION_INFO_WITH_SKILL_URI) != 0) {
        convertedFlag |= static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_SKILL_URI);
    }
    if ((flag & GET_EXTENSION_INFO_WITH_SKILL) != 0) {
        convertedFlag |= static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_WITH_SKILL);
    }
    return convertedFlag;
}
}

std::shared_mutex g_queryEventMutex;
std::unordered_map<int32_t, std::vector<QueryEventInfo>> g_queryEventList;

bool InsertQueryEventInfo(int32_t errCode, const QueryEventInfo& info)
{
    std::vector<QueryEventInfo> infos;
    if (g_queryEventList.find(errCode) == g_queryEventList.end()) {
        g_queryEventList[errCode].push_back(info);
        g_queryEventList[errCode][0].lastReportEventTime = BundleUtil::GetCurrentTime();
        APP_LOGD("init record for -e: %{public}d", errCode);
        return true;
    }
    if (std::find(g_queryEventList[errCode].begin(), g_queryEventList[errCode].end(), info) ==
        g_queryEventList[errCode].end()) {
        g_queryEventList[errCode].push_back(info);
        APP_LOGD("add new record for -e:%{public}d",
            errCode);
        return true;
    }
    return false;
}

bool TransQueryEventInfo(const std::vector<QueryEventInfo> &infos, EventInfo &report)
{
    if (infos.empty()) {
        APP_LOGW("no query info to transform");
        return false;
    }
    report.errCode = infos[0].errCode;
    for (auto queryInfo: infos) {
        report.funcIdList.push_back(queryInfo.funcId);
        report.userIdList.push_back(queryInfo.userId);
        report.uidList.push_back(queryInfo.uid);
        report.appIndexList.push_back(queryInfo.appIndex);
        report.flagList.push_back(queryInfo.flag);
        report.bundleNameList.push_back(queryInfo.bundleName);
        report.callingUidList.push_back(queryInfo.callingUid);
        report.callingBundleNameList.push_back(queryInfo.callingBundleName);
        report.callingAppIdList.push_back(queryInfo.callingAppId);
    }
    return true;
}

void ClearGlobalQueryEventInfo()
{
    std::unique_lock<std::shared_mutex> queryEventMutex(g_queryEventMutex);
    g_queryEventList.clear();
}

void EraseQueryEventInfo(ErrCode error)
{
    g_queryEventList.erase(error);
}

std::vector<QueryEventInfo> GetQueryEventInfo(ErrCode error)
{
    std::vector<QueryEventInfo> infos;
    if (g_queryEventList.find(error) != g_queryEventList.end()) {
        return g_queryEventList[error];
    }
    return infos;
}

QueryEventInfo PrepareQueryEvent(ErrCode errCode, const std::string &bundleName, const std::string &func,
    int32_t uid, int32_t userId, int32_t appIndex, int32_t flags)
{
    QueryEventInfo info;
    info.errCode = errCode;
    info.funcId = QUERY_FUNC_MAP.at(func);
    info.uid = uid;
    info.userId = userId;
    info.appIndex = appIndex;
    info.flag = flags;
    info.bundleName = bundleName;
    return info;
}

bool BundleMgrHostImpl::GetApplicationInfo(
    const std::string &appName, const ApplicationFlag flag, const int userId, ApplicationInfo &appInfo)
{
    return GetApplicationInfo(appName, static_cast<int32_t>(flag), userId, appInfo);
}

bool BundleMgrHostImpl::GetApplicationInfo(
    const std::string &appName, int32_t flags, int32_t userId, ApplicationInfo &appInfo)
{
    LOG_D(BMS_TAG_QUERY, "GetApplicationInfo bundleName:%{public}s flags:%{public}d userId:%{public}d",
        appName.c_str(), flags, userId);
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        LOG_D(BMS_TAG_QUERY, "non-system app calling system api");
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(appName)) {
        APP_LOGE_NOFUNC("GetApplicationInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetApplicationInfo(appName, flags, userId, appInfo);
}

ErrCode BundleMgrHostImpl::GetApplicationInfoV9(
    const std::string &appName, int32_t flags, int32_t userId, ApplicationInfo &appInfo)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "GetApplicationInfoV9 bundleName:%{public}s flags:%{public}d userId:%{public}d",
        appName.c_str(), flags, userId);
    HITRACE_METER_NAME(HITRACE_TAG_APP, __PRETTY_FUNCTION__);
    if (!BundlePermissionMgr::IsSystemApp()) {
        LOG_E(BMS_TAG_QUERY, "non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(appName)) {
        APP_LOGE_NOFUNC("GetApplicationInfoV9 permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("GetApplicationInfoV9 permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetApplicationInfoV9(appName, flags, userId, appInfo);
}

bool BundleMgrHostImpl::GetApplicationInfos(
    const ApplicationFlag flag, const int userId, std::vector<ApplicationInfo> &appInfos)
{
    return GetApplicationInfos(static_cast<int32_t>(flag), userId, appInfos);
}

bool BundleMgrHostImpl::GetApplicationInfos(
    int32_t flags, int32_t userId, std::vector<ApplicationInfo> &appInfos)
{
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        LOG_D(BMS_TAG_QUERY, "non-system app calling system api");
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetApplicationInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    if (BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("GetApplicationInfos cross user denied, userId:%{public}d", userId);
        return false;
    }
    if (!BundlePermissionMgr::IsNativeTokenType() &&
        (BundlePermissionMgr::GetHapApiVersion() >= ServiceConstants::API_VERSION_NINE)) {
        LOG_D(BMS_TAG_QUERY,
            "GetApplicationInfos return empty, not support target level greater than or equal to api9");
        return true;
    }
    APP_LOGI_NOFUNC("GetApplicationInfos -p:%{public}d, -f:%{public}d, -u:%{public}d",
        IPCSkeleton::GetCallingPid(), flags, userId);
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetApplicationInfos(flags, userId, appInfos);
}

ErrCode BundleMgrHostImpl::GetApplicationInfosV9(
    int32_t flags, int32_t userId, std::vector<ApplicationInfo> &appInfos)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        LOG_E(BMS_TAG_QUERY, "non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST)) {
        APP_LOGE_NOFUNC("GetApplicationInfosV9 permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("GetApplicationInfosV9 permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    APP_LOGI_NOFUNC("GetApplicationInfosV9 -p:%{public}d, -f:%{public}d, -u:%{public}d",
        IPCSkeleton::GetCallingPid(), flags, userId);
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        BundlePermissionMgr::AddPermissionUsedRecord(Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST, 0, 1);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto ret = dataMgr->GetApplicationInfosV9(flags, userId, appInfos);
    if (ret == ERR_OK) {
        BundlePermissionMgr::AddPermissionUsedRecord(Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST, 1, 0);
    } else {
        BundlePermissionMgr::AddPermissionUsedRecord(Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST, 0, 1);
    }
    return ret;
}

bool BundleMgrHostImpl::GetBundleInfo(
    const std::string &bundleName, const BundleFlag flag, BundleInfo &bundleInfo, int32_t userId)
{
    return GetBundleInfo(bundleName, static_cast<int32_t>(flag), bundleInfo, userId);
}

bool BundleMgrHostImpl::GetBundleInfo(
    const std::string &bundleName, int32_t flags, BundleInfo &bundleInfo, int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY,
        "start GetBundleInfo, bundleName : %{public}s, flags : %{public}d, userId : %{public}d",
        bundleName.c_str(), flags, userId);
    HITRACE_METER_NAME(HITRACE_TAG_APP, __PRETTY_FUNCTION__);
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCTION_GET_BUNDLE_INFO);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    // API9 need to be system app
    int64_t intervalTime = ONE_DAY;
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        LOG_D(BMS_TAG_QUERY, "non-system app calling system api");
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetBundleInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    LOG_D(BMS_TAG_QUERY, "verify permission success, begin to GetBundleInfo");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        QueryEventInfo info = PrepareQueryEvent(ERR_BUNDLE_MANAGER_INTERNAL_ERROR, bundleName,
            "GetBundleInfo", -1, userId, 0, flags);
        SendQueryBundleInfoEvent(info, intervalTime, true);
        return false;
    }
    bool res = dataMgr->GetBundleInfo(bundleName, flags, bundleInfo, userId);
    if (!res) {
        auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
        return bmsExtensionClient->GetBundleInfo(bundleName, flags, bundleInfo, userId) == ERR_OK;
    }
    return res;
}

ErrCode BundleMgrHostImpl::GetBaseSharedBundleInfos(const std::string &bundleName,
    std::vector<BaseSharedBundleInfo> &baseSharedBundleInfos, GetDependentBundleInfoFlag flag)
{
    APP_LOGD("start GetBaseSharedBundleInfos, bundleName : %{public}s", bundleName.c_str());
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetBaseSharedBundleInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetBaseSharedBundleInfos(bundleName, baseSharedBundleInfos, flag);
}

ErrCode BundleMgrHostImpl::GetBundleInfoV9(
    const std::string &bundleName, int32_t flags, BundleInfo &bundleInfo, int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "GetBundleInfoV9, bundleName:%{public}s, flags:%{public}d, userId:%{public}d",
        bundleName.c_str(), flags, userId);
    HITRACE_METER_NAME(HITRACE_TAG_APP, __PRETTY_FUNCTION__);
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCTION_GET_BUNDLE_INFO_V9);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    bool permissionVerify = [bundleName]() {
        if (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
            return true;
        }
        if (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO) &&
            BundlePermissionMgr::IsSystemApp()) {
            return true;
        }
        if (BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
            return true;
        }
        return false;
    }();
    if (!permissionVerify) {
        APP_LOGE_NOFUNC("GetBundleInfoV9 permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    LOG_D(BMS_TAG_QUERY, "verify permission success, begin to GetBundleInfoV9");
    int64_t intervalTime = ONE_DAY;
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        QueryEventInfo info = PrepareQueryEvent(ERR_BUNDLE_MANAGER_INTERNAL_ERROR, bundleName,
            "GetBundleInfoV9", -1, userId, 0, flags);
        SendQueryBundleInfoEvent(info, intervalTime, true);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto res = dataMgr->GetBundleInfoV9(bundleName, flags, bundleInfo, userId);
    if (res != ERR_OK) {
        auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
        if (bmsExtensionClient->GetBundleInfo(bundleName, flags, bundleInfo, userId, true) == ERR_OK) {
            return ERR_OK;
        }
        QueryEventInfo info = PrepareQueryEvent(res, bundleName, "GetBundleInfoV9", -1, userId, 0, flags);
        SendQueryBundleInfoEvent(info, intervalTime, false);
    }
    return res;
}

ErrCode BundleMgrHostImpl::GetBundleInfoForException(const std::string &bundleName, int32_t userId, uint32_t catchSoNum,
    uint64_t catchSoMaxSize, BundleInfoForException &bundleInfoForException)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "GetBundleInfoForException, bundleName:%{public}s, userId:%{public}d",
        bundleName.c_str(), userId);
    HITRACE_METER_NAME(HITRACE_TAG_APP, __PRETTY_FUNCTION__);
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCATION_GET_BUNDLE_INFO_FOR_EXCEPTION);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    bool permissionVerify = [bundleName]() {
        if (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
            return true;
        }
        if (BundlePermissionMgr::IsNativeTokenType()) {
            return true;
        }
        return false;
    }();
    if (!permissionVerify) {
        APP_LOGE_NOFUNC("GetBundleInfoForException permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    LOG_D(BMS_TAG_QUERY, "verify permission success, begin to GetBundleInfoForException");
    int64_t intervalTime = ONE_DAY;
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    InnerBundleInfo innerBundleInfo;
    bool isSuccess = dataMgr->FetchInnerBundleInfo(bundleName, innerBundleInfo);
    if (!isSuccess) {
        APP_LOGE("get innerBundleInfo fail");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    bundleInfoForException.allowedAcls = innerBundleInfo.GetAllowedAcls();
    bundleInfoForException.abilityNames = innerBundleInfo.GetAbilityNames();

    // Add ExtensionAbilityInfo names to abilityNames
    const auto &innerExtensionInfos = innerBundleInfo.GetInnerExtensionInfos();
    for (const auto &[key, innerExtensionInfo] : innerExtensionInfos) {
        bundleInfoForException.abilityNames.push_back(innerExtensionInfo.name);
    }

    // get hapHashValueAndDevelopCerts
    bundleInfoForException.hapHashValueAndDevelopCerts = innerBundleInfo.GetModuleHapHash();
    for (size_t i = 0; i < bundleInfoForException.hapHashValueAndDevelopCerts.size(); i++) {
        std::string hapPath = bundleInfoForException.hapHashValueAndDevelopCerts[i].path;
        // set developercert
        Security::Verify::HapVerifyResult hapVerifyResult;
        BundleVerifyMgr::HapVerify(hapPath, hapVerifyResult);
        Security::Verify::ProvisionInfo provision =  hapVerifyResult.GetProvisionInfo();
        APP_LOGD("developerCert:%{private}s", provision.developerCert.c_str());
        bundleInfoForException.hapHashValueAndDevelopCerts[i].developCert = provision.developerCert;
    }
    
    // get so hash
    std::string nativeLibraryPath = innerBundleInfo.GetNativeLibraryPath();
    if (!nativeLibraryPath.empty()) {
        std::string soPath = std::string(ServiceConstants::SO_PATH_PREFIX) + bundleName +
                ServiceConstants::PATH_SEPARATOR + nativeLibraryPath;
        if (DualModeHelper::IsDualModeDevice()) {
            std::string effectiveName = innerBundleInfo.IsDualModeCloneApp()
                ? DualModeHelper::GetDualModeBundleName(bundleName) : bundleName;
            soPath = std::string(ServiceConstants::SO_PATH_PREFIX) + effectiveName +
                ServiceConstants::PATH_SEPARATOR + nativeLibraryPath;
        }
        std::vector<std::string> soName;
        std::vector<std::string> soHash;
        InstalldClient::GetInstance()->HashSoFile(soPath, catchSoNum, catchSoMaxSize, soName, soHash);
        for (size_t i = 0; i < soName.size(); i++) {
            bundleInfoForException.soHash.try_emplace(soName[i], soHash[i]);
        }
    }

    return ERR_OK;
}

ErrCode BundleMgrHostImpl::BatchGetBundleInfo(const std::vector<std::string> &bundleNames, int32_t flags,
    std::vector<BundleInfo> &bundleInfos, int32_t userId)
{
    APP_LOGI("start BatchGetBundleInfo, bundleName : %{public}s, flags : %{public}d, userId : %{public}d",
        BundleUtil::ToString(bundleNames).c_str(), flags, userId);
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCTION_BATCH_BUNDLE_INFO);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED})) {
        APP_LOGE_NOFUNC("BatchGetBundleInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    APP_LOGD("verify permission success, begin to BatchGetBundleInfo");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    dataMgr->BatchGetBundleInfo(bundleNames, flags, bundleInfos, userId);
    if (bundleInfos.size() == bundleNames.size()) {
        return ERR_OK;
    }
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    bmsExtensionClient->BatchGetBundleInfo(bundleNames, flags, bundleInfos, userId, true);

    return bundleInfos.empty() ? ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST : ERR_OK;
}

ErrCode BundleMgrHostImpl::GetBundleInfoForSelf(int32_t flags, BundleInfo &bundleInfo)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCTION_GET_BUNDLE_INFO_FOR_SELF);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetBundleInfoForSelf(flags, bundleInfo);
}

ErrCode BundleMgrHostImpl::GetDependentBundleInfo(const std::string &sharedBundleName,
    BundleInfo &sharedBundleInfo, GetDependentBundleInfoFlag flag)
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    int32_t bundleInfoFlags = static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE) |
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION);
    switch (flag) {
        case GetDependentBundleInfoFlag::GET_APP_CROSS_HSP_BUNDLE_INFO: {
            if (!VerifyDependency(sharedBundleName)) {
                APP_LOGE("failed");
                return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
            }
            return dataMgr->GetSharedBundleInfo(sharedBundleName, bundleInfoFlags, sharedBundleInfo);
        }
        case GetDependentBundleInfoFlag::GET_APP_SERVICE_HSP_BUNDLE_INFO: {
            // no need to check permission for app service hsp
            return dataMgr->GetAppServiceHspBundleInfo(sharedBundleName, sharedBundleInfo);
        }
        case GetDependentBundleInfoFlag::GET_ALL_DEPENDENT_BUNDLE_INFO: {
            if (dataMgr->GetAppServiceHspBundleInfo(sharedBundleName, sharedBundleInfo) == ERR_OK) {
                return ERR_OK;
            }
            if (!VerifyDependency(sharedBundleName)) {
                APP_LOGE("failed");
                return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
            }
            return dataMgr->GetSharedBundleInfo(sharedBundleName, bundleInfoFlags, sharedBundleInfo);
        }
        default:
            return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }
}

ErrCode BundleMgrHostImpl::GetBundlePackInfo(
    const std::string &bundleName, const BundlePackFlag flag, BundlePackInfo &bundlePackInfo, int32_t userId)
{
    return GetBundlePackInfo(bundleName, static_cast<int32_t>(flag), bundlePackInfo, userId);
}

ErrCode BundleMgrHostImpl::GetBundlePackInfo(
    const std::string &bundleName, int32_t flags, BundlePackInfo &bundlePackInfo, int32_t userId)
{
    // check permission
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE("GetBundlePackInfo failed due to lack of permission");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    return dataMgr->GetBundlePackInfo(bundleName, flags, bundlePackInfo, userId);
}

bool BundleMgrHostImpl::GetBundleUserInfo(
    const std::string &bundleName, int32_t userId, InnerBundleUserInfo &innerBundleUserInfo)
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetInnerBundleUserInfoByUserId(bundleName, userId, innerBundleUserInfo);
}

bool BundleMgrHostImpl::GetBundleUserInfos(
    const std::string &bundleName, std::vector<InnerBundleUserInfo> &innerBundleUserInfos)
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetInnerBundleUserInfos(bundleName, innerBundleUserInfos);
}

bool BundleMgrHostImpl::GetBundleInfos(const BundleFlag flag, std::vector<BundleInfo> &bundleInfos, int32_t userId)
{
    return GetBundleInfos(static_cast<int32_t>(flag), bundleInfos, userId);
}

bool BundleMgrHostImpl::GetBundleInfos(int32_t flags, std::vector<BundleInfo> &bundleInfos, int32_t userId)
{
    LOG_D(BMS_TAG_QUERY, "GetBundleInfos begin");
    // API9 need to be system app
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        LOG_D(BMS_TAG_QUERY, "non-system app calling system api");
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetBundleInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    if (BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("GetBundleInfos cross user denied, userId:%{public}d", userId);
        return false;
    }
    APP_LOGI_NOFUNC("GetBundleInfos -p:%{public}d, -f:%{public}d, -u:%{public}d",
        IPCSkeleton::GetCallingPid(), flags, userId);
    if (!BundlePermissionMgr::IsNativeTokenType() &&
        (BundlePermissionMgr::GetHapApiVersion() >= ServiceConstants::API_VERSION_NINE)) {
        LOG_D(BMS_TAG_QUERY,
            "GetBundleInfos return empty, not support target level greater than or equal to api9");
        return true;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return false;
    }
    dataMgr->GetBundleInfos(flags, bundleInfos, userId);
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    bmsExtensionClient->GetBundleInfos(flags, bundleInfos, userId);
    APP_LOGI_NOFUNC("GetBundleInfos size:%{public}zu", bundleInfos.size());
    return !bundleInfos.empty();
}

ErrCode BundleMgrHostImpl::GetBundleInfosV9(int32_t flags, std::vector<BundleInfo> &bundleInfos, int32_t userId)
{
    LOG_D(BMS_TAG_QUERY, "GetBundleInfosV9 begin");
    if (!BundlePermissionMgr::IsSystemApp()) {
        LOG_E(BMS_TAG_QUERY, "non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST)) {
        APP_LOGE_NOFUNC("GetBundleInfosV9 permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("GetBundleInfosV9 permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    APP_LOGI_NOFUNC("GetBundleInfosV9 -p:%{public}d, -f:%{public}d, -u:%{public}d",
        IPCSkeleton::GetCallingPid(), flags, userId);
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        BundlePermissionMgr::AddPermissionUsedRecord(Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST, 0, 1);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto res = dataMgr->GetBundleInfosV9(flags, bundleInfos, userId);
    // menu profile is currently not supported in BrokerService
    bool getMenu = ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_MENU))
        == static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_MENU));
    bool getCloud = (static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_CLOUD_KIT))
        == static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_CLOUD_KIT);
    if (!getMenu && !getCloud) {
        auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
        if (bmsExtensionClient->GetBundleInfos(flags, bundleInfos, userId, true) == ERR_OK) {
            LOG_D(BMS_TAG_QUERY, "query bundle infos from bms extension successfully");
            BundlePermissionMgr::AddPermissionUsedRecord(Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST, 1, 0);
            APP_LOGI_NOFUNC("GetBundleInfosV9 size:%{public}zu", bundleInfos.size());
            return ERR_OK;
        }
    }
    if (res == ERR_OK) {
        BundlePermissionMgr::AddPermissionUsedRecord(Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST, 1, 0);
    } else {
        BundlePermissionMgr::AddPermissionUsedRecord(Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST, 0, 1);
    }
    APP_LOGI_NOFUNC("GetBundleInfosV9 size:%{public}zu", bundleInfos.size());
    return res;
}

ErrCode BundleMgrHostImpl::GetInstalledBundleList(uint32_t flags, int32_t userId, std::vector<BundleInfo> &bundleInfos)
{
    LOG_D(BMS_TAG_QUERY, "GetInstalledBundleList begin");
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(
        Constants::PERMISSION_ENTERPRISE_GET_INSTALLED_BUNDLE_LIST)) {
        APP_LOGE_NOFUNC("GetInstalledBundleList permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    APP_LOGI_NOFUNC("GetInstalledBundleList -p:%{public}d, -f:%{public}d, -u:%{public}d",
        IPCSkeleton::GetCallingPid(), flags, userId);
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        BundlePermissionMgr::AddPermissionUsedRecord(Constants::PERMISSION_ENTERPRISE_GET_INSTALLED_BUNDLE_LIST, 0, 1);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto res = dataMgr->GetBundleInfosV9(flags, bundleInfos, userId);
    if (res == ERR_OK) {
        BundlePermissionMgr::AddPermissionUsedRecord(Constants::PERMISSION_ENTERPRISE_GET_INSTALLED_BUNDLE_LIST, 1, 0);
    } else {
        BundlePermissionMgr::AddPermissionUsedRecord(Constants::PERMISSION_ENTERPRISE_GET_INSTALLED_BUNDLE_LIST, 0, 1);
    }
    APP_LOGI_NOFUNC("GetInstalledBundleList size:%{public}zu", bundleInfos.size());
    return res;
}

bool BundleMgrHostImpl::GetBundleNameForUid(const int uid, std::string &bundleName)
{
    APP_LOGD("start GetBundleNameForUid, uid : %{public}d", uid);
    int64_t intervalTime = ONE_DAY;
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        APP_LOGD("non-system permission deny");
        return false;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO})) {
        APP_LOGE_NOFUNC("GetBundleNameForUid permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        QueryEventInfo info = PrepareQueryEvent(ERR_BUNDLE_MANAGER_INTERNAL_ERROR, "None",
            "GetBundleNameForUid", uid, -1, 0, -1);
        SendQueryBundleInfoEvent(info, intervalTime, true);
        return false;
    }
    bool res = dataMgr->GetBundleNameForUid(uid, bundleName);
    if (!res) {
        APP_LOGD("GetBundleNameForUid failed, -u: %{public}d", uid);
        QueryEventInfo info = PrepareQueryEvent(ERR_BUNDLE_MANAGER_INVALID_UID, "None",
            "GetBundleNameForUid", uid, -1, 0, -1);
        SendQueryBundleInfoEvent(info, intervalTime, false);
    }
    return res;
}

ErrCode BundleMgrHostImpl::StartAppDetailAbility()
{
    APP_LOGD("StartAppDetailAbility begin");
    int32_t uid = IPCSkeleton::GetCallingUid();
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("StartAppDetailAbility failed, DataMgr is nullptr");
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    std::string bundleName;
    if (!dataMgr->GetBundleNameForUid(uid, bundleName)) {
        APP_LOGE("StartAppDetailAbility failed, invalid uid: %{public}d", uid);
        return ERR_APPEXECFWK_INVALID_UID;
    }
    bool needAppDetail = false;
    if (!dataMgr->GetNeedAppDetail(bundleName, needAppDetail)) {
        APP_LOGE("StartAppDetailAbility failed, bundle not exist: %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    if (!needAppDetail) {
        APP_LOGE("StartAppDetailAbility permission denied, not a no-icon app: %{public}s", bundleName.c_str());
        return ERR_APPEXECFWK_PERMISSION_DENIED;
    }
    OHOS::AAFwk::Want want;
    want.SetAction("action.settings.app.info");
    want.SetParam("settingsParamBundleName", bundleName);
    ErrCode err = OHOS::AAFwk::AbilityManagerClient::GetInstance()->StartAbility(want);
    if (err != ERR_OK) {
        APP_LOGE("StartAppDetailAbility StartAbility failed, bundle: %{public}s, err: %{public}d",
            bundleName.c_str(), err);
    }
    return err;
}

bool BundleMgrHostImpl::GetBundlesForUid(const int uid, std::vector<std::string> &bundleNames)
{
    APP_LOGD("start GetBundlesForUid, uid : %{public}d", uid);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return false;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO})) {
        APP_LOGE_NOFUNC("GetBundlesForUid permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetBundlesForUid(uid, bundleNames);
}

ErrCode BundleMgrHostImpl::GetNameForUid(const int uid, std::string &name)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("start GetNameForUid, uid : %{public}d", uid);
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCTION_GET_NAME_FOR_UID);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    bool permissionVerify = []() {
        if (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
            return true;
        }
        if (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO) &&
            (BundlePermissionMgr::IsSystemApp() ||
            BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE))) {
            return true;
        }
        return false;
    }();
    if (!permissionVerify) {
        APP_LOGE_NOFUNC("GetNameForUid permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    int64_t intervalTime = ONE_DAY;
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        QueryEventInfo info = PrepareQueryEvent(ERR_BUNDLE_MANAGER_INTERNAL_ERROR, "None",
            "GetNameForUid", uid, -1, 0, -1);
        SendQueryBundleInfoEvent(info, intervalTime, true);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto ret = dataMgr->GetNameForUid(uid, name);
    if (ret != ERR_OK) {
        auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
        ret = bmsExtensionClient->GetBundleNameByUid(uid, name);
        if (ret != ERR_OK) {
            QueryEventInfo info = PrepareQueryEvent(ret, "None",
                "GetNameForUid", uid, -1, 0, -1);
            SendQueryBundleInfoEvent(info, intervalTime, false);
            return ERR_BUNDLE_MANAGER_INVALID_UID;
        }
    }
    if (ret != ERR_OK) {
        LOG_NOFUNC_W(BMS_TAG_COMMON, "uid(%{public}d) invalid", uid);
        QueryEventInfo info = PrepareQueryEvent(ret, "None",
            "GetNameForUid", uid, -1, 0, -1);
        SendQueryBundleInfoEvent(info, intervalTime, false);
    }
    return ret;
}

ErrCode BundleMgrHostImpl::GetNameAndIndexForUid(const int uid, std::string &bundleName, int32_t &appIndex)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("start GetNameAndIndexForUid, uid : %{public}d", uid);
    bool permissionVerify = []() {
        if (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
            return true;
        }
        if (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO) &&
            BundlePermissionMgr::IsSystemApp()) {
            return true;
        }
        return false;
    }();
    if (!permissionVerify) {
        APP_LOGE_NOFUNC("GetNameAndIndexForUid permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto ret = dataMgr->GetBundleNameAndIndexForUid(uid, bundleName, appIndex);
    if (ret != ERR_OK) {
        auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
        ret = bmsExtensionClient->GetBundleNameByUid(uid, bundleName);
        if (ret != ERR_OK) {
            APP_LOGD("GetBundleNameByUidExt failed, uid : %{public}d", uid);
            return ERR_BUNDLE_MANAGER_INVALID_UID;
        }
    }
    return ret;
}

ErrCode BundleMgrHostImpl::GetAppIdentifierAndAppIndex(const uint32_t accessTokenId,
    std::string &appIdentifier, int32_t &appIndex)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("start GetAppIdentifierAndAppIndex, accessTokenId : %{public}d", accessTokenId);
    bool permissionVerify = []() {
        if (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
            return true;
        }
        if (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO) &&
            BundlePermissionMgr::IsSystemApp()) {
            return true;
        }
        return false;
    }();
    if (!permissionVerify) {
        APP_LOGE_NOFUNC("GetAppIdentifierAndAppIndex permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->GetAppIdentifierAndAppIndex(accessTokenId, appIdentifier, appIndex);
}

ErrCode BundleMgrHostImpl::GetSimpleAppInfoForUid(
    const std::vector<std::int32_t> &uids, std::vector<SimpleAppInfo> &simpleAppInfo)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("start GetSimpleAppInfoForUid");
    bool permissionVerify = []() {
        if (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
            return true;
        }
        if (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO) &&
            BundlePermissionMgr::IsSystemApp()) {
            return true;
        }
        return false;
    }();
    if (!permissionVerify) {
        APP_LOGE_NOFUNC("GetSimpleAppInfoForUid permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    SimpleAppInfo info;
    for (size_t i = 0; i < uids.size(); i++) {
        auto ret = dataMgr->GetBundleNameAndIndexForUid(uids[i], info.bundleName, info.appIndex);
        if (ret != ERR_OK) {
            APP_LOGW("get name and index for uid failed, uid : %{public}d ret : %{public}d", uids[i], ret);
            info.bundleName = "";
            info.appIndex = -1;
        }
        info.uid = uids[i];
        info.ret = ret;
        simpleAppInfo.emplace_back(info);
    }
    return ERR_OK;
}

bool BundleMgrHostImpl::GetBundleGids(const std::string &bundleName, std::vector<int> &gids)
{
    APP_LOGD("start GetBundleGids, bundleName : %{public}s", bundleName.c_str());
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE("verify token type failed");
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetBundleGids(bundleName, gids);
}

bool BundleMgrHostImpl::GetBundleGidsByUid(const std::string &bundleName, const int &uid, std::vector<int> &gids)
{
    APP_LOGD("start GetBundleGidsByUid, bundleName : %{public}s, uid : %{public}d", bundleName.c_str(), uid);
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE("verify token type failed");
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetBundleGidsByUid(bundleName, uid, gids);
}

bool BundleMgrHostImpl::CheckIsSystemAppByUid(const int uid)
{
    APP_LOGD("start CheckIsSystemAppByUid, uid : %{public}d", uid);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return false;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("CheckIsSystemAppByUid permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->CheckIsSystemAppByUid(uid);
}

bool BundleMgrHostImpl::GetBundleInfosByMetaData(const std::string &metaData, std::vector<BundleInfo> &bundleInfos)
{
    APP_LOGD("start GetBundleInfosByMetaData, metaData : %{public}s", metaData.c_str());
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetBundleInfosByMetaData permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetBundleInfosByMetaData(metaData, bundleInfos);
}

bool BundleMgrHostImpl::QueryAbilityInfo(const Want &want, AbilityInfo &abilityInfo)
{
    return QueryAbilityInfo(want, GET_ABILITY_INFO_WITH_APPLICATION, Constants::UNSPECIFIED_USERID, abilityInfo);
}

bool BundleMgrHostImpl::QueryAbilityInfo(const Want &want, int32_t flags, int32_t userId,
    AbilityInfo &abilityInfo, const sptr<IRemoteObject> &callBack)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        LOG_E(BMS_TAG_QUERY, "check is system app failed");
        return false;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO})) {
        APP_LOGE_NOFUNC("QueryAbilityInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
    auto connectAbilityMgr = GetConnectAbilityMgrFromService(userId);
    if (connectAbilityMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "connectAbilityMgr is nullptr");
        // The caller collects the result through callBack, so a request rejected here must still notify it.
        CallAbilityManager(ERR_APPEXECFWK_USER_NOT_EXIST, want, userId, callBack);
        return false;
    }
    return connectAbilityMgr->QueryAbilityInfo(want, flags, userId, abilityInfo, callBack);
#else
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return false;
    }
    if (dataMgr->IsObtainAbilityInfo(want, userId, abilityInfo)) {
        CallAbilityManager(ERR_OK, want, userId, callBack);
        return true;
    }
    CallAbilityManager(ERR_APPEXECFWK_FREE_INSTALL_NOT_SUPPORT, want, userId, callBack);
    return false;
#endif
}

void BundleMgrHostImpl::CallAbilityManager(
    int32_t resultCode, const Want &want, int32_t userId, const sptr<IRemoteObject> &callBack)
{
    if (callBack == nullptr) {
        APP_LOGI("callBack is nullptr");
        return;
    }
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    if (!data.WriteInterfaceToken(ATOMIC_SERVICE_STATUS_CALLBACK_TOKEN)) {
        APP_LOGE("Write interface token failed");
        return;
    }
    if (!data.WriteInt32(resultCode)) {
        APP_LOGE("Write result code failed");
        return;
    }
    if (!data.WriteParcelable(&want)) {
        APP_LOGE("Write want failed");
        return;
    }
    if (!data.WriteInt32(userId)) {
        APP_LOGE("Write userId failed");
        return;
    }

    if (callBack->SendRequest(ERR_OK, data, reply, option) != ERR_OK) {
        APP_LOGE("SendRequest failed");
    }
}

#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
bool BundleMgrHostImpl::SilentInstall(const Want &want, int32_t userId, const sptr<IRemoteObject> &callBack)
{
    APP_LOGD("SilentInstall in");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is null");
        return false;
    }
    std::string callingBundleName;
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    ErrCode ret = dataMgr->GetNameForUid(callingUid, callingBundleName);
    if (ret != ERR_OK) {
        APP_LOGE("get bundleName failed %{public}d %{public}d", ret, callingUid);
        return false;
    }
    ElementName element = want.GetElement();
    std::string packageName = element.GetBundleName();
    if (packageName != callingBundleName) {
        APP_LOGE("callingBundleName vaild fail %{public}s %{public}s",
            packageName.c_str(), callingBundleName.c_str());
        return false;
    }
    auto connectMgr = GetConnectAbilityMgrFromService(userId);
    if (connectMgr == nullptr) {
        APP_LOGE("connectMgr is nullptr");
        return false;
    }
    return connectMgr->SilentInstall(want, userId, callBack);
}

void BundleMgrHostImpl::UpgradeAtomicService(const Want &want, int32_t userId)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("check is system app failed");
        return;
    }

    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("UpgradeAtomicService permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return;
    }
    auto connectAbilityMgr = GetConnectAbilityMgrFromService(userId);
    if (connectAbilityMgr == nullptr) {
        APP_LOGE("connectAbilityMgr is nullptr");
        return;
    }
    connectAbilityMgr->UpgradeAtomicService(want, userId);
}

bool BundleMgrHostImpl::CheckAbilityEnableInstall(
    const Want &want, int32_t missionId, int32_t userId, const sptr<IRemoteObject> &callback)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("check is system app failed");
        return false;
    }

    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("CheckAbilityEnableInstall permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto elementName = want.GetElement();
    if (elementName.GetDeviceID().empty() || elementName.GetBundleName().empty() ||
        elementName.GetAbilityName().empty()) {
        APP_LOGE("check ability install parameter is invalid");
        return false;
    }
    auto bundleDistributedManager = DelayedSingleton<BundleMgrService>::GetInstance()->GetBundleDistributedManager();
    if (bundleDistributedManager == nullptr) {
        APP_LOGE("bundleDistributedManager failed");
        return false;
    }
    return bundleDistributedManager->CheckAbilityEnableInstall(want, missionId, userId, callback);
}

bool BundleMgrHostImpl::ProcessPreload(const Want &want)
{
    if (!BundlePermissionMgr::VerifyPreload(want)) {
        APP_LOGE("ProcessPreload verify failed");
        return false;
    }
    APP_LOGD("begin to process preload");
    int32_t userId = want.GetIntParam("uid", 0) / Constants::BASE_USER_RANGE;
    auto connectAbilityMgr = GetConnectAbilityMgrFromService(userId);
    if (connectAbilityMgr == nullptr) {
        APP_LOGE("connectAbilityMgr is nullptr");
        return false;
    }
    return connectAbilityMgr->ProcessPreload(want);
}
#endif

bool BundleMgrHostImpl::QueryAbilityInfo(const Want &want, int32_t flags, int32_t userId, AbilityInfo &abilityInfo)
{
    LOG_D(BMS_TAG_QUERY, "start QueryAbilityInfo, flags : %{public}d, userId : %{public}d", flags, userId);
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        LOG_D(BMS_TAG_QUERY, "non-system app calling system api");
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(want.GetElement().GetBundleName())) {
        APP_LOGE_NOFUNC("QueryAbilityInfoByWant permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    APP_LOGD("verify permission success, begin to QueryAbilityInfo");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return false;
    }
    bool res = dataMgr->QueryAbilityInfo(want, flags, userId, abilityInfo);
    if (!res) {
        if (!IsAppLinking(flags)) {
            auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
            return (bmsExtensionClient->QueryAbilityInfo(want, flags, userId, abilityInfo) == ERR_OK);
        }
    }
    return res;
}

bool BundleMgrHostImpl::QueryAbilityInfos(const Want &want, std::vector<AbilityInfo> &abilityInfos)
{
    return QueryAbilityInfos(
        want, GET_ABILITY_INFO_WITH_APPLICATION, Constants::UNSPECIFIED_USERID, abilityInfos);
}

bool BundleMgrHostImpl::QueryAbilityInfos(
    const Want &want, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "start QueryAbilityInfos, flags : %{public}d, userId : %{public}d", flags, userId);
    HITRACE_METER_NAME(HITRACE_TAG_APP, __PRETTY_FUNCTION__);
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        LOG_D(BMS_TAG_QUERY, "non-system app calling system api");
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(want.GetElement().GetBundleName())) {
        APP_LOGE_NOFUNC("QueryAbilityInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return false;
    }
    dataMgr->QueryAbilityInfos(want, flags, userId, abilityInfos);
    if (!IsAppLinking(flags)) {
        auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
        bmsExtensionClient->QueryAbilityInfos(want, flags, userId, abilityInfos);
    }
    return !abilityInfos.empty();
}

ErrCode BundleMgrHostImpl::QueryAbilityInfosV9(
    const Want &want, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "start QueryAbilityInfosV9, flags : %{public}d, userId : %{public}d", flags, userId);
    HITRACE_METER_NAME(HITRACE_TAG_APP, __PRETTY_FUNCTION__);
    if (!BundlePermissionMgr::IsSystemApp()) {
        LOG_E(BMS_TAG_QUERY, "non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(want.GetElement().GetBundleName())) {
        APP_LOGE_NOFUNC("QueryAbilityInfosV9 permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("QueryAbilityInfosV9 permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto res = dataMgr->QueryAbilityInfosV9(want, flags, userId, abilityInfos);
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    if (!IsAppLinking(flags) &&
        bmsExtensionClient->QueryAbilityInfos(want, flags, userId, abilityInfos, true) == ERR_OK) {
        LOG_D(BMS_TAG_QUERY, "query ability infos from bms extension successfully");
        return ERR_OK;
    }
    return res;
}

ErrCode BundleMgrHostImpl::GetAbilityInfos(
    const std::string &uri, uint32_t flags, std::vector<AbilityInfo> &abilityInfos)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "start GetAbilityInfos, uri : %{public}s, flags : %{public}d",
        uri.c_str(), flags);
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_ABILITY_INFO)) {
        APP_LOGE_NOFUNC("GetAbilityInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    Want want;
    want.SetUri(uri);
    auto uid = IPCSkeleton::GetCallingUid();
    auto res = dataMgr->QueryAbilityInfosV9(want, flags, BundleUtil::GetUserIdByUid(uid), abilityInfos);
    if (res != ERR_OK) {
        APP_LOGE("GetAbilityInfos failed %{public}d", res);
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    GetAbilityLabelInfo(abilityInfos);
    GetApplicationLabelInfo(abilityInfos);
    return res;
}

ErrCode BundleMgrHostImpl::BatchQueryAbilityInfos(
    const std::vector<Want> &wants, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos)
{
    APP_LOGD("start BatchQueryAbilityInfos, flags : %{public}d, userId : %{public}d", flags, userId);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    bool callingPermission = BundlePermissionMgr::VerifyCallingPermissionsForAll(
        { Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED, Constants::PERMISSION_GET_BUNDLE_INFO });
    for (size_t i = 0; i < wants.size(); i++) {
        if (!callingPermission && !BundlePermissionMgr::IsBundleSelfCalling(wants[i].GetElement().GetBundleName())) {
            APP_LOGE("verify is bundle self calling failed");
            return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
        }
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("BatchQueryAbilityInfos permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    APP_LOGD("verify permission success, begin to BatchQueryAbilityInfos");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto res = dataMgr->BatchQueryAbilityInfos(wants, flags, userId, abilityInfos);
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    if (!IsAppLinking(flags) &&
        bmsExtensionClient->BatchQueryAbilityInfos(wants, flags, userId, abilityInfos, true) == ERR_OK) {
        APP_LOGD("query ability infos from bms extension successfully");
        return ERR_OK;
    }
    return res;
}

ErrCode BundleMgrHostImpl::QueryLauncherAbilityInfos(
    const Want &want, int32_t userId, std::vector<AbilityInfo> &abilityInfos)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "start QueryLauncherAbilityInfos, userId : %{public}d", userId);
    HITRACE_METER_NAME(HITRACE_TAG_APP, __PRETTY_FUNCTION__);
    if (!BundlePermissionMgr::IsSystemApp()) {
        LOG_E(BMS_TAG_QUERY, "non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("QueryLauncherAbilityInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("QueryLauncherAbilityInfos permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    APP_LOGD("verify permission success, begin to QueryLauncherAbilityInfos");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    auto ret = dataMgr->QueryLauncherAbilityInfos(want, userId, abilityInfos);
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    if (bmsExtensionClient->QueryLauncherAbility(want, userId, abilityInfos) == ERR_OK) {
        LOG_D(BMS_TAG_QUERY, "query launcher ability infos from bms extension successfully");
        return ERR_OK;
    }
    return ret;
}

ErrCode BundleMgrHostImpl::GetLauncherAbilityInfoSync(
    const std::string &bundleName, int32_t userId, std::vector<AbilityInfo> &abilityInfos)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "start GetLauncherAbilityInfoSync, userId : %{public}d", userId);

    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetLauncherAbilityInfoSync permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    APP_LOGD("verify permission success, begin to GetLauncherAbilityInfoSync");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (bundleName.empty()) {
        LOG_E(BMS_TAG_QUERY, "no bundleName %{public}s found", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    Want want;
    want.SetAction(Want::ACTION_HOME);
    want.AddEntity(Want::ENTITY_HOME);
    ElementName elementName;
    elementName.SetBundleName(bundleName);
    want.SetElement(elementName);

    auto ret = dataMgr->GetLauncherAbilityInfoSync(want, userId, abilityInfos);
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    if (bmsExtensionClient->QueryLauncherAbility(want, userId, abilityInfos) == ERR_OK) {
        LOG_D(BMS_TAG_QUERY, "query launcher ability infos from bms extension successfully");
        return ERR_OK;
    }
    return ret;
}

bool BundleMgrHostImpl::QueryAllAbilityInfos(const Want &want, int32_t userId, std::vector<AbilityInfo> &abilityInfos)
{
    LOG_D(BMS_TAG_QUERY, "start QueryAllAbilityInfos, userId : %{public}d", userId);
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        LOG_D(BMS_TAG_QUERY, "non-system app calling system api");
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("QueryAllAbilityInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    if (BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("QueryAllAbilityInfos cross user denied, userId:%{public}d", userId);
        return false;
    }
    APP_LOGD("verify permission success, begin to QueryAllAbilityInfos");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return false;
    }
    bool res = dataMgr->QueryLauncherAbilityInfos(want, userId, abilityInfos) == ERR_OK;
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    if (bmsExtensionClient->QueryLauncherAbility(want, userId, abilityInfos) == ERR_OK) {
        LOG_D(BMS_TAG_QUERY, "query launcher ability infos from bms extension successfully");
        return true;
    }
    return res;
}

bool BundleMgrHostImpl::QueryAbilityInfoByUri(const std::string &abilityUri, AbilityInfo &abilityInfo)
{
    LOG_D(BMS_TAG_QUERY, "start QueryAbilityInfoByUri, uri : %{private}s", abilityUri.c_str());
    // API9 need to be system app, otherwise return empty data
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        LOG_D(BMS_TAG_QUERY, "non-system app calling system api");
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO})) {
        APP_LOGE_NOFUNC("QueryAbilityInfoByUri permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return false;
    }
    return dataMgr->QueryAbilityInfoByUri(abilityUri, Constants::UNSPECIFIED_USERID, abilityInfo);
}

bool BundleMgrHostImpl::QueryAbilityInfosByUri(const std::string &abilityUri, std::vector<AbilityInfo> &abilityInfos)
{
    LOG_D(BMS_TAG_QUERY, "start QueryAbilityInfosByUri, uri : %{private}s", abilityUri.c_str());
    // API9 need to be system app, otherwise return empty data
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("QueryAbilityInfosByUri permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return false;
    }
    return dataMgr->QueryAbilityInfosByUri(abilityUri, abilityInfos);
}

bool BundleMgrHostImpl::QueryAbilityInfoByUri(
    const std::string &abilityUri, int32_t userId, AbilityInfo &abilityInfo)
{
    LOG_D(BMS_TAG_QUERY, "start QueryAbilityInfoByUri, uri : %{private}s, userId : %{public}d",
        abilityUri.c_str(), userId);
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        LOG_D(BMS_TAG_QUERY, "non-system app calling system api");
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO,
        Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED})) {
        APP_LOGE_NOFUNC("QueryAbilityInfoByUriWithFlag permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return false;
    }
    return dataMgr->QueryAbilityInfoByUri(abilityUri, userId, abilityInfo);
}

bool BundleMgrHostImpl::QueryKeepAliveBundleInfos(std::vector<BundleInfo> &bundleInfos)
{
    auto dataMgr = GetDataMgrFromService();
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("QueryKeepAliveBundleInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->QueryKeepAliveBundleInfos(bundleInfos);
}

std::string BundleMgrHostImpl::GetAbilityLabel(const std::string &bundleName, const std::string &abilityName)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("start GetAbilityLabel, bundleName : %{public}s, abilityName : %{public}s",
        bundleName.c_str(), abilityName.c_str());
    // API9 need to be system app otherwise return empty data
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        APP_LOGD("non-system calling system");
        return Constants::EMPTY_STRING;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetAbilityLabelByAbilityName permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return Constants::EMPTY_STRING;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return Constants::EMPTY_STRING;
    }
    std::string label;
    ErrCode ret = dataMgr->GetAbilityLabel(bundleName, Constants::EMPTY_STRING, abilityName, label);
    if (ret != ERR_OK) {
        return Constants::EMPTY_STRING;
    }
    return label;
}

ErrCode BundleMgrHostImpl::GetAbilityLabel(const std::string &bundleName, const std::string &moduleName,
    const std::string &abilityName, std::string &label)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetAbilityLabelByModule permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_SERVICE_NOT_READY;
    }
    return dataMgr->GetAbilityLabel(bundleName, moduleName, abilityName, label);
}

ErrCode BundleMgrHostImpl::GetApplicationLabel(const std::string &bundleName, int32_t appIndex, std::string &label)
{
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll(
        {Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED})) {
        APP_LOGE_NOFUNC("GetApplicationLabel permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    int32_t userId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    ErrCode result = dataMgr->CheckBundleExist(bundleName, userId, appIndex);
    if (result != ERR_OK) {
        return result;
    }
#ifdef BUNDLE_FRAMEWORK_BUNDLE_RESOURCE
    // Get BundleResourceProxy
    auto manager = DelayedSingleton<BundleResourceManager>::GetInstance();
    if (manager == nullptr) {
        APP_LOGE("manager nullptr, bundleName %{public}s", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    // Call GetBundleResourceInfo to get BundleResourceInfo
    BundleResourceInfo bundleResourceInfo;
    uint32_t flags = static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_LABEL);
    if (!manager->GetBundleResourceInfo(bundleName, flags, bundleResourceInfo, appIndex)) {
        APP_LOGE("failed to get bundle resource info");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    // Extract label field
    if (bundleResourceInfo.label.empty()) {
        APP_LOGW("bundle label is empty for %{public}s", bundleName.c_str());
    }
    label = bundleResourceInfo.label;
#else
    APP_LOGW("BUNDLE_FRAMEWORK_BUNDLE_RESOURCE not Support");
    return ERR_BUNDLE_MANAGER_GLOBAL_RES_MGR_ENABLE_DISABLED;
#endif
    APP_LOGD("application label:%{public}s for %{public}s, appIndex: %{public}d",
        label.c_str(), bundleName.c_str(), appIndex);
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::SetBundleFirstLaunch(
    const std::string &bundleName, int32_t userId, int32_t appIndex, bool isBundleFirstLaunched)
{
    APP_LOGD("SetBundleFirstLaunch :%{public}s, :%{public}d, :%{public}d, :%{public}d",
        bundleName.c_str(), userId, appIndex, isBundleFirstLaunched);

    // Only allow foundation process to call
    int32_t uid = IPCSkeleton::GetCallingUid();
    if (uid != Constants::FOUNDATION_UID) {
        APP_LOGE("uid: %{public}d not foundation", uid);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    return dataMgr->SetBundleFirstLaunch(bundleName, userId, appIndex, isBundleFirstLaunched);
}

bool BundleMgrHostImpl::GetBundleArchiveInfo(
    const std::string &hapFilePath, const BundleFlag flag, BundleInfo &bundleInfo)
{
    return GetBundleArchiveInfo(hapFilePath, static_cast<int32_t>(flag), bundleInfo);
}

bool BundleMgrHostImpl::GetBundleArchiveInfo(
    const std::string &hapFilePath, int32_t flags, BundleInfo &bundleInfo)
{
    APP_LOGD("start GetBundleArchiveInfo, hapFilePath : %{private}s, flags : %{public}d",
        hapFilePath.c_str(), flags);
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        APP_LOGD("non-system app calling system api");
        return true;
    }
    if (hapFilePath.find(ServiceConstants::RELATIVE_PATH) != std::string::npos) {
        APP_LOGE("invalid hapFilePath");
        return false;
    }
    if (hapFilePath.find(ServiceConstants::SANDBOX_DATA_PATH) == std::string::npos &&
        hapFilePath.find(ServiceConstants::APP_INSTALL_SANDBOX_PATH) == std::string::npos) {
        std::string realPath;
        auto ret = BundleUtil::CheckFilePath(hapFilePath, realPath, PackageCheckMode::ARCHIVE_QUERY);
        if (ret != ERR_OK) {
            APP_LOGE("GetBundleArchiveInfo file path %{private}s invalid", hapFilePath.c_str());
            return false;
        }

        InnerBundleInfo info;
        BundleParser bundleParser;
        bool isAbcCompressed = false;
        ret = bundleParser.Parse(realPath, info, isAbcCompressed, true);
        if (ret != ERR_OK) {
            APP_LOGE("parse bundle info failed, error: %{public}d", ret);
            return false;
        }
        APP_LOGD("verify permission success, begin to GetBundleArchiveInfo");
        SetProvisionInfoToInnerBundleInfo(realPath, info);
        info.GetBundleInfo(flags, bundleInfo, ServiceConstants::NOT_EXIST_USERID);
        return true;
    } else {
        return GetBundleArchiveInfoBySandBoxPath(hapFilePath, flags, bundleInfo) == ERR_OK;
    }
}

ErrCode BundleMgrHostImpl::GetBundleArchiveInfoV9(
    const std::string &hapFilePath, int32_t flags, BundleInfo &bundleInfo)
{
    APP_LOGD("start GetBundleArchiveInfoV9, hapFilePath : %{private}s, flags : %{public}d",
        hapFilePath.c_str(), flags);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetBundleArchiveInfoV9 permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (hapFilePath.find(ServiceConstants::RELATIVE_PATH) != std::string::npos) {
        APP_LOGD("invalid hapFilePath");
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }
    if (hapFilePath.find(ServiceConstants::SANDBOX_DATA_PATH) == 0 ||
        hapFilePath.find(ServiceConstants::APP_INSTALL_SANDBOX_PATH) == 0) {
        APP_LOGD("sandbox path");
        return GetBundleArchiveInfoBySandBoxPath(hapFilePath, flags, bundleInfo, true);
    }
    if (BundleUtil::CheckFileType(hapFilePath, ServiceConstants::APP_FILE_SUFFIX)) {
        std::string realPath;
        auto ret = BundleUtil::CheckAppFilePath(hapFilePath, realPath, PackageCheckMode::ARCHIVE_QUERY);
        if (ret != ERR_OK) {
            APP_LOGE("GetBundleArchiveInfoV9 app file path %{private}s invalid", hapFilePath.c_str());
            return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
        }
        return GetBundleArchiveInfoFromApp(realPath, flags, bundleInfo);
    }
    std::string realPath;
    ErrCode ret = BundleUtil::CheckFilePath(hapFilePath, realPath, PackageCheckMode::ARCHIVE_QUERY);
    if (ret != ERR_OK) {
        APP_LOGE("GetBundleArchiveInfoV9 file path %{private}s invalid", hapFilePath.c_str());
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }
    InnerBundleInfo info;
    BundleParser bundleParser;
    bool isAbcCompressed = false;
    ret = bundleParser.Parse(realPath, info, isAbcCompressed, true);
    if (ret != ERR_OK) {
        APP_LOGE("parse bundle info failed, error: %{public}d", ret);
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }
    if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SIGNATURE_INFO))
        == static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SIGNATURE_INFO)) {
        SetProvisionInfoToInnerBundleInfo(realPath, info);
    }
    info.GetBundleInfoV9(flags, bundleInfo, ServiceConstants::NOT_EXIST_USERID);
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetBundleArchiveInfoBySandBoxPath(const std::string &hapFilePath,
    int32_t flags, BundleInfo &bundleInfo, bool fromV9)
{
    std::string bundleName;
    int32_t apiVersion = fromV9 ? Constants::INVALID_API_VERSION : ServiceConstants::API_VERSION_NINE;
    if (!BundlePermissionMgr::IsSystemApp() && !BundlePermissionMgr::VerifyCallingBundleSdkVersion(apiVersion)) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!ObtainCallingBundleName(bundleName)) {
        APP_LOGE("get calling bundleName failed");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (hapFilePath.find(ServiceConstants::APP_INSTALL_SANDBOX_PATH) == 0 &&
        !BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_ACCESS_APP_INSTALL_DIR)) {
        APP_LOGE("verify ACCESS_APP_INSTALL_DIR failed");
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }
    std::string hapRealPath;
    if (!BundleUtil::RevertToRealPath(hapFilePath, bundleName, hapRealPath)) {
        APP_LOGE("GetBundleArchiveInfo RevertToRealPath failed");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (BundleUtil::CheckFileType(hapRealPath, ServiceConstants::APP_FILE_SUFFIX) && !fromV9) {
        APP_LOGE("non-v9 app file is not supported in sandbox path");
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }
    std::string tempDirName = std::to_string(BundleUtil::GetCurrentTimeNs()) + "_" +
        std::to_string(++g_tempDirUniqueCounter);
    std::string tempHapPath = std::string(ServiceConstants::BUNDLE_MANAGER_SERVICE_PATH) +
        ServiceConstants::PATH_SEPARATOR + tempDirName;
    if (!BundleUtil::CreateDir(tempHapPath)) {
        APP_LOGE("GetBundleArchiveInfo make temp dir failed");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ScopeGuard tempHapPathGuard([tempHapPath] { BundleUtil::DeleteDir(tempHapPath); });
    std::string hapFileName = hapFilePath.substr(hapFilePath.find_last_of("/") + 1);
    if (InstalldClient::GetInstance()->CopyHapToTempPath(bundleName, hapRealPath,
        tempDirName, hapFileName) != ERR_OK) {
        APP_LOGE("GetBundleArchiveInfo copy hap file failed");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::string tempHapFile = tempHapPath + ServiceConstants::PATH_SEPARATOR + hapFileName;
    if (BundleUtil::CheckFileType(tempHapFile, ServiceConstants::APP_FILE_SUFFIX)) {
        return GetBundleArchiveInfoFromApp(tempHapFile, flags, bundleInfo, tempHapPath);
    }
    std::string realPath;
    auto ret = BundleUtil::CheckFilePath(tempHapFile, realPath, PackageCheckMode::ARCHIVE_QUERY);
    if (ret != ERR_OK) {
        APP_LOGE("CheckFilePath failed");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    InnerBundleInfo info;
    BundleParser bundleParser;
    bool isAbcCompressed = false;
    ret = bundleParser.Parse(realPath, info, isAbcCompressed, true);
    if (ret != ERR_OK) {
        APP_LOGE("parse bundle info failed, error: %{public}d", ret);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    SetProvisionInfoToInnerBundleInfo(realPath, info);
    if (fromV9) {
        info.GetBundleInfoV9(flags, bundleInfo, ServiceConstants::NOT_EXIST_USERID);
    } else {
        info.GetBundleInfo(flags, bundleInfo, ServiceConstants::NOT_EXIST_USERID);
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetHapModuleInfo(const AbilityInfo &abilityInfo, HapModuleInfo &hapModuleInfo)
{
    APP_LOGD("start GetHapModuleInfo");
    return GetHapModuleInfo(abilityInfo, Constants::UNSPECIFIED_USERID, hapModuleInfo);
}

ErrCode BundleMgrHostImpl::GetHapModuleInfo(
    const AbilityInfo &abilityInfo, int32_t userId, HapModuleInfo &hapModuleInfo)
{
    APP_LOGD("start GetHapModuleInfo with bundleName %{public}s and userId: %{public}d",
        abilityInfo.bundleName.c_str(), userId);
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCTION_GET_HAP_MODULE_INFO);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) &&
        !BundlePermissionMgr::IsBundleSelfCalling(abilityInfo.bundleName)) {
        APP_LOGE_NOFUNC("GetHapModuleInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (abilityInfo.bundleName.empty() || abilityInfo.package.empty()) {
        APP_LOGE("fail to GetHapModuleInfo due to params empty");
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetHapModuleInfo(abilityInfo, hapModuleInfo, userId);
}

ErrCode BundleMgrHostImpl::GetLaunchWantForBundle(const std::string &bundleName, Want &want,
    int32_t userId, bool isSync)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("start GetLaunchWantForBundle, bundleName : %{public}s", bundleName.c_str());
    if (!isSync) {
        if (!BundlePermissionMgr::IsSystemApp() &&
            !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
            APP_LOGE_NOFUNC("non-system app calling system api");
            return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
        }
    } else {
        if (!BundlePermissionMgr::IsSystemApp() && !CheckAcrossUserPermission(userId)) {
            APP_LOGE_NOFUNC("GetLaunchWantForBundleAcrossUser permission denied %{public}d %{public}d",
                IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
            return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
        }
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetLaunchWantForBundle permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    APP_LOGD("verify permission success, begin to GetLaunchWantForBundle");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    if (isSync) {
        return dataMgr->GetLaunchWantForBundleSync(bundleName, want, userId);
    }
    return dataMgr->GetLaunchWantForBundle(bundleName, want, userId);
}

ErrCode BundleMgrHostImpl::GetPermissionDef(const std::string &permissionName, PermissionDef &permissionDef)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE("verify GET_BUNDLE_INFO_PRIVILEGED failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (permissionName.empty()) {
        APP_LOGW("fail to GetPermissionDef due to params empty");
        return ERR_BUNDLE_MANAGER_QUERY_PERMISSION_DEFINE_FAILED;
    }
    return BundlePermissionMgr::GetPermissionDef(permissionName, permissionDef);
}

ErrCode BundleMgrHostImpl::CleanBundleCacheFilesAutomatic(uint64_t cacheSize)
{
    std::optional<uint64_t> cleanedSize = std::nullopt;
    return CleanBundleCacheFilesAutomatic(cacheSize, CleanType::CACHE_SPACE, cleanedSize);
}

ErrCode BundleMgrHostImpl::CleanBundleCacheFilesAutomatic(uint64_t cacheSize, CleanType cleanType,
    std::optional<uint64_t>& cleanedSize)
{
    if (cacheSize == 0) {
        APP_LOGE("parameter error, cache size must be greater than 0");
        return ERR_BUNDLE_MANAGER_INVALID_PARAMETER;
    }

    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_REMOVECACHEFILE)) {
        APP_LOGE_NOFUNC("CleanBundleCacheFilesAutomatic permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    int32_t callingUid = IPCSkeleton::GetCallingUid();

    BundleCacheMgr::TryMarkCleaning();
    ScopeGuard guard([]() {
        BundleCacheMgr::MarkCleaningDone();
    });

    // Get current active userId
    int32_t currentUserId = AccountHelper::GetUserIdByCallerType();
    APP_LOGI("current active userId is %{public}d", currentUserId);
    if (currentUserId == Constants::INVALID_USERID) {
        APP_LOGE("currentUserId %{public}d is invalid", currentUserId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    // Get apps use time under the current active user
    int64_t startTime = 0;
    int64_t endTime = BundleUtil::GetCurrentTimeMs();
    const int32_t PERIOD_ANNUALLY = 4; // 4 is the number of the period ANN
    uint32_t notRunningSum = 0; // The total amount of application that is not running
    int32_t cleanedAppCount = 0; // The number of applications that are actually cleaned
    std::string callingBundleName;
    cleanedSize = std::nullopt;
#ifdef DEVICE_USAGE_STATISTICS_ENABLED
    std::vector<DeviceUsageStats::BundleActivePackageStats> useStats;
    DeviceUsageStats::BundleActiveClient::GetInstance().QueryBundleStatsInfoByInterval(
        useStats, PERIOD_ANNUALLY, startTime, endTime, currentUserId);

    if (useStats.empty()) {
        APP_LOGE_NOFUNC("useStats under the current active user is empty");
        return ERR_BUNDLE_MANAGER_DEVICE_USAGE_STATS_EMPTY;
    }

    // Sort apps use time from small to large under the current active user
    std::sort(useStats.begin(), useStats.end(),
        [](DeviceUsageStats::BundleActivePackageStats a,
        DeviceUsageStats::BundleActivePackageStats b) {
            return a.totalInFrontTime_ < b.totalInFrontTime_;
        });

    // Get all running apps
    sptr<IAppMgr> appMgrProxy =
        iface_cast<IAppMgr>(SystemAbilityHelper::GetSystemAbility(APP_MGR_SERVICE_ID));
    if (appMgrProxy == nullptr) {
        APP_LOGE_NOFUNC("fail to find the app mgr service to check app is running");
        return ERR_BUNDLE_MANAGER_GET_SYSTEM_ABILITY_FAILED;
    }

    std::vector<RunningProcessInfo> runningList;
    std::string identity = IPCSkeleton::ResetCallingIdentity();
    int result = appMgrProxy->GetAllRunningProcesses(runningList);
    IPCSkeleton::SetCallingIdentity(identity);
    if (result != ERR_OK) {
        APP_LOGE_NOFUNC("Get all running processes failed");
        return ERR_BUNDLE_MANAGER_GET_ALL_RUNNING_PROCESSES_FAILED;
    }

    std::unordered_set<std::string> runningSet;
    for (const auto &info : runningList) {
        int32_t userIdForRunning = BundleUtil::GetUserIdByUid(info.uid_);
        if (currentUserId == userIdForRunning) {
            runningSet.insert(info.bundleNames.begin(), info.bundleNames.end());
        }
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE_NOFUNC("get dataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    (void)dataMgr->GetBundleNameForUid(callingUid, callingBundleName);
    uint64_t cleanCacheSum = 0; // The total amount of application cache currently cleaned
    for (auto useStat : useStats) {
        if (runningSet.find(useStat.bundleName_) != runningSet.end()) {
            continue;
        }
        notRunningSum++;
        std::vector<int32_t> appIndexes = {0};
        std::vector<int32_t> cloneIndexes = dataMgr->GetCloneAppIndexes(useStat.bundleName_, currentUserId);
        std::vector<int32_t> cliSandboxIndexes = dataMgr->GetCliSandboxAppIndexes(useStat.bundleName_, currentUserId);
        appIndexes.insert(appIndexes.end(), cloneIndexes.begin(), cloneIndexes.end());
        appIndexes.insert(appIndexes.end(), cliSandboxIndexes.begin(), cliSandboxIndexes.end());
        for (const int32_t &appIndex : appIndexes) {
            uint64_t cleanCacheSize = 0; // The cache size of a single application cleaned up
            ErrCode ret = CleanBundleCacheFilesGetCleanSize(useStat.bundleName_, currentUserId, cleanType,
                appIndex, cleanCacheSize);
            if (ret != ERR_OK) {
                APP_LOGE("CleanBundleCacheFilesGetCleanSize failed,"
                    "bundleName: %{public}s, currentUserId: %{public}d, ret: %{public}d",
                    useStat.bundleName_.c_str(), currentUserId, ret);
                continue;
            }
            ++cleanedAppCount;
            APP_LOGI("bundleName : %{public}s, cleanCacheSize: %{public}" PRIu64 "",
                useStat.bundleName_.c_str(), cleanCacheSize);
            if (cleanCacheSum <= std::numeric_limits<uint64_t>::max() - cleanCacheSize) {
                cleanCacheSum += cleanCacheSize;
            } else {
                APP_LOGE("add overflow cleanCacheSum: %{public}" PRIu64 ", cleanCacheSize: %{public}" PRIu64 "",
                    cleanCacheSum, cleanCacheSize);
            }
            if (cleanCacheSum >= cacheSize) {
                cleanedSize = cleanCacheSum;
                NotifyCleanCacheEvent({ GetCleanCacheCallerApp(callingBundleName, callingUid),
                    currentUserId, "CleanBundleCacheFilesAutomatic", cleanedAppCount, cleanCacheSum });
                APP_LOGI_NOFUNC("CleanBundleCacheFilesAutomatic finished %{public}" PRIu64 " %{public}d %{public}d "
                    "%{public}d %{public}" PRIu64 " %{public}d", cacheSize, static_cast<int32_t>(cleanType),
                    IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid(), cleanedSize.value_or(0),
                    currentUserId);
                return ERR_OK;
            }
        }
    }
    cleanedSize = cleanCacheSum;
#endif
    if (notRunningSum == 0) {
        APP_LOGE("All apps are running under the current active user");
        return ERR_BUNDLE_MANAGER_ALL_BUNDLES_ARE_RUNNING;
    }
    NotifyCleanCacheEvent({ GetCleanCacheCallerApp(callingBundleName, callingUid),
        currentUserId, "CleanBundleCacheFilesAutomatic", cleanedAppCount, cleanedSize.value_or(0) });
    APP_LOGI_NOFUNC("CleanBundleCacheFilesAutomatic finished %{public}" PRIu64 " %{public}d %{public}d %{public}d "
        "%{public}" PRIu64 " %{public}d", cacheSize, static_cast<int32_t>(cleanType), IPCSkeleton::GetCallingUid(),
        IPCSkeleton::GetCallingPid(), cleanedSize.value_or(0), currentUserId);
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::CleanBundleCacheFilesGetCleanSize(const std::string &bundleName,
    int32_t userId, CleanType cleanType, int32_t appIndex, uint64_t &cleanCacheSize)
{
    APP_LOGI("start GetCleanSize, bundleName : %{public}s, userId : %{public}d",
        bundleName.c_str(), userId);

    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    int32_t callingUid =  IPCSkeleton::GetCallingUid();
    std::string callingBundleName;
    if (dataMgr == nullptr) {
        APP_LOGE("CacheFile dataMgr is nullptr");
        EventReport::SendCleanCacheSysEvent(bundleName, userId, true, true, callingUid, callingBundleName);
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    (void)dataMgr->GetBundleNameForUid(callingUid, callingBundleName);
    if (userId < 0) {
        APP_LOGE("userId is invalid");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    if (bundleName.empty()) {
        APP_LOGE("the bundleName empty");
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }

    ApplicationInfo applicationInfo;

    auto ret = dataMgr->GetApplicationInfoWithResponseId(bundleName,
        static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE), userId, applicationInfo);
    if (ret != ERR_OK) {
        APP_LOGE("can not get application info of %{public}s", bundleName.c_str());
        if (ret != ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST) {
            EventReport::SendCleanCacheSysEvent(bundleName, userId, true, true, callingUid, callingBundleName);
        }
        return ret;
    }

    if (!applicationInfo.userDataClearable) {
        APP_LOGE("can not clean cacheFiles of %{public}s due to userDataClearable is false", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_CAN_NOT_CLEAR_USER_DATA;
    }
    CleanBundleCacheTaskGetCleanSize(bundleName, userId, cleanType, appIndex, callingUid, callingBundleName,
        cleanCacheSize);
    return ERR_OK;
}

void BundleMgrHostImpl::CleanBundleCacheTaskGetCleanSize(const std::string &bundleName, int32_t userId,
    CleanType cleanType, int32_t appIndex, int32_t callingUid, const std::string &callingBundleName,
    uint64_t &cleanCacheSize)
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE_NOFUNC("BundleCacheTask dataMgr is nullptr");
        EventReport::SendCleanCacheSysEvent(bundleName, userId, true, true, callingUid, callingBundleName);
        return;
    }
    bool succeed = true;
    std::vector<std::string> moduleNames;
    dataMgr->GetBundleModuleNames(bundleName, moduleNames);
    uint64_t cleanSize = 0;
    if (cleanType == CleanType::INODE_COUNT) {
        succeed = CleanBundleCacheByInodeCount(bundleName, userId, appIndex, moduleNames, cleanSize);
    } else {
        BundleCacheMgr::GetBundleCacheSizeByAppIndex(bundleName, userId, appIndex, moduleNames, cleanSize);
        auto ret = BundleCacheMgr::CleanBundleCloneCache(bundleName, userId, appIndex, moduleNames);
        if (ret != ERR_OK) {
            succeed = false;
        }
    }
    if (!succeed) {
        APP_LOGE_NOFUNC("can not get BundleCloneCache of %{public}s", bundleName.c_str());
        EventReport::SendCleanCacheSysEvent(bundleName, userId, true, !succeed, callingUid, callingBundleName);
        return;
    }
    cleanCacheSize = cleanSize;
    EventReport::SendCleanCacheSysEvent(bundleName, userId, true, !succeed, callingUid, callingBundleName);
    APP_LOGI("CleanCacheFiles with succeed %{public}d", succeed);
    InnerBundleInfo innerBundleInfo;
    if (!dataMgr->FetchInnerBundleInfo(bundleName, innerBundleInfo)) {
        APP_LOGE("get innerBundleInfo fail");
        return;
    }
    InnerBundleUserInfo innerBundleUserInfo;
    if (!this->GetBundleUserInfo(bundleName, userId, innerBundleUserInfo)) {
        APP_LOGE("Get calling userInfo in bundle(%{public}s) failed", bundleName.c_str());
        return;
    }
    NotifyBundleEvents installRes = {
        .type = NotifyType::BUNDLE_CACHE_CLEARED,
        .resultCode = ERR_OK,
        .accessTokenId = innerBundleUserInfo.accessTokenId,
        .uid = innerBundleUserInfo.uid,
        .bundleName = bundleName,
        .appDistributionType = innerBundleInfo.GetAppDistributionType(),
    };
    NotifyBundleStatus(installRes);
}

bool BundleMgrHostImpl::CleanBundleCacheByInodeCount(const std::string &bundleName, int32_t userId,
    int32_t appIndex, const std::vector<std::string> &moduleNames, uint64_t &cleanCacheSize)
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE_NOFUNC("ByInodeCount dataMgr is nullptr");
        return false;
    }

    int32_t uid = dataMgr->GetUidByBundleName(bundleName, userId, appIndex);
    if (uid < 0) {
        APP_LOGE_NOFUNC("No valid uid for %{public}s", bundleName.c_str());
        return false;
    }

    uint64_t initialInodeCount = 0;
    ErrCode ret = BundleCacheMgr::GetBundleInodeCount(uid, initialInodeCount, bundleName, userId, appIndex);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("can not get initial file count for %{public}s", bundleName.c_str());
        return false;
    }
    ret = BundleCacheMgr::CleanBundleCloneCache(bundleName, userId, appIndex, moduleNames);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("can not get clean bundle clone cache of %{public}s", bundleName.c_str());
        return false;
    }

    uint64_t inodeCount = 0;
    ret = BundleCacheMgr::GetBundleInodeCount(uid, inodeCount, bundleName, userId, appIndex);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("can not get file count for %{public}s", bundleName.c_str());
        return false;
    }
    
    if (inodeCount > initialInodeCount) {
        APP_LOGE_NOFUNC("can not clean cacheFiles of %{public}s due to inodeCount is not less than initialInodeCount",
            bundleName.c_str());
        cleanCacheSize = 0;
    } else {
        cleanCacheSize = initialInodeCount - inodeCount;
    }
    LOG_NOFUNC_D(BMS_TAG_INSTALLER, "bundle: %{public}s, inode count: %{public}" PRIu64, bundleName.c_str(),
        cleanCacheSize);
    return true;
}

bool BundleMgrHostImpl::CheckAppIndex(const std::string &bundleName, int32_t userId, int32_t appIndex)
{
    if (appIndex == 0) {
        return true;
    }
    if (appIndex < 0) {
        APP_LOGE("appIndex is invalid");
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    // dual-mode: allow appIndex=10000 for dual-mode clone apps
    if (appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) {
        InnerBundleInfo info;
        return dataMgr->FetchInnerBundleInfo(bundleName, info) && info.IsDualModeCloneApp();
    }
    std::vector<int32_t> appIndexes = dataMgr->GetCloneAppIndexes(bundleName, userId);
    bool isAppIndexValid = std::find(appIndexes.cbegin(), appIndexes.cend(), appIndex) == appIndexes.cend();
    if (isAppIndexValid) {
        APP_LOGE("appIndex is not in the installed appIndexes range");
        return false;
    }
    return true;
}

bool BundleMgrHostImpl::CheckCliSandboxAppIndex(const std::string &bundleName, int32_t userId, int32_t appIndex)
{
    if (appIndex < Constants::CLI_SANDBOX_APP_INDEX_MIN ||
        appIndex > Constants::CLI_SANDBOX_APP_INDEX_MAX) {
        APP_LOGW_NOFUNC("appIndex[%{public}d] is out of range for cli", appIndex);
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    std::vector<int32_t> appIndexes = dataMgr->GetCliSandboxAppIndexes(bundleName, userId);
    bool isAppIndexInvalid = std::find(appIndexes.cbegin(), appIndexes.cend(), appIndex) == appIndexes.cend();
    if (isAppIndexInvalid) {
        APP_LOGW_NOFUNC("appIndex[%{public}d] is invalid for cli", appIndex);
        return false;
    }
    return true;
}

bool BundleMgrHostImpl::VerifyCleanBundleCacheFilesPermission(const std::string &bundleName, int32_t appIndex,
    bool &isCheckDebugApp)
{
    if (BundlePermissionMgr::IsSystemApp() &&
        (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_REMOVECACHEFILE) ||
        BundlePermissionMgr::IsBundleSelfCalling(bundleName, appIndex))) {
        return true;
    }

    if (!OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false) ||
        !BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_ALLOW_USE_BM)) {
        APP_LOGE_NOFUNC("VerifyCleanBundleCacheFilesPermission permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    isCheckDebugApp = true;
    return true;
}

ErrCode BundleMgrHostImpl::CleanBundleCacheFiles(
    const std::string &bundleName, const sptr<ICleanCacheCallback> cleanCacheCallback,
    int32_t userId, int32_t appIndex)
{
    BUNDLE_MANAGER_HITRACE_CHAIN_NAME("CleanBundleCacheFiles", HITRACE_FLAG_INCLUDE_ASYNC);
    if (userId == Constants::UNSPECIFIED_USERID) {
        userId = BundleUtil::GetUserIdByCallingUid();
    }
    APP_LOGI_NOFUNC("CleanBundleCacheFiles %{public}s %{public}d %{public}d", bundleName.c_str(), userId, appIndex);
    if (!BundlePermissionMgr::IsSystemApp() &&
        (!OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false) ||
        !BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_ALLOW_USE_BM))) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    int32_t callingUid =  IPCSkeleton::GetCallingUid();
    std::string callingBundleName;
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, true, true,
            callingUid, callingBundleName);
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    (void)dataMgr->GetBundleNameForUid(callingUid, callingBundleName);
    bool isCheckDebugApp = false;
    if (!VerifyCleanBundleCacheFilesPermission(bundleName, appIndex, isCheckDebugApp)) {
        APP_LOGE_NOFUNC("CleanBundleCacheFiles permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::CheckUserFromShell(userId)) {
        LOG_E(BMS_TAG_INSTALLER, "check shell user fail");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (userId < 0) {
        APP_LOGE("userId is invalid");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (!BundlePermissionMgr::IsSystemApp() && !CheckAcrossUserPermission(userId)) {
        APP_LOGE("verify permission across local account failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (bundleName.empty() || !cleanCacheCallback) {
        APP_LOGE("the cleanCacheCallback is nullptr or bundleName empty");
        EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, true, true,
            callingUid, callingBundleName);
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }

    if (BundleUtil::IsVmEnabled() && !IsBundleExist(bundleName)) {
        return ClearCache(bundleName, cleanCacheCallback, userId, callingUid, callingBundleName);
    }

    ApplicationInfo applicationInfo;

    auto ret = dataMgr->GetApplicationInfoWithResponseId(bundleName,
        static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE), userId, applicationInfo);
    if (ret != ERR_OK) {
        APP_LOGE("can not get application info of %{public}s", bundleName.c_str());
        if (ret != ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST) {
            EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, true, true,
                callingUid, callingBundleName);
        }
        return ret;
    }

    if (isCheckDebugApp && applicationInfo.appProvisionType != Constants::APP_PROVISION_TYPE_DEBUG) {
        APP_LOGE("can not clean cache files of non-debug app");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    if (!CheckAppIndex(bundleName, userId, appIndex) && !CheckCliSandboxAppIndex(bundleName, userId, appIndex)) {
        EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, true, true,
            callingUid, callingBundleName);
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }

    if (!applicationInfo.userDataClearable) {
        APP_LOGE("can not clean cacheFiles of %{public}s due to userDataClearable is false", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_CAN_NOT_CLEAR_USER_DATA;
    }

    CleanBundleCacheTask(bundleName, cleanCacheCallback, dataMgr, userId, appIndex);
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::CheckCleanBundleCachePermission(const std::string &bundleName,
    int32_t userId, int32_t appIndex)
{
    // dedicated chain for CleanBundleCacheFilesWithSize: system app + REMOVECACHEFILE / self-calling only,
    // no developer-mode + ALLOW_USE_BM leg (requirement owner decision, 2026-12-09)
    if (!BundlePermissionMgr::IsSystemApp() ||
        (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_REMOVECACHEFILE) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName, appIndex))) {
        APP_LOGE_NOFUNC("CleanBundleCacheFilesWithSize permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::CheckUserFromShell(userId)) {
        LOG_E(BMS_TAG_INSTALLER, "check shell user fail");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (userId < 0) {
        APP_LOGE("userId is invalid");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::CheckCleanCacheTargetApp(const std::string &bundleName, int32_t userId,
    int32_t appIndex, const ApplicationInfo &applicationInfo)
{
    if (!CheckAppIndex(bundleName, userId, appIndex) && !CheckCliSandboxAppIndex(bundleName, userId, appIndex)) {
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }
    if (!applicationInfo.userDataClearable) {
        APP_LOGE("can not clean cacheFiles of %{public}s due to userDataClearable is false", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_CAN_NOT_CLEAR_USER_DATA;
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::CleanBundleCacheFilesWithSize(const std::string &bundleName,
    const sptr<ICleanCacheCallback> cleanCacheCallback, int32_t userId, int32_t appIndex)
{
    BUNDLE_MANAGER_HITRACE_CHAIN_NAME("CleanBundleCacheFilesWithSize", HITRACE_FLAG_INCLUDE_ASYNC);
    userId = (userId == Constants::UNSPECIFIED_USERID) ? BundleUtil::GetUserIdByCallingUid() : userId;
    APP_LOGI("start -n %{public}s -u %{public}d -i %{public}d", bundleName.c_str(), userId, appIndex);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, true, true, callingUid, "");
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    std::string callingBundleName;
    (void)dataMgr->GetBundleNameForUid(callingUid, callingBundleName);
    if (bundleName.empty() || !cleanCacheCallback) {
        EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, true, true,
            callingUid, callingBundleName);
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }
    ErrCode ret = CheckCleanBundleCachePermission(bundleName, userId, appIndex);
    if (ret != ERR_OK) {
        return ret;
    }
    ApplicationInfo applicationInfo;
    ret = dataMgr->GetApplicationInfoWithResponseId(bundleName,
        static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE), userId, applicationInfo);
    if (ret != ERR_OK) {
        APP_LOGE("can not get application info of %{public}s", bundleName.c_str());
        if (ret != ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST) {
            EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, true, true,
                callingUid, callingBundleName);
        }
        return ret;
    }
    ret = CheckCleanCacheTargetApp(bundleName, userId, appIndex, applicationInfo);
    if (ret != ERR_OK) {
        if (ret == ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE) {
            EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, true, true,
                callingUid, callingBundleName);
        }
        return ret;
    }
    CleanBundleCacheTaskWithSize(bundleName, cleanCacheCallback, dataMgr, userId, appIndex);
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::CleanBundleCacheFilesForSelf(const sptr<ICleanCacheCallback> cleanCacheCallback)
{
    BUNDLE_MANAGER_HITRACE_CHAIN_NAME("CleanBundleCacheFilesForSelf", HITRACE_FLAG_INCLUDE_ASYNC);
    auto uid = IPCSkeleton::GetCallingUid();
    auto userId = BundleUtil::GetUserIdByUid(uid);
    std::string bundleName;
    int32_t appIndex;
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }

    if (dataMgr->GetBundleNameAndIndexForUid(uid, bundleName, appIndex) != ERR_OK) {
        APP_LOGE("GetBundleNameAndIndexForUid failed");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    if (!cleanCacheCallback) {
        APP_LOGE("the cleanCacheCallback is nullptr");
        EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, true, true, uid, bundleName);
        return ERR_APPEXECFWK_NULL_PTR;
    }

    CleanBundleCacheTask(bundleName, cleanCacheCallback, dataMgr, userId, appIndex);
    APP_LOGI("CleanBundleCacheFilesForSelf %{public}s %{public}d %{public}d", bundleName.c_str(), userId, appIndex);
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::IsAppRunning(const std::string &bundleName, const int32_t userId)
{
    sptr<IAppMgr> appMgrProxy =
        iface_cast<IAppMgr>(SystemAbilityHelper::GetSystemAbility(APP_MGR_SERVICE_ID));
    if (appMgrProxy == nullptr) {
        APP_LOGE_NOFUNC("fail to find the app mgr service to check app is running");
        return ERR_BUNDLE_MANAGER_GET_SYSTEM_ABILITY_FAILED;
    }

    std::vector<RunningProcessInfo> runningList;
    std::string identity = IPCSkeleton::ResetCallingIdentity();
    int result = appMgrProxy->GetAllRunningProcesses(runningList);
    IPCSkeleton::SetCallingIdentity(identity);
    if (result != ERR_OK || runningList.empty()) {
        APP_LOGE_NOFUNC("Get all running processes failed, err:%{public}d", result);
        return ERR_BUNDLE_MANAGER_GET_ALL_RUNNING_PROCESSES_FAILED;
    }

    bool isRunning = std::any_of(runningList.begin(), runningList.end(),
        [&userId, &bundleName](const RunningProcessInfo &info) {
            if (BundleUtil::GetUserIdByUid(info.uid_) != userId) {
                return false;
            }
            return std::find(info.bundleNames.begin(), info.bundleNames.end(), bundleName) != info.bundleNames.end();
        });
    if (isRunning) {
        APP_LOGW("the specified application is running, can not clean cacheFiles");
        return ERR_BUNDLE_MANAGER_ALL_BUNDLES_ARE_RUNNING;
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::CleanBundlePartialCacheAutomatic(
    const CleanCacheInfo &cleanCacheInfo, uint64_t &beforeCleanedSize, uint64_t &afterCleanedSize)
{
    BUNDLE_MANAGER_HITRACE_CHAIN_NAME("CleanBundlePartialCacheAutomatic", HITRACE_FLAG_INCLUDE_ASYNC);
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_REMOVECACHEFILE)) {
        APP_LOGE_NOFUNC("CleanBundlePartialCacheAutomatic permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto userId = cleanCacheInfo.userId;
    if (!CheckAcrossUserPermission(userId)) {
        APP_LOGE("verify permission across local account failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    int32_t callingUid = IPCSkeleton::GetCallingUid();
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE_NOFUNC("BundleCacheTask dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::string callingBundleName;
    (void)dataMgr->GetBundleNameForUid(callingUid, callingBundleName);
    auto bundleName = cleanCacheInfo.bundleName;
    auto appIndex = cleanCacheInfo.appIndex;
    auto ret = dataMgr->CheckBundleExist(bundleName, userId, appIndex);
    if (ret != ERR_OK) {
        return ret;
    }

    ret = IsAppRunning(bundleName, userId);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("%{public}s -u %{public}d IsAppNotRunning", bundleName.c_str(), userId);
        return ret;
    }

    if (!dataMgr->IsCacheClearable(bundleName, userId)) {
        APP_LOGI("%{public}s -u %{public}d is keepAlive or dataUnclearable, skip cache cleanup",
            bundleName.c_str(), userId);
        return ERR_OK;
    }

    if (!BundleCacheMgr::TryMarkCleaning(bundleName, userId, appIndex)) {
        APP_LOGI("%{public}s is already being cleaned, skip", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_IS_BEING_CLEANED;
    }

    ScopeGuard guard([&bundleName, &userId, &appIndex]() {
        BundleCacheMgr::MarkCleaningDone(bundleName, userId, appIndex);
    });

    std::vector<std::string> moduleNames;
    dataMgr->GetBundleModuleNames(bundleName, moduleNames);

    BundleCacheMgr::GetBundleCacheSizeByAppIndex(bundleName, userId, appIndex, moduleNames, beforeCleanedSize);
    auto cacheThreshold = cleanCacheInfo.cacheThreshold;
    if (beforeCleanedSize <= cacheThreshold) {
        APP_LOGI("%{public}s -u %{public}d cache size meets the requirement, no need to clean",
            bundleName.c_str(), userId);
        afterCleanedSize = beforeCleanedSize;
        return ERR_OK;
    }

    auto cachePaths = BundleCacheMgr::GetBundleCachePath(bundleName, userId, appIndex, moduleNames);
    uint64_t cleanedSize = 0;
    ret = InstalldClient::GetInstance()->DeleteOldCacheFiles(cachePaths, 0, cleanedSize);
    afterCleanedSize = 0;
    BundleCacheMgr::GetBundleCacheSizeByAppIndex(bundleName, userId, appIndex, moduleNames, afterCleanedSize);
    if (afterCleanedSize > beforeCleanedSize) {
        APP_LOGW("cleanBundlePartialCacheAutomatic error, beforeCleanedSize = %{public}" PRIu64 ","
            "afterCleanedSize = %{public}" PRIu64, beforeCleanedSize, afterCleanedSize);
    }
    if (ret == ERR_OK && afterCleanedSize < beforeCleanedSize) {
        uint64_t eventCleanedSize = beforeCleanedSize - afterCleanedSize;
        NotifyCleanCacheEvent({ GetCleanCacheCallerApp(callingBundleName, callingUid), userId,
            "CleanBundlePartialCacheAutomatic", 1, eventCleanedSize });
    }
    APP_LOGI_NOFUNC("CleanBundlePartialCacheAutomatic finished %{public}s %{public}d %{public}d %{public}" PRIu64
        " %{public}" PRIu64, bundleName.c_str(), userId, appIndex, beforeCleanedSize, afterCleanedSize);
    return ret;
}

std::string BundleMgrHostImpl::GetCleanCacheCallerApp(const std::string &bundleName, int32_t callingUid)
{
    return bundleName.empty() ? std::to_string(callingUid) : bundleName;
}

void BundleMgrHostImpl::NotifyCleanCacheEvent(const CleanCacheEventParams &params)
{
    // No publish when nothing was cleaned
    if (params.cleanedSize == 0) {
        return;
    }
    auto commonEventMgr = DelayedSingleton<BundleCommonEventMgr>::GetInstance();
    if (commonEventMgr == nullptr) {
        APP_LOGE("NotifyCleanCacheEvent commonEventMgr is nullptr");
        return;
    }
    commonEventMgr->NotifyCleanCacheEventAsync(params);
}

void BundleMgrHostImpl::CleanBundleCacheTask(const std::string &bundleName,
    const sptr<ICleanCacheCallback> cleanCacheCallback,
    const std::shared_ptr<BundleDataMgr> &dataMgr,
    int32_t userId, int32_t appIndex)
{
    std::vector<std::string> moduleNameList;
    dataMgr->GetBundleModuleNames(bundleName, moduleNameList);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    std::string callingBundleName;
    (void)dataMgr->GetBundleNameForUid(callingUid, callingBundleName);
    std::vector<std::string> rootDir = BundleCacheMgr().GetBundleCachePath(
        bundleName, userId, appIndex, moduleNameList);
    auto traceId = HiviewDFX::HiTraceChain::GetId();
    auto cleanCache = [bundleName, userId, rootDir, dataMgr, cleanCacheCallback, appIndex, traceId,
        this, callingUid, callingBundleName]() {
        BUNDLE_MANAGER_TASK_CHAIN_ID(traceId);
        BundleCacheMgr::TryMarkCleaning(bundleName, userId, appIndex);
        ScopeGuard guard([&bundleName, &userId, &appIndex]() {
            BundleCacheMgr::MarkCleaningDone(bundleName, userId, appIndex);
        });
        std::vector<std::string> caches = rootDir;
        bool succeed = true;
        if (!caches.empty()) {
            for (const auto &cache : caches) {
                ErrCode ret = InstalldClient::GetInstance()->CleanBundleDataDir(cache, bundleName, userId);
                if (ret != ERR_OK) {
                    APP_LOGE("CleanBundleDataDir failed, path: %{private}s", cache.c_str());
                    succeed = false;
                }
            }
        }

        EventReport::SendCleanCacheSysEvent(bundleName, userId, true, !succeed, callingUid, callingBundleName);
        APP_LOGD("CleanBundleCacheFiles with succeed %{public}d", succeed);
        cleanCacheCallback->OnCleanCacheFinished(succeed);
        NotifyCleanCacheStatus(bundleName, userId, appIndex, dataMgr);
    };
    ffrt::submit(cleanCache);
}

void BundleMgrHostImpl::NotifyCleanCacheStatus(const std::string &bundleName, int32_t userId,
    int32_t appIndex, const std::shared_ptr<BundleDataMgr> &dataMgr)
{
    NotifyBundleEvents installRes;
    installRes.type = NotifyType::BUNDLE_CACHE_CLEARED;
    installRes.resultCode = ERR_OK;
    InnerBundleUserInfo innerBundleUserInfo;
    if (!GetBundleUserInfo(bundleName, userId, innerBundleUserInfo)) {
        APP_LOGW("Get calling userInfo in bundle(%{public}s) failed", bundleName.c_str());
        return;
    }
    InnerBundleInfo innerBundleInfo;
    if (!dataMgr->FetchInnerBundleInfo(bundleName, innerBundleInfo)) {
        APP_LOGE("get innerBundleInfo fail");
        return;
    }
    installRes.accessTokenId = innerBundleUserInfo.accessTokenId;
    installRes.uid = innerBundleUserInfo.uid;
    installRes.bundleName = bundleName;
    installRes.appDistributionType = innerBundleInfo.GetAppDistributionType();
    if (appIndex > 0 && appIndex <= BundleFileUtil::GetCloneMaxCount()) {
        auto cloneInfoIter = innerBundleUserInfo.cloneInfos.find(std::to_string(appIndex));
        if (cloneInfoIter == innerBundleUserInfo.cloneInfos.end()) {
            APP_LOGW("Get calling userCloneInfo in bundle(%{public}s) failed, appIndex:%{public}d",
                bundleName.c_str(), appIndex);
            return;
        }
        installRes.appIndex = appIndex;
        installRes.uid = cloneInfoIter->second.uid;
    } else if (appIndex >= ServiceConstants::CLI_SANDBOX_APP_INDEX_MIN &&
        appIndex != ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) {
        auto iter = innerBundleUserInfo.sandboxInfos.find(std::to_string(appIndex));
        if (iter == innerBundleUserInfo.sandboxInfos.end()) {
            APP_LOGW("Get calling userCloneInfo in bundle(%{public}s) failed, appIndex:%{public}d",
                bundleName.c_str(), appIndex);
            return;
        }
        installRes.appIndex = appIndex;
        installRes.uid = iter->second.uid;
    }
    NotifyBundleStatus(installRes);
}

void BundleMgrHostImpl::CleanBundleCacheTaskWithSize(const std::string &bundleName,
    const sptr<ICleanCacheCallback> cleanCacheCallback,
    const std::shared_ptr<BundleDataMgr> &dataMgr,
    int32_t userId, int32_t appIndex)
{
    std::vector<std::string> moduleNameList;
    dataMgr->GetBundleModuleNames(bundleName, moduleNameList);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    std::string callingBundleName;
    (void)dataMgr->GetBundleNameForUid(callingUid, callingBundleName);
    auto traceId = HiviewDFX::HiTraceChain::GetId();
    auto cleanCacheWithSize = [bundleName, userId, moduleNameList, dataMgr, cleanCacheCallback, appIndex, traceId,
        this, callingUid, callingBundleName]() {
        BUNDLE_MANAGER_TASK_CHAIN_ID(traceId);
        if (!BundleCacheMgr::TryMarkAppCleaning(bundleName, userId, appIndex)) {
            APP_LOGI("%{public}s is already being cleaned", bundleName.c_str());
            EventReport::SendCleanCacheSysEvent(bundleName, userId, true, true, callingUid, callingBundleName);
            if (cleanCacheCallback != nullptr) {
                cleanCacheCallback->OnCleanCacheFinishedWithSize(ERR_BUNDLE_MANAGER_CLEAN_CACHE_TASK_CONFLICT, 0);
            }
            return;
        }
        uint64_t cleanedSize = 0;
        ErrCode ret = ERR_OK;
        {
            ScopeGuard appGuard([&bundleName, &userId, &appIndex]() {
                BundleCacheMgr::MarkCleaningDone(bundleName, userId, appIndex);
            });
            ret = BundleCacheMgr::CleanBundleCacheWithSize(
                bundleName, userId, appIndex, moduleNameList, cleanedSize);
        }
        if (cleanCacheCallback != nullptr) {
            cleanCacheCallback->OnCleanCacheFinishedWithSize(ret, cleanedSize);
        }
        bool succeed = (ret == ERR_OK);
        EventReport::SendCleanCacheSysEvent(bundleName, userId, true, !succeed, callingUid, callingBundleName);
        APP_LOGD("CleanBundleCacheFilesWithSize with succeed %{public}d, cleanedSize %{public}" PRIu64,
            succeed, cleanedSize);
        NotifyCleanCacheStatus(bundleName, userId, appIndex, dataMgr);
        if (ret == ERR_OK) {
            NotifyCleanCacheEvent({ GetCleanCacheCallerApp(callingBundleName, callingUid),
                userId, "cleanBundleCacheFilesAndGetSize", 1, cleanedSize });
        }
    };
    ffrt::submit(cleanCacheWithSize);
}

bool BundleMgrHostImpl::VerifyCleanBundleDataFilesPermission(bool &isCheckDebugApp)
{
    if (BundlePermissionMgr::IsSystemApp() &&
        BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_REMOVECACHEFILE)) {
        return true;
    }
    if (OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false) &&
        BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_ALLOW_USE_BM)) {
        isCheckDebugApp = true;
        return true;
    }
    return false;
}

bool BundleMgrHostImpl::CleanBundleDataFiles(const std::string &bundleName, const int userId,
    const int appIndex, const int callerUid)
{
    APP_LOGI_NOFUNC("CleanBundleDataFiles %{public}s %{public}d %{public}d", bundleName.c_str(), userId, appIndex);
    int32_t callingUid = callerUid;
    if (callerUid == -1) {
        callingUid =  IPCSkeleton::GetCallingUid();
    }
    std::string callingBundleName;
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, true, true,
            callingUid, callingBundleName);
        return false;
    }

    (void)dataMgr->GetBundleNameForUid(callingUid, callingBundleName);
    bool isCheckDebugApp = false;
    if (!VerifyCleanBundleDataFilesPermission(isCheckDebugApp)) {
        APP_LOGE_NOFUNC("CleanBundleDataFiles permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    if (!BundlePermissionMgr::CheckUserFromShell(userId)) {
        LOG_E(BMS_TAG_INSTALLER, "check shell user fail");
        EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, false, true,
            callingUid, callingBundleName);
        return false;
    }
    if (bundleName.empty() || userId < 0) {
        APP_LOGE("the  bundleName empty or invalid userid");
        return false;
    }
    if (!BundlePermissionMgr::IsSystemApp() && !CheckAcrossUserPermission(userId)) {
        APP_LOGE("verify permission across local account failed");
        return false;
    }
    if (!CheckAppIndex(bundleName, userId, appIndex) && !CheckCliSandboxAppIndex(bundleName, userId, appIndex)) {
        EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, false, true,
            callingUid, callingBundleName);
        return false;
    }
    if (BundleUtil::IsVmEnabled() && !IsBundleExist(bundleName)) {
        auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
        ErrCode ret = bmsExtensionClient->ClearData(bundleName, userId);
        APP_LOGI("ret : %{public}d", ret);
        EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, false, ret != ERR_OK,
            callingUid, callingBundleName);
        return ret == ERR_OK;
    }
    ApplicationInfo applicationInfo;
    if (dataMgr->GetApplicationInfoV9(bundleName,
        static_cast<int32_t>(GetApplicationFlag::GET_APPLICATION_INFO_WITH_DISABLE),
        userId, applicationInfo, appIndex) != ERR_OK) {
        APP_LOGE("can not get application info of %{public}s", bundleName.c_str());
        EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, false, true,
            callingUid, callingBundleName);
        return false;
    }

    if (!applicationInfo.userDataClearable) {
        APP_LOGE("can not clean dataFiles of %{public}s due to userDataClearable is false", bundleName.c_str());
        return false;
    }
    if (isCheckDebugApp && applicationInfo.appProvisionType != Constants::APP_PROVISION_TYPE_DEBUG) {
        APP_LOGE("non-system app can only clean cache files of debug app");
        return false;
    }

    InnerBundleUserInfo innerBundleUserInfo;
    if (!GetBundleUserInfo(bundleName, userId, innerBundleUserInfo)) {
        APP_LOGE("%{public}s, userId:%{public}d, GetBundleUserInfo failed", bundleName.c_str(), userId);
        EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, false, true,
            callingUid, callingBundleName);
        return false;
    }
    if (BundlePermissionMgr::ClearUserGrantedPermissionState(applicationInfo.accessTokenId)) {
        APP_LOGE("%{public}s, ClearUserGrantedPermissionState failed", bundleName.c_str());
        EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, false, true,
            callingUid, callingBundleName);
        return false;
    }

    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    auto ret = bmsExtensionClient->BackupBundleData(bundleName, userId, appIndex);
    APP_LOGI_NOFUNC("BackupBundleData ret : %{public}d", ret);
    bool isAtomicService = applicationInfo.bundleType == BundleType::ATOMIC_SERVICE;
    // dual-mode: clone app's data dir is keyed by the effective (prefixed) name.
    std::string effectiveName = bundleName;
    if (DualModeHelper::IsDualModeDevice()) {
        if (appIndex == Constants::MAIN_APP_INDEX) {
            InnerBundleInfo info;
            if (dataMgr->FetchInnerBundleInfo(bundleName, info) && info.IsDualModeCloneApp()) {
                effectiveName = DualModeHelper::GetDualModeBundleName(bundleName);
            }
        }
    }
    if (InstalldClient::GetInstance()->CleanBundleDataDirByName(effectiveName, userId, appIndex,
        isAtomicService) != ERR_OK) {
        APP_LOGE("%{public}s, CleanBundleDataDirByName failed", bundleName.c_str());
        EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, false, true,
            callingUid, callingBundleName);
        return false;
    }
    EventReport::SendCleanCacheSysEventWithIndex(bundleName, userId, appIndex, false, false,
        callingUid, callingBundleName);
    return true;
}

bool BundleMgrHostImpl::RegisterBundleStatusCallback(const sptr<IBundleStatusCallback> &bundleStatusCallback)
{
    APP_LOGD("start RegisterBundleStatusCallback");
    if ((!bundleStatusCallback) || (bundleStatusCallback->GetBundleName().empty())) {
        APP_LOGE("the bundleStatusCallback is nullptr or bundleName empty");
        return false;
    }
    // check permission
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::LISTEN_BUNDLE_CHANGE)) {
        APP_LOGE("register bundle status callback failed due to lack of permission");
        return false;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->RegisterBundleStatusCallback(bundleStatusCallback);
}

bool BundleMgrHostImpl::RegisterBundleEventCallback(const sptr<IBundleEventCallback> &bundleEventCallback)
{
    APP_LOGD("begin to RegisterBundleEventCallback");
    if (bundleEventCallback == nullptr) {
        APP_LOGE("bundleEventCallback is null");
        return false;
    }
    auto uid = IPCSkeleton::GetCallingUid();
    if (uid != Constants::FOUNDATION_UID && uid != Constants::SUBFOUNDATION_UID) {
        APP_LOGE("verify calling uid failed, uid : %{public}d", uid);
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->RegisterBundleEventCallback(bundleEventCallback);
}

bool BundleMgrHostImpl::UnregisterBundleEventCallback(const sptr<IBundleEventCallback> &bundleEventCallback)
{
    APP_LOGD("begin to UnregisterBundleEventCallback");
    if (bundleEventCallback == nullptr) {
        APP_LOGE("bundleEventCallback is null");
        return false;
    }
    auto uid = IPCSkeleton::GetCallingUid();
    if (uid != Constants::FOUNDATION_UID && uid != Constants::SUBFOUNDATION_UID) {
        APP_LOGE("verify calling uid failed, uid : %{public}d", uid);
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->UnregisterBundleEventCallback(bundleEventCallback);
}

bool BundleMgrHostImpl::ClearBundleStatusCallback(const sptr<IBundleStatusCallback> &bundleStatusCallback)
{
    APP_LOGD("start ClearBundleStatusCallback");
    if (!bundleStatusCallback) {
        APP_LOGE("the bundleStatusCallback is nullptr");
        return false;
    }

    // check permission
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::LISTEN_BUNDLE_CHANGE)) {
        APP_LOGE("register bundle status callback failed due to lack of permission");
        return false;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->ClearBundleStatusCallback(bundleStatusCallback);
}

bool BundleMgrHostImpl::UnregisterBundleStatusCallback()
{
    APP_LOGD("start UnregisterBundleStatusCallback");
    // check permission
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::LISTEN_BUNDLE_CHANGE)) {
        APP_LOGE("register bundle status callback failed due to lack of permission");
        return false;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->UnregisterBundleStatusCallback();
}

ErrCode BundleMgrHostImpl::CheckIsDebugAppProvisionType(const std::string& bundleName, bool isAllBundle)
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_APPEXECFWK_INSTALLD_AOT_EXECUTE_FAILED;
    }
    std::vector<std::string> bundleNames;
    if (isAllBundle) {
        bundleNames = dataMgr->GetAllBundleName();
    } else {
        bundleNames = { bundleName };
    }
    for (const auto& name : bundleNames) {
        bool isDebuggable = false;
        dataMgr->IsDebuggableApplication(name, isDebuggable);
        if (!isDebuggable) {
            LOG_E(BMS_TAG_INSTALLER, "app provision type is not debug for bundle %{public}s", name.c_str());
            return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
        }
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::CompileProcessAOT(const std::string &bundleName, const std::string &compileMode,
    bool isAllBundle, std::vector<std::string> &compileResults)
{
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) ||
        !BundlePermissionMgr::IsSystemApp()) {
        if (!OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false) ||
            !BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_ALLOW_USE_BM)) {
            APP_LOGE_NOFUNC("CompileProcessAOT permission denied %{public}d %{public}d",
                IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
            return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
        }
        auto checkDebugResult = CheckIsDebugAppProvisionType(bundleName, isAllBundle);
        if (checkDebugResult != ERR_OK) {
            return checkDebugResult;
        }
    }
    return AOTHandler::GetInstance().HandleCompile(bundleName, compileMode, isAllBundle, compileResults);
}

bool BundleMgrHostImpl::CheckBundleExistInCurrentUser(const std::string &bundleName)
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    InnerBundleInfo innerBundleInfo;
    if (!dataMgr->FetchInnerBundleInfo(bundleName, innerBundleInfo)) {
        APP_LOGE("bundle %{public}s is not exist", bundleName.c_str());
        return false;
    }
    // Check the bundle against the current active user instead of the calling user:
    // system-side callers (bm tool via hdc shell, native SA) run as user 0 while the
    // target bundle is usually installed for the current active user.
    int32_t userId = AccountHelper::GetCurrentActiveUserId();
    if (userId == Constants::INVALID_USERID) {
        APP_LOGE("failed to get current active user");
        return false;
    }
    InnerBundleUserInfo innerBundleUserInfo;
    if (!innerBundleInfo.GetInnerBundleUserInfo(userId, innerBundleUserInfo)) {
        APP_LOGE("bundle %{public}s is not installed in current user %{public}d",
            bundleName.c_str(), userId);
        return false;
    }
    return true;
}

ErrCode BundleMgrHostImpl::CompileReset(const std::string &bundleName, bool isAllBundle)
{
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) ||
        !BundlePermissionMgr::IsSystemApp()) {
        if (!OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false) ||
            !BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_ALLOW_USE_BM)) {
            APP_LOGE_NOFUNC("CompileReset permission denied %{public}d %{public}d",
                IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
            return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
        }
        auto checkDebugResult = CheckIsDebugAppProvisionType(bundleName, isAllBundle);
        if (checkDebugResult != ERR_OK) {
            return checkDebugResult;
        }
    }
    if (!isAllBundle && !CheckBundleExistInCurrentUser(bundleName)) {
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    AOTHandler::GetInstance().HandleResetBundleAOT(bundleName, isAllBundle);
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::ResetAllAOT()
{
    int32_t uid = OHOS::IPCSkeleton::GetCallingUid();
    if (uid != Constants::CODE_SIGN_UID) {
        APP_LOGE("uid: %{public}d not code_sign", uid);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    AOTHandler::GetInstance().HandleResetAllAOT();
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::CopyAp(const std::string &bundleName, bool isAllBundle, std::vector<std::string> &results)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("CopyAp permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    return AOTHandler::GetInstance().HandleCopyAp(bundleName, isAllBundle, results);
}

bool BundleMgrHostImpl::DumpInfos(
    const DumpFlag flag, const std::string &bundleName, int32_t userId, std::string &result)
{
    if (!BundlePermissionMgr::CheckUserFromShell(userId)) {
        LOG_E(BMS_TAG_INSTALLER, "check shell user fail");
        return false;
    }
    const uint64_t callerToken = IPCSkeleton::GetCallingFullTokenID();
    bool hasPermission = false;
    if (BundlePermissionMgr::IsCliToolCalling(callerToken)) {
        // Cli tool callers require GET_ALL_BUNDLE_INFO or GET_INSTALLED_BUNDLE_LIST.
        hasPermission = BundlePermissionMgr::VerifyCallingPermissionsForAll({
            Constants::PERMISSION_GET_ALL_BUNDLE_INFO,
            Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST
        });
    } else {
        // Non-cli callers require GET_ALL_BUNDLE_INFO, GET_INSTALLED_BUNDLE_LIST
        // or GET_BUNDLE_INFO_PRIVILEGED.
        hasPermission = BundlePermissionMgr::VerifyCallingPermissionsForAll({
            Constants::PERMISSION_GET_ALL_BUNDLE_INFO,
            Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST,
            Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED
        });
    }
    if (!hasPermission) {
        APP_LOGE_NOFUNC("DumpInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }

    bool ret = false;
    switch (flag) {
        case DumpFlag::DUMP_BUNDLE_LIST: {
            ret = DumpAllBundleInfoNames(userId, result);
            break;
        }
        case DumpFlag::DUMP_DEBUG_BUNDLE_LIST: {
            ret = DumpDebugBundleInfoNames(userId, result);
            break;
        }
        case DumpFlag::DUMP_BUNDLE_INFO: {
            ret = DumpBundleInfo(bundleName, userId, result);
            break;
        }
        case DumpFlag::DUMP_SHORTCUT_INFO: {
            ret = DumpShortcutInfo(bundleName, userId, result);
            break;
        }
        case DumpFlag::DUMP_BUNDLE_LABEL: {
            ret = GetLabelByBundleName(bundleName, userId, result);
            break;
        }
        case DumpFlag::DUMP_LABEL_LIST: {
            ret = GetAllBundleLabel(userId, result);
            break;
        }
        default:
            APP_LOGE("dump flag error");
            break;
    }
    return ret;
}

bool BundleMgrHostImpl::DumpAllBundleInfoNames(int32_t userId, std::string &result)
{
    APP_LOGD("DumpAllBundleInfoNames begin");
    if (userId != Constants::ALL_USERID) {
        return DumpAllBundleInfoNamesByUserId(userId, result);
    }

    auto userIds = GetExistsCommonUserIs();
    for (auto userId : userIds) {
        DumpAllBundleInfoNamesByUserId(userId, result);
    }

    APP_LOGD("DumpAllBundleInfoNames success");
    return true;
}

bool BundleMgrHostImpl::DumpAllBundleInfoNamesByUserId(int32_t userId, std::string &result)
{
    APP_LOGI("DumpAllBundleInfoNamesByUserId begin");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }

    std::vector<std::string> bundleNames;
    if (!dataMgr->GetBundleList(bundleNames, userId)) {
        APP_LOGE("get bundle list failed by userId(%{public}d)", userId);
        return false;
    }

    result.append("ID: ");
    result.append(std::to_string(userId));
    result.append(":\n");
    for (const auto &name : bundleNames) {
        result.append("\t");
        result.append(name);
        result.append("\n");
    }
    APP_LOGI("DumpAllBundleInfoNamesByUserId successfully");
    return true;
}

bool BundleMgrHostImpl::DumpDebugBundleInfoNames(int32_t userId, std::string &result)
{
    APP_LOGD("DumpDebugBundleInfoNames begin");
    if (userId != Constants::ALL_USERID) {
        return DumpDebugBundleInfoNamesByUserId(userId, result);
    }

    auto userIds = GetExistsCommonUserIs();
    for (auto userId : userIds) {
        DumpDebugBundleInfoNamesByUserId(userId, result);
    }

    APP_LOGD("DumpDebugBundleInfoNames success");
    return true;
}

bool BundleMgrHostImpl::DumpDebugBundleInfoNamesByUserId(int32_t userId, std::string &result)
{
    APP_LOGD("DumpDebugBundleInfoNamesByUserId begin");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }

    std::vector<std::string> bundleNames;
    if (!dataMgr->GetDebugBundleList(bundleNames, userId)) {
        APP_LOGE("get debug bundle list failed by userId(%{public}d)", userId);
        return false;
    }

    result.append("ID: ");
    result.append(std::to_string(userId));
    result.append(":\n");
    for (const auto &name : bundleNames) {
        result.append("\t");
        result.append(name);
        result.append("\n");
    }
    APP_LOGD("DumpDebugBundleInfoNamesByUserId successfully");
    return true;
}

bool BundleMgrHostImpl::GetBundleInfoForDump(const std::shared_ptr<BundleDataMgr> &dataMgr,
    const std::string &bundleName, int32_t flags, BundleInfo &bundleInfo, int32_t userId)
{
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    if (dataMgr->GetBundleInfo(bundleName, flags, bundleInfo, userId)) {
        return true;
    }
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    return bmsExtensionClient->GetBundleInfo(bundleName, flags, bundleInfo, userId) == ERR_OK;
}

bool BundleMgrHostImpl::GetShortcutInfosForDump(
    const std::string &bundleName, int32_t userId, std::vector<ShortcutInfo> &shortcutInfos)
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetShortcutInfos(bundleName, userId, shortcutInfos);
}

bool BundleMgrHostImpl::DumpBundleInfo(
    const std::string &bundleName, int32_t userId, std::string &result)
{
    APP_LOGD("DumpBundleInfo begin");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    BundleType bundleType;
    if (dataMgr->GetBundleType(bundleName, bundleType) && bundleType == BundleType::SKILL) {
        APP_LOGW("DumpBundleInfo skip skill bundle: %{public}s", bundleName.c_str());
        return false;
    }
    std::vector<InnerBundleUserInfo> innerBundleUserInfos;
    InnerBundleUserInfo innerBundleUserInfo;
    if (!GetBundleUserInfo(bundleName, userId, innerBundleUserInfo) &&
        !GetBundleUserInfo(bundleName, Constants::DEFAULT_USERID, innerBundleUserInfo) &&
        !GetBundleUserInfo(bundleName, Constants::U1, innerBundleUserInfo)) {
        APP_LOGE("get all userInfos in bundle(%{public}s) failed", bundleName.c_str());
        return false;
    }
    innerBundleUserInfos.emplace_back(innerBundleUserInfo);
    std::unordered_map<std::string, PluginBundleInfo> pluginBundleInfos;
    if (!GetPluginBundleInfo(bundleName, userId, pluginBundleInfos) &&
        !GetPluginBundleInfo(bundleName, Constants::DEFAULT_USERID, pluginBundleInfos) &&
        !GetPluginBundleInfo(bundleName, Constants::U1, pluginBundleInfos)) {
        APP_LOGE("get plugin info in bundle(%{public}s) failed", bundleName.c_str());
    }
    BundleInfo bundleInfo;
    const int32_t flags =
        BundleFlag::GET_BUNDLE_WITH_ABILITIES |
        BundleFlag::GET_BUNDLE_WITH_REQUESTED_PERMISSION |
        BundleFlag::GET_BUNDLE_WITH_EXTENSION_INFO |
        BundleFlag::GET_BUNDLE_WITH_HASH_VALUE |
        BundleFlag::GET_BUNDLE_WITH_MENU |
        BundleFlag::GET_BUNDLE_WITH_ROUTER_MAP;
    if (!GetBundleInfoForDump(dataMgr, bundleName, flags, bundleInfo, userId)) {
        APP_LOGE("get bundleInfo(%{public}s) failed", bundleName.c_str());
        return false;
    }

    result.append(bundleName);
    result.append(":\n");
    nlohmann::json jsonObject = bundleInfo;
    jsonObject.erase("abilityInfos");
    jsonObject.erase("signatureInfo");
    jsonObject.erase("extensionAbilityInfo");
    jsonObject["applicationInfo"] = bundleInfo.applicationInfo;
    jsonObject["userInfo"] = innerBundleUserInfos;
    jsonObject["appIdentifier"] = bundleInfo.signatureInfo.appIdentifier;
    jsonObject["pluginBundleInfos"] = pluginBundleInfos;
    std::string dumpResult;
    if (!ExceptionUtil::GetInstance().SafeDump(jsonObject, dumpResult, Constants::DUMP_INDENT)) {
        APP_LOGE_NOFUNC("dump %{public}s failed", bundleName.c_str());
        return false;
    }
    result.append(dumpResult);
    result.append("\n");
    APP_LOGD("DumpBundleInfo success with bundleName %{public}s", bundleName.c_str());
    return true;
}

bool BundleMgrHostImpl::DumpShortcutInfo(
    const std::string &bundleName, int32_t userId, std::string &result)
{
    APP_LOGD("DumpShortcutInfo begin");
    std::vector<ShortcutInfo> shortcutInfos;
    if (userId == Constants::ALL_USERID) {
        std::vector<InnerBundleUserInfo> innerBundleUserInfos;
        if (!GetBundleUserInfos(bundleName, innerBundleUserInfos)) {
            APP_LOGE("get all userInfos in bundle(%{public}s) failed", bundleName.c_str());
            return false;
        }
        userId = innerBundleUserInfos.begin()->bundleUserInfo.userId;
    }

    if (!GetShortcutInfosForDump(bundleName, userId, shortcutInfos)) {
        APP_LOGE("get all shortcut info by bundle(%{public}s) failed", bundleName.c_str());
        return false;
    }

    result.append("shortcuts");
    result.append(":\n");
    for (const auto &info : shortcutInfos) {
        result.append("\"shortcut\"");
        result.append(":\n");
        nlohmann::json jsonObject = info;
        std::string dumpResult;
        if (!ExceptionUtil::GetInstance().SafeDump(jsonObject, dumpResult, Constants::DUMP_INDENT)) {
            APP_LOGE_NOFUNC("dump shortcut failed");
            return false;
        }
        result.append(dumpResult);
        result.append("\n");
    }
    APP_LOGD("DumpShortcutInfo success with bundleName %{public}s", bundleName.c_str());
    return true;
}

ErrCode BundleMgrHostImpl::IsModuleRemovable(const std::string &bundleName, const std::string &moduleName,
    bool &isRemovable)
{
    // check permission
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE("IsModuleRemovable failed due to lack of permission");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    int32_t userId = AccountHelper::GetUserIdByCallerType();
    return dataMgr->IsModuleRemovable(bundleName, moduleName, isRemovable, userId);
}

bool BundleMgrHostImpl::SetModuleRemovable(const std::string &bundleName, const std::string &moduleName, bool isEnable)
{
    // check permission
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return false;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE("SetModuleRemovable failed due to lack of permission");
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    int32_t userId = AccountHelper::GetUserIdByCallerType();
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    return dataMgr->SetModuleRemovable(bundleName, moduleName, isEnable, userId, callingUid);
}

bool BundleMgrHostImpl::GetModuleUpgradeFlag(const std::string &bundleName, const std::string &moduleName)
{
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_INSTALL_BUNDLE)) {
        APP_LOGE("GetModuleUpgradeFlag failed due to lack of permission");
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetModuleUpgradeFlag(bundleName, moduleName);
}

ErrCode BundleMgrHostImpl::SetModuleUpgradeFlag(const std::string &bundleName,
    const std::string &moduleName, int32_t upgradeFlag)
{
    // check permission
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_INSTALL_BUNDLE)) {
        APP_LOGE("SetModuleUpgradeFlag failed due to lack of permission");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    return dataMgr->SetModuleUpgradeFlag(bundleName, moduleName, upgradeFlag);
}

//Only check whether the application is a debug app, with minimal risk and no permission control required.
ErrCode BundleMgrHostImpl::IsDebuggableApplication(const std::string &bundleName, bool &isDebuggable)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("start IsDebuggableApplication, bundleName : %{public}s", bundleName.c_str());

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_SERVICE_NOT_READY;
    }
    return dataMgr->IsDebuggableApplication(bundleName, isDebuggable);
}

ErrCode BundleMgrHostImpl::IsApplicationEnabled(const std::string &bundleName, bool &isEnable)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("start IsApplicationEnabled, bundleName : %{public}s", bundleName.c_str());
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_SERVICE_NOT_READY;
    }
    return dataMgr->IsApplicationEnabled(bundleName, 0, isEnable);
}

ErrCode BundleMgrHostImpl::IsCloneApplicationEnabled(const std::string &bundleName, int32_t appIndex, bool &isEnable)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("start IsCloneApplicationEnabled, bundleName: %{public}s appIndex: %{public}d",
        bundleName.c_str(), appIndex);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_SERVICE_NOT_READY;
    }
    return dataMgr->IsApplicationEnabled(bundleName, appIndex, isEnable);
}


ErrCode BundleMgrHostImpl::HandleKillProcess(const std::string &bundleName, int32_t userId, int32_t appIndex,
    bool isEnable, bool killProcess)
{
    if (killProcess && !isEnable) {
        auto appMgrClient = DelayedSingleton<AppMgrClient>::GetInstance();
        if (appMgrClient == nullptr) {
            APP_LOGE("AppMgrClient is nullptr, kill app process failed");
            return ERR_APPEXECFWK_NULL_PTR;
        }
        APP_LOGD("kill process, -n %{public}s -u %{public}d -i %{public}d", bundleName.c_str(), userId, appIndex);
        std::string identity = IPCSkeleton::ResetCallingIdentity();
        auto ret = appMgrClient->KillApplicationWithUserId(bundleName, userId, appIndex);
        IPCSkeleton::SetCallingIdentity(identity);
        if (ret != ERR_OK) {
            APP_LOGE("kill app process failed");
            return ERR_APPEXECFWK_KILL_PROCESS_FAILED;
        }
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::SetApplicationEnabled(const std::string &bundleName, bool isEnable, int32_t userId,
    bool killProcess)
{
    BUNDLE_MANAGER_HITRACE_CHAIN_NAME("SetApplicationEnabled", HITRACE_FLAG_INCLUDE_ASYNC);
    std::string caller = GetCallerName();
    APP_LOGW_NOFUNC("SetApplicationEnabled %{public}s %{public}d %{public}d caller:%{public}s kill:%{public}d",
        bundleName.c_str(), isEnable, userId, caller.c_str(), killProcess);
    if (userId == Constants::UNSPECIFIED_USERID) {
        userId = BundleUtil::GetUserIdByCallingUid();
    }
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_CHANGE_ABILITY_ENABLED_STATE)) {
        APP_LOGE_NOFUNC("SetApplicationEnabled permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        EventReport::SendComponentStateSysEventForException(bundleName, "", userId, isEnable, 0, caller,
            GetDualModePolicyForEvent(bundleName));
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::CheckUserFromShell(userId)) {
        LOG_E(BMS_TAG_INSTALLER, "check shell user fail");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!CheckCanSetEnable(bundleName)) {
        APP_LOGE("bundle in white-list");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto checkResult = CheckAppDisableForbidden(bundleName, userId, 0, isEnable);
    if (checkResult != ERR_OK) {
        return checkResult;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        EventReport::SendComponentStateSysEventForException(bundleName, "", userId, isEnable, 0, caller);
        return ERR_APPEXECFWK_SERVICE_NOT_READY;
    }
    int32_t deviceModeDistributionPolicy = GetDualModePolicyForEvent(bundleName);

    bool stateChanged = false;
    auto ret = dataMgr->SetApplicationEnabled(bundleName, 0, isEnable, caller, userId, stateChanged);
    if (ret != ERR_OK) {
        APP_LOGE("Set application(%{public}s) enabled value faile", bundleName.c_str());
        EventReport::SendComponentStateSysEventForException(bundleName, "", userId, isEnable, 0, caller,
            deviceModeDistributionPolicy);
        return ret;
    }
    if (HandleKillProcess(bundleName, userId, 0, isEnable, killProcess) != ERR_OK) {
        APP_LOGE("kill process fail, -n %{public}s -u %{public}d -e %{public}d -k %{public}d",
            bundleName.c_str(), userId, isEnable, killProcess);
        EventReport::SendComponentStateSysEventForException(bundleName, "", userId, isEnable, 0,
            caller + "_" + KILL_PROCESS_FAILED_MSG, deviceModeDistributionPolicy);
    }

    EventReport::SendComponentStateSysEvent(
        bundleName, "", userId, isEnable, 0, caller, deviceModeDistributionPolicy);

    // If state did not change, return directly
    if (!stateChanged) {
        return ERR_OK;
    }
    
    InnerBundleInfo innerBundleInfo;
    if (!dataMgr->FetchInnerBundleInfo(bundleName, innerBundleInfo)) {
        APP_LOGE("get innerBundleInfo fail");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    InnerBundleUserInfo innerBundleUserInfo;
    if (!GetBundleUserInfo(bundleName, userId, innerBundleUserInfo)) {
        APP_LOGE("Get calling userInfo in bundle(%{public}s) failed", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    NotifyBundleEvents installRes = {
        .type = NotifyType::APPLICATION_ENABLE,
        .changeType = isEnable ? ChangeType::SET_APPLICATION_ENABLE : ChangeType::SET_APPLICATION_DISABLE,
        .resultCode = ERR_OK,
        .accessTokenId = innerBundleUserInfo.accessTokenId,
        .uid = innerBundleUserInfo.uid,
        .bundleName = bundleName,
        .appDistributionType = innerBundleInfo.GetAppDistributionType(),
    };
    std::string identity = IPCSkeleton::ResetCallingIdentity();
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    commonEventMgr->NotifyBundleStatus(installRes, dataMgr);
    IPCSkeleton::SetCallingIdentity(identity);
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::SetCloneApplicationEnabled(
    const std::string &bundleName, int32_t appIndex, bool isEnable, int32_t userId, bool killProcess)
{
    BUNDLE_MANAGER_HITRACE_CHAIN_NAME("SetCloneApplicationEnabled", HITRACE_FLAG_INCLUDE_ASYNC);
    std::string caller = GetCallerName();
    APP_LOGW_NOFUNC(
        "SetCloneApplicationEnabled param %{public}s %{public}d %{public}d %{public}d caller:%{public}s k:%{public}d",
        bundleName.c_str(), appIndex, isEnable, userId, caller.c_str(), killProcess);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_CHANGE_ABILITY_ENABLED_STATE)) {
        APP_LOGE_NOFUNC("SetCloneApplicationEnabled permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        EventReport::SendComponentStateSysEventForException(bundleName, "", userId, isEnable, appIndex, caller,
            GetDualModePolicyForEvent(bundleName));
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (userId == Constants::UNSPECIFIED_USERID) {
        userId = BundleUtil::GetUserIdByCallingUid();
    }
    auto checkResult = CheckAppDisableForbidden(bundleName, userId, appIndex, isEnable);
    if (checkResult != ERR_OK) {
        return checkResult;
    }
    APP_LOGD("verify permission success, begin to SetCloneApplicationEnabled");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        EventReport::SendComponentStateSysEventForException(bundleName, "", userId, isEnable, appIndex, caller);
        return ERR_APPEXECFWK_SERVICE_NOT_READY;
    }
    int32_t deviceModeDistributionPolicy = GetDualModePolicyForEvent(bundleName);

    bool stateChanged = false;
    auto ret = dataMgr->SetApplicationEnabled(bundleName, appIndex, isEnable, caller, userId, stateChanged);
    if (ret != ERR_OK) {
        APP_LOGE("Set application(%{public}s) enabled value fail", bundleName.c_str());
        EventReport::SendComponentStateSysEventForException(bundleName, "", userId, isEnable, appIndex, caller,
            deviceModeDistributionPolicy);
        return ret;
    }

    if (HandleKillProcess(bundleName, userId, appIndex, isEnable, killProcess) != ERR_OK) {
        APP_LOGE("kill process fail, -n %{public}s -u %{public}d -i %{public}d -e %{public}d -k %{public}d",
            bundleName.c_str(), userId, appIndex, isEnable, killProcess);
        EventReport::SendComponentStateSysEventForException(bundleName, "", userId, isEnable, appIndex,
            caller + "_" + KILL_PROCESS_FAILED_MSG, deviceModeDistributionPolicy);
    }

    EventReport::SendComponentStateSysEvent(
        bundleName, "", userId, isEnable, appIndex, caller, deviceModeDistributionPolicy);

    // If state did not change, return directly
    if (!stateChanged) {
        APP_LOGD("SetCloneApplicationEnabled finish");
        return ERR_OK;
    }

    InnerBundleInfo innerBundleInfo;
    if (!dataMgr->FetchInnerBundleInfo(bundleName, innerBundleInfo)) {
        APP_LOGE("get innerBundleInfo fail");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    InnerBundleUserInfo innerBundleUserInfo;
    if (!GetBundleUserInfo(bundleName, userId, innerBundleUserInfo)) {
        APP_LOGE("Get calling userInfo in bundle(%{public}s) failed", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    NotifyBundleEvents installRes = {
        .type = NotifyType::APPLICATION_ENABLE,
        .changeType = isEnable ? ChangeType::SET_APPLICATION_ENABLE : ChangeType::SET_APPLICATION_DISABLE,
        .resultCode = ERR_OK,
        .accessTokenId = innerBundleUserInfo.accessTokenId,
        .uid = innerBundleUserInfo.uid,
        .appIndex = appIndex,
        .bundleName = bundleName,
        .appDistributionType = innerBundleInfo.GetAppDistributionType(),
    };
    NotifyBundleStatus(installRes);
    APP_LOGD("SetCloneApplicationEnabled finish");
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::BatchSetApplicationEnabled(int32_t userId, int32_t enableAppIndex,
    int32_t disableAppIndex, bool killProcess, bool needSendEvent)
{
    BUNDLE_MANAGER_HITRACE_CHAIN_NAME("BatchSetApplicationEnabled", HITRACE_FLAG_INCLUDE_ASYNC);
    APP_LOGD("BatchSetApplicationEnabled userId=%{public}d, enableAppIndex=%{public}d, "
        "disableAppIndex=%{public}d, killProcess=%{public}d, needSendEvent=%{public}d",
        userId, enableAppIndex, disableAppIndex, killProcess, needSendEvent);

    if (userId == Constants::UNSPECIFIED_USERID) {
        userId = BundleUtil::GetUserIdByCallingUid();
    }

    auto permRet = CheckBatchSetPermission(userId);
    if (permRet != ERR_OK) {
        EventReport::SendComponentStateSysEventForException(
            "", "", userId, false, enableAppIndex, "batch_permission_denied");
        return permRet;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        EventReport::SendComponentStateSysEventForException(
            "", "", userId, false, enableAppIndex, "batch_dataMgr_null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (!dataMgr->HasUserId(userId)) {
        APP_LOGE("userId %{public}d does not exist", userId);
        EventReport::SendComponentStateSysEventForException(
            "", "", userId, false, enableAppIndex, "batch_userId_not_exist");
        return ERR_APPEXECFWK_USER_NOT_EXIST;
    }

    bool skipDisableForbidden = BundlePermissionMgr::IsNativeTokenTypeOnly();
    return dataMgr->BatchSetApplicationEnabled(
        userId, enableAppIndex, disableAppIndex, GetCallerName(), killProcess, needSendEvent,
        skipDisableForbidden);
}

ErrCode BundleMgrHostImpl::CheckBatchSetPermission(int32_t userId)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_CHANGE_ABILITY_ENABLED_STATE)) {
        APP_LOGE("verify permission failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!CheckAcrossUserPermission(userId)) {
        APP_LOGE("verify permission across local account failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::IsAbilityEnabled(const AbilityInfo &abilityInfo, bool &isEnable)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("start IsAbilityEnabled");
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_SERVICE_NOT_READY;
    }
    return dataMgr->IsAbilityEnabled(abilityInfo, 0, isEnable);
}

ErrCode BundleMgrHostImpl::IsCloneAbilityEnabled(const AbilityInfo &abilityInfo, int32_t appIndex, bool &isEnable)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("start IsCloneAbilityEnabled");
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_SERVICE_NOT_READY;
    }
    return dataMgr->IsAbilityEnabled(abilityInfo, appIndex, isEnable);
}

ErrCode BundleMgrHostImpl::SetAbilityEnabled(const AbilityInfo &abilityInfo, bool isEnabled, int32_t userId)
{
    BUNDLE_MANAGER_HITRACE_CHAIN_NAME("SetAbilityEnabled", HITRACE_FLAG_INCLUDE_ASYNC);
    std::string caller = GetCallerName();
    APP_LOGW_NOFUNC("SetAbilityEnabled %{public}s %{public}d %{public}d caller:%{public}s",
        abilityInfo.name.c_str(), isEnabled, userId, caller.c_str());
    if (userId == Constants::UNSPECIFIED_USERID) {
        userId = BundleUtil::GetUserIdByCallingUid();
    }
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_CHANGE_ABILITY_ENABLED_STATE)) {
        APP_LOGE_NOFUNC("SetAbilityEnabled permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        EventReport::SendComponentStateSysEventForException(abilityInfo.bundleName, abilityInfo.name,
            userId, isEnabled, 0, caller, GetDualModePolicyForEvent(abilityInfo.bundleName));
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::CheckUserFromShell(userId)) {
        LOG_E(BMS_TAG_INSTALLER, "check shell user fail");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!CheckCanSetEnable(abilityInfo.bundleName)) {
        APP_LOGE("bundle in white-list");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto checkResult = CheckAppDisableForbidden(abilityInfo.bundleName, userId, 0, isEnabled);
    if (checkResult != ERR_OK) {
        return checkResult;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        EventReport::SendComponentStateSysEventForException(abilityInfo.bundleName, abilityInfo.name,
            userId, isEnabled, 0, caller);
        return ERR_APPEXECFWK_SERVICE_NOT_READY;
    }
    int32_t deviceModeDistributionPolicy = GetDualModePolicyForEvent(abilityInfo.bundleName);

    bool stateChanged = false;
    auto ret = dataMgr->SetAbilityEnabled(abilityInfo, 0, isEnabled, userId, stateChanged);
    if (ret != ERR_OK) {
        APP_LOGE("Set ability(%{public}s) enabled value failed", abilityInfo.bundleName.c_str());
        EventReport::SendComponentStateSysEventForException(abilityInfo.bundleName, abilityInfo.name,
            userId, isEnabled, 0, caller, deviceModeDistributionPolicy);
        return ret;
    }

    EventReport::SendComponentStateSysEvent(
        abilityInfo.bundleName, abilityInfo.name, userId, isEnabled, 0, caller, deviceModeDistributionPolicy);

    // If state did not change, return directly
    if (!stateChanged) {
        return ERR_OK;
    }

    InnerBundleInfo innerBundleInfo;
    if (!dataMgr->FetchInnerBundleInfo(abilityInfo.bundleName, innerBundleInfo)) {
        APP_LOGE("get innerBundleInfo fail");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    InnerBundleUserInfo innerBundleUserInfo;
    if (!GetBundleUserInfo(abilityInfo.bundleName, userId, innerBundleUserInfo)) {
        APP_LOGE("Get calling userInfo in bundle(%{public}s) failed", abilityInfo.bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    NotifyBundleEvents installRes = {
        .type = NotifyType::APPLICATION_ENABLE,
        .resultCode = ERR_OK,
        .accessTokenId = innerBundleUserInfo.accessTokenId,
        .uid = innerBundleUserInfo.uid,
        .bundleName = abilityInfo.bundleName,
        .abilityName = abilityInfo.name,
        .appDistributionType = innerBundleInfo.GetAppDistributionType(),
    };
    NotifyBundleStatus(installRes);
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::SetCloneAbilityEnabled(const AbilityInfo &abilityInfo,
    int32_t appIndex, bool isEnabled, int32_t userId)
{
    BUNDLE_MANAGER_HITRACE_CHAIN_NAME("SetCloneAbilityEnabled", HITRACE_FLAG_INCLUDE_ASYNC);
    std::string caller = GetCallerName();
    APP_LOGW_NOFUNC("SetCloneAbilityEnabled %{public}s %{public}d %{public}d %{public}d caller:%{public}s",
        abilityInfo.name.c_str(), appIndex, isEnabled, userId, caller.c_str());
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_CHANGE_ABILITY_ENABLED_STATE)) {
        APP_LOGE_NOFUNC("SetCloneAbilityEnabled permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        EventReport::SendComponentStateSysEventForException(abilityInfo.bundleName, abilityInfo.name,
            userId, isEnabled, appIndex, caller, GetDualModePolicyForEvent(abilityInfo.bundleName));
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (userId == Constants::UNSPECIFIED_USERID) {
        userId = BundleUtil::GetUserIdByCallingUid();
    }
    auto checkResult = CheckAppDisableForbidden(abilityInfo.bundleName, userId, appIndex, isEnabled);
    if (checkResult != ERR_OK) {
        return checkResult;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        EventReport::SendComponentStateSysEventForException(abilityInfo.bundleName, abilityInfo.name,
            userId, isEnabled, appIndex, caller);
        return ERR_APPEXECFWK_SERVICE_NOT_READY;
    }
    int32_t deviceModeDistributionPolicy = GetDualModePolicyForEvent(abilityInfo.bundleName);

    bool stateChanged = false;
    auto ret = dataMgr->SetAbilityEnabled(abilityInfo, appIndex, isEnabled, userId, stateChanged);
    if (ret != ERR_OK) {
        APP_LOGE("Set ability(%{public}s) enabled value failed", abilityInfo.bundleName.c_str());
        EventReport::SendComponentStateSysEventForException(abilityInfo.bundleName, abilityInfo.name,
            userId, isEnabled, appIndex, caller, deviceModeDistributionPolicy);
        return ret;
    }

    EventReport::SendComponentStateSysEvent(
        abilityInfo.bundleName, abilityInfo.name, userId, isEnabled, appIndex, caller,
        deviceModeDistributionPolicy);

    // If state did not change, return directly
    if (!stateChanged) {
        return ERR_OK;
    }

    InnerBundleInfo innerBundleInfo;
    if (!dataMgr->FetchInnerBundleInfo(abilityInfo.bundleName, innerBundleInfo)) {
        APP_LOGE("get innerBundleInfo fail");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    InnerBundleUserInfo innerBundleUserInfo;
    if (!GetBundleUserInfo(abilityInfo.bundleName, userId, innerBundleUserInfo)) {
        APP_LOGE("Get calling userInfo in bundle(%{public}s) failed", abilityInfo.bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    NotifyBundleEvents installRes = {
        .type = NotifyType::APPLICATION_ENABLE,
        .resultCode = ERR_OK,
        .accessTokenId = innerBundleUserInfo.accessTokenId,
        .uid = innerBundleUserInfo.uid,
        .appIndex = appIndex,
        .bundleName = abilityInfo.bundleName,
        .abilityName = abilityInfo.name,
        .appDistributionType = innerBundleInfo.GetAppDistributionType(),
    };
    NotifyBundleStatus(installRes);
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::SetAbilityFileTypesForSelf(const std::string &moduleName, const std::string &abilityName,
    const std::vector<std::string> &fileTypes)
{
    LOG_I(BMS_TAG_QUERY, "SetAbilityFileTypesForSelf -m:%{public}s, -a:%{public}s",
        moduleName.c_str(), abilityName.c_str());
    ErrCode paramRet = ParamValidator::ValidateAbilityFileTypes(moduleName, abilityName, fileTypes);
    if (paramRet != ERR_OK) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "ValidateAbilityFileTypes failed, ret:%{public}d", paramRet);
        return paramRet;
    }

    if (!BundlePermissionMgr::IsSystemApp()) {
        LOG_E(BMS_TAG_QUERY, "non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_MANAGE_SELF_SKILLS)) {
        APP_LOGE_NOFUNC("SetAbilityFileTypesForSelf permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::string bundleName;
    ErrCode ret = dataMgr->GetNameForUid(IPCSkeleton::GetCallingUid(), bundleName);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_QUERY, "GetNameForUid failed:%{public}d", ret);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->SetAbilityFileTypes(bundleName, moduleName, abilityName, fileTypes);
}

sptr<IBundleInstaller> BundleMgrHostImpl::GetBundleInstaller()
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("start GetBundleInstaller");
    if (!VerifySystemApi() &&
        !BundlePermissionMgr::VerifyCliToolInstall()) {
        if (!OHOS::system::GetBoolParameter(ServiceConstants::DEVELOPERMODE_STATE, false)) {
            APP_LOGE("developer mode is not on, non-system app calling system api");
            return nullptr;
        }
        if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_ALLOW_USE_BM)) {
            APP_LOGE_NOFUNC("GetBundleInstaller permission denied %{public}d %{public}d",
                IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
            return nullptr;
        }
    }
    return DelayedSingleton<BundleMgrService>::GetInstance()->GetBundleInstaller();
}

sptr<ILocalPluginInstaller> BundleMgrHostImpl::GetLocalPluginInstaller()
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("start GetLocalPluginInstaller");
    auto installerHost = DelayedSingleton<BundleMgrService>::GetInstance()->GetLocalPluginInstaller();
    if (installerHost == nullptr) {
        APP_LOGE("installerHost is nullptr");
        return nullptr;
    }
    return installerHost;
}

sptr<IBundleUserMgr> BundleMgrHostImpl::GetBundleUserMgr()
{
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    if (callingUid != ServiceConstants::ACCOUNT_UID) {
        APP_LOGE("invalid calling uid %{public}d to GetbundleUserMgr", callingUid);
        return nullptr;
    }
    return DelayedSingleton<BundleMgrService>::GetInstance()->GetBundleUserMgr();
}

sptr<IVerifyManager> BundleMgrHostImpl::GetVerifyManager()
{
    return DelayedSingleton<BundleMgrService>::GetInstance()->GetVerifyManager();
}

sptr<IExtendResourceManager> BundleMgrHostImpl::GetExtendResourceManager()
{
    return DelayedSingleton<BundleMgrService>::GetInstance()->GetExtendResourceManager();
}

bool BundleMgrHostImpl::GetAllFormsInfo(std::vector<FormInfo> &formInfos)
{
    APP_LOGD("start GetAllFormsInfo");
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetAllFormsInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetAllFormsInfo(formInfos);
}

bool BundleMgrHostImpl::GetFormsInfoByApp(const std::string &bundleName, std::vector<FormInfo> &formInfos)
{
    APP_LOGD("start GetFormsInfoByApp, bundleName : %{public}s", bundleName.c_str());
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetFormsInfoByApp permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetFormsInfoByApp(bundleName, formInfos);
}

bool BundleMgrHostImpl::GetFormsInfoByModule(
    const std::string &bundleName, const std::string &moduleName, std::vector<FormInfo> &formInfos)
{
    APP_LOGD("start GetFormsInfoByModule, bundleName : %{public}s, moduleName : %{public}s",
        bundleName.c_str(), moduleName.c_str());
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetFormsInfoByModule permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetFormsInfoByModule(bundleName, moduleName, formInfos);
}

bool BundleMgrHostImpl::GetShortcutInfos(
    const std::string &bundleName, std::vector<ShortcutInfo> &shortcutInfos)
{
    int32_t currentUserId = AccountHelper::GetUserIdByCallerType();
    APP_LOGD("current active userId is %{public}d", currentUserId);
    if (currentUserId == Constants::INVALID_USERID) {
        APP_LOGW("current userId is invalid");
        return false;
    }

    return GetShortcutInfos(bundleName, currentUserId, shortcutInfos);
}

bool BundleMgrHostImpl::GetShortcutInfos(
    const std::string &bundleName, int32_t userId, std::vector<ShortcutInfo> &shortcutInfos)
{
    APP_LOGD("start GetShortcutInfos, bundleName : %{public}s, userId : %{public}d", bundleName.c_str(), userId);
    // API9 need to be system app otherwise return empty data
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        APP_LOGD("non-system app calling system api");
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetShortcutInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    APP_LOGD("verify permission success, begin to GetShortcutInfos");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetShortcutInfos(bundleName, userId, shortcutInfos);
}

ErrCode BundleMgrHostImpl::GetShortcutInfoV9(const std::string &bundleName,
    std::vector<ShortcutInfo> &shortcutInfos, int32_t userId)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetShortcutInfoV9 permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("GetShortcutInfoV9 permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode ret = dataMgr->GetShortcutInfoV9(bundleName, userId, shortcutInfos);
    if (ret == ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST && !bundleName.empty() && BundleUtil::IsVmEnabled()) {
        int32_t resolvedUserId = dataMgr->GetUserId(userId);
        ret = QueryShortcutInfosFromExtension(bundleName, resolvedUserId, shortcutInfos);
    }
    return ret;
}

ErrCode BundleMgrHostImpl::QueryShortcutInfosFromExtension(const std::string &bundleName, int32_t userId,
    std::vector<ShortcutInfo> &shortcutInfos)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    std::vector<ShortcutInfo> extShortcutInfos;
    ErrCode extRet = bmsExtensionDataMgr.GetShortcutInfos(bundleName, userId, extShortcutInfos);
    if (extRet == ERR_OK) {
        shortcutInfos = std::move(extShortcutInfos);
        APP_LOGD("GetShortcutInfos from BMSExt success, bundleName:%{public}s, size:%{public}zu",
            bundleName.c_str(), shortcutInfos.size());
    } else {
        APP_LOGE("GetShortcutInfos from BMSExt failed, bundleName:%{public}s, extRet:%{public}d",
            bundleName.c_str(), extRet);
    }
    return extRet;
}

ErrCode BundleMgrHostImpl::GetAllDesktopShortcutInfoFromExtension(int32_t userId,
    std::vector<ShortcutInfo> &shortcutInfos)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode extRet = bmsExtensionDataMgr.GetAllDesktopShortcutInfos(userId, shortcutInfos);
    if (extRet == ERR_OK) {
        APP_LOGD("GetAllDesktopShortcutInfos from BMSExt success, size:%{public}zu", shortcutInfos.size());
    } else {
        APP_LOGE_NOFUNC("GetAllDesktopShortcutInfos from BMSExt failed, extRet:%{public}d", extRet);
    }
    return extRet;
}

ErrCode BundleMgrHostImpl::AddDesktopShortcutInfoFromExtension(const ShortcutInfo &shortcutInfo, int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode extRet = bmsExtensionDataMgr.AddDesktopShortcutInfo(shortcutInfo, userId);
    if (extRet == ERR_OK) {
        APP_LOGD("AddDesktopShortcutInfo from BMSExt success, bundleName:%{public}s",
            shortcutInfo.bundleName.c_str());
    } else {
        APP_LOGE_NOFUNC("AddDesktopShortcutInfo from BMSExt failed, bundleName:%{public}s, extRet:%{public}d",
            shortcutInfo.bundleName.c_str(), extRet);
    }
    return extRet;
}

ErrCode BundleMgrHostImpl::DeleteDesktopShortcutInfoFromExtension(const ShortcutInfo &shortcutInfo, int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode extRet = bmsExtensionDataMgr.DeleteDesktopShortcutInfo(shortcutInfo, userId);
    if (extRet == ERR_OK) {
        APP_LOGD("DeleteDesktopShortcutInfo from BMSExt success, bundleName:%{public}s",
            shortcutInfo.bundleName.c_str());
    } else {
        APP_LOGE_NOFUNC("DeleteDesktopShortcutInfo from BMSExt failed, bundleName:%{public}s, extRet:%{public}d",
            shortcutInfo.bundleName.c_str(), extRet);
    }
    return extRet;
}

ErrCode BundleMgrHostImpl::GetShortcutInfoByAppIndex(const std::string &bundleName, const int32_t appIndex,
    std::vector<ShortcutInfo> &shortcutInfos)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetShortcutInfoByAppIndex permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->GetShortcutInfoByAppIndex(bundleName, appIndex, shortcutInfos);
}

ErrCode BundleMgrHostImpl::GetShortcutInfoByAbility(const std::string &bundleName,
    const std::string &moduleName, const std::string &abilityName,
    int32_t userId, int32_t appIndex, std::vector<ShortcutInfo> &shortcutInfos)
{
    APP_LOGD("start GetShortcutInfoByAbility, -n:%{public}s -m:%{public}s -a:%{public}s -u:%{public}d -i:%{public}d",
        bundleName.c_str(), moduleName.c_str(), abilityName.c_str(), userId, appIndex);
    if (bundleName.empty()) {
        APP_LOGE_NOFUNC("impl fail to GetShortcutInfoByAbility due to bundleName empty");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    if (moduleName.empty()) {
        APP_LOGE_NOFUNC("impl fail to GetShortcutInfoByAbility due to moduleName empty");
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    if (abilityName.empty()) {
        APP_LOGE_NOFUNC("impl fail to GetShortcutInfoByAbility due to abilityName empty");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    if (appIndex < Constants::MAIN_APP_INDEX || (appIndex > BundleFileUtil::GetCloneMaxCount() &&
        appIndex != ServiceConstants::DUAL_MODE_CLONE_APP_INDEX)) {
        APP_LOGE_NOFUNC("impl fail to GetShortcutInfoByAbility due to appIndex out of range");
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)
        && !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetShortcutInfoByAbility permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!CheckAcrossUserPermission(userId)) {
        APP_LOGE("verify permission across local account failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->GetShortcutInfoByAbility(bundleName, moduleName, abilityName, userId, appIndex, shortcutInfos);
}

bool BundleMgrHostImpl::GetAllCommonEventInfo(const std::string &eventKey,
    std::vector<CommonEventInfo> &commonEventInfos)
{
    APP_LOGD("start GetAllCommonEventInfo, eventKey : %{public}s", eventKey.c_str());
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetAllCommonEventInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetAllCommonEventInfo(eventKey, commonEventInfos);
}

bool BundleMgrHostImpl::GetDistributedBundleInfo(const std::string &networkId, const std::string &bundleName,
    DistributedBundleInfo &distributedBundleInfo)
{
    APP_LOGD("start GetDistributedBundleInfo, bundleName : %{public}s", bundleName.c_str());
#ifdef DISTRIBUTED_BUNDLE_FRAMEWORK
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("Non-system app calling system api");
        return false;
    }
    const uint64_t callerToken = IPCSkeleton::GetCallingFullTokenID();
    bool hasPermission = false;
    if (BundlePermissionMgr::IsCliToolCalling(callerToken)) {
        // Cli tool callers require GET_ALL_BUNDLE_INFO or GET_INSTALLED_BUNDLE_LIST.
        hasPermission = BundlePermissionMgr::VerifyCallingPermissionsForAll({
            Constants::PERMISSION_GET_ALL_BUNDLE_INFO,
            Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST
        });
    } else {
        // Non-cli callers require GET_ALL_BUNDLE_INFO, GET_INSTALLED_BUNDLE_LIST
        // or GET_BUNDLE_INFO_PRIVILEGED.
        hasPermission = BundlePermissionMgr::VerifyCallingPermissionsForAll({
            Constants::PERMISSION_GET_ALL_BUNDLE_INFO,
            Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST,
            Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED
        });
    }
    if (!hasPermission && !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetDistributedBundleInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    return DistributedBundleMgrClient::GetInstance()->GetDistributedBundleInfo(
        networkId, bundleName, distributedBundleInfo);
#else
    APP_LOGW("DISTRIBUTED_BUNDLE_FRAMEWORK is false");
    return false;
#endif
}

ErrCode BundleMgrHostImpl::GetMetadataByBundleName(const std::string &bundleName,
    std::vector<ModuleMetadata> &metadataInfos)
{
    APP_LOGD("start GetMetadataByBundleName, bundleName=%{public}s", bundleName.c_str());
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("Non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetMetadataByBundleName permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is null");
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    int32_t userId = AccountHelper::GetCurrentActiveUserId();
    if (userId == Constants::INVALID_USERID) {
        APP_LOGE("GetMetadataByBundleName GetCurrentActiveUserId failed");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    ErrCode ret = dataMgr->GetMetadataByBundleName(bundleName, metadataInfos, userId);
    if (ret != ERR_OK) {
        return ret;
    }
    BundleType bundleType = BundleType::APP;
    dataMgr->GetBundleType(bundleName, bundleType);
    for (auto &moduleMetadata : metadataInfos) {
        const std::string &moduleName = moduleMetadata.moduleName;
        for (auto &metadata : moduleMetadata.metadata) {
            if (metadata.valueId == 0 || metadata.value.find(VALUE_STRING_PREFIX) != 0) {
                continue;
            }
            std::string resolvedValue;
            if (bundleType == BundleType::SHARED || bundleType == BundleType::APP_SERVICE_FWK) {
                resolvedValue = dataMgr->GetStringByIdForSharedBundle(bundleName, moduleName, metadata.valueId);
            } else {
                resolvedValue = dataMgr->GetStringById(bundleName, moduleName, metadata.valueId, userId, "");
            }
            if (!resolvedValue.empty()) {
                metadata.value = resolvedValue;
            }
        }
    }
    return ERR_OK;
}

bool BundleMgrHostImpl::QueryExtensionAbilityInfos(const Want &want, const int32_t &flag, const int32_t &userId,
    std::vector<ExtensionAbilityInfo> &extensionInfos)
{
    LOG_D(BMS_TAG_QUERY, "QueryExtensionAbilityInfos without type begin");
    // API9 need to be system app, otherwise return empty data
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        LOG_D(BMS_TAG_QUERY, "non-system app calling system api");
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(want.GetElement().GetBundleName())) {
        APP_LOGE_NOFUNC("QueryExtensionAbilityInfosByWant permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    LOG_D(BMS_TAG_QUERY, "want uri is %{private}s", want.GetUriString().c_str());
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return false;
    }
    (void)dataMgr->QueryExtensionAbilityInfos(want, flag, userId, extensionInfos);
    dataMgr->QueryAllCloneExtensionInfos(want, flag, userId, extensionInfos);
    if (extensionInfos.empty()) {
        LOG_W(BMS_TAG_QUERY, "no valid extension info can be inquired");
        return false;
    }
    return true;
}

ErrCode BundleMgrHostImpl::QueryExtensionAbilityInfoOptimal(const Want &want, const int32_t &flag,
    const int32_t &userId, ExtensionAbilityInfo &extensionInfo)
{
    LOG_NOFUNC_D(BMS_TAG_QUERY, "QEAIOptimal flag:%{public}d userId:%{public}d", flag, userId);
    int32_t uid = IPCSkeleton::GetCallingUid();
    if (uid != Constants::FOUNDATION_UID) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "QEAIOptimal uid:%{public}d not foundation", uid);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    LOG_NOFUNC_D(BMS_TAG_QUERY, "QEAIOptimal want uri is %{private}s", want.GetUriString().c_str());
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "QEAIOptimal DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::vector<ExtensionAbilityInfo> extensionInfos;
    // same query chain as QueryExtensionAbilityInfos, without its permission checks
    (void)dataMgr->QueryExtensionAbilityInfos(want, flag, userId, extensionInfos);
    dataMgr->QueryAllCloneExtensionInfos(want, flag, userId, extensionInfos);
    if (extensionInfos.empty()) {
        LOG_I(BMS_TAG_QUERY, "QEAIOptimal no local result, fallback to bms extension");
        auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
        std::vector<ExtensionAbilityInfo> extExtensionInfos;
        uint32_t extFlags = ConvertToGetExtensionAbilityInfoFlag(static_cast<uint32_t>(flag));
        if (bmsExtensionClient->QueryExtensionAbilityInfos(want, static_cast<int32_t>(extFlags), userId,
            extExtensionInfos) == ERR_OK) {
            extensionInfos = std::move(extExtensionInfos);
        }
    }
    if (extensionInfos.empty()) {
        auto element = want.GetElement();
        LOG_NOFUNC_I(BMS_TAG_QUERY, "QEAIOptimal failed %{public}s/%{public}s/%{public}s %{public}d %{public}d",
            element.GetBundleName().c_str(), element.GetModuleName().c_str(), element.GetAbilityName().c_str(),
            flag, userId);
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    dataMgr->SortExtensionAbilityInfos(extensionInfos);
    extensionInfo = extensionInfos.front();
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::QueryExtensionAbilityInfosV9(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &extensionInfos)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "QueryExtensionAbilityInfosV9 without type begin");
    HITRACE_METER_NAME(HITRACE_TAG_APP, __PRETTY_FUNCTION__);
    if (!BundlePermissionMgr::IsSystemApp()) {
        LOG_E(BMS_TAG_QUERY, "non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(want.GetElement().GetBundleName())) {
        APP_LOGE_NOFUNC("QueryExtensionAbilityInfosV9ByWant permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("QueryExtensionAbilityInfosV9 permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    LOG_D(BMS_TAG_QUERY, "want uri is %{private}s", want.GetUriString().c_str());
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode ret = dataMgr->QueryExtensionAbilityInfosV9(want, flags, userId, extensionInfos);
    dataMgr->QueryAllCloneExtensionInfosV9(want, flags, userId, extensionInfos);

    if (extensionInfos.empty()) {
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_QUERY, "query extension ability fail, %{public}d", ret);
            return ret;
        }
        LOG_W(BMS_TAG_QUERY, "no valid extension info can be inquired");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    return ERR_OK;
}

bool BundleMgrHostImpl::QueryExtensionAbilityInfos(const Want &want, const ExtensionAbilityType &extensionType,
    const int32_t &flag, const int32_t &userId, std::vector<ExtensionAbilityInfo> &extensionInfos)
{
    LOG_D(BMS_TAG_QUERY, "QueryExtensionAbilityInfos begin");
    // API9 need to be system app, otherwise return empty data
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        LOG_D(BMS_TAG_QUERY, "non-system app calling system api");
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(want.GetElement().GetBundleName())) {
        APP_LOGE_NOFUNC("QueryExtensionAbilityInfosByWantAndType permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return false;
    }
    std::vector<ExtensionAbilityInfo> infos;
    (void)dataMgr->QueryExtensionAbilityInfos(want, flag, userId, infos);
    dataMgr->QueryAllCloneExtensionInfos(want, flag, userId, infos);

    for_each(infos.begin(), infos.end(), [&extensionType, &extensionInfos](const auto &info)->decltype(auto) {
        LOG_D(BMS_TAG_QUERY, "QueryExtensionAbilityInfos extensionType:%{public}d info.type:%{public}d",
            static_cast<int32_t>(extensionType), static_cast<int32_t>(info.type));
        if (extensionType == info.type) {
            extensionInfos.emplace_back(info);
        }
    });
    if (extensionInfos.empty()) {
        LOG_W(BMS_TAG_QUERY, "no valid extension info can be inquired");
        return false;
    }
    return true;
}

ErrCode BundleMgrHostImpl::QueryExtensionAbilityInfosV9(const Want &want, const ExtensionAbilityType &extensionType,
    int32_t flags, int32_t userId, std::vector<ExtensionAbilityInfo> &extensionInfos)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "QueryExtensionAbilityInfosV9 begin");
    HITRACE_METER_NAME(HITRACE_TAG_APP, __PRETTY_FUNCTION__);
    if (!BundlePermissionMgr::IsSystemApp()) {
        LOG_E(BMS_TAG_QUERY, "non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(want.GetElement().GetBundleName())) {
        APP_LOGE_NOFUNC("QueryExtensionAbilityInfosV9ByWantAndType permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("QueryExtensionAbilityInfosV9 permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode ret = dataMgr->QueryExtensionAbilityInfosV9(want, flags, userId, infos);
    dataMgr->QueryAllCloneExtensionInfosV9(want, flags, userId, infos);
    for_each(infos.begin(), infos.end(), [&extensionType, &extensionInfos](const auto &info)->decltype(auto) {
        LOG_D(BMS_TAG_QUERY, "QueryExtensionAbilityInfosV9 extensionType:%{public}d info.type:%{public}d",
            static_cast<int32_t>(extensionType), static_cast<int32_t>(info.type));
        if (extensionType == info.type) {
            extensionInfos.emplace_back(info);
        }
    });
    if (extensionInfos.empty()) {
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_QUERY, "query extension ability fail, %{public}d", ret);
            return ret;
        }
        LOG_W(BMS_TAG_QUERY, "no valid extension info can be inquired");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    return ERR_OK;
}

bool BundleMgrHostImpl::QueryExtensionAbilityInfos(const ExtensionAbilityType &extensionType, const int32_t &userId,
    std::vector<ExtensionAbilityInfo> &extensionInfos)
{
    LOG_D(BMS_TAG_QUERY, "QueryExtensionAbilityInfos with type begin");
    // API9 need to be system app, otherwise return empty data
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        LOG_D(BMS_TAG_QUERY, "non-system app calling system api");
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO})) {
        APP_LOGE_NOFUNC("QueryExtensionAbilityInfosByType permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return false;
    }
    bool ret = dataMgr->QueryExtensionAbilityInfos(extensionType, userId, extensionInfos);
    if (!ret) {
        LOG_E(BMS_TAG_QUERY, "QueryExtensionAbilityInfos is failed, errno: %{public}d", ret);
        return false;
    }

    if (extensionInfos.empty()) {
        LOG_W(BMS_TAG_QUERY, "no valid extension info can be inquired");
        return false;
    }
    return true;
}

const std::shared_ptr<BundleDataMgr> BundleMgrHostImpl::GetDataMgrFromService()
{
    return DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
}

int32_t BundleMgrHostImpl::GetDualModePolicyForEvent(const std::string &bundleName)
{
    // Resolve the dual-mode distribution policy for component state events; the fetch mirrors
    // the DFX layer's original behavior: no lookup on non-dual-mode devices or empty bundleName,
    // UNSPECIFIED when the data manager or the installed record is unavailable.
    if (!DualModeHelper::IsDualModeDevice() || bundleName.empty()) {
        return static_cast<int32_t>(DeviceModeDistributionPolicy::UNSPECIFIED);
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        return static_cast<int32_t>(DeviceModeDistributionPolicy::UNSPECIFIED);
    }
    InnerBundleInfo innerBundleInfo;
    if (!dataMgr->FetchInnerBundleInfo(bundleName, innerBundleInfo)) {
        return static_cast<int32_t>(DeviceModeDistributionPolicy::UNSPECIFIED);
    }
    return static_cast<int32_t>(innerBundleInfo.GetDeviceModeDistributionPolicy());
}

#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
const std::shared_ptr<BundleConnectAbilityMgr> BundleMgrHostImpl::GetConnectAbilityMgrFromService(int32_t userId)
{
    // The manager cached under Constants::UNSPECIFIED_USERID serves distributed queries only, so sentinel user IDs
    // from request callers are resolved here instead of being used as cache keys.
    int32_t keyUserId = userId;
    if (keyUserId == Constants::UNSPECIFIED_USERID || keyUserId == Constants::INVALID_USERID) {
        keyUserId = AccountHelper::GetUserIdByCallerType();
    }
    // Every cache key owns a connection manager, so a user ID taken from a request must belong to an existing user.
    // A caller user that cannot be resolved keeps Constants::INVALID_USERID as its only cache key.
    if (keyUserId != Constants::INVALID_USERID) {
        auto dataMgr = GetDataMgrFromService();
        if (dataMgr == nullptr) {
            APP_LOGE("DataMgr is nullptr");
            return nullptr;
        }
        if (!dataMgr->HasUserId(keyUserId)) {
            APP_LOGW("userId %{private}d does not exist", keyUserId);
            return nullptr;
        }
    }
    return DelayedSingleton<BundleMgrService>::GetInstance()->GetConnectAbility(keyUserId);
}
#endif

std::set<int32_t> BundleMgrHostImpl::GetExistsCommonUserIs()
{
    std::set<int32_t> userIds;
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("Get dataMgr shared_ptr nullptr");
        return userIds;
    }

    for (auto userId : dataMgr->GetAllUser()) {
        if (userId >= Constants::START_USERID) {
            userIds.insert(userId);
        }
    }
    return userIds;
}

std::string BundleMgrHostImpl::GetAppPrivilegeLevel(const std::string &bundleName, int32_t userId)
{
    APP_LOGD("start GetAppPrivilegeLevel");
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetAppPrivilegeLevel permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return Constants::EMPTY_STRING;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return Constants::EMPTY_STRING;
    }
    return dataMgr->GetAppPrivilegeLevel(bundleName, userId);
}

bool BundleMgrHostImpl::VerifyCallingPermission(const std::string &permission)
{
    APP_LOGD("VerifyCallingPermission begin");
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCTION_VERIFY_CALLING_PERMISSION);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    return BundlePermissionMgr::VerifyCallingPermissionForAll(permission);
}

bool BundleMgrHostImpl::QueryExtensionAbilityInfoByUri(const std::string &uri, int32_t userId,
    ExtensionAbilityInfo &extensionAbilityInfo)
{
    LOG_D(BMS_TAG_QUERY, "uri:%{private}s -u %{public}d", uri.c_str(), userId);
    // API9 need to be system app, otherwise return empty data
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        LOG_D(BMS_TAG_QUERY, "non-system app calling system api");
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO})) {
        APP_LOGE_NOFUNC("QueryExtensionAbilityInfoByUri permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return false;
    }
    return dataMgr->QueryExtensionAbilityInfoByUri(uri, userId, extensionAbilityInfo);
}

bool BundleMgrHostImpl::QueryExtensionAbilityInfoByUriOptimal(const std::string &uri, int32_t userId,
    ExtensionAbilityInfo &extensionAbilityInfo)
{
    LOG_D(BMS_TAG_QUERY, "QueryExtensionAbilityInfoByUriOptimal uri:%{private}s -u %{public}d", uri.c_str(), userId);
    int32_t uid = IPCSkeleton::GetCallingUid();
    if (uid != Constants::FOUNDATION_UID) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "QueryExtensionAbilityInfoByUriOptimal uid:%{public}d not foundation", uid);
        return false;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(
        Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("QueryExtensionAbilityInfoByUriOptimal permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "QueryExtensionAbilityInfoByUriOptimal DataMgr is nullptr");
        return false;
    }
    return dataMgr->QueryExtensionAbilityInfoByUriOptimal(uri, userId, extensionAbilityInfo);
}

std::string BundleMgrHostImpl::GetAppIdByBundleName(const std::string &bundleName, const int userId)
{
    APP_LOGD("bundleName : %{public}s, userId : %{public}d", bundleName.c_str(), userId);
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetAppIdByBundleName permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return Constants::EMPTY_STRING;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return Constants::EMPTY_STRING;
    }
    int32_t requestUserId = dataMgr->GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        APP_LOGE("invalid user %{public}d", userId);
        return Constants::EMPTY_STRING;
    }
    std::string appId;
    if (dataMgr->GetAppIdByBundleName(bundleName, appId) != ERR_OK) {
        APP_LOGD("GetAppIdByBundleName failed");
        return Constants::EMPTY_STRING;
    }
    APP_LOGD("appId is %{private}s", appId.c_str());
    return appId;
}

std::string BundleMgrHostImpl::GetAppType(const std::string &bundleName)
{
    APP_LOGD("bundleName : %{public}s", bundleName.c_str());
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetAppType permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return Constants::EMPTY_STRING;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return Constants::EMPTY_STRING;
    }
    bool isSystemApp;
    if (dataMgr->IsSystemApp(bundleName, isSystemApp) != ERR_OK) {
        APP_LOGE("IsSystemApp failed");
        return Constants::EMPTY_STRING;
    }
    std::string appType = isSystemApp ? SYSTEM_APP : THIRD_PARTY_APP;
    APP_LOGD("appType is %{public}s", appType.c_str());
    return appType;
}

int32_t BundleMgrHostImpl::GetUidByBundleName(const std::string &bundleName, const int32_t userId)
{
#ifdef BMS_ENABLE_CLONE_FOR_ACCOUNT
    return GetUidByBundleName(bundleName, userId, Constants::ALL_CLONE_APP_INDEX);
#else
    return GetUidByBundleName(bundleName, userId, Constants::MAIN_APP_INDEX);
#endif
}

int32_t BundleMgrHostImpl::GetUidByBundleName(const std::string &bundleName, const int32_t userId, int32_t appIndex)
{
    APP_LOGD("bundleName : %{public}s, userId : %{public}d", bundleName.c_str(), userId);
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE("verify token type failed");
        return Constants::INVALID_UID;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return Constants::INVALID_UID;
    }
    return dataMgr->GetUidByBundleName(bundleName, userId, appIndex);
}

int BundleMgrHostImpl::GetUidByDebugBundleName(const std::string &bundleName, const int userId)
{
    APP_LOGD("bundleName : %{public}s, userId : %{public}d", bundleName.c_str(), userId);
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE("verify token type failed");
        return Constants::INVALID_UID;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return Constants::INVALID_UID;
    }
    ApplicationInfo appInfo;
    int32_t uid = Constants::INVALID_UID;
    bool ret = dataMgr->GetApplicationInfo(bundleName, GET_BUNDLE_DEFAULT, userId, appInfo);
    if (ret && appInfo.debug) {
        uid = appInfo.uid;
        APP_LOGD("get debug bundle uid success, uid is %{public}d", uid);
    } else {
        APP_LOGE("can not get bundleInfo's uid");
    }
    return uid;
}

bool BundleMgrHostImpl::GetAbilityInfo(
    const std::string &bundleName, const std::string &abilityName, AbilityInfo &abilityInfo)
{
    LOG_D(BMS_TAG_QUERY, "start GetAbilityInfo, bundleName:%{public}s abilityName:%{public}s",
        bundleName.c_str(), abilityName.c_str());
    ElementName elementName("", bundleName, abilityName);
    Want want;
    want.SetElement(elementName);
    return QueryAbilityInfo(want, abilityInfo);
}

bool BundleMgrHostImpl::GetAbilityInfo(
    const std::string &bundleName, const std::string &moduleName,
    const std::string &abilityName, AbilityInfo &abilityInfo)
{
    LOG_D(BMS_TAG_QUERY,
        "start GetAbilityInfo bundleName:%{public}s moduleName:%{public}s abilityName:%{public}s",
        bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
    if (!VerifySystemApi(ServiceConstants::API_VERSION_NINE)) {
        LOG_D(BMS_TAG_QUERY, "non-system app calling system api");
        return true;
    }
    ElementName elementName("", bundleName, abilityName, moduleName);
    Want want;
    want.SetElement(elementName);
    return QueryAbilityInfo(want, abilityInfo);
}

bool BundleMgrHostImpl::ImplicitQueryInfoByPriority(const Want &want, int32_t flags, int32_t userId,
    AbilityInfo &abilityInfo, ExtensionAbilityInfo &extensionInfo)
{
    APP_LOGI_NOFUNC("ImplicitQueryInfoByPriority %{public}d %{public}d %{public}s",
        flags, userId, want.GetAction().c_str());
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        APP_LOGD("non-system app calling system api");
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(want.GetElement().GetBundleName())) {
        APP_LOGE_NOFUNC("ImplicitQueryInfoByPriority permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->ImplicitQueryInfoByPriority(want, flags, userId, abilityInfo, extensionInfo);
}

bool BundleMgrHostImpl::ImplicitQueryInfos(const Want &want, int32_t flags, int32_t userId,  bool withDefault,
    std::vector<AbilityInfo> &abilityInfos, std::vector<ExtensionAbilityInfo> &extensionInfos, bool &findDefaultApp)
{
    APP_LOGD("begin to ImplicitQueryInfos, flags : %{public}d, userId : %{public}d", flags, userId);
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        APP_LOGD("non-system app calling system api");
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(want.GetElement().GetBundleName())) {
        APP_LOGE_NOFUNC("ImplicitQueryInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    auto ret = dataMgr->ImplicitQueryInfos(
        want, flags, userId, withDefault, abilityInfos, extensionInfos, findDefaultApp);
    if (ret && findDefaultApp) {
        APP_LOGD("default app has been found and unnecessary to find from bms extension");
        return ret;
    }
    APP_LOGI_NOFUNC("ImplicitQueryInfos ret a.size:%{public}zu e.size:%{public}zu",
        abilityInfos.size(), extensionInfos.size());
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    if (!IsAppLinking(flags) &&
        bmsExtensionClient->ImplicitQueryAbilityInfos(want, flags, userId, abilityInfos, false) == ERR_OK) {
        APP_LOGD("implicitly query from bms extension successfully");
        FilterAbilityInfos(abilityInfos);
        APP_LOGI_NOFUNC("ImplicitQueryInfos ext ret a.size:%{public}zu e.size:%{public}zu",
            abilityInfos.size(), extensionInfos.size());
        return true;
    }
    return ret;
}

void BundleMgrHostImpl::FilterAbilityInfos(std::vector<AbilityInfo> &abilityInfos)
{
    AbilityInfo appLinkingAbility;
    bool hasAppLinking = false;
    for (const auto& ability : abilityInfos) {
        if (ability.kind == APP_LINKING) {
            appLinkingAbility = ability;
            hasAppLinking = true;
            break;
        }
    }
    if (hasAppLinking) {
        abilityInfos.clear();
        abilityInfos.push_back(appLinkingAbility);
    }
}

int BundleMgrHostImpl::Dump(int fd, const std::vector<std::u16string> &args)
{
    std::string result;
    std::vector<std::string> argsStr;
    for (auto item : args) {
        argsStr.emplace_back(Str16ToStr8(item));
    }

    if (!DelayedSingleton<BundleMgrService>::GetInstance()->Hidump(argsStr, result)) {
        APP_LOGE("Hidump error");
        return ERR_APPEXECFWK_HIDUMP_ERROR;
    }

    int ret = dprintf(fd, "%s\n", result.c_str());
    if (ret < 0) {
        APP_LOGE("dprintf error");
        return ERR_APPEXECFWK_HIDUMP_ERROR;
    }

    return ERR_OK;
}

bool BundleMgrHostImpl::GetAllDependentModuleNames(const std::string &bundleName, const std::string &moduleName,
    std::vector<std::string> &dependentModuleNames)
{
    APP_LOGD("GetAllDependentModuleNames: bundleName: %{public}s, moduleName: %{public}s",
        bundleName.c_str(), moduleName.c_str());
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetAllDependentModuleNames permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetAllDependentModuleNames(bundleName, moduleName, dependentModuleNames);
}

ErrCode BundleMgrHostImpl::GetSandboxBundleInfo(
    const std::string &bundleName, int32_t appIndex, int32_t userId, BundleInfo &info)
{
    APP_LOGD("start GetSandboxBundleInfo, bundleName : %{public}s, appIndex : %{public}d, userId : %{public}d",
        bundleName.c_str(), appIndex, userId);
    // check bundle name
    if (bundleName.empty()) {
        APP_LOGE("GetSandboxBundleInfo failed due to empty bundleName");
        return ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR;
    }
    // check appIndex
    if (appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX || appIndex > Constants::MAX_SANDBOX_APP_INDEX) {
        APP_LOGE("the appIndex %{public}d is invalid", appIndex);
        return ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName, appIndex)) {
        APP_LOGE_NOFUNC("GetSandboxBundleInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_APPEXECFWK_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_SANDBOX_INSTALL_INTERNAL_ERROR;
    }
    auto sandboxAppHelper = dataMgr->GetSandboxAppHelper();
    if (sandboxAppHelper == nullptr) {
        APP_LOGE("sandboxAppHelper is nullptr");
        return ERR_APPEXECFWK_SANDBOX_INSTALL_INTERNAL_ERROR;
    }
    int32_t requestUserId = dataMgr->GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_APPEXECFWK_SANDBOX_QUERY_INVALID_USER_ID;
    }
    return sandboxAppHelper->GetSandboxAppBundleInfo(bundleName, appIndex, requestUserId, info);
}

bool BundleMgrHostImpl::ObtainCallingBundleName(std::string &bundleName)
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    bool ret = dataMgr->GetBundleNameForUid(IPCSkeleton::GetCallingUid(), bundleName);
    if (!ret) {
        APP_LOGE("query calling bundle name failed");
        return false;
    }
    APP_LOGD("calling bundleName is : %{public}s", bundleName.c_str());
    return ret;
}

bool BundleMgrHostImpl::VerifyGetBundleStatsPermission(const std::string &bundleName, int32_t userId)
{
    if (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        return true;
    }
    if (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO) &&
        BundlePermissionMgr::IsSystemApp()) {
        return true;
    }
    if (BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        if (!CheckAcrossUserPermission(userId)) {
            APP_LOGE_NOFUNC("GetBundleStats across-user denied %{public}d, userId: %{public}d",
                IPCSkeleton::GetCallingUid(), userId);
            return false;
        }
        return true;
    }
    APP_LOGE_NOFUNC("GetBundleStats permission denied %{public}d %{public}d",
        IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
    return false;
}

bool BundleMgrHostImpl::GetBundleStats(const std::string &bundleName, int32_t userId,
    std::vector<int64_t> &bundleStats, int32_t appIndex, uint32_t statFlag)
{
    if (!VerifyGetBundleStatsPermission(bundleName, userId)) {
        return false;
    }
    if (bundleName.empty()) {
        APP_LOGE("bundleName empty");
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }

    if (!CheckAppIndex(bundleName, userId, appIndex) && !CheckCliSandboxAppIndex(bundleName, userId, appIndex)) {
        UninstallBundleInfo uninstallBundleInfo;
        if (!dataMgr->GetUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
            APP_LOGD("bundle is not existed and not uninstalled with keepdata before");
            return false;
        }
    }
    if (!IsBundleExist(bundleName)) {
        UninstallBundleInfo uninstallBundleInfo;
        if (!dataMgr->GetUninstallBundleInfo(bundleName, uninstallBundleInfo)) {
            APP_LOGD("bundle is not existed and not uninstalled with keepdata before");
            auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
            ErrCode ret = bmsExtensionClient->GetBundleStats(bundleName, userId, bundleStats);
            APP_LOGI("ret : %{public}d", ret);
            return ret == ERR_OK;
        }
    }
    return dataMgr->GetBundleStats(bundleName, userId, bundleStats, appIndex, statFlag);
}

ErrCode BundleMgrHostImpl::GetTopNLargestItemsInAppDataDir(const std::string &bundleName, const int32_t appIndex,
    const int32_t userId, const sptr<IGetLargestItemsCallback> getLargestItemsCallback)
{
    LOG_I(BMS_TAG_DEFAULT, "begin to get top N largest items, -n: %{public}s, -a: %{public}d, -u: %{public}d",
        bundleName.c_str(), appIndex, userId);

    if (!BundlePermissionMgr::IsSystemApp()) {
        LOG_E(BMS_TAG_DEFAULT, "non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetTopNLargestItemsInAppDataDir permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (getLargestItemsCallback == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "getLargestItemsCallback is nullptr");
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    ErrCode result = dataMgr->CheckBundleExist(bundleName, userId, appIndex);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_DEFAULT, "check bundle exist failed, bundleName: %{public}s, userId: %{public}d, "
            "appIndex: %{public}d", bundleName.c_str(), userId, appIndex);
        return result;
    }
    int32_t responseUserId = dataMgr->GetResponseUserId(bundleName, userId);
    if (responseUserId == Constants::INVALID_USERID) {
        LOG_E(BMS_TAG_DEFAULT, "get userId failed, -n: %{public}s, -u: %{public}d, -a: %{public}d",
            bundleName.c_str(), userId, appIndex);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    // Check frequency limit: 12 hours (production) or 5 minutes (debuggable)
    ErrCode ret = CheckGetTopNLargestItemsFrequencyLimit();
    if (ret != ERR_OK) {
        return ret;
    }

    // Execute async task
    GetTopNLargestItemsTask(bundleName, appIndex, responseUserId, getLargestItemsCallback);
    return ERR_OK;
}

void BundleMgrHostImpl::GetTopNLargestItemsTask(const std::string &bundleName, int32_t appIndex, int32_t userId,
    const sptr<IGetLargestItemsCallback> getLargestItemsCallback)
{
    LOG_I(BMS_TAG_DEFAULT, "GetTopNLargestItemsTask started, -n: %{public}s, -a: %{public}d, -u: %{public}d",
        bundleName.c_str(), appIndex, userId);
    std::string effectiveName = bundleName;
    if (DualModeHelper::IsDualModeDevice() && appIndex == Constants::MAIN_APP_INDEX) {
        auto dataMgr = GetDataMgrFromService();
        if (dataMgr != nullptr) {
            InnerBundleInfo info;
            if (dataMgr->FetchInnerBundleInfo(bundleName, info) && info.IsDualModeCloneApp()) {
                effectiveName = DualModeHelper::GetDualModeBundleName(bundleName);
            }
        }
    }
    auto traceId = HiviewDFX::HiTraceChain::GetId();
    auto getLargestItemsFunc = [effectiveName, appIndex, userId, getLargestItemsCallback, traceId]() {
        BUNDLE_MANAGER_TASK_CHAIN_ID(traceId);
        LOG_I(BMS_TAG_DEFAULT, "async task getLargestItemsFunc started, -n: %{public}s, "
            "-a: %{public}d, -u: %{public}d", effectiveName.c_str(), appIndex, userId);
        if (getLargestItemsCallback == nullptr) {
            LOG_E(BMS_TAG_DEFAULT, "async task getLargestItemsFunc nullptr error, -n: %{public}s, "
                "-a: %{public}d, -u: %{public}d", effectiveName.c_str(), appIndex, userId);
            return;
        }
        auto installdClient = DelayedSingleton<InstalldClient>::GetInstance();
        if (installdClient == nullptr) {
            LOG_E(BMS_TAG_DEFAULT, "installdClient is nullptr");
            getLargestItemsCallback->OnGetLargestItemsFinished(ERR_BUNDLE_MANAGER_INTERNAL_ERROR, "");
            return;
        }
        auto startTime = std::chrono::steady_clock::now();
        std::string largestItems;
        // Use fixed timeout value of 180 seconds for installd layer
        constexpr int32_t FIXED_TIMEOUT = 180;
        ErrCode errCode = installdClient->GetTopNLargestItemsInAppDataDir(effectiveName, appIndex, userId,
            FIXED_TIMEOUT, largestItems);

        auto endTime = std::chrono::steady_clock::now();
        auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(endTime - startTime).count();

        if (errCode != ERR_OK) {
            LOG_E(BMS_TAG_DEFAULT, "async task getLargestItemsFunc failed, -n: %{public}s, "
                "-u: %{public}d, -a: %{public}d, -e: %{public}d, cost: %{public}lld ms",
                effectiveName.c_str(), userId, appIndex, errCode, static_cast<long long>(duration));
        } else {
            LOG_I(BMS_TAG_DEFAULT, "async task getLargestItemsFunc succeed, -n: %{public}s, "
                "-u: %{public}d, -a: %{public}d, cost: %{public}lld ms",
                effectiveName.c_str(), userId, appIndex, static_cast<long long>(duration));
        }

        getLargestItemsCallback->OnGetLargestItemsFinished(errCode, largestItems);
    };
    ffrt::submit(getLargestItemsFunc);
}

ErrCode BundleMgrHostImpl::BatchGetBundleStats(const std::vector<std::string> &bundleNames, int32_t userId,
    std::vector<BundleStorageStats> &bundleStats)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO})) {
        APP_LOGE_NOFUNC("BatchGetBundleStats permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    std::set<std::string> uniqueSet(bundleNames.begin(), bundleNames.end());
    std::vector<std::string> finalBundleNames(uniqueSet.begin(), uniqueSet.end());
    if (finalBundleNames.size() == 0) {
        APP_LOGE("bundleNames empty");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->BatchGetBundleStats(finalBundleNames, userId, bundleStats);
}

bool BundleMgrHostImpl::GetAllBundleStats(int32_t userId, std::vector<int64_t> &bundleStats)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return false;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) &&
        !BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO)) {
        APP_LOGE_NOFUNC("GetAllBundleStats permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->GetAllBundleStats(userId, bundleStats);
}

ErrCode BundleMgrHostImpl::GetBundleInodeCount(const std::string &bundleName, int32_t appIndex, int32_t userId,
    uint64_t &inodeCount)
{
    if (!VerifyInodeCountPermission(bundleName)) {
        APP_LOGE_NOFUNC("GetBundleInodeCount permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (bundleName.empty()) {
        APP_LOGE_NOFUNC("bundleName empty");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    if (appIndex < 0) {
        APP_LOGE_NOFUNC("invalid appIndex: %{public}d", appIndex);
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE_NOFUNC("DataMgr is nullptr");
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    if (userId < 0 || !dataMgr->HasUserId(userId)) {
        APP_LOGE("userId is invalid or not exist");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    int32_t uid = dataMgr->GetUidByBundleName(bundleName, userId, appIndex);
    if (uid == Constants::INVALID_UID) {
        APP_LOGE_NOFUNC("failed to get uid for bundle: %{public}s, appIndex: %{public}d, userId: %{public}d",
            bundleName.c_str(), appIndex, userId);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    // The inode cache read shares the write-side productivity caliber
    // (uid == userId): a row is only served for an entry whose uid the write
    // gate would have admitted.
    if (BundleStatsCacheMgr::ShouldWriteCache(uid, userId) &&
        ReadInodeCacheOnHit(bundleName, userId, appIndex, inodeCount)) {
        return ERR_OK;
    }
    ErrCode ret = BundleCacheMgr::GetBundleInodeCount(uid, inodeCount, bundleName, userId, appIndex);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("failed for uid %{public}d, ret: %{public}d", uid, ret);
        return ret;
    }
    WriteInodeCacheAfterMiss(bundleName, userId, appIndex, uid, inodeCount);
    return ERR_OK;
}

bool BundleMgrHostImpl::VerifyInodeCountPermission(const std::string &bundleName)
{
    if (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        return true;
    }
    return BundlePermissionMgr::IsBundleSelfCalling(bundleName);
}

bool BundleMgrHostImpl::ReadInodeCacheOnHit(const std::string &bundleName, int32_t userId, int32_t appIndex,
    uint64_t &inodeCount)
{
    if (!BundleStatsCacheMgr::IsCacheEnabled()) {
        return false;
    }
    BundleStatsCacheData cacheData;
    if (!BundleStatsCacheMgr::GetCachedData(bundleName, userId, appIndex, cacheData)
        || !BundleStatsCacheMgr::IsValidDim(cacheData.inodeCount)) {
        return false;
    }
    inodeCount = static_cast<uint64_t>(cacheData.inodeCount);
    BundleStatsCacheMgr::RefreshCacheAfterHit(bundleName, userId, appIndex);
    return true;
}

void BundleMgrHostImpl::WriteInodeCacheAfterMiss(const std::string &bundleName, int32_t userId, int32_t appIndex,
    int32_t uid, uint64_t inodeCount)
{
    if (!BundleStatsCacheMgr::ShouldWriteCache(uid, userId)) {
        return;
    }
    BundleStatsCacheData cacheData;
    cacheData.uid = uid;
    cacheData.scanTime = BundleUtil::GetCurrentTimeMs();
    cacheData.bundleStats = {-1, -1, -1, -1, -1};
    cacheData.inodeCount = static_cast<int64_t>(inodeCount);
    BundleStatsCacheMgr::MergeAndWriteCache(bundleName, userId, appIndex, cacheData);
}

ErrCode BundleMgrHostImpl::GetAllBundleCacheStat(const sptr<IProcessCacheCallback> processCacheCallback)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetAllBundleCacheStat permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    if (processCacheCallback == nullptr) {
        APP_LOGE("the processCacheCallback is nullptr");
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }
    return BundleCacheMgr().GetAllBundleCacheStat(processCacheCallback);
}

ErrCode BundleMgrHostImpl::CleanAllBundleCache(const sptr<IProcessCacheCallback> processCacheCallback)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_REMOVECACHEFILE)) {
        APP_LOGE_NOFUNC("CleanAllBundleCache permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    if (processCacheCallback == nullptr) {
        APP_LOGE("the processCacheCallback is nullptr");
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }
    return BundleCacheMgr().CleanAllBundleCache(processCacheCallback);
}

ErrCode BundleMgrHostImpl::CleanAllBundleCacheWithSize(
    const sptr<IProcessCacheCallback> processCacheCallback)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_REMOVECACHEFILE)) {
        APP_LOGE_NOFUNC("CleanAllBundleCacheWithSize permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    if (processCacheCallback == nullptr) {
        APP_LOGE("the processCacheCallback is nullptr");
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }
    return BundleCacheMgr::CleanAllBundleCacheWithSize(processCacheCallback);
}

std::string BundleMgrHostImpl::GetStringById(const std::string &bundleName, const std::string &moduleName,
    uint32_t resId, int32_t userId, const std::string &localeInfo)
{
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE("verify token type failed");
        return Constants::EMPTY_STRING;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return Constants::EMPTY_STRING;
    }
    return dataMgr->GetStringById(bundleName, moduleName, resId, userId, localeInfo);
}

ErrCode BundleMgrHostImpl::GetStringByIdList(const std::string &bundleName,
    const std::string &moduleName, const std::vector<uint32_t> &resIdList, std::vector<std::string> &labelList,
    int32_t userId, const std::string &localeInfo)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE("verify token type failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->GetStringByIdList(bundleName, moduleName, resIdList, labelList, userId, localeInfo);
}

std::string BundleMgrHostImpl::GetIconById(
    const std::string &bundleName, const std::string &moduleName, uint32_t resId, uint32_t density, int32_t userId)
{
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE("verify token type failed");
        return Constants::EMPTY_STRING;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return Constants::EMPTY_STRING;
    }
    return dataMgr->GetIconById(bundleName, moduleName, resId, density, userId);
}

#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
sptr<IDefaultApp> BundleMgrHostImpl::GetDefaultAppProxy()
{
    return DelayedSingleton<BundleMgrService>::GetInstance()->GetDefaultAppProxy();
}
#endif

#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
sptr<IAppControlMgr> BundleMgrHostImpl::GetAppControlProxy()
{
    return DelayedSingleton<BundleMgrService>::GetInstance()->GetAppControlProxy();
}
#endif

sptr<IBundleMgrExt> BundleMgrHostImpl::GetBundleMgrExtProxy()
{
    return DelayedSingleton<BundleMgrService>::GetInstance()->GetBundleMgrExtProxy();
}

sptr<IQuickFixManager> BundleMgrHostImpl::GetQuickFixManagerProxy()
{
#ifdef BUNDLE_FRAMEWORK_QUICK_FIX
    return DelayedSingleton<BundleMgrService>::GetInstance()->GetQuickFixManagerProxy();
#else
    return nullptr;
#endif
}

sptr<IOverlayManager> BundleMgrHostImpl::GetOverlayManagerProxy()
{
#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCTION_GET_OVERLAY_MANAGER_PROXY);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    return DelayedSingleton<BundleMgrService>::GetInstance()->GetOverlayManagerProxy();
#else
    return nullptr;
#endif
}

ErrCode BundleMgrHostImpl::GetSandboxAbilityInfo(const Want &want, int32_t appIndex, int32_t flags, int32_t userId,
    AbilityInfo &info)
{
    APP_LOGD("start GetSandboxAbilityInfo appIndex : %{public}d, userId : %{public}d", appIndex, userId);
    // check appIndex
    if (appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX || appIndex > Constants::MAX_SANDBOX_APP_INDEX) {
        APP_LOGE("the appIndex %{public}d is invalid", appIndex);
        return ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR;
    }
    bool hasPermission = BundlePermissionMgr::VerifyCallingPermissionForAll(
        Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) ||
        (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO) &&
            BundlePermissionMgr::IsSystemApp());
    if (!hasPermission &&
        !BundlePermissionMgr::IsBundleSelfCalling(want.GetElement().GetBundleName(), appIndex)) {
        APP_LOGE_NOFUNC("GetSandboxAbilityInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_APPEXECFWK_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR;
    }
    if (!CheckAcrossUserPermission(userId)) {
        APP_LOGE("GetSandboxAbilityInfo verify permission across local account failed");
        return ERR_APPEXECFWK_PERMISSION_DENIED;
    }
    if (!(dataMgr->QueryAbilityInfo(want, flags, userId, info, appIndex)
        || dataMgr->QueryAbilityInfo(want, flags, Constants::DEFAULT_USERID, info, appIndex)
        || dataMgr->QueryAbilityInfo(want, flags, Constants::U1, info, appIndex))) {
        APP_LOGE("query ability info failed");
        return ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR;
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetSandboxExtAbilityInfos(const Want &want, int32_t appIndex, int32_t flags,
    int32_t userId, std::vector<ExtensionAbilityInfo> &infos)
{
    APP_LOGD("start GetSandboxExtAbilityInfos appIndex : %{public}d, userId : %{public}d", appIndex, userId);
    // check appIndex
    if (appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX || appIndex > Constants::MAX_SANDBOX_APP_INDEX) {
        APP_LOGE("the appIndex %{public}d is invalid", appIndex);
        return ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(want.GetElement().GetBundleName(), appIndex)) {
        APP_LOGE_NOFUNC("GetSandboxExtAbilityInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_APPEXECFWK_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR;
    }

    if (!(dataMgr->QueryExtensionAbilityInfos(want, flags, userId, infos, appIndex)
        || dataMgr->QueryExtensionAbilityInfos(want, flags, Constants::DEFAULT_USERID, infos, appIndex)
        || dataMgr->QueryExtensionAbilityInfos(want, flags, Constants::U1, infos, appIndex))) {
        APP_LOGE("query extension ability info failed");
        return ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR;
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetSandboxExtAbilityInfoOptimal(const Want &want, int32_t appIndex, int32_t flags,
    int32_t userId, ExtensionAbilityInfo &info)
{
    LOG_NOFUNC_D(BMS_TAG_QUERY, "GSEAIOptimal appIndex:%{public}d userId:%{public}d", appIndex, userId);
    int32_t uid = IPCSkeleton::GetCallingUid();
    if (uid != Constants::FOUNDATION_UID) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "GSEAIOptimal uid:%{public}d not foundation", uid);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    // same appIndex check as GetSandboxExtAbilityInfos
    if (appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX || appIndex > Constants::MAX_SANDBOX_APP_INDEX) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "GSEAIOptimal the appIndex %{public}d is invalid", appIndex);
        return ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "GSEAIOptimal DataMgr is nullptr");
        return ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR;
    }
    std::vector<ExtensionAbilityInfo> infos;
    // same userId fallback chain as GetSandboxExtAbilityInfos, without its permission check
    if (!(dataMgr->QueryExtensionAbilityInfos(want, flags, userId, infos, appIndex)
        || dataMgr->QueryExtensionAbilityInfos(want, flags, Constants::DEFAULT_USERID, infos, appIndex)
        || dataMgr->QueryExtensionAbilityInfos(want, flags, Constants::U1, infos, appIndex))) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "GSEAIOptimal query extension ability info failed");
        return ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR;
    }
    if (infos.empty()) {
        LOG_NOFUNC_W(BMS_TAG_QUERY, "GSEAIOptimal no result");
        return ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR;
    }
    dataMgr->SortExtensionAbilityInfos(infos);
    info = infos.front();
    LOG_NOFUNC_I(BMS_TAG_QUERY, "GSEAIOptimal %{public}s/%{public}s/%{public}s",
        info.bundleName.c_str(), info.moduleName.c_str(), info.name.c_str());
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetSandboxHapModuleInfo(const AbilityInfo &abilityInfo, int32_t appIndex, int32_t userId,
    HapModuleInfo &info)
{
    APP_LOGD("start GetSandboxHapModuleInfo appIndex : %{public}d, userId : %{public}d", appIndex, userId);
    // check appIndex
    if (appIndex <= Constants::INITIAL_SANDBOX_APP_INDEX || appIndex > Constants::MAX_SANDBOX_APP_INDEX) {
        APP_LOGE("the appIndex %{public}d is invalid", appIndex);
        return ERR_APPEXECFWK_SANDBOX_INSTALL_PARAM_ERROR;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(abilityInfo.bundleName, appIndex)) {
        APP_LOGE_NOFUNC("GetSandboxHapModuleInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_APPEXECFWK_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR;
    }
    auto sandboxAppHelper = dataMgr->GetSandboxAppHelper();
    if (sandboxAppHelper == nullptr) {
        APP_LOGE("sandboxAppHelper is nullptr");
        return ERR_APPEXECFWK_SANDBOX_QUERY_INTERNAL_ERROR;
    }
    int32_t requestUserId = dataMgr->GetUserId(userId);
    if (requestUserId == Constants::INVALID_USERID) {
        return ERR_APPEXECFWK_SANDBOX_QUERY_INVALID_USER_ID;
    }
    return sandboxAppHelper->GetSandboxHapModuleInfo(abilityInfo, appIndex, requestUserId, info);
}

ErrCode BundleMgrHostImpl::GetMediaData(const std::string &bundleName, const std::string &moduleName,
    const std::string &abilityName, std::unique_ptr<uint8_t[]> &mediaDataPtr, size_t &len, int32_t userId)
{
    // API9 need to be system app, otherwise return empty data
    if (!BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyCallingBundleSdkVersion(ServiceConstants::API_VERSION_NINE)) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetMediaData permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetMediaData(bundleName, moduleName, abilityName, mediaDataPtr, len, userId);
}

void BundleMgrHostImpl::NotifyBundleStatus(const NotifyBundleEvents &installRes)
{
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    commonEventMgr->NotifyBundleStatus(installRes, nullptr);
}

ErrCode BundleMgrHostImpl::SetDebugMode(bool isDebug)
{
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    if (callingUid != Constants::ROOT_UID && callingUid != ServiceConstants::BMS_UID) {
        APP_LOGE("invalid calling uid %{public}d to set debug mode", callingUid);
        return ERR_BUNDLEMANAGER_SET_DEBUG_MODE_UID_CHECK_FAILED;
    }
    if (isDebug) {
        BundleVerifyMgr::EnableDebug();
    } else {
        BundleVerifyMgr::DisableDebug();
    }
    return ERR_OK;
}

bool BundleMgrHostImpl::VerifySystemApi(int32_t beginApiVersion)
{
    APP_LOGD("begin to verify system app");
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCTION_VERIFY_SYSTEM_API);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    return BundlePermissionMgr::VerifySystemApp(beginApiVersion);
}

bool BundleMgrHostImpl::CheckAcrossUserPermission(const int32_t userId)
{
    if (userId == Constants::UNSPECIFIED_USERID) {
        return true;
    }
    if (BundlePermissionMgr::IsNativeTokenType()) {
        return true;
    }
    if (userId == BundleUtil::GetUserIdByCallingUid()) {
        return true;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_BMS_INTERACT_ACROSS_LOCAL_ACCOUNTS)) {
        APP_LOGE("verify permission across local account failed");
        return false;
    }
    return true;
}

ErrCode BundleMgrHostImpl::GetAllAppProvisionInfo(const int32_t userId,
    std::vector<AppProvisionInfo> &appProvisionInfos)
{
    APP_LOGD("begin to GetAllAppProvisionInfo userId: %{public}d", userId);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetAllAppProvisionInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!CheckAcrossUserPermission(userId)) {
        APP_LOGE("verify permission across local account failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    ErrCode ret = dataMgr->GetAllAppProvisionInfo(userId, appProvisionInfos);
    if (ret != ERR_OK) {
        APP_LOGE("GetAllAppProvisionInfo ErrCode: %{public}d", ret);
    }
    return ret;
}

ErrCode BundleMgrHostImpl::GetAllAppInstallExtendedInfo(std::vector<AppInstallExtendedInfo> &appInstallExtendedInfos)
{
    APP_LOGD("begin to GetAllAppInstallExtendedInfo");
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST)) {
        APP_LOGE_NOFUNC("GetAllAppInstallExtendedInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }

    return dataMgr->GetAllAppInstallExtendedInfo(appInstallExtendedInfos);
}

ErrCode BundleMgrHostImpl::GetAppProvisionInfo(const std::string &bundleName, int32_t userId,
    AppProvisionInfo &appProvisionInfo)
{
    APP_LOGD("begin to GetAppProvisionInfo bundleName: %{public}s, userId: %{public}d", bundleName.c_str(),
        userId);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetAppProvisionInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("GetAppProvisionInfo permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    int64_t intervalTime = ONE_DAY;
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        QueryEventInfo info = PrepareQueryEvent(ERR_BUNDLE_MANAGER_INTERNAL_ERROR, bundleName,
            "GetAppProvisionInfo", -1, userId, 0, -1);
        SendQueryBundleInfoEvent(info, intervalTime, true);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode ret = dataMgr->GetAppProvisionInfo(bundleName, userId, appProvisionInfo);
    if (ret != ERR_OK) {
        QueryEventInfo info = PrepareQueryEvent(ret, bundleName, "GetAppProvisionInfo", -1, userId, 0, -1);
        SendQueryBundleInfoEvent(info, intervalTime, false);
    }
    return ret;
}

ErrCode BundleMgrHostImpl::GetAppProvisionInfoInDevice(const std::string &bundleName, int32_t userId,
    std::vector<AppProvisionInfo> &appProvisionInfos)
{
    APP_LOGD("begin to GetAppProvisionInfoInDevice bundleName: %{public}s, userId: %{public}d",
        bundleName.c_str(), userId);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetAppProvisionInfoInDevice permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!CheckAcrossUserPermission(userId)) {
        APP_LOGE("verify permission across local account failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    ErrCode ret = dataMgr->GetAppProvisionInfoInDevice(bundleName, userId, appProvisionInfos);
    if (ret != ERR_OK) {
        APP_LOGE("GetAppProvisionInfoInDevice ErrCode: %{public}d", ret);
    }
    return ret;
}

ErrCode BundleMgrHostImpl::GetAllAppProvisionInfoInDevice(const int32_t userId,
    std::vector<AppProvisionInfo> &appProvisionInfos)
{
    APP_LOGD("begin to GetAllAppProvisionInfoInDevice userId: %{public}d", userId);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST)) {
        APP_LOGE_NOFUNC("GetAllAppProvisionInfoInDevice permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!CheckAcrossUserPermission(userId)) {
        APP_LOGE("verify permission across local account failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    ErrCode ret = dataMgr->GetAllAppProvisionInfoInDevice(userId, appProvisionInfos);
    if (ret != ERR_OK) {
        APP_LOGE("GetAllAppProvisionInfoInDevice ErrCode: %{public}d", ret);
    }
    return ret;
}

ErrCode BundleMgrHostImpl::GetProvisionMetadata(const std::string &bundleName, int32_t userId,
    std::vector<Metadata> &provisionMetadatas)
{
    bool permissionVerify = [bundleName]() {
        if (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
            return true;
        }
        if (BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO) &&
            BundlePermissionMgr::IsSystemApp()) {
            return true;
        }
        if (BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
            return true;
        }
        return false;
    }();
    if (!permissionVerify) {
        APP_LOGE_NOFUNC("GetProvisionMetadata permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (BundlePermissionMgr::IsSystemApp() &&
        !BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("GetProvisionMetadata permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetProvisionMetadata(bundleName, userId, provisionMetadatas);
}

ErrCode BundleMgrHostImpl::GetAllSharedBundleInfo(std::vector<SharedBundleInfo> &sharedBundles)
{
    APP_LOGD("begin to GetAllSharedBundleInfo");
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    const uint64_t callerToken = IPCSkeleton::GetCallingFullTokenID();
    bool hasPermission = false;
    if (BundlePermissionMgr::IsCliToolCalling(callerToken)) {
        // Cli tool callers require GET_INSTALLED_BUNDLE_LIST.
        hasPermission = BundlePermissionMgr::VerifyCallingPermissionForAll(
            Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST);
    } else {
        // Non-cli callers require GET_BUNDLE_INFO_PRIVILEGED or GET_INSTALLED_BUNDLE_LIST.
        hasPermission = BundlePermissionMgr::VerifyCallingPermissionsForAll({
            Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
            Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST
        });
    }
    if (!hasPermission) {
        APP_LOGE_NOFUNC("GetAllSharedBundleInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetAllSharedBundleInfo(sharedBundles);
}

ErrCode BundleMgrHostImpl::SetAlternateModuleEnabled(const std::string &bundleName, const std::string &moduleName,
    int64_t versionCode, bool isEnabled)
{
    APP_LOGI("bundleName: %{private}s, moduleName: %{private}s, versionCode: %{public}lld, isEnabled: %{public}d",
        bundleName.c_str(), moduleName.c_str(), static_cast<long long>(versionCode), isEnabled);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_INSTALL_BUNDLE)) {
        APP_LOGE_NOFUNC("SetAlternateModuleEnabled permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    return dataMgr->SetAlternateModuleState(bundleName, moduleName, versionCode, isEnabled);
}

ErrCode BundleMgrHostImpl::GetAlternateModuleState(const std::string &bundleName, const std::string &moduleName,
    int64_t versionCode, bool &enabled)
{
    enabled = false;
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetAlternateModuleState permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    return dataMgr->GetAlternateModuleState(bundleName, moduleName, versionCode, enabled);
}

ErrCode BundleMgrHostImpl::QueryReconcileCache(const std::string &bundleName, MessageParcel &reply)
{
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("QueryReconcileCache permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        if (!reply.WriteInt32(ERR_BUNDLE_MANAGER_PERMISSION_DENIED)) {
            APP_LOGE("write reconcile cache query reply failed");
            return ERR_APPEXECFWK_PARCEL_ERROR;
        }
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    // The query is foundation-only: only the foundation process identity
    // is trusted beyond the permission gate, mirroring the
    // GetSignatureInfoByBundleName foundation check.
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    if (callingUid != Constants::FOUNDATION_UID) {
        APP_LOGE_NOFUNC("QueryReconcileCache calling uid %{public}d is not foundation", callingUid);
        if (!reply.WriteInt32(ERR_BUNDLE_MANAGER_PERMISSION_DENIED)) {
            APP_LOGE("write reconcile cache query reply failed");
            return ERR_APPEXECFWK_PARCEL_ERROR;
        }
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    APP_LOGD("QueryReconcileCache bundleName: %{public}s", bundleName.c_str());
    auto installdClient = DelayedSingleton<InstalldClient>::GetInstance();
    if (installdClient == nullptr) {
        APP_LOGE("installdClient is nullptr");
        if (!reply.WriteInt32(ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR)) {
            APP_LOGE("write reconcile cache query reply failed");
            return ERR_APPEXECFWK_PARCEL_ERROR;
        }
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    ReconcileCacheParam param;
    // The installd reply errno-merges business codes (parcel_macro.h: codes
    // >= APPEXECFWK_INSTALLD_ERR_OFFSET carry the errno in the low bits of
    // the code's reserved range) and the proxy returns the combined code
    // as-is — floor it back to the pure business code here
    // (ExtractInstalldBusinessErrCode) so the tool-facing reply carries the
    // v12 state set exactly. Client-side codes (PARCEL_ERROR,
    // INSTALLD_SERVICE_ERROR, INSTALLD_SERVICE_DIED) sit below the installd
    // offset and pass through unchanged.
    ErrCode result = ExtractInstalldBusinessErrCode(
        installdClient->ParseReconcileCache(bundleName, param));
    if (!reply.WriteInt32(result)) {
        APP_LOGE("write reconcile cache query result failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    // v12: the state set is fully encoded in the extracted result code —
    // ERR_OK carries the record stream, NOT_EXIST is the normal no-record
    // state (the tool maps it back to the historical {"isExist": false}
    // output), PARSE_FAILED/RW_FAILED surface the code itself.
    if (result == ERR_OK && !reply.WriteParcelable(&param)) {
        APP_LOGE("write reconcile cache param failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    return result;
}

ErrCode BundleMgrHostImpl::GetSharedBundleInfo(const std::string &bundleName, const std::string &moduleName,
    std::vector<SharedBundleInfo> &sharedBundles)
{
    APP_LOGD("GetSharedBundleInfo: bundleName: %{public}s, moduleName: %{public}s",
        bundleName.c_str(), moduleName.c_str());
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetSharedBundleInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetSharedBundleInfo(bundleName, moduleName, sharedBundles);
}

ErrCode BundleMgrHostImpl::GetSharedBundleInfoBySelf(const std::string &bundleName,
    SharedBundleInfo &sharedBundleInfo)
{
    APP_LOGD("begin to GetSharedBundleInfoBySelf bundleName: %{public}s", bundleName.c_str());
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCTION_GET_SHARED_BUNDLE_INFO_BY_SELF);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    const uint64_t callerToken = IPCSkeleton::GetCallingFullTokenID();
    bool hasPermission = false;
    if (BundlePermissionMgr::IsCliToolCalling(callerToken)) {
        // Cli tool callers require GET_INSTALLED_BUNDLE_LIST.
        hasPermission = BundlePermissionMgr::VerifyCallingPermissionForAll(
            Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST);
    } else {
        // Non-cli callers require GET_BUNDLE_INFO_PRIVILEGED, GET_BUNDLE_INFO,
        // GET_INSTALLED_BUNDLE_LIST or bundle self calling.
        hasPermission = BundlePermissionMgr::VerifyCallingPermissionsForAll({
            Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
            Constants::PERMISSION_GET_BUNDLE_INFO,
            Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST
        }) || BundlePermissionMgr::IsBundleSelfCalling(bundleName);
    }
    if (!hasPermission) {
        APP_LOGE_NOFUNC("GetSharedBundleInfoBySelf permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetSharedBundleInfoBySelf(bundleName, sharedBundleInfo);
}

ErrCode BundleMgrHostImpl::GetSharedDependencies(const std::string &bundleName, const std::string &moduleName,
    std::vector<Dependency> &dependencies)
{
    APP_LOGD("GetSharedDependencies: bundleName: %{public}s, moduleName: %{public}s",
        bundleName.c_str(), moduleName.c_str());
    const uint64_t callerToken = IPCSkeleton::GetCallingFullTokenID();
    bool hasPermission = false;
    if (BundlePermissionMgr::IsCliToolCalling(callerToken)) {
        // Cli tool callers require GET_INSTALLED_BUNDLE_LIST.
        hasPermission = BundlePermissionMgr::VerifyCallingPermissionForAll(
            Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST);
    } else {
        // Non-cli callers require GET_BUNDLE_INFO_PRIVILEGED, GET_INSTALLED_BUNDLE_LIST
        // or bundle self calling.
        hasPermission = BundlePermissionMgr::VerifyCallingPermissionsForAll({
            Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
            Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST
        }) || BundlePermissionMgr::IsBundleSelfCalling(bundleName);
    }
    if (!hasPermission) {
        APP_LOGE_NOFUNC("GetSharedDependencies permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetSharedDependencies(bundleName, moduleName, dependencies);
}

bool BundleMgrHostImpl::VerifyDependency(const std::string &sharedBundleName)
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }

    std::string callingBundleName;
    bool ret = dataMgr->GetBundleNameForUid(IPCSkeleton::GetCallingUid(), callingBundleName);
    if (!ret) {
        APP_LOGE("GetBundleNameForUid failed");
        return false;
    }

    InnerBundleInfo callingBundleInfo;
    if (!dataMgr->FetchInnerBundleInfo(callingBundleName, callingBundleInfo)) {
        APP_LOGE("get %{public}s failed", callingBundleName.c_str());
        return false;
    }

    // check whether callingBundleName is dependent on sharedBundleName
    const auto& dependencies = callingBundleInfo.GetDependencies();
    auto iter = std::find_if(dependencies.begin(), dependencies.end(), [&sharedBundleName](const auto &dependency) {
        return dependency.bundleName == sharedBundleName;
    });
    if (iter == dependencies.end()) {
        APP_LOGE("%{public}s is not dependent on %{public}s", callingBundleName.c_str(), sharedBundleName.c_str());
        return false;
    }
    APP_LOGD("verify dependency successfully");
    return true;
}

bool BundleMgrHostImpl::IsPreInstallApp(const std::string &bundleName)
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->IsPreInstallApp(bundleName);
}

ErrCode BundleMgrHostImpl::GetProxyDataInfos(const std::string &bundleName, const std::string &moduleName,
    std::vector<ProxyData> &proxyDatas, int32_t userId)
{
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE("verify token type failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetProxyDataInfos(bundleName, moduleName, userId, proxyDatas);
}

ErrCode BundleMgrHostImpl::GetAllProxyDataInfos(std::vector<ProxyData> &proxyDatas, int32_t userId)
{
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE("verify token type failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetAllProxyDataInfos(userId, proxyDatas);
}

ErrCode BundleMgrHostImpl::GetSpecifiedDistributionType(const std::string &bundleName,
    std::string &specifiedDistributionType)
{
    APP_LOGD("GetSpecifiedDistributionType bundleName: %{public}s", bundleName.c_str());
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetSpecifiedDistributionType permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetSpecifiedDistributionType(bundleName, specifiedDistributionType);
}

ErrCode BundleMgrHostImpl::BatchGetSpecifiedDistributionType(const std::vector<std::string> &bundleNames,
    std::vector<BundleDistributionType> &specifiedDistributionTypes)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("BatchGetSpecifiedDistributionType permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    for (const std::string &bundleName : bundleNames) {
        AppExecFwk::BundleDistributionType specifiedDistributionType;
        if (bundleName.empty()) {
            specifiedDistributionType.errCode = ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
            specifiedDistributionTypes.emplace_back(specifiedDistributionType);
            continue;
        }
        ErrCode ret = dataMgr->GetSpecifiedDistributionType(bundleName, specifiedDistributionType.distributionType);
        specifiedDistributionType.bundleName = bundleName;
        specifiedDistributionType.errCode = ret;
        specifiedDistributionTypes.emplace_back(specifiedDistributionType);
    }

    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetAdditionalInfo(const std::string &bundleName,
    std::string &additionalInfo)
{
    APP_LOGD("GetAdditionalInfo bundleName: %{public}s", bundleName.c_str());
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetAdditionalInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetAdditionalInfo(bundleName, additionalInfo);
}

ErrCode BundleMgrHostImpl::BatchGetAdditionalInfo(const std::vector<std::string> &bundleNames,
    std::vector<BundleAdditionalInfo> &additionalInfos)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("BatchGetAdditionalInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }

    for (const std::string &bundleName : bundleNames) {
        AppExecFwk::BundleAdditionalInfo additionalInfo;
        if (bundleName.empty()) {
            additionalInfo.errCode = ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
            additionalInfos.emplace_back(additionalInfo);
            continue;
        }
        ErrCode ret = dataMgr->GetAdditionalInfo(bundleName, additionalInfo.additionalInfo);
        additionalInfo.bundleName = bundleName;
        additionalInfo.errCode = ret;
        additionalInfos.emplace_back(additionalInfo);
    }

    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetAdditionalInfoForAllUser(const std::string &bundleName,
    std::string &additionalInfo)
{
    APP_LOGD("GetAdditionalInfoForAllUser bundleName: %{public}s", bundleName.c_str());
    int32_t uid = OHOS::IPCSkeleton::GetCallingUid();
    if (uid != Constants::FOUNDATION_UID) {
        LOG_E(BMS_TAG_DEFAULT, "uid: %{public}d not foundation", uid);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetAdditionalInfoForAllUser(bundleName, additionalInfo);
}

ErrCode BundleMgrHostImpl::SetExtNameOrMIMEToApp(const std::string &bundleName, const std::string &moduleName,
    const std::string &abilityName, const std::string &extName, const std::string &mimeType)
{
    APP_LOGD("SetExtNameOrMIMEToApp bundleName: %{public}s, moduleName: %{public}s, \
        abilityName: %{public}s, extName: %{public}s, mimeType: %{public}s",
        bundleName.c_str(), moduleName.c_str(), abilityName.c_str(), extName.c_str(), mimeType.c_str());
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("SetExtNameOrMIMEToApp permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->SetExtNameOrMIMEToApp(bundleName, moduleName, abilityName, extName, mimeType);
}

ErrCode BundleMgrHostImpl::DelExtNameOrMIMEToApp(const std::string &bundleName, const std::string &moduleName,
    const std::string &abilityName, const std::string &extName, const std::string &mimeType)
{
    APP_LOGD("DelExtNameOrMIMEToApp bundleName: %{public}s, moduleName: %{public}s, \
        abilityName: %{public}s, extName: %{public}s, mimeType: %{public}s",
        bundleName.c_str(), moduleName.c_str(), abilityName.c_str(), extName.c_str(), mimeType.c_str());
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("DelExtNameOrMIMEToApp permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->DelExtNameOrMIMEToApp(bundleName, moduleName, abilityName, extName, mimeType);
}

bool BundleMgrHostImpl::QueryDataGroupInfos(const std::string &bundleName, int32_t userId,
    std::vector<DataGroupInfo> &infos)
{
    APP_LOGD("QueryDataGroupInfos bundleName: %{public}s, userId: %{public}d", bundleName.c_str(), userId);
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("QueryDataGroupInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return false;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return false;
    }
    return dataMgr->QueryDataGroupInfos(bundleName, userId, infos);
}

ErrCode BundleMgrHostImpl::QueryIpcGroupInfos(const std::string &bundleName, int32_t userId,
    std::vector<IpcGroupInfo> &infos)
{
    APP_LOGD("QueryIpcGroupInfos bundleName: %{public}s, userId: %{public}d", bundleName.c_str(), userId);
    // The only consumer runs in the foundation process: verify the caller UID instead of
    // asking for an extra permission code.
    int32_t uid = IPCSkeleton::GetCallingUid();
    if (uid != Constants::FOUNDATION_UID) {
        APP_LOGE_NOFUNC("QueryIpcGroupInfos caller is not foundation, uid:%{public}d", uid);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    // Cross-user check: reading another user's group identity requires the across-user permission.
    if (!BundlePermissionMgr::VerifyAcrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("QueryIpcGroupInfos cross user denied, userId:%{public}d", userId);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->QueryIpcGroupInfos(bundleName, userId, infos);
}

bool BundleMgrHostImpl::GetGroupDir(const std::string &dataGroupId, std::string &dir)
{
    APP_LOGD("GetGroupDir dataGroupId: %{public}s", dataGroupId.c_str());
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return false;
    }
    int32_t userId = AccountHelper::GetUserIdByCallerType();
    return dataMgr->GetGroupDir(dataGroupId, dir, userId);
}

bool BundleMgrHostImpl::QueryAppGalleryBundleName(std::string &bundleName)
{
    APP_LOGD("QueryAppGalleryBundleName in bundle host impl start");
    bundleName = OHOS::system::GetParameter(ServiceConstants::CLOUD_SHADER_OWNER, "");
    if (bundleName.empty()) {
        APP_LOGW("AppGallery GetParameter is empty");
        return false;
    }
    APP_LOGD("bundleName is %{public}s", bundleName.c_str());
    return  true;
}

bool BundleMgrHostImpl::GetLabelByBundleName(const std::string &bundleName, int32_t userId, std::string &result)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGI("GetLabelByBundleName -n %{public}s -u %{public}d", bundleName.c_str(), userId);
#ifdef BUNDLE_FRAMEWORK_BUNDLE_RESOURCE
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return false;
    }

    if (!dataMgr->HasAppOrAtomicServiceInUser(bundleName, userId)) {
        APP_LOGE("find fail");
        return false;
    }
    auto manager = DelayedSingleton<BundleResourceManager>::GetInstance();
    if (manager == nullptr) {
        APP_LOGE("manager nullptr, bundleName %{public}s", bundleName.c_str());
        return false;
    }

    BundleResourceInfo bundleResourceInfo;
    uint32_t flags = static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_LABEL);
    if (!manager->GetBundleResourceInfo(bundleName, flags, bundleResourceInfo)) {
        APP_LOGE_NOFUNC("get resource failed -n %{public}s -f %{public}u", bundleName.c_str(), flags);
        return false;
    }
    result.append(bundleResourceInfo.label);
    result.append(NEW_LINE);
#else
    APP_LOGI("bundle resurce not support");
    result.append(RESOURCE_NOT_SUPPORT);
#endif
    return true;
}

bool BundleMgrHostImpl::GetAllBundleLabel(int32_t userId, std::string &labels)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGI("GetAllBundleLabel -u %{public}d", userId);
#ifdef BUNDLE_FRAMEWORK_BUNDLE_RESOURCE
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return false;
    }
    std::vector<std::string> bundleList;
    if (!dataMgr->GetAllAppAndAtomicServiceInUser(userId, bundleList)) {
        APP_LOGE("get failed user %{public}d", userId);
        return false;
    }
    auto manager = DelayedSingleton<BundleResourceManager>::GetInstance();
    if (manager == nullptr) {
        APP_LOGE("manager nullptr");
        return false;
    }
    nlohmann::json jsonArray = nlohmann::json::array();
    for (const std::string &bundleName : bundleList) {
        BundleResourceInfo bundleResourceInfo;
        uint32_t flags = static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_LABEL);
        if (!manager->GetBundleResourceInfo(bundleName, flags, bundleResourceInfo)) {
            APP_LOGE_NOFUNC("get resource failed -n %{public}s -f %{public}u", bundleName.c_str(), flags);
            continue;
        }
        nlohmann::json entry;
        entry[BUNDLE_NAME] = bundleResourceInfo.bundleName;
        entry[LABEL] = bundleResourceInfo.label;
        jsonArray.push_back(entry);
    }
    labels.append(jsonArray.dump(JSON_INDENTATION));
    labels.append(NEW_LINE);
#else
    APP_LOGI("bundle resurce not support");
    labels.append(RESOURCE_NOT_SUPPORT);
#endif
    return true;
}

ErrCode BundleMgrHostImpl::QueryExtensionAbilityInfosWithTypeName(const Want &want, const std::string &typeName,
    int32_t flags, int32_t userId, std::vector<ExtensionAbilityInfo> &extensionInfos)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        LOG_E(BMS_TAG_QUERY, "Non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(want.GetElement().GetBundleName())) {
        APP_LOGE_NOFUNC("QueryExtensionAbilityInfosWithTypeName permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode ret = dataMgr->QueryExtensionAbilityInfosV9(want, flags, userId, infos);
    dataMgr->QueryAllCloneExtensionInfosV9(want, flags, userId, infos);
    if (infos.empty()) {
        if (ret != ERR_OK) {
            LOG_E(BMS_TAG_QUERY,
                "QueryExtensionAbilityInfosV9 is failed, -type %{public}s, -f %{public}d -u %{public}d ret: %{public}d",
                typeName.c_str(), flags, userId, ret);
            return ret;
        }
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    if (typeName.empty()) {
        extensionInfos = infos;
    } else {
        for_each(infos.begin(), infos.end(), [&typeName, &extensionInfos](const auto &info)->decltype(auto) {
            APP_LOGD("Input typeName is %{public}s, info.type is %{public}s",
                typeName.c_str(), info.extensionTypeName.c_str());
            if (typeName == info.extensionTypeName) {
                extensionInfos.emplace_back(info);
            }
        });
    }
    if (extensionInfos.empty()) {
        LOG_W(BMS_TAG_QUERY, "No valid extension info can be inquired");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::QueryExtensionAbilityInfosOnlyWithTypeName(const std::string &typeName,
    uint32_t flags, int32_t userId, std::vector<ExtensionAbilityInfo> &extensionInfos)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("Non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO})) {
        APP_LOGE_NOFUNC("QueryExtensionAbilityInfosOnlyWithTypeName permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (typeName.empty()) {
        APP_LOGE("Input typeName is empty");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    std::vector<ExtensionAbilityInfo> infos;
    ErrCode ret = dataMgr->QueryExtensionAbilityInfosByExtensionTypeName(typeName, flags, userId, infos);
    if (ret != ERR_OK) {
        APP_LOGE("QueryExtensionAbilityInfosByExtensionTypeName is failed");
        return ret;
    }
    if ((flags &
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_BY_TYPE_NAME)) ==
        static_cast<uint32_t>(GetExtensionAbilityInfoFlag::GET_EXTENSION_ABILITY_INFO_BY_TYPE_NAME)) {
        extensionInfos = infos;
        return ret;
    }
    for_each(infos.begin(), infos.end(), [&typeName, &extensionInfos](const auto &info)->decltype(auto) {
        APP_LOGD("Input typeName is %{public}s, info.type is %{public}s",
            typeName.c_str(), info.extensionTypeName.c_str());
        if (typeName == info.extensionTypeName) {
            extensionInfos.emplace_back(info);
        }
    });
    if (extensionInfos.empty()) {
        APP_LOGW("No valid extension info can be inquired");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::ResetAOTCompileStatus(const std::string &bundleName, const std::string &moduleName,
    int32_t triggerMode)
{
    APP_LOGD("ResetAOTCompileStatus begin");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::string callingBundleName;
    ErrCode ret = dataMgr->GetNameForUid(IPCSkeleton::GetCallingUid(), callingBundleName);
    if (ret != ERR_OK || bundleName != callingBundleName) {
        APP_LOGE_NOFUNC("ResetAOTCompileStatus permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    return dataMgr->ResetAOTCompileStatus(bundleName, moduleName, triggerMode);
}

ErrCode BundleMgrHostImpl::GetJsonProfile(ProfileType profileType, const std::string &bundleName,
    const std::string &moduleName, std::string &profile, int32_t userId)
{
    APP_LOGD("GetJsonProfile profileType: %{public}d, bundleName: %{public}s, moduleName: %{public}s"
        "userId: %{public}d", profileType, bundleName.c_str(), moduleName.c_str(), userId);
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
        Constants::PERMISSION_GET_BUNDLE_INFO}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetJsonProfile permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("GetJsonProfile permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetJsonProfile(profileType, bundleName, moduleName, profile, userId);
}

ErrCode BundleMgrHostImpl::GetLaunchServices(const std::string &bundleName, const std::string &moduleName,
    int32_t userId, LaunchServicesResult &result)
{
    APP_LOGD("GetLaunchServices bundleName: %{public}s, moduleName: %{public}s",
        bundleName.c_str(), moduleName.c_str());
    // Only allow foundation process to call
    int32_t uid = IPCSkeleton::GetCallingUid();
    if (uid != Constants::FOUNDATION_UID) {
        APP_LOGE("uid: %{public}d not foundation", uid);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetLaunchServices(bundleName, moduleName, userId, result);
}

ErrCode BundleMgrHostImpl::GetJsonProfileForSelf(ProfileType profileType, const std::string &moduleName,
    std::string &profile)
{
    APP_LOGD("GetJsonProfileForSelf profileType: %{public}d, moduleName: %{public}s",
        profileType, moduleName.c_str());
    // This interface only allows a caller to obtain its own NETWORK_PROFILE.
    if (profileType != ProfileType::NETWORK_PROFILE) {
        APP_LOGE("GetJsonProfileForSelf only support NETWORK_PROFILE, profileType: %{public}d", profileType);
        return ERR_BUNDLE_MANAGER_PROFILE_NOT_EXIST;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    // bundleName is resolved from the caller's uid on the service side, so the caller cannot
    // spoof another bundle's name to sniff its profile.
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    std::string bundleName;
    if (!dataMgr->GetBundleNameForUid(callingUid, bundleName)) {
        APP_LOGE("GetBundleNameForUid failed, callingUid: %{public}d", callingUid);
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }
    // userId is omitted: UNSPECIFIED_USERID is resolved to the active user inside GetJsonProfile.
    return dataMgr->GetJsonProfile(profileType, bundleName, moduleName, profile,
        Constants::UNSPECIFIED_USERID);
}

ErrCode BundleMgrHostImpl::SetAdditionalInfo(const std::string &bundleName,
    const std::string &additionalInfo)
{
    APP_LOGD("Called. BundleName: %{public}s", bundleName.c_str());
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("Non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }

    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("SetAdditionalInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    std::string appGalleryBundleName;
    QueryAppGalleryBundleName(appGalleryBundleName);

    std::string callingBundleName;
    ObtainCallingBundleName(callingBundleName);

    if (appGalleryBundleName.empty() || callingBundleName.empty() || appGalleryBundleName != callingBundleName) {
        APP_LOGE("Failed, appGalleryBundleName: %{public}s. callingBundleName: %{public}s",
            appGalleryBundleName.c_str(), callingBundleName.c_str());
        return ERR_BUNDLE_MANAGER_NOT_APP_GALLERY_CALL;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->SetAdditionalInfo(bundleName, additionalInfo);
}

ErrCode BundleMgrHostImpl::SetAdditionalInfoByIndex(const std::string &bundleName,
    const std::string &additionalInfo, int32_t appIndex)
{
    APP_LOGD("Called. BundleName: %{public}s, appIndex: %{public}d", bundleName.c_str(), appIndex);
    if (appIndex != Constants::DEFAULT_APP_INDEX && appIndex != ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) {
        APP_LOGE("appIndex %{public}d is invalid", appIndex);
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }

    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("Non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }

    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("SetAdditionalInfoByIndex permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    std::string appGalleryBundleName;
    QueryAppGalleryBundleName(appGalleryBundleName);

    std::string callingBundleName;
    ObtainCallingBundleName(callingBundleName);

    if (appGalleryBundleName.empty() || callingBundleName.empty() || appGalleryBundleName != callingBundleName) {
        APP_LOGE("Failed, appGalleryBundleName: %{public}s. callingBundleName: %{public}s",
            appGalleryBundleName.c_str(), callingBundleName.c_str());
        return ERR_BUNDLE_MANAGER_NOT_APP_GALLERY_CALL;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->SetAdditionalInfoByIndex(bundleName, additionalInfo, appIndex);
}

ErrCode BundleMgrHostImpl::CreateBundleDataDir(int32_t userId)
{
    if (!BundlePermissionMgr::IsCallingUidValid(Constants::ROOT_UID)) {
        APP_LOGE("IsCallingUidValid failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->CreateBundleDataDir(userId);
}

ErrCode BundleMgrHostImpl::CreateBundleDataDirWithEl(int32_t userId, DataDirEl dirEl)
{
    if (!BundlePermissionMgr::IsCallingUidValid(Constants::STORAGE_MANAGER_UID)) {
        APP_LOGE("IsCallingUidValid failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->CreateBundleDataDirWithEl(userId, dirEl);
}

ErrCode BundleMgrHostImpl::CreateBundleDataDirByBundleName(
    const std::string &bundleName, int32_t userId, int32_t appIndex)
{
    if (!BundlePermissionMgr::IsCallingUidValid(Constants::FOUNDATION_UID)) {
        LOG_E(BMS_TAG_INSTALLER, "IsCallingUidValid failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_INSTALLER, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->CreateBundleDataDirByBundleName(bundleName, userId, appIndex);
}

ErrCode BundleMgrHostImpl::UpdateAppEncryptedStatus(const std::string &bundleName, bool isExisted, int32_t appIndex)
{
    if (!BundlePermissionMgr::IsCallingUidValid(Constants::CODE_PROTECT_UID)) {
        APP_LOGE("IsCallingUidValid failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->UpdateAppEncryptedStatus(bundleName, isExisted, appIndex);
}

ErrCode BundleMgrHostImpl::MigrateData(const std::vector<std::string> &sourcePaths, const std::string &destinationPath)
{
    APP_LOGI("MigrateData start");
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("Non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }

    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_MIGRATE_DATA)) {
        APP_LOGE_NOFUNC("MigrateData permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    std::vector<std::string> filteredSourcePaths = sourcePaths;
    std::string filteredDestPath = destinationPath;
    auto result = MigrateDataParameterCheck(filteredSourcePaths, filteredDestPath);
    if (result != ERR_OK) {
        APP_LOGE("migrate data parameter check err:%{public}d", result);
        return result;
    }

    result = MigrateDataUserAuthentication();
    if (result != ERR_OK) {
        APP_LOGE("migrate data user authentication err:%{public}d", result);
        return result;
    }

    auto installdClient = InstalldClient::GetInstance();
    if (installdClient == nullptr) {
        APP_LOGE("get install client err");
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_OTHER_REASON_FAILED;
    }

    result = installdClient->MigrateData(filteredSourcePaths, filteredDestPath);
    if (result != ERR_OK) {
        APP_LOGE("migrate data filesd, errcode:%{public}d", result);
    }
    APP_LOGI("MigrateData end");
    return result;
}

ErrCode BundleMgrHostImpl::MigrateDataParameterCheck(
    std::vector<std::string> &sourcePaths, std::string &destinationPath)
{
    if (sourcePaths.size() > VECTOR_SIZE_MAX) {
        APP_LOGE("source paths size out of range");
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_INVALID;
    }
    auto checkPath = [](const auto &path) { return path.find(ServiceConstants::RELATIVE_PATH) != std::string::npos; };
    if (sourcePaths.empty() || std::any_of(sourcePaths.begin(), sourcePaths.end(), checkPath)) {
        APP_LOGE("source paths check err");
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_INVALID;
    }
    if (destinationPath.empty() || checkPath(destinationPath)) {
        APP_LOGE("destinationPath err: %{private}s", destinationPath.c_str());
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_DESTINATION_PATH_INVALID;
    }
    return CheckSandboxPath(sourcePaths, destinationPath);
}

ErrCode BundleMgrHostImpl::CheckSandboxPath(std::vector<std::string> &sourcePaths, std::string &destinationPath)
{
    bool sourcePathCheck = std::any_of(
        sourcePaths.begin(), sourcePaths.end(), [](const auto &path) { return BundleUtil::IsSandBoxPath(path); });
    if (!sourcePathCheck && !BundleUtil::IsSandBoxPath(destinationPath)) {
        APP_LOGD("the current paths does not involve sandbox path");
        return ERR_OK;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_OTHER_REASON_FAILED;
    }
    auto uid = IPCSkeleton::GetCallingUid();
    std::string bundleName;
    if (!dataMgr->GetBundleNameForUid(uid, bundleName)) {
        APP_LOGE("GetBundleNameForUid failed uid:%{public}d", uid);
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_OTHER_REASON_FAILED;
    }
    std::string realPath{ "" };
    for (size_t index = 0; index < sourcePaths.size(); ++index) {
        if (!BundleUtil::IsSandBoxPath(sourcePaths[index])) {
            continue;
        }
        if (BundleUtil::RevertToRealPath(sourcePaths[index], bundleName, realPath)) {
            APP_LOGD("convert source sandbox path[%{public}s] to read path[%{public}s]", sourcePaths[index].c_str(),
                realPath.c_str());
            sourcePaths[index] = realPath;
        }
    }
    if (BundleUtil::IsSandBoxPath(destinationPath)) {
        if (BundleUtil::RevertToRealPath(destinationPath, bundleName, realPath)) {
            APP_LOGD("convert destination sandbox path[%{public}s] to read path[%{public}s]", destinationPath.c_str(),
                realPath.c_str());
            destinationPath = realPath;
        } else {
            APP_LOGE("destination path[%{public}s] revert to real path invalid", destinationPath.c_str());
            return ERR_BUNDLE_MANAGER_MIGRATE_DATA_DESTINATION_PATH_INVALID;
        }
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::MigrateDataUserAuthentication()
{
#ifdef BMS_USER_AUTH_FRAMEWORK_ENABLED
    int32_t userId = AccountHelper::GetUserIdByCallerType();
    if (userId == Constants::INVALID_USERID) {
        APP_LOGE("userId %{public}d is invalid", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    std::vector<UserIam::UserAuth::AuthType> authTypes{ UserIam::UserAuth::AuthType::PIN,
        UserIam::UserAuth::AuthType::FACE, UserIam::UserAuth::AuthType::FINGERPRINT };
    u_int8_t keyLength{ 32 };
    u_int8_t keyMinValue{ 0 };
    u_int8_t keyMaxValue{ 9 };

    UserIam::UserAuth::WidgetAuthParam authParam;
    authParam.userId = userId;
    authParam.challenge = BundleUtil::GenerateRandomNumbers(keyLength, keyMinValue, keyMaxValue);
    authParam.authTypes = authTypes;
    authParam.authTrustLevel = UserIam::UserAuth::AuthTrustLevel::ATL3;

    UserIam::UserAuth::WidgetParam widgetInfo;
    widgetInfo.title = AUTH_TITLE;
    widgetInfo.windowMode = UserIam::UserAuth::WindowModeType::UNKNOWN_WINDOW_MODE;

    std::shared_ptr<MigrateDataUserAuthCallback> userAuthaCallback = std::make_shared<MigrateDataUserAuthCallback>();
    if (userAuthaCallback == nullptr) {
        APP_LOGE("make shared err!");
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_USER_AUTHENTICATION_FAILED;
    }
    auto contextId =
        UserIam::UserAuth::UserAuthClientImpl::GetInstance().BeginWidgetAuth(authParam, widgetInfo, userAuthaCallback);
    if (contextId == BAD_CONTEXT_ID) {
        APP_LOGE("begin user auth err!");
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_USER_AUTHENTICATION_FAILED;
    }
    auto result = userAuthaCallback->GetUserAuthResult();
    if (result != ERR_OK) {
        APP_LOGE("user auth err:%{public}d", result);
        if (result == ERR_BUNDLE_MANAGER_MIGRATE_DATA_USER_AUTHENTICATION_TIME_OUT) {
            UserIam::UserAuth::UserAuthClientImpl::GetInstance().CancelAuthentication(contextId);
            return result;
        }
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_USER_AUTHENTICATION_FAILED;
    }
    return ERR_OK;
#else
    APP_LOGE("user auth framework is not enabled");
    return ERR_BUNDLE_MANAGER_MIGRATE_DATA_USER_AUTHENTICATION_FAILED;
#endif
}

sptr<IBundleResource> BundleMgrHostImpl::GetBundleResourceProxy()
{
#ifdef BUNDLE_FRAMEWORK_BUNDLE_RESOURCE
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCTION_GET_BUNDLE_RESOURCE_PROXY);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    return DelayedSingleton<BundleMgrService>::GetInstance()->GetBundleResourceProxy();
#else
    return nullptr;
#endif
}

sptr<IBundleSkillManager> BundleMgrHostImpl::GetSkillManagerProxy()
{
    return DelayedSingleton<BundleMgrService>::GetInstance()->GetSkillManagerProxy();
}

bool BundleMgrHostImpl::GetPreferableBundleInfoFromHapPaths(const std::vector<std::string> &hapPaths,
    BundleInfo &bundleInfo)
{
    if (hapPaths.empty()) {
        return false;
    }
    for (auto hapPath: hapPaths) {
        BundleInfo resultBundleInfo;
        ScopedDecompressedHap scopedHap(hapPath);
        if (!scopedHap.IsValid() ||
            !GetBundleArchiveInfo(scopedHap.GetHapPath(), GET_BUNDLE_DEFAULT, resultBundleInfo)) {
            return false;
        }
        bundleInfo = resultBundleInfo;
        if (!bundleInfo.hapModuleInfos.empty()) {
            bundleInfo.hapModuleInfos[0].hapPath = hapPath;
            if (bundleInfo.hapModuleInfos[0].moduleType == ModuleType::ENTRY) {
                return true;
            }
        }
    }
    return true;
}

ErrCode BundleMgrHostImpl::GetRecoverableApplicationInfo(
    std::vector<RecoverableApplicationInfo> &recoverableApplicaitons)
{
    APP_LOGD("begin to GetRecoverableApplicationInfo");
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    const uint64_t callerToken = IPCSkeleton::GetCallingFullTokenID();
    bool hasPermission = false;
    if (BundlePermissionMgr::IsCliToolCalling(callerToken)) {
        // Cli tool callers require GET_INSTALLED_BUNDLE_LIST.
        hasPermission = BundlePermissionMgr::VerifyCallingPermissionForAll(
            Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST);
    } else {
        // Non-cli callers require GET_BUNDLE_INFO_PRIVILEGED or GET_INSTALLED_BUNDLE_LIST.
        hasPermission = BundlePermissionMgr::VerifyCallingPermissionsForAll({
            Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED,
            Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST
        });
    }
    if (!hasPermission) {
        APP_LOGE_NOFUNC("GetRecoverableApplicationInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    int32_t userId = AccountHelper::GetUserIdByCallerType();
    if (userId == Constants::INVALID_USERID) {
        APP_LOGE("userId %{public}d is invalid", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    BmsExtensionDataMgr bmsExtensionDataMgr;
    std::vector<PreInstallBundleInfo> recoverableBundleInfos = dataMgr->GetRecoverablePreInstallBundleInfos(userId);
    for (auto recoverableBundleInfo: recoverableBundleInfos) {
        std::string bundleName = recoverableBundleInfo.GetBundleName();
        ErrCode result = bmsExtensionDataMgr.CheckAppBlackList(bundleName, userId);
        if (result!= ERR_OK) {
            APP_LOGI("recover app %{public}s is in blocklist", bundleName.c_str());
            continue;
        }
        RecoverableApplicationInfo recoverableApplication;
        recoverableApplication.bundleName = bundleName;
        recoverableApplication.labelId = recoverableBundleInfo.GetLabelId();
        recoverableApplication.iconId = recoverableBundleInfo.GetIconId();
        recoverableApplication.systemApp = recoverableBundleInfo.GetSystemApp();
        recoverableApplication.codePaths = recoverableBundleInfo.GetBundlePaths();
        recoverableApplication.moduleName = recoverableBundleInfo.GetModuleName();
        recoverableApplication.bundleType = recoverableBundleInfo.GetBundleType();
        recoverableApplicaitons.emplace_back(recoverableApplication);
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetUninstalledBundleInfo(const std::string bundleName, BundleInfo &bundleInfo)
{
    APP_LOGD("begin to GetUninstalledBundleInfo");
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetUninstalledBundleInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    int32_t userId = AccountHelper::GetUserIdByCallerType();
    if (userId == Constants::INVALID_USERID) {
        APP_LOGE("userId %{public}d is invalid", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (dataMgr->HasUserInstallInBundle(bundleName, Constants::DEFAULT_USERID) ||
        dataMgr->HasUserInstallInBundle(bundleName, Constants::U1) ||
        dataMgr->HasUserInstallInBundle(bundleName, userId)) {
        APP_LOGE("bundle has installed");
        return ERR_APPEXECFWK_FAILED_GET_BUNDLE_INFO;
    }
    PreInstallBundleInfo preInstallBundleInfo;
    if (!dataMgr->GetPreInstallBundleInfo(bundleName, preInstallBundleInfo)) {
        APP_LOGE("get preinstallBundleInfo failed");
        return ERR_APPEXECFWK_FAILED_GET_BUNDLE_INFO;
    }
    if (!GetPreferableBundleInfoFromHapPaths(
        preInstallBundleInfo.GetBundlePaths(), bundleInfo)) {
        APP_LOGE("prefect bundle is not found");
        return ERR_APPEXECFWK_FAILED_GET_BUNDLE_INFO;
    }
    return ERR_OK;
}

bool BundleMgrHostImpl::IsBundleExist(const std::string &bundleName)
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("Mgr is nullptr");
        return false;
    }
    return dataMgr->IsBundleExist(bundleName);
}

ErrCode BundleMgrHostImpl::ClearCache(const std::string &bundleName,
    const sptr<ICleanCacheCallback> cleanCacheCallback, int32_t userId,
    int32_t callingUid, const std::string &callingBundleName)
{
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    ErrCode ret = bmsExtensionClient->ClearCache(bundleName, cleanCacheCallback->AsObject(), userId);
    APP_LOGI("ret : %{public}d", ret);
    if (ret != ERR_OK) {
        ret = ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    EventReport::SendCleanCacheSysEvent(bundleName, userId, true, ret != ERR_OK, callingUid, callingBundleName);
    return ret;
}

ErrCode BundleMgrHostImpl::CanOpenLink(
    const std::string &link, bool &canOpen)
{
    APP_LOGD("start CanOpenLink, link : %{public}s", link.c_str());
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode ret = dataMgr->CanOpenLink(link, canOpen);
    if (ret == ERR_OK && !canOpen) {
        bool isOversea = OHOS::system::GetBoolParameter(ServiceConstants::IS_OVERSEA, false);
        if (isOversea) {
            QueryCanOpenLinkByExtension(link, canOpen);
        }
    }
    return ret;
}

void BundleMgrHostImpl::QueryCanOpenLinkByExtension(const std::string &link, bool &canOpen)
{
    BmsExtensionDataMgr bmsExtensionDataMgr;
    bool extCanOpen = false;
    ErrCode extRet = bmsExtensionDataMgr.CanOpenLink(link, extCanOpen);
    if (extRet == ERR_OK) {
        canOpen = extCanOpen;
        APP_LOGI_NOFUNC("link:%{public}s canOpen:%{public}d (ext)", link.c_str(), canOpen);
    } else {
        APP_LOGW("CanOpenLink extension failed, degrade to local result");
    }
}

ErrCode BundleMgrHostImpl::GetOdid(std::string &odid)
{
    APP_LOGD("start GetOdid");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode ret = dataMgr->GetOdid(odid);
    if (odid.empty()) {
        APP_LOGI_NOFUNC("GetOdid empty");
    }
    return ret;
}

ErrCode BundleMgrHostImpl::GetAllPreinstalledApplicationInfos(
    std::vector<PreinstalledApplicationInfo> &preinstalledApplicationInfos)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("Non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetAllPreinstalledApplicationInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::vector<PreInstallBundleInfo> preInstallBundleInfos = dataMgr->GetAllPreInstallBundleInfos();
    for (auto &preInstallBundleInfo: preInstallBundleInfos) {
        AddPreinstalledApplicationInfo(preInstallBundleInfo, preinstalledApplicationInfos);
    }
    std::vector<PreInstallBundleInfo> onDemandBundleInfos;
    OnDemandInstallDataMgr::GetInstance().GetAllOnDemandInstallBundleInfos(onDemandBundleInfos);
    for (auto &onDemandBundleInfo: onDemandBundleInfos) {
        AddPreinstalledApplicationInfo(onDemandBundleInfo, preinstalledApplicationInfos);
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetAllNewPreinstalledApplicationInfos(
    std::vector<PreinstalledApplicationInfo> &preinstalledApplicationInfos)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("Non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetAllNewPreinstalledApplicationInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    int32_t userId = BundleUtil::GetUserIdByCallingUid();
    std::vector<PreInstallBundleInfo> preInstallBundleInfos = dataMgr->GetAllPreInstallBundleInfos();
    for (auto &preInstallBundleInfo : preInstallBundleInfos) {
        if (!preInstallBundleInfo.HasOtaNewInstallUser(userId)) {
            continue;
        }
        AddPreinstalledApplicationInfo(preInstallBundleInfo, preinstalledApplicationInfos);
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetAllBundleInfoByDeveloperId(const std::string &developerId,
    std::vector<BundleInfo> &bundleInfos, int32_t userId)
{
    APP_LOGI("start GetAllBundleInfoByDeveloperId for developerId: %{public}s with user: %{public}d",
        developerId.c_str(), userId);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetAllBundleInfoByDeveloperId permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    APP_LOGI("verify permission success, begin to GetAllBundleInfoByDeveloperId");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetAllBundleInfoByDeveloperId(developerId, bundleInfos, userId);
}

ErrCode BundleMgrHostImpl::CheckBundleExistByDeveloperIdAndAssetGroup(
    const std::string &developerId, const std::string &assetAccessGroup, int32_t userId, bool &isExist)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    isExist = false;
    APP_LOGD("start CheckBundleExistByDeveloperIdAndAssetGroup, developerId: %{private}s, "
        "assetAccessGroup: %{private}s, userId: %{public}d", developerId.c_str(), assetAccessGroup.c_str(), userId);
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("CheckBundleExistByDeveloperIdAndAssetGroup permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_SERVICE_NOT_READY;
    }
    return dataMgr->CheckBundleExistByDeveloperIdAndAssetGroup(developerId, assetAccessGroup, userId, isExist);
}

ErrCode BundleMgrHostImpl::GetDeveloperIds(const std::string &appDistributionType,
    std::vector<std::string> &developerIdList, int32_t userId)
{
    APP_LOGI("start GetDeveloperIds for appDistributionType: %{public}s with user: %{public}d",
        appDistributionType.c_str(), userId);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetDeveloperIds permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    APP_LOGI("verify permission success, begin to GetDeveloperIds");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetDeveloperIds(appDistributionType, developerIdList, userId);
}

ErrCode BundleMgrHostImpl::SwitchUninstallState(const std::string &bundleName, const bool &state,
    bool isNeedSendNotify)
{
    APP_LOGI_NOFUNC("SwitchUninstallState %{public}s %{public}d %{public}d",
        bundleName.c_str(), state, IPCSkeleton::GetCallingPid());
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(
        ServiceConstants::PERMISSION_CHANGE_BUNDLE_UNINSTALL_STATE)) {
        APP_LOGE_NOFUNC("SwitchUninstallState permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    APP_LOGD("verify permission success, begin to SwitchUninstallState");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    bool stateChange = false;
    auto resCode = dataMgr->SwitchUninstallState(bundleName, state, isNeedSendNotify, stateChange);
    if (resCode != ERR_OK) {
        APP_LOGE("set status fail");
        return resCode;
    }
    if (!isNeedSendNotify || !stateChange) {
        APP_LOGI("no need notify %{public}s %{public}d %{public}d",
            bundleName.c_str(), isNeedSendNotify, stateChange);
        return resCode;
    }
    InnerBundleInfo innerBundleInfo;
    bool isSuccess = dataMgr->FetchInnerBundleInfo(bundleName, innerBundleInfo);
    if (!isSuccess) {
        APP_LOGE("get innerBundleInfo fail");
        return resCode;
    }
    AbilityInfo mainAbilityInfo;
    int32_t currentActiveUserId = AccountHelper::GetUserIdByCallerType();
    innerBundleInfo.GetMainAbilityInfo(mainAbilityInfo);
    NotifyBundleEvents installRes = {
        .isModuleUpdate = false,
        .type = NotifyType::UNINSTALL_STATE,
        .resultCode = ERR_OK,
        .accessTokenId = innerBundleInfo.GetAccessTokenId(currentActiveUserId),
        .uid = innerBundleInfo.GetUid(currentActiveUserId),
        .bundleType = static_cast<int32_t>(innerBundleInfo.GetApplicationBundleType()),
        .bundleName = innerBundleInfo.GetBundleName(),
        .modulePackage = innerBundleInfo.GetModuleNameVec()[0],
        .abilityName = mainAbilityInfo.name,
        .appDistributionType = innerBundleInfo.GetAppDistributionType(),
    };
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    commonEventMgr->NotifyBundleStatus(installRes, dataMgr);
    return resCode;
}

ErrCode BundleMgrHostImpl::SwitchUninstallStateByUserId(const std::string &bundleName, const bool state,
    int32_t userId)
{
    APP_LOGI_NOFUNC("SwitchUninstallStateByUserId %{public}s %{public}d %{public}d %{public}d",
        bundleName.c_str(), state, userId, IPCSkeleton::GetCallingPid());
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(
        ServiceConstants::PERMISSION_CHANGE_BUNDLE_UNINSTALL_STATE)) {
        APP_LOGE_NOFUNC("SwitchUninstallStateByUserId permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    bool stateChange = false;
    auto resCode = dataMgr->SwitchUninstallStateByUserId(bundleName, state, userId, stateChange);
    if (resCode != ERR_OK) {
        APP_LOGE("set status fail");
        return resCode;
    }
    if (!stateChange) {
        APP_LOGI("no need notify %{public}s %{public}d", bundleName.c_str(), stateChange);
        return resCode;
    }
    InnerBundleInfo innerBundleInfo;
    bool isSuccess = dataMgr->FetchInnerBundleInfo(bundleName, innerBundleInfo);
    if (!isSuccess) {
        APP_LOGE("get innerBundleInfo fail");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    BmsExtensionDataMgr bmsExtensionDataMgr;
    if (bmsExtensionDataMgr.IsTargetApp(innerBundleInfo.GetBundleName(), innerBundleInfo.GetAppIdentifier())) {
        APP_LOGI("is target app no need notify");
        return resCode;
    }

    NotifyBundleEvents installRes = {
        .type = NotifyType::UNINSTALL_STATE,
        .resultCode = ERR_OK,
        .accessTokenId = innerBundleInfo.GetAccessTokenId(userId),
        .uid = innerBundleInfo.GetUid(userId),
        .bundleType = static_cast<int32_t>(innerBundleInfo.GetApplicationBundleType()),
        .bundleName = innerBundleInfo.GetBundleName(),
        .appDistributionType = innerBundleInfo.GetAppDistributionType(),
    };
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    commonEventMgr->NotifyBundleStatus(installRes, dataMgr);
    return resCode;
}

void BundleMgrHostImpl::SetProvisionInfoToInnerBundleInfo(const std::string &hapPath, InnerBundleInfo &info)
{
    Security::Verify::HapVerifyResult hapVerifyResult;
    int32_t userId = AccountHelper::GetUserIdByCallerType();
    ErrCode verifyRes = BundleVerifyMgr::HapVerify(hapPath, hapVerifyResult, true, userId);
    if (verifyRes != ERR_OK) {
        return;
    }
    Security::Verify::ProvisionInfo provisionInfo = hapVerifyResult.GetProvisionInfo();
    bool isSystemApp = provisionInfo.bundleInfo.appFeature == ServiceConstants::HOS_SYSTEM_APP;
    info.SetAppType(isSystemApp ? Constants::AppType::SYSTEM_APP : Constants::AppType::THIRD_PARTY_APP);
    info.SetProvisionId(provisionInfo.appId);
    info.SetCertificateFingerprint(provisionInfo.fingerprint);
    info.SetAppIdentifier(provisionInfo.bundleInfo.appIdentifier);
    if (provisionInfo.type == Security::Verify::ProvisionType::DEBUG) {
        info.SetCertificate(provisionInfo.bundleInfo.developmentCertificate);
    } else {
        info.SetCertificate(provisionInfo.bundleInfo.distributionCertificate);
    }
    info.SetSignatureValidity(provisionInfo.validity.notAfter, provisionInfo.validity.notBefore);
    info.SetAppPrivilegeLevel(provisionInfo.bundleInfo.apl);
    bool isDebug = provisionInfo.type == Security::Verify::ProvisionType::DEBUG;
    info.SetAppProvisionType(isDebug ? Constants::APP_PROVISION_TYPE_DEBUG : Constants::APP_PROVISION_TYPE_RELEASE);
    std::string distributionType;
    auto typeIter = APP_DISTRIBUTION_TYPE_MAPS.find(provisionInfo.distributionType);
    if (typeIter == APP_DISTRIBUTION_TYPE_MAPS.end()) {
        distributionType = Constants::APP_DISTRIBUTION_TYPE_NONE;
    } else {
        distributionType = typeIter->second;
    }
    info.SetAppDistributionType(distributionType);
}

ErrCode BundleMgrHostImpl::QueryAbilityInfoByContinueType(const std::string &bundleName,
    const std::string &continueType, AbilityInfo &abilityInfo, int32_t userId)
{
    APP_LOGD("QueryAbilityInfoByContinueType, bundleName : %{public}s, continueType : %{public}s, userId: %{public}d",
        bundleName.c_str(), continueType.c_str(), userId);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        EventReport::SendQueryAbilityInfoByContinueTypeSysEvent(bundleName, EMPTY_ABILITY_NAME,
            ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED, userId, continueType);
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED}) &&
        !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("QueryAbilityInfoByContinueType permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        EventReport::SendQueryAbilityInfoByContinueTypeSysEvent(bundleName, EMPTY_ABILITY_NAME,
            ERR_BUNDLE_MANAGER_PERMISSION_DENIED, userId, continueType);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    APP_LOGD("verify permission success, begin to QueryAbilityInfoByContinueType");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        EventReport::SendQueryAbilityInfoByContinueTypeSysEvent(bundleName, EMPTY_ABILITY_NAME,
            ERR_BUNDLE_MANAGER_INTERNAL_ERROR, userId, continueType);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode res = dataMgr->QueryAbilityInfoByContinueType(bundleName, continueType, abilityInfo, userId);
    std::string abilityName;
    if (res == ERR_OK) {
        abilityName = abilityInfo.name;
    }
    EventReport::SendQueryAbilityInfoByContinueTypeSysEvent(bundleName, abilityName, res, userId, continueType);
    return res;
}

ErrCode BundleMgrHostImpl::QueryCloneAbilityInfo(const ElementName &element,
    int32_t flags, int32_t appIndex, AbilityInfo &abilityInfo, int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    std::string bundleName = element.GetBundleName();
    std::string abilityName = element.GetAbilityName();
    LOG_D(BMS_TAG_QUERY,
        "flags : %{public}d, userId : %{public}d, bundleName: %{public}s, abilityName: %{public}s",
        flags, userId, bundleName.c_str(), abilityName.c_str());

    if (bundleName.empty() || abilityName.empty()) {
        LOG_E(BMS_TAG_QUERY, "invalid params");
        return ERR_APPEXECFWK_CLONE_QUERY_PARAM_ERROR;
    }
    if (!BundlePermissionMgr::IsSystemApp()) {
        LOG_E(BMS_TAG_QUERY, "non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED})
        && !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("QueryCloneAbilityInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto res = dataMgr->QueryCloneAbilityInfo(element, flags, userId, appIndex, abilityInfo);
    if (res != ERR_OK) {
        LOG_E(BMS_TAG_QUERY, "QueryCloneAbilityInfo fail, err: %{public}d", res);
        return res;
    }
    if (appIndex > 0) {
        LOG_NOFUNC_W(BMS_TAG_QUERY, "QueryCloneAbilityInfo -i %{public}d -m %{public}d",
            abilityInfo.applicationInfo.appIndex,
            static_cast<int32_t>(abilityInfo.applicationInfo.multiAppMode.multiAppModeType));
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::QuerySandboxCloneAbilityInfo(const std::string &creatorBundleName,
    const ElementName &element, int32_t flags, int32_t appIndex, AbilityInfo &abilityInfo, int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    std::string bundleName = element.GetBundleName();
    std::string moduleName = element.GetModuleName();
    std::string abilityName = element.GetAbilityName();
    LOG_D(BMS_TAG_QUERY,
        "-c:%{public}s, -n:%{public}s, -m:%{public}s, -a:%{public}s, -f:%{public}d, -i:%{public}d, -u:%{public}d",
        creatorBundleName.c_str(), bundleName.c_str(), moduleName.c_str(), abilityName.c_str(),
        flags, appIndex, userId);

    if (creatorBundleName.empty()) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "impl query creatorBundleName is empty");
        return ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_INVALID_CREATOR_BUNDLE_NAME;
    }

    if (bundleName.empty() || abilityName.empty()) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "QuerySandboxCloneAbilityInfo invalid params");
        return ERR_APPEXECFWK_CLI_SANDBOX_QUERY_PARAM_ERROR;
    }

    if (appIndex < Constants::CLI_SANDBOX_APP_INDEX_MIN || appIndex > Constants::CLI_SANDBOX_APP_INDEX_MAX) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "query impl appIndex %{public}d is not in cli sandbox range", appIndex);
        return ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_INVALID_APP_INDEX;
    }

    if (!BundlePermissionMgr::IsSystemApp()) {
        LOG_E(BMS_TAG_QUERY, "non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED})) {
        APP_LOGE_NOFUNC("QuerySandboxCloneAbilityInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto res = dataMgr->QuerySandboxCloneAbilityInfo(
        creatorBundleName, element, flags, userId, appIndex, abilityInfo);
    if (res != ERR_OK) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "QuerySandboxCloneAbilityInfo fail, err: %{public}d", res);
        return res;
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetCloneBundleInfo(const std::string &bundleName, int32_t flags,
    int32_t appIndex, BundleInfo &bundleInfo, int32_t userId)
{
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCTION_GET_CLONE_BUNDLE_INFO);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)
        && !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetCloneBundleInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("GetCloneBundleInfo cross user denied, userId:%{public}d", userId);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    APP_LOGD("verify permission success, begin to GetCloneBundleInfo");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode res = ERR_OK;
    if (appIndex >= Constants::CLI_SANDBOX_APP_INDEX_MIN && appIndex <= Constants::CLI_SANDBOX_APP_INDEX_MAX) {
        res = dataMgr->GetCliSandboxBundleInfo(bundleName, flags, appIndex, bundleInfo, userId);
    } else {
        res = dataMgr->GetCloneBundleInfo(bundleName, flags, appIndex, bundleInfo, userId);
    }
    if (res != ERR_OK) {
        APP_LOGW_NOFUNC("GetCloneBundleInfo fail -n %{public}s -u %{public}d -i %{public}d -f %{public}d"
            " err:%{public}d", bundleName.c_str(), userId, appIndex, flags, res);
        return res;
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetCloneBundleInfoExt(const std::string &bundleName, uint32_t flags,
    int32_t appIndex, int32_t userId, BundleInfo &bundleInfo)
{
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCTION_GET_CLONE_BUNDLE_INFO_Ext);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    APP_LOGD("verify permission success, begin to GetCloneBundleInfoExt");
    int32_t uid = OHOS::IPCSkeleton::GetCallingUid();
    if (uid != Constants::FOUNDATION_UID) {
        LOG_E(BMS_TAG_DEFAULT, "uid: %{public}d not foundation", uid);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode res = ERR_OK;
    if (appIndex >= Constants::CLI_SANDBOX_APP_INDEX_MIN && appIndex <= Constants::CLI_SANDBOX_APP_INDEX_MAX) {
        res = dataMgr->GetCliSandboxBundleInfo(bundleName, flags, appIndex, bundleInfo, userId);
    } else {
        res = dataMgr->GetCloneBundleInfo(bundleName, flags, appIndex, bundleInfo, userId);
    }
    if (res != ERR_OK) {
        auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
        if (bmsExtensionClient->GetBundleInfo(bundleName, flags, bundleInfo, userId, true) == ERR_OK) {
            return ERR_OK;
        }
        APP_LOGE_NOFUNC("GetCloneBundleInfoExt fail -n %{public}s -u %{public}d -i %{public}d -f %{public}d"
            " err:%{public}d", bundleName.c_str(), userId, appIndex, flags, res);
    }
    return res;
}

ErrCode BundleMgrHostImpl::GetMainAndCloneBundleInfo(const std::string &bundleName, uint32_t flags,
    int32_t userId, std::vector<BundleInfo> &bundleInfos)
{
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCTION_GET_MAIN_AND_CLONE_BUNDLE_INFO);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)
        && !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetMainAndCloneBundleInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    APP_LOGD("verify permission success, begin to GetMainAndCloneBundleInfo");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto res = dataMgr->GetMainAndCloneBundleInfo(bundleName, flags, userId, bundleInfos);
    if (res != ERR_OK) {
        APP_LOGW_NOFUNC("GetMainAndCloneBundleInfo fail -n %{public}s -u %{public}d -f %{public}d"
            " err:%{public}d", bundleName.c_str(), userId, flags, res);
        return res;
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetCloneAppIndexes(const std::string &bundleName, std::vector<int32_t> &appIndexes,
    int32_t userId)
{
    APP_LOGD("start GetCloneAppIndexes bundleName = %{public}s, userId = %{public}d", bundleName.c_str(), userId);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)
        && !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetCloneAppIndexes permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("GetCloneAppIndexes cross user denied, userId:%{public}d", userId);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    APP_LOGD("verify permission success, begin to GetCloneAppIndexes");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    appIndexes = dataMgr->GetCloneAppIndexes(bundleName, userId);
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetCliSandboxAppIndexes(const std::string &bundleName,
    std::vector<int32_t> &appIndexes, int32_t userId)
{
    APP_LOGD("start GetCliSandboxAppIndexes bundleName = %{public}s, userId = %{public}d",
        bundleName.c_str(), userId);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)
        && !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetCliSandboxAppIndexes permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("GetCliSandboxAppIndexes cross user denied, userId:%{public}d", userId);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    APP_LOGD("verify permission success, begin to GetCliSandboxAppIndexes");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    appIndexes = dataMgr->GetCliSandboxAppIndexes(bundleName, userId);
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetAppClonePreference(const std::string &bundleName,
    int32_t userId, AppClonePreference &preference)
{
    APP_LOGD("start GetAppClonePreference bundleName = %{public}s, userId = %{public}d",
        bundleName.c_str(), userId);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE_NOFUNC("GetAppClonePreference non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(
        Constants::PERMISSION_MANAGE_CLONE_BUNDLE_PREFERENCES)) {
        APP_LOGE_NOFUNC("GetAppClonePreference permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    if (service == nullptr) {
        APP_LOGE_NOFUNC("GetAppClonePreference BundleMgrService is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto prefDataMgr = service->GetAppClonePreferenceDataMgr();
    if (prefDataMgr == nullptr) {
        APP_LOGE_NOFUNC("GetAppClonePreference AppClonePreferenceDataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return prefDataMgr->GetAppClonePreference(bundleName, userId, preference);
}

ErrCode BundleMgrHostImpl::SetAppClonePreference(const std::string &bundleName,
    int32_t userId, const AppClonePreference &preference)
{
    APP_LOGD("start SetAppClonePreference bundleName = %{public}s, userId = %{public}d",
        bundleName.c_str(), userId);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE_NOFUNC("SetAppClonePreference non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(
        Constants::PERMISSION_MANAGE_CLONE_BUNDLE_PREFERENCES)) {
        APP_LOGE_NOFUNC("SetAppClonePreference permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto service = DelayedSingleton<BundleMgrService>::GetInstance();
    if (service == nullptr) {
        APP_LOGE_NOFUNC("SetAppClonePreference BundleMgrService is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto prefDataMgr = service->GetAppClonePreferenceDataMgr();
    if (prefDataMgr == nullptr) {
        APP_LOGE_NOFUNC("SetAppClonePreference AppClonePreferenceDataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return prefDataMgr->SetAppClonePreference(bundleName, userId, preference);
}

ErrCode BundleMgrHostImpl::FilterBundleListByDeviceModeDistributionPolicies(
    const std::set<DeviceModeDistributionPolicy> &policies)
{
    APP_LOGD("start FilterBundleListByDeviceModeDistributionPolicies size = %{public}zu", policies.size());
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE_NOFUNC("FilterBundleListByDeviceModeDistributionPolicies non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(
        Constants::PERMISSION_SWITCH_MULTI_MODE_BUNDLE)) {
        APP_LOGE_NOFUNC("FilterBundleListByDeviceModeDistributionPolicies verify permission failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    // policy validation (non-empty, all values 0~8, must contain different-package policies 4/6/8)
    // is enforced in BundleDataMgr.
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE_NOFUNC("FilterBundleListByDeviceModeDistributionPolicies BundleDataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->FilterBundleListByDeviceModeDistributionPolicies(policies);
}

ErrCode BundleMgrHostImpl::GetLaunchWant(Want &want)
{
    APP_LOGD("start GetLaunchWant");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto uid = IPCSkeleton::GetCallingUid();
    std::string bundleName;
    auto ret = dataMgr->GetBundleNameForUid(uid, bundleName);
    if (!ret) {
        LOG_NOFUNC_W(BMS_TAG_QUERY, "GetBundleNameForUid failed uid:%{public}d", uid);
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    int32_t userId = AccountHelper::GetOsAccountLocalIdFromUid(uid);
    return dataMgr->GetLaunchWantForBundle(bundleName, want, userId);
}

ErrCode BundleMgrHostImpl::GetAllBundleNames(const uint32_t flags, int32_t userId, bool withExtBundle,
    std::vector<std::string> &bundleNames)
{
    APP_LOGI("start for user:%{public}d, flags:%{public}d", userId, flags);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST)) {
        APP_LOGE_NOFUNC("GetAllBundleNames permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    auto ret = dataMgr->GetAllBundleNames(flags, userId, bundleNames);
    if (withExtBundle) {
        auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
        std::vector<BundleInfo> bundleInfos;
        ErrCode res = bmsExtensionClient->GetBundleInfos((flags &
            static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_ONLY_WITH_LAUNCHER_ABILITY)) |
            static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_FUSION) |
            static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_VM), bundleInfos, userId);
        if (res == ERR_OK) {
            std::for_each(bundleInfos.begin(), bundleInfos.end(), [&bundleNames](const auto& bundleInfo) {
                bundleNames.push_back(bundleInfo.name);
            });
            return ERR_OK;
        }
    }
    return ret;
}

ErrCode BundleMgrHostImpl::QueryCloneExtensionAbilityInfoWithAppIndex(const ElementName &element, int32_t flags,
    int32_t appIndex, ExtensionAbilityInfo &extensionAbilityInfo, int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "QueryCloneExtensionAbilityInfoWithAppIndex without type begin");
    if (!BundlePermissionMgr::VerifyCallingPermissionsForAll({Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED})) {
        APP_LOGE_NOFUNC("QueryCloneExtensionAbilityInfoWithAppIndex permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::string bundleName = element.GetBundleName();
    std::string extensionName = element.GetAbilityName();
    if (bundleName.empty() || extensionName.empty()) {
        LOG_E(BMS_TAG_QUERY,
            "QueryCloneExtensionAbilityInfoWithAppIndex is failed, bundleName:%{public}s, extensionName:%{public}s",
            bundleName.c_str(), extensionName.c_str());
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }

    Want want;
    want.SetElement(element);
    ErrCode ret = dataMgr->ExplicitQueryExtensionInfoV9(want, flags, userId, extensionAbilityInfo, appIndex);
    if (ret == ERR_OK) {
        return ERR_OK;
    }
    LOG_I(BMS_TAG_QUERY, "explicit queryExtensionInfo miss, fallback to bms extension");
    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    std::vector<ExtensionAbilityInfo> extExtensionInfos;
    if (bmsExtensionClient->QueryExtensionAbilityInfos(want, flags, userId, extExtensionInfos) == ERR_OK) {
        for (const auto &extInfo : extExtensionInfos) {
            if (extInfo.appIndex == appIndex) {
                extensionAbilityInfo = extInfo;
                return ERR_OK;
            }
        }
    }
    LOG_D(BMS_TAG_QUERY, "explicit queryExtensionInfo error");
    return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
}

ErrCode BundleMgrHostImpl::GetSignatureInfoByBundleName(const std::string &bundleName, SignatureInfo &signatureInfo)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    int32_t uid = OHOS::IPCSkeleton::GetCallingUid();
    if (uid != Constants::FOUNDATION_UID) {
        LOG_E(BMS_TAG_DEFAULT, "uid: %{public}d not foundation", uid);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetSignatureInfoByBundleName(bundleName, signatureInfo);
}

ErrCode BundleMgrHostImpl::GetSignatureInfoByUid(const int32_t uid, SignatureInfo &signatureInfo)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_SIGNATURE_INFO)) {
        APP_LOGE_NOFUNC("GetSignatureInfoByUid permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetSignatureInfoByUid(uid, signatureInfo);
}

ErrCode BundleMgrHostImpl::GetApiTargetVersionByUid(const int32_t uid, int32_t &apiTargetVersion)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (uid < 0) {
        APP_LOGW_NOFUNC("impl GetApiTargetVersionByUid invalid uid %{public}d", uid);
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }
    if (!BundlePermissionMgr::IsSystemApp() ||
        !BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetApiTargetVersionByUid permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->GetApiTargetVersionByUid(uid, apiTargetVersion);
}

bool BundleMgrHostImpl::CheckCanSetEnable(const std::string &bundleName)
{
    std::vector<std::string> noDisablingList;
    std::string configPath = BundleUtil::GetNoDisablingConfigPath();
    ErrCode ret = BundleParser::ParseNoDisablingList(configPath, noDisablingList);
    if (ret != ERR_OK) {
        LOG_W(BMS_TAG_DEFAULT, "GetNoDisablingList failed");
        return true;
    }
    auto it = std::find(noDisablingList.begin(), noDisablingList.end(), bundleName);
    if (it == noDisablingList.end()) {
        return true;
    }
    return false;
}

void BundleMgrHostImpl::SetAtomicServiceRemovable(const ShortcutInfo &shortcutInfo, bool isEnable, int32_t userId)
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return;
    }
    BundleType type;
    dataMgr->GetBundleType(shortcutInfo.bundleName, type);
    if (type != BundleType::ATOMIC_SERVICE) {
        APP_LOGE("BundleType is not atomic service");
        return;
    }
    std::string moduleName = shortcutInfo.moduleName;
    if (moduleName.empty()) {
        std::vector<ShortcutInfo> shortcutInfos;
        ErrCode res = dataMgr->GetAllDesktopShortcutInfo(userId, shortcutInfos);
        if (res != ERR_OK) {
            APP_LOGE("GetAllDesktopShortcutInfo failed res:%{public}d", res);
            return;
        }
        for (const auto& info : shortcutInfos) {
            APP_LOGD("info.bundleName = %{public}s info.id = %{public}s info.appIndex= %{public}d",
                info.bundleName.c_str(), info.id.c_str(), info.appIndex);
            if (info.bundleName == shortcutInfo.bundleName &&
                info.id == shortcutInfo.id &&
                info.appIndex == shortcutInfo.appIndex) {
                moduleName = info.moduleName;
                break;
            }
        }
    }
    APP_LOGI("module = %{public}s", moduleName.c_str());
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    bool result = dataMgr->SetModuleRemovable(shortcutInfo.bundleName, moduleName, isEnable, userId, callingUid);
    if (!result) {
        APP_LOGE("SetModuleRemovable failed");
    }
}

ErrCode BundleMgrHostImpl::AddDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("Non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_MANAGER_SHORTCUT)) {
        APP_LOGE_NOFUNC("AddDesktopShortcutInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("AddDesktopShortcutInfo permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode res = dataMgr->AddDesktopShortcutInfo(shortcutInfo, userId);
    if (res == ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST && !shortcutInfo.bundleName.empty() &&
        BundleUtil::IsVmEnabled()) {
        int32_t resolvedUserId = dataMgr->GetUserId(userId);
        res = AddDesktopShortcutInfoFromExtension(shortcutInfo, resolvedUserId);
    }
    EventReport::SendDesktopShortcutEvent(DesktopShortcutOperation::ADD, userId, shortcutInfo.bundleName,
        shortcutInfo.appIndex, shortcutInfo.id, IPCSkeleton::GetCallingUid(), res);
    if (res != ERR_OK) {
        APP_LOGE("AddDesktopShortcutInfo failed");
        return res;
    }
    SetAtomicServiceRemovable(shortcutInfo, false, userId);
    return res;
}

ErrCode BundleMgrHostImpl::DeleteDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("Non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_MANAGER_SHORTCUT)) {
        APP_LOGE_NOFUNC("DeleteDesktopShortcutInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("DeleteDesktopShortcutInfo permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    SetAtomicServiceRemovable(shortcutInfo, true, userId);
    ErrCode res = dataMgr->DeleteDesktopShortcutInfo(shortcutInfo, userId);
    if (res == ERR_OK && BundleUtil::IsVmEnabled() && !shortcutInfo.bundleName.empty()) {
        InnerBundleInfo innerBundleInfo;
        if (!dataMgr->QueryInnerBundleInfo(shortcutInfo.bundleName, innerBundleInfo)) {
            APP_LOGD("Bundle not found in outer layer after delete, trying inner layer, bundleName:%{public}s",
                shortcutInfo.bundleName.c_str());
            int32_t resolvedUserId = dataMgr->GetUserId(userId);
            res = DeleteDesktopShortcutInfoFromExtension(shortcutInfo, resolvedUserId);
        }
    }
    EventReport::SendDesktopShortcutEvent(DesktopShortcutOperation::DELETE, userId, shortcutInfo.bundleName,
        shortcutInfo.appIndex, shortcutInfo.id, IPCSkeleton::GetCallingUid(), res);
    return res;
}

ErrCode BundleMgrHostImpl::UpdateDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE_NOFUNC("Non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_MANAGER_SHORTCUT)) {
        APP_LOGE_NOFUNC("UpdateDesktopShortcutInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!CheckAcrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("UpdateDesktopShortcutInfoAcrossUser permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE_NOFUNC("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode res = dataMgr->UpdateDesktopShortcutInfo(shortcutInfo, userId);
    EventReport::SendDesktopShortcutEvent(DesktopShortcutOperation::UPDATE, userId, shortcutInfo.bundleName,
        shortcutInfo.appIndex, shortcutInfo.id, IPCSkeleton::GetCallingUid(), res);
    if (res != ERR_OK) {
        APP_LOGE_NOFUNC("UpdateDesktopShortcutInfo failed");
        return res;
    }
    return res;
}

ErrCode BundleMgrHostImpl::GetAllDesktopShortcutInfo(int32_t userId, std::vector<ShortcutInfo> &shortcutInfos)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("Non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_MANAGER_SHORTCUT)) {
        APP_LOGE_NOFUNC("GetAllDesktopShortcutInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("GetAllDesktopShortcutInfo permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode res = dataMgr->GetAllDesktopShortcutInfo(userId, shortcutInfos);
    if (!BundleUtil::IsVmEnabled()) {
        return res;
    }
    int32_t resolvedUserId = dataMgr->GetUserId(userId);
    std::vector<ShortcutInfo> extShortcutInfos;
    ErrCode extRes = GetAllDesktopShortcutInfoFromExtension(resolvedUserId, extShortcutInfos);
    if (extRes == ERR_OK) {
        if (res != ERR_OK) {
            APP_LOGW("Outer layer query failed, returning inner layer results only, res:%{public}d", res);
            shortcutInfos.clear();
        }
        if (!extShortcutInfos.empty()) {
            shortcutInfos.insert(shortcutInfos.end(), extShortcutInfos.begin(), extShortcutInfos.end());
        }
        return ERR_OK;
    }
    if (res == ERR_OK) {
        APP_LOGW("Inner layer query failed, returning outer layer results only, extRes:%{public}d", extRes);
        return ERR_OK;
    }
    APP_LOGE_NOFUNC("Both outer and inner layer queries failed, res:%{public}d, extRes:%{public}d", res, extRes);
    return res;
}

bool BundleMgrHostImpl::IsAppLinking(int32_t flags) const
{
    if ((static_cast<uint32_t>(flags) &
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_APP_LINKING)) ==
        static_cast<uint32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_WITH_APP_LINKING)) {
        APP_LOGI("contains app linking flag, no need to query from bms extension");
        return true;
    }
    return false;
}

ErrCode BundleMgrHostImpl::GetOdidByBundleName(const std::string &bundleName, std::string &odid)
{
    APP_LOGD("start GetOdidByBundleName");
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetOdidByBundleName permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetOdidByBundleName(bundleName, odid);
}

ErrCode BundleMgrHostImpl::GetOdidResetCount(const std::string &bundleName, std::string &odid, int32_t &count)
{
    APP_LOGD("start GetOdidResetCount");
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetOdidResetCount permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetOdidResetCount(bundleName, odid, count);
}

bool BundleMgrHostImpl::GetBundleInfosForContinuation(int32_t flags, std::vector<BundleInfo> &bundleInfos,
    int32_t userId)
{
    GetBundleInfosV9(flags, bundleInfos, userId);
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    dataMgr->GetBundleInfosForContinuation(bundleInfos);
    return !bundleInfos.empty();
}

ErrCode BundleMgrHostImpl::GetContinueBundleNames(
    const std::string &continueBundleName, std::vector<std::string> &bundleNames, int32_t userId)
{
    if (continueBundleName.empty()) {
        return ERR_BUNDLE_MANAGER_INVALID_PARAMETER;
    }

    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetContinueBundleNames permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetContinueBundleNames(continueBundleName, bundleNames, userId);
}

ErrCode BundleMgrHostImpl::IsBundleInstalled(const std::string &bundleName, int32_t userId,
    int32_t appIndex, bool &isInstalled)
{
    APP_LOGD("IsBundleInstalled -n %{public}s -u %{public}d -i %{public}d", bundleName.c_str(), userId, appIndex);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("Non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("IsBundleInstalled permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->IsBundleInstalled(bundleName, userId, appIndex, isInstalled);
}

std::string BundleMgrHostImpl::GetCallerName()
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return Constants::EMPTY_STRING;
    }
    std::string callerName;
    int32_t uid = IPCSkeleton::GetCallingUid();
    auto ret = dataMgr->GetNameForUid(uid, callerName);
    if (ret != ERR_OK) {
        callerName = std::to_string(uid);
    }
    return callerName;
}

ErrCode BundleMgrHostImpl::GetCompatibleDeviceTypeNative(std::string &deviceType)
{
    APP_LOGD("start GetCompatibleDeviceTypeNative");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::string bundleName;
    dataMgr->GetBundleNameForUid(IPCSkeleton::GetCallingUid(), bundleName);
    BmsExtensionDataMgr bmsExtensionDataMgr;
    deviceType = bmsExtensionDataMgr.GetCompatibleDeviceType(bundleName);
    APP_LOGD("deviceType : %{public}s", deviceType.c_str());
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetCompatibleDeviceType(const std::string &bundleName, std::string &deviceType)
{
    APP_LOGD("start GetCompatibleDeviceType");
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetCompatibleDeviceType permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    BmsExtensionDataMgr bmsExtensionDataMgr;
    deviceType = bmsExtensionDataMgr.GetCompatibleDeviceType(bundleName);
    APP_LOGI("deviceType : %{public}s", deviceType.c_str());
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::BatchGetCompatibleDeviceType(
    const std::vector<std::string> &bundleNames, std::vector<BundleCompatibleDeviceType> &compatibleDeviceTypes)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("BatchGetCompatibleDeviceType permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    BmsExtensionDataMgr bmsExtensionDataMgr;
    return bmsExtensionDataMgr.BatchGetCompatibleDeviceType(bundleNames, compatibleDeviceTypes);
}

ErrCode BundleMgrHostImpl::GetAllPluginInfo(const std::string &hostBundleName, int32_t userId,
    std::vector<PluginBundleInfo> &pluginBundleInfos)
{
    APP_LOGD("start GetAllPluginInfo");
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetAllPluginInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("GetAllPluginInfo permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->GetAllPluginInfo(hostBundleName, userId, pluginBundleInfos);
}

ErrCode BundleMgrHostImpl::GetPluginInfosForSelf(std::vector<PluginBundleInfo> &pluginBundleInfos)
{
    APP_LOGD("start GetPluginInfosForSelf");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    std::string callingBundleName;
    int32_t uid = IPCSkeleton::GetCallingUid();
    ErrCode ret = dataMgr->GetNameForUid(uid, callingBundleName);
    if (ret != ERR_OK) {
        APP_LOGE("get bundleName failed %{public}d %{public}d", ret, uid);
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }
    return dataMgr->GetAllPluginInfo(callingBundleName, BundleUtil::GetUserIdByUid(uid), pluginBundleInfos);
}

ErrCode BundleMgrHostImpl::GetAllLocalPluginInfoForSelf(std::vector<PluginBundleInfo> &pluginBundleInfos)
{
    APP_LOGD("start GetAllLocalPluginInfoForSelf");
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(ServiceConstants::PERMISSION_SUPPORT_LOCAL_PLUGIN)) {
        APP_LOGE_NOFUNC("GetAllLocalPluginInfoForSelf permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->GetAllLocalPluginInfoForSelf(pluginBundleInfos);
}

ErrCode BundleMgrHostImpl::GetBundleNameByAppId(const std::string &appId, std::string &bundleName)
{
    APP_LOGD("start GetBundleNameByAppId");
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetBundleNameByAppId permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    auto ret = dataMgr->GetBundleNameByAppId(appId, bundleName);
    if (ret != ERR_OK) {
        APP_LOGW("get bundleName by appId %{private}s failed %{public}d", appId.c_str(), ret);
        return ret;
    }
    APP_LOGI("appId: %{private}s bundleName : %{public}s", appId.c_str(), bundleName.c_str());
    return ERR_OK;
}

ErrCode GetDirForApp(const std::string &bundleName, const int32_t appIndex, std::string &dataDir)
{
    APP_LOGD("start GetDirForApp");
    if (appIndex < 0) {
        return ERR_BUNDLE_MANAGER_GET_DIR_INVALID_APP_INDEX;
    } else if (appIndex == 0) {
        dataDir = bundleName;
    } else {
        dataDir = CLONE_APP_DIR_PREFIX + std::to_string(appIndex) + PLUS + bundleName;
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetDirByBundleNameAndAppIndex(const std::string &bundleName, const int32_t appIndex,
    std::string &dataDir)
{
    APP_LOGD("start GetDirByBundleNameAndAppIndex");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    BundleType type;
    dataMgr->GetBundleType(bundleName, type);
    if (type != BundleType::ATOMIC_SERVICE) {
        if (DualModeHelper::IsDualModeDevice()) {
            // dual-mode: reject appIndex=10000 for non dual-mode clone apps
            if (appIndex == ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) {
                InnerBundleInfo info;
                if (!dataMgr->FetchInnerBundleInfo(bundleName, info) || !info.IsDualModeCloneApp()) {
                    APP_LOGE("bundle %{public}s invalid appIndex %{public}d", bundleName.c_str(), appIndex);
                    return ERR_BUNDLE_MANAGER_GET_DIR_INVALID_APP_INDEX;
                }
            }
            // dual-mode: clone app's data dir is keyed by the effective (prefixed) name.
            std::string effectiveName = bundleName;
            if (appIndex == Constants::MAIN_APP_INDEX) {
                InnerBundleInfo info;
                if (dataMgr->FetchInnerBundleInfo(bundleName, info) && info.IsDualModeCloneApp()) {
                    effectiveName = DualModeHelper::GetDualModeBundleName(bundleName);
                }
            }
            return GetDirForApp(effectiveName, appIndex, dataDir);
        } else {
            return GetDirForApp(bundleName, appIndex, dataDir);
        }
    }

    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)
        && !BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        APP_LOGE_NOFUNC("GetDirByBundleNameAndAppIndex permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    return dataMgr->GetDirByBundleNameAndAppIndex(bundleName, appIndex, dataDir);
}

ErrCode BundleMgrHostImpl::GetAllBundleDirs(int32_t userId, std::vector<BundleDir> &bundleDirs)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetAllBundleDirs permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetAllBundleDirs(userId, bundleDirs);
}

ErrCode BundleMgrHostImpl::GetExtensionSandboxDataDir(const std::string &extensionName, std::string &dir)
{
    dir.clear();
    const int32_t callingUid = IPCSkeleton::GetCallingUid();
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE_NOFUNC("GetExtensionSandboxDataDir dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::string bundleName;
    int32_t appIndex = Constants::MAIN_APP_INDEX;
    if (dataMgr->GetBundleNameAndIndexForUid(callingUid, bundleName, appIndex) != ERR_OK) {
        APP_LOGE_NOFUNC("GetExtensionSandboxDataDir invalid calling uid %{public}d", callingUid);
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }
    if (bundleName.empty() || extensionName.empty()) {
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }
    int32_t userId = AccountHelper::GetCurrentActiveUserId();
    if (userId == Constants::INVALID_USERID) {
        APP_LOGE_NOFUNC("GetExtensionSandboxDataDir GetCurrentActiveUserId failed code=%{public}d",
            ERR_BUNDLE_MANAGER_INVALID_USER_ID);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (BundleUtil::GetUserIdByUid(callingUid) != userId ||
        dataMgr->GetUidByBundleName(bundleName, userId, appIndex) != callingUid) {
        APP_LOGE_NOFUNC("GetExtensionSandboxDataDir caller is not installed for current user");
        return ERR_BUNDLE_MANAGER_INVALID_UID;
    }
    if (!dataMgr->HasUserId(userId)) {
        APP_LOGE_NOFUNC("GetExtensionSandboxDataDir invalid user %{public}d", userId);
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    return dataMgr->GetExtensionSandboxDataDir(bundleName, extensionName, appIndex, dir);
}

ErrCode BundleMgrHostImpl::SetAppDistributionTypes(std::set<AppDistributionTypeEnum> &appDistributionTypeEnums)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(ServiceConstants::PERMISSION_MANAGE_EDM_POLICY)) {
        APP_LOGE_NOFUNC("SetAppDistributionTypes permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto bmsPara = DelayedSingleton<BundleMgrService>::GetInstance()->GetBmsParam();
    if (bmsPara == nullptr) {
        APP_LOGE("bmsPara is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    if (appDistributionTypeEnums.empty()) {
        if (!bmsPara->DeleteBmsParam(Constants::APP_DISTRIBUTION_TYPE_WHITE_LIST)) {
            APP_LOGE("DeleteBmsParam failed");
            return ERR_BMS_PARAM_DELETE_PARAM_ERROR;
        }
        APP_LOGI("delete bms param success");
        return ERR_OK;
    }
    std::string value = "";
    for (auto it = appDistributionTypeEnums.begin(); it != appDistributionTypeEnums.end(); ++it) {
        if (it == appDistributionTypeEnums.begin()) {
            value += std::to_string(static_cast<int>(*it));
        } else {
            value += Constants::SUPPORT_APP_TYPES_SEPARATOR + std::to_string(static_cast<int>(*it));
        }
    }
    if (!bmsPara->SaveBmsParam(Constants::APP_DISTRIBUTION_TYPE_WHITE_LIST, value)) {
        APP_LOGE("SaveBmsParam failed");
        return ERR_BMS_PARAM_SET_PARAM_ERROR;
    }
    APP_LOGI("save bms param success %{public}s", value.c_str());
    return ERR_OK;
}

bool BundleMgrHostImpl::GetPluginBundleInfo(const std::string &bundleName, const int32_t userId,
    std::unordered_map<std::string, PluginBundleInfo> &pluginBundleInfos)
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    InnerBundleInfo info;
    if (!dataMgr->FetchInnerBundleInfo(bundleName, info)) {
        APP_LOGE("can not get bundleinfo of %{public}s", bundleName.c_str());
        return false;
    }
    return info.GetPluginBundleInfos(userId, pluginBundleInfos);
}

ErrCode BundleMgrHostImpl::GetPluginAbilityInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
    const std::string &pluginModuleName, const std::string &pluginAbilityName,
    const int32_t userId, AbilityInfo &abilityInfo)
{
    LOG_D(BMS_TAG_QUERY,
        "start GetPluginAbilityInfo bundleName:%{public}s pluginName:%{public}s abilityName:%{public}s",
        hostBundleName.c_str(), pluginBundleName.c_str(), pluginAbilityName.c_str());
    if (!BundlePermissionMgr::IsBundleSelfCalling(hostBundleName)) {
        if (!BundlePermissionMgr::IsSystemApp()) {
            APP_LOGE("non-system app calling system api");
            return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
        }
        if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
            APP_LOGE_NOFUNC("GetPluginAbilityInfo permission denied %{public}d %{public}d",
                IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
            return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
        }
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->GetPluginAbilityInfo(hostBundleName,
        pluginBundleName, pluginModuleName, pluginAbilityName, userId, abilityInfo);
}

ErrCode BundleMgrHostImpl::GetPluginHapModuleInfo(const std::string &hostBundleName,
    const std::string &pluginBundleName, const std::string &pluginModuleName,
    const int32_t userId, HapModuleInfo &hapModuleInfo)
{
    LOG_D(BMS_TAG_QUERY,
        "start GetPluginHapModuleInfo bundleName:%{public}s pluginName:%{public}s moduleName:%{public}s",
        hostBundleName.c_str(), pluginBundleName.c_str(), pluginModuleName.c_str());
    if (!BundlePermissionMgr::IsBundleSelfCalling(hostBundleName)) {
        if (!BundlePermissionMgr::IsSystemApp()) {
            APP_LOGE("non-system app calling system api");
            return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
        }
        if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
            APP_LOGE_NOFUNC("GetPluginHapModuleInfo permission denied %{public}d %{public}d",
                IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
            return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
        }
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->GetPluginHapModuleInfo(hostBundleName, pluginBundleName, pluginModuleName, userId, hapModuleInfo);
}

ErrCode BundleMgrHostImpl::RegisterPluginEventCallback(const sptr<IBundleEventCallback> pluginEventCallback)
{
    APP_LOGD("begin");
    if (pluginEventCallback == nullptr) {
        APP_LOGE("pluginEventCallback is null");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    std::string callingBundleName;
    auto uid = IPCSkeleton::GetCallingUid();
    if (uid == Constants::FOUNDATION_UID) {
        callingBundleName = std::string(Constants::FOUNDATION_PROCESS_NAME);
    } else if (!dataMgr->GetBundleNameForUid(uid, callingBundleName)) {
        APP_LOGE("get calling bundle name failed");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    
    return dataMgr->RegisterPluginEventCallback(pluginEventCallback, callingBundleName);
}

ErrCode BundleMgrHostImpl::UnregisterPluginEventCallback(const sptr<IBundleEventCallback> pluginEventCallback)
{
    APP_LOGD("begin");
    if (pluginEventCallback == nullptr) {
        APP_LOGE("pluginEventCallback is null");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    std::string callingBundleName;
    auto uid = IPCSkeleton::GetCallingUid();
    if (uid == Constants::FOUNDATION_UID) {
        callingBundleName = std::string(Constants::FOUNDATION_PROCESS_NAME);
    } else if (!dataMgr->GetBundleNameForUid(uid, callingBundleName)) {
        APP_LOGE("get calling bundle name failed");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }
    return dataMgr->UnregisterPluginEventCallback(pluginEventCallback, callingBundleName);
}

ErrCode BundleMgrHostImpl::GetSandboxDataDir(
    const std::string &bundleName, int32_t appIndex, std::string &sandboxDataDir)
{
    APP_LOGD("start GetSandboxDataDir");
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }

    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetSandboxDataDir permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }

    return dataMgr->GetDirByBundleNameAndAppIndex(bundleName, appIndex, sandboxDataDir);
}

void BundleMgrHostImpl::AddPreinstalledApplicationInfo(PreInstallBundleInfo &preInstallBundleInfo,
    std::vector<PreinstalledApplicationInfo> &preinstalledApplicationInfos)
{
    PreinstalledApplicationInfo preinstalledApplicationInfo;
    preinstalledApplicationInfo.bundleName = preInstallBundleInfo.GetBundleName();
    preinstalledApplicationInfo.moduleName = preInstallBundleInfo.GetModuleName();
    preinstalledApplicationInfo.labelId = preInstallBundleInfo.GetLabelId();
    preinstalledApplicationInfo.iconId = preInstallBundleInfo.GetIconId();
    preinstalledApplicationInfo.descriptionId = preInstallBundleInfo.GetDescriptionId();
    preinstalledApplicationInfos.emplace_back(preinstalledApplicationInfo);
}

ErrCode BundleMgrHostImpl::SetShortcutVisibleForSelf(const std::string &shortcutId, bool visible)
{
    // The application itself is the caller, so there is no need for permission control.
    APP_LOGD("SetShortcutVisibleForSelf begin");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->SetShortcutVisibleForSelf(shortcutId, visible);
}

void BundleMgrHostImpl::GetAbilityLabelInfo(std::vector<AbilityInfo> &abilityInfos)
{
    uint32_t flags = static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_LABEL);
    std::unordered_map<std::string, std::vector<LauncherAbilityResourceInfo>> resourceCache;
    for (auto &abilityInfo : abilityInfos) {
        std::string cacheKey = abilityInfo.bundleName + "_" + std::to_string(abilityInfo.appIndex);
        if (GetLabelFromCache(cacheKey, abilityInfo.name, resourceCache, abilityInfo.label)) {
            continue;
        }
        std::vector<LauncherAbilityResourceInfo> launcherResources;
        if (!BundleResourceHelper::GetLauncherAbilityResourceInfo(abilityInfo.bundleName, flags,
            launcherResources, abilityInfo.appIndex)) {
            APP_LOGW("get launcher resource failed -n %{public}s -f %{public}u",
                abilityInfo.bundleName.c_str(), flags);
            abilityInfo.label = abilityInfo.bundleName;
            continue;
        }
        resourceCache[cacheKey] = launcherResources;
        for (const auto& resource : launcherResources) {
            if (resource.abilityName == abilityInfo.name) {
                abilityInfo.label = resource.label;
                break;
            }
        }
    }
}

void BundleMgrHostImpl::GetApplicationLabelInfo(std::vector<AbilityInfo> &abilityInfos)
{
    uint32_t flags = static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_LABEL);
    for (auto &abilityInfo : abilityInfos) {
        if (abilityInfo.applicationInfo.name.empty()) {
            continue;
        }
        BundleResourceInfo bundleResourceInfo;
        if (!BundleResourceHelper::GetBundleResourceInfo(abilityInfo.applicationInfo.bundleName, flags,
            bundleResourceInfo, abilityInfo.applicationInfo.appIndex)) {
            APP_LOGW("get resource failed -n %{public}s -f %{public}u",
                abilityInfo.applicationInfo.bundleName.c_str(), flags);
            abilityInfo.applicationInfo.label = abilityInfo.applicationInfo.bundleName;
            continue;
        }
        abilityInfo.applicationInfo.label = bundleResourceInfo.label;
    }
}

bool BundleMgrHostImpl::GetLabelFromCache(const std::string &cacheKey, const std::string &abilityName,
    const std::unordered_map<std::string, std::vector<LauncherAbilityResourceInfo>> &resourceCache, std::string &label)
{
    auto cacheIter = resourceCache.find(cacheKey);
    if (cacheIter != resourceCache.end()) {
        for (const auto& resource : cacheIter->second) {
            if (resource.abilityName == abilityName) {
                label = resource.label;
                return true;
            }
        }
    }
    return false;
}

/**
 * Internal interface. The application compares the API version number saved in the package management.
 * No permission control is required
 */
bool BundleMgrHostImpl::GreatOrEqualTargetAPIVersion(const int32_t platformVersion, const int32_t minorVersion,
    const int32_t patchVersion)
{
    APP_LOGD("GreatOrEqualTargetAPIVersion begin");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return false;
    }
    return dataMgr->GreatOrEqualTargetAPIVersion(platformVersion, minorVersion, patchVersion);
}

ErrCode BundleMgrHostImpl::GetAllShortcutInfoForSelf(std::vector<ShortcutInfo> &shortcutInfos)
{
    // The application itself is the caller, so there is no need for permission control.
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->GetAllShortcutInfoForSelf(shortcutInfos);
}

ErrCode BundleMgrHostImpl::GetAlternateIcons(std::vector<AlternateIconInfo> &alternateIcons)
{
    // The application itself is the caller, so there is no need for permission control.
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE_NOFUNC("impl GetAlternateIcons DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->GetAlternateIcons(alternateIcons);
}

ErrCode BundleMgrHostImpl::AddDynamicShortcutInfos(const std::vector<ShortcutInfo> &shortcutInfos, int32_t userId)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_MANAGER_SHORTCUT)) {
        APP_LOGE_NOFUNC("AddDynamicShortcutInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::IsNativeTokenType() && userId != BundleUtil::GetUserIdByCallingUid() &&
        !BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_BMS_INTERACT_ACROSS_LOCAL_ACCOUNTS)) {
        APP_LOGE("verify permission across local account failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->AddDynamicShortcutInfos(shortcutInfos, userId);
}

ErrCode BundleMgrHostImpl::DeleteDynamicShortcutInfos(const std::string &bundleName, const int32_t appIndex,
    const int32_t userId, const std::vector<std::string> &ids)
{
    APP_LOGD("DeleteDynamicShortcutInfos begin");
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_MANAGER_SHORTCUT)) {
        APP_LOGE_NOFUNC("DeleteDynamicShortcutInfos permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::IsNativeTokenType() && userId != BundleUtil::GetUserIdByCallingUid() &&
        !BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_BMS_INTERACT_ACROSS_LOCAL_ACCOUNTS)) {
        APP_LOGE("verify permission across local account failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->DeleteDynamicShortcutInfos(bundleName, appIndex, userId, ids);
}

ErrCode BundleMgrHostImpl::SetShortcutsEnabled(const std::vector<ShortcutInfo> &shortcutInfos, bool isEnabled,
    std::map<std::string, std::vector<std::string>> &invalidShortcuts)
{
    APP_LOGD("SetShortcutsEnabled begin");
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_MANAGER_SHORTCUT)) {
        APP_LOGE_NOFUNC("SetShortcutsEnabled permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->SetShortcutsEnabled(shortcutInfos, isEnabled, invalidShortcuts);
}

bool BundleMgrHostImpl::GetCallingInfo(int32_t callingUid, std::string &callingBundleName, std::string &callingAppId)
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return false;
    }
    if (!dataMgr->GetBundleNameForUid(callingUid, callingBundleName)) {
        LOG_D(BMS_TAG_INSTALLER, "CallingUid %{public}d is not hap, no bundleName", callingUid);
        return false;
    }

    std::string appIdentifier;
    ErrCode ret = dataMgr->GetAppIdAndAppIdentifierByBundleName(callingBundleName, callingAppId, appIdentifier);
    if (ret != ERR_OK) {
        LOG_W(BMS_TAG_DEFAULT, "GetAppIdAndAppIdentifierByBundleName failed");
        return false;
    }
    LOG_D(BMS_TAG_INSTALLER, "get callingBundleName: %{public}s, callingAppId:%{public}s",
        callingBundleName.c_str(), callingAppId.c_str());
    return true;
}

bool BundleMgrHostImpl::SendQueryBundleInfoEvent(
    QueryEventInfo &query, int64_t intervalTime, bool reportNow)
{
    ErrCode errCode = query.errCode;
    if (std::find(QUERY_EXPECTED_ERR.begin(), QUERY_EXPECTED_ERR.end(), errCode) != QUERY_EXPECTED_ERR.end()) {
        APP_LOGD("No need report for -e:%{public}d", errCode);
        return false;
    }
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    APP_LOGD("start, -f:%{public}d, -c:%{public}d, -e:%{public}d",
        query.funcId, callingUid, errCode);
    // get calling bundle info
    std::string callingBundleName = Constants::EMPTY_STRING;
    std::string callingAppId = Constants::EMPTY_STRING;
    GetCallingInfo(callingUid, callingBundleName, callingAppId);
    query.callingUid = callingUid;
    query.callingBundleName = callingBundleName;
    query.callingAppId = callingAppId;

    std::unique_lock<std::shared_mutex> lock(g_queryEventMutex);
    InsertQueryEventInfo(errCode, query);
    auto infos = GetQueryEventInfo(errCode);
    // check report now
    if (reportNow) {
        EventInfo report;
        TransQueryEventInfo(infos, report);
        APP_LOGD("SendSystemEvent now");
        EraseQueryEventInfo(errCode);
        lock.unlock();
        EventReport::SendSystemEvent(BMSEventType::QUERY_BUNDLE_INFO, report);
        return true;
    }

    size_t infoSize = infos.size();
    if (infoSize == 0) {
        return false;
    }
    int32_t lastReportEventTime = infos[0].lastReportEventTime;
    if (infoSize >= MAX_QUERY_EVENT_REPORT_ONCE ||
        (BundleUtil::GetCurrentTime() - lastReportEventTime) >= intervalTime) {
        APP_LOGD("SendSystemEvent for :%{public}d", errCode);
        EventInfo report;
        TransQueryEventInfo(infos, report);
        EraseQueryEventInfo(errCode);
        lock.unlock();
        EventReport::SendSystemEvent(BMSEventType::QUERY_BUNDLE_INFO, report);
        return true;
    }
    return false;
}

ErrCode BundleMgrHostImpl::GetPluginInfo(const std::string &hostBundleName, const std::string &pluginBundleName,
    const int32_t userId, PluginBundleInfo &pluginBundleInfo)
{
    APP_LOGD("start GetPluginInfo");
    if (!BundlePermissionMgr::IsBundleSelfCalling(hostBundleName)) {
        if (!BundlePermissionMgr::IsSystemApp()) {
            APP_LOGE("non-system app calling system api");
            return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
        }
        if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
            APP_LOGE_NOFUNC("GetPluginInfo permission denied %{public}d %{public}d",
                IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
            return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
        }
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->GetPluginInfo(hostBundleName, pluginBundleName, userId, pluginBundleInfo);
}

ErrCode BundleMgrHostImpl::GetTestRunner(const std::string &bundleName, const std::string &moduleName,
    ModuleTestRunner &testRunner)
{
    APP_LOGD("GetTestRunner -n: %{public}s -m %{public}s", bundleName.c_str(), moduleName.c_str());
    if (!BundlePermissionMgr::IsBundleSelfCalling(bundleName)) {
        LOG_E(BMS_TAG_DEFAULT, "not self calling");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->GetTestRunner(bundleName, moduleName, testRunner);
}

bool BundleMgrHostImpl::GetSpecificResourceInfo(const std::string &bundleName,
    const std::string &moduleName, const std::string &abilityName, int32_t appIndex,
    const std::vector<LauncherAbilityResourceInfo> &launcherAbilityResourceInfos,
    LauncherAbilityResourceInfo &resultAbilityResourceInfo)
{
    for (auto &launcherAbilityResourceInfo : launcherAbilityResourceInfos) {
        if (launcherAbilityResourceInfo.bundleName == bundleName
            && launcherAbilityResourceInfo.moduleName == moduleName
            && launcherAbilityResourceInfo.abilityName == abilityName
            && launcherAbilityResourceInfo.appIndex == appIndex) {
            resultAbilityResourceInfo = launcherAbilityResourceInfo;
            return true;
        }
    }
    return false;
}

ErrCode BundleMgrHostImpl::ImplicitQueryAbilityInfosWithDefault(const Want &want,
    std::vector<LauncherAbilityResourceInfo> &launcherAbilityResourceInfos)
{
#ifdef BUNDLE_FRAMEWORK_BUNDLE_RESOURCE
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("dataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    int32_t abilityInfoflags = static_cast<int32_t>(GetAbilityInfoFlag::GET_ABILITY_INFO_DEFAULT);
    auto uid = IPCSkeleton::GetCallingUid();
    int32_t userId = BundleUtil::GetUserIdByUid(uid);
    std::vector<AbilityInfo> abilityInfos;
    AbilityInfo defaultAbilityInfo;
    bool findDefaultApp = false;
    // query ability info and default ability info
    auto res = dataMgr->ImplicitQueryAbilityInfosWithDefault(want, abilityInfoflags, userId, abilityInfos,
        defaultAbilityInfo, findDefaultApp);
    if (res != ERR_OK) {
        APP_LOGE("ImplicitQueryAbilityInfosWithDefault failed");
        return res;
    }
    auto manager = DelayedSingleton<BundleResourceManager>::GetInstance();
    if (manager == nullptr) {
        APP_LOGE("manager is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    uint32_t resourceInfoflags = static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_LABEL) |
        static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_DRAWABLE_DESCRIPTOR);
    std::vector<LauncherAbilityResourceInfo> tmpResourceInfoVector;
    LauncherAbilityResourceInfo tmpResourceInfo;
    for (auto &abilityInfo : abilityInfos) {
        tmpResourceInfoVector = {};
        // get launcher ability resource info by ability info
        if (!manager->GetLauncherAbilityResourceInfo(abilityInfo.bundleName, resourceInfoflags,
            tmpResourceInfoVector, abilityInfo.appIndex)) {
            APP_LOGW("get resource failed -n %{public}s -f %{public}u", abilityInfo.bundleName.c_str(),
                resourceInfoflags);
            continue;
        }
        if (!GetSpecificResourceInfo(abilityInfo.bundleName, abilityInfo.moduleName,
            abilityInfo.name, abilityInfo.appIndex, tmpResourceInfoVector, tmpResourceInfo)) {
            continue;
        }
        // update default app flag in tmpResourceInfo
        if (findDefaultApp && defaultAbilityInfo.bundleName == abilityInfo.bundleName
            && defaultAbilityInfo.appIndex == abilityInfo.appIndex && defaultAbilityInfo.name == abilityInfo.name) {
            findDefaultApp = false;
            tmpResourceInfo.isDefaultApp = true;
        }
        launcherAbilityResourceInfos.push_back(tmpResourceInfo);
    }
#else
    APP_LOGI("bundle resource not support");
#endif
    return ERR_OK;
}

void BundleMgrHostImpl::RemoveSameAbilityResourceInfo(
    std::vector<LauncherAbilityResourceInfo> &launcherAbilityResourceInfos)
{
    if (launcherAbilityResourceInfos.size() <= 1) {
        return;
    }
    // remove the same items
    std::sort(launcherAbilityResourceInfos.begin(), launcherAbilityResourceInfos.end(),
        [](const LauncherAbilityResourceInfo &infoA, const LauncherAbilityResourceInfo &infoB) {
            if (infoA.bundleName != infoB.bundleName) {
                return infoA.bundleName < infoB.bundleName;
            }
            if (infoA.moduleName != infoB.moduleName) {
                return infoA.moduleName < infoB.moduleName;
            }
            if (infoA.abilityName != infoB.abilityName) {
                return infoA.abilityName < infoB.abilityName;
            }
            return infoA.appIndex < infoB.appIndex;
        });
    std::vector<LauncherAbilityResourceInfo>::iterator unque_it = std::unique(
        launcherAbilityResourceInfos.begin(), launcherAbilityResourceInfos.end(),
        [](const LauncherAbilityResourceInfo &infoA, const LauncherAbilityResourceInfo &infoB) {
            return (infoA.bundleName == infoB.bundleName) && (infoA.moduleName == infoB.moduleName)
                && (infoA.abilityName == infoB.abilityName) && (infoA.appIndex == infoB.appIndex);
        });
    launcherAbilityResourceInfos.erase(unque_it, launcherAbilityResourceInfos.end());
}

ErrCode BundleMgrHostImpl::GetAbilityResourceInfo(const std::string &fileType,
    std::vector<LauncherAbilityResourceInfo> &launcherAbilityResourceInfos)
{
    APP_LOGD("start GetLauncherAbilityResourceInfo, fileType: %{public}s", fileType.c_str());
    if (fileType.empty() || fileType == Constants::TYPE_WILDCARD || fileType == Constants::GENERAL_OBJECT) {
        APP_LOGW("fileType is invaild");
        return ERR_APPEXECFWK_INPUT_WRONG_TYPE_FILE;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_ABILITY_INFO)) {
        APP_LOGE_NOFUNC("GetAbilityResourceInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (fileType[0] != '.') {
        std::vector<std::string> normalizedTypeVector = BundleUtil::FileTypeNormalize(fileType);
        APP_LOGI("normalized:%{public}s", BundleUtil::ToString(normalizedTypeVector).c_str());
        if (normalizedTypeVector.empty()) {
            APP_LOGW("normalizedTypeVector empty");
            return ERR_APPEXECFWK_INPUT_WRONG_TYPE_FILE;
        }
        for (const std::string& normalizedType : normalizedTypeVector) {
            Want want;
            want.SetType(normalizedType);
            want.SetAction(ServiceConstants::ACTION_VIEW_DATA);
            want.SetUri(FILE_URI);
            (void)ImplicitQueryAbilityInfosWithDefault(want, launcherAbilityResourceInfos);
        }
        RemoveSameAbilityResourceInfo(launcherAbilityResourceInfos);
    } else {
        Want want;
        want.SetAction(ServiceConstants::ACTION_VIEW_DATA);
        want.SetUri(FILE_URI + Constants::SCHEME_SEPARATOR + fileType);
        (void)ImplicitQueryAbilityInfosWithDefault(want, launcherAbilityResourceInfos);
    }

    APP_LOGI("GetAbilityResourceInfo end, size: %{public}zu", launcherAbilityResourceInfos.size());
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetPluginBundlePathForSelf(const std::string &pluginBundleName, std::string &codePath)
{
    // The application itself is the caller, so there is no need for permission control.
    APP_LOGD("start GetPluginBundlePathForSelf");
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    auto ret = dataMgr->GetPluginBundlePathForSelf(pluginBundleName, codePath);
    if (ret == ERR_OK) {
        if (codePath.find(APP_DATA_PREFIX) == 0) {
            size_t endPos = codePath.find('/', APP_DATA_PREFIX.length());
            if (endPos != std::string::npos) {
                codePath = STORAGE_PREFIX + codePath.substr(endPos + 1);
            }
        }
    }
    return ret;
}

ErrCode BundleMgrHostImpl::RecoverBackupBundleData(const std::string &bundleName,
    const int32_t userId, const int32_t appIndex)
{
    APP_LOGI_NOFUNC("ecoverBackupBundleData -n %{public}s -u %{public}d -i %{public}d",
        bundleName.c_str(), userId, appIndex);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }

    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_RECOVER_BUNDLE)) {
        APP_LOGE_NOFUNC("RecoverBackupBundleData permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("RecoverBackupBundleData permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    if (bundleName.empty() || !IsBundleExist(bundleName)) {
        APP_LOGE("the bundleName empty or bundle not exist");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (userId < 0 || !dataMgr->HasUserId(userId)) {
        APP_LOGE("userId is invalid or not exist");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    if ((appIndex > BundleFileUtil::GetCloneMaxCount() &&
        appIndex != ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) || !CheckAppIndex(bundleName, userId, appIndex)) {
        APP_LOGE("invalid appIndex or appIndex not exist");
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }

    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    auto ret = bmsExtensionClient->RecoverBackupBundleData(bundleName, userId, appIndex);
    if (ret != ERR_OK) {
        APP_LOGE("RecoverBackupBundleData failed, ret = %{public}d", ret);
    }
    return ret;
}

ErrCode BundleMgrHostImpl::RemoveBackupBundleData(const std::string &bundleName,
    const int32_t userId, const int32_t appIndex)
{
    APP_LOGI_NOFUNC("RemoveBackupBundleData -n %{public}s -u %{public}d -i %{public}d",
        bundleName.c_str(), userId, appIndex);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }

    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_CLEAN_APPLICATION_DATA)) {
        APP_LOGE_NOFUNC("RemoveBackupBundleData permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("RemoveBackupBundleData permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    if (bundleName.empty() || !IsBundleExist(bundleName)) {
        APP_LOGE("the bundleName empty or bundle not exist");
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (userId < 0 || !dataMgr->HasUserId(userId)) {
        APP_LOGE("userId is invalid or not exist");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }

    if ((appIndex > BundleFileUtil::GetCloneMaxCount() &&
        appIndex != ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) || !CheckAppIndex(bundleName, userId, appIndex)) {
        APP_LOGE("invalid appIndex or appIndex not exist");
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }

    auto bmsExtensionClient = std::make_shared<BmsExtensionClient>();
    auto ret = bmsExtensionClient->RemoveBackupBundleData(bundleName, userId, appIndex);
    if (ret != ERR_OK) {
        APP_LOGE("RemoveBackupBundleData failed, ret = %{public}d", ret);
    }
    return ret;
}

ErrCode BundleMgrHostImpl::CreateNewBundleDir(int32_t userId)
{
    if (!BundlePermissionMgr::IsCallingUidValid(ServiceConstants::ACCOUNT_UID)) {
        APP_LOGE("IsCallingUidValid failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto newBundleDirMgr = DelayedSingleton<NewBundleDataDirMgr>::GetInstance();
    if (newBundleDirMgr == nullptr) {
        APP_LOGE("bundle dir mgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    (void)newBundleDirMgr->ProcessOtaBundleDataDirEl5(userId);
    std::unordered_set<std::string> bundleNames;
    ErrCode ret = AbilityManagerHelper::GetUserLockedBundleList(userId, bundleNames);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("GetUserLockedBundleList failed %{public}d %{public}d", userId, ret);
        return ret;
    }
    for (const auto &bundleName : bundleNames) {
        (void)newBundleDirMgr->ProcessOtaBundleDataDir(bundleName, userId);
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetBundleInstallStatus(const std::string &bundleName, const int32_t userId,
    BundleInstallStatus &bundleInstallStatus)
{
    APP_LOGD("start GetBundleInstallStatus, bundleName: %{public}s, userId: %{public}d", bundleName.c_str(), userId);
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetBundleInstallStatus permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (bundleName.empty() || !dataMgr->HasUserId(userId)) {
        bundleInstallStatus = BundleInstallStatus::BUNDLE_NOT_EXIST;
        return ERR_OK;
    }
    dataMgr->GetBundleInstallStatus(bundleName, userId, bundleInstallStatus);
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetAllJsonProfile(ProfileType profileType, int32_t userId,
    std::vector<JsonProfileInfo> &profileInfos)
{
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetAllJsonProfile permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("GetAllJsonProfile permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->GetAllJsonProfile(profileType, userId, profileInfos);
}

ErrCode BundleMgrHostImpl::GetAssetGroupsInfo(const int32_t uid, AssetGroupInfo &assetGroupInfo)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "GetAssetGroupsInfo, uid:%{public}d", uid);
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetAssetGroupsInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return dataMgr->GetAssetGroupsInfo(uid, assetGroupInfo);
}

ErrCode BundleMgrHostImpl::GetPluginExtensionInfo(
    const std::string &hostBundleName, const Want &want, const int32_t userId, ExtensionAbilityInfo &extensionInfo)
{
    if (!BundlePermissionMgr::IsBundleSelfCalling(hostBundleName)) {
        if (!BundlePermissionMgr::IsSystemApp()) {
            APP_LOGE("non-system app calling system api");
            return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
        }
        if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
            APP_LOGE_NOFUNC("GetPluginExtensionInfo permission denied %{public}d %{public}d",
                IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
            return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
        }
    }
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    return dataMgr->GetPluginExtensionInfo(hostBundleName, want, userId, extensionInfo);
}

ErrCode BundleMgrHostImpl::IsApplicationDisableForbidden(const std::string &bundleName, int32_t userId,
    int32_t appIndex, bool &forbidden)
{
    APP_LOGD("start IsApplicationDisableForbidden, -n %{public}s -u %{public}d -i %{public}d",
        bundleName.c_str(), userId, appIndex);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE_NOFUNC("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("IsApplicationDisableForbidden permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!CheckAcrossUserPermission(userId)) {
        APP_LOGE_NOFUNC("IsApplicationDisableForbiddenAcrossUser permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    return DelayedSingleton<AppDisableForbiddenMgr>::GetInstance()->IsApplicationDisableForbidden(
        bundleName, userId, appIndex, forbidden);
}

ErrCode BundleMgrHostImpl::SetApplicationDisableForbidden(const std::string &bundleName, int32_t userId,
    int32_t appIndex, bool forbidden)
{
    LOG_NOFUNC_D(BMS_TAG_DEFAULT,
        "start SetApplicationDisableForbidden, -n %{public}s -u %{public}d -i %{public}d -f %{public}d",
        bundleName.c_str(), userId, appIndex, forbidden);
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    if (callingUid != Constants::EDM_UID) {
        APP_LOGE_NOFUNC("uid: %{public}d is not edm", callingUid);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_CHANGE_ABILITY_ENABLED_STATE)) {
        APP_LOGE_NOFUNC("SetApplicationDisableForbidden permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }

    auto ret = DelayedSingleton<AppDisableForbiddenMgr>::GetInstance()->SetApplicationDisableForbidden(
        bundleName, userId, appIndex, forbidden);
    EventReport::SendAppDisableForbiddenEvent(bundleName, userId, appIndex, forbidden, ret, callingUid);
    return ret;
}

ErrCode BundleMgrHostImpl::CheckAppDisableForbidden(
    const std::string &bundleName, int32_t userId, int32_t appIndex, bool isEnabled)
{
    if (BundlePermissionMgr::IsNativeTokenTypeOnly() || isEnabled) {
        LOG_NOFUNC_D(BMS_TAG_DEFAULT, "sa calling or isEnabled is true");
        return ERR_OK;
    }

    bool forbidden = false;
    auto ret = DelayedSingleton<AppDisableForbiddenMgr>::GetInstance()->IsApplicationDisableForbiddenNoCheck(
        bundleName, userId, appIndex, forbidden);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("DisableForbiddenRdb get data failed bundle: %{public}s, ret: %{public}d",
            bundleName.c_str(), ret);
        return ERR_APPEXECFWK_SERVICE_NOT_READY;
    }
    if (forbidden) {
        APP_LOGE_NOFUNC("bundle: %{public}s is forbidden to be disabled.", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::CheckGetTopNLargestItemsFrequencyLimit()
{
    std::lock_guard<std::mutex> lock(lastSuccessCallTimeMutex_);
    auto now = std::chrono::steady_clock::now();

    // Read const.debuggable parameter to determine interval
    // Debuggable mode (root/developer mode): 5 minutes
    // Production mode: 12 hours
    const int32_t ROOT_MODE = 1;
    const int32_t USER_MODE = 0;
    const char* IS_DEBUGGABLE_PARAM = "const.debuggable";
    int32_t mode = GetIntParameter(IS_DEBUGGABLE_PARAM, USER_MODE);

    std::chrono::milliseconds MIN_INTERVAL;
    if (mode == ROOT_MODE) {
        MIN_INTERVAL = std::chrono::minutes(5);  // 5 minutes in debuggable mode
        LOG_D(BMS_TAG_DEFAULT, "Debuggable mode detected, using 1 minute frequency limit");
    } else {
        MIN_INTERVAL = std::chrono::hours(12);  // 12 hours in production mode
        // check permission
        ErrCode result = CheckCallingUid();
        if (result != ERR_OK) {
            return result;
        }
    }

    if (lastSuccessCallTime_ != std::chrono::steady_clock::time_point{}) {
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - lastSuccessCallTime_);
        if (elapsed < MIN_INTERVAL) {
            auto remaining = std::chrono::milliseconds(MIN_INTERVAL - elapsed);
            // Format remaining time appropriately based on interval type
            if (mode == ROOT_MODE) {
                auto remainingSec = std::chrono::duration_cast<std::chrono::seconds>(remaining);
                LOG_W(BMS_TAG_DEFAULT, "GetTopNLargestItemsInAppDataDir called too frequently, "
                    "remaining time: %{public}lld seconds", static_cast<long long>(remainingSec.count()));
            } else {
                auto remainingHours = std::chrono::duration_cast<std::chrono::hours>(remaining);
                LOG_W(BMS_TAG_DEFAULT, "GetTopNLargestItemsInAppDataDir called too frequently, "
                    "remaining time: %{public}lld hours", static_cast<long long>(remainingHours.count()));
            }
            return ERR_BUNDLE_MANAGER_OPERATION_FREQUENT;
        }
    }
    // Update last success call time
    lastSuccessCallTime_ = now;
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::CheckCallingUid()
{
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    if (callingUid != 0) {
        LOG_E(BMS_TAG_DEFAULT, "verify callingName failed calling: %{public}d", callingUid);
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    return ERR_OK;
}

bool BundleMgrHostImpl::PrepareAppTempDir(
    const std::string &externalTempDir, std::string &tempDir)
{
    if (externalTempDir.empty()) {
        tempDir = BundleUtil::CreateInstallTempDir(
            ++g_tempDirUniqueCounter, DirType::STREAM_INSTALL_DIR);
    } else {
        tempDir = externalTempDir;
    }
    return !tempDir.empty();
}

bool BundleMgrHostImpl::DecompressAppFile(
    const std::string &appFilePath, const std::string &tempDir, std::vector<std::string> &hapPaths)
{
    std::vector<std::string> filterSuffixes = {
        ServiceConstants::INSTALL_FILE_SUFFIX,
        ServiceConstants::HSP_FILE_SUFFIX
    };
    if (!BundleUtil::DecompressToFile(
        appFilePath, tempDir, hapPaths, filterSuffixes, PackageCheckMode::ARCHIVE_QUERY)) {
        APP_LOGE("decompress app file failed");
        return false;
    }
    return true;
}

ErrCode BundleMgrHostImpl::ParseAndFilterHaps(
    const std::vector<std::string> &hapPaths,
    std::unordered_map<std::string, InnerBundleInfo> &infos)
{
    auto bundleInstallChecker = std::make_unique<BundleInstallChecker>();
    std::unordered_map<std::string, InnerBundleInfo> tempInfos;
    tempInfos.reserve(1);
    for (const auto &hapPath : hapPaths) {
        InnerBundleInfo info;
        BundleParser bundleParser;
        bool isAbcCompressed = false;
        // the haps are from the app file provided by the caller, so the profile size must be checked
        auto ret = bundleParser.Parse(hapPath, info, isAbcCompressed, true);
        if (ret != ERR_OK) {
            APP_LOGE("parse hap failed, path=%{private}s, err=%{public}d", hapPath.c_str(), ret);
            return ret;
        }
        tempInfos.clear();
        tempInfos.emplace(hapPath, info);
        if (bundleInstallChecker->CheckDeviceType(tempInfos, ERR_OK) != ERR_OK) {
            APP_LOGW("device type not match, skip hap: %{private}s", hapPath.c_str());
            continue;
        }
        infos.emplace(hapPath, std::move(info));
    }
    if (infos.empty()) {
        APP_LOGE("no valid hap for current device in app file");
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::MergeInnerBundleInfos(
    const std::unordered_map<std::string, InnerBundleInfo> &infos, InnerBundleInfo &mergedInfo)
{
    bool first = true;
    std::string firstBundleName;
    for (auto &[path, info] : infos) {
        if (first) {
            mergedInfo = info;
            firstBundleName = info.GetBundleName();
            first = false;
            continue;
        }
        if (info.GetBundleName() != firstBundleName) {
            APP_LOGE("bundle name not match, expect %{public}s but got %{public}s",
                firstBundleName.c_str(), info.GetBundleName().c_str());
            return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
        }
        if (info.HasEntry()) {
            mergedInfo.UpdateBaseBundleInfo(info.GetBaseBundleInfo(), true);
            mergedInfo.UpdateBaseApplicationInfo(info);
        }
        if (!mergedInfo.AddModuleInfo(info)) {
            APP_LOGE("merge module failed, module=%{public}s", info.GetCurrentModulePackage().c_str());
            return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
        }
    }
    return ERR_OK;
}

void BundleMgrHostImpl::FindEntryHapPath(
    const std::unordered_map<std::string, InnerBundleInfo> &infos,
    const std::vector<std::string> &hapPaths,
    std::string &realHapPath)
{
    for (const auto &[path, info] : infos) {
        if (info.HasEntry()) {
            realHapPath = path;
            break;
        }
    }
    if (realHapPath.empty()) {
        for (const auto &path : hapPaths) {
            if (infos.find(path) != infos.end()) {
                realHapPath = path;
                break;
            }
        }
    }
}

void BundleMgrHostImpl::UpdateBaseAppInfoIfNoEntry(
    const std::unordered_map<std::string, InnerBundleInfo> &infos,
    InnerBundleInfo &innerBundleInfo)
{
    for (const auto &[path, info] : infos) {
        if (info.HasEntry()) {
            return;
        }
    }
    std::string lastModuleName;
    const InnerBundleInfo *lastFeatureInfo = nullptr;
    for (const auto &[path, info] : infos) {
        std::string moduleName = info.GetCurrentModulePackage();
        if (lastModuleName.empty() || moduleName > lastModuleName) {
            lastModuleName = moduleName;
            lastFeatureInfo = &info;
        }
    }
    if (lastFeatureInfo != nullptr) {
        innerBundleInfo.UpdateBaseApplicationInfo(*lastFeatureInfo);
    }
}

ErrCode BundleMgrHostImpl::GetBundleArchiveInfoFromApp(
    const std::string &appFilePath, int32_t flags, BundleInfo &bundleInfo,
    const std::string &externalTempDir)
{
    if (appFilePath.empty()) {
        APP_LOGE("app file path is empty");
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }

    std::string tempDir;
    if (!PrepareAppTempDir(externalTempDir, tempDir)) {
        APP_LOGE("create temp dir failed for app file");
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }
    ScopeGuard dirGuard([&tempDir]() {
        BundleUtil::DeleteDir(tempDir);
    });

    std::vector<std::string> hapPaths;
    if (!DecompressAppFile(appFilePath, tempDir, hapPaths)) {
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }

    std::unordered_map<std::string, InnerBundleInfo> infos;
    auto ret = ParseAndFilterHaps(hapPaths, infos);
    if (ret != ERR_OK) {
        return ret;
    }

    InnerBundleInfo mergedInfo;
    ret = MergeInnerBundleInfos(infos, mergedInfo);
    if (ret != ERR_OK) {
        return ret;
    }
    if ((static_cast<uint32_t>(flags) & static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SIGNATURE_INFO))
        == static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SIGNATURE_INFO)) {
        SetProvisionInfoToInnerBundleInfo(appFilePath, mergedInfo);
    }
    mergedInfo.GetBundleInfoV9(flags, bundleInfo, ServiceConstants::NOT_EXIST_USERID);
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::GetDualModeBundleInfo(const std::string &bundleName, int32_t userId,
    DualModeBundleInfo &dualModeBundleInfo)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "GetDualModeBundleInfo, bundleName:%{public}s, userId:%{public}d", bundleName.c_str(), userId);
    HITRACE_METER_NAME(HITRACE_TAG_APP, __PRETTY_FUNCTION__);
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCTION_GET_DUAL_MODE_BUNDLE_INFO);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetDualModeBundleInfo permission denied %{public}d %{public}d", IPCSkeleton::GetCallingUid(),
            IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!CheckAcrossUserPermission(userId)) {
        APP_LOGE("verify permission across local account failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    LOG_D(BMS_TAG_QUERY, "verify permission success, begin to GetDualModeBundleInfo");

    int64_t intervalTime = ONE_DAY;
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        QueryEventInfo info = PrepareQueryEvent(ERR_BUNDLE_MANAGER_INTERNAL_ERROR, bundleName, "GetDualModeBundleInfo",
            -1, userId, 0, 0);
        SendQueryBundleInfoEvent(info, intervalTime, true);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    ErrCode res = dataMgr->GetDualModeBundleInfo(bundleName, userId, dualModeBundleInfo);
    if (res != ERR_OK) {
        QueryEventInfo info = PrepareQueryEvent(res, bundleName, "GetDualModeBundleInfo", -1, userId, 0, 0);
        SendQueryBundleInfoEvent(info, intervalTime, false);
    }
    return res;
}

ErrCode BundleMgrHostImpl::GetAllBundleInfoInstances(const std::string &bundleName, int32_t flags,
    std::vector<BundleInfo> &bundleInfos, int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "GetAllBundleInfoInstances, bundleName:%{public}s, flags:%{public}d, userId:%{public}d",
        bundleName.c_str(), flags, userId);
    HITRACE_METER_NAME(HITRACE_TAG_APP, __PRETTY_FUNCTION__);
    int32_t timerId = XCollieHelper::SetRecoveryTimer(FUNCTION_GET_ALL_BUNDLE_INFO_INSTANCES);
    ScopeGuard cancelTimerIdGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED)) {
        APP_LOGE_NOFUNC("GetAllBundleInfoInstances permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!CheckAcrossUserPermission(userId)) {
        APP_LOGE("verify permission across local account failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    LOG_D(BMS_TAG_QUERY, "verify permission success, begin to GetAllBundleInfoInstances");

    int64_t intervalTime = ONE_DAY;
    auto dataMgr = GetDataMgrFromService();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_QUERY, "DataMgr is nullptr");
        QueryEventInfo info = PrepareQueryEvent(ERR_BUNDLE_MANAGER_INTERNAL_ERROR, bundleName,
            "GetAllBundleInfoInstances", -1, userId, 0, flags);
        SendQueryBundleInfoEvent(info, intervalTime, true);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }

    ErrCode res = dataMgr->GetAllBundleInfoInstances(bundleName, flags, userId, bundleInfos);
    if (res != ERR_OK) {
        QueryEventInfo info = PrepareQueryEvent(res, bundleName, "GetAllBundleInfoInstances",
            -1, userId, 0, flags);
        SendQueryBundleInfoEvent(info, intervalTime, false);
    }
    return res;
}

ErrCode BundleMgrHostImpl::GetBundleResourceArchiveInfo(
    const std::string &filePath, const uint32_t flags, BundleResourceInfo &bundleResourceInfo)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("start GetBundleResourceArchiveInfo, filePath : %{private}s, flags : %{public}u",
        filePath.c_str(), flags);
    if (!BundlePermissionMgr::IsSystemApp()) {
        APP_LOGE("non-system app calling system api");
        return ERR_BUNDLE_MANAGER_SYSTEM_API_DENIED;
    }
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(
        ServiceConstants::PERMISSION_GET_BUNDLE_RESOURCES)) {
        APP_LOGE_NOFUNC("GetBundleResourceArchiveInfo permission denied %{public}d %{public}d",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (filePath.empty()) {
        APP_LOGE("filePath is empty");
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }
    if (filePath.find(ServiceConstants::RELATIVE_PATH) != std::string::npos) {
        APP_LOGD("invalid filePath");
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }
#ifdef BUNDLE_FRAMEWORK_BUNDLE_RESOURCE
    int32_t userId = BundleUtil::GetUserIdByCallingUid();
    if (filePath.find(ServiceConstants::SANDBOX_DATA_PATH) == 0 ||
        filePath.find(ServiceConstants::APP_INSTALL_SANDBOX_PATH) == 0) {
        APP_LOGD("sandbox path, delegate to GetBundleResourceArchiveInfoBySandBoxPath");
        return GetBundleResourceArchiveInfoBySandBoxPath(filePath, flags, bundleResourceInfo);
    }
    return ParseAndExtractResourceInfo(filePath, flags, userId, bundleResourceInfo);
#else
    APP_LOGW("BUNDLE_FRAMEWORK_BUNDLE_RESOURCE not support");
    return ERR_BUNDLE_MANAGER_GLOBAL_RES_MGR_ENABLE_DISABLED;
#endif
}

#ifdef BUNDLE_FRAMEWORK_BUNDLE_RESOURCE
ErrCode BundleMgrHostImpl::GetBundleResourceArchiveInfoBySandBoxPath(
    const std::string &filePath, const uint32_t flags, BundleResourceInfo &bundleResourceInfo)
{
    APP_LOGD("start GetBundleResourceArchiveInfoBySandBoxPath");
    std::string bundleName;
    if (!ObtainCallingBundleName(bundleName)) {
        APP_LOGE("get calling bundleName failed");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (filePath.find(ServiceConstants::APP_INSTALL_SANDBOX_PATH) == 0 &&
        !BundlePermissionMgr::VerifyCallingPermissionForAll(
            Constants::PERMISSION_ACCESS_APP_INSTALL_DIR)) {
        APP_LOGE("verify ACCESS_APP_INSTALL_DIR failed");
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }
    std::string hapRealPath;
    if (!BundleUtil::RevertToRealPath(filePath, bundleName, hapRealPath)) {
        APP_LOGE("RevertToRealPath failed");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::string tempDirName = std::to_string(BundleUtil::GetCurrentTimeNs()) + "_" +
        std::to_string(++g_tempDirUniqueCounter);
    std::string tempHapPath = std::string(ServiceConstants::BUNDLE_MANAGER_SERVICE_PATH) +
        ServiceConstants::PATH_SEPARATOR + tempDirName;
    if (!BundleUtil::CreateDir(tempHapPath)) {
        APP_LOGE("create temp dir failed");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ScopeGuard tempHapPathGuard([tempHapPath] { BundleUtil::DeleteDir(tempHapPath); });
    std::string hapFileName = filePath.substr(filePath.find_last_of("/") + 1);
    if (InstalldClient::GetInstance()->CopyHapToTempPath(bundleName, hapRealPath,
        tempDirName, hapFileName) != ERR_OK) {
        APP_LOGE("copy hap file to temp path failed");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::string tempHapFile = tempHapPath + ServiceConstants::PATH_SEPARATOR + hapFileName;
    int32_t userId = BundleUtil::GetUserIdByCallingUid();
    return ParseAndExtractResourceInfo(tempHapFile, flags, userId, bundleResourceInfo);
}
#endif

#ifdef BUNDLE_FRAMEWORK_BUNDLE_RESOURCE
ErrCode BundleMgrHostImpl::ParseAppFileForArchiveInfo(
    const std::string &appFilePath, InnerBundleInfo &innerBundleInfo, std::string &realHapPath,
    std::string &outTempDir)
{
    APP_LOGD("start ParseAppFileForArchiveInfo");
    std::string realPath;
    ErrCode ret = BundleUtil::CheckAppFilePath(appFilePath, realPath, PackageCheckMode::ARCHIVE_QUERY);
    if (ret != ERR_OK) {
        APP_LOGE("app file path %{private}s invalid", appFilePath.c_str());
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }
    std::string tempDir;
    if (!PrepareAppTempDir("", tempDir)) {
        APP_LOGE("create temp dir failed for app file");
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }
    ScopeGuard dirGuard([&tempDir]() { BundleUtil::DeleteDir(tempDir); });
    std::vector<std::string> hapPaths;
    if (!DecompressAppFile(realPath, tempDir, hapPaths)) {
        APP_LOGE("decompress app file failed");
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }
    std::unordered_map<std::string, InnerBundleInfo> infos;
    ret = ParseAndFilterHaps(hapPaths, infos);
    if (ret != ERR_OK) {
        return ret;
    }
    for (auto &[path, info] : infos) {
        info.SetModuleHapPath(path);
    }
    FindEntryHapPath(infos, hapPaths, realHapPath);
    ret = MergeInnerBundleInfos(infos, innerBundleInfo);
    if (ret != ERR_OK) {
        return ret;
    }
    UpdateBaseAppInfoIfNoEntry(infos, innerBundleInfo);
    outTempDir = tempDir;
    dirGuard.Dismiss();
    return ERR_OK;
}

ErrCode BundleMgrHostImpl::ParseHapFileForArchiveInfo(
    const std::string &filePath, InnerBundleInfo &innerBundleInfo, std::string &realHapPath,
    std::string &outTempDir)
{
    APP_LOGD("start ParseHapFileForArchiveInfo, filePath : %{private}s", filePath.c_str());
    if (BundleUtil::CheckFileType(filePath, ServiceConstants::APP_FILE_SUFFIX)) {
        return ParseAppFileForArchiveInfo(filePath, innerBundleInfo, realHapPath, outTempDir);
    }
    std::string realPath;
    ErrCode ret = BundleUtil::CheckFilePath(filePath, realPath, PackageCheckMode::ARCHIVE_QUERY);
    if (ret != ERR_OK) {
        APP_LOGE("file path %{private}s invalid", filePath.c_str());
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }
    BundleParser bundleParser;
    bool isAbcCompressed = false;
    ret = bundleParser.Parse(realPath, innerBundleInfo, isAbcCompressed, true);
    if (ret != ERR_OK) {
        APP_LOGE("parse bundle info failed, error: %{public}d", ret);
        return ERR_BUNDLE_MANAGER_INVALID_HAP_PATH;
    }
    innerBundleInfo.SetModuleHapPath(realPath);
    realHapPath = realPath;
    return ERR_OK;
}

void BundleMgrHostImpl::PrepareResourceInfoForArchive(
    const InnerBundleInfo &innerBundleInfo, const std::string &realHapPath,
    const uint32_t flags, ResourceInfo &resourceInfo)
{
    ApplicationInfo appInfo = innerBundleInfo.GetBaseApplicationInfo();
    innerBundleInfo.AdaptMainLauncherResourceInfo(appInfo);
    resourceInfo.bundleName_ = innerBundleInfo.GetBundleName();
    resourceInfo.labelId_ = appInfo.labelResource.id;
    resourceInfo.iconId_ = appInfo.iconResource.id;
    resourceInfo.moduleName_ = appInfo.labelResource.moduleName;
    const auto &moduleInfos = innerBundleInfo.GetInnerModuleInfos();
    for (const auto &iter : moduleInfos) {
        if (iter.second.moduleName == resourceInfo.moduleName_) {
            resourceInfo.hapPath_ = iter.second.hapPath;
            break;
        }
    }
    if (resourceInfo.hapPath_.empty()) {
        resourceInfo.hapPath_ = realHapPath;
    }
    uint32_t resourceFlags = flags;
    bool hasAll = (resourceFlags & static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ALL)) != 0;
    bool hasLabel = (resourceFlags & static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_LABEL)) != 0;
    bool hasIcon = (resourceFlags & static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_ICON)) != 0;
    bool hasDrawable =
        (resourceFlags & static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_DRAWABLE_DESCRIPTOR)) != 0;
    if (!hasAll && !hasLabel && !hasIcon && !hasDrawable) {
        resourceFlags |= static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ALL);
        hasAll = true;
    }
    resourceInfo.labelNeedParse_ = hasLabel || hasAll;
    resourceInfo.iconNeedParse_ = hasIcon || hasAll || hasDrawable;
}

ErrCode BundleMgrHostImpl::ParseAndExtractResourceInfo(
    const std::string &filePath, const uint32_t flags,
    int32_t userId, BundleResourceInfo &bundleResourceInfo)
{
    InnerBundleInfo innerBundleInfo;
    std::string realHapPath;
    std::string tempDir;
    ErrCode ret = ParseHapFileForArchiveInfo(filePath, innerBundleInfo, realHapPath, tempDir);
    if (ret != ERR_OK) {
        return ret;
    }
    ScopeGuard tempDirGuard([&tempDir]() {
        if (!tempDir.empty()) {
            BundleUtil::DeleteDir(tempDir);
        }
    });
    ResourceInfo resourceInfo;
    PrepareResourceInfoForArchive(innerBundleInfo, realHapPath, flags, resourceInfo);
    bool hasAll = (flags & static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ALL)) != 0;
    bool hasLabel = (flags & static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_LABEL)) != 0;
    bool hasIcon = (flags & static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_ICON)) != 0;
    bool hasDrawable = (flags & static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_WITH_DRAWABLE_DESCRIPTOR)) != 0;
    bool hasOnlyMain = (flags & static_cast<uint32_t>(ResourceFlag::GET_RESOURCE_INFO_ONLY_WITH_MAIN_ABILITY)) != 0;
    if (!hasAll && !hasLabel && !hasIcon && !hasDrawable && !hasOnlyMain) {
        hasAll = true;
    }
    auto fillResult = [&]() {
        bundleResourceInfo.bundleName = resourceInfo.bundleName_;
        if (hasAll || hasLabel) { bundleResourceInfo.label = resourceInfo.label_; }
        if (hasAll || hasIcon) { bundleResourceInfo.icon = resourceInfo.icon_; }
        if (hasDrawable) {
            bundleResourceInfo.foreground = resourceInfo.foreground_;
            bundleResourceInfo.background = resourceInfo.background_;
        }
    };
    if (resourceInfo.labelId_ == 0 && resourceInfo.iconId_ == 0) {
        resourceInfo.label_ = innerBundleInfo.GetBundleName();
        fillResult();
        return ERR_OK;
    }
    BundleResourceParser parser;
    if (!parser.ParseResourceInfo(userId, resourceInfo)) {
        APP_LOGE("ParseResourceInfo fail, filePath : %{private}s, labelId : %{public}d, iconId : %{public}d",
            filePath.c_str(), resourceInfo.labelId_, resourceInfo.iconId_);
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (resourceInfo.label_.empty() && resourceInfo.labelNeedParse_) {
        resourceInfo.label_ = innerBundleInfo.GetBundleName();
    }
    fillResult();
    return ERR_OK;
}
#endif

}  // namespace AppExecFwk
}  // namespace OHOS
