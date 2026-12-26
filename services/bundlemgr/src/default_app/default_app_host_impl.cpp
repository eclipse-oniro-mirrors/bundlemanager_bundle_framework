/*
 * Copyright (c) 2022-2025 Huawei Device Co., Ltd.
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

#include "default_app_host_impl.h"

#include "app_log_tag_wrapper.h"
#include "bundle_file_util.h"
#include "bundle_mgr_service.h"
#include "bundle_permission_mgr.h"
#include "bundle_service_constants.h"
#include "event_report.h"
#include "hitrace_meter.h"
#include "ipc_skeleton.h"

namespace OHOS {
namespace AppExecFwk {
ErrCode DefaultAppHostImpl::IsDefaultApplication(const std::string& type, bool& isDefaultApp)
{
    int32_t userId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    return DefaultAppMgr::GetInstance().IsDefaultApplication(userId, type, isDefaultApp);
}

ErrCode DefaultAppHostImpl::GetDefaultApplication(int32_t userId, const std::string& type, BundleInfo& bundleInfo)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        LOG_E(BMS_TAG_DEFAULT, "GetDefaultApplication permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    return DefaultAppMgr::GetInstance().GetDefaultApplication(userId, type, bundleInfo);
}

ErrCode DefaultAppHostImpl::GetDefaultApplicationCandidates(int32_t userId, const std::string& type,
    int32_t abilityFlags, std::vector<AbilityInfo>& abilityInfos)
{
    ErrCode permRet = DefaultAppMgr::GetInstance().VerifyPermission(
        Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
    if (permRet != ERR_OK) {
        LOG_E(BMS_TAG_DEFAULT, "verify permission failed");
        return permRet;
    }
    if (!BundlePermissionMgr::VerifyAcrossUserPermission(userId)) {
        LOG_E(BMS_TAG_DEFAULT, "verify permission failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (!dataMgr->HasUserId(userId)) {
        LOG_E(BMS_TAG_DEFAULT, "userId not exist");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    return DefaultAppMgr::GetInstance().GetDefaultApplicationCandidates(userId, type, abilityFlags, abilityInfos);
}

ErrCode DefaultAppHostImpl::GetPresetDefaultApplications(const std::string& appType,
    std::map<std::string, BundleInfo>& bundleInfos)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    ErrCode permRet = DefaultAppMgr::GetInstance().VerifyPermission(
        Constants::PERMISSION_GET_DEFAULT_APPLICATION);
    if (permRet != ERR_OK) {
        LOG_E(BMS_TAG_DEFAULT, "verify permission failed");
        return permRet;
    }
    return DefaultAppMgr::GetInstance().GetPresetDefaultApplications(appType, bundleInfos);
}

ErrCode DefaultAppHostImpl::SetDefaultApplication(int32_t userId, const std::string& type, const Want& want)
{
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        LOG_E(BMS_TAG_DEFAULT, "SetDefaultApplication permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    return InnerSetDefaultApplication(userId, Constants::DEFAULT_APP_INDEX, type, want);
}

ErrCode DefaultAppHostImpl::SetDefaultApplicationForAppClone(const int32_t userId, const int32_t appIndex,
    const std::string& type, const Want& want)
{
    if (!BundlePermissionMgr::VerifyAcrossUserPermission(userId)) {
        LOG_E(BMS_TAG_DEFAULT, "verify permission failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (!dataMgr->HasUserId(userId)) {
        LOG_E(BMS_TAG_DEFAULT, "userId not exist");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    if (appIndex > BundleFileUtil::GetCloneMaxCount() || appIndex <= Constants::MAIN_APP_INDEX) {
        LOG_E(BMS_TAG_DEFAULT, "Invalid appIndex:%{public}d", appIndex);
        return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
    }
    std::string bundleName = want.GetElement().GetBundleName();
    if (!bundleName.empty()) {
        std::vector<int32_t> appIndexes = dataMgr->GetCloneAppIndexes(bundleName, userId);
        bool isAppIndexFound = std::find(appIndexes.cbegin(), appIndexes.cend(), appIndex) != appIndexes.cend();
        if (!isAppIndexFound) {
            LOG_E(BMS_TAG_DEFAULT, "Invalid appIndex:%{public}d", appIndex);
            return ERR_APPEXECFWK_APP_INDEX_OUT_OF_RANGE;
        }
    }
    return InnerSetDefaultApplication(userId, appIndex, type, want);
}

ErrCode DefaultAppHostImpl::InnerSetDefaultApplication(int32_t userId, const int32_t appIndex,
    const std::string& type, const Want& want)
{
    LOG_D(BMS_TAG_DEFAULT, "SetDefaultApplication userId:%{public}d type:%{public}s", userId, type.c_str());
    const ElementName& elementName = want.GetElement();
    const std::string& bundleName = elementName.GetBundleName();
    const std::string& moduleName = elementName.GetModuleName();
    const std::string& abilityName = elementName.GetAbilityName();
    LOG_D(BMS_TAG_DEFAULT, "ElementName bundleName:%{public}s moduleName:%{public}s abilityName:%{public}s",
        bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
    // case1 : ElementName is empty.
    bool isEmpty = bundleName.empty() && moduleName.empty() && abilityName.empty();
    if (isEmpty) {
        LOG_D(BMS_TAG_DEFAULT, "ElementName is empty");
        Element element;
        ErrCode result = DefaultAppMgr::GetInstance().SetDefaultApplication(userId, type, element);
        if (result == ERR_OK) {
            EventReport::SendDefaultAppEvent(DefaultAppActionType::SET, userId, appIndex, GetCallerName(),
                want.ToString(), type);
        }
        return result;
    }
    // case2 : ElementName is valid ability or valid extension.
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "DataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (!dataMgr->HasUserId(userId)) {
        LOG_E(BMS_TAG_DEFAULT, "userId not exist");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    Element element;
    bool ret = dataMgr->GetElement(userId, appIndex, elementName, element);
    if (!ret) {
        LOG_E(BMS_TAG_DEFAULT, "GetElement failed");
        return ERR_BUNDLE_MANAGER_ABILITY_AND_TYPE_MISMATCH;
    }
    ErrCode result = DefaultAppMgr::GetInstance().SetDefaultApplication(userId, type, element);
    if (result == ERR_OK) {
        EventReport::SendDefaultAppEvent(DefaultAppActionType::SET, userId, appIndex,
            GetCallerName(), want.ToString(), type);
    }
    return result;
}

ErrCode DefaultAppHostImpl::ResetDefaultApplication(int32_t userId, const std::string& type)
{
    if (!BundlePermissionMgr::VerifyExemptedCrossUserPermission(userId)) {
        LOG_E(BMS_TAG_DEFAULT, "ResetDefaultApplication permission denied, "
            "no cross-user permission, userId:%{public}d, uid:%{public}d, pid:%{public}d",
            userId, IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    ErrCode result = DefaultAppMgr::GetInstance().ResetDefaultApplication(userId, type);
    if (result == ERR_OK) {
        EventReport::SendDefaultAppEvent(DefaultAppActionType::RESET, userId,
            Constants::DEFAULT_APP_INDEX, GetCallerName(), Constants::EMPTY_STRING, type);
    }
    return result;
}

ErrCode DefaultAppHostImpl::SetDefaultApplicationForCustom(const int32_t userId, const std::string& type,
    const Want& want)
{
    LOG_NOFUNC_D(BMS_TAG_DEFAULT, "SetDefaultApplicationForCustom userId: %{public}d type: %{public}s",
        userId, type.c_str());
    if (!BundlePermissionMgr::VerifyCallingPermissionForAll(ServiceConstants::PERMISSION_MANAGE_EDM_POLICY)) {
        LOG_NOFUNC_E(BMS_TAG_DEFAULT, "uid: %{public}d pid: %{public}d has no manage edm policy permission",
            IPCSkeleton::GetCallingUid(), IPCSkeleton::GetCallingPid());
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    if (!BundlePermissionMgr::VerifyAcrossUserPermission(userId)) {
        LOG_NOFUNC_E(BMS_TAG_DEFAULT, "verify permission failed");
        return ERR_BUNDLE_MANAGER_PERMISSION_DENIED;
    }
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_NOFUNC_E(BMS_TAG_DEFAULT, "DataMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    if (userId < Constants::START_USERID || !dataMgr->HasUserId(userId)) {
        LOG_NOFUNC_E(BMS_TAG_DEFAULT, "invalid userId");
        return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
    }
    const ElementName& elementName = want.GetElement();
    const std::string& bundleName = elementName.GetBundleName();
    const std::string& moduleName = elementName.GetModuleName();
    const std::string& abilityName = elementName.GetAbilityName();
    LOG_NOFUNC_D(BMS_TAG_DEFAULT, "ElementName bundleName:%{public}s moduleName:%{public}s abilityName:%{public}s",
        bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
    if (bundleName.empty() || moduleName.empty() || abilityName.empty()) {
        LOG_NOFUNC_E(BMS_TAG_DEFAULT, "param is empty, elementName -n %{public}s -m %{public}s -a %{public}s",
            bundleName.c_str(), moduleName.c_str(), abilityName.c_str());
        return ERR_BUNDLE_MANAGER_INVALID_PARAMETER;
    }
    Element element;
    element.bundleName = bundleName;
    element.moduleName = moduleName;
    element.abilityName = abilityName;
    ErrCode result = DefaultAppMgr::GetInstance().SetDefaultApplicationForCustom(userId, type, element);
    if (result != ERR_OK) {
        LOG_E(BMS_TAG_DEFAULT, "SetDefaultApplicationForCustom errcode %{public}d", result);
        return result;
    }
    SetDefaultApplication(userId, type, want);
    return ERR_OK;
}

std::string DefaultAppHostImpl::GetCallerName()
{
    int32_t uid = IPCSkeleton::GetCallingUid();
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        APP_LOGE("DataMgr is nullptr");
        return std::to_string(uid);
    }
    std::string callerName;
    auto ret = dataMgr->GetNameForUid(uid, callerName);
    if (ret != ERR_OK) {
        callerName = std::to_string(uid);
    }
    return callerName;
}
}
}
