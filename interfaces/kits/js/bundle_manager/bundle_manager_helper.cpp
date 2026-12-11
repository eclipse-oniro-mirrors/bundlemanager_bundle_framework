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

#include "bundle_manager_helper.h"

#include "app_log_wrapper.h"
#include "bundle_mgr_client.h"
#include "bundle_mgr_interface.h"
#include "bundle_mgr_proxy.h"
#include "bundle_resource_interface.h"
#include "bundle_errors.h"
#include "business_error.h"
#include "common_func.h"
#include "ipc_skeleton.h"
#include "napi_constants.h"
#include "verify_manager_client.h"

namespace OHOS {
namespace AppExecFwk {

ErrCode BundleManagerHelper::InnerGetThemeRefreshTime(int32_t userId, std::string &refreshTime)
{
    refreshTime.clear();
    auto bundleMgr = CommonFunc::GetBundleMgr();
    if (bundleMgr == nullptr) {
        APP_LOGE("bundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    auto resourceMgr = bundleMgr->GetBundleResourceProxy();
    if (resourceMgr == nullptr) {
        APP_LOGE("resourceMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    int64_t timestamp = -1;
    ErrCode result = resourceMgr->GetThemeTimestamp(userId, timestamp);
    if (result != ERR_OK) {
        APP_LOGE("GetThemeTimestamp failed, errCode: %{public}d", result);
        return CommonFunc::ConvertErrCode(result);
    }
    if (timestamp >= 0) {
        refreshTime = std::to_string(timestamp);
    }
    return ERR_OK;
}

ErrCode BundleManagerHelper::InnerBatchQueryAbilityInfos(
    const std::vector<OHOS::AAFwk::Want>& wants, int32_t flags, int32_t userId, std::vector<AbilityInfo>& abilityInfos)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("iBundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->BatchQueryAbilityInfos(wants, flags, userId, abilityInfos);
    APP_LOGD("BatchQueryAbilityInfos ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetDynamicIcon(const std::string& bundleName, std::string& moduleName)
{
    auto extResourceManager = CommonFunc::GetExtendResourceManager();
    if (extResourceManager == nullptr) {
        APP_LOGE("extResourceManager is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = extResourceManager->GetDynamicIcon(bundleName, moduleName);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("GetDynamicIcon failed");
    }
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerIsAbilityEnabled(const AbilityInfo& abilityInfo, bool& isEnable, int32_t appIndex)
{
    auto bundleMgr = CommonFunc::GetBundleMgr();
    if (bundleMgr == nullptr) {
        APP_LOGE("CommonFunc::GetBundleMgr failed");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = ERR_OK;
    if (appIndex != 0) {
        ret = bundleMgr->IsCloneAbilityEnabled(abilityInfo, appIndex, isEnable);
    } else {
        ret = bundleMgr->IsAbilityEnabled(abilityInfo, isEnable);
    }
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerSetAbilityEnabled(const AbilityInfo& abilityInfo, bool& isEnable, int32_t appIndex)
{
    auto bundleMgr = CommonFunc::GetBundleMgr();
    if (bundleMgr == nullptr) {
        APP_LOGE("CommonFunc::GetBundleMgr failed");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = ERR_OK;
    if (appIndex != 0) {
        ret = bundleMgr->SetCloneAbilityEnabled(abilityInfo, appIndex, isEnable);
    } else {
        ret = bundleMgr->SetAbilityEnabled(abilityInfo, isEnable);
    }
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerSetApplicationEnabled(const std::string& bundleName, bool& isEnable, int32_t appIndex,
    bool killProcess)
{
    auto bundleMgr = CommonFunc::GetBundleMgr();
    if (bundleMgr == nullptr) {
        APP_LOGE("CommonFunc::GetBundleMgr failed");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = ERR_OK;
    if (appIndex == 0) {
        ret = bundleMgr->SetApplicationEnabled(bundleName, isEnable, Constants::UNSPECIFIED_USERID, killProcess);
    } else {
        ret = bundleMgr->SetCloneApplicationEnabled(bundleName, appIndex, isEnable,
            Constants::UNSPECIFIED_USERID, killProcess);
    }
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerEnableDynamicIcon(
    const std::string& bundleName, const std::string& moduleName, int32_t appIndex, int32_t userId, bool isDefault)
{
    auto extResourceManager = CommonFunc::GetExtendResourceManager();
    if (extResourceManager == nullptr) {
        APP_LOGE("extResourceManager is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = ERR_OK;
    if (isDefault) {
        ret = extResourceManager->EnableDynamicIcon(bundleName, moduleName);
    } else {
        ret = extResourceManager->EnableDynamicIcon(bundleName, moduleName, userId, appIndex);
    }
    if (ret != ERR_OK) {
        APP_LOGE("EnableDynamicIcon failed %{public}d", ret);
    }

    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetAppCloneIdentity(int32_t uid, std::string& bundleName, int32_t& appIndex)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("iBundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->GetNameAndIndexForUid(uid, bundleName, appIndex);
    APP_LOGD("GetNameAndIndexForUid ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetBundleArchiveInfo(std::string& hapFilePath, int32_t flags, BundleInfo& bundleInfo)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("iBundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->GetBundleArchiveInfoV9(hapFilePath, flags, bundleInfo);
    APP_LOGD("GetBundleArchiveInfoV9 ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::GetAbilityFromBundleInfo(const BundleInfo& bundleInfo, const std::string& abilityName,
    const std::string& moduleName, AbilityInfo& targetAbilityInfo)
{
    bool ifExists = false;
    for (const auto& hapModuleInfo : bundleInfo.hapModuleInfos) {
        for (const auto& abilityInfo : hapModuleInfo.abilityInfos) {
            if (abilityInfo.name == abilityName && abilityInfo.moduleName == moduleName) {
                if (!abilityInfo.enabled) {
                    APP_LOGI("ability disabled");
                    return ERR_BUNDLE_MANAGER_ABILITY_DISABLED;
                }
                ifExists = true;
                targetAbilityInfo = abilityInfo;
                break;
            }
        }
        if (ifExists) {
            break;
        }
    }
    if (!ifExists) {
        APP_LOGE("ability not exist");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    return ERR_OK;
}

ErrCode BundleManagerHelper::GetExtensionFromBundleInfo(const BundleInfo& bundleInfo, const std::string& abilityName,
    const std::string& moduleName, ExtensionAbilityInfo& targetExtensionInfo)
{
    bool ifExists = false;
    for (const auto& hapModuleInfo : bundleInfo.hapModuleInfos) {
        for (const auto& extensionInfo : hapModuleInfo.extensionInfos) {
            if (extensionInfo.name == abilityName && extensionInfo.moduleName == moduleName) {
                if (!extensionInfo.enabled) {
                    APP_LOGI("extension disabled");
                    return ERR_BUNDLE_MANAGER_ABILITY_DISABLED;
                }
                ifExists = true;
                targetExtensionInfo = extensionInfo;
                break;
            }
        }
        if (ifExists) {
            break;
        }
    }
    if (!ifExists) {
        APP_LOGE("ability not exist");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    return ERR_OK;
}

ErrCode BundleManagerHelper::InnerGetPermissionDef(const std::string& permissionName, PermissionDef& permissionDef)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("can not get iBundleMgr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->GetPermissionDef(permissionName, permissionDef);
    APP_LOGD("GetPermissionDef ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerCleanBundleCacheCallback(
    const std::string &bundleName, int32_t appIndex, const OHOS::sptr<CleanCacheCallback> cleanCacheCallback)
{
    if (cleanCacheCallback == nullptr) {
        APP_LOGE("callback nullptr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("can not get iBundleMgr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    int32_t userId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    ErrCode result = iBundleMgr->CleanBundleCacheFiles(bundleName, cleanCacheCallback, userId, appIndex);
    if (result != ERR_OK) {
        APP_LOGE("call error, bundleName is %{public}s, userId is %{public}d, appIndex is %{public}d",
            bundleName.c_str(), userId, appIndex);
    }
    return CommonFunc::ConvertErrCode(result);
}

ErrCode BundleManagerHelper::InnerCleanBundleCacheWithSizeCallback(const std::string &bundleName,
    int32_t appIndex, const OHOS::sptr<CleanCacheCallback> cleanCacheCallback, uint64_t &cleanedSize)
{
    if (cleanCacheCallback == nullptr) {
        APP_LOGE("callback nullptr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("can not get iBundleMgr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    int32_t userId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    ErrCode result = iBundleMgr->CleanBundleCacheFilesWithSize(bundleName, cleanCacheCallback, userId, appIndex);
    if (result != ERR_OK) {
        APP_LOGE("call error, bundleName is %{public}s, userId is %{public}d, appIndex is %{public}d",
            bundleName.c_str(), userId, appIndex);
        return CommonFunc::ConvertErrCode(result);
    }

    // wait for OnCleanCacheFinishedWithSize
    APP_LOGI("clean with size exec wait");
    if (!cleanCacheCallback->WaitForCompletion()) {
        APP_LOGE("clean with size exec timeout");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    cleanedSize = cleanCacheCallback->GetCleanSize();
    int32_t cleanResult = cleanCacheCallback->GetResult();
    if (cleanResult == ERR_BUNDLE_MANAGER_CLEAN_CACHE_TASK_CONFLICT) {
        return CommonFunc::ConvertErrCode(ERR_BUNDLE_MANAGER_CLEAN_CACHE_TASK_CONFLICT);
    }
    if (cleanResult != ERR_OK) {
        APP_LOGE("clean with size failed, cleanResult is %{public}d", cleanResult);
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    return ERR_OK;
}

ErrCode BundleManagerHelper::InnerCleanAllBundleCacheWithSizeCallback(
    const OHOS::sptr<ProcessCacheCallbackHost> processCacheCallback, uint64_t &cleanedSize)
{
    if (processCacheCallback == nullptr) {
        APP_LOGE("callback nullptr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("can not get iBundleMgr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode result = iBundleMgr->CleanAllBundleCacheWithSize(processCacheCallback);
    if (result != ERR_OK) {
        APP_LOGE("call CleanAllBundleCacheWithSize error");
        return CommonFunc::ConvertErrCode(result);
    }

    // wait for OnCleanAllBundleCacheFinishedWithSize, same as legacy CleanAllBundleCache (unbounded)
    APP_LOGI("CleanAllBundleCacheWithSize exec wait");
    int32_t cleanResult = processCacheCallback->GetCleanRet();
    APP_LOGI("CleanAllBundleCacheWithSize exec end, result is %{public}d", cleanResult);
    cleanedSize = processCacheCallback->GetCleanSize();
    if (cleanResult == ERR_BUNDLE_MANAGER_CLEAN_CACHE_TASK_CONFLICT) {
        return CommonFunc::ConvertErrCode(ERR_BUNDLE_MANAGER_CLEAN_CACHE_TASK_CONFLICT);
    }
    if (cleanResult != ERR_OK) {
        APP_LOGE("CleanAllBundleCacheWithSize failed, cleanResult is %{public}d", cleanResult);
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    return ERR_OK;
}

ErrCode BundleManagerHelper::InnerGetAppProvisionInfo(
    const std::string& bundleName, int32_t userId, AppProvisionInfo& appProvisionInfo)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("iBundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->GetAppProvisionInfo(bundleName, userId, appProvisionInfo);
    APP_LOGD("GetAppProvisionInfo ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetAllAppInstallExtendedInfo(
    std::vector<AppInstallExtendedInfo>& appInstallExtendedInfos)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("iBundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->GetAllAppInstallExtendedInfo(appInstallExtendedInfos);
    APP_LOGD("GetAllAppInstallExtendedInfo ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetAllAppProvisionInfo(const int32_t userId,
    std::vector<AppProvisionInfo>& appProvisionInfos)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("iBundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->GetAllAppProvisionInfo(userId, appProvisionInfos);
    APP_LOGD("GetAllAppProvisionInfo ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetAppProvisionInfoInDevice(
    const std::string& bundleName, int32_t userId, std::vector<AppProvisionInfo>& appProvisionInfos)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("iBundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->GetAppProvisionInfoInDevice(bundleName, userId, appProvisionInfos);
    APP_LOGD("GetAppProvisionInfoInDevice ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetAllAppProvisionInfoInDevice(const int32_t userId,
    std::vector<AppProvisionInfo>& appProvisionInfos)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("iBundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->GetAllAppProvisionInfoInDevice(userId, appProvisionInfos);
    APP_LOGD("GetAllAppProvisionInfoInDevice ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerSetAlternateIcon(const std::string& alternateIconName)
{
    auto extResourceManager = CommonFunc::GetExtendResourceManager();
    if (extResourceManager == nullptr) {
        APP_LOGE("extResourceManager is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = extResourceManager->SetAlternateIcon(alternateIconName);
    APP_LOGD("SetAlternateIcon ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetAllPreinstalledApplicationInfos(
    std::vector<PreinstalledApplicationInfo>& preinstalledApplicationInfos)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("IBundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->GetAllPreinstalledApplicationInfos(preinstalledApplicationInfos);
    APP_LOGD("GetAllPreinstalledApplicationInfos ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetAllNewPreinstalledApplicationInfos(
    std::vector<PreinstalledApplicationInfo>& preinstalledApplicationInfos)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("IBundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->GetAllNewPreinstalledApplicationInfos(preinstalledApplicationInfos);
    APP_LOGD("GetAllNewPreinstalledApplicationInfos ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetAllAppCloneBundleInfo(
    const std::string& bundleName, int32_t bundleFlags, int32_t userId, std::vector<BundleInfo>& bundleInfos)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("can not get iBundleMgr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = ERR_OK;
    bool queryAllDeviceMode = (static_cast<uint32_t>(bundleFlags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_OF_ALL_DEVICE_MODE)) != 0;
    if (queryAllDeviceMode) {
        // one-shot query for instances of both device modes (current first)
        ret = iBundleMgr->GetAllBundleInfoInstances(bundleName, bundleFlags, bundleInfos, userId);
        APP_LOGD("GetAllBundleInfoInstances ret=%{public}d", ret);
        if (ret != ERR_OK) {
            return CommonFunc::ConvertErrCode(ret);
        }
        if (bundleInfos.empty()) {
            // all instances disabled, keep the main-app tolerance semantics
            ret = ERR_BUNDLE_MANAGER_APPLICATION_DISABLED;
        }
    } else {
        BundleInfo bundleInfoMain;
        ret = iBundleMgr->GetCloneBundleInfo(bundleName, bundleFlags, 0, bundleInfoMain, userId);
        APP_LOGD("GetMainBundleInfo appIndex = 0, ret=%{public}d", ret);
        if (ret == ERR_OK) {
            bundleInfos.emplace_back(bundleInfoMain);
        }
        if (ret != ERR_OK && ret != ERR_BUNDLE_MANAGER_APPLICATION_DISABLED &&
            ret != ERR_BUNDLE_MANAGER_BUNDLE_DISABLED) {
            return CommonFunc::ConvertErrCode(ret);
        }
    }

    bool hasSandboxFlag = static_cast<uint32_t>(bundleFlags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_SANDBOX_CLONE);
    bool hasCommonFlag = static_cast<uint32_t>(bundleFlags) &
        static_cast<uint32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_COMMON_CLONE);
    bool queryClone = !hasSandboxFlag || hasCommonFlag;
    bool querySandbox = hasSandboxFlag;

    // handle clone apps
    if (queryClone) {
        std::vector<int32_t> appIndexes;
        ErrCode getCloneIndexesRet = iBundleMgr->GetCloneAppIndexes(bundleName, appIndexes, userId);
        if (getCloneIndexesRet != ERR_OK) {
            if (!querySandbox) {
                if (ret == ERR_OK) {
                    return SUCCESS;
                }
                return CommonFunc::ConvertErrCode(ret);
            }
        }
        for (int32_t appIndex : appIndexes) {
            BundleInfo bundleInfo;
            ret = iBundleMgr->GetCloneBundleInfo(bundleName, bundleFlags, appIndex, bundleInfo, userId);
            if (ret == ERR_OK) {
                bundleInfos.emplace_back(bundleInfo);
            }
        }
    }

    // handle CLI sandbox apps
    if (querySandbox) {
        std::vector<int32_t> sandboxIndexes;
        ErrCode getSandboxIndexesRet = iBundleMgr->GetCliSandboxAppIndexes(bundleName, sandboxIndexes, userId);
        if (getSandboxIndexesRet == ERR_OK) {
            for (int32_t appIndex : sandboxIndexes) {
                BundleInfo bundleInfo;
                ret = iBundleMgr->GetCloneBundleInfo(bundleName, bundleFlags, appIndex, bundleInfo, userId);
                if (ret == ERR_OK) {
                    bundleInfos.emplace_back(bundleInfo);
                }
            }
        }
    }

    if (bundleInfos.empty()) {
        return ERROR_BUNDLE_IS_DISABLED;
    }
    return SUCCESS;
}

ErrCode BundleManagerHelper::InnerGetAllBundleInfoInstances(
    const std::string& bundleName, int32_t bundleFlags, int32_t userId, std::vector<BundleInfo>& bundleInfos)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("can not get iBundleMgr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->GetAllBundleInfoInstances(bundleName, bundleFlags, bundleInfos, userId);
    if (ret != ERR_OK) {
        APP_LOGE("GetAllBundleInfoInstances failed due to %{public}d", ret);
        return CommonFunc::ConvertErrCode(ret);
    }
    return SUCCESS;
}

ErrCode BundleManagerHelper::InnerGetAppClonePreference(
    const std::string& bundleName, AppClonePreference& preference)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("can not get iBundleMgr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    int32_t userId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    ErrCode ret = iBundleMgr->GetAppClonePreference(bundleName, userId, preference);
    APP_LOGD("GetAppClonePreference ErrCode: %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerSetAppClonePreference(
    const std::string& bundleName, const AppClonePreference& preference)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("can not get iBundleMgr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    int32_t userId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    ErrCode ret = iBundleMgr->SetAppClonePreference(bundleName, userId, preference);
    APP_LOGD("SetAppClonePreference ErrCode: %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetAllSharedBundleInfo(std::vector<SharedBundleInfo>& sharedBundles)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("iBundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->GetAllSharedBundleInfo(sharedBundles);
    APP_LOGD("GetAllSharedBundleInfo ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetSharedBundleInfo(
    const std::string& bundleName, const std::string& moduleName, std::vector<SharedBundleInfo>& sharedBundles)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("iBundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->GetSharedBundleInfo(bundleName, moduleName, sharedBundles);
    APP_LOGD("GetSharedBundleInfo ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetExtResource(const std::string& bundleName, std::vector<std::string>& moduleNames)
{
    auto extResourceManager = CommonFunc::GetExtendResourceManager();
    if (extResourceManager == nullptr) {
        APP_LOGE("extResourceManager is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }

    ErrCode ret = extResourceManager->GetExtResource(bundleName, moduleNames);
    if (ret != ERR_OK) {
        APP_LOGE("GetExtResource failed");
    }
    APP_LOGD("GetExtResource ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerDisableDynamicIcon(
    const std::string& bundleName, int32_t appIndex, int32_t userId, bool isDefault)
{
    auto extResourceManager = CommonFunc::GetExtendResourceManager();
    if (extResourceManager == nullptr) {
        APP_LOGE("extResourceManager is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }

    ErrCode ret = ERR_OK;
    if (isDefault) {
        ret = extResourceManager->DisableDynamicIcon(bundleName);
    } else {
        ret = extResourceManager->DisableDynamicIcon(bundleName, userId, appIndex);
    }
    if (ret != ERR_OK) {
        APP_LOGE("DisableDynamicIcon failed %{public}d", ret);
    }

    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetDynamicIconInfo(
    const std::string& bundleName, std::vector<DynamicIconInfo>& dynamicIconInfos)
{
    auto extResourceManager = CommonFunc::GetExtendResourceManager();
    if (extResourceManager == nullptr) {
        APP_LOGE("extResourceManager is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = extResourceManager->GetDynamicIconInfo(bundleName, dynamicIconInfos);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("-n %{public}s GetDynamicIcon failed %{public}d", bundleName.c_str(), ret);
    }

    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetAllDynamicIconInfo(
    const int32_t userId, std::vector<DynamicIconInfo>& dynamicIconInfos)
{
    auto extResourceManager = CommonFunc::GetExtendResourceManager();
    if (extResourceManager == nullptr) {
        APP_LOGE("extResourceManager is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = extResourceManager->GetAllDynamicIconInfo(userId, dynamicIconInfos);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("GetDynamicIcon failed %{public}d", ret);
    }

    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerVerify(const std::vector<std::string>& abcPaths, bool flag)
{
    ErrCode ret = VerifyManagerClient::GetInstance().Verify(abcPaths);
    if (ret == ERR_OK && flag) {
        VerifyManagerClient::GetInstance().RemoveFiles(abcPaths);
    }
    if (ret != ERR_OK) {
        APP_LOGE("VerifyAbc %{public}d", ret);
    }
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerDeleteAbc(const std::string& path)
{
    ErrCode ret = VerifyManagerClient::GetInstance().DeleteAbc(path);
    if (ret == ERR_APPEXECFWK_NULL_PTR) {
        APP_LOGE("VerifyAbc failed due to iBundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    if (ret != ERR_OK) {
        APP_LOGE("DeleteAbc %{public}d", ret);
    }
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetRecoverableApplicationInfo(
    std::vector<RecoverableApplicationInfo>& recoverableApplications)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("iBundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->GetRecoverableApplicationInfo(recoverableApplications);
    APP_LOGD("GetRecoverableApplicationInfo ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerGetAllPluginInfo(
    std::string& hostBundleName, int32_t userId, std::vector<PluginBundleInfo>& pluginBundleInfos)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("iBundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->GetAllPluginInfo(hostBundleName, userId, pluginBundleInfos);
    APP_LOGD("GetAllPluginInfo ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerSetAbilityFileTypesForSelf(
    const std::string& moduleName, const std::string& abilityName, const std::vector<std::string>& fileTypes)
{
    auto bundleMgrProxy = CommonFunc::GetBundleMgr();
    if (bundleMgrProxy == nullptr) {
        APP_LOGE("bundleMgrProxy null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode proxyRet = bundleMgrProxy->SetAbilityFileTypesForSelf(moduleName, abilityName, fileTypes);
    APP_LOGI("SetAbilityFileTypesForSelf proxyRet:%{public}d", proxyRet);
    return CommonFunc::ConvertErrCode(proxyRet);
}

ErrCode BundleManagerHelper::InnerGetAbilityInfos(
    const std::string& uri, uint32_t flags, std::vector<AbilityInfo>& abilityInfos)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("iBundleMgr is null");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode ret = iBundleMgr->GetAbilityInfos(uri, flags, abilityInfos);
    APP_LOGD("GetAbilityInfos ErrCode : %{public}d", ret);
    return CommonFunc::ConvertErrCode(ret);
}

ErrCode BundleManagerHelper::InnerCleanBundleCacheForSelfCallback(
    const OHOS::sptr<CleanCacheCallback> cleanCacheCallback)
{
    if (cleanCacheCallback == nullptr) {
        APP_LOGE("callback nullptr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("can not get iBundleMgr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode result = iBundleMgr->CleanBundleCacheFilesForSelf(cleanCacheCallback);
    if (result != ERR_OK) {
        APP_LOGE("CleanBundleCacheFilesForSelf ErrCode: %{public}d", result);
    }
    return CommonFunc::ConvertErrCode(result);
}

ErrCode BundleManagerHelper::InnerGetPluginBundlePathForSelf(
    const std::string &pluginBundleName, std::string &codePath)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("can not get iBundleMgr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    ErrCode result = iBundleMgr->GetPluginBundlePathForSelf(pluginBundleName, codePath);
    if (result != ERR_OK) {
        APP_LOGE("GetPluginBundlePathForSelf ErrCode: %{public}d", result);
    }
    return CommonFunc::ConvertErrCode(result);
}

ErrCode BundleManagerHelper::InnerGetBundleInstallStatus(
    const std::string &bundleName, BundleInstallStatus &bundleInstallStatus)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("can not get iBundleMgr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    int32_t userId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    ErrCode result = iBundleMgr->GetBundleInstallStatus(bundleName, userId, bundleInstallStatus);
    if (result != ERR_OK) {
        APP_LOGE("GetBundleInstallStatus ErrCode: %{public}d", result);
    }
    return CommonFunc::ConvertErrCode(result);
}

ErrCode BundleManagerHelper::InnerFilterBundleListByDeviceModeDistributionPolicies(
    const std::vector<int32_t> &policies)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("can not get iBundleMgr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }
    std::set<DeviceModeDistributionPolicy> policySet;
    for (int32_t value : policies) {
        policySet.insert(static_cast<DeviceModeDistributionPolicy>(value));
    }
    ErrCode result = iBundleMgr->FilterBundleListByDeviceModeDistributionPolicies(policySet);
    if (result != ERR_OK) {
        APP_LOGE("FilterBundleListByDeviceModeDistributionPolicies ErrCode: %{public}d", result);
    }
    return CommonFunc::ConvertErrCode(result);
}
} // AppExecFwk
} // OHOS