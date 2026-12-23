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

#include <chrono>
#include <cstring>
#include <iostream>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#include "ani_bundle_manager.h"
#include "ani_common_want.h"
#include <ani_signature_builder.h>
#include "app_install_extended_info.h"
#include "app_log_wrapper.h"
#include "bundle_constants.h"
#include "bundle_errors.h"
#include "bundle_file_util.h"
#include "bundle_manager_helper.h"
#include "bundle_mgr_client.h"
#include "bundle_mgr_interface.h"
#include "bundle_mgr_proxy.h"
#include "business_error_ani.h"
#include "clean_cache_callback.h"
#include "common_fun_ani.h"
#include "common_func.h"
#include "enum_util.h"
#include "histogram_util.h"
#include "ipc_skeleton.h"
#include "napi_constants.h"
#include "process_cache_callback_host.h"
#include "array_wrapper.h"
#include "int_wrapper.h"
#include "long_wrapper.h"
#include "want_params_wrapper.h"
#include "string_wrapper.h"
namespace OHOS {
namespace AppExecFwk {

static ani_string GetThemeRefreshTimeNative(ani_env *env)
{
    APP_LOGD("ani GetThemeRefreshTimeNative called");
    std::string refreshTime;
    int32_t userId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    ErrCode result = BundleManagerHelper::InnerGetThemeRefreshTime(userId, refreshTime);
    if (result != ERR_OK) {
        APP_LOGE("InnerGetThemeRefreshTime failed, errCode: %{public}d", result);
        BusinessErrorAni::ThrowCommonError(env, result, GET_THEME_REFRESH_TIME, GET_THEME_REFRESH_TIME_PERMISSION);
        return nullptr;
    }
    ani_string value = nullptr;
    if (!CommonFunAni::StringToAniStr(env, refreshTime, value)) {
        APP_LOGE("StringToAniStr failed, errCode: %{public}d", ERROR_BUNDLE_SERVICE_EXCEPTION);
        BusinessErrorAni::ThrowCommonError(env, ERROR_BUNDLE_SERVICE_EXCEPTION,
            GET_THEME_REFRESH_TIME, GET_THEME_REFRESH_TIME_PERMISSION);
        return nullptr;
    }
    return value;
}

namespace {
static ani_vm* g_vm;
static std::mutex g_aniClearCacheListenerMutex;
static std::shared_ptr<ANIClearCacheListener> g_aniClearCacheListener;
static std::shared_mutex g_aniCacheMutex;
static std::unordered_map<ANIQuery, ani_ref, ANIQueryHash> g_aniCache;
static std::string g_aniOwnBundleName;
static std::mutex g_aniOwnBundleNameMutex;
constexpr int32_t EMPTY_VALUE = -500;
constexpr const char* EMPTY_STRING = "ani empty string";
constexpr const char* HISTOGRAM_GET_BUNDLE_INFO_FOR_SELF_SYNC = "AbilityKit.bundleManager.getBundleInfoForSelfSync";
constexpr const char* HISTOGRAM_GET_BUNDLE_INFO_FOR_SELF = "AbilityKit.bundleManager.getBundleInfoForSelf";
} // namespace

static void CheckToCache(
    ani_env* env, const int32_t uid, const int32_t callingUid, const ANIQuery& query, ani_object aniObject)
{
    RETURN_IF_NULL(aniObject);
    if (uid != callingUid) {
        return;
    }

    ani_ref info = nullptr;
    ani_status status = env->GlobalReference_Create(aniObject, &info);
    if (status == ANI_OK) {
        std::unique_lock<std::shared_mutex> lock(g_aniCacheMutex);
        g_aniCache[query] = info;
    }
}

template <typename T>
static void CheckInfoCache(ani_env* env, const ANIQuery& query,
    const OHOS::AAFwk::Want& want, std::vector<T> infos, ani_object aniObject)
{
    RETURN_IF_NULL(aniObject);
    ElementName element = want.GetElement();
    if (element.GetBundleName().empty() || element.GetAbilityName().empty()) {
        return;
    }

    if (infos.size() != EXPLICIT_QUERY_RESULT_LEN || infos[0].uid != IPCSkeleton::GetCallingUid()) {
        return;
    }

    ani_ref cacheInfo = nullptr;
    ani_status status = env->GlobalReference_Create(aniObject, &cacheInfo);
    if (status == ANI_OK) {
        std::unique_lock<std::shared_mutex> lock(g_aniCacheMutex);
        g_aniCache[query] = cacheInfo;
    }
}

static void CheckBatchAbilityInfoCache(ani_env* env, const ANIQuery &query,
    const std::vector<OHOS::AAFwk::Want> &wants, std::vector<AbilityInfo> abilityInfos, ani_object aniObject)
{
    RETURN_IF_NULL(aniObject);
    for (size_t i = 0; i < wants.size(); i++) {
        ElementName element = wants[i].GetElement();
        if (element.GetBundleName().empty() || element.GetAbilityName().empty()) {
            return;
        }
    }

    uint32_t explicitQueryResultLen = 1;
    if (abilityInfos.size() != explicitQueryResultLen ||
        (abilityInfos.size() > 0 && abilityInfos[0].uid != IPCSkeleton::GetCallingUid())) {
        return;
    }

    ani_ref cacheInfo = nullptr;
    ani_status status = env->GlobalReference_Create(aniObject, &cacheInfo);
    if (status == ANI_OK) {
        std::unique_lock<std::shared_mutex> lock(g_aniCacheMutex);
        g_aniCache[query] = cacheInfo;
    }
}

static bool ParseAniWant(ani_env* env, ani_object aniWant, OHOS::AAFwk::Want& want)
{
    RETURN_FALSE_IF_NULL(aniWant);
    ani_string string = nullptr;
    std::string bundleName;
    std::string abilityName;
    std::string moduleName;

    if (CommonFunAni::CallGetterOptional(env, aniWant, BUNDLE_NAME, &string)) {
        bundleName = CommonFunAni::AniStrToString(env, string);
    }
    if (CommonFunAni::CallGetterOptional(env, aniWant, Constants::ABILITY_NAME, &string)) {
        abilityName = CommonFunAni::AniStrToString(env, string);
    }
    if (CommonFunAni::CallGetterOptional(env, aniWant, MODULE_NAME, &string)) {
        moduleName = CommonFunAni::AniStrToString(env, string);
    }
    if (!bundleName.empty() && !abilityName.empty()) {
        ElementName elementName("", bundleName, abilityName, moduleName);
        want.SetElement(elementName);
        return true;
    }
    if (!UnwrapWant(env, aniWant, want)) {
        APP_LOGW("parse want failed");
        return false;
    }
    bool isExplicit = !want.GetBundle().empty() && !want.GetElement().GetAbilityName().empty();
    if (!isExplicit && want.GetAction().empty() && want.GetEntities().empty() &&
        want.GetUriString().empty() && want.GetType().empty() && want.GetStringParam(LINK_FEATURE).empty()) {
        APP_LOGW("implicit params all empty");
        return false;
    }
    return true;
}

static bool ParseAniWantList(ani_env* env, ani_object aniWants, std::vector<OHOS::AAFwk::Want> &wants)
{
    RETURN_FALSE_IF_NULL(aniWants);
    return CommonFunAni::AniArrayForeach(env, aniWants, [env, &wants](ani_object aniWantItem) {
        OHOS::AAFwk::Want want;
        bool result = UnwrapWant(env, aniWantItem, want);
        if (!result) {
            wants.clear();
            return false;
        }
        bool isExplicit = !want.GetBundle().empty() && !want.GetElement().GetAbilityName().empty();
        if (!isExplicit && want.GetAction().empty() && want.GetEntities().empty() &&
            want.GetUriString().empty() && want.GetType().empty() && want.GetStringParam(LINK_FEATURE).empty()) {
            APP_LOGW("implicit params all empty of want");
            return true;
        }
        wants.emplace_back(want);

        return true;
    });
}

static ani_object GetBundleInfoForSelfNative(ani_env* env, ani_int aniBundleFlags, ani_boolean aniIsSync)
{
    APP_LOGD("ani GetBundleInfoForSelf called");
    auto startTime = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    const auto uid = IPCSkeleton::GetCallingUid();
    std::string bundleName = std::to_string(uid);
    int32_t userId = uid / Constants::BASE_USER_RANGE;
    const ANIQuery query(bundleName, GET_BUNDLE_INFO, aniBundleFlags, userId);
    if (!CommonFunc::CheckBundleFlagWithPermission(aniBundleFlags)) {
        std::shared_lock<std::shared_mutex> lock(g_aniCacheMutex);
        auto item = g_aniCache.find(query);
        if (item != g_aniCache.end()) {
            return reinterpret_cast<ani_object>(item->second);
        }
    }

    BundleInfo bundleInfo;
    ErrCode ret = iBundleMgr->GetBundleInfoForSelf(aniBundleFlags, bundleInfo);
    if (ret != ERR_OK) {
        APP_LOGE("GetBundleInfoForSelf failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            isSync ? GET_BUNDLE_INFO_FOR_SELF_SYNC : GET_BUNDLE_INFO,
            isSync ? BUNDLE_PERMISSIONS : Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }

    ani_object objectBundleInfo = CommonFunAni::ConvertBundleInfo(env, bundleInfo, aniBundleFlags);
    if (!CommonFunc::CheckBundleFlagWithPermission(aniBundleFlags)) {
        CheckToCache(env, bundleInfo.uid, uid, query, objectBundleInfo);
    }

    auto endTime = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    HistogramUtil::ReportHistogramTimes(
        isSync ? HISTOGRAM_GET_BUNDLE_INFO_FOR_SELF_SYNC : HISTOGRAM_GET_BUNDLE_INFO_FOR_SELF,
        static_cast<int32_t>(endTime - startTime));
    return objectBundleInfo;
}

static ani_object GetBundleInfoNative(ani_env* env,
    ani_string aniBundleName, ani_int aniBundleFlags, ani_int aniUserId, ani_boolean aniIsSync)
{
    APP_LOGD("ani GetBundleInfo called");
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = callingUid / Constants::BASE_USER_RANGE;
    }
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName %{public}s invalid", bundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    if (isSync && bundleName.size() == 0) {
        BusinessErrorAni::ThrowCommonError(
            env, ERROR_BUNDLE_NOT_EXIST, GET_BUNDLE_INFO_SYNC, BUNDLE_PERMISSIONS);
        return nullptr;
    }

    ANIQuery query(bundleName, GET_BUNDLE_INFO, aniBundleFlags, aniUserId);
    if (!CommonFunc::CheckBundleFlagWithPermission(aniBundleFlags)) {
        std::shared_lock<std::shared_mutex> lock(g_aniCacheMutex);
        auto item = g_aniCache.find(query);
        if (item != g_aniCache.end()) {
            APP_LOGD("Get bundle info from global cache.");
            return reinterpret_cast<ani_object>(item->second);
        }
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Get bundle mgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    BundleInfo bundleInfo;
    ErrCode ret = iBundleMgr->GetBundleInfoV9(bundleName, aniBundleFlags, bundleInfo, aniUserId);
    if (ret != ERR_OK) {
        APP_LOGE("GetBundleInfoV9 failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            isSync ? GET_BUNDLE_INFO_SYNC : GET_BUNDLE_INFO,
            isSync ? BUNDLE_PERMISSIONS : Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }

    ani_object objectBundleInfo = CommonFunAni::ConvertBundleInfo(env, bundleInfo, aniBundleFlags);
    if (!CommonFunc::CheckBundleFlagWithPermission(aniBundleFlags)) {
        CheckToCache(env, bundleInfo.uid, callingUid, query, objectBundleInfo);
    }

    return objectBundleInfo;
}

static ani_object GetApplicationInfoNative(ani_env* env,
    ani_string aniBundleName, ani_int aniApplicationFlags, ani_int aniUserId, ani_boolean aniIsSync)
{
    APP_LOGD("ani GetApplicationInfo called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName %{public}s invalid", bundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = callingUid / Constants::BASE_USER_RANGE;
    }

    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    if (isSync && bundleName.size() == 0) {
        BusinessErrorAni::ThrowCommonError(
            env, ERROR_BUNDLE_NOT_EXIST, GET_APPLICATION_INFO_SYNC,
            BUNDLE_PERMISSIONS_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }

    const ANIQuery query(bundleName, GET_APPLICATION_INFO, aniApplicationFlags, aniUserId);
    {
        std::shared_lock<std::shared_mutex> lock(g_aniCacheMutex);
        auto item = g_aniCache.find(query);
        if (item != g_aniCache.end()) {
            return reinterpret_cast<ani_object>(item->second);
        }
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("nullptr iBundleMgr");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    ApplicationInfo appInfo;
    ErrCode ret = iBundleMgr->GetApplicationInfoV9(bundleName, aniApplicationFlags, aniUserId, appInfo);
    if (ret != ERR_OK) {
        APP_LOGE("GetApplicationInfoV9 failed ret: %{public}d,userId: %{public}d", ret, aniUserId);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            isSync ? GET_APPLICATION_INFO_SYNC : GET_APPLICATION_INFO,
            isSync ? BUNDLE_PERMISSIONS_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS :
            Constants::PERMISSION_GET_BUNDLE_INFO_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }

    ani_object objectApplicationInfo = CommonFunAni::ConvertApplicationInfo(env, appInfo);
    CheckToCache(env, appInfo.uid, callingUid, query, objectApplicationInfo);

    return objectApplicationInfo;
}

static ani_object GetAllBundleInfoNative(ani_env* env, ani_int aniBundleFlags, ani_int aniUserId)
{
    APP_LOGD("ani GetAllBundleInfo called");
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Get bundle mgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    std::vector<BundleInfo> bundleInfos;
    ErrCode ret = iBundleMgr->GetBundleInfosV9(aniBundleFlags, bundleInfos, aniUserId);
    if (ret != ERR_OK) {
        APP_LOGE("GetBundleInfosV9 failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), GET_BUNDLE_INFOS,
            Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }
    APP_LOGD("GetBundleInfosV9 ret: %{public}d, bundleInfos size: %{public}zu", ret, bundleInfos.size());

    return CommonFunAni::ConvertAniArray(env, bundleInfos, CommonFunAni::ConvertBundleInfo, aniBundleFlags);
}

static ani_object GetInstalledBundleListNative(ani_env* env, ani_int aniBundleFlags)
{
    APP_LOGD("ani GetInstalledBundleList called");
    ani_int aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Get bundle mgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    std::vector<BundleInfo> bundleInfos;
    ErrCode ret = iBundleMgr->GetInstalledBundleList(aniBundleFlags, aniUserId, bundleInfos);
    if (ret != ERR_OK) {
        APP_LOGE("GetInstalledBundleList failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), GET_INSTALLED_BUNDLE_LIST,
            Constants::PERMISSION_ENTERPRISE_GET_INSTALLED_BUNDLE_LIST);
        return nullptr;
    }
    APP_LOGD("GetInstalledBundleList ret: %{public}d, bundleInfos size: %{public}zu", ret, bundleInfos.size());

    return CommonFunAni::ConvertAniArray(env, bundleInfos, CommonFunAni::ConvertBundleInfo, aniBundleFlags);
}

static ani_object GetAllApplicationInfoNative(ani_env* env, ani_int aniApplicationFlags, ani_int aniUserId)
{
    APP_LOGD("ani GetAllApplicationInfo called");
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("nullptr iBundleMgr");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    std::vector<ApplicationInfo> appInfos;
    ErrCode ret = iBundleMgr->GetApplicationInfosV9(aniApplicationFlags, aniUserId, appInfos);
    if (ret != ERR_OK) {
        APP_LOGE("GetApplicationInfosV9 failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), GET_APPLICATION_INFOS,
            Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }
    APP_LOGD("applicationInfos size: %{public}zu", appInfos.size());

    return CommonFunAni::ConvertAniArray(env, appInfos, CommonFunAni::ConvertApplicationInfo);
}

static ani_boolean IsApplicationEnabledNative(ani_env* env,
    ani_string aniBundleName, ani_int aniAppIndex, ani_boolean aniIsSync)
{
    APP_LOGD("ani IsApplicationEnabled called");
    bool isEnable = false;
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName %{public}s invalid", bundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return isEnable;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return isEnable;
    }
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_BUNDLENAME_EMPTY_ERROR);
        return isEnable;
    }
    ErrCode ret = ERR_OK;
    if (aniAppIndex != 0) {
        ret = iBundleMgr->IsCloneApplicationEnabled(bundleName, aniAppIndex, isEnable);
    } else {
        ret = iBundleMgr->IsApplicationEnabled(bundleName, isEnable);
    }
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    if (ret != ERR_OK) {
        APP_LOGE("IsCloneApplicationEnabled failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(
            env, CommonFunc::ConvertErrCode(ret), isSync ? IS_APPLICATION_ENABLED_SYNC : "", "");
    }
    return isEnable;
}

static ani_object QueryAbilityInfoSyncNative(ani_env* env,
    ani_object aniWant, ani_int aniAbilityFlags, ani_int aniUserId, ani_boolean aniIsSync)
{
    APP_LOGD("ani QueryAbilityInfoSync called");
    OHOS::AAFwk::Want want;
    if (!ParseAniWant(env, aniWant, want)) {
        APP_LOGE("ParseAniWant failed");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, INVALID_WANT_ERROR);
        return nullptr;
    }
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }
    const ANIQuery query(want.ToString(), QUERY_ABILITY_INFOS_SYNC, aniAbilityFlags, aniUserId);
    {
        std::shared_lock<std::shared_mutex> lock(g_aniCacheMutex);
        auto item = g_aniCache.find(query);
        if (item != g_aniCache.end()) {
            return reinterpret_cast<ani_object>(item->second);
        }
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    std::vector<AbilityInfo> abilityInfos;
    ErrCode ret = iBundleMgr->QueryAbilityInfosV9(want, aniAbilityFlags, aniUserId, abilityInfos);
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    if (ret != ERR_OK) {
        APP_LOGE("QueryAbilityInfosV9 failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            isSync ? QUERY_ABILITY_INFOS_SYNC : QUERY_ABILITY_INFOS, BUNDLE_PERMISSIONS);
        return nullptr;
    }
    ani_object aniAbilityInfos =
        CommonFunAni::ConvertAniArray(env, abilityInfos, CommonFunAni::ConvertAbilityInfo);
    CheckInfoCache(env, query, want, abilityInfos, aniAbilityInfos);
    return aniAbilityInfos;
}

static ani_object GetAppClonePreferenceNative(ani_env* env, ani_string aniBundleName)
{
    APP_LOGD("ani GetAppClonePreference called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE_NOFUNC("parse bundleName failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    if (bundleName.empty()) {
        APP_LOGE_NOFUNC("bundleName is empty");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_BUNDLENAME_EMPTY_ERROR);
        return nullptr;
    }
    AppClonePreference preference;
    ErrCode ret = BundleManagerHelper::InnerGetAppClonePreference(bundleName, preference);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("InnerGetAppClonePreference failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, GET_APP_CLONE_PREFERENCE,
            Constants::PERMISSION_MANAGE_CLONE_BUNDLE_PREFERENCES);
        return nullptr;
    }
    ani_object result = CommonFunAni::ConvertAppClonePreference(env, preference);
    if (result == nullptr) {
        APP_LOGE_NOFUNC("ConvertAppClonePreference failed after successful get for %{public}s", bundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, GET_APP_CLONE_PREFERENCE,
            Constants::PERMISSION_MANAGE_CLONE_BUNDLE_PREFERENCES);
        return nullptr;
    }
    return result;
}

static ani_boolean SetAppClonePreferenceNative(ani_env* env, ani_string aniBundleName, ani_object aniPreference)
{
    APP_LOGD("ani SetAppClonePreference called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE_NOFUNC("parse bundleName failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return ANI_FALSE;
    }
    if (bundleName.empty()) {
        APP_LOGE_NOFUNC("bundleName is empty");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_BUNDLENAME_EMPTY_ERROR);
        return ANI_FALSE;
    }
    AppClonePreference preference;
    if (!CommonFunAni::ParseAppClonePreference(env, aniPreference, preference)) {
        APP_LOGE_NOFUNC("parse preference failed");
        return ANI_FALSE;
    }
    int32_t modeValue = static_cast<int32_t>(preference.mode);
    if (modeValue < static_cast<int32_t>(AppClonePreferenceMode::ALWAYS_ASK) ||
        modeValue > static_cast<int32_t>(AppClonePreferenceMode::CLONE_APP)) {
        APP_LOGE_NOFUNC("SetAppClonePreference preference mode out of range: %{public}d", modeValue);
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_APP_CLONE_PREFERENCE_MODE_INVALID_ERROR);
        return ANI_FALSE;
    }
    ErrCode ret = BundleManagerHelper::InnerSetAppClonePreference(bundleName, preference);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("InnerSetAppClonePreference failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, SET_APP_CLONE_PREFERENCE,
            Constants::PERMISSION_MANAGE_CLONE_BUNDLE_PREFERENCES);
        return ANI_FALSE;
    }
    return ANI_TRUE;
}

static ani_object GetAppCloneIdentityNative(ani_env* env, ani_int aniUid)
{
    APP_LOGD("ani GetAppCloneIdentity called");
    bool queryOwn = (aniUid == IPCSkeleton::GetCallingUid());
    std::string bundleName;
    int32_t appIndex = 0;
    if (queryOwn) {
        std::lock_guard<std::mutex> lock(g_aniOwnBundleNameMutex);
        if (!g_aniOwnBundleName.empty()) {
            APP_LOGD("ani query own bundleName and appIndex, has cache, no need to query from host");
            CommonFunc::GetBundleNameAndIndexByName(g_aniOwnBundleName, bundleName, appIndex);
            return CommonFunAni::ConvertAppCloneIdentity(env, bundleName, appIndex);
        }
    }

    ErrCode ret = BundleManagerHelper::InnerGetAppCloneIdentity(aniUid, bundleName, appIndex);
    if (ret != ERR_OK) {
        APP_LOGE("GetNameAndIndexForUid failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, GET_APP_CLONE_IDENTITY, APP_CLONE_IDENTITY_PERMISSIONS);
        return nullptr;
    }
    
    std::lock_guard<std::mutex> lock(g_aniOwnBundleNameMutex);
    if (queryOwn && g_aniOwnBundleName.empty()) {
        g_aniOwnBundleName = bundleName;
        if (appIndex > 0) {
            g_aniOwnBundleName = CommonFunc::GetCloneBundleIdKey(bundleName, appIndex);
        }
        APP_LOGD("ani put own bundleName = %{public}s to cache", g_aniOwnBundleName.c_str());
    }
    return CommonFunAni::ConvertAppCloneIdentity(env, bundleName, appIndex);
}

static ani_string GetAbilityLabelNative(ani_env* env,
    ani_string aniBundleName, ani_string aniModuleName, ani_string aniAbilityName, ani_boolean aniIsSync)
{
#ifdef GLOBAL_RESMGR_ENABLE
    APP_LOGD("ani GetAbilityLabel called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName %{public}s invalid", bundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    std::string moduleName;
    if (!CommonFunAni::ParseString(env, aniModuleName, moduleName)) {
        APP_LOGE("moduleName %{public}s invalid", moduleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, MODULE_NAME, TYPE_STRING);
        return nullptr;
    }
    std::string abilityName;
    if (!CommonFunAni::ParseString(env, aniAbilityName, abilityName)) {
        APP_LOGE("abilityName %{public}s invalid", abilityName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::ABILITY_NAME, TYPE_STRING);
        return nullptr;
    }
    
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    if (bundleName.empty()) {
        APP_LOGW("bundleName is empty");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_BUNDLENAME_EMPTY_ERROR);
        return nullptr;
    }
    if (moduleName.empty()) {
        APP_LOGW("moduleName is empty");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_MODULENAME_EMPTY_ERROR);
        return nullptr;
    }
    if (abilityName.empty()) {
        APP_LOGW("abilityName is empty");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_ABILITYNAME_EMPTY_ERROR);
        return nullptr;
    }
    std::string abilityLabel;
    ErrCode ret = iBundleMgr->GetAbilityLabel(bundleName, moduleName, abilityName, abilityLabel);
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    if (ret != ERR_OK) {
        APP_LOGE("GetAbilityLabel failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            isSync ? GET_ABILITY_LABEL_SYNC : GET_ABILITY_LABEL, BUNDLE_PERMISSIONS);
        return nullptr;
    }
    ani_string aniAbilityLabel = nullptr;
    if (!CommonFunAni::StringToAniStr(env, abilityLabel, aniAbilityLabel)) {
        APP_LOGE("StringToAniStr failed");
        return nullptr;
    }
    return aniAbilityLabel;
#else
    APP_LOGW("SystemCapability.BundleManager.BundleFramework.Resource not supported");
    BusinessErrorAni::ThrowCommonError(env, ERROR_SYSTEM_ABILITY_NOT_FOUND, GET_ABILITY_LABEL, "");
    return nullptr;
#endif
}

static ani_string GetApplicationLabelNative(ani_env* env,
    ani_string aniBundleName, ani_int aniAppIndex)
{
#ifdef GLOBAL_RESMGR_ENABLE
    APP_LOGD("ani GetApplicationLabel called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName %{public}s invalid", bundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    std::string applicationLabel;
    ErrCode ret = iBundleMgr->GetApplicationLabel(bundleName, aniAppIndex, applicationLabel);
    if (ret != ERR_OK) {
        APP_LOGE("GetApplicationLabel failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            GET_APPLICATION_LABEL, Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }
    ani_string aniApplicationLabel = nullptr;
    if (!CommonFunAni::StringToAniStr(env, applicationLabel, aniApplicationLabel)) {
        APP_LOGE("StringToAniStr failed");
        return nullptr;
    }
    return aniApplicationLabel;
#else
    APP_LOGW("SystemCapability.BundleManager.BundleFramework.Resource not supported");
    BusinessErrorAni::ThrowCommonError(env, ERROR_SYSTEM_ABILITY_NOT_FOUND, GET_APPLICATION_LABEL, "");
    return nullptr;
#endif
}

static ani_object GetLaunchWantForBundleNative(ani_env* env,
    ani_string aniBundleName, ani_int aniUserId, ani_boolean aniIsSync)
{
    APP_LOGD("ani GetLaunchWantForBundle called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName %{public}s invalid", bundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    OHOS::AAFwk::Want want;
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    ErrCode ret = iBundleMgr->GetLaunchWantForBundle(bundleName, want, aniUserId, isSync);
    if (ret != ERR_OK) {
        APP_LOGE("GetLaunchWantForBundle failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            isSync ? GET_LAUNCH_WANT_FOR_BUNDLE_SYNC : GET_LAUNCH_WANT_FOR_BUNDLE,
            isSync ? Constants::PERMISSION_GET_BUNDLE_INFO_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS :
            Constants::PERMISSION_GET_BUNDLE_INFO_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }
    return CommonFunAni::ConvertWantInfo(env, want);
}

static ani_object GetAppCloneBundleInfoNative(ani_env* env, ani_string aniBundleName,
    ani_int aniAppIndex, ani_int aniBundleFlags, ani_int aniUserId)
{
    APP_LOGD("ani GetAppCloneBundleInfo called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName %{public}s invalid", bundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Get bundle mgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    BundleInfo bundleInfo;
    ErrCode ret = iBundleMgr->GetCloneBundleInfo(bundleName, aniBundleFlags, aniAppIndex, bundleInfo, aniUserId);
    if (ret != ERR_OK) {
        APP_LOGE("GetCloneBundleInfo failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            GET_APP_CLONE_BUNDLE_INFO, Constants::PERMISSION_GET_BUNDLE_INFO_BASE_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }

    return CommonFunAni::ConvertBundleInfo(env, bundleInfo, aniBundleFlags);
}

static ani_string GetSpecifiedDistributionType(ani_env* env, ani_string aniBundleName)
{
    APP_LOGD("ani GetSpecifiedDistributionType called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName %{public}s invalid", bundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Get bundle mgr failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_BUNDLE_SERVICE_EXCEPTION,
            RESOURCE_NAME_OF_GET_SPECIFIED_DISTRIBUTION_TYPE, Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_BUNDLENAME_EMPTY_ERROR);
        return nullptr;
    }
    std::string specifiedDistributionType;
    ErrCode ret = iBundleMgr->GetSpecifiedDistributionType(bundleName, specifiedDistributionType);
    if (ret != ERR_OK) {
        APP_LOGE("GetSpecifiedDistributionType failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            RESOURCE_NAME_OF_GET_SPECIFIED_DISTRIBUTION_TYPE, Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }
    ani_string aniSpecifiedDistributionType = nullptr;
    if (!CommonFunAni::StringToAniStr(env, specifiedDistributionType, aniSpecifiedDistributionType)) {
        APP_LOGE("StringToAniStr failed");
        return nullptr;
    }
    return aniSpecifiedDistributionType;
}

static ani_string GetBundleNameByUidNative(ani_env* env, ani_int aniUserId, ani_boolean aniIsSync)
{
    APP_LOGD("ani GetBundleNameByUid called");
    std::string bundleName;
    ani_string aniBundleName = nullptr;
    bool queryOwn = (aniUserId == IPCSkeleton::GetCallingUid());
    if (queryOwn) {
        std::lock_guard<std::mutex> lock(g_aniOwnBundleNameMutex);
        if (!g_aniOwnBundleName.empty()) {
            APP_LOGD("query own bundleName, has cache, no need to query from host");
            int32_t appIndex = 0;
            CommonFunc::GetBundleNameAndIndexByName(g_aniOwnBundleName, bundleName, appIndex);
            if (CommonFunAni::StringToAniStr(env, bundleName, aniBundleName)) {
                return aniBundleName;
            } else {
                APP_LOGE("Convert ani_string failed");
                return nullptr;
            }
        }
    }
    int32_t appIndex = 0;
    ErrCode ret = BundleManagerHelper::InnerGetAppCloneIdentity(aniUserId, bundleName, appIndex);
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    if (ret != ERR_OK) {
        BusinessErrorAni::ThrowCommonError(
            env, ret, isSync ? GET_BUNDLE_NAME_BY_UID_SYNC : GET_BUNDLE_NAME_BY_UID, BUNDLE_PERMISSIONS);
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(g_aniOwnBundleNameMutex);
    if (queryOwn && g_aniOwnBundleName.empty()) {
        g_aniOwnBundleName = bundleName;
        if (appIndex > 0) {
            g_aniOwnBundleName = std::to_string(appIndex) + "clone_" + bundleName;
        }
        APP_LOGD("put own bundleName = %{public}s to cache", g_aniOwnBundleName.c_str());
    }
    
    if (CommonFunAni::StringToAniStr(env, bundleName, aniBundleName)) {
        return aniBundleName;
    } else {
        APP_LOGE("Convert ani_string failed");
        return nullptr;
    }
}

static ani_object QueryAbilityInfoWithWantsNative(ani_env* env,
    ani_object aniWants, ani_int aniAbilityFlags, ani_int aniUserId)
{
    APP_LOGD("ani QueryAbilityInfoWithWants called");
    std::vector<OHOS::AAFwk::Want> wants;
    if (!ParseAniWantList(env, aniWants, wants) || wants.empty()) {
        APP_LOGE("ParseAniWant failed");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, INVALID_WANT_ERROR);
        return nullptr;
    }
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }
    std::string bundleNames = "[";
    for (uint32_t i = 0; i < wants.size(); i++) {
        bundleNames += ((i > 0) ? "," : "");
        bundleNames += wants[i].ToString();
    }
    bundleNames += "]";
    const ANIQuery query(bundleNames, BATCH_QUERY_ABILITY_INFOS, aniAbilityFlags, aniUserId);
    {
        std::shared_lock<std::shared_mutex> lock(g_aniCacheMutex);
        auto item = g_aniCache.find(query);
        if (item != g_aniCache.end()) {
            APP_LOGD("has cache, no need to query from host");
            return reinterpret_cast<ani_object>(item->second);
        }
    }

    std::vector<AbilityInfo> abilityInfos;
    ErrCode ret = BundleManagerHelper::InnerBatchQueryAbilityInfos(wants, aniAbilityFlags, aniUserId, abilityInfos);
    if (ret != ERR_OK) {
        APP_LOGE("BatchQueryAbilityInfos failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, BATCH_QUERY_ABILITY_INFOS, BUNDLE_PERMISSIONS);
        return nullptr;
    }
    ani_object aniAbilityInfos =
        CommonFunAni::ConvertAniArray(env, abilityInfos, CommonFunAni::ConvertAbilityInfo);
    CheckBatchAbilityInfoCache(env, query, wants, abilityInfos, aniAbilityInfos);
    return aniAbilityInfos;
}

static ani_string GetDynamicIconNative(ani_env* env, ani_string aniBundleName)
{
    APP_LOGD("ani GetDynamicIcon called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName %{public}s invalid", bundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    std::string moduleName;
    ErrCode ret = BundleManagerHelper::InnerGetDynamicIcon(bundleName, moduleName);
    if (ret != ERR_OK) {
        APP_LOGE("GetDynamicIcon failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret,
            GET_DYNAMIC_ICON, Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }
    ani_string aniModuleName = nullptr;
    if (!CommonFunAni::StringToAniStr(env, moduleName, aniModuleName)) {
        APP_LOGE("StringToAniStr failed");
        return nullptr;
    }
    return aniModuleName;
}

static ani_boolean IsAbilityEnabledNative(ani_env* env,
    ani_object aniAbilityInfo, ani_int aniAppIndex, ani_boolean aniIsSync)
{
    APP_LOGD("ani IsAbilityEnabled called");
    bool isEnable = false;
    AbilityInfo abilityInfo;
    if (!CommonFunAni::ParseAbilityInfo(env, aniAbilityInfo, abilityInfo)) {
        APP_LOGE("ParseAbilityInfo failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, ABILITY_INFO, TYPE_OBJECT);
        return isEnable;
    }
    ErrCode ret = BundleManagerHelper::InnerIsAbilityEnabled(abilityInfo, isEnable, aniAppIndex);
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    if (ret != ERR_OK) {
        APP_LOGE("IsAbilityEnabled failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, isSync ? IS_ABILITY_ENABLED_SYNC : "", "");
    }
    return isEnable;
}

static void SetAbilityEnabledNative(ani_env* env,
    ani_object aniAbilityInfo, ani_boolean aniIsEnable, ani_int aniAppIndex, ani_boolean aniIsSync)
{
    APP_LOGD("ani SetAbilityEnabled called");
    AbilityInfo abilityInfo;
    bool isEnable = CommonFunAni::AniBooleanToBool(aniIsEnable);
    if (!CommonFunAni::ParseAbilityInfo(env, aniAbilityInfo, abilityInfo)) {
        APP_LOGE("ParseAbilityInfo failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, ABILITY_INFO, TYPE_OBJECT);
        return;
    }
    ErrCode ret = BundleManagerHelper::InnerSetAbilityEnabled(abilityInfo, isEnable, aniAppIndex);
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    if (ret != ERR_OK) {
        APP_LOGE("SetAbilityEnabled failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowErrorForSetAppEnabled(
            env, ret, isSync ? SET_ABILITY_ENABLED_SYNC : SET_ABILITY_ENABLED,
            Constants::PERMISSION_CHANGE_ABILITY_ENABLED_STATE);
    }
}

static bool ParseAlternateModuleParameters(ani_env *env, ani_string aniBundleName, ani_string aniModuleName,
    std::string &bundleName, std::string &moduleName)
{
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName) ||
        !CommonFunAni::ParseString(env, aniModuleName, moduleName)) {
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, "bundleName/moduleName", TYPE_STRING);
        return false;
    }
    return true;
}

static void SetAlternateModuleEnabledNative(ani_env *env, ani_string aniBundleName,
    ani_string aniModuleName, ani_long versionCode, ani_boolean enabled)
{
    std::string bundleName;
    std::string moduleName;
    if (!ParseAlternateModuleParameters(env, aniBundleName, aniModuleName, bundleName, moduleName)) {
        return;
    }
    auto proxy = CommonFunc::GetBundleMgr();
    if (proxy == nullptr) {
        BusinessErrorAni::ThrowCommonError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, "setAlternateModuleEnabled", "");
        return;
    }
    ErrCode ret = proxy->SetAlternateModuleEnabled(bundleName, moduleName,
        versionCode, CommonFunAni::AniBooleanToBool(enabled));
    if (ret != ERR_OK) {
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), "setAlternateModuleEnabled",
            Constants::PERMISSION_INSTALL_BUNDLE);
    }
}

static ani_boolean IsAlternateModuleEnabledNative(ani_env *env, ani_string aniBundleName,
    ani_string aniModuleName, ani_long versionCode)
{
    std::string bundleName;
    std::string moduleName;
    if (!ParseAlternateModuleParameters(env, aniBundleName, aniModuleName, bundleName, moduleName)) {
        return ANI_FALSE;
    }
    auto proxy = CommonFunc::GetBundleMgr();
    if (proxy == nullptr) {
        BusinessErrorAni::ThrowCommonError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, "isAlternateModuleEnabled", "");
        return ANI_FALSE;
    }
    bool enabled = false;
    ErrCode ret = proxy->GetAlternateModuleState(bundleName, moduleName, versionCode, enabled);
    if (ret != ERR_OK) {
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), "isAlternateModuleEnabled",
            Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return ANI_FALSE;
    }
    return enabled ? ANI_TRUE : ANI_FALSE;
}

static void SetApplicationEnabledNative(ani_env* env, ani_string aniBundleName, ani_boolean aniIsEnable,
    ani_int aniAppIndex, ani_boolean aniKillProcess, ani_boolean aniIsSync)
{
    APP_LOGD("ani SetApplicationEnabled called");
    bool isEnable = CommonFunAni::AniBooleanToBool(aniIsEnable);
    bool killProcess = CommonFunAni::AniBooleanToBool(aniKillProcess);
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName %{public}s invalid", bundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return;
    }
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_BUNDLENAME_EMPTY_ERROR);
        return;
    }
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    ErrCode ret = BundleManagerHelper::InnerSetApplicationEnabled(bundleName, isEnable, aniAppIndex, killProcess);
    if (ret != ERR_OK) {
        APP_LOGE("SetApplicationEnabled failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowErrorForSetAppEnabled(
            env, ret, isSync ? SET_APPLICATION_ENABLED_SYNC : SET_APPLICATION_ENABLED,
            Constants::PERMISSION_CHANGE_ABILITY_ENABLED_STATE);
    }
}

static ani_object QueryExtensionAbilityInfoNative(ani_env* env,
    ani_object aniWant, ani_enum_item aniExtensionAbilityType, ani_string aniExtensionAbilityTypeName,
    ani_int aniExtensionAbilityFlags, ani_int aniUserId,
    ani_boolean aniIsExtensionTypeName, ani_boolean aniIsSync)
{
    APP_LOGD("ani QueryExtensionAbilityInfo called");
    OHOS::AAFwk::Want want;
    ExtensionAbilityType extensionAbilityType = ExtensionAbilityType::UNSPECIFIED;
    std::string extensionTypeName;
    bool isExtensionTypeName = CommonFunAni::AniBooleanToBool(aniIsExtensionTypeName);

    if (!ParseAniWant(env, aniWant, want)) {
        APP_LOGE("ParseAniWant failed");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, INVALID_WANT_ERROR);
        return nullptr;
    }
    if (isExtensionTypeName) {
        if (!CommonFunAni::ParseString(env, aniExtensionAbilityTypeName, extensionTypeName)) {
            APP_LOGE("parse extensionTypeName failed");
            BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, EXTENSION_TYPE_NAME, TYPE_STRING);
            return nullptr;
        }
    } else {
        if (!EnumUtils::EnumETSToNative(env, aniExtensionAbilityType, extensionAbilityType)) {
            APP_LOGE("Parse extensionAbilityType failed");
            BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, EXTENSION_ABILITY_TYPE, TYPE_NUMBER);
            return nullptr;
        }
    }
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }

    std::string key = want.ToString() + std::to_string(static_cast<int32_t>(extensionAbilityType));
    const ANIQuery query(key, QUERY_EXTENSION_INFOS_SYNC, aniExtensionAbilityFlags, aniUserId);
    {
        std::shared_lock<std::shared_mutex> lock(g_aniCacheMutex);
        auto item = g_aniCache.find(query);
        if (item != g_aniCache.end()) {
            APP_LOGD("ani extension has cache, no need to query from host");
            return reinterpret_cast<ani_object>(item->second);
        }
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    ErrCode ret = ERR_OK;
    std::vector<ExtensionAbilityInfo> extensionInfos;
    if (!isExtensionTypeName) {
        if (extensionAbilityType == ExtensionAbilityType::UNSPECIFIED) {
            APP_LOGD("Query aniExtensionAbilityInfo sync without type");
            ret = iBundleMgr->QueryExtensionAbilityInfosV9(want, aniExtensionAbilityFlags, aniUserId, extensionInfos);
        } else {
            APP_LOGD("Query aniExtensionAbilityInfo sync with type %{public}d",
                static_cast<int32_t>(extensionAbilityType));
            ret = iBundleMgr->QueryExtensionAbilityInfosV9(
                want, extensionAbilityType, aniExtensionAbilityFlags, aniUserId, extensionInfos);
        }
    } else {
        APP_LOGD("Query aniExtensionAbilityInfo sync with extensionTypeName %{public}s", extensionTypeName.c_str());
        ret = iBundleMgr->QueryExtensionAbilityInfosWithTypeName(
            want, extensionTypeName, aniExtensionAbilityFlags, aniUserId, extensionInfos);
    }

    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    if (ret != ERR_OK) {
        APP_LOGE("QueryExtensionAbilityInfo failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            isSync ? QUERY_EXTENSION_INFOS_SYNC : QUERY_EXTENSION_INFOS,
            BUNDLE_PERMISSIONS_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }
    ani_object aniExtensionAbilityInfos =
        CommonFunAni::ConvertAniArray(env, extensionInfos, CommonFunAni::ConvertExtensionInfo);
    CheckInfoCache(env, query, want, extensionInfos, aniExtensionAbilityInfos);
    return aniExtensionAbilityInfos;
}

static ani_object QueryExAbilityInfoSyncWithoutWant(ani_env* env, ani_string aniExtensionAbilityTypeName,
    ani_int aniExtensionAbilityFlags, ani_int aniUserId)
{
    APP_LOGD("ani QueryExAbilityInfoSyncWithoutWant called");
    std::string extensionTypeName;
    if (!CommonFunAni::ParseString(env, aniExtensionAbilityTypeName, extensionTypeName)) {
        APP_LOGE("parse extensionTypeName failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, EXTENSION_TYPE_NAME, TYPE_STRING);
        return nullptr;
    }
    if (extensionTypeName.empty()) {
        APP_LOGE("the input extensionAbilityType is empty");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_EXTENSION_ABILITY_TYPE_EMPTY_ERROR);
        return nullptr;
    }
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    std::vector<ExtensionAbilityInfo> extensionInfos;
    ErrCode ret = iBundleMgr->QueryExtensionAbilityInfosOnlyWithTypeName(extensionTypeName,
        (aniExtensionAbilityFlags < 0 ? 0 : static_cast<uint32_t>(aniExtensionAbilityFlags)), aniUserId,
        extensionInfos);
    if (ret != ERR_OK) {
        APP_LOGE("QueryExAbilityInfoSync without want failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            QUERY_EXTENSION_INFOS_SYNC, BUNDLE_PERMISSIONS);
        return nullptr;
    }
    return CommonFunAni::ConvertAniArray(env, extensionInfos, CommonFunAni::ConvertExtensionInfo);
}

static void EnableDynamicIconNative(
    ani_env* env, ani_string aniBundleName, ani_string aniModuleName, ani_object aniBundleOptions)
{
    APP_LOGD("ani EnableDynamicIcon called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName %{public}s invalid", bundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return;
    }
    std::string moduleName;
    if (!CommonFunAni::ParseString(env, aniModuleName, moduleName)) {
        APP_LOGE("moduleName %{public}s invalid", moduleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, MODULE_NAME, TYPE_STRING);
        return;
    }
    int32_t appIndex = 0;
    int32_t userId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    bool isDefault = CommonFunAni::ParseBundleOptions(env, aniBundleOptions, appIndex, userId);

    ErrCode ret = BundleManagerHelper::InnerEnableDynamicIcon(bundleName, moduleName, appIndex, userId, isDefault);
    if (ret != ERR_OK) {
        APP_LOGE("EnableDynamicIcon failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, ENABLE_DYNAMIC_ICON,
            isDefault ? Constants::PERMISSION_ACCESS_DYNAMIC_ICON : BUNDLE_ENABLE_AND_DISABLE_ALL_DYNAMIC_PERMISSIONS);
    }
}

static void SetAlternateIconNative(ani_env* env, ani_string aniAlternateIconName)
{
    APP_LOGD("ani SetAlternateIconNative called");
    std::string alternateIconName;
    if (!CommonFunAni::ParseString(env, aniAlternateIconName, alternateIconName)) {
        APP_LOGE("alternateIconName invalid");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, ALTERNATE_ICON_NAME, TYPE_STRING);
        return;
    }
    ErrCode ret = BundleManagerHelper::InnerSetAlternateIcon(alternateIconName);
    if (ret != ERR_OK) {
        APP_LOGE("SetAlternateIconNative failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, SET_ALTERNATE_ICON, "");
    }
}

static ani_object GetBundleArchiveInfoNative(
    ani_env* env, ani_string aniHapFilePath, ani_int aniBundleFlags, ani_boolean aniIsSync)
{
    APP_LOGD("ani GetBundleArchiveInfoNative called");
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    std::string hapFilePath;
    if (!CommonFunAni::ParseString(env, aniHapFilePath, hapFilePath)) {
        APP_LOGE("hapFilePath parse failed");
        if (isSync) {
            BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, HAP_FILE_PATH, TYPE_STRING);
        } else {
            BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_TYPE_CHECK_ERROR);
        }
        return nullptr;
    }
    BundleInfo bundleInfo;
    ErrCode ret = BundleManagerHelper::InnerGetBundleArchiveInfo(hapFilePath, aniBundleFlags, bundleInfo);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetBundleArchiveInfo failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, isSync ? GET_BUNDLE_ARCHIVE_INFO_SYNC : GET_BUNDLE_ARCHIVE_INFO,
            Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }

    return CommonFunAni::ConvertBundleInfo(env, bundleInfo, aniBundleFlags);
}

static ani_object GetLaunchWant(ani_env* env)
{
    APP_LOGD("ani GetLaunchWant called");
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    OHOS::AAFwk::Want want;
    ErrCode ret = iBundleMgr->GetLaunchWant(want);
    if (ret != ERR_OK) {
        APP_LOGE("GetLaunchWant failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowError(env, ERROR_GET_LAUNCH_WANT_INVALID, ERR_MSG_LAUNCH_WANT_INVALID);
        return nullptr;
    }
    ElementName elementName = want.GetElement();
    if (elementName.GetBundleName().empty() || elementName.GetAbilityName().empty()) {
        APP_LOGE("bundleName or abilityName is empty");
        BusinessErrorAni::ThrowError(env, ERROR_GET_LAUNCH_WANT_INVALID, ERR_MSG_LAUNCH_WANT_INVALID);
        return nullptr;
    }

    return CommonFunAni::ConvertWantInfo(env, want);
}

static ErrCode InnerGetProfile(const std::string& moduleName, const std::string& abilityName,
    const std::string& metadataName, Constants::AbilityProfileType profileType, std::vector<std::string>& profileVec)
{
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("can not get iBundleMgr");
        return ERROR_BUNDLE_SERVICE_EXCEPTION;
    }

    if (abilityName.empty()) {
        APP_LOGE("InnerGetProfile failed due to empty abilityName");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }

    if (moduleName.empty()) {
        APP_LOGE("InnerGetProfile failed due to empty moduleName");
        return ERR_BUNDLE_MANAGER_MODULE_NOT_EXIST;
    }
    auto baseFlag = static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_HAP_MODULE) +
           static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_METADATA) +
           static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_DISABLE);
    ErrCode result;
    BundleMgrClient client;
    BundleInfo bundleInfo;
    if (profileType == Constants::AbilityProfileType::ABILITY_PROFILE) {
        auto getAbilityFlag = baseFlag +
            static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_ABILITY);
        result = iBundleMgr->GetBundleInfoForSelf(getAbilityFlag, bundleInfo);
        if (result != ERR_OK) {
            APP_LOGE("GetBundleInfoForSelf failed");
            return result;
        }
        AbilityInfo targetAbilityInfo;
        result = BundleManagerHelper::GetAbilityFromBundleInfo(
            bundleInfo, abilityName, moduleName, targetAbilityInfo);
        if (result != ERR_OK) {
            return result;
        }
        if (!client.GetProfileFromAbility(targetAbilityInfo, metadataName, profileVec)) {
            APP_LOGE("GetProfileFromExtension failed");
            return ERR_BUNDLE_MANAGER_PROFILE_NOT_EXIST;
        }
        return ERR_OK;
    }

    if (profileType == Constants::AbilityProfileType::EXTENSION_PROFILE) {
        auto getExtensionFlag = baseFlag +
            static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_EXTENSION_ABILITY);
        result = iBundleMgr->GetBundleInfoForSelf(getExtensionFlag, bundleInfo);
        if (result != ERR_OK) {
            APP_LOGE("GetBundleInfoForSelf failed");
            return result;
        }

        ExtensionAbilityInfo targetExtensionInfo;
        result = BundleManagerHelper::GetExtensionFromBundleInfo(
            bundleInfo, abilityName, moduleName, targetExtensionInfo);
        if (result != ERR_OK) {
            return result;
        }
        if (!client.GetProfileFromExtension(targetExtensionInfo, metadataName, profileVec)) {
            APP_LOGE("GetProfileFromExtension failed");
            return ERR_BUNDLE_MANAGER_PROFILE_NOT_EXIST;
        }
        return ERR_OK;
    }

    APP_LOGE("InnerGetProfile failed due to type is invalid");
    return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
}

static ani_object GetProfileByAbilityNative(ani_env* env, ani_string aniModuleName, ani_string aniAbilityName,
    ani_string aniMetadataName, ani_enum_item aniProfileType, ani_boolean aniIsSync)
{
    APP_LOGD("ani GetProfileByAbilityNative called");
    std::string moduleName;
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    if (!CommonFunAni::ParseString(env, aniModuleName, moduleName)) {
        APP_LOGE("moduleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::MODULE_NAME, TYPE_STRING);
        return nullptr;
    }
    if (isSync && moduleName.empty()) {
        APP_LOGE("param failed due to empty moduleName");
        BusinessErrorAni::ThrowCommonError(env, ERROR_MODULE_NOT_EXIST, "", "");
        return nullptr;
    }
    std::string abilityName;
    if (!CommonFunAni::ParseString(env, aniAbilityName, abilityName)) {
        APP_LOGE("abilityName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::ABILITY_NAME, TYPE_STRING);
        return nullptr;
    }
    if (isSync && abilityName.empty()) {
        APP_LOGE("param failed due to empty abilityName");
        BusinessErrorAni::ThrowCommonError(env, ERROR_ABILITY_NOT_EXIST, "", "");
        return nullptr;
    }
    std::string metadataName;
    if (!CommonFunAni::ParseString(env, aniMetadataName, metadataName)) {
        APP_LOGW("Parse metadataName failed, The default value is undefined");
    }
    Constants::AbilityProfileType profileType = Constants::AbilityProfileType::UNKNOWN_PROFILE;
    if (!EnumUtils::EnumETSToNative(env, aniProfileType, profileType)) {
        APP_LOGE("Parse profileType failed");
        return nullptr;
    }
    std::vector<std::string> profileVec;
    ErrCode ret = InnerGetProfile(moduleName, abilityName, metadataName, profileType, profileVec);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetProfile failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            (isSync ? (profileType == Constants::AbilityProfileType::EXTENSION_PROFILE ?
            GET_PROFILE_BY_EXTENSION_ABILITY_SYNC : GET_PROFILE_BY_ABILITY_SYNC) : ""), "");
        return nullptr;
    }
    return CommonFunAni::ConvertAniArrayString(env, profileVec);
}

static ani_object GetPermissionDefNative(ani_env* env, ani_string aniPermissionName, ani_boolean aniIsSync)
{
    APP_LOGD("ani GetPermissionDefNative called");
    std::string permissionName;
    if (!CommonFunAni::ParseString(env, aniPermissionName, permissionName)) {
        APP_LOGE("permissionName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, PERMISSION_NAME, TYPE_STRING);
        return nullptr;
    }
    PermissionDef permissionDef;
    ErrCode ret = BundleManagerHelper::InnerGetPermissionDef(permissionName, permissionDef);
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetPermissionDef failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, isSync ? GET_PERMISSION_DEF_SYNC : GET_PERMISSION_DEF,
            Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }
    return CommonFunAni::ConvertPermissionDef(env, permissionDef);
}

static void CleanBundleCacheFilesNative(ani_env* env, ani_string aniBundleName, ani_int aniAppIndex)
{
    APP_LOGD("ani CleanBundleCacheFilesNative called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::BUNDLE_NAME, TYPE_STRING);
        return;
    }
    if (aniAppIndex < Constants::MAIN_APP_INDEX ||
        (aniAppIndex > BundleFileUtil::GetCloneMaxCount() && aniAppIndex < Constants::CLI_SANDBOX_APP_INDEX_MIN) ||
        (aniAppIndex > Constants::CLI_SANDBOX_APP_INDEX_MAX &&
         aniAppIndex != Constants::DUAL_MODE_CLONE_APP_INDEX)) {
        APP_LOGE("appIndex: %{public}d not in valid range", aniAppIndex);
        BusinessErrorAni::ThrowCommonError(env, ERROR_INVALID_APPINDEX, Constants::APP_INDEX, TYPE_NUMBER);
        return;
    }

    sptr<CleanCacheCallback> cleanCacheCallback = new (std::nothrow) CleanCacheCallback();
    ErrCode ret = BundleManagerHelper::InnerCleanBundleCacheCallback(bundleName, aniAppIndex, cleanCacheCallback);
    if ((ret == ERR_OK) && (cleanCacheCallback != nullptr)) {
        APP_LOGD("clean exec wait");
        if (cleanCacheCallback->WaitForCompletion()) {
            ret = cleanCacheCallback->GetErr() ? ERR_OK : ERROR_BUNDLE_SERVICE_EXCEPTION;
        } else {
            APP_LOGI("clean exec timeout");
            ret = ERROR_BUNDLE_SERVICE_EXCEPTION;
        }
    }
    if (ret != ERR_OK) {
        APP_LOGE("CleanBundleCacheFiles failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, CLEAN_BUNDLE_CACHE_FILES, Constants::PERMISSION_REMOVECACHEFILE);
    }
}

static ani_long GetAllBundleCacheSizeNative(ani_env* env)
{
    APP_LOGD("ani GetAllBundleCacheSizeNative called");
    auto startTime = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    sptr<ProcessCacheCallbackHost> cacheCallback = new (std::nothrow) ProcessCacheCallbackHost();
    if (cacheCallback == nullptr) {
        APP_LOGE("cacheCallback is null");
        return 0;
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return 0;
    }

    ErrCode ret = CommonFunc::ConvertErrCode(iBundleMgr->GetAllBundleCacheStat(cacheCallback));
    APP_LOGI("GetAllBundleCacheStat call, result is %{public}d", ret);
    if (ret != ERR_OK) {
        APP_LOGE("GetAllBundleCacheSize failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(
            env, ret, GET_ALL_BUNDLE_CACHE_SIZE, Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return 0;
    }

    uint64_t cacheSize = 0;
    APP_LOGI("GetCacheStat wait");
    cacheSize = cacheCallback->GetCacheStat();
    APP_LOGI("GetCacheStat finished");
    if (cacheSize > uint64_t(INT64_MAX)) {
        APP_LOGW("value out of range for int64");
        cacheSize = uint64_t(INT64_MAX);
    }

    auto endTime = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    HistogramUtil::ReportHistogramTimes("AbilityKit.bundleManager.getAllBundleCacheSize",
        static_cast<int32_t>(endTime - startTime));
    return static_cast<ani_long>(cacheSize);
}

static void CleanAllBundleCacheNative(ani_env* env)
{
    APP_LOGD("ani CleanAllBundleCacheNative called");
    sptr<ProcessCacheCallbackHost> cacheCallback = new (std::nothrow) ProcessCacheCallbackHost();
    if (cacheCallback == nullptr) {
        APP_LOGE("cacheCallback is null");
        return;
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return;
    }

    ErrCode ret = CommonFunc::ConvertErrCode(iBundleMgr->CleanAllBundleCache(cacheCallback));
    APP_LOGI("CleanAllBundleCache call, result is %{public}d", ret);
    if (ret != ERR_OK) {
        APP_LOGE("CleanAllBundleCache failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, CLEAN_ALL_BUNDLE_CACHE, Constants::PERMISSION_REMOVECACHEFILE);
        return;
    }

    APP_LOGI("GetCleanRet wait");
    auto result = cacheCallback->GetCleanRet();
    APP_LOGI("GetCleanRet finished");
    if (result != 0) {
        APP_LOGE("CleanAllBundleCache failed, result %{public}d", result);
    }
}

static ani_long CleanBundleCacheFilesWithSizeNative(ani_env* env, ani_string aniBundleName, ani_int aniAppIndex)
{
    APP_LOGD("ani CleanBundleCacheFilesWithSizeNative called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::BUNDLE_NAME, TYPE_STRING);
        return 0;
    }
    if (aniAppIndex < Constants::MAIN_APP_INDEX ||
        (aniAppIndex > BundleFileUtil::GetCloneMaxCount() && aniAppIndex < Constants::CLI_SANDBOX_APP_INDEX_MIN) ||
        (aniAppIndex > Constants::CLI_SANDBOX_APP_INDEX_MAX &&
            aniAppIndex != Constants::DUAL_MODE_CLONE_APP_INDEX)) {
        APP_LOGE("appIndex: %{public}d not in valid range", aniAppIndex);
        BusinessErrorAni::ThrowCommonError(env, ERROR_INVALID_APPINDEX, Constants::APP_INDEX, TYPE_NUMBER);
        return 0;
    }

    sptr<CleanCacheCallback> cleanCacheCallback = new (std::nothrow) CleanCacheCallback();
    if (cleanCacheCallback == nullptr) {
        APP_LOGE("failed to allocate CleanCacheCallback");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return 0;
    }
    uint64_t cleanedSize = 0;
    ErrCode ret = BundleManagerHelper::InnerCleanBundleCacheWithSizeCallback(
        bundleName, aniAppIndex, cleanCacheCallback, cleanedSize);
    if (ret != ERR_OK) {
        APP_LOGE("CleanBundleCacheFilesWithSize failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(
            env, ret, CLEAN_BUNDLE_CACHE_FILES_AND_GET_SIZE, Constants::PERMISSION_REMOVECACHEFILE);
        return 0;
    }
    if (cleanedSize > uint64_t(INT64_MAX)) {
        APP_LOGW("value out of range for int64");
        cleanedSize = uint64_t(INT64_MAX);
    }
    return static_cast<ani_long>(cleanedSize);
}

static ani_long CleanAllBundleCacheWithSizeNative(ani_env* env)
{
    APP_LOGD("ani CleanAllBundleCacheWithSizeNative called");

    sptr<ProcessCacheCallbackHost> cacheCallback = new (std::nothrow) ProcessCacheCallbackHost();
    if (cacheCallback == nullptr) {
        APP_LOGE("cacheCallback is null");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return 0;
    }

    uint64_t cleanedSize = 0;
    ErrCode ret = BundleManagerHelper::InnerCleanAllBundleCacheWithSizeCallback(cacheCallback, cleanedSize);
    APP_LOGI("CleanAllBundleCacheWithSize call, result is %{public}d", ret);
    if (ret != ERR_OK) {
        APP_LOGE("CleanAllBundleCacheWithSize failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(
            env, ret, CLEAN_ALL_BUNDLE_CACHE_AND_GET_SIZE, Constants::PERMISSION_REMOVECACHEFILE);
        return 0;
    }
    if (cleanedSize > uint64_t(INT64_MAX)) {
        APP_LOGW("value out of range for int64");
        cleanedSize = uint64_t(INT64_MAX);
    }
    return static_cast<ani_long>(cleanedSize);
}

static ani_int GetCloneMaxCountNative([[maybe_unused]] ani_env* env)
{
    int32_t cloneMaxCount = BundleFileUtil::GetCloneMaxCount();
    APP_LOGD("GetCloneMaxCount: %{public}d", cloneMaxCount);
    return static_cast<ani_int>(cloneMaxCount);
}

static ani_object GetAppProvisionInfoNative(
    ani_env* env, ani_string aniBundleName, ani_int aniUserId, ani_boolean aniIsSync)
{
    APP_LOGD("ani GetAppProvisionInfoNative called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_BUNDLENAME_EMPTY_ERROR);
        return nullptr;
    }
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }
    AppProvisionInfo appProvisionInfo;
    ErrCode ret = BundleManagerHelper::InnerGetAppProvisionInfo(bundleName, aniUserId, appProvisionInfo);
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetAppProvisionInfo failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, isSync ? GET_APP_PROVISION_INFO_SYNC : GET_APP_PROVISION_INFO,
            Constants::PERMISSION_GET_BUNDLE_INFO_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }
    return CommonFunAni::ConvertAppProvisionInfo(env, appProvisionInfo);
}

static ani_object GetAllAppProvisionInfoNative(ani_env* env, ani_int aniUserId)
{
    APP_LOGD("ani GetAllAppProvisionInfoNative called");
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }
    std::vector<AppProvisionInfo> appProvisionInfos;
    ErrCode ret = BundleManagerHelper::InnerGetAllAppProvisionInfo(aniUserId, appProvisionInfos);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetAllAppProvisionInfo failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonNewError(env, ret, GET_ALL_APP_PROVISION_INFO,
            Constants::PERMISSION_GET_BUNDLE_INFO_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }
    return CommonFunAni::ConvertAniArray(env, appProvisionInfos, CommonFunAni::ConvertAppProvisionInfo);
}

static ani_object GetAppProvisionInfoInDeviceNative(
    ani_env* env, ani_string aniBundleName, ani_int aniUserId)
{
    APP_LOGD("ani GetAppProvisionInfoInDeviceNative called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName) || bundleName.empty()) {
        APP_LOGE("bundleName parse failed or empty");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    if (aniUserId == EMPTY_USER_ID) {
        APP_LOGE("userId invalid");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::USER_ID, TYPE_NUMBER);
        return nullptr;
    }
    std::vector<AppProvisionInfo> appProvisionInfos;
    ErrCode ret = BundleManagerHelper::InnerGetAppProvisionInfoInDevice(bundleName, aniUserId, appProvisionInfos);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetAppProvisionInfoInDevice failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonNewError(env, ret, GET_APP_PROVISION_INFO_IN_DEVICE,
            Constants::PERMISSION_GET_BUNDLE_INFO_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }
    return CommonFunAni::ConvertAniArray(env, appProvisionInfos, CommonFunAni::ConvertAppProvisionInfo);
}

static ani_object GetAllAppProvisionInfoInDeviceNative(ani_env* env, ani_int aniUserId)
{
    APP_LOGD("ani GetAllAppProvisionInfoInDeviceNative called");
    if (aniUserId == EMPTY_USER_ID) {
        APP_LOGE("userId invalid");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::USER_ID, TYPE_NUMBER);
        return nullptr;
    }
    std::vector<AppProvisionInfo> appProvisionInfos;
    ErrCode ret = BundleManagerHelper::InnerGetAllAppProvisionInfoInDevice(aniUserId, appProvisionInfos);
    if (ret != ERR_OK) {
        APP_LOGE("GetAllAppProvisionInfoInDeviceNative failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonNewError(env, ret, GET_ALL_APP_PROVISION_INFO_IN_DEVICE,
            Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }
    return CommonFunAni::ConvertAniArray(env, appProvisionInfos, CommonFunAni::ConvertAppProvisionInfo);
}

static ani_boolean CanOpenLink(ani_env* env, ani_string aniLink)
{
    APP_LOGD("ani CanOpenLink called");
    bool canOpen = false;
    std::string link;
    if (!CommonFunAni::ParseString(env, aniLink, link)) {
        APP_LOGE("link parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, LINK, TYPE_STRING);
        return canOpen;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return canOpen;
    }
    ErrCode ret = iBundleMgr->CanOpenLink(link, canOpen);
    if (ret != ERR_OK) {
        APP_LOGE("CanOpenLink failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), CAN_OPEN_LINK, "");
    }
    return canOpen;
}

static ani_object GetAllPreinstalledApplicationInfoNative(ani_env* env)
{
    APP_LOGD("ani GetAllPreinstalledApplicationInfoNative called");
    std::vector<PreinstalledApplicationInfo> preinstalledApplicationInfos;
    ErrCode ret = BundleManagerHelper::InnerGetAllPreinstalledApplicationInfos(preinstalledApplicationInfos);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetAllPreinstalledApplicationInfos failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(
            env, ret, GET_ALL_PREINSTALLED_APP_INFOS, Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }

    return CommonFunAni::ConvertAniArray(
        env, preinstalledApplicationInfos, CommonFunAni::ConvertPreinstalledApplicationInfo);
}

static ani_object GetAllNewPreinstalledApplicationInfoNative(ani_env* env)
{
    APP_LOGD("ani GetAllNewPreinstalledApplicationInfoNative called");
    std::vector<PreinstalledApplicationInfo> preinstalledApplicationInfos;
    ErrCode ret = BundleManagerHelper::InnerGetAllNewPreinstalledApplicationInfos(preinstalledApplicationInfos);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetAllNewPreinstalledApplicationInfos failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(
            env, ret, GET_ALL_NEW_PREINSTALLED_APP_INFOS, Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }

    return CommonFunAni::ConvertAniArray(
        env, preinstalledApplicationInfos, CommonFunAni::ConvertPreinstalledApplicationInfo);
}

static ani_object GetAllBundleInfoByDeveloperId(ani_env* env, ani_string aniDeveloperId)
{
    APP_LOGD("ani GetAllBundleInfoByDeveloperId called");
    std::string developerId;
    if (!CommonFunAni::ParseString(env, aniDeveloperId, developerId)) {
        APP_LOGE("developerId parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, DEVELOPER_ID, TYPE_STRING);
        return nullptr;
    }
    if (developerId.empty()) {
        APP_LOGE("developerId is empty");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_DEVELOPER_ID_EMPTY_ERROR);
        return nullptr;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    std::vector<BundleInfo> bundleInfos;
    int32_t userId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    ErrCode ret = iBundleMgr->GetAllBundleInfoByDeveloperId(developerId, bundleInfos, userId);
    if (ret != ERR_OK) {
        APP_LOGE("GetAllBundleInfoByDeveloperId failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), GET_ALL_BUNDLE_INFO_BY_DEVELOPER_ID,
            Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }
    return CommonFunAni::ConvertAniArray(env, bundleInfos, CommonFunAni::ConvertBundleInfo,
        static_cast<int32_t>(GetBundleInfoFlag::GET_BUNDLE_INFO_WITH_APPLICATION));
}

static void SwitchUninstallState(ani_env* env, ani_string aniBundleName, ani_boolean aniState)
{
    APP_LOGD("ani SwitchUninstallState called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::BUNDLE_NAME, TYPE_STRING);
        return;
    }
    bool state = CommonFunAni::AniBooleanToBool(aniState);
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return;
    }
    ErrCode ret = iBundleMgr->SwitchUninstallState(bundleName, state);
    if (ret != ERR_OK) {
        APP_LOGE("SwitchUninstallState failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), SWITCH_UNINSTALL_STATE, "");
    }
}

static ani_object GetSignatureInfo(ani_env* env, ani_int aniUid)
{
    APP_LOGD("ani GetSignatureInfo called");
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    SignatureInfo signatureInfo;
    ErrCode ret = iBundleMgr->GetSignatureInfoByUid(aniUid, signatureInfo);
    if (ret != ERR_OK) {
        APP_LOGE("GetSignatureInfoByUid failed ret: %{public}d, uid is %{public}d", ret, aniUid);
        BusinessErrorAni::ThrowCommonError(
            env, CommonFunc::ConvertErrCode(ret), GET_SIGNATURE_INFO, GET_SIGNATURE_INFO_PERMISSIONS);
        return nullptr;
    }
    return CommonFunAni::ConvertSignatureInfo(env, signatureInfo);
}

static ani_object GetAllAppCloneBundleInfoNative(
    ani_env* env, ani_string aniBundleName, ani_int aniBundleFlags, ani_int aniUserId)
{
    APP_LOGD("ani GetAllAppCloneBundleInfoNative called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    std::vector<BundleInfo> bundleInfos;
    ErrCode ret = BundleManagerHelper::InnerGetAllAppCloneBundleInfo(
        bundleName, aniBundleFlags, aniUserId, bundleInfos);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetAllAppCloneBundleInfo failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(
            env, ret, GET_ALL_APP_CLONE_BUNDLE_INFO,
            Constants::PERMISSION_GET_BUNDLE_INFO_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }
    APP_LOGD("GetAllAppCloneBundleInfoNative bundleInfos size: %{public}zu", bundleInfos.size());

    return CommonFunAni::ConvertAniArray(env, bundleInfos, CommonFunAni::ConvertBundleInfo, aniBundleFlags);
}

static ani_object GetAllBundleInfoInstancesNative(
    ani_env* env, ani_string aniBundleName, ani_int aniBundleFlags)
{
    APP_LOGD("ani GetAllBundleInfoInstancesNative called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    std::vector<BundleInfo> bundleInfos;
    int32_t userId = Constants::UNSPECIFIED_USERID;
    ErrCode ret = BundleManagerHelper::InnerGetAllBundleInfoInstances(
        bundleName, aniBundleFlags, userId, bundleInfos);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetAllBundleInfoInstances failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(
            env, ret, GET_ALL_BUNDLE_INFO_INSTANCES, Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }
    APP_LOGD("GetAllBundleInfoInstancesNative bundleInfos size: %{public}zu", bundleInfos.size());

    return CommonFunAni::ConvertAniArray(env, bundleInfos, CommonFunAni::ConvertBundleInfo, aniBundleFlags);
}

static ani_object GetAllSharedBundleInfoNative(ani_env* env)
{
    APP_LOGD("ani GetAllSharedBundleInfoNative called");
    std::vector<SharedBundleInfo> sharedBundles;
    ErrCode ret = BundleManagerHelper::InnerGetAllSharedBundleInfo(sharedBundles);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetAllSharedBundleInfo failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(
            env, ret, GET_ALL_SHARED_BUNDLE_INFO, Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }

    return CommonFunAni::ConvertAniArray(env, sharedBundles, CommonFunAni::ConvertSharedBundleInfo);
}

static ani_object GetSharedBundleInfoNative(ani_env* env, ani_string aniBundleName, ani_string aniModuleName)
{
    APP_LOGD("ani GetSharedBundleInfoNative called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    std::string moduleName;
    if (!CommonFunAni::ParseString(env, aniModuleName, moduleName)) {
        APP_LOGE("moduleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::MODULE_NAME, TYPE_STRING);
        return nullptr;
    }
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_BUNDLENAME_EMPTY_ERROR);
        return nullptr;
    }
    if (moduleName.empty()) {
        APP_LOGE("moduleName is empty");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_MODULENAME_EMPTY_ERROR);
        return nullptr;
    }
    std::vector<SharedBundleInfo> sharedBundles;
    ErrCode ret = BundleManagerHelper::InnerGetSharedBundleInfo(bundleName, moduleName, sharedBundles);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetSharedBundleInfo failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(
            env, ret, GET_SHARED_BUNDLE_INFO, Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }

    return CommonFunAni::ConvertAniArray(env, sharedBundles, CommonFunAni::ConvertSharedBundleInfo);
}

static ani_string GetAdditionalInfo(ani_env* env, ani_string aniBundleName)
{
    APP_LOGD("ani GetAdditionalInfo called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_BUNDLENAME_EMPTY_ERROR);
        return nullptr;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_BUNDLE_SERVICE_EXCEPTION,
            RESOURCE_NAME_OF_GET_SPECIFIED_DISTRIBUTION_TYPE, Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }
    std::string additionalInfo;
    ErrCode ret = iBundleMgr->GetAdditionalInfo(bundleName, additionalInfo);
    if (ret != ERR_OK) {
        APP_LOGE("GetAdditionalInfo failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), RESOURCE_NAME_OF_GET_ADDITIONAL_INFO,
            Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }
    ani_string aniAdditionalInfo = nullptr;
    if (!CommonFunAni::StringToAniStr(env, additionalInfo, aniAdditionalInfo)) {
        APP_LOGE("StringToAniStr failed");
        return nullptr;
    }
    return aniAdditionalInfo;
}

static ani_string GetJsonProfileNative(ani_env* env, ani_enum_item aniProfileType, ani_string aniBundleName,
    ani_string aniModuleName, ani_int aniUserId)
{
    APP_LOGD("ani GetJsonProfileNative called");
    ProfileType profileType = ProfileType::INTENT_PROFILE;
    if (!EnumUtils::EnumETSToNative(env, aniProfileType, profileType)) {
        APP_LOGE("Parse profileType failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, PROFILE_TYPE, TYPE_NUMBER);
        return nullptr;
    }
    if (SUPPORTED_PROFILE_LIST.find(profileType) == SUPPORTED_PROFILE_LIST.end()) {
        APP_LOGE("JS request profile error, type is %{public}d, profile not exist", profileType);
        BusinessErrorAni::ThrowCommonError(env, ERROR_PROFILE_NOT_EXIST, PROFILE_TYPE, TYPE_NUMBER);
        return nullptr;
    }
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        BusinessErrorAni::ThrowCommonError(env, ERROR_BUNDLE_NOT_EXIST, GET_JSON_PROFILE,
            BUNDLE_PERMISSIONS_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }
    std::string moduleName;
    if (!CommonFunAni::ParseString(env, aniModuleName, moduleName)) {
        APP_LOGW("parse moduleName failed, try to get profile from entry module");
    } else if (moduleName.empty()) {
        APP_LOGE("moduleName is empty");
        BusinessErrorAni::ThrowCommonError(env, ERROR_MODULE_NOT_EXIST, GET_JSON_PROFILE,
            BUNDLE_PERMISSIONS_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }
    if (moduleName == EMPTY_STRING) {
        moduleName = "";
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    std::string profile;
    ErrCode ret = iBundleMgr->GetJsonProfile(profileType, bundleName, moduleName, profile, aniUserId);
    if (ret != ERR_OK) {
        APP_LOGE("GetJsonProfile failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), GET_JSON_PROFILE,
            BUNDLE_PERMISSIONS_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }
    ani_string aniProfile = nullptr;
    if (!CommonFunAni::StringToAniStr(env, profile, aniProfile)) {
        APP_LOGE("StringToAniStr failed");
        return nullptr;
    }
    return aniProfile;
}

static ani_object GetExtResourceNative(ani_env* env, ani_string aniBundleName)
{
    APP_LOGD("ani GetExtResourceNative called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    std::vector<std::string> moduleNames;
    ErrCode ret = BundleManagerHelper::InnerGetExtResource(bundleName, moduleNames);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetExtResource failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(
            env, ret, GET_EXT_RESOURCE, Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }
    return CommonFunAni::ConvertAniArrayString(env, moduleNames);
}

static void DisableDynamicIconNative(ani_env* env, ani_string aniBundleName, ani_object aniBundleOptions)
{
    APP_LOGD("ani DisableDynamicIconNative called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::BUNDLE_NAME, TYPE_STRING);
        return;
    }
    int32_t appIndex = 0;
    int32_t userId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    bool isDefault = CommonFunAni::ParseBundleOptions(env, aniBundleOptions, appIndex, userId);

    ErrCode ret = BundleManagerHelper::InnerDisableDynamicIcon(bundleName, appIndex, userId, isDefault);
    if (ret != ERR_OK) {
        APP_LOGE("InnerDisableDynamicIcon failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, DISABLE_DYNAMIC_ICON,
            isDefault ? Constants::PERMISSION_ACCESS_DYNAMIC_ICON : BUNDLE_ENABLE_AND_DISABLE_ALL_DYNAMIC_PERMISSIONS);
    }
}

static sptr<AAFwk::IArray> ConvertHashParamToWantParams(const std::map<std::string, std::string>& hashParam)
{
    size_t hashParamSize = hashParam.size();
    sptr<AAFwk::IArray> hashParamArray =
        new (std::nothrow) AAFwk::Array(hashParamSize, AAFwk::g_IID_IWantParams);
    if (hashParamArray != nullptr) {
        size_t hashParamIndex = 0;
        for (const auto& item : hashParam) {
            AAFwk::WantParams hashParams;
            hashParams.SetParam("key", AAFwk::String::Box(item.first));
            hashParams.SetParam("value", AAFwk::String::Box(item.second));
            OHOS::sptr<AAFwk::IWantParams> phashParams = AAFwk::WantParamWrapper::Box(hashParams);
            if (phashParams != nullptr) {
                hashParamArray->Set(hashParamIndex++, phashParams);
            }
        }
    }
    return hashParamArray;
}

static sptr<AAFwk::IArray> ConvertHapPathToArray(const std::vector<std::string>& hapPath)
{
    size_t size = hapPath.size();
    sptr<AAFwk::IArray> hapPathArray = new (std::nothrow) AAFwk::Array(size, AAFwk::g_IID_IString);
    if (hapPathArray == nullptr) {
        APP_LOGE("Create hapPathArray failed");
        return nullptr;
    }
    for (size_t i = 0; i < size; i++) {
        hapPathArray->Set(i, AAFwk::String::Box(hapPath[i]));
    }
    return hapPathArray;
}


static sptr<AAFwk::IArray> ConvertRequiredDeviceFeaturesToArray(
    const std::map<std::string, std::map<std::string, std::vector<std::string>>>& requiredDeviceFeatures)
{
    auto fillFeatureArray = [](sptr<AAFwk::IArray> featureArray, const std::vector<std::string>& features) {
        for (size_t i = 0; i < features.size(); i++) {
            featureArray->Set(i, AAFwk::String::Box(features[i]));
        }
    };

    auto buildFeatureWantParams = [&fillFeatureArray](const std::map<std::string,
            std::vector<std::string>>& featureEntries) {
        AAFwk::WantParams featureWantParams;
        for (const auto& featureEntry : featureEntries) {
            size_t featureSize = featureEntry.second.size();
            sptr<AAFwk::IArray> featureArray =
                new (std::nothrow) AAFwk::Array(featureSize, AAFwk::g_IID_IString);
            if (featureArray != nullptr) {
                fillFeatureArray(featureArray, featureEntry.second);
                featureWantParams.SetParam(featureEntry.first, featureArray);
            }
        }
        return featureWantParams;
    };

    auto addModuleToArray = [](sptr<AAFwk::IArray> targetArray, size_t& index,
        const std::string& moduleName, const AAFwk::WantParams& featureWantParams) {
        AAFwk::WantParams moduleWantParams;
        moduleWantParams.SetParam("moduleName", AAFwk::String::Box(moduleName));
        OHOS::sptr<AAFwk::IWantParams> pFeatureWantParams = AAFwk::WantParamWrapper::Box(featureWantParams);
        if (pFeatureWantParams == nullptr) {
            return;
        }
        moduleWantParams.SetParam("requiredDeviceFeature", pFeatureWantParams);

        OHOS::sptr<AAFwk::IWantParams> pModuleWantParams = AAFwk::WantParamWrapper::Box(moduleWantParams);
        if (pModuleWantParams != nullptr) {
            targetArray->Set(index++, pModuleWantParams);
        }
    };

    size_t featuresSize = requiredDeviceFeatures.size();
    sptr<AAFwk::IArray> requiredDeviceFeaturesArray =
        new (std::nothrow) AAFwk::Array(featuresSize, AAFwk::g_IID_IWantParams);
    if (requiredDeviceFeaturesArray == nullptr) {
        APP_LOGE("Create requiredDeviceFeaturesArray failed");
        return nullptr;
    }

    size_t moduleIndex = 0;
    for (const auto& moduleItem : requiredDeviceFeatures) {
        AAFwk::WantParams featureWantParams = buildFeatureWantParams(moduleItem.second);
        addModuleToArray(requiredDeviceFeaturesArray, moduleIndex, moduleItem.first, featureWantParams);
    }
    return requiredDeviceFeaturesArray;
}


static sptr<AAFwk::IArray> ConvertSharedBundleInfoToArray(
    const std::vector<SharedBundleInfo>& sharedBundleInfo)
{
    auto createSharedModuleParams = [](const SharedModuleInfo& sharedModule) {
        AAFwk::WantParams sharedModuleWantParams;
        sharedModuleWantParams.SetParam("name", AAFwk::String::Box(sharedModule.name));
        sharedModuleWantParams.SetParam("versionCode", AAFwk::Long::Box(sharedModule.versionCode));
        sharedModuleWantParams.SetParam("hapPath", AAFwk::String::Box(sharedModule.hapPath));
        return sharedModuleWantParams;
    };

    auto buildSharedModuleArray = [&createSharedModuleParams](const std::vector<SharedModuleInfo>& sharedModuleInfos) {
        size_t moduleSize = sharedModuleInfos.size();
        sptr<AAFwk::IArray> sharedModuleArray =
            new (std::nothrow) AAFwk::Array(moduleSize, AAFwk::g_IID_IWantParams);
        if (sharedModuleArray == nullptr) {
            return sharedModuleArray;
        }

        for (size_t j = 0; j < moduleSize; j++) {
            AAFwk::WantParams sharedModuleWantParams = createSharedModuleParams(sharedModuleInfos[j]);
            OHOS::sptr<AAFwk::IWantParams> pSharedModuleWantParams =
                AAFwk::WantParamWrapper::Box(sharedModuleWantParams);
            if (pSharedModuleWantParams != nullptr) {
                sharedModuleArray->Set(j, pSharedModuleWantParams);
            }
        }
        return sharedModuleArray;
    };

    auto addSharedBundleToArray = [](sptr<AAFwk::IArray> targetArray, size_t index,
        const SharedBundleInfo& sharedBundle, sptr<AAFwk::IArray> sharedModuleArray) {
        AAFwk::WantParams sharedBundleWantParams;
        sharedBundleWantParams.SetParam("name", AAFwk::String::Box(sharedBundle.name));
        sharedBundleWantParams.SetParam("sharedModuleInfos", sharedModuleArray);
        OHOS::sptr<AAFwk::IWantParams> pSharedBundleWantParams =
            AAFwk::WantParamWrapper::Box(sharedBundleWantParams);
        if (pSharedBundleWantParams != nullptr) {
            targetArray->Set(index, pSharedBundleWantParams);
        }
    };

    size_t sharedBundleSize = sharedBundleInfo.size();
    sptr<AAFwk::IArray> sharedBundleInfoArray =
        new (std::nothrow) AAFwk::Array(sharedBundleSize, AAFwk::g_IID_IWantParams);
    if (sharedBundleInfoArray == nullptr) {
        APP_LOGE("Create sharedBundleInfoArray failed");
        return nullptr;
    }

    for (size_t i = 0; i < sharedBundleSize; i++) {
        sptr<AAFwk::IArray> sharedModuleArray = buildSharedModuleArray(sharedBundleInfo[i].sharedModuleInfos);
        addSharedBundleToArray(sharedBundleInfoArray, i, sharedBundleInfo[i], sharedModuleArray);
    }
    return sharedBundleInfoArray;
}

static ani_object ConvertAppInstallExtendedInfo(ani_env* env, const AppInstallExtendedInfo& appInstallExtendedInfo)
{
    RETURN_NULL_IF_NULL(env);

    AAFwk::WantParams wantParams;

    // String properties
    wantParams.SetParam("bundleName", AAFwk::String::Box(appInstallExtendedInfo.bundleName));
    wantParams.SetParam("specifiedDistributionType",
        AAFwk::String::Box(appInstallExtendedInfo.specifiedDistributionType));
    wantParams.SetParam("installSource", AAFwk::String::Box(appInstallExtendedInfo.installSource));
    wantParams.SetParam("additionalInfo", AAFwk::String::Box(appInstallExtendedInfo.additionalInfo));

    // Long properties
    wantParams.SetParam("crowdtestDeadline",
        AAFwk::Long::Box(static_cast<int64_t>(appInstallExtendedInfo.crowdtestDeadline)));
    wantParams.SetParam("compatibleVersion",
        AAFwk::Long::Box(static_cast<int64_t>(appInstallExtendedInfo.compatibleVersion)));
    wantParams.SetParam("compatibleMinorVersion",
        AAFwk::Long::Box(static_cast<int64_t>(appInstallExtendedInfo.compatibleMinorVersion)));
    wantParams.SetParam("compatiblePatchVersion",
        AAFwk::Long::Box(static_cast<int64_t>(appInstallExtendedInfo.compatiblePatchVersion)));

    // hashParam
    sptr<AAFwk::IArray> hashParamArray =
        ConvertHashParamToWantParams(appInstallExtendedInfo.hashParam);
    if (hashParamArray == nullptr) {
        APP_LOGE("ConvertHashParamToArray failed");
        return nullptr;
    }
    wantParams.SetParam("hashParam", hashParamArray);

    // hapPath: Array<string>
    sptr<AAFwk::IArray> hapPathArray = ConvertHapPathToArray(appInstallExtendedInfo.hapPath);
    if (hapPathArray == nullptr) {
        APP_LOGE("ConvertHapPathToArray failed");
        return nullptr;
    }
    wantParams.SetParam("hapPath", hapPathArray);

    // requiredDeviceFeatures: Array<{moduleName: string, requiredDeviceFeature: WantParams}>
    sptr<AAFwk::IArray> requiredDeviceFeaturesArray =
        ConvertRequiredDeviceFeaturesToArray(appInstallExtendedInfo.requiredDeviceFeatures);
    if (requiredDeviceFeaturesArray == nullptr) {
        APP_LOGE("ConvertRequiredDeviceFeaturesToArray failed");
        return nullptr;
    }
    wantParams.SetParam("requiredDeviceFeatures", requiredDeviceFeaturesArray);

    // sharedBundleInfo: Array<SharedBundleInfo>
    sptr<AAFwk::IArray> sharedBundleInfoArray =
        ConvertSharedBundleInfoToArray(appInstallExtendedInfo.sharedBundleInfos);
    if (sharedBundleInfoArray == nullptr) {
        APP_LOGE("ConvertSharedBundleInfoToArray failed");
        return nullptr;
    }
    wantParams.SetParam("sharedBundleInfo", sharedBundleInfoArray);

    // Wrap WantParams to ani_ref, then convert to ani_object
    ani_ref wantParamRef = AppExecFwk::WrapWantParams(env, wantParams);
    if (wantParamRef == nullptr) {
        APP_LOGE("WrapWantParams failed");
        return nullptr;
    }
    return reinterpret_cast<ani_object>(wantParamRef);
}

static ani_object GetAllBundleInstallInfoNative(ani_env* env)
{
    APP_LOGD("ani GetAllBundleInstallInfoNative called");
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    std::vector<AppInstallExtendedInfo> appInstallExtendedInfos;
    ErrCode ret = iBundleMgr->GetAllAppInstallExtendedInfo(appInstallExtendedInfos);
    if (ret != ERR_OK) {
        APP_LOGE("GetAllAppInstallExtendedInfo failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            GET_ALL_INSTALL_INFO, Constants::PERMISSION_GET_INSTALLED_BUNDLE_LIST);
        return nullptr;
    }
    return CommonFunAni::ConvertAniArray(env, appInstallExtendedInfos, ConvertAppInstallExtendedInfo);
}

static ani_object GetDynamicIconInfoNative(ani_env* env, ani_string aniBundleName)
{
    APP_LOGD("ani GetDynamicIconInfoNative called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }

    std::vector<DynamicIconInfo> dynamicIconInfos;
    ErrCode ret = BundleManagerHelper::InnerGetDynamicIconInfo(bundleName, dynamicIconInfos);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetDynamicIconInfo failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, GET_DYNAMIC_ICON_INFO, BUNDLE_GET_ALL_DYNAMIC_PERMISSIONS);
        return nullptr;
    }
    return CommonFunAni::ConvertAniArray(env, dynamicIconInfos, CommonFunAni::ConvertDynamicIconInfo);
}

static ani_object GetAllDynamicIconInfoNative(ani_env* env, ani_int aniUserId)
{
    APP_LOGD("ani GetAllDynamicIconInfoNative called");
    aniUserId = (aniUserId == EMPTY_USER_ID) ? Constants::UNSPECIFIED_USERID
        : (aniUserId < 0) ? Constants::INVALID_USERID : aniUserId;
    std::vector<DynamicIconInfo> dynamicIconInfos;
    ErrCode ret = BundleManagerHelper::InnerGetAllDynamicIconInfo(aniUserId, dynamicIconInfos);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetAllDynamicIconInfo failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, GET_ALL_DYNAMIC_ICON, BUNDLE_GET_ALL_DYNAMIC_PERMISSIONS);
        return nullptr;
    }
    return CommonFunAni::ConvertAniArray(env, dynamicIconInfos, CommonFunAni::ConvertDynamicIconInfo);
}

static void VerifyAbcNative(ani_env* env, ani_object aniAbcPaths, ani_boolean aniDeleteOriginalFiles)
{
    APP_LOGD("ani VerifyAbcNative called");
    std::vector<std::string> abcPaths;
    if (!CommonFunAni::ParseStrArray(env, aniAbcPaths, abcPaths)) {
        APP_LOGE("ParseStrArray failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, VERIFY_ABC, TYPE_ARRAY);
        return;
    }
    bool flag = CommonFunAni::AniBooleanToBool(aniDeleteOriginalFiles);

    ErrCode ret = BundleManagerHelper::InnerVerify(abcPaths, flag);
    if (ret != ERR_OK) {
        APP_LOGE("InnerVerify failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, VERIFY_ABC, Constants::PERMISSION_RUN_DYN_CODE);
    }
}

static void DeleteAbcNative(ani_env* env, ani_string aniAbcPath)
{
    APP_LOGD("ani DeleteAbcNative called");
    std::string deletePath;
    if (!CommonFunAni::ParseString(env, aniAbcPath, deletePath)) {
        APP_LOGE("deletePath parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, DELETE_ABC, TYPE_STRING);
        return;
    }

    ErrCode ret = BundleManagerHelper::InnerDeleteAbc(deletePath);
    if (ret != ERR_OK) {
        APP_LOGE("InnerDeleteAbc failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, DELETE_ABC, Constants::PERMISSION_RUN_DYN_CODE);
    }
}

static ani_object GetRecoverableApplicationInfoNative(ani_env* env)
{
    APP_LOGD("ani GetRecoverableApplicationInfoNative called");
    std::vector<RecoverableApplicationInfo> recoverableApplicationInfos;
    ErrCode ret = BundleManagerHelper::InnerGetRecoverableApplicationInfo(recoverableApplicationInfos);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetRecoverableApplicationInfo failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(
            env, ret, GET_RECOVERABLE_APPLICATION_INFO, Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }

    return CommonFunAni::ConvertAniArray(
        env, recoverableApplicationInfos, CommonFunAni::ConvertRecoverableApplicationInfo);
}

static void SetAdditionalInfo(ani_env* env, ani_string aniBundleName, ani_string aniAdditionalInfo)
{
    APP_LOGD("ani SetAdditionalInfo called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::BUNDLE_NAME, TYPE_STRING);
        return;
    }
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_BUNDLENAME_EMPTY_ERROR);
        return;
    }
    std::string additionalInfo;
    if (!CommonFunAni::ParseString(env, aniAdditionalInfo, additionalInfo)) {
        APP_LOGE("additionalInfo parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, ADDITIONAL_INFO, TYPE_STRING);
        return;
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return;
    }
    ErrCode ret = iBundleMgr->SetAdditionalInfo(bundleName, additionalInfo);
    if (ret != ERR_OK) {
        APP_LOGE("SetAdditionalInfo failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), RESOURCE_NAME_OF_SET_ADDITIONAL_INFO,
            Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
    }
}

static void SetAdditionalInfoByIndex(ani_env* env, ani_string aniBundleName, ani_string aniAdditionalInfo,
    ani_int aniAppIndex)
{
    APP_LOGD("ani SetAdditionalInfoByIndex called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, Constants::BUNDLE_NAME, TYPE_STRING);
        return;
    }
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_BUNDLENAME_EMPTY_ERROR);
        return;
    }
    std::string additionalInfo;
    if (!CommonFunAni::ParseString(env, aniAdditionalInfo, additionalInfo)) {
        APP_LOGE("additionalInfo parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, ADDITIONAL_INFO, TYPE_STRING);
        return;
    }
    int32_t appIndex = static_cast<int32_t>(aniAppIndex);
    if (appIndex != Constants::DEFAULT_APP_INDEX && appIndex != Constants::DUAL_MODE_CLONE_APP_INDEX) {
        APP_LOGE("appIndex: %{public}d not in valid range", appIndex);
        BusinessErrorAni::ThrowCommonError(env, ERROR_INVALID_APPINDEX, Constants::APP_INDEX, TYPE_NUMBER);
        return;
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return;
    }
    ErrCode ret = iBundleMgr->SetAdditionalInfoByIndex(bundleName, additionalInfo, appIndex);
    if (ret != ERR_OK) {
        APP_LOGE("SetAdditionalInfoByIndex failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            RESOURCE_NAME_OF_SET_ADDITIONAL_INFO_BY_INDEX, Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
    }
}

static ani_object GetDeveloperIdsNative(ani_env* env, ani_int aniAppDistributionType)
{
    APP_LOGD("ani GetDeveloperIdsNative called");
    if (aniAppDistributionType != EMPTY_VALUE &&
        APP_DISTRIBUTION_TYPE_MAP.find(aniAppDistributionType) == APP_DISTRIBUTION_TYPE_MAP.end()) {
            APP_LOGE("request error, type %{public}d is invalid", aniAppDistributionType);
            BusinessErrorAni::ThrowEnumError(env, APP_DISTRIBUTION_TYPE, APP_DISTRIBUTION_TYPE_ENUM);
            return nullptr;
    }
    std::string distributionType = std::string { APP_DISTRIBUTION_TYPE_MAP[aniAppDistributionType] };
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    std::vector<std::string> developerIds;
    int32_t userId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    ErrCode ret = iBundleMgr->GetDeveloperIds(distributionType, developerIds, userId);
    if (ret != ERR_OK) {
        APP_LOGE(
            "GetDeveloperIds failed ret: %{public}d, appDistributionType is %{public}s", ret, distributionType.c_str());
        BusinessErrorAni::ThrowCommonError(
            env, CommonFunc::ConvertErrCode(ret), GET_DEVELOPER_IDS, Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }
    return CommonFunAni::ConvertAniArrayString(env, developerIds);
}

static ani_object GetAllPluginInfoNative(ani_env* env, ani_string aniHostBundleName, ani_int aniUserId)
{
    APP_LOGD("ani GetAllPluginInfoNative called");
    std::string hostBundleName;
    if (!CommonFunAni::ParseString(env, aniHostBundleName, hostBundleName)) {
        APP_LOGE("Plugin bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, HOST_BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }
    std::vector<PluginBundleInfo> pluginBundleInfos;
    ErrCode ret = BundleManagerHelper::InnerGetAllPluginInfo(hostBundleName, aniUserId, pluginBundleInfos);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetAllPluginInfo failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(
            env, ret, GET_ALL_PLUGIN_INFO, Constants::PERMISSION_GET_BUNDLE_INFO_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }

    return CommonFunAni::ConvertAniArray(env, pluginBundleInfos, CommonFunAni::ConvertPluginBundleInfo);
}

static void MigrateDataNative(ani_env* env, ani_object aniSourcePaths, ani_string aniDestinationPath)
{
    APP_LOGD("ani MigrateDataNative called");
    std::vector<std::string> sourcePaths;
    if (!CommonFunAni::ParseStrArray(env, aniSourcePaths, sourcePaths)) {
        APP_LOGE("ParseStrArray failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, SOURCE_PATHS, TYPE_ARRAY);
        return;
    }
    std::string destinationPath;
    if (!CommonFunAni::ParseString(env, aniDestinationPath, destinationPath)) {
        APP_LOGE("DestinationPath parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, DESTINATION_PATH, TYPE_STRING);
        return;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return;
    }

    ErrCode ret = iBundleMgr->MigrateData(sourcePaths, destinationPath);
    if (ret != ERR_OK) {
        APP_LOGE("MigrateData failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env,
            CommonFunc::ConvertErrCode(ret), MIGRATE_DATA, Constants::PERMISSION_MIGRATE_DATA);
    }
}

static ani_string GetSandboxDataDir(ani_env* env, ani_string aniBundleName, ani_int aniAppIndex)
{
    APP_LOGD("ani GetSandboxDataDir called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    bool isValidCloneAppIndex = (aniAppIndex >= Constants::MAIN_APP_INDEX &&
        aniAppIndex <= BundleFileUtil::GetCloneMaxCount()) ||
        (aniAppIndex >= Constants::CLI_SANDBOX_APP_INDEX_MIN && aniAppIndex <= Constants::CLI_SANDBOX_APP_INDEX_MAX) ||
        (aniAppIndex == Constants::DUAL_MODE_CLONE_APP_INDEX);
    if (!isValidCloneAppIndex) {
        APP_LOGE("appIndex: %{public}d not in valid range", aniAppIndex);
        BusinessErrorAni::ThrowCommonError(env, ERROR_INVALID_APPINDEX, Constants::APP_INDEX, TYPE_NUMBER);
        return nullptr;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, GET_SANDBOX_DATA_DIR_SYNC,
            Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }
    std::string sandboxDataDir;
    ErrCode ret = iBundleMgr->GetSandboxDataDir(bundleName, aniAppIndex, sandboxDataDir);
    if (ret != ERR_OK) {
        APP_LOGE("GetSandboxDataDirSync failed ret %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), GET_SANDBOX_DATA_DIR_SYNC,
            Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }

    ani_string aniSandboxDataDir = nullptr;
    if (!CommonFunAni::StringToAniStr(env, sandboxDataDir, aniSandboxDataDir)) {
        APP_LOGE("StringToAniStr failed");
        return nullptr;
    }
    return aniSandboxDataDir;
}

static ani_object GetAppCloneIdentityBySandboxDataDir(ani_env* env, ani_string aniSandboxDataDir)
{
    APP_LOGD("ani GetAppCloneIdentityBySandboxDataDir called");
    std::string sandboxDataDir;
    if (!CommonFunAni::ParseString(env, aniSandboxDataDir, sandboxDataDir)) {
        APP_LOGE("sandboxDataDir parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, SANDBOX_DATA_DIR, TYPE_STRING);
        return nullptr;
    }
    std::string bundleName;
    int32_t appIndex = 0;
    CommonFunc::GetBundleNameAndIndexBySandboxDataDir(sandboxDataDir, bundleName, appIndex);

    return CommonFunAni::ConvertAppCloneIdentity(env, bundleName, appIndex);
}

static ani_object GetAbilityInfoNative(ani_env* env, ani_string aniUri, ani_int aniAbilityFlags)
{
    APP_LOGD("ani GetAbilityInfoNative called");
    std::string uri;
    if (!CommonFunAni::ParseString(env, aniUri, uri)) {
        APP_LOGE("uri parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, URI, TYPE_STRING);
        return nullptr;
    }
    if (uri.empty()) {
        APP_LOGE("uri empty");
        BusinessErrorAni::ThrowCommonError(
            env, ERROR_ABILITY_NOT_EXIST, GET_ABILITY_INFOS, GET_ABILITYINFO_PERMISSIONS);
        return nullptr;
    }
    uint32_t flags = static_cast<uint32_t>(aniAbilityFlags);
    int32_t userId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    const ANIQuery query(uri, GET_ABILITY_INFOS, flags, userId);
    {
        std::shared_lock<std::shared_mutex> lock(g_aniCacheMutex);
        auto item = g_aniCache.find(query);
        if (item != g_aniCache.end()) {
            APP_LOGD("has cache, no need to query from host");
            return reinterpret_cast<ani_object>(item->second);
        }
    }
    std::vector<AbilityInfo> abilityInfos;
    ErrCode ret = BundleManagerHelper::InnerGetAbilityInfos(uri, flags, abilityInfos);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetAbilityInfos failed ret %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, GET_ABILITY_INFOS, GET_ABILITYINFO_PERMISSIONS);
        return nullptr;
    }
    ani_object aniAbilityInfos = CommonFunAni::ConvertAniArray(env, abilityInfos, CommonFunAni::ConvertAbilityInfo);
    if (abilityInfos.size() == EXPLICIT_QUERY_RESULT_LEN) {
        CheckToCache(env, abilityInfos[0].uid, IPCSkeleton::GetCallingUid(), query, aniAbilityInfos);
    }
    return aniAbilityInfos;
}

static void CleanBundleCacheFilesForSelfNative(ani_env* env)
{
    APP_LOGD("ani CleanBundleCacheFilesForSelf called");
    OHOS::sptr<CleanCacheCallback> cleanCacheCallback = new (std::nothrow) CleanCacheCallback();
    if (cleanCacheCallback == nullptr) {
        APP_LOGE("CleanCacheCallback is nullptr");
        return;
    }
    
    ErrCode ret = BundleManagerHelper::InnerCleanBundleCacheForSelfCallback(cleanCacheCallback);
    if (ret == ERR_OK) {
        // wait for OnCleanCacheFinished
        APP_LOGI("ani clean wait");
        if (cleanCacheCallback->WaitForCompletion()) {
            ret = cleanCacheCallback->GetErr() ? ERR_OK : ERROR_BUNDLE_SERVICE_EXCEPTION;
        } else {
            ret = ERROR_BUNDLE_SERVICE_EXCEPTION;
        }
    }
    if (ret != ERR_OK) {
        APP_LOGE("CleanBundleCacheFilesForSelf failed ret: %{public}d", ret);
    }
}

static void RecoverBackupBundleDataNative(ani_env* env,
    ani_string aniBundleName, ani_int aniUserId, ani_int aniAppIndex)
{
    APP_LOGD("ani RecoverBackupBundleData called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName %{public}s invalid", bundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return;
    }

    ErrCode ret = iBundleMgr->RecoverBackupBundleData(bundleName, aniUserId, aniAppIndex);
    if (ret != ERR_OK) {
        APP_LOGE("RecoverBackupBundleData failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env,
            CommonFunc::ConvertErrCode(ret), RECOVER_BACKUP_BUNDLE_DATA,
            Constants::PERMISSION_RECOVER_BUNDLE_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
    }
}

static void RemoveBackupBundleDataNative(ani_env* env,
    ani_string aniBundleName, ani_int aniUserId, ani_int aniAppIndex)
{
    APP_LOGD("ani RemoveBackupBundleData called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName %{public}s invalid", bundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return;
    }

    ErrCode ret = iBundleMgr->RemoveBackupBundleData(bundleName, aniUserId, aniAppIndex);
    if (ret != ERR_OK) {
        APP_LOGE("RemoveBackupBundleData failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env,
            CommonFunc::ConvertErrCode(ret), REMOVE_BACKUP_BUNDLE_DATA,
            Constants::PERMISSION_CLEAN_APPLICATION_DATA_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
    }
}

static ani_boolean IsApplicationDisableForbidden(ani_env* env,
    ani_string aniBundleName, ani_int aniUserId, ani_int aniAppIndex)
{
    APP_LOGD("ani IsApplicationDisableForbidden called");
    bool forbidden = false;
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE_NOFUNC("bundleName parse failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return forbidden;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE_NOFUNC("GetBundleMgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return forbidden;
    }
    ErrCode ret = iBundleMgr->IsApplicationDisableForbidden(bundleName, aniUserId, aniAppIndex, forbidden);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("IsApplicationDisableForbidden failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), IS_APPLICATION_DISABLE_FORBIDDEN,
            Constants::PERMISSION_GET_BUNDLE_INFO_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
    }
    return forbidden;
}

static void SetAbilityFileTypesForSelf(ani_env* env,
    ani_string aniModuleName, ani_string aniAbilityName, ani_object aniFileTypes)
{
    APP_LOGI("ANI SetAbilityFileTypesForSelf begin");
    std::string moduleName;
    if (!CommonFunAni::ParseString(env, aniModuleName, moduleName)) {
        APP_LOGE("parse moduleName failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, MODULE_NAME, TYPE_STRING);
        return;
    }
    std::string abilityName;
    if (!CommonFunAni::ParseString(env, aniAbilityName, abilityName)) {
        APP_LOGE("parse abilityName failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, ABILITY_NAME, TYPE_STRING);
        return;
    }
    std::vector<std::string> fileTypes;
    if (!CommonFunAni::ParseStrArray(env, aniFileTypes, fileTypes)) {
        APP_LOGE("parse fileTypes failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, FILE_TYPES, TYPE_ARRAY);
        return;
    }
    ANIClearCacheListener::DoClearCache();
    ErrCode ret = BundleManagerHelper::InnerSetAbilityFileTypesForSelf(moduleName, abilityName, fileTypes);
    if (ret != ERR_OK) {
        APP_LOGE("SetAbilityFileTypesForSelf failed:%{public}d", ret);
        BusinessErrorAni::ThrowCommonError(
            env, ret, SET_ABILITY_FILE_TYPES_FOR_SELF_STRING, Constants::PERMISSION_MANAGE_SELF_SKILLS);
    }
}

static ani_string GetPluginBundlePathForSelfNative(ani_env* env, ani_string aniPluginBundleName)
{
    APP_LOGD("ani GetPluginBundlePathForSelfNative called");
    std::string pluginBundleName;
    if (!CommonFunAni::ParseString(env, aniPluginBundleName, pluginBundleName)) {
        APP_LOGE("pluginBundleName %{public}s invalid", pluginBundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, PLUGIN_BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    std::string codePath;
    ErrCode ret = BundleManagerHelper::InnerGetPluginBundlePathForSelf(pluginBundleName, codePath);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetPluginBundlePathForSelf failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, ret, GET_PLUGIN_BUNDLE_PATH_FOR_SELF, "");
        return nullptr;
    }
    ani_string aniCodePath = nullptr;
    if (!CommonFunAni::StringToAniStr(env, codePath, aniCodePath)) {
        APP_LOGE("StringToAniStr failed");
        return nullptr;
    }
    return aniCodePath;
}

static ani_enum_item GetBundleInstallStatusNative(ani_env* env, ani_string aniBundleName)
{
    APP_LOGD("ani GetInstallBundleStatus called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName %{public}s invalid", bundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    BundleInstallStatus status = BundleInstallStatus::UNKNOWN_STATUS;
    ErrCode ret = BundleManagerHelper::InnerGetBundleInstallStatus(bundleName, status);
    if (ret != ERR_OK) {
        APP_LOGE("InnerGetBundleInstallStatus failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonNewError(env, ret, GET_BUNDLE_INSTALL_STATUS,
            Constants::PERMISSION_GET_BUNDLE_INFO_PRIVILEGED);
        return nullptr;
    }
    return EnumUtils::EnumNativeToETS_BundleManager_BundleInstallStatus(env, static_cast<int32_t>(status));
}

static ani_object GetBundleExtensionPolicyInfoNative(ani_env* env, ani_string aniBundleName, ani_int aniUserId)
{
    APP_LOGD("ani GetBundleExtensionPolicyInfoNative called");
    int32_t callingUid = IPCSkeleton::GetCallingUid();
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = callingUid / Constants::BASE_USER_RANGE;
    }
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("bundleName %{public}s invalid", bundleName.c_str());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    if (bundleName.empty()) {
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_BUNDLENAME_EMPTY_ERROR);
        return nullptr;
    }
 
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Get bundle mgr failed");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    DualModeBundleInfo dualModeBundleInfo;
    ErrCode ret = iBundleMgr->GetDualModeBundleInfo(bundleName, aniUserId, dualModeBundleInfo);
    if (ret != ERR_OK) {
        APP_LOGE("GetBundleInfoDualModeNative failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), GET_BUNDLE_EXTENSION_POLICY_INFO,
            Constants::PERMISSION_GET_BUNDLE_INFO_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }
    dualModeBundleInfo.bundleName = bundleName;
    ani_object objectBundleExtensionPolicyInfo = CommonFunAni::ConvertBundleExtensionPolicy(env, dualModeBundleInfo);
    return objectBundleExtensionPolicyInfo;
}

static ani_object GetAlternateIconsNative(ani_env* env)
{
    APP_LOGD("ani GetAlternateIcons called");
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Can not get iBundleMgr");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return nullptr;
    }
    std::vector<AlternateIconInfo> alternateIcons;
    ErrCode ret = iBundleMgr->GetAlternateIcons(alternateIcons);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("GetAlternateIcons failed ret:%{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), GET_ALTERNATE_ICONS, "");
        return nullptr;
    }
    return CommonFunAni::ConvertAniArray(env, alternateIcons, CommonFunAni::ConvertAlternateIconInfo);
}

static void FilterBundleListByDeviceModeDistributionPoliciesNative(ani_env* env, ani_array arrayObj)
{
    APP_LOGD("ani FilterBundleListByDeviceModeDistributionPolicies called");
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Can not get iBundleMgr");
        BusinessErrorAni::ThrowError(env, ERROR_BUNDLE_SERVICE_EXCEPTION, ERR_MSG_BUNDLE_SERVICE_EXCEPTION);
        return;
    }
    std::vector<DeviceModeDistributionPolicy> policyVec;
    if (!CommonFunAni::ParseEnumArray<DeviceModeDistributionPolicy>(env, arrayObj, policyVec)) {
        APP_LOGE_NOFUNC("FilterBundleListByDeviceModeDistributionPolicies policies parse invalid");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, PARAMETERS, CORRESPONDING_TYPE);
        return;
    }
    if (policyVec.empty() || policyVec.size() > MAX_POLICY_ARRAY_SIZE) {
        APP_LOGE_NOFUNC("FilterBundleListByDeviceModeDistributionPolicies policies size %{public}zu invalid",
            policyVec.size());
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, PARAMETERS, CORRESPONDING_TYPE);
        return;
    }
    std::set<DeviceModeDistributionPolicy> policySet(policyVec.begin(), policyVec.end());
    ErrCode ret = iBundleMgr->FilterBundleListByDeviceModeDistributionPolicies(policySet);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("FilterBundleListByDeviceModeDistributionPolicies failed ret:%{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            FILTER_BUNDLE_LIST_BY_DEVICE_MODE_DISTRIBUTION_POLICIES,
            Constants::PERMISSION_SWITCH_MULTI_MODE_BUNDLE);
    }
}

extern "C" {
ANI_EXPORT ani_status ANI_Constructor(ani_vm* vm, uint32_t* result)
{
    APP_LOGI("ANI_Constructor called");
    ani_env* env;
    ani_status res = vm->GetEnv(ANI_VERSION_1, &env);
    RETURN_ANI_STATUS_IF_NOT_OK(res, "Unsupported ANI_VERSION_1");

    auto nsName = arkts::ani_signature::Builder::BuildNamespace({"@ohos", "bundle", "bundleManager", "bundleManager"});
    ani_namespace kitNs;
    res = env->FindNamespace(nsName.Descriptor().c_str(), &kitNs);
    RETURN_ANI_STATUS_IF_NOT_OK(res, "Not found nameSpace L@ohos/bundle/bundleManager/bundleManager;");

    std::array methods = {
        ani_native_function { "setAlternateModuleEnabledNative", nullptr,
            reinterpret_cast<void*>(SetAlternateModuleEnabledNative) },
        ani_native_function { "isAlternateModuleEnabledNative", nullptr,
            reinterpret_cast<void*>(IsAlternateModuleEnabledNative) },
        ani_native_function { "isApplicationEnabledNative", nullptr,
            reinterpret_cast<void*>(IsApplicationEnabledNative) },
        ani_native_function { "getBundleInfoForSelfNative", nullptr,
            reinterpret_cast<void*>(GetBundleInfoForSelfNative) },
        ani_native_function { "getBundleInfoNative", nullptr, reinterpret_cast<void*>(GetBundleInfoNative) },
        ani_native_function { "getApplicationInfoNative", nullptr, reinterpret_cast<void*>(GetApplicationInfoNative) },
        ani_native_function { "getAllBundleInfoNative", nullptr, reinterpret_cast<void*>(GetAllBundleInfoNative) },
        ani_native_function { "getInstalledBundleListNative", nullptr,
            reinterpret_cast<void*>(GetInstalledBundleListNative) },
        ani_native_function { "getAllApplicationInfoNative", nullptr,
            reinterpret_cast<void*>(GetAllApplicationInfoNative) },
        ani_native_function { "queryAbilityInfoSyncNative", nullptr,
            reinterpret_cast<void*>(QueryAbilityInfoSyncNative) },
        ani_native_function { "getAppCloneIdentityNative", nullptr,
            reinterpret_cast<void*>(GetAppCloneIdentityNative) },
        ani_native_function { "getAppClonePreferenceNative", nullptr,
            reinterpret_cast<void*>(GetAppClonePreferenceNative) },
        ani_native_function { "setAppClonePreferenceNative", nullptr,
            reinterpret_cast<void*>(SetAppClonePreferenceNative) },
        ani_native_function { "getAbilityLabelNative", nullptr, reinterpret_cast<void*>(GetAbilityLabelNative) },
        ani_native_function { "getApplicationLabelNative", nullptr, reinterpret_cast<void*>(GetApplicationLabelNative) },
        ani_native_function { "getLaunchWantForBundleNative", nullptr,
            reinterpret_cast<void*>(GetLaunchWantForBundleNative) },
        ani_native_function { "getAppCloneBundleInfoNative", nullptr,
            reinterpret_cast<void*>(GetAppCloneBundleInfoNative) },
        ani_native_function { "getSpecifiedDistributionType", nullptr,
            reinterpret_cast<void*>(GetSpecifiedDistributionType) },
        ani_native_function { "getBundleNameByUidNative", nullptr, reinterpret_cast<void*>(GetBundleNameByUidNative) },
        ani_native_function { "queryExtensionAbilityInfoNative", nullptr,
            reinterpret_cast<void*>(QueryExtensionAbilityInfoNative) },
        ani_native_function { "queryExAbilityInfoSyncWithoutWantNative", nullptr,
            reinterpret_cast<void*>(QueryExAbilityInfoSyncWithoutWant) },
        ani_native_function { "isAbilityEnabledNative", nullptr,
            reinterpret_cast<void*>(IsAbilityEnabledNative) },
        ani_native_function { "setAbilityEnabledNative", nullptr,
            reinterpret_cast<void*>(SetAbilityEnabledNative) },
        ani_native_function { "setApplicationEnabledNative", nullptr,
            reinterpret_cast<void*>(SetApplicationEnabledNative) },
        ani_native_function { "getDynamicIconNative", nullptr, reinterpret_cast<void*>(GetDynamicIconNative) },
        ani_native_function { "queryAbilityInfoWithWantsNative", nullptr,
            reinterpret_cast<void*>(QueryAbilityInfoWithWantsNative) },
        ani_native_function { "enableDynamicIconNative", nullptr, reinterpret_cast<void*>(EnableDynamicIconNative) },
        ani_native_function { "setAlternateIconNative", nullptr, reinterpret_cast<void*>(SetAlternateIconNative) },
        ani_native_function { "getBundleArchiveInfoNative", nullptr,
            reinterpret_cast<void*>(GetBundleArchiveInfoNative) },
        ani_native_function { "getLaunchWant", nullptr, reinterpret_cast<void*>(GetLaunchWant) },
        ani_native_function { "getProfileByAbilityNative", nullptr,
            reinterpret_cast<void*>(GetProfileByAbilityNative) },
        ani_native_function { "getPermissionDefNative", nullptr, reinterpret_cast<void*>(GetPermissionDefNative) },
        ani_native_function { "cleanBundleCacheFilesNative", nullptr,
            reinterpret_cast<void*>(CleanBundleCacheFilesNative) },
        ani_native_function { "getAllBundleCacheSizeNative", nullptr,
            reinterpret_cast<void*>(GetAllBundleCacheSizeNative) },
        ani_native_function { "cleanAllBundleCacheNative", nullptr,
            reinterpret_cast<void*>(CleanAllBundleCacheNative) },
        ani_native_function { "cleanBundleCacheFilesAndGetSizeNative", nullptr,
            reinterpret_cast<void*>(CleanBundleCacheFilesWithSizeNative) },
        ani_native_function { "cleanAllBundleCacheAndGetSizeNative", nullptr,
            reinterpret_cast<void*>(CleanAllBundleCacheWithSizeNative) },
        ani_native_function { "getAppProvisionInfoNative", nullptr,
            reinterpret_cast<void*>(GetAppProvisionInfoNative) },
        ani_native_function { "getAllAppProvisionInfoNative", nullptr,
            reinterpret_cast<void*>(GetAllAppProvisionInfoNative) },
        ani_native_function { "getAppProvisionInfoInDeviceNative", nullptr,
            reinterpret_cast<void*>(GetAppProvisionInfoInDeviceNative) },
        ani_native_function { "getAllAppProvisionInfoInDeviceNative", nullptr,
            reinterpret_cast<void*>(GetAllAppProvisionInfoInDeviceNative) },
        ani_native_function { "canOpenLink", nullptr, reinterpret_cast<void*>(CanOpenLink) },
        ani_native_function { "getAllPreinstalledApplicationInfoNative", nullptr,
            reinterpret_cast<void*>(GetAllPreinstalledApplicationInfoNative) },
        ani_native_function { "getAllNewPreinstalledApplicationInfoNative", nullptr,
            reinterpret_cast<void*>(GetAllNewPreinstalledApplicationInfoNative) },
        ani_native_function { "getAllBundleInfoByDeveloperId", nullptr,
            reinterpret_cast<void*>(GetAllBundleInfoByDeveloperId) },
        ani_native_function { "switchUninstallState", nullptr, reinterpret_cast<void*>(SwitchUninstallState) },
        ani_native_function { "getSignatureInfo", nullptr, reinterpret_cast<void*>(GetSignatureInfo) },
        ani_native_function { "getAllAppCloneBundleInfoNative", nullptr,
            reinterpret_cast<void*>(GetAllAppCloneBundleInfoNative) },
        ani_native_function { "getAllBundleInfoInstancesNative", nullptr,
            reinterpret_cast<void*>(GetAllBundleInfoInstancesNative) },
        ani_native_function { "getAllSharedBundleInfoNative", nullptr,
            reinterpret_cast<void*>(GetAllSharedBundleInfoNative) },
        ani_native_function { "getAllBundleInstallInfoNative", nullptr,
            reinterpret_cast<void*>(GetAllBundleInstallInfoNative) },
        ani_native_function { "getSharedBundleInfoNative", nullptr,
            reinterpret_cast<void*>(GetSharedBundleInfoNative) },
        ani_native_function { "getAdditionalInfo", nullptr, reinterpret_cast<void*>(GetAdditionalInfo) },
        ani_native_function { "getJsonProfileNative", nullptr, reinterpret_cast<void*>(GetJsonProfileNative) },
        ani_native_function { "getExtResourceNative", nullptr, reinterpret_cast<void*>(GetExtResourceNative) },
        ani_native_function { "disableDynamicIconNative", nullptr, reinterpret_cast<void*>(DisableDynamicIconNative) },
        ani_native_function { "getDynamicIconInfoNative", nullptr, reinterpret_cast<void*>(GetDynamicIconInfoNative) },
        ani_native_function { "getAllDynamicIconInfoNative", nullptr,
            reinterpret_cast<void*>(GetAllDynamicIconInfoNative) },
        ani_native_function { "verifyAbcNative", nullptr, reinterpret_cast<void*>(VerifyAbcNative) },
        ani_native_function { "deleteAbcNative", nullptr, reinterpret_cast<void*>(DeleteAbcNative) },
        ani_native_function { "getRecoverableApplicationInfoNative", nullptr,
            reinterpret_cast<void*>(GetRecoverableApplicationInfoNative) },
        ani_native_function { "setAdditionalInfo", nullptr, reinterpret_cast<void*>(SetAdditionalInfo) },
        ani_native_function { "setAdditionalInfoByIndex", nullptr, reinterpret_cast<void*>(SetAdditionalInfoByIndex) },
        ani_native_function { "getDeveloperIdsNative", nullptr, reinterpret_cast<void*>(GetDeveloperIdsNative) },
        ani_native_function { "getAllPluginInfoNative", nullptr, reinterpret_cast<void*>(GetAllPluginInfoNative) },
        ani_native_function { "migrateDataNative", nullptr, reinterpret_cast<void*>(MigrateDataNative) },
        ani_native_function { "getSandboxDataDir", nullptr, reinterpret_cast<void*>(GetSandboxDataDir) },
        ani_native_function { "getAppCloneIdentityBySandboxDataDir", nullptr,
            reinterpret_cast<void*>(GetAppCloneIdentityBySandboxDataDir) },
        ani_native_function { "getAbilityInfoNative", nullptr, reinterpret_cast<void*>(GetAbilityInfoNative) },
        ani_native_function { "cleanBundleCacheFilesForSelfNative", nullptr,
            reinterpret_cast<void*>(CleanBundleCacheFilesForSelfNative) },
        ani_native_function { "setAbilityFileTypesForSelf", nullptr,
            reinterpret_cast<void*>(SetAbilityFileTypesForSelf) },
        ani_native_function { "getPluginBundlePathForSelfNative", nullptr,
            reinterpret_cast<void*>(GetPluginBundlePathForSelfNative) },
        ani_native_function { "recoverBackupBundleDataNative", nullptr,
            reinterpret_cast<void*>(RecoverBackupBundleDataNative) },
        ani_native_function { "removeBackupBundleDataNative", nullptr,
            reinterpret_cast<void*>(RemoveBackupBundleDataNative) },
        ani_native_function { "isApplicationDisableForbidden", nullptr,
            reinterpret_cast<void*>(IsApplicationDisableForbidden) },
        ani_native_function { "getBundleInstallStatusNative", nullptr,
            reinterpret_cast<void*>(GetBundleInstallStatusNative) },
        ani_native_function { "getAlternateIconsNative", nullptr,
            reinterpret_cast<void*>(GetAlternateIconsNative) },
        ani_native_function { "filterBundleListByDeviceModeDistributionPoliciesNative", nullptr,
            reinterpret_cast<void*>(FilterBundleListByDeviceModeDistributionPoliciesNative) },
        ani_native_function { "getCloneMaxCountNative", nullptr,
            reinterpret_cast<void*>(GetCloneMaxCountNative) },
        ani_native_function { "getThemeRefreshTimeNative", nullptr,
            reinterpret_cast<void*>(GetThemeRefreshTimeNative) },
        ani_native_function { "getBundleExtensionPolicyInfoNative", nullptr,
            reinterpret_cast<void*>(GetBundleExtensionPolicyInfoNative) },
    };

    res = env->Namespace_BindNativeFunctions(kitNs, methods.data(), methods.size());
    RETURN_ANI_STATUS_IF_NOT_OK(res, "Cannot bind native methods");

    *result = ANI_VERSION_1;

    RegisterANIClearCacheListenerAndEnv(vm);

    APP_LOGI("ANI_Constructor finished");

    return ANI_OK;
}
}

void ANIClearCacheListener::DoClearCache()
{
    std::unique_lock<std::shared_mutex> lock(g_aniCacheMutex);
    ani_env* env = nullptr;
    ani_option interopEnabled { "--interop=disable", nullptr };
    ani_options aniArgs { 1, &interopEnabled };
    bool needDetach = false;
    if (g_vm == nullptr) {
        APP_LOGE("g_vm is empty");
        return;
    }
    ani_status status = g_vm->GetEnv(ANI_VERSION_1, &env);
    if (status != ANI_OK) {
        APP_LOGW("GetEnv fail %{public}d", status);
        status = g_vm->AttachCurrentThread(&aniArgs, ANI_VERSION_1, &env);
        if (status != ANI_OK) {
            APP_LOGE("AttachCurrentThread fail %{public}d", status);
            return;
        }
        needDetach = true;
    }
    if (env == nullptr) {
        APP_LOGE("env is empty");
    } else {
        for (auto& item : g_aniCache) {
            status = env->GlobalReference_Delete(item.second);
            if (status != ANI_OK) {
                APP_LOGW("GlobalReference_Delete fail %{public}d", status);
            }
        }
    }
    if (needDetach) {
        status = g_vm->DetachCurrentThread();
        if (status != ANI_OK) {
            APP_LOGW("DetachCurrentThread fail %{public}d", status);
        }
    }
    g_aniCache.clear();
}

void ANIClearCacheListener::HandleCleanEnv(void* data)
{
    DoClearCache();
}

ANIClearCacheListener::ANIClearCacheListener(const EventFwk::CommonEventSubscribeInfo& subscribeInfo)
    : EventFwk::CommonEventSubscriber(subscribeInfo)
{}

void ANIClearCacheListener::OnReceiveEvent(const EventFwk::CommonEventData& data)
{
    DoClearCache();
}

void RegisterANIClearCacheListenerAndEnv(ani_vm* vm)
{
    std::lock_guard<std::mutex> lock(g_aniClearCacheListenerMutex);
    if (g_aniClearCacheListener != nullptr) {
        return;
    }
    EventFwk::MatchingSkills matchingSkills;
    matchingSkills.AddEvent(EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_ADDED);
    matchingSkills.AddEvent(EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_CHANGED);
    matchingSkills.AddEvent(EventFwk::CommonEventSupport::COMMON_EVENT_PACKAGE_REMOVED);
    EventFwk::CommonEventSubscribeInfo subscribeInfo(matchingSkills);
    g_aniClearCacheListener = std::make_shared<ANIClearCacheListener>(subscribeInfo);
    (void)EventFwk::CommonEventManager::SubscribeCommonEvent(g_aniClearCacheListener);
    g_vm = vm;
}
} // namespace AppExecFwk
} // namespace OHOS
