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

#include "app_log_wrapper.h"
#include <ani_signature_builder.h>
#include "bundle_errors.h"
#include "bundle_file_util.h"
#include "bundle_mgr_interface.h"
#include "bundle_mgr_proxy.h"
#include "business_error_ani.h"
#include "common_fun_ani.h"
#include "common_func.h"
#include "ipc_skeleton.h"
#include "napi_constants.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr const char* NS_NAME_SHORTCUTMANAGER = "@ohos.bundle.shortcutManager.shortcutManager";
}

static void AniAddDesktopShortcutInfo(ani_env* env, ani_object info, ani_int aniUserId)
{
    APP_LOGD("ani AddDesktopShortcutInfo called");
    ShortcutInfo shortcutInfo;
    if (!CommonFunAni::ParseShortcutInfo(env, info, shortcutInfo) ||
        !CommonFunc::CheckShortcutInfo(shortcutInfo)) {
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, INVALID_SHORTCUT_INFO_ERROR);
        APP_LOGE("Parse shortcutInfo err. userId:%{public}d", aniUserId);
        return;
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Can not get iBundleMgr");
        BusinessErrorAni::ThrowError(env, ERR_APPEXECFWK_SERVICE_NOT_READY, ADD_DESKTOP_SHORTCUT_INFO);
        return;
    }
    ErrCode ret = iBundleMgr->AddDesktopShortcutInfo(shortcutInfo, aniUserId);
    if (ret != ERR_OK) {
        APP_LOGE("AddDesktopShortcutInfo failed ret:%{public}d,userId:%{public}d", ret, aniUserId);
        BusinessErrorAni::ThrowCommonError(
            env, CommonFunc::ConvertErrCode(ret), ADD_DESKTOP_SHORTCUT_INFO,
            Constants::PERMISSION_MANAGER_SHORTCUT_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
    }
}

static void AniDeleteDesktopShortcutInfo(ani_env* env, ani_object info, ani_int aniUserId)
{
    APP_LOGD("ani DeleteDesktopShortcutInfo called");
    ShortcutInfo shortcutInfo;
    if (!CommonFunAni::ParseShortcutInfo(env, info, shortcutInfo) ||
        !CommonFunc::CheckShortcutInfo(shortcutInfo)) {
        APP_LOGE("Parse shortcutInfo err. userId:%{public}d", aniUserId);
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, INVALID_SHORTCUT_INFO_ERROR);
        return;
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Can not get iBundleMgr");
        BusinessErrorAni::ThrowError(env, ERR_APPEXECFWK_SERVICE_NOT_READY, DELETE_DESKTOP_SHORTCUT_INFO);
        return;
    }
    ErrCode ret = iBundleMgr->DeleteDesktopShortcutInfo(shortcutInfo, aniUserId);
    if (ret != ERR_OK) {
        APP_LOGE("DeleteDesktopShortcutInfo failed ret:%{public}d,userId:%{public}d", ret, aniUserId);
        BusinessErrorAni::ThrowCommonError(
            env, CommonFunc::ConvertErrCode(ret),
            DELETE_DESKTOP_SHORTCUT_INFO, Constants::PERMISSION_MANAGER_SHORTCUT);
    }
}

static void AniUpdateDesktopShortcutInfo(ani_env* env, ani_object info, ani_int aniUserId)
{
    APP_LOGI_NOFUNC("ani UpdateDesktopShortcutInfo called");
    ShortcutInfo shortcutInfo;
    if (!CommonFunAni::ParseShortcutInfo(env, info, shortcutInfo) ||
        !CommonFunc::CheckShortcutInfo(shortcutInfo)) {
        APP_LOGE_NOFUNC("Parse shortcutInfo err. userId:%{public}d", aniUserId);
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, INVALID_SHORTCUT_INFO_ERROR);
        return;
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE_NOFUNC("Can not get iBundleMgr");
        BusinessErrorAni::ThrowError(env, ERR_APPEXECFWK_SERVICE_NOT_READY, UPDATE_DESKTOP_SHORTCUT_INFO);
        return;
    }
    ErrCode ret = iBundleMgr->UpdateDesktopShortcutInfo(shortcutInfo, aniUserId);
    if (ret != ERR_OK) {
        APP_LOGE_NOFUNC("UpdateDesktopShortcutInfo failed ret:%{public}d,userId:%{public}d", ret, aniUserId);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            UPDATE_DESKTOP_SHORTCUT_INFO, PERMISSION_DYNAMIC_SHORTCUT_INFO);
    }
}

static ani_ref AniGetAllDesktopShortcutInfo(ani_env* env, ani_int aniUserId)
{
    APP_LOGD("ani GetAllDesktopShortcutInfo called");
    std::vector<ShortcutInfo> shortcutInfos;
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Can not get iBundleMgr");
        BusinessErrorAni::ThrowError(env, ERR_APPEXECFWK_SERVICE_NOT_READY, GET_ALL_DESKTOP_SHORTCUT_INFO);
        return nullptr;
    }
    ErrCode ret = iBundleMgr->GetAllDesktopShortcutInfo(aniUserId, shortcutInfos);
    if (ret != ERR_OK) {
        APP_LOGE("GetAllDesktopShortcutInfo failed ret:%{public}d,userId:%{public}d", ret, aniUserId);
        BusinessErrorAni::ThrowCommonError(
            env, CommonFunc::ConvertErrCode(ret),
            GET_ALL_DESKTOP_SHORTCUT_INFO,
            Constants::PERMISSION_MANAGER_SHORTCUT_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }
    ani_ref shortcutInfosRef = CommonFunAni::ConvertAniArray(env, shortcutInfos, CommonFunAni::ConvertShortcutInfo);
    if (shortcutInfosRef == nullptr) {
        APP_LOGE("nullptr shortcutInfosRef");
    }

    return shortcutInfosRef;
}

static void SetShortcutVisibleForSelfNative(ani_env* env, ani_string aniId, ani_boolean aniVisible)
{
    APP_LOGD("ani SetShortcutVisibleForSelf called");
    std::string shortcutId;
    if (!CommonFunAni::ParseString(env, aniId, shortcutId)) {
        APP_LOGE("parse shortcutId failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, SHORTCUT_ID, TYPE_STRING);
        return;
    }
    bool visible = CommonFunAni::AniBooleanToBool(aniVisible);

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Can not get iBundleMgr");
        BusinessErrorAni::ThrowCommonError(
            env, CommonFunc::ConvertErrCode(ERR_APPEXECFWK_SERVICE_NOT_READY), SET_SHORTCUT_VISIBLE, "");
        return;
    }
    ErrCode ret = iBundleMgr->SetShortcutVisibleForSelf(shortcutId, visible);
    if (ret != ERR_OK) {
        APP_LOGE("SetShortcutVisibleForSelf failed ret:%{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), SET_SHORTCUT_VISIBLE, "");
    }
}

static ani_object GetAllShortcutInfoForSelfNative(ani_env* env)
{
    APP_LOGD("ani GetAllShortcutInfoForSelf called");
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Can not get iBundleMgr");
        BusinessErrorAni::ThrowCommonError(
            env, ERROR_BUNDLE_SERVICE_EXCEPTION, GET_ALL_SHORTCUT_INFO_FOR_SELF, "");
        return nullptr;
    }
    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = iBundleMgr->GetAllShortcutInfoForSelf(shortcutInfos);
    if (ret != ERR_OK) {
        APP_LOGE("GetAllShortcutInfoForSelf failed ret:%{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret), GET_ALL_SHORTCUT_INFO_FOR_SELF, "");
        return nullptr;
    }
    ani_object shortcutInfosObject =
        CommonFunAni::ConvertAniArray(env, shortcutInfos, CommonFunAni::ConvertShortcutInfo);
    if (shortcutInfosObject == nullptr) {
        APP_LOGE("nullptr shortcutInfosRef");
    }
    return shortcutInfosObject;
}

static void AddDynamicShortcutInfosNative(ani_env* env, ani_object aniShortcutInfo, ani_int aniUserId)
{
#ifdef BUNDLE_FRAMEWORK_LAUNCHER
    APP_LOGD("ani AddDynamicShortcutInfosNative called");
    std::vector<ShortcutInfo> shortcutInfos;
    if (!CommonFunAni::ParseAniArray(env, aniShortcutInfo, shortcutInfos, CommonFunAni::ParseShortcutInfo)) {
        APP_LOGE("Parse aniShortcutInfo failed");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_TYPE_CHECK_ERROR);
        return;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Can not get iBundleMgr");
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ERR_APPEXECFWK_SERVICE_NOT_READY),
            ADD_DYNAMIC_SHORTCUT_INFOS, PERMISSION_DYNAMIC_SHORTCUT_INFO);
        return;
    }

    ErrCode ret = iBundleMgr->AddDynamicShortcutInfos(shortcutInfos, aniUserId);
    if (ret != ERR_OK) {
        APP_LOGE("AddDynamicShortcutInfos failed ret:%{public}d", ret);
        BusinessErrorAni::ThrowCommonNewError(env, CommonFunc::ConvertErrCode(ret),
            ADD_DYNAMIC_SHORTCUT_INFOS, PERMISSION_DYNAMIC_SHORTCUT_INFO);
    }
#else
    APP_LOGI("SystemCapability.BundleManager.BundleFramework.Launcher not supported");
    BusinessErrorAni::ThrowCommonError(env, ERROR_SYSTEM_ABILITY_NOT_FOUND, ADD_DYNAMIC_SHORTCUT_INFOS, "");
#endif
}

static void DeleteDynamicShortcutInfosNative(ani_env* env,
    ani_string aniBundleName, ani_int aniAppIndex, ani_int aniUserId, ani_object aniIds)
{
#ifdef BUNDLE_FRAMEWORK_LAUNCHER
    APP_LOGD("ani DeleteDynamicShortcutInfosNative called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("parse bundleName failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return;
    }
    std::vector<std::string> ids;
    if (!CommonFunAni::ParseStrArray(env, aniIds, ids)) {
        APP_LOGE("ParseStrArray failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, SHORTCUT_IDS, TYPE_ARRAY);
        return;
    }
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Can not get iBundleMgr");
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ERR_APPEXECFWK_SERVICE_NOT_READY),
            DELETE_DYNAMIC_SHORTCUT_INFOS, PERMISSION_DYNAMIC_SHORTCUT_INFO);
        return;
    }

    ErrCode ret = iBundleMgr->DeleteDynamicShortcutInfos(bundleName, aniAppIndex, aniUserId, ids);
    if (ret != ERR_OK) {
        APP_LOGE("DeleteDynamicShortcutInfos failed ret:%{public}d", ret);
        BusinessErrorAni::ThrowCommonNewError(env, CommonFunc::ConvertErrCode(ret),
            DELETE_DYNAMIC_SHORTCUT_INFOS, PERMISSION_DYNAMIC_SHORTCUT_INFO);
    }
#else
    APP_LOGI("SystemCapability.BundleManager.BundleFramework.Launcher not supported");
    BusinessErrorAni::ThrowCommonError(env, ERROR_SYSTEM_ABILITY_NOT_FOUND, DELETE_DYNAMIC_SHORTCUT_INFOS, "");
#endif
}

static void SetShortcutsEnabledNative(ani_env* env, ani_object aniShortcutInfo, ani_boolean aniIsEnabled)
{
#ifdef BUNDLE_FRAMEWORK_LAUNCHER
    APP_LOGD("ani SetShortcutsEnabledNative called");
    std::vector<ShortcutInfo> shortcutInfos;
    if (!CommonFunAni::ParseAniArray(env, aniShortcutInfo, shortcutInfos, CommonFunAni::ParseShortcutInfo)) {
        APP_LOGE("Parse aniShortcutInfo failed");
        BusinessErrorAni::ThrowError(env, ERROR_PARAM_CHECK_ERROR, PARAM_TYPE_CHECK_ERROR);
        return;
    }
    bool isEnabled = CommonFunAni::AniBooleanToBool(aniIsEnabled);
    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Can not get iBundleMgr");
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ERR_APPEXECFWK_SERVICE_NOT_READY),
            SET_SHORTCUTS_ENABLED, Constants::PERMISSION_MANAGER_SHORTCUT);
        return;
    }

    std::map<std::string, std::vector<std::string>> invalidShortcuts;
    ErrCode ret = iBundleMgr->SetShortcutsEnabled(shortcutInfos, isEnabled, invalidShortcuts);
    if (ret != ERR_OK) {
        APP_LOGE("SetShortcutsEnabled failed ret:%{public}d", ret);
        if (CommonFunc::ConvertErrCode(ret) == ERROR_SHORTCUT_ID_ILLEGAL_ERROR &&
            !invalidShortcuts.empty()) {
            BusinessErrorAni::ThrowCommonNewError(env, CommonFunc::ConvertErrCode(ret),
                SET_SHORTCUTS_ENABLED, Constants::PERMISSION_MANAGER_SHORTCUT,
                CommonFunc::ConvertInvalidShortcutsToString(invalidShortcuts));
            return;
        }
        BusinessErrorAni::ThrowCommonNewError(env, CommonFunc::ConvertErrCode(ret),
            SET_SHORTCUTS_ENABLED, Constants::PERMISSION_MANAGER_SHORTCUT);
    }
#else
    APP_LOGI("SystemCapability.BundleManager.BundleFramework.Launcher not supported");
    BusinessErrorAni::ThrowCommonError(env, ERROR_SYSTEM_ABILITY_NOT_FOUND, SET_SHORTCUTS_ENABLED, "");
#endif
}

static ani_object GetShortcutInfoByAbilityNative(ani_env* env, ani_string aniBundleName, ani_string aniModuleName,
    ani_string aniAbilityName, ani_int aniUserId, ani_int aniAppIndex)
{
#ifdef BUNDLE_FRAMEWORK_LAUNCHER
    APP_LOGD("ani GetShortcutInfoByAbility called");
    std::string bundleName;
    if (!CommonFunAni::ParseString(env, aniBundleName, bundleName)) {
        APP_LOGE("parse bundleName failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, BUNDLE_NAME, TYPE_STRING);
        return nullptr;
    }
    std::string moduleName;
    if (!CommonFunAni::ParseString(env, aniModuleName, moduleName)) {
        APP_LOGE("parse moduleName failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, MODULE_NAME, TYPE_STRING);
        return nullptr;
    }
    std::string abilityName;
    if (!CommonFunAni::ParseString(env, aniAbilityName, abilityName)) {
        APP_LOGE("parse abilityName failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, ABILITY_NAME, TYPE_STRING);
        return nullptr;
    }
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }

    auto iBundleMgr = CommonFunc::GetBundleMgr();
    if (iBundleMgr == nullptr) {
        APP_LOGE("Can not get iBundleMgr");
        BusinessErrorAni::ThrowCommonError(env, ERR_APPEXECFWK_SERVICE_NOT_READY, GET_SHORTCUT_INFO_BY_ABILITY,
            Constants::PERMISSION_GET_BUNDLE_INFO_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }

    std::vector<ShortcutInfo> shortcutInfos;
    ErrCode ret = iBundleMgr->GetShortcutInfoByAbility(bundleName, moduleName, abilityName,
        aniUserId, aniAppIndex, shortcutInfos);
    if (ret != ERR_OK) {
        APP_LOGE("GetShortcutInfoByAbility failed ret:%{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            GET_SHORTCUT_INFO_BY_ABILITY, Constants::PERMISSION_GET_BUNDLE_INFO_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }
    ani_object shortcutInfosObject = CommonFunAni::ConvertAniArray(env, shortcutInfos,
        CommonFunAni::ConvertShortcutInfo);
    if (shortcutInfosObject == nullptr) {
        APP_LOGE("nullptr shortcutInfosObject");
    }

    return shortcutInfosObject;
#else
    APP_LOGI("SystemCapability.BundleManager.BundleFramework.Launcher not supported");
    BusinessErrorAni::ThrowCommonError(env, ERROR_SYSTEM_ABILITY_NOT_FOUND, GET_SHORTCUT_INFO_BY_ABILITY, "");
    return nullptr;
#endif
}

static ani_boolean IsShortcutSupportedNative(ani_env* env)
{
#ifdef BUNDLE_FRAMEWORK_LAUNCHER
    APP_LOGD("ani IsShortcutSupportedNative called");
    return ANI_TRUE;
#else
    APP_LOGI("SystemCapability.BundleManager.BundleFramework.Launcher not supported");
    return ANI_FALSE;
#endif
}

static ani_int GetCloneMaxCountNative([[maybe_unused]] ani_env* env)
{
    int32_t cloneMaxCount = BundleFileUtil::GetCloneMaxCount();
    APP_LOGD("GetCloneMaxCount: %{public}d", cloneMaxCount);
    return static_cast<ani_int>(cloneMaxCount);
}

extern "C" {
ANI_EXPORT ani_status ANI_Constructor(ani_vm* vm, uint32_t* result)
{
    APP_LOGI("ANI_Constructor shortcutManager called");
    ani_env* env;
    ani_status status = vm->GetEnv(ANI_VERSION_1, &env);
    RETURN_ANI_STATUS_IF_NOT_OK(status, "Unsupported ANI_VERSION_1");

    arkts::ani_signature::Namespace nsName = arkts::ani_signature::Builder::BuildNamespace(NS_NAME_SHORTCUTMANAGER);
    ani_namespace kitNs = nullptr;
    status = env->FindNamespace(nsName.Descriptor().c_str(), &kitNs);
    if (status != ANI_OK) {
        APP_LOGE("FindNamespace: %{public}s fail with %{public}d", NS_NAME_SHORTCUTMANAGER, status);
        return status;
    }

    std::array methods = {
        ani_native_function { "addDesktopShortcutInfoNative", nullptr,
            reinterpret_cast<void*>(AniAddDesktopShortcutInfo) },
        ani_native_function { "deleteDesktopShortcutInfoNative", nullptr,
            reinterpret_cast<void*>(AniDeleteDesktopShortcutInfo) },
        ani_native_function { "updateDesktopShortcutInfoNative", nullptr,
            reinterpret_cast<void*>(AniUpdateDesktopShortcutInfo) },
        ani_native_function { "getAllDesktopShortcutInfoNative", nullptr,
            reinterpret_cast<void*>(AniGetAllDesktopShortcutInfo) },
        ani_native_function { "setShortcutVisibleForSelfNative", nullptr,
            reinterpret_cast<void*>(SetShortcutVisibleForSelfNative) },
        ani_native_function { "getAllShortcutInfoForSelfNative", nullptr,
            reinterpret_cast<void*>(GetAllShortcutInfoForSelfNative) },
        ani_native_function { "addDynamicShortcutInfosNative", nullptr,
            reinterpret_cast<void*>(AddDynamicShortcutInfosNative) },
        ani_native_function { "deleteDynamicShortcutInfosNative", nullptr,
            reinterpret_cast<void*>(DeleteDynamicShortcutInfosNative) },
        ani_native_function { "setShortcutsEnabledNative", nullptr,
            reinterpret_cast<void*>(SetShortcutsEnabledNative) },
        ani_native_function { "getShortcutInfoByAbilityNative", nullptr,
            reinterpret_cast<void*>(GetShortcutInfoByAbilityNative) },
        ani_native_function { "isShortcutSupportedNative", nullptr,
            reinterpret_cast<void*>(IsShortcutSupportedNative) },
        ani_native_function { "getCloneMaxCountNative", nullptr,
            reinterpret_cast<void*>(GetCloneMaxCountNative) },
    };

    status = env->Namespace_BindNativeFunctions(kitNs, methods.data(), methods.size());
    if (status != ANI_OK) {
        APP_LOGE("Namespace_BindNativeFunctions: %{public}s fail with %{public}d", NS_NAME_SHORTCUTMANAGER, status);
        return status;
    }

    *result = ANI_VERSION_1;

    APP_LOGI("ANI_Constructor finished");

    return ANI_OK;
}
}
} // AppExecFwk
} // OHOS