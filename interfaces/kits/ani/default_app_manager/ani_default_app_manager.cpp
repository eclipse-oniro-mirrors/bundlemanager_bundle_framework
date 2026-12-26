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

#include <ani_signature_builder.h>

#include <map>
#include <string>

#include "app_log_wrapper.h"
#include "bundle_errors.h"
#include "bundle_mgr_interface.h"
#include "business_error_ani.h"
#include "common_func.h"
#include "common_fun_ani.h"
#include "ipc_skeleton.h"
#include "napi_constants.h"

namespace OHOS {
namespace AppExecFwk {
using namespace OHOS::AAFwk;
namespace {
constexpr const char* NS_NAME_DEFAULTAPPMANAGER = "@ohos.bundle.defaultAppManager.defaultAppManager";
constexpr const char* APPLICATIONTYPE_CLASSNAME = "@ohos.bundle.defaultAppManager.defaultAppManager.ApplicationType";
constexpr const char* MAP_CLASS_NAME = "std.core.Map";
constexpr const char* MAP_CONSTRUCTOR_NAME = "<ctor>";
constexpr const char* MAP_CONSTRUCTOR_SIGNATURE =
    "X{C{std.core.Iterable}C{std.core.Null}C{std.core.ReadonlyArray}}:";
constexpr const char* MAP_SET_METHOD_NAME = "set";
constexpr const char* MAP_SET_METHOD_SIGNATURE = "YY:C{std.core.Map}";
} // namespace

static bool ParseType(ani_env *env, ani_string aniType, std::string& result)
{
    if (!CommonFunAni::ParseString(env, aniType, result)) {
        APP_LOGE("parse type failed");
        return false;
    }
    if (TYPE_MAPPING.find(result) != TYPE_MAPPING.end()) {
        result = TYPE_MAPPING.at(result);
    }
    return true;
}

static ani_boolean AniIsDefaultApplication(ani_env *env, ani_string aniType, ani_boolean aniIsSync)
{
    APP_LOGD("ani IsDefaultApplication called");
    std::string type;
    if (!ParseType(env, aniType, type)) {
        APP_LOGE("type invalid");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, TYPE_CHECK, TYPE_STRING);
        return false;
    }
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);

    auto defaultAppProxy = CommonFunc::GetDefaultAppProxy();
    if (defaultAppProxy == nullptr) {
        APP_LOGE("defaultAppProxy is null");
        BusinessErrorAni::ThrowCommonError(env, ERROR_BUNDLE_SERVICE_EXCEPTION,
            isSync ? IS_DEFAULT_APPLICATION_SYNC : IS_DEFAULT_APPLICATION, "");
        return false;
    }

    bool isDefaultApp = false;
    ErrCode ret = defaultAppProxy->IsDefaultApplication(type, isDefaultApp);
    if (ret != ERR_OK) {
        APP_LOGE("IsDefaultApplication failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            isSync ? IS_DEFAULT_APPLICATION_SYNC : IS_DEFAULT_APPLICATION, "");
        return false;
    }

    return CommonFunAni::BoolToAniBoolean(isDefaultApp);
}

static ani_object AniGetDefaultApplication(ani_env *env,
    ani_string aniType, ani_int aniUserId, ani_boolean aniIsSync)
{
    APP_LOGD("ani GetDefaultApplication called");
    std::string type;
    if (!ParseType(env, aniType, type)) {
        APP_LOGE("type invalid");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, TYPE_CHECK, TYPE_STRING);
        return nullptr;
    }
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    auto defaultAppProxy = CommonFunc::GetDefaultAppProxy();
    if (defaultAppProxy == nullptr) {
        APP_LOGE("defaultAppProxy is null");
        BusinessErrorAni::ThrowCommonError(env, ERROR_BUNDLE_SERVICE_EXCEPTION,
            isSync ? GET_DEFAULT_APPLICATION_SYNC : GET_DEFAULT_APPLICATION,
            isSync ? "" : PERMISSION_GET_DEFAULT_APPLICATION_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }

    BundleInfo bundleInfo;
    ErrCode ret = defaultAppProxy->GetDefaultApplication(aniUserId, type, bundleInfo);
    if (ret != ERR_OK) {
        APP_LOGE("GetDefaultApplication failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            isSync ? GET_DEFAULT_APPLICATION_SYNC : GET_DEFAULT_APPLICATION,
            PERMISSION_GET_DEFAULT_APPLICATION_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }

    return CommonFunAni::ConvertDefaultAppBundleInfo(env, bundleInfo);
}

static ani_object AniGetDefaultApplicationCandidates(ani_env *env,
    ani_string aniType, ani_int aniAbilityFlags, ani_int aniUserId)
{
    APP_LOGD("ani GetDefaultApplicationCandidates called");
    std::string type;
    if (!ParseType(env, aniType, type)) {
        APP_LOGE("type invalid");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, TYPE_CHECK, TYPE_STRING);
        return nullptr;
    }
    int32_t abilityFlags = static_cast<int32_t>(aniAbilityFlags);
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }
    auto defaultAppProxy = CommonFunc::GetDefaultAppProxy();
    if (defaultAppProxy == nullptr) {
        APP_LOGE("defaultAppProxy is null");
        BusinessErrorAni::ThrowCommonError(env, ERROR_BUNDLE_SERVICE_EXCEPTION,
            GET_DEFAULT_APPLICATION_CANDIDATES,
            Constants::PERMISSION_GET_BUNDLE_INFO_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }

    std::vector<AbilityInfo> abilityInfos;
    ErrCode ret = defaultAppProxy->GetDefaultApplicationCandidates(
        aniUserId, type, abilityFlags, abilityInfos);
    if (ret != ERR_OK) {
        APP_LOGE("GetDefaultApplicationCandidates failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            GET_DEFAULT_APPLICATION_CANDIDATES,
            Constants::PERMISSION_GET_BUNDLE_INFO_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return nullptr;
    }

    return CommonFunAni::ConvertAniArray(env, abilityInfos, CommonFunAni::ConvertAbilityInfo);
}

static ani_object ConvertPresetBundleInfoMap(ani_env *env, const std::map<std::string, BundleInfo> &bundleInfos)
{
    ani_class cls = nullptr;
    if (env->FindClass(MAP_CLASS_NAME, &cls) != ANI_OK || cls == nullptr) {
        APP_LOGE("FindClass std.core.Map failed");
        return nullptr;
    }
    ani_method mapCtor = nullptr;
    if (env->Class_FindMethod(cls, MAP_CONSTRUCTOR_NAME, MAP_CONSTRUCTOR_SIGNATURE, &mapCtor) != ANI_OK) {
        APP_LOGE("Find Map ctor failed");
        return nullptr;
    }
    ani_ref undefinedArg = nullptr;
    if (env->GetUndefined(&undefinedArg) != ANI_OK) {
        APP_LOGE("GetUndefined failed");
        return nullptr;
    }
    ani_object aniMap = nullptr;
    if (env->Object_New(cls, mapCtor, &aniMap, undefinedArg) != ANI_OK || aniMap == nullptr) {
        APP_LOGE("Map Object_New failed");
        return nullptr;
    }
    ani_method setMethod = nullptr;
    if (env->Class_FindMethod(cls, MAP_SET_METHOD_NAME, MAP_SET_METHOD_SIGNATURE, &setMethod) != ANI_OK) {
        APP_LOGE("Find Map set failed");
        return nullptr;
    }
    ani_class enumCls = nullptr;
    static const std::string enumClassName =
        arkts::ani_signature::Builder::BuildClass(APPLICATIONTYPE_CLASSNAME).Descriptor();
    if (env->FindClass(enumClassName.c_str(), &enumCls) != ANI_OK || enumCls == nullptr) {
        APP_LOGE("FindClass ApplicationType failed");
        return nullptr;
    }
    for (const auto &item : bundleInfos) {
        ani_static_field keyField {};
        if (env->Class_FindStaticField(enumCls, item.first.c_str(), &keyField) != ANI_OK) {
            APP_LOGE("Find ApplicationType.%{public}s failed", item.first.c_str());
            return nullptr;
        }
        ani_ref key = nullptr;
        if (env->Class_GetStaticField_Ref(enumCls, keyField, &key) != ANI_OK || key == nullptr) {
            APP_LOGE("Get ApplicationType.%{public}s failed", item.first.c_str());
            return nullptr;
        }
        ani_object value = CommonFunAni::ConvertDefaultAppBundleInfo(env, item.second);
        if (value == nullptr) {
            APP_LOGE("ConvertDefaultAppBundleInfo failed");
            return nullptr;
        }
        ani_ref setResult = nullptr;
        if (env->Object_CallMethod_Ref(aniMap, setMethod, &setResult, key, value) != ANI_OK) {
            APP_LOGE("Map set failed");
            return nullptr;
        }
    }
    return aniMap;
}

static ani_object AniGetPresetDefaultApplications(ani_env *env, ani_string aniAppType, ani_boolean aniHasAppType)
{
    APP_LOGD("ani GetPresetDefaultApplications called");
    bool hasAppType = CommonFunAni::AniBooleanToBool(aniHasAppType);
    std::string appType;
    if (hasAppType && !ParseType(env, aniAppType, appType)) {
        APP_LOGE("appType invalid");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, TYPE_CHECK, TYPE_STRING);
        return nullptr;
    }
    if (hasAppType && appType.empty()) {
        APP_LOGE("appType is empty");
        BusinessErrorAni::ThrowError(env, ERROR_INVALID_TYPE, "The specified type is invalid");
        return nullptr;
    }
    auto defaultAppProxy = CommonFunc::GetDefaultAppProxy();
    if (defaultAppProxy == nullptr) {
        APP_LOGE("defaultAppProxy is null");
        BusinessErrorAni::ThrowCommonError(env, ERROR_BUNDLE_SERVICE_EXCEPTION,
            GET_PRESET_DEFAULT_APPLICATIONS, Constants::PERMISSION_GET_DEFAULT_APPLICATION);
        return nullptr;
    }

    std::map<std::string, BundleInfo> bundleInfos;
    ErrCode ret = defaultAppProxy->GetPresetDefaultApplications(appType, bundleInfos);
    if (ret != ERR_OK) {
        APP_LOGE("GetPresetDefaultApplications failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            GET_PRESET_DEFAULT_APPLICATIONS, Constants::PERMISSION_GET_DEFAULT_APPLICATION);
        return nullptr;
    }

    ani_object result = ConvertPresetBundleInfoMap(env, bundleInfos);
    if (result == nullptr) {
        APP_LOGE("ConvertPresetBundleInfoMap failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_BUNDLE_SERVICE_EXCEPTION,
            GET_PRESET_DEFAULT_APPLICATIONS, Constants::PERMISSION_GET_DEFAULT_APPLICATION);
        return nullptr;
    }
    return result;
}

static void AniSetDefaultApplication(ani_env *env,
    ani_string aniType, ani_object aniElementName, ani_int aniUserId, ani_boolean aniIsSync)
{
    APP_LOGD("ani SetDefaultApplication called");
    std::string type;
    if (!ParseType(env, aniType, type)) {
        APP_LOGE("type invalid");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, TYPE_CHECK, TYPE_STRING);
        return;
    }
    ElementName elementName;
    if (!CommonFunAni::ParseElementName(env, aniElementName, elementName)) {
        APP_LOGE("Parse ElementName failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, ELEMENT_NAME, TYPE_OBJECT);
        return;
    }
    Want want;
    want.SetElement(elementName);
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    auto defaultAppProxy = CommonFunc::GetDefaultAppProxy();
    if (defaultAppProxy == nullptr) {
        APP_LOGE("defaultAppProxy is null");
        BusinessErrorAni::ThrowCommonError(env, ERROR_BUNDLE_SERVICE_EXCEPTION,
            isSync ? SET_DEFAULT_APPLICATION_SYNC : SET_DEFAULT_APPLICATION,
            isSync ? "" : PERMISSION_SET_DEFAULT_APPLICATION_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return;
    }

    ErrCode ret = defaultAppProxy->SetDefaultApplication(aniUserId, type, want);
    if (ret != ERR_OK) {
        APP_LOGE("SetDefaultApplication failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            isSync ? SET_DEFAULT_APPLICATION_SYNC : SET_DEFAULT_APPLICATION,
            PERMISSION_SET_DEFAULT_APPLICATION_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
    }
}

static void AniResetDefaultApplication(ani_env *env, ani_string aniType, ani_int aniUserId, ani_boolean aniIsSync)
{
    APP_LOGD("ani ResetDefaultApplication called");
    std::string type;
    if (!ParseType(env, aniType, type)) {
        APP_LOGE("type invalid");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, TYPE_CHECK, TYPE_STRING);
        return;
    }
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }
    bool isSync = CommonFunAni::AniBooleanToBool(aniIsSync);
    auto defaultAppProxy = CommonFunc::GetDefaultAppProxy();
    if (defaultAppProxy == nullptr) {
        APP_LOGE("defaultAppProxy is null");
        BusinessErrorAni::ThrowCommonError(env, ERROR_BUNDLE_SERVICE_EXCEPTION,
            isSync ? RESET_DEFAULT_APPLICATION_SYNC : RESET_DEFAULT_APPLICATION,
            isSync ? "" : PERMISSION_SET_DEFAULT_APPLICATION_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
        return;
    }

    ErrCode ret = defaultAppProxy->ResetDefaultApplication(aniUserId, type);
    if (ret != ERR_OK) {
        APP_LOGE("ResetDefaultApplication failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonError(env, CommonFunc::ConvertErrCode(ret),
            isSync ? RESET_DEFAULT_APPLICATION_SYNC : RESET_DEFAULT_APPLICATION,
            PERMISSION_SET_DEFAULT_APPLICATION_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
    }
}

static void AniSetDefaultApplicationForAppClone(ani_env *env,
    ani_string aniType, ani_object aniElementName, ani_int aniAppIndex, ani_int aniUserId)
{
    APP_LOGD("ani SetDefaultApplicationForAppClone called");
    std::string type;
    if (!ParseType(env, aniType, type)) {
        APP_LOGE("type invalid");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, TYPE_CHECK, TYPE_STRING);
        return;
    }
    ElementName elementName;
    if (!CommonFunAni::ParseElementName(env, aniElementName, elementName)) {
        APP_LOGE("Parse ElementName failed");
        BusinessErrorAni::ThrowCommonError(env, ERROR_PARAM_CHECK_ERROR, ELEMENT_NAME, TYPE_OBJECT);
        return;
    }
    Want want;
    want.SetElement(elementName);
    if (aniUserId == EMPTY_USER_ID) {
        aniUserId = IPCSkeleton::GetCallingUid() / Constants::BASE_USER_RANGE;
    }
    auto defaultAppProxy = CommonFunc::GetDefaultAppProxy();
    if (defaultAppProxy == nullptr) {
        APP_LOGE("defaultAppProxy is null");
        BusinessErrorAni::ThrowCommonError(env, ERROR_BUNDLE_SERVICE_EXCEPTION,
            SET_DEFAULT_APPLICATION_FOR_APP_CLONE, "");
        return;
    }
    ErrCode ret = defaultAppProxy->SetDefaultApplicationForAppClone(aniUserId, aniAppIndex, type, want);
    if (ret != ERR_OK) {
        APP_LOGE("SetDefaultApplicationForAppClone failed ret: %{public}d", ret);
        BusinessErrorAni::ThrowCommonNewError(env, CommonFunc::ConvertErrCode(ret),
            SET_DEFAULT_APPLICATION_FOR_APP_CLONE,
            PERMISSION_SET_DEFAULT_APPLICATION_AND_INTERACT_ACROSS_LOCAL_ACCOUNTS);
    }
}

extern "C" {
ANI_EXPORT ani_status ANI_Constructor(ani_vm* vm, uint32_t* result)
{
    APP_LOGI("ANI_Constructor defaultAppManager called");
    ani_env* env;
    ani_status status = vm->GetEnv(ANI_VERSION_1, &env);
    RETURN_ANI_STATUS_IF_NOT_OK(status, "Unsupported ANI_VERSION_1");

    arkts::ani_signature::Namespace nsName = arkts::ani_signature::Builder::BuildNamespace(NS_NAME_DEFAULTAPPMANAGER);
    ani_namespace kitNs = nullptr;
    status = env->FindNamespace(nsName.Descriptor().c_str(), &kitNs);
    if (status != ANI_OK) {
        APP_LOGE("FindNamespace: %{public}s fail with %{public}d", NS_NAME_DEFAULTAPPMANAGER, status);
        return status;
    }

    std::array methods = {
        ani_native_function { "isDefaultApplicationNative", nullptr, reinterpret_cast<void*>(AniIsDefaultApplication) },
        ani_native_function { "getDefaultApplicationNative", nullptr,
            reinterpret_cast<void*>(AniGetDefaultApplication) },
        ani_native_function { "getDefaultApplicationCandidatesNative", nullptr,
            reinterpret_cast<void*>(AniGetDefaultApplicationCandidates) },
        ani_native_function { "getPresetDefaultApplicationsNative", nullptr,
            reinterpret_cast<void*>(AniGetPresetDefaultApplications) },
        ani_native_function { "setDefaultApplicationNative", nullptr,
            reinterpret_cast<void*>(AniSetDefaultApplication) },
        ani_native_function { "resetDefaultApplicationNative", nullptr,
            reinterpret_cast<void*>(AniResetDefaultApplication) },
        ani_native_function { "setDefaultApplicationForAppCloneNative", nullptr,
            reinterpret_cast<void*>(AniSetDefaultApplicationForAppClone) }
    };

    status = env->Namespace_BindNativeFunctions(kitNs, methods.data(), methods.size());
    if (status != ANI_OK) {
        APP_LOGE(
            "Namespace_BindNativeFunctions: %{public}s fail with %{public}d", NS_NAME_DEFAULTAPPMANAGER, status);
        return status;
    }

    *result = ANI_VERSION_1;

    APP_LOGI("ANI_Constructor finished");

    return ANI_OK;
}
}
} // AppExecFwk
} // OHOS