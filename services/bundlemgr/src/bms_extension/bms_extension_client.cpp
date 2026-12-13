/*
 * Copyright (c) 2023-2025 Huawei Device Co., Ltd.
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
#include "app_log_tag_wrapper.h"
#include "bms_extension_client.h"
#include "bundle_mgr_service.h"
#include "hitrace_meter.h"

namespace OHOS {
namespace AppExecFwk {
BmsExtensionClient::BmsExtensionClient()
{
    APP_LOGD("create");
    bmsExtensionImpl_ = std::make_shared<BmsExtensionDataMgr>();
}

ErrCode BmsExtensionClient::QueryLauncherAbility(const Want &want, int32_t userId,
    std::vector<AbilityInfo> &abilityInfos) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "start to query launcher abilities from bms extension");
    auto dataMgr = GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_W(BMS_TAG_QUERY, "dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (userId != Constants::ALL_USERID) {
        int32_t requestUserId = dataMgr->GetUserId(userId);
        if (requestUserId == Constants::INVALID_USERID) {
            return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
        }
    }

    std::string bundleName = want.GetElement().GetBundleName();
    InnerBundleInfo info;
    if (!bundleName.empty() && dataMgr->QueryInnerBundleInfo(bundleName, info)) {
        LOG_D(BMS_TAG_QUERY, "bundle %{public}s exist no need to query bms ext", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    if (bmsExtensionImpl_ == nullptr) {
        LOG_W(BMS_TAG_QUERY, "bmsExtensionImpl_ is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode res = bmsExtensionImpl_->QueryAbilityInfos(want, userId, abilityInfos);
    if (res != ERR_OK) {
        APP_LOGW_NOFUNC("query launcher_ext code %{public}d", res);
        return res;
    }
    for_each(abilityInfos.begin(), abilityInfos.end(), [this](auto &info) {
        // if labelId and label of abilityInfo is 0 or empty, replacing them by utilizing the corresponding
        // elements of applicationInfo
        ModifyLauncherAbilityInfo(info);
    });
    return ERR_OK;
}

ErrCode BmsExtensionClient::QueryAbilityInfos(const Want &want, int32_t flags, int32_t userId,
    std::vector<AbilityInfo> &abilityInfos, bool isNewVersion) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "start to query abilityInfos from bms extension");
    auto dataMgr = GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_W(BMS_TAG_QUERY, "dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (userId != Constants::ALL_USERID) {
        int32_t requestUserId = dataMgr->GetUserId(userId);
        if (requestUserId == Constants::INVALID_USERID) {
            return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
        }
    }

    std::string bundleName = want.GetElement().GetBundleName();
    InnerBundleInfo info;
    if (!bundleName.empty() && dataMgr->QueryInnerBundleInfo(bundleName, info)) {
        LOG_D(BMS_TAG_QUERY, "bundle %{public}s exist no need to query bms ext", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    if (bmsExtensionImpl_ == nullptr) {
        LOG_W(BMS_TAG_QUERY, "bmsExtensionImpl_ is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode res = bmsExtensionImpl_->QueryAbilityInfosWithFlag(want, flags, userId, abilityInfos, isNewVersion);
    if (res != ERR_OK) {
        APP_LOGW_NOFUNC("query abilitys_ext code %{public}d", res);
        return res;
    }
    if (abilityInfos.empty()) {
        LOG_D(BMS_TAG_QUERY, "no ability info can be found from bms extension");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    return ERR_OK;
}

ErrCode BmsExtensionClient::QueryExtensionAbilityInfos(const Want &want, int32_t flags, int32_t userId,
    std::vector<ExtensionAbilityInfo> &extensionInfos) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "start to query extensionAbilityInfos from bms extension");
    auto dataMgr = GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_W(BMS_TAG_QUERY, "dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (userId != Constants::ALL_USERID) {
        int32_t requestUserId = dataMgr->GetUserId(userId);
        if (requestUserId == Constants::INVALID_USERID) {
            return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
        }
        userId = requestUserId;
    }

    std::string bundleName = want.GetElement().GetBundleName();
    InnerBundleInfo info;
    if (!bundleName.empty() && dataMgr->QueryInnerBundleInfo(bundleName, info)) {
        LOG_D(BMS_TAG_QUERY, "bundle %{public}s exist no need to query bms ext", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }

    if (bmsExtensionImpl_ == nullptr) {
        LOG_W(BMS_TAG_QUERY, "bmsExtensionImpl_ is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode res = bmsExtensionImpl_->QueryExtensionAbilityInfos(want, flags, userId, extensionInfos);
    if (res != ERR_OK) {
        APP_LOGW_NOFUNC("query extensions_ext code %{public}d", res);
        return res;
    }
    if (extensionInfos.empty()) {
        LOG_D(BMS_TAG_QUERY, "no extension info can be found from bms extension");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    return ERR_OK;
}

ErrCode BmsExtensionClient::BatchQueryAbilityInfos(const std::vector<Want> &wants, int32_t flags, int32_t userId,
    std::vector<AbilityInfo> &abilityInfos, bool isNewVersion) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("start to query abilityInfos from bms extension");
    auto dataMgr = GetDataMgr();
    if (dataMgr == nullptr) {
        APP_LOGW("dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (userId != Constants::ALL_USERID) {
        int32_t requestUserId = dataMgr->GetUserId(userId);
        if (requestUserId == Constants::INVALID_USERID) {
            return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
        }
    }

    for (size_t i = 0; i < wants.size(); i++) {
        std::vector<AbilityInfo> tmpAbilityInfos;
        std::string bundleName = wants[i].GetElement().GetBundleName();
        InnerBundleInfo info;
        if (!bundleName.empty() && dataMgr->QueryInnerBundleInfo(bundleName, info)) {
            LOG_D(BMS_TAG_QUERY, "bundle %{public}s exist no need to query bms ext", bundleName.c_str());
            return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
        }

        if (bmsExtensionImpl_ == nullptr) {
            APP_LOGW("bmsExtensionImpl_ is nullptr");
            return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
        }
        ErrCode res = bmsExtensionImpl_->QueryAbilityInfosWithFlag(wants[i], flags, userId, tmpAbilityInfos,
            isNewVersion);
        if (res != ERR_OK) {
            APP_LOGW_NOFUNC("query batch_abilitys_ext code %{public}d", res);
            return res;
        }
        abilityInfos.insert(abilityInfos.end(), tmpAbilityInfos.begin(), tmpAbilityInfos.end());
    }

    if (abilityInfos.empty()) {
        APP_LOGD("no ability info can be found from bms extension");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }
    return ERR_OK;
}

ErrCode BmsExtensionClient::QueryAbilityInfo(const Want &want, int32_t flags, int32_t userId,
    AbilityInfo &abilityInfo, bool isNewVersion) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "start to query abilityInfo from bms extension");
    std::vector<AbilityInfo> abilityInfos;
    ErrCode res = QueryAbilityInfos(want, flags, userId, abilityInfos, isNewVersion);
    if (res != ERR_OK) {
        LOG_D(BMS_TAG_QUERY, "query ability info failed due to error code %{public}d", res);
        return res;
    }
    if (abilityInfos.empty()) {
        LOG_D(BMS_TAG_QUERY, "no ability info can be found from bms extension");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }

    abilityInfo = abilityInfos[0];
    return ERR_OK;
}

ErrCode BmsExtensionClient::GetBundleInfos(
    int32_t flags, std::vector<BundleInfo> &bundleInfos, int32_t userId, bool isNewVersion) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "start to query bundle infos from bms extension");
    if (userId != Constants::ALL_USERID) {
        auto dataMgr = GetDataMgr();
        if (dataMgr == nullptr) {
            LOG_W(BMS_TAG_QUERY, "dataMgr is nullptr");
            return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
        }
        int32_t requestUserId = dataMgr->GetUserId(userId);
        if (requestUserId == Constants::INVALID_USERID) {
            return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
        }
    }
    if (bmsExtensionImpl_ == nullptr) {
        LOG_W(BMS_TAG_QUERY, "bmsExtensionImpl_ is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode res = bmsExtensionImpl_->GetBundleInfos(flags, bundleInfos, userId, isNewVersion);
    if (res != ERR_OK) {
        APP_LOGW_NOFUNC("query bundle_exts err code %{public}d", res);
        return res;
    }

    return ERR_OK;
}

ErrCode BmsExtensionClient::GetBundleInfo(const std::string &bundleName, int32_t flags,
    BundleInfo &bundleInfo, int32_t userId, bool isNewVersion) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "start to query bundle info from bms extension");
    auto dataMgr = GetDataMgr();
    if (dataMgr == nullptr) {
        LOG_W(BMS_TAG_QUERY, "dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (userId != Constants::ALL_USERID) {
        int32_t requestUserId = dataMgr->GetUserId(userId);
        if (requestUserId == Constants::INVALID_USERID) {
            return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
        }
    }
    InnerBundleInfo info;
    if (dataMgr->QueryInnerBundleInfo(bundleName, info)) {
        LOG_D(BMS_TAG_QUERY, "bundle %{public}s exist no need to query bms ext", bundleName.c_str());
        return ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    }

    if (bmsExtensionImpl_ == nullptr) {
        LOG_W(BMS_TAG_QUERY, "bmsExtensionImpl_ is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode res = bmsExtensionImpl_->GetBundleInfo(bundleName, flags, userId, bundleInfo, isNewVersion);
    if (res != ERR_OK) {
        LOG_NOFUNC_E(BMS_TAG_QUERY, "query bundle_ext code %{public}d", res);
        return res;
    }

    return ERR_OK;
}

ErrCode BmsExtensionClient::BatchGetBundleInfo(const std::vector<std::string> &bundleNames, int32_t flags,
    std::vector<BundleInfo> &bundleInfos, int32_t userId, bool isNewVersion) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    APP_LOGD("start to batch query bundle info from bms extension");
    auto dataMgr = GetDataMgr();
    if (dataMgr == nullptr) {
        APP_LOGW("dataMgr is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    if (userId != Constants::ALL_USERID) {
        int32_t requestUserId = dataMgr->GetUserId(userId);
        if (requestUserId == Constants::INVALID_USERID) {
            return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
        }
    }
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is nullptr");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    for (const auto &bundleName :bundleNames) {
        if (dataMgr->IsBundleExist(bundleName)) {
            continue;
        }
        BundleInfo bundleInfo;
        ErrCode ret = bmsExtensionImpl_->GetBundleInfo(bundleName, flags, userId, bundleInfo, isNewVersion);
        if (ret != ERR_OK) {
            continue;
        }
        bundleInfos.push_back(bundleInfo);
    }

    return ERR_OK;
}

ErrCode BmsExtensionClient::ImplicitQueryAbilityInfos(
    const Want &want, int32_t flags, int32_t userId, std::vector<AbilityInfo> &abilityInfos, bool isNewVersion) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "start to implicitly query ability info from bms extension");
    if (userId != Constants::ALL_USERID) {
        auto dataMgr = GetDataMgr();
        if (dataMgr == nullptr) {
            LOG_W(BMS_TAG_QUERY, "dataMgr is nullptr");
            return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
        }
        int32_t requestUserId = dataMgr->GetUserId(userId);
        if (requestUserId == Constants::INVALID_USERID) {
            return ERR_BUNDLE_MANAGER_INVALID_USER_ID;
        }
    }

    ElementName element = want.GetElement();
    std::string bundleName = element.GetBundleName();
    std::string abilityName = element.GetAbilityName();
    // does not support explicit query
    if (!bundleName.empty() && !abilityName.empty()) {
        LOG_W(BMS_TAG_QUERY, "implicit query failed bundleName:%{public}s, abilityName:%{public}s not empty",
            bundleName.c_str(), abilityName.c_str());
        return ERR_BUNDLE_MANAGER_PARAM_ERROR;
    }
    ErrCode res = QueryAbilityInfos(want, flags, userId, abilityInfos, isNewVersion);
    if (res != ERR_OK) {
        LOG_E(BMS_TAG_QUERY, "query ability info failed error code %{public}d", res);
        return res;
    }
    if (abilityInfos.empty()) {
        LOG_E(BMS_TAG_QUERY, "no ability info can be found from bms extension");
        return ERR_BUNDLE_MANAGER_ABILITY_NOT_EXIST;
    }

    return ERR_OK;
}

ErrCode BmsExtensionClient::GetBundleStats(
    const std::string &bundleName, int32_t userId, std::vector<int64_t> &bundleStats)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->GetBundleStats(bundleName, userId, bundleStats);
}
ErrCode BmsExtensionClient::ClearData(const std::string &bundleName, int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->ClearData(bundleName, userId);
}
ErrCode BmsExtensionClient::BackupBundleData(const std::string &bundleName,
    const int32_t userId, const int32_t appIndex)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->BackupBundleData(bundleName, userId, appIndex);
}
ErrCode BmsExtensionClient::ClearCache(const std::string &bundleName, sptr<IRemoteObject> callback, int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->ClearCache(bundleName, callback, userId);
}
ErrCode BmsExtensionClient::GetUidByBundleName(const std::string &bundleName, int32_t userId, int32_t &uid)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->GetUidByBundleName(bundleName, userId, uid);
}
ErrCode BmsExtensionClient::GetBundleNameByUid(int32_t uid, std::string &bundleName)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->GetBundleNameByUid(uid, bundleName);
}

ErrCode BmsExtensionClient::OptimizeDisposedPredicates(const std::string &callingName, const std::string &appId,
    int32_t userId, int32_t appIndex, NativeRdb::AbsRdbPredicates &absRdbPredicates)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->OptimizeDisposedPredicates(callingName, appId, userId, appIndex, absRdbPredicates);
}

ErrCode BmsExtensionClient::AddResourceInfoByBundleName(const std::string &bundleName, const int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->AddResourceInfoByBundleName(bundleName, userId);
}

ErrCode BmsExtensionClient::AddResourceInfoByAbility(const std::string &bundleName, const std::string &moduleName,
    const std::string &abilityName, const int32_t userId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->AddResourceInfoByAbility(bundleName, moduleName, abilityName, userId);
}

ErrCode BmsExtensionClient::DeleteResourceInfo(const std::string &key)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->DeleteResourceInfo(key);
}

void BmsExtensionClient::ModifyLauncherAbilityInfo(AbilityInfo &abilityInfo) const
{
    if (abilityInfo.labelId == 0) {
        abilityInfo.labelId = abilityInfo.applicationInfo.labelId;
    }

    if (abilityInfo.label.empty()) {
        abilityInfo.label = abilityInfo.applicationInfo.label;
    }

    if (abilityInfo.iconId == 0) {
        abilityInfo.iconId = abilityInfo.applicationInfo.iconId;
    }
}

ErrCode BmsExtensionClient::GetBundleResourceInfo(const std::string &bundleName, const uint32_t flags,
    BundleResourceInfo &bundleResourceInfo, const int32_t appIndex)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->GetBundleResourceInfo(bundleName, flags, bundleResourceInfo, appIndex);
}

ErrCode BmsExtensionClient::GetLauncherAbilityResourceInfo(const std::string &bundleName, const uint32_t flags,
    std::vector<LauncherAbilityResourceInfo> &launcherAbilityResourceInfo, const int32_t appIndex)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->GetLauncherAbilityResourceInfo(bundleName, flags, launcherAbilityResourceInfo, appIndex);
}

ErrCode BmsExtensionClient::GetLauncherAbilityResourceInfo(const BundleOptionInfo &options, const uint32_t flags,
    LauncherAbilityResourceInfo &launcherAbilityResourceInfo)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->GetLauncherAbilityResourceInfo(options, flags, launcherAbilityResourceInfo);
}

ErrCode BmsExtensionClient::GetAllBundleResourceInfo(const uint32_t flags,
    std::vector<BundleResourceInfo> &bundleResourceInfos)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->GetAllBundleResourceInfo(flags, bundleResourceInfos);
}

ErrCode BmsExtensionClient::GetAllLauncherAbilityResourceInfo(const uint32_t flags,
    std::vector<LauncherAbilityResourceInfo> &launcherAbilityResourceInfos)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->GetAllLauncherAbilityResourceInfo(flags, launcherAbilityResourceInfos);
}
ErrCode BmsExtensionClient::RecoverBackupBundleData(const std::string &bundleName,
    const int32_t userId, const int32_t appIndex)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->RecoverBackupBundleData(bundleName, userId, appIndex);
}
ErrCode BmsExtensionClient::RemoveBackupBundleData(const std::string &bundleName,
    const int32_t userId, const int32_t appIndex)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        APP_LOGW("bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->RemoveBackupBundleData(bundleName, userId, appIndex);
}

ErrCode BmsExtensionClient::GetAllBundleCacheSize(int32_t userId, int64_t &cacheSize)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        LOG_W(BMS_TAG_QUERY, "bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->GetAllBundleCacheSize(userId, cacheSize);
}

ErrCode BmsExtensionClient::ClearAllBundleCache(int32_t userId, sptr<IRemoteObject> callback)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    if (bmsExtensionImpl_ == nullptr) {
        LOG_W(BMS_TAG_QUERY, "bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    return bmsExtensionImpl_->ClearAllBundleCache(userId, callback);
}

ErrCode BmsExtensionClient::GetShortcutInfos(const std::string &bundleName, int32_t userId,
    std::vector<ShortcutInfo> &shortcutInfos) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY, "start to get shortcut infos from bms extension, bundleName:%{public}s, userId:%{public}d",
        bundleName.c_str(), userId);
    if (bmsExtensionImpl_ == nullptr) {
        LOG_E(BMS_TAG_QUERY, "bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode ret = bmsExtensionImpl_->GetShortcutInfos(bundleName, userId, shortcutInfos);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_QUERY, "get shortcut infos from bms extension failed, bundleName:%{public}s, code:%{public}d",
            bundleName.c_str(), ret);
    }
    return ret;
}

ErrCode BmsExtensionClient::GetAllDesktopShortcutInfos(int32_t userId,
    std::vector<ShortcutInfo> &shortcutInfos) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY,
        "start to get all desktop shortcut infos from bms extension, userId:%{public}d", userId);
    if (bmsExtensionImpl_ == nullptr) {
        LOG_E(BMS_TAG_QUERY, "bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode ret = bmsExtensionImpl_->GetAllDesktopShortcutInfos(userId, shortcutInfos);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_QUERY,
            "get all desktop shortcut infos from bms extension failed, code:%{public}d", ret);
    }
    return ret;
}

ErrCode BmsExtensionClient::AddDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY,
        "start to add desktop shortcut info from bms extension, bundleName:%{public}s, userId:%{public}d",
        shortcutInfo.bundleName.c_str(), userId);
    if (bmsExtensionImpl_ == nullptr) {
        LOG_E(BMS_TAG_QUERY, "bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode ret = bmsExtensionImpl_->AddDesktopShortcutInfo(shortcutInfo, userId);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_QUERY,
            "add desktop shortcut info from bms extension failed, bundleName:%{public}s, code:%{public}d",
            shortcutInfo.bundleName.c_str(), ret);
    }
    return ret;
}

ErrCode BmsExtensionClient::DeleteDesktopShortcutInfo(const ShortcutInfo &shortcutInfo, int32_t userId) const
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_D(BMS_TAG_QUERY,
        "start to delete desktop shortcut info from bms extension, bundleName:%{public}s, userId:%{public}d",
        shortcutInfo.bundleName.c_str(), userId);
    if (bmsExtensionImpl_ == nullptr) {
        LOG_E(BMS_TAG_QUERY, "bmsExtensionImpl_ is null");
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    ErrCode ret = bmsExtensionImpl_->DeleteDesktopShortcutInfo(shortcutInfo, userId);
    if (ret != ERR_OK) {
        LOG_E(BMS_TAG_QUERY,
            "delete desktop shortcut info from bms extension failed, bundleName:%{public}s, code:%{public}d",
            shortcutInfo.bundleName.c_str(), ret);
    }
    return ret;
}

const std::shared_ptr<BundleDataMgr> BmsExtensionClient::GetDataMgr() const
{
    return DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
}
} // AppExecFwk
} // OHOS
