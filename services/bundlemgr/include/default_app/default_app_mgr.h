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

#ifndef FOUNDATION_DEFAULT_APPLICATION_FRAMEWORK_DEFAULT_APP_MGR
#define FOUNDATION_DEFAULT_APPLICATION_FRAMEWORK_DEFAULT_APP_MGR

#include <map>
#include <mutex>
#include <set>

#include "default_app_db_interface.h"
#include "nocopyable.h"

namespace OHOS {
namespace AppExecFwk {
class BundleDataMgr;
class DefaultAppMgr {
public:
    static DefaultAppMgr& GetInstance();
    static bool VerifyElementFormat(const Element& element);
    static std::vector<std::string> Normalize(const std::string& param);
    static bool HasDefaultAppPermission(int32_t userId, const std::string& normalizedType, const Element& element);

    ErrCode IsDefaultApplication(int32_t userId, const std::string& type, bool& isDefaultApp) const;
    ErrCode GetDefaultApplication(
        int32_t userId, const std::string& type, BundleInfo& bundleInfo, bool backup = false) const;
    ErrCode SetDefaultApplication(int32_t userId, const std::string& type, const Element& element) const;
    ErrCode SetDefaultApplicationForCustom(int32_t userId, const std::string& type,
        const Element& element) const;
    ErrCode ResetDefaultApplication(int32_t userId, const std::string& type) const;

    ErrCode GetDefaultApplicationCandidates(int32_t userId, const std::string& type,
        int32_t abilityFlags, std::vector<AbilityInfo>& abilityInfos) const;
    ErrCode GetPresetDefaultApplications(const std::string& appType,
        std::map<std::string, BundleInfo>& bundleInfos) const;

    ErrCode VerifyPermission(const std::string& permissionName) const;

    ErrCode GetDefaultApplicationBackupData(int32_t userId, std::map<std::string, Element>& infos) const;
    ErrCode SetDefaultApplicationRestoreData(int32_t userId, const std::map<std::string, Element>& infos) const;

    void HandleUninstallBundle(int32_t userId, const std::string& bundleName, const int32_t appIndex) const;
    void HandleInstallBundle(int32_t userId, const std::string& bundleName) const;
    void HandleCreateUser(int32_t userId) const;
    void HandleRemoveUser(int32_t userId) const;

    bool GetDefaultApplication(const AAFwk::Want& want, const int32_t userId, std::vector<AbilityInfo>& abilityInfos,
        std::vector<ExtensionAbilityInfo>& extensionInfos, bool backup = false) const;
private:
    DefaultAppMgr();
    ~DefaultAppMgr();
    DISALLOW_COPY_AND_MOVE(DefaultAppMgr);

    static bool IsAppType(const std::string& param);
    static bool IsSpecificMimeType(const std::string& param);

    void CollectBrowserCandidates(int32_t userId, int32_t abilityFlags, const std::shared_ptr<BundleDataMgr> dataMgr,
        std::vector<AbilityInfo>& result) const;
    void Init();
    ErrCode GetBundleInfoByAppType(
        int32_t userId, const std::string& appType, BundleInfo& bundleInfo, bool backup = false) const;
    ErrCode GetBundleInfoByUtd(
        int32_t userId, const std::string& utd, BundleInfo& bundleInfo, bool backup = false) const;
    bool GetBundleInfo(int32_t userId, const std::string& type, const Element& element, BundleInfo& bundleInfo) const;
    bool IsMatch(const std::string& type, const std::vector<Skill>& skills) const;
    bool MatchAppType(const std::string& type, const std::vector<Skill>& skills) const;
    bool MatchUtd(const std::string& utd, const std::vector<Skill>& skills) const;
    bool IsElementEmpty(const Element& element) const;
    ErrCode IsElementValid(int32_t userId, const std::string& type, const Element& element) const;
    bool IsUserIdExist(int32_t userId) const;
    bool IsBrowserSkillsValid(const std::vector<Skill>& skills) const;
    bool IsEmailSkillsValid(const std::vector<Skill>& skills) const;
    bool IsBrowserWant(const AAFwk::Want& want) const;
    bool IsEmailWant(const AAFwk::Want& want) const;
    std::string GetTypeFromWant(const AAFwk::Want& want) const;
    bool MatchActionAndType(const std::string& action, const std::string& type, const std::vector<Skill>& skills) const;
    bool GetBrokerBundleInfo(const Element& element, BundleInfo& bundleInfo) const;
    bool IsPresetDefaultApp(const std::string& type, const Element& element) const;
    ErrCode GetPresetBundleInfo(
        int32_t userId, const std::string& bundleName, BundleInfo& bundleInfo) const;
    static std::string GetApplicationType(const std::string& type);

    ErrCode IsDefaultApplicationInternal(int32_t userId, const std::string& normalizedType, bool& isDefaultApp) const;
    ErrCode GetDefaultApplicationInternal(
        int32_t userId, const std::string& normalizedType, BundleInfo& bundleInfo, bool backup = false) const;
    ErrCode SetDefaultApplicationInternal(
        int32_t userId, const std::string& normalizedType, const Element& element) const;
    ErrCode SetDefaultApplicationInternalNoLock(
        int32_t userId, const std::string& normalizedType, const Element& element) const;
    ErrCode SetDefaultApplicationInternalForCustom(
        int32_t userId, const std::string& normalizedType, const Element& element) const;
    ErrCode ResetDefaultApplicationInternal(int32_t userId, const std::string& normalizedType) const;
    void GetDefaultInfo(const int32_t userId, const std::vector<std::string>& normalizedTypeVec,
        std::unordered_map<std::string, std::pair<bool, Element>>& defaultInfo) const;
    bool SendDefaultAppChangeEventIfNeeded(const int32_t userId, const std::vector<std::string>& normalizedTypeVec,
        const std::unordered_map<std::string, std::pair<bool, Element>>& originMap) const;
    static void NormalizeRestoreInfos(int32_t userId, const std::map<std::string, Element>& infos,
        std::map<std::string, Element>& normalizedInfos);
    void GetValidRestoreInfos(int32_t userId, const std::map<std::string, Element>& normalizedInfos,
        std::map<std::string, Element>& validInfos) const;
    // The caller must hold mutex_ and must have checked that defaultAppDb_ is not null.
    ErrCode MergeAndWriteRestoreInfos(int32_t userId, const std::map<std::string, Element>& validInfos,
        std::unordered_map<std::string, std::pair<bool, Element>>& originStateMap) const;
    bool ShouldSendEvent(
        bool originalResult, const Element& originalElement, bool currentResult, const Element& currentElement) const;
    bool SendDefaultAppChangeEvent(const int32_t userId, const std::vector<std::string>& typeVec) const;
    int32_t GetEdcUserId(int32_t userId) const;

    mutable std::mutex mutex_;
    mutable std::mutex presetMutex_;
    mutable std::map<std::string, Element> presetCache_;
    mutable bool presetCacheLoaded_ = false;
    std::shared_ptr<IDefaultAppDb> defaultAppDb_;
};
}
}
#endif
