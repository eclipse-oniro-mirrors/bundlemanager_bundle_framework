/*
 * Copyright (c) 2024-2025 Huawei Device Co., Ltd.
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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_MULTIUSER_INSTALLER_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_MULTIUSER_INSTALLER_H

#include <string>

#include "bundle_data_mgr.h"
#include "bundle_spm_manager.h"
#include "event_report.h"

namespace OHOS {
namespace AppExecFwk {
class BundleMultiUserInstaller final {
public:
    BundleMultiUserInstaller();
    ~BundleMultiUserInstaller();

    /**
     * @brief The main function for existed app installing.
     * @param bundleName Indicates the bundleName of the application to install.
     * @param userId Indicates the app will be installed under which user id.
     * @param isEdmCalling Indicates whether the caller is EDM.
     * @param hasInstallBundle Indicates whether the caller has INSTALL_BUNDLE permission.
     * @return Returns ERR_OK if the app install successfully; returns error code otherwise.
     */
    ErrCode InstallExistedApp(const std::string &bundleName, const int32_t userId,
        bool isEdmCalling = false, bool hasInstallBundle = false);

    ErrCode ProcessBundleInstall(const std::string &bundleName, const int32_t userId,
        bool isEdmCalling = false, bool hasInstallBundle = false);

    void ResetInstallProperties();
private:
    static ErrCode CheckInstallExistedEdmPolicy(const InnerBundleInfo &info, int32_t userId,
        bool isEnterpriseType, bool isEdmCalling, bool hasInstallBundle);

    // SPM facade session; inert under SPM OFF (session id 0)
    BundleSpmManager::InstallSession spmSession_;
    ErrCode CreateDataDir(
        InnerBundleInfo &info, const int32_t userId, const int32_t &uid) const;
    void CreateEl5Dir(InnerBundleInfo &info, const int32_t userId, const int32_t &uid);
    void CreateDataGroupDir(const std::string &bundleName, const int32_t userId);
    ErrCode RemoveDataDir(const std::string bundleName, int32_t userId);
    ErrCode GetDataMgr();
    bool RecoverHapToken(const std::string &bundleName, const int32_t userId,
        Security::AccessToken::AccessTokenIDEx& accessTokenIdEx, const InnerBundleInfo &innerBundleInfo);
    void DeleteUninstallBundleInfo(const std::string &bundleName, int32_t userId);
    ErrCode ProcessBundleShareFiles(const InnerBundleInfo &info, const int32_t userId, uint32_t tokenId);
    void SendBundleSystemEvent(const std::string &bundleName, BundleEventType bundleEventType,
        int32_t userId, ErrCode errCode);
    void GetCallingEventInfo(EventInfo &eventInfo);

    std::shared_ptr<BundleDataMgr> dataMgr_ = nullptr;
    int32_t uid_ = 0;
    bool isBundleCrossAppSharedConfig_ = false;
    bool needNotifyAppSkill_ = false;
    bool needNotifyExtensionAppStatus_ = false;
    uint32_t accessTokenId_ = 0;
    std::string appDistributionType_ = Constants::APP_DISTRIBUTION_TYPE_NONE;
    BundleType bundleType_ = BundleType::APP;
    std::string moduleName_;
    int64_t startTime_ = 0;
    uint32_t versionCode_ = 0;
};
} // AppExecFwk
} // OHOS

#endif // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_MULTIUSER_INSTALLER_H