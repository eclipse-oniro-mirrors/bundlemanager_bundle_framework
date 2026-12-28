/*
 * Copyright (c) 2021-2024 Huawei Device Co., Ltd.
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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_INSTALLER_HOST_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_INSTALLER_HOST_H

#include <atomic>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>

#include "iremote_stub.h"
#include "nocopyable.h"

#include "bundle_installer_interface.h"
#include "bundle_installer_manager.h"
#include "bundle_stream_installer_host_impl.h"

namespace OHOS {
namespace AppExecFwk {

class BundleBackupService;

class BundleInstallerHost : public IRemoteStub<IBundleInstaller> {
public:
    BundleInstallerHost();
    virtual ~BundleInstallerHost() override;

    void Init();
    virtual int OnRemoteRequest(
        uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) override;
    /**
     * @brief Installs an application, the final result will be notified from the statusReceiver object.
     * @attention Notice that the bundleFilePath should be an absolute path.
     * @param bundleFilePath Indicates the path for storing the ohos Ability Package (HAP) of the application
     *                       to install or update.
     * @param installParam Indicates the install parameters.
     * @param statusReceiver Indicates the callback object that using for notifing the install result.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    virtual bool Install(const std::string &bundleFilePath, const InstallParam &installParam,
        const sptr<IStatusReceiver> &statusReceiver) override;
    /**
     * @brief Installs an application by bundleName, the final result will be notified from the statusReceiver object.
     * @param bundleName Indicates the bundleName of the application to install.
     * @param installParam Indicates the install parameters.
     * @param statusReceiver Indicates the callback object that using for notifing the install result.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    virtual bool Recover(const std::string &bundleName, const InstallParam &installParam,
        const sptr<IStatusReceiver> &statusReceiver) override;
    /**
     * @brief Installs multiple haps, the final result will be notified from the statusReceiver object.
     * @attention Notice that the bundleFilePath should be an string vector of absolute paths.
     * @param bundleFilePaths Indicates the paths for storing the ohos Ability Packages (HAP) of the application
     *                       to install or update.
     * @param installParam Indicates the install parameters.
     * @param statusReceiver Indicates the callback object that using for notifing the install result.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    virtual bool Install(const std::vector<std::string> &bundleFilePaths, const InstallParam &installParam,
        const sptr<IStatusReceiver> &statusReceiver) override;
    /**
     * @brief Uninstalls an application, the result will be notified from the statusReceiver object.
     * @param bundleName Indicates the bundle name of the application to uninstall.
     * @param installParam Indicates the uninstall parameters.
     * @param statusReceiver Indicates the callback object that using for notifing the uninstall result.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    virtual bool Uninstall(const std::string &bundleName, const InstallParam &installParam,
        const sptr<IStatusReceiver> &statusReceiver) override;
    /**
     * @brief Uninstalls a module in an application, the result will be notified from the statusReceiver object.
     * @param bundleName Indicates the bundle name of the module to uninstall.
     * @param modulePackage Indicates the module package of the module to uninstall.
     * @param installParam Indicates the uninstall parameters.
     * @param statusReceiver Indicates the callback object that using for notifing the uninstall result.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    virtual bool Uninstall(const std::string &bundleName, const std::string &modulePackage,
        const InstallParam &installParam, const sptr<IStatusReceiver> &statusReceiver) override;

    virtual bool Uninstall(const UninstallParam &uninstallParam,
        const sptr<IStatusReceiver> &statusReceiver) override;
    /**
     * @brief Installs an app by bundleName, only used in preInstall app.
     * @param bundleName Indicates the bundleName of the application to install.
     * @param installParam Indicates the install parameters.
     * @param statusReceiver Indicates the callback object that using for notifing the install result.
     * @return Returns true if this function is successfully called; returns false otherwise.
     */
    virtual bool InstallByBundleName(const std::string &bundleName, const InstallParam &installParam,
        const sptr<IStatusReceiver> &statusReceiver) override;
    /**
     * @brief Install sandbox application.
     * @param bundleName Indicates the bundle name of the sandbox application to be install.
     * @param dlpType Indicates type of the sandbox application.
     * @param userId Indicates the sandbox application will be installed under which user id.
     * @param appIndex Indicates the appIndex of the sandbox application installed under which user id.
     * @return Returns ERR_OK if the sandbox application is installed successfully; returns errcode otherwise.
     */
    virtual ErrCode InstallSandboxApp(const std::string &bundleName, int32_t dlpType, int32_t userId,
        int32_t &appIndex) override;
    /**
     * @brief Uninstall sandbox application.
     * @param bundleName Indicates the bundle name of the sandbox application to be install.
     * @param appIndex Indicates application index of the sandbox application.
     * @param userId Indicates the sandbox application will be uninstall under which user id.
     * @return Returns ERR_OK if the sandbox application is installed successfully; returns errcode otherwise.
     */
    virtual ErrCode UninstallSandboxApp(const std::string &bundleName, int32_t appIndex, int32_t userId) override;

    /**
     * @brief Install or update plugin application.
     * @param hostBundleName Indicates the bundle name of the host application.
     * @param pluginFilePaths Indicates the paths for storing the HSP of the plugin to install or update.
     * @param installPluginParam Indicates the install parameters.
     * @return Returns ERR_OK if the plugin application is installed successfully; returns errcode otherwise.
     */
    virtual ErrCode InstallPlugin(const std::string &hostBundleName, const std::vector<std::string> &pluginFilePaths,
        const InstallPluginParam &installPluginParam) override;

    /**
     * @brief uninstall plugin application.
     * @param hostBundleName Indicates the bundle name of the host application.
     * @param pluginBundleName Indicates the plugin bundle name to uninstall.
     * @param installPluginParam Indicates the uninstall parameters.
     * @return Returns ERR_OK if the plugin application is uninstalled successfully; returns errcode otherwise.
     */
    virtual ErrCode UninstallPlugin(const std::string &hostBundleName, const std::string &pluginBundleName,
        const InstallPluginParam &installPluginParam) override;

    virtual sptr<IBundleStreamInstaller> CreateStreamInstaller(const InstallParam &installParam,
        const sptr<IStatusReceiver> &statusReceiver, const std::vector<std::string> &originHapPaths) override;
    virtual bool DestoryBundleStreamInstaller(uint32_t streamInstallerId) override;
    virtual ErrCode StreamInstall(const std::vector<std::string> &bundleFilePaths, const InstallParam &installParam,
        const sptr<IStatusReceiver> &statusReceiver) override;
    bool UpdateBundleForSelf(const std::vector<std::string> &bundleFilePaths, const InstallParam &installParam,
        const sptr<IStatusReceiver> &statusReceiver) override;
    bool UninstallAndRecover(const std::string &bundleName, const InstallParam &installParam,
        const sptr<IStatusReceiver> &statusReceiver) override;
    void AddTask(const ThreadPoolTask &task, const std::string &taskName);
    size_t GetCurTaskNum();
    int32_t GetThreadsNum();

    virtual ErrCode InstallCloneApp(const std::string &bundleName, int32_t userId, int32_t& appIndex,
        const std::map<std::string, std::string> &parameters = {}) override;

    virtual ErrCode UninstallCloneApp(const std::string &bundleName, int32_t userId, int32_t appIndex,
        const DestroyAppCloneParam &destroyAppCloneParam) override;

    virtual ErrCode InstallExisted(const std::string &bundleName, int32_t userId) override;
    /**
     * @brief Reinstall an already installed application by bundleName using its existing HAP paths.
     * @param bundleName Indicates the bundle name of the application to reinstall.
     * @param userId Indicates the target user id for target-instance validation/selection.
     * @return Returns ERR_OK if the application is reinstalled successfully; returns errcode otherwise.
     */
    virtual ErrCode InstallExistedBundleByBundleName(const std::string &bundleName, int32_t userId) override;
    virtual ErrCode AddEnterpriseResignCert(
        const std::string &certAlias, const std::string &certContent, int32_t userId) override;

    virtual ErrCode DeleteEnterpriseReSignatureCert(const std::string &certificateAlias, int32_t userId) override;

    virtual ErrCode GetEnterpriseReSignatureCert(int32_t userId, std::vector<std::string> &certificateAlias) override;

    virtual ErrCode GetEnterpriseReSignatureCertInfo(
        int32_t userId, std::vector<EnterpriseCertInfo> &certInfos) override;

    virtual ErrCode UninstallNewPreinstalledApps(const std::vector<std::string> &bundleNames) override;

    virtual ErrCode CreateCliSandboxApp(const std::string &creatorBundleName,
        const std::string &envCreatorBundleName, const std::string &bundleName,
        int32_t userId, int32_t &appIndex) override;

    virtual ErrCode DestroyCliSandboxApp(const std::string &creatorBundleName,
        const std::string &envCallerBundleName, const std::string &bundleName,
        int32_t userId, int32_t appIndex) override;

    virtual ErrCode DeleteReSignCert(int32_t userId) override;
private:
    /**
     * @brief Handles the Install function called from a IBundleInstaller proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return
     */
    void HandleInstallMessage(MessageParcel &data);
    /**
     * @brief Handles the Install by bundleName function called from a IBundleInstaller proxy object.
     * @param data Indicates the data to be read.
     * @return
     */
    void HandleRecoverMessage(MessageParcel &data);
    /**
     * @brief Handles the Install multiple haps function called from a IBundleInstaller proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return
     */
    void HandleInstallMultipleHapsMessage(MessageParcel &data);
    /**
     * @brief Handles the Uninstall bundle function called from a IBundleInstaller proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return
     */
    void HandleUninstallMessage(MessageParcel &data);
    /**
     * @brief Handles the Uninstall module function called from a IBundleInstaller proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return
     */
    void HandleUninstallModuleMessage(MessageParcel &data);
    /**
     * @brief Handles the uninstall by input uninstall param.
     * @param data Indicates the data to be read.
     * @return Returns true if the application is uninstall successfully; returns false otherwise.
     */
    void HandleUninstallByUninstallParam(MessageParcel &data);
    /**
     * @brief Handles the InstallSandboxApp function called from a IBundleInstaller proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent.
     * @return Returns true if the sandbox application is installed successfully; returns false otherwise.
     */
    void HandleInstallSandboxApp(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the UninstallSandboxApp function called from a IBundleInstaller proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent.
     * @return Returns true if the sandbox application is installed successfully; returns false otherwise.
     */
    void HandleUninstallSandboxApp(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Check whether the statusReceiver object is valid.
     * @param statusReceiver Indicates the IStatusReceiver object.
     * @return Returns true if the object is valid; returns false otherwise.
     */
    bool CheckBundleInstallerManager(const sptr<IStatusReceiver> &statusReceiver) const;
    /**
     * @brief Handles the InstallPlugin function called from a IBundleInstaller proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent.
     * @return
     */
    void HandleInstallPlugin(MessageParcel &data, MessageParcel &reply);

    /**
     * @brief Handles the UninstallPlugin function called from a IBundleInstaller proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent.
     * @return
     */
    void HandleUninstallPlugin(MessageParcel &data, MessageParcel &reply);

    void HandleCreateStreamInstaller(MessageParcel &data, MessageParcel &reply);
    void HandleDestoryBundleStreamInstaller(MessageParcel &data, MessageParcel &reply);
    void HandleUninstallAndRecoverMessage(MessageParcel &data);

    void HandleInstallCloneApp(MessageParcel &data, MessageParcel &reply);
    void HandleUninstallCloneApp(MessageParcel &data, MessageParcel &reply);
    void HandleInstallExisted(MessageParcel &data, MessageParcel &reply);
    void HandleInstallExistedBundleByBundleName(MessageParcel &data, MessageParcel &reply);
    void HandleUninstallNewPreinstalledApps(MessageParcel &data, MessageParcel &reply);
    void HandleCreateCliSandboxApp(MessageParcel &data, MessageParcel &reply);
    void HandleDestroyCliSandboxApp(MessageParcel &data, MessageParcel &reply);
    void HandleAddEnterpriseResignCert(MessageParcel &data, MessageParcel &reply);
    ErrCode HandleDeleteEnterpriseReSignatureCert(MessageParcel &data, MessageParcel &reply);
    ErrCode HandleGetEnterpriseReSignatureCert(MessageParcel &data, MessageParcel &reply);
    ErrCode HandleGetEnterpriseReSignatureCertInfo(MessageParcel &data, MessageParcel &reply);

    // Lets internal modules (backup/restore) share enterpriseCertMutex_ with the EDM cert
    // APIs; returns an owned unique_lock. Not an IPC entry, no permission check.
    friend class BundleBackupService;
    std::unique_lock<std::shared_mutex> AcquireEnterpriseCertLock();
private:
    InstallParam CheckInstallParam(const InstallParam &installParam);
    bool CheckInstallDowngradeParam(const InstallParam &installParam);
    // Erases any caller-supplied skip flag first, then re-marks it only after the caller
    // holds PERMISSION_SKIP_ENTERPRISE_RESIGN_VERIFY (verified via ATM).
    void MarkSkipEnterpriseResignVerify(InstallParam &installParam);
    bool IsPermissionValid(const InstallParam &installParam, InstallParam &installParam2);
    bool CheckUninstallDisposedRule(const std::string &bundleName, int32_t userId, int32_t appIndex, bool isKeepData,
        const std::string &modulePackage = "");
    /**
     * @brief Checks whether the user to be operated on is different from the user of the caller.
     *        UNSPECIFIED_USERID never counts as across-user; ALL_USERID applies to every
     *        user and user 0 and user 1 are reserved system users, so they always count
     *        as across-user.
     * @param userId Indicates the user id to be operated on.
     * @return Returns true if the operation crosses users; returns false otherwise.
     */
    bool IsAcrossUser(int32_t userId);
    bool CheckRecoverDisposedRule(const std::string &bundleName, int32_t userId, std::string &callerName);
    ErrCode InnerAddEnterpriseResignCert(
        const std::string &certAlias, const std::string &certContent, int32_t userId);
    ErrCode VerifyInstallPermission();
    ErrCode VerifyUninstallPermission(bool isCheckSdkVersion);
    ErrCode VerifyCreateStreamInstallerPermission(const InstallParam &installParam, InstallParam &verifiedInstallParam);
    bool VerifyDestoryBundleStreamInstallerPermission();
    ErrCode CheckIsDebugAppProvisionType(const std::string &bundleName, int32_t userId, bool isHsp = false);
    /**
     * @brief DUAL_MODE: scoped entry guard for the synchronous direct-connection installer
     * entries (clone/sandbox/plugin/installExisted/preinstall-uninstall/cli sandbox — they
     * bypass the BundleInstallerManager task queue, so the AddTask wrapper cannot cover
     * them). Construction is the whole contract — on a dual-mode device it TRIES the shared
     * side of BundleDataMgr's dualModeSwitchMutex_ without blocking (r13): when a mode
     * switch is in flight the try fails, IsRejected() returns true, and the entry returns
     * ERR_APPEXECFWK_DUAL_MODE_SWITCH_BUSY immediately; when the shared side is acquired
     * the guard holds it until the entry returns, and any concurrent mode switch fails
     * fast with the same error. Non-dual-mode devices construct an EMPTY guard — no mutex
     * is ever touched, the entry runs exactly as before the mutual exclusion existed; an
     * unavailable data manager degrades the same way (the guard must never block the
     * install path itself).
     */
    class DualModeSwitchGuard {
    public:
        DualModeSwitchGuard();
        ~DualModeSwitchGuard() = default;
        DualModeSwitchGuard(const DualModeSwitchGuard&) = delete;
        DualModeSwitchGuard& operator=(const DualModeSwitchGuard&) = delete;

        // true when a mode switch was in flight at construction: the caller fails fast
        // with ERR_APPEXECFWK_DUAL_MODE_SWITCH_BUSY without running the entry body
        bool IsRejected() const
        {
            return rejected_;
        }

    private:
        std::unique_ptr<std::shared_lock<std::shared_mutex>> guard_;
        bool rejected_ = false;
    };
    std::atomic<uint32_t> streamInstallerIds_ = 0;
    std::mutex streamInstallMutex_;
    std::shared_mutex enterpriseCertMutex_;
    std::shared_ptr<BundleInstallerManager> manager_;
    std::vector<sptr<IBundleStreamInstaller>> streamInstallers_;

    DISALLOW_COPY_AND_MOVE(BundleInstallerHost);
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_BUNDLE_INSTALLER_HOST_H