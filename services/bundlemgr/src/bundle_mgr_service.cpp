/*
 * Copyright (c) 2022-2026 Huawei Device Co., Ltd.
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

#include "bundle_mgr_service.h"

#include <sys/stat.h>

#include "account_helper.h"
#ifdef CODE_SIGNATURE_ENABLE
#include "aot/aot_sign_data_cache_mgr.h"
#endif
#include "aot/aot_device_idle_listener.h"
#include "bundle_common_event.h"
#include "bundle_boot_reconcile.h"
#include "bundle_memory_guard.h"
#include "bundle_resource_helper.h"
#include "datetime_ex.h"
#include "dual_mode_helper.h"
#include "el5_filekey_callback.h"
#include "el5_filekey_manager_kit.h"
#include "installd_client.h"
#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
#include "app_control_manager_host_impl.h"
#endif
#include "perf_profile.h"
#include "scope_guard.h"
#include "bundle_backup_mgr.h"
#include "bundle_clean_mgr.h"
#include "bms_key_event_mgr.h"
#include "system_ability_definition.h"
#include "system_ability_helper.h"
#include "xcollie_helper.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr int16_t EL5_FILEKEY_SERVICE_ABILITY_ID = 8250;
constexpr int16_t ABILITY_MANAGER_SERVICE_ID = 501;
constexpr const char* FUN_BMS_START = "BundleMgrService::Start";
constexpr unsigned int BMS_START_TIME_OUT_SECONDS = 270;
const std::string EXTENSION_BACKUP = "backup";
const std::string EXTENSION_RESTORE = "restore";
const std::string EXTENSION_CLEAN = "sa_cleanup";
} // namespace

const bool REGISTER_RESULT =
    SystemAbility::MakeAndRegisterAbility(DelayedSingleton<BundleMgrService>::GetInstance().get());

BundleMgrService::BundleMgrService() : SystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, true)
{
    APP_LOGI("instance is created");
    PerfProfile::GetInstance().SetBmsLoadStartTime(GetTickCount());
}

BundleMgrService::~BundleMgrService()
{
    host_ = nullptr;
    installer_ = nullptr;
    localPluginInstaller_ = nullptr;
    if (handler_) {
        handler_.reset();
    }
    if (dataMgr_) {
        dataMgr_.reset();
    }
#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
    {
        std::lock_guard<std::mutex> connectLock(bundleConnectMutex_);
        if (!connectAbilityMgr_.empty()) {
            connectAbilityMgr_.clear();
        }
    }
#endif
    if (hidumpHelper_) {
        hidumpHelper_.reset();
    }
    APP_LOGI("BundleMgrService instance is destroyed");
}

void BundleMgrService::OnStart()
{
    APP_LOGI_NOFUNC("BundleMgrService OnStart start");
    if (!Init()) {
        APP_LOGE("BundleMgrService init fail");
        return;
    }

    AddSystemAbilityListener(COMMON_EVENT_SERVICE_ID);
    AddSystemAbilityListener(EL5_FILEKEY_SERVICE_ABILITY_ID);
    AddSystemAbilityListener(ABILITY_MANAGER_SERVICE_ID);
    APP_LOGI_NOFUNC("BundleMgrService OnStart end");
}

void BundleMgrService::OnStop()
{
    APP_LOGI("OnStop is called");
    SelfClean();
}

void BundleMgrService::OnDeviceLevelChanged(int32_t type, int32_t level, std::string& action)
{
    APP_LOGD("SystemAbility OnDeviceLevelChanged is called");
    // DeviceStatus::DEVICE_IDLE = 5
    if (type == 5) {
        APP_LOGI("receive device idle notification");
        // 1.screen-off; 2.last-time >= 10mins; 3.power-capacity > 91%
        AOTDeviceIdleListener::GetInstance().OnReceiveDeviceIdle();
    }
}

bool BundleMgrService::IsServiceReady() const
{
    return ready_;
}

bool BundleMgrService::Init()
{
    if (ready_) {
        APP_LOGW("init more than one time");
        return false;
    }

    APP_LOGI_NOFUNC("BundleMgrService Init begin");
    CreateBmsServiceDir();
    APP_LOGI_NOFUNC("BundleMgrService InitBmsParam");
    InitBmsParam();
    APP_LOGI_NOFUNC("BundleMgrService InitPreInstallExceptionMgr");
    InitPreInstallExceptionMgr();
    CHECK_INIT_RESULT(InitBundleMgrHost(), "Init bundleMgr fail");
    CHECK_INIT_RESULT(InitBundleInstaller(), "Init bundleInstaller fail");
    CHECK_INIT_RESULT(InitLocalPluginInstaller(), "Init local plugin installer fail");
    InitBundleDataMgr();
    appClonePreferenceDataMgr_ = std::make_shared<AppClonePreferenceDataMgr>();
    APP_LOGI_NOFUNC("BundleMgrService InitOobePreloadUninstallMgr");
    InitOobePreloadUninstallMgr();
    CHECK_INIT_RESULT(InitBundleUserMgr(), "Init bundleUserMgr fail");
    CHECK_INIT_RESULT(InitVerifyManager(), "Init verifyManager fail");
    CHECK_INIT_RESULT(InitExtendResourceManager(), "Init extendResourceManager fail");
    CHECK_INIT_RESULT(InitBundleEventHandler(), "Init bundleEventHandler fail");
    InitHidumpHelper();
    InitFreeInstall();
    CHECK_INIT_RESULT(InitDefaultApp(), "Init defaultApp fail");
    CHECK_INIT_RESULT(InitAppControl(), "Init appControl fail");
    CHECK_INIT_RESULT(InitBundleMgrExt(), "Init bundle mgr ext fail");
    CHECK_INIT_RESULT(InitQuickFixManager(), "Init quickFixManager fail");
    CHECK_INIT_RESULT(InitOverlayManager(), "Init overlayManager fail");
    CHECK_INIT_RESULT(InitBundleResourceMgr(), "Init BundleResourceMgr fail");
    CHECK_INIT_RESULT(InitSkillManager(), "Init SkillManager fail");
    BundleResourceHelper::BundleSystemStateInit();
    ready_ = true;
    APP_LOGI_NOFUNC("BundleMgrService Init success");
    return true;
}

void BundleMgrService::InitBmsParam()
{
    APP_LOGD("InitBmsParam begin");
    bmsParam_ = std::make_shared<BmsParam>();
}

void BundleMgrService::InitPreInstallExceptionMgr()
{
    APP_LOGD("InitPreInstallExceptionMgr begin");
    preInstallExceptionMgr_ = std::make_shared<PreInstallExceptionMgr>();
}

void BundleMgrService::InitOobePreloadUninstallMgr()
{
    APP_LOGD("InitOobePreloadUninstallMgr begin");
    oobePreloadUninstallMgr_ = std::make_shared<OobePreloadUninstallMgr>();
    if (oobePreloadUninstallMgr_ != nullptr) {
        oobePreloadUninstallMgr_->RecoverPendingBundles(Constants::DEFAULT_USERID);
        oobePreloadUninstallMgr_->RecoverPendingBundles(Constants::U1);
    }
}

bool BundleMgrService::InitBundleMgrHost()
{
    APP_LOGD("InitBundleMgrHost begin");
    if (host_ == nullptr) {
        host_ = new (std::nothrow) BundleMgrHostImpl();
    }

    return host_ != nullptr;
}

bool BundleMgrService::InitBundleInstaller()
{
    if (installer_ == nullptr) {
        installer_ = new (std::nothrow) BundleInstallerHost();
        if (installer_ == nullptr) {
            APP_LOGE("init installer fail");
            return false;
        }
        installer_->Init();
    }

    return true;
}

bool BundleMgrService::InitLocalPluginInstaller()
{
    if (localPluginInstaller_ == nullptr) {
        localPluginInstaller_ = new (std::nothrow) LocalPluginInstallerHost();
        if (localPluginInstaller_ == nullptr) {
            APP_LOGE("init local plugin installer fail");
            return false;
        }
        localPluginInstaller_->Init();
    }

    return true;
}

void BundleMgrService::InitBundleDataMgr()
{
    if (dataMgr_ == nullptr) {
        APP_LOGI("Create BundledataMgr");
        dataMgr_ = std::make_shared<BundleDataMgr>();
        dataMgr_->AddUserId(Constants::DEFAULT_USERID);
    }
}

bool BundleMgrService::InitBundleUserMgr()
{
    if (userMgrHost_ == nullptr) {
        userMgrHost_ = new (std::nothrow) BundleUserMgrHostImpl();
    }

    return userMgrHost_ != nullptr;
}

bool BundleMgrService::InitVerifyManager()
{
    if (verifyManager_ == nullptr) {
        verifyManager_ = new (std::nothrow) VerifyManagerHostImpl();
    }

    return verifyManager_ != nullptr;
}

bool BundleMgrService::InitExtendResourceManager()
{
    if (extendResourceManager_ == nullptr) {
        extendResourceManager_ = new (std::nothrow) ExtendResourceManagerHostImpl();
    }

    return extendResourceManager_ != nullptr;
}

bool BundleMgrService::InitBundleEventHandler()
{
    if (handler_ == nullptr) {
        handler_ = std::make_shared<BMSEventHandler>();
    }
    auto task = [handler = handler_]() {
        BundleMemoryGuard memoryGuard;
        int32_t timerId = XCollieHelper::SetRecoveryTimer(FUN_BMS_START, BMS_START_TIME_OUT_SECONDS);
        ScopeGuard cancelTimerGuard([timerId] { XCollieHelper::CancelTimer(timerId); });
        handler->BmsStartEvent();
    };
    std::thread(task).detach();
    return true;
}

void BundleMgrService::InitHidumpHelper()
{
    if (hidumpHelper_ == nullptr) {
        APP_LOGI("Create hidump helper");
        hidumpHelper_ = std::make_shared<HidumpHelper>(dataMgr_);
    }
}

void BundleMgrService::InitFreeInstall()
{
#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
    if (agingMgr_ == nullptr) {
        APP_LOGI("Create aging manager");
        agingMgr_ = std::make_shared<BundleAgingMgr>();
        agingMgr_->InitAgingtTimer();
    }
#endif
}

bool BundleMgrService::InitDefaultApp()
{
#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
    if (defaultAppHostImpl_ == nullptr) {
        defaultAppHostImpl_ = new (std::nothrow) DefaultAppHostImpl();
        if (defaultAppHostImpl_ == nullptr) {
            APP_LOGE("create DefaultAppHostImpl failed");
            return false;
        }
    }
#endif
    return true;
}

bool BundleMgrService::InitAppControl()
{
#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
    if (appControlManagerHostImpl_ == nullptr) {
        appControlManagerHostImpl_ = new (std::nothrow) AppControlManagerHostImpl();
        if (appControlManagerHostImpl_ == nullptr) {
            APP_LOGE("create appControlManagerHostImpl failed");
            return false;
        }
    }
#endif
    return true;
}

bool BundleMgrService::InitBundleMgrExt()
{
    if (bundleMgrExtHostImpl_ == nullptr) {
        bundleMgrExtHostImpl_ = new (std::nothrow) BundleMgrExtHostImpl();
        if (bundleMgrExtHostImpl_ == nullptr) {
            APP_LOGE("create bundleMgrExtHostImpl failed");
            return false;
        }
    }
    return true;
}

bool BundleMgrService::InitQuickFixManager()
{
#ifdef BUNDLE_FRAMEWORK_QUICK_FIX
    if (quickFixManagerHostImpl_ == nullptr) {
        quickFixManagerHostImpl_ = new (std::nothrow) QuickFixManagerHostImpl();
        if (quickFixManagerHostImpl_ == nullptr) {
            APP_LOGE("create QuickFixManagerHostImpl failed");
            return false;
        }
    }
#endif
    return true;
}

bool BundleMgrService::InitOverlayManager()
{
#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
    if (overlayManagerHostImpl_ == nullptr) {
        overlayManagerHostImpl_ = new (std::nothrow) OverlayManagerHostImpl();
        if (overlayManagerHostImpl_ == nullptr) {
            APP_LOGE("create OverlayManagerHostImpl failed");
            return false;
        }
    }
#endif
    return true;
}

void BundleMgrService::CreateBmsServiceDir()
{
    CreateDirParam createDirParam;
    createDirParam.bundleDirScene = BundleDirScene::SERVICE_BMS_DIR;
    auto ret = InstalldClient::GetInstance()->Mkdir(
        ServiceConstants::HAP_COPY_PATH, S_IRWXU | S_IXGRP | S_IRGRP | S_IROTH | S_IXOTH,
        Constants::FOUNDATION_UID, ServiceConstants::BMS_GID, createDirParam);
    if (ret != ERR_OK) {
        APP_LOGE("create dir failed, ret %{public}d", ret);
    }
    createDirParam.bundleDirScene = BundleDirScene::SERVICE_BMS_GALLERY_DOWNLOAD_DIR;
    ret = InstalldClient::GetInstance()->Mkdir(
        std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::GALLERY_DOWNLOAD_PATH,
        S_IRWXU | S_IRWXG | S_IXOTH,
        Constants::FOUNDATION_UID, ServiceConstants::APP_INSTALL_GID, createDirParam);
    if (ret != ERR_OK) {
        APP_LOGE("create app_install failed, ret %{public}d", ret);
    }
}

bool BundleMgrService::InitBundleResourceMgr()
{
#ifdef BUNDLE_FRAMEWORK_BUNDLE_RESOURCE
    if (bundleResourceHostImpl_ == nullptr) {
        bundleResourceHostImpl_ = new (std::nothrow) BundleResourceHostImpl();
        if (bundleResourceHostImpl_ == nullptr) {
            APP_LOGE("create bundleResourceHostImpl failed");
            return false;
        }
    }
#endif
    return true;
}

bool BundleMgrService::InitSkillManager()
{
    if (skillManagerHostImpl_ == nullptr) {
        skillManagerHostImpl_ = new (std::nothrow) SkillManagerHostImpl();
        if (skillManagerHostImpl_ == nullptr) {
            APP_LOGE("create skillManagerHostImpl failed");
            return false;
        }
    }
    return true;
}

sptr<BundleInstallerHost> BundleMgrService::GetBundleInstaller() const
{
    return installer_;
}

sptr<LocalPluginInstallerHost> BundleMgrService::GetLocalPluginInstaller() const
{
    return localPluginInstaller_;
}

void BundleMgrService::RegisterDataMgr(std::shared_ptr<BundleDataMgr> dataMgrImpl)
{
    dataMgr_ = dataMgrImpl;
    if (dataMgr_ != nullptr) {
        dataMgr_->AddUserId(Constants::DEFAULT_USERID);
    }
}

const std::shared_ptr<BundleDataMgr> BundleMgrService::GetDataMgr() const
{
    return dataMgr_;
}

const std::shared_ptr<AppClonePreferenceDataMgr> BundleMgrService::GetAppClonePreferenceDataMgr() const
{
    return appClonePreferenceDataMgr_;
}

#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
const std::shared_ptr<BundleAgingMgr> BundleMgrService::GetAgingMgr() const
{
    return agingMgr_;
}

const std::shared_ptr<BundleConnectAbilityMgr> BundleMgrService::GetConnectAbility(int32_t userId)
{
    int32_t currentUserId = userId;
    if (currentUserId == Constants::UNSPECIFIED_USERID) {
        currentUserId = AccountHelper::GetUserIdByCallerType();
    }
    std::lock_guard<std::mutex> connectLock(bundleConnectMutex_);
    if (connectAbilityMgr_.find(currentUserId) == connectAbilityMgr_.end() ||
        connectAbilityMgr_[currentUserId] == nullptr) {
        auto ptr = std::make_shared<BundleConnectAbilityMgr>();
        connectAbilityMgr_[currentUserId] = ptr;
    }
    return connectAbilityMgr_[currentUserId];
}

std::shared_ptr<BundleDistributedManager> BundleMgrService::GetBundleDistributedManager()
{
    std::lock_guard<std::mutex> lock(distributedMgrMutex_);
    if (bundleDistributedManager_ == nullptr) {
        APP_LOGI("Lazy create bundleDistributedManager");
        bundleDistributedManager_ = std::make_shared<BundleDistributedManager>();
    }
    return bundleDistributedManager_;
}
#endif

void BundleMgrService::SelfClean()
{
    std::atomic_store(&bootReconcileLifetime_, std::shared_ptr<void>());
    if (ready_) {
        ready_ = false;
        if (registerToService_) {
            registerToService_ = false;
        }
    }
#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
    agingMgr_.reset();
    {
        std::lock_guard<std::mutex> connectLock(bundleConnectMutex_);
        connectAbilityMgr_.clear();
    }
    {
        std::lock_guard<std::mutex> lock(distributedMgrMutex_);
        bundleDistributedManager_.reset();
    }
#endif
}

sptr<BundleUserMgrHostImpl> BundleMgrService::GetBundleUserMgr() const
{
    return userMgrHost_;
}

sptr<IVerifyManager> BundleMgrService::GetVerifyManager() const
{
    return verifyManager_;
}

sptr<IExtendResourceManager> BundleMgrService::GetExtendResourceManager() const
{
    return extendResourceManager_;
}

const std::shared_ptr<BmsParam> BundleMgrService::GetBmsParam() const
{
    return bmsParam_;
}

const std::shared_ptr<PreInstallExceptionMgr> BundleMgrService::GetPreInstallExceptionMgr() const
{
    return preInstallExceptionMgr_;
}

const std::shared_ptr<OobePreloadUninstallMgr> BundleMgrService::GetOobePreloadUninstallMgr() const
{
    return oobePreloadUninstallMgr_;
}

#ifdef BUNDLE_FRAMEWORK_DEFAULT_APP
sptr<IDefaultApp> BundleMgrService::GetDefaultAppProxy() const
{
    return defaultAppHostImpl_;
}
#endif

#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
sptr<IAppControlMgr> BundleMgrService::GetAppControlProxy() const
{
    return appControlManagerHostImpl_;
}
#endif

sptr<IBundleMgrExt> BundleMgrService::GetBundleMgrExtProxy() const
{
    return bundleMgrExtHostImpl_;
}

#ifdef BUNDLE_FRAMEWORK_QUICK_FIX
sptr<QuickFixManagerHostImpl> BundleMgrService::GetQuickFixManagerProxy() const
{
    return quickFixManagerHostImpl_;
}
#endif

#ifdef BUNDLE_FRAMEWORK_OVERLAY_INSTALLATION
sptr<IOverlayManager> BundleMgrService::GetOverlayManagerProxy() const
{
    return overlayManagerHostImpl_;
}
#endif

#ifdef BUNDLE_FRAMEWORK_BUNDLE_RESOURCE
sptr<IBundleResource> BundleMgrService::GetBundleResourceProxy() const
{
    return bundleResourceHostImpl_;
}
#endif

sptr<IBundleSkillManager> BundleMgrService::GetSkillManagerProxy() const
{
    return skillManagerHostImpl_;
}

void BundleMgrService::CheckAllUser()
{
    if (dataMgr_ == nullptr) {
        return;
    }

    APP_LOGI("Check all user start");
    std::set<int32_t> userIds = dataMgr_->GetAllUser();
    AccountHelper::QueryAllCreatedOsAccounts(userIds);
    for (auto userId : userIds) {
        if (userId == Constants::DEFAULT_USERID) {
            continue;
        }

        bool isExists = false;
        if (AccountHelper::IsOsAccountExists(userId, isExists) != ERR_OK) {
            APP_LOGW("Failed query whether user(%{public}d) exists", userId);
            continue;
        }

        if (!isExists) {
            APP_LOGE("Query user(%{public}d) success but not complete and remove it", userId);
            userMgrHost_->RemoveUser(userId);
#ifdef BUNDLE_FRAMEWORK_FREE_INSTALL
            {
                std::lock_guard<std::mutex> connectLock(bundleConnectMutex_);
                connectAbilityMgr_.erase(userId);
            }
#endif
            continue;
        }
        if (!dataMgr_->HasUserId(userId)) {
            dataMgr_->AddUserId(userId);
        }
    }
    APP_LOGI("Check all user end");
}

void BundleMgrService::RegisterService()
{
    if (!registerToService_) {
        if (!SystemAbilityHelper::AddSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID, host_)) {
            APP_LOGE("fail to register to system ability manager");
            return;
        }
        APP_LOGI("BundleMgrService register to sam success");
        registerToService_ = true;
        std::shared_ptr<void> lifetime = std::make_shared<bool>(true);
        std::atomic_store(&bootReconcileLifetime_, lifetime);
        if (handler_ && handler_->IsBootReconcileReady()) {
            ScheduleBundleBootReconcile(dataMgr_, lifetime);
        }
        // Send register.ready when in cleanup mode (after AddSystemAbility succeeded).
        if (dataMgr_ != nullptr && dataMgr_->IsCleanupModeEnabled()) {
            BmsKeyEventMgr::ProcessRegisterReady();
        }
    }

    PerfProfile::GetInstance().SetBmsLoadEndTime(GetTickCount());
    PerfProfile::GetInstance().Dump();
}

void BundleMgrService::NotifyBundleScanStatus()
{
    APP_LOGI("PublishCommonEvent for bundle scan finished");
    AAFwk::Want want;
    want.SetAction(COMMON_EVENT_BUNDLE_SCAN_FINISHED);
    EventFwk::CommonEventData commonEventData { want };
    if (!EventFwk::CommonEventManager::PublishCommonEvent(commonEventData)) {
        notifyBundleScanStatus = true;
        APP_LOGE("PublishCommonEvent for bundle scan finished failed");
    } else {
        APP_LOGI("PublishCommonEvent for bundle scan finished succeed");
    }
}

void BundleMgrService::OnAddSystemAbility(int32_t systemAbilityId, const std::string& deviceId)
{
    APP_LOGI("OnAddSystemAbility systemAbilityId:%{public}d added", systemAbilityId);
    if (COMMON_EVENT_SERVICE_ID == systemAbilityId && notifyBundleScanStatus) {
        NotifyBundleScanStatus();
    }
#ifdef CODE_SIGNATURE_ENABLE
    if (systemAbilityId == COMMON_EVENT_SERVICE_ID) {
        AOTSignDataCacheMgr::GetInstance().RegisterScreenUnlockListener();
    }
#endif
    if (EL5_FILEKEY_SERVICE_ABILITY_ID == systemAbilityId) {
        int32_t reg = Security::AccessToken::El5FilekeyManagerKit::RegisterCallback(sptr(new El5FilekeyCallback()));
        APP_LOGI("Register El5FilekeyCallback result: %{public}d", reg);
    }
    if (ABILITY_MANAGER_SERVICE_ID == systemAbilityId) {
        BundleResourceHelper::RegisterConfigurationObserver();
    }
}

bool BundleMgrService::Hidump(const std::vector<std::string> &args, std::string& result) const
{
    if (hidumpHelper_ && hidumpHelper_->Dump(args, result)) {
        return true;
    }

    APP_LOGD("HidumpHelper failed");
    return false;
}

int32_t BundleMgrService::OnExtension(const std::string& extension, MessageParcel& data, MessageParcel& reply)
{
    APP_LOGI("extension is %{public}s.", extension.c_str());
    std::shared_ptr<BundleBackupMgr> bundleBackupMgr = DelayedSingleton<BundleBackupMgr>::GetInstance();
    if (bundleBackupMgr == nullptr) {
        APP_LOGE("Get BundleBackupMgr failed");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    ErrCode ret = ERR_OK;
    if (extension == EXTENSION_BACKUP) {
        ret = bundleBackupMgr->OnBackup(data, reply);
        if (ret != ERR_OK) {
            APP_LOGE("OnBackup failed, err is %{public}d.", ret);
            return ret;
        }
    } else if (extension == EXTENSION_RESTORE) {
        ret = bundleBackupMgr->OnRestore(data, reply);
        if (ret != ERR_OK) {
            APP_LOGE("OnRestore failed, err is %{public}d.", ret);
            return ret;
        }
    } else if (extension == EXTENSION_CLEAN) {
        // The cleanup (delete fingerprint + write the bmsCleanRecovery flag) must run only in cleanup mode:
        // outside cleanup mode, BMS is not in the cleanup window and cleaning would corrupt data.
        // Refuse when not in cleanup mode.
        if (dataMgr_ == nullptr || !dataMgr_->IsCleanupModeEnabled()) {
            APP_LOGE("OnClean dispatched but not in cleanup mode, refuse to clean");
            return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
        }
        auto bundleCleanMgr = DelayedSingleton<BundleCleanMgr>::GetInstance();
        if (bundleCleanMgr == nullptr) {
            APP_LOGE("Get BundleCleanMgr failed");
            return ERR_APPEXECFWK_NULL_PTR;
        }
        ret = bundleCleanMgr->OnClean();
        if (ret != ERR_OK) {
            APP_LOGE("OnClean failed, err is %{public}d.", ret);
            return ret;
        }
    }
    return ERR_OK;
}
}  // namespace AppExecFwk
}  // namespace OHOS
