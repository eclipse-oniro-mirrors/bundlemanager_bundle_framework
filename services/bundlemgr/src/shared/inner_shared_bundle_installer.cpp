/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#include "inner_shared_bundle_installer.h"

#include <set>
#include <tuple>

#include <algorithm>
#include <fcntl.h>

#include "aot/aot_handler.h"
#include "app_provision_info_manager.h"
#include "bundle_dedup_so_helper.h"
#include "bundle_mgr_service.h"
#include "bundle_service_constants.h"
#include "bundle_util.h"
#include "dual_mode_helper.h"
#include "installd_client.h"
#include "ipc/extract_module_files_param.h"
#include "ipc_skeleton.h"
#include "patch_data_mgr.h"
#include "reconcile_cache_helper.h"

namespace OHOS {
namespace AppExecFwk {
using namespace OHOS::Security;
namespace {
constexpr const char* HSP_VERSION_PREFIX = "v";
constexpr int32_t MAX_FILE_NUMBER = 128;
constexpr const char* COMPILE_SDK_TYPE_OPEN_HARMONY = "OpenHarmony";
constexpr const char* DEBUG_APP_IDENTIFIER = "DEBUG_LIB_ID";
}

InnerSharedBundleInstaller::InnerSharedBundleInstaller(const std::string &path)
    : sharedBundlePath_(path), bundleInstallChecker_(std::make_unique<BundleInstallChecker>())
{
    APP_LOGD("inner shared bundle installer instance is created");
}

InnerSharedBundleInstaller::~InnerSharedBundleInstaller()
{
    APP_LOGD("inner shared bundle installer instance is destroyed");
    BundleUtil::DeleteTempDirs(toDeleteTempHspPath_);
}

ErrCode InnerSharedBundleInstaller::PrepareFiles(int64_t &totalSize, bool isPreInstallApp, bool checkTotalSize)
{
    inputPaths_.clear();
    const auto mode = isPreInstallApp ? PackageCheckMode::PREINSTALL : PackageCheckMode::INSTALL;
    ErrCode result = BundleUtil::CheckFilePath({sharedBundlePath_}, inputPaths_, checkTotalSize, mode);
    CHECK_RESULT(result, "hsp files check failed %{public}d");
    return checkTotalSize ? BundleUtil::AccumulateInstallPackageSize(inputPaths_, totalSize) : ERR_OK;
}

ErrCode InnerSharedBundleInstaller::ParseFiles(const InstallCheckParam &checkParam)
{
    APP_LOGD("parsing shared bundle files, path : %{private}s", sharedBundlePath_.c_str());
    if (inputPaths_.empty()) {
        int64_t totalSize = 0;
        ErrCode result = PrepareFiles(totalSize, checkParam.isPreInstallApp, false);
        CHECK_RESULT(result, "prepare shared bundle files failed %{public}d");
    }
    isLargeInstall_ = checkParam.isLargeInstall;
    std::vector<std::string> inBundlePaths;
    inBundlePaths.swap(inputPaths_);
    ErrCode result = ERR_OK;

    if (!checkParam.isPreInstallApp) {
        // copy the haps to the dir which cannot be accessed from caller
        result = CopyHspToSecurityDir(inBundlePaths);
        CHECK_RESULT(result, "copy file failed %{public}d");
    }

    // check number and type of the hsp and sig files
    std::vector<std::string> bundlePaths;
    result = ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFileDir_);
    CHECK_RESULT(result, "obtain hsp file path or signature file path failed due to %{public}d");

    // check syscap
    ErrCode checkSysCapRes = bundleInstallChecker_->CheckSysCap(bundlePaths);
    if (checkSysCapRes != ERR_OK) {
        APP_LOGD("hap syscap check failed %{public}d", result);
    }
    // verify signature info for all haps
    spmSession_ = BundleSpmManager::InstallSession::CheckSignAndInitSession(Constants::INVALID_USERID,
        bundlePaths, false, *bundleInstallChecker_, result, false);
    if (result == ERR_OK) {
        spmSession_.GetHapVerifyResults(hapVerifyResults_);
    }
    // No on-demand recovery chain on this entry: wrap the raw AT recovery codes.
    result = BundleSpmManager::WrapRecoverableSpmErrorCode(result);
    CHECK_RESULT(result, "hap files check signature info failed %{public}d");

    // parse bundle infos
    result = bundleInstallChecker_->ParseHapFiles(bundlePaths, checkParam, hapVerifyResults_, parsedBundles_);
    CHECK_RESULT(result, "parse haps file failed %{public}d");

    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    // BOPD mode blocks third-party shared bundle install/update; pre-install apps and system apps are allowed.
    // Cross-app HSP does not support the recover flow, so only the pre-install flag and app type gate it.
    // Order cheap field checks before the BOPD system-parameter read so allowed installs short-circuit
    // without reading ohos.boot.bopd.mode.
    if (dataMgr != nullptr && !parsedBundles_.empty() && !checkParam.isPreInstallApp &&
        parsedBundles_.begin()->second.GetAppType() == Constants::AppType::THIRD_PARTY_APP &&
        dataMgr->IsBopdModeEnabled()) {
        LOG_E(BMS_TAG_INSTALLER, "install shared bundle %{public}s is not allowed in bopd mode",
            parsedBundles_.begin()->second.GetBundleName().c_str());
        return ERR_APPEXECFWK_INSTALL_BOPD_MODE_DISABLED;
    }

    // check multiple HSP consistency (bundleName,versionCode, appType, bundleType, isStage)
    result = bundleInstallChecker_->CheckMultipleHspConsistency(parsedBundles_);
    CHECK_RESULT(result, "check multiple hsp consistency failed %{public}d");

    // check u1Enable
    result = bundleInstallChecker_->CheckNoU1Enable(parsedBundles_);
    CHECK_RESULT(result, "check u1Enable failed %{public}d");

    // check install permission
    result = bundleInstallChecker_->CheckInstallPermission(checkParam, hapVerifyResults_);
    CHECK_RESULT(result, "check install permission failed %{public}d");

    // check hsp install condition
    result = bundleInstallChecker_->CheckHspInstallCondition(hapVerifyResults_);
    CHECK_RESULT(result, "check hsp install condition failed %{public}d");

    // to send notify of start install shared application
    sendStartSharedBundleInstallNotify(checkParam, parsedBundles_);

    // check device type
    if (checkSysCapRes != ERR_OK) {
        result = bundleInstallChecker_->CheckDeviceType(parsedBundles_, checkSysCapRes);
        if (result != ERR_OK) {
            APP_LOGE("check device type failed %{public}d", result);
            return ERR_APPEXECFWK_INSTALL_SYSCAP_FAILED_AND_DEVICE_TYPE_ERROR;
        }
    }
    if (parsedBundles_.empty()) {
        APP_LOGE("parsedBundles is empty");
    } else {
        bundleName_ = parsedBundles_.begin()->second.GetBundleName();
    }
    // Check each escape package before native attributes are merged across packages.
    result = CheckAlternateModuleContents();
    CHECK_RESULT(result, "check alternate module contents failed %{public}d");

    // check native file
    result = bundleInstallChecker_->CheckMultiNativeFile(parsedBundles_);
    CHECK_RESULT(result, "native so is incompatible in all haps %{public}d");

    // check enterprise bundle
    /* At this place, hapVerifyResults cannot be empty and unnecessary to check it */
    verifyRes_ = hapVerifyResults_[0];
    isEnterpriseBundle_ = bundleInstallChecker_->CheckEnterpriseBundle(hapVerifyResults_[0]);
    appIdentifier_ = (hapVerifyResults_[0].GetProvisionInfo().type == Security::Verify::ProvisionType::DEBUG) ?
        DEBUG_APP_IDENTIFIER : hapVerifyResults_[0].GetProvisionInfo().bundleInfo.appIdentifier;
    compileSdkType_ = parsedBundles_.empty() ? COMPILE_SDK_TYPE_OPEN_HARMONY :
        (parsedBundles_.begin()->second).GetBaseApplicationInfo().compileSdkType;

    return CheckWithInstalledInfo();
}

ErrCode InnerSharedBundleInstaller::CheckWithInstalledInfo()
{
    ErrCode result = ERR_OK;
    // check label info
    result = CheckAppLabelInfo();
    CHECK_RESULT(result, "check label info failed %{public}d");
    result = CheckAlternateModuleModules();
    CHECK_RESULT(result, "check alternate module modules failed %{public}d");

    // check AppDistributionType
    result = CheckAppDistributionType(hapVerifyResults_);
    CHECK_RESULT(result, "check app distribution type info failed %{public}d");

    // delivery sign profile to code signature
    result = DeliveryProfileToCodeSign(hapVerifyResults_);
    CHECK_RESULT(result, "delivery sign profile failed %{public}d");
    return result;
}

ErrCode InnerSharedBundleInstaller::CheckAppDistributionType(
    const std::vector<Security::Verify::HapVerifyResult> &hapVerifyResults)
{
    if (isBundleExist_) {
        LOG_I(BMS_TAG_INSTALLER, "no check appDisType when cross-app shared bundles update");
        return ERR_OK;
    }
    for (uint32_t i = 0; i < hapVerifyResults.size(); ++i) {
        Security::Verify::ProvisionInfo provisionInfo = hapVerifyResults[i].GetProvisionInfo();
        auto res = bundleInstallChecker_->CheckAppDistributionType(provisionInfo.distributionType);
        if (res != ERR_OK) {
            LOG_E(BMS_TAG_INSTALLER,
                "check appDisType failed when cross-app shared bundles installed %{public}d", res);
            return ERR_APP_DISTRIBUTION_TYPE_NOT_ALLOW_INSTALL;
        }
    }
    return ERR_OK;
}

void InnerSharedBundleInstaller::sendStartSharedBundleInstallNotify(const InstallCheckParam &installCheckParam,
    const std::unordered_map<std::string, InnerBundleInfo> &infos)
{
    if (!installCheckParam.needSendEvent) {
        APP_LOGW("sendStartSharedBundleInstallNotify needSendEvent is false");
        return;
    }
    for (auto item : infos) {
        APP_LOGD("sendStartSharedBundleInstallNotify %{public}s  %{public}s %{public}s %{public}s",
            item.second.GetBundleName().c_str(), item.second.GetCurModuleName().c_str(),
            item.second.GetAppId().c_str(), item.second.GetAppIdentifier().c_str());
        NotifyBundleEvents installRes = {
            .type = NotifyType::START_INSTALL,
            .bundleType = static_cast<int32_t>(BundleType::SHARED),
            .bundleName = item.second.GetBundleName(),
            .modulePackage = item.second.GetCurModuleName(),
            .appId = item.second.GetAppId(),
            .appIdentifier = item.second.GetAppIdentifier()
        };
        if (NotifyBundleStatusOfShared(installRes) != ERR_OK) {
            APP_LOGW("notify status failed for start install");
        }
    }
}

ErrCode InnerSharedBundleInstaller::NotifyBundleStatusOfShared(const NotifyBundleEvents &installRes)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (!dataMgr) {
        APP_LOGE("Get dataMgr shared_ptr nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    commonEventMgr->NotifyBundleStatus(installRes, dataMgr);
    return ERR_OK;
}

ErrCode InnerSharedBundleInstaller::Install(const InstallParam &installParam)
{
    if (parsedBundles_.empty()) {
        APP_LOGD("no bundle to install");
        return ERR_OK;
    }
    
    if (hapVerifyResults_.empty()) {
        return ERR_APPEXECFWK_HAP_VERIFY_RES_EMPTY;
    }
    ErrCode result = ERR_OK;
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        APP_LOGE("Get dataMgr shared_ptr nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }

    bundleName_ = parsedBundles_.begin()->second.GetBundleName();
    auto &mtx = dataMgr->GetBundleMutex(bundleName_);
    std::lock_guard lock {mtx};
    result = CheckWithInstalledInfo();
    isSoFakeDecompression_ = false;
    CHECK_RESULT(result, "CheckWithInstalledInfo failed %{public}d");
    if (isLargeInstall_ && isBundleExist_) {
        result = CheckRetainedPcModules();
        CHECK_RESULT(result, "large shared bundle update requires PC-only modules, err=%{public}d");
    }
    installStarted_ = true;
    AddAppProvisionInfo(bundleName_, hapVerifyResults_[0].GetProvisionInfo());
    for (auto &item : parsedBundles_) {
        result = ExtractSharedBundles(item.first, item.second);
        item.second.SetApplicationFlags(installParam.preinstallSourceFlag);
        CHECK_RESULT(result, "extract shared bundles failed %{public}d");
    }

    MergeBundleInfos();

    newBundleInfo_.ResetAOTFlags();
    AOTHandler::DeleteHostPrivateSharedHspAOT(bundleName_);

    UpdateRouterInfoForSharedBundle(newBundleInfo_);
    result = SavePreInstallInfo(installParam);
    CHECK_RESULT(result, "save pre install info failed %{public}d");

    result = SaveBundleInfoToStorage();
    CHECK_RESULT(result, "save bundle info to storage failed %{public}d");

    // save specifiedDistributionType and additionalInfo
    SaveInstallParamInfo(bundleName_, installParam);
    PatchDataMgr::GetInstance().ProcessPatchInfo(bundleName_, {parsedBundles_.begin()->first},
        newBundleInfo_.GetBaseBundleInfo().versionCode, AppPatchType::SHARED_BUNDLES, installParam.isPatch);
    // check mark install finish
    result = MarkInstallFinish();
    if (result != ERR_OK) {
        APP_LOGE("mark install finish failed %{public}d", result);
        RollBack();
        return result;
    }
    APP_LOGD("install shared bundle successfully: %{public}s", bundleName_.c_str());
    if (isSoFakeDecompression_) {
        BundleUtil::BundleInstallFinished(bundleName_);
    }
    // SPM ON: shared bundles only borrow the AT verification inside the session and do
    // not request permissions; close the session explicitly (rollback + cache clear).
    spmSession_.Rollback();
    return result;
}

void InnerSharedBundleInstaller::RollBack()
{
    if (!installStarted_) {
        return;
    }
    // delete created directories
    for (auto iter = createdDirs_.crbegin(); iter != createdDirs_.crend(); ++iter) {
        ErrCode err = InstalldClient::GetInstance()->RemoveDir(*iter, BundleDirScene::REMOVE_MODULE_DIR, bundleName_);
        if (err != ERR_OK) {
            APP_LOGE("clean dir of %{public}s failed: %{public}s", bundleName_.c_str(), iter->c_str());
        }
    }

    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        APP_LOGE("get dataMgr failed");
        return;
    }

    // rollback database
    if (!isBundleExist_) {
        // Reconcile cache (v10, ADR-13/R-15): drop the cache the attempt
        // pre-wrote BEFORE the fresh record's DB delete below
        // (delete-then-rollback, no rebuild). The batch rollback
        // (SharedBundleInstaller ScopeGuard) replays this on already-finished
        // sibling bundles after another bundle in the batch failed; the record
        // just written by the install must not survive it. Best-effort (INV-3).
        RemoveCacheForBundle(newBundleInfo_);
        if (!dataMgr->DeleteSharedBundleInfo(bundleName_)) {
            APP_LOGE("rollback new bundle failed : %{public}s", bundleName_.c_str());
        }
        if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->DeleteAppProvisionInfo(bundleName_)) {
            APP_LOGE("bundleName: %{public}s delete appProvisionInfo failed", bundleName_.c_str());
        }
        return;
    }

    // Reconcile cache (v12, R-15): update-failure rollback — restore the
    // record from the pre-update info BEFORE the DB restore below brings
    // the old record back (INV-8: the cache-side action precedes the
    // DB-side action; the atomic same-name replace is the rollback mirror
    // of the pre-commit write). A failed restore falls back to removal —
    // DB-old + cache-missing stays reconcile-repairable; a stale record of
    // the failed update must not survive. Best-effort (INV-3).
    ReconcileCacheHelper::RestoreCache(oldBundleInfo_);
    if (!dataMgr->UpdateInnerBundleInfo(oldBundleInfo_)) {
        if (!dataMgr->UpdateInnerBundleInfo(oldBundleInfo_, false)) {
            APP_LOGE("rollback old bundle failed : %{public}s", bundleName_.c_str());
        }
    }

    PatchDataMgr::GetInstance().DeleteInnerPatchInfo(bundleName_);
}

void InnerSharedBundleInstaller::RemoveCacheForBundle(const InnerBundleInfo &info)
{
    // Effective cache bundle name derivation mirrors
    // ReconcileCacheHelper::BuildParam (persisted clone-app flag wins).
    const std::string cacheBundleName = info.IsDualModeCloneApp()
        ? DualModeHelper::GetDualModeBundleName(info.GetBundleName()) : info.GetBundleName();
    // v11: single shared copy per bundle under the public directory — the
    // removal carries no user-dimension addressing. Best-effort (INV-3).
    ErrCode ret = InstalldClient::GetInstance()->RemoveReconcileCache(cacheBundleName);
    if (ret != ERR_OK) {
        APP_LOGW("remove reconcile cache failed, errCode=%{public}d, bundleName: %{public}s",
            ret, cacheBundleName.c_str());
    }
}

bool InnerSharedBundleInstaller::CheckDependency(const Dependency &dependency) const
{
    if (dependency.bundleName != bundleName_) {
        APP_LOGE("bundle name not match : %{public}s, %{public}s", bundleName_.c_str(), dependency.bundleName.c_str());
        return false;
    }

    for (const auto &item : parsedBundles_) {
        const auto bundleInfo = item.second;
        BaseSharedBundleInfo sharedBundle;
        bool isModuleExist = bundleInfo.GetMaxVerBaseSharedBundleInfo(dependency.moduleName, sharedBundle);
        if (isModuleExist && dependency.versionCode <= sharedBundle.versionCode) {
            return true;
        }
    }

    APP_LOGE("dependency not match");
    return false;
}

void InnerSharedBundleInstaller::SendBundleSystemEvent(const EventInfo &eventTemplate) const
{
    EventInfo eventInfo = eventTemplate;
    eventInfo.bundleName = bundleName_;
    eventInfo.versionCode = newBundleInfo_.GetBaseBundleInfo().versionCode;
    eventInfo.callingUid = IPCSkeleton::GetCallingUid();
    eventInfo.isSoFakeDecompression = isSoFakeDecompression_;
    GetInstallEventInfo(eventInfo);
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr != nullptr) {
        dataMgr->GetOdidByBundleName(bundleName_, eventInfo.odid);
    }

    BundleEventType eventType = isBundleExist_ ? BundleEventType::UPDATE : BundleEventType::INSTALL;
    EventReport::SendBundleSystemEvent(eventType, eventInfo);
}

ErrCode InnerSharedBundleInstaller::CheckAppLabelInfo()
{
    if (parsedBundles_.empty()) {
        APP_LOGE("parsedBundles is empty");
        return ERR_OK;
    }
    bundleName_ = parsedBundles_.begin()->second.GetBundleName();

    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        APP_LOGE("Get dataMgr shared_ptr nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }

    oldBundleInfo_ = InnerBundleInfo {};
    isBundleExist_ = dataMgr->FetchInnerBundleInfo(bundleName_, oldBundleInfo_);
    if (isBundleExist_) {
        ErrCode ret = CheckBundleTypeWithInstalledVersion();
        CHECK_RESULT(ret, "check bundle type with installed version failed %{public}d");

        // check old InnerBundleInfo together
        parsedBundles_.emplace(bundleName_, oldBundleInfo_);
    } else {
        if (parsedBundles_.begin()->second.GetApplicationBundleType() != BundleType::SHARED) {
            APP_LOGE("installing bundle is not hsp");
            return ERR_APPEXECFWK_INSTALL_PARAM_ERROR;
        }
    }

    if (isBundleExist_) {
        parsedBundles_.erase(bundleName_);
    }
    return ERR_OK;
}

ErrCode InnerSharedBundleInstaller::CheckAlternateModuleContents() const
{
    for (const auto &[path, bundle] : parsedBundles_) {
        for (const auto &[package, module] : bundle.GetInnerModuleInfos()) {
            if (!module.alternateModule) {
                continue;
            }
            std::string cpuAbi;
            std::string nativePath;
            if (bundle.FetchNativeSoAttrs(package, cpuAbi, nativePath)) {
                APP_LOGE("alternate module contains unsupported native code");
                return ERR_APPEXECFWK_INSTALL_ALTERNATE_MODULE_INVALID;
            }
        }
    }
    return ERR_OK;
}

ErrCode InnerSharedBundleInstaller::CheckAlternateModuleModules() const
{
    for (const auto &[path, bundle] : parsedBundles_) {
        const auto &modules = bundle.GetInnerModuleInfos();
        if (modules.empty()) {
            return ERR_APPEXECFWK_INSTALL_PARAM_ERROR;
        }
        const auto &module = modules.begin()->second;
        if (!module.alternateModule || (isBundleExist_ &&
            oldBundleInfo_.FindSharedModule(module.moduleName, module.versionCode, false) != nullptr)) {
            continue;
        }
        bool paired = false;
        for (const auto &[candidatePath, candidate] : parsedBundles_) {
            if (candidate.FindSharedModule(module.moduleName, module.versionCode, false) != nullptr) {
                paired = true;
                break;
            }
        }
        if (!paired) {
            APP_LOGE("business and alternate module pairing check failed");
            return ERR_APPEXECFWK_INSTALL_DEPENDENT_MODULE_NOT_EXIST;
        }
    }
    return ERR_OK;
}

ErrCode InnerSharedBundleInstaller::CheckBundleTypeWithInstalledVersion()
{
    if (oldBundleInfo_.GetApplicationBundleType() != BundleType::SHARED) {
        APP_LOGE("old bundle is not shared");
        return ERR_APPEXECFWK_INSTALL_COMPATIBLE_POLICY_NOT_SAME;
    }

    for (const auto &item : parsedBundles_) {
        auto& sharedModules = item.second.GetInnerSharedModuleInfos();
        if (sharedModules.empty() || sharedModules.begin()->second.empty()) {
            APP_LOGW("inner shared module infos not found (%{public}s)", item.second.GetBundleName().c_str());
            continue;
        }

        auto& sharedModule = sharedModules.begin()->second.front();
        BaseSharedBundleInfo installedSharedModule;
        if (oldBundleInfo_.GetMaxVerBaseSharedBundleInfo(sharedModule.moduleName, installedSharedModule) &&
            installedSharedModule.versionCode > sharedModule.versionCode) {
            LOG_NOFUNC_W(BMS_TAG_COMMON, "shared bundle downgrade oldv %{public}d newv %{public}d",
                installedSharedModule.versionCode, sharedModule.versionCode);
            return ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
        }
    }
    return ERR_OK;
}

ErrCode InnerSharedBundleInstaller::MkdirIfNotExist(BundleDirScene scene, const std::string &dir)
{
    bool isDirExist = false;
    ErrCode result = InstalldClient::GetInstance()->IsExistDir(dir, isDirExist);
    CHECK_RESULT(result, "check if dir exist failed %{public}d");
    if (!isDirExist) {
        result = InstalldClient::GetInstance()->CreateBundleDir(bundleName_, scene, dir);
        CHECK_RESULT(result, "create dir failed %{public}d");
        createdDirs_.emplace_back(dir);
    }
    return result;
}

ErrCode InnerSharedBundleInstaller::ExtractSharedBundles(const std::string &bundlePath, InnerBundleInfo &newInfo)
{
    ErrCode result = ERR_OK;
    std::string bundleDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName_;
    result = MkdirIfNotExist(BundleDirScene::BUNDLE_CODE_DIR, bundleDir);
    CHECK_RESULT(result, "check bundle dir failed %{public}d");
    newInfo.SetAppCodePath(bundleDir);

    uint32_t versionCode = newInfo.GetVersionCode();
    std::string versionDir = bundleDir + ServiceConstants::PATH_SEPARATOR + HSP_VERSION_PREFIX
        + std::to_string(versionCode);
    result = MkdirIfNotExist(BundleDirScene::MODULE_DIR, versionDir);
    CHECK_RESULT(result, "check version dir failed %{public}d");

    auto &moduleName = newInfo.GetInnerModuleInfos().begin()->second.moduleName;
    std::string moduleDir = versionDir + ServiceConstants::PATH_SEPARATOR + moduleName;
    result = MkdirIfNotExist(BundleDirScene::MODULE_DIR, moduleDir);
    CHECK_RESULT(result, "check module dir failed %{public}d");

    const bool alternateModule = newInfo.GetInnerModuleInfos().begin()->second.alternateModule;
    result = ProcessNativeLibrary(bundlePath, moduleDir, moduleName, versionDir, newInfo);
    CHECK_RESULT(result, "ProcessNativeLibrary failed %{public}d");

    if (alternateModule) {
        isPreInstalledBundle_ = newInfo.IsPreInstallApp();
    }
    // The dedup step below reads dedupfiles.json from the hsp package: the
    // preinstall flow keeps the source file at bundlePath, the normal flow
    // moves the hsp to realHspPath, so read where it actually lives after the save.
    std::string installedHspPath = bundlePath;
    if (newInfo.IsPreInstallApp()) {
        if (alternateModule) {
            result = VerifyCodeSignatureForHsp(bundlePath, appIdentifier_, isEnterpriseBundle_,
                compileSdkType_ == COMPILE_SDK_TYPE_OPEN_HARMONY, bundleName_);
            CHECK_RESULT(result, "verify preinstalled alternate module HSP code signature failed %{public}d");
        }
        // preInstallApp does not need to copy hsp
        newInfo.SetModuleHapPath(bundlePath);
    } else {
        // save hsp and so files to installation dir
        std::string realHspPath = moduleDir + ServiceConstants::PATH_SEPARATOR + moduleName +
            (alternateModule ? ServiceConstants::HSP_ESCAPE_SUFFIX : "") + ServiceConstants::HSP_FILE_SUFFIX;
        result = SaveHspToRealInstallationDir(bundlePath, moduleDir, moduleName, alternateModule, versionCode);
        CHECK_RESULT(result, "save hsp file failed %{public}d");
        newInfo.SetModuleHapPath(realHspPath);
        installedHspPath = realHspPath;
    }
    bool isCompressNativeLibs = newInfo.IsCompressNativeLibs(moduleName);
    if (isCompressNativeLibs) {
        // move so to real path
        result = MoveSoToRealPath(moduleName, versionCode);
        CHECK_RESULT(result, "move so to real path failed %{public}d");
    }
    // dedup so: link the so files recorded in the HSP dedupfiles.json into
    // the real so path, still inside the install transaction (the links live
    // in the version dir the transaction owns; a failure returns through the
    // existing rollback). The call runs for the uncompressed form and for an
    // empty native library path (the abi-derivation-failure fallback) too:
    // the helper fails both closed with 8519951 instead of installing a
    // shared bundle whose so is missing at runtime. A manifest with no entry
    // matching the module abi is the trusted zero-match case: the helper only
    // WARNs and the install continues.
    std::string realSoPath;
    if (isCompressNativeLibs && !nativeLibraryPath_.empty()) {
        realSoPath = versionDir + ServiceConstants::PATH_SEPARATOR + nativeLibraryPath_ +
            ServiceConstants::PATH_SEPARATOR;
    }
    result = DedupSoHelper::ProcessDedupSoFiles(installedHspPath, newInfo, realSoPath, cpuAbi_);
    CHECK_RESULT(result, "fail to ProcessDedupSoFiles, error is %{public}d");
    newInfo.AddModuleSrcDir(moduleDir);
    newInfo.AddModuleResPath(moduleDir);
    newInfo.UpdateSharedModuleInfo();
    return ERR_OK;
}

void InnerSharedBundleInstaller::UpdateInnerModuleInfo(const std::string packageName,
    const InnerModuleInfo &innerModuleInfo)
{
    newBundleInfo_.ReplaceInnerModuleInfo(packageName, innerModuleInfo);
    std::string moduleDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName_ +
        ServiceConstants::PATH_SEPARATOR + HSP_VERSION_PREFIX + std::to_string(innerModuleInfo.versionCode) +
        ServiceConstants::PATH_SEPARATOR + innerModuleInfo.moduleName;
    bool isDirExist = false;
    ErrCode result = InstalldClient::GetInstance()->IsExistDir(moduleDir, isDirExist);
    if (isDirExist) {
        newBundleInfo_.SetCurrentModulePackage(packageName);
        newBundleInfo_.AddModuleSrcDir(moduleDir);
        newBundleInfo_.AddModuleResPath(moduleDir);
    } else {
        APP_LOGW("update path failed %{public}s %{public}d", moduleDir.c_str(), result);
    }
}

ErrCode InnerSharedBundleInstaller::CheckRetainedPcModules() const
{
    std::set<std::tuple<std::string, uint32_t, bool>> incomingModules;
    for (const auto &item : parsedBundles_) {
        for (const auto &entry : item.second.GetInnerSharedModuleInfos()) {
            if (!entry.second.empty()) {
                const auto &module = entry.second.front();
                incomingModules.emplace(module.modulePackage, module.versionCode, module.alternateModule);
            }
        }
    }
    for (const auto &entry : oldBundleInfo_.GetInnerSharedModuleInfos()) {
        for (const auto &module : entry.second) {
            if (incomingModules.count({entry.first, module.versionCode, module.alternateModule}) == 0 &&
                !BundleInstallChecker::IsPcModule(module.deviceTypes)) {
                return ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE;
            }
        }
    }
    return ERR_OK;
}

void InnerSharedBundleInstaller::MergeBundleInfos()
{
    auto iter = parsedBundles_.begin();
    if (isBundleExist_) {
        newBundleInfo_ = oldBundleInfo_;
    } else {
        newBundleInfo_ = iter->second;
        ++iter;
    }

    for (; iter != parsedBundles_.end(); ++iter) {
        const auto &currentBundle = iter->second;
        const auto& infos = currentBundle.GetInnerSharedModuleInfos();
        if (infos.empty()) {
            continue;
        }

        const auto& innerModuleInfos = infos.begin()->second;
        if (!innerModuleInfos.empty()) {
            const auto& innerModuleInfo = innerModuleInfos.front();
            newBundleInfo_.InsertInnerSharedModuleInfo(innerModuleInfo.modulePackage, innerModuleInfo);
            newBundleInfo_.ResetAlternateModuleState(innerModuleInfo.moduleName, innerModuleInfo.versionCode);
            if (!innerModuleInfo.alternateModule) {
                UpdateInnerModuleInfo(innerModuleInfo.modulePackage, innerModuleInfo);
            }
        }
        // update version
        if (newBundleInfo_.GetBaseBundleInfo().versionCode < currentBundle.GetBaseBundleInfo().versionCode) {
            newBundleInfo_.UpdateBaseBundleInfo(currentBundle.GetBaseBundleInfo(), false);
            newBundleInfo_.UpdateBaseApplicationInfo(currentBundle);
            newBundleInfo_.UpdateReleaseType(currentBundle);
        }
    }

    newBundleInfo_.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    newBundleInfo_.SetHideDesktopIcon(true);
}

ErrCode InnerSharedBundleInstaller::SavePreInstallInfo(const InstallParam &installParam)
{
    if (!installParam.needSavePreInstallInfo) {
        APP_LOGD("no need to save pre install info");
        return ERR_OK;
    }

    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        APP_LOGE("get dataMgr failed");
        return ERR_APPEXECFWK_NULL_PTR;
    }

    PreInstallBundleInfo preInstallBundleInfo;
    if (!dataMgr->GetPreInstallBundleInfo(bundleName_, preInstallBundleInfo)) {
        preInstallBundleInfo.SetBundleName(bundleName_);
    }
    preInstallBundleInfo.SetVersionCode(newBundleInfo_.GetBaseBundleInfo().versionCode);
    for (const auto &item : parsedBundles_) {
        preInstallBundleInfo.AddBundlePath(item.first);
    }
#ifdef USE_PRE_BUNDLE_PROFILE
    preInstallBundleInfo.SetRemovable(installParam.removable);
#else
    preInstallBundleInfo.SetRemovable(newBundleInfo_.IsRemovable());
#endif
    auto applicationInfo = newBundleInfo_.GetBaseApplicationInfo();
    newBundleInfo_.AdaptMainLauncherResourceInfo(applicationInfo, true);
    preInstallBundleInfo.SetLabelId(applicationInfo.labelResource.id);
    preInstallBundleInfo.SetIconId(applicationInfo.iconResource.id);
    preInstallBundleInfo.SetDescriptionId(applicationInfo.descriptionId);
    preInstallBundleInfo.SetModuleName(applicationInfo.labelResource.moduleName);
    preInstallBundleInfo.SetSystemApp(applicationInfo.isSystemApp);
    preInstallBundleInfo.SetBundleType(BundleType::SHARED);
    dataMgr->SavePreInstallBundleInfo(bundleName_, preInstallBundleInfo);
    return ERR_OK;
}

ErrCode InnerSharedBundleInstaller::SaveBundleInfoToStorage()
{
    // update install mark
    std::string packageName;
    newBundleInfo_.SetInstallMark(bundleName_, packageName, InstallExceptionStatus::INSTALL_FINISH);

    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        APP_LOGE("get dataMgr failed");
        return ERR_APPEXECFWK_NULL_PTR;
    }

    if (isBundleExist_) {
        // Reconcile cache (v10, ADR-13/INV-8): write the cache BEFORE the
        // record-level DB update below. Cross-user type (SHARED): the record
        // carries the empty user set (v14 — shared HSPs have no user
        // dimension). Best-effort (INV-3): a write failure only logs.
        ReconcileCacheHelper::CreateCache(newBundleInfo_);
        if (!dataMgr->UpdateInnerBundleInfo(newBundleInfo_, false)) {
            APP_LOGE("save bundle failed : %{public}s", bundleName_.c_str());
            return ERR_APPEXECFWK_UPDATE_BUNDLE_ERROR;
        }
        return ERR_OK;
    }

    // Reconcile cache (v10, ADR-13/INV-8): same pre-DB ordering for the fresh
    // record insert below (SHARED record: empty user set, v14). Best-effort
    // (INV-3).
    ReconcileCacheHelper::CreateCache(newBundleInfo_);
    dataMgr->UpdateBundleInstallState(bundleName_, InstallState::INSTALL_START);
    if (!dataMgr->AddInnerBundleInfo(bundleName_, newBundleInfo_)) {
        dataMgr->UpdateBundleInstallState(bundleName_, InstallState::INSTALL_FAIL);
        APP_LOGE("save bundle failed : %{public}s", bundleName_.c_str());
        return ERR_APPEXECFWK_ADD_BUNDLE_ERROR;
    }
    dataMgr->UpdateBundleInstallState(bundleName_, InstallState::INSTALL_SUCCESS);
    return ERR_OK;
}

void InnerSharedBundleInstaller::GetInstallEventInfo(EventInfo &eventInfo) const
{
    APP_LOGD("GetInstallEventInfo start, bundleName:%{public}s", bundleName_.c_str());
    eventInfo.fingerprint = newBundleInfo_.GetCertificateFingerprint();
    eventInfo.appDistributionType = newBundleInfo_.GetAppDistributionType();
    eventInfo.hideDesktopIcon = newBundleInfo_.IsHideDesktopIcon();
    eventInfo.timeStamp = BundleUtil::GetCurrentTimeMs();

    // report hapPath and hashValue
    for (const auto &info : parsedBundles_) {
        for (const auto &innerModuleInfo : info.second.GetInnerModuleInfos()) {
            eventInfo.filePath.push_back(innerModuleInfo.second.hapPath);
            eventInfo.hashValue.push_back(innerModuleInfo.second.hashValue);
        }
    }
}

void InnerSharedBundleInstaller::AddAppProvisionInfo(const std::string &bundleName,
    const Security::Verify::ProvisionInfo &provisionInfo) const
{
    AppProvisionInfo appProvisionInfo = bundleInstallChecker_->ConvertToAppProvisionInfo(provisionInfo);
    if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->AddAppProvisionInfo(
        bundleName, appProvisionInfo)) {
        APP_LOGW("bundleName: %{public}s add appProvisionInfo failed", bundleName.c_str());
    }
}

void InnerSharedBundleInstaller::SaveInstallParamInfo(
    const std::string &bundleName, const InstallParam &installParam) const
{
    if (!installParam.specifiedDistributionType.empty()) {
        if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->SetSpecifiedDistributionType(
            bundleName, installParam.specifiedDistributionType)) {
            APP_LOGW("bundleName: %{public}s SetSpecifiedDistributionType failed", bundleName.c_str());
        }
    }
    if (!installParam.additionalInfo.empty()) {
        if (!DelayedSingleton<AppProvisionInfoManager>::GetInstance()->SetAdditionalInfo(
            bundleName, installParam.additionalInfo)) {
            APP_LOGW("bundleName: %{public}s SetAdditionalInfo failed", bundleName.c_str());
        }
    }
}

ErrCode InnerSharedBundleInstaller::CopyHspToSecurityDir(std::vector<std::string> &bundlePaths)
{
    for (size_t index = 0; index < bundlePaths.size(); ++index) {
        auto destination = BundleUtil::CopyFileToSecurityDir(bundlePaths[index], DirType::STREAM_INSTALL_DIR,
            toDeleteTempHspPath_);
        if (destination.empty()) {
            APP_LOGE("copy file %{public}s to security dir failed", bundlePaths[index].c_str());
            return ERR_APPEXECFWK_INSTALL_COPY_HAP_FAILED;
        }
        bundlePaths[index] = destination;
    }
    return ERR_OK;
}

ErrCode InnerSharedBundleInstaller::ObtainHspFileAndSignatureFilePath(const std::vector<std::string> &inBundlePaths,
    std::vector<std::string> &bundlePaths, std::string &signatureFilePath)
{
    if (inBundlePaths.empty()) {
        APP_LOGE("bundle path is empty");
        return ERR_APPEXECFWK_INSTALL_FILE_PATH_EMPTY;
    }
    if (inBundlePaths.size() > MAX_FILE_NUMBER) {
        APP_LOGE("number of files in single shared lib path exceed max number");
        return ERR_APPEXECFWK_INSTALL_FILE_NUMBER_EXCEED_MAX_NUMBER_IN_HSP_LIB_PATH;
    }
    if (inBundlePaths.size() == 1) {
        if (!BundleUtil::EndWith(inBundlePaths[0], ServiceConstants::HSP_FILE_SUFFIX)) {
            APP_LOGE("invalid file in shared bundle dir");
            return ERR_APPEXECFWK_INSTALL_ONLY_HSP_OR_SIG_FILE_CAN_BE_CONTAINED_IN_SHARED_BUNDLE_DIR;
        }
        bundlePaths.emplace_back(inBundlePaths[0]);
        return ERR_OK;
    }
    for (const auto &path : inBundlePaths) {
        if (!BundleUtil::EndWith(path, ServiceConstants::HSP_FILE_SUFFIX) &&
            !BundleUtil::EndWith(path, ServiceConstants::CODE_SIGNATURE_FILE_SUFFIX)) {
            APP_LOGE("only hsp or sig file can be contained in shared bundle dir");
            return ERR_APPEXECFWK_INSTALL_ONLY_HSP_OR_SIG_FILE_CAN_BE_CONTAINED_IN_SHARED_BUNDLE_DIR;
        }
        if (BundleUtil::EndWith(path, ServiceConstants::HSP_FILE_SUFFIX)) {
            bundlePaths.emplace_back(path);
        }
        if (BundleUtil::EndWith(path, ServiceConstants::CODE_SIGNATURE_FILE_SUFFIX)) {
            signatureFilePath = path;
        }
    }
    APP_LOGD("signatureFilePath is %{public}s", signatureFilePath.c_str());
    return ERR_OK;
}

ErrCode InnerSharedBundleInstaller::SaveHspToRealInstallationDir(const std::string &bundlePath,
    const std::string &moduleDir,
    const std::string &moduleName,
    bool isEscape,
    uint32_t versionCode)
{
    // 1. create temp dir
    ErrCode result = ERR_OK;
    std::string tempHspDir = moduleDir + ServiceConstants::PATH_SEPARATOR + moduleName;
    result = MkdirIfNotExist(BundleDirScene::MODULE_DIR, tempHspDir);
    CHECK_RESULT(result, "create tempHspDir dir failed %{public}d");

    // 2. copy hsp to installation dir, and then to verify code signature of hsp
    std::string tempHspPath = tempHspDir + ServiceConstants::PATH_SEPARATOR + moduleName +
        ServiceConstants::HSP_FILE_SUFFIX;
    if (!signatureFileDir_.empty()) {
        result = InstalldClient::GetInstance()->CopySharedHsp(bundleName_, moduleName,
            bundlePath, versionCode, signatureFileDir_);
    } else {
        result = InstalldClient::GetInstance()->MoveSharedHspToCodeDir(
            bundleName_, moduleName, bundlePath, versionCode);
        CHECK_RESULT(result, "copy hsp to install dir failed %{public}d");
        bool isCompileSdkOpenHarmony = (compileSdkType_ == COMPILE_SDK_TYPE_OPEN_HARMONY);
        result = VerifyCodeSignatureForHsp(tempHspPath, appIdentifier_, isEnterpriseBundle_,
            isCompileSdkOpenHarmony, bundleName_);
    }
    CHECK_RESULT(result, "copy hsp to install dir failed %{public}d");
    FILE *hspFp = fopen(tempHspPath.c_str(), "r");
    if (hspFp == nullptr) {
        APP_LOGE("fopen %{public}s failed", tempHspPath.c_str());
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
    int32_t hspFd = fileno(hspFp);
    if (hspFd < 0) {
        APP_LOGE("open %{public}s failed", tempHspPath.c_str());
        fclose(hspFp);
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
    if (fsync(hspFd) != 0) {
        APP_LOGE("fsync %{public}s failed, errno: %{public}d", tempHspPath.c_str(), errno);
        fclose(hspFp);
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }
    (void)fclose(hspFp);

    // 3. move hsp to real installation dir
    APP_LOGD("move hsp of module %{public}s to the real installation dir, isEscape: %{public}d", moduleName.c_str(),
        isEscape);
    result = InstalldClient::GetInstance()->MoveHspToInstallDir(bundleName_, moduleName, versionCode, isEscape);
    CHECK_RESULT(result, "move hsp to install dir failed %{public}d");

    // 4. remove temp dir
    result = InstalldClient::GetInstance()->RemoveDir(tempHspDir, BundleDirScene::REMOVE_MODULE_DIR, bundleName_);
    if (result != ERR_OK) {
        APP_LOGW("remove temp hsp dir %{public}s failed, error is %{public}d", tempHspDir.c_str(), result);
    }
    return ERR_OK;
}

ErrCode InnerSharedBundleInstaller::MoveSoToRealPath(const std::string &moduleName, uint32_t versionCode)
{
    std::string versionDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + bundleName_ +
        ServiceConstants::PATH_SEPARATOR + HSP_VERSION_PREFIX + std::to_string(versionCode);
    // 1. move so files to real installation dir
    std::string realSoPath = versionDir + ServiceConstants::PATH_SEPARATOR + nativeLibraryPath_ +
        ServiceConstants::PATH_SEPARATOR;
    ErrCode result = MkdirIfNotExist(BundleDirScene::SO_DIR, realSoPath);
    CHECK_RESULT(result, "check module dir failed %{public}d");

    if (nativeLibraryPath_.empty()) {
        APP_LOGI("no so libs existed");
        return ERR_OK;
    }
    std::string tempSoPath = versionDir + ServiceConstants::PATH_SEPARATOR +
        ObtainTempSoPath(moduleName, nativeLibraryPath_);
    // check path whether exist
    if (!BundleUtil::IsExistDirNoLog(tempSoPath)) {
        APP_LOGI("-m %{public}s -err %{public}d so path not exist, no need to move", moduleName.c_str(), errno);
        return ERR_OK;
    }
    APP_LOGD("move so files from path %{public}s to path %{public}s", tempSoPath.c_str(), realSoPath.c_str());
    result = InstalldClient::GetInstance()->MoveModuleSoFilesToRealPath(
        bundleName_, versionCode, moduleName, nativeLibraryPath_);
    if (result != ERR_OK) {
        APP_LOGE("move file to real path failed %{public}d", result);
        return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED;
    }

    // 2. remove so temp dir
    std::string deleteTempDir = versionDir + ServiceConstants::PATH_SEPARATOR + moduleName
        + ServiceConstants::TMP_SUFFIX;
    result = InstalldClient::GetInstance()->RemoveDir(deleteTempDir, BundleDirScene::REMOVE_MODULE_DIR, bundleName_);
    if (result != ERR_OK) {
        APP_LOGW("remove hsp temp so dir %{public}s failed, error is %{public}d", deleteTempDir.c_str(), result);
    }
    return ERR_OK;
}

std::string InnerSharedBundleInstaller::ObtainTempSoPath(const std::string &moduleName,
    const std::string &nativeLibPath)
{
    std::string tempSoPath;
    if (nativeLibPath.empty()) {
        APP_LOGE("invalid native libs path");
        return tempSoPath;
    }
    tempSoPath = nativeLibPath;
    auto pos = tempSoPath.find(moduleName);
    if (pos == std::string::npos) {
        tempSoPath = moduleName + ServiceConstants::TMP_SUFFIX + ServiceConstants::PATH_SEPARATOR + tempSoPath;
    } else {
        std::string innerTempStr = moduleName + ServiceConstants::TMP_SUFFIX;
        tempSoPath.replace(pos, moduleName.length(), innerTempStr);
    }
    return tempSoPath + ServiceConstants::PATH_SEPARATOR;
}

ErrCode InnerSharedBundleInstaller::ProcessNativeLibrary(
    const std::string &bundlePath,
    const std::string &moduleDir,
    const std::string &moduleName,
    const std::string &versionDir,
    InnerBundleInfo &newInfo)
{
    std::string cpuAbi;
    if (!newInfo.FetchNativeSoAttrs(moduleName, cpuAbi, nativeLibraryPath_)) {
        return ERR_OK;
    }
    isCompressNativeLibs_ = newInfo.IsCompressNativeLibs(moduleName);
    if (isCompressNativeLibs_) {
        std::string tempNativeLibraryPath = ObtainTempSoPath(moduleName, nativeLibraryPath_);
        if (tempNativeLibraryPath.empty()) {
            APP_LOGE("tempNativeLibraryPath is empty");
            return ERR_APPEXECFWK_INSTALLD_EXTRACT_FILES_FAILED;
        }
        std::string tempSoPath = versionDir + ServiceConstants::PATH_SEPARATOR + tempNativeLibraryPath;
        APP_LOGD("tempSoPath=%{public}s,cpuAbi=%{public}s, bundlePath=%{public}s",
            tempSoPath.c_str(), cpuAbi.c_str(), bundlePath.c_str());
        std::string sharedBuildHash;
        newInfo.GetModuleBuildHash(newInfo.GetCurModuleName(), sharedBuildHash);
        auto hasBuildHash = !sharedBuildHash.empty();
        auto needFakeDecompression = newInfo.IsFakeDecompressionEnable() &&
            BundleUtil::IsSoSupportFakeDecompression(newInfo.GetBundleName(), newInfo.GetIsKeepAlive(),
                bundlePath, hasBuildHash);
        auto isSystemApp = newInfo.IsSystemApp();

        ExtractModuleFilesParam param;
        param.bundleName = bundleName_;
        param.versionCode = static_cast<int32_t>(newInfo.GetVersionCode());
        param.moduleName = moduleName;
        param.bundlePath = bundlePath;
        param.nativeLibraryPath = nativeLibraryPath_;
        param.cpuAbi = cpuAbi;
        param.needFakeDecompression = needFakeDecompression;
        param.isSystemApp = isSystemApp;
        param.hasBuildHash = hasBuildHash;
        auto result = InstalldClient::GetInstance()->ExtractSharedModuleFiles(param);
        CHECK_RESULT(result, "extract shared module files failed %{public}d");

        isSoFakeDecompression_ = isSoFakeDecompression_ || needFakeDecompression;
        // verify hap or hsp code signature for compressed so files
        result = VerifyCodeSignatureForNativeFiles(
            bundlePath, cpuAbi, tempSoPath, signatureFileDir_, newInfo.IsPreInstallApp());
        CHECK_RESULT(result, "fail to VerifyCodeSignature, error is %{public}d");
        cpuAbi_ = cpuAbi;
        tempSoPath_ = tempSoPath;
        isPreInstalledBundle_ = newInfo.IsPreInstallApp();
    } else {
        std::vector<std::string> fileNames;
        auto result = InstalldClient::GetInstance()->GetNativeLibraryFileNames(bundlePath, cpuAbi, fileNames);
        CHECK_RESULT(result, "fail to GetNativeLibraryFileNames, error is %{public}d");
        newInfo.SetNativeLibraryFileNames(moduleName, fileNames);
    }
    return ERR_OK;
}

ErrCode InnerSharedBundleInstaller::VerifyCodeSignatureForNativeFiles(const std::string &bundlePath,
    const std::string &cpuAbi, const std::string &targetSoPath, const std::string &signatureFileDir,
    bool isPreInstalledBundle) const
{
    if (!isPreInstalledBundle) {
        APP_LOGD("not pre-install app, skip verify code signature for native files");
        return ERR_OK;
    }
    APP_LOGD("begin to verify code signature for hsp native files");
    bool isCompileSdkOpenHarmony = (compileSdkType_ == COMPILE_SDK_TYPE_OPEN_HARMONY);
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.bundleName = bundleName_;
    codeSignatureParam.modulePath = bundlePath;
    codeSignatureParam.cpuAbi = cpuAbi;
    codeSignatureParam.targetSoPath = targetSoPath;
    codeSignatureParam.signatureFileDir = signatureFileDir;
    codeSignatureParam.isEnterpriseBundle = isEnterpriseBundle_;
    codeSignatureParam.appIdentifier = appIdentifier_;
    codeSignatureParam.isCompileSdkOpenHarmony = isCompileSdkOpenHarmony;
    codeSignatureParam.isPreInstalledBundle = isPreInstalledBundle;
    codeSignatureParam.isCompressNativeLibrary = isCompressNativeLibs_;
    bundleInstallChecker_->ProcessCodeSignatureParam(verifyRes_, codeSignatureParam);
    spmSession_.FillCodeSignatureParam(verifyRes_, codeSignatureParam);
    return InstalldClient::GetInstance()->VerifyCodeSignature(codeSignatureParam);
}

ErrCode InnerSharedBundleInstaller::VerifyCodeSignatureForHsp(const std::string &tempHspPath,
    const std::string &appIdentifier, bool isEnterpriseBundle, bool isCompileSdkOpenHarmony,
    const std::string &bundleName) const
{
    APP_LOGD("begin to verify code signature for hsp");
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.bundleName = bundleName_;
    codeSignatureParam.modulePath = tempHspPath;
    codeSignatureParam.cpuAbi = cpuAbi_;
    codeSignatureParam.targetSoPath = tempSoPath_;
    codeSignatureParam.appIdentifier = appIdentifier;
    codeSignatureParam.signatureFileDir = signatureFileDir_;
    codeSignatureParam.isEnterpriseBundle = isEnterpriseBundle;
    codeSignatureParam.isCompileSdkOpenHarmony = isCompileSdkOpenHarmony;
    codeSignatureParam.isPreInstalledBundle = isPreInstalledBundle_;
    bundleInstallChecker_->ProcessCodeSignatureParam(verifyRes_, codeSignatureParam);
    spmSession_.FillCodeSignatureParam(verifyRes_, codeSignatureParam);
    return InstalldClient::GetInstance()->VerifyCodeSignatureForHap(codeSignatureParam);
}

ErrCode InnerSharedBundleInstaller::DeliveryProfileToCodeSign(
    std::vector<Security::Verify::HapVerifyResult> &hapVerifyResults) const
{
    if (isBundleExist_) {
        APP_LOGD("shared bundle %{public}s has been installed and unnecessary to delivery sign profile",
            bundleName_.c_str());
        return ERR_OK;
    }
    if (hapVerifyResults.empty()) {
        APP_LOGE("no sign info in the all haps");
        return ERR_APPEXECFWK_INSTALL_FAILED_INCOMPATIBLE_SIGNATURE;
    }

    Security::Verify::ProvisionInfo provisionInfo = hapVerifyResults[0].GetProvisionInfo();
    if (provisionInfo.distributionType == Security::Verify::AppDistType::ENTERPRISE ||
        provisionInfo.distributionType == Security::Verify::AppDistType::ENTERPRISE_NORMAL ||
        provisionInfo.distributionType == Security::Verify::AppDistType::ENTERPRISE_MDM ||
        provisionInfo.type == Security::Verify::ProvisionType::DEBUG) {
        if (provisionInfo.profileBlockLength == 0 || provisionInfo.profileBlock == nullptr) {
            APP_LOGE("invalid sign profile");
            return ERR_APPEXECFWK_INSTALL_FAILED_INCOMPATIBLE_SIGNATURE;
        }
        return spmSession_.DeliverySignProfile(provisionInfo.bundleInfo.bundleName,
            provisionInfo.profileBlockLength, provisionInfo.profileBlock.get());
    }
    return ERR_OK;
}

void InnerSharedBundleInstaller::SetCheckResultMsg(const std::string checkResultMsg) const
{
    bundleInstallChecker_->SetCheckResultMsg(checkResultMsg);
}

ErrCode InnerSharedBundleInstaller::MarkInstallFinish()
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        APP_LOGE("Get dataMgr shared_ptr nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    InnerBundleInfo info;
    if (!dataMgr->FetchInnerBundleInfo(bundleName_, info)) {
        APP_LOGE("mark finish failed, -n %{public}s not exist", bundleName_.c_str());
        return ERR_APPEXECFWK_FETCH_BUNDLE_ERROR;
    }
    info.SetBundleStatus(InnerBundleInfo::BundleStatus::ENABLED);
    info.SetBundleCheckBySpm(true);
    info.SetInstallMark(bundleName_, info.GetCurModuleName(), InstallExceptionStatus::INSTALL_FINISH);
    // Reconcile cache (v10, ADR-13/INV-8): the record-level DB commit of this
    // pipeline (needSaveStorage=true) — the cache write precedes it with the
    // fetched final record content. Cross-user type (SHARED): the fan-out
    // derivation resolves to the base-user dimension (user 0). Best-effort
    // (INV-3): a write failure only logs.
    ReconcileCacheHelper::CreateCache(info);
    if (!dataMgr->UpdateInnerBundleInfo(info, true)) {
        if (!dataMgr->UpdateInnerBundleInfo(info, true)) {
            APP_LOGE("save mark failed, -n %{public}s", bundleName_.c_str());
            return ERR_APPEXECFWK_UPDATE_BUNDLE_ERROR;
        }
    }
    return ERR_OK;
}

void InnerSharedBundleInstaller::UpdateRouterInfoForSharedBundle(const InnerBundleInfo &newBundleInfo)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        APP_LOGE("Get dataMgr shared_ptr nullptr");
        return;
    }
    // delete old router info before insert, in case of same version update with router deleted
    dataMgr->DeleteRouterInfoForSharedBundle(newBundleInfo, newBundleInfo.GetVersionCode());
    dataMgr->InsertRouterInfo(newBundleInfo);
}
}  // namespace AppExecFwk
}  // namespace OHOS
