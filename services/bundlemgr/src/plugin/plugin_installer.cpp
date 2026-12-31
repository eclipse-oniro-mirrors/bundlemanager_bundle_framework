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

#include "plugin_installer.h"

#include <fcntl.h>
#include <iostream>
#include <mutex>
#include <sstream>

#include "app_log_tag_wrapper.h"
#include "app_provision_info_manager.h"
#include "bundle_common_event_mgr.h"
#include "bundle_dedup_so_helper.h"
#include "bundle_mgr_service.h"
#include "bundle_permission_mgr.h"
#include "bundle_service_constants.h"
#include "bundle_util.h"
#include "hitrace_meter.h"
#ifdef SECURITY_PRIVACY_SERVER_ENABLE
#include "installd/binary_security_wrapper.h"
#endif
#include "installd_client.h"
#include "interfaces/hap_verify.h"
#include "ipc_skeleton.h"
#include "json_util.h"
#include "scope_guard.h"

namespace OHOS {
namespace AppExecFwk {
using namespace OHOS::Security;
namespace {
constexpr const char* COMPILE_SDK_TYPE_OPEN_HARMONY = "OpenHarmony";
constexpr const char* DEBUG_APP_IDENTIFIER = "DEBUG_LIB_ID";
constexpr const char* PLUGINS = "+plugins";
constexpr const char* PERMISSION_KEY = "ohos.permission.kernel.SUPPORT_PLUGIN";
constexpr const char* PLUGIN_ID = "pluginDistributionIDs";
constexpr const char* PLUGIN_ID_SEPARATOR = ",";
constexpr const char* PLUGIN_ID_SEPARATOR_OTHER = "|";
constexpr const char* REMOVE_TMP_SUFFIX = "_removed";
constexpr const char* APP_INSTALL_SANDBOX_PATH = "/data/bms_app_install/";
constexpr const char* APP_INSTALL_PATH = "/data/app/el1/bundle";
constexpr int32_t LOCAL_PLUGIN_ACTION_INSTALL = 1;
constexpr int32_t LOCAL_PLUGIN_ACTION_UPDATE = 2;
constexpr int32_t LOCAL_PLUGIN_ACTION_UNINSTALL = 3;
constexpr int32_t PLUGIN_ACTION_INSTALL = 4;
constexpr int32_t PLUGIN_ACTION_UPDATE = 5;
constexpr int32_t PLUGIN_ACTION_UNINSTALL = 6;
constexpr size_t MAX_LOCAL_PLUGIN_EVENT_REPORT_ONCE = 30;
const int64_t ONE_DAY =  86400;
constexpr const char* LOCAL_PLUGIN_FILE_PATH_SEPARATOR = "|#|";
#ifdef SECURITY_PRIVACY_SERVER_ENABLE
constexpr int32_t BINARY_SWITCH_ENABLED = 1;
#endif

struct LocalPluginEventInfo {
    int64_t recordTime = 0;
    int32_t userId = Constants::INVALID_USERID;
    int32_t actionType = 0;
    ErrCode errCode = ERR_OK;
    std::string hostBundleName;
    std::string bundleName;
    std::string filePath;
};

std::mutex g_localPluginEventMutex;
std::vector<LocalPluginEventInfo> g_localPluginEventInfos;

void InsertLocalPluginEventInfo(LocalPluginEventInfo eventInfo)
{
    std::lock_guard<std::mutex> lock(g_localPluginEventMutex);
    eventInfo.recordTime = BundleUtil::GetCurrentTime();
    g_localPluginEventInfos.emplace_back(eventInfo);
}

bool NeedReport(std::vector<LocalPluginEventInfo> &reportInfos)
{
    std::lock_guard<std::mutex> lock(g_localPluginEventMutex);
    if (g_localPluginEventInfos.empty()) {
        return false;
    }

    int64_t now = BundleUtil::GetCurrentTime();
    bool reachCount = g_localPluginEventInfos.size() >= MAX_LOCAL_PLUGIN_EVENT_REPORT_ONCE;
    bool reachInterval =
        (now - g_localPluginEventInfos.front().recordTime) >= ONE_DAY;
    if (!reachCount && !reachInterval) {
        return false;
    }

    size_t reportCount = std::min(g_localPluginEventInfos.size(), MAX_LOCAL_PLUGIN_EVENT_REPORT_ONCE);
    auto reportBegin = g_localPluginEventInfos.end() - reportCount;
    reportInfos.assign(reportBegin, g_localPluginEventInfos.end());
    g_localPluginEventInfos.clear();
    return true;
}

bool TransLocalPluginEventInfo(const std::vector<LocalPluginEventInfo> &infos, EventInfo &report)
{
    if (infos.empty()) {
        APP_LOGW("no local plugin event info to transform");
        return false;
    }

    for (const auto &info : infos) {
        report.userIdList.push_back(info.userId);
        report.hostBundleNameList.push_back(info.hostBundleName);
        report.bundleNameList.push_back(info.bundleName);
        report.actionTypeList.push_back(info.actionType);
        report.filePath.push_back(info.filePath);
        report.errorCodeList.push_back(info.errCode);
    }
    return true;
}

}

PluginInstaller::PluginInstaller()
    : bundleInstallChecker_(std::make_unique<BundleInstallChecker>())
{
    APP_LOGD("create PluginInstaller instance");
}

PluginInstaller::~PluginInstaller()
{
    APP_LOGD("destroy PluginInstaller instance");
    BundleUtil::DeleteTempDirs(toDeleteTempHspPath_);
    toDeleteTempHspPath_.clear();
}

ErrCode PluginInstaller::InstallPlugin(const std::string &hostBundleName,
    const std::vector<std::string> &pluginFilePaths, const InstallPluginParam &installPluginParam)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "begin to install plugin for %{public}s", hostBundleName.c_str());

    ErrCode result = InstallPluginInner(hostBundleName, pluginFilePaths, installPluginParam);
    SendLocalPluginSystemEvent(hostBundleName, installPluginParam.userId,
        isPluginExist_ ? PLUGIN_ACTION_UPDATE : PLUGIN_ACTION_INSTALL, result);

    return result;
}

ErrCode PluginInstaller::InstallPluginInner(const std::string &hostBundleName,
    const std::vector<std::string> &pluginFilePaths, const InstallPluginParam &installPluginParam)
{
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    // check userId
    if (installPluginParam.userId < Constants::DEFAULT_USERID) {
        APP_LOGE("userId(%{public}d) invalid", installPluginParam.userId);
        return ERR_APPEXECFWK_USER_NOT_EXIST;
    }
    if (!dataMgr_->HasUserId(installPluginParam.userId)) {
        APP_LOGE("user %{public}d not exist", installPluginParam.userId);
        return ERR_APPEXECFWK_USER_NOT_EXIST;
    }
    auto &mtx = dataMgr_->GetBundleMutex(hostBundleName);
    std::lock_guard lock {mtx};
    // check host application exist in userId
    InnerBundleInfo hostBundleInfo;
    if (!dataMgr_->FetchInnerBundleInfo(hostBundleName, hostBundleInfo)) {
        APP_LOGE("hostBundleName:%{public}s get bundle info failed", hostBundleName.c_str());
        return ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND;
    }
    if (!hostBundleInfo.HasInnerBundleUserInfo(installPluginParam.userId)) {
        APP_LOGE("HostBundleName: %{public}s not installed in user %{public}d",
            hostBundleName.c_str(), installPluginParam.userId);
        return ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND;
    }
    userId_ = installPluginParam.userId;
    // check host application permission
    ErrCode result = ERR_OK;
    result = CheckSupportPluginPermission(hostBundleInfo.GetBundleName());
    CHECK_RESULT(result, "check host application permission failed %{public}d");
    // parse hsp file
    result = ParseFiles(pluginFilePaths, installPluginParam);
    CHECK_RESULT(result, "parse file failed %{public}d");
    if (bundleName_ == hostBundleName) {
        APP_LOGE("plugin name:%{public}s same as host bundle name", bundleName_.c_str());
        return ERR_APPEXECFWK_PLUGIN_INSTALL_SAME_BUNDLE_NAME;
    }
    bundleNameWithTime_ = bundleName_ + "." + std::to_string(BundleUtil::GetCurrentTimeNs());
    // check host application and plugin
    result = CheckPluginId(hostBundleName);
    CHECK_RESULT(result, "check pluginId failed %{public}d");

    result = ProcessPluginInstall(hostBundleInfo);
    CHECK_RESULT(result, "process plugin install failed %{public}d");

    int32_t uid = hostBundleInfo.GetUid(userId_);
    NotifyPluginEvents(isPluginExist_ ? NotifyType::UPDATE : NotifyType::INSTALL, uid);
    SendPluginCommonEvent(hostBundleName, bundleName_,
        isPluginExist_ ? NotifyType::UPDATE : NotifyType::INSTALL);
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "install plugin finished");
    // SPM ON: plugins only borrow the AT verification inside the session and do not
    // request permissions; close the session explicitly (rollback + cache clear).
    spmSession_.Rollback();
    return ERR_OK;
}

ErrCode PluginInstaller::InstallLocalPlugin(const std::string &hostBundleName,
    const std::vector<std::string> &pluginFilePaths, const InstallPluginParam &installPluginParam)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "begin to install local plugin for %{public}s", hostBundleName.c_str());

    isLocalPluginInstall_ = true;
    ErrCode result = InstallLocalPluginInner(hostBundleName, pluginFilePaths, installPluginParam);
    SendLocalPluginSystemEvent(hostBundleName, installPluginParam.userId,
        isPluginExist_ ? LOCAL_PLUGIN_ACTION_UPDATE : LOCAL_PLUGIN_ACTION_INSTALL, result);
    if (result == ERR_OK) {
        // SPM ON: close the borrowed verification session explicitly (same as
        // the normal plugin path) instead of waiting for the installer object
        // to be destroyed — the installd provision cache is dropped right away.
        spmSession_.Rollback();
    }

    return result;
}

ErrCode PluginInstaller::InstallLocalPluginInner(const std::string &hostBundleName,
    const std::vector<std::string> &pluginFilePaths, const InstallPluginParam &installPluginParam)
{
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }

    auto &mtx = dataMgr_->GetBundleMutex(hostBundleName);
    std::lock_guard lock {mtx};
    InnerBundleInfo hostBundleInfo;
    if (!dataMgr_->FetchInnerBundleInfo(hostBundleName, hostBundleInfo)) {
        APP_LOGE("hostBundleName:%{public}s get bundle info failed", hostBundleName.c_str());
        return ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND;
    }
    if (!hostBundleInfo.HasInnerBundleUserInfo(installPluginParam.userId)) {
        APP_LOGE("HostBundleName: %{public}s not installed in user %{public}d",
            hostBundleName.c_str(), installPluginParam.userId);
        return ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND;
    }

    ErrCode result = CheckExternalSourcePluginSwitch();
    CHECK_RESULT(result, "check external source plugin switch failed %{public}d");

    userId_ = installPluginParam.userId;
    result = ParseFiles(pluginFilePaths, installPluginParam);
    CHECK_RESULT(result, "parse file failed %{public}d");

    if (bundleName_ == hostBundleName) {
        APP_LOGE("plugin name:%{public}s same as host bundle name", bundleName_.c_str());
        return ERR_APPEXECFWK_PLUGIN_INSTALL_SAME_BUNDLE_NAME;
    }

    bundleNameWithTime_ = bundleName_ + "." + std::to_string(BundleUtil::GetCurrentTimeNs());

    result = ProcessPluginInstall(hostBundleInfo);
    CHECK_RESULT(result, "process local plugin install failed %{public}d");

    int32_t uid = hostBundleInfo.GetUid(userId_);
    NotifyPluginEvents(isPluginExist_ ? NotifyType::UPDATE : NotifyType::INSTALL, uid);
    SendPluginCommonEvent(hostBundleName, bundleName_,
        isPluginExist_ ? NotifyType::UPDATE : NotifyType::INSTALL);
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "install local plugin finished");
    return ERR_OK;
}

ErrCode PluginInstaller::UninstallPlugin(const std::string &hostBundleName, const std::string &pluginBundleName,
    const InstallPluginParam &installPluginParam)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "begin to uninstall plugin %{public}s for %{public}s",
        pluginBundleName.c_str(), hostBundleName.c_str());

    auto result = UninstallPluginInner(hostBundleName, pluginBundleName, installPluginParam, true);
    SendLocalPluginSystemEvent(hostBundleName, installPluginParam.userId, PLUGIN_ACTION_UNINSTALL, result);
    return result;
}

ErrCode PluginInstaller::UninstallLocalPlugin(const std::string &hostBundleName,
    const std::string &pluginBundleName, const InstallPluginParam &installPluginParam, bool needCheckUserId)
{
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "begin to uninstall local plugin %{public}s for %{public}s",
        pluginBundleName.c_str(), hostBundleName.c_str());
    
    isLocalPluginInstall_ = true;
    auto result = UninstallPluginInner(hostBundleName, pluginBundleName, installPluginParam, needCheckUserId);
    SendLocalPluginSystemEvent(hostBundleName, installPluginParam.userId, LOCAL_PLUGIN_ACTION_UNINSTALL, result);
    return result;
}

ErrCode PluginInstaller::UninstallPluginInner(const std::string &hostBundleName,
    const std::string &pluginBundleName, const InstallPluginParam &installPluginParam, bool needCheckUserId)
{
    ErrCode result = ERR_OK;
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    if (needCheckUserId) {
        if (installPluginParam.userId < Constants::DEFAULT_USERID) {
            APP_LOGE("userId(%{public}d) invalid", installPluginParam.userId);
            return ERR_APPEXECFWK_USER_NOT_EXIST;
        }
        if (!dataMgr_->HasUserId(installPluginParam.userId)) {
            APP_LOGE("user %{public}d not exist", installPluginParam.userId);
            return ERR_APPEXECFWK_USER_NOT_EXIST;
        }
    }

    auto &mtx = dataMgr_->GetBundleMutex(hostBundleName);
    std::lock_guard lock {mtx};
    // check host application exist in userId
    InnerBundleInfo hostBundleInfo;
    if (!dataMgr_->FetchInnerBundleInfo(hostBundleName, hostBundleInfo)) {
        APP_LOGE("hostBundleName:%{public}s get bundle info failed", hostBundleName.c_str());
        return ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND;
    }
    if (!hostBundleInfo.HasInnerBundleUserInfo(installPluginParam.userId)) {
        APP_LOGE("HostBundleName: %{public}s not installed in user %{public}d",
            hostBundleName.c_str(), installPluginParam.userId);
        return ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND;
    }
    // check plugin exist in host application
    isPluginExist_ = dataMgr_->GetPluginBundleInfo(hostBundleName, pluginBundleName,
        installPluginParam.userId, oldPluginInfo_);
    if (!isPluginExist_) {
        APP_LOGE("plugin: %{public}s not installed in host application:%{public}s user %{public}d",
            pluginBundleName.c_str(), hostBundleName.c_str(), installPluginParam.userId);
        return ERR_APPEXECFWK_PLUGIN_NOT_FOUND;
    }
    userId_ = installPluginParam.userId;
    bundleName_ = pluginBundleName;
    const std::string &distributionType = oldPluginInfo_.appInfo.appDistributionType;
    result = CheckPluginDistributionType(distributionType == Constants::APP_DISTRIBUTION_TYPE_DEVELOPER);
    if (result != ERR_OK) {
        APP_LOGE("check plugin distribution type for uninstall failed");
        return ERR_APPEXECFWK_PLUGIN_NOT_FOUND;
    }
    result = ProcessPluginUninstall(hostBundleInfo);
    CHECK_RESULT(result, "process plugin uninstall failed %{public}d");

    int32_t uid = hostBundleInfo.GetUid(userId_);
    NotifyPluginEvents(NotifyType::UNINSTALL_BUNDLE, uid);
    SendPluginCommonEvent(hostBundleName, bundleName_, NotifyType::UNINSTALL_BUNDLE);
    LOG_NOFUNC_I(BMS_TAG_INSTALLER, "uninstall plugin finish");
    return ERR_OK;
}

ErrCode PluginInstaller::ParseFiles(const std::vector<std::string> &pluginFilePaths,
    const InstallPluginParam &installPluginParam)
{
    APP_LOGD("parsing plugin bundle files, path : %{private}s",
        GetJsonStrFromInfo(pluginFilePaths).c_str());
    ErrCode result = ERR_OK;

    std::vector<std::string> parsedPaths;
    result = ParseHapPaths(installPluginParam, pluginFilePaths, parsedPaths);
    CHECK_RESULT(result, "hsp file parse failed %{public}d");
    // check file paths
    std::vector<std::string> inBundlePaths;
    result = BundleUtil::CheckFilePath(parsedPaths, inBundlePaths, true, PackageCheckMode::INSTALL);
    CHECK_RESULT(result, "hsp files check failed %{public}d");

    int64_t totalSize = 0;
    result = BundleUtil::AccumulateInstallPackageSize(inBundlePaths, totalSize);
    CHECK_RESULT(result, "get plugin package size failed %{public}d");
    isLargeInstall_ = BundleUtil::IsLargeInstallPackage(totalSize);
    if (isLargeInstall_ && !BundleUtil::CheckLargeInstallSpace(totalSize)) {
        APP_LOGE("insufficient disk space for large plugin install");
        return ERR_APPEXECFWK_INSTALL_DISK_MEM_INSUFFICIENT;
    }

    // copy the haps to the dir which cannot be accessed from caller
    result = CopyHspToSecurityDir(inBundlePaths, installPluginParam);
    CHECK_RESULT(result, "copy file failed %{public}d");

    // check number and type of the hsp and sig files
    std::vector<std::string> bundlePaths;
    result = ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFileDir_);
    CHECK_RESULT(result, "obtain hsp file path or signature file path failed due to %{public}d");

    // check syscap
    ErrCode checkSysCapRes = bundleInstallChecker_->CheckSysCap(bundlePaths);
    if (checkSysCapRes != ERR_OK) {
        APP_LOGD("hap syscap check failed %{public}d", checkSysCapRes);
    }
    // verify signature info for all haps
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    spmSession_ = BundleSpmManager::InstallSession::CheckSignAndInitSession(Constants::INVALID_USERID,
        bundlePaths, false, *bundleInstallChecker_, result, false);
    if (result == ERR_OK) {
        spmSession_.GetHapVerifyResults(hapVerifyResults);
    }
    if (result != ERR_OK) {
        APP_LOGE("check multi hap signature info failed %{public}d", result);
        return ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE;
    }
    auto distributionType = hapVerifyResults[0].GetProvisionInfo().distributionType;
    isDeveloperDistribution_ = (distributionType == Security::Verify::AppDistType::DEVELOPER);
    result = CheckPluginDistributionType(isDeveloperDistribution_);
    CHECK_RESULT(result, "check local plugin distribution type failed %{public}d");

    // parse bundle infos
    InstallCheckParam checkParam;
    checkParam.needSendEvent = false;
    checkParam.isLargeInstall = isLargeInstall_;
    result = bundleInstallChecker_->ParseHapFiles(bundlePaths, checkParam, hapVerifyResults, parsedBundles_);
    if (result != ERR_OK) {
        APP_LOGE("parse haps file failed %{public}d", result);
        return ERR_APPEXECFWK_PLUGIN_PARSER_ERROR;
    }
    if (!parsedBundles_.empty() &&
        parsedBundles_.begin()->second.GetApplicationBundleType() != BundleType::APP_PLUGIN) {
        result = ERR_APPEXECFWK_PLUGIN_INSTALL_NOT_ALLOW;
        CHECK_RESULT(result, "plugin bundle type  %{public}d");
    }

    // check hsp install condition
    result = bundleInstallChecker_->CheckHspInstallCondition(hapVerifyResults);
    CHECK_RESULT(result, "check hsp install condition failed %{public}d");

    // check device type
    if (checkSysCapRes != ERR_OK) {
        result = bundleInstallChecker_->CheckDeviceType(parsedBundles_, checkSysCapRes);
        if (result != ERR_OK) {
            APP_LOGE("check device type failed %{public}d", result);
            return ERR_APPEXECFWK_INSTALL_SYSCAP_FAILED_AND_DEVICE_TYPE_ERROR;
        }
    }

    // check label info
    result = CheckPluginAppLabelInfo();
    CHECK_RESULT(result, "check plugin label info failed %{public}d");

    // delivery sign profile to code signature
    result = DeliveryProfileToCodeSign(hapVerifyResults);
    CHECK_RESULT(result, "delivery sign profile failed %{public}d");

    // check native file
    result = bundleInstallChecker_->CheckMultiNativeFile(parsedBundles_);
    CHECK_RESULT(result, "native so is incompatible in all haps %{public}d");

    // check enterprise bundle
    /* At this place, hapVerifyResults cannot be empty and unnecessary to check it */
    verifyRes_ = hapVerifyResults[0];
    isEnterpriseBundle_ = bundleInstallChecker_->CheckEnterpriseBundle(hapVerifyResults[0]);
    appIdentifier_ = (hapVerifyResults[0].GetProvisionInfo().type == Security::Verify::ProvisionType::DEBUG) ?
        DEBUG_APP_IDENTIFIER : hapVerifyResults[0].GetProvisionInfo().bundleInfo.appIdentifier;
    compileSdkType_ = parsedBundles_.empty() ? COMPILE_SDK_TYPE_OPEN_HARMONY :
        (parsedBundles_.begin()->second).GetBaseApplicationInfo().compileSdkType;

    if (isDeveloperDistribution_) {
        APP_LOGI("developer distribution plugin skips plugin id check");
        return ERR_OK;
    }

    if (!ParsePluginId(hapVerifyResults[0].GetProvisionInfo().appServiceCapabilities, pluginIds_)) {
        APP_LOGE("parse plugin id failed");
        return ERR_APPEXECFWK_PLUGIN_INSTALL_PARSE_PLUGINID_ERROR;
    }
    return result;
}

ErrCode PluginInstaller::CheckPluginDistributionType(bool isDeveloperDistribution) const
{
    if (isLocalPluginInstall_ == isDeveloperDistribution) {
        return ERR_OK;
    }
    APP_LOGE("plugin distribution type does not match current install mode");
    return ERR_APPEXECFWK_PLUGIN_INSTALL_NOT_ALLOW;
}

ErrCode PluginInstaller::MkdirIfNotExist(const std::string &bundleName, BundleDirScene scene, const std::string &dir)
{
    bool isDirExist = false;
    ErrCode result = InstalldClient::GetInstance()->IsExistDir(dir, isDirExist);
    CHECK_RESULT(result, "check if dir exist failed %{public}d");
    if (!isDirExist) {
        result = InstalldClient::GetInstance()->CreateBundleDir(bundleName, scene, dir);
        CHECK_RESULT(result, "create dir failed %{public}d");
    }
    return result;
}

ErrCode PluginInstaller::ParseHapPaths(const InstallPluginParam &installPluginParam,
    const std::vector<std::string> &inBundlePaths, std::vector<std::string> &parsedPaths)
{
    parsedPaths.reserve(inBundlePaths.size());
    if (!inBundlePaths.empty() && inBundlePaths.front().find(APP_INSTALL_SANDBOX_PATH) != 0 &&
        inBundlePaths.front().find(ServiceConstants::APP_CLONE_SANDBOX_PATH) != 0) {
        for (auto &bundlePath : inBundlePaths) {
            if (bundlePath.find("..") != std::string::npos) {
                APP_LOGE("path invalid: %{public}s", bundlePath.c_str());
                return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
            }
            parsedPaths.emplace_back(bundlePath);
        }
        return ERR_OK;
    }
    APP_LOGI("rename install");
    const std::string newPrefix = std::string(ServiceConstants::BUNDLE_MANAGER_SERVICE_PATH) +
        ServiceConstants::GALLERY_DOWNLOAD_PATH + std::to_string(userId_);

    for (const auto &bundlePath : inBundlePaths) {
        if (bundlePath.find("..") != std::string::npos) {
            APP_LOGE("path invalid: %{public}s", bundlePath.c_str());
            return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
        }
        if (bundlePath.find(APP_INSTALL_SANDBOX_PATH) == 0) {
            std::string newPath = newPrefix + ServiceConstants::PATH_SEPARATOR +
                bundlePath.substr(std::strlen(APP_INSTALL_SANDBOX_PATH));
            parsedPaths.push_back(newPath);
            APP_LOGD("parsed path: %{public}s", newPath.c_str());
        } else if (bundlePath.find(ServiceConstants::APP_CLONE_SANDBOX_PATH) == 0) {
            std::string newPath = newPrefix + ServiceConstants::GALLERY_CLONE_PATH +
                bundlePath.substr(std::strlen(ServiceConstants::APP_CLONE_SANDBOX_PATH));
            parsedPaths.push_back(newPath);
            APP_LOGD("parsed path: %{public}s", newPath.c_str());
        } else {
            APP_LOGE("path invalid: %{public}s", bundlePath.c_str());
            return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
        }
    }
    return ERR_OK;
}

ErrCode PluginInstaller::CopyHspToSecurityDir(std::vector<std::string> &bundlePaths,
    const InstallPluginParam &installPluginParam)
{
    for (size_t index = 0; index < bundlePaths.size(); ++index) {
        if (!isLargeInstall_ && !BundleUtil::CheckSystemSize(bundlePaths[index], APP_INSTALL_PATH)) {
            APP_LOGE("install %{public}s failed insufficient disk memory", bundlePaths[index].c_str());
            return ERR_APPEXECFWK_INSTALL_DISK_MEM_INSUFFICIENT;
        }
        auto destination = BundleUtil::CopyFileToSecurityDir(bundlePaths[index], DirType::STREAM_INSTALL_DIR,
            toDeleteTempHspPath_, installPluginParam.IsRenameInstall());
        if (destination.empty()) {
            APP_LOGE("copy file %{public}s to security dir failed", bundlePaths[index].c_str());
            return ERR_APPEXECFWK_INSTALL_COPY_HAP_FAILED;
        }
        bundlePaths[index] = destination;
    }
    return ERR_OK;
}

ErrCode PluginInstaller::ObtainHspFileAndSignatureFilePath(const std::vector<std::string> &inBundlePaths,
    std::vector<std::string> &bundlePaths, std::string &signatureFilePath)
{
    if (inBundlePaths.empty()) {
        APP_LOGE("number of files in single shared lib path is illegal");
        return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
    }
    if (inBundlePaths.size() == 1) {
        if (!BundleUtil::EndWith(inBundlePaths[0], ServiceConstants::HSP_FILE_SUFFIX)) {
            APP_LOGE("invalid file in plugin bundle dir");
            return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
        }
        bundlePaths.emplace_back(inBundlePaths[0]);
        return ERR_OK;
    }
    for (const auto &path : inBundlePaths) {
        if ((path.find(ServiceConstants::HSP_FILE_SUFFIX) == std::string::npos) &&
            (path.find(ServiceConstants::CODE_SIGNATURE_FILE_SUFFIX) == std::string::npos)) {
            APP_LOGE("only hsp or sig file can be contained in shared bundle dir");
            return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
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

ErrCode PluginInstaller::ProcessNativeLibrary(
    const std::string &bundlePath,
    const std::string &moduleDir,
    const std::string &moduleName,
    const std::string &pluginBundleDir,
    const std::string &hostBundleName,
    InnerBundleInfo &newInfo)
{
    std::string cpuAbi;
    if (!newInfo.FetchNativeSoAttrs(moduleName, cpuAbi, nativeLibraryPath_)) {
        return ERR_OK;
    }
    isCompressNativeLibs_ = newInfo.IsCompressNativeLibs(moduleName);
    if (isCompressNativeLibs_) {
        if (nativeLibraryPath_.empty()) {
            APP_LOGW("nativeLibraryPath is empty");
            return ERR_OK;
        }
        std::string pluginBuildHash;
        newInfo.GetModuleBuildHash(newInfo.GetCurModuleName(), pluginBuildHash);
        auto hasBuildHash = !pluginBuildHash.empty();
        auto needFakeDecompression =
            newInfo.IsFakeDecompressionEnable() &&
            BundleUtil::IsSoSupportFakeDecompression(newInfo.GetBundleName(), newInfo.GetIsKeepAlive(),
                bundlePath, hasBuildHash);
        auto isSystemApp = newInfo.IsSystemApp();

        ExtractModuleFilesParam param;
        param.hostBundleName = hostBundleName;
        param.bundleNameWithTime = bundleNameWithTime_;
        param.moduleName = moduleName;
        param.bundlePath = bundlePath;
        param.nativeLibraryPath = nativeLibraryPath_;
        param.cpuAbi = cpuAbi;
        param.needFakeDecompression = needFakeDecompression;
        param.isSystemApp = isSystemApp;
        param.hasBuildHash = hasBuildHash;
        auto result = InstalldClient::GetInstance()->ExtractPluginModuleFiles(param);
        CHECK_RESULT(result, "extract plugin module files failed %{public}d");
        // soPath still needed for code signature verification
        std::string soPath = pluginBundleDir + ServiceConstants::PATH_SEPARATOR + nativeLibraryPath_;
        isSoFakeDecompression_ = isSoFakeDecompression_ || needFakeDecompression;
        // verify hap or hsp code signature for compressed so files
        result = VerifyCodeSignatureForNativeFiles(
            bundlePath, cpuAbi, soPath, signatureFileDir_, newInfo.IsPreInstallApp());
        CHECK_RESULT(result, "fail to VerifyCodeSignature, error is %{public}d");
        cpuAbi_ = cpuAbi;
        soPath_ = soPath;
    } else {
        std::vector<std::string> fileNames;
        auto result = InstalldClient::GetInstance()->GetNativeLibraryFileNames(bundlePath, cpuAbi, fileNames);
        CHECK_RESULT(result, "fail to GetNativeLibraryFileNames, error is %{public}d");
        newInfo.SetNativeLibraryFileNames(moduleName, fileNames);
    }
    return ERR_OK;
}

ErrCode PluginInstaller::VerifyCodeSignatureForNativeFiles(const std::string &bundlePath,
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
    codeSignatureParam.isDeveloperDistribution = isDeveloperDistribution_;
    codeSignatureParam.appIdentifier = appIdentifier_;
    codeSignatureParam.isCompileSdkOpenHarmony = isCompileSdkOpenHarmony;
    codeSignatureParam.isPreInstalledBundle = isPreInstalledBundle;
    codeSignatureParam.isCompressNativeLibrary = isCompressNativeLibs_;
    bundleInstallChecker_->ProcessCodeSignatureParam(verifyRes_, codeSignatureParam);
    spmSession_.FillCodeSignatureParam(verifyRes_, codeSignatureParam);
    if (InstalldClient::GetInstance()->VerifyCodeSignature(codeSignatureParam) != ERR_OK) {
        return ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_FAILED;
    }
    return ERR_OK;
}

ErrCode PluginInstaller::VerifyCodeSignatureForHsp(const std::string &hspPath,
    const std::string &appIdentifier, bool isEnterpriseBundle, bool isCompileSdkOpenHarmony) const
{
    APP_LOGI("begin to verify code signature for hsp");
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.bundleName = bundleName_;
    codeSignatureParam.modulePath = hspPath;
    codeSignatureParam.cpuAbi = cpuAbi_;
    codeSignatureParam.targetSoPath = soPath_;
    codeSignatureParam.appIdentifier = appIdentifier;
    codeSignatureParam.signatureFileDir = signatureFileDir_;
    codeSignatureParam.isEnterpriseBundle = isEnterpriseBundle;
    codeSignatureParam.isDeveloperDistribution = isDeveloperDistribution_;
    codeSignatureParam.isCompileSdkOpenHarmony = isCompileSdkOpenHarmony;
    codeSignatureParam.isPreInstalledBundle = false;
    codeSignatureParam.isPlugin = !codeSignatureParam.isDeveloperDistribution;
    if (codeSignatureParam.isPlugin) {
        codeSignatureParam.pluginId = JoinPluginId();
    }
    bundleInstallChecker_->ProcessCodeSignatureParam(verifyRes_, codeSignatureParam);
    spmSession_.FillCodeSignatureParam(verifyRes_, codeSignatureParam);
    if (InstalldClient::GetInstance()->VerifyCodeSignatureForHap(codeSignatureParam) != ERR_OK) {
        return ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_FAILED;
    }
    return ERR_OK;
}

std::string PluginInstaller::JoinPluginId() const
{
    if (pluginIds_.empty()) {
        return Constants::EMPTY_STRING;
    }
    std::ostringstream oss;
    for (size_t i = 0; i < pluginIds_.size(); ++i) {
        if (i != 0) {
            oss << std::string(PLUGIN_ID_SEPARATOR);
        }
        oss << pluginIds_[i];
    }
    return oss.str();
}

ErrCode PluginInstaller::DeliveryProfileToCodeSign(
    std::vector<Security::Verify::HapVerifyResult> &hapVerifyResults) const
{
    if (hapVerifyResults.empty()) {
        APP_LOGE("no sign info in the all haps");
        return ERR_APPEXECFWK_INSTALL_FAILED_INCOMPATIBLE_SIGNATURE;
    }

    Security::Verify::ProvisionInfo provisionInfo = hapVerifyResults[0].GetProvisionInfo();
    if (provisionInfo.distributionType == Security::Verify::AppDistType::ENTERPRISE ||
        provisionInfo.distributionType == Security::Verify::AppDistType::ENTERPRISE_NORMAL ||
        provisionInfo.distributionType == Security::Verify::AppDistType::ENTERPRISE_MDM ||
        provisionInfo.distributionType == Security::Verify::AppDistType::DEVELOPER ||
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

ErrCode PluginInstaller::CheckPluginId(const std::string &hostBundleName)
{
    if (pluginIds_.empty()) {
        APP_LOGE("plugin id is empty");
        return ERR_APPEXECFWK_PLUGIN_INSTALL_CHECK_PLUGINID_ERROR;
    }
    auto appProvisionInfoMgr = DelayedSingleton<AppProvisionInfoManager>::GetInstance();
    if (!appProvisionInfoMgr) {
        APP_LOGE("appProvisionInfoMgr is nullptr");
        return ERR_APPEXECFWK_NULL_PTR;
    }
    AppProvisionInfo hostAppProvisionInfo;
    if (!appProvisionInfoMgr->GetAppProvisionInfo(hostBundleName, hostAppProvisionInfo)) {
        APP_LOGW("bundleName:%{public}s GetAppProvisionInfo failed", hostBundleName.c_str());
        return ERR_BUNDLE_MANAGER_INTERNAL_ERROR;
    }
    std::vector<std::string> hostPluginIds;
    if (!ParsePluginId(hostAppProvisionInfo.appServiceCapabilities, hostPluginIds)) {
        APP_LOGE("parse host application plugin id failed");
        return ERR_APPEXECFWK_PLUGIN_INSTALL_PARSE_PLUGINID_ERROR;
    }
    if (hostPluginIds.empty()) {
        APP_LOGE("host application plugin id is empty");
        return ERR_APPEXECFWK_PLUGIN_INSTALL_CHECK_PLUGINID_ERROR;
    }
    std::unordered_set<std::string> pluginIdSet(hostPluginIds.begin(), hostPluginIds.end());
    for (const auto &item : pluginIds_) {
        if (pluginIdSet.find(item) != pluginIdSet.end()) {
            return ERR_OK;
        }
    }
    APP_LOGE("check plugin id failed");
    return ERR_APPEXECFWK_PLUGIN_INSTALL_CHECK_PLUGINID_ERROR;
}

bool PluginInstaller::ParsePluginId(const std::string &appServiceCapabilities,
    std::vector<std::string> &pluginIds)
{
    if (appServiceCapabilities.empty()) {
        APP_LOGE("appServiceCapabilities is empty");
        return false;
    }
    auto appServiceCapabilityMap = BundleUtil::ParseMapFromJson(appServiceCapabilities);
    for (auto &item : appServiceCapabilityMap) {
        if (item.first == PERMISSION_KEY) {
            std::unordered_map<std::string, std::string> pluginIdMap = BundleUtil::ParseMapFromJson(item.second);
            auto it = pluginIdMap.find(PLUGIN_ID);
            if (it == pluginIdMap.end()) {
                APP_LOGE("pluginDistributionIDs not found in appServiceCapability");
                return false;
            }
            if (it->second.find(PLUGIN_ID_SEPARATOR_OTHER) != std::string::npos) {
                OHOS::SplitStr(it->second, PLUGIN_ID_SEPARATOR_OTHER, pluginIds);
            } else {
                OHOS::SplitStr(it->second, PLUGIN_ID_SEPARATOR, pluginIds);
            }
            return true;
        }
    }
    APP_LOGE("support plugin permission not found in appServiceCapability");
    return false;
}

ErrCode PluginInstaller::CheckSupportPluginPermission(const std::string &hostBundleName)
{
    if (BundlePermissionMgr::VerifyPermission(hostBundleName, ServiceConstants::PERMISSION_SUPPORT_PLUGIN,
        userId_) == AccessToken::PermissionState::PERMISSION_GRANTED) {
        APP_LOGD("verify support plugin permission success");
        return ERR_OK;
    }
    return ERR_APPEXECFWK_SUPPORT_PLUGIN_PERMISSION_ERROR;
}

ErrCode PluginInstaller::CheckExternalSourcePluginSwitch() const
{
#ifdef SECURITY_PRIVACY_SERVER_ENABLE
    int32_t outSwitchStatus = 0;
    auto ret = InstalldClient::GetInstance()->CheckExternalSourcePluginSwitch(outSwitchStatus);
    if (ret != ERR_OK) {
        APP_LOGE("CheckExternalSourcePluginSwitch failed %{public}d", ret);
        return ret;
    }
    if (outSwitchStatus != BINARY_SWITCH_ENABLED) {
        APP_LOGE("independent binary switch is disabled");
        return ERR_APPEXECFWK_PLUGIN_INSTALL_NOT_ALLOW;
    }
#else
    APP_LOGE("binary security switch check failed, SECURITY_PRIVACY_SERVER_ENABLE is disabled");
    return ERR_APPEXECFWK_PLUGIN_PRIVACY_SERVER_DISABLED;
#endif
    return ERR_OK;
}

ErrCode PluginInstaller::CheckHspPluginCertValidity() const
{
#ifdef SECURITY_PRIVACY_SERVER_ENABLE
    // SPM: the hsp plugin cert is parsed from the session provision on the
    // installd side — pass the bundleName and the session id (same pattern as
    // InstallSession::DeliverySignProfile); the local verifyRes_ cert fields
    // are no longer consumed here.
    auto ret = InstalldClient::GetInstance()->CheckHspPluginCertValidity(bundleName_,
        spmSession_.GetSessionId());
    if (ret != ERR_OK) {
        APP_LOGE("CheckHspPluginCertValidity failed %{public}d", ret);
        return ret;
    }
#else
    APP_LOGE("hsp plugin cert validity check failed, SECURITY_PRIVACY_SERVER_ENABLE is disabled");
    return ERR_APPEXECFWK_PLUGIN_PRIVACY_SERVER_DISABLED;
#endif
    return ERR_OK;
}

ErrCode PluginInstaller::CheckPluginAppLabelInfo()
{
    if (parsedBundles_.empty()) {
        APP_LOGE("parsedBundles is empty");
        return ERR_OK;
    }
    bundleName_ = parsedBundles_.begin()->second.GetBundleName();

    ErrCode ret = bundleInstallChecker_->CheckAppLabelInfo(parsedBundles_);
    if (ret != ERR_OK) {
        APP_LOGE("check plugin app label info failed");
        return ERR_APPEXECFWK_PLUGIN_CHECK_APP_LABEL_ERROR;
    }
    return ERR_OK;
}

ErrCode PluginInstaller::ProcessPluginInstall(const InnerBundleInfo &hostBundleInfo)
{
    if (parsedBundles_.empty()) {
        APP_LOGD("no bundle to install");
        return ERR_OK;
    }
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    ErrCode result = ERR_OK;
    std::string pluginDir;
    result = CreatePluginDir(hostBundleInfo.GetBundleName(), pluginDir);
    CHECK_RESULT(result, "plugin dir check failed %{public}d");
    isPluginExist_ = dataMgr_->FetchPluginBundleInfo(hostBundleInfo.GetBundleName(), bundleName_, oldPluginInfo_);
    if (isPluginExist_) {
        if (!CheckDistributionTypeForUpdate()) {
            return ERR_APPEXECFWK_PLUGIN_INSTALL_NOT_ALLOW;
        }
        if (!CheckAppIdentifier()) {
            return ERR_APPEXECFWK_INSTALL_FAILED_INCONSISTENT_SIGNATURE;
        }
        if (!CheckVersionCodeForUpdate()) {
            return ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
        }
    }
    ScopeGuard deleteDirGuard([&] { RemovePluginDir(hostBundleInfo);});
    for (auto &item : parsedBundles_) {
        result = ExtractPluginBundles(item.first, item.second, pluginDir, hostBundleInfo.GetBundleName());
        CHECK_RESULT(result, "extract plugin bundles failed %{public}d");
    }
    if (isLocalPluginInstall_) {
        result = CheckHspPluginCertValidity();
        CHECK_RESULT(result, "check hsp plugin cert validity failed %{public}d");
    }
    ScopeGuard dataRollBackGuard([&] { PluginRollBack(hostBundleInfo.GetBundleName());});
    InnerBundleInfo pluginInfo;
    MergePluginBundleInfo(pluginInfo);
    result = SavePluginInfoToStorage(pluginInfo, hostBundleInfo);
    CHECK_RESULT(result, "save plugin info to storage failed %{public}d");

    UpdateRouterInfoForPlugin(hostBundleInfo.GetBundleName(), pluginInfo);
    RemoveEmptyDirs(pluginDir, hostBundleInfo.GetBundleName());
    RemoveOldInstallDir(hostBundleInfo.GetBundleName());
    deleteDirGuard.Dismiss();
    dataRollBackGuard.Dismiss();
    APP_LOGD("install plugin bundle successfully: %{public}s", bundleName_.c_str());
    if (isSoFakeDecompression_) {
        BundleUtil::BundleInstallFinished(bundleName_);
    }
    return result;
}

bool PluginInstaller::CheckDistributionTypeForUpdate() const
{
    const std::string &oldDistributionType = oldPluginInfo_.appInfo.appDistributionType;
    if (isDeveloperDistribution_) {
        if (!oldDistributionType.empty() &&
            oldDistributionType != Constants::APP_DISTRIBUTION_TYPE_DEVELOPER) {
            APP_LOGE("developer distribution plugin cannot overwrite non-developer plugin, old type:%{public}s",
                oldDistributionType.c_str());
            return false;
        }
        return true;
    }

    if (oldDistributionType == Constants::APP_DISTRIBUTION_TYPE_DEVELOPER) {
        APP_LOGE("normal plugin install cannot overwrite developer plugin");
        return false;
    }
    return true;
}

ErrCode PluginInstaller::CreatePluginDir(const std::string &hostBundleName, std::string &pluginDir)
{
    ErrCode result = ERR_OK;
    std::string bundleDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + hostBundleName;
    result = MkdirIfNotExist(hostBundleName, BundleDirScene::BUNDLE_CODE_DIR, bundleDir);
    CHECK_RESULT(result, "check bundle dir failed %{public}d");

    pluginDir = bundleDir + ServiceConstants::PATH_SEPARATOR + PLUGINS;
    result = MkdirIfNotExist(hostBundleName, BundleDirScene::PLUGIN_DIR, pluginDir);
    CHECK_RESULT(result, "check plugin dir failed %{public}d");

    return result;
}

bool PluginInstaller::CheckAppIdentifier() const
{
    if (parsedBundles_.empty()) {
        APP_LOGE("parsedBundles is empty");
        return false;
    }
    auto &newInfo = parsedBundles_.begin()->second;
    if (!newInfo.GetAppIdentifier().empty() &&
        !oldPluginInfo_.appIdentifier.empty() &&
        newInfo.GetAppIdentifier() == oldPluginInfo_.appIdentifier) {
        return true;
    }
    if (oldPluginInfo_.appId == newInfo.GetAppId()) {
        return true;
    }
    APP_LOGE("the appIdentifier or appId of the new bundle is not the same as old one");
    return false;
}

bool PluginInstaller::CheckVersionCodeForUpdate() const
{
    auto &newInfo = parsedBundles_.begin()->second;
    if (newInfo.GetVersionCode() < oldPluginInfo_.versionCode) {
        APP_LOGE("fail to update lower version plugin");
        return false;
    }
    return true;
}

ErrCode PluginInstaller::ExtractPluginBundles(const std::string &bundlePath, InnerBundleInfo &newInfo,
    const std::string &pluginDir, const std::string &hostBundleName)
{
    ErrCode result = ERR_OK;
    std::string pluginBundleDir = pluginDir + ServiceConstants::PATH_SEPARATOR + bundleNameWithTime_;  // pass pluginDir
    result = MkdirIfNotExist(hostBundleName, BundleDirScene::PLUGIN_DIR, pluginBundleDir);
    CHECK_RESULT(result, "check plugin bundle dir failed %{public}d");
    newInfo.SetAppCodePath(pluginBundleDir);

    auto &moduleName = newInfo.GetInnerModuleInfos().begin()->second.moduleName;
    std::string moduleDir = pluginBundleDir + ServiceConstants::PATH_SEPARATOR + moduleName;
    result = MkdirIfNotExist(hostBundleName, BundleDirScene::PLUGIN_DIR, moduleDir);
    CHECK_RESULT(result, "check module dir failed %{public}d");

    result = ProcessNativeLibrary(bundlePath, moduleDir, moduleName, pluginBundleDir, hostBundleName, newInfo);
    CHECK_RESULT(result, "ProcessNativeLibrary failed %{public}d");

    // dedup so: link the so files recorded in the plugin dedupfiles.json into
    // the extracted so path, still inside the install transaction (the links
    // live in the plugin dirs the transaction owns; a failure returns through
    // the existing rollback). The call runs for the uncompressed form and for
    // an empty native library path (the abi-derivation-failure fallback) too:
    // the helper fails both closed with 8519951 instead of installing a plugin
    // whose so is missing at runtime. A manifest with no entry matching the
    // module abi is the trusted zero-match case: the helper only WARNs and
    // the install continues.
    std::string soPath;
    if (isCompressNativeLibs_ && !nativeLibraryPath_.empty()) {
        soPath = pluginBundleDir + ServiceConstants::PATH_SEPARATOR + nativeLibraryPath_ +
            ServiceConstants::PATH_SEPARATOR;
    }
    result = DedupSoHelper::ProcessDedupSoFiles(bundlePath, newInfo, soPath, cpuAbi_);
    CHECK_RESULT(result, "fail to ProcessDedupSoFiles, error is %{public}d");

    // save hsp and so files to installation dir
    result = SaveHspToInstallDir(bundlePath, pluginBundleDir, moduleName, hostBundleName, newInfo);
    CHECK_RESULT(result, "save hsp file failed %{public}d");

    newInfo.AddModuleSrcDir(moduleDir);
    newInfo.AddModuleResPath(moduleDir);
    return ERR_OK;
}

void PluginInstaller::MergePluginBundleInfo(InnerBundleInfo &pluginBundleInfo)
{
    auto iter = parsedBundles_.begin();
    pluginBundleInfo = iter->second;
    InnerBundleUserInfo newInnerBundleUserInfo;
    newInnerBundleUserInfo.bundleName = bundleName_;
    newInnerBundleUserInfo.bundleUserInfo.userId = userId_;
    pluginBundleInfo.AddInnerBundleUserInfo(newInnerBundleUserInfo);
    iter++;

    if (!InitDataMgr()) {
        return;
    }
    for (; iter != parsedBundles_.end(); ++iter) {
        InnerBundleInfo &currentInfo = iter->second;
        dataMgr_->AddNewModuleInfo(currentInfo, pluginBundleInfo);
    }
}

ErrCode PluginInstaller::SavePluginInfoToStorage(const InnerBundleInfo &pluginInfo,
    const InnerBundleInfo &hostBundleInfo)
{
    ErrCode result = ERR_OK;
    PluginBundleInfo pluginBundleInfo;
    pluginInfo.ConvertPluginBundleInfo(bundleNameWithTime_, pluginBundleInfo);

    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    result = dataMgr_->AddPluginInfo(hostBundleInfo.GetBundleName(), pluginBundleInfo, userId_);
    if (result != ERR_OK) {
        APP_LOGE("save pluginInfo to storage failed %{public}d, userId:%{public}d",
            result, userId_);
        return result;
    }
    APP_LOGI("save pluginInfo:%{public}s success", bundleName_.c_str());
    return ERR_OK;
}

void PluginInstaller::PluginRollBack(const std::string &hostBundleName)
{
    if (!InitDataMgr()) {
        return;
    }
    ErrCode result = ERR_OK;
    if (!isPluginExist_) {
        //rollback database
        result = dataMgr_->RemovePluginInfo(hostBundleName, bundleName_, userId_);
        if (result != ERR_OK) {
            APP_LOGW("plugin:%{public}s clean PluginInfo failed", bundleName_.c_str());
        }
        return;
    }
    // for update
    result = dataMgr_->UpdatePluginBundleInfo(hostBundleName, oldPluginInfo_);
    if (result != ERR_OK) {
        APP_LOGW("save old pluginInfo failed %{public}d when rollback", result);
    }
    result = dataMgr_->RemovePluginFromUserInfo(hostBundleName, bundleName_, userId_);
    if (result != ERR_OK) {
        APP_LOGW("plugin:%{public}s clean Plugin from userInfo failed", bundleName_.c_str());
    }
}

ErrCode PluginInstaller::RemovePluginDir(const InnerBundleInfo &hostBundleInfo)
{
    std::string pluginDir = hostBundleInfo.GetAppCodePath() + ServiceConstants::PATH_SEPARATOR + PLUGINS;
    std::string pluginBundleDir = pluginDir + ServiceConstants::PATH_SEPARATOR + bundleNameWithTime_;
    ErrCode err = InstalldClient::GetInstance()->RemoveDir(
        pluginBundleDir, BundleDirScene::REMOVE_BUNDLE_PLUGIN_DIR, hostBundleInfo.GetBundleName());
    if (err != ERR_OK) {
        APP_LOGW("remove dir of %{public}s failed: %{public}s", bundleName_.c_str(), pluginBundleDir.c_str());
        return err;
    }
    return ERR_OK;
}

ErrCode PluginInstaller::SaveHspToInstallDir(const std::string &bundlePath,
    const std::string &pluginBundleDir,
    const std::string &moduleName,
    const std::string &hostBundleName,
    InnerBundleInfo &newInfo)
{
    ErrCode result = ERR_OK;
    std::string hspPath = pluginBundleDir + ServiceConstants::PATH_SEPARATOR + moduleName +
        ServiceConstants::HSP_FILE_SUFFIX;
    if (!signatureFileDir_.empty()) {
        result = InstalldClient::GetInstance()->CopyPluginHsp(hostBundleName, bundleNameWithTime_, moduleName,
            bundlePath, signatureFileDir_);
        CHECK_RESULT(result, "copy hsp to install dir failed %{public}d");
    } else {
        result = InstalldClient::GetInstance()->MovePluginHspToCodeDir(hostBundleName, bundleNameWithTime_,
            moduleName, bundlePath);
        CHECK_RESULT(result, "move hsp to install dir failed %{public}d");
        bool isCompileSdkOpenHarmony = (compileSdkType_ == COMPILE_SDK_TYPE_OPEN_HARMONY);
        result = VerifyCodeSignatureForHsp(hspPath, appIdentifier_, isEnterpriseBundle_,
            isCompileSdkOpenHarmony);
    }
    newInfo.SetModuleHapPath(hspPath);

    FILE *hspFp = fopen(hspPath.c_str(), "r");
    if (hspFp == nullptr) {
        APP_LOGE("fopen %{public}s failed", hspPath.c_str());
    } else {
        int32_t hspFd = fileno(hspFp);
        if (hspFd < 0) {
            APP_LOGE("open %{public}s failed", hspPath.c_str());
        } else if (fsync(hspFd) != 0) {
            APP_LOGE("fsync %{public}s failed", hspPath.c_str());
        }
        fclose(hspFp);
    }
    CHECK_RESULT(result, "verify code signature failed %{public}d");
    return ERR_OK;
}

void PluginInstaller::RemoveEmptyDirs(const std::string &pluginDir, const std::string &hostBundleName) const
{
    for (auto &item : parsedBundles_) {
        std::string moduleDir = pluginDir + ServiceConstants::PATH_SEPARATOR + bundleNameWithTime_
            + ServiceConstants::PATH_SEPARATOR + item.second.GetCurModuleName();
        bool isEmpty = false;
        InstalldClient::GetInstance()->IsDirEmpty(moduleDir, isEmpty);
        if (isEmpty) {
            APP_LOGD("remove empty dir : %{public}s", moduleDir.c_str());
            RemoveDir(moduleDir, hostBundleName);
        }
    }
}

void PluginInstaller::RemoveDir(const std::string &dir, const std::string &hostBundleName) const
{
    auto result =
        InstalldClient::GetInstance()->RemoveDir(dir, BundleDirScene::REMOVE_BUNDLE_PLUGIN_DIR, hostBundleName);
    if (result != ERR_OK) {
        APP_LOGW("remove dir %{public}s failed, error is %{public}d", dir.c_str(), result);
    }
}

ErrCode PluginInstaller::ProcessPluginUninstall(const InnerBundleInfo &hostBundleInfo)
{
    ErrCode result = ERR_OK;
    if (!InitDataMgr()) {
        return ERR_APPEXECFWK_NULL_PTR;
    }
    std::string hostBundleName = hostBundleInfo.GetBundleName();
    bool isMultiUser = hostBundleInfo.HasMultiUserPlugin(bundleName_);
    if (isMultiUser) {
        result = dataMgr_->RemovePluginFromUserInfo(hostBundleName, bundleName_, userId_);
        if (result != ERR_OK) {
            APP_LOGE("bundleName:%{public}s remove plugin:%{public}s from userInfo failed",
                hostBundleName.c_str(), bundleName_.c_str());
            return ERR_APPEXECFWK_REMOVE_PLUGIN_INFO_ERROR;
        }
        return ERR_OK;
    }

    ScopeGuard removeDataGuard([&] { UninstallRollBack(hostBundleName); });
    result = dataMgr_->RemovePluginInfo(hostBundleName, bundleName_, userId_);
    if (result != ERR_OK) {
        APP_LOGE("bundleName:%{public}s remove plugin info %{public}s failed",
            hostBundleInfo.GetBundleName().c_str(), bundleName_.c_str());
        return ERR_APPEXECFWK_REMOVE_PLUGIN_INFO_ERROR;
    }
    removeDataGuard.Dismiss();

    std::string pluginBundleDir = oldPluginInfo_.codePath;
    std::string deleteDir = pluginBundleDir + REMOVE_TMP_SUFFIX;
    if (!BundleUtil::RenameFile(pluginBundleDir, deleteDir)) {
        APP_LOGW("rename failed, %{public}s -> %{public}s", pluginBundleDir.c_str(), deleteDir.c_str());
        result = InstalldClient::GetInstance()->RemoveDir(
            pluginBundleDir, BundleDirScene::REMOVE_BUNDLE_PLUGIN_DIR, hostBundleName);
    } else {
        result = InstalldClient::GetInstance()->RemoveDir(
            deleteDir, BundleDirScene::REMOVE_BUNDLE_PLUGIN_DIR, hostBundleName);
    }
    if (result != ERR_OK) {
        APP_LOGW("bundleName:%{public}s remove plugin:%{public}s dir failed",
            hostBundleInfo.GetBundleName().c_str(), bundleName_.c_str());
    }
    InstalldClient::GetInstance()->RemoveSignProfile(bundleName_);
    DeleteRouterInfoForPlugin(hostBundleName);

    return ERR_OK;
}

void PluginInstaller::RemoveOldInstallDir(const std::string &hostBundleName)
{
    if (!isPluginExist_) {
        return;
    }
    RemoveDir(oldPluginInfo_.codePath, hostBundleName);
    APP_LOGI("remove old install dir:%{public}s", oldPluginInfo_.codePath.c_str());
}

void PluginInstaller::UninstallRollBack(const std::string &hostBundleName)
{
    if (!InitDataMgr()) {
        return;
    }
    ErrCode err = dataMgr_->AddPluginInfo(hostBundleName, oldPluginInfo_, userId_);
    if (err != ERR_OK) {
        APP_LOGW("save old pluginInfo failed %{public}d, userId:%{public}d", err, userId_);
    }
}

bool PluginInstaller::InitDataMgr()
{
    if (dataMgr_ == nullptr) {
        dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
        if (dataMgr_ == nullptr) {
            LOG_E(BMS_TAG_INSTALLER, "Get dataMgr shared_ptr nullptr");
            return false;
        }
    }
    return true;
}

std::string PluginInstaller::GetModuleNames()
{
    if (parsedBundles_.empty()) {
        APP_LOGW("module name is empty");
        return Constants::EMPTY_STRING;
    }
    std::string moduleNames;
    for (const auto &item : parsedBundles_) {
        moduleNames.append(item.second.GetCurrentModulePackage()).append(ServiceConstants::MODULE_NAME_SEPARATOR);
    }
    moduleNames.pop_back();
    APP_LOGD("moduleNames : %{public}s", moduleNames.c_str());
    return moduleNames;
}

void PluginInstaller::NotifyPluginEvents(const NotifyType &type, int32_t uid)
{
    NotifyBundleEvents event = {
        .type = type,
        .uid = uid,
        .bundleType = static_cast<int32_t>(BundleType::APP_PLUGIN),
        .bundleName = bundleName_,
        .modulePackage = GetModuleNames(),
    };
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    commonEventMgr->NotifyPluginEvents(event, dataMgr_);
}

void PluginInstaller::UpdateRouterInfoForPlugin(const std::string &hostBundleName, const InnerBundleInfo &pluginInfo)
{
    if (!InitDataMgr()) {
        return;
    }
    if (!isPluginExist_) {
        dataMgr_->InsertRouterInfo(pluginInfo);
        return;
    }
    dataMgr_->DeleteRouterInfoForPlugin(hostBundleName, oldPluginInfo_);
    dataMgr_->InsertRouterInfo(pluginInfo);
}

void PluginInstaller::DeleteRouterInfoForPlugin(const std::string &hostBundleName)
{
    if (!InitDataMgr()) {
        return;
    }
    dataMgr_->DeleteRouterInfoForPlugin(hostBundleName, oldPluginInfo_);
}

void PluginInstaller::SendPluginCommonEvent(
    const std::string &hostBundleName,
    const std::string &pluginBundleName,
    const NotifyType &notifyType)
{
    std::shared_ptr<BundleCommonEventMgr> commonEventMgr = std::make_shared<BundleCommonEventMgr>();
    commonEventMgr->NotifyPluginCommonEvents(hostBundleName, pluginBundleName, notifyType);
}

void PluginInstaller::SendLocalPluginSystemEvent(const std::string &hostBundleName, int32_t userId,
    int32_t actionType, ErrCode errCode)
{
    LocalPluginEventInfo eventInfo;
    eventInfo.hostBundleName = hostBundleName;
    eventInfo.bundleName = bundleName_;
    eventInfo.userId = userId;
    eventInfo.actionType = actionType;
    eventInfo.errCode = errCode;
    eventInfo.filePath = GetLocalPluginEventFilePath();
    InsertLocalPluginEventInfo(eventInfo);

    std::vector<LocalPluginEventInfo> reportInfos;
    if (NeedReport(reportInfos)) {
        EventInfo report;
        if (!TransLocalPluginEventInfo(reportInfos, report)) {
            return;
        }
        EventReport::SendSystemEvent(BMSEventType::BUNDLE_LOCAL_PLUGIN_OPERATION, report);
    }
}

std::string PluginInstaller::GetLocalPluginEventFilePath() const
{
    if (parsedBundles_.empty()) {
        APP_LOGW("parsedBundles is empty");
        return Constants::EMPTY_STRING;
    }
    std::vector<std::string> eventPaths;
    for (const auto &bundleItem : parsedBundles_) {
        for (const auto &innerModuleInfo : bundleItem.second.GetInnerModuleInfos()) {
            if (!innerModuleInfo.second.hapPath.empty()) {
                eventPaths.emplace_back(innerModuleInfo.second.hapPath);
            }
        }
    }
    std::ostringstream oss;
    bool isFirstPath = true;
    for (const auto &path : eventPaths) {
        if (path.empty()) {
            continue;
        }
        if (!isFirstPath) {
            oss << LOCAL_PLUGIN_FILE_PATH_SEPARATOR;
        }
        oss << path;
        isFirstPath = false;
    }
    return oss.str();
}
} // AppExecFwk
} // OHOS
