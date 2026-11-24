/*
 * Copyright (c) 2021-2026 Huawei Device Co., Ltd.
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

#include "bundle_verify_mgr.h"

#include "access_token_error.h"
#include "accesstoken_kit.h"

#include "app_log_wrapper.h"
#include "bms_extension_data_mgr.h"
#include "bundle_service_constants.h"
#include "bundle_util.h"

using namespace OHOS::Security::Verify;

namespace OHOS {
namespace AppExecFwk {

const std::unordered_map<Security::Verify::AppDistType, std::string> APP_DISTRIBUTION_TYPE_MAPS = {
    { Security::Verify::AppDistType::NONE_TYPE, Constants::APP_DISTRIBUTION_TYPE_NONE },
    { Security::Verify::AppDistType::APP_GALLERY, Constants::APP_DISTRIBUTION_TYPE_APP_GALLERY },
    { Security::Verify::AppDistType::ENTERPRISE, Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE },
    { Security::Verify::AppDistType::ENTERPRISE_NORMAL, Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE_NORMAL },
    { Security::Verify::AppDistType::ENTERPRISE_MDM, Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE_MDM },
    { Security::Verify::AppDistType::INTERNALTESTING, Constants::APP_DISTRIBUTION_TYPE_INTERNALTESTING },
    { Security::Verify::AppDistType::OS_INTEGRATION, Constants::APP_DISTRIBUTION_TYPE_OS_INTEGRATION },
    { Security::Verify::AppDistType::CROWDTESTING, Constants::APP_DISTRIBUTION_TYPE_CROWDTESTING },
    { Security::Verify::AppDistType::DEVELOPER, Constants::APP_DISTRIBUTION_TYPE_DEVELOPER },
};

namespace {
const int32_t HAP_VERIFY_ERR_MAP_KEY[] = {
    HapVerifyResultCode::VERIFY_SUCCESS, HapVerifyResultCode::FILE_PATH_INVALID, HapVerifyResultCode::OPEN_FILE_ERROR,
    HapVerifyResultCode::SIGNATURE_NOT_FOUND, HapVerifyResultCode::VERIFY_APP_PKCS7_FAIL,
    HapVerifyResultCode::PROFILE_PARSE_FAIL, HapVerifyResultCode::APP_SOURCE_NOT_TRUSTED,
    HapVerifyResultCode::GET_DIGEST_FAIL, HapVerifyResultCode::VERIFY_INTEGRITY_FAIL,
    HapVerifyResultCode::FILE_SIZE_TOO_LARGE, HapVerifyResultCode::GET_PUBLICKEY_FAIL,
    HapVerifyResultCode::GET_SIGNATURE_FAIL, HapVerifyResultCode::NO_PROFILE_BLOCK_FAIL,
    HapVerifyResultCode::VERIFY_SIGNATURE_FAIL, HapVerifyResultCode::VERIFY_SOURCE_INIT_FAIL,
    HapVerifyResultCode::DEVICE_UNAUTHORIZED, HapVerifyResultCode::CERTIFICATE_EXPIRED,
    HapVerifyResultCode::VERIFY_ENTERPRISE_RESIGN_FAIL
};
const ErrCode HAP_VERIFY_ERR_MAP_VALUE[] = {
    ERR_OK, ERR_APPEXECFWK_INSTALL_FAILED_INVALID_SIGNATURE_FILE_PATH,
    ERR_APPEXECFWK_INSTALL_FAILED_BAD_BUNDLE_SIGNATURE_FILE, ERR_APPEXECFWK_INSTALL_FAILED_NO_BUNDLE_SIGNATURE,
    ERR_APPEXECFWK_INSTALL_FAILED_VERIFY_APP_PKCS7_FAIL, ERR_APPEXECFWK_INSTALL_FAILED_PROFILE_PARSE_FAIL,
    ERR_APPEXECFWK_INSTALL_FAILED_APP_SOURCE_NOT_TRUESTED, ERR_APPEXECFWK_INSTALL_FAILED_BAD_DIGEST,
    ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_INTEGRITY_VERIFICATION_FAILURE,
    ERR_APPEXECFWK_INSTALL_FAILED_FILE_SIZE_TOO_LARGE, ERR_APPEXECFWK_INSTALL_FAILED_BAD_PUBLICKEY,
    ERR_APPEXECFWK_INSTALL_FAILED_BAD_BUNDLE_SIGNATURE, ERR_APPEXECFWK_INSTALL_FAILED_NO_PROFILE_BLOCK_FAIL,
    ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE,
    ERR_APPEXECFWK_INSTALL_FAILED_VERIFY_SOURCE_INIT_FAIL,
    ERR_APPEXECFWK_INSTALL_FAILED_DEVICE_UNAUTHORIZED,
    ERR_APPEXECFWK_INSTALL_FAILED_CERTIFICATE_EXPIRED,
    ERR_APPEXECFWK_INSTALL_FAILED_VERIFY_ENTERPRISE_RESIGN_FAIL,
};
} // namespace

ErrCode BundleVerifyMgr::HapVerify(const std::string &filePath, HapVerifyResult &hapVerifyResult,
    bool readFile, const int32_t userId)
{
    std::string localCertDir = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::ENTERPRISE_CERT_PATH + std::to_string(userId);
    if (userId < Constants::START_USERID || !BundleUtil::IsExistDir(localCertDir)) {
        localCertDir.clear();
    }
    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode res = bmsExtensionDataMgr.HapVerify(filePath, hapVerifyResult, readFile, localCertDir);
    if (res == ERR_BUNDLEMANAGER_INSTALL_FAILED_SIGNATURE_EXTENSION_NOT_EXISTED) {
        auto ret = Security::Verify::HapVerify(filePath, hapVerifyResult, readFile, localCertDir);
        APP_LOGI("HapVerify result %{public}d", ret);
        size_t len = sizeof(HAP_VERIFY_ERR_MAP_KEY) / sizeof(HAP_VERIFY_ERR_MAP_KEY[0]);
        for (size_t i = 0; i < len; i++) {
            if (ret == HAP_VERIFY_ERR_MAP_KEY[i]) {
                return HAP_VERIFY_ERR_MAP_VALUE[i];
            }
        }
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    return res;
}

ErrCode BundleVerifyMgr::ConvertHapVerifyResultCode(int32_t verifyResultCode, int32_t ret)
{
    // Per-hap verification error: errorCode != 0 -> map through the shared
    // HAP_VERIFY_ERR_MAP (same mapping as the OFF-path verification).
    if (verifyResultCode != Security::Verify::HapVerifyResultCode::VERIFY_SUCCESS) {
        size_t len = sizeof(HAP_VERIFY_ERR_MAP_KEY) / sizeof(HAP_VERIFY_ERR_MAP_KEY[0]);
        for (size_t i = 0; i < len; i++) {
            if (verifyResultCode == HAP_VERIFY_ERR_MAP_KEY[i]) {
                return HAP_VERIFY_ERR_MAP_VALUE[i];
            }
        }
        return ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE;
    }
    // errorCode == 0 (no per-hap result): the AT call itself failed — map
    // the AT-level return code to the pre-SPM BMS error code.
    using AccessTokenError = Security::AccessToken::AccessTokenError;
    if (ret == Security::AccessToken::AccessTokenKitRet::RET_SUCCESS) {
        return ERR_OK;
    }
    switch (ret) {
        case AccessTokenError::ERR_PARAM_INVALID:
            return ERR_APPEXECFWK_INSTALL_PARAM_ERROR;
        case AccessTokenError::ERR_CHECK_MULTIPLE_HAP_BUNDLE_NAME_MISMATCH:
            return ERR_APPEXECFWK_INSTALL_BUNDLENAME_NOT_SAME;
        case AccessTokenError::ERR_CHECK_MULTIPLE_HAP_APP_FEATURE_MISMATCH:
            return ERR_APPEXECFWK_INSTALL_APPTYPE_NOT_SAME;
        case AccessTokenError::ERR_CHECK_MULTIPLE_HAP_FAILED:
        case AccessTokenError::ERR_CHECK_MULTIPLE_HAP_DISTRIBUTION_TYPE_MISMATCH:
        case AccessTokenError::ERR_CHECK_MULTIPLE_HAP_PROVISION_TYPE_MISMATCH:
            return ERR_APPEXECFWK_INSTALL_FAILED_INCOMPATIBLE_SIGNATURE;
        case AccessTokenError::ERR_BUNDLE_ALREADY_EXIST:
            // Leftover identity of a crashed session: pass the raw code through
            // so InstallBundle can run the on-demand recovery and retry.
            return ret;
        case AccessTokenError::ERR_HAP_SIGN_VERIFY_FAILED:
        case AccessTokenError::ERR_SESSION_NOT_EXIST:
        case AccessTokenError::ERR_HAP_PROVISION_INVALID:
        default:
            return ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE;
    }
}

std::mutex BundleVerifyMgr::debugMutex_;
bool BundleVerifyMgr::isDebug_ = false;

void BundleVerifyMgr::EnableDebug()
{
    std::lock_guard<std::mutex> lock(debugMutex_);
    if (isDebug_) {
        APP_LOGD("verify mode is already debug mode");
        return;
    }
    if (!Security::Verify::EnableDebugMode()) {
        APP_LOGE("start debug mode failed");
        return;
    }
    isDebug_ = true;
}

void BundleVerifyMgr::DisableDebug()
{
    std::lock_guard<std::mutex> lock(debugMutex_);
    if (!isDebug_) {
        APP_LOGD("verify mode is already signature mode");
        return;
    }
    Security::Verify::DisableDebugMode();
    isDebug_ = false;
}

ErrCode BundleVerifyMgr::ParseHapProfile(const std::string &filePath, HapVerifyResult &hapVerifyResult,
    bool readFile)
{
    auto ret = Security::Verify::ParseHapProfile(filePath, hapVerifyResult,
        readFile);
    APP_LOGI("ParseHapProfile result %{public}d", ret);
    size_t len = sizeof(HAP_VERIFY_ERR_MAP_KEY) / sizeof(HAP_VERIFY_ERR_MAP_KEY[0]);
    for (size_t i = 0; i < len; i++) {
        if (ret == HAP_VERIFY_ERR_MAP_KEY[i]) {
            return HAP_VERIFY_ERR_MAP_VALUE[i];
        }
    }
    return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
}

ErrCode BundleVerifyMgr::GetHapSignTime(const std::string &bundlePath, int64_t &signTime)
{
    auto ret = Security::Verify::GetHapSignTime(bundlePath, signTime);
    APP_LOGI("GetHapSignTime result %{public}d", ret);
    size_t len = sizeof(HAP_VERIFY_ERR_MAP_KEY) / sizeof(HAP_VERIFY_ERR_MAP_KEY[0]);
    for (size_t i = 0; i < len; i++) {
        if (ret == HAP_VERIFY_ERR_MAP_KEY[i]) {
            return HAP_VERIFY_ERR_MAP_VALUE[i];
        }
    }
    return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
}
}  // namespace AppExecFwk
}  // namespace OHOS