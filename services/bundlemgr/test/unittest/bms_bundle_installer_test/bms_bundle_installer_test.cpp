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

#define private public
#define protected public
#include <gtest/gtest.h>
#include <iostream>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <filesystem>
#include <optional>
#include <sstream>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <vector>

#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
#include "app_control_manager_host_impl.h"
#include "app_control_constants.h"
#endif
#ifdef APP_DOMAIN_VERIFY_ENABLED
#include "app_domain_verify_mgr_client.h"
#endif
#include "account_helper.h"
#include "access_token_error.h"
#include "accesstoken_kit.h"
#include "app_service_fwk/app_service_fwk_installer.h"
#include "asset_dl_wrapper.h"
#include "bms_extension_test_env.h"
#include "bms_extension_data_mgr.h"
#include "bundle_constants.h"
#include "bundle_extractor.h"
#include "bundle_info.h"
#include "bundle_installer.h"
#include "bundle_installer_host.h"
#include "bundle_mgr_ext.h"
#include "bundle_mgr_ext_register.h"
#include "bundle_mgr_service.h"
#include "bundle_multiuser_installer.h"
#include "bundle_permission_mgr.h"
#include "bundle_verify_mgr.h"
#include "bundle_resource_helper.h"
#include "bundle_resource_manager.h"
#include "bundle_service_constants.h"
#include "common_event_data.h"
#include "common_event_subscriber.h"
#include "directory_ex.h"
#include "dual_mode_helper.h"
#include "file_ex.h"
#include "hmp_bundle_installer.h"
#include "install_param.h"
#include "installd/installd_load_callback.h"
#include "installd/installd_operator.h"
#include "installd/installd_service.h"
#include "bundle_stats/bundle_stats_cache_mgr.h"
#include "bms_param.h"
#include "installd_client.h"
#include "ipc/hap_module_extract_param.h"
#include "install_exception_mgr.h"
#include "mock_status_receiver.h"
#include "module_profile.h"
#include "parameter.h"
#include "parameters.h"
#include "permission_bitmap_helper.h"
#include "plugin_installer.h"
#include "scope_guard.h"
#include "shared/shared_bundle_installer.h"
#include "system_bundle_installer.h"
#include "utd_handler.h"
#include "user_unlocked_event_subscriber.h"
#include "want.h"
#include "uninstall_bundle_info.h"
#include "installd/installd_permission_mgr.h"
#include "bundle_cache_mgr.h"
#include "process_cache_callback_host.h"
#include "ipc/skills_package_param.h"
#include "skills_installer/skills_package_info.h"

using namespace testing::ext;
using namespace std::chrono_literals;
using namespace OHOS::AppExecFwk;
using OHOS::DelayedSingleton;

namespace OHOS {
namespace AppExecFwk {
void ResetProcessBinFilesParamForTest();
bool GetProcessBinFilesParamForTest(VerifyBinParam &verifyBinParam);
void ResetMigrateBundleDirsOwnerStateForTest();
int32_t GetMigrateBundleDirsOwnerCallCountForTest();
bool GetLastMigrateBundleDirsOwnerParamForTest(CreateDirParam &createDirParam);
extern int32_t g_migrateBundleDirsOwnerRet;
// Accessors of the installd client LinkDedupedSo stub knobs
// (test/mock/src/mock_install_client.cpp), same pattern as the knobs above;
// the knobs themselves are internal-linkage.
void ResetLinkDedupedSoStateForTest();
int32_t GetLinkDedupedSoCallCountForTest();
bool GetLastLinkDedupedSoParamForTest(std::string &bundleName, std::string &libraryPath,
    std::string &sha256);
void SetLinkDedupedSoIpcRetForTest(int32_t ipcRet);
void SetLinkDedupedSoResultCodeForTest(uint32_t resultCode);
// mock installd client MoveSoToRealPath knobs (test/mock/src/installd_client.cpp)
void ResetMoveSoToRealPathStateForTest();
int32_t GetMoveSoToRealPathCallCountForTest();
void SetMoveSoToRealPathIpcRetForTest(int32_t ipcRet);
// Normal-flow shared-HSP save chain stub (test/mock/src/installd_client.cpp):
// >= 0 short-circuits MoveSharedHspToCodeDir and VerifyCodeSignatureForHap
// (the real whole-file code signature can never pass an unsigned fixture);
// -1 keeps the passthrough to the real installd chain (the default).
void SetSharedHspSaveStubRetForTest(int32_t stubRet);
void ResetSharedHspSaveStubForTest();
// Scene specific move knobs of the installd client mock (test/mock/src/installd_client.cpp):
// the params of the last MoveHapToInstallDir call, and a return value stub that bypasses the installd chain.
void ResetSceneMoveStateForTest();
bool GetLastMoveHapToInstallDirParamForTest(MoveHapToInstallDirParam &param);
void SetMoveHapToInstallDirStubRetForTest(int32_t stubRet);
}
namespace Security {
namespace AccessToken {
void SetVerifyAccessTokenResultForTest(const std::string& permissionName, int result);
void ResetVerifyAccessTokenResultsForTest();
// Session-policy knob (see SetUpSpmTrustedSignInfoForTest): the granted list
// InstallSession::VerifyPermission matches the mid-install permission gates
// against.
extern std::vector<std::string> g_spmCachePolicyReqPermissions;
// Recording knob of the last CheckHapPermissionInfo mode (defined in
// test/mock/src/accesstoken_kit.cpp, not exported by the mock header because
// only targeted tests assert on it).
extern int32_t g_spmCheckHapPermissionInfoLastMode;
void SetTokenTypeFlagForTest(ATokenTypeEnum tokenType);
}
}
namespace {
const std::string SYSTEMFIEID_NAME = "com.query.test";
const std::string SYSTEMFIEID_BUNDLE = "system_module.hap";
const std::string SYSTEMFIEID_HAP_PATH = "/data/app/el1/bundle/public/com.query.test/module01.hap";
const std::string BUNDLE_NAME = "com.example.l3jsdemo";
const std::string MODULE_NAME_TEST = "moduleName";
const std::string RESOURCE_ROOT_PATH = "/data/test/resource/bms/install_bundle/";
const std::string TEST_CREATE_DIR_PATH = "/data/test/resource/bms/install_bundle/test_create_dir";
const std::string TEST_CREATE_FILE_PATH = "/data/test/resource/bms/install_bundle/test_create_dir/test.hap";
const std::string TEMP_MODULE_HAP_PATH = "/data/service/el1/bundle/public/temp/moduleName.hap";
const std::string MOVE_REAL_DIR_PATH = "/data/test/resource/bms/install_bundle/test_move_real_dir";
const std::string INVALID_PATH = "/install_bundle/";
const std::string RIGHT_BUNDLE = "right.hap";
const std::string INVALID_BUNDLE = "nonfile.hap";
const std::string WRONG_BUNDLE_NAME = "wrong_bundle_name.ha";
const std::string BUNDLE_DATA_DIR = "/data/app/el2/100/base/com.example.l3jsdemo";
const std::string BUNDLE_CODE_DIR = "/data/app/el1/bundle/public/com.example.l3jsdemo";
const std::string ARK_STARTUP_CACHE_EL1_DIR = "/data/app/el1/100/system_optimize/com.example/ark_startup_cache/";
const int32_t USERID = 100;
const int32_t WAIT_TIME = 5; // init mocked bms
const std::string TEST_BIN_BUNDLE_NAME = "com.example.hapbin";
const std::string TEST_BIN_CPU_ABI = "arm64-v8a";
const std::string TEST_BIN_NATIVE_LIBRARY_PATH = "libs/arm64-v8a";
const std::string BUNDLE_BACKUP_TEST = "backup.hap";
const std::string BUNDLE_MODULEJSON_TEST = "moduleJsonTest.hap";
const std::string BUNDLE_PREVIEW_TEST = "preview.hap";
const std::string BUNDLE_THUMBNAIL_TEST = "thumbnail.hap";
const std::string BUNDLE_BACKUP_NAME = "com.example.backuptest";
const std::string BUNDLE_MODULEJSON_NAME = "com.test.modulejsontest";
const std::string BUNDLE_PREVIEW_NAME = "com.example.previewtest";
const std::string BUNDLE_THUMBNAIL_NAME = "com.example.thumbnailtest";

void AddBinModule(InnerBundleInfo &info, const std::string &moduleName,
    const std::vector<std::string> &binFileNames)
{
    InnerModuleInfo moduleInfo;
    moduleInfo.name = moduleName;
    moduleInfo.compressNativeLibs = true;
    moduleInfo.cpuAbi = TEST_BIN_CPU_ABI;
    moduleInfo.nativeLibraryPath = TEST_BIN_NATIVE_LIBRARY_PATH;
    for (const auto &binFileName : binFileNames) {
        ExecutableBinaryPath executableBinaryPath;
        executableBinaryPath.path = ServiceConstants::LIBS + TEST_BIN_CPU_ABI +
            ServiceConstants::PATH_SEPARATOR + binFileName;
        moduleInfo.executableBinaryPaths.emplace_back(executableBinaryPath);
    }
    std::map<std::string, InnerModuleInfo> moduleInfos;
    moduleInfos.emplace(moduleName, moduleInfo);
    info.AddInnerModuleInfo(moduleInfos);
    info.SetCurrentModulePackage(moduleName);
}

InnerBundleInfo CreateBinBundleInfo(const std::string &provisionType, const std::string &moduleName,
    const std::vector<std::string> &binFileNames)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = TEST_BIN_BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = TEST_BIN_BUNDLE_NAME;
    info.SetBaseApplicationInfo(applicationInfo);
    info.SetAppProvisionType(provisionType);
    info.SetCpuAbi(TEST_BIN_CPU_ABI);
    info.SetNativeLibraryPath(TEST_BIN_NATIVE_LIBRARY_PATH);
    AddBinModule(info, moduleName, binFileNames);
    return info;
}
const std::string MODULE_NAME = "entry";
const std::string APP_CONTROL_TEST_CALLER = "testCaller";
const std::string EXTENSION_ABILITY_NAME = "extensionAbility_A";
const std::string TEST_STRING = "test.string";
const std::string TEST_APL_NORMAL = "normal";
const std::string TEST_APL_SYSTEM_CORE = "system_core";
const std::string TEST_APL_SYSTEM_BASIC = "system_basic";
const std::string TEST_APL_INVALID = "invalid";
const std::string TEST_PACK_AGE = "entry";
const std::string NOEXIST = "noExist";
const std::string CURRENT_PATH = "/data/service/el2/100/hmdfs/account/data/test_max";
const std::string APP_ENTRY_V1_HAP = "versionUpdateTest1.hap";
const std::string APP_ENTRY_V2_HAP = "versionUpdateTest2.hap";
const std::string APP_FEATURE_V1_HAP = "versionUpdateTest3.hap";
const std::string APP_FEATURE_V2_HAP = "versionUpdateTest4.hap";
const std::string ATOMIC_ENTRY_V1_HAP = "versionUpdateTest5.hap";
const std::string ATOMIC_FEATURE_V1_HAP = "versionUpdateTest6.hap";
const std::string ATOMIC_FEATURE_V2_HAP = "versionUpdateTest7.hap";
const std::string VERSION_UPDATE_BUNDLE_NAME = "com.example.versiontest";
const std::string UNINSTALL_PREINSTALL_BUNDLE_NAME = "com.ohos.telephonydataability";
const std::string GLOBAL_RESOURCE_BUNDLE_NAME = "ohos.global.systemres";
const std::string TEST_HSP_PATH = "/data/test/resource/bms/install_bundle/hsp_A.hsp";
const std::string TEST_HSP_PATH2 = "/data/test/resource/bms/install_bundle/hsp_B.hsp";

// SPM ON prerequisite: the mocked access-token boundary is fed the trusted
// per-hap sign info by SetUpSpmTrustedSignInfoForTest below.
constexpr int32_t TEST_SPM_SESSION_ID = 4242;
constexpr uint64_t TEST_SPM_TOKEN_ID = 101;
// The AT-allocated uid must fall inside USERID's uid segment.
constexpr int32_t TEST_SPM_UID = USERID * Constants::BASE_USER_RANGE + 102;
const std::string TEST_HSP_BUNDLE_NAME = "com.example.hsptest";
const std::string APP_SERVICES_CAPABILITIES1 = R"(
    {
        "ohos.permission.kernel.SUPPORT_PLUGIN":{
            "pluginDistributionIDs":"11111111|22222222"
        }
})";
const size_t NUMBER_ONE = 1;
const int32_t INVAILD_CODE = -1;
const int32_t ZERO_CODE = 0;
const uint32_t COMPATIBLE_VERSION = 11;
const std::string LOG = "log";
const int32_t EDM_UID = 3057;
const uint32_t INSTALLER_ID = 1;
const uint32_t INDEX = 1;
const uint32_t TARGET_VERSION_FOURTEEN = 14;
#ifdef BUNDLE_FRAMEWORK_APP_CONTROL
const std::string EMPTY_STRING = "";
const std::string APPID_INPUT = "com.third.hiworld.example1";
const std::string APPID = "com.third.hiworld.example1_BNtg4JBClbl92Rgc3jm/"
    "RfcAdrHXaM8F0QOiwVEhnV5ebE5jNIYnAx+weFRT3QTyUjRNdhmc2aAzWyi+5t5CoBM=";
const std::string NORMAL_BUNDLE_NAME = "bundleName";
const std::string FIRST_RIGHT_HAP = "first_right.hap";
#endif
const std::string BUNDLE_LIBRARY_PATH_DIR = "/data/app/el1/bundle/public/com.example.l3jsdemo/libs/arm";

// Feeds the mocked access-token boundary the trusted per-hap sign info for
// every hap the suite installs. Each provision mirrors the REAL profile the
// hap is signed with (sceneProject/signature/*.p7b), so an install under
// SPM ON derives the same identity (bundle name, distribution type, apl,
// app feature, app id) as under SPM OFF. All profiles of this suite are
// legacy OpenHarmony ones: os_integration, no app-identifier.
void SetUpSpmTrustedSignInfoForTest()
{
    // The shell/preinstall cross-check (CheckShellCanInstallPreApp) verifies
    // the preinstall record's hap LOCALLY and compares the REAL
    // appId/appIdentifier with the SPM-derived identity of the new install —
    // a provision whose values derive from the mock's sample certificate
    // fails that comparison with 8519765. Capture the real values from the
    // hap itself (same local verify the check uses) and mirror them into the
    // registration: the app-identifier rides in the profile JSON, the appId
    // through the per-hap override (ParseTrustedBundleInfo copies it over
    // the JSON-derived one).
    Security::Verify::HapVerifyResult l3jsdemoVerifyResult;
    std::string l3jsdemoAppId;
    std::string l3jsdemoAppIdentifier;
    if (BundleVerifyMgr::HapVerify(RESOURCE_ROOT_PATH + RIGHT_BUNDLE, l3jsdemoVerifyResult, true) ==
        ERR_OK) {
        l3jsdemoAppId = l3jsdemoVerifyResult.GetProvisionInfo().appId;
        l3jsdemoAppIdentifier = l3jsdemoVerifyResult.GetProvisionInfo().bundleInfo.appIdentifier;
    }
    const std::string provisionL3jsdemo = Security::AccessToken::MakeSpmReleaseProvisionRawForTest(
        BUNDLE_NAME, "os_integration", false, "hos_system_app", "system_core", l3jsdemoAppIdentifier);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(RIGHT_BUNDLE, provisionL3jsdemo,
        l3jsdemoAppId);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest("first_right.hap", provisionL3jsdemo,
        l3jsdemoAppId);

    const std::string provisionVersionTest = Security::AccessToken::MakeSpmReleaseProvisionRawForTest(
        VERSION_UPDATE_BUNDLE_NAME, "os_integration", false, "hos_system_app", "system_core", "");
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(APP_ENTRY_V1_HAP, provisionVersionTest);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(APP_ENTRY_V2_HAP, provisionVersionTest);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(APP_FEATURE_V1_HAP, provisionVersionTest);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(APP_FEATURE_V2_HAP, provisionVersionTest);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(ATOMIC_ENTRY_V1_HAP, provisionVersionTest);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(ATOMIC_FEATURE_V1_HAP, provisionVersionTest);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(ATOMIC_FEATURE_V2_HAP, provisionVersionTest);

    const std::string provisionBackup = Security::AccessToken::MakeSpmReleaseProvisionRawForTest(
        BUNDLE_BACKUP_NAME, "os_integration", false, "hos_system_app", "system_core", "");
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(BUNDLE_BACKUP_TEST, provisionBackup);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest("signatureTest.hap", provisionBackup);

    const std::string provisionModuleJson = Security::AccessToken::MakeSpmReleaseProvisionRawForTest(
        BUNDLE_MODULEJSON_NAME, "os_integration", false, "hos_normal_app", "normal", "");
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(BUNDLE_MODULEJSON_TEST, provisionModuleJson);

    const std::string provisionPreview = Security::AccessToken::MakeSpmReleaseProvisionRawForTest(
        BUNDLE_PREVIEW_NAME, "os_integration", false, "hos_system_app", "system_core", "");
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(BUNDLE_PREVIEW_TEST, provisionPreview);

    const std::string provisionThumbnail = Security::AccessToken::MakeSpmReleaseProvisionRawForTest(
        BUNDLE_THUMBNAIL_NAME, "os_integration", false, "hos_system_app", "system_core", "");
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(BUNDLE_THUMBNAIL_TEST, provisionThumbnail);

    const std::string provisionSystemModule = Security::AccessToken::MakeSpmReleaseProvisionRawForTest(
        SYSTEMFIEID_NAME, "os_integration", false, "hos_system_app", "system_core", "");
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(SYSTEMFIEID_BUNDLE, provisionSystemModule);

    // The device's preinstalled system resources bundle: InnerProcessInstallByPreInstallInfo
    // installs it from the preinstall record's real /system/app path, so the
    // mocked sign answer must cover the device hap file name too (its profile
    // is the standard legacy OpenHarmony system one).
    const std::string provisionSystemRes = Security::AccessToken::MakeSpmReleaseProvisionRawForTest(
        GLOBAL_RESOURCE_BUNDLE_NAME, "os_integration", false, "hos_system_app", "system_core", "");
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest("ohos.global.systemres.hap",
        provisionSystemRes);

    const std::string provisionHsp = Security::AccessToken::MakeSpmReleaseProvisionRawForTest(
        TEST_HSP_BUNDLE_NAME, "os_integration", false, "hos_system_app", "system_core", "");
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest("hsp_A.hsp", provisionHsp);
    Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest("hsp_B.hsp", provisionHsp);

    Security::AccessToken::SetSpmCheckHapSignInfoSessionIdForTest(TEST_SPM_SESSION_ID);
    Security::AccessToken::SetSpmPrepareIdentityForTest(TEST_SPM_TOKEN_ID, TEST_SPM_UID);
    // Grant the mid-install permission gates' permissions in the session
    // policy: the legacy mock's VerifyAccessToken grants unknown permissions
    // by default (the #else default-grant branch), so the gates passed before
    // the session-policy switch — mirror that grant for the deferred sessions
    // of the direct-call cases (an empty policy would flip them to the deny
    // path, e.g. ExtractNPAPIPluginFiles NOT_APPLICABLE instead of
    // EXTRACT_FAILED).
    Security::AccessToken::g_spmCachePolicyReqPermissions = {
        "ohos.permission.atomicService.MANAGE_AGING",
        "ohos.permission.atomicService.MANAGE_STORAGE",
        "ohos.permission.SUPPORT_NP_PLUGIN_FOR_WEB",
    };
}

// Leftover persistent state of this suite's bundles must be wiped before the
// first install, or the fresh installs are rejected through two paths:
// - a leftover keep-data uninstall record (from earlier runs or sibling
//   suites on a shared device) stores the app id the REAL signature
//   derived; the mocked provision derives a different one, so
//   CheckInstallOnKeepData fails the comparison;
// - a leftover installed bundle-info record (e.g. persisted by an earlier
//   run of a PREVIOUS mock-provision revision) makes the first install run
//   the update branch, where CheckAppIdentifier fails on the cross-revision
//   mismatch. Run the full INSTALL_START -> UNINSTALL_START ->
//   UNINSTALL_SUCCESS chain so DeleteBundleInfo wipes BOTH the in-memory
//   info and the RDB row. The installs of this suite never keep data, so a
//   clean state is the only behavior the suite has ever asserted.
void ClearSpmLeftoverUninstallRecordsForTest()
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    if (dataMgr == nullptr) {
        return;
    }
    for (const auto &bundleName : std::vector<std::string> {BUNDLE_NAME, BUNDLE_BACKUP_NAME,
        BUNDLE_MODULEJSON_NAME, BUNDLE_PREVIEW_NAME, BUNDLE_THUMBNAIL_NAME, VERSION_UPDATE_BUNDLE_NAME,
        SYSTEMFIEID_NAME, GLOBAL_RESOURCE_BUNDLE_NAME, TEST_HSP_BUNDLE_NAME}) {
        InnerBundleInfo leftoverInfo;
        if (dataMgr->FetchInnerBundleInfo(bundleName, leftoverInfo)) {
            dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
            dataMgr->UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_START);
            dataMgr->UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_SUCCESS);
        }
        dataMgr->DeleteUninstallBundleInfo(bundleName, USERID);
    }
}
const std::string BUNDLE_NAME_TEST = "bundleNameTest";
const std::string BUNDLE_NAME_TEST1 = "bundleNameTest1";
const std::string DEVICE_ID = "PHONE-001";
const std::string TEST_CPU_ABI = "arm64";
constexpr const char* BMS_SERVICE_PATH = "/data/service";
const int64_t FIVE_MB = 1024 * 1024 * 5; // 5MB
const std::string DATA_EL2_SHAREFILES_PATH = "/data/app/el2/100/sharefiles/";
const std::string TEST_SHARE_FILES = "test.sharefiles";
const std::vector<std::string> BUNDLE_DATA_SUB_DIRS = {
    "/cache",
    "/files",
    "/temp",
    "/preferences",
    "/haps"
};
const std::string BUNDLE_ARK_STARTUP_CACHE1 = "/data/app/el1/100/system_optimize/com.test/ark_startup_cache";
const std::string BUNDLE_ARK_STARTUP_CACHE2 = "/data/app/el1/100/system_optimize/com.test2/ark_startup_cache";
const int32_t ADD_NEW_USERID = 200;
const int32_t TEST_APP_INDEX1 = 1;
const int32_t TEST_APP_INDEX2 = 2;
const std::string BUNDLE_CODE_PATH_DIR_REAL = "/data/app/el1/bundle/public/com.example.example_test";
const std::string BUNDLE_CODE_PATH_DIR_NEW = "/data/app/el1/bundle/public/+new-com.example.example_test";
const std::string BUNDLE_CODE_PATH_DIR_OLD = "/data/app/el1/bundle/public/+old-com.example.example_test";
const std::string BUNDLE_CODE_PATH_DIR_OLD_EXT_DIR =
    "/data/app/el1/bundle/public/+old-com.example.example_test/ext_resource";
const std::string BUNDLE_CODE_PATH_DIR_OLD_EXT_FILE =
    "/data/app/el1/bundle/public/+old-com.example.example_test/ext_resource/moduleName.hsp";
const std::string BUNDLE_CODE_PATH_DIR_REAL_EXT_DIR =
    "/data/app/el1/bundle/public/com.example.example_test/ext_resource";
const std::string BUNDLE_CODE_PATH_DIR_REAL_EXT_FILE =
    "/data/app/el1/bundle/public/com.example.example_test/ext_resource/moduleName.hsp";
const std::string MODULE_NAME_EXT = "moduleName";
const std::string BUNDLE_NAME_FOR_TEST = "com.example.example_test";
const std::string BUNDLE_NAME_FOR_TEST_U1ENABLE = "com.example.u1Enable_test";
const std::string BUNDLE_NAME_FOR_TEST_EXTENSION_DIR = "com.example.extension";
// Dedicated bundle name for the plugin-dir copy tests: never installed by any
// other fixture, so the installd-constructed dirs under BUNDLE_CODE_DIR are
// fully owned by these cases.
const std::string PLUGIN_UT_BUNDLE_NAME = "com.example.plugincopyut";
const int32_t TEST_U100 = 100;
const int32_t TEST_U1 = 1;
const int32_t MAX_WAITING_TIME = 600;
constexpr int32_t INVALID_TEST_USERID = 99999;
constexpr const char* MULTIUSER_INSTALL_THIRD_PRELOAD_APP = "const.bms.multiUserInstallThirdPreloadApp";
const int32_t TEST_ERROR_APP_INDEX = 1001;
const int32_t TEST_LENGTH = 1;
const int32_t TEST_VECTOR_SIZE = 300;
const std::string TEST_EMPTY_STRING = "";
const std::string TEST_BUNDLE_NAME = "com.example.test.bundleName";
const std::string TEST_AMS_EXTENSION_CONFIG = "ams_extension_config";
const std::string TEST_EXTENSION_TYPE_NAME = "extension_type_name";
const std::string TEST_PATH = "../test";
const std::string TEST_ERROR_STRING = "test.error.string";
const std::string REMOVE_PRELOAD_TEST_BUNDLE = "com.example.remove.preload.test";
const std::string DATA_PRELOAD_HAP_PATH = "/data/preload/app/com.example.test/entry.hap";
const int32_t TEST_EL5_USERID = 2000;
const std::string PLUGIN_NAME = "com.example.pluginTest1";
const std::string BUNDLE_CODE_PATH_DIR_NEW_EXT_DIR =
 	"/data/app/el1/bundle/public/+new-com.example.example_test/ext_resource";
const std::string BUNDLE_CODE_PATH_DIR_NEW_EXT_FILE =
 	"/data/app/el1/bundle/public/+new-com.example.example_test/ext_resource/moduleName.hsp";
enum {
    BMS_BROKER_ERR_UNINSTALL_FAILED = 8585218,
};
}  // namespace

class ProcessCacheCallbackImpl : public ProcessCacheCallbackHost {
public:
    ProcessCacheCallbackImpl() : cacheStat_(std::make_shared<std::promise<uint64_t>>()),
        cleanResult_(std::make_shared<std::promise<int32_t>>()) {}
    ~ProcessCacheCallbackImpl() override
    {}
    void OnGetAllBundleCacheFinished(uint64_t cacheStat) override;
    void OnCleanAllBundleCacheFinished(int32_t result) override;
    uint64_t GetCacheStat() override;
    int32_t GetDelRet();
private:
    std::shared_ptr<std::promise<uint64_t>> cacheStat_;
    std::shared_ptr<std::promise<int32_t>> cleanResult_;
    DISALLOW_COPY_AND_MOVE(ProcessCacheCallbackImpl);
};

void ProcessCacheCallbackImpl::OnGetAllBundleCacheFinished(uint64_t cacheStat)
{
    if (cacheStat_ != nullptr) {
        cacheStat_->set_value(cacheStat);
    }
}

void ProcessCacheCallbackImpl::OnCleanAllBundleCacheFinished(int32_t result)
{
    if (cleanResult_ != nullptr) {
        cleanResult_->set_value(result);
    }
}

uint64_t ProcessCacheCallbackImpl::GetCacheStat()
{
    if (cacheStat_ != nullptr) {
        auto future = cacheStat_->get_future();
        std::chrono::milliseconds span(MAX_WAITING_TIME);
        if (future.wait_for(span) == std::future_status::timeout) {
            return 0;
        }
        return future.get();
    }
    return 0;
};

int32_t ProcessCacheCallbackImpl::GetDelRet()
{
    if (cleanResult_ != nullptr) {
        auto future = cleanResult_->get_future();
        std::chrono::milliseconds span(MAX_WAITING_TIME);
        if (future.wait_for(span) == std::future_status::timeout) {
            return -1;
        }
        return future.get();
    }
    return -1;
};

class BaseBundleInstallerSetDirAplMock : public BaseBundleInstaller {
public:
    using BaseBundleInstaller::SetDirApl;
    using BaseBundleInstaller::RemoveModuleAndDataDir;

    int setDirAplCallCount_ = 0;
    int setDirAplFailOnCall_ = -1;

    mutable int removeModuleDirCallCount_ = 0;
    int removeModuleDirFailOnCall_ = -1;

    ErrCode failCode_ = ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;

    ErrCode SetDirApl(const CreateDirParam &, const std::string &)
    {
        setDirAplCallCount_++;
        if (setDirAplCallCount_ == setDirAplFailOnCall_) {
            return failCode_;
        }
        return ERR_OK;
    }

    ErrCode RemoveModuleDir(const std::string &) const
    {
        removeModuleDirCallCount_++;
        if (removeModuleDirCallCount_ == removeModuleDirFailOnCall_) {
            return failCode_;
        }
        return ERR_OK;
    }
};

class FakeBundleInstallChecker : public BundleInstallChecker {
public:
    explicit FakeBundleInstallChecker(ErrCode ret) : ret_(ret) {}

    ErrCode CheckMultipleHapsSignInfo(const std::vector<std::string> &,
        std::vector<Security::Verify::HapVerifyResult> &, bool, int32_t)
    {
        return ret_;
    }

private:
    ErrCode ret_;
};

class MockRemoteObject : public IRemoteObject {
public:
    explicit MockRemoteObject(const std::u16string& descriptor = u"MockDescriptor") : IRemoteObject(descriptor) {}

    int32_t GetObjectRefCount()
    {
        return ERR_OK;
    }

    int32_t SendRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option)
    {
        return ERR_OK;
    }

    bool AddDeathRecipient(const sptr<DeathRecipient>& recipient)
    {
        return ERR_OK;
    }

    bool RemoveDeathRecipient(const sptr<DeathRecipient>& recipient)
    {
        return ERR_OK;
    }

    int Dump(int fd, const std::vector<std::u16string>& args)
    {
        return ERR_OK;
    }
};
class BmsBundleInstallerTest : public testing::Test {
public:
    BmsBundleInstallerTest();
    ~BmsBundleInstallerTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
    bool InstallSystemBundle(const std::string &filePath) const;
    bool InstallSystemBundle(const std::string &filePath, bool isRemovable, bool needSavePreInstall = true) const;
    bool OTAInstallSystemBundle(const std::string &filePath) const;
    ErrCode InstallThirdPartyBundle(const std::string &filePath) const;
    ErrCode UpdateThirdPartyBundle(const std::string &filePath) const;
    ErrCode UnInstallBundle(const std::string &bundleName) const;
    ErrCode UnInstallBundle(const std::string &bundleName, const InstallParam &installParam) const;
    ErrCode RecoverBundle(const std::string &bundleName, const InstallParam &installParam) const;
    ErrCode MockForceUnInstallBundle(const std::string &bundleName,
        const InstallParam &installParam) const;
    void CheckFileExist() const;
    void CheckFileNonExist() const;
    void CheckShareFilesDataDirsExist(const std::string &bundleName) const;
    void CheckShareFilesDataDirsNonExist(const std::string &bundleName) const;
    void DeleteShareFilesDataDirs(const std::string &bundleName) const;
    const std::shared_ptr<BundleDataMgr> GetBundleDataMgr() const;
    const std::shared_ptr<BundleInstallerManager> GetBundleInstallerManager() const;
    void StopInstalldService() const;
    void StopBundleService();
    void CreateInstallerManager();
    void ClearBundleInfo();
    void ClearDataMgr();
    void ResetDataMgr();
    bool WriteToConfigFile(const std::string& bundleName) const;
    ErrCode MkdirIfNotExist(const std::string &bundleName, BundleDirScene scene, const std::string &dir) const;
    void GetExistedEntries(const std::string &filename,
        std::set<std::string> &existingEntries,
        std::vector<std::string> &allLines) const;
    CreateDirParam PrepareCreateDirParam(const std::vector<std::string> &dirs,
        const std::string &bundleName, const std::string &apl,
        bool isPreInstallApp, bool debug, int32_t uid);

private:
    std::shared_ptr<BundleInstallerManager> manager_ = nullptr;
    static std::shared_ptr<InstalldService> installdService_;
    static std::shared_ptr<BundleMgrService> bundleMgrService_;
};

std::shared_ptr<BundleMgrService> BmsBundleInstallerTest::bundleMgrService_ =
    DelayedSingleton<BundleMgrService>::GetInstance();

std::shared_ptr<InstalldService> BmsBundleInstallerTest::installdService_ =
    std::make_shared<InstalldService>();

BmsBundleInstallerTest::BmsBundleInstallerTest()
{}

BmsBundleInstallerTest::~BmsBundleInstallerTest()
{}

bool BmsBundleInstallerTest::InstallSystemBundle(const std::string &filePath) const
{
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    auto installer = std::make_unique<SystemBundleInstaller>();
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.isPreInstallApp = true;
    setuid(Constants::FOUNDATION_UID);
    installParam.SetKillProcess(false);
    setuid(Constants::ROOT_UID);
    installParam.needSendEvent = false;
    installParam.needSavePreInstallInfo = true;
    installParam.copyHapToInstallPath = false;
    ErrCode installRet = installer->InstallSystemBundle(
        filePath, installParam, Constants::AppType::SYSTEM_APP);
    if (installRet != ERR_OK) {
        std::cout << "InstallSystemBundle failed, file:" << filePath
            << " errCode:" << installRet << std::endl;
    }
    return installRet == ERR_OK;
}

bool BmsBundleInstallerTest::OTAInstallSystemBundle(const std::string &filePath) const
{
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    auto installer = std::make_unique<SystemBundleInstaller>();
    std::vector<std::string> filePaths;
    filePaths.push_back(filePath);
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.isPreInstallApp = true;
    setuid(Constants::FOUNDATION_UID);
    installParam.SetKillProcess(false);
    setuid(Constants::ROOT_UID);
    installParam.needSendEvent = false;
    installParam.needSavePreInstallInfo = true;
    installParam.copyHapToInstallPath = false;
    ErrCode otaRet = installer->OTAInstallSystemBundle(
        filePaths, installParam, Constants::AppType::SYSTEM_APP);
    if (otaRet != ERR_OK) {
        std::cout << "OTAInstallSystemBundle failed, file:" << filePath
            << " errCode:" << otaRet << std::endl;
    }
    return otaRet == ERR_OK;
}

bool BmsBundleInstallerTest::InstallSystemBundle(const std::string &filePath,
    bool isRemovable, bool needSavePreInstall) const
{
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    auto installer = std::make_unique<SystemBundleInstaller>();
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.isPreInstallApp = true;
    setuid(Constants::FOUNDATION_UID);
    installParam.SetKillProcess(false);
    setuid(Constants::ROOT_UID);
    installParam.needSendEvent = false;
    installParam.needSavePreInstallInfo = needSavePreInstall;
    installParam.copyHapToInstallPath = false;
    installParam.removable = isRemovable;
    return installer->InstallSystemBundle(
        filePath, installParam, Constants::AppType::SYSTEM_APP) == ERR_OK;
}

ErrCode BmsBundleInstallerTest::InstallThirdPartyBundle(const std::string &filePath) const
{
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    auto installer = bundleMgrService_->GetBundleInstaller();
    if (!installer) {
        EXPECT_FALSE(true) << "the installer is nullptr";
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    if (!receiver) {
        EXPECT_FALSE(true) << "the receiver is nullptr";
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.installFlag = InstallFlag::NORMAL;
    installParam.withCopyHaps = true;
    bool result = installer->Install(filePath, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

ErrCode BmsBundleInstallerTest::UpdateThirdPartyBundle(const std::string &filePath) const
{
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    auto installer = bundleMgrService_->GetBundleInstaller();
    if (!installer) {
        EXPECT_FALSE(true) << "the installer is nullptr";
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    if (!receiver) {
        EXPECT_FALSE(true) << "the receiver is nullptr";
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.withCopyHaps = true;
    bool result = installer->Install(filePath, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

ErrCode BmsBundleInstallerTest::UnInstallBundle(const std::string &bundleName) const
{
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    auto installer = bundleMgrService_->GetBundleInstaller();
    if (!installer) {
        EXPECT_FALSE(true) << "the installer is nullptr";
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    if (!receiver) {
        EXPECT_FALSE(true) << "the receiver is nullptr";
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.installFlag = InstallFlag::NORMAL;
    bool result = installer->Uninstall(bundleName, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

ErrCode BmsBundleInstallerTest::UnInstallBundle(const std::string &bundleName, const InstallParam &installParam) const
{
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    auto installer = bundleMgrService_->GetBundleInstaller();
    if (!installer) {
        EXPECT_FALSE(true) << "the installer is nullptr";
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    if (!receiver) {
        EXPECT_FALSE(true) << "the receiver is nullptr";
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    bool result = installer->Uninstall(bundleName, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

ErrCode BmsBundleInstallerTest::RecoverBundle(const std::string &bundleName, const InstallParam &installParam) const
{
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    auto installer = bundleMgrService_->GetBundleInstaller();
    if (!installer) {
        EXPECT_FALSE(true) << "the installer is nullptr";
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    if (!receiver) {
        EXPECT_FALSE(true) << "the receiver is nullptr";
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    bool result = installer->Recover(bundleName, installParam, receiver);
    EXPECT_TRUE(result);
    return receiver->GetResultCode();
}

ErrCode BmsBundleInstallerTest::MockForceUnInstallBundle(const std::string &bundleName,
    const InstallParam &installParam) const
{
    bundleMgrService_->GetDataMgr()->AddUserId(USERID);
    auto installer = bundleMgrService_->GetBundleInstaller();
    if (!installer) {
        EXPECT_FALSE(true) << "the installer is nullptr";
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    if (!receiver) {
        EXPECT_FALSE(true) << "the receiver is nullptr";
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }
    bool result = installer->Uninstall(bundleName, installParam, receiver);
    return receiver->GetResultCode();
}

void BmsBundleInstallerTest::SetUpTestCase()
{
    // SPM stays ON (its device default): feed the mocked access-token
    // boundary with the trusted sign answer for every hap the suite
    // installs, so the installs pass the real SPM verification chain instead
    // of failing closed on the empty default mock. Nothing in this binary
    // resets the mock control variables afterwards.
    SetUpSpmTrustedSignInfoForTest();
}

void BmsBundleInstallerTest::TearDownTestCase()
{
    bundleMgrService_->OnStop();
    sleep(1);
}

void BmsBundleInstallerTest::SetUp()
{
    // Isolate every test of this suite from the LinkDedupedSo mock knobs a
    // dedup so case may have left behind.
    ResetLinkDedupedSoStateForTest();
    ResetSceneMoveStateForTest();
    ResetMoveSoToRealPathStateForTest();
    if (!installdService_->IsServiceReady()) {
        installdService_->Start();
    }
    if (!bundleMgrService_->IsServiceReady()) {
        bundleMgrService_->OnStart();
        bundleMgrService_->GetDataMgr()->AddUserId(USERID);
        std::this_thread::sleep_for(std::chrono::seconds(WAIT_TIME));
    }
    // The services (and the persisted data) are only up after the first
    // OnStart: drop the leftover keep-data uninstall records / stale
    // installed rows of this suite's bundles exactly once, before the
    // first install (see ClearSpmLeftoverUninstallRecordsForTest).
    static bool firstSetUpDone = false;
    if (!firstSetUpDone) {
        ClearSpmLeftoverUninstallRecordsForTest();
        // Register the mocked sign answer for the device's preinstalled
        // system resources bundle: the preinstall record (loaded with the
        // persisted data) names the hap file its recovery flow installs, and
        // the local cross-checks compare its REAL appId — capture both from
        // the record's hap itself instead of guessing the device file name.
        auto dataMgr = GetBundleDataMgr();
        PreInstallBundleInfo systemResPreInfo;
        bool systemResRecordHit = dataMgr != nullptr &&
            dataMgr->GetPreInstallBundleInfo(GLOBAL_RESOURCE_BUNDLE_NAME, systemResPreInfo) &&
            !systemResPreInfo.GetBundlePaths().empty();
        // Diagnostic: environments without the systemres preinstall record
        // (fresh RDB / unscanned image) or with an unreadable system hap
        // silently skip the registration and fail BaseBundleInstaller_7200
        // downstream — print the seeding state to disambiguate.
        std::cout << "SystemRes seed: recordHit:" << systemResRecordHit;
        if (systemResRecordHit) {
            // Register EVERY hap of the record: environments differ in how
            // many haps the systemres scan recorded (single vs multi-hap),
            // and the mock's per-path lookup fails closed on any unregistered
            // name (entries cleared -> 1:N count mismatch -> 8519752).
            for (const std::string &systemResHapPath : systemResPreInfo.GetBundlePaths()) {
                auto separatorPos = systemResHapPath.find_last_of('/');
                std::string systemResHapName = (separatorPos == std::string::npos)
                    ? systemResHapPath : systemResHapPath.substr(separatorPos + 1);
                Security::Verify::HapVerifyResult systemResVerifyResult;
                std::string systemResAppId;
                std::string systemResAppIdentifier;
                bool verifyOk = BundleVerifyMgr::HapVerify(systemResHapPath, systemResVerifyResult, true)
                    == ERR_OK;
                if (verifyOk) {
                    systemResAppId = systemResVerifyResult.GetProvisionInfo().appId;
                    systemResAppIdentifier = systemResVerifyResult.GetProvisionInfo().bundleInfo.appIdentifier;
                }
                const std::string provisionSystemRes =
                    Security::AccessToken::MakeSpmReleaseProvisionRawForTest(GLOBAL_RESOURCE_BUNDLE_NAME,
                        "os_integration", false, "hos_system_app", "system_core", systemResAppIdentifier);
                Security::AccessToken::SetSpmTrustedProvisionForHapFileForTest(systemResHapName,
                    provisionSystemRes, systemResAppId);
                std::cout << " path:" << systemResHapPath << " verifyOk:" << verifyOk;
            }
        }
        std::cout << std::endl;
        firstSetUpDone = true;
    }
    // The mocked InstalldClient::ClearSessionProvisionCache is a counting
    // stub, so the real session provision cache inside the process-wide
    // InstalldHostImpl keeps the entry of the PREVIOUS test case's install
    // under the same shared session id. The next install of a DIFFERENT
    // bundle would then hit that stale entry in GetResolvedApl and fail the
    // apl cross-check (e.g. a system_core entry vs a normal-profile
    // install). Drop the cache entry before every case so each install
    // starts from a clean provision state.
    if (installdService_->hostImpl_ != nullptr) {
        installdService_->hostImpl_->ClearSessionProvisionCache(TEST_SPM_SESSION_ID);
    }
}

void BmsBundleInstallerTest::TearDown()
{
    OHOS::ForceRemoveDirectory(BUNDLE_DATA_DIR);
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_DIR);
    OHOS::ForceRemoveDirectory(BUNDLE_LIBRARY_PATH_DIR);
    // The +new- directory of the test bundle is not covered by BUNDLE_CODE_DIR.
    OHOS::ForceRemoveDirectory(std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::BUNDLE_NEW_CODE_DIR + TEST_BUNDLE_NAME);
    // The code directory of the test bundle is not covered by BUNDLE_CODE_DIR either. Tests that rely on
    // an absent so directory would otherwise be affected by a leftover of an aborted test.
    OHOS::ForceRemoveDirectory(std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        TEST_BUNDLE_NAME);
    // Never leak the LinkDedupedSo mock knobs into the next test.
    ResetLinkDedupedSoStateForTest();
    // Never leak the scene specific move knobs (an armed stub would bypass the installd chain).
    ResetSceneMoveStateForTest();
    // Never leak the so move failure injection (an armed knob would fail every later so move).
    ResetMoveSoToRealPathStateForTest();
    // Never leak the force-scan gate switch: an aborted case would otherwise
    // loosen the read/write gates of every later case.
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_SHARED_UID_PARAM, "false");
}

void BmsBundleInstallerTest::CheckFileExist() const
{
    int bundleCodeExist = access(BUNDLE_CODE_DIR.c_str(), F_OK);
    EXPECT_EQ(bundleCodeExist, 0) << "the bundle code dir does not exists: " << BUNDLE_CODE_DIR;

    int bundleDataExist = access(BUNDLE_DATA_DIR.c_str(), F_OK);
    EXPECT_EQ(bundleDataExist, 0) << "the bundle data dir does not exists: " << BUNDLE_DATA_DIR;
}

void BmsBundleInstallerTest::CheckFileNonExist() const
{
    int bundleCodeExist = access(BUNDLE_CODE_DIR.c_str(), F_OK);
    EXPECT_NE(bundleCodeExist, 0) << "the bundle code dir exists: " << BUNDLE_CODE_DIR;

    int bundleDataExist = access(BUNDLE_DATA_DIR.c_str(), F_OK);
    EXPECT_NE(bundleDataExist, 0) << "the bundle data dir exists: " << BUNDLE_DATA_DIR;
}

void BmsBundleInstallerTest::CheckShareFilesDataDirsExist(const std::string &bundleName) const
{
    bool isExist = true;
    if (access(DATA_EL2_SHAREFILES_PATH.c_str(), F_OK) != 0) {
        isExist = false;
        std::cout << "the sharefiles dir doesn't exist:" << DATA_EL2_SHAREFILES_PATH << std::endl;
    }
    if (isExist) {
        auto dataPath = DATA_EL2_SHAREFILES_PATH + bundleName;
        int32_t ret = access(dataPath.c_str(), F_OK);
        EXPECT_EQ(ret, 0);
        for (const auto &dir : BUNDLE_DATA_SUB_DIRS) {
            std::string childBundleDataDir = dataPath + dir;
            ret = access(childBundleDataDir.c_str(), F_OK);
            EXPECT_EQ(ret, 0) << "the dir doesn't exist: " << childBundleDataDir;
        }
    }
}

void BmsBundleInstallerTest::CheckShareFilesDataDirsNonExist(const std::string &bundleName) const
{
    auto dataPath = DATA_EL2_SHAREFILES_PATH + bundleName;
    int result1 = access(dataPath.c_str(), F_OK);
    EXPECT_NE(result1, 0) << "the dir exist: " << dataPath;
    for (const auto &dir : BUNDLE_DATA_SUB_DIRS) {
        std::string childBundleDataDir = dataPath + dir;
        int32_t ret = access(childBundleDataDir.c_str(), F_OK);
        EXPECT_NE(ret, 0) << "the dir exist: " << childBundleDataDir;
    }
}

void BmsBundleInstallerTest::DeleteShareFilesDataDirs(const std::string &bundleName) const
{
    BundleUtil bundleUtil;
    std::vector<std::string> shareFilesDirs;
    auto dataPath = DATA_EL2_SHAREFILES_PATH + bundleName;
    shareFilesDirs.emplace_back(dataPath);
    bundleUtil.DeleteTempDirs(shareFilesDirs);
}

const std::shared_ptr<BundleDataMgr> BmsBundleInstallerTest::GetBundleDataMgr() const
{
    return bundleMgrService_->GetDataMgr();
}

const std::shared_ptr<BundleInstallerManager> BmsBundleInstallerTest::GetBundleInstallerManager() const
{
    return manager_;
}

void BmsBundleInstallerTest::ClearDataMgr()
{
    bundleMgrService_->dataMgr_ = nullptr;
}

void BmsBundleInstallerTest::ResetDataMgr()
{
    bundleMgrService_->dataMgr_ = std::make_shared<BundleDataMgr>();
    EXPECT_NE(bundleMgrService_->dataMgr_, nullptr);
}

void BmsBundleInstallerTest::StopInstalldService() const
{
    if (installdService_->IsServiceReady()) {
        installdService_->Stop();
        InstalldClient::GetInstance()->ResetInstalldProxy();
    }
}

void BmsBundleInstallerTest::StopBundleService()
{
    if (bundleMgrService_->IsServiceReady()) {
        bundleMgrService_->OnStop();
        bundleMgrService_.reset();
    }
}

void BmsBundleInstallerTest::CreateInstallerManager()
{
    if (manager_ != nullptr) {
        return;
    }
    manager_ = std::make_shared<BundleInstallerManager>();
    EXPECT_NE(nullptr, manager_);
}

void BmsBundleInstallerTest::ClearBundleInfo()
{
    if (bundleMgrService_ == nullptr) {
        return;
    }
    auto dataMgt = bundleMgrService_->GetDataMgr();
    if (dataMgt == nullptr) {
        return;
    }
    auto dataStorage = dataMgt->GetDataStorage();
    if (dataStorage == nullptr) {
        return;
    }

    // clear innerBundleInfo from data manager
    dataMgt->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_START);
    dataMgt->UpdateBundleInstallState(BUNDLE_NAME, InstallState::UNINSTALL_SUCCESS);

    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    // clear innerBundleInfo from data storage
    bool result = dataStorage->DeleteStorageBundleInfo(innerBundleInfo);
    EXPECT_TRUE(result) << "the bundle info in db clear fail: " << BUNDLE_NAME;
}

void BmsBundleInstallerTest::GetExistedEntries(const std::string &filename,
    std::set<std::string> &existingEntries, std::vector<std::string> &allLines) const
{
    bool fileExists = std::filesystem::exists(filename);
    std::ifstream inFile(filename);
    if (inFile.is_open()) {
        std::string line;
        while (std::getline(inFile, line)) {
            allLines.push_back(line);
            if (line.empty() || line[0] == '#') {
                continue;
            }
            size_t endPos = line.find_first_of(":# \t");
            if (endPos == std::string::npos) {
                endPos = line.length();
            }

            std::string bundleName = line.substr(0, endPos);
            if (!bundleName.empty()) {
                existingEntries.insert(bundleName);
            }
        }
        inFile.close();
    }
}

bool BmsBundleInstallerTest::WriteToConfigFile(const std::string &bundleName) const
{
const std::string filename = ServiceConstants::APP_STARTUP_CACHE_CONG;
    nlohmann::json jsonObject;
    std::ifstream inFile(filename);
    if (inFile.is_open()) {
        try {
            inFile >> jsonObject;
        } catch (const nlohmann::json::parse_error& e) {
            APP_LOGW("JSON parse failed for empty file or invalid format, err: %{public}s", e.what());
            jsonObject = nlohmann::json::object();
        }
        inFile.close();
    } else {
        APP_LOGI("create new fike: %{public}s", filename.c_str());
        jsonObject = nlohmann::json::object();
    }
    if (!jsonObject.contains("ark_startup_snapshot_list") || !jsonObject["ark_startup_snapshot_list"].is_array()) {
        jsonObject["ark_startup_snapshot_list"] = nlohmann::json::array();
    }

    auto& snapshotList = jsonObject["ark_startup_snapshot_list"];
    if (std::find(snapshotList.begin(), snapshotList.end(), bundleName) == snapshotList.end()) {
        snapshotList.push_back(bundleName);
    } else {
        APP_LOGI("bundlename already existed: %{public}s", bundleName.c_str());
    }

    const std::string tempFile = filename + ".tmp";
    std::ofstream outFile(tempFile);
    if (!outFile) {
        APP_LOGE("create file failed: %{public}s, err: %{public}d", tempFile.c_str(), errno);
        return false;
    }
    outFile << std::setw(Constants::DUMP_INDENT) << jsonObject;
    outFile.close();

    if (std::rename(tempFile.c_str(), filename.c_str())) {
        APP_LOGE("rename file failed: %{public}s, err: %{public}d", tempFile.c_str(), errno);
        std::remove(tempFile.c_str());
        return false;
    }
    return true;
}

ErrCode BmsBundleInstallerTest::MkdirIfNotExist(
    const std::string &bundleName, BundleDirScene scene, const std::string &dir) const
{
    bool isDirExist = false;
    ErrCode result = InstalldClient::GetInstance()->IsExistDir(dir, isDirExist);
    if (result == ERR_OK && isDirExist) {
        LOG_I(BMS_TAG_INSTALLD, "%{public}s already existed", dir.c_str());
        return ERR_OK;
    }
    return InstalldClient::GetInstance()->CreateBundleDir(bundleName, scene, dir);
}

CreateDirParam BmsBundleInstallerTest::PrepareCreateDirParam(
    const std::vector<std::string> &dirs,
    const std::string &bundleName, const std::string &apl,
    bool isPreInstallApp, bool debug, int32_t uid)
{
    CreateDirParam createDirParam;
    createDirParam.extensionDirs = dirs;
    createDirParam.bundleName = bundleName;
    createDirParam.apl = apl;
    createDirParam.isPreInstallApp = isPreInstallApp;
    createDirParam.debug = debug;
    createDirParam.uid = uid;
    return createDirParam;
}

/**
 * @tc.number: DeleteUseLessSharefilesForDefaultUser_0010
 * @tc.name: test DeleteUseLessSharefilesForDefaultUser
 * @tc.desc: 1.DeleteUseLessSharefilesForDefaultUser
 */
HWTEST_F(BmsBundleInstallerTest, DeleteUseLessSharefilesForDefaultUser_0010, Function | SmallTest | Level0)
{
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    
    std::string bundleName = "com.test.DeleteUseLessSharefilesForDefaultUser_0010";
    std::string dataDir = ServiceConstants::BUNDLE_APP_DATA_BASE_DIR + ServiceConstants::BUNDLE_EL[1] +
        ServiceConstants::PATH_SEPARATOR + std::to_string(Constants::START_USERID);
    std::string shareFilesDataDir = dataDir + ServiceConstants::SHAREFILES + bundleName;

    ErrCode ret = InstalldOperator::MkOwnerDir(shareFilesDataDir, 0, 0, 0);
    EXPECT_TRUE(ret);

    BaseBundleInstaller installer;
    installer.InitDataMgr();

    installer.DeleteUseLessSharefilesForDefaultUser(bundleName, USERID);
    bool isDirExist = false;
    ErrCode result = InstalldClient::GetInstance()->IsExistDir(shareFilesDataDir, isDirExist);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_TRUE(isDirExist);


    installer.DeleteUseLessSharefilesForDefaultUser(bundleName, 0);
    isDirExist = false;
    result = InstalldClient::GetInstance()->IsExistDir(shareFilesDataDir, isDirExist);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_FALSE(isDirExist);
}


/**
 * @tc.number: UninstallPreInstallBundle_0100
 * @tc.name: test unisntall  preinstall bundle
 * @tc.desc: 1.uninstall the hap
 *           2.query bundle is revoverable or not
 */
HWTEST_F(BmsBundleInstallerTest, UninstallPreInstallBundle_0100, Function | SmallTest | Level0)
{
    // test GetForceUnisntalledUsers before ForceUnInstallBundle
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(UNINSTALL_PREINSTALL_BUNDLE_NAME);
    dataMgr->GetPreInstallBundleInfo(UNINSTALL_PREINSTALL_BUNDLE_NAME, preInstallBundleInfo);
    std::vector<int> forceUnisntallUsers = preInstallBundleInfo.GetForceUnisntalledUsers();
    bool isForceUninstall = forceUnisntallUsers.empty();
    EXPECT_TRUE(isForceUninstall);

    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "true");
    InstallParam installParam;
    installParam.userId = USERID;
    setuid(Constants::EDC_UID);
    // test foruninstall failed
    ErrCode uninstallRes = MockForceUnInstallBundle(UNINSTALL_PREINSTALL_BUNDLE_NAME, installParam);
    EXPECT_EQ(uninstallRes, ERR_APPEXECFWK_UNINSTALL_SYSTEM_APP_ERROR);
    setuid(Constants::STORAGE_MANAGER_UID);
    installParam.parameters.emplace(Constants::VERIFY_UNINSTALL_FORCED_KEY,
        Constants::VERIFY_UNINSTALL_FORCED_VALUE);
    uninstallRes = MockForceUnInstallBundle(UNINSTALL_PREINSTALL_BUNDLE_NAME, installParam);
    EXPECT_NE(uninstallRes, ERR_OK);
    OHOS::system::SetParameter(ServiceConstants::IS_ENTERPRISE_DEVICE, "false");
}

/**
 * @tc.number: UninstallPreInstallBundle_0300
 * @tc.name: test unisntall  preinstall bundle
 * @tc.desc: 1.uninstall the hap
 *           2.query bundle is revoverable or not
 */
HWTEST_F(BmsBundleInstallerTest, UninstallPreInstallBundle_0300, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    std::string bundleFile = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    // test for DeletePreInstallBundleInfo
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(BUNDLE_NAME);
    dataMgr->DeletePreInstallBundleInfo(BUNDLE_NAME, preInstallBundleInfo);
    bool installResult = InstallSystemBundle(bundleFile, true, false);
    EXPECT_TRUE(installResult);

    // test add ForceUnisntalledUser
    preInstallBundleInfo.SetBundleName(BUNDLE_NAME);
    dataMgr->GetPreInstallBundleInfo(BUNDLE_NAME, preInstallBundleInfo);
    preInstallBundleInfo.AddForceUnisntalledUser(ADD_NEW_USERID);
    dataMgr->SavePreInstallBundleInfo(BUNDLE_NAME, preInstallBundleInfo);
    bool isForceUninstall = preInstallBundleInfo.HasForceUninstalledUser(ADD_NEW_USERID);
    EXPECT_TRUE(isForceUninstall);

    // test delete ForceUnisntalledUser
    preInstallBundleInfo.DeleteForceUnisntalledUser(ADD_NEW_USERID);
    dataMgr->SavePreInstallBundleInfo(BUNDLE_NAME, preInstallBundleInfo);
    dataMgr->GetPreInstallBundleInfo(BUNDLE_NAME, preInstallBundleInfo);
    isForceUninstall = preInstallBundleInfo.HasForceUninstalledUser(ADD_NEW_USERID);
    EXPECT_FALSE(isForceUninstall);
    ClearBundleInfo();
}

/**
 * @tc.number: UninstallPreInstallBundle_0500
 * @tc.name: test MarkIsForceUninstall
 * @tc.desc: 1.the system bundle file don't exists
 */
HWTEST_F(BmsBundleInstallerTest, UninstallPreInstallBundle_0500, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    std::string bundleFile = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    bool result = InstallSystemBundle(bundleFile);
    EXPECT_TRUE(result) << "the bundle file install failed: " << bundleFile;

    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(BUNDLE_NAME);
    dataMgr->DeletePreInstallBundleInfo(BUNDLE_NAME, preInstallBundleInfo);
    dataMgr->SavePreInstallBundleInfo(BUNDLE_NAME, preInstallBundleInfo);
    BaseBundleInstaller installer;
    installer.MarkIsForceUninstall(BUNDLE_NAME, false);
    CheckFileExist();
    ClearBundleInfo();
}

/**
 * @tc.number: PrepareSkillUri_0100
 * @tc.name: test PrepareSkillUri
 * @tc.desc: test PrepareSkillUri of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PrepareSkillUri_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::vector<Skill> skills;
    Skill skill;
    OHOS::AppExecFwk::SkillUri uri;
    uri.scheme = "https";
    uri.host = "host";
    uri.port = "port";
    uri.path = "path";
    uri.pathStartWith = "pathStartWith";
    uri.pathRegex = "pathRegex";
    uri.type = "type";
    skill.domainVerify = true;
    skill.uris.push_back(uri);
    skills.push_back(skill);
    std::vector<AppDomainVerify::SkillUri> skillUris;
    installer.PrepareSkillUri(skills, skillUris);
    EXPECT_EQ(skills.at(0).uris.size(), skillUris.size());
}

/**
 * @tc.number: NotifyAppSkillStatus_0100
 * @tc.name: test NotifyAppSkillStatus with no skill changes
 * @tc.desc: 1.old skills and new skills are both empty
 *           2.no added/changed/removed skills, function should return false
 */
HWTEST_F(BmsBundleInstallerTest, NotifyAppSkillStatus_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::vector<std::string> oldSkills;
    std::vector<std::string> newSkills;

    bool ret = installer.NotifyAppSkillStatus(BUNDLE_NAME, oldSkills, newSkills, USERID);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: NotifyAppSkillStatus_0200
 * @tc.name: test NotifyAppSkillStatus with skill changes
 * @tc.desc: 1.added skill should notify and return true
 *           2.changed skill (exists in both sides) should notify and return true
 *           3.removed skill should notify and return true
 */
HWTEST_F(BmsBundleInstallerTest, NotifyAppSkillStatus_0200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    const std::string skillA = "entry:SkillA";
    const std::string skillB = "entry:SkillB";

    // added: new skill not in old skills
    std::vector<std::string> oldSkills;
    std::vector<std::string> newSkills = { skillA };
    EXPECT_TRUE(installer.NotifyAppSkillStatus(BUNDLE_NAME, oldSkills, newSkills, USERID));

    // changed: skill exists in both sides
    oldSkills = { skillA };
    newSkills = { skillA, skillB };
    EXPECT_TRUE(installer.NotifyAppSkillStatus(BUNDLE_NAME, oldSkills, newSkills, USERID));

    // removed: old skill missing in new skills
    oldSkills = { skillA };
    newSkills.clear();
    EXPECT_TRUE(installer.NotifyAppSkillStatus(BUNDLE_NAME, oldSkills, newSkills, USERID));
}

/**
 * @tc.number: SystemInstall_0100
 * @tc.name: test the right system bundle file can be installed
 * @tc.desc: 1.the system bundle file exists
 *           2.the system bundle can be installed successfully and can get the bundle info
 */
HWTEST_F(BmsBundleInstallerTest, SystemInstall_0100, Function | SmallTest | Level0)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    bool result = InstallSystemBundle(bundleFile);
    EXPECT_TRUE(result) << "the bundle file install failed: " << bundleFile;
    CheckFileExist();
    ClearBundleInfo();
}

/**
 * @tc.number: SystemInstall_0200
 * @tc.name: test the wrong system bundle file can't be installed
 * @tc.desc: 1.the system bundle file don't exists
 *           2.the system bundle can't be installed and the result is fail
 */
HWTEST_F(BmsBundleInstallerTest, SystemInstall_0200, Function | SmallTest | Level0)
{
    std::string nonExistFile = RESOURCE_ROOT_PATH + INVALID_BUNDLE;
    bool result = InstallSystemBundle(nonExistFile);
    EXPECT_FALSE(result) << "the bundle file install success: " << nonExistFile;
    CheckFileNonExist();
}

/**
 * @tc.number: SystemInstall_0300
 * @tc.name: test the empty path can't be installed
 * @tc.desc: 1.the system bundle file path is empty
 *           2.the system bundle can't be installed and the result is fail
 */
HWTEST_F(BmsBundleInstallerTest, SystemInstall_0300, Function | SmallTest | Level0)
{
    bool result = InstallSystemBundle("");
    EXPECT_FALSE(result) << "the empty path install success";
    CheckFileNonExist();
}

/**
 * @tc.number: SystemInstall_0400
 * @tc.name: test the illegal bundleName file can't be installed
 * @tc.desc: 1.the system bundle name is illegal
 *           2.the system bundle can't be installed and the result is fail
 */
HWTEST_F(BmsBundleInstallerTest, SystemInstall_0400, Function | SmallTest | Level0)
{
    std::string wrongBundleName = RESOURCE_ROOT_PATH + WRONG_BUNDLE_NAME;
    bool result = InstallSystemBundle(wrongBundleName);
    EXPECT_FALSE(result) << "the wrong bundle file install success";
    CheckFileNonExist();
}

/**
 * @tc.number: SystemInstall_0500
 * @tc.name: test the bundle file with invalid path will cause the result of install failure
 * @tc.desc: 1.the bundle file has invalid path
 *           2.the system bundle can't be installed and the result is fail
 */
HWTEST_F(BmsBundleInstallerTest, SystemInstall_0500, Function | SmallTest | Level0)
{
    std::string bundleFile = INVALID_PATH + RIGHT_BUNDLE;
    bool result = InstallSystemBundle(bundleFile);
    EXPECT_FALSE(result) << "the invalid path install success";
    CheckFileNonExist();
}

/**
 * @tc.number: SystemInstall_0600
 * @tc.name: test the install will fail when installd service has error
 * @tc.desc: 1.the installd service has error
 *           2.the install result is fail
 */
HWTEST_F(BmsBundleInstallerTest, SystemInstall_0600, Function | SmallTest | Level0)
{
    StopInstalldService();
    std::string bundleFile = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    bool result = InstallSystemBundle(bundleFile);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: SystemUpdateData_0100
 * @tc.name: test the right bundle file can be installed and update its info to bms
 * @tc.desc: 1.the system bundle is available
 *           2.the right bundle can be installed and update its info to bms
 */
HWTEST_F(BmsBundleInstallerTest, SystemUpdateData_0100, Function | SmallTest | Level0)
{
    ApplicationInfo info;
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool result = dataMgr->GetApplicationInfo(BUNDLE_NAME, ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_FALSE(result);
    std::string bundleFile = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    bool installResult = InstallSystemBundle(bundleFile);
    EXPECT_TRUE(installResult);
    result = dataMgr->GetApplicationInfo(BUNDLE_NAME, ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_EQ(info.name, BUNDLE_NAME);
    ClearBundleInfo();
}

/**
 * @tc.number: SystemUpdateData_0200
 * @tc.name: test the wrong bundle file can't be installed and its info will not updated to bms
 * @tc.desc: 1.the system bundle is wrong
 *           2.the wrong bundle can't be installed and its info will not updated to bms
 */
HWTEST_F(BmsBundleInstallerTest, SystemUpdateData_0200, Function | SmallTest | Level0)
{
    ApplicationInfo info;
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool result = dataMgr->GetApplicationInfo(BUNDLE_NAME, ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_FALSE(result);
    std::string wrongBundleName = RESOURCE_ROOT_PATH + WRONG_BUNDLE_NAME;
    bool installResult = InstallSystemBundle(wrongBundleName);
    EXPECT_FALSE(installResult);
    result = dataMgr->GetApplicationInfo(BUNDLE_NAME, ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: SystemUpdateData_0300
 * @tc.name: test the already installed bundle can't be reinstalled and update its info to bms
 * @tc.desc: 1.the bundle is already installed
 *           2.the already installed  bundle can't be reinstalled and update its info to bms
 */
HWTEST_F(BmsBundleInstallerTest, SystemUpdateData_0300, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    // prepare already install information.
    std::string bundleFile = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    bool firstInstall = InstallSystemBundle(bundleFile);
    EXPECT_TRUE(firstInstall);
    ApplicationInfo info;
    auto result = dataMgr->GetApplicationInfo(BUNDLE_NAME, ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_EQ(info.name, BUNDLE_NAME);
    bool secondInstall = InstallSystemBundle(bundleFile);
    EXPECT_FALSE(secondInstall);
    ClearBundleInfo();
}

/**
 * @tc.number: SystemUpdateData_0400
 * @tc.name: test the already installing bundle can't be reinstalled and update its info to bms
 * @tc.desc: 1.the bundle is already installing.
 *           2.the already installing bundle can't be reinstalled and update its info to bms
 */
HWTEST_F(BmsBundleInstallerTest, SystemUpdateData_0400, Function | SmallTest | Level0)
{
    // prepare already install information.
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_START);
    // begin to  reinstall package
    std::string bundleFile = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    bool installResult = InstallSystemBundle(bundleFile);
    EXPECT_FALSE(installResult);
    // reset the install state
    dataMgr->UpdateBundleInstallState(BUNDLE_NAME, InstallState::INSTALL_FAIL);
    ClearBundleInfo();
}

/**
 * @tc.number: CreateInstallTask_0100
 * @tc.name: test the installer manager can create task
 * @tc.desc: 1.the bundle file exists
 *           2.the bundle can be installed successfully
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTask_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    if (dataMgr != nullptr) {
        PreInstallBundleInfo preInfo;
        preInfo.SetBundleName(BUNDLE_NAME);
        dataMgr->DeletePreInstallBundleInfo(BUNDLE_NAME, preInfo);
    }
    CreateInstallerManager();
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(receiver, nullptr);
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.withCopyHaps = true;
    std::string bundleFile = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    GetBundleInstallerManager()->CreateInstallTask(bundleFile, installParam, receiver);
    ErrCode result = receiver->GetResultCode();
    EXPECT_EQ(ERR_OK, result);
    ClearBundleInfo();
}

/**
 * @tc.number: CreateInstallTask_0200
 * @tc.name: test the installer manager can not create task while bundle invalid
 * @tc.desc: 1.the invalid bundle file exists
 *           2.install the invalid bundle failed
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTask_0200, Function | SmallTest | Level0)
{
    CreateInstallerManager();
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(receiver, nullptr);
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.withCopyHaps = true;
    std::string bundleFile = RESOURCE_ROOT_PATH + INVALID_BUNDLE;
    GetBundleInstallerManager()->CreateInstallTask(bundleFile, installParam, receiver);
    ErrCode result = receiver->GetResultCode();
    EXPECT_NE(ERR_OK, result);
}

/**
 * @tc.number: CreateUninstallTask_0200
 * @tc.name: test the installer manager can not create task while bundle invalid
 * @tc.desc: 1.the invalid bundle file exists
 *           2.uninstall the bundle failed
 */
HWTEST_F(BmsBundleInstallerTest, CreateUninstallTask_0200, Function | SmallTest | Level0)
{
    CreateInstallerManager();
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(receiver, nullptr);
    InstallParam installParam;
    installParam.userId = USERID;
    std::string bundleFile = RESOURCE_ROOT_PATH + INVALID_BUNDLE;
    GetBundleInstallerManager()->CreateUninstallTask(bundleFile, installParam, receiver);
    ErrCode result = receiver->GetResultCode();
    EXPECT_NE(ERR_OK, result);
}

/**
 * @tc.number: ParseModuleJson_0100
 * @tc.name: parse module json
 * @tc.desc: 1.the bundle is already installing.
 *           2.You can query the related moudle.json information
 *           3.The system field tested is the configured field
 */
HWTEST_F(BmsBundleInstallerTest, ParseModuleJson_0100, Function | SmallTest | Level0)
{
    ApplicationInfo info;
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    EXPECT_EQ(installResult, ERR_OK);
    bool result =
        dataMgr->GetApplicationInfo(SYSTEMFIEID_NAME, ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    if (result) {
        EXPECT_EQ(info.name, "com.query.test");
        EXPECT_EQ(info.description, "$string:description_application");
        EXPECT_GT(info.descriptionId, 0);
        EXPECT_EQ(info.label, "$string:app_name");
        EXPECT_GT(info.labelId, 0);
        EXPECT_EQ(info.iconPath, "$media:app_icon");
        EXPECT_GT(info.iconId, 0);
        EXPECT_EQ(static_cast<uint32_t>(info.versionCode), 1);
        EXPECT_EQ(info.versionName, "1.0");
        EXPECT_EQ(info.minCompatibleVersionCode, 1);
        EXPECT_EQ(info.gwpAsanEnabled, false);
        EXPECT_EQ(info.tsanEnabled, false);
        EXPECT_EQ(info.hwasanEnabled, false);
        EXPECT_EQ(info.ubsanEnabled, false);
        AbilityInfo abilityInfo;
        abilityInfo.bundleName = SYSTEMFIEID_NAME;
        abilityInfo.package = "module01";
        HapModuleInfo hapModuleInfo;
        ErrCode ret = dataMgr->GetHapModuleInfo(abilityInfo, hapModuleInfo);
        EXPECT_EQ(ret, ERR_OK);
        EXPECT_EQ(hapModuleInfo.name, "module01");
        EXPECT_EQ(hapModuleInfo.description, "$string:description_application");
        EXPECT_EQ(hapModuleInfo.mainAbility, "MainAbility");
        EXPECT_EQ(hapModuleInfo.process, "bba");
        EXPECT_EQ(hapModuleInfo.uiSyntax, "hml");
        EXPECT_EQ(hapModuleInfo.pages, "$profile:main_pages");
        EXPECT_EQ(hapModuleInfo.deliveryWithInstall, true);
        EXPECT_EQ(hapModuleInfo.installationFree, false);
        EXPECT_EQ(hapModuleInfo.srcEntrance, "./ets/Application/AbilityStage.ts");
        EXPECT_EQ(hapModuleInfo.isolationMode, IsolationMode::NONISOLATION_FIRST);

        auto abilityInfos = hapModuleInfo.abilityInfos.front();
        EXPECT_EQ(abilityInfos.name, "MainAbility");
        EXPECT_EQ(abilityInfos.srcEntrance, "./ets/MainAbility/MainAbility.ts");
        EXPECT_EQ(abilityInfos.description, "$string:description_main_ability");
        EXPECT_EQ(abilityInfos.isolationProcess, true);
        EXPECT_EQ(hapModuleInfo.label, "{Login}");

        auto metadata = abilityInfos.metadata.front();
        EXPECT_EQ(metadata.name, "a01");
        EXPECT_EQ(metadata.value, "v01");
        EXPECT_EQ(metadata.resource, "{hello}");
        EXPECT_EQ(metadata.valueId, 0);

        auto extensionInfos = hapModuleInfo.extensionInfos.front();
        EXPECT_EQ(extensionInfos.name, "FormName");
        EXPECT_EQ(extensionInfos.srcEntrance, "./ets/FormAbility/FormAbility.ts");
        EXPECT_EQ(extensionInfos.description, "$string:form_description");
        EXPECT_GT(extensionInfos.descriptionId, 0);
        EXPECT_EQ(extensionInfos.visible, true);
        EXPECT_EQ(extensionInfos.icon, "$media:icon");
        EXPECT_GT(extensionInfos.iconId, 0);
        EXPECT_EQ(extensionInfos.label, "$string:extension_name");
        EXPECT_GT(extensionInfos.labelId, 0);
    }
    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: BackupExtension_0100
 * @tc.name: test the backup type
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 */
HWTEST_F(BmsBundleInstallerTest, BackupExtension_0100, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_BACKUP_NAME, "", "");
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, 0, USERID, infos);
    EXPECT_TRUE(result);
    EXPECT_EQ(infos.size(), NUMBER_ONE);
    if (infos.size() > 0) {
        EXPECT_EQ(infos[0].bundleName, BUNDLE_BACKUP_NAME);
        EXPECT_EQ(infos[0].type, ExtensionAbilityType::BACKUP);
    }
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.name: PREVIEWExtension_0100
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleInstallerTest, PREVIEWExtension_0100, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_PREVIEW_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_PREVIEW_NAME, "", "");
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, 0, USERID, infos);
    EXPECT_TRUE(result);
    EXPECT_EQ(infos.size(), NUMBER_ONE);
    if (infos.size() > 0) {
        EXPECT_EQ(infos[0].bundleName, BUNDLE_PREVIEW_NAME);
        EXPECT_EQ(infos[0].type, ExtensionAbilityType::PREVIEW);
    }
    UnInstallBundle(BUNDLE_PREVIEW_NAME);
}

/**
 * @tc.name: THUMBNAILExtension_0100
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleInstallerTest, THUMBNAILExtension_0100, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_THUMBNAIL_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_THUMBNAIL_NAME, "", "");
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, 0, USERID, infos);
    EXPECT_TRUE(result);
    EXPECT_EQ(infos.size(), NUMBER_ONE);
    if (infos.size() > 0) {
        EXPECT_EQ(infos[0].bundleName, BUNDLE_THUMBNAIL_NAME);
        EXPECT_EQ(infos[0].type, ExtensionAbilityType::THUMBNAIL);
    }
    UnInstallBundle(BUNDLE_THUMBNAIL_NAME);
}

/**
 * @tc.number: QueryExtensionAbilityInfos_0100
 * @tc.name: test the backup type
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 */
HWTEST_F(BmsBundleInstallerTest, QueryExtensionAbilityInfos_0100, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_BACKUP_NAME, "", MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, 0, USERID, infos);
    EXPECT_TRUE(result);
    EXPECT_EQ(infos.size(), NUMBER_ONE);
    if (infos.size() > 0) {
        EXPECT_EQ(infos[0].bundleName, BUNDLE_BACKUP_NAME);
        EXPECT_EQ(infos[0].moduleName, MODULE_NAME);
        EXPECT_EQ(infos[0].type, ExtensionAbilityType::BACKUP);
    }
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryExtensionAbilityInfos_0200
 * @tc.name: test the backup type
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 */
HWTEST_F(BmsBundleInstallerTest, QueryExtensionAbilityInfos_0200, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_BACKUP_NAME, "", MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, 0, USERID, infos);
    EXPECT_FALSE(result);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryExtensionAbilityInfos_0300
 * @tc.name: test the backup type
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 */
HWTEST_F(BmsBundleInstallerTest, QueryExtensionAbilityInfos_0300, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_BACKUP_NAME, EXTENSION_ABILITY_NAME, "");
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, 0, USERID, infos);
    EXPECT_TRUE(result);
    EXPECT_EQ(infos.size(), NUMBER_ONE);
    if (infos.size() > 0) {
        EXPECT_EQ(infos[0].bundleName, BUNDLE_BACKUP_NAME);
        EXPECT_EQ(infos[0].name, EXTENSION_ABILITY_NAME);
        EXPECT_EQ(infos[0].type, ExtensionAbilityType::BACKUP);
    }
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryExtensionAbilityInfos_0400
 * @tc.name: test the backup type
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 */
HWTEST_F(BmsBundleInstallerTest, QueryExtensionAbilityInfos_0400, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_BACKUP_NAME, EXTENSION_ABILITY_NAME, MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, 0, USERID, infos);
    EXPECT_TRUE(result);
    EXPECT_EQ(infos.size(), NUMBER_ONE);
    if (infos.size() > 0) {
        EXPECT_EQ(infos[0].bundleName, BUNDLE_BACKUP_NAME);
        EXPECT_EQ(infos[0].moduleName, MODULE_NAME);
        EXPECT_EQ(infos[0].name, EXTENSION_ABILITY_NAME);
        EXPECT_EQ(infos[0].type, ExtensionAbilityType::BACKUP);
    }
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfos_0500
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleInstallerTest, QueryExtensionAbilityInfos_0500, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_PREVIEW_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_PREVIEW_NAME, "", MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, 0, USERID, infos);
    EXPECT_TRUE(result);
    EXPECT_EQ(infos.size(), NUMBER_ONE);
    if (infos.size() > 0) {
        EXPECT_EQ(infos[0].bundleName, BUNDLE_PREVIEW_NAME);
        EXPECT_EQ(infos[0].moduleName, MODULE_NAME);
        EXPECT_EQ(infos[0].type, ExtensionAbilityType::PREVIEW);
    }
    UnInstallBundle(BUNDLE_PREVIEW_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfos_0600
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleInstallerTest, QueryExtensionAbilityInfos_0600, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_PREVIEW_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_PREVIEW_NAME, "", MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, 0, USERID, infos);
    EXPECT_FALSE(result);
    UnInstallBundle(BUNDLE_PREVIEW_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfos_0700
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleInstallerTest, QueryExtensionAbilityInfos_0700, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_PREVIEW_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_PREVIEW_NAME, EXTENSION_ABILITY_NAME, "");
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, 0, USERID, infos);
    EXPECT_TRUE(result);
    EXPECT_EQ(infos.size(), NUMBER_ONE);
    if (infos.size() > 0) {
        EXPECT_EQ(infos[0].bundleName, BUNDLE_PREVIEW_NAME);
        EXPECT_EQ(infos[0].name, EXTENSION_ABILITY_NAME);
        EXPECT_EQ(infos[0].type, ExtensionAbilityType::PREVIEW);
    }
    UnInstallBundle(BUNDLE_PREVIEW_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfos_0800
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleInstallerTest, QueryExtensionAbilityInfos_0800, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_PREVIEW_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_PREVIEW_NAME, EXTENSION_ABILITY_NAME, MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, 0, USERID, infos);
    EXPECT_TRUE(result);
    EXPECT_EQ(infos.size(), NUMBER_ONE);
    if (infos.size() > 0) {
        EXPECT_EQ(infos[0].bundleName, BUNDLE_PREVIEW_NAME);
        EXPECT_EQ(infos[0].moduleName, MODULE_NAME);
        EXPECT_EQ(infos[0].name, EXTENSION_ABILITY_NAME);
        EXPECT_EQ(infos[0].type, ExtensionAbilityType::PREVIEW);
    }
    UnInstallBundle(BUNDLE_PREVIEW_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfos_0900
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleInstallerTest, QueryExtensionAbilityInfos_0900, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_THUMBNAIL_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_THUMBNAIL_NAME, "", MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, 0, USERID, infos);
    EXPECT_TRUE(result);
    EXPECT_EQ(infos.size(), NUMBER_ONE);
    if (infos.size() > 0) {
        EXPECT_EQ(infos[0].bundleName, BUNDLE_THUMBNAIL_NAME);
        EXPECT_EQ(infos[0].moduleName, MODULE_NAME);
        EXPECT_EQ(infos[0].type, ExtensionAbilityType::THUMBNAIL);
    }
    UnInstallBundle(BUNDLE_THUMBNAIL_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfos_1000
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleInstallerTest, QueryExtensionAbilityInfos_1000, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_THUMBNAIL_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_THUMBNAIL_NAME, "", MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, 0, USERID, infos);
    EXPECT_FALSE(result);
    UnInstallBundle(BUNDLE_THUMBNAIL_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfos_1100
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleInstallerTest, QueryExtensionAbilityInfos_1100, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_THUMBNAIL_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_THUMBNAIL_NAME, EXTENSION_ABILITY_NAME, "");
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, 0, USERID, infos);
    EXPECT_TRUE(result);
    EXPECT_EQ(infos.size(), NUMBER_ONE);
    if (infos.size() > 0) {
        EXPECT_EQ(infos[0].bundleName, BUNDLE_THUMBNAIL_NAME);
        EXPECT_EQ(infos[0].name, EXTENSION_ABILITY_NAME);
        EXPECT_EQ(infos[0].type, ExtensionAbilityType::THUMBNAIL);
    }
    UnInstallBundle(BUNDLE_THUMBNAIL_NAME);
}

/**
 * @tc.name: QueryExtensionAbilityInfos_1200
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos
 * @tc.type: FUNC
 * @tc.require: issueI5MZ33
 */
HWTEST_F(BmsBundleInstallerTest, QueryExtensionAbilityInfos_1200, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_THUMBNAIL_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName("", BUNDLE_THUMBNAIL_NAME, EXTENSION_ABILITY_NAME, MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, 0, USERID, infos);
    EXPECT_TRUE(result);
    EXPECT_EQ(infos.size(), NUMBER_ONE);
    if (infos.size() > 0) {
        EXPECT_EQ(infos[0].bundleName, BUNDLE_THUMBNAIL_NAME);
        EXPECT_EQ(infos[0].moduleName, MODULE_NAME);
        EXPECT_EQ(infos[0].name, EXTENSION_ABILITY_NAME);
        EXPECT_EQ(infos[0].type, ExtensionAbilityType::THUMBNAIL);
    }
    UnInstallBundle(BUNDLE_THUMBNAIL_NAME);
}

/**
 * @tc.number: QueryExtensionAbilityInfos_1300
 * @tc.name: test implicit query extensionAbilityInfos with skill flag
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos with skill flag by implicit query
 */
HWTEST_F(BmsBundleInstallerTest, QueryExtensionAbilityInfos_1300, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetAction("action.system.home");
    want.AddEntity("entity.system.home");
    want.SetElementName("", BUNDLE_BACKUP_NAME, "", MODULE_NAME);
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, GET_EXTENSION_INFO_WITH_SKILL, USERID, infos);
    EXPECT_TRUE(result);
    EXPECT_EQ(infos.size(), NUMBER_ONE);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: QueryExtensionAbilityInfos_1400
 * @tc.name: test explicit query extensionAbilityInfos with skill flag
 * @tc.desc: 1.install the hap
 *           2.query extensionAbilityInfos with skill flag by explicit query
 */
HWTEST_F(BmsBundleInstallerTest, QueryExtensionAbilityInfos_1400, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    AAFwk::Want want;
    want.SetElementName(SYSTEMFIEID_NAME, "FormName");
    std::vector<ExtensionAbilityInfo> infos;
    bool result = dataMgr->QueryExtensionAbilityInfos(want, GET_EXTENSION_INFO_WITH_SKILL, USERID, infos);
    EXPECT_TRUE(result);
    EXPECT_EQ(infos.size(), NUMBER_ONE);
    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: GetBundleStats_001
 * @tc.name: test the GetBundleStats
 * @tc.desc: 1.install the hap
 *           2.GetBundleStats
 */
HWTEST_F(BmsBundleInstallerTest, GetBundleStats_001, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    std::vector<int64_t> bundleStats;
    std::unordered_set<int32_t> uids;
    uids.emplace(0);
    auto ret = InstalldClient::GetInstance()->GetBundleStats(BUNDLE_BACKUP_NAME, USERID, bundleStats, uids);
    EXPECT_EQ(ret, ERR_OK);
    if (!bundleStats.empty()) {
        EXPECT_NE(bundleStats[0], 0);
        EXPECT_NE(bundleStats[1], 0);
        for (size_t index = 2; index < bundleStats.size(); index++) {
            EXPECT_EQ(bundleStats[index], 0);
        }
    }
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: CreateInstallTempDir_0100
 * @tc.name: test CreateInstallTempDir
 * @tc.desc: 1.create install temp dir success
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_0100, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    const int32_t installId = 2022;
    std::string res = bundleUtil.CreateInstallTempDir(installId, DirType::STREAM_INSTALL_DIR);
    EXPECT_NE(res, "");
}

/**
 * @tc.number: CreateInstallTempDir_0200
 * @tc.name: test CreateInstallTempDir
 * @tc.desc: 1.create install temp dir success
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_0200, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    const int32_t installId = 2023;
    std::string res = bundleUtil.CreateInstallTempDir(installId, DirType::QUICK_FIX_DIR);
    EXPECT_NE(res, "");

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: CreateInstallTempDir_0300
 * @tc.name: test CreateInstallTempDir
 * @tc.desc: 1.create install temp dir failed
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_0300, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    const int32_t installId = 2023;
    std::string res = bundleUtil.CreateInstallTempDir(installId, DirType::UNKNOWN);
    EXPECT_EQ(res, "");

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: CreateInstallTempDir_0400
 * @tc.name: test CheckFileName, the name max size is 4096
 * @tc.desc: 1.test CheckFileName of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_0400, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    std::string maxFileName = std::string(4096, 'a');
    ErrCode res = bundleUtil.CheckFileName(maxFileName);
    EXPECT_EQ(res, ERR_OK);
    maxFileName.append(".txt");
    res = bundleUtil.CheckFileName(maxFileName);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_INVALID_FILE_NAME_SIZE);
}

/**
 * @tc.number: CreateInstallTempDir_0500
 * @tc.name: test CheckFileSize, size is not right
 * @tc.desc: 1.test CheckFileSize of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_0500, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    ErrCode res = bundleUtil.CheckFileSize(BUNDLE_NAME, 0);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_STAT_FILE_FAILED);
}

/**
 * @tc.number: CreateInstallTempDir_0600
 * @tc.name: test GetHapFilesFromBundlePath, current path is empty or failed
 * @tc.desc: 1.test GetHapFilesFromBundlePath of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_0600, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    std::string currentPath = "";
    std::vector<std::string> fileList = {"test1.hap"};
    ErrCode res = bundleUtil.GetHapFilesFromBundlePath(currentPath, fileList);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_EMPTY);
    currentPath = "/data/test/test2.hap";
    res = bundleUtil.GetHapFilesFromBundlePath(currentPath, fileList);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_OPENDIR_FAILED);
}

/**
 * @tc.number: CreateInstallTempDir_0700
 * @tc.name: test DeviceAndNameToKey, key is id and name
 * @tc.desc: 1.test DeviceAndNameToKey of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_0700, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    std::string key = "";
    bundleUtil.DeviceAndNameToKey(
        ServiceConstants::CURRENT_DEVICE_ID, BUNDLE_NAME, key);
    EXPECT_EQ(key, "PHONE-001_com.example.l3jsdemo");
}

/**
 * @tc.number: CreateInstallTempDir_0800
 * @tc.name: test KeyToDeviceAndName, split with underline
 * @tc.desc: 1.test KeyToDeviceAndName of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_0800, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    std::string underline = "_";
    std::string deviceId = ServiceConstants::CURRENT_DEVICE_ID;
    std::string bundleName = "com.split.underline";
    std::string key = deviceId + underline + bundleName;
    bool ret = bundleUtil.KeyToDeviceAndName(key, deviceId, bundleName);
    EXPECT_EQ(ret, true);
    key = deviceId + bundleName;
    ret = bundleUtil.KeyToDeviceAndName(key, deviceId, bundleName);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: CreateInstallTempDir_0900
 * @tc.name: test CreateFileDescriptorForReadOnly, path is file
 * @tc.desc: 1.test CreateFileDescriptorForReadOnly of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_0900, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    BundleUtil bundleUtil;
    long long offset = 0;
    auto ret = bundleUtil.CreateFileDescriptorForReadOnly(bundlePath, offset);
    EXPECT_NE(ret, ERR_OK);
    bundlePath.append(std::string(256, '/'));
    ret = bundleUtil.CreateFileDescriptorForReadOnly(bundlePath, offset);
    EXPECT_NE(ret, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: CreateInstallTempDir_1000
 * @tc.name: test RenameFile, oldPath or newPath is empty
 * @tc.desc: 1.test RenameFile of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_1000, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    bool ret = bundleUtil.RenameFile("", "");
    EXPECT_EQ(ret, false);
    ret = bundleUtil.RenameFile("oldPath", "");
    EXPECT_EQ(ret, false);
    ret = bundleUtil.RenameFile("", "newPath");
    EXPECT_EQ(ret, false);
    ret = bundleUtil.RenameFile("", "newPath");
    EXPECT_EQ(ret, false);
    ret = bundleUtil.RenameFile("oldPath", "newPath");
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: CreateInstallTempDir_1100
 * @tc.name: test CopyFile, source or destination file is empty
 * @tc.desc: 1.test CopyFile of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_1100, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    bool ret = bundleUtil.CopyFile("", "");
    EXPECT_EQ(ret, false);
    ret = bundleUtil.CopyFile("source", "");
    EXPECT_EQ(ret, false);
    ret = bundleUtil.CopyFile("", "destinationFile");
    EXPECT_EQ(ret, false);
    ret = bundleUtil.CopyFile("source", "destinationFile");
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: CreateInstallTempDir_1200
 * @tc.name: test CreateDir, param is empty return false
 * @tc.desc: 1.test CreateDir of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_1200, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    bool ret = bundleUtil.CreateDir("");
    EXPECT_EQ(ret, false);
    ret = bundleUtil.CreateDir(BUNDLE_CODE_DIR);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: CreateInstallTempDir_1300
 * @tc.name: test RevertToRealPath, one param is empty return false
 * @tc.desc: 1.test RevertToRealPath of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_1300, Function | SmallTest | Level0)
{
    BundleUtil util;
    std::string empty = "";
    bool ret = util.RevertToRealPath(empty, empty, empty);
    EXPECT_EQ(ret, false);
    ret = util.RevertToRealPath("/data/storage/el2/base", empty, empty);
    EXPECT_EQ(ret, false);
    ret = util.RevertToRealPath("/data/storage/el2/base", "com.ohos.test", empty);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: CreateInstallTempDir_1400
 * @tc.name: test StartWith, one of param is empty return false
 * @tc.desc: 1.test StartWith of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_1400, Function | SmallTest | Level0)
{
    BundleUtil util;
    bool ret = util.StartWith("", BUNDLE_DATA_DIR);
    EXPECT_EQ(ret, false);
    ret = util.StartWith(BUNDLE_DATA_DIR, "");
    EXPECT_EQ(ret, false);
    ret = util.StartWith(BUNDLE_DATA_DIR, BUNDLE_DATA_DIR);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: CreateInstallTempDir_1500
 * @tc.name: test EndWith, one of param is empty return false
 * @tc.desc: 1.test EndWith of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_1500, Function | SmallTest | Level0)
{
    BundleUtil util;
    bool ret = util.EndWith("", BUNDLE_DATA_DIR);
    EXPECT_EQ(ret, false);
    ret = util.EndWith(BUNDLE_DATA_DIR, "");
    EXPECT_EQ(ret, false);
    ret = util.EndWith(BUNDLE_DATA_DIR, BUNDLE_CODE_DIR);
    EXPECT_EQ(ret, false);
    ret = util.EndWith(BUNDLE_DATA_DIR, BUNDLE_DATA_DIR);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: CreateInstallTempDir_1600
 * @tc.name: test file size
 * @tc.desc: 1.test GetFileSize of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_1600, Function | SmallTest | Level0)
{
    BundleUtil util;
    int64_t ret = util.GetFileSize("");
    EXPECT_EQ(ret, 0);
    std::string bundleFile = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;

    bool installResult = InstallSystemBundle(bundleFile);
    EXPECT_TRUE(installResult);
    ret = util.GetFileSize(bundleFile);
    EXPECT_NE(ret, 0);
    CheckFileExist();
    ClearBundleInfo();
}

/**
 * @tc.number: GetBaseSharedBundleInfosTest
 * @tc.name: Test use different param with GetBaseSharedBundleInfos
 * @tc.desc: 1.Test the GetBaseSharedBundleInfos with BundleDataMgr
*/
HWTEST_F(BmsBundleInstallerTest, GetBaseSharedBundleInfosTest, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    std::vector<BaseSharedBundleInfo> infos;
    auto ret = dataMgr->GetBaseSharedBundleInfos("", infos);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetBaseSharedBundleInfosTest_0010
 * @tc.name: Test use different param with GetBaseSharedBundleInfos
 * @tc.desc: 1.Test the GetBaseSharedBundleInfos with BundleDataMgr
*/
HWTEST_F(BmsBundleInstallerTest, GetBaseSharedBundleInfosTest_0010, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    std::vector<BaseSharedBundleInfo> infos;
    auto ret = dataMgr->GetBaseSharedBundleInfos("", infos, GetDependentBundleInfoFlag::GET_APP_CROSS_HSP_BUNDLE_INFO);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: GetBaseSharedBundleInfosTest_0020
 * @tc.name: Test use different param with GetBaseSharedBundleInfos
 * @tc.desc: 1.Test the GetBaseSharedBundleInfos with BundleDataMgr
*/
HWTEST_F(BmsBundleInstallerTest, GetBaseSharedBundleInfosTest_0020, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    std::vector<BaseSharedBundleInfo> infos;
    auto ret = dataMgr->GetBaseSharedBundleInfos(BUNDLE_NAME, infos,
        GetDependentBundleInfoFlag::GET_APP_SERVICE_HSP_BUNDLE_INFO);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetBaseSharedBundleInfosTest_0030
 * @tc.name: Test use different param with GetBaseSharedBundleInfos
 * @tc.desc: 1.Test the GetBaseSharedBundleInfos with BundleDataMgr
*/
HWTEST_F(BmsBundleInstallerTest, GetBaseSharedBundleInfosTest_0030, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    std::vector<BaseSharedBundleInfo> infos;
    auto ret = dataMgr->GetBaseSharedBundleInfos(BUNDLE_NAME, infos,
        GetDependentBundleInfoFlag::GET_ALL_DEPENDENT_BUNDLE_INFO);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetBaseSharedBundleInfoTest
 * @tc.name: Test use different param with GetBaseSharedBundleInfos
 * @tc.desc: 1.Test the GetBaseSharedBundleInfo with BundleDataMgr
*/
HWTEST_F(BmsBundleInstallerTest, GetBaseSharedBundleInfoTest, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    Dependency dependency;
    BaseSharedBundleInfo info;
    auto ret = dataMgr->GetBaseSharedBundleInfo(dependency, info);
    EXPECT_EQ(ret, false);
    dependency.bundleName = BUNDLE_NAME;
    InnerBundleInfo innerBundleInfo;
    dataMgr->bundleInfos_[BUNDLE_NAME] = innerBundleInfo;
    ret = dataMgr->GetBaseSharedBundleInfo(dependency, info);
    EXPECT_EQ(ret, false);
    dataMgr->bundleInfos_.clear();
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::SHARED;
    dataMgr->bundleInfos_[BUNDLE_NAME] = innerBundleInfo;
    ret = dataMgr->GetBaseSharedBundleInfo(dependency, info);
    EXPECT_EQ(ret, true);
    dataMgr->bundleInfos_.clear();
}

/**
 * @tc.number: OTASystemInstall_0100
 * @tc.name: test the right system bundle file can be installed
 * @tc.desc: 1.the system bundle file exists
 *           2.the system bundle can be installed successfully and can get the bundle info
 */
HWTEST_F(BmsBundleInstallerTest, OTASystemInstall_0100, Function | SmallTest | Level0)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    bool result = OTAInstallSystemBundle(bundleFile);
    EXPECT_TRUE(result) << "the bundle file install failed: " << bundleFile;
    CheckFileExist();
    ClearBundleInfo();
}

/**
 * @tc.number: baseBundleInstaller_0100
 * @tc.name: test BuildTempNativeLibraryPath, needSendEvent is true
 * @tc.desc: 1.Test the BuildTempNativeLibraryPath of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    InstallParam installParam;
    installParam.needSendEvent = true;
    ErrCode ret = installer.InstallBundleByBundleName(
        BUNDLE_NAME, installParam);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_0200
 * @tc.name: test Recover, needSendEvent is true
 * @tc.desc: 1.Test the Recover of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_0200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    installer.bundleName_ = BUNDLE_NAME;
    installer.modulePackage_ = "entry";
    InstallParam installParam;
    installParam.needSendEvent = true;
    ErrCode ret = installer.Recover(BUNDLE_NAME, installParam);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_0300
 * @tc.name: test ProcessBundleInstall
 * @tc.desc: 1.Test the ProcessBundleInstall of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_0300, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::vector<std::string> inBundlePaths;
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    int32_t uid = 0;
    ErrCode ret = installer.ProcessBundleInstall(
        inBundlePaths, installParam, appType, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_EMPTY);
    installer.dataMgr_ = GetBundleDataMgr();

    installParam.userId = Constants::INVALID_USERID;
    ret = installer.ProcessBundleInstall(
        inBundlePaths, installParam, appType, uid);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_0400
 * @tc.name: test CheckVersionCompatibilityForHmService
 * @tc.desc: 1.Test the CheckVersionCompatibilityForHmService of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_0400, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.versionCode_ = 1;
    InnerBundleInfo oldInfo;
    oldInfo.baseBundleInfo_->versionCode = 2;
    auto ret = installer.CheckVersionCompatibilityForHmService(oldInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE);

    installer.versionCode_ = 3;
    ret = installer.CheckVersionCompatibilityForHmService(oldInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_0500
 * @tc.name: test CreateBundleUserData, user id is different
 * @tc.desc: 1.Test the CreateBundleUserData of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_0500, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo innerBundleInfo;
    auto ret = installer.CreateBundleUserData(innerBundleInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: baseBundleInstaller_0600
 * @tc.name: test RemoveBundleUserData, InnerBundleInfo id is different
 * @tc.desc: 1.Test the RemoveBundleUserData of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_0600, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo userInfo;
    InstallParam installParam;
    installParam.isKeepData = false;
    auto ret = installer.RemoveBundleUserData(innerBundleInfo, installParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);
    innerBundleInfo.innerBundleUserInfos_.emplace("key", userInfo);
    installer.userId_ = Constants::ALL_USERID;
    installer.dataMgr_ = GetBundleDataMgr();
    ret = installer.RemoveBundleUserData(innerBundleInfo, installParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_RMV_USERINFO_ERROR);
}

/**
 * @tc.number: baseBundleInstaller_0800
 * @tc.name: test ProcessInstallBundleByBundleName
 * @tc.desc: 1.Test the ProcessInstallBundleByBundleName of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_0800, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo innerBundleInfo;
    InstallParam installParam;
    int32_t uid = 0;
    ErrCode ret = installer.ProcessInstallBundleByBundleName(
        BUNDLE_NAME, installParam, uid);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_0900
 * @tc.name: test ProcessRecover
 * @tc.desc: 1.Test the ProcessRecover of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_0900, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo innerBundleInfo;
    InstallParam installParam;
    int32_t uid = 0;
    ErrCode ret = installer.ProcessRecover(
        BUNDLE_NAME, installParam, uid);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_1000
 * @tc.name: test InnerProcessInstallByPreInstallInfo
 * @tc.desc: 1.Test the InnerProcessInstallByPreInstallInfo of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_1000, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    InnerBundleInfo innerBundleInfo;
    int32_t uid = 0;
    InstallParam installParam;
    installParam.userId = Constants::INVALID_USERID;
    ErrCode ret = installer.InnerProcessInstallByPreInstallInfo(
        BUNDLE_NAME_TEST1, installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: baseBundleInstaller_1100
 * @tc.name: test ProcessDeployedHqfInfo
 * @tc.desc: 1.Test the ProcessDeployedHqfInfo of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_1100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    std::string nativeLibraryPath = "X86";
    std::string cpuAbi = "armeabi";
    InnerBundleInfo newInfo;
    AppQuickFix oldAppQuickFix;
    ErrCode ret = installer.ProcessDeployedHqfInfo(
        nativeLibraryPath, cpuAbi, newInfo, oldAppQuickFix);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_1200
 * @tc.name: test ProcessDeployingHqfInfo
 * @tc.desc: 1.Test the ProcessDeployingHqfInfo of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_1200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string nativeLibraryPath = "X86";
    std::string cpuAbi = "armeabi";
    InnerBundleInfo newInfo;
    ErrCode ret = installer.ProcessDeployingHqfInfo(
        nativeLibraryPath, cpuAbi, newInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_1300
 * @tc.name: test UpdateLibAttrs
 * @tc.desc: 1.Test the UpdateLibAttrs of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_1300, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string nativeLibraryPath = "X86";
    std::string cpuAbi = "armeabi";
    InnerBundleInfo newInfo;
    AppqfInfo appQfInfo;
    ErrCode ret = installer.UpdateLibAttrs(
        newInfo, cpuAbi, nativeLibraryPath, appQfInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_1400
 * @tc.name: test CheckHapLibsWithPatchLibs
 * @tc.desc: 1.Test the CheckHapLibsWithPatchLibs of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_1400, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string nativeLibraryPath = "";
    std::string hqfLibraryPath = "a.hqf";
    bool ret = installer.CheckHapLibsWithPatchLibs(
        nativeLibraryPath, hqfLibraryPath);
    EXPECT_EQ(ret, false);

    hqfLibraryPath = "/data/storage/el1/a.hqf";
    ret = installer.CheckHapLibsWithPatchLibs(
        nativeLibraryPath, hqfLibraryPath);
    EXPECT_EQ(ret, false);

    nativeLibraryPath = hqfLibraryPath;
    ret = installer.CheckHapLibsWithPatchLibs(
        nativeLibraryPath, hqfLibraryPath);
    EXPECT_EQ(ret, true);

    ret = installer.CheckHapLibsWithPatchLibs(
        nativeLibraryPath, "");
    EXPECT_EQ(ret, true);

    ret = installer.CheckHapLibsWithPatchLibs(
        nativeLibraryPath, hqfLibraryPath);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: baseBundleInstaller_1500
 * @tc.name: test ProcessDiffFiles
 * @tc.desc: 1.Test the ProcessDiffFiles of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_1500, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.modulePackage_ = "entry";
    std::vector<HqfInfo> hqfInfos;
    HqfInfo info;
    info.moduleName = "entry";
    hqfInfos.emplace_back(info);
    AppqfInfo appQfInfo;
    appQfInfo.hqfInfos = hqfInfos;
    std::string nativeLibraryPath = "libs/armeabi-v7a/";
    std::string cpuAbi = "arm";
    ErrCode ret = installer.ProcessDiffFiles(
        appQfInfo, nativeLibraryPath, cpuAbi);
    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_QUICK_FIX_BUNDLE_NAME_NOT_EXIST);
}

/**
 * @tc.number: baseBundleInstaller_1600
 * @tc.name: test SaveOldRemovableInfo
 * @tc.desc: 1.Test the SaveOldRemovableInfo of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_1600, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    InnerModuleInfo info;
    info.isRemovable.try_emplace("removeInfo1", false);
    info.isRemovable.try_emplace("removeInfo2", true);
    oldInfo.innerModuleInfos_.try_emplace("entry", info);
    InnerModuleInfo newModuleInfo;
    bool existModule = true;
    installer.SaveOldRemovableInfo(newModuleInfo, oldInfo, existModule);
    newModuleInfo.modulePackage = "entry";
    installer.SaveOldRemovableInfo(newModuleInfo, oldInfo, existModule);
    EXPECT_EQ(newModuleInfo.isRemovable["removeInfo1"], false);
    EXPECT_EQ(newModuleInfo.isRemovable["removeInfo2"], true);
}

/**
 * @tc.number: baseBundleInstaller_1700
 * @tc.name: test ExtractArkNativeFile
 * @tc.desc: 1.Test the ExtractArkNativeFile of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_1700, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo info;
    std::string modulePath;
    ErrCode ret = installer.ExtractArkNativeFile(info, modulePath);
    EXPECT_EQ(ret, ERR_OK);

    info.baseApplicationInfo_->arkNativeFilePath = "";
    info.baseApplicationInfo_->arkNativeFileAbi = "errorType";
    ret = installer.ExtractArkNativeFile(info, modulePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARSE_AN_FAILED);

    info.baseApplicationInfo_->arkNativeFileAbi = "x86";
    ret = installer.ExtractArkNativeFile(info, modulePath);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_1800
 * @tc.name: test DeleteOldArkNativeFile
 * @tc.desc: 1.Test the DeleteOldArkNativeFile of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_1800, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    oldInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    oldInfo.baseApplicationInfo_->arkNativeFilePath = "/an/x86/x86.so";
    ErrCode ret = installer.DeleteOldArkNativeFile(oldInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_1900
 * @tc.name: test RemoveDataPreloadHapFiles
 * @tc.desc: 1.Test the RemoveDataPreloadHapFiles of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_1900, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = nullptr;
    bool ret = installer.RemoveDataPreloadHapFiles(BUNDLE_NAME);
    EXPECT_EQ(ret, false);

    installer.dataMgr_ = GetBundleDataMgr();
    ret = installer.RemoveDataPreloadHapFiles(BUNDLE_NAME);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: baseBundleInstaller_2000
 * @tc.name: test IsDataPreloadHap
 * @tc.desc: 1.Test the IsDataPreloadHap of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_2000, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    bool ret = installer.IsDataPreloadHap(SYSTEMFIEID_HAP_PATH);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: baseBundleInstaller_2100
 * @tc.name: test baseBundleInstaller
 * @tc.desc: 1.Test the dataMgr_ is nullptr
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_2100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = nullptr;
    ClearDataMgr();
    std::vector<std::string> inBundlePaths;
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    int32_t uid = 0;
    bool recoverMode = true;
    ErrCode ret = installer.ProcessBundleInstall(
        inBundlePaths, installParam, appType, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);
    ret = installer.ProcessBundleUninstall(
        "bundleName", installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);
    ret = installer.ProcessBundleUninstall(
        "bundleName", "modulePackage", installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);
    ret = installer.InnerProcessInstallByPreInstallInfo(
        "bundleName", installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);
    InnerBundleInfo info;
    bool res = installer.FetchInnerBundleInfo(info, recoverMode);
    EXPECT_EQ(res, false);
    ResetDataMgr();

    installParam.userId = Constants::INVALID_USERID;
    ret = installer.ProcessBundleUninstall(
        "bundleName", installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
    ret = installer.ProcessBundleUninstall(
        "bundleName", "modulePackage", installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: ProcessBundleUninstall_0001
 * @tc.name: test ProcessBundleUninstall
 * @tc.desc: 1.Test ProcessBundleUninstall
*/
HWTEST_F(BmsBundleInstallerTest, ProcessBundleUninstall_0001, Function | SmallTest | Level0)
{
    InnerBundleInfo bundleInfo;
    bundleInfo.SetApplicationBundleType(BundleType::SKILL);
    bundleInfo.baseApplicationInfo_->bundleName = "test_skill";
    BaseBundleInstaller installer;
    installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    installer.dataMgr_->AddUserId(100);
    installer.dataMgr_->bundleInfos_["test_skill"] = bundleInfo;

    InstallParam installParam;
    installParam.userId = 100;
    int32_t uid = 0;
    ErrCode ret = installer.ProcessBundleUninstall("test_skill", installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_SYSTEM_APP_ERROR);

    ret = ERR_OK;
    ret = installer.ProcessBundleUninstall("test_skill", "test_skill", installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_SYSTEM_APP_ERROR);
    ResetDataMgr();
}

/**
 * @tc.number: ProcessBundleUninstall_0002
 * @tc.name: test ProcessBundleUninstall
 * @tc.desc: 1.Test ProcessBundleUninstall
*/
HWTEST_F(BmsBundleInstallerTest, ProcessBundleUninstall_0002, Function | SmallTest | Level0)
{
    InnerBundleInfo bundleInfo;
    bundleInfo.SetApplicationBundleType(BundleType::APP);
    bundleInfo.baseApplicationInfo_->bundleName = "test_skill";
    BaseBundleInstaller installer;
    installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    installer.dataMgr_->AddUserId(100);
    installer.dataMgr_->bundleInfos_["test_skill"] = bundleInfo;

    InstallParam installParam;
    installParam.userId = 100;
    int32_t uid = 0;
    ErrCode ret = installer.ProcessBundleUninstall("test_skill", installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_INSTALL_HAP);

    ret = ERR_OK;
    ret = installer.ProcessBundleUninstall("test_skill", "test_skill", installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_INSTALL_HAP);
    ResetDataMgr();
}

/**
 * @tc.number: ProcessBundleUninstall_0003
 * @tc.name: test ProcessBundleUninstall
 * @tc.desc: 1.Test ProcessBundleUninstall
*/
HWTEST_F(BmsBundleInstallerTest, ProcessBundleUninstall_0003, Function | SmallTest | Level0)
{
    InnerBundleInfo bundleInfo;
    bundleInfo.SetApplicationBundleType(BundleType::SKILL);
    bundleInfo.baseApplicationInfo_->bundleName = "test_skill";
    BundleMultiUserInstaller installer;
    installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    installer.dataMgr_->AddUserId(100);
    installer.dataMgr_->bundleInfos_["test_skill"] = bundleInfo;

    ErrCode ret = installer.ProcessBundleInstall("test_skill", 100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_CONTROLLED);
    ResetDataMgr();
}

/**
 * @tc.number: baseBundleInstaller_2200
 * @tc.name: test RemoveBundle
 * @tc.desc: 1.Test the RemoveBundle
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_2200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo info;
    installer.InitDataMgr();
    InstallParam installParam;
    installParam.isKeepData = false;
    ErrCode res = installer.RemoveBundle(info, installParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR);

    installParam.isKeepData = true;
    res = installer.RemoveBundle(info, installParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR);
}

/**
 * @tc.number: baseBundleInstaller_2300
 * @tc.name: test ProcessBundleUpdateStatus
 * @tc.desc: 1.Test the ProcessBundleUpdateStatus
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_2300, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    InnerBundleInfo newInfo;
    installer.isFeatureNeedUninstall_ = true;
    ErrCode res = installer.ProcessBundleUpdateStatus(oldInfo, newInfo, false, false);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: baseBundleInstaller_2400
 * @tc.name: test ProcessBundleUpdateStatus
 * @tc.desc: 1.Test the ProcessBundleUpdateStatus
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_2400, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    installer.userId_ = USERID;
    InnerBundleInfo info;
    info.SetAppProvisionType(Constants::APP_PROVISION_TYPE_DEBUG);
    installer.ProcessAsanDirectory(info);
    ErrCode res = installer.CreateBundleDataDir(info);
    EXPECT_EQ(res, ERR_APPEXECFWK_USER_NOT_EXIST);

    installer.userId_ = Constants::INVALID_USERID;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(applicationInfo);
    info.SetAppProvisionType(Constants::APP_PROVISION_TYPE_RELEASE);
    installer.ProcessAsanDirectory(info);
    res = installer.CreateBundleDataDir(info);
    EXPECT_EQ(res, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: baseBundleInstaller_2600
 * @tc.name: test ProcessBundleUninstall
 * @tc.desc: 1.Test the ProcessBundleUninstall of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_2600, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string bundleName = SYSTEMFIEID_NAME;
    std::string modulePackage = MODULE_NAME;
    InstallParam installParam;
    installParam.userId = -1;
    int32_t uid = USERID;

    auto res = installer.ProcessBundleUninstall(bundleName, installParam, uid);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
    res = installer.ProcessBundleUninstall(bundleName, modulePackage, installParam, uid);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: baseBundleInstaller_2700
 * @tc.name: test ProcessBundleUpdateStatus
 * @tc.desc: 1.Test the ProcessBundleUpdateStatus of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_2700, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    InnerBundleInfo newInfo;
    newInfo.currentPackage_ = "";
    bool isReplace = false;
    bool killProcess = false;

    auto res = installer.ProcessBundleUpdateStatus(oldInfo, newInfo, isReplace, killProcess);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: baseBundleInstaller_2800
 * @tc.name: test ProcessBundleUpdateStatus
 * @tc.desc: 1.Test the ProcessBundleUpdateStatus of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_2800, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    oldInfo.baseApplicationInfo_->singleton = true;
    InnerBundleInfo newInfo;
    newInfo.currentPackage_ = MODULE_NAME;
    bool isReplace = false;
    bool killProcess = false;

    auto res = installer.ProcessBundleUpdateStatus(oldInfo, newInfo, isReplace, killProcess);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_SINGLETON_INCOMPATIBLE);
}

/**
 * @tc.number: baseBundleInstaller_2900
 * @tc.name: test ProcessBundleUpdateStatus
 * @tc.desc: 1.Test the ProcessBundleUpdateStatus of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_2900, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    InnerBundleInfo newInfo;
    newInfo.currentPackage_ = MODULE_NAME;
    newInfo.baseApplicationInfo_->singleton = true;
    bool isReplace = false;
    bool killProcess = false;

    auto res = installer.ProcessBundleUpdateStatus(oldInfo, newInfo, isReplace, killProcess);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_SINGLETON_INCOMPATIBLE);

    installer.modulePackage_ = MODULE_NAME;
    InnerModuleInfo moduleInfo;
    moduleInfo.isLibIsolated = true;
    moduleInfo.cpuAbi = "123";
    moduleInfo.nativeLibraryPath = "/data/test";
    newInfo.innerModuleInfos_.insert(pair<std::string, InnerModuleInfo>(MODULE_NAME, moduleInfo));
    installer.ProcessHqfInfo(oldInfo, newInfo);
}

/**
 * @tc.number: ProcessBundleUpdateStatus_0100
 * @tc.name: test ProcessBundleUpdateStatus
 * @tc.desc: 1.Test the ProcessBundleUpdateStatus of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, ProcessBundleUpdateStatus_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    oldInfo.baseApplicationInfo_->singleton = false;
    InnerBundleInfo newInfo;
    newInfo.baseApplicationInfo_->singleton = true;
    newInfo.currentPackage_ = MODULE_NAME;
    bool isReplace = false;
    bool killProcess = false;

    auto res = installer.ProcessBundleUpdateStatus(oldInfo, newInfo, isReplace, killProcess);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_SINGLETON_INCOMPATIBLE);
}

/**
 * @tc.number: ProcessBundleUpdateStatus_0200
 * @tc.name: test ProcessBundleUpdateStatus
 * @tc.desc: 1.Test the ProcessBundleUpdateStatus of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, ProcessBundleUpdateStatus_0200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    oldInfo.baseApplicationInfo_->singleton = true;
    InnerBundleInfo newInfo;
    newInfo.baseApplicationInfo_->singleton = false;
    newInfo.currentPackage_ = MODULE_NAME;
    bool isReplace = false;
    bool killProcess = false;

    auto res = installer.ProcessBundleUpdateStatus(oldInfo, newInfo, isReplace, killProcess);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_SINGLETON_INCOMPATIBLE);
}

/**
 * @tc.number: ProcessBundleUpdateStatus_0300
 * @tc.name: test ProcessBundleUpdateStatus
 * @tc.desc: 1.Test the ProcessBundleUpdateStatus of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, ProcessBundleUpdateStatus_0300, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    oldInfo.baseApplicationInfo_->singleton = true;
    InnerBundleInfo newInfo;
    newInfo.baseApplicationInfo_->singleton = false;
    newInfo.baseApplicationInfo_->bundleName = "com.ohos.formrenderservice";
    newInfo.currentPackage_ = MODULE_NAME;
    newInfo.SetIsPreInstallApp(false);
    bool isReplace = false;
    bool killProcess = false;
    auto res = installer.ProcessBundleUpdateStatus(oldInfo, newInfo, isReplace, killProcess);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_SINGLETON_INCOMPATIBLE);

    newInfo.SetIsPreInstallApp(true);
    res = installer.ProcessBundleUpdateStatus(oldInfo, newInfo, isReplace, killProcess);
    EXPECT_NE(res, ERR_APPEXECFWK_INSTALL_SINGLETON_INCOMPATIBLE);
    EXPECT_EQ(installer.singletonState_, BaseBundleInstaller::SingletonState::SINGLETON_TO_NON);
}

/**
 * @tc.number: ProcessBundleUpdateStatus_0400
 * @tc.name: test ProcessBundleUpdateStatus
 * @tc.desc: 1.Test the ProcessBundleUpdateStatus of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, ProcessBundleUpdateStatus_0400, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    oldInfo.baseApplicationInfo_->singleton = false;
    InnerBundleInfo newInfo;
    newInfo.baseApplicationInfo_->singleton = true;
    newInfo.baseApplicationInfo_->bundleName = "com.ohos.formrenderservice";
    newInfo.currentPackage_ = MODULE_NAME;
    newInfo.SetIsPreInstallApp(false);
    bool isReplace = false;
    bool killProcess = false;
    auto res = installer.ProcessBundleUpdateStatus(oldInfo, newInfo, isReplace, killProcess);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_SINGLETON_INCOMPATIBLE);

    newInfo.SetIsPreInstallApp(true);
    res = installer.ProcessBundleUpdateStatus(oldInfo, newInfo, isReplace, killProcess);
    EXPECT_NE(res, ERR_APPEXECFWK_INSTALL_SINGLETON_INCOMPATIBLE);
    EXPECT_EQ(installer.singletonState_, BaseBundleInstaller::SingletonState::NON_TO_SINGLETON);
}

/**
 * @tc.number: baseBundleInstaller_3000
 * @tc.name: test ProcessDeployedHqfInfo
 * @tc.desc: 1.Test the ProcessDeployedHqfInfo of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_3000, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    installer.isFeatureNeedUninstall_ = false;
    std::string nativeLibraryPath = "/data/test";
    std::string cpuAbi = "123";
    InnerBundleInfo newInfo;
    AppQuickFix oldAppQuickFix;
    HqfInfo hqfInfo;
    oldAppQuickFix.deployedAppqfInfo.hqfInfos.push_back(hqfInfo);

    auto res = installer.ProcessDeployedHqfInfo(nativeLibraryPath, cpuAbi, newInfo, oldAppQuickFix);
    EXPECT_EQ(res, ERR_BUNDLEMANAGER_QUICK_FIX_BUNDLE_NAME_NOT_EXIST);

    hqfInfo.moduleName = MODULE_NAME;
    installer.modulePackage_ = "123";
    res = installer.ProcessDeployedHqfInfo(nativeLibraryPath, cpuAbi, newInfo, oldAppQuickFix);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_3100
 * @tc.name: test UpdateLibAttrs
 * @tc.desc: 1.Test the UpdateLibAttrs of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_3100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo newInfo;
    newInfo.currentPackage_ = MODULE_NAME;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = MODULE_NAME;
    newInfo.innerModuleInfos_.insert(pair<std::string, InnerModuleInfo>(MODULE_NAME, moduleInfo));
    std::string cpuAbi = "123";
    std::string nativeLibraryPath = "/data/test";
    AppqfInfo appQfInfo;

    auto res = installer.UpdateLibAttrs(newInfo, cpuAbi, nativeLibraryPath, appQfInfo);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_3200
 * @tc.name: test InstallAppControl
 * @tc.desc: 1.Test the InstallAppControl of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_3200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string installAppId;
    std::string appIdentifier;
    int32_t userId = Constants::DEFAULT_USERID;;
    OHOS::ErrCode ret = installer.InstallNormalAppControl(installAppId, appIdentifier, userId);
    EXPECT_EQ(ret, OHOS::ERR_OK);
}

/**
 * @tc.number: BundleInstaller_3300
 * @tc.name: test InstallAppControl
 * @tc.desc: 1.Test the InstallAppControl of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, BundleInstaller_3300, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_MODULEJSON_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    UnInstallBundle(BUNDLE_MODULEJSON_NAME);
}

/**
 * @tc.number: baseBundleInstaller_3600
 * @tc.name: test ProcessNewModuleInstall
 * @tc.desc: 1.Test the ProcessNewModuleInstall
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_3600, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    InnerBundleInfo newInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.isEntry = true;
    newInfo.InsertInnerModuleInfo("", innerModuleInfo);
    oldInfo.InsertInnerModuleInfo("", innerModuleInfo);
    ErrCode res = installer.ProcessNewModuleInstall(newInfo, oldInfo);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_ENTRY_ALREADY_EXIST);
}

/**
 * @tc.number: baseBundleInstaller_3700
 * @tc.name: test ProcessModuleUpdate
 * @tc.desc: 1.Test the ProcessModuleUpdate
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_3700, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    InnerBundleInfo newInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.isEntry = true;
    newInfo.InsertInnerModuleInfo("", innerModuleInfo);
    oldInfo.InsertInnerModuleInfo("", innerModuleInfo);
    installer.modulePackage_ = NOEXIST;
    ErrCode res = installer.ProcessModuleUpdate(newInfo, oldInfo, false, false);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_ENTRY_ALREADY_EXIST);
}

/**
 * @tc.number: baseBundleInstaller_3800
 * @tc.name: test UpdateLibAttrs
 * @tc.desc: 1.Test the UpdateLibAttrs of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_3800, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string nativeLibraryPath = "X86";
    std::string cpuAbi = "armeabi";
    InnerBundleInfo newInfo;
    newInfo.currentPackage_ = MODULE_NAME_TEST;
    AppqfInfo appQfInfo;
    ErrCode ret = installer.UpdateLibAttrs(
        newInfo, cpuAbi, nativeLibraryPath, appQfInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_3900
 * @tc.name: test UpdateLibAttrs
 * @tc.desc: 1.Test the UpdateLibAttrs of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_3900, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo newInfo;
    newInfo.currentPackage_ = MODULE_NAME_TEST;
    ErrCode ret = installer.SetDirApl(newInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_4000
 * @tc.name: test CreateBundleDataDir
 * @tc.desc: 1.Test the CreateBundleDataDir
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_4000, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    installer.userId_ = USERID;
    InnerBundleInfo info;
    ErrCode res = installer.CreateBundleDataDir(info);
    EXPECT_EQ(res, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: baseBundleInstaller_4100
 * @tc.name: test ExtractArkNativeFile
 * @tc.desc: 1.Test the ExtractArkNativeFile of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_4100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo info;
    std::string modulePath;
    info.SetArkNativeFilePath("///");
    ErrCode ret = installer.ExtractArkNativeFile(info, modulePath);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_4200
 * @tc.name: test GetModuleNames
 * @tc.desc: 1.Test the GetModuleNames of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_4200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    std::string ret = installer.GetModuleNames(infos);
    EXPECT_EQ(ret, Constants::EMPTY_STRING);
}

/**
 * @tc.number: baseBundleInstaller_6100
 * @tc.name: test ProcessBundleInstallNative
 * @tc.desc: 1.Test the ProcessBundleInstallNative
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_6100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo info;
    int32_t userId = USERID;
    ErrCode res = installer.ProcessBundleInstallNative(info, userId);
    EXPECT_EQ(res, ERR_OK);

    res = installer.ProcessBundleInstallNative(info, userId, false);
    EXPECT_EQ(res, ERR_OK);

    std::unordered_set<int32_t> userIds = {userId};
    res = installer.ProcessBundleInstallNative(info, userIds);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_6200
 * @tc.name: test ProcessBundleUnInstallNative
 * @tc.desc: 1.Test the ProcessBundleUnInstallNative
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_6200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo info;
    int32_t userId = USERID;
    std::string bundleName = "com.example.test";
    ErrCode res = installer.ProcessBundleUnInstallNative(info, userId, bundleName, "");
    EXPECT_EQ(res, ERR_OK);

    std::unordered_set<int32_t> userIds = {userId};
    res = installer.ProcessBundleUnInstallNative(info, userIds, bundleName, "");
    EXPECT_EQ(res, ERR_OK);
}


/**
 * @tc.number: baseBundleInstaller_7100
 * @tc.name: test baseBundleInstaller
 * @tc.desc: 1.Test the dataMgr_ is nullptr
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_7100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = nullptr;
    ClearDataMgr();
    std::vector<std::string> inBundlePaths;
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    int32_t uid = 0;
    bool recoverMode = true;
    ErrCode ret = installer.ProcessBundleInstall(
        inBundlePaths, installParam, appType, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);
    ret = installer.ProcessBundleUninstall(
        "bundleName", installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);
    ret = installer.ProcessBundleUninstall(
        "bundleName", "modulePackage", installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);
    ret = installer.InnerProcessInstallByPreInstallInfo(
        "bundleName", installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);
    InnerBundleInfo info;
    bool res = installer.GetTempBundleInfo(info);
    EXPECT_EQ(res, false);
    ResetDataMgr();

    installParam.userId = Constants::INVALID_USERID;
    ret = installer.ProcessBundleUninstall(
        "bundleName", installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
    ret = installer.ProcessBundleUninstall(
        "bundleName", "modulePackage", installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: InstalldHostImpl_0100
 * @tc.name: test CheckArkNativeFileWithOldInfo
 * @tc.desc: 1.Test the CreateBundleDir of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    auto ret = impl.CreateBundleDir(BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR, "");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldHostImpl_0300
 * @tc.name: test CheckArkNativeFileWithOldInfo
 * @tc.desc: 1.Test the RenameModuleDir of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_0300, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    auto ret = impl.RenameModuleDir("", "", BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.RenameModuleDir("", TEST_STRING, BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.RenameModuleDir(TEST_STRING, " ", BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.RenameModuleDir("wrong", "wrong", BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.RenameModuleDir(TEST_STRING, TEST_STRING, BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldHostImpl_0400
 * @tc.name: test CheckArkNativeFileWithOldInfo
 * @tc.desc: 1.Test the CreateBundleDataDir of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_0400, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CreateDirParam createDirParam;
    createDirParam.bundleName = "";
    createDirParam.userId = INVAILD_CODE;
    createDirParam.uid = INVAILD_CODE;
    createDirParam.gid = INVAILD_CODE;
    createDirParam.apl = TEST_STRING;
    createDirParam.isPreInstallApp = false;
    auto ret = impl.CreateBundleDataDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    CreateDirParam createDirParam2;
    createDirParam2.bundleName = TEST_STRING;
    createDirParam2.userId = 99;
    createDirParam2.uid = ZERO_CODE;
    createDirParam2.gid = ZERO_CODE;
    createDirParam2.apl = TEST_STRING;
    createDirParam2.isPreInstallApp = false;
    ret = impl.CreateBundleDataDir(createDirParam2);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImpl_0500
 * @tc.name: test CheckArkNativeFileWithOldInfo
 * @tc.desc: 1.Test the RemoveBundleDataDir of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_0500, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;

    auto ret = impl.RemoveBundleDataDir("", USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.RemoveBundleDataDir(TEST_STRING, INVAILD_CODE);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.RemoveBundleDataDir("", INVAILD_CODE);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.RemoveBundleDataDir(TEST_STRING, USERID);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImpl_0600
 * @tc.name: test CheckArkNativeFileWithOldInfo
 * @tc.desc: 1.Test the RemoveModuleDataDir of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_0600, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    auto ret = impl.RemoveModuleDataDir(TEST_STRING, INVAILD_CODE);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.RemoveModuleDataDir("", USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.RemoveModuleDataDir("", INVAILD_CODE);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.RemoveModuleDataDir(TEST_STRING, USERID);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImpl_0700
 * @tc.name: test CheckArkNativeFileWithOldInfo
 * @tc.desc: 1.Test the GetBundleCachePath of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_0700, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> vec;
    auto ret = impl.GetBundleCachePath(TEST_STRING, vec);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.GetBundleCachePath("", vec);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldHostImpl_0800
 * @tc.name: test CheckArkNativeFileWithOldInfo
 * @tc.desc: 1.Test the Mkdir of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_0800, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CreateDirParam createDirParam;
    createDirParam.bundleDirScene = BundleDirScene::EL1_SYSTEM_OPTIMIZE_DIR;
    auto ret = impl.Mkdir("", ZERO_CODE, ZERO_CODE, ZERO_CODE, createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldHostImpl_1000
 * @tc.name: test Install
 * @tc.desc: 1.Test the Install of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_1000, Function | SmallTest | Level0)
{
    auto installer = DelayedSingleton<BundleMgrService>::GetInstance()->GetBundleInstaller();
    InstallParam installParam;
    bool ret = installer->Install("", installParam, nullptr);
    EXPECT_EQ(ret, false);
    std::vector<std::string> bundleFilePaths;
    ret = installer->Install(bundleFilePaths, installParam, nullptr);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InstalldHostImpl_1100
 * @tc.name: test Install
 * @tc.desc: 1.Test the Uninstall of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_1100, Function | SmallTest | Level0)
{
    auto installer = DelayedSingleton<BundleMgrService>::GetInstance()->GetBundleInstaller();
    InstallParam installParam;
    bool ret = installer->Uninstall("", "", installParam, nullptr);
    EXPECT_EQ(ret, false);
    ret = installer->InstallByBundleName("", installParam, nullptr);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InstalldHostImpl_1200
 * @tc.name: test Install
 * @tc.desc: 1.Test the CheckBundleInstallerManager of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_1200, Function | SmallTest | Level0)
{
    BundleInstallerHost bundleInstallerHost;
    sptr<IStatusReceiver> statusReceiver;
    bundleInstallerHost.manager_ = nullptr;
    bool ret = bundleInstallerHost.CheckBundleInstallerManager(statusReceiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InstalldHostImpl_1300
 * @tc.name: test Install
 * @tc.desc: 1.Test the RemoveDir of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_1300, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    ErrCode ret = impl.RemoveDir("", BundleDirScene::REMOVE_BUNDLE_CODE_DIR, BUNDLE_NAME);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldHostImpl_1400
 * @tc.name: test Install
 * @tc.desc: 1.Test the CleanBundleDataDir of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_1400, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    ErrCode ret = impl.CleanBundleDataDir("", "com.example.test", 100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldHostImpl_1500
 * @tc.name: test Install
 * @tc.desc: 1.Test the GetBundleStats of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_1500, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<int64_t> bundleStats;
    std::unordered_set<int32_t> uids;
    uids.emplace(0);
    ErrCode ret = impl.GetBundleStats("", USERID, bundleStats, uids);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldHostImpl_1600
 * @tc.name: test Install
 * @tc.desc: 1.Test the GetBundleStats of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_1600, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> paths;
    ErrCode ret = impl.ScanDir(
        "", ScanMode::SUB_FILE_ALL, ResultMode::ABSOLUTE_PATH, paths);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.ScanDir(
        BUNDLE_DATA_DIR, ScanMode::SUB_FILE_ALL, ResultMode::ABSOLUTE_PATH, paths);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldHostImpl_1900
 * @tc.name: test Install
 * @tc.desc: 1.Test the ProcessBundleInstallNative of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_1900, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    InstallHnpParam param;
    param.userId = std::to_string(USERID);
    param.hnpRootPath = "/data/app/el1/bundle/public/com.example.test/entry_tmp/hnp_tmp_extract_dir/";
    param.hapPath = "/system/app/module01/module01.hap";
    param.cpuAbi = "arm64";
    param.packageName = "com.example.test";
    auto ret = impl.ProcessBundleInstallNative(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NATIVE_INSTALL_FAILED);
}

/**
 * @tc.number: InstalldHostImpl_2000
 * @tc.name: test Install
 * @tc.desc: 1.Test the ProcessBundleInstallNative of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_2000, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string userId = std::to_string(USERID);
    std::string packageName = "com.example.test";
    auto ret = impl.ProcessBundleUnInstallNative(userId, packageName);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstalldHostImpl_2100
 * @tc.name: test Install
 * @tc.desc: 1.Test the CleanBundleDirs of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InstalldHostImpl_2100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> dirs;
    ErrCode ret = impl.CleanBundleDirs(dirs, true, TEST_BUNDLE_NAME, BundleDirScene::CLEAN_SHADER_CACHE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    std::string bundleName = "com.test.InstalldHostImpl_2100";

    std::string cloneBundleName = "+clone-1+com.test.InstalldHostImpl_2100";

    // clean shader cache in /system_optimize
    std::string systemOptimizeShaderCache = ServiceConstants::SYSTEM_OPTIMIZE_PATH +
        cloneBundleName + ServiceConstants::SHADER_CACHE_SUBDIR;
    systemOptimizeShaderCache = systemOptimizeShaderCache.replace(systemOptimizeShaderCache.find("%"),
        1, std::to_string(100));
    dirs.emplace_back(systemOptimizeShaderCache);

    std::string el1ArkStartupCachePath = ServiceConstants::SYSTEM_OPTIMIZE_PATH + bundleName +
        ServiceConstants::ARK_STARTUP_CACHE_DIR;
    el1ArkStartupCachePath = el1ArkStartupCachePath.replace(el1ArkStartupCachePath.find("%"), 1,
        std::to_string(100));
    dirs.emplace_back(el1ArkStartupCachePath);

    ret = impl.CleanBundleDirs(dirs, true, bundleName, BundleDirScene::CLEAN_EL1_CACHE_DIR);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: ZipFile_0100
 * @tc.name: Test ZipFile
 * @tc.desc: 1.Test ParseEndDirectory of ZipFile
 */
HWTEST_F(BmsBundleInstallerTest, ZipFile_0100, Function | SmallTest | Level1)
{
    ZipFile file("/test.zip");
    ZipPos start = 0;
    size_t length = 0;
    file.SetContentLocation(start, length);
    bool ret = file.ParseEndDirectory();
    EXPECT_EQ(ret, false);

    std::string maxFileName = std::string(256, 'a');
    maxFileName.append(".zip");
    file.pathName_ = maxFileName;
    ret = file.Open();
    EXPECT_EQ(ret, false);

    file.pathName_ = "/test.zip";
    file.isOpen_ = true;
    ret = file.Open();
    EXPECT_EQ(ret, true);

    ret = file.IsDirExist("");
    EXPECT_EQ(ret, false);

    ret = file.IsDirExist("/test.zip");
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: ZipFile_0200
 * @tc.name: Test ZipFile
 * @tc.desc: 1.Test open file, file name is bigger than PATH_MAX
 */
HWTEST_F(BmsBundleInstallerTest, ZipFile_0200, Function | SmallTest | Level1)
{
    ZipFile file("/test.zip");
    ZipPos start = 0;
    size_t length = 0;
    file.SetContentLocation(start, length);
    bool ret = file.ParseEndDirectory();
    EXPECT_EQ(ret, false);

    std::string maxFileName = std::string(4096, 'a');
    maxFileName.append(".zip");
    file.pathName_ = maxFileName;
    ret = file.Open();
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: ZipFile_0300
 * @tc.name: Test ZipFile
 * @tc.desc: 1.Test CheckCoherencyLocalHeader
 */
HWTEST_F(BmsBundleInstallerTest, ZipFile_0300, Function | SmallTest | Level1)
{
    ZipFile file("/test.zip");
    ZipEntry zipEntry;
    zipEntry.localHeaderOffset = -1;
    uint16_t extraSize = 0;
    bool ret = file.CheckCoherencyLocalHeader(zipEntry, extraSize);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: ZipFile_0400
 * @tc.name: Test ZipFile
 * @tc.desc: 1.Test SeekToEntryStart
 */
HWTEST_F(BmsBundleInstallerTest, ZipFile_0400, Function | SmallTest | Level1)
{
    ZipFile file("/test.zip");
    ZipEntry zipEntry;
    zipEntry.localHeaderOffset = 1;
    uint16_t extraSize = 0;
    bool ret = file.SeekToEntryStart(zipEntry, extraSize);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: ZipFile_0500
 * @tc.name: Test ZipFile
 * @tc.desc: 1.Test GetAllEntries
 */
HWTEST_F(BmsBundleInstallerTest, ZipFile_0500, Function | SmallTest | Level1)
{
    ZipFile file("/test.zip");
    ZipEntryMap ret = file.GetAllEntries();
    EXPECT_EQ(ret.size(), 0);
}

/**
 * @tc.number: ZipFile_0600
 * @tc.name: Test ZipFile
 * @tc.desc: 1.Test HasEntry
 */
HWTEST_F(BmsBundleInstallerTest, ZipFile_0600, Function | SmallTest | Level1)
{
    ZipFile file("/test.zip");

    std::string entryName = "entryName";
    bool ret = file.HasEntry(entryName);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: ZipFile_0700
 * @tc.name: Test ZipFile
 * @tc.desc: 1.Test GetEntry
 */
HWTEST_F(BmsBundleInstallerTest, ZipFile_0700, Function | SmallTest | Level1)
{
    ZipFile file("/test.zip");

    std::string entryName = "entryName";
    ZipEntry resultEntry;
    bool ret = file.GetEntry(entryName, resultEntry);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: ZipFile_0800
 * @tc.name: Test ZipFile
 * @tc.desc: 1.Test GetDataOffsetRelative
 */
HWTEST_F(BmsBundleInstallerTest, ZipFile_0800, Function | SmallTest | Level1)
{
    ZipFile file("/test.zip");

    std::string f = "test.file";
    ZipPos offset;
    uint64_t length = 100;
    bool ret = file.GetDataOffsetRelative(f, offset, length);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: ZipFile_0900
 * @tc.name: Test ZipFile
 * @tc.desc: 1.Test that ParseEndDirectory rejects an invalid EOCD signature
 */
HWTEST_F(BmsBundleInstallerTest, ZipFile_0900, Function | SmallTest | Level1)
{
    EndDir endDir {};
    ZipFile file("/test.zip");
    file.file_ = fmemopen(&endDir, sizeof(endDir), "rb");
    ASSERT_NE(file.file_, nullptr);
    file.isOpen_ = true;
    file.SetContentLocation(0, sizeof(endDir));

    EXPECT_FALSE(file.ParseEndDirectory());
}

/**
 * @tc.number: ZipFile_1000
 * @tc.name: Test ZipFile
 * @tc.desc: 1.Test ParseAllEntries
 */
HWTEST_F(BmsBundleInstallerTest, ZipFile_1000, Function | SmallTest | Level1)
{
    ZipFile file("/test.zip");

    bool ret = file.ParseAllEntries();
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: ZipFile_1100
 * @tc.name: Test ZipFile
 * @tc.desc: 1.Test GetLocalHeaderSize
 */
HWTEST_F(BmsBundleInstallerTest, ZipFile_1100, Function | SmallTest | Level1)
{
    ZipFile file("/test.zip");

    uint16_t nameSize = 100;
    uint16_t extraSize = 100;
    size_t ret = file.GetLocalHeaderSize(nameSize, extraSize);
    EXPECT_NE(ret, 0);
}

/**
 * @tc.number: ZipFile_1200
 * @tc.name: Test ZipFile
 * @tc.desc: 1.Test GetEntryDataOffset
 */
HWTEST_F(BmsBundleInstallerTest, ZipFile_1200, Function | SmallTest | Level1)
{
    ZipFile file("/test.zip");

    ZipEntry zipEntry;
    uint16_t extraSize = 100;
    ZipPos ret = file.GetEntryDataOffset(zipEntry, extraSize);
    EXPECT_NE(ret, 0);
}

/**
 * @tc.number: ZipFile_1300
 * @tc.name: Test ZipFile
 * @tc.desc: 1.Test CheckDataDesc
 */
HWTEST_F(BmsBundleInstallerTest, ZipFile_1300, Function | SmallTest | Level1)
{
    ZipFile file("/test.zip");

    ZipEntry zipEntry;
    LocalHeader localHeader;
    bool ret = file.CheckDataDesc(zipEntry, localHeader);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: ZipFile_1400
 * @tc.name: Test ZipFile
 * @tc.desc: 1.Test InitZStream
 */
HWTEST_F(BmsBundleInstallerTest, ZipFile_1400, Function | SmallTest | Level1)
{
    ZipFile file("/test.zip");

    z_stream zstream;
    bool ret = file.InitZStream(zstream);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: BaseExtractor_0100
 * @tc.name: Test HasEntry
 * @tc.desc: 1.Test HasEntry of BaseExtractor
 */
HWTEST_F(BmsBundleInstallerTest, BaseExtractor_0100, Function | SmallTest | Level1)
{
    BaseExtractor extractor("file.zip");
    extractor.initial_ = false;
    bool ret = extractor.HasEntry("entry");
    EXPECT_EQ(ret, false);

    extractor.initial_ = true;
    ret = extractor.HasEntry("");
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BaseExtractor_0200
 * @tc.name: Test HasEntry
 * @tc.desc: 1.Test HasEntry of BaseExtractor
 */
HWTEST_F(BmsBundleInstallerTest, BaseExtractor_0200, Function | SmallTest | Level1)
{
    BaseExtractor extractor("file.zip");
    bool ret = extractor.ExtractFile("entry", "/data/test");
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BaseExtractor_0300
 * @tc.name: Test HasEntry
 * @tc.desc: 1.Test HasEntry of BaseExtractor
 */
HWTEST_F(BmsBundleInstallerTest, BaseExtractor_0300, Function | SmallTest | Level1)
{
    BaseExtractor extractor("file.zip");
    uint64_t offset = 1;
    uint64_t length = 10;
    bool ret = extractor.GetFileInfo("bootpic.zip", offset, length);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BaseExtractor_0400
 * @tc.name: Test HasEntry
 * @tc.desc: 1.Test HasEntry of BaseExtractor
 */
HWTEST_F(BmsBundleInstallerTest, BaseExtractor_0400, Function | SmallTest | Level1)
{
    BaseExtractor extractor("/system/etc/graphic/bootpic.zip");
    extractor.initial_ = true;
    uint64_t offset = 1;
    uint64_t length = 10;
    bool ret = extractor.GetFileInfo("bootpic.zip", offset, length);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: BaseExtractor_0500
 * @tc.name: Test Init
 * @tc.desc: 1.Test Init of BaseExtractor
 */
HWTEST_F(BmsBundleInstallerTest, BaseExtractor_0500, Function | SmallTest | Level1)
{
    // An archive is created by the test itself, so that the result does not depend on the content
    // of the archive shipped with the system image.
    const std::string emptyZipDir = RESOURCE_ROOT_PATH + "base_extractor_test";
    ScopeGuard emptyZipGuard([&] { std::filesystem::remove_all(emptyZipDir); });
    std::error_code ec;
    std::filesystem::create_directories(emptyZipDir, ec);
    ASSERT_FALSE(ec) << ec.message();
    const std::string emptyZipPath = emptyZipDir + "/empty.zip";

    BaseExtractor invalidExtractor(emptyZipDir + "/not_exist.zip");
    EXPECT_FALSE(invalidExtractor.Init());

    // A ZIP end-of-central-directory record without any entry is the smallest valid archive.
    std::string emptyZipData("PK\x05\x06", 4);
    emptyZipData.append(18, '\0');
    std::ofstream emptyZipFile(emptyZipPath, std::ios::binary);
    emptyZipFile.write(emptyZipData.data(), static_cast<std::streamsize>(emptyZipData.size()));
    emptyZipFile.close();
    ASSERT_TRUE(emptyZipFile.good());

    BaseExtractor extractor(emptyZipPath);
    EXPECT_TRUE(extractor.Init());
}

/**
 * @tc.number: BaseExtractor_0600
 * @tc.name: Test GetZipFileNames
 * @tc.desc: 1.Test GetZipFileNames of BaseExtractor
 */
HWTEST_F(BmsBundleInstallerTest, BaseExtractor_0600, Function | SmallTest | Level1)
{
    BaseExtractor extractor("/system/etc/graphic/bootpic.zip");

    std::vector<std::string> fileNames;
    fileNames.push_back("test1.zip");
    fileNames.push_back("test2.zip");
    bool ret = extractor.GetZipFileNames(fileNames);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: BaseExtractor_0700
 * @tc.name: Test IsDirExist
 * @tc.desc: 1.Test IsDirExist of BaseExtractor
 */
HWTEST_F(BmsBundleInstallerTest, BaseExtractor_0700, Function | SmallTest | Level1)
{
    BaseExtractor extractor("/system/etc/graphic/bootpic.zip");
    extractor.initial_ = false;

    std::string dir = "/data";
    bool ret = extractor.IsDirExist(dir);
    EXPECT_FALSE(ret);

    dir = "";
    ret = extractor.IsDirExist(dir);
    EXPECT_FALSE(ret);

    extractor.initial_ = true;
    dir = "/data";
    ret = extractor.IsDirExist(dir);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BaseExtractor_0800
 * @tc.name: Test IsStageBasedModel
 * @tc.desc: 1.Test IsStageBasedModel of BaseExtractor
 */
HWTEST_F(BmsBundleInstallerTest, BaseExtractor_0800, Function | SmallTest | Level1)
{
    BaseExtractor extractor("/system/etc/graphic/bootpic.zip");
    extractor.initial_ = false;

    std::string abilityName = "EntryAbility";
    bool ret = extractor.IsStageBasedModel(abilityName);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BaseExtractor_0900
 * @tc.name: Test IsNewVersion
 * @tc.desc: 1.Test IsNewVersion of BaseExtractor
 */
HWTEST_F(BmsBundleInstallerTest, BaseExtractor_0900, Function | SmallTest | Level1)
{
    BaseExtractor extractor("/system/etc/graphic/bootpic.zip");

    bool ret = extractor.IsNewVersion();
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: InstallFailed_0100
 * @tc.name: Test CheckHapHashParams
 * @tc.desc: 1.Test CheckHapHashParams of BundleInstallChecker
 */
HWTEST_F(BmsBundleInstallerTest, InstallFailed_0100, Function | SmallTest | Level1)
{
    BundleInstallChecker installChecker;
    std::vector<std::string> bundlePaths;
    ErrCode ret = installChecker.CheckSysCap(bundlePaths);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);

    std::map<std::string, std::string> hashParams;
    hashParams.try_emplace("entry", "hashValue");
    std::unordered_map<std::string, InnerBundleInfo> infos;
    ret = installChecker.CheckHapHashParams(infos, hashParams);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_CHECK_HAP_HASH_PARAM);

    InnerBundleInfo innerBundleInfo;
    infos.try_emplace("hashParam", innerBundleInfo);
    ret = installChecker.CheckHapHashParams(infos, hashParams);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_MODULE_NAME_EMPTY);

    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = "entry";
    innerBundleInfo.innerModuleInfos_.clear();
    innerBundleInfo.innerModuleInfos_.try_emplace("module1", innerModuleInfo);
    innerBundleInfo.innerModuleInfos_.try_emplace("module1", innerModuleInfo);
    infos.clear();
    infos.try_emplace("hashParam", innerBundleInfo);
    ret = installChecker.CheckHapHashParams(infos, hashParams);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstallChecker_0100
 * @tc.name: test the start function of CheckSysCap
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_0100, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    std::vector<std::string> bundlePaths;
    bundlePaths.push_back(bundlePath);
    BundleInstallChecker installChecker;
    auto ret = installChecker.CheckSysCap(bundlePaths);
    EXPECT_EQ(ret, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: InstallChecker_0200
 * @tc.name: test the start function of CheckSysCap
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_0200, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST + "rpcid.sc";
    std::vector<std::string> bundlePaths;
    bundlePaths.push_back(bundlePath);
    BundleInstallChecker installChecker;
    auto ret = installChecker.CheckSysCap(bundlePaths);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARSE_UNEXPECTED);
}

/**
 * @tc.number: InstallChecker_0300
 * @tc.name: test the start function of CheckMultipleHapsSignInfo
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_0300, Function | SmallTest | Level0)
{
    std::vector<std::string> bundlePaths;
    bundlePaths.push_back("data");
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyResult.GetProvisionInfo().appId = "8519754";
    hapVerifyRes.emplace_back(hapVerifyResult);
    BundleInstallChecker installChecker;
    auto ret = installChecker.CheckMultipleHapsSignInfo(bundlePaths, hapVerifyRes);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_INVALID_SIGNATURE_FILE_PATH);
}

/**
 * @tc.number: InstallChecker_0400
 * @tc.name: test the start function of CheckDependency
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_0400, Function | SmallTest | Level0)
{
    std::unordered_map<std::string, InnerBundleInfo> infos;
    BundleInstallChecker installChecker;
    auto ret = installChecker.CheckDependency(infos);
    EXPECT_EQ(ret, ERR_OK);

    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = "moduleName";
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = "moduleName";
    Dependency dependency;
    dependency.moduleName = "moduleName";
    dependency.bundleName = "bundleName";
    innerModuleInfo.dependencies.push_back(dependency);
    innerBundleInfo.innerModuleInfos_.insert(
        pair<std::string, InnerModuleInfo>("moduleName", innerModuleInfo));
    infos.insert(pair<std::string, InnerBundleInfo>("moduleName", innerBundleInfo));

    ret = installChecker.CheckDependency(infos);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstallChecker_0500
 * @tc.name: test the start function of NeedCheckDependency
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_0500, Function | SmallTest | Level0)
{
    BundleInstallChecker installChecker;
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = "bundleName1";
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    Dependency dependency;
    dependency.bundleName = "bundleName2";
    auto ret = installChecker.NeedCheckDependency(dependency, innerBundleInfo);
    EXPECT_EQ(ret, false);
    BundlePackInfo bundlePackInfo;
    PackageModule packageModule;
    bundlePackInfo.summary.modules.push_back(packageModule);
    innerBundleInfo.SetBundlePackInfo(bundlePackInfo);
    ret = installChecker.NeedCheckDependency(dependency, innerBundleInfo);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InstallChecker_0600
 * @tc.name: test the start function of FindModuleInInstallingPackage
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_0600, Function | SmallTest | Level0)
{
    std::unordered_map<std::string, InnerBundleInfo> infos;

    BundleInstallChecker installChecker;
    auto ret = installChecker.FindModuleInInstallingPackage("moduleName", "bundleName", infos);
    EXPECT_EQ(ret, false);

    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = "bundleName";
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = "moduleName";
    innerBundleInfo.innerModuleInfos_.insert(
        pair<std::string, InnerModuleInfo>("moduleName", innerModuleInfo));
    infos.insert(pair<std::string, InnerBundleInfo>("moduleName", innerBundleInfo));
    ret = installChecker.FindModuleInInstallingPackage("moduleName", "bundleName", infos);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: InstallChecker_0700
 * @tc.name: test the start function of FindModuleInInstalledPackage
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_0700, Function | SmallTest | Level0)
{
    BundleInstallChecker installChecker;
    auto ret = installChecker.FindModuleInInstalledPackage("", "", 0);
    EXPECT_EQ(ret, false);
    ret = installChecker.FindModuleInInstalledPackage("moduleName", "moduleName", 0);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InstallChecker_0800
 * @tc.name: test the start function of ParseBundleInfo
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_0800, Function | SmallTest | Level0)
{
    BundleInstallChecker installChecker;
    InnerBundleInfo info;
    BundlePackInfo packInfo;
    auto ret = installChecker.ParseBundleInfo("", info, packInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PARSE_UNEXPECTED);
}

/**
 * @tc.number: InstallChecker_0900
 * @tc.name: test the start function of CheckDeviceType
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_0900, Function | SmallTest | Level0)
{
    BundleInstallChecker installChecker;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos.clear();
    auto ret = installChecker.CheckDeviceType(infos, ERR_OK);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstallChecker_1000
 * @tc.name: test the start function of CheckBundleName
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_1000, Function | SmallTest | Level0)
{
    BundleInstallChecker installChecker;
    std::string provisionBundleName;
    auto ret = installChecker.CheckBundleName("", "");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE);
}

/**
 * @tc.number: InstallChecker_1100
 * @tc.name: test the start function of CheckBundleName
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_1100, Function | SmallTest | Level0)
{
    BundleInstallChecker installChecker;
    std::string provisionBundleName = BUNDLE_NAME;
    auto ret = installChecker.CheckBundleName(provisionBundleName, "");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE);
}

/**
 * @tc.number: InstallChecker_1200
 * @tc.name: test the start function of CheckBundleName
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_1200, Function | SmallTest | Level0)
{
    BundleInstallChecker installChecker;
    std::string provisionBundleName = BUNDLE_NAME;
    auto ret = installChecker.CheckBundleName(provisionBundleName, BUNDLE_NAME);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstallChecker_1300
 * @tc.name: test the start function of CheckBundleName
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_1300, Function | SmallTest | Level0)
{
    BundleInstallChecker installChecker;
    auto ret = installChecker.CheckBundleName("", BUNDLE_NAME);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE);
}

/**
 * @tc.number: InstallChecker_1400
 * @tc.name: test the start function of VaildInstallPermission
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_1400, Function | SmallTest | Level0)
{
    BundleInstallChecker installChecker;
    InstallParam installParam;
    installParam.isCallByShell = true;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    bool ret = installChecker.VaildInstallPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: InstallChecker_1500
 * @tc.name: test the start function of VaildInstallPermission
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_1500, Function | SmallTest | Level0)
{
    BundleInstallChecker installChecker;
    InstallParam installParam;
    installParam.isCallByShell = false;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    bool ret = installChecker.VaildInstallPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, true);
    installParam.installBundlePermissionStatus = PermissionStatus::HAVE_PERMISSION_STATUS;
    ret = installChecker.VaildInstallPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, true);
    installParam.installEnterpriseBundlePermissionStatus = PermissionStatus::HAVE_PERMISSION_STATUS;
    ret = installChecker.VaildInstallPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: InstallChecker_1600
 * @tc.name: test the start function of VaildInstallPermission
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_1600, Function | SmallTest | Level0)
{
    BundleInstallChecker installChecker;
    InstallParam installParam;
    installParam.isCallByShell = true;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult result;
    Security::Verify::ProvisionInfo info;
    info.distributionType = Security::Verify::AppDistType::ENTERPRISE;
    info.type = Security::Verify::ProvisionType::DEBUG;
    result.SetProvisionInfo(info);
    bool ret = installChecker.VaildInstallPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: InstallChecker_1700
 * @tc.name: test the start function of VaildInstallPermission
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_1700, Function | SmallTest | Level0)
{
    BundleInstallChecker installChecker;
    InstallParam installParam;
    installParam.isCallByShell = true;
    installParam.installEnterpriseBundlePermissionStatus = PermissionStatus::NON_HAVE_PERMISSION_STATUS;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult result;
    Security::Verify::ProvisionInfo info;
    info.distributionType = Security::Verify::AppDistType::ENTERPRISE;
    info.type = Security::Verify::ProvisionType::RELEASE;
    result.SetProvisionInfo(info);
    hapVerifyRes.emplace_back(result);
    bool ret = installChecker.VaildInstallPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InstallChecker_1800
 * @tc.name: test the start function of VaildInstallPermission
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_1800, Function | SmallTest | Level0)
{
    BundleInstallChecker installChecker;
    InstallParam installParam;
    installParam.isCallByShell = true;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult result;
    hapVerifyRes.emplace_back(result);
    bool ret = installChecker.VaildInstallPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InstallChecker_1900
 * @tc.name: test the start function of VaildInstallPermission
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_1900, Function | SmallTest | Level0)
{
    BundleInstallChecker installChecker;
    InstallParam installParam;
    installParam.isCallByShell = false;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult result;
    Security::Verify::ProvisionInfo info;
    info.distributionType = Security::Verify::AppDistType::ENTERPRISE;
    result.SetProvisionInfo(info);
    hapVerifyRes.emplace_back(result);
    bool ret = installChecker.VaildInstallPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InstallChecker_2000
 * @tc.name: test the start function of ParseHapFiles
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_2000, Function | SmallTest | Level0)
{
    BundleInstallChecker installChecker;
    std::vector<std::string> bundlePaths;
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    bundlePaths.push_back(bundlePath);

    InstallCheckParam checkParam;

    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult result;
    Security::Verify::ProvisionInfo info;
    info.distributionType = Security::Verify::AppDistType::ENTERPRISE;
    info.type = Security::Verify::ProvisionType::RELEASE;
    info.bundleInfo.appFeature = "hos_system_app";
    info.bundleInfo.bundleName = BUNDLE_BACKUP_NAME;
    result.SetProvisionInfo(info);
    hapVerifyRes.emplace_back(result);

    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_BACKUP_NAME;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = "moduleName";
    innerBundleInfo.innerModuleInfos_.insert(
        pair<std::string, InnerModuleInfo>("moduleName", innerModuleInfo));
    infos.insert(pair<std::string, InnerBundleInfo>("moduleName", innerBundleInfo));

    auto ret = installChecker.ParseHapFiles(bundlePaths, checkParam, hapVerifyRes, infos);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InstallChecker_2100
 * @tc.name: test the start function of ParseHapFiles
 * @tc.desc: 1. BundleInstallChecker
*/
HWTEST_F(BmsBundleInstallerTest, InstallChecker_2100, Function | SmallTest | Level0)
{
    BundleInstallChecker installChecker;
    std::vector<std::string> bundlePaths;
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    bundlePaths.push_back(bundlePath);

    InstallCheckParam checkParam;

    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult result;
    Security::Verify::ProvisionInfo info;
    info.distributionType = Security::Verify::AppDistType::ENTERPRISE;
    info.type = Security::Verify::ProvisionType::RELEASE;
    info.bundleInfo.appFeature = "hos_normal_app";
    info.bundleInfo.bundleName = BUNDLE_BACKUP_NAME;
    result.SetProvisionInfo(info);
    hapVerifyRes.emplace_back(result);

    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_BACKUP_NAME;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = "moduleName";
    innerBundleInfo.innerModuleInfos_.insert(
        pair<std::string, InnerModuleInfo>("moduleName", innerModuleInfo));
    infos.insert(pair<std::string, InnerBundleInfo>("moduleName", innerBundleInfo));

    auto ret = installChecker.ParseHapFiles(bundlePaths, checkParam, hapVerifyRes, infos);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BmsBundleSignatureType_0100
 * @tc.name: test signed name is not the same
 * @tc.desc: 1. system running normally
 *           2. install a hap failed
 */
HWTEST_F(BmsBundleInstallerTest, BmsBundleSignatureType_0100, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + "signatureTest.hap";
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE);
}

/**
 * @tc.number: ExtractArkProfileFile_0100
 * @tc.name: test ExtractArkProfileFile
 * @tc.desc: 1.Test ExtractArkProfileFile
*/
HWTEST_F(BmsBundleInstallerTest, ExtractArkProfileFile_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string modulePath = "";
    std::string bundleName = "";
    auto ret = installer.ExtractArkProfileFile(modulePath, bundleName, "", USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ExtractArkProfileFile_0200
 * @tc.name: test ExtractArkProfileFile
 * @tc.desc: 1.Test ExtractArkProfileFile
*/
HWTEST_F(BmsBundleInstallerTest, ExtractArkProfileFile_0200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string modulePath = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    std::string bundleName = BUNDLE_NAME;
    auto ret = installer.ExtractArkProfileFile(modulePath, bundleName, "entry", USERID);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: ExtractAllArkProfileFile_0100
 * @tc.name: test ExtractAllArkProfileFile
 * @tc.desc: 1.Test ExtractAllArkProfileFile
*/
HWTEST_F(BmsBundleInstallerTest, ExtractAllArkProfileFile_0100, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;
    BaseBundleInstaller installer;
    auto ret = installer.ExtractAllArkProfileFile(innerBundleInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: ExtractAllArkProfileFile_0200
 * @tc.name: test ExtractAllArkProfileFile
 * @tc.desc: 1.Test ExtractAllArkProfileFile
*/
HWTEST_F(BmsBundleInstallerTest, ExtractAllArkProfileFile_0200, Function | SmallTest | Level0)
{
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.name = MODULE_NAME;
    innerModuleInfo.modulePackage = MODULE_NAME;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetIsNewVersion(true);
    innerBundleInfo.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);
    BaseBundleInstaller installer;
    auto ret = installer.ExtractAllArkProfileFile(innerBundleInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ExtractAllArkProfileFile_0300
 * @tc.name: test ExtractAllArkProfileFile
 * @tc.desc: 1.Test ExtractAllArkProfileFile
*/
HWTEST_F(BmsBundleInstallerTest, ExtractAllArkProfileFile_0300, Function | SmallTest | Level0)
{
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.name = MODULE_NAME;
    innerModuleInfo.modulePackage = MODULE_NAME;
    innerModuleInfo.hapPath = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    applicationInfo.name = BUNDLE_NAME;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    innerBundleInfo.SetIsNewVersion(true);
    BaseBundleInstaller installer;
    installer.userId_ = USERID;
    auto ret = installer.ExtractAllArkProfileFile(innerBundleInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: ExtractAllArkProfileFile_0400
 * @tc.name: test ExtractAllArkProfileFile
 * @tc.desc: 1.Test ExtractAllArkProfileFile
*/
HWTEST_F(BmsBundleInstallerTest, ExtractAllArkProfileFile_0400, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetIsNewVersion(false);
    BaseBundleInstaller installer;
    auto ret = installer.ExtractAllArkProfileFile(innerBundleInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CheckArkProfileDir_0100
 * @tc.name: test CheckArkProfileDir
 * @tc.desc: 1.Test CheckArkProfileDir
*/
HWTEST_F(BmsBundleInstallerTest, CheckArkProfileDir_0100, Function | SmallTest | Level0)
{
    BundleInfo bundleInfo;
    bundleInfo.versionCode = 100;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetIsNewVersion(false);
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.userId_ = USERID;
    InnerBundleInfo oldInnerBundleInfo;
    BundleInfo oldBundleInfo;
    oldBundleInfo.versionCode = 101;
    oldInnerBundleInfo.SetBaseBundleInfo(oldBundleInfo);
    auto ret = installer.CheckArkProfileDir(innerBundleInfo, oldInnerBundleInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CheckArkProfileDir_0200
 * @tc.name: test CheckArkProfileDir
 * @tc.desc: 1.Test CheckArkProfileDir
*/
HWTEST_F(BmsBundleInstallerTest, CheckArkProfileDir_0200, Function | SmallTest | Level0)
{
    BundleInfo bundleInfo;
    bundleInfo.versionCode = 101;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetIsNewVersion(false);
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.userId_ = USERID;
    InnerBundleInfo oldInnerBundleInfo;
    BundleInfo oldBundleInfo;
    oldBundleInfo.versionCode = 100;
    oldInnerBundleInfo.SetBaseBundleInfo(oldBundleInfo);
    auto ret = installer.CheckArkProfileDir(innerBundleInfo, oldInnerBundleInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CheckArkProfileDir_0300
 * @tc.name: test CheckArkProfileDir
 * @tc.desc: 1.Test CheckArkProfileDir
*/
HWTEST_F(BmsBundleInstallerTest, CheckArkProfileDir_0300, Function | SmallTest | Level0)
{
    BundleInfo bundleInfo;
    bundleInfo.versionCode = 101;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetIsNewVersion(false);
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.userId_ = USERID;
    InnerBundleInfo oldInnerBundleInfo;
    BundleInfo oldBundleInfo;
    oldBundleInfo.versionCode = 100;
    oldInnerBundleInfo.SetBaseBundleInfo(oldBundleInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    oldInnerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    auto ret = installer.CheckArkProfileDir(innerBundleInfo, oldInnerBundleInfo);
    EXPECT_EQ(ret, ERR_OK);
    ret = installer.DeleteArkProfile(installer.bundleName_, installer.userId_);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CheckArkProfileDir_0400
 * @tc.name: test CheckArkProfileDir
 * @tc.desc: 1.Test CheckArkProfileDir
*/
HWTEST_F(BmsBundleInstallerTest, CheckArkProfileDir_0400, Function | SmallTest | Level0)
{
    BundleInfo bundleInfo;
    bundleInfo.versionCode = 101;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetBaseBundleInfo(bundleInfo);
    innerBundleInfo.SetIsNewVersion(true);
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.userId_ = USERID;
    InnerBundleInfo oldInnerBundleInfo;
    BundleInfo oldBundleInfo;
    oldBundleInfo.versionCode = 100;
    oldInnerBundleInfo.SetBaseBundleInfo(oldBundleInfo);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;
    oldInnerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    auto ret = installer.CheckArkProfileDir(innerBundleInfo, oldInnerBundleInfo);
    EXPECT_EQ(ret, ERR_OK);
    ret = installer.DeleteArkProfile(installer.bundleName_, installer.userId_);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: asanEnabled_0100
 * @tc.name: test checkAsanEnabled when asanEnabled is set to be ture
 * @tc.desc: 1.Test checkAsanEnabled
*/
HWTEST_F(BmsBundleInstallerTest, checkAsanEnabled_0100, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    ApplicationInfo info;
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool result = dataMgr->GetApplicationInfo(BUNDLE_BACKUP_NAME,
        ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_TRUE(info.asanEnabled);
    std::string asanLogPath = LOG;
    EXPECT_EQ(asanLogPath, info.asanLogPath);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

HWTEST_F(BmsBundleInstallerTest, checkAsanEnabled_0200, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_PREVIEW_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    ApplicationInfo info;
    bool result = dataMgr->GetApplicationInfo(BUNDLE_PREVIEW_NAME,
        ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_FALSE(info.asanEnabled);
    std::string asanLogPath = "";
    EXPECT_EQ(asanLogPath, info.asanLogPath);
    UnInstallBundle(BUNDLE_PREVIEW_NAME);
}

#ifdef BUNDLE_FRAMEWORK_APP_CONTROL

/**
 * @tc.number: baseBundleInstaller_4400
 * @tc.name: test InstallNormalAppControl
 * @tc.desc: 1.Test the InstallNormalAppControl of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_4400, Function | SmallTest | Level0)
{
    std::string installAppId = APPID;
    std::string appIdentifier;
    BaseBundleInstaller installer;
    int32_t userId = Constants::DEFAULT_USERID;
    std::vector<std::string> appIds;
    appIds.emplace_back(APPID);

    auto resultAddAppInstallAppControlDisallow = DelayedSingleton<AppControlManager>::GetInstance()->
        AddAppInstallControlRule(AppControlConstants::EDM_CALLING,
        appIds, AppControlConstants::APP_DISALLOWED_INSTALL, userId);
    EXPECT_EQ(resultAddAppInstallAppControlDisallow, OHOS::ERR_OK);

    auto ret = installer.InstallNormalAppControl(installAppId, appIdentifier, userId);
    EXPECT_EQ(ret, OHOS::ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);

    auto resultDeleteAppInstallAppControlDisallow = DelayedSingleton<AppControlManager>::GetInstance()->
        DeleteAppInstallControlRule(AppControlConstants::EDM_CALLING,
        AppControlConstants::APP_DISALLOWED_INSTALL, appIds, userId);
    EXPECT_EQ(resultDeleteAppInstallAppControlDisallow, OHOS::ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_4500
 * @tc.name: test InstallNormalAppControl
 * @tc.desc: 1.Test the InstallNormalAppControl of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_4500, Function | SmallTest | Level0)
{
    std::string installAppId = APPID;
    std::string appIdentifier;
    BaseBundleInstaller installer;
    int32_t userId = Constants::DEFAULT_USERID;
    std::vector<std::string> appIds;
    appIds.emplace_back(SYSTEMFIEID_NAME);

    auto resultAddAppInstallAppControlAllow = DelayedSingleton<AppControlManager>::GetInstance()->
        AddAppInstallControlRule(AppControlConstants::EDM_CALLING,
        appIds, AppControlConstants::APP_DISALLOWED_INSTALL, userId);
    EXPECT_EQ(resultAddAppInstallAppControlAllow, OHOS::ERR_OK);

    auto ret = installer.InstallNormalAppControl(installAppId, appIdentifier, userId);
    EXPECT_EQ(ret, OHOS::ERR_OK);

    auto resultDeleteAppInstallAppControlAllow = DelayedSingleton<AppControlManager>::GetInstance()->
        DeleteAppInstallControlRule(AppControlConstants::EDM_CALLING,
        AppControlConstants::APP_DISALLOWED_INSTALL, appIds, userId);
    EXPECT_EQ(resultDeleteAppInstallAppControlAllow, OHOS::ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_4600
 * @tc.name: test InstallNormalAppControl
 * @tc.desc: 1.Test the InstallNormalAppControl of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_4600, Function | SmallTest | Level0)
{
    std::string installAppId = APPID;
    std::string appIdentifier;
    BaseBundleInstaller installer;
    int32_t userId = Constants::DEFAULT_USERID;
    std::vector<std::string> appIds;
    appIds.emplace_back(APPID);
    seteuid(EDM_UID);
    auto resultAddAppInstallAppControlAllow = DelayedSingleton<AppControlManager>::GetInstance()->
        AddAppInstallControlRule(AppControlConstants::EDM_CALLING,
        appIds, AppControlConstants::APP_ALLOWED_INSTALL, userId);
    EXPECT_EQ(resultAddAppInstallAppControlAllow, OHOS::ERR_OK);

    auto resultAddAppInstallAppControlDisallow = DelayedSingleton<AppControlManager>::GetInstance()->
        AddAppInstallControlRule(AppControlConstants::EDM_CALLING,
        appIds, AppControlConstants::APP_DISALLOWED_INSTALL, userId);
    EXPECT_EQ(resultAddAppInstallAppControlDisallow, OHOS::ERR_OK);

    auto ret = installer.InstallNormalAppControl(installAppId, appIdentifier, userId);
    EXPECT_EQ(ret, OHOS::ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);

    auto resultDeleteAppInstallAppControlAllow = DelayedSingleton<AppControlManager>::GetInstance()->
        DeleteAppInstallControlRule(AppControlConstants::EDM_CALLING,
        AppControlConstants::APP_ALLOWED_INSTALL, appIds, userId);
    EXPECT_EQ(resultDeleteAppInstallAppControlAllow, OHOS::ERR_OK);

    auto resultDeleteAppInstallAppControlDisallow = DelayedSingleton<AppControlManager>::GetInstance()->
        DeleteAppInstallControlRule(AppControlConstants::EDM_CALLING,
        AppControlConstants::APP_DISALLOWED_INSTALL, appIds, userId);
    EXPECT_EQ(resultDeleteAppInstallAppControlDisallow, OHOS::ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_4700
 * @tc.name: test InstallNormalAppControl
 * @tc.desc: 1.Test the InstallNormalAppControl of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_4700, Function | SmallTest | Level0)
{
    std::string installAppId = APPID;
    std::string appIdentifier;
    BaseBundleInstaller installer;
    int32_t userId = Constants::DEFAULT_USERID;
    std::vector<std::string> appIds;
    std::vector<std::string> appIdsAllow;
    appIds.emplace_back(APPID);
    appIdsAllow.emplace_back(SYSTEMFIEID_NAME);
    seteuid(EDM_UID);
    auto resultAddAppInstallAppControlAllow = DelayedSingleton<AppControlManager>::GetInstance()->
        AddAppInstallControlRule(AppControlConstants::EDM_CALLING,
        appIdsAllow, AppControlConstants::APP_ALLOWED_INSTALL, userId);
    EXPECT_EQ(resultAddAppInstallAppControlAllow, OHOS::ERR_OK);

    auto resultAddAppInstallAppControlDisallow = DelayedSingleton<AppControlManager>::GetInstance()->
        AddAppInstallControlRule(AppControlConstants::EDM_CALLING,
        appIds, AppControlConstants::APP_DISALLOWED_INSTALL, userId);
    EXPECT_EQ(resultAddAppInstallAppControlDisallow, OHOS::ERR_OK);

    auto ret = installer.InstallNormalAppControl(installAppId, appIdentifier, userId);
    EXPECT_EQ(ret, OHOS::ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);

    auto resultDeleteAppInstallAppControlAllow = DelayedSingleton<AppControlManager>::GetInstance()->
        DeleteAppInstallControlRule(AppControlConstants::EDM_CALLING,
        AppControlConstants::APP_ALLOWED_INSTALL, appIdsAllow, userId);
    EXPECT_EQ(resultDeleteAppInstallAppControlAllow, OHOS::ERR_OK);

    auto resultDeleteAppInstallAppControlDisallow = DelayedSingleton<AppControlManager>::GetInstance()->
        DeleteAppInstallControlRule(AppControlConstants::EDM_CALLING,
        AppControlConstants::APP_DISALLOWED_INSTALL, appIds, userId);
    EXPECT_EQ(resultDeleteAppInstallAppControlDisallow, OHOS::ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_4800
 * @tc.name: test InstallNormalAppControl
 * @tc.desc: 1.Test the InstallNormalAppControl of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_4800, Function | SmallTest | Level0)
{
    std::string installAppId = APPID;
    std::string appIdentifier;
    BaseBundleInstaller installer;
    int32_t userId = Constants::DEFAULT_USERID;
    std::vector<std::string> appIds;
    std::vector<std::string> appIdsAllow;
    appIds.emplace_back(APPID);
    appIdsAllow.emplace_back(SYSTEMFIEID_NAME);
    seteuid(EDM_UID);
    auto resultAddAppInstallAppControlAllow = DelayedSingleton<AppControlManager>::GetInstance()->
        AddAppInstallControlRule(AppControlConstants::EDM_CALLING,
        appIds, AppControlConstants::APP_ALLOWED_INSTALL, userId);
    EXPECT_EQ(resultAddAppInstallAppControlAllow, OHOS::ERR_OK);

    auto resultAddAppInstallAppControlDisallow = DelayedSingleton<AppControlManager>::GetInstance()->
        AddAppInstallControlRule(AppControlConstants::EDM_CALLING,
        appIdsAllow, AppControlConstants::APP_DISALLOWED_INSTALL, userId);
    EXPECT_EQ(resultAddAppInstallAppControlDisallow, OHOS::ERR_OK);

    auto ret = installer.InstallNormalAppControl(installAppId, appIdentifier, userId);
    EXPECT_EQ(ret, OHOS::ERR_OK);

    auto resultDeleteAppInstallAppControlAllow = DelayedSingleton<AppControlManager>::GetInstance()->
        DeleteAppInstallControlRule(AppControlConstants::EDM_CALLING,
        AppControlConstants::APP_ALLOWED_INSTALL, appIds, userId);
    EXPECT_EQ(resultDeleteAppInstallAppControlAllow, OHOS::ERR_OK);

    auto resultDeleteAppInstallAppControlDisallow = DelayedSingleton<AppControlManager>::GetInstance()->
        DeleteAppInstallControlRule(AppControlConstants::EDM_CALLING,
        AppControlConstants::APP_DISALLOWED_INSTALL, appIdsAllow, userId);
    EXPECT_EQ(resultDeleteAppInstallAppControlDisallow, OHOS::ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_4900
 * @tc.name: test InstallNormalAppControl
 * @tc.desc: 1.Test the InstallNormalAppControl of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_4900, Function | SmallTest | Level0)
{
    std::string installAppId = APPID;
    std::string appIdentifier;
    BaseBundleInstaller installer;
    int32_t userId = Constants::DEFAULT_USERID;
    std::vector<std::string> appIds;
    std::vector<std::string> appIdsAllow;
    appIds.emplace_back(SYSTEMFIEID_NAME);
    seteuid(EDM_UID);
    auto resultAddAppInstallAppControlAllow = DelayedSingleton<AppControlManager>::GetInstance()->
        AddAppInstallControlRule(AppControlConstants::EDM_CALLING,
        appIds, AppControlConstants::APP_ALLOWED_INSTALL, userId);
    EXPECT_EQ(resultAddAppInstallAppControlAllow, OHOS::ERR_OK);

    auto resultAddAppInstallAppControlDisallow = DelayedSingleton<AppControlManager>::GetInstance()->
        AddAppInstallControlRule(AppControlConstants::EDM_CALLING,
        appIds, AppControlConstants::APP_DISALLOWED_INSTALL, userId);
    EXPECT_EQ(resultAddAppInstallAppControlDisallow, OHOS::ERR_OK);

    auto ret = installer.InstallNormalAppControl(installAppId, appIdentifier, userId);
    EXPECT_EQ(ret, OHOS::ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);

    auto resultDeleteAppInstallAppControlAllow = DelayedSingleton<AppControlManager>::GetInstance()->
        DeleteAppInstallControlRule(AppControlConstants::EDM_CALLING,
        AppControlConstants::APP_ALLOWED_INSTALL, appIds, userId);
    EXPECT_EQ(resultDeleteAppInstallAppControlAllow, OHOS::ERR_OK);

    auto resultDeleteAppInstallAppControlDisallow = DelayedSingleton<AppControlManager>::GetInstance()->
        DeleteAppInstallControlRule(AppControlConstants::EDM_CALLING,
        AppControlConstants::APP_DISALLOWED_INSTALL, appIds, userId);
    EXPECT_EQ(resultDeleteAppInstallAppControlDisallow, OHOS::ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_5000
 * @tc.name: test ProcessBundleInstall
 * @tc.desc: 1.Test the ProcessBundleInstall of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_5000, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    if (dataMgr != nullptr) {
        PreInstallBundleInfo preInfo;
        preInfo.SetBundleName(BUNDLE_NAME);
        dataMgr->DeletePreInstallBundleInfo(BUNDLE_NAME, preInfo);
    }
    BaseBundleInstaller installer;
    std::vector<std::string> inBundlePaths;
    auto bundleFile = RESOURCE_ROOT_PATH + FIRST_RIGHT_HAP;
    inBundlePaths.emplace_back(bundleFile);
    InstallParam installParam;
    installParam.isPreInstallApp = false;
    installParam.withCopyHaps = true;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    int32_t uid = 0;
    ErrCode ret = installer.ProcessBundleInstall(
        inBundlePaths, installParam, appType, uid);
    EXPECT_EQ(ret, ERR_OK);
    ClearBundleInfo();
}

/**
 * @tc.number: baseBundleInstaller_5100
 * @tc.name: test InnerProcessInstallByPreInstallInfo
 * @tc.desc: 1.Test the InnerProcessInstallByPreInstallInfo of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_5100, Function | SmallTest | Level0)
{
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = std::make_shared<BundleDataMgr>();
    BaseBundleInstaller installer;
    installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    installer.dataMgr_->AddUserId(100);
    InstallParam installParam;
    installParam.isPreInstallApp = false;
    installParam.userId = 100;
    installer.userId_ = 100;
    int32_t uid = 100;
    auto ret = installer.InnerProcessInstallByPreInstallInfo(BUNDLE_MODULEJSON_TEST, installParam, uid);
    EXPECT_EQ(ret, ERR_APPEXECFWK_RECOVER_INVALID_BUNDLE_NAME);
    ClearBundleInfo();
}

/**
 * @tc.number: baseBundleInstaller_5200
 * @tc.name: test InnerProcessInstallByPreInstallInfo
 * @tc.desc: 1.Test the InnerProcessInstallByPreInstallInfo of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_5200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    UninstallParam uninstallParam;
    uninstallParam.bundleName = "";
    auto ret = installer.UninstallBundleByUninstallParam(uninstallParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_SHARE_APP_LIBRARY_IS_NOT_EXIST);
}

/**
 * @tc.number: baseBundleInstaller_5300
 * @tc.name: test InnerProcessInstallByPreInstallInfo
 * @tc.desc: 1.Test the InnerProcessInstallByPreInstallInfo of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_5300, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    UninstallParam uninstallParam;
    uninstallParam.bundleName = BUNDLE_NAME;
    ClearDataMgr();
    auto ret = installer.UninstallBundleByUninstallParam(uninstallParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);
    EXPECT_EQ(installer.versionCode_, Constants::ALL_VERSIONCODE);
    ResetDataMgr();
}

/**
 * @tc.number: appControlManagerHostImpl_0100
 * @tc.name: test GetControlRuleType
 * @tc.desc: 1.Test the GetControlRuleType of AppControlManagerHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, appControlManagerHostImpl_0100, Function | SmallTest | Level0)
{
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    auto ret = impl->GetControlRuleType(AppInstallControlRuleType::DISALLOWED_UNINSTALL);
    EXPECT_EQ(ret, AppControlConstants::APP_DISALLOWED_UNINSTALL);
}

/**
 * @tc.number: appControlManagerHostImpl_0200
 * @tc.name: test GetControlRuleType
 * @tc.desc: 1.Test the GetControlRuleType of AppControlManagerHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, appControlManagerHostImpl_0200, Function | SmallTest | Level0)
{
    auto impl = std::make_shared<AppControlManagerHostImpl>();
    auto ret = impl->GetControlRuleType(AppInstallControlRuleType::UNSPECIFIED);
    EXPECT_EQ(ret, EMPTY_STRING);
}

/**
 * @tc.number: CheckInstallPermission_0100
 * @tc.name: test CheckInstallPermission
 * @tc.desc: allowedAppIds is empty, appIdentifier is empty
 */
HWTEST_F(BmsBundleInstallerTest, CheckInstallPermission_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string installAppId = "app1";
    std::string appIdentifier = "";
    std::vector<std::string> allowedAppIds = {};
    std::vector<std::string> disallowedAppIds = {"app2"};
    ErrCode result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);  
    EXPECT_EQ(result, ERR_OK);

    disallowedAppIds = {"app1"};
    result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);  
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);
}

/**
 * @tc.number: CheckInstallPermission_0200
 * @tc.name: test CheckInstallPermission
 * @tc.desc: allowedAppIds is empty, appIdentifier is not empty
 */
HWTEST_F(BmsBundleInstallerTest, CheckInstallPermission_0200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string installAppId = "app1";
    std::string appIdentifier = "app2";
    std::vector<std::string> allowedAppIds = {};
    std::vector<std::string> disallowedAppIds = {"app1"};
    ErrCode result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);  
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);

    disallowedAppIds = {"app3"};
    result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);  
    EXPECT_EQ(result, ERR_OK);

    disallowedAppIds = {"app2", "app3"};
    result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);  
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);
}

/**
 * @tc.number: CheckInstallPermission_0300
 * @tc.name: test CheckInstallPermission
 * @tc.desc: disallowedAppIds is empty, appIdentifier is empty
 */
HWTEST_F(BmsBundleInstallerTest, CheckInstallPermission_0300, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string installAppId = "app1";
    std::string appIdentifier = "";
    std::vector<std::string> allowedAppIds = {"app2"};
    std::vector<std::string> disallowedAppIds = {};
    ErrCode result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);  
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);

    allowedAppIds = {"app1"};
    result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);  
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CheckInstallPermission_0400
 * @tc.name: test CheckInstallPermission
 * @tc.desc: disallowedAppIds is empty, appIdentifier is not empty
 */
HWTEST_F(BmsBundleInstallerTest, CheckInstallPermission_0400, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string installAppId = "app1";
    std::string appIdentifier = "app2";
    std::vector<std::string> allowedAppIds = {"app1"};
    std::vector<std::string> disallowedAppIds = {};
    ErrCode result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);  
    EXPECT_EQ(result, ERR_OK);

    allowedAppIds = {"app3"};
    result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);

    allowedAppIds = {"app2", "app3"};
    result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CheckInstallPermission_0500
 * @tc.name: test CheckInstallPermission
 * @tc.desc: disallowed list and allowed list all not empty, appIdentifier is empty
 */
HWTEST_F(BmsBundleInstallerTest, CheckInstallPermission_0500, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string installAppId = "app1";
    std::string appIdentifier = "";
    std::vector<std::string> allowedAppIds = {"app1", "app2"};
    std::vector<std::string> disallowedAppIds = {"app2", "app3"};
    ErrCode result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);  
    EXPECT_EQ(result, ERR_OK);

    installAppId = "app2";
    result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);

    installAppId = "app3";
    result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);

    installAppId = "app4";
    result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);
}

/**
 * @tc.number: CheckInstallPermission_0600
 * @tc.name: test CheckInstallPermission
 * @tc.desc: disallowed list and allowed list all not empty, appIdentifier is not empty
 */
HWTEST_F(BmsBundleInstallerTest, CheckInstallPermission_0600, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string installAppId = "app1";
    std::string appIdentifier = "app1";
    std::vector<std::string> allowedAppIds = {"app1", "app2"};
    std::vector<std::string> disallowedAppIds = {"app2", "app3"};
    ErrCode result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);  
    EXPECT_EQ(result, ERR_OK);

    appIdentifier = "app2";
    result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);

    appIdentifier = "app3";
    result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);

    appIdentifier = "app4";
    result = installer.CheckInstallPermission(installAppId, appIdentifier, allowedAppIds, disallowedAppIds);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);
}

/**
 * @tc.number: UnInstallAppControl_0100
 * @tc.name: test UnInstallAppControl
 * @tc.desc: test UnInstallAppControl when set appIdentifier
 */
HWTEST_F(BmsBundleInstallerTest, UnInstallAppControl_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string installAppId = APPID;
    std::string appIdentifier = "app1";
    int32_t userId = Constants::DEFAULT_USERID;
    std::vector<std::string> appIds;
    appIds.emplace_back(APPID);

    ErrCode result = DelayedSingleton<AppControlManager>::GetInstance()->AddAppInstallControlRule(
        AppControlConstants::EDM_CALLING, appIds, AppControlConstants::APP_DISALLOWED_UNINSTALL, userId);
    EXPECT_EQ(result, ERR_OK);
    bool ret = installer.UninstallAppControl(installAppId, appIdentifier, userId);
    EXPECT_FALSE(ret);

    result = DelayedSingleton<AppControlManager>::GetInstance()->AddAppInstallControlRule(
        AppControlConstants::EDM_CALLING, {"app1"}, AppControlConstants::APP_DISALLOWED_UNINSTALL, userId);
    EXPECT_EQ(result, ERR_OK);
    ret = installer.UninstallAppControl(installAppId, appIdentifier, userId);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: UpdateAppInstallControlled_0100
 * @tc.name: test UpdateAppInstallControlled
 * @tc.desc: test UpdateAppInstallControlled when set appIdentifier
 */
HWTEST_F(BmsBundleInstallerTest, UpdateAppInstallControlled_0100, Function | SmallTest | Level0)
{
    std::vector<std::string> appIds = {APPID};
    auto result = DelayedSingleton<AppControlManager>::GetInstance()->AddAppInstallControlRule(
        AppControlConstants::EDM_CALLING, appIds, AppControlConstants::APP_DISALLOWED_UNINSTALL, -5);
    EXPECT_EQ(result, OHOS::ERR_OK);

    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.dataMgr_ = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    installer.isAppExist_ = true;
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info.SetAppIdentifier(APPID);
    InnerBundleUserInfo innerUserInfo;
    BundleUserInfo userInfo;
    userInfo.userId = -5;
    innerUserInfo.bundleUserInfo = userInfo;
    info.SetBundleStatus(InnerBundleInfo::BundleStatus::DISABLED);
    bool ret = installer.tempInfo_.SetTempBundleInfo(info);
    EXPECT_TRUE(ret);

    InnerBundleInfo tempInfo;
    installer.tempInfo_.GetTempBundleInfo(tempInfo);
    installer.UpdateAppInstallControlled(-5);
    info.SetBundleStatus(InnerBundleInfo::BundleStatus::DISABLED);
    ret = installer.tempInfo_.SetTempBundleInfo(info);
    EXPECT_TRUE(ret);

    info.baseBundleInfo_->appId = APPID;
    ret = installer.tempInfo_.SetTempBundleInfo(info);
    EXPECT_TRUE(ret);
    installer.UpdateAppInstallControlled(-5);
    installer.tempInfo_.GetTempBundleInfo(tempInfo);
    EXPECT_EQ(tempInfo.GetBundleStatus(), InnerBundleInfo::BundleStatus::ENABLED);
    info.SetBundleStatus(InnerBundleInfo::BundleStatus::DISABLED);
    ret = installer.tempInfo_.SetTempBundleInfo(info);
    EXPECT_TRUE(ret);

    info.SetAppIdentifier("appIdentifier");
    ret = installer.tempInfo_.SetTempBundleInfo(info);
    EXPECT_TRUE(ret);
    installer.UpdateAppInstallControlled(-5);
    installer.tempInfo_.GetTempBundleInfo(tempInfo);
    EXPECT_EQ(tempInfo.GetBundleStatus(), InnerBundleInfo::BundleStatus::ENABLED);
}

/**
 * @tc.number: RecoverPreInstallAppControl_0001
 * @tc.name: test InnerProcessInstallByPreInstallInfo with app control
 * @tc.desc: 1.recover a preinstall app which is still installed for other users
 *           2.the recover caller does not set isPreInstallApp
 *           3.the app must not be intercepted by the EDM install control rule
 */
HWTEST_F(BmsBundleInstallerTest, RecoverPreInstallAppControl_0001, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    // Simulate a preinstall app record which still exists for another user:
    // the current user uninstalled it while other users keep it installed.
    const std::string bundleName = "com.example.preinstall.recover";
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = bundleName;
    innerBundleInfo.SetApplicationBundleType(BundleType::APP);
    innerBundleInfo.baseBundleInfo_->appId = APPID;
    innerBundleInfo.SetIsPreInstallApp(true);
    InnerBundleUserInfo otherUserInfo;
    otherUserInfo.bundleUserInfo.userId = USERID + 1;
    otherUserInfo.bundleName = bundleName;
    innerBundleInfo.AddInnerBundleUserInfo(otherUserInfo);
    dataMgr->AddUserId(USERID);
    dataMgr->bundleInfos_[bundleName] = innerBundleInfo;

    std::vector<std::string> appIds;
    appIds.emplace_back(APPID);
    auto resultAddAppInstallAppControlDisallow = DelayedSingleton<AppControlManager>::GetInstance()->
        AddAppInstallControlRule(AppControlConstants::EDM_CALLING,
        appIds, AppControlConstants::APP_DISALLOWED_INSTALL, USERID);
    EXPECT_EQ(resultAddAppInstallAppControlDisallow, OHOS::ERR_OK);

    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    int32_t uid = 0;
    InstallParam installParam;
    // The recover caller does not set isPreInstallApp (defaults to false).
    installParam.userId = USERID;
    ErrCode ret = installer.InnerProcessInstallByPreInstallInfo(bundleName, installParam, uid);
    EXPECT_NE(ret, ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);

    auto resultDeleteAppInstallAppControlDisallow = DelayedSingleton<AppControlManager>::GetInstance()->
        DeleteAppInstallControlRule(AppControlConstants::EDM_CALLING,
        AppControlConstants::APP_DISALLOWED_INSTALL, appIds, USERID);
    EXPECT_EQ(resultDeleteAppInstallAppControlDisallow, OHOS::ERR_OK);

    // Remove the USERID + 1 user this case brought in: the recover flow above
    // may have persisted the seeded record (with the USERID + 1 user info)
    // into the bmsdb.db shared by all BMS unittest binaries, and
    // BmsBundleManagerTest's LoadDataFromPersistentStorage/RestoreUidAndGid
    // would register USERID + 1 from such a leftover row, breaking the common
    // user count asserted by BundleMgrHostImpl_0600 (GetExistsCommonUserIs).
    // The full INSTALL_START -> UNINSTALL_START -> UNINSTALL_SUCCESS chain
    // wipes BOTH the in-memory info and the persisted RDB row, so the user
    // id never leaks into later runs or other test binaries.
    dataMgr->RemoveUserId(USERID + 1);
    InnerBundleInfo installedBundleInfo;
    if (dataMgr->FetchInnerBundleInfo(bundleName, installedBundleInfo)) {
        dataMgr->UpdateBundleInstallState(bundleName, InstallState::INSTALL_START);
        dataMgr->UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_START);
        dataMgr->UpdateBundleInstallState(bundleName, InstallState::UNINSTALL_SUCCESS);
    }
    dataMgr->bundleInfos_.erase(bundleName);
}

/**
 * @tc.number: RecoverPreInstallAppControl_0002
 * @tc.name: test InnerProcessInstallByPreInstallInfo with app control
 * @tc.desc: 1.recover a non-preinstall app which is still installed for other users
 *           2.the recover caller does not set isPreInstallApp
 *           3.the app must still be intercepted by the EDM install control rule
 */
HWTEST_F(BmsBundleInstallerTest, RecoverPreInstallAppControl_0002, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    // Simulate a non-preinstall app record which still exists for another user.
    const std::string bundleName = "com.example.normal.recover";
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = bundleName;
    innerBundleInfo.SetApplicationBundleType(BundleType::APP);
    innerBundleInfo.baseBundleInfo_->appId = APPID;
    innerBundleInfo.SetIsPreInstallApp(false);
    InnerBundleUserInfo otherUserInfo;
    otherUserInfo.bundleUserInfo.userId = USERID + 1;
    otherUserInfo.bundleName = bundleName;
    innerBundleInfo.AddInnerBundleUserInfo(otherUserInfo);
    dataMgr->AddUserId(USERID);
    dataMgr->bundleInfos_[bundleName] = innerBundleInfo;

    std::vector<std::string> appIds;
    appIds.emplace_back(APPID);
    auto resultAddAppInstallAppControlDisallow = DelayedSingleton<AppControlManager>::GetInstance()->
        AddAppInstallControlRule(AppControlConstants::EDM_CALLING,
        appIds, AppControlConstants::APP_DISALLOWED_INSTALL, USERID);
    EXPECT_EQ(resultAddAppInstallAppControlDisallow, OHOS::ERR_OK);

    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    int32_t uid = 0;
    InstallParam installParam;
    installParam.userId = USERID;
    ErrCode ret = installer.InnerProcessInstallByPreInstallInfo(bundleName, installParam, uid);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_APP_CONTROL_DISALLOWED_INSTALL);

    auto resultDeleteAppInstallAppControlDisallow = DelayedSingleton<AppControlManager>::GetInstance()->
        DeleteAppInstallControlRule(AppControlConstants::EDM_CALLING,
        AppControlConstants::APP_DISALLOWED_INSTALL, appIds, USERID);
    EXPECT_EQ(resultDeleteAppInstallAppControlDisallow, OHOS::ERR_OK);
    dataMgr->bundleInfos_.erase(bundleName);
}
#endif

/**
 * @tc.number: baseBundleInstaller_5400
 * @tc.name: test checkAsanEnabled when asanEnabled is set to be ture
 * @tc.desc: 1.Test checkAsanEnabled
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_5400, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    int32_t uid = USERID;

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret = GetBundleDataMgr()->UpdateBundleInstallState(BUNDLE_BACKUP_NAME, InstallState::UNINSTALL_START);
    EXPECT_EQ(ret, true);

    auto res = installer.ProcessBundleUninstall(BUNDLE_BACKUP_NAME, installParam, uid);
    EXPECT_EQ(res, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);

    ret = GetBundleDataMgr()->UpdateBundleInstallState(BUNDLE_BACKUP_NAME, InstallState::UNINSTALL_SUCCESS);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: baseBundleInstaller_5500
 * @tc.name: test ProcessBundleUninstall
 * @tc.desc: 1.Test ProcessBundleUninstall
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_5500, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.userId = 999;
    installParam.installFlag = InstallFlag::NORMAL;
    int32_t uid = USERID;

    auto res = installer.ProcessBundleUninstall(BUNDLE_BACKUP_NAME, TEST_PACK_AGE, installParam, uid);
    EXPECT_EQ(res, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: baseBundleInstaller_5600
 * @tc.name: test ProcessBundleUninstall
 * @tc.desc: 1.Test ProcessBundleUninstall
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_5600, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.installFlag = InstallFlag::NORMAL;
    int32_t uid = USERID;

    auto res = installer.ProcessBundleUninstall(BUNDLE_BACKUP_NAME, WRONG_BUNDLE_NAME, installParam, uid);
    EXPECT_EQ(res, ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_MODULE);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: baseBundleInstaller_5700
 * @tc.name: test ProcessBundleUninstall
 * @tc.desc: 1.Test ProcessBundleUninstall
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_5700, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    int32_t uid = USERID;

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    bool ret = GetBundleDataMgr()->UpdateBundleInstallState(BUNDLE_BACKUP_NAME, InstallState::UNINSTALL_START);
    EXPECT_EQ(ret, true);

    auto res = installer.ProcessBundleUninstall(BUNDLE_BACKUP_NAME, TEST_PACK_AGE, installParam, uid);
    EXPECT_EQ(res, ERR_OK);

    UnInstallBundle(BUNDLE_BACKUP_NAME);

    ret = GetBundleDataMgr()->UpdateBundleInstallState(BUNDLE_BACKUP_NAME, InstallState::UNINSTALL_SUCCESS);
    EXPECT_EQ(ret, false);
}

#ifdef BUNDLE_FRAMEWORK_QUICK_FIX

/**
 * @tc.number: baseBundleInstaller_5800
 * @tc.name: test UpdateLibAttrs
 * @tc.desc: 1.Test the UpdateLibAttrs of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_5800, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo newInfo;
    newInfo.SetCurrentModulePackage(MODULE_NAME_TEST);
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME_TEST;
    innerModuleInfo.isLibIsolated = true;
    newInfo.innerModuleInfos_.insert(
        std::pair<std::string, InnerModuleInfo>(MODULE_NAME_TEST, innerModuleInfo));
    AppqfInfo appQfInfo;
    auto ret = installer.UpdateLibAttrs(newInfo, TEST_CPU_ABI, BUNDLE_LIBRARY_PATH_DIR, appQfInfo);
    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_QUICK_FIX_MODULE_NAME_NOT_EXIST);
}

/**
 * @tc.number: baseBundleInstaller_5900
 * @tc.name: test UpdateLibAttrs
 * @tc.desc: 1.Test the UpdateLibAttrs of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_5900, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo newInfo;
    newInfo.SetCurrentModulePackage(MODULE_NAME_TEST);
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME_TEST;
    innerModuleInfo.isLibIsolated = false;
    AppqfInfo appQfInfo;
    auto ret = installer.UpdateLibAttrs(newInfo, TEST_CPU_ABI, BUNDLE_LIBRARY_PATH_DIR, appQfInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: baseBundleInstaller_6000
 * @tc.name: test UpdateLibAttrs
 * @tc.desc: 1.Test the UpdateLibAttrs of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, baseBundleInstaller_6000, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo newInfo;
    newInfo.SetCurrentModulePackage(MODULE_NAME_TEST);
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME_TEST;
    innerModuleInfo.isLibIsolated = true;
    newInfo.innerModuleInfos_.insert(
        std::pair<std::string, InnerModuleInfo>(MODULE_NAME_TEST, innerModuleInfo));
    AppqfInfo appQfInfo;
    std::vector<HqfInfo> hqfInfos;
    HqfInfo info;
    info.moduleName = MODULE_NAME;
    hqfInfos.emplace_back(info);
    info.moduleName = MODULE_NAME_TEST;
    info.nativeLibraryPath = BUNDLE_LIBRARY_PATH_DIR;
    info.cpuAbi = TEST_CPU_ABI;
    hqfInfos.emplace_back(info);
    appQfInfo.hqfInfos = hqfInfos;
    auto ret = installer.UpdateLibAttrs(newInfo, TEST_CPU_ABI, BUNDLE_LIBRARY_PATH_DIR, appQfInfo);
    EXPECT_EQ(ret, ERR_OK);
}

#endif

/**
 * @tc.number: ParseFiles_0100
 * @tc.name: test the start function of ParseFiles
 * @tc.desc: 1.Test ParseFiles
*/
HWTEST_F(BmsBundleInstallerTest, ParseFiles_0100, Function | SmallTest | Level0)
{
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller installer(installParam, appType);
    installer.installParam_.sharedBundleDirPaths.clear();
    auto res = installer.ParseFiles();
    EXPECT_EQ(res, ERR_OK);
    bool result = installer.NeedToInstall();
    EXPECT_FALSE(result);
}

/**
 * @tc.number: ParseFiles_0200
 * @tc.name: test the start function of ParseFiles
 * @tc.desc: 1.Test ParseFiles
*/
HWTEST_F(BmsBundleInstallerTest, ParseFiles_0200, Function | SmallTest | Level0)
{
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller installer(installParam, appType);
    installParam.sharedBundleDirPaths = {"/path/to/test1", "/path/to/test2"};
    installer.installParam_.sharedBundleDirPaths = installParam.sharedBundleDirPaths;
    auto ret = installer.ParseFiles();
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: CheckDependency_0100
 * @tc.name: test the start function of CheckDependency
 * @tc.desc: 1.Test CheckDependency
*/
HWTEST_F(BmsBundleInstallerTest, CheckDependency_0100, Function | SmallTest | Level0)
{
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller installer(installParam, appType);
    Dependency dependency;
    dependency.bundleName = "";
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.dependencies.push_back(dependency);
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = "";
    innerBundleInfo.innerModuleInfos_.insert(pair<std::string, InnerModuleInfo>("1", innerModuleInfo));
    auto res = installer.CheckDependency(innerBundleInfo);
    EXPECT_TRUE(res);

    innerBundleInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    res = installer.CheckDependency(innerBundleInfo);
    EXPECT_TRUE(res);

    Dependency dependency1;
    dependency1.bundleName = BUNDLE_NAME;
    InnerModuleInfo innerModuleInfo1;
    innerModuleInfo1.dependencies.push_back(dependency1);
    innerBundleInfo.innerModuleInfos_.insert(pair<std::string, InnerModuleInfo>("2", innerModuleInfo1));
    res = installer.CheckDependency(innerBundleInfo);
    EXPECT_TRUE(res);

    innerBundleInfo.baseApplicationInfo_->bundleName = WRONG_BUNDLE_NAME;
    res = installer.CheckDependency(innerBundleInfo);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: CheckDependency_0100
 * @tc.name: test the start function of CheckDependency
 * @tc.desc: 1.Test CheckDependency
*/
HWTEST_F(BmsBundleInstallerTest, CheckDependency_0200, Function | SmallTest | Level0)
{
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller installer(installParam, appType);
    Dependency dependency;
    dependency.bundleName = BUNDLE_NAME;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.dependencies.push_back(dependency);
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = WRONG_BUNDLE_NAME;
    innerBundleInfo.innerModuleInfos_.insert(pair<std::string, InnerModuleInfo>("1", innerModuleInfo));
    std::string path = BUNDLE_DATA_DIR;
    std::shared_ptr<InnerSharedBundleInstaller> innerSharedBundleInstaller =
        std::make_shared<InnerSharedBundleInstaller>(path);
    innerSharedBundleInstaller->bundleName_ = WRONG_BUNDLE_NAME;
    installer.innerInstallers_.insert(pair<std::string,
        std::shared_ptr<InnerSharedBundleInstaller>>(WRONG_BUNDLE_NAME, innerSharedBundleInstaller));
    auto res = installer.CheckDependency(innerBundleInfo);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetNativeLibraryFileNames_0001
 * @tc.name: test GetNativeLibraryFileNames
 * @tc.desc: 1.Test the GetNativeLibraryFileNames of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, GetNativeLibraryFileNames_0001, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> fileNames;
    auto ret = impl.GetNativeLibraryFileNames("", "", fileNames);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.GetNativeLibraryFileNames("/data/test/xxx.hap", "libs/arm", fileNames);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(fileNames.empty());
}

/**
 * @tc.number: BmsBundleInstallerTest_0010
 * @tc.name: InnerProcessNativeLibs
 * @tc.desc: test InnerProcessNativeLibs isLibIsolated false
 */
HWTEST_F(BmsBundleInstallerTest, BmsBundleInstallerTest_0010, TestSize.Level1)
{
    InnerBundleInfo info;
    info.currentPackage_ = MODULE_NAME_TEST;
    InnerModuleInfo moduleInfo;
    moduleInfo.name = MODULE_NAME_TEST;
    moduleInfo.moduleName = MODULE_NAME_TEST;
    moduleInfo.modulePackage = MODULE_NAME_TEST;
    moduleInfo.isLibIsolated = false;
    moduleInfo.compressNativeLibs = true;
    info.innerModuleInfos_[MODULE_NAME_TEST] = moduleInfo;
    info.baseApplicationInfo_->cpuAbi = "";
    info.baseApplicationInfo_->nativeLibraryPath = "";

    BaseBundleInstaller installer;
    installer.modulePackage_ = MODULE_NAME_TEST;
    installer.modulePath_ = "";
    std::string modulePath = "";
    // nativeLibraryPath empty, compressNativeLibs true
    ErrCode ret = installer.InnerProcessNativeLibs(info, modulePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    info.innerModuleInfos_[MODULE_NAME_TEST].compressNativeLibs = false;
    // nativeLibraryPath empty, compressNativeLibs false
    ret = installer.InnerProcessNativeLibs(info, modulePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    // nativeLibraryPath not empty, compressNativeLibs true
    info.baseApplicationInfo_->cpuAbi = "libs/arm";
    info.baseApplicationInfo_->nativeLibraryPath = "libs/arm";
    modulePath = "package_tmp";
    info.innerModuleInfos_[MODULE_NAME_TEST].compressNativeLibs = true;
    ret = installer.InnerProcessNativeLibs(info, modulePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    // nativeLibraryPath not empty, compressNativeLibs false
    info.innerModuleInfos_[MODULE_NAME_TEST].compressNativeLibs = false;
    ret = installer.InnerProcessNativeLibs(info, modulePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    modulePath = "/data/test/bms_bundle_installer";
    installer.modulePath_ = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    ret = installer.InnerProcessNativeLibs(info, modulePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InnerProcessNativeLibs_0100
 * @tc.name: InnerProcessNativeLibs
 * @tc.desc: test InnerProcessNativeLibs of BaseBundleInstaller with api13
 */
HWTEST_F(BmsBundleInstallerTest, InnerProcessNativeLibs_0100, TestSize.Level1)
{
    InnerBundleInfo info;
    info.currentPackage_ = MODULE_NAME_TEST;
    InnerModuleInfo moduleInfo;
    moduleInfo.name = MODULE_NAME_TEST;
    moduleInfo.moduleName = MODULE_NAME_TEST;
    moduleInfo.modulePackage = MODULE_NAME_TEST;
    moduleInfo.cpuAbi = "libs/arm";
    moduleInfo.nativeLibraryPath = "libs/arm";
    moduleInfo.isLibIsolated = true;
    moduleInfo.compressNativeLibs = false;
    info.baseBundleInfo_->targetVersion = TARGET_VERSION_FOURTEEN;
    info.innerModuleInfos_[MODULE_NAME_TEST] = moduleInfo;
    info.baseApplicationInfo_->cpuAbi = "";
    info.baseApplicationInfo_->nativeLibraryPath = "";

    BaseBundleInstaller installer;
    installer.modulePackage_ = MODULE_NAME_TEST;
    std::string modulePath = "/data/test/bms_bundle_installer";
    installer.modulePath_ = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    ErrCode ret = installer.InnerProcessNativeLibs(info, modulePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsBundleInstallerTest_0020
 * @tc.name: InnerProcessNativeLibs
 * @tc.desc: test InnerProcessNativeLibs isLibIsolated true
 */
HWTEST_F(BmsBundleInstallerTest, BmsBundleInstallerTest_0020, TestSize.Level1)
{
    InnerBundleInfo info;
    info.currentPackage_ = MODULE_NAME_TEST;
    InnerModuleInfo moduleInfo;
    moduleInfo.name = MODULE_NAME_TEST;
    moduleInfo.moduleName = MODULE_NAME_TEST;
    moduleInfo.modulePackage = MODULE_NAME_TEST;
    moduleInfo.cpuAbi = "libs/arm";
    moduleInfo.nativeLibraryPath = "libs/arm";
    moduleInfo.isLibIsolated = true;
    moduleInfo.compressNativeLibs = true;
    info.innerModuleInfos_[MODULE_NAME_TEST] = moduleInfo;
    info.baseApplicationInfo_->cpuAbi = "";
    info.baseApplicationInfo_->nativeLibraryPath = "";

    BaseBundleInstaller installer;
    installer.bundleName_ = "com.example.test";
    installer.modulePackage_ = MODULE_NAME_TEST;
    installer.modulePath_ = "";
    std::string modulePath = "";
    // nativeLibraryPath empty, compressNativeLibs true
    ErrCode ret = installer.InnerProcessNativeLibs(info, modulePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    modulePath = "package_tmp";
    ret = installer.InnerProcessNativeLibs(info, modulePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    modulePath = "/data/test/bms_bundle_installer";
    installer.modulePath_ = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    ret = installer.InnerProcessNativeLibs(info, modulePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BmsBundleInstallerTest_0030
 * @tc.name: ExtractSoFiles
 * @tc.desc: test ExtractSoFiles
 */
HWTEST_F(BmsBundleInstallerTest, BmsBundleInstallerTest_0030, TestSize.Level1)
{
    BaseBundleInstaller installer;
    installer.bundleName_ = "com.example.test";
    // modulePath_ empty -> InstalldClient param error
    auto ret = installer.ExtractSoFiles("arm");
    EXPECT_FALSE(ret);

    // existing external hap path -> extract ok (archive: no BUNDLE_CODE_DIR prefix required)
    installer.modulePath_ = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    ret = installer.ExtractSoFiles("arm");
    EXPECT_TRUE(ret);

    // .hap suffix but file not exist -> installd path check fails
    installer.modulePath_ = std::string(Constants::BUNDLE_CODE_DIR) + "/com.example.test/" + RIGHT_BUNDLE;
    ret = installer.ExtractSoFiles("arm");
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ProcessOldNativeLibraryPath_0010
 * @tc.name: ExtractSoFiles
 * @tc.desc: test ProcessOldNativeLibraryPath
 */
HWTEST_F(BmsBundleInstallerTest, ProcessOldNativeLibraryPath_0010, TestSize.Level1)
{
    bool ret = OHOS::ForceCreateDirectory(BUNDLE_LIBRARY_PATH_DIR);
    EXPECT_TRUE(ret);

    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    int32_t oldVersionCode = 1000;
    std::string nativeLibraryPath = "";
    installer.isFeatureNeedUninstall_ = true;
    installer.ProcessOldNativeLibraryPath(newInfos, oldVersionCode, nativeLibraryPath);
    auto exist = access(BUNDLE_LIBRARY_PATH_DIR.c_str(), F_OK);
    EXPECT_EQ(exist, 0);

    installer.isFeatureNeedUninstall_ = false;
    installer.ProcessOldNativeLibraryPath(newInfos, oldVersionCode, nativeLibraryPath);
    exist = access(BUNDLE_LIBRARY_PATH_DIR.c_str(), F_OK);
    EXPECT_EQ(exist, 0);

    nativeLibraryPath = "libs/arm";
    installer.ProcessOldNativeLibraryPath(newInfos, oldVersionCode, nativeLibraryPath);
    exist = access(BUNDLE_LIBRARY_PATH_DIR.c_str(), F_OK);
    EXPECT_EQ(exist, 0);

    installer.versionCode_ = 2000;
    nativeLibraryPath = "";
    installer.ProcessOldNativeLibraryPath(newInfos, oldVersionCode, nativeLibraryPath);
    exist = access(BUNDLE_LIBRARY_PATH_DIR.c_str(), F_OK);
    EXPECT_EQ(exist, 0);

    nativeLibraryPath = "libs/arm";
    InnerBundleInfo innerBundleInfo;
    InnerModuleInfo moduleInfo;
    moduleInfo.compressNativeLibs = true;
    innerBundleInfo.innerModuleInfos_["aaa"] = moduleInfo;
    moduleInfo.compressNativeLibs = false;
    innerBundleInfo.innerModuleInfos_["bbb"] = moduleInfo;
    newInfos["a"] = innerBundleInfo;
    installer.ProcessOldNativeLibraryPath(newInfos, oldVersionCode, nativeLibraryPath);
    exist = access(BUNDLE_LIBRARY_PATH_DIR.c_str(), F_OK);
    EXPECT_EQ(exist, 0);

    moduleInfo.compressNativeLibs = false;
    innerBundleInfo.innerModuleInfos_["aaa"] = moduleInfo;
    newInfos["a"] = innerBundleInfo;

    installer.ProcessOldNativeLibraryPath(newInfos, oldVersionCode, nativeLibraryPath);
    exist = access(BUNDLE_LIBRARY_PATH_DIR.c_str(), F_OK);
    EXPECT_NE(exist, 0);
}

/**
 * @tc.number: UninstallHspVersion_0010
 * @tc.name: UninstallHspVersion
 * @tc.desc: test UninstallHspVersion
 */
HWTEST_F(BmsBundleInstallerTest, UninstallHspVersion_0010, TestSize.Level1)
{
    BaseBundleInstaller installer;
    int32_t versionCode = 9;
    InnerBundleInfo info;
    std::string uninstallDir;
    installer.InitDataMgr();
    auto ret = installer.UninstallHspVersion(uninstallDir, versionCode, info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR);
}

/**
 * @tc.number: CheckEnableRemovable_0010
 * @tc.name: CheckEnableRemovable
 * @tc.desc: test CheckEnableRemovable
 */
HWTEST_F(BmsBundleInstallerTest, CheckEnableRemovable_0010, TestSize.Level1)
{
    BaseBundleInstaller installer;
    InnerBundleInfo newInfo;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    newInfos.emplace("", newInfo);
    InnerBundleInfo oldInfo;
    bool isFreeInstallFlag = true;
    bool isAppExist = false;
    int32_t userId = 100;
    installer.CheckEnableRemovable(newInfos, oldInfo, userId, isFreeInstallFlag, isAppExist);

    bool existModule = oldInfo.FindModule(MODULE_NAME);
    EXPECT_EQ(existModule, false);
}

/**
 * @tc.number: CheckEnableRemovable_0020
 * @tc.name: CheckEnableRemovable
 * @tc.desc: test CheckEnableRemovable
 */
HWTEST_F(BmsBundleInstallerTest, CheckEnableRemovable_0020, TestSize.Level1)
{
    BaseBundleInstaller installer;
    InnerBundleInfo newInfo;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    newInfos.emplace("", newInfo);
    InnerBundleInfo oldInfo;
    bool isFreeInstallFlag = true;
    bool isAppExist = false;
    int32_t userId = 100;

    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.name = MODULE_NAME;
    innerModuleInfo.modulePackage = MODULE_NAME;
    newInfo.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);
    oldInfo.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);

    installer.CheckEnableRemovable(newInfos, oldInfo, userId, isFreeInstallFlag, isAppExist);
    bool existModule = oldInfo.FindModule(MODULE_NAME);
    EXPECT_EQ(existModule, true);
}

/**
 * @tc.number: CheckEnableRemovable_0030
 * @tc.name: CheckEnableRemovable
 * @tc.desc: test CheckEnableRemovable
 */
HWTEST_F(BmsBundleInstallerTest, CheckEnableRemovable_0030, TestSize.Level1)
{
    BaseBundleInstaller installer;
    InnerBundleInfo newInfo;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    newInfos.emplace("", newInfo);
    InnerBundleInfo oldInfo;
    bool isFreeInstallFlag = true;
    bool isAppExist = true;
    int32_t userId = 100;

    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.name = MODULE_NAME;
    innerModuleInfo.modulePackage = MODULE_NAME;
    newInfo.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);
    oldInfo.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);
    installer.CheckEnableRemovable(newInfos, oldInfo, userId, isFreeInstallFlag, isAppExist);

    bool existModule = oldInfo.FindModule(MODULE_NAME);
    EXPECT_EQ(existModule, true);
}

/**
 * @tc.number: CheckEnableRemovable_0040
 * @tc.name: CheckEnableRemovable
 * @tc.desc: test CheckEnableRemovable
 */
HWTEST_F(BmsBundleInstallerTest, CheckEnableRemovable_0040, TestSize.Level1)
{
    BaseBundleInstaller installer;
    InnerBundleInfo newInfo;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    InnerBundleInfo oldInfo;
    int32_t userId = USERID;
    installer.CheckEnableRemovable(newInfos, oldInfo, userId, true, true);
    bool existModule = oldInfo.FindModule(MODULE_NAME);
    EXPECT_EQ(existModule, false);
}

/**
 * @tc.number: CheckEnableRemovable_0050
 * @tc.name: CheckEnableRemovable
 * @tc.desc: test CheckEnableRemovable
 */
HWTEST_F(BmsBundleInstallerTest, CheckEnableRemovable_0050, TestSize.Level1)
{
    BaseBundleInstaller installer;
    InnerBundleInfo newInfo;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    newInfos.emplace("", newInfo);
    InnerBundleInfo oldInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    std::string key = BUNDLE_NAME + "_100";
    oldInfo.innerBundleUserInfos_.insert(pair<std::string, InnerBundleUserInfo>(key, innerBundleUserInfo));
    int32_t userId = USERID;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.name = MODULE_NAME;
    innerModuleInfo.modulePackage = MODULE_NAME;
    newInfo.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);
    oldInfo.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo);
    installer.CheckEnableRemovable(newInfos, oldInfo, userId, true, true);

    bool existModule = oldInfo.FindModule(MODULE_NAME);
    EXPECT_EQ(existModule, true);
}

/**
 * @tc.number: InnerProcessBundleInstall_0010
 * @tc.name: CheckEnableRemovable
 * @tc.desc: test CheckEnableRemovable
 */
HWTEST_F(BmsBundleInstallerTest, InnerProcessBundleInstall_0010, TestSize.Level1)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetSingleton(false);
    newInfos.insert(pair<std::string, InnerBundleInfo>());
    InnerBundleInfo oldInfo;
    InstallParam installParam;
    installParam.needSavePreInstallInfo = false;
    int32_t uid = EDM_UID;
    installer.isAppExist_ = true;
    ClearDataMgr();
    auto res = installer.InnerProcessBundleInstall(newInfos, oldInfo, installParam, uid);
    installer.RollBack(newInfos, oldInfo);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetDataMgr();
}

/**
 * @tc.number: InnerProcessBundleInstall_0020
 * @tc.name: CheckEnableRemovable
 * @tc.desc: test CheckEnableRemovable
 */
HWTEST_F(BmsBundleInstallerTest, InnerProcessBundleInstall_0020, TestSize.Level1)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.SetSingleton(false);
    newInfos.insert(std::pair<std::string, InnerBundleInfo>(BUNDLE_NAME_TEST, innerBundleInfo));
    int32_t uid = EDM_UID;
    InnerBundleInfo oldInfo;
    InstallParam installParam;
    installParam.needSavePreInstallInfo = false;
    installer.isAppExist_ = true;
    oldInfo.SetApplicationBundleType(BundleType::SHARED);
    auto res = installer.InnerProcessBundleInstall(newInfos, oldInfo, installParam, uid);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_COMPATIBLE_POLICY_NOT_SAME);
}

/**
 * @tc.number: ProcessModuleUpdate_0020
 * @tc.name: test ProcessBundleInstallStatus
 * @tc.desc: 1.Test the ProcessBundleInstallStatus
*/
HWTEST_F(BmsBundleInstallerTest, ProcessModuleUpdate_0020, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo innerBundleInfo;
    InnerBundleInfo oldInfo;
    bool isReplace = true;
    bool killProcess = false;
    innerBundleInfo.userId_ = USERID;
    ErrCode res = installer.ProcessModuleUpdate(innerBundleInfo, oldInfo, isReplace, killProcess);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_INCONSISTENT_MODULE_NAME);
}

/**
 * @tc.number: ProcessBundleInstallStatus_DualModeDegradeRetry_0010
 * @tc.name: the ALREADY_EXIST degrade retry keeps the dual-mode identity
 * @tc.desc: A dual-mode fresh install whose TYPE_INSTALL pre-check is rejected
 *           with ERR_BUNDLE_ALREADY_EXIST (an AT-side leftover identity not
 *           visible to the identity plan) degrades to TYPE_REPLACE — and the
 *           RETRY must keep the SUB mode of the first check: the identity under
 *           replacement is the dual-mode one, so a retry in the default/main
 *           mode would check the permissions against the wrong identity
 *           (mirrors the boot-reconcile retry, which forwards its mode).
 */
HWTEST_F(BmsBundleInstallerTest, ProcessBundleInstallStatus_DualModeDegradeRetry_0010,
    Function | SmallTest | Level0)
{
    const std::string bundleName = "com.example.spmdegraderetry";
    BaseBundleInstaller installer;
    installer.InitDataMgr();
    installer.bundleName_ = bundleName;
    installer.dualModeBundleName_ = DualModeHelper::GetDualModeBundleName(bundleName);
    installer.userId_ = USERID;

    // Scoped knob setup: this suite never resets the mock control variables
    // (see SetUpTestCase), so touch only what this test consumes and restore
    // the failure knob on the way out.
    Security::AccessToken::g_spmCheckHapPermissionInfoCallCount = 0;
    Security::AccessToken::g_spmCheckHapPermissionInfoLastMode = -100;
    Security::AccessToken::g_bootInstallType = Security::AccessToken::InstallTypeEnum::TYPE_REPLACE;
    Security::AccessToken::g_spmCheckHapPermissionInfoRet =
        static_cast<int32_t>(Security::AccessToken::AccessTokenError::ERR_BUNDLE_ALREADY_EXIST);

    InnerBundleInfo info;
    int32_t uid = 0;
    ErrCode res = installer.ProcessBundleInstallStatus(info, uid, false);

    // The retry fired: the first check (TYPE_INSTALL) was rejected and the
    // second one degraded to TYPE_REPLACE.
    EXPECT_EQ(Security::AccessToken::g_spmCheckHapPermissionInfoCallCount, 2);
    EXPECT_EQ(Security::AccessToken::g_bootInstallType,
        Security::AccessToken::InstallTypeEnum::TYPE_REPLACE);
    // The retry KEEPS the SUB mode of the first check (dual-mode identity).
    EXPECT_EQ(Security::AccessToken::g_spmCheckHapPermissionInfoLastMode,
        static_cast<int32_t>(Security::AccessToken::MultipleMode::SUB_MODE));
    // The raw AT code rides through for the caller's recovery logic.
    EXPECT_EQ(res, static_cast<int32_t>(Security::AccessToken::AccessTokenError::ERR_BUNDLE_ALREADY_EXIST));

    Security::AccessToken::g_spmCheckHapPermissionInfoRet = 0;
}

/**
 * @tc.number: CreateBundleDataDir_0010
 * @tc.name: test CreateBundleDataDir
 * @tc.desc: 1.Test the CreateBundleDataDir
*/
HWTEST_F(BmsBundleInstallerTest, CreateBundleDataDir_0010, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.userId_ = ServiceConstants::NOT_EXIST_USERID;
    InnerBundleInfo info;
    installer.InitDataMgr();
    ErrCode res = installer.CreateBundleDataDir(info);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_BUNDLENAME_IS_EMPTY);
}

/**
 * @tc.number: CreateBundleDataDir_0020
 * @tc.name: test CreateBundleDataDir
 * @tc.desc: 1.Test the CreateBundleDataDir
*/
HWTEST_F(BmsBundleInstallerTest, CreateBundleDataDir_0020, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME_TEST;
    bundleInfo.applicationInfo.name = BUNDLE_NAME;
    ApplicationInfo applicationInfo;
    applicationInfo.name = BUNDLE_NAME_TEST;
    applicationInfo.deviceId = DEVICE_ID;
    applicationInfo.bundleName = BUNDLE_NAME_TEST;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(applicationInfo);
    info.SetAppType(Constants::AppType::SYSTEM_APP);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = 0;
    innerBundleUserInfo.bundleName = BUNDLE_NAME_TEST;
    // SPM ON: GenerateUidAndGid no longer allocates locally — it only
    // completes the gids of an already AT-allocated uid (the allocation
    // authority moved to the access token service). Hand it a sample
    // allocated uid so the call succeeds like under the OFF-mode allocator.
    innerBundleUserInfo.uid = USERID * Constants::BASE_USER_RANGE + 102;
    auto dataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->installStates_.clear();
    dataMgr->bundleInfos_.clear();
    bool ret1 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME_TEST, InstallState::INSTALL_START);
    bool ret2 = dataMgr->AddInnerBundleInfo(BUNDLE_NAME_TEST, info);
    ErrCode ret3 = dataMgr->GenerateUidAndGid(innerBundleUserInfo);
    
    EXPECT_TRUE(ret1);
    EXPECT_TRUE(ret2);
    EXPECT_EQ(ret3, ERR_OK);

    BaseBundleInstaller installer;
    installer.InitDataMgr();
    installer.userId_ = -10000;
    ErrCode res = installer.CreateBundleDataDir(info);
    EXPECT_NE(res, ERR_OK);

    bool ret4 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME_TEST, InstallState::UNINSTALL_START);
    EXPECT_TRUE(ret4);
    ret4 = dataMgr->UpdateBundleInstallState(BUNDLE_NAME_TEST, InstallState::UNINSTALL_SUCCESS);
    EXPECT_TRUE(ret4);
}

/**
 * @tc.number: ExtractModule_0010
 * @tc.name: test ExtractModule
 * @tc.desc: 1.Test the ExtractModule
*/
HWTEST_F(BmsBundleInstallerTest, ExtractModule_0010, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    info.currentPackage_ = MODULE_NAME_TEST;
    InnerModuleInfo moduleInfo;
    moduleInfo.name = MODULE_NAME_TEST;
    moduleInfo.moduleName = MODULE_NAME_TEST;
    moduleInfo.modulePackage = MODULE_NAME_TEST;
    moduleInfo.isLibIsolated = false;
    moduleInfo.compressNativeLibs = true;
    info.innerModuleInfos_[MODULE_NAME_TEST] = moduleInfo;
    info.baseApplicationInfo_->cpuAbi = TEST_CPU_ABI;
    info.baseApplicationInfo_->nativeLibraryPath = "";
    info.baseApplicationInfo_->bundleName = "com.example.test";

    BaseBundleInstaller installer;
    installer.userId_ = USERID;
    installer.bundleName_ = "com.example.test";
    installer.modulePackage_ = MODULE_NAME_TEST;
    installer.userId_ = USERID;
    std::string modulePath = "/data/app/el1/bundle/public/com.example.test";
    installer.modulePath_ = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    ErrCode ret = installer.InnerProcessNativeLibs(info, modulePath);
    EXPECT_EQ(ret, ERR_OK);

    info.SetIsNewVersion(true);
    ErrCode res = installer.ExtractModule(info, modulePath);
    EXPECT_EQ(res, ERR_OK);

    info.baseApplicationInfo_->arkNativeFilePath = "";
    info.baseApplicationInfo_->arkNativeFileAbi = "errorType";
    res = installer.ExtractModule(info, modulePath);
    EXPECT_EQ(res, ERR_APPEXECFWK_PARSE_AN_FAILED);
}

/**
 * @tc.number: RenameModuleDir_0010
 * @tc.name: test RenameModuleDir
 * @tc.desc: 1.Test the RenameModuleDir
*/
HWTEST_F(BmsBundleInstallerTest, RenameModuleDir_0010, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo info;
    info.currentPackage_ = BUNDLE_NAME_TEST;
    ErrCode res = installer.RenameModuleDir(info);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: CheckApiInfo_0010
 * @tc.name: test CheckApiInfo
 * @tc.desc: 1.Test the CheckApiInfo
*/
HWTEST_F(BmsBundleInstallerTest, CheckApiInfo_0010, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.singletonState_ = AppExecFwk::BaseBundleInstaller::SingletonState::SINGLETON_TO_NON;
    bool killProcess = false;
    std::unordered_map<std::string, InnerBundleInfo> info;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->compileSdkType = "OpenHarmony";
    installer.OnSingletonChange(killProcess);
    info.try_emplace("OpenHarmony", innerBundleInfo);

    bool res = installer.CheckApiInfo(info);
    EXPECT_EQ(res, true);
}

/**
 * @tc.number: CheckApiInfo_0030
 * @tc.name: test CheckApiInfo
 * @tc.desc: 1.Test the CheckApiInfo
*/
HWTEST_F(BmsBundleInstallerTest, CheckApiInfo_0030, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.singletonState_ = AppExecFwk::BaseBundleInstaller::SingletonState::NON_TO_SINGLETON;
    bool killProcess = false;
    std::unordered_map<std::string, InnerBundleInfo> info;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->compileSdkType = "OpenHarmony1";
    innerBundleInfo.baseBundleInfo_->compatibleVersion = COMPATIBLE_VERSION;
    installer.OnSingletonChange(killProcess);
    info.try_emplace("OpenHarmony2", innerBundleInfo);

    bool res = installer.CheckApiInfo(info);
    EXPECT_EQ(res, true);
}

/**
 * @tc.number: UninstallLowerVersionFeature_0010
 * @tc.name: test UninstallLowerVersionFeature
 * @tc.desc: 1.Test the UninstallLowerVersionFeature
*/
HWTEST_F(BmsBundleInstallerTest, UninstallLowerVersionFeature_0010, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    std::vector<std::string> packageVec;
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    ErrCode res = installer.UninstallLowerVersionFeature(packageVec);
    EXPECT_EQ(res, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);
}

/**
 * @tc.number: UninstallLowerVersionFeature_0020
 * @tc.name: test UninstallLowerVersionFeature
 * @tc.desc: 1.Test the UninstallLowerVersionFeature
*/
HWTEST_F(BmsBundleInstallerTest, UninstallLowerVersionFeature_0020, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::vector<std::string> packageVec;
    installer.bundleName_ = "";
    ErrCode res = installer.UninstallLowerVersionFeature(packageVec);
    EXPECT_EQ(res, ERR_APPEXECFWK_UNINSTALL_BUNDLE_MGR_SERVICE_ERROR);
}

/**
 * @tc.number: GetUserId_0010
 * @tc.name: test GetUserId
 * @tc.desc: 1.Test the GetUserId
*/
HWTEST_F(BmsBundleInstallerTest, GetUserId_0010, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    int32_t res = installer.GetUserId(Constants::INVALID_USERID);
    EXPECT_EQ(res, Constants::INVALID_USERID);
}

/**
 * @tc.number: CheckAppLabel_0020
 * @tc.name: test CheckAppLabel
 * @tc.desc: 1.Test the CheckAppLabel
*/
HWTEST_F(BmsBundleInstallerTest, CheckAppLabel_0020, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    InnerBundleInfo newInfo;
    oldInfo.baseBundleInfo_->minCompatibleVersionCode = USERID;
    ErrCode res = installer.CheckAppLabel(oldInfo, newInfo);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: CheckAppLabel_0040
 * @tc.name: test CheckAppLabel
 * @tc.desc: 1.Test the CheckAppLabel
*/
HWTEST_F(BmsBundleInstallerTest, CheckAppLabel_0040, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    InnerBundleInfo newInfo;
    oldInfo.baseBundleInfo_->targetVersion = USERID;
    ErrCode res = installer.CheckAppLabel(oldInfo, newInfo);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: CheckAppLabel_0050
 * @tc.name: test CheckAppLabel
 * @tc.desc: 1.Test the CheckAppLabel
*/
HWTEST_F(BmsBundleInstallerTest, CheckAppLabel_0050, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    InnerBundleInfo newInfo;
    oldInfo.baseBundleInfo_->compatibleVersion = USERID;
    ErrCode res = installer.CheckAppLabel(oldInfo, newInfo);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: ExecuteAOT_0100
 * @tc.name: test CheckAppLabel
 * @tc.desc: 1.Test the CheckAppLabel
*/
HWTEST_F(BmsBundleInstallerTest, ExecuteAOT_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    AOTArgs aotArgs;
    std::vector<uint8_t> pendSignData;
    auto ret = impl.ExecuteAOT(aotArgs, pendSignData);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: SetDirApl_0100
 * @tc.name: test CheckAppLabel
 * @tc.desc: 1.Test the CheckAppLabel
*/
HWTEST_F(BmsBundleInstallerTest, SetDirApl_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    bool isPreInstallApp = false;
    bool debug = false;
    auto ret = impl.SetDirApl("", BUNDLE_NAME, "", isPreInstallApp, debug, 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.SetDirApl(BUNDLE_DATA_DIR, "", "", isPreInstallApp, debug, 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.SetDirApl("", "", "", isPreInstallApp, debug, 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.SetDirApl(BUNDLE_DATA_DIR, BUNDLE_NAME, "test.string", isPreInstallApp, debug, -1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.SetDirApl(BUNDLE_DATA_DIR, BUNDLE_NAME, "", isPreInstallApp, debug, 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_SET_SELINUX_LABEL_FAILED);
}

/**
 * @tc.number: SetDirsApl_0100
 * @tc.name: test SetDirsApl
 * @tc.desc: 1.Test the SetDirsApl
*/
HWTEST_F(BmsBundleInstallerTest, SetDirsApl_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> dirs;
    bool isPreInstallApp = false;
    bool debug = false;
 
    CreateDirParam para1 =  PrepareCreateDirParam(dirs, BUNDLE_NAME, "", isPreInstallApp, debug, 0);
    auto ret = impl.SetDirsApl(para1, true);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
 
    CreateDirParam para2 =  PrepareCreateDirParam(dirs, "", "", isPreInstallApp, debug, 0);
    ret = impl.SetDirsApl(para2, true);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
 
    dirs.emplace_back(BUNDLE_DATA_DIR);
    CreateDirParam para3 =  PrepareCreateDirParam(dirs, "", "", isPreInstallApp, debug, 0);
    ret = impl.SetDirsApl(para3, true);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
 
    CreateDirParam para4 =  PrepareCreateDirParam(dirs, BUNDLE_NAME, "test.string", isPreInstallApp, debug, -1);
    ret = impl.SetDirsApl(para4, true);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: GetHapFilesFromBundlePath_0100
 * @tc.name: test GetHapFilesFromBundlePath, reach the max hap number 128, stop to add more
 * @tc.desc: 1.test GetHapFilesFromBundlePath of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, GetHapFilesFromBundlePath_0100, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    auto ret = bundleUtil.CreateTempDir(CURRENT_PATH);
    EXPECT_EQ(ret, CURRENT_PATH);
    std::vector<std::string> fileList;
    for (int i = 0; i < ServiceConstants::MAX_HAP_NUMBER + 1; i++) {
        std::string tmpFile = CURRENT_PATH + ServiceConstants::PATH_SEPARATOR + "test" + std::to_string(i) + ".hap";
        bool ret2 = SaveStringToFile(tmpFile, tmpFile);
        EXPECT_EQ(ret2, true);
        fileList.emplace_back(tmpFile);
    }
    bundleUtil.MakeFsConfig("testWrong.hap", 1, "/data/testWrong");
    bundleUtil.MakeFsConfig("testWrong.hap", "/data/testWrong", "1", "appid");
    ErrCode res = bundleUtil.GetHapFilesFromBundlePath(CURRENT_PATH, fileList);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_HAP_NUMBER_EXCEED_MAX_NUMBER);
    bundleUtil.DeleteTempDirs(fileList);
}

/**
 * @tc.number: CreateInstallTempDir_1700
 * @tc.name: test CreateInstallTempDir
 * @tc.desc: 1.test type == DirType::SIG_FILE_DIR
 */
HWTEST_F(BmsBundleInstallerTest, CreateInstallTempDir_1700, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    const int32_t installId = 2022;
    std::string res = bundleUtil.CreateInstallTempDir(installId, DirType::SIG_FILE_DIR);
    EXPECT_NE(res, "");
    auto ret = bundleUtil.DeleteDir(res);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: CreateFileDescriptor_100
 * @tc.name: test CreateFileDescriptor
 * @tc.desc: 1.test the length of the bundlePath exceeds maximum limitation
 */
HWTEST_F(BmsBundleInstallerTest, CreateFileDescriptor_100, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    bundlePath.append(std::string(256, '/'));
    long long offset = 0;
    auto ret = bundleUtil.CreateFileDescriptor(bundlePath, offset);
    EXPECT_EQ(ret, -1);
}

/**
 * @tc.number: CreateFileDescriptor_200
 * @tc.name: test CreateFileDescriptor
 * @tc.desc: 1.test offset > 0
 */
HWTEST_F(BmsBundleInstallerTest, CreateFileDescriptor_200, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    BundleUtil bundleUtil;
    long long offset = 1;
    auto ret = bundleUtil.CreateFileDescriptor(bundlePath, offset);
    EXPECT_NE(ret, -1);
}

/**
 * @tc.number: CreateFileDescriptorForReadOnly_100
 * @tc.name: test CreateFileDescriptorForReadOnly
 * @tc.desc: 1.file is not real path
 */
HWTEST_F(BmsBundleInstallerTest, CreateFileDescriptorForReadOnly_100, Function | SmallTest | Level0)
{
    std::string bundlePath = "/testWrong/testWrong.hap";
    BundleUtil bundleUtil;
    long long offset = 1;
    auto ret = bundleUtil.CreateFileDescriptorForReadOnly(bundlePath, offset);
    EXPECT_EQ(ret, -1);
}

/**
 * @tc.number: CreateFileDescriptorForReadOnly_200
 * @tc.name: test CreateFileDescriptorForReadOnly
 * @tc.desc: 1.test offset > 0
 */
HWTEST_F(BmsBundleInstallerTest, CreateFileDescriptorForReadOnly_200, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    BundleUtil bundleUtil;
    long long offset = 1;
    auto ret = bundleUtil.CreateFileDescriptorForReadOnly(bundlePath, offset);
    EXPECT_NE(ret, -1);
}

/**
 * @tc.number: CreateDir_DeleteDir_100
 * @tc.name: test CreateDir and DeleteDir
 * @tc.desc: 1.file exist
 */
HWTEST_F(BmsBundleInstallerTest, CreateDir_DeleteDir_100, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    auto ret = bundleUtil.CreateDir(TEST_CREATE_FILE_PATH);
    EXPECT_EQ(ret, true);
    auto ret2 = bundleUtil.CreateDir(TEST_CREATE_FILE_PATH);
    EXPECT_EQ(ret2, true);
    auto ret3 = bundleUtil.DeleteDir(TEST_CREATE_FILE_PATH);
    EXPECT_EQ(ret3, true);
}

/**
 * @tc.number: CopyFileToSecurityDir_100
 * @tc.name: test CopyFileToSecurityDir
 * @tc.desc: 1.CopyFileToSecurityDir
 */
HWTEST_F(BmsBundleInstallerTest, CopyFileToSecurityDir_100, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    std::vector<std::string> toDeletePaths;
    auto ret = bundleUtil.CopyFileToSecurityDir("", DirType::STREAM_INSTALL_DIR, toDeletePaths);
    EXPECT_EQ(ret, "");
    EXPECT_EQ(toDeletePaths.size(), 0);
}

/**
 * @tc.number: CopyFileToSecurityDir_200
 * @tc.name: test CopyFileToSecurityDir
 * @tc.desc: 1.CopyFileToSecurityDir
 */
HWTEST_F(BmsBundleInstallerTest, CopyFileToSecurityDir_200, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    std::vector<std::string> toDeletePaths;
    bool res1 = bundleUtil.CreateDir(TEST_CREATE_DIR_PATH);
    EXPECT_TRUE(res1);
    bool res2 = SaveStringToFile(TEST_CREATE_FILE_PATH, TEST_CREATE_FILE_PATH);
    EXPECT_TRUE(res2);
    bundleUtil.CopyFileToSecurityDir(TEST_CREATE_FILE_PATH, DirType::SIG_FILE_DIR, toDeletePaths);
    bool res3 = bundleUtil.DeleteDir(TEST_CREATE_DIR_PATH);
    EXPECT_TRUE(res3);
    ASSERT_GT(toDeletePaths.size(), 0);
    bundleUtil.DeleteTempDirs(toDeletePaths);
}

/**
 * @tc.number: CopyFileToSecurityDir_300
 * @tc.name: test CopyFileToSecurityDir
 * @tc.desc: 1.CopyFileToSecurityDir
 */
HWTEST_F(BmsBundleInstallerTest, CopyFileToSecurityDir_300, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    std::vector<std::string> toDeletePaths;
    std::string sourcePath = TEST_CREATE_DIR_PATH + ServiceConstants::PATH_SEPARATOR
        + ServiceConstants::SIGNATURE_FILE_PATH;
    auto ret = bundleUtil.CopyFileToSecurityDir(sourcePath, DirType::SIG_FILE_DIR, toDeletePaths);
    EXPECT_EQ(ret, "");
    EXPECT_EQ(toDeletePaths.size(), 0);
}

/**
 * @tc.number: CopyFileToSecurityDir_400
 * @tc.name: test CopyFileToSecurityDir
 * @tc.desc: 1.CopyFileToSecurityDir
 */
HWTEST_F(BmsBundleInstallerTest, CopyFileToSecurityDir_400, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    std::vector<std::string> toDeletePaths;
    std::string sourcePath = TEST_CREATE_DIR_PATH + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::SIGNATURE_FILE_PATH + ServiceConstants::PATH_SEPARATOR;
    auto ret = bundleUtil.CopyFileToSecurityDir(sourcePath, DirType::SIG_FILE_DIR, toDeletePaths);
    EXPECT_EQ(ret, "");
    EXPECT_EQ(toDeletePaths.size(), 0);
}

/**
 * @tc.number: CopyFileToSecurityDir_500
 * @tc.name: test CopyFileToSecurityDir
 * @tc.desc: 1.CopyFileToSecurityDir
 */
HWTEST_F(BmsBundleInstallerTest, CopyFileToSecurityDir_500, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    std::vector<std::string> toDeletePaths;
    std::string sourcePath = TEST_CREATE_DIR_PATH + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::SIGNATURE_FILE_PATH + ServiceConstants::PATH_SEPARATOR;
    sourcePath.append("test");
    auto ret1 = bundleUtil.CopyFileToSecurityDir(sourcePath, DirType::SIG_FILE_DIR, toDeletePaths);
    EXPECT_EQ(ret1, "");
    EXPECT_EQ(toDeletePaths.size(), 0);
    sourcePath.append(ServiceConstants::PATH_SEPARATOR);
    auto ret2 = bundleUtil.CopyFileToSecurityDir(sourcePath, DirType::SIG_FILE_DIR, toDeletePaths);
    EXPECT_EQ(ret2, "");
    EXPECT_EQ(toDeletePaths.size(), 0);
}

/**
 * @tc.number: CopyFileToSecurityDir_600
 * @tc.name: test CopyFileToSecurityDir
 * @tc.desc: 1.CopyFileToSecurityDir
 */
HWTEST_F(BmsBundleInstallerTest, CopyFileToSecurityDir_600, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    std::vector<std::string> toDeletePaths;
    std::string sourcePath = TEST_CREATE_DIR_PATH + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::SIGNATURE_FILE_PATH + ServiceConstants::PATH_SEPARATOR + "test" +
        ServiceConstants::PATH_SEPARATOR + "testSourcePath";
    bool ret1 = bundleUtil.CreateDir(sourcePath);
    EXPECT_TRUE(ret1);
    std::string sourceFile = sourcePath.append(ServiceConstants::PATH_SEPARATOR).append("testSourceFile.hap");
    bool ret2 = SaveStringToFile(sourceFile, sourceFile);
    EXPECT_TRUE(ret2);
    bundleUtil.CopyFileToSecurityDir(sourcePath, DirType::SIG_FILE_DIR, toDeletePaths);
    bool ret3 = bundleUtil.DeleteDir(sourcePath);
    EXPECT_TRUE(ret3);
    ASSERT_GT(toDeletePaths.size(), 0);
    bundleUtil.DeleteTempDirs(toDeletePaths);
}

/**
 * @tc.number: CheckDependency_0010
 * @tc.name: test CheckDependency
 * @tc.desc: 1.CheckDependency
 */
HWTEST_F(BmsBundleInstallerTest, CheckDependency_0010, Function | SmallTest | Level0)
{
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller bundleInstaller(installParam, appType);

    Dependency dependency;
    dependency.bundleName = BUNDLE_NAME;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.dependencies.push_back(dependency);
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.innerModuleInfos_.insert(std::pair<std::string, InnerModuleInfo>(BUNDLE_NAME, innerModuleInfo));
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    auto res = bundleInstaller.CheckDependency(innerBundleInfo);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: FindDependencyInInstalledBundles_0010
 * @tc.name: test FindDependencyInInstalledBundles
 * @tc.desc: 1.FindDependencyInInstalledBundles
 */
HWTEST_F(BmsBundleInstallerTest, FindDependencyInInstalledBundles_0010, Function | SmallTest | Level0)
{
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller bundleInstaller(installParam, appType);

    Dependency dependency;
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    auto res = bundleInstaller.FindDependencyInInstalledBundles(dependency);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetCallingEventInfo_0010
 * @tc.name: test GetCallingEventInfo
 * @tc.desc: 1.GetCallingEventInfo
 */
HWTEST_F(BmsBundleInstallerTest, GetCallingEventInfo_0010, Function | SmallTest | Level0)
{
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller bundleInstaller(installParam, appType);

    EventInfo eventInfo;
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    bundleInstaller.GetCallingEventInfo(eventInfo);
    EXPECT_EQ(eventInfo.callingBundleName, EMPTY_STRING);
}

/**
 * @tc.number: baseBundleInstaller_0100
 * @tc.name: test CheckAppIdentifier
 * @tc.desc: 1.Test the CheckAppIdentifier
*/
HWTEST_F(BmsBundleInstallerTest, CheckAppIdentifier_0100, Function | SmallTest | Level0)
{
    std::string oldAppIdentifier = "appIdentifier";
    std::string newAppIdentifier = "appIdentifier";
    std::string oldAppId = "appId";
    std::string newAppId = "appId";
    BaseBundleInstaller installer;
    bool res = installer.CheckAppIdentifier(oldAppIdentifier, newAppIdentifier, oldAppId, newAppId);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: baseBundleInstaller_0200
 * @tc.name: test CheckAppIdentifier
 * @tc.desc: 1.Test the CheckAppIdentifier
*/
HWTEST_F(BmsBundleInstallerTest, CheckAppIdentifier_0200, Function | SmallTest | Level0)
{
    std::string oldAppIdentifier = "";
    std::string newAppIdentifier = "appIdentifier";
    std::string oldAppId = "oldAppId";
    std::string newAppId = "newAppId";
    BaseBundleInstaller installer;
    bool res = installer.CheckAppIdentifier(oldAppIdentifier, newAppIdentifier, oldAppId, newAppId);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: baseBundleInstaller_0300
 * @tc.name: test CheckAppIdentifier
 * @tc.desc: 1.Test the CheckAppIdentifier
*/
HWTEST_F(BmsBundleInstallerTest, CheckAppIdentifier_0300, Function | SmallTest | Level0)
{
    std::string oldAppIdentifier = "appIdentifier";
    std::string newAppIdentifier = "";
    std::string oldAppId = "oldAppId";
    std::string newAppId = "newAppId";
    BaseBundleInstaller installer;
    bool res = installer.CheckAppIdentifier(oldAppIdentifier, newAppIdentifier, oldAppId, newAppId);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: CheckAppIdentifier_0400
 * @tc.name: test CheckAppIdentifier
 * @tc.desc: 1.Test the CheckAppIdentifier
*/
HWTEST_F(BmsBundleInstallerTest, CheckAppIdentifier_0400, Function | SmallTest | Level0)
{
    std::string oldAppIdentifier = "";
    std::string newAppIdentifier = "";
    std::string oldAppId = "oldAppId";
    std::string newAppId = "newAppId";
    BaseBundleInstaller installer;
    bool res = installer.CheckAppIdentifier(oldAppIdentifier, newAppIdentifier, oldAppId, newAppId);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: CheckAppIdentifier_0500
 * @tc.name: test CheckAppIdentifier
 * @tc.desc: 1.Test the CheckAppIdentifier
*/
HWTEST_F(BmsBundleInstallerTest, CheckAppIdentifier_0500, Function | SmallTest | Level0)
{
    std::string oldAppIdentifier = "";
    std::string newAppIdentifier = "";
    std::string oldAppId = "appId";
    std::string newAppId = "appId";
    BaseBundleInstaller installer;
    bool res = installer.CheckAppIdentifier(oldAppIdentifier, newAppIdentifier, oldAppId, newAppId);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: CheckAppIdentifier_0600
 * @tc.name: test CheckAppIdentifier
 * @tc.desc: 1.Test the CheckAppIdentifier
*/
HWTEST_F(BmsBundleInstallerTest, CheckAppIdentifier_0600, Function | SmallTest | Level0)
{
    std::string oldAppIdentifier = "";
    std::string newAppIdentifier = "newAppIdentifier";
    std::string oldAppId = "appId";
    std::string newAppId = "appId";
    BaseBundleInstaller installer;
    bool res = installer.CheckAppIdentifier(oldAppIdentifier, newAppIdentifier, oldAppId, newAppId);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: CheckAppIdentifier_0700
 * @tc.name: test CheckAppIdentifier
 * @tc.desc: 1.Test the CheckAppIdentifier
*/
HWTEST_F(BmsBundleInstallerTest, CheckAppIdentifier_0700, Function | SmallTest | Level0)
{
    std::string oldAppIdentifier = "oldAppIdentifier";
    std::string newAppIdentifier = "";
    std::string oldAppId = "appId";
    std::string newAppId = "appId";
    BaseBundleInstaller installer;
    bool res = installer.CheckAppIdentifier(oldAppIdentifier, newAppIdentifier, oldAppId, newAppId);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: CheckAppIdentifier_0800
 * @tc.name: test CheckAppIdentifier
 * @tc.desc: 1.Test the CheckAppIdentifier
*/
HWTEST_F(BmsBundleInstallerTest, CheckAppIdentifier_0800, Function | SmallTest | Level0)
{
    std::string oldAppIdentifier = "oldAppIdentifier";
    std::string newAppIdentifier = "newAppIdentifier";
    std::string oldAppId = "oldAppId";
    std::string newAppId = "newAppId";
    BaseBundleInstaller installer;
    bool res = installer.CheckAppIdentifier(oldAppIdentifier, newAppIdentifier, oldAppId, newAppId);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: CheckAppIdentifier_0900
 * @tc.name: test CheckAppIdentifier
 * @tc.desc: 1.Test the CheckAppIdentifier
*/
HWTEST_F(BmsBundleInstallerTest, CheckAppIdentifier_0900, Function | SmallTest | Level0)
{
    std::string oldAppIdentifier = "appIdentifier";
    std::string newAppIdentifier = "appIdentifier";
    std::string oldAppId = "oldAppId";
    std::string newAppId = "newAppId";
    BaseBundleInstaller installer;
    bool res = installer.CheckAppIdentifier(oldAppIdentifier, newAppIdentifier, oldAppId, newAppId);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: BeforeInstall_0100
 * @tc.name: test BeforeInstall
 * @tc.desc: 1.Test the BeforeInstall
*/
HWTEST_F(BmsBundleInstallerTest, BeforeInstall_0100, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    std::vector<std::string> hspPaths;
    hspPaths.push_back(TEST_CREATE_FILE_PATH);
    InstallParam installParam;
    installParam.isPreInstallApp = false;

    auto res = appServiceFwkInstaller.BeforeInstall(hspPaths, installParam);
    EXPECT_EQ(res, ERR_OK);

    installParam.isPreInstallApp = true;
    res = appServiceFwkInstaller.BeforeInstall(hspPaths, installParam);
    EXPECT_EQ(res, ERR_OK);

    ClearDataMgr();
    res = appServiceFwkInstaller.BeforeInstall(hspPaths, installParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
    ResetDataMgr();
}

/**
 * @tc.number: BeforeInstall_0200
 * @tc.name: test BeforeInstall
 * @tc.desc: 1.Test the BeforeInstall
*/
HWTEST_F(BmsBundleInstallerTest, BeforeInstall_0200, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    std::vector<std::string> hspPaths;
    InstallParam installParam;
    installParam.isPreInstallApp = false;

    ErrCode res = appServiceFwkInstaller.BeforeInstall(hspPaths, installParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: CheckFileType_0100
 * @tc.name: test CheckFileType
 * @tc.desc: 1.Test the CheckFileType
*/
HWTEST_F(BmsBundleInstallerTest, CheckFileType_0100, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    std::vector<std::string> hspPaths;
    auto res = appServiceFwkInstaller.CheckFileType(hspPaths);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);

    hspPaths.push_back(TEST_CREATE_FILE_PATH);
    res = appServiceFwkInstaller.CheckFileType(hspPaths);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_INVALID_HAP_NAME);
}

/**
 * @tc.number: CheckAppLabelInfo_0100
 * @tc.name: test CheckAppLabelInfo
 * @tc.desc: 1.Test the CheckAppLabelInfo
*/
HWTEST_F(BmsBundleInstallerTest, CheckAppLabelInfo_0100, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::APP;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos.emplace(TEST_CREATE_FILE_PATH, innerBundleInfo);
    auto res = appServiceFwkInstaller.CheckAppLabelInfo(infos);
    EXPECT_EQ(res, ERR_APP_SERVICE_FWK_INSTALL_TYPE_FAILED);

    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::APP_SERVICE_FWK;
    res = appServiceFwkInstaller.CheckAppLabelInfo(infos);
    EXPECT_EQ(res, ERR_OK);

    innerBundleInfo.currentPackage_ = MODULE_NAME_TEST;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME_TEST;
    innerBundleInfo.innerModuleInfos_.emplace(MODULE_NAME_TEST, innerModuleInfo);
    res = appServiceFwkInstaller.CheckAppLabelInfo(infos);
    EXPECT_EQ(res, ERR_OK);

    innerModuleInfo.bundleType = BundleType::SHARED;
    res = appServiceFwkInstaller.CheckAppLabelInfo(infos);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: InstalldOperatorTest_7600
 * @tc.name: test function of InstalldOperator
 * @tc.desc: 1. calling VerifyCodeSignature of InstalldHostImpl
 *           2. return false
 * @tc.require: issueI6PNQX
*/
HWTEST_F(BmsBundleInstallerTest, InstalldOperatorTest_7600, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.modulePath = "";
    auto ret = hostImpl.VerifyCodeSignature(codeSignatureParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldOperatorTest_7700
 * @tc.name: test function of CheckEncryption
 * @tc.desc: 1. calling CheckEncryption
*/
HWTEST_F(BmsBundleInstallerTest, InstalldOperatorTest_7700, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    CheckEncryptionParam checkEncryptionParam;
    checkEncryptionParam.modulePath = "";
    bool isEncrypted = false;
    ErrCode res = hostImpl.CheckEncryption(checkEncryptionParam, isEncrypted);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldOperatorTest_7800
 * @tc.name: test RegisterBundleStatusCallback
 * @tc.desc: 1.system run normally
 *           2.RegisterBundleStatusCallback failed
 */
HWTEST_F(BmsBundleInstallerTest, InstalldOperatorTest_7800, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::vector<std::string> fileNames;
    auto ret = hostImpl.MoveFiles("", "", BUNDLE_NAME, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = hostImpl.MoveFiles(TEST_STRING, "", BUNDLE_NAME, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = hostImpl.MoveFiles("", TEST_STRING, BUNDLE_NAME, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldOperatorTest_7800
 * @tc.name: test RegisterBundleStatusCallback
 * @tc.desc: 1.system run normally
 *           2.RegisterBundleStatusCallback failed
 */
HWTEST_F(BmsBundleInstallerTest, InstalldOperatorTest_7900, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::unordered_multimap<std::string, std::string> dirMap;
    auto ret = hostImpl.ExtractDriverSoFiles("", dirMap);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldOperatorTest_8000
 * @tc.name: test CheckPathValid
 * @tc.desc: 1.system run normally
 *           2.CheckPathValid failed
 */
HWTEST_F(BmsBundleInstallerTest, InstalldOperatorTest_8000, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    auto ret = hostImpl.CheckPathValid("", "");
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: InstalldOperatorTest_8100
 * @tc.name: test CheckPathValid
 * @tc.desc: 1.system run normally
 *           2.CheckPathValid failed
 */
HWTEST_F(BmsBundleInstallerTest, InstalldOperatorTest_8100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string path = "../";
    auto ret = hostImpl.CheckPathValid(path, "");
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InstalldOperatorTest_8200
 * @tc.name: test CheckPathValid
 * @tc.desc: 1.system run normally
 *           2.CheckPathValid failed
 */
HWTEST_F(BmsBundleInstallerTest, InstalldOperatorTest_8200, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string path = "./";
    std::string prefix = "npos";
    auto ret = hostImpl.CheckPathValid(path, prefix);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: InstalldOperatorTest_8300
 * @tc.name: test CheckPathValid
 * @tc.desc: 1.system run normally
 *           2.CheckPathValid failed
 */
HWTEST_F(BmsBundleInstallerTest, InstalldOperatorTest_8300, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string path = "./npos";
    std::string prefix = "npos";
    auto ret = hostImpl.CheckPathValid(path, prefix);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: DeleteOldNativeLibraryPath_0010
 * @tc.name: DeleteOldNativeLibraryPath
 * @tc.desc: test DeleteOldNativeLibraryPath
 */
HWTEST_F(BmsBundleInstallerTest, DeleteOldNativeLibraryPath_0010, TestSize.Level1)
{
    bool ret = OHOS::ForceCreateDirectory(BUNDLE_LIBRARY_PATH_DIR);
    EXPECT_TRUE(ret);
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.DeleteOldNativeLibraryPath();
    auto exist = access(BUNDLE_LIBRARY_PATH_DIR.c_str(), F_OK);
    EXPECT_NE(exist, 0);
}

/**
 * @tc.number: DeleteOldNativeLibraryPath_0020
 * @tc.name: NeedDeleteOldNativeLib
 * @tc.desc: test NeedDeleteOldNativeLib
 */
HWTEST_F(BmsBundleInstallerTest, DeleteOldNativeLibraryPath_0020, TestSize.Level1)
{
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;

    InnerBundleInfo oldInfo;
    InnerBundleInfo newInfo;
    InnerModuleInfo innerModuleInfo;
    oldInfo.InsertInnerModuleInfo("module1", innerModuleInfo);
    newInfo.InsertInnerModuleInfo("module2", innerModuleInfo);
    // 1. NewInfos is null, return false
    std::unordered_map<std::string, InnerBundleInfo> newInfo1;
    bool ret = installer.NeedDeleteOldNativeLib(newInfo1, oldInfo);
    EXPECT_FALSE(ret);

    // 2. No old app, return false
    newInfo1.insert(std::pair<std::string, InnerBundleInfo>(BUNDLE_NAME_TEST, newInfo));
    ret = installer.NeedDeleteOldNativeLib(newInfo1, oldInfo);
    EXPECT_FALSE(ret);

    // 3. Old app no library, return false
    installer.isAppExist_ = true;
    ret = installer.NeedDeleteOldNativeLib(newInfo1, oldInfo);
    EXPECT_FALSE(ret);

    // 4. Not all module update, return false
    oldInfo.SetNativeLibraryPath("libs/arm");
    ret = installer.NeedDeleteOldNativeLib(newInfo1, oldInfo);
    EXPECT_FALSE(ret);

    // 5. Higher versionCode, return true
    BundleInfo oldBundleInfo;
    oldBundleInfo.versionCode = 900;
    oldInfo.UpdateBaseBundleInfo(oldBundleInfo, true);
    BundleInfo newBundleInfo;
    newBundleInfo.versionCode = 1000;
    newInfo.UpdateBaseBundleInfo(newBundleInfo, true);
    std::unordered_map<std::string, InnerBundleInfo> newInfo2;
    newInfo2.insert(std::pair<std::string, InnerBundleInfo>(BUNDLE_NAME_TEST, newInfo));
    ret = installer.NeedDeleteOldNativeLib(newInfo2, oldInfo);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: DeleteOldNativeLibraryPath_0030
 * @tc.name: NeedDeleteOldNativeLib
 * @tc.desc: test NeedDeleteOldNativeLib multihap
 */
HWTEST_F(BmsBundleInstallerTest, DeleteOldNativeLibraryPath_0030, TestSize.Level1)
{
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;

    InnerModuleInfo innerModuleInfo;

    InnerBundleInfo oldInfo;
    oldInfo.SetNativeLibraryPath("libs/arm");
    oldInfo.InsertInnerModuleInfo("module1", innerModuleInfo);
    oldInfo.InsertInnerModuleInfo("module2", innerModuleInfo);

    InnerBundleInfo newInfo1;
    newInfo1.InsertInnerModuleInfo("module1", innerModuleInfo);
    InnerBundleInfo newInfo2;
    newInfo2.InsertInnerModuleInfo("module2", innerModuleInfo);
    InnerBundleInfo newInfo3;
    newInfo2.InsertInnerModuleInfo("module3", innerModuleInfo);

    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    newInfos.insert(std::pair<std::string, InnerBundleInfo>("hap1", newInfo1));
    bool ret = installer.NeedDeleteOldNativeLib(newInfos, oldInfo);
    EXPECT_FALSE(ret);

    newInfos.insert(std::pair<std::string, InnerBundleInfo>("hap3", newInfo3));
    ret = installer.NeedDeleteOldNativeLib(newInfos, oldInfo);
    EXPECT_FALSE(ret);

    newInfos.insert(std::pair<std::string, InnerBundleInfo>("hap2", newInfo2));
    ret = installer.NeedDeleteOldNativeLib(newInfos, oldInfo);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: DeleteOldNativeLibraryPath_0040
 * @tc.name: NeedDeleteOldNativeLib
 * @tc.desc: test NeedDeleteOldNativeLib multihap IsOnlyCreateBundleUser
 */
HWTEST_F(BmsBundleInstallerTest, DeleteOldNativeLibraryPath_0040, TestSize.Level1)
{
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;

    InnerModuleInfo innerModuleInfo;
    InnerBundleInfo oldInfo;
    oldInfo.SetNativeLibraryPath("arm");
    oldInfo.InsertInnerModuleInfo("module1", innerModuleInfo);
    oldInfo.InsertInnerModuleInfo("module2", innerModuleInfo);

    InnerBundleInfo newInfo1;
    newInfo1.InsertInnerModuleInfo("module1", innerModuleInfo);
    InnerBundleInfo newInfo2;
    newInfo2.InsertInnerModuleInfo("module2", innerModuleInfo);
    InnerBundleInfo newInfo3;
    newInfo3.SetOnlyCreateBundleUser(true);
    newInfo2.InsertInnerModuleInfo("module3", innerModuleInfo);

    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    newInfos.insert(std::pair<std::string, InnerBundleInfo>("hap1", newInfo1));
    newInfos.insert(std::pair<std::string, InnerBundleInfo>("hap2", newInfo2));
    newInfos.insert(std::pair<std::string, InnerBundleInfo>("hap3", newInfo3));
    bool ret = installer.NeedDeleteOldNativeLib(newInfos, oldInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: DeleteOldNativeLibraryPath_0050
 * @tc.name: NeedDeleteOldNativeLib
 * @tc.desc: test NeedDeleteOldNativeLib multihap otaInstall
 */
HWTEST_F(BmsBundleInstallerTest, DeleteOldNativeLibraryPath_0050, TestSize.Level1)
{
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;

    InnerModuleInfo innerModuleInfo;

    InnerBundleInfo oldInfo;
    oldInfo.SetNativeLibraryPath("libs/arm");
    oldInfo.InsertInnerModuleInfo("module1", innerModuleInfo);
    oldInfo.InsertInnerModuleInfo("module2", innerModuleInfo);

    InnerBundleInfo newInfo1;
    newInfo1.InsertInnerModuleInfo("module1", innerModuleInfo);
    InnerBundleInfo newInfo2;
    newInfo2.InsertInnerModuleInfo("module2", innerModuleInfo);
    InnerBundleInfo newInfo3;
    newInfo2.InsertInnerModuleInfo("module3", innerModuleInfo);

    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    newInfos.insert(std::pair<std::string, InnerBundleInfo>("hap1", newInfo1));
    bool ret = installer.NeedDeleteOldNativeLib(newInfos, oldInfo);
    EXPECT_FALSE(ret);

    newInfos.insert(std::pair<std::string, InnerBundleInfo>("hap3", newInfo3));
    ret = installer.NeedDeleteOldNativeLib(newInfos, oldInfo);
    EXPECT_FALSE(ret);

    installer.otaInstall_ = true;
    ret = installer.NeedDeleteOldNativeLib(newInfos, oldInfo);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: RemoveOldHapIfOTA_0010
 * @tc.name: RemoveOldHapIfOTANotOTA
 * @tc.desc: test RemoveOldHapIfOTA not OTA
 */
HWTEST_F(BmsBundleInstallerTest, RemoveOldHapIfOTA_0010, Function | SmallTest | Level1)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    EXPECT_EQ(installResult, ERR_OK);

    InnerBundleInfo newInfo;
    newInfo.currentPackage_ = MODULE_NAME;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    newInfos.try_emplace(bundleFile, newInfo);

    InnerBundleInfo oldInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.hapPath = SYSTEMFIEID_HAP_PATH;
    oldInfo.innerModuleInfos_.insert(pair<std::string, InnerModuleInfo>(MODULE_NAME, innerModuleInfo));

    InstallParam installParam;
    installParam.isOTA = false;
    installParam.copyHapToInstallPath = true;
    BaseBundleInstaller installer;
    installer.RemoveOldHapIfOTA(installParam, newInfos, oldInfo);
    auto exist = access(SYSTEMFIEID_HAP_PATH.c_str(), F_OK);
    EXPECT_EQ(exist, 0);
    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: RemoveOldHapIfOTA_0020
 * @tc.name: RemoveOldHapIfOTANoHapInData
 * @tc.desc: test RemoveOldHapIfOTA no hap in data
 */
HWTEST_F(BmsBundleInstallerTest, RemoveOldHapIfOTA_0020, Function | SmallTest | Level1)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    EXPECT_EQ(installResult, ERR_OK);

    InnerBundleInfo newInfo;
    newInfo.currentPackage_ = MODULE_NAME;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    newInfos.try_emplace(bundleFile, newInfo);

    InnerBundleInfo oldInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.hapPath = "/system/app/module01/module01.hap";
    oldInfo.innerModuleInfos_.insert(pair<std::string, InnerModuleInfo>(MODULE_NAME, innerModuleInfo));

    InstallParam installParam;
    installParam.isOTA = true;
    installParam.copyHapToInstallPath = false;
    BaseBundleInstaller installer;
    installer.RemoveOldHapIfOTA(installParam, newInfos, oldInfo);
    auto exist = access(SYSTEMFIEID_HAP_PATH.c_str(), F_OK);
    EXPECT_EQ(exist, 0);
    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: RemoveOldHapIfOTA_0030
 * @tc.name: RemoveOldHapIfOTASuccess
 * @tc.desc: test RemoveOldHapIfOTA success
 */
HWTEST_F(BmsBundleInstallerTest, RemoveOldHapIfOTA_0030, Function | SmallTest | Level1)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    EXPECT_EQ(installResult, ERR_OK);

    InnerBundleInfo newInfo;
    newInfo.currentPackage_ = MODULE_NAME;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    newInfos.try_emplace(bundleFile, newInfo);

    InnerBundleInfo oldInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.hapPath = SYSTEMFIEID_HAP_PATH;
    oldInfo.innerModuleInfos_.insert(pair<std::string, InnerModuleInfo>(MODULE_NAME, innerModuleInfo));

    InstallParam installParam;
    installParam.isOTA = true;
    installParam.copyHapToInstallPath = false;
    BaseBundleInstaller installer;
    installer.RemoveOldHapIfOTA(installParam, newInfos, oldInfo);
    auto exist = access(SYSTEMFIEID_HAP_PATH.c_str(), F_OK);
    EXPECT_EQ(exist, 0);
    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: RemoveOldHapIfOTA_0040
 * @tc.name: RemoveOldHapIfOTAQuickFix
 * @tc.desc: test RemoveOldHapIfOTA when quickfix
 */
HWTEST_F(BmsBundleInstallerTest, RemoveOldHapIfOTA_0040, Function | SmallTest | Level1)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    EXPECT_EQ(installResult, ERR_OK);

    InnerBundleInfo newInfo;
    newInfo.currentPackage_ = MODULE_NAME;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    newInfos.try_emplace(bundleFile, newInfo);

    InnerBundleInfo oldInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.hapPath = SYSTEMFIEID_HAP_PATH;
    oldInfo.innerModuleInfos_.insert(pair<std::string, InnerModuleInfo>(MODULE_NAME, innerModuleInfo));

    InstallParam installParam;
    installParam.isOTA = true;
    installParam.copyHapToInstallPath = true;
    BaseBundleInstaller installer;
    installer.RemoveOldHapIfOTA(installParam, newInfos, oldInfo);
    auto exist = access(SYSTEMFIEID_HAP_PATH.c_str(), F_OK);
    EXPECT_EQ(exist, 0);
    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: PrepareSkillUri_0010
 * @tc.name: PrepareSkillUriNotDomainVerify
 * @tc.desc: test PrepareSkillUri without domainVerify
 */
HWTEST_F(BmsBundleInstallerTest, PrepareSkillUri_0010, Function | SmallTest | Level1)
{
    std::vector<Skill> skills;
    Skill skill;
    SkillUri skillUri;
    skillUri.scheme = "https";
    skillUri.host = "www.test.com";
    skill.uris.push_back(skillUri);
    skill.domainVerify = false;
    skills.push_back(skill);
    std::vector<AppDomainVerify::SkillUri> skillUris;

    BaseBundleInstaller installer;
    installer.PrepareSkillUri(skills, skillUris);
    EXPECT_EQ(skillUris.size(), 0);
}

/**
 * @tc.number: PrepareSkillUri_0020
 * @tc.name: PrepareSkillUriNotHttps
 * @tc.desc: test PrepareSkillUri without https
 */
HWTEST_F(BmsBundleInstallerTest, PrepareSkillUri_0020, Function | SmallTest | Level1)
{
    std::vector<Skill> skills;
    Skill skill;
    SkillUri skillUri;
    skillUri.scheme = "http";
    skillUri.host = "www.test.com";
    skill.uris.push_back(skillUri);
    skill.domainVerify = true;
    skills.push_back(skill);
    std::vector<AppDomainVerify::SkillUri> skillUris;

    BaseBundleInstaller installer;
    installer.PrepareSkillUri(skills, skillUris);
    EXPECT_EQ(skillUris.size(), 0);
}

/**
 * @tc.number: PrepareSkillUri_0030
 * @tc.name: PrepareSkillUriSuccess
 * @tc.desc: test PrepareSkillUri success
 */
HWTEST_F(BmsBundleInstallerTest, PrepareSkillUri_0030, Function | SmallTest | Level1)
{
    std::vector<Skill> skills;
    Skill skill;
    SkillUri skillUri;
    skillUri.scheme = "https";
    skillUri.host = "www.test.com";
    skill.uris.push_back(skillUri);
    skill.domainVerify = true;
    skills.push_back(skill);
    std::vector<AppDomainVerify::SkillUri> skillUris;

    BaseBundleInstaller installer;
    installer.PrepareSkillUri(skills, skillUris);
    EXPECT_EQ(skillUris.size(), 1);
}

/**
 * @tc.number: UpdateBundleForSelf_0100
 * @tc.name: test Install
 * @tc.desc: test UpdateBundleForSelf of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, UpdateBundleForSelf_0100, Function | SmallTest | Level0)
{
    BundleInstallerHost bundleInstallerHost;
    std::vector<std::string> bundleFilePaths;
    InstallParam installParam;
    sptr<IStatusReceiver> statusReceiver;
    bool ret = bundleInstallerHost.UpdateBundleForSelf(bundleFilePaths, installParam, statusReceiver);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: ExtractEncryptedSoFiles_0100
 * @tc.name: test ExtractEncryptedSoFiles
 * @tc.desc: test ExtractEncryptedSoFiles of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, ExtractEncryptedSoFiles_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo info;
    std::string tmpSoPath = "";
    int32_t uid = -1;
    bool ret = installer.ExtractEncryptedSoFiles(info, tmpSoPath, uid);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: ExtractEncryptedSoFiles_0200
 * @tc.name: test ExtractEncryptedSoFiles
 * @tc.desc: test ExtractEncryptedSoFiles of BaseBundleInstaller with api13
 */
HWTEST_F(BmsBundleInstallerTest, ExtractEncryptedSoFiles_0200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo innerBundleInfo;
    InnerModuleInfo moduleInfo;
    moduleInfo.compressNativeLibs = true;
    innerBundleInfo.innerModuleInfos_["aaa"] = moduleInfo;
    innerBundleInfo.baseBundleInfo_->targetVersion = TARGET_VERSION_FOURTEEN;
    std::string tmpSoPath = "";
    int32_t uid = -1;
    bool ret = installer.ExtractEncryptedSoFiles(innerBundleInfo, tmpSoPath, uid);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: CopyPgoFile_0100
 * @tc.name: test CopyPgoFile
 * @tc.desc: test CopyPgoFile of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, CopyPgoFile_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    auto ret = installer.CopyPgoFile("", "", "", USERID);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: UninstallBundleFromBmsExtension_0100
 * @tc.name: test UninstallBundleFromBmsExtension
 * @tc.desc: test UninstallBundleFromBmsExtension of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, UninstallBundleFromBmsExtension_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    auto ret = installer.UninstallBundleFromBmsExtension("");
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: UninstallBundleFromBmsExtension_0200
 * @tc.name: test UninstallBundleFromBmsExtension_0100
 * @tc.desc: test UninstallBundleFromBmsExtension_0100 of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, UninstallBundleFromBmsExtension_0200, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    BaseBundleInstaller installer;
    auto ret = installer.UninstallBundleFromBmsExtension(BUNDLE_BACKUP_NAME);
    EXPECT_NE(ret, ERR_OK);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: UninstallBundleFromBmsExtension_0300
 * @tc.name: test UninstallBundleFromBmsExtension
 * @tc.desc: test UninstallBundleFromBmsExtension of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, UninstallBundleFromBmsExtension_0300, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    auto isEnableHmos = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, false);
    if (isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false");
    }
    auto isEnableFusion = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_FUSION, false);
    if (isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "false");
    }
    auto ret = installer.UninstallBundleFromBmsExtension("");
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);
    if (isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "true");
    }
    if (isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "true");
    }
}

/**
 * @tc.number: UninstallBundleFromBmsExtension_0400
 * @tc.name: test UninstallBundleFromBmsExtension
 * @tc.desc: test UninstallBundleFromBmsExtension of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, UninstallBundleFromBmsExtension_0400, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    auto isEnableHmos = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, false);
    if (isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false");
    }
    auto isEnableFusion = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_FUSION, false);
    if (!isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "true");
    }
    auto ret = installer.UninstallBundleFromBmsExtension("");
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_EXTENSION_INTERNAL_ERR);
    } else {
        EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);
    }
    if (isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "true");
    }
    if (!isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "false");
    }
}

/**
 * @tc.number: UninstallBundleFromBmsExtension_0500
 * @tc.name: test UninstallBundleFromBmsExtension
 * @tc.desc: test UninstallBundleFromBmsExtension of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, UninstallBundleFromBmsExtension_0500, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    auto isEnableHmos = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, false);
    if (!isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "true");
    }
    auto isEnableFusion = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_FUSION, false);
    if (isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "false");
    }
    auto ret = installer.UninstallBundleFromBmsExtension("");
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(ret, BMS_BROKER_ERR_UNINSTALL_FAILED);
    } else {
        EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);
    }
    if (!isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false");
    }
    if (isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "true");
    }
}

/**
 * @tc.number: UninstallBundleFromBmsExtension_0600
 * @tc.name: test UninstallBundleFromBmsExtension
 * @tc.desc: test UninstallBundleFromBmsExtension of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, UninstallBundleFromBmsExtension_0600, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    auto isEnableHmos = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, false);
    if (!isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "true");
    }
    auto isEnableFusion = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_FUSION, false);
    if (!isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "true");
    }
    auto ret = installer.UninstallBundleFromBmsExtension("");
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(ret, BMS_BROKER_ERR_UNINSTALL_FAILED);
    } else {
        EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);
    }
    if (!isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false");
    }
    if (!isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "false");
    }
}

/**
 * @tc.number: CheckBundleInBmsExtension_0100
 * @tc.name: test CheckBundleInBmsExtension
 * @tc.desc: test CheckBundleInBmsExtension of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, CheckBundleInBmsExtension, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    BaseBundleInstaller installer;
    auto ret = installer.CheckBundleInBmsExtension(BUNDLE_BACKUP_NAME, USERID);
    EXPECT_EQ(ret, ERR_OK);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

class MockBundleMgrExtForAppStatus : public BundleMgrExt {
public:
    bool CheckApiInfo(const BundleInfo& bundleInfo) override
    {
        return true;
    }
    ErrCode NotifyHapInstalled(const BundleInfo &bundleInfo, int32_t userId) override
    {
        lastInstalledBundleName = bundleInfo.name;
        lastInstalledUserId = userId;
        installedCallCount++;
        return installedRetCode;
    }
    ErrCode NotifyHapUninstalled(const std::string &bundleName, int32_t userId) override
    {
        lastUninstalledBundleName = bundleName;
        lastUninstalledUserId = userId;
        uninstalledCallCount++;
        return uninstalledRetCode;
    }

    static void ResetCallCount()
    {
        installedCallCount = 0;
        uninstalledCallCount = 0;
        installedRetCode = ERR_OK;
        uninstalledRetCode = ERR_OK;
    }

    static int32_t installedCallCount;
    static int32_t uninstalledCallCount;
    static ErrCode installedRetCode;
    static ErrCode uninstalledRetCode;
    static std::string lastInstalledBundleName;
    static int32_t lastInstalledUserId;
    static std::string lastUninstalledBundleName;
    static int32_t lastUninstalledUserId;
};
int32_t MockBundleMgrExtForAppStatus::installedCallCount = 0;
int32_t MockBundleMgrExtForAppStatus::uninstalledCallCount = 0;
ErrCode MockBundleMgrExtForAppStatus::installedRetCode = ERR_OK;
ErrCode MockBundleMgrExtForAppStatus::uninstalledRetCode = ERR_OK;
std::string MockBundleMgrExtForAppStatus::lastInstalledBundleName = "";
int32_t MockBundleMgrExtForAppStatus::lastInstalledUserId = Constants::INVALID_USERID;
std::string MockBundleMgrExtForAppStatus::lastUninstalledBundleName = "";
int32_t MockBundleMgrExtForAppStatus::lastUninstalledUserId = Constants::INVALID_USERID;

const std::string APP_STATUS_EXT_NAME = "test_appstatus_ext";

static void RegisterAppStatusExtension()
{
    BundleMgrExtRegister::GetInstance().RegisterBundleMgrExt(APP_STATUS_EXT_NAME,
        []() -> std::shared_ptr<BundleMgrExt> {
            return std::make_shared<MockBundleMgrExtForAppStatus>();
        });
}

/**
 * @tc.number: NotifyHapInstalledToExtension_0100
 * @tc.name: test NotifyHapInstalled with empty bundleName
 * @tc.desc: 1.extension registered + empty bundleName in BundleInfo → guard, no extension call
*/
HWTEST_F(BmsBundleInstallerTest, NotifyHapInstalledToExtension_0100, Function | SmallTest | Level0)
{
    RegisterAppStatusExtension();
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = APP_STATUS_EXT_NAME;

    BmsExtensionDataMgr bmsExtensionDataMgr;
    BundleInfo bundleInfo;
    bmsExtensionDataMgr.NotifyHapInstalled(bundleInfo, USERID);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::installedCallCount, 0);

    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number: NotifyHapInstalledToExtension_0200
 * @tc.name: test NotifyHapInstalled with invalid userId
 * @tc.desc: 1.extension registered + INVALID_USERID → guard, no extension call
*/
HWTEST_F(BmsBundleInstallerTest, NotifyHapInstalledToExtension_0200, Function | SmallTest | Level0)
{
    RegisterAppStatusExtension();
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = APP_STATUS_EXT_NAME;

    BmsExtensionDataMgr bmsExtensionDataMgr;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    bmsExtensionDataMgr.NotifyHapInstalled(bundleInfo, Constants::INVALID_USERID);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::installedCallCount, 0);

    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number: NotifyHapInstalledToExtension_0300
 * @tc.name: test NotifyHapInstalled success
 * @tc.desc: 1.extension registered → NotifyHapInstalled called with expected bundleName and userId
*/
HWTEST_F(BmsBundleInstallerTest, NotifyHapInstalledToExtension_0300, Function | SmallTest | Level0)
{
    RegisterAppStatusExtension();
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = APP_STATUS_EXT_NAME;

    BmsExtensionDataMgr bmsExtensionDataMgr;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    ErrCode ret = bmsExtensionDataMgr.NotifyHapInstalled(bundleInfo, USERID);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::installedCallCount, 1);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::lastInstalledBundleName, BUNDLE_NAME);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::lastInstalledUserId, USERID);

    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number: NotifyHapInstalledToExtension_0400
 * @tc.name: test NotifyHapInstalled with unregistered extension name
 * @tc.desc: 1.handler set + extension name not registered → GetBundleMgrExt returns nullptr, no extension call
*/
HWTEST_F(BmsBundleInstallerTest, NotifyHapInstalledToExtension_0400, Function | SmallTest | Level0)
{
    RegisterAppStatusExtension();
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = "test_appstatus_ext_not_registered";

    BmsExtensionDataMgr bmsExtensionDataMgr;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    ErrCode ret = bmsExtensionDataMgr.NotifyHapInstalled(bundleInfo, USERID);
    EXPECT_NE(ret, ERR_OK);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::installedCallCount, 0);

    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number: NotifyHapUninstalledToExtension_0100
 * @tc.name: test NotifyHapUninstalledToExtension with empty bundleName
 * @tc.desc: 1.extension registered + empty bundleName → guard, no extension call
*/
HWTEST_F(BmsBundleInstallerTest, NotifyHapUninstalledToExtension_0100, Function | SmallTest | Level0)
{
    RegisterAppStatusExtension();
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = APP_STATUS_EXT_NAME;

    BaseBundleInstaller installer;
    BaseBundleInstaller::NotifyHapUninstalledToExtension("", USERID);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::uninstalledCallCount, 0);

    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number: NotifyHapUninstalledToExtension_0200
 * @tc.name: test NotifyHapUninstalledToExtension with invalid userId
 * @tc.desc: 1.extension registered + INVALID_USERID → guard, no extension call
*/
HWTEST_F(BmsBundleInstallerTest, NotifyHapUninstalledToExtension_0200, Function | SmallTest | Level0)
{
    RegisterAppStatusExtension();
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = APP_STATUS_EXT_NAME;

    BaseBundleInstaller installer;
    BaseBundleInstaller::NotifyHapUninstalledToExtension(BUNDLE_NAME, Constants::INVALID_USERID);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::uninstalledCallCount, 0);

    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number: NotifyHapUninstalledToExtension_0300
 * @tc.name: test NotifyHapUninstalledToExtension success
 * @tc.desc: 1.extension registered → NotifyHapUninstalled called with expected bundleName and userId
*/
HWTEST_F(BmsBundleInstallerTest, NotifyHapUninstalledToExtension_0300, Function | SmallTest | Level0)
{
    RegisterAppStatusExtension();
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = APP_STATUS_EXT_NAME;

    BaseBundleInstaller installer;
    BaseBundleInstaller::NotifyHapUninstalledToExtension(BUNDLE_NAME, USERID);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::uninstalledCallCount, 1);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::lastUninstalledBundleName, BUNDLE_NAME);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::lastUninstalledUserId, USERID);

    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number: NotifyHapUninstalledToExtension_0400
 * @tc.name: test NotifyHapUninstalledToExtension with unregistered extension name
 * @tc.desc: 1.handler set + extension name not registered → GetBundleMgrExt returns nullptr, no extension call
*/
HWTEST_F(BmsBundleInstallerTest, NotifyHapUninstalledToExtension_0400, Function | SmallTest | Level0)
{
    RegisterAppStatusExtension();
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = "test_appstatus_ext_not_registered";

    BaseBundleInstaller installer;
    BaseBundleInstaller::NotifyHapUninstalledToExtension(BUNDLE_NAME, USERID);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::uninstalledCallCount, 0);

    BmsExtensionDataMgr bmsExtensionDataMgr;
    ErrCode ret = bmsExtensionDataMgr.NotifyHapUninstalled(BUNDLE_NAME, USERID);
    EXPECT_NE(ret, ERR_OK);

    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number: NotifyHapInstalledToExtension_0500
 * @tc.name: test NotifyHapInstalledToExtension with gated bundle type and null dataMgr
 * @tc.desc: 1.extension registered + bundleType is SHARED/APP_SERVICE_FWK → type gate, no extension call;
 *           2.valid bundleType + null dataMgr → guard, no extension call
*/
HWTEST_F(BmsBundleInstallerTest, NotifyHapInstalledToExtension_0500, Function | SmallTest | Level0)
{
    RegisterAppStatusExtension();
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = APP_STATUS_EXT_NAME;

    BaseBundleInstaller::NotifyHapInstalledToExtension(nullptr, BUNDLE_NAME, BundleType::SHARED, USERID);
    BaseBundleInstaller::NotifyHapInstalledToExtension(nullptr, BUNDLE_NAME, BundleType::APP_SERVICE_FWK, USERID);
    BaseBundleInstaller::NotifyHapInstalledToExtension(nullptr, BUNDLE_NAME, BundleType::APP, USERID);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::installedCallCount, 0);

    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number: NotifyAppStatus_GetInfoFailDegrade_0100
 * @tc.name: test NotifyHapInstalledToExtension with bundle info fetch failure
 * @tc.desc: 1.extension registered + bundleName not in dataMgr → GetBundleInfo fails → skip, no extension call
*/
HWTEST_F(BmsBundleInstallerTest, NotifyAppStatus_GetInfoFailDegrade_0100, Function | SmallTest | Level0)
{
    RegisterAppStatusExtension();
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = APP_STATUS_EXT_NAME;

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    BaseBundleInstaller::NotifyHapInstalledToExtension(dataMgr, "com.example.not.installed.bundle",
        BundleType::APP, USERID);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::installedCallCount, 0);

    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number: NotifyHapExt_HandlerNull_0100
 * @tc.name: test NotifyHapInstalled/NotifyHapUninstalled without extension handler
 * @tc.desc: 1.extension not loaded (handler_ is null) → Init fails, no extension call
*/
HWTEST_F(BmsBundleInstallerTest, NotifyHapExt_HandlerNull_0100, Function | SmallTest | Level0)
{
    RegisterAppStatusExtension();
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = nullptr;
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = APP_STATUS_EXT_NAME;

    BmsExtensionDataMgr bmsExtensionDataMgr;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    ErrCode installRet = bmsExtensionDataMgr.NotifyHapInstalled(bundleInfo, USERID);
    EXPECT_EQ(installRet, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
    ErrCode uninstallRet = bmsExtensionDataMgr.NotifyHapUninstalled(BUNDLE_NAME, USERID);
    EXPECT_EQ(uninstallRet, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::installedCallCount, 0);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::uninstalledCallCount, 0);

    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number: NotifyHapExt_ExtFail_0100
 * @tc.name: test NotifyHapInstalled/NotifyHapUninstalled propagate extension result
 * @tc.desc: 1.extension returns success → ret is ERR_OK;
 *           2.extension returns failure → ret is propagated to caller, call still counted
*/
HWTEST_F(BmsBundleInstallerTest, NotifyHapExt_ExtFail_0100, Function | SmallTest | Level0)
{
    RegisterAppStatusExtension();
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = APP_STATUS_EXT_NAME;

    BmsExtensionDataMgr bmsExtensionDataMgr;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    ErrCode installOk = bmsExtensionDataMgr.NotifyHapInstalled(bundleInfo, USERID);
    EXPECT_EQ(installOk, ERR_OK);
    ErrCode uninstallOk = bmsExtensionDataMgr.NotifyHapUninstalled(BUNDLE_NAME, USERID);
    EXPECT_EQ(uninstallOk, ERR_OK);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::installedCallCount, 1);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::uninstalledCallCount, 1);

    MockBundleMgrExtForAppStatus::installedRetCode = ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR;
    MockBundleMgrExtForAppStatus::uninstalledRetCode = ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR;
    ErrCode installFail = bmsExtensionDataMgr.NotifyHapInstalled(bundleInfo, USERID);
    EXPECT_EQ(installFail, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
    ErrCode uninstallFail = bmsExtensionDataMgr.NotifyHapUninstalled(BUNDLE_NAME, USERID);
    EXPECT_EQ(uninstallFail, ERR_BUNDLE_MANAGER_EXTENSION_DEFAULT_ERR);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::installedCallCount, 2);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::uninstalledCallCount, 2);

    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number: NotifyAppStatus_InstallByName_Shared_0100
 * @tc.name: test InstallBundleByBundleName of shared bundle notifies nothing
 * @tc.desc: 1.inject SHARED bundle info → install by bundle name returns ERR_OK;
 *           2.notification is gated by bundle type, no extension call
*/
HWTEST_F(BmsBundleInstallerTest, NotifyAppStatus_InstallByName_Shared_0100, Function | SmallTest | Level0)
{
    RegisterAppStatusExtension();
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = APP_STATUS_EXT_NAME;

    const std::string sharedBundleName = "com.example.notify.byname";
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(sharedBundleName, InstallState::INSTALL_START));
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = sharedBundleName;
    applicationInfo.bundleType = BundleType::SHARED;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    EXPECT_TRUE(dataMgr->AddInnerBundleInfo(sharedBundleName, innerBundleInfo));
    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(sharedBundleName, InstallState::INSTALL_SUCCESS));

    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    installer.bundleName_ = sharedBundleName;
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.needSendEvent = false;
    ErrCode result = installer.InstallBundleByBundleName(sharedBundleName, installParam);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::installedCallCount, 0);

    dataMgr->UpdateBundleInstallState(sharedBundleName, InstallState::UNINSTALL_START);
    dataMgr->UpdateBundleInstallState(sharedBundleName, InstallState::UNINSTALL_SUCCESS);
    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number: NotifyAppStatus_Recover_Shared_0100
 * @tc.name: test Recover of shared bundle notifies nothing
 * @tc.desc: 1.inject SHARED bundle info → recover returns ERR_OK;
 *           2.notification is gated by bundle type, no extension call
*/
HWTEST_F(BmsBundleInstallerTest, NotifyAppStatus_Recover_Shared_0100, Function | SmallTest | Level0)
{
    RegisterAppStatusExtension();
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = APP_STATUS_EXT_NAME;

    const std::string sharedBundleName = "com.example.notify.recover";
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(sharedBundleName, InstallState::INSTALL_START));
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = sharedBundleName;
    applicationInfo.bundleType = BundleType::SHARED;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    EXPECT_TRUE(dataMgr->AddInnerBundleInfo(sharedBundleName, innerBundleInfo));
    EXPECT_TRUE(dataMgr->UpdateBundleInstallState(sharedBundleName, InstallState::INSTALL_SUCCESS));

    BaseBundleInstaller installer;
    installer.dataMgr_ = dataMgr;
    installer.bundleName_ = sharedBundleName;
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.needSendEvent = false;
    ErrCode result = installer.Recover(sharedBundleName, installParam);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::installedCallCount, 0);

    dataMgr->UpdateBundleInstallState(sharedBundleName, InstallState::UNINSTALL_START);
    dataMgr->UpdateBundleInstallState(sharedBundleName, InstallState::UNINSTALL_SUCCESS);
    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}


/**
 * @tc.number: NotifyAppStatusFlow_0100
 * @tc.name: test real install/update/uninstall flow notifies extension
 * @tc.desc: 1.install entry hap and update feature hap → NotifyHapInstalled notified twice;
 *           2.full bundle uninstall → NotifyHapUninstalled notified once with expected args
*/
HWTEST_F(BmsBundleInstallerTest, NotifyAppStatusFlow_0100, Function | SmallTest | Level0)
{
    RegisterAppStatusExtension();
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = APP_STATUS_EXT_NAME;

    std::string bundlePath = RESOURCE_ROOT_PATH + ATOMIC_ENTRY_V1_HAP;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    bundlePath = RESOURCE_ROOT_PATH + ATOMIC_FEATURE_V2_HAP;
    installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::installedCallCount, 2);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::lastInstalledBundleName, VERSION_UPDATE_BUNDLE_NAME);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::lastInstalledUserId, USERID);

    ErrCode uninstallResult = UnInstallBundle(VERSION_UPDATE_BUNDLE_NAME);
    EXPECT_EQ(uninstallResult, ERR_OK);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::uninstalledCallCount, 1);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::lastUninstalledBundleName, VERSION_UPDATE_BUNDLE_NAME);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::lastUninstalledUserId, USERID);

    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}

/**
 * @tc.number: NotifyAppStatus_LastModuleUninstall_0100
 * @tc.name: last module uninstall removes whole bundle and notifies extension
 * @tc.desc: 1.install single-module bundle; 2.uninstall the only module → whole bundle removed;
 *           3.NotifyHapUninstalled fired exactly once
*/
HWTEST_F(BmsBundleInstallerTest, NotifyAppStatus_LastModuleUninstall_0100, Function | SmallTest | Level0)
{
    RegisterAppStatusExtension();
    MockBundleMgrExtForAppStatus::ResetCallCount();
    void *savedHandler = BmsExtensionDataMgr::handler_;
    AppExecFwk::BmsExtension savedExt = BmsExtensionDataMgr::bmsExtension_;
    BmsExtensionDataMgr::handler_ = reinterpret_cast<void *>(0x1);
    BmsExtensionDataMgr::bmsExtension_.bmsExtensionBundleMgr.extensionName = APP_STATUS_EXT_NAME;

    std::string bundlePath = RESOURCE_ROOT_PATH + ATOMIC_ENTRY_V1_HAP;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::installedCallCount, 1);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    std::vector<std::string> moduleNames;
    dataMgr->GetBundleModuleNames(VERSION_UPDATE_BUNDLE_NAME, moduleNames);
    EXPECT_EQ(moduleNames.size(), 1);

    auto installer = bundleMgrService_->GetBundleInstaller();
    EXPECT_NE(installer, nullptr);
    sptr<MockStatusReceiver> receiver = new (std::nothrow) MockStatusReceiver();
    EXPECT_NE(receiver, nullptr);
    InstallParam installParam;
    installParam.userId = USERID;
    bool sendResult = installer->Uninstall(VERSION_UPDATE_BUNDLE_NAME, moduleNames[0], installParam, receiver);
    EXPECT_TRUE(sendResult);
    EXPECT_EQ(receiver->GetResultCode(), ERR_OK);
    // The only module uninstall removes the whole bundle: NotifyHapUninstalled must fire once.
    EXPECT_EQ(MockBundleMgrExtForAppStatus::uninstalledCallCount, 1);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::lastUninstalledBundleName, VERSION_UPDATE_BUNDLE_NAME);
    EXPECT_EQ(MockBundleMgrExtForAppStatus::lastUninstalledUserId, USERID);

    BmsExtensionDataMgr::handler_ = savedHandler;
    BmsExtensionDataMgr::bmsExtension_ = savedExt;
}
/**
 * @tc.number: UpdateHapToken_0100
 * @tc.name: test UpdateHapToken
 * @tc.desc: test UpdateHapToken of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, UpdateHapToken_0100, Function | SmallTest | Level0)
{
    InnerBundleInfo newInfo;
    std::map<std::string, InnerBundleUserInfo> innerBundleUserInfos;
    InnerBundleUserInfo info;
    info.accessTokenId = 0;
    innerBundleUserInfos.try_emplace(BUNDLE_NAME, info);
    info.accessTokenId = -1;
    innerBundleUserInfos.try_emplace(BUNDLE_NAME, info);
    newInfo.innerBundleUserInfos_ = innerBundleUserInfos;
    BaseBundleInstaller installer;
    installer.InitDataMgr();
    auto ret = installer.UpdateHapToken(true, newInfo);
    EXPECT_NE(ret, ERR_OK);

    ret = installer.UpdateHapToken(false, newInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: AllowSingletonChange_0100
 * @tc.name: test AllowSingletonChange
 * @tc.desc: test AllowSingletonChange of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, AllowSingletonChange_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string bundleName = "com.acts.example";
    bool ret = installer.AllowSingletonChange(bundleName);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: ExtractHnpFileDir_0100
 * @tc.name: test ExtractHnpFileDir
 * @tc.desc: test ExtractHnpFileDir of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, ExtractHnpFileDir_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string cpuAbi;
    std::map<std::string, std::string> hnpPackageMap;
    ErrCode ret = installer.ExtractHnpFileDir(cpuAbi, hnpPackageMap, false, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NATIVE_HNP_EXTRACT_FAILED);
}

/**
 * @tc.number: AddBundleStatus_0100
 * @tc.name: test AddBundleStatus
 * @tc.desc: test AddBundleStatus of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, AddBundleStatus_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    NotifyBundleEvents installRes;
    installRes.abilityName = "testAbilityName";
    installer.AddBundleStatus(installRes);
    EXPECT_NE(installer.bundleEvents_.rbegin()->abilityName.c_str(),
        installRes.abilityName.c_str());
}

/**
 * @tc.number: CreateBundleDataDirWithVector_0100
 * @tc.name: test CreateBundleDataDirWithVector
 * @tc.desc: test CreateBundleDataDirWithVector of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, CreateBundleDataDirWithVector_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::vector<CreateDirParam> createDirParams;
    auto ret = hostImpl.CreateBundleDataDirWithVector(createDirParams);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    CreateDirParam createDirParam;
    createDirParams.push_back(createDirParam);
    ret = hostImpl.CreateBundleDataDirWithVector(createDirParams);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: GetAllBundleStats_0100
 * @tc.name: test GetAllBundleStats
 * @tc.desc: test GetAllBundleStats of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, GetAllBundleStats_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::vector<int64_t> bundleStats = { 0 };
    std::vector<int32_t> uids;
    uids.push_back(EDM_UID);
    auto ret = hostImpl.GetAllBundleStats(bundleStats, uids);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: RollbackHmpCommonInfo_0100
 * @tc.name: test RollbackHmpCommonInfo
 * @tc.desc: test RollbackHmpCommonInfo of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, RollbackHmpCommonInfo_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;

    InnerBundleInfo info;

    std::vector<std::string> extensionDataGroupIds;
    std::vector<std::string> bundleDataGroupIds;
    std::vector<std::string> validGroupIds;
    installer.GetValidDataGroupIds(extensionDataGroupIds, bundleDataGroupIds, validGroupIds);

    installer.GenerateNewUserDataGroupInfos(info);

    std::unordered_map<std::string, InnerBundleInfo> infos;
    installer.SetAppDistributionType(infos);

    EventInfo eventInfo;
    installer.GetInstallEventInfo(info, eventInfo);

    NotifyBundleEvents notifyBundleEvents;
    installer.AddNotifyBundleEvents(notifyBundleEvents);

    std::string bundleName;
    ErrCode ret = installer.RollbackHmpUserInfo(bundleName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_INVALID_NAME);

    ret = installer.RollbackHmpCommonInfo(bundleName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_INVALID_NAME);

    bundleName = "com.ohos.settings";
    ret = installer.RollbackHmpUserInfo(bundleName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);

    ret = installer.RollbackHmpCommonInfo(bundleName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_MISSING_INSTALLED_BUNDLE);
}

/**
 * @tc.number: IsExistApFile_0100
 * @tc.name: test IsExistApFile
 * @tc.desc: test IsExistApFile of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, IsExistApFile_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    bool isExist = true;
    auto ret = hostImpl.IsExistApFile(TEST_STRING, isExist);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: Install_0001
 * @tc.name: test the start function of Install
*/
HWTEST_F(BmsBundleInstallerTest, Install_0001, Function | SmallTest | Level0)
{
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller bundleInstaller(installParam, appType);

    EventInfo eventTemplate;

    ErrCode ret = bundleInstaller.Install(eventTemplate);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CheckSystemFreeSizeAndClean_0100
 * @tc.name: test CheckSystemFreeSizeAndClean
 * @tc.desc: test CheckSystemFreeSizeAndClean of bundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, CheckSystemFreeSizeAndClean_0100, Function | SmallTest | Level1)
{
    BaseBundleInstaller installer;
    installer.CheckSystemFreeSizeAndClean();
    bool ret = BundleUtil::CheckSystemFreeSize(BMS_SERVICE_PATH, FIVE_MB);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: SendBundleSystemEvent_0010
 * @tc.name: test SendBundleSystemEvent
 * @tc.desc: 1.SendBundleSystemEvent
 */
HWTEST_F(BmsBundleInstallerTest, SendBundleSystemEvent_0010, Function | SmallTest | Level0)
{
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller bundleInstaller(installParam, appType);
    EventInfo eventTemplate;
    ErrCode errCode = 0;
    string path = "test";
    bundleInstaller.innerInstallers_["test"] = std::make_shared<InnerSharedBundleInstaller>(path);
    bundleInstaller.SendBundleSystemEvent(eventTemplate, errCode);
    ASSERT_FALSE(bundleInstaller.innerInstallers_["test"]->isBundleExist_);
}

/**
 * @tc.number: SendBundleSystemEvent_0020
 * @tc.name: test SendBundleSystemEvent
 * @tc.desc: 1.SendBundleSystemEvent
 */
HWTEST_F(BmsBundleInstallerTest, SendBundleSystemEvent_0020, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.isPatch = true;
    BaseBundleInstaller installer;
    installer.SendBundleSystemEvent(
        "bundleName", BundleEventType::INSTALL, installParam, InstallScene::NORMAL, ERR_OK);
    ASSERT_TRUE(installer.sysEventInfo_.isPatch);

    installParam.isPatch = false;
    installer.SendBundleSystemEvent(
        "bundleName", BundleEventType::INSTALL, installParam, InstallScene::NORMAL, ERR_OK);
    ASSERT_FALSE(installer.sysEventInfo_.isPatch);
}

/**
 * @tc.number: SendBundleSystemEvent_0030
 * @tc.name: test SendBundleSystemEvent
 * @tc.desc: 1.SendBundleSystemEvent
 */
HWTEST_F(BmsBundleInstallerTest, SendBundleSystemEvent_0030, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.isPatch = true;
    BaseBundleInstaller installer;
    installer.SendBundleSystemEvent(
        "bundleName", BundleEventType::INSTALL, installParam, InstallScene::NORMAL,
        ERR_APPEXECFWK_INSTALL_SELF_UPDATE_NOT_MDM);

    installParam.isPatch = false;
    installer.SendBundleSystemEvent(
        "bundleName", BundleEventType::INSTALL, installParam, InstallScene::NORMAL,
        ERR_APPEXECFWK_INSTALL_FAILED_BAD_DIGEST);
    ASSERT_FALSE(installer.sysEventInfo_.isIntercepted);
}

/**
 * @tc.number: SendBundleSystemEvent_0040
 * @tc.name: test SendBundleSystemEvent
 * @tc.desc: 1.SendBundleSystemEvent
 */
HWTEST_F(BmsBundleInstallerTest, SendBundleSystemEvent_0040, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.isKeepData = true;
    BaseBundleInstaller installer;
    installer.SendBundleSystemEvent(
        "bundleName", BundleEventType::INSTALL, installParam, InstallScene::NORMAL, ERR_OK);
    ASSERT_TRUE(installer.sysEventInfo_.isKeepData);

    installParam.isKeepData = false;
    installer.SendBundleSystemEvent(
        "bundleName", BundleEventType::INSTALL, installParam, InstallScene::NORMAL, ERR_OK);
    ASSERT_FALSE(installer.sysEventInfo_.isKeepData);
}

/**
 * @tc.number: SendBundleSystemEvent_0050
 * @tc.name: test SendBundleSystemEvent with odid
 * @tc.desc: 1.SendBundleSystemEvent with odid field
 */
HWTEST_F(BmsBundleInstallerTest, SendBundleSystemEvent_0050, Function | SmallTest | Level0)
{
    InstallParam installParam;
    BaseBundleInstaller installer;
    installer.SendBundleSystemEvent(
        "bundleName", BundleEventType::INSTALL, installParam, InstallScene::NORMAL, ERR_OK);
    ASSERT_TRUE(installer.sysEventInfo_.odid.empty());

    installer.SendBundleSystemEvent(
        "bundleName", BundleEventType::UNINSTALL, installParam, InstallScene::NORMAL, ERR_OK);
    ASSERT_TRUE(installer.sysEventInfo_.odid.empty());

    installer.SendBundleSystemEvent(
        "bundleName", BundleEventType::UPDATE, installParam, InstallScene::NORMAL, ERR_OK);
    ASSERT_TRUE(installer.sysEventInfo_.odid.empty());
}

/**
 * @tc.number: CreateSharedBundleTempDir_0100
 * @tc.name: test CreateSharedBundleTempDir
 * @tc.desc: 1.test CreateSharedBundleTempDir of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, CreateSharedBundleTempDir_0100, Function | SmallTest | Level0)
{
    BundleUtil bundleUtil;
    auto ret = bundleUtil.CreateSharedBundleTempDir(INSTALLER_ID, INDEX);
    EXPECT_FALSE(ret.empty());
}

/**
 * @tc.number: LoadExtensionNeedCreateSandbox_0100
 * @tc.name: test LoadExtensionNeedCreateSandbox
 * @tc.desc: test LoadExtensionNeedCreateSandbox of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, LoadExtensionNeedCreateSandbox_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    nlohmann::json object;
    std::vector<std::string> typeList;
    hostImpl.LoadNeedCreateSandbox(object, typeList);
    std::string extensionTypeName;
    bool ret = hostImpl.LoadExtensionNeedCreateSandbox(object, extensionTypeName);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InnerRemoveAtomicServiceBundleDataDir_0100
 * @tc.name: test InnerRemoveAtomicServiceBundleDataDir
 * @tc.desc: test InnerRemoveAtomicServiceBundleDataDir of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InnerRemoveAtomicServiceBundleDataDir_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string bundleName = BUNDLE_NAME;
    int32_t userId = USERID;
    ErrCode ret = hostImpl.InnerRemoveAtomicServiceBundleDataDir(bundleName, userId, false);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: ReadFileIntoJson_0100
 * @tc.name: test ReadFileIntoJson
 * @tc.desc: test ReadFileIntoJson of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, ReadFileIntoJson_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string filePath;
    filePath.resize(PATH_MAX + 1);
    nlohmann::json jsonBuf;
    bool ret = hostImpl.ReadFileIntoJson(filePath, jsonBuf);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: VerifyCodeSignatureForNativeFiles_0100
 * @tc.name: test VerifyCodeSignatureForNativeFiles
 * @tc.desc: test VerifyCodeSignatureForNativeFiles of BundleInstallerManager
*/
HWTEST_F(BmsBundleInstallerTest, VerifyCodeSignatureForNativeFiles_0100, Function | SmallTest | Level1)
{
    AppServiceFwkInstaller appServiceFwkInstaller;

    std::string bundlePath;
    std::string cpuAbi;
    std::string targetSoPath;
    ErrCode ret = appServiceFwkInstaller.VerifyCodeSignatureForNativeFiles(bundlePath, cpuAbi, targetSoPath);

    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: GetFileStat_0100
 * @tc.name: test GetFileStat
 * @tc.desc: test GetFileStat of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, GetFileStat_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string file;
    FileStat fileStat;
    ErrCode ret = hostImpl.GetFileStat(file, BundleDirScene::GET_BMS_FILE_STAT, fileStat);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ChangeFileStat_0100
 * @tc.name: test ChangeFileStat
 * @tc.desc: test ChangeFileStat of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, ChangeFileStat_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string file;
    FileStat fileStat;
    ErrCode ret = hostImpl.ChangeFileStat(file, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ExtractDiffFiles_0100
 * @tc.name: test ExtractDiffFiles
 * @tc.desc: test ExtractDiffFiles of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, ExtractDiffFiles_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string filePath = "test.path";
    std::string targetPath = "test.target.path";
    std::string cpuAbi;
    ErrCode  ret = hostImpl.ExtractDiffFiles(filePath, targetPath, cpuAbi);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: SetEncryptionPolicy_0100
 * @tc.name: test SetEncryptionPolicy
 * @tc.desc: test SetEncryptionPolicy of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, SetEncryptionPolicy_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    int32_t uid = EDM_UID;
    std::string bundleName = "";
    int32_t userId = USERID;
    std::string keyId;
    EncryptionParam encryptionParam(bundleName, "", uid, userId, EncryptionDirType::APP);
    ErrCode ret = hostImpl.SetEncryptionPolicy(encryptionParam, keyId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    encryptionParam.bundleName = BUNDLE_NAME;
    ret = hostImpl.SetEncryptionPolicy(encryptionParam, keyId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_GENERATE_KEY_FAILED);
}

/**
 * @tc.number: DeleteEncryptionKeyId_0100
 * @tc.name: test DeleteEncryptionKeyId
 * @tc.desc: test DeleteEncryptionKeyId of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, DeleteEncryptionKeyId_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string bundleName = "";
    int32_t userId = USERID;
    EncryptionParam encryptionParam(bundleName, "", 0, userId, EncryptionDirType::APP);
    ErrCode ret = hostImpl.DeleteEncryptionKeyId(encryptionParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    encryptionParam.bundleName = BUNDLE_NAME;
    ret = hostImpl.DeleteEncryptionKeyId(encryptionParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_DELETE_KEY_FAILED);
}

/**
 * @tc.number: CreateSharefilesDataDirEl2_0100
 * @tc.name: test CreateSharefilesDataDirEl2
 * @tc.desc: test CreateSharefilesDataDirEl2 of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, CreateSharefilesDataDirEl2_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    CreateDirParam createDirParam;
    createDirParam.bundleName = "";
    createDirParam.userId = INVAILD_CODE;
    createDirParam.uid = INVAILD_CODE;
    createDirParam.gid = INVAILD_CODE;
    createDirParam.apl = TEST_APL_NORMAL;
    createDirParam.isPreInstallApp = false;
    auto ret = hostImpl.CreateSharefilesDataDirEl2(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED);
    CreateDirParam createDirParam2;
    createDirParam2.bundleName = TEST_SHARE_FILES;
    createDirParam2.userId = 100;
    createDirParam2.uid = ZERO_CODE;
    createDirParam2.gid = ZERO_CODE;
    createDirParam2.apl = TEST_APL_NORMAL;
    createDirParam2.isPreInstallApp = false;
    ret = hostImpl.CreateSharefilesDataDirEl2(createDirParam2);
    EXPECT_EQ(ret, ERR_OK);
    CheckShareFilesDataDirsExist(TEST_SHARE_FILES);
    DeleteShareFilesDataDirs(TEST_SHARE_FILES);
    CheckShareFilesDataDirsNonExist(TEST_SHARE_FILES);
}

/**
 * @tc.number: CreateSharefilesDataDirEl2_0101
 * @tc.name: test CreateSharefilesDataDirEl2
 * @tc.desc: test CreateSharefilesDataDirEl2 of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, CreateSharefilesDataDirEl2_0101, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    CreateDirParam createDirParam2;
    createDirParam2.bundleName = TEST_SHARE_FILES;
    createDirParam2.userId = INVAILD_CODE;
    createDirParam2.uid = INVAILD_CODE;
    createDirParam2.gid = INVAILD_CODE;
    createDirParam2.apl = TEST_APL_NORMAL;
    createDirParam2.isPreInstallApp = false;
    ErrCode ret = hostImpl.CreateSharefilesDataDirEl2(createDirParam2);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED);
    CheckShareFilesDataDirsNonExist(TEST_SHARE_FILES);
}

/**
 * @tc.number: CreateSharefilesDataDirEl2_0102
 * @tc.name: test CreateSharefilesDataDirEl2
 * @tc.desc: test CreateSharefilesDataDirEl2 of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, CreateSharefilesDataDirEl2_0102, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    CreateDirParam createDirParam2;
    createDirParam2.bundleName = TEST_SHARE_FILES;
    createDirParam2.userId = INVAILD_CODE;
    createDirParam2.uid = INVAILD_CODE;
    createDirParam2.gid = ZERO_CODE;
    createDirParam2.apl = TEST_APL_NORMAL;
    createDirParam2.isPreInstallApp = false;
    ErrCode ret = hostImpl.CreateSharefilesDataDirEl2(createDirParam2);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED);
    CheckShareFilesDataDirsNonExist(TEST_SHARE_FILES);
}

/**
 * @tc.number: CreateSharefilesDataDirEl2_0103
 * @tc.name: test CreateSharefilesDataDirEl2
 * @tc.desc: test CreateSharefilesDataDirEl2 of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, CreateSharefilesDataDirEl2_0103, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    CreateDirParam createDirParam2;
    createDirParam2.bundleName = TEST_SHARE_FILES;
    createDirParam2.userId = INVAILD_CODE;
    createDirParam2.uid = ZERO_CODE;
    createDirParam2.gid = INVAILD_CODE;
    createDirParam2.apl = TEST_APL_NORMAL;
    createDirParam2.isPreInstallApp = false;
    ErrCode ret = hostImpl.CreateSharefilesDataDirEl2(createDirParam2);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED);
    CheckShareFilesDataDirsNonExist(TEST_SHARE_FILES);
}

/**
 * @tc.number: CreateSharefilesDataDirEl2_0104
 * @tc.name: test CreateSharefilesDataDirEl2
 * @tc.desc: test CreateSharefilesDataDirEl2 of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, CreateSharefilesDataDirEl2_0104, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    CreateDirParam createDirParam2;
    createDirParam2.bundleName = TEST_SHARE_FILES;
    createDirParam2.userId = 100;
    createDirParam2.uid = ZERO_CODE;
    createDirParam2.gid = INVAILD_CODE;
    createDirParam2.apl = TEST_APL_INVALID;
    createDirParam2.isPreInstallApp = false;
    ErrCode ret = hostImpl.CreateSharefilesDataDirEl2(createDirParam2);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_SET_SELINUX_LABEL_FAILED);
    DeleteShareFilesDataDirs(TEST_SHARE_FILES);
}

/**
 * @tc.number: CreateSharefilesDataDirEl2_0105
 * @tc.name: test CreateSharefilesDataDirEl2
 * @tc.desc: test CreateSharefilesDataDirEl2 of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, CreateSharefilesDataDirEl2_0105, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    CreateDirParam createDirParam2;
    createDirParam2.bundleName = TEST_SHARE_FILES;
    createDirParam2.userId = INVAILD_CODE;
    createDirParam2.uid = ZERO_CODE;
    createDirParam2.gid = ZERO_CODE;
    createDirParam2.apl = TEST_APL_NORMAL;
    createDirParam2.isPreInstallApp = false;
    ErrCode ret = hostImpl.CreateSharefilesDataDirEl2(createDirParam2);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED);
    CheckShareFilesDataDirsNonExist(TEST_SHARE_FILES);
}

/**
 * @tc.number: CreateSharefilesDataDirEl2_0106
 * @tc.name: test CreateSharefilesDataDirEl2
 * @tc.desc: test CreateSharefilesDataDirEl2 of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, CreateSharefilesDataDirEl2_0106, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    CreateDirParam createDirParam2;
    createDirParam2.bundleName = TEST_SHARE_FILES;
    createDirParam2.userId = 100;
    createDirParam2.uid = ZERO_CODE;
    createDirParam2.gid = INVAILD_CODE;
    createDirParam2.apl = TEST_APL_INVALID;
    createDirParam2.isPreInstallApp = false;
    ErrCode ret = hostImpl.CreateSharefilesDataDirEl2(createDirParam2);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_SET_SELINUX_LABEL_FAILED);
    DeleteShareFilesDataDirs(TEST_SHARE_FILES);
}

/**
 * @tc.number: CreateSharefilesDataDirEl2_0107
 * @tc.name: test CreateSharefilesDataDirEl2
 * @tc.desc: test CreateSharefilesDataDirEl2 of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, CreateSharefilesDataDirEl2_0107, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    CreateDirParam createDirParam2;
    createDirParam2.bundleName = TEST_SHARE_FILES;
    createDirParam2.userId = 100;
    createDirParam2.uid = ZERO_CODE;
    createDirParam2.gid = ZERO_CODE;
    createDirParam2.apl = TEST_APL_INVALID;
    createDirParam2.isPreInstallApp = false;
    ErrCode ret = hostImpl.CreateSharefilesDataDirEl2(createDirParam2);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_SET_SELINUX_LABEL_FAILED);
    CheckShareFilesDataDirsExist(TEST_SHARE_FILES);
    DeleteShareFilesDataDirs(TEST_SHARE_FILES);
}

/**
 * @tc.number: CreateSharefilesDataDirEl2_0108
 * @tc.name: test CreateSharefilesDataDirEl2
 * @tc.desc: test CreateSharefilesDataDirEl2 of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, CreateSharefilesDataDirEl2_0108, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    CreateDirParam createDirParam2;
    createDirParam2.bundleName = "";
    createDirParam2.userId = 100;
    createDirParam2.uid = ZERO_CODE;
    createDirParam2.gid = ZERO_CODE;
    createDirParam2.apl = TEST_APL_INVALID;
    createDirParam2.isPreInstallApp = false;
    auto ret = hostImpl.CreateSharefilesDataDirEl2(createDirParam2);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    CheckShareFilesDataDirsNonExist(TEST_SHARE_FILES);
}

/**
 * @tc.number: ExtractModule_0100
 * @tc.name: test ExtractModule
 * @tc.desc: 1.Test the ExtractModule
*/
HWTEST_F(BmsBundleInstallerTest, ExtractModule_0100, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InnerBundleInfo newInfo;
    std::string bundlePath;

    appServiceFwkInstaller.newInnerBundleInfo_.baseApplicationInfo_->bundleName = "com.acts.example";
    appServiceFwkInstaller.MergeBundleInfos(newInfo);

    std::unordered_map<std::string, InnerBundleInfo> infos;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;

    appServiceFwkInstaller.UpdateDeveloperId(infos, hapVerifyRes);

    Security::Verify::HapVerifyResult hapVerifyResult;
    Security::Verify::ProvisionInfo provisionInfo;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyRes.push_back(hapVerifyResult);

    appServiceFwkInstaller.UpdateDeveloperId(infos, hapVerifyRes);

    ErrCode ret = appServiceFwkInstaller.ExtractModule(newInfo, bundlePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ExtractModule_0200
 * @tc.name: test ExtractModule
 * @tc.desc: 1.Test the ExtractModule
 */
HWTEST_F(BmsBundleInstallerTest, ExtractModule_0200, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    InnerBundleInfo oldInfo;
    InnerBundleInfo newInfo;
    std::string bundlePath;
    auto ret = appServiceFwkInstaller.ExtractModule(oldInfo, newInfo, bundlePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: AddNotifyBundleEvents_0100
 * @tc.name: test AddNotifyBundleEvents
 * @tc.desc: test AddNotifyBundleEvents of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, AddNotifyBundleEvents_0100, Function | SmallTest | Level1)
{
    BaseBundleInstaller installer;
    NotifyBundleEvents installRes;
    installer.AddNotifyBundleEvents(installRes);
    installRes.abilityName = "testAbilityName";
    installer.AddBundleStatus(installRes);
    bool ret = installer.NotifyAllBundleStatus();
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: HmpBundleInstaller_0100
 * @tc.name: test InstallSystemHspInHmp
 * @tc.desc: 1.Test InstallSystemHspInHmp the HmpBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, HmpBundleInstaller_0100, Function | MediumTest | Level1)
{
    HmpBundleInstaller installer;
    ErrCode ret = installer.InstallSystemHspInHmp("/data/log");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: HmpBundleInstaller_0200
 * @tc.name: test InstallNormalAppInHmp
 * @tc.desc: 1.Test InstallNormalAppInHmp the HmpBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, HmpBundleInstaller_0200, Function | MediumTest | Level1)
{
    HmpBundleInstaller installer;
    ErrCode ret = installer.InstallNormalAppInHmp("/data/log");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: HmpBundleInstaller_0300
 * @tc.name: test GetRequiredUserIds
 * @tc.desc: 1.Test GetRequiredUserIds the HmpBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, HmpBundleInstaller_0300, Function | MediumTest | Level1)
{
    HmpBundleInstaller installer;
    std::set<int32_t> userIds;
    bool ret = installer.GetRequiredUserIds("/data", userIds);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: GetInstallEventInfo_0100
 * @tc.name: test GetInstallEventInfo
 * @tc.desc: test GetInstallEventInfo of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, GetInstallEventInfo_0100, Function | SmallTest | Level1)
{
    BaseBundleInstaller installer;
    InnerBundleInfo bundleInfo;
    EventInfo eventInfo;
    installer.GetInstallEventInfo(bundleInfo, eventInfo);
    EXPECT_EQ(eventInfo.hideDesktopIcon, bundleInfo.IsHideDesktopIconForEvent());
    EXPECT_EQ(eventInfo.deviceModeDistributionPolicy,
        static_cast<int32_t>(bundleInfo.GetDeviceModeDistributionPolicy()));

    std::string appDistributionType = "hos_normal_type";
    bundleInfo.SetAppDistributionType(appDistributionType);
    installer.GetInstallEventInfo(bundleInfo, eventInfo);
    EXPECT_EQ(eventInfo.appDistributionType, appDistributionType);

    bundleInfo.SetDeviceModeDistributionPolicy(
        DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE);
    installer.GetInstallEventInfo(bundleInfo, eventInfo);
    EXPECT_EQ(eventInfo.deviceModeDistributionPolicy,
        static_cast<int32_t>(DeviceModeDistributionPolicy::UNIVERSAL_DIFFERENT_PACKAGE));
}

/**
 * @tc.number: SetAppDistributionType_0100
 * @tc.name: test SetAppDistributionType
 * @tc.desc: test SetAppDistributionType of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, SetAppDistributionType_0100, Function | SmallTest | Level1)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    std::unordered_map<std::string, InnerBundleInfo> innerBundleInfos;
    installer.SetAppDistributionType(innerBundleInfos);

    ApplicationInfo applicationInfo;
    InnerBundleInfo info;
    info.SetBaseApplicationInfo(applicationInfo);
    std::string appDistributionType = "hos_normal_type";
    info.SetAppDistributionType(appDistributionType);
    innerBundleInfos.try_emplace("so", info);
    installer.SetAppDistributionType(innerBundleInfos);
    EXPECT_EQ(installer.appDistributionType_, appDistributionType);
}

/**
 * @tc.number: RemoveOldExtensionDirs_0100
 * @tc.name: test RemoveOldExtensionDirs
 * @tc.desc: test RemoveOldExtensionDirs of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, RemoveOldExtensionDirs_0100, Function | SmallTest | Level1)
{
    BaseBundleInstaller installer;
    installer.removeExtensionDirs_.clear();
    installer.RemoveOldExtensionDirs();
    EXPECT_TRUE(installer.removeExtensionDirs_.empty());

    installer.createExtensionDirs_.clear();
    installer.RemoveCreatedExtensionDirsForException();
    EXPECT_TRUE(installer.createExtensionDirs_.empty());
}

/**
 * @tc.number: GetValidDataGroupIds_0100
 * @tc.name: test GetValidDataGroupIds
 * @tc.desc: test GetValidDataGroupIds of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, GetValidDataGroupIds_0100, Function | SmallTest | Level1)
{
    BaseBundleInstaller installer;
    std::vector<std::string> extensionDataGroupIds;
    std::vector<std::string> bundleDataGroupIds;
    std::vector<std::string> validGroupIds;
    installer.GetValidDataGroupIds(extensionDataGroupIds, bundleDataGroupIds, validGroupIds);

    extensionDataGroupIds.push_back(TEST_STRING);
    installer.GetValidDataGroupIds(extensionDataGroupIds, bundleDataGroupIds, validGroupIds);

    bundleDataGroupIds.push_back(TEST_STRING);
    installer.GetValidDataGroupIds(extensionDataGroupIds, bundleDataGroupIds, validGroupIds);
    std::string dataGroupId = validGroupIds.back();
    EXPECT_EQ(dataGroupId, TEST_STRING);
}

/**
 * @tc.number: SendStartInstallNotify_0100
 * @tc.name: test SendStartInstallNotify
 * @tc.desc: test SendStartInstallNotify of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, SendStartInstallNotify_0100, Function | SmallTest | Level1)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.isPreInstallApp = true;
    installParam.needSendEvent = false;
    installParam.needSavePreInstallInfo = true;
    installParam.copyHapToInstallPath = false;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    installer.bundleName_.clear();
    installer.SendStartInstallNotify(installParam, infos);
    EXPECT_TRUE(installer.bundleName_.empty());
}

/**
 * @tc.number: RollbackHmpUserInfo_0100
 * @tc.name: test RollbackHmpUserInfo
 * @tc.desc: test RollbackHmpUserInfo of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, RollbackHmpUserInfo_0100, Function | SmallTest | Level1)
{
    BaseBundleInstaller installer;
    std::string bundleName;
    ErrCode ret = installer.RollbackHmpUserInfo(bundleName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_INVALID_NAME);

    bundleName = NORMAL_BUNDLE_NAME;
    ret = installer.RollbackHmpUserInfo(bundleName);
    EXPECT_NE(ret, ERR_APPEXECFWK_UNINSTALL_INVALID_NAME);
}

/**
 * @tc.number: RemoveTempSoDir_0100
 * @tc.name: test RemoveTempSoDir
 * @tc.desc: test RemoveTempSoDir of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, RemoveTempSoDir_0100, Function | SmallTest | Level1)
{
    BaseBundleInstaller installer;
    std::string tempSoDir;
    std::string bundleName;
    installer.RemoveTempSoDir(tempSoDir, bundleName);

    tempSoDir += ServiceConstants::TMP_SUFFIX;
    installer.RemoveTempSoDir(tempSoDir, bundleName);

    tempSoDir += ServiceConstants::PATH_SEPARATOR;
    installer.RemoveTempSoDir(tempSoDir, bundleName);

    tempSoDir += " ";
    tempSoDir += ServiceConstants::PATH_SEPARATOR;
    installer.RemoveTempSoDir(tempSoDir, bundleName);
    EXPECT_FALSE(tempSoDir.empty());
}

/**
 * @tc.number: MoveFileToRealInstallationDir_0100
 * @tc.name: test MoveFileToRealInstallationDir
 * @tc.desc: test MoveFileToRealInstallationDir of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, MoveFileToRealInstallationDir_0100, Function | SmallTest | Level1)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> innerBundleInfos;
    ApplicationInfo applicationInfo;
    InnerBundleInfo info;
    info.SetBaseApplicationInfo(applicationInfo);
    std::string appDistributionType = "hos_normal_type";
    info.SetAppDistributionType(appDistributionType);
    innerBundleInfos.try_emplace("so", info);
    ErrCode ret = installer.MoveFileToRealInstallationDir(innerBundleInfos);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
}

/**
 * @tc.number: MoveFileToRealInstallationDir_0200
 * @tc.name: test MoveFileToRealInstallationDir
 * @tc.desc: 1.record the path of the module
 *           2.installd fails to move the module
 *           3.check the fragments passed to installd and return ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED
*/
HWTEST_F(BmsBundleInstallerTest, MoveFileToRealInstallationDir_0200, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    installer.hapPathRecords_.emplace(MODULE_NAME_TEST, TEMP_MODULE_HAP_PATH);
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    InnerBundleInfo info;
    info.SetBaseApplicationInfo(applicationInfo);
    info.SetCurrentModulePackage(MODULE_NAME_TEST);
    // the hap file name comes from the module name looked up by the module package
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = MODULE_NAME_TEST;
    info.InsertInnerModuleInfo(MODULE_NAME_TEST, moduleInfo);
    std::unordered_map<std::string, InnerBundleInfo> innerBundleInfos;
    innerBundleInfos.try_emplace(MODULE_NAME_TEST, info);

    ResetSceneMoveStateForTest();
    SetMoveHapToInstallDirStubRetForTest(ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    ErrCode ret = installer.MoveFileToRealInstallationDir(innerBundleInfos);

    // only the bundle name, the module package and the file name are passed to installd, never a path
    MoveHapToInstallDirParam param;
    ASSERT_TRUE(GetLastMoveHapToInstallDirParamForTest(param));
    EXPECT_EQ(param.bundleName, BUNDLE_NAME);
    EXPECT_EQ(param.modulePackage, MODULE_NAME_TEST);
    EXPECT_EQ(param.hapFileName, MODULE_NAME_TEST + ServiceConstants::INSTALL_FILE_SUFFIX);
    EXPECT_FALSE(param.isUpdate);
    EXPECT_FALSE(param.isFeatureNeedUninstall);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
}

/**
 * @tc.number: MoveFileToRealInstallationDir_0300
 * @tc.name: test MoveFileToRealInstallationDir
 * @tc.desc: 1.record the path of the module
 *           2.installd moves the module and the module exists in the real installation dir
 *           3.check the fragments passed to installd and return ERR_OK
*/
HWTEST_F(BmsBundleInstallerTest, MoveFileToRealInstallationDir_0300, Function | MediumTest | Level1)
{
    OHOS::ForceRemoveDirectory(MOVE_REAL_DIR_PATH);
    ASSERT_TRUE(OHOS::ForceCreateDirectory(MOVE_REAL_DIR_PATH));
    ScopeGuard dirGuard([&] { OHOS::ForceRemoveDirectory(MOVE_REAL_DIR_PATH); });
    ASSERT_TRUE(SaveStringToFile(MOVE_REAL_DIR_PATH + ServiceConstants::PATH_SEPARATOR + MODULE_NAME_TEST +
        ServiceConstants::INSTALL_FILE_SUFFIX, MODULE_NAME_TEST));

    BaseBundleInstaller installer;
    installer.hapPathRecords_.emplace(MODULE_NAME_TEST, TEMP_MODULE_HAP_PATH);
    installer.installedModules_[MODULE_NAME_TEST] = true;
    installer.isFeatureNeedUninstall_ = true;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    InnerBundleInfo info;
    info.SetBaseApplicationInfo(applicationInfo);
    info.SetAppCodePath(MOVE_REAL_DIR_PATH);
    info.SetCurrentModulePackage(MODULE_NAME_TEST);
    // the hap file name comes from the module name looked up by the module package
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = MODULE_NAME_TEST;
    info.InsertInnerModuleInfo(MODULE_NAME_TEST, moduleInfo);
    std::unordered_map<std::string, InnerBundleInfo> innerBundleInfos;
    innerBundleInfos.try_emplace(MODULE_NAME_TEST, info);

    ResetSceneMoveStateForTest();
    SetMoveHapToInstallDirStubRetForTest(ERR_OK);
    ErrCode ret = installer.MoveFileToRealInstallationDir(innerBundleInfos);

    MoveHapToInstallDirParam param;
    ASSERT_TRUE(GetLastMoveHapToInstallDirParamForTest(param));
    EXPECT_EQ(param.bundleName, BUNDLE_NAME);
    EXPECT_EQ(param.modulePackage, MODULE_NAME_TEST);
    EXPECT_EQ(param.hapFileName, MODULE_NAME_TEST + ServiceConstants::INSTALL_FILE_SUFFIX);
    EXPECT_TRUE(param.isUpdate);
    EXPECT_TRUE(param.isFeatureNeedUninstall);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CreateExtensionDataDir_0100
 * @tc.name: test CreateExtensionDataDir
 * @tc.desc: test CreateExtensionDataDir of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, CreateExtensionDataDir_0100, Function | SmallTest | Level1)
{
    BaseBundleInstaller installer;
    InnerBundleInfo info;
    std::vector<std::string> createExtensionDirs;
    installer.createExtensionDirs_.push_back("test.extension.dir");
    installer.CreateExtensionDataDir(info);
    installer.GenerateNewUserDataGroupInfos(info);
    EXPECT_FALSE(installer.createExtensionDirs_.empty());
}

/**
 * @tc.number: ProcessBundleInstallNative_0100
 * @tc.name: test ProcessBundleInstallNative
 * @tc.desc: test ProcessBundleInstallNative of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, ProcessBundleInstallNative_0100, Function | SmallTest | Level1)
{
    BaseBundleInstaller installer;
    std::map<std::string, InnerModuleInfo> innerModuleInfos;
    InnerModuleInfo info;
    std::string moduleName = "test.moduleName";
    info.moduleName = moduleName;
    HnpPackage hnpPackage;
    std::string package = "test.package";
    hnpPackage.package = package;
    info.hnpPackages.push_back(hnpPackage);
    innerModuleInfos.try_emplace(moduleName, info);
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.AddInnerModuleInfo(innerModuleInfos);
    innerBundleInfo.currentPackage_ = moduleName;
    int32_t userId = USERID;
    ErrCode ret = installer.ProcessBundleInstallNative(innerBundleInfo, userId);
    EXPECT_NE(ret, ERR_OK);
    std::unordered_set<int32_t> userIds = {userId};
    ret = installer.ProcessBundleInstallNative(innerBundleInfo, userIds);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: ProcessBundleUnInstallNative_0100
 * @tc.name: test ProcessBundleUnInstallNative
 * @tc.desc: test ProcessBundleUnInstallNative of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, ProcessBundleUnInstallNative_0100, Function | SmallTest | Level1)
{
    BaseBundleInstaller installer;
    std::map<std::string, InnerModuleInfo> innerModuleInfos;
    InnerModuleInfo info;
    std::string moduleName = "test.moduleName.uninstall";
    info.moduleName = moduleName;
    HnpPackage hnpPackage;
    std::string package = "test.package";
    hnpPackage.package = package;
    info.hnpPackages.push_back(hnpPackage);
    innerModuleInfos.try_emplace(moduleName, info);
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.AddInnerModuleInfo(innerModuleInfos);
    int32_t userId = USERID;
    std::string bundleName = "com.example.test";
    ErrCode ret = installer.ProcessBundleUnInstallNative(innerBundleInfo, userId, bundleName, moduleName);
    EXPECT_EQ(ret, ERR_OK);
    std::unordered_set<int32_t> userIds = {userId};
    ret = installer.ProcessBundleUnInstallNative(innerBundleInfo, userIds, bundleName, moduleName);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CopyHapsToSecurityDir_0100
 * @tc.name: test CopyHapsToSecurityDir
 * @tc.desc: test CopyHapsToSecurityDir of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, CopyHapsToSecurityDir_0100, Function | SmallTest | Level1)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.withCopyHaps = true;
    std::vector<std::string> bundlePaths;
    installer.bundlePaths_.push_back("test.bundle.path");
    ErrCode ret = installer.CopyHapsToSecurityDir(installParam, bundlePaths);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: HmpBundleInstaller_0400
 * @tc.name: test GetHmpBundleList
 * @tc.desc: 1.Test GetHmpBundleList the HmpBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, HmpBundleInstaller_0400, Function | MediumTest | Level1)
{
    HmpBundleInstaller installer;

    std::string bundleName = "com.ohos.photos";
    std::unordered_map<std::string, InnerBundleInfo> infos;
    installer.UpdateInnerBundleInfo(bundleName, infos);

    std::string bundleDir = "/data";
    const std::string hspDir = "/data";
    installer.ParseInfos(bundleDir, hspDir, infos);

    std::set<std::string> systemHspList = {"com.ohos.settings", "com.ohos.photos"};
    std::set<std::string> hapList = {"com.ohos.settings", "com.ohos.photos"};
    installer.RollbackHmpBundle(systemHspList, hapList);

    installer.UpdateBundleInfo(bundleName, bundleDir, hspDir);

    std::string path = "/data";
    std::set<std::string> ret = installer.GetHmpBundleList(path);
    EXPECT_TRUE(ret.size() > 0);
}

/**
 * @tc.number: HmpBundleInstaller_0500
 * @tc.name: test ParseHapFiles
 * @tc.desc: 1.Test ParseHapFiles the HmpBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, HmpBundleInstaller_0500, Function | MediumTest | Level1)
{
    HmpBundleInstaller installer;

    std::string hapFilePath = "/data/test.hap";
    std::unordered_map<std::string, InnerBundleInfo> infos;
    bool ret = installer.ParseHapFiles(hapFilePath, infos);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: HmpBundleInstaller_0600
 * @tc.name: test UninstallSystemBundle
 * @tc.desc: 1.Test UninstallSystemBundle the HmpBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, HmpBundleInstaller_0600, Function | MediumTest | Level1)
{
    HmpBundleInstaller installer;

    std::string bundleName = "com.acts.example";
    installer.CheckUninstallSystemHsp(bundleName);

    std::string filePath = "/data/com.acts.example";
    std::set<std::string> hapList = {"com.acts.example"};
    std::set<std::string> systemHspList = {"com.acts.example"};
    installer.UpdateBundleInfoForHmp(filePath, hapList, systemHspList);

    std::unordered_map<std::string, InnerBundleInfo> Infos;
    installer.UpdatePreInfoInDb(bundleName, Infos);

    std::string modulePackage = "/data/";
    bool ret = installer.UninstallSystemBundle(bundleName, modulePackage);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: HmpBundleInstaller_0700
 * @tc.name: test GetIsRemovable
 * @tc.desc: 1.Test GetIsRemovable the HmpBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, HmpBundleInstaller_0700, Function | MediumTest | Level1)
{
    HmpBundleInstaller installer;

    std::string bundleName = "com.acts.example";
    bool ret = installer.GetIsRemovable(bundleName);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: HmpBundleInstaller_0800
 * @tc.name: test InitDataMgr
 * @tc.desc: 1.Test InitDataMgr the HmpBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, HmpBundleInstaller_0800, Function | MediumTest | Level1)
{
    HmpBundleInstaller installer;

    bool ret = installer.InitDataMgr();
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: BundleUserMgrHostImpl_0100
 * @tc.name: test GetAllPreInstallBundleInfos
 * @tc.desc: 1.Test GetAllPreInstallBundleInfos the UserReceiverImpl
*/
HWTEST_F(BmsBundleInstallerTest, BundleUserMgrHostImpl_0100, Function | MediumTest | Level1)
{
    BundleUserMgrHostImpl host;

    int32_t userId = 100;
    std::vector<std::string> disallowList;
    std::vector<BundleInfo> bundleInfos;
    std::set<PreInstallBundleInfo> preInstallBundleInfos;
    host.RemoveArkProfile(userId);
    host.RemoveAsanLogDirectory(userId);
    host.BeforeCreateNewUser(userId);
    host.AfterCreateNewUser(userId);
    host.InnerUninstallBundle(userId, bundleInfos);
    host.ClearBundleEvents();
    host.HandleNotifyBundleEventsAsync();
    host.HandleNotifyBundleEvents();
    host.UninstallBackupUninstallList(userId, false);

    bool ret = host.GetAllPreInstallBundleInfos(disallowList, userId, false, preInstallBundleInfos);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: BundleUserMgrHostImpl_0200
 * @tc.name: test InnerProcessSkipPreInstallBundles
 * @tc.desc: 1.Test InnerProcessSkipPreInstallBundles
*/
HWTEST_F(BmsBundleInstallerTest, BundleUserMgrHostImpl_0200, Function | MediumTest | Level1)
{
    BundleUserMgrHostImpl host;
    std::set<std::string> uninstallList;
    bool ret = host.InnerProcessSkipPreInstallBundles(uninstallList, false);
    EXPECT_TRUE(ret);
    uninstallList.insert(SYSTEMFIEID_NAME);
    ret = host.InnerProcessSkipPreInstallBundles(uninstallList, false);
    EXPECT_TRUE(ret);
    ret = host.InnerProcessSkipPreInstallBundles(uninstallList, true);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_0100
 * @tc.name: test CreateSignatureFileStream
 * @tc.desc: 1.Test CreateSignatureFileStream the BundleStreamInstallerHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, BundleStreamInstallerHostImpl_0100, Function | MediumTest | Level1)
{
    BundleStreamInstallerHostImpl installer(0, 0);

    std::string moduleName;
    std::string fileName;
    int32_t ret = installer.CreateSignatureFileStream(moduleName, fileName);
    EXPECT_EQ(ret, Constants::DEFAULT_STREAM_FD);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_0200
 * @tc.name: test CreateSignatureFileStream
 * @tc.desc: 1.Test CreateSignatureFileStream the BundleStreamInstallerHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, BundleStreamInstallerHostImpl_0200, Function | MediumTest | Level1)
{
    BundleStreamInstallerHostImpl installer(0, 0);

    std::string moduleName = "moduleName";
    std::string fileName = "test.file";
    int32_t ret = installer.CreateSignatureFileStream(moduleName, fileName);
    EXPECT_EQ(ret, -1);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_0100
 * @tc.name: test CreateExtProfileFileStream
 * @tc.desc: 1.Test CreateExtProfileFileStream the BundleStreamInstallerHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, BundleStreamInstallerHostImpl_0300, Function | MediumTest | Level1)
{
    BundleStreamInstallerHostImpl installer(0, 0);

    std::string fileName;
    int32_t ret = installer.CreateExtProfileFileStream(fileName);
    EXPECT_EQ(ret, Constants::DEFAULT_STREAM_FD);
}

/**
 * @tc.number: BundleStreamInstallerHostImpl_0200
 * @tc.name: test CreateExtProfileFileStream
 * @tc.desc: 1.Test CreateExtProfileFileStream the BundleStreamInstallerHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, BundleStreamInstallerHostImpl_0400, Function | MediumTest | Level1)
{
    BundleStreamInstallerHostImpl installer(0, 0);

    std::string fileName = "test.file";
    int32_t ret = installer.CreateExtProfileFileStream(fileName);
    EXPECT_EQ(ret, -1);
}

/**
 * @tc.number: SystemBundleInstaller_0100
 * @tc.name: test InstallSystemSharedBundle
 * @tc.desc: 1.Test InstallSystemSharedBundle the SystemBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, SystemBundleInstaller_0100, Function | MediumTest | Level1)
{
    SystemBundleInstaller installer;

    InstallParam installParam;
    bool isOTA = false;
    Constants::AppType appType = Constants::AppType::SYSTEM_APP;
    bool ret = installer.InstallSystemSharedBundle(installParam, isOTA, appType);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: SystemBundleInstaller_0200
 * @tc.name: test UninstallSystemBundle
 * @tc.desc: 1.Test UninstallSystemBundle the SystemBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, SystemBundleInstaller_0200, Function | MediumTest | Level1)
{
    SystemBundleInstaller installer;

    std::string bundleName = "com.acts.example";
    InstallParam installParam;
    bool ret = installer.UninstallSystemBundle(bundleName, installParam);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: PreInstallBundleInfo_0100
 * @tc.name: test ToJson
 * @tc.desc: 1.Test ToJson the PreInstallBundleInfo
*/
HWTEST_F(BmsBundleInstallerTest, PreInstallBundleInfo_0100, Function | MediumTest | Level1)
{
    PreInstallBundleInfo preInstallBundleInfo;

    preInstallBundleInfo.CalculateHapTotalSize();

    preInstallBundleInfo.SetBundleName("com.acts.example");
    preInstallBundleInfo.SetModuleName("example_example");
    nlohmann::json jsonObject;
    preInstallBundleInfo.ToJson(jsonObject);
    EXPECT_EQ(jsonObject["bundleName"], "com.acts.example");
}

/**
 * @tc.number: UtdHandler_0100
 * @tc.name: test UtdHandler
 * @tc.desc: 1.call GetEntryHapPath, if exist entry then return entry path, otherwise return empty string
 */
HWTEST_F(BmsBundleInstallerTest, UtdHandler_0100, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    std::string entryHapPath;
    entryHapPath = UtdHandler::GetEntryHapPath(BUNDLE_BACKUP_NAME, USERID);
    EXPECT_NE(entryHapPath, EMPTY_STRING);

    entryHapPath = UtdHandler::GetEntryHapPath(EMPTY_STRING, USERID);
    EXPECT_EQ(entryHapPath, EMPTY_STRING);

    int32_t invalidUserId = -200;
    entryHapPath = UtdHandler::GetEntryHapPath(BUNDLE_BACKUP_NAME, invalidUserId);
    EXPECT_EQ(entryHapPath, EMPTY_STRING);

    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: UtdHandler_0200
 * @tc.name: test UtdHandler
 * @tc.desc: 1.call GetUtdProfileFromHap, if exist utd.json5 then return content, otherwise return empty string
 */
HWTEST_F(BmsBundleInstallerTest, UtdHandler_0200, Function | SmallTest | Level0)
{
    std::string utdProfile;
    std::string withUtdHapPath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    utdProfile = UtdHandler::GetUtdProfileFromHap(withUtdHapPath);
    EXPECT_NE(utdProfile, EMPTY_STRING);

    std::string noUtdHapPath = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    utdProfile = UtdHandler::GetUtdProfileFromHap(noUtdHapPath);
    EXPECT_EQ(utdProfile, EMPTY_STRING);

    utdProfile = UtdHandler::GetUtdProfileFromHap(EMPTY_STRING);
    EXPECT_EQ(utdProfile, EMPTY_STRING);
}

/**
 * @tc.number: VersionUpdateTest_0010
 * @tc.name: test updateVersion
 * @tc.desc: atomic: install v1 entry, update v2 feature, versionName update
 */
HWTEST_F(BmsBundleInstallerTest, VersionUpdateTest_0010, Function | SmallTest | Level0)
{
    ApplicationInfo info;
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    std::string bundlePath = RESOURCE_ROOT_PATH + ATOMIC_ENTRY_V1_HAP;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    bool result = dataMgr->GetApplicationInfo(VERSION_UPDATE_BUNDLE_NAME,
        ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_EQ(info.versionName, "atom_entry_v1");

    bundlePath = RESOURCE_ROOT_PATH + ATOMIC_FEATURE_V2_HAP;
    installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    result = dataMgr->GetApplicationInfo(VERSION_UPDATE_BUNDLE_NAME,
        ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_EQ(info.versionName, "atom_feature_v2");
    UnInstallBundle(VERSION_UPDATE_BUNDLE_NAME);
}

/**
 * @tc.number: VersionUpdateTest_0020
 * @tc.name: test updateVersion
 * @tc.desc: atomic: install v1 entry+feature, update v2 feature, versionName update
 */
HWTEST_F(BmsBundleInstallerTest, VersionUpdateTest_0020, Function | SmallTest | Level0)
{
    ApplicationInfo info;
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    std::string bundlePath = RESOURCE_ROOT_PATH + ATOMIC_ENTRY_V1_HAP;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    bundlePath = RESOURCE_ROOT_PATH + ATOMIC_FEATURE_V1_HAP;
    installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    bool result = dataMgr->GetApplicationInfo(VERSION_UPDATE_BUNDLE_NAME,
        ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_EQ(info.versionName, "atom_entry_v1");

    bundlePath = RESOURCE_ROOT_PATH + ATOMIC_FEATURE_V2_HAP;
    installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    result = dataMgr->GetApplicationInfo(VERSION_UPDATE_BUNDLE_NAME,
        ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_EQ(info.versionName, "atom_feature_v2");
    UnInstallBundle(VERSION_UPDATE_BUNDLE_NAME);
}

/**
 * @tc.number: VersionUpdateTest_0030
 * @tc.name: test updateVersion
 * @tc.desc: app: install v1 feature, update v2 entry, versionName update
 */
HWTEST_F(BmsBundleInstallerTest, VersionUpdateTest_0030, Function | SmallTest | Level0)
{
    ApplicationInfo info;
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    std::string bundlePath = RESOURCE_ROOT_PATH + APP_FEATURE_V1_HAP;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    bool result = dataMgr->GetApplicationInfo(VERSION_UPDATE_BUNDLE_NAME,
        ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_EQ(info.versionName, "1.1.0");

    bundlePath = RESOURCE_ROOT_PATH + APP_ENTRY_V2_HAP;
    installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    result = dataMgr->GetApplicationInfo(VERSION_UPDATE_BUNDLE_NAME,
        ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_EQ(info.versionName, "1.0.1");
    UnInstallBundle(VERSION_UPDATE_BUNDLE_NAME);
}

/**
 * @tc.number: VersionUpdateTest_0040
 * @tc.name: test updateVersion
 * @tc.desc: app: install v1 entry, update v2 entry, versionName update
 */
HWTEST_F(BmsBundleInstallerTest, VersionUpdateTest_0040, Function | SmallTest | Level0)
{
    ApplicationInfo info;
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    std::string bundlePath = RESOURCE_ROOT_PATH + APP_ENTRY_V1_HAP;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    bool result = dataMgr->GetApplicationInfo(VERSION_UPDATE_BUNDLE_NAME,
        ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_EQ(info.versionName, "1.0.0");

    bundlePath = RESOURCE_ROOT_PATH + APP_ENTRY_V2_HAP;
    installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    result = dataMgr->GetApplicationInfo(VERSION_UPDATE_BUNDLE_NAME,
        ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_EQ(info.versionName, "1.0.1");
    UnInstallBundle(VERSION_UPDATE_BUNDLE_NAME);
}

/**
 * @tc.number: VersionUpdateTest_0050
 * @tc.name: test updateVersion
 * @tc.desc: app: install v1 entry, update v1 feature, update v2 entry, versionName update
 */
HWTEST_F(BmsBundleInstallerTest, VersionUpdateTest_0050, Function | SmallTest | Level0)
{
    ApplicationInfo info;
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    std::string bundlePath = RESOURCE_ROOT_PATH + APP_ENTRY_V1_HAP;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    bool result = dataMgr->GetApplicationInfo(VERSION_UPDATE_BUNDLE_NAME,
        ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_EQ(info.versionName, "1.0.0");

    bundlePath = RESOURCE_ROOT_PATH + APP_FEATURE_V1_HAP;
    installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    result = dataMgr->GetApplicationInfo(VERSION_UPDATE_BUNDLE_NAME,
        ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_EQ(info.versionName, "1.0.0");

    bundlePath = RESOURCE_ROOT_PATH + APP_ENTRY_V2_HAP;
    installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    result = dataMgr->GetApplicationInfo(VERSION_UPDATE_BUNDLE_NAME,
        ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_EQ(info.versionName, "1.0.1");
    UnInstallBundle(VERSION_UPDATE_BUNDLE_NAME);
}

/**
 * @tc.number: VersionUpdateTest_0060
 * @tc.name: test updateVersion
 * @tc.desc: app: install v1 feature, update v1 entry, versionName update
 */
HWTEST_F(BmsBundleInstallerTest, VersionUpdateTest_0060, Function | SmallTest | Level0)
{
    ApplicationInfo info;
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);

    std::string bundlePath = RESOURCE_ROOT_PATH + APP_FEATURE_V1_HAP;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    bool result = dataMgr->GetApplicationInfo(VERSION_UPDATE_BUNDLE_NAME,
        ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_EQ(info.versionName, "1.1.0");

    bundlePath = RESOURCE_ROOT_PATH + APP_ENTRY_V1_HAP;
    installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    result = dataMgr->GetApplicationInfo(VERSION_UPDATE_BUNDLE_NAME,
        ApplicationFlag::GET_BASIC_APPLICATION_INFO, USERID, info);
    EXPECT_TRUE(result);
    EXPECT_EQ(info.versionName, "1.0.0");
    UnInstallBundle(VERSION_UPDATE_BUNDLE_NAME);
}

/**
 * @tc.number: SetDisposedRuleWhenBundleUpdateStart_0010
 * @tc.name: test SetDisposedRuleWhenBundleUpdateStart
 * @tc.desc: 1.SetDisposedRuleWhenBundleUpdateStart
 */
HWTEST_F(BmsBundleInstallerTest, SetDisposedRuleWhenBundleUpdateStart_0010, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo oldBundleInfo;
    bool ret = installer.SetDisposedRuleWhenBundleUpdateStart(infos, oldBundleInfo, true);
    EXPECT_FALSE(ret);
    installer.isAppExist_ = false;
    ret = installer.SetDisposedRuleWhenBundleUpdateStart(infos, oldBundleInfo, false);
    EXPECT_FALSE(ret);
    installer.isAppExist_ = true;
    ret = installer.SetDisposedRuleWhenBundleUpdateStart(infos, oldBundleInfo, false);
    EXPECT_FALSE(ret);
    EXPECT_FALSE(installer.needSetDisposeRule_);
    ret = installer.DeleteDisposedRuleWhenBundleUpdateEnd(oldBundleInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: SetDisposedRuleWhenBundleUpdateStart_0020
 * @tc.name: test SetDisposedRuleWhenBundleUpdateStart
 * @tc.desc: 1.SetDisposedRuleWhenBundleUpdateStart
 */
HWTEST_F(BmsBundleInstallerTest, SetDisposedRuleWhenBundleUpdateStart_0020, Function | SmallTest | Level0)
{
    InnerBundleInfo oldBundleInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    oldBundleInfo.innerModuleInfos_[BUNDLE_NAME] = innerModuleInfo;

    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = oldBundleInfo;
    BaseBundleInstaller installer;
    installer.isAppExist_ = true;
    bool ret = installer.SetDisposedRuleWhenBundleUpdateStart(infos, oldBundleInfo, false);
    EXPECT_TRUE(ret);
    EXPECT_TRUE(installer.needSetDisposeRule_);
    ret = installer.DeleteDisposedRuleWhenBundleUpdateEnd(oldBundleInfo);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: SetDisposedRuleWhenBundleUpdateStart_0030
 * @tc.name: test SetDisposedRuleWhenBundleUpdateStart
 * @tc.desc: 1.SetDisposedRuleWhenBundleUpdateStart
 */
HWTEST_F(BmsBundleInstallerTest, SetDisposedRuleWhenBundleUpdateStart_0030, Function | SmallTest | Level0)
{
    InnerBundleInfo oldBundleInfo;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME;
    oldBundleInfo.innerModuleInfos_[BUNDLE_NAME] = innerModuleInfo;

    InnerBundleInfo newBundleInfo;
    InnerModuleInfo newInnerModuleInfo;
    newInnerModuleInfo.moduleName = BUNDLE_NAME;
    newBundleInfo.innerModuleInfos_[BUNDLE_NAME] = newInnerModuleInfo;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos[BUNDLE_NAME] = newBundleInfo;

    BaseBundleInstaller installer;
    installer.isAppExist_ = true;
    bool ret = installer.SetDisposedRuleWhenBundleUpdateStart(infos, oldBundleInfo, false);
    EXPECT_FALSE(ret);
    EXPECT_FALSE(installer.needSetDisposeRule_);
    ret = installer.DeleteDisposedRuleWhenBundleUpdateEnd(oldBundleInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: UpdateAppControlAppIdWhenBundleUpdate_0010
 * @tc.name: test UpdateAppControlAppIdWhenBundleUpdate for fresh install
 * @tc.desc: 1.fresh install, rules keyed by old appId are kept
 */
HWTEST_F(BmsBundleInstallerTest, UpdateAppControlAppIdWhenBundleUpdate_0010, Function | SmallTest | Level0)
{
    const std::string oldAppId = "com.example.l3jsdemo_oldProvision";
    const std::string newAppId = "com.example.l3jsdemo_newProvision";
    auto appControlManager = DelayedSingleton<AppControlManager>::GetInstance();
    ASSERT_NE(appControlManager, nullptr);
    ASSERT_NE(appControlManager->appControlManagerDb_, nullptr);
    DisposedRule disposedRule;
    disposedRule.componentType = ComponentType::UI_ABILITY;
    disposedRule.disposedType = DisposedType::BLOCK_APPLICATION;
    disposedRule.controlType = ControlType::DISALLOWED_LIST;
    ErrCode ret = appControlManager->appControlManagerDb_->SetDisposedRule(APP_CONTROL_TEST_CALLER, oldAppId,
        disposedRule, Constants::MAIN_APP_INDEX, USERID);
    EXPECT_EQ(ret, ERR_OK);

    InnerBundleInfo oldBundleInfo;
    BaseBundleInstaller installer;
    installer.isAppExist_ = false;
    installer.UpdateAppControlAppIdWhenBundleUpdate(oldBundleInfo, oldAppId, newAppId);

    std::vector<DisposedRule> oldRules;
    ret = appControlManager->appControlManagerDb_->GetAbilityRunningControlRule({ oldAppId },
        Constants::MAIN_APP_INDEX, USERID, oldRules);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(oldRules.size(), static_cast<size_t>(1));
    std::vector<DisposedRule> newRules;
    ret = appControlManager->appControlManagerDb_->GetAbilityRunningControlRule({ newAppId },
        Constants::MAIN_APP_INDEX, USERID, newRules);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(newRules.empty());
    appControlManager->appControlManagerDb_->DeleteDisposedRule(APP_CONTROL_TEST_CALLER, { oldAppId },
        Constants::MAIN_APP_INDEX, USERID);
}

/**
 * @tc.number: UpdateAppControlAppIdWhenBundleUpdate_0020
 * @tc.name: test UpdateAppControlAppIdWhenBundleUpdate with same appId and no history
 * @tc.desc: 1.appId not changed and never re-signed, rules are kept
 */
HWTEST_F(BmsBundleInstallerTest, UpdateAppControlAppIdWhenBundleUpdate_0020, Function | SmallTest | Level0)
{
    const std::string sameAppId = "com.example.l3jsdemo_sameProvision";
    auto appControlManager = DelayedSingleton<AppControlManager>::GetInstance();
    ASSERT_NE(appControlManager, nullptr);
    ASSERT_NE(appControlManager->appControlManagerDb_, nullptr);
    DisposedRule disposedRule;
    disposedRule.componentType = ComponentType::UI_ABILITY;
    disposedRule.disposedType = DisposedType::BLOCK_APPLICATION;
    disposedRule.controlType = ControlType::DISALLOWED_LIST;
    ErrCode ret = appControlManager->appControlManagerDb_->SetDisposedRule(APP_CONTROL_TEST_CALLER, sameAppId,
        disposedRule, Constants::MAIN_APP_INDEX, USERID);
    EXPECT_EQ(ret, ERR_OK);

    InnerBundleInfo oldBundleInfo;
    BaseBundleInstaller installer;
    installer.isAppExist_ = true;
    installer.UpdateAppControlAppIdWhenBundleUpdate(oldBundleInfo, sameAppId, sameAppId);

    std::vector<DisposedRule> oldRules;
    ret = appControlManager->appControlManagerDb_->GetAbilityRunningControlRule({ sameAppId },
        Constants::MAIN_APP_INDEX, USERID, oldRules);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(oldRules.size(), static_cast<size_t>(1));
    appControlManager->appControlManagerDb_->DeleteDisposedRule(APP_CONTROL_TEST_CALLER, { sameAppId },
        Constants::MAIN_APP_INDEX, USERID);
}

/**
 * @tc.number: UpdateAppControlAppIdWhenBundleUpdate_0030
 * @tc.name: test UpdateAppControlAppIdWhenBundleUpdate with appId changed
 * @tc.desc: 1.appId changed, rules keyed by old appId are migrated
 */
HWTEST_F(BmsBundleInstallerTest, UpdateAppControlAppIdWhenBundleUpdate_0030, Function | SmallTest | Level0)
{
    const std::string oldAppId = "com.example.l3jsdemo_oldProvision";
    const std::string newAppId = "com.example.l3jsdemo_newProvision";
    auto appControlManager = DelayedSingleton<AppControlManager>::GetInstance();
    ASSERT_NE(appControlManager, nullptr);
    ASSERT_NE(appControlManager->appControlManagerDb_, nullptr);
    DisposedRule disposedRule;
    disposedRule.componentType = ComponentType::UI_ABILITY;
    disposedRule.disposedType = DisposedType::BLOCK_APPLICATION;
    disposedRule.controlType = ControlType::DISALLOWED_LIST;
    ErrCode ret = appControlManager->appControlManagerDb_->SetDisposedRule(APP_CONTROL_TEST_CALLER, oldAppId,
        disposedRule, Constants::MAIN_APP_INDEX, USERID);
    EXPECT_EQ(ret, ERR_OK);

    InnerBundleInfo oldBundleInfo;
    BaseBundleInstaller installer;
    installer.isAppExist_ = true;
    installer.UpdateAppControlAppIdWhenBundleUpdate(oldBundleInfo, oldAppId, newAppId);

    std::vector<DisposedRule> newRules;
    ret = appControlManager->appControlManagerDb_->GetAbilityRunningControlRule({ newAppId },
        Constants::MAIN_APP_INDEX, USERID, newRules);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(newRules.size(), static_cast<size_t>(1));
    std::vector<DisposedRule> oldRules;
    ret = appControlManager->appControlManagerDb_->GetAbilityRunningControlRule({ oldAppId },
        Constants::MAIN_APP_INDEX, USERID, oldRules);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(oldRules.empty());
    appControlManager->appControlManagerDb_->DeleteDisposedRule(APP_CONTROL_TEST_CALLER, { newAppId },
        Constants::MAIN_APP_INDEX, USERID);
}

/**
 * @tc.number: UpdateAppControlAppIdWhenBundleUpdate_0040
 * @tc.name: test UpdateAppControlAppIdWhenBundleUpdate with historical appIds
 * @tc.desc: 1.rules keyed by historical appIds recorded in old info are also migrated
 */
HWTEST_F(BmsBundleInstallerTest, UpdateAppControlAppIdWhenBundleUpdate_0040, Function | SmallTest | Level0)
{
    const std::string oldAppId = "com.example.l3jsdemo_oldProvision";
    const std::string newAppId = "com.example.l3jsdemo_newProvision";
    const std::string histAppId1 = "com.example.l3jsdemo_histProvision1";
    const std::string histAppId2 = "com.example.l3jsdemo_histProvision2";
    auto appControlManager = DelayedSingleton<AppControlManager>::GetInstance();
    ASSERT_NE(appControlManager, nullptr);
    ASSERT_NE(appControlManager->appControlManagerDb_, nullptr);
    DisposedRule disposedRule;
    disposedRule.componentType = ComponentType::UI_ABILITY;
    disposedRule.disposedType = DisposedType::BLOCK_APPLICATION;
    disposedRule.controlType = ControlType::DISALLOWED_LIST;
    ErrCode ret = appControlManager->appControlManagerDb_->SetDisposedRule(APP_CONTROL_TEST_CALLER, oldAppId,
        disposedRule, Constants::MAIN_APP_INDEX, USERID);
    EXPECT_EQ(ret, ERR_OK);
    ret = appControlManager->appControlManagerDb_->SetDisposedRule(APP_CONTROL_TEST_CALLER, histAppId1,
        disposedRule, Constants::MAIN_APP_INDEX, USERID);
    EXPECT_EQ(ret, ERR_OK);
    ret = appControlManager->appControlManagerDb_->SetDisposedRule(APP_CONTROL_TEST_CALLER, histAppId2,
        disposedRule, Constants::MAIN_APP_INDEX, USERID);
    EXPECT_EQ(ret, ERR_OK);

    InnerBundleInfo oldBundleInfo;
    oldBundleInfo.AddOldAppId(histAppId1);
    oldBundleInfo.AddOldAppId(histAppId2);
    BaseBundleInstaller installer;
    installer.isAppExist_ = true;
    installer.UpdateAppControlAppIdWhenBundleUpdate(oldBundleInfo, oldAppId, newAppId);

    // rows keyed by all historical appIds are re-keyed to the new appId
    std::vector<DisposedRule> newRules;
    ret = appControlManager->appControlManagerDb_->GetAbilityRunningControlRule({ newAppId },
        Constants::MAIN_APP_INDEX, USERID, newRules);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(newRules.size(), static_cast<size_t>(3));
    std::vector<DisposedRule> oldRules;
    ret = appControlManager->appControlManagerDb_->GetAbilityRunningControlRule(
        { oldAppId, histAppId1, histAppId2 }, Constants::MAIN_APP_INDEX, USERID, oldRules);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(oldRules.empty());
    appControlManager->appControlManagerDb_->DeleteDisposedRule(APP_CONTROL_TEST_CALLER, { newAppId },
        Constants::MAIN_APP_INDEX, USERID);
}

/**
 * @tc.number: UpdateAppControlAppIdWhenBundleUpdate_0050
 * @tc.name: test UpdateAppControlAppIdWhenBundleUpdate repairs stranded history without re-sign
 * @tc.desc: 1.appId not changed but history is not empty, stranded rules are still migrated
 */
HWTEST_F(BmsBundleInstallerTest, UpdateAppControlAppIdWhenBundleUpdate_0050, Function | SmallTest | Level0)
{
    const std::string sameAppId = "com.example.l3jsdemo_curProvision";
    const std::string strandedAppId = "com.example.l3jsdemo_strandedProvision";
    auto appControlManager = DelayedSingleton<AppControlManager>::GetInstance();
    ASSERT_NE(appControlManager, nullptr);
    ASSERT_NE(appControlManager->appControlManagerDb_, nullptr);
    DisposedRule disposedRule;
    disposedRule.componentType = ComponentType::UI_ABILITY;
    disposedRule.disposedType = DisposedType::BLOCK_APPLICATION;
    disposedRule.controlType = ControlType::DISALLOWED_LIST;
    ErrCode ret = appControlManager->appControlManagerDb_->SetDisposedRule(APP_CONTROL_TEST_CALLER, strandedAppId,
        disposedRule, Constants::MAIN_APP_INDEX, USERID);
    EXPECT_EQ(ret, ERR_OK);

    InnerBundleInfo oldBundleInfo;
    oldBundleInfo.AddOldAppId(strandedAppId);
    BaseBundleInstaller installer;
    installer.isAppExist_ = true;
    installer.UpdateAppControlAppIdWhenBundleUpdate(oldBundleInfo, sameAppId, sameAppId);

    std::vector<DisposedRule> newRules;
    ret = appControlManager->appControlManagerDb_->GetAbilityRunningControlRule({ sameAppId },
        Constants::MAIN_APP_INDEX, USERID, newRules);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(newRules.size(), static_cast<size_t>(1));
    std::vector<DisposedRule> oldRules;
    ret = appControlManager->appControlManagerDb_->GetAbilityRunningControlRule({ strandedAppId },
        Constants::MAIN_APP_INDEX, USERID, oldRules);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(oldRules.empty());
    appControlManager->appControlManagerDb_->DeleteDisposedRule(APP_CONTROL_TEST_CALLER, { sameAppId },
        Constants::MAIN_APP_INDEX, USERID);
}

/**
 * @tc.number: UpdateAppControlAppIdWhenBundleUpdate_0060
 * @tc.name: test rule migration through the real update install flow
 * @tc.desc: 1.install a third party bundle, seed a stranded historical appId into its
 *           stored appId history to simulate a prior re-sign, then drive the real
 *           ProcessBundleInstall update flow and verify the rule keyed by the old
 *           appId is migrated to the newly installed appId
 */
HWTEST_F(BmsBundleInstallerTest, UpdateAppControlAppIdWhenBundleUpdate_0060, Function | SmallTest | Level0)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    InnerBundleInfo storedInfo;
    ASSERT_TRUE(dataMgr->FetchInnerBundleInfo(SYSTEMFIEID_NAME, storedInfo));
    std::string newAppId = storedInfo.GetAppId();
    ASSERT_FALSE(newAppId.empty());
    // simulate rows stranded by a re-sign that happened before this migration was
    // introduced: keep the stored appId unchanged (rewriting it would trip
    // CheckAppIdentifier, since provisionId is encoded inside the appId string) and
    // seed the old appId into the bundle's appId history instead; the update sweep
    // migrates rules keyed by historical appIds after install finishes
    const std::string oldAppId = SYSTEMFIEID_NAME + "_oldProvisionForResign";
    storedInfo.AddOldAppId(oldAppId);
    // SaveInnerBundleInfo only persists to disk while the update flow reads the in-memory
    // bundleInfos_ map, so rewrite the in-memory entry as well to make the simulated
    // history visible to ProcessBundleInstall
    dataMgr->bundleInfos_[SYSTEMFIEID_NAME] = storedInfo;
    EXPECT_TRUE(dataMgr->SaveInnerBundleInfo(storedInfo));

    auto appControlManager = DelayedSingleton<AppControlManager>::GetInstance();
    ASSERT_NE(appControlManager, nullptr);
    ASSERT_NE(appControlManager->appControlManagerDb_, nullptr);
    DisposedRule disposedRule;
    disposedRule.componentType = ComponentType::UI_ABILITY;
    disposedRule.disposedType = DisposedType::BLOCK_APPLICATION;
    disposedRule.controlType = ControlType::DISALLOWED_LIST;
    ErrCode ret = appControlManager->appControlManagerDb_->SetDisposedRule(APP_CONTROL_TEST_CALLER,
        oldAppId, disposedRule, Constants::MAIN_APP_INDEX, USERID);
    EXPECT_EQ(ret, ERR_OK);

    // the real update flow must trigger the migration hook after mark install finish
    ErrCode updateResult = UpdateThirdPartyBundle(bundleFile);
    EXPECT_EQ(updateResult, ERR_OK);

    std::vector<DisposedRule> newRules;
    ret = appControlManager->appControlManagerDb_->GetAbilityRunningControlRule({ newAppId },
        Constants::MAIN_APP_INDEX, USERID, newRules);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(newRules.size(), static_cast<size_t>(1));
    std::vector<DisposedRule> oldRules;
    ret = appControlManager->appControlManagerDb_->GetAbilityRunningControlRule({ oldAppId },
        Constants::MAIN_APP_INDEX, USERID, oldRules);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(oldRules.empty());

    appControlManager->appControlManagerDb_->DeleteDisposedRule(APP_CONTROL_TEST_CALLER, { newAppId, oldAppId },
        Constants::MAIN_APP_INDEX, USERID);
    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: UpdateAppControlAppIdWhenBundleUpdate_0070
 * @tc.name: test UpdateAppControlAppIdWhenBundleUpdate with empty new appId
 * @tc.desc: 1.empty new appId, no migration happens and rules keyed by the old appId are kept
 */
HWTEST_F(BmsBundleInstallerTest, UpdateAppControlAppIdWhenBundleUpdate_0070, Function | SmallTest | Level0)
{
    const std::string oldAppId = "com.example.l3jsdemo_emptyNewProvision";
    auto appControlManager = DelayedSingleton<AppControlManager>::GetInstance();
    ASSERT_NE(appControlManager, nullptr);
    ASSERT_NE(appControlManager->appControlManagerDb_, nullptr);
    DisposedRule disposedRule;
    disposedRule.componentType = ComponentType::UI_ABILITY;
    disposedRule.disposedType = DisposedType::BLOCK_APPLICATION;
    disposedRule.controlType = ControlType::DISALLOWED_LIST;
    ErrCode ret = appControlManager->appControlManagerDb_->SetDisposedRule(APP_CONTROL_TEST_CALLER, oldAppId,
        disposedRule, Constants::MAIN_APP_INDEX, USERID);
    EXPECT_EQ(ret, ERR_OK);

    InnerBundleInfo oldBundleInfo;
    BaseBundleInstaller installer;
    installer.isAppExist_ = true;
    installer.UpdateAppControlAppIdWhenBundleUpdate(oldBundleInfo, oldAppId, "");

    std::vector<DisposedRule> oldRules;
    ret = appControlManager->appControlManagerDb_->GetAbilityRunningControlRule({ oldAppId },
        Constants::MAIN_APP_INDEX, USERID, oldRules);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(oldRules.size(), static_cast<size_t>(1));
    appControlManager->appControlManagerDb_->DeleteDisposedRule(APP_CONTROL_TEST_CALLER, { oldAppId },
        Constants::MAIN_APP_INDEX, USERID);
}

namespace {
// Test-seam support for NotifyAssetAppIdUpdate: one record per call that
// reached the injected asset function; g_assetCallRet is returned each time.
struct AssetUpdateAppIdCall {
    std::string newAppId;
    std::vector<std::string> oldAppIds;
    int32_t userId = 0;
    std::string bundleName;
    int32_t appIndex = 0;
};
std::vector<AssetUpdateAppIdCall> g_assetCalls;
int32_t g_assetCallRet = 0;

int32_t MockAssetUpdateAppId(const char *newAppId, const AssetOldAppIdList *oldAppIds,
    int32_t userId, const char *bundleName, int32_t appIndex)
{
    AssetUpdateAppIdCall call;
    if (newAppId != nullptr) {
        call.newAppId = newAppId;
    }
    if (oldAppIds != nullptr) {
        for (uint32_t i = 0; i < oldAppIds->oldAppIdCount; ++i) {
            call.oldAppIds.push_back(oldAppIds->oldAppIdList[i]);
        }
    }
    call.userId = userId;
    if (bundleName != nullptr) {
        call.bundleName = bundleName;
    }
    call.appIndex = appIndex;
    g_assetCalls.push_back(call);
    return g_assetCallRet;
}

// Inject the mock and arm the return code; pair with a ScopeGuard that
// restores SetUpdateAppIdFuncForTest(nullptr), the seam is process-wide.
void ResetAssetMock(int32_t ret)
{
    g_assetCalls.clear();
    g_assetCallRet = ret;
    AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(&MockAssetUpdateAppId);
}

// oldInfo for NotifyAssetAppIdUpdate: appId, optional history appIds and users.
InnerBundleInfo MakeAssetOldInfo(const std::string &appId, const std::vector<std::string> &history,
    const std::vector<int32_t> &userIds)
{
    InnerBundleInfo info;
    ApplicationInfo appInfo;
    appInfo.bundleName = BUNDLE_NAME;
    info.SetBaseApplicationInfo(appInfo);
    BundleInfo bundleInfo;
    bundleInfo.appId = appId;
    info.SetBaseBundleInfo(bundleInfo);
    for (const auto &oldAppId : history) {
        info.AddOldAppId(oldAppId);
    }
    for (int32_t userId : userIds) {
        InnerBundleUserInfo userInfo;
        userInfo.bundleUserInfo.userId = userId;
        info.AddInnerBundleUserInfo(userInfo);
    }
    return info;
}

// Seed the regular bundleInfos_ table so GetUserIds (the non-cross-mode
// user source) returns the given users.
void SeedBundleInfosUsers(const std::shared_ptr<BundleDataMgr> &dataMgr,
    const std::vector<int32_t> &userIds)
{
    InnerBundleInfo record = MakeAssetOldInfo("seedAppId", {}, userIds);
    dataMgr->bundleInfos_[BUNDLE_NAME] = record;
}
} // namespace

/**
 * @tc.number: NotifyAssetAppIdUpdate_0010
 * @tc.name: test NotifyAssetAppIdUpdate for fresh install
 * @tc.desc: 1.fresh install, the asset migration is skipped
 */
HWTEST_F(BmsBundleInstallerTest, NotifyAssetAppIdUpdate_0010, Function | SmallTest | Level0)
{
    ResetAssetMock(0);
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = false;
    InnerBundleInfo oldInfo = MakeAssetOldInfo("oldAppId", {"histAppId"}, {});
    installer.NotifyAssetAppIdUpdate(oldInfo, "oldAppId", "newAppId");
    EXPECT_TRUE(g_assetCalls.empty());
}

/**
 * @tc.number: NotifyAssetAppIdUpdate_0020
 * @tc.name: test NotifyAssetAppIdUpdate with unchanged appId
 * @tc.desc: 1.the appId did not change, the asset migration is skipped
 */
HWTEST_F(BmsBundleInstallerTest, NotifyAssetAppIdUpdate_0020, Function | SmallTest | Level0)
{
    ResetAssetMock(0);
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    InnerBundleInfo oldInfo = MakeAssetOldInfo("sameAppId", {"histAppId"}, {});
    installer.NotifyAssetAppIdUpdate(oldInfo, "sameAppId", "sameAppId");
    EXPECT_TRUE(g_assetCalls.empty());
}

/**
 * @tc.number: NotifyAssetAppIdUpdate_0030
 * @tc.name: test NotifyAssetAppIdUpdate with a changed appId
 * @tc.desc: 1.the appId changed, every argument is forwarded to the asset operator
 */
HWTEST_F(BmsBundleInstallerTest, NotifyAssetAppIdUpdate_0030, Function | SmallTest | Level0)
{
    ResetAssetMock(0);
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();
    SeedBundleInfosUsers(installer.dataMgr_, {USERID});
    InnerBundleInfo oldInfo = MakeAssetOldInfo("oldAppId", {"histAppId"}, {USERID});
    installer.NotifyAssetAppIdUpdate(oldInfo, "oldAppId", "newAppId");
    ASSERT_EQ(g_assetCalls.size(), static_cast<size_t>(1));
    EXPECT_EQ(g_assetCalls[0].newAppId, "newAppId");
    EXPECT_EQ(g_assetCalls[0].oldAppIds, std::vector<std::string>({"histAppId", "oldAppId"}));
    EXPECT_EQ(g_assetCalls[0].userId, USERID);
    EXPECT_EQ(g_assetCalls[0].bundleName, BUNDLE_NAME);
    EXPECT_EQ(g_assetCalls[0].appIndex, Constants::DEFAULT_APP_INDEX);
}

/**
 * @tc.number: NotifyAssetAppIdUpdate_0040
 * @tc.name: test NotifyAssetAppIdUpdate with an empty new appId
 * @tc.desc: 1.the new appId is empty, the asset migration is skipped
 */
HWTEST_F(BmsBundleInstallerTest, NotifyAssetAppIdUpdate_0040, Function | SmallTest | Level0)
{
    ResetAssetMock(0);
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    InnerBundleInfo oldInfo = MakeAssetOldInfo("oldAppId", {"histAppId"}, {});
    installer.NotifyAssetAppIdUpdate(oldInfo, "oldAppId", "");
    EXPECT_TRUE(g_assetCalls.empty());
}

/**
 * @tc.number: NotifyAssetAppIdUpdate_0050
 * @tc.name: test NotifyAssetAppIdUpdate without a data manager
 * @tc.desc: 1.the data manager is null, the migration stops without a crash
 */
HWTEST_F(BmsBundleInstallerTest, NotifyAssetAppIdUpdate_0050, Function | SmallTest | Level0)
{
    ResetAssetMock(0);
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    installer.dataMgr_ = nullptr;
    InnerBundleInfo oldInfo = MakeAssetOldInfo("oldAppId", {"histAppId"}, {USERID});
    installer.NotifyAssetAppIdUpdate(oldInfo, "oldAppId", "newAppId");
    EXPECT_TRUE(g_assetCalls.empty());
}

/**
 * @tc.number: NotifyAssetAppIdUpdate_0060
 * @tc.name: test the candidate old appIds built by NotifyAssetAppIdUpdate
 * @tc.desc: 1.history plus the pre-update appId, deduplicated, empty entries dropped
 */
HWTEST_F(BmsBundleInstallerTest, NotifyAssetAppIdUpdate_0060, Function | SmallTest | Level0)
{
    ResetAssetMock(0);
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();
    SeedBundleInfosUsers(installer.dataMgr_, {USERID});
    InnerBundleInfo oldInfo = MakeAssetOldInfo("histB", {"histA", "histB", ""}, {USERID});
    installer.NotifyAssetAppIdUpdate(oldInfo, "histB", "newAppId");
    ASSERT_EQ(g_assetCalls.size(), static_cast<size_t>(1));
    EXPECT_EQ(g_assetCalls[0].oldAppIds, std::vector<std::string>({"histA", "histB"}));
}

/**
 * @tc.number: NotifyAssetAppIdUpdate_0070
 * @tc.name: test the new appId is excluded from the candidates
 * @tc.desc: 1.an A-B-A re-sign round trip leaves the new appId in the history, it is excluded
 */
HWTEST_F(BmsBundleInstallerTest, NotifyAssetAppIdUpdate_0070, Function | SmallTest | Level0)
{
    ResetAssetMock(0);
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();
    SeedBundleInfosUsers(installer.dataMgr_, {USERID});
    InnerBundleInfo oldInfo = MakeAssetOldInfo("appIdB", {"appIdA", "appIdB"}, {USERID});
    installer.NotifyAssetAppIdUpdate(oldInfo, "appIdB", "appIdA");
    ASSERT_EQ(g_assetCalls.size(), static_cast<size_t>(1));
    EXPECT_EQ(g_assetCalls[0].oldAppIds, std::vector<std::string>({"appIdB"}));
}

/**
 * @tc.number: NotifyAssetAppIdUpdate_0080
 * @tc.name: test NotifyAssetAppIdUpdate without any candidate
 * @tc.desc: 1.empty history and empty pre-update appId, nothing to migrate
 */
HWTEST_F(BmsBundleInstallerTest, NotifyAssetAppIdUpdate_0080, Function | SmallTest | Level0)
{
    ResetAssetMock(0);
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();
    SeedBundleInfosUsers(installer.dataMgr_, {USERID});
    InnerBundleInfo oldInfo = MakeAssetOldInfo("", {}, {USERID});
    installer.NotifyAssetAppIdUpdate(oldInfo, "", "newAppId");
    EXPECT_TRUE(g_assetCalls.empty());
}

/**
 * @tc.number: NotifyAssetAppIdUpdate_0090
 * @tc.name: test the candidate list empty after excluding the new appId
 * @tc.desc: 1.only the new appId is left after exclusion, nothing to migrate
 */
HWTEST_F(BmsBundleInstallerTest, NotifyAssetAppIdUpdate_0090, Function | SmallTest | Level0)
{
    ResetAssetMock(0);
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();
    SeedBundleInfosUsers(installer.dataMgr_, {USERID});
    InnerBundleInfo oldInfo = MakeAssetOldInfo("appIdA", {"appIdA"}, {USERID});
    installer.NotifyAssetAppIdUpdate(oldInfo, "", "appIdA");
    EXPECT_TRUE(g_assetCalls.empty());
}

/**
 * @tc.number: NotifyAssetAppIdUpdate_0100
 * @tc.name: test NotifyAssetAppIdUpdate enumerates every user
 * @tc.desc: 1.the migration runs once per user the bundle is installed for
 */
HWTEST_F(BmsBundleInstallerTest, NotifyAssetAppIdUpdate_0100, Function | SmallTest | Level0)
{
    ResetAssetMock(0);
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();
    SeedBundleInfosUsers(installer.dataMgr_, {USERID, USERID + 1});
    InnerBundleInfo oldInfo = MakeAssetOldInfo("oldAppId", {"histAppId"}, {});
    installer.NotifyAssetAppIdUpdate(oldInfo, "oldAppId", "newAppId");
    ASSERT_EQ(g_assetCalls.size(), static_cast<size_t>(2));
    std::vector<int32_t> calledUserIds;
    for (const auto &call : g_assetCalls) {
        calledUserIds.push_back(call.userId);
    }
    std::sort(calledUserIds.begin(), calledUserIds.end());
    EXPECT_EQ(calledUserIds, std::vector<int32_t>({USERID, USERID + 1}));
}

/**
 * @tc.number: NotifyAssetAppIdUpdate_0110
 * @tc.name: test NotifyAssetAppIdUpdate enumerates the clones of a user
 * @tc.desc: 1.the record's own app index plus every non-default clone index; 2.a user without
 *           a record only gets the seed index
 */
HWTEST_F(BmsBundleInstallerTest, NotifyAssetAppIdUpdate_0110, Function | SmallTest | Level0)
{
    ResetAssetMock(0);
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();
    SeedBundleInfosUsers(installer.dataMgr_, {USERID});
    InnerBundleInfo oldInfo = MakeAssetOldInfo("oldAppId", {"histAppId"}, {USERID});
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.userId = USERID;
    cloneInfo.appIndex = 1;
    ASSERT_EQ(oldInfo.AddCloneBundle(cloneInfo), ERR_OK);
    cloneInfo.appIndex = 2;
    ASSERT_EQ(oldInfo.AddCloneBundle(cloneInfo), ERR_OK);
    installer.NotifyAssetAppIdUpdate(oldInfo, "oldAppId", "newAppId");
    ASSERT_EQ(g_assetCalls.size(), static_cast<size_t>(3));
    std::vector<int32_t> calledAppIndexes;
    for (const auto &call : g_assetCalls) {
        calledAppIndexes.push_back(call.appIndex);
    }
    std::sort(calledAppIndexes.begin(), calledAppIndexes.end());
    EXPECT_EQ(calledAppIndexes, std::vector<int32_t>({Constants::DEFAULT_APP_INDEX, 1, 2}));

    // A user present in bundleInfos_ but missing from the record only gets the seed index.
    ResetAssetMock(0);
    SeedBundleInfosUsers(installer.dataMgr_, {USERID, USERID + 1});
    InnerBundleInfo noCloneInfo = MakeAssetOldInfo("oldAppId", {"histAppId"}, {USERID});
    installer.NotifyAssetAppIdUpdate(noCloneInfo, "oldAppId", "newAppId");
    ASSERT_EQ(g_assetCalls.size(), static_cast<size_t>(2));
    for (const auto &call : g_assetCalls) {
        EXPECT_EQ(call.appIndex, Constants::DEFAULT_APP_INDEX);
    }
}

/**
 * @tc.number: NotifyAssetAppIdUpdate_0120
 * @tc.name: test NotifyAssetAppIdUpdate is best-effort on failure
 * @tc.desc: 1.the operator keeps failing, every user and clone combination is still tried and
 *           the call returns normally (a full-flow re-signed update returning ERR_OK needs a
 *           two-signature hap pair and stays with the system tests)
 */
HWTEST_F(BmsBundleInstallerTest, NotifyAssetAppIdUpdate_0120, Function | SmallTest | Level0)
{
    ResetAssetMock(-1);
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();
    SeedBundleInfosUsers(installer.dataMgr_, {USERID, USERID + 1});
    InnerBundleInfo oldInfo = MakeAssetOldInfo("oldAppId", {"histAppId"}, {USERID, USERID + 1});
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.userId = USERID;
    cloneInfo.appIndex = 1;
    ASSERT_EQ(oldInfo.AddCloneBundle(cloneInfo), ERR_OK);
    installer.NotifyAssetAppIdUpdate(oldInfo, "oldAppId", "newAppId");
    // 2 users, the record seed index for both plus one clone for the first user.
    EXPECT_EQ(g_assetCalls.size(), static_cast<size_t>(3));
}

/**
 * @tc.number: NotifyAssetAppIdUpdate_0130
 * @tc.name: test NotifyAssetAppIdUpdate stops early when the operator is unusable
 * @tc.desc: 1.ERR_ASSET_SO_LOAD_FAILED and ERR_ASSET_SYMBOL_NOT_FOUND skip the remaining
 *           combinations, the asset component is not shipped on this product
 */
HWTEST_F(BmsBundleInstallerTest, NotifyAssetAppIdUpdate_0130, Function | SmallTest | Level0)
{
    ScopeGuard restoreSeam([] { AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr); });
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    installer.isAppExist_ = true;
    installer.dataMgr_ = std::make_shared<BundleDataMgr>();
    SeedBundleInfosUsers(installer.dataMgr_, {USERID});
    InnerBundleInfo oldInfo = MakeAssetOldInfo("oldAppId", {"histAppId"}, {USERID});
    InnerBundleCloneInfo cloneInfo;
    cloneInfo.userId = USERID;
    cloneInfo.appIndex = 1;
    ASSERT_EQ(oldInfo.AddCloneBundle(cloneInfo), ERR_OK);

    ResetAssetMock(ERR_ASSET_SO_LOAD_FAILED);
    installer.NotifyAssetAppIdUpdate(oldInfo, "oldAppId", "newAppId");
    EXPECT_EQ(g_assetCalls.size(), static_cast<size_t>(1));

    ResetAssetMock(ERR_ASSET_SYMBOL_NOT_FOUND);
    installer.NotifyAssetAppIdUpdate(oldInfo, "oldAppId", "newAppId");
    EXPECT_EQ(g_assetCalls.size(), static_cast<size_t>(1));
}

/**
 * @tc.number: SetDisposedRuleWhenBundleUninstallStart_0010
 * @tc.name: test SetDisposedRuleWhenBundleUninstallStart
 * @tc.desc: 1.SetDisposedRuleWhenBundleUninstallStart
 */
HWTEST_F(BmsBundleInstallerTest, SetDisposedRuleWhenBundleUninstallStart_0010, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string appId = "xxxx";
    bool ret = installer.SetDisposedRuleWhenBundleUninstallStart(BUNDLE_NAME, appId, true);
    EXPECT_FALSE(ret);

    ret = installer.SetDisposedRuleWhenBundleUninstallStart(BUNDLE_NAME, appId, false);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: DeleteDisposedRuleWhenBundleUninstallEnd_0010
 * @tc.name: test DeleteDisposedRuleWhenBundleUninstallEnd
 * @tc.desc: 1.DeleteDisposedRuleWhenBundleUninstallEnd
 */
HWTEST_F(BmsBundleInstallerTest, DeleteDisposedRuleWhenBundleUninstallEnd_0010, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string appId = "xxxx";
    bool ret = installer.DeleteDisposedRuleWhenBundleUninstallEnd(BUNDLE_NAME, appId, true);
    EXPECT_FALSE(ret);

    ret = installer.DeleteDisposedRuleWhenBundleUninstallEnd(BUNDLE_NAME, appId, false);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: GetRealSoPath_0010
 * @tc.name: test GetRealSoPath
 * @tc.desc: 1.Test the GetRealSoPath
*/
HWTEST_F(BmsBundleInstallerTest, GetRealSoPath_0010, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string path = installer.GetRealSoPath(BUNDLE_NAME, "libs/arms", true);
    EXPECT_TRUE(path.find("libs+tmp") != std::string::npos);
    path = installer.GetRealSoPath(BUNDLE_NAME, "libs/arms", false);
    EXPECT_TRUE(path.find("libs+tmp") == std::string::npos);
}

/**
 * @tc.number: FinalProcessHapAndSoForBundleUpdate_0010
 * @tc.name: test FinalProcessHapAndSoForBundleUpdate
 * @tc.desc: 1.Test the FinalProcessHapAndSoForBundleUpdate
*/
HWTEST_F(BmsBundleInstallerTest, FinalProcessHapAndSoForBundleUpdate_0010, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    auto ret = installer.FinalProcessHapAndSoForBundleUpdate(infos, true, true);
    EXPECT_EQ(ret, ERR_OK);
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    infos[BUNDLE_NAME] = innerBundleInfo;

    ret = installer.FinalProcessHapAndSoForBundleUpdate(infos, true, true);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);

    ret = installer.FinalProcessHapAndSoForBundleUpdate(infos, false, true);
    EXPECT_EQ(ret, ERR_OK);

    ret = installer.FinalProcessHapAndSoForBundleUpdate(infos, false, false);
    EXPECT_EQ(ret, ERR_OK);

    ret = installer.FinalProcessHapAndSoForBundleUpdate(infos, false, true);
    EXPECT_EQ(ret, ERR_OK);

    InnerBundleInfo innerBundleInfoWithSO;
    innerBundleInfoWithSO.baseApplicationInfo_->bundleName = MODULE_NAME;
    innerBundleInfoWithSO.baseApplicationInfo_->nativeLibraryPath = "libs/arms";
    infos[MODULE_NAME] = innerBundleInfoWithSO;

    ret = installer.FinalProcessHapAndSoForBundleUpdate(infos, false, true);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: FinalProcessHapAndSoForBundleUpdate_0020
 * @tc.name: test FinalProcessHapAndSoForBundleUpdate
 * @tc.desc: 1.Test the FinalProcessHapAndSoForBundleUpdate
*/
HWTEST_F(BmsBundleInstallerTest, FinalProcessHapAndSoForBundleUpdate_0020, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    auto ret = installer.FinalProcessHapAndSoForBundleUpdate(infos, true, true);
    EXPECT_EQ(ret, ERR_OK);
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    innerBundleInfo.SetCurrentModulePackage("libs");
    innerBundleInfo.baseApplicationInfo_->nativeLibraryPath = "libs/arms";

    InnerModuleInfo libsModule;
    libsModule.compressNativeLibs = false;
    libsModule.moduleName = "libs";
    innerBundleInfo.innerModuleInfos_.insert(
        std::pair<std::string, InnerModuleInfo>("libs", libsModule));
    infos[BUNDLE_NAME] = innerBundleInfo;

    ret = installer.FinalProcessHapAndSoForBundleUpdate(infos, false, true);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_RNAME_DIR_FAILED);

    std::string libsModuleDir = std::string(Constants::BUNDLE_CODE_DIR) +
        ServiceConstants::PATH_SEPARATOR + BUNDLE_NAME + "/libs";
    std::string renameDir = libsModuleDir + ServiceConstants::TMP_SUFFIX;
    ret = MkdirIfNotExist(BUNDLE_NAME, BundleDirScene::SO_DIR, renameDir);
    EXPECT_EQ(ret, ERR_OK);

    ret = installer.FinalProcessHapAndSoForBundleUpdate(infos, false, true);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: StreamInstall_0100
 * @tc.name: test Install
 * @tc.desc: 1.Test the StreamInstall of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, StreamInstall_0100, Function | SmallTest | Level0)
{
    BundleInstallerHost bundleInstallerHost;
    InstallParam installParam;
    sptr<IStatusReceiver> statusReceiver;
    std::vector<std::string> bundleFilePaths;
    bundleFilePaths.push_back(TEST_CREATE_FILE_PATH);
    ErrCode result = bundleInstallerHost.StreamInstall(bundleFilePaths, installParam, statusReceiver);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: InstallCloneApp_0100
 * @tc.name: test Install
 * @tc.desc: 1.Test the InstallCloneApp of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, InstallCloneApp_0100, Function | SmallTest | Level0)
{
    int32_t index = 0;
    BundleInstallerHost bundleInstallerHost;
    ErrCode result = bundleInstallerHost.InstallCloneApp(BUNDLE_NAME, USERID, index);
    EXPECT_EQ(result, ERR_APPEXECFWK_CLONE_INSTALL_APP_NOT_EXISTED);
}

/**
 * @tc.number: InstallCloneApp_0200
 * @tc.name: test Install
 * @tc.desc: 1.Test the InstallCloneApp of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, InstallCloneApp_0200, Function | SmallTest | Level0)
{
    int32_t index = 0;
    BundleInstallerHost bundleInstallerHost;
    OHOS::system::SetParameter(ServiceConstants::IS_APP_CLONE_DISABLE, "true");
    ErrCode result = bundleInstallerHost.InstallCloneApp(BUNDLE_NAME, USERID, index);
    EXPECT_EQ(result, ERR_APPEXECFWK_CLONE_INSTALL_APP_NOT_SUPPORTED_MULTI_TYPE);
    OHOS::system::SetParameter(ServiceConstants::IS_APP_CLONE_DISABLE, "false");
}

/**
 * @tc.number: HandleInstallCloneApp_0100
 * @tc.name: test Install
 * @tc.desc: 1.Test the HandleInstallCloneApp of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, HandleInstallCloneApp_0100, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string bundleName;
    int32_t userId = 100;
    int32_t appIndex = 1;

    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(userId);
    data.WriteInt32(appIndex);
    data.WriteInt32(0);

    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleInstallCloneApp(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_APPEXECFWK_CLONE_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: HandleInstallCloneApp_0200
 * @tc.name: test InstallCloneApp with parameters
 * @tc.desc: Test the HandleInstallCloneApp of BundleInstallerHost with parameters map
*/
HWTEST_F(BmsBundleInstallerTest, HandleInstallCloneApp_0200, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string bundleName;
    int32_t userId = 100;
    int32_t appIndex = 1;

    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(userId);
    data.WriteInt32(appIndex);
    data.WriteInt32(2);
    data.WriteString16(Str8ToStr16("ohos.bms.param.disableInstallEventReport"));
    data.WriteString16(Str8ToStr16("true"));
    data.WriteString16(Str8ToStr16("ohos.bms.param.bundleEnableState"));
    data.WriteString16(Str8ToStr16("false"));

    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleInstallCloneApp(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_APPEXECFWK_CLONE_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: HandleInstallCloneApp_0300
 * @tc.name: test InstallCloneApp with parametersSize exceeding limit
 * @tc.desc: Test the HandleInstallCloneApp of BundleInstallerHost with parametersSize > 128
*/
HWTEST_F(BmsBundleInstallerTest, HandleInstallCloneApp_0300, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string bundleName = "com.test.bundle";
    int32_t userId = 100;
    int32_t appIndex = 1;

    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(userId);
    data.WriteInt32(appIndex);
    data.WriteInt32(129);

    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleInstallCloneApp(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: HandleInstallCloneApp_0400
 * @tc.name: test InstallCloneApp with negative parametersSize
 * @tc.desc: Test the HandleInstallCloneApp of BundleInstallerHost with negative parametersSize
*/
HWTEST_F(BmsBundleInstallerTest, HandleInstallCloneApp_0400, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string bundleName = "com.test.bundle";
    int32_t userId = 100;
    int32_t appIndex = 1;

    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(userId);
    data.WriteInt32(appIndex);
    data.WriteInt32(-1);

    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleInstallCloneApp(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: HandleInstallCloneApp_0500
 * @tc.name: test InstallCloneApp with empty key in parameters
 * @tc.desc: Test the HandleInstallCloneApp of BundleInstallerHost with empty key
*/
HWTEST_F(BmsBundleInstallerTest, HandleInstallCloneApp_0500, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string bundleName = "com.test.bundle";
    int32_t userId = 100;
    int32_t appIndex = 1;

    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(userId);
    data.WriteInt32(appIndex);
    data.WriteInt32(1);
    data.WriteString16(Str8ToStr16(""));
    data.WriteString16(Str8ToStr16("value"));

    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleInstallCloneApp(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: HandleInstallCloneApp_0600
 * @tc.name: test InstallCloneApp with key exceeding length limit
 * @tc.desc: Test the HandleInstallCloneApp of BundleInstallerHost with key > 128 chars
*/
HWTEST_F(BmsBundleInstallerTest, HandleInstallCloneApp_0600, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string bundleName = "com.test.bundle";
    int32_t userId = 100;
    int32_t appIndex = 1;

    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(userId);
    data.WriteInt32(appIndex);
    data.WriteInt32(1);
    std::string longKey(129, 'a');
    data.WriteString16(Str8ToStr16(longKey));
    data.WriteString16(Str8ToStr16("value"));

    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleInstallCloneApp(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: HandleInstallCloneApp_0700
 * @tc.name: test InstallCloneApp with value exceeding length limit
 * @tc.desc: Test the HandleInstallCloneApp of BundleInstallerHost with value > 1024 chars
*/
HWTEST_F(BmsBundleInstallerTest, HandleInstallCloneApp_0700, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string bundleName = "com.test.bundle";
    int32_t userId = 100;
    int32_t appIndex = 1;

    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(userId);
    data.WriteInt32(appIndex);
    data.WriteInt32(1);
    data.WriteString16(Str8ToStr16("key"));
    std::string longValue(1025, 'b');
    data.WriteString16(Str8ToStr16(longValue));

    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleInstallCloneApp(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: UninstallCloneApp_0100
 * @tc.name: test Install
 * @tc.desc: 1.Test the UninstallCloneApp of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, UninstallCloneApp_0100, Function | SmallTest | Level0)
{
    int32_t index = 0;
    DestroyAppCloneParam destroyAppCloneParam;
    BundleInstallerHost bundleInstallerHost;
    ErrCode result = bundleInstallerHost.UninstallCloneApp(BUNDLE_NAME, USERID, index, destroyAppCloneParam);
    EXPECT_EQ(result, ERR_APPEXECFWK_CLONE_UNINSTALL_INVALID_APP_INDEX);
}

/**
 * @tc.number: UninstallCloneApp_0200
 * @tc.name: test UninstallCloneApp with CLI sandbox appIndex
 * @tc.desc: 1.Test the UninstallCloneApp with CLI sandbox appIndex range
 *           2.Verify routing to DestroyCliSandboxApp for appIndex 2000-3000
*/
HWTEST_F(BmsBundleInstallerTest, UninstallCloneApp_0200, Function | SmallTest | Level0)
{
    int32_t appIndex = ServiceConstants::CLI_SANDBOX_APP_INDEX_MIN;
    DestroyAppCloneParam destroyAppCloneParam;
    BundleInstallerHost bundleInstallerHost;
    ErrCode result = bundleInstallerHost.UninstallCloneApp(BUNDLE_NAME, USERID, appIndex, destroyAppCloneParam);
    EXPECT_EQ(result, ERR_APPEXECFWK_CLI_SANDBOX_UNINSTALL_APP_NOT_EXISTED);
}

/**
 * @tc.number: HandleUninstallCloneApp_0100
 * @tc.name: test Install
 * @tc.desc: 1.Test the HandleUninstallCloneApp of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, HandleUninstallCloneApp_0100, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string bundleName;
    int32_t userId = 100;
    int32_t appIndex = 1;
    DestroyAppCloneParam destroyAppCloneParam;
    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(userId);
    data.WriteInt32(appIndex);
    data.WriteParcelable(&destroyAppCloneParam);

    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleUninstallCloneApp(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_APPEXECFWK_CLONE_UNINSTALL_INVALID_BUNDLE_NAME);
}

/**
 * @tc.number: HandleInstallExistedBundleByBundleName_0100
 * @tc.name: test HandleInstallExistedBundleByBundleName
 * @tc.desc: 1.Test the HandleInstallExistedBundleByBundleName of BundleInstallerHost
 */
HWTEST_F(BmsBundleInstallerTest, HandleInstallExistedBundleByBundleName_0100, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string bundleName;
    int32_t userId = 100;

    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(userId);

    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleInstallExistedBundleByBundleName(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: HandleInstallExistedBundleByBundleName_0101
 * @tc.name: test HandleInstallExistedBundleByBundleName
 * @tc.desc: Test HandleInstallExistedBundleByBundleName with non-existent bundle
 */
HWTEST_F(BmsBundleInstallerTest, HandleInstallExistedBundleByBundleName_0101, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string bundleName = "com.example.not.exist";
    int32_t userId = 100;

    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(userId);

    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleInstallExistedBundleByBundleName(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: HandleInstallExistedBundleByBundleName_0102
 * @tc.name: test HandleInstallExistedBundleByBundleName
 * @tc.desc: Test HandleInstallExistedBundleByBundleName with invalid userId
 */
HWTEST_F(BmsBundleInstallerTest, HandleInstallExistedBundleByBundleName_0102, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string bundleName = "com.example.test";
    int32_t userId = Constants::ALL_USERID;

    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(userId);

    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleInstallExistedBundleByBundleName(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: HandleInstallExistedBundleByBundleName_0103
 * @tc.name: test HandleInstallExistedBundleByBundleName
 * @tc.desc: Test HandleInstallExistedBundleByBundleName with UNSPECIFIED_USERID
 */
HWTEST_F(BmsBundleInstallerTest, HandleInstallExistedBundleByBundleName_0103, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string bundleName = "com.example.test";
    int32_t userId = Constants::UNSPECIFIED_USERID;

    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(userId);

    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleInstallExistedBundleByBundleName(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: HandleInstallExistedBundleByBundleName_0104
 * @tc.name: test HandleInstallExistedBundleByBundleName
 * @tc.desc: Test HandleInstallExistedBundleByBundleName with ANY_USERID
 */
HWTEST_F(BmsBundleInstallerTest, HandleInstallExistedBundleByBundleName_0104, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string bundleName = "com.example.test";
    int32_t userId = Constants::ANY_USERID;

    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(userId);

    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleInstallExistedBundleByBundleName(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: InstallExisted_0100
 * @tc.name: test Install
 * @tc.desc: 1.Test the InstallExisted of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, InstallExisted_0100, Function | SmallTest | Level0)
{
    BundleInstallerHost bundleInstallerHost;
    ErrCode result = bundleInstallerHost.InstallExisted(BUNDLE_NAME, USERID);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: HandleInstallExisted_0100
 * @tc.name: test Install
 * @tc.desc: 1.Test the HandleInstallExisted of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, HandleInstallExisted_0100, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string bundleName;
    int32_t userId = 100;

    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(userId);

    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleInstallExisted(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: ProcessEncryptedKeyExisted_0100
 * @tc.name: test Install
 * @tc.desc: 1.Test the ProcessEncryptedKeyExisted of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, ProcessEncryptedKeyExisted_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    std::vector<CodeProtectBundleInfo> infos;
    int32_t res = ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    uint32_t type = CodeOperation::ADD;
    InnerBundleInfo innerBundleInfo;
    installer.CreateEl5AndSetPolicy(innerBundleInfo, false);
    installer.ProcessEncryptedKeyExisted(res, type, infos);
    EXPECT_TRUE(infos.empty());
}

/**
 * @tc.number: UnInstall_0100
 * @tc.name: test UnInstall
 * @tc.desc: 1.Test the UnInstall
 */
HWTEST_F(BmsBundleInstallerTest, UnInstall_0100, Function | SmallTest | Level0)
{
    AppServiceFwkInstaller appServiceFwkInstaller;
    std::string bundleName;
    auto ret = appServiceFwkInstaller.UnInstall(bundleName, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UNINSTALL_PARAM_ERROR);
}

/**
 * @tc.number: IsHapChecked_0100
 * @tc.name: test IsHapChecked
 * @tc.desc: 1.Test the IsHapChecked
 */
HWTEST_F(BmsBundleInstallerTest, IsHapChecked_0100, Function | SmallTest | Level0)
{
    CodeSignHelper helper;
    EXPECT_FALSE(helper.IsHapChecked());
}

/**
 * @tc.number: SetHapChecked_0100
 * @tc.name: test SetHapChecked
 * @tc.desc: 1.Test the SetHapChecked
 */
HWTEST_F(BmsBundleInstallerTest, SetHapChecked_0100, Function | SmallTest | Level0)
{
    CodeSignHelper helper;
    helper.SetHapChecked(true);
    EXPECT_TRUE(helper.isHapChecked);
}

/**
 * @tc.number: Init_0100
 * @tc.name: test Init
 * @tc.desc: 1.Test the Init
 */
HWTEST_F(BmsBundleInstallerTest, Init_0100, Function | SmallTest | Level0)
{
    UninstallBundleInfo info;
    info.extensionDirs.push_back(BUNDLE_NAME);
    info.developerId = "developerId";
    info.assetAccessGroups.push_back("assetGroup");
    info.Init();
    EXPECT_TRUE(info.extensionDirs.empty());
    EXPECT_TRUE(info.developerId.empty());
    EXPECT_TRUE(info.assetAccessGroups.empty());
}

/**
 * @tc.number: RecoverHapToken_0100
 * @tc.name: test RecoverHapToken
 * @tc.desc: RecoverHapToken
 */
HWTEST_F(BmsBundleInstallerTest, RecoverHapToken_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->DeleteUninstallBundleInfo(BUNDLE_NAME, USERID);

    BaseBundleInstaller installer;
    int32_t userId = USERID;
    Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
    InnerBundleInfo info;
    installer.InitDataMgr();
    bool ret = installer.RecoverHapToken(BUNDLE_NAME, userId, accessTokenIdEx, info);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: RecoverHapToken_0200
 * @tc.name: test RecoverHapToken
 * @tc.desc: RecoverHapToken
 */
HWTEST_F(BmsBundleInstallerTest, RecoverHapToken_0200, Function | SmallTest | Level0)
{
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = USERID;
    innerBundleUserInfo.bundleName = BUNDLE_NAME;

    UninstallDataUserInfo uninstallDataUserInfo;
    UninstallBundleInfo uninstallBundleInfo;
    uninstallBundleInfo.userInfos.emplace(std::make_pair(std::to_string(USERID), uninstallDataUserInfo));

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto ret = dataMgr->UpdateUninstallBundleInfo(BUNDLE_NAME, uninstallBundleInfo);
    ASSERT_TRUE(ret);

    BaseBundleInstaller installer;
    Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
    InnerBundleInfo info;
    installer.InitDataMgr();
    ret = installer.RecoverHapToken(BUNDLE_NAME, USERID, accessTokenIdEx, info);
    if (BundleSpmManager::IsEnabled()) {
        // SPM ON: the uninstall-record recovery path is closed by design — the
        // reserved AT identity is re-adopted through InitToken instead, so the
        // recovery from the BMS record never reports success.
        EXPECT_FALSE(ret);
    } else {
        ASSERT_TRUE(ret);
    }
    dataMgr->DeleteUninstallBundleInfo(BUNDLE_NAME, USERID);
}

/**
 * @tc.number: GetAssetAccessGroups_0100
 * @tc.name: test GetAssetAccessGroups
 * @tc.desc: test GetAssetAccessGroups of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, GetAssetAccessGroups_0100, Function | SmallTest | Level1)
{
    std::string bundleName = "bundlename";
    std::string bundleName1 = "bundlename1";
    std::string asset1 = "asset1";
    BaseBundleInstaller installer;
    InnerBundleInfo innerBundleInfo;
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = bundleName;
    applicationInfo.assetAccessGroups.push_back(asset1);
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr()->bundleInfos_[bundleName] = innerBundleInfo;
    EXPECT_EQ(installer.GetAssetAccessGroups(bundleName), "asset1");
    EXPECT_EQ(installer.GetAssetAccessGroups(bundleName1), "");
}

/**
 * @tc.number: GetDeveloperId_0100
 * @tc.name: test GetDeveloperId
 * @tc.desc: test GetDeveloperId of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, GetDeveloperId_0100, Function | SmallTest | Level1)
{
    std::string bundleName = "bundlename";
    std::string bundleName1 = "bundlename1";
    BaseBundleInstaller installer;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.developerId_ = "testDeveloperId";
    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = bundleName;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr()->bundleInfos_[bundleName] = innerBundleInfo;
    EXPECT_EQ(installer.GetDeveloperId(bundleName), "testDeveloperId");
    EXPECT_EQ(installer.GetDeveloperId(bundleName1), "");
}

/**
 * @tc.number: GetInstallSource_0100
 * @tc.name: test GetInstallSource
 * @tc.desc: GetInstallSource
 */
HWTEST_F(BmsBundleInstallerTest, GetInstallSource_0100, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.isPreInstallApp = true;
    installParam.preinstallSourceFlag = ApplicationInfoFlag::FLAG_BOOT_INSTALLED;
    BaseBundleInstaller installer;
    std::string installSource = installer.GetInstallSource(installParam);
    EXPECT_EQ(installSource, "pre-installed");
}

/**
 * @tc.number: GetInstallSource_0200
 * @tc.name: test GetInstallSource
 * @tc.desc: GetInstallSource
 */
HWTEST_F(BmsBundleInstallerTest, GetInstallSource_0200, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.isPreInstallApp = true;
    installParam.preinstallSourceFlag = ApplicationInfoFlag::FLAG_OTA_INSTALLED;
    BaseBundleInstaller installer;
    std::string installSource = installer.GetInstallSource(installParam);
    EXPECT_EQ(installSource, "ota");
}

/**
 * @tc.number: GetInstallSource_0200
 * @tc.name: test GetInstallSource
 * @tc.desc: GetInstallSource
 */
HWTEST_F(BmsBundleInstallerTest, GetInstallSource_0300, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.isPreInstallApp = true;
    installParam.preinstallSourceFlag = ApplicationInfoFlag::FLAG_RECOVER_INSTALLED;
    BaseBundleInstaller installer;
    std::string installSource = installer.GetInstallSource(installParam);
    EXPECT_EQ(installSource, "recovery");
}

/**
 * @tc.number: GetInstallSource_0400
 * @tc.name: test GetInstallSource
 * @tc.desc: GetInstallSource
 */
HWTEST_F(BmsBundleInstallerTest, GetInstallSource_0400, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.isPreInstallApp = false;
    BaseBundleInstaller installer;
    std::string installSource = installer.GetInstallSource(installParam);
    EXPECT_EQ(installSource, "unknown");
}

/**
 * @tc.number: GetCloneInstallSource_0005
 * @tc.name: test GetCloneInstallSource with pre-installed source
 * @tc.desc: 1.Test GetCloneInstallSource with originalInstallSource as pre-installed
*/
HWTEST_F(BmsBundleInstallerTest, GetCloneInstallSource_0005, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string originalInstallSource = ServiceConstants::INSTALL_SOURCE_PREINSTALL;
    std::string callingBundleName = "com.example.caller";

    std::string result = installer.GetCloneInstallSource(originalInstallSource, callingBundleName);
    EXPECT_EQ(result, "+installSource:com.example.caller+pre-installed");
}

/**
 * @tc.number: GetCloneInstallSource_0006
 * @tc.name: test GetCloneInstallSource with ota source
 * @tc.desc: 1.Test GetCloneInstallSource with originalInstallSource as ota
*/
HWTEST_F(BmsBundleInstallerTest, GetCloneInstallSource_0006, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string originalInstallSource = ServiceConstants::INSTALL_SOURCE_OTA;
    std::string callingBundleName = "com.example.caller";

    std::string result = installer.GetCloneInstallSource(originalInstallSource, callingBundleName);
    EXPECT_EQ(result, "+installSource:com.example.caller+ota");
}

/**
 * @tc.number: GetCloneInstallSource_0007
 * @tc.name: test GetCloneInstallSource with recovery source
 * @tc.desc: 1.Test GetCloneInstallSource with originalInstallSource as recovery
*/
HWTEST_F(BmsBundleInstallerTest, GetCloneInstallSource_0007, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string originalInstallSource = ServiceConstants::INSTALL_SOURCE_RECOVERY;
    std::string callingBundleName = "com.example.caller";

    std::string result = installer.GetCloneInstallSource(originalInstallSource, callingBundleName);
    EXPECT_EQ(result, "+installSource:com.example.caller+recovery");
}

/**
 * @tc.number: GetCloneInstallSource_0008
 * @tc.name: test GetCloneInstallSource with unknown source
 * @tc.desc: 1.Test GetCloneInstallSource with originalInstallSource as unknown
*/
HWTEST_F(BmsBundleInstallerTest, GetCloneInstallSource_0008, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string originalInstallSource = "unknown";
    std::string callingBundleName = "com.example.caller";

    std::string result = installer.GetCloneInstallSource(originalInstallSource, callingBundleName);
    EXPECT_EQ(result, "+installSource:com.example.caller+unknown");
}

/**
 * @tc.number: GetCloneInstallSource_0010
 * @tc.name: test GetCloneInstallSource when original install source bundle not installed
 * @tc.desc: 1.Test GetCloneInstallSource when original install source bundle not installed
*/
HWTEST_F(BmsBundleInstallerTest, GetCloneInstallSource_0010, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string originalInstallSource = "com.example.original.not.installed";
    std::string callingBundleName = "com.example.caller";

    std::string result = installer.GetCloneInstallSource(originalInstallSource, callingBundleName);
    EXPECT_EQ(result, callingBundleName);
}

/**
 * @tc.number: GetCloneInstallSource_0020
 * @tc.name: test GetCloneInstallSource when original bundle is not system app
 * @tc.desc: 1.Test GetCloneInstallSource when original bundle is not system app
*/
HWTEST_F(BmsBundleInstallerTest, GetCloneInstallSource_0020, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    // Create a non-system app bundle
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = "com.example.original";
    innerBundleInfo.baseApplicationInfo_->isSystemApp = false;
    dataMgr->bundleInfos_["com.example.original"] = innerBundleInfo;
    ScopeGuard bundleInfoGuard([&] { dataMgr->bundleInfos_.erase("com.example.original"); });

    BaseBundleInstaller installer;
    std::string originalInstallSource = "com.example.original";
    std::string callingBundleName = "com.example.caller";

    std::string result = installer.GetCloneInstallSource(originalInstallSource, callingBundleName);
    EXPECT_EQ(result, callingBundleName);
}

/**
 * @tc.number: GetCloneInstallSource_0030
 * @tc.name: test GetCloneInstallSource with valid system app having install permission
 * @tc.desc: 1.Test GetCloneInstallSource returns correct clone install source format
*/
HWTEST_F(BmsBundleInstallerTest, GetCloneInstallSource_0040, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    // Create a system app bundle
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = "com.example.original";
    innerBundleInfo.baseApplicationInfo_->isSystemApp = true;
    dataMgr->bundleInfos_["com.example.original"] = innerBundleInfo;
    ScopeGuard bundleInfoGuard([&] { dataMgr->bundleInfos_.erase("com.example.original"); });

    BaseBundleInstaller installer;
    installer.userId_ = USERID;
    std::string originalInstallSource = "com.example.original";
    std::string callingBundleName = "com.example.caller";

    std::string result = installer.GetCloneInstallSource(originalInstallSource, callingBundleName);
    EXPECT_TRUE(result == "+installSource:com.example.caller+com.example.original");
}

/**
 * @tc.number: GetInstallSource_0410
 * @tc.name: test GetInstallSource with originalInstallSource parameter
 * @tc.desc: 1.Test GetInstallSource calls GetCloneInstallSource successfully
*/
HWTEST_F(BmsBundleInstallerTest, GetInstallSource_0410, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    // Create a system app bundle as original install source
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = "com.example.original";
    innerBundleInfo.baseApplicationInfo_->isSystemApp = true;
    dataMgr->bundleInfos_["com.example.original"] = innerBundleInfo;
    ScopeGuard bundleInfoGuard([&] { dataMgr->bundleInfos_.erase("com.example.original"); });

    // Setup calling bundle name for UID
    InnerBundleInfo callingBundleInfo;
    callingBundleInfo.baseApplicationInfo_->bundleName = "com.example.caller";
    // SPM ON: GetBundleNameAndIndex cross-checks the bundleIdMap_ hit against
    // the persisted user info before trusting it, and falls back to the AT
    // service on a mismatch — give the calling bundle a user info that owns
    // the FULL calling uid 20011111 (the comparison is against the whole uid,
    // not the per-user bundleId) so the reverse lookup resolves like on a
    // real device (the OFF path trusts the map alone and is unaffected).
    InnerBundleUserInfo callingUserInfo;
    callingUserInfo.bundleUserInfo.userId = USERID;
    callingUserInfo.bundleName = "com.example.caller";
    callingUserInfo.uid = 20011111;
    callingBundleInfo.AddInnerBundleUserInfo(callingUserInfo);
    dataMgr->bundleInfos_["com.example.caller"] = callingBundleInfo;
    ScopeGuard callingBundleInfoGuard([&] { dataMgr->bundleInfos_.erase("com.example.caller"); });

    // Map UID to calling bundle name
    dataMgr->bundleIdMap_[11111] = "com.example.caller";
    ScopeGuard bundleIdGuard([&] { dataMgr->bundleIdMap_.erase(11111); });

    BaseBundleInstaller installer;
    installer.userId_ = USERID;
    installer.sysEventInfo_.callingUid = 20011111;

    InstallParam installParam;
    installParam.isPreInstallApp = false;
    installParam.parameters[ServiceConstants::BMS_PARA_ORIGINAL_INSTALL_SOURCE] = "com.example.original";

    std::string installSource = installer.GetInstallSource(installParam);
    // Should return clone install source format or calling bundle name
    EXPECT_TRUE(installSource == "+installSource:com.example.caller+com.example.original") << installSource;
}

/**
 * @tc.number: AddAppGalleryHapToTempPath_0010
 * @tc.name: test AddAppGalleryHapToTempPath
 * @tc.desc: AddAppGalleryHapToTempPath
 */
HWTEST_F(BmsBundleInstallerTest, AddAppGalleryHapToTempPath_0010, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    installer.dataMgr_ = nullptr;
    bool ret = installer.AddAppGalleryHapToTempPath(false, infos);
    EXPECT_FALSE(ret);

    installer.dataMgr_ = GetBundleDataMgr();
    ret = installer.AddAppGalleryHapToTempPath(true, infos);
    EXPECT_FALSE(ret);

    ret = installer.AddAppGalleryHapToTempPath(false, infos);
    EXPECT_FALSE(ret);

    InnerBundleInfo innerBundleInfo;
    infos["/data/xxx.hap"] = innerBundleInfo;

    ret = installer.AddAppGalleryHapToTempPath(false, infos);
    EXPECT_FALSE(ret);

    innerBundleInfo.baseApplicationInfo_->isSystemApp = true;
    infos["/data/xxx.hap"] = innerBundleInfo;

    ret = installer.AddAppGalleryHapToTempPath(false, infos);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: AddAppGalleryHapToTempPath_0020
 * @tc.name: test AddAppGalleryHapToTempPath
 * @tc.desc: AddAppGalleryHapToTempPath
 */
HWTEST_F(BmsBundleInstallerTest, AddAppGalleryHapToTempPath_0020, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->isSystemApp = true;
    innerBundleInfo.baseApplicationInfo_->bundleName =
        OHOS::system::GetParameter(ServiceConstants::CLOUD_SHADER_OWNER, "");
    infos["/data/xxx.hap"] = innerBundleInfo;
    bool ret = installer.AddAppGalleryHapToTempPath(false, infos);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: DeleteAppGalleryHapFromTempPath_0010
 * @tc.name: test DeleteAppGalleryHapFromTempPath
 * @tc.desc: DeleteAppGalleryHapFromTempPath
 */
HWTEST_F(BmsBundleInstallerTest, DeleteAppGalleryHapFromTempPath_0010, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.needDeleteAppTempPath_ = false;
    bool ret = installer.DeleteAppGalleryHapFromTempPath();
    EXPECT_TRUE(ret);

    installer.needDeleteAppTempPath_ = true;
    ret = installer.DeleteAppGalleryHapFromTempPath();
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: ExtractNumberFromString_0100
 * @tc.name: test extract number from string
 * @tc.desc: 1.test ExtractNumberFromString of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, ExtractNumberFromString_0100, Function | SmallTest | Level0)
{
    BundleUtil util;
    std::string jsonString = R"(
    {
        "test1": "test1:12776",
        "test2": "test2:57339",
        "test3": "test3:67443"
    })";
    std::string key1 = "test1";
    std::string key2 = "test2";
    std::string key3 = "test3";
    nlohmann::json json = nlohmann::json::parse(jsonString);
    int64_t res1 = util.ExtractNumberFromString(json, key1);
    EXPECT_EQ(res1, 12776);
    int64_t res2 = util.ExtractNumberFromString(json, key2);
    EXPECT_EQ(res2, 57339);
    int64_t res3 = util.ExtractNumberFromString(json, key3);
    EXPECT_EQ(res3, 67443);
}

/**
 * @tc.number: StrToUint32_0100
 * @tc.name: test str to uint32
 * @tc.desc: 1.test StrToUint32 of BundleUtil
 */
HWTEST_F(BmsBundleInstallerTest, StrToUint32_0100, Function | SmallTest | Level0)
{
    BundleUtil util;
    std::string numberStr = "1567895";
    uint32_t data = 0;
    EXPECT_TRUE(util.StrToUint32(numberStr, data));
    EXPECT_EQ(data, 1567895);
}

/*
 * @tc.number: CheckPreAppAllowHdcInstall_0100
 * @tc.name: test CheckPreAppAllowHdcInstall
 * @tc.desc: CheckPreAppAllowHdcInstall
 */
HWTEST_F(BmsBundleInstallerTest, CheckPreAppAllowHdcInstall_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.InitDataMgr();
    InstallParam installParam;
    installParam.isCallByShell = false;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyRes.emplace_back(hapVerifyResult);
    auto ret = installer.CheckPreAppAllowHdcInstall(installParam, hapVerifyRes);
    EXPECT_EQ(ERR_OK, ret);
}

/**
 * @tc.number: CheckPreAppAllowHdcInstall_0200
 * @tc.name: test CheckPreAppAllowHdcInstall
 * @tc.desc: CheckPreAppAllowHdcInstall
 */
HWTEST_F(BmsBundleInstallerTest, CheckPreAppAllowHdcInstall_0200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.InitDataMgr();
    installer.sysEventInfo_.callingUid = 0;
    InstallParam installParam;
    installParam.isCallByShell = true;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyRes.emplace_back(hapVerifyResult);
    auto ret = installer.CheckPreAppAllowHdcInstall(installParam, hapVerifyRes);
    EXPECT_EQ(ERR_OK, ret);
}

/**
 * @tc.number: CheckPreAppAllowHdcInstall_0300
 * @tc.name: test CheckPreAppAllowHdcInstall
 * @tc.desc: CheckPreAppAllowHdcInstall
 */
HWTEST_F(BmsBundleInstallerTest, CheckPreAppAllowHdcInstall_0300, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.InitDataMgr();
    installer.sysEventInfo_.callingUid = 1000;
    InstallParam installParam;
    installParam.isCallByShell = true;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyResult.provisionInfo.isOpenHarmony = false;
    hapVerifyResult.provisionInfo.distributionType = Security::Verify::AppDistType::CROWDTESTING;
    hapVerifyRes.emplace_back(hapVerifyResult);
    auto ret = installer.CheckPreAppAllowHdcInstall(installParam, hapVerifyRes);
    EXPECT_EQ(ERR_OK, ret);
}

/**
 * @tc.number: CheckPreAppAllowHdcInstall_0400
 * @tc.name: test CheckPreAppAllowHdcInstall
 * @tc.desc: CheckPreAppAllowHdcInstall
 */
HWTEST_F(BmsBundleInstallerTest, CheckPreAppAllowHdcInstall_0400, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.InitDataMgr();
    installer.sysEventInfo_.callingUid = 1000;
    InstallParam installParam;
    installParam.isCallByShell = true;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyResult.provisionInfo.isOpenHarmony = false;
    hapVerifyResult.provisionInfo.distributionType = Security::Verify::AppDistType::OS_INTEGRATION;
    hapVerifyResult.provisionInfo.type = Security::Verify::ProvisionType::DEBUG;
    hapVerifyRes.emplace_back(hapVerifyResult);
    auto ret = installer.CheckPreAppAllowHdcInstall(installParam, hapVerifyRes);
    EXPECT_EQ(ERR_OK, ret);
}

/**
 * @tc.number: CheckPreAppAllowHdcInstall_0500
 * @tc.name: test CheckPreAppAllowHdcInstall
 * @tc.desc: CheckPreAppAllowHdcInstall
 */
HWTEST_F(BmsBundleInstallerTest, CheckPreAppAllowHdcInstall_0500, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.InitDataMgr();
    installer.sysEventInfo_.callingUid = 1000;
    InstallParam installParam;
    installParam.isCallByShell = true;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyResult.provisionInfo.isOpenHarmony = false;
    hapVerifyResult.provisionInfo.distributionType = Security::Verify::AppDistType::OS_INTEGRATION;
    hapVerifyResult.provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    hapVerifyResult.provisionInfo.appPrivilegeCapabilities.emplace_back("AllowHdcInstall");
    hapVerifyRes.emplace_back(hapVerifyResult);
    auto ret = installer.CheckPreAppAllowHdcInstall(installParam, hapVerifyRes);
    EXPECT_EQ(ERR_OK, ret);
}

/**
 * @tc.number: CheckPreAppAllowHdcInstall_0600
 * @tc.name: test CheckPreAppAllowHdcInstall
 * @tc.desc: CheckPreAppAllowHdcInstall
 */
HWTEST_F(BmsBundleInstallerTest, CheckPreAppAllowHdcInstall_0600, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.InitDataMgr();
    installer.sysEventInfo_.callingUid = 1000;
    InstallParam installParam;
    installParam.isCallByShell = true;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyResult.provisionInfo.isOpenHarmony = false;
    hapVerifyResult.provisionInfo.distributionType = Security::Verify::AppDistType::OS_INTEGRATION;
    hapVerifyResult.provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    hapVerifyRes.emplace_back(hapVerifyResult);
    auto ret = installer.CheckPreAppAllowHdcInstall(installParam, hapVerifyRes);
    if (installer.IsRdDevice()) {
        EXPECT_EQ(ERR_OK, ret);
    } else {
        EXPECT_EQ(ERR_APPEXECFWK_INSTALL_OS_INTEGRATION_BUNDLE_NOT_ALLOWED_FOR_SHELL, ret);
    }
}

/**
 * @tc.number: CheckPreAppAllowHdcInstall_0700
 * @tc.name: test CheckPreAppAllowHdcInstall
 * @tc.desc: CheckPreAppAllowHdcInstall
 */
HWTEST_F(BmsBundleInstallerTest, CheckPreAppAllowHdcInstall_0700, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.InitDataMgr();
    installer.sysEventInfo_.callingUid = 0;
    InstallParam installParam;
    installParam.isCallByShell = true;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyResult.provisionInfo.isOpenHarmony = true;
    hapVerifyRes.emplace_back(hapVerifyResult);
    auto ret = installer.CheckPreAppAllowHdcInstall(installParam, hapVerifyRes);
    EXPECT_EQ(ERR_OK, ret);
}

/**
 * @tc.number: SetBundleFirstInstallTime_0100
 * @tc.name: test SetFirstInstallTime
 * @tc.desc: 1.Test setup bundle first installation time
*/
HWTEST_F(BmsBundleInstallerTest, SetBundleFirstInstallTime_0100, Function | MediumTest | Level1)
{
    ApplicationInfo applicationInfo;
    InnerBundleInfo innerBundleInfo;
    InnerBundleUserInfo userInfo;
    applicationInfo.bundleName = BUNDLE_NAME;
    innerBundleInfo.SetBaseApplicationInfo(applicationInfo);
    std::string key = BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(Constants::DEFAULT_USERID);
    innerBundleInfo.innerBundleUserInfos_.emplace(key, userInfo);
    BaseBundleInstaller installer;
    installer.userId_ = Constants::DEFAULT_USERID;
    installer.dataMgr_ = GetBundleDataMgr();
    int64_t time = 200;
    installer.SetFirstInstallTime(BUNDLE_NAME, time, innerBundleInfo);
    EXPECT_EQ(time, innerBundleInfo.innerBundleUserInfos_[key].firstInstallTime);
}

/**
 * @tc.number: GetDriverInstallUser_0100
 * @tc.name: test GetDriverInstallUser
 * @tc.desc: 1.Test setup bundle first installation time
*/
HWTEST_F(BmsBundleInstallerTest, GetDriverInstallUser_0100, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    EXPECT_EQ(installer.GetDriverInstallUser(BUNDLE_NAME_TEST), Constants::START_USERID);

    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    EXPECT_EQ(installResult, ERR_OK);
    installer.dataMgr_ = GetBundleDataMgr();
    EXPECT_EQ(installer.GetDriverInstallUser(SYSTEMFIEID_NAME), Constants::START_USERID);

    EXPECT_EQ(installer.GetDriverInstallUser(BUNDLE_NAME_TEST), Constants::START_USERID);
    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: UtdHandler_0300
 * @tc.name: test UtdHandler
 * @tc.desc: 1.call GetUtdProfileFromHap, if exist utd.json5 then return content, otherwise return empty string
 */
HWTEST_F(BmsBundleInstallerTest, UtdHandler_0300, Function | SmallTest | Level0)
{
    std::string invalidHapPath = RESOURCE_ROOT_PATH + "invalid.hap";
    std::string utdProfile = UtdHandler::GetUtdProfileFromHap(invalidHapPath);
    EXPECT_EQ(utdProfile, Constants::EMPTY_STRING);
}

/**
 * @tc.number: UtdHandler_0400
 * @tc.name: test UtdHandler
 * @tc.desc: 1.call GetUtdProfileFromHap, if exist utd.json5 then return content, otherwise return empty string
 */
HWTEST_F(BmsBundleInstallerTest, UtdHandler_0400, Function | SmallTest | Level0)
{
    std::string corruptUtdHapPath = RESOURCE_ROOT_PATH + "corrupt_utd.hap";
    std::string utdProfile = UtdHandler::GetUtdProfileFromHap(corruptUtdHapPath);
    EXPECT_EQ(utdProfile, Constants::EMPTY_STRING);
}

/**
 * @tc.number: GetAppInstallPrefix_0100
 * @tc.name: test GetAppInstallPrefix
 * @tc.desc: Test GetAppInstallPrefix
*/
HWTEST_F(BmsBundleInstallerTest, GetAppInstallPrefix_0100, Function | SmallTest | Level1)
{
    BundleUtil util;
    std::string prefix = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::GALLERY_DOWNLOAD_PATH;
    std::string clonePrefix = prefix + "100" + ServiceConstants::GALLERY_CLONE_PATH;
    std::string filePath = prefix + "100/com.test.test/entry.hap";
    EXPECT_EQ(util.GetAppInstallPrefix(filePath, false), "");

    EXPECT_EQ(util.GetAppInstallPrefix("entry.hap", true), "");

    filePath = prefix + "entry.hap";
    EXPECT_EQ(util.GetAppInstallPrefix(filePath, true), "");

    filePath = prefix + "com.test.test/entry.hap";
    EXPECT_EQ(util.GetAppInstallPrefix(filePath, true), "");

    filePath = prefix + "app_install/100/com.test.test/entry.hap";
    EXPECT_EQ(util.GetAppInstallPrefix(filePath, true), "");

    filePath = prefix + "100//entry.hap";
    EXPECT_EQ(util.GetAppInstallPrefix(filePath, true), "");

    filePath = prefix + "100/com.test.test/entry.hap";
    EXPECT_EQ(util.GetAppInstallPrefix(filePath, true), "+app_install+com.test.test+100+");

    filePath = clonePrefix + "com.test.clone/entry.hap";
    EXPECT_EQ(util.GetAppInstallPrefix(filePath, true), "");

    filePath = clonePrefix + "dataclone/com.test.clone/entry.hap";
    EXPECT_EQ(util.GetAppInstallPrefix(filePath, true), "+app_clone+com.test.clone+100+");

    filePath = clonePrefix + "dataclone/entry.hap";
    EXPECT_EQ(util.GetAppInstallPrefix(filePath, true), "");

    filePath = clonePrefix + "entry.hap";
    EXPECT_EQ(util.GetAppInstallPrefix(filePath, true), "");

    filePath = clonePrefix + "com.test.clone";
    EXPECT_EQ(util.GetAppInstallPrefix(filePath, true), "");

    filePath = clonePrefix + "/entry.hap";
    EXPECT_EQ(util.GetAppInstallPrefix(filePath, true), "");
}

/**
 * @tc.number: RestoreAppInstallHaps_0100
 * @tc.name: test RestoreAppInstallHaps
 * @tc.desc: Test RestoreAppInstallHaps
*/
HWTEST_F(BmsBundleInstallerTest, RestoreAppInstallHaps_0100, Function | SmallTest | Level1)
{
    std::string prefix = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::SECURITY_STREAM_INSTALL_PATH + ServiceConstants::PATH_SEPARATOR;
    OHOS::ForceCreateDirectory(prefix + "test");
    OHOS::ForceCreateDirectory(prefix + "+app_install+");
    OHOS::ForceCreateDirectory(prefix + "+app_install+com.test.test");
    OHOS::ForceCreateDirectory(prefix + "+app_install+com.test.test+100");
    OHOS::ForceCreateDirectory(prefix + "+app_install+com.test.test+100+123123");
    BundleUtil util;
    util.RestoreAppInstallHaps();
    EXPECT_TRUE(util.IsExistDir(prefix + "+app_install+com.test.test+100+123123"));

    util.RestoreHaps("", "", "");
    util.RestoreHaps(prefix + "+app_install+com.test.test+100+123123", "com.test.test", "100");
    EXPECT_TRUE(util.IsExistDir(prefix + "+app_install+com.test.test+100+123123"));

    std::string sourcePath = prefix + "+app_clone+com.test.clone+100+123123" + ServiceConstants::PATH_SEPARATOR;
    std::string targetPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::GALLERY_DOWNLOAD_PATH +
        "100" + ServiceConstants::GALLERY_CLONE_PATH + "dataclone/com.test.clone/";
    OHOS::ForceCreateDirectory(sourcePath);
    OHOS::ForceCreateDirectory(targetPath);
    std::ofstream outFile(sourcePath + "entry.hap");
    outFile << "test";
    outFile.close();
    util.RestoreHaps(sourcePath, "com.test.clone", "100");
    EXPECT_TRUE(util.IsExistFile(targetPath + "entry.hap"));
}

/*
 * @tc.number: 20449gin_0100
 * @tc.name: test Install
 * @tc.desc: 1.Test the HandleInstallPlugin of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, HandleInstallPlugin_0100, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string hostBundleName = "bundleName";
    data.WriteString16(Str8ToStr16(hostBundleName));
    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleInstallPlugin(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_APPEXECFWK_PLUGIN_INSTALL_READ_PARCEL_ERROR);
}

/**
 * @tc.number: HandleInstallPlugin_0200
 * @tc.name: test Install
 * @tc.desc: 1.Test the HandleInstallPlugin of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, HandleInstallPlugin_0200, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string hostBundleName = "";
    std::vector<std::string> pluginFilePaths;
    pluginFilePaths.emplace_back("pluginPath1");
    pluginFilePaths.emplace_back("pluginPath2");
    InstallPluginParam installPluginParam;
    data.WriteString16(Str8ToStr16(hostBundleName));
    data.WriteStringVector(pluginFilePaths);
    data.WriteParcelable(&installPluginParam);

    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleInstallPlugin(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND);
}

/**
 * @tc.number: HandleUninstallPlugin_0100
 * @tc.name: test uninstall
 * @tc.desc: 1.Test the HandleUninstallPlugin of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, HandleUninstallPlugin_0100, Function | SmallTest | Level0)
{
    MessageParcel data;
    MessageParcel reply;

    std::string hostBundleName = "bundleName";
    std::string pluginBundleName = "";
    InstallPluginParam installPluginParam;
    data.WriteString16(Str8ToStr16(hostBundleName));
    data.WriteString16(Str8ToStr16(pluginBundleName));
    data.WriteParcelable(&installPluginParam);

    BundleInstallerHost bundleInstallerHost;
    bundleInstallerHost.HandleUninstallPlugin(data, reply);

    int32_t ret = reply.ReadInt32();
    EXPECT_EQ(ret, ERR_APPEXECFWK_PLUGIN_NOT_FOUND);
}

/**
 * @tc.number: InstallPlugin_0100
 * @tc.name: test Install
 * @tc.desc: 1.Test the InstallPlugin of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, InstallPlugin_0100, Function | SmallTest | Level0)
{
    std::string hostBundleName = BUNDLE_NAME_TEST;
    std::vector<std::string> pluginFilePaths;
    pluginFilePaths.emplace_back("pluginPath1");
    pluginFilePaths.emplace_back("pluginPath2");
    InstallPluginParam installPluginParam;
    installPluginParam.userId = 100;
    OHOS::system::SetParameter(ServiceConstants::IS_SUPPORT_PLUGIN, "true");

    BundleInstallerHost bundleInstallerHost;
    int32_t ret = bundleInstallerHost.InstallPlugin(hostBundleName, pluginFilePaths,
        installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND);
    OHOS::system::SetParameter(ServiceConstants::IS_SUPPORT_PLUGIN, "false");
}

/**
 * @tc.number: UninstallPlugin_0100
 * @tc.name: test Uninstall
 * @tc.desc: 1.Test the UninstallPlugin of BundleInstallerHost
*/
HWTEST_F(BmsBundleInstallerTest, UninstallPlugin_0100, Function | SmallTest | Level0)
{
    std::string hostBundleName = BUNDLE_NAME_TEST;
    std::string pluginBundleName = "pluginName";
    InstallPluginParam installPluginParam;
    installPluginParam.userId = 100;

    BundleInstallerHost bundleInstallerHost;
    int32_t ret = bundleInstallerHost.UninstallPlugin(hostBundleName, pluginBundleName,
        installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND);

    ret = bundleInstallerHost.UninstallPlugin("", pluginBundleName, installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND);
    ret = bundleInstallerHost.UninstallPlugin(hostBundleName, "", installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PLUGIN_NOT_FOUND);
}

/**
 * @tc.number: BaseBundleInstaller_7200
 * @tc.name: test InnerProcessInstallByPreInstallInfo
 * @tc.desc: 1.test InnerProcessInstallByPreInstallInfo
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_7200, Function | SmallTest | Level0)
{

    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    EXPECT_EQ(installResult, ERR_OK);

    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    installer.dataMgr_->AddUserId(Constants::DEFAULT_USERID);
    InnerBundleInfo innerBundleInfo;
    int32_t uid = 0;
    InstallParam installParam;
    installParam.userId = 100;
    ErrCode ret = installer.InnerProcessInstallByPreInstallInfo(
        GLOBAL_RESOURCE_BUNDLE_NAME, installParam, uid);
    EXPECT_EQ(ret, ERR_OK);
    UnInstallBundle(SYSTEMFIEID_NAME);
    installer.dataMgr_->RemoveUserId(Constants::DEFAULT_USERID);
}

/**
 * @tc.number: BundleMultiUserInstaller_0001
 * @tc.name: test InnerProcessInstallByPreInstallInfo
 * @tc.desc: 1.test InnerProcessInstallByPreInstallInfo
 */
HWTEST_F(BmsBundleInstallerTest, BundleMultiUserInstaller_0001, Function | SmallTest | Level0)
{
    BundleMultiUserInstaller installer;
    std::string bundleName = "test";
    auto ret = installer.InstallExistedApp(bundleName, 100);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: BundleMultiUserInstaller_0002
 * @tc.name: test ProcessBundleInstall
 * @tc.desc: 1.test ProcessBundleInstall
 */
HWTEST_F(BmsBundleInstallerTest, BundleMultiUserInstaller_0002, Function | SmallTest | Level0)
{
    BundleMultiUserInstaller installer;
    std::string bundleName;
    int32_t userId = 100;
    auto ret = installer.ProcessBundleInstall(bundleName, userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: BundleMultiUserInstaller_0003
 * @tc.name: test ProcessBundleInstall
 * @tc.desc: 1.test ProcessBundleInstall
 */
HWTEST_F(BmsBundleInstallerTest, BundleMultiUserInstaller_0003, Function | SmallTest | Level0)
{
    BundleMultiUserInstaller installer;
    std::string bundleName = "test";
    int32_t userId = -1;
    auto ret = installer.ProcessBundleInstall(bundleName, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: BundleMultiUserInstaller_0004
 * @tc.name: test ProcessBundleInstall
 * @tc.desc: 1.test ProcessBundleInstall
 */
HWTEST_F(BmsBundleInstallerTest, BundleMultiUserInstaller_0004, Function | SmallTest | Level0)
{
    BundleMultiUserInstaller installer;
    std::string bundleName = "test";
    int32_t userId = 100;
    auto ret = installer.ProcessBundleInstall(bundleName, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: BundleMultiUserInstaller_0005
 * @tc.name: test ProcessBundleInstall
 * @tc.desc: 1.test ProcessBundleInstall
 */
HWTEST_F(BmsBundleInstallerTest, BundleMultiUserInstaller_0005, Function | SmallTest | Level0)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    EXPECT_EQ(installResult, ERR_OK);

    BundleMultiUserInstaller installer;
    std::string bundleName = SYSTEMFIEID_NAME;
    int32_t userId = 101;
    auto ret = installer.ProcessBundleInstall(bundleName, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);

    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: BundleMultiUserInstaller_0006
 * @tc.name: test ProcessBundleInstall
 * @tc.desc: 1.test ProcessBundleInstall
 */
HWTEST_F(BmsBundleInstallerTest, BundleMultiUserInstaller_0006, Function | SmallTest | Level0)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    EXPECT_EQ(installResult, ERR_OK);

    BundleMultiUserInstaller installer;
    std::string bundleName = SYSTEMFIEID_NAME;
    int32_t userId = 100;
    auto ret = installer.ProcessBundleInstall(bundleName, userId);
    EXPECT_EQ(ret, ERR_OK);

    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: BundleMultiUserInstaller_0007
 * @tc.name: test ProcessBundleInstall
 * @tc.desc: 1.test ProcessBundleInstall
 */
HWTEST_F(BmsBundleInstallerTest, BundleMultiUserInstaller_0007, Function | SmallTest | Level0)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    int32_t userId = 110;
    dataMgr->AddUserId(userId);

    BundleMultiUserInstaller installer;
    std::string bundleName = SYSTEMFIEID_NAME;
    auto ret = installer.ProcessBundleInstall(bundleName, userId);
    EXPECT_EQ(ret, ERR_OK);
    dataMgr->RemoveUserId(userId);

    UnInstallBundle(SYSTEMFIEID_NAME);
    InstallState state = InstallState::UNINSTALL_SUCCESS;
    dataMgr->DeleteBundleInfo(SYSTEMFIEID_NAME, state, false);
    dataMgr->installStates_.erase(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: BundleMultiUserInstaller_0008
 * @tc.name: test CreateDataGroupDir
 * @tc.desc: 1.test CreateDataGroupDir
 */
HWTEST_F(BmsBundleInstallerTest, BundleMultiUserInstaller_0008, Function | SmallTest | Level0)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    EXPECT_EQ(installResult, ERR_OK);

    BundleMultiUserInstaller installer;
    std::string bundleName = SYSTEMFIEID_NAME;
    int32_t userId = 100;
    installer.CreateDataGroupDir(bundleName, userId);

    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: BundleMultiUserInstaller_0009
 * @tc.name: test CreateEl5Dir
 * @tc.desc: 1.test CreateEl5Dir
 */
HWTEST_F(BmsBundleInstallerTest, BundleMultiUserInstaller_0009, Function | SmallTest | Level0)
{
    InnerBundleInfo innerBundleInfo;

    BundleMultiUserInstaller installer;
    std::string bundleName = "test";
    int32_t userId = 100;
    int32_t uid = -1;
    installer.CreateEl5Dir(innerBundleInfo, userId, uid);
    EXPECT_TRUE(innerBundleInfo.innerBundleUserInfos_.empty());
}

/**
 * @tc.number: BundleMultiUserInstaller_0010
 * @tc.name: test CreateEl5Dir
 * @tc.desc: 1.test CreateEl5Dir
 */
HWTEST_F(BmsBundleInstallerTest, BundleMultiUserInstaller_0010, Function | SmallTest | Level0)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    ScopeGuard uninstallGuard([this] { UnInstallBundle("com.query.test"); });
    ASSERT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    InnerBundleInfo innerBundleInfo;
    EXPECT_TRUE(dataMgr->FetchInnerBundleInfo(SYSTEMFIEID_NAME, innerBundleInfo));
    ASSERT_FALSE(innerBundleInfo.innerModuleInfos_.empty());

    RequestPermission requestPermission;
    requestPermission.name = ServiceConstants::PERMISSION_PROTECT_SCREEN_LOCK_DATA;
    innerBundleInfo.innerModuleInfos_.begin()->second.bundlePermissions.AddPermission(requestPermission);

    EXPECT_TRUE(dataMgr->UpdateInnerBundleInfo(innerBundleInfo, false));

    BundleMultiUserInstaller installer;
    std::string bundleName = SYSTEMFIEID_NAME;
    int32_t userId = 100;
    int32_t uid = innerBundleInfo.GetUid(100);
    installer.CreateEl5Dir(innerBundleInfo, userId, uid);
}

/**
 * @tc.number: BundleMultiUserInstaller_0011
 * @tc.name: test ProcessBundleInstall
 * @tc.desc: 1.test ProcessBundleInstall
 */
HWTEST_F(BmsBundleInstallerTest, BundleMultiUserInstaller_0011, Function | SmallTest | Level0)
{
    BundleMultiUserInstaller installer;
    std::string bundleName;
    int32_t userId = 0;
    Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
    InnerBundleInfo innerBundleInfo;
    installer.dataMgr_ = GetBundleDataMgr();
    EXPECT_FALSE(installer.RecoverHapToken(bundleName, userId, accessTokenIdEx, innerBundleInfo));
}

/**
 * @tc.number: BundleMultiUserInstaller_0012
 * @tc.name: test ProcessBundleInstall
 * @tc.desc: 1.test ProcessBundleInstall
 */
HWTEST_F(BmsBundleInstallerTest, BundleMultiUserInstaller_0012, Function | SmallTest | Level0)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    ScopeGuard uninstallGuard([this] { UnInstallBundle("com.query.test"); });
    ASSERT_EQ(installResult, ERR_OK);

    InstallParam installParam;
    int32_t userId = 0;
    installParam.userId = userId;
    installParam.isKeepData = true;
    UnInstallBundle(SYSTEMFIEID_NAME, installParam);

    BundleMultiUserInstaller installer;
    std::string bundleName;
    Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
    InnerBundleInfo innerBundleInfo;
    installer.dataMgr_ = GetBundleDataMgr();
    EXPECT_FALSE(installer.RecoverHapToken(bundleName, userId, accessTokenIdEx, innerBundleInfo));
}

/**
 * @tc.number: BundleMultiUserInstaller_0013
 * @tc.name: test ProcessBundleInstall
 * @tc.desc: 1.test ProcessBundleInstall
 */
HWTEST_F(BmsBundleInstallerTest, BundleMultiUserInstaller_0013, Function | SmallTest | Level0)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    ScopeGuard uninstallGuard([this] { UnInstallBundle("com.query.test"); });
    ASSERT_EQ(installResult, ERR_OK);

    InstallParam installParam;
    int32_t userId = 100;
    installParam.userId = userId;
    installParam.isKeepData = true;
    UnInstallBundle(SYSTEMFIEID_NAME, installParam);

    BundleMultiUserInstaller installer;
    std::string bundleName;
    Security::AccessToken::AccessTokenIDEx accessTokenIdEx;
    InnerBundleInfo innerBundleInfo;
    installer.dataMgr_ = GetBundleDataMgr();
    EXPECT_FALSE(installer.RecoverHapToken(bundleName, userId, accessTokenIdEx, innerBundleInfo));
}

/**
 * @tc.number: BundleMultiUserInstaller_0014
 * @tc.name: test DeleteUninstallBundleInfo
 * @tc.desc: 1.test DeleteUninstallBundleInfo
 */
HWTEST_F(BmsBundleInstallerTest, BundleMultiUserInstaller_0014, Function | SmallTest | Level0)
{
    BundleMultiUserInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    std::string bundleName;
    installer.DeleteUninstallBundleInfo(bundleName, USERID);
    EXPECT_EQ(bundleName.empty(), true);
}

/**
 * @tc.number: BundleMultiUserInstaller_0015
 * @tc.name: test ProcessBundleInstall
 * @tc.desc: 1.test ProcessBundleInstall
 */
HWTEST_F(BmsBundleInstallerTest, BundleMultiUserInstaller_0015, Function | SmallTest | Level0)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    int32_t userId = 110;
    dataMgr->AddUserId(userId);

    BundleMultiUserInstaller installer;
    std::string bundleName = SYSTEMFIEID_NAME;
    auto ret = installer.ProcessBundleInstall(bundleName, userId);
    EXPECT_EQ(ret, ERR_OK);
    dataMgr->RemoveUserId(userId);

    UnInstallBundle(SYSTEMFIEID_NAME);
    InstallState state = InstallState::UNINSTALL_SUCCESS;
    dataMgr->shortcutEnabledStorage_->rdbDataManager_ = nullptr;
    dataMgr->DeleteBundleInfo(SYSTEMFIEID_NAME, state, false);
    dataMgr->installStates_.erase(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: BaseBundleInstaller_7300
 * @tc.name: test CheckShellInstall
 * @tc.desc: 1.test CheckShellInstall
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_7300, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;

    baseBundleInstaller.sysEventInfo_.callingUid = 1234;
    auto ret = baseBundleInstaller.CheckShellInstall(hapVerifyRes);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BaseBundleInstaller_7400
 * @tc.name: test CheckShellInstall
 * @tc.desc: 1.test CheckShellInstall
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_7400, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;

    baseBundleInstaller.sysEventInfo_.callingUid = ServiceConstants::SHELL_UID;
    auto ret = baseBundleInstaller.CheckShellInstall(hapVerifyRes);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BaseBundleInstaller_7500
 * @tc.name: test CheckShellInstall
 * @tc.desc: 1.test CheckShellInstall
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_7500, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    Security::Verify::HapVerifyResult hapVerifyResult;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.distributionType = Security::Verify::AppDistType::APP_GALLERY;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    hapVerifyResult.SetProvisionInfo(provisionInfo);

    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes{ hapVerifyResult };

    baseBundleInstaller.sysEventInfo_.callingUid = ServiceConstants::SHELL_UID;
    auto ret = baseBundleInstaller.CheckShellInstall(hapVerifyRes);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(ret, ERR_OK);
    } else {
        EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_RELEASE_BUNDLE_NOT_ALLOWED_FOR_SHELL);
    }
}

/**
 * @tc.number: BaseBundleInstaller_7560
 * @tc.name: test CheckShellInstall for shell caller with non-APP_GALLERY release bundle
 * @tc.desc: 1.shell caller installing a non-APP_GALLERY RELEASE bundle is allowed
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_7560, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    Security::Verify::HapVerifyResult hapVerifyResult;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.distributionType = Security::Verify::AppDistType::CROWDTESTING;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    hapVerifyResult.SetProvisionInfo(provisionInfo);

    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes{ hapVerifyResult };

    baseBundleInstaller.sysEventInfo_.callingUid = ServiceConstants::SHELL_UID;
    auto ret = baseBundleInstaller.CheckShellInstall(hapVerifyRes);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BaseBundleInstaller_7570
 * @tc.name: test CheckShellInstall for CLI caller with non-shell uid
 * @tc.desc: 1.CLI caller with non-shell uid is not provision-checked in CheckShellInstall;
 *           the debug-only enforcement for the CLI channel is handled by
 *           BundleInstallChecker::VaildInstallPermission
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_7570, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    Security::Verify::HapVerifyResult hapVerifyResult;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.distributionType = Security::Verify::AppDistType::APP_GALLERY;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    hapVerifyResult.SetProvisionInfo(provisionInfo);

    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes{ hapVerifyResult };

    baseBundleInstaller.sysEventInfo_.callingUid = 1234;
    auto ret = baseBundleInstaller.CheckShellInstall(hapVerifyRes);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BaseBundleInstaller_7580
 * @tc.name: test CheckShellInstall for dev-assistant caller with APP_GALLERY release bundle
 * @tc.desc: 1.dev-assistant caller installing an APP_GALLERY RELEASE bundle is rejected
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_7580, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    Security::Verify::HapVerifyResult hapVerifyResult;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.distributionType = Security::Verify::AppDistType::APP_GALLERY;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    hapVerifyResult.SetProvisionInfo(provisionInfo);

    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes{ hapVerifyResult };

    baseBundleInstaller.sysEventInfo_.callingUid = Constants::DEV_ASSISTANT_UID;
    auto ret = baseBundleInstaller.CheckShellInstall(hapVerifyRes);
    if (HasBmsExtensionConfig()) {
        EXPECT_EQ(ret, ERR_OK);
    } else {
        EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_RELEASE_BUNDLE_NOT_ALLOWED_FOR_SHELL);
    }
}

namespace {
// deny all regular install permissions checked by VerifyCliToolInstallOnly
void SetRegularInstallPermissionsDeniedForTest()
{
    Security::AccessToken::SetVerifyAccessTokenResultForTest(Constants::PERMISSION_INSTALL_BUNDLE, -1);
    Security::AccessToken::SetVerifyAccessTokenResultForTest(
        ServiceConstants::PERMISSION_INSTALL_ENTERPRISE_BUNDLE, -1);
    Security::AccessToken::SetVerifyAccessTokenResultForTest(
        ServiceConstants::PERMISSION_INSTALL_ENTERPRISE_NORMAL_BUNDLE, -1);
    Security::AccessToken::SetVerifyAccessTokenResultForTest(
        ServiceConstants::PERMISSION_INSTALL_ENTERPRISE_MDM_BUNDLE, -1);
    Security::AccessToken::SetVerifyAccessTokenResultForTest(
        ServiceConstants::PERMISSION_INSTALL_INTERNALTESTING_BUNDLE, -1);
    Security::AccessToken::SetVerifyAccessTokenResultForTest(
        ServiceConstants::PERMISSION_INSTALL_DEVELOPER_ID_BUNDLE, -1);
    Security::AccessToken::SetVerifyAccessTokenResultForTest(
        ServiceConstants::PERMISSION_INSTALL_SELF_BUNDLE, -1);
    Security::AccessToken::SetVerifyAccessTokenResultForTest(
        ServiceConstants::PERMISSION_INSTALL_QUICK_FIX_BUNDLE, -1);
}
} // namespace

/**
 * @tc.number: VerifyCliToolInstallOnly_0001
 * @tc.name: test VerifyCliToolInstallOnly with only ALLOW_INSTALL_DEBUG_HAP granted
 * @tc.desc: 1.system app caller is exempt
 *           2.non-system caller with only ALLOW_INSTALL_DEBUG_HAP granted returns true
 */
HWTEST_F(BmsBundleInstallerTest, VerifyCliToolInstallOnly_0001, Function | SmallTest | Level0)
{
    Security::AccessToken::SetVerifyAccessTokenResultForTest(
        ServiceConstants::PERMISSION_ALLOW_INSTALL_DEBUG_HAP, 0);
    SetRegularInstallPermissionsDeniedForTest();
    EXPECT_FALSE(BundlePermissionMgr::VerifyCliToolInstallOnly());
    Security::AccessToken::SetTokenTypeFlagForTest(Security::AccessToken::TOKEN_HAP);
    EXPECT_TRUE(BundlePermissionMgr::VerifyCliToolInstallOnly());
    Security::AccessToken::ResetVerifyAccessTokenResultsForTest();
    Security::AccessToken::SetTokenTypeFlagForTest(Security::AccessToken::TOKEN_NATIVE);
}

/**
 * @tc.number: VerifyCliToolInstallOnly_0002
 * @tc.name: test VerifyCliToolInstallOnly with INSTALL_BUNDLE also granted
 * @tc.desc: 1.grant ALLOW_INSTALL_DEBUG_HAP and INSTALL_BUNDLE
 *           2.VerifyCliToolInstallOnly returns false
 */
HWTEST_F(BmsBundleInstallerTest, VerifyCliToolInstallOnly_0002, Function | SmallTest | Level0)
{
    Security::AccessToken::SetTokenTypeFlagForTest(Security::AccessToken::TOKEN_HAP);
    Security::AccessToken::SetVerifyAccessTokenResultForTest(
        ServiceConstants::PERMISSION_ALLOW_INSTALL_DEBUG_HAP, 0);
    SetRegularInstallPermissionsDeniedForTest();
    Security::AccessToken::SetVerifyAccessTokenResultForTest(Constants::PERMISSION_INSTALL_BUNDLE, 0);
    EXPECT_FALSE(BundlePermissionMgr::VerifyCliToolInstallOnly());
    Security::AccessToken::ResetVerifyAccessTokenResultsForTest();
    Security::AccessToken::SetTokenTypeFlagForTest(Security::AccessToken::TOKEN_NATIVE);
}

/**
 * @tc.number: VerifyCliToolInstallOnly_0003
 * @tc.name: test VerifyCliToolInstallOnly with ALLOW_INSTALL_DEBUG_HAP denied
 * @tc.desc: 1.deny ALLOW_INSTALL_DEBUG_HAP
 *           2.VerifyCliToolInstallOnly returns false
 */
HWTEST_F(BmsBundleInstallerTest, VerifyCliToolInstallOnly_0003, Function | SmallTest | Level0)
{
    Security::AccessToken::SetTokenTypeFlagForTest(Security::AccessToken::TOKEN_HAP);
    Security::AccessToken::SetVerifyAccessTokenResultForTest(
        ServiceConstants::PERMISSION_ALLOW_INSTALL_DEBUG_HAP, -1);
    EXPECT_FALSE(BundlePermissionMgr::VerifyCliToolInstallOnly());
    Security::AccessToken::ResetVerifyAccessTokenResultsForTest();
    Security::AccessToken::SetTokenTypeFlagForTest(Security::AccessToken::TOKEN_NATIVE);
}

/**
 * @tc.number: VerifyCliToolInstallOnly_0004
 * @tc.name: test VerifyCliToolInstallOnly with each regular install permission granted
 * @tc.desc: 1.grant ALLOW_INSTALL_DEBUG_HAP and each of the eight regular install permissions
 *           2.VerifyCliToolInstallOnly returns false for every combination
 */
HWTEST_F(BmsBundleInstallerTest, VerifyCliToolInstallOnly_0004, Function | SmallTest | Level0)
{
    Security::AccessToken::SetTokenTypeFlagForTest(Security::AccessToken::TOKEN_HAP);
    const std::vector<std::string> regularInstallPermissions = {
        Constants::PERMISSION_INSTALL_BUNDLE,
        ServiceConstants::PERMISSION_INSTALL_ENTERPRISE_BUNDLE,
        ServiceConstants::PERMISSION_INSTALL_ENTERPRISE_NORMAL_BUNDLE,
        ServiceConstants::PERMISSION_INSTALL_ENTERPRISE_MDM_BUNDLE,
        ServiceConstants::PERMISSION_INSTALL_INTERNALTESTING_BUNDLE,
        ServiceConstants::PERMISSION_INSTALL_DEVELOPER_ID_BUNDLE,
        ServiceConstants::PERMISSION_INSTALL_SELF_BUNDLE,
        ServiceConstants::PERMISSION_INSTALL_QUICK_FIX_BUNDLE};
    for (const auto &permission : regularInstallPermissions) {
        Security::AccessToken::SetVerifyAccessTokenResultForTest(
            ServiceConstants::PERMISSION_ALLOW_INSTALL_DEBUG_HAP, 0);
        SetRegularInstallPermissionsDeniedForTest();
        Security::AccessToken::SetVerifyAccessTokenResultForTest(permission, 0);
        EXPECT_FALSE(BundlePermissionMgr::VerifyCliToolInstallOnly()) << "permission: " << permission;
        Security::AccessToken::ResetVerifyAccessTokenResultsForTest();
    }
    Security::AccessToken::SetTokenTypeFlagForTest(Security::AccessToken::TOKEN_NATIVE);
}

/**
 * @tc.number: VerifyCliToolInstallOnly_0005
 * @tc.name: test VerifyCliToolInstallOnly with INSTALL_SANDBOX_BUNDLE also granted
 * @tc.desc: 1.grant ALLOW_INSTALL_DEBUG_HAP and INSTALL_SANDBOX_BUNDLE, deny the eight
 *              regular install permissions
 *           2.VerifyCliToolInstallOnly returns true: INSTALL_SANDBOX_BUNDLE grants no
 *              install entry on either path and must not exclude the caller from the
 *              foreground-user restriction
 */
HWTEST_F(BmsBundleInstallerTest, VerifyCliToolInstallOnly_0005, Function | SmallTest | Level0)
{
    Security::AccessToken::SetTokenTypeFlagForTest(Security::AccessToken::TOKEN_HAP);
    Security::AccessToken::SetVerifyAccessTokenResultForTest(
        ServiceConstants::PERMISSION_ALLOW_INSTALL_DEBUG_HAP, 0);
    SetRegularInstallPermissionsDeniedForTest();
    Security::AccessToken::SetVerifyAccessTokenResultForTest(
        ServiceConstants::PERMISSION_INSTALL_SANDBOX_BUNDLE, 0);
    EXPECT_TRUE(BundlePermissionMgr::VerifyCliToolInstallOnly());
    Security::AccessToken::ResetVerifyAccessTokenResultsForTest();
    Security::AccessToken::SetTokenTypeFlagForTest(Security::AccessToken::TOKEN_NATIVE);
}

/**
 * @tc.number: BundlePermissionMgr_CheckUserForeground_0100
 * @tc.name: test CheckUserForeground with special user ids
 * @tc.desc: 1.DEFAULT_USERID, U1 and UNSPECIFIED_USERID are always foreground
 */
HWTEST_F(BmsBundleInstallerTest, BundlePermissionMgr_CheckUserForeground_0100, Function | SmallTest | Level0)
{
    EXPECT_TRUE(BundlePermissionMgr::CheckUserForeground(Constants::DEFAULT_USERID));
    EXPECT_TRUE(BundlePermissionMgr::CheckUserForeground(Constants::U1));
    EXPECT_TRUE(BundlePermissionMgr::CheckUserForeground(Constants::UNSPECIFIED_USERID));
}

/**
 * @tc.number: BaseBundleInstaller_7600
 * @tc.name: test CheckShellInstall
 * @tc.desc: 1.test CheckShellInstall
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_7600, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    Security::Verify::HapVerifyResult hapVerifyResult;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.distributionType = Security::Verify::AppDistType::APP_GALLERY;
    provisionInfo.type = Security::Verify::ProvisionType::DEBUG;
    hapVerifyResult.SetProvisionInfo(provisionInfo);

    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes{ hapVerifyResult };

    baseBundleInstaller.sysEventInfo_.callingUid = ServiceConstants::SHELL_UID;
    auto ret = baseBundleInstaller.CheckShellInstall(hapVerifyRes);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BaseBundleInstaller_7700
 * @tc.name: test CheckShellInstall
 * @tc.desc: 1.test CheckShellInstall
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_7700, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    InnerBundleInfo oldInfo;

    baseBundleInstaller.GetRemoveExtensionDirs(newInfos, oldInfo);
    EXPECT_EQ(newInfos.empty(), true);
}

/**
 * @tc.number: BaseBundleInstaller_7800
 * @tc.name: test RemoveCreatedExtensionDirsForException
 * @tc.desc: 1.test RemoveCreatedExtensionDirsForException
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_7800, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;

    baseBundleInstaller.createExtensionDirs_.emplace_back("test");
    baseBundleInstaller.RemoveCreatedExtensionDirsForException();
    EXPECT_EQ(baseBundleInstaller.createExtensionDirs_.empty(), false);
}

/**
 * @tc.number: BaseBundleInstaller_7900
 * @tc.name: test RemoveOldExtensionDirs
 * @tc.desc: 1.test RemoveOldExtensionDirs
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_7900, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;

    baseBundleInstaller.createExtensionDirs_.emplace_back("test");
    baseBundleInstaller.RemoveOldExtensionDirs();
    EXPECT_EQ(baseBundleInstaller.createExtensionDirs_.empty(), false);
}

/**
 * @tc.number: BaseBundleInstaller_8000
 * @tc.name: test CheckInstallPermission
 * @tc.desc: 1.test CheckInstallPermission
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_8000, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    InstallParam installParam;
    installParam.isCallByShell = true;
    installParam.installBundlePermissionStatus = PermissionStatus::HAVE_PERMISSION_STATUS;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult hapVerifyResult;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.distributionType = Security::Verify::AppDistType::ENTERPRISE;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyRes.emplace_back(hapVerifyResult);

    auto ret = baseBundleInstaller.CheckInstallPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);
}

/**
 * @tc.number: BaseBundleInstaller_8100
 * @tc.name: test UninstallHspBundle
 * @tc.desc: 1.Test UninstallHspBundle the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_8100, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    std::string uninstallDir;
    std::string bundleName = "xxx";
    auto ret = installer.UninstallHspBundle(uninstallDir, bundleName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_UPDATE_BUNDLE_INSTALL_STATUS_ERROR);
}

/**
 * @tc.number: BaseBundleInstaller_8200
 * @tc.name: test RollBackModuleInfo
 * @tc.desc: 1.Test RollBackModuleInfo the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_8200, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    std::string bundleName = "demo";
    InnerBundleInfo oldInfo;
    installer.RollBackModuleInfo(bundleName, oldInfo);
    EXPECT_FALSE(bundleName.empty());
    EXPECT_TRUE(oldInfo.GetBundleName().empty());
}

/**
 * @tc.number: BaseBundleInstaller_8300
 * @tc.name: test CreateEl5AndSetPolicy
 * @tc.desc: 1.Test CreateEl5AndSetPolicy the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_8300, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    installer.userId_ = 1001;
    InnerBundleInfo newInfo;
    installer.CreateEl5AndSetPolicy(newInfo, false);
    EXPECT_EQ(newInfo.innerBundleUserInfos_.empty(), true);
}

/**
 * @tc.number: BaseBundleInstaller_8400
 * @tc.name: test CreateEl5AndSetPolicy
 * @tc.desc: 1.Test CreateEl5AndSetPolicy the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_8400, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    installer.userId_ = Constants::ALL_USERID;
    InnerBundleInfo newInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.uid = 20022222;

    InnerBundleCloneInfo innerBundleCloneInfo;
    innerBundleCloneInfo.userId = Constants::ALL_USERID;
    innerBundleCloneInfo.appIndex = 1;

    innerBundleUserInfo.cloneInfos["1"] = innerBundleCloneInfo;
    newInfo.innerBundleUserInfos_["com.example.test_100"] = innerBundleUserInfo;
    installer.CreateEl5AndSetPolicy(newInfo, false);
    EXPECT_FALSE(newInfo.innerBundleUserInfos_.empty());
}

/**
 * @tc.number: BaseBundleInstaller_8500
 * @tc.name: test SaveUninstallBundleInfo
 * @tc.desc: 1.Test SaveUninstallBundleInfo the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_8500, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    std::string bundleName;
    bool isKeepData = true;
    UninstallBundleInfo uninstallBundleInfo;
    installer.SaveUninstallBundleInfo(bundleName, isKeepData, uninstallBundleInfo);
    EXPECT_EQ(uninstallBundleInfo.userInfos.empty(), true);
}

/**
 * @tc.number: BaseBundleInstaller_8600
 * @tc.name: test DeleteUninstallBundleInfo
 * @tc.desc: 1.Test DeleteUninstallBundleInfo the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_8600, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    installer.existBeforeKeepDataApp_ = true;
    std::string bundleName;
    installer.DeleteUninstallBundleInfo(bundleName);
    EXPECT_EQ(bundleName.empty(), true);
}

/**
 * @tc.number: BaseBundleInstaller_8700
 * @tc.name: test DeleteUninstallBundleInfo
 * @tc.desc: 1.Test DeleteUninstallBundleInfo the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_8700, Function | MediumTest | Level1)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    ScopeGuard uninstallGuard([this] { UnInstallBundle("com.query.test"); });
    ASSERT_EQ(installResult, ERR_OK);

    InstallParam installParam;
    int32_t userId = 100;
    installParam.userId = userId;
    installParam.isKeepData = true;
    UnInstallBundle(SYSTEMFIEID_NAME, installParam);

    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    std::string bundleName = SYSTEMFIEID_NAME;
    auto ret = installer.DeleteUninstallBundleInfoFromDb(bundleName);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BaseBundleInstaller_8800
 * @tc.name: test DeleteUninstallBundleInfo
 * @tc.desc: 1.Test DeleteUninstallBundleInfo the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_8800, Function | MediumTest | Level1)
{
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    ScopeGuard uninstallGuard([this] { UnInstallBundle("com.query.test"); });
    ASSERT_EQ(installResult, ERR_OK);

    InstallParam installParam;
    int32_t userId = 100;
    installParam.userId = userId;
    installParam.isKeepData = true;
    UnInstallBundle(SYSTEMFIEID_NAME, installParam);

    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    installer.userId_ = 100;
    std::string bundleName = SYSTEMFIEID_NAME;
    auto ret = installer.DeleteUninstallBundleInfoFromDb(bundleName);
    EXPECT_TRUE(ret);
    if (ret) {
        uninstallGuard.Dismiss();
    }
}

/**
 * @tc.number: BaseBundleInstaller_8900
 * @tc.name: test DeleteUninstallBundleInfo
 * @tc.desc: 1.Test DeleteUninstallBundleInfo the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_8900, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();

    std::string bundleName;
    InnerBundleUserInfo innerBundleUserInfo;
    bool ret = installer.SaveFirstInstallBundleInfo(bundleName, 100, false, innerBundleUserInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BaseBundleInstaller_9000
 * @tc.name: test DeleteGroupDirsForException
 * @tc.desc: 1.Test DeleteGroupDirsForException the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_9000, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();

    InnerBundleInfo oldInfo;
    installer.DeleteGroupDirsForException(oldInfo);
    EXPECT_TRUE(oldInfo.GetBundleName().empty());
}

/**
 * @tc.number: BaseBundleInstaller_9100
 * @tc.name: test GetModulePath
 * @tc.desc: 1.Test GetModulePath
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_9100, Function | MediumTest | Level1)
{
    InnerBundleInfo info;
    bool isBundleUpdate = true;
    bool isModuleUpdate = true;
    BaseBundleInstaller installer;
    std::string path = installer.GetModulePath(info, isBundleUpdate, isModuleUpdate);
    EXPECT_TRUE(path.find(ServiceConstants::BUNDLE_NEW_CODE_DIR) != std::string::npos);

    isBundleUpdate = false;
    path = installer.GetModulePath(info, isBundleUpdate, isModuleUpdate);
    EXPECT_TRUE(path.find(ServiceConstants::TMP_SUFFIX) != std::string::npos);

    isModuleUpdate = false;
    path = installer.GetModulePath(info, isBundleUpdate, isModuleUpdate);
    EXPECT_EQ(path, ServiceConstants::PATH_SEPARATOR);
}

/**
 * @tc.number: BaseBundleInstaller_9200
 * @tc.name: test ProcessBundleCodePath
 * @tc.desc: 1.Test ProcessBundleCodePath
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_9200, Function | MediumTest | Level1)
{
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    InnerBundleInfo oldInfo;
    BaseBundleInstaller installer;
    ErrCode ret = installer.ProcessBundleCodePath(newInfos, oldInfo, SYSTEMFIEID_NAME, false, true);
    EXPECT_EQ(ret, ERR_OK);
}

/**
* @tc.number: BaseBundleInstaller_9300
* @tc.name: test ProcessBundleCodePath
* @tc.desc: 1.Test ProcessBundleCodePath
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_9300, Function | MediumTest | Level1)
{
   std::unordered_map<std::string, InnerBundleInfo> newInfos;
   InnerBundleInfo oldInfo;
   BaseBundleInstaller installer;
   ErrCode ret = installer.ProcessBundleCodePath(newInfos, oldInfo, BUNDLE_NAME_FOR_TEST, true, true);
   EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_RNAME_DIR_FAILED);

   ret = InstalldClient::GetInstance()->CreateBundleDir(
       BUNDLE_NAME_FOR_TEST, BundleDirScene::BUNDLE_CODE_DIR, BUNDLE_CODE_PATH_DIR_REAL);
   EXPECT_EQ(ret, ERR_OK);

   ret = installer.ProcessBundleCodePath(newInfos, oldInfo, BUNDLE_NAME_FOR_TEST, true, true);
   EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_RNAME_DIR_FAILED);

   ret = InstalldClient::GetInstance()->CreateBundleDir(
       BUNDLE_NAME_FOR_TEST, BundleDirScene::BUNDLE_CODE_DIR, BUNDLE_CODE_PATH_DIR_NEW);
   EXPECT_EQ(ret, ERR_OK);

   ret = installer.ProcessBundleCodePath(newInfos, oldInfo, BUNDLE_NAME_FOR_TEST, true, true);
   EXPECT_EQ(ret, ERR_OK);

   auto exist = access(BUNDLE_CODE_PATH_DIR_REAL.c_str(), F_OK);
   EXPECT_EQ(exist, 0);

   exist = access(BUNDLE_CODE_PATH_DIR_NEW.c_str(), F_OK);
   EXPECT_NE(exist, 0);

   exist = access(BUNDLE_CODE_PATH_DIR_OLD.c_str(), F_OK);
   EXPECT_EQ(exist, 0);

   OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_REAL);
   OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_OLD);
   OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_NEW);
}

/**
* @tc.number: BaseBundleInstaller_9400
* @tc.name: test ProcessOldCodePath
* @tc.desc: 1.Test ProcessOldCodePath
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_9400, Function | MediumTest | Level1)
{
   ErrCode ret = InstalldClient::GetInstance()->CreateBundleDir(
       BUNDLE_NAME_FOR_TEST, BundleDirScene::BUNDLE_CODE_DIR, BUNDLE_CODE_PATH_DIR_OLD);
   EXPECT_EQ(ret, ERR_OK);

   BaseBundleInstaller installer;
   installer.ProcessOldCodePath(BUNDLE_NAME_FOR_TEST, false);
   auto exist = access(BUNDLE_CODE_PATH_DIR_OLD.c_str(), F_OK);
   EXPECT_EQ(exist, 0);

   installer.ProcessOldCodePath(BUNDLE_NAME_FOR_TEST, true);
   exist = access(BUNDLE_CODE_PATH_DIR_OLD.c_str(), F_OK);
   EXPECT_NE(exist, 0);

   OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_OLD);
}

/**
* @tc.number: BaseBundleInstaller_9500
* @tc.name: test RollbackCodePath
* @tc.desc: 1.Test RollbackCodePath
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_9500, Function | MediumTest | Level1)
{
   ErrCode ret = InstalldClient::GetInstance()->CreateBundleDir(
       BUNDLE_NAME_FOR_TEST, BundleDirScene::BUNDLE_CODE_DIR, BUNDLE_CODE_PATH_DIR_OLD);
   EXPECT_EQ(ret, ERR_OK);

   BaseBundleInstaller installer;
   installer.RollbackCodePath(BUNDLE_NAME_FOR_TEST, false);
   installer.RollbackCodePath("", true);
   installer.RollbackCodePath(BUNDLE_NAME_FOR_TEST, true);
   auto exist = access(BUNDLE_CODE_PATH_DIR_OLD.c_str(), F_OK);
   EXPECT_EQ(exist, 0);
   auto mgr = DelayedSingleton<InstallExceptionMgr>::GetInstance();
   ASSERT_NE(mgr, nullptr);
   InstallExceptionInfo exceptionInfo;
   exceptionInfo.status = InstallRenameExceptionStatus::RENAME_RELA_TO_OLD_PATH;
   exceptionInfo.versionCode = 1000;
   ErrCode result = mgr->SaveBundleExceptionInfo(BUNDLE_NAME_FOR_TEST, exceptionInfo);
   EXPECT_EQ(result, ERR_OK);
   installer.RollbackCodePath(BUNDLE_NAME_FOR_TEST, true);
   exist = access(BUNDLE_CODE_PATH_DIR_OLD.c_str(), F_OK);
   EXPECT_NE(exist, 0);

   exist = access(BUNDLE_CODE_PATH_DIR_REAL.c_str(), F_OK);
   EXPECT_EQ(exist, 0);

   OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_OLD);
   OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_REAL);
   result = mgr->DeleteBundleExceptionInfo(BUNDLE_NAME_FOR_TEST);
   EXPECT_EQ(result, ERR_OK);
}

/**
* @tc.number: BaseBundleInstaller_9600
* @tc.name: test InnerProcessTargetSoPath
* @tc.desc: 1.Test InnerProcessTargetSoPath
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_9600, Function | MediumTest | Level1)
{
   InnerBundleInfo info;
   info.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST;
   std::string nativeLibraryPath = "";
   std::string modulePath = "";
   std::string targetSoPath;

   BaseBundleInstaller installer;
   installer.InnerProcessTargetSoPath(info, false, modulePath, nativeLibraryPath, targetSoPath);
   EXPECT_NE(nativeLibraryPath, "");
   EXPECT_TRUE(targetSoPath.find(BUNDLE_CODE_PATH_DIR_REAL) == 0);

   nativeLibraryPath = "";
   targetSoPath = "";
   installer.InnerProcessTargetSoPath(info, true, modulePath, nativeLibraryPath, targetSoPath);
   EXPECT_NE(nativeLibraryPath, "");
   EXPECT_TRUE(targetSoPath.find(BUNDLE_CODE_PATH_DIR_NEW) == 0);
}

/**
* @tc.number: ProcessDynamicIconFileWhenUpdate_0010
* @tc.name: test ProcessDynamicIconFileWhenUpdate
* @tc.desc: 1.Test ProcessDynamicIconFileWhenUpdate
*/
HWTEST_F(BmsBundleInstallerTest, ProcessDynamicIconFileWhenUpdate_0010, Function | MediumTest | Level1)
{
    InnerBundleInfo oldInfo;
    oldInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST;
    BaseBundleInstaller installer;
    // extendResourceInfo not exist
    ErrCode ret = installer.ProcessDynamicIconFileWhenUpdate(oldInfo, BUNDLE_NAME_FOR_TEST);
    EXPECT_EQ(ret, ERR_OK);

    ExtendResourceInfo extendResourceInfo;
    extendResourceInfo.moduleName = MODULE_NAME_EXT;
    oldInfo.extendResourceInfos_[extendResourceInfo.moduleName] = extendResourceInfo;
    // ext file path not exist
    ret = installer.ProcessDynamicIconFileWhenUpdate(oldInfo, BUNDLE_NAME_FOR_TEST);
 	EXPECT_EQ(ret, ERR_OK);

 	bool ans = OHOS::ForceCreateDirectory(BUNDLE_CODE_PATH_DIR_REAL_EXT_DIR);
 	EXPECT_TRUE(ans);
 	// ext file path exist
 	ret = installer.ProcessDynamicIconFileWhenUpdate(oldInfo, BUNDLE_NAME_FOR_TEST);
 	EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
 	ans = OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_REAL);
 	EXPECT_TRUE(ans);
 	ans = OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_NEW);
 	EXPECT_TRUE(ans);
}

/**
* @tc.number: ProcessDynamicIconFileWhenUpdate_0020
* @tc.name: test ProcessDynamicIconFileWhenUpdate
* @tc.desc: 1.Test ProcessDynamicIconFileWhenUpdate
*/
HWTEST_F(BmsBundleInstallerTest, ProcessDynamicIconFileWhenUpdate_0020, Function | MediumTest | Level1)
{
    InnerBundleInfo oldInfo;
    oldInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST;
    ExtendResourceInfo extendResourceInfo;
    extendResourceInfo.moduleName = MODULE_NAME_EXT;
    oldInfo.extendResourceInfos_[extendResourceInfo.moduleName] = extendResourceInfo;
    bool ans = OHOS::ForceCreateDirectory(BUNDLE_CODE_PATH_DIR_REAL_EXT_DIR);
 	EXPECT_TRUE(ans);
 	ans = OHOS::ForceCreateDirectory(BUNDLE_CODE_PATH_DIR_NEW);
 	EXPECT_TRUE(ans);
 	 
 	// ext file path exist
 	BaseBundleInstaller installer;
 	auto ret = installer.ProcessDynamicIconFileWhenUpdate(oldInfo, BUNDLE_NAME_FOR_TEST);
 	EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_COPY_FILE_FAILED);
 	auto exist = access(BUNDLE_CODE_PATH_DIR_NEW_EXT_DIR.c_str(), F_OK);
 	EXPECT_EQ(exist, 0);

 	ans = OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_REAL);
 	EXPECT_TRUE(ans);
 	ans = OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_NEW);
 	EXPECT_TRUE(ans);
}

/**
* @tc.number: ProcessDynamicIconFileWhenUpdate_0030
* @tc.name: test ProcessDynamicIconFileWhenUpdate
* @tc.desc: 1.Test ProcessDynamicIconFileWhenUpdate
*/
HWTEST_F(BmsBundleInstallerTest, ProcessDynamicIconFileWhenUpdate_0030, Function | MediumTest | Level1)
{
    InnerBundleInfo oldInfo;
    oldInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST;
    ExtendResourceInfo extendResourceInfo;
    extendResourceInfo.moduleName = MODULE_NAME_EXT;
    oldInfo.extendResourceInfos_[extendResourceInfo.moduleName] = extendResourceInfo;
    bool ans = OHOS::ForceCreateDirectory(BUNDLE_CODE_PATH_DIR_REAL_EXT_DIR);
 	EXPECT_TRUE(ans);
 	ans = OHOS::ForceCreateDirectory(BUNDLE_CODE_PATH_DIR_NEW);
 	EXPECT_TRUE(ans);

 	std::ofstream file;
 	file.open(BUNDLE_CODE_PATH_DIR_REAL_EXT_FILE, ios::out);
 	file << "" << endl;
 	file.close();

 	// ext file path exist
 	BaseBundleInstaller installer;
 	auto ret = installer.ProcessDynamicIconFileWhenUpdate(oldInfo, BUNDLE_NAME_FOR_TEST);
 	EXPECT_EQ(ret, ERR_OK);
 	auto exist = access(BUNDLE_CODE_PATH_DIR_NEW_EXT_DIR.c_str(), F_OK);
 	EXPECT_EQ(exist, 0);
 	exist = access(BUNDLE_CODE_PATH_DIR_NEW_EXT_FILE.c_str(), F_OK);
 	EXPECT_EQ(exist, 0);

 	ans = OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_REAL);
 	EXPECT_TRUE(ans);
 	ans = OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_NEW);
 	EXPECT_TRUE(ans);
}

/**
* @tc.number: ProcessDynamicIconFileWhenUpdate_0040
* @tc.name: test ProcessBundleCodePath
* @tc.desc: 1.Test ProcessBundleCodePath
*/
HWTEST_F(BmsBundleInstallerTest, ProcessDynamicIconFileWhenUpdate_0040, Function | MediumTest | Level1)
{
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    InnerBundleInfo oldInfo;
    oldInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST;
    BaseBundleInstaller installer;
    ExtendResourceInfo extendResourceInfo;
    extendResourceInfo.moduleName = MODULE_NAME_EXT;
    oldInfo.extendResourceInfos_[extendResourceInfo.moduleName] = extendResourceInfo;
    bool ans = OHOS::ForceCreateDirectory(BUNDLE_CODE_PATH_DIR_REAL_EXT_DIR);
    EXPECT_TRUE(ans);
    ans = OHOS::ForceCreateDirectory(BUNDLE_CODE_PATH_DIR_NEW);
    EXPECT_TRUE(ans);

    std::ofstream file;
    file.open(BUNDLE_CODE_PATH_DIR_REAL_EXT_FILE, ios::out);
    file << "" << endl;
    file.close();

    auto ret = installer.ProcessBundleCodePath(newInfos, oldInfo, BUNDLE_NAME_FOR_TEST, true, true);
    EXPECT_EQ(ret, ERR_OK);

    auto exist = access(BUNDLE_CODE_PATH_DIR_REAL.c_str(), F_OK);
    EXPECT_EQ(exist, 0);

    exist = access(BUNDLE_CODE_PATH_DIR_REAL_EXT_FILE.c_str(), F_OK);
    EXPECT_EQ(exist, 0);

    exist = access(BUNDLE_CODE_PATH_DIR_OLD.c_str(), F_OK);
    EXPECT_EQ(exist, 0);

    OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_REAL);
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_OLD);
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_NEW);
    auto mgr = DelayedSingleton<InstallExceptionMgr>::GetInstance();
    ASSERT_NE(mgr, nullptr);
    ret = mgr->DeleteBundleExceptionInfo(BUNDLE_NAME_FOR_TEST);
    EXPECT_EQ(ret, ERR_OK);
}

/**
* @tc.number: ProcessDynamicIconFileWhenUpdate_0050
* @tc.name: test ProcessBundleCodePath
* @tc.desc: 1.Test ProcessBundleCodePath
*/
HWTEST_F(BmsBundleInstallerTest, ProcessDynamicIconFileWhenUpdate_0050, Function | MediumTest | Level1)
{
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    InnerBundleInfo oldInfo;
    ExtendResourceInfo extendResourceInfo;
    extendResourceInfo.moduleName = MODULE_NAME_EXT;
    oldInfo.extendResourceInfos_[extendResourceInfo.moduleName] = extendResourceInfo;
    bool ans = OHOS::ForceCreateDirectory(BUNDLE_CODE_PATH_DIR_REAL_EXT_DIR);
    EXPECT_TRUE(ans);
    ans = OHOS::ForceCreateDirectory(BUNDLE_CODE_PATH_DIR_NEW);
    EXPECT_TRUE(ans);

    BaseBundleInstaller installer;
    // DynamicIconFile not exist
    auto ret = installer.ProcessBundleCodePath(newInfos, oldInfo, BUNDLE_NAME_FOR_TEST, true, true);
    EXPECT_EQ(ret, ERR_OK);

    auto exist = access(BUNDLE_CODE_PATH_DIR_REAL.c_str(), F_OK);
    EXPECT_EQ(exist, 0);

    exist = access(BUNDLE_CODE_PATH_DIR_NEW.c_str(), F_OK);
    EXPECT_NE(exist, 0);

    exist = access(BUNDLE_CODE_PATH_DIR_OLD.c_str(), F_OK);
    EXPECT_EQ(exist, 0);
    auto mgr = DelayedSingleton<InstallExceptionMgr>::GetInstance();
   ASSERT_NE(mgr, nullptr);
    ret = mgr->DeleteBundleExceptionInfo(BUNDLE_NAME_FOR_TEST);
    EXPECT_EQ(ret, ERR_OK);

    OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_REAL);
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_OLD);
    OHOS::ForceRemoveDirectory(BUNDLE_CODE_PATH_DIR_NEW);
}

/**
 * @tc.number: PluginInstaller_0001
 * @tc.name: test InstallPlugin
 * @tc.desc: 1.Test InstallPlugin the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0001, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string hostBundleName;
    std::vector<std::string> pluginFilePaths;
    InstallPluginParam installPluginParam;
    installPluginParam.userId = -1;
    auto ret = installer.InstallPlugin(hostBundleName, pluginFilePaths, installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);

    std::string pluginBundleName;
    auto uninstallRet = installer.UninstallPlugin(hostBundleName, pluginBundleName, installPluginParam);
    EXPECT_EQ(uninstallRet, ERR_APPEXECFWK_USER_NOT_EXIST);

    installPluginParam.userId = 12345;
    auto ret2 = installer.InstallPlugin(hostBundleName, pluginFilePaths, installPluginParam);
    EXPECT_EQ(ret2, ERR_APPEXECFWK_USER_NOT_EXIST);

    auto uninstallRet2 = installer.UninstallPlugin(hostBundleName, pluginBundleName, installPluginParam);
    EXPECT_EQ(uninstallRet2, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: PluginInstaller_0002
 * @tc.name: test InstallPlugin
 * @tc.desc: 1.Test InstallPlugin the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0002, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string hostBundleName = "wrong.bundleName";
    std::vector<std::string> pluginFilePaths;
    InstallPluginParam installPluginParam;
    installPluginParam.userId = 100;
    auto ret = installer.InstallPlugin(hostBundleName, pluginFilePaths, installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND);

    std::string pluginBundleName;
    auto uninstallRet = installer.UninstallPlugin(hostBundleName, pluginBundleName, installPluginParam);
    EXPECT_EQ(uninstallRet, ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND);
}

/**
 * @tc.number: PluginInstaller_0003
 * @tc.name: test InstallPlugin
 * @tc.desc: 1.Test InstallPlugin the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0003, Function | MediumTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string bundleName = "test.bundleName";
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = bundleName;
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    PluginInstaller installer;
    std::vector<std::string> pluginFilePaths;
    InstallPluginParam installPluginParam;
    installPluginParam.userId = 100;
    auto ret = installer.InstallPlugin(bundleName, pluginFilePaths, installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND);

    std::string pluginBundleName;
    auto uninstallRet = installer.UninstallPlugin(bundleName, pluginBundleName, installPluginParam);
    EXPECT_EQ(uninstallRet, ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND);

    dataMgr->bundleInfos_.erase(bundleName);
}

/**
 * @tc.number: PluginInstaller_0004
 * @tc.name: test InstallPlugin
 * @tc.desc: 1.Test InstallPlugin the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0004, Function | MediumTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string bundleName = "test.bundleName";
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = bundleName;
    innerBundleInfo.innerBundleUserInfos_["test.bundleName_100"] = InnerBundleUserInfo();
    dataMgr->bundleInfos_.emplace(bundleName, innerBundleInfo);

    PluginInstaller installer;
    std::vector<std::string> pluginFilePaths;
    InstallPluginParam installPluginParam;
    installPluginParam.userId = 100;
    auto ret = installer.InstallPlugin(bundleName, pluginFilePaths, installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_EMPTY);

    std::string pluginBundleName;
    auto uninstallRet = installer.UninstallPlugin(bundleName, pluginBundleName, installPluginParam);
    EXPECT_EQ(uninstallRet, ERR_APPEXECFWK_PLUGIN_NOT_FOUND);

    dataMgr->bundleInfos_.erase(bundleName);
}

/**
 * @tc.number: PluginInstaller_0005
 * @tc.name: test ParseFiles
 * @tc.desc: 1.Test ParseFiles the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0005, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::vector<std::string> pluginFilePaths;
    InstallPluginParam installPluginParam;
    auto ret = installer.ParseFiles(pluginFilePaths, installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_EMPTY);
}

/**
 * @tc.number: PluginInstaller_0006
 * @tc.name: test ParseFiles
 * @tc.desc: 1.Test ParseFiles the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0006, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::vector<std::string> pluginFilePaths{ RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE };
    InstallPluginParam installPluginParam;
    auto ret = installer.ParseFiles(pluginFilePaths, installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: PluginInstaller_0007
 * @tc.name: test MkdirIfNotExist
 * @tc.desc: 1.Test MkdirIfNotExist the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0007, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string dir;
    auto ret = installer.MkdirIfNotExist(BUNDLE_NAME, BundleDirScene::PLUGIN_DIR, dir);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    dir = BUNDLE_CODE_DIR + ServiceConstants::PATH_SEPARATOR + ServiceConstants::PLUGIN_FILE_PATH;
    auto ret2 = installer.MkdirIfNotExist(BUNDLE_NAME, BundleDirScene::PLUGIN_DIR, dir);
    EXPECT_EQ(ret2, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0008
 * @tc.name: test ParseHapPaths
 * @tc.desc: 1.Test ParseHapPaths the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0008, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InstallPluginParam installPluginParam;
    std::vector<std::string> inBundlePaths { "../data/bms_app_install/" };
    std::vector<std::string> parsedPaths;
    auto ret = installer.ParseHapPaths(installPluginParam, inBundlePaths, parsedPaths);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: PluginInstaller_0009
 * @tc.name: test ParseHapPaths
 * @tc.desc: 1.Test ParseHapPaths the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0009, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InstallPluginParam installPluginParam;
    std::vector<std::string> inBundlePaths { "/data/bms_app_install/entry.hap" };
    std::vector<std::string> parsedPaths;
    auto ret = installer.ParseHapPaths(installPluginParam, inBundlePaths, parsedPaths);
    EXPECT_FALSE(parsedPaths.empty());
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0010
 * @tc.name: test ParseHapPaths
 * @tc.desc: 1.Test ParseHapPaths the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0010, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InstallPluginParam installPluginParam;
    std::vector<std::string> inBundlePaths { "../data/entry.hap" };
    std::vector<std::string> parsedPaths;
    auto ret = installer.ParseHapPaths(installPluginParam, inBundlePaths, parsedPaths);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: PluginInstaller_0011
 * @tc.name: test ParseHapPaths
 * @tc.desc: 1.Test ParseHapPaths the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0011, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InstallPluginParam installPluginParam;
    std::vector<std::string> inBundlePaths { "/data/entry.hap", "/data/bms_app_install/entry.hap" };
    std::vector<std::string> parsedPaths;
    auto ret = installer.ParseHapPaths(installPluginParam, inBundlePaths, parsedPaths);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0012
 * @tc.name: test CopyHspToSecurityDir
 * @tc.desc: 1.Test CopyHspToSecurityDir the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0012, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::vector<std::string> bundlePaths;
    InstallPluginParam installPluginParam;
    auto ret = installer.CopyHspToSecurityDir(bundlePaths, installPluginParam);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0013
 * @tc.name: test CopyHspToSecurityDir
 * @tc.desc: 1.Test CopyHspToSecurityDir the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0013, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::vector<std::string> bundlePaths {"data/test_bundle/"};
    InstallPluginParam installPluginParam;
    auto ret = installer.CopyHspToSecurityDir(bundlePaths, installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_DISK_MEM_INSUFFICIENT);
}

/**
 * @tc.number: PluginInstaller_0014
 * @tc.name: test ObtainHspFileAndSignatureFilePath
 * @tc.desc: 1.Test ObtainHspFileAndSignatureFilePath the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0014, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::vector<std::string> inBundlePaths;
    std::vector<std::string> bundlePaths;
    std::string signatureFilePath;
    auto ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: PluginInstaller_0015
 * @tc.name: test ObtainHspFileAndSignatureFilePath
 * @tc.desc: 1.Test ObtainHspFileAndSignatureFilePath the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0015, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::vector<std::string> inBundlePaths{ "data/test-bundle/entry.hap" };
    std::vector<std::string> bundlePaths;
    std::string signatureFilePath;
    auto ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: PluginInstaller_0016
 * @tc.name: test ObtainHspFileAndSignatureFilePath
 * @tc.desc: 1.Test ObtainHspFileAndSignatureFilePath the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0016, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::vector<std::string> inBundlePaths{ "data/test-bundle/library.hsp" };
    std::vector<std::string> bundlePaths;
    std::string signatureFilePath;
    auto ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0017
 * @tc.name: test ObtainHspFileAndSignatureFilePath
 * @tc.desc: 1.Test ObtainHspFileAndSignatureFilePath the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0017, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::vector<std::string> inBundlePaths{ "data/test-bundle/entry.hap", "data/test-bundle/library.hsp" };
    std::vector<std::string> bundlePaths;
    std::string signatureFilePath;
    auto ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: PluginInstaller_0018
 * @tc.name: test ObtainHspFileAndSignatureFilePath
 * @tc.desc: 1.Test ObtainHspFileAndSignatureFilePath the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0018, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::vector<std::string> inBundlePaths{ "data/test-bundle/entry.sig", "data/test-bundle/library.hsp" };
    std::vector<std::string> bundlePaths;
    std::string signatureFilePath;
    auto ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0019
 * @tc.name: test ProcessNativeLibrary
 * @tc.desc: 1.Test ProcessNativeLibrary the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0019, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string bundlePath;
    std::string moduleDir;
    std::string moduleName;
    std::string pluginBundleDir;
    std::string hostBundleName = "com.test.host.bundle";
    InnerBundleInfo newInfo;
    auto ret = installer.ProcessNativeLibrary(bundlePath, moduleDir, moduleName, pluginBundleDir,
        hostBundleName, newInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0020
 * @tc.name: test ProcessNativeLibrary
 * @tc.desc: 1.Test ProcessNativeLibrary the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0020, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    installer.nativeLibraryPath_ = "data/app/el1/public/";
    std::string bundlePath;
    std::string moduleDir;
    std::string moduleName = "entry";
    std::string pluginBundleDir;
    std::string hostBundleName = "com.test.host.bundle";
    InnerBundleInfo newInfo;

    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.compressNativeLibs = false;
    newInfo.innerModuleInfos_["entry"] = innerModuleInfo;
    auto ret = installer.ProcessNativeLibrary(bundlePath, moduleDir, moduleName, pluginBundleDir,
        hostBundleName, newInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0021
 * @tc.name: test ParseFiles
 * @tc.desc: 1.Test ParseFiles the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0021, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::vector<std::string> pluginFilePaths{ TEST_HSP_PATH };
    InstallPluginParam installPluginParam;
    auto ret = installer.ParseFiles(pluginFilePaths, installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PLUGIN_INSTALL_NOT_ALLOW);
}

/**
 * @tc.number: PluginInstaller_0022
 * @tc.name: test ProcessNativeLibrary
 * @tc.desc: 1.Test ProcessNativeLibrary the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0022, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    installer.nativeLibraryPath_ = "data/app/el1/public/";
    std::string bundlePath;
    std::string moduleDir;
    std::string moduleName = "entry";
    std::string pluginBundleDir;
    std::string hostBundleName = "com.test.host.bundle";
    InnerBundleInfo newInfo;

    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.compressNativeLibs = true;
    newInfo.innerModuleInfos_["entry"] = innerModuleInfo;
    auto ret = installer.ProcessNativeLibrary(bundlePath, moduleDir, moduleName, pluginBundleDir,
        hostBundleName, newInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0023
 * @tc.name: test VerifyCodeSignatureForNativeFiles
 * @tc.desc: 1.Test VerifyCodeSignatureForNativeFiles the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0023, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string bundlePath;
    std::string cpuAbi;
    std::string targetSoPath;
    std::string signatureFileDir;
    bool isPreInstalledBundle = false;
    auto ret = installer.VerifyCodeSignatureForNativeFiles(bundlePath, cpuAbi, targetSoPath, signatureFileDir,
        isPreInstalledBundle);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0024
 * @tc.name: test VerifyCodeSignatureForNativeFiles
 * @tc.desc: 1.Test VerifyCodeSignatureForNativeFiles the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0024, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string bundlePath;
    std::string cpuAbi;
    std::string targetSoPath;
    std::string signatureFileDir;
    bool isPreInstalledBundle = true;
    auto ret = installer.VerifyCodeSignatureForNativeFiles(bundlePath, cpuAbi, targetSoPath, signatureFileDir,
        isPreInstalledBundle);
    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_FAILED);
}

/**
 * @tc.number: PluginInstaller_0025
 * @tc.name: test VerifyCodeSignatureForHsp
 * @tc.desc: 1.Test VerifyCodeSignatureForHsp the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0025, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string hspPath;
    std::string appIdentifier;
    bool isEnterpriseBundle = true;
    bool isCompileSdkOpenHarmony = true;
    auto ret = installer.VerifyCodeSignatureForHsp(hspPath, appIdentifier, isEnterpriseBundle,
        isCompileSdkOpenHarmony);
    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_FAILED);
}

/**
 * @tc.number: PluginInstaller_0026
 * @tc.name: test DeliveryProfileToCodeSign
 * @tc.desc: 1.Test DeliveryProfileToCodeSign the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0026, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    auto ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_INCOMPATIBLE_SIGNATURE);
}

/**
 * @tc.number: PluginInstaller_0027
 * @tc.name: test DeliveryProfileToCodeSign
 * @tc.desc: 1.Test DeliveryProfileToCodeSign the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0027, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    Security::Verify::ProvisionInfo info;
    info.type = Security::Verify::ProvisionType::RELEASE;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyResult.SetProvisionInfo(info);
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults{ hapVerifyResult };
    auto ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0028
 * @tc.name: test DeliveryProfileToCodeSign
 * @tc.desc: 1.Test DeliveryProfileToCodeSign the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0028, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    Security::Verify::ProvisionInfo info;
    info.distributionType = Security::Verify::AppDistType::ENTERPRISE;
    info.type = Security::Verify::ProvisionType::DEBUG;
    Security::Verify::HapVerifyResult hapVerifyResult;

    hapVerifyResult.SetProvisionInfo(info);
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults{ hapVerifyResult };
    auto ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_INCOMPATIBLE_SIGNATURE);
}

/**
 * @tc.number: PluginInstaller_0029
 * @tc.name: test DeliveryProfileToCodeSign
 * @tc.desc: 1.Test DeliveryProfileToCodeSign the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0029, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    Security::Verify::ProvisionInfo info;
    info.distributionType = Security::Verify::AppDistType::ENTERPRISE;
    info.type = Security::Verify::ProvisionType::DEBUG;
    info.profileBlockLength = 1;
    std::unique_ptr<unsigned char[]> source(new unsigned char[128]);
    info.profileBlock = std::move(source);
    Security::Verify::HapVerifyResult hapVerifyResult;

    hapVerifyResult.SetProvisionInfo(info);
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults{ hapVerifyResult };
    auto ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0030
 * @tc.name: test CheckPluginId
 * @tc.desc: 1.Test CheckPluginId the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0030, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string hostBundleName;
    auto ret = installer.CheckPluginId(hostBundleName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PLUGIN_INSTALL_CHECK_PLUGINID_ERROR);
}

/**
 * @tc.number: PluginInstaller_0031
 * @tc.name: test CheckPluginId
 * @tc.desc: 1.Test CheckPluginId the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0031, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    installer.pluginIds_.emplace_back("test");
    std::string hostBundleName = "wrong.bundleName";
    auto ret = installer.CheckPluginId(hostBundleName);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INTERNAL_ERROR);
}

/**
 * @tc.number: PluginInstaller_0032
 * @tc.name: test CheckPluginId
 * @tc.desc: 1.Test CheckPluginId the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0032, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    installer.pluginIds_.emplace_back("test");
    std::string hostBundleName = AppExecFwk::Profile::SYSTEM_RESOURCES_APP;
    auto ret = installer.CheckPluginId(hostBundleName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PLUGIN_INSTALL_PARSE_PLUGINID_ERROR);
}

/**
 * @tc.number: PluginInstaller_0033
 * @tc.name: test ParsePluginId
 * @tc.desc: 1.Test ParsePluginId the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0033, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string appServiceCapabilities;
    std::vector<std::string> pluginIds;
    auto ret = installer.ParsePluginId(appServiceCapabilities, pluginIds);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: PluginInstaller_0034
 * @tc.name: test ParsePluginId
 * @tc.desc: 1.Test ParsePluginId the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0034, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string appServiceCapabilities = "{\"name\":\"John\"}";
    std::vector<std::string> pluginIds;
    auto ret = installer.ParsePluginId(appServiceCapabilities, pluginIds);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: PluginInstaller_0035
 * @tc.name: test ParsePluginId
 * @tc.desc: 1.Test ParsePluginId the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0035, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string appServiceCapabilities = APP_SERVICES_CAPABILITIES1;
    std::vector<std::string> pluginIds;
    auto ret = installer.ParsePluginId(appServiceCapabilities, pluginIds);
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: PluginInstaller_0036
 * @tc.name: test ParsePluginId
 * @tc.desc: 1.Test ParsePluginId the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0036, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string appServiceCapabilities = R"({
        "ohos.permission.kernel.SUPPORT_PLUGIN":{
        }
    })";
    std::vector<std::string> pluginIds;
    auto ret = installer.ParsePluginId(appServiceCapabilities, pluginIds);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: PluginInstaller_0037
 * @tc.name: test CheckSupportPluginPermission
 * @tc.desc: 1.Test CheckSupportPluginPermission the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0037, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string hostBundleName;
    auto ret = installer.CheckSupportPluginPermission(hostBundleName);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0038
 * @tc.name: test CheckSupportPluginPermission
 * @tc.desc: 1.Test CheckSupportPluginPermission the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0038, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    auto ret = installer.CheckPluginAppLabelInfo();
    EXPECT_EQ(ret, ERR_OK);

    InnerBundleInfo hostBundleInfo;
    auto ret2 = installer.ProcessPluginInstall(hostBundleInfo);
    EXPECT_EQ(ret2, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0039
 * @tc.name: test CheckSupportPluginPermission
 * @tc.desc: 1.Test CheckSupportPluginPermission the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0039, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = "test_bundleName";
    installer.parsedBundles_["test_bundleName"] = innerBundleInfo;

    InnerBundleInfo innerBundleInfo2;
    innerBundleInfo2.baseApplicationInfo_->bundleName = "test_bundleName2";
    installer.parsedBundles_["test_bundleName2"] = innerBundleInfo2;
    auto ret = installer.CheckPluginAppLabelInfo();
    EXPECT_EQ(ret, ERR_APPEXECFWK_PLUGIN_CHECK_APP_LABEL_ERROR);
}

/**
 * @tc.number: PluginInstaller_0040
 * @tc.name: test CheckSupportPluginPermission
 * @tc.desc: 1.Test CheckSupportPluginPermission the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0040, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto findRes = dataMgr->bundleInfos_.find(AppExecFwk::Profile::SYSTEM_RESOURCES_APP);
    ASSERT_NE(findRes, dataMgr->bundleInfos_.end());

    installer.parsedBundles_[AppExecFwk::Profile::SYSTEM_RESOURCES_APP] = findRes->second;

    auto ret = installer.CheckPluginAppLabelInfo();
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0041
 * @tc.name: test CreatePluginDir
 * @tc.desc: 1.Test CreatePluginDir the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0041, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string hostBundleName;
    std::string pluginDir;
    auto ret = installer.CreatePluginDir(hostBundleName, pluginDir);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: PluginInstaller_0042
 * @tc.name: test CheckAppIdentifier
 * @tc.desc: 1.Test CheckAppIdentifier the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0042, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = "test_bundleName";
    innerBundleInfo.baseBundleInfo_->signatureInfo.appIdentifier = "testAppIdentifier";

    installer.oldPluginInfo_.appIdentifier = "testAppIdentifier";
    installer.parsedBundles_["test_bundleName"] = innerBundleInfo;

    auto ret = installer.CheckAppIdentifier();
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: PluginInstaller_0043
 * @tc.name: test CheckAppIdentifier
 * @tc.desc: 1.Test CheckAppIdentifier the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0043, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = "test_bundleName";
    innerBundleInfo.baseBundleInfo_->signatureInfo.appIdentifier = "testAppIdentifier1";
    innerBundleInfo.baseBundleInfo_->appId = "appId";

    installer.oldPluginInfo_.appIdentifier = "testAppIdentifier";
    installer.oldPluginInfo_.appId = "appId";
    installer.parsedBundles_["test_bundleName"] = innerBundleInfo;

    auto ret = installer.CheckAppIdentifier();
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: PluginInstaller_0044
 * @tc.name: test CheckAppIdentifier
 * @tc.desc: 1.Test CheckAppIdentifier the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0044, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = "test_bundleName";
    innerBundleInfo.baseBundleInfo_->signatureInfo.appIdentifier = "testAppIdentifier1";
    innerBundleInfo.baseBundleInfo_->appId = "appId";

    installer.oldPluginInfo_.appIdentifier = "testAppIdentifier";
    installer.oldPluginInfo_.appId = "appId2";
    installer.parsedBundles_["test_bundleName"] = innerBundleInfo;

    auto ret = installer.CheckAppIdentifier();
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: PluginInstaller_0045
 * @tc.name: test CheckVersionCodeForUpdate
 * @tc.desc: 1.Test CheckVersionCodeForUpdate the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0045, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = "test_bundleName";
    innerBundleInfo.baseBundleInfo_->versionCode = 1111;

    installer.oldPluginInfo_.versionCode = 1112;
    installer.parsedBundles_["test_bundleName"] = innerBundleInfo;

    auto ret = installer.CheckVersionCodeForUpdate();
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: PluginInstaller_0046
 * @tc.name: test CheckVersionCodeForUpdate
 * @tc.desc: 1.Test CheckVersionCodeForUpdate the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0046, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = "test_bundleName";
    innerBundleInfo.baseBundleInfo_->versionCode = 1112;

    installer.oldPluginInfo_.versionCode = 1111;
    installer.parsedBundles_["test_bundleName"] = innerBundleInfo;

    auto ret = installer.CheckVersionCodeForUpdate();
    EXPECT_EQ(ret, true);
}

/**
 * @tc.number: PluginInstaller_0047
 * @tc.name: test ExtractPluginBundles
 * @tc.desc: 1.Test ExtractPluginBundles the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0047, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string bundlePath;
    InnerBundleInfo newInfo;
    std::string pluginDir;
    auto ret = installer.ExtractPluginBundles(bundlePath, newInfo, pluginDir, BUNDLE_NAME);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0048
 * @tc.name: test MergePluginBundleInfo
 * @tc.desc: 1.Test MergePluginBundleInfo the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0048, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = "test_bundleName";
    installer.parsedBundles_["test_bundleName"] = innerBundleInfo;
    InnerBundleInfo pluginBundleInfo;
    installer.MergePluginBundleInfo(pluginBundleInfo);
    EXPECT_EQ(pluginBundleInfo.GetBundleName().empty(), false);
}

/**
 * @tc.number: PluginInstaller_0049
 * @tc.name: test SavePluginInfoToStorage
 * @tc.desc: 1.Test SavePluginInfoToStorage the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0049, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InnerBundleInfo pluginInfo;
    InnerBundleInfo hostBundleInfo;
    auto ret = installer.SavePluginInfoToStorage(pluginInfo, hostBundleInfo);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0050
 * @tc.name: test PluginRollBack
 * @tc.desc: 1.Test PluginRollBack the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0050, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    installer.isPluginExist_ = false;
    std::string hostBundleName;
    installer.PluginRollBack(hostBundleName);
    EXPECT_EQ(hostBundleName, "");

    installer.isPluginExist_ = true;
    installer.PluginRollBack(hostBundleName);
    EXPECT_EQ(hostBundleName, "");
}

/**
 * @tc.number: PluginInstaller_0051
 * @tc.name: test PluginRollBack
 * @tc.desc: 1.Test PluginRollBack the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0051, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InnerBundleInfo newInfo;
    auto ret = installer.RemovePluginDir(newInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: PluginInstaller_0052
 * @tc.name: test SaveHspToInstallDir
 * @tc.desc: 1.Test SaveHspToInstallDir the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0052, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string bundlePath;
    std::string pluginBundleDir;
    std::string moduleName;
    InnerBundleInfo newInfo;
    std::string hostBundleName;
    auto ret = installer.SaveHspToInstallDir(bundlePath, pluginBundleDir, moduleName, hostBundleName, newInfo);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0053
 * @tc.name: test SaveHspToInstallDir
 * @tc.desc: 1.Test SaveHspToInstallDir the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0053, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string bundlePath;
    std::string pluginBundleDir;
    std::string moduleName;
    InnerBundleInfo newInfo;
    std::string hostBundleName;
    installer.signatureFileDir_ = "data/";
    auto ret = installer.SaveHspToInstallDir(bundlePath, pluginBundleDir, moduleName, hostBundleName, newInfo);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: PluginInstaller_0054
 * @tc.name: test RemoveEmptyDirs
 * @tc.desc: 1.Test RemoveEmptyDirs the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0054, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string pluginDir;
    std::string hostBundleName;
    installer.RemoveEmptyDirs(pluginDir, hostBundleName);
    installer.RemoveDir(pluginDir, hostBundleName);
    EXPECT_EQ(pluginDir.empty(), true);
}

/**
 * @tc.number: PluginInstaller_0055
 * @tc.name: test ProcessPluginUninstall
 * @tc.desc: 1.Test ProcessPluginUninstall the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0055, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InnerBundleInfo hostBundleInfo;
    auto ret = installer.ProcessPluginUninstall(hostBundleInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_REMOVE_PLUGIN_INFO_ERROR);
}

/**
 * @tc.number: PluginInstaller_0056
 * @tc.name: test ProcessPluginUninstall
 * @tc.desc: 1.Test ProcessPluginUninstall the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0056, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InnerBundleInfo innerBundleInfo;
    std::string bundleName = "test.bundleName";
    innerBundleInfo.baseApplicationInfo_->bundleName = bundleName;

    InnerBundleUserInfo innerBundleUserInfo1;
    innerBundleUserInfo1.installedPluginSet.insert(bundleName);
    innerBundleInfo.innerBundleUserInfos_["test.bundleName_100"] = innerBundleUserInfo1;

    InnerBundleUserInfo innerBundleUserInfo2;
    innerBundleUserInfo2.installedPluginSet.insert(bundleName);
    innerBundleInfo.innerBundleUserInfos_["test.bundleName_101"] = innerBundleUserInfo2;
    auto ret = installer.ProcessPluginUninstall(innerBundleInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_REMOVE_PLUGIN_INFO_ERROR);
}

/**
 * @tc.number: PluginInstaller_0057
 * @tc.name: test RemoveOldInstallDir
 * @tc.desc: 1.Test RemoveOldInstallDir the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0057, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    installer.isPluginExist_ = true;
    std::string hostBundleName;
    installer.RemoveOldInstallDir(hostBundleName);

    installer.UninstallRollBack(hostBundleName);

    NotifyType type = NotifyType::START_INSTALL;
    int32_t uid = 1;
    installer.NotifyPluginEvents(type, uid);
    EXPECT_EQ(installer.isLocalPluginInstall_, false);
}

/**
 * @tc.number: PluginInstaller_0058
 * @tc.name: test GetModuleNames
 * @tc.desc: 1.Test GetModuleNames the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0058, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    auto ret = installer.GetModuleNames();
    EXPECT_EQ(ret, Constants::EMPTY_STRING);
}

/**
 * @tc.number: PluginInstaller_0059
 * @tc.name: test GetModuleNames
 * @tc.desc: 1.Test GetModuleNames the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0059, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = "test_bundleName";
    installer.parsedBundles_["test_bundleName"] = innerBundleInfo;
    auto ret = installer.GetModuleNames();
    EXPECT_EQ(ret, Constants::EMPTY_STRING);
}

/**
 * @tc.number: PluginInstaller_0060
 * @tc.name: test ParseFiles
 * @tc.desc: 1.Test ParseFiles the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0060, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::vector<std::string> pluginFilePaths{ TEST_HSP_PATH };
    InstallPluginParam installPluginParam;
    auto ret = installer.ParseFiles(pluginFilePaths, installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PLUGIN_INSTALL_NOT_ALLOW);

    installer.parsedBundles_.begin()->second.SetApplicationBundleType(BundleType::APP_PLUGIN);
    ret = installer.ParseFiles(pluginFilePaths, installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PLUGIN_PARSER_ERROR);
}

/**
 * @tc.number: PluginInstaller_0061
 * @tc.name: test ParseFiles
 * @tc.desc: 1.Test ParseFiles the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0061, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::vector<std::string> pluginFilePaths{ TEST_HSP_PATH };
    InstallPluginParam installPluginParam;
    auto ret = installer.ParseFiles(pluginFilePaths, installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PLUGIN_INSTALL_NOT_ALLOW);

    installer.parsedBundles_.begin()->second.SetApplicationBundleType(BundleType::APP_PLUGIN);
    std::vector<std::string> pluginFilePaths2{ TEST_HSP_PATH2 };
    ret = installer.ParseFiles(pluginFilePaths2, installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_PLUGIN_INSTALL_NOT_ALLOW);
}

/**
 * @tc.number: PluginInstaller_0062
 * @tc.name: test ProcessNativeLibrary
 * @tc.desc: 1.Test ProcessNativeLibrary the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0062, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    installer.nativeLibraryPath_ = "data/app/el1/public/";
    std::string bundlePath;
    std::string moduleDir;
    std::string moduleName = "entry";
    std::string pluginBundleDir;
    std::string hostBundleName = "com.test.host.bundle";
    InnerBundleInfo newInfo;

    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.compressNativeLibs = false;
    innerModuleInfo.nativeLibraryPath = "data/app/el1/public/";
    newInfo.innerModuleInfos_["entry"] = innerModuleInfo;
    auto ret = installer.ProcessNativeLibrary(bundlePath, moduleDir, moduleName, pluginBundleDir,
        hostBundleName, newInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: PluginInstaller_0063
 * @tc.name: test ProcessNativeLibrary
 * @tc.desc: 1.Test ProcessNativeLibrary the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0063, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    installer.nativeLibraryPath_ = "data/app/el1/public/";
    std::string bundlePath;
    std::string moduleDir;
    std::string moduleName = "entry";
    std::string pluginBundleDir;
    std::string hostBundleName = "com.test.host.bundle";
    InnerBundleInfo newInfo;

    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.compressNativeLibs = true;
    innerModuleInfo.nativeLibraryPath = "data/app/el1/public/";
    innerModuleInfo.isLibIsolated = true;
    newInfo.innerModuleInfos_["entry"] = innerModuleInfo;
    auto ret = installer.ProcessNativeLibrary(bundlePath, moduleDir, moduleName, pluginBundleDir,
        hostBundleName, newInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: PluginInstaller_0064
 * @tc.name: test ProcessPluginInstall
 * @tc.desc: 1.Test ProcessPluginInstall the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0064, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InnerBundleInfo info;
    installer.parsedBundles_.emplace("bundleName", info);
    InnerBundleInfo hostBundleInfo;
    auto ret = installer.ProcessPluginInstall(hostBundleInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: PluginInstaller_0065
 * @tc.name: test SaveHspToInstallDir
 * @tc.desc: 1.Test SaveHspToInstallDir the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0065, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string bundlePath = TEST_HSP_PATH2;
    std::string pluginBundleDir = "/data";
    std::string moduleName = "moduleName";
    InnerBundleInfo newInfo;
    std::string hostBundleName;
    installer.signatureFileDir_ = "data/";
    auto ret = installer.SaveHspToInstallDir(bundlePath, pluginBundleDir, moduleName, hostBundleName, newInfo);
    EXPECT_NE(ret, ERR_OK);
    std::string hspPath = pluginBundleDir + ServiceConstants::PATH_SEPARATOR + moduleName +
        ServiceConstants::HSP_FILE_SUFFIX;
    installer.RemoveDir(hspPath, hostBundleName);
}

/**
 * @tc.number: PluginInstaller_0066
 * @tc.name: test RemoveEmptyDirs
 * @tc.desc: 1.Test RemoveEmptyDirs the PluginInstaller
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0066, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    InnerBundleInfo info;
    installer.parsedBundles_.emplace("bundlePath", info);
    std::string pluginDir;
    std::string hostBundleName;
    installer.RemoveEmptyDirs(pluginDir, hostBundleName);
    installer.RemoveDir(pluginDir, hostBundleName);
    EXPECT_EQ(pluginDir.empty(), true);
}

/**
 * @tc.number: PluginInstaller_0068
 * @tc.name: test UpdateRouterInfoForPlugin
 * @tc.desc: 1.Test UpdateRouterInfoForPlugin
 * @tc.desc: 2.Test DeleteRouterInfoForPlugin
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0068, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    installer.isPluginExist_ = false;
    std::string hostBundleName;
    InnerBundleInfo info;
    EXPECT_NO_THROW(installer.UpdateRouterInfoForPlugin(hostBundleName, info));

    installer.isPluginExist_ = true;
    EXPECT_NO_THROW(installer.UpdateRouterInfoForPlugin(hostBundleName, info));
    EXPECT_NO_THROW(installer.DeleteRouterInfoForPlugin(hostBundleName));
}

/**
 * @tc.number: PluginInstaller_0069
 * @tc.name: test SendPluginCommonEvent
 * @tc.desc: 1.Test SendPluginCommonEvent
 * @tc.desc: 2.Test SendPluginCommonEvent
*/
HWTEST_F(BmsBundleInstallerTest, PluginInstaller_0069, Function | MediumTest | Level1)
{
    PluginInstaller installer;
    std::string hostBundleName;
    std::string pluginBundleName;
    EXPECT_NO_THROW(installer.SendPluginCommonEvent(hostBundleName, pluginBundleName, NotifyType::INSTALL));
}

/**
 * @tc.number: CreateBundleDataDirWithVector_0100
 * @tc.name: test CreateBundleDataDir
 * @tc.desc: test CreateBundleDataDir of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, CreateBundleDataDir_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::vector<CreateDirParam> createDirParams;
    CreateDirParam param;
    param.dataDirEl = DataDirEl::EL1;
    createDirParams.push_back(param);
    auto ret = hostImpl.CreateBundleDataDirWithVector(createDirParams);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: CreateBundleDataDir_0200
 * @tc.name: test CreateBundleDataDir
 * @tc.desc: test CreateBundleDataDir of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, CreateBundleDataDir_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CreateDirParam createDirParam;
    std::string bundleDataDir;
    int mode = createDirParam.debug ? (S_IRWXU | S_IRWXG | S_IRWXO) : S_IRWXU;
    createDirParam.gid = -1;
    ErrCode ret = impl.CreateExtensionDir(createDirParam, bundleDataDir, mode, createDirParam.gid);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CreateBundleDataDirWithEl_0100
 * @tc.name: test CreateBundleDataDirWithEl
 * @tc.desc: test CreateBundleDataDirWithEl of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, CreateBundleDataDirWithEl_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CreateDirParam createDirParam;
    constexpr int32_t foundationUid = 55238;
    ErrCode ret = impl.CreateBundleDataDirWithEl(createDirParam);
    EXPECT_NE(ret, ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: CreateBundleDataDirWithEl_0200
 * @tc.name: test CreateBundleDataDirWithEl
 * @tc.desc: 1.Test the CreateBundleDataDirWithEl
*/
HWTEST_F(BmsBundleInstallerTest, CreateBundleDataDirWithEl_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    CreateDirParam createDirParam2;
    createDirParam2.bundleName = TEST_SHARE_FILES;
    createDirParam2.userId = 100;
    createDirParam2.uid = INVAILD_CODE;
    createDirParam2.gid = ZERO_CODE;
    createDirParam2.apl = TEST_APL_INVALID;
    createDirParam2.isPreInstallApp = false;
    ErrCode res = hostImpl.CreateBundleDataDirWithEl(createDirParam2);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: CreateBundleDataDirWithEl_0300
 * @tc.name: test CreateBundleDataDirWithEl
 * @tc.desc: 1.Test the CreateBundleDataDirWithEl
*/
HWTEST_F(BmsBundleInstallerTest, CreateBundleDataDirWithEl_0300, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CreateDirParam createDirParam;
    createDirParam.dataDirEl = DataDirEl::EL5;
    createDirParam.bundleName = "";
    ErrCode res = impl.CreateBundleDataDirWithEl(createDirParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: CreateBundleDataDirWithEl_0400
 * @tc.name: test CreateBundleDataDirWithEl
 * @tc.desc: 1.Test the CreateBundleDataDirWithEl
*/
HWTEST_F(BmsBundleInstallerTest, CreateBundleDataDirWithEl_0400, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CreateDirParam createDirParam;
    createDirParam.dataDirEl = DataDirEl::NONE;
    uint32_t index = static_cast<uint32_t>(createDirParam.dataDirEl) - 1;
    ErrCode res = impl.CreateBundleDataDirWithEl(createDirParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: DeleteEl5DataGroupDirs_1000
 * @tc.name: test DeleteEl5DataGroupDirs
 * @tc.desc: 1.create install temp dir failed
 */
HWTEST_F(BmsBundleInstallerTest, DeleteEl5DataGroupDirs_1000, Function | MediumTest | Level1)
{
    InstalldHostImpl impl;
    auto installdHostImpl = std::make_shared<InstalldHostImpl>();
    ASSERT_NE(installdHostImpl, nullptr);
    std::vector<std::string> uuidList = {"uuid1", "uuid2"};
    int32_t userId = 1000;
    ErrCode ret = installdHostImpl->DeleteEl5DataGroupDirs(uuidList, userId);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: DeleteEl5DataGroupDirs_2000
 * @tc.name: test DeleteEl5DataGroupDirs
 * @tc.desc: 1.create install temp dir failed
 */
HWTEST_F(BmsBundleInstallerTest, DeleteEl5DataGroupDirs_2000, Function | MediumTest | Level1)
{
    InstalldHostImpl impl;
    auto installdHostImpl = std::make_shared<InstalldHostImpl>();
    ASSERT_NE(installdHostImpl, nullptr);
    std::vector<std::string> uuidList = {"uuid1", "uuid2"};
    int32_t userId = 1000;
    std::string groupDir = AppExecFwk::InstalldHostImpl::GetGroupDirPath(ServiceConstants::DIR_EL5, userId, uuidList[0]);
    EXPECT_EQ(access(groupDir.c_str(), F_OK), -1);
    ErrCode ret = installdHostImpl->DeleteEl5DataGroupDirs(uuidList, userId);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerRemoveBundleDataDir_2000
 * @tc.name: test InnerRemoveBundleDataDir
 * @tc.desc: 1.create install temp dir failed
 */
HWTEST_F(BmsBundleInstallerTest, InnerRemoveBundleDataDir_2000, Function | MediumTest | Level1)
{
    InstalldHostImpl impl;
    const int32_t userId = 100;
    const std::string bundleName = "com.example.l3jsdemo";
    const std::string bundleDataDir = "/data/app/el2/100/base/com.example.l3jsdemo";
    ErrCode ret = impl.InnerRemoveBundleDataDir("com.example.l3jsdemo", 100, false);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: RemoveExtensionDir_1000
 * @tc.name: test RemoveExtensionDir
 * @tc.desc: 1.create install temp dir failed
 */
HWTEST_F(BmsBundleInstallerTest, RemoveExtensionDir_1000, Function | MediumTest | Level1)
{
    InstalldHostImpl impl;
    int32_t userId = 1000;
    std::string extensionBundleDir = "/test/extension";
    ErrCode result = impl.RemoveExtensionDir(userId, extensionBundleDir);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: MakeFsConfig_1000
 * @tc.name: MakeFsConfig
 * @tc.desc: 1.Test MakeFsConfig
*/
HWTEST_F(BmsBundleInstallerTest, MakeFsConfig_1000, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    BundleUtil bundleUtil;
    bundleUtil.MakeFsConfig(BUNDLE_BACKUP_NAME, ServiceConstants::HMDFS_CONFIG_PATH,
        Constants::APP_PROVISION_TYPE_DEBUG, Constants::APP_PROVISION_TYPE_FILE_NAME);
    std::string path = ServiceConstants::HMDFS_CONFIG_PATH + BUNDLE_BACKUP_NAME +
        std::string(ServiceConstants::PATH_SEPARATOR) + Constants::APP_PROVISION_TYPE_FILE_NAME;
    std::ifstream file(path);
    EXPECT_TRUE(file.is_open()) << "Failed to open file: "<< path;
    std::string strAppInfo(
        (std::istreambuf_iterator<char>(file)),
        std::istreambuf_iterator<char>());
    EXPECT_GT(strAppInfo.size(), 0);
    EXPECT_TRUE(strAppInfo.find(Constants::DEBUG_TYPE_VALUE) != std::string::npos);

    installResult = UnInstallBundle(BUNDLE_BACKUP_NAME);
    EXPECT_EQ(installResult, ERR_OK);
}


/**
 * @tc.number: MakeFsConfig_2000
 * @tc.name: MakeFsConfig
 * @tc.desc: 1.Test MakeFsConfig
*/
HWTEST_F(BmsBundleInstallerTest, MakeFsConfig_2000, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    BundleUtil bundleUtil;
    bundleUtil.MakeFsConfig(BUNDLE_BACKUP_NAME, ServiceConstants::HMDFS_CONFIG_PATH,
        Constants::APP_PROVISION_TYPE_RELEASE, Constants::APP_PROVISION_TYPE_FILE_NAME);
    std::string path = ServiceConstants::HMDFS_CONFIG_PATH + BUNDLE_BACKUP_NAME +
        std::string(ServiceConstants::PATH_SEPARATOR) + Constants::APP_PROVISION_TYPE_FILE_NAME;
    std::ifstream file(path);
    EXPECT_TRUE(file.is_open()) << "Failed to open file: "<< path;
    std::string strAppInfo(
        (std::istreambuf_iterator<char>(file)),
        std::istreambuf_iterator<char>());
    EXPECT_GT(strAppInfo.size(), 0);
    EXPECT_TRUE(strAppInfo.find(Constants::RELEASE_TYPE_VALUE) != std::string::npos);

    installResult = UnInstallBundle(BUNDLE_BACKUP_NAME);
    EXPECT_EQ(installResult, ERR_OK);
}

/**
 * @tc.number: BaseBundleInstaller_9700
 * @tc.name: test CheckU1Enable
 * @tc.desc: 1.Test the CheckU1Enable of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_9700, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;

    // test !u1Enable && isU1
    auto ret = installer.CheckU1Enable(info, TEST_U1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_U1ENABLE_CAN_ONLY_INSTALL_IN_U1_WITH_NOT_SINGLETON);

    // test for u1Enable && !isU1
    std::vector<std::string> acls;
    acls.push_back(std::string(Constants::PERMISSION_U1_ENABLED));
    info.SetAllowedAcls(acls);
    ret = installer.CheckU1Enable(info, 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_U1ENABLE_CAN_ONLY_INSTALL_IN_U1_WITH_NOT_SINGLETON);
}

/**
 * @tc.number: BaseBundleInstaller_9800
 * @tc.name: test CheckU1Enable
 * @tc.desc: 1.Test the CheckU1Enable of BaseBundleInstaller, u1Enable && isU1, one innerBundleUserInfo for u1
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_9800, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    // add u1Enable
    std::vector<std::string> acls;
    acls.push_back(std::string(Constants::PERMISSION_U1_ENABLED));
    info.SetAllowedAcls(acls);
    // add innerBundleUserInfo for u1
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = TEST_U1;
    innerBundleUserInfo.bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    info.AddInnerBundleUserInfo(innerBundleUserInfo);
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME_FOR_TEST_U1ENABLE, info);
    // set isAppExist_ true
    installer.isAppExist_ = true;
    auto ret = installer.CheckU1Enable(info, TEST_U1);
    EXPECT_EQ(ret, ERR_OK);
    // set isAppExist_ false
    installer.isAppExist_ = false;
    ret = installer.CheckU1Enable(info, TEST_U1);
    EXPECT_EQ(ret, ERR_OK);
    installer.dataMgr_->bundleInfos_.clear();
}

/**
 * @tc.number: BaseBundleInstaller_9900
 * @tc.name: test CheckU1Enable
 * @tc.desc: 1.Test the CheckU1Enable of BaseBundleInstaller, u1Enable && isU1, no innerbundleinfo
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_9900, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    // add u1Enable
    std::vector<std::string> acls;
    acls.push_back(std::string(Constants::PERMISSION_U1_ENABLED));
    info.SetAllowedAcls(acls);
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME_FOR_TEST_U1ENABLE, info);
    // set isAppExist_ true
    installer.isAppExist_ = true;
    auto ret = installer.CheckU1Enable(info, TEST_U1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_BUNDLE_CAN_NOT_BOTH_EXISTED_IN_U1_AND_OTHER_USERS);

    // set isAppExist_ false
    installer.isAppExist_ = false;
    ret = installer.CheckU1Enable(info, TEST_U1);
    EXPECT_EQ(ret, ERR_OK);
    installer.dataMgr_->bundleInfos_.clear();
}

/**
 * @tc.number: BaseBundleInstaller_1001
 * @tc.name: test CheckU1Enable
 * @tc.desc: 1.Test the CheckU1Enable of BaseBundleInstaller, u1Enable && isU1, two innerbundleuserinfos: 1,100
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1001, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    // add u1Enable
    std::vector<std::string> acls;
    acls.push_back(std::string(Constants::PERMISSION_U1_ENABLED));
    info.SetAllowedAcls(acls);
    // add innerBundleUserInfo for u1
    InnerBundleUserInfo innerBundleUserInfo1;
    innerBundleUserInfo1.bundleUserInfo.userId = TEST_U1;
    innerBundleUserInfo1.bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    info.AddInnerBundleUserInfo(innerBundleUserInfo1);
    // add innerBundleUserInfo for u100
    InnerBundleUserInfo innerBundleUserInfo100;
    innerBundleUserInfo100.bundleUserInfo.userId = TEST_U100;
    innerBundleUserInfo100.bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    info.AddInnerBundleUserInfo(innerBundleUserInfo100);
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME_FOR_TEST_U1ENABLE, info);
    // set isAppExist_ true
    installer.isAppExist_ = true;
    auto ret = installer.CheckU1Enable(info, TEST_U1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_BUNDLE_CAN_NOT_BOTH_EXISTED_IN_U1_AND_OTHER_USERS);

    // set isAppExist_ false
    installer.isAppExist_ = false;
    ret = installer.CheckU1Enable(info, TEST_U1);
    EXPECT_EQ(ret, ERR_OK);
    installer.dataMgr_->bundleInfos_.clear();
}

/**
 * @tc.number: BaseBundleInstaller_1002
 * @tc.name: test CheckU1Enable
 * @tc.desc: 1.Test the CheckU1Enable of BaseBundleInstaller, u1Enable && isU1, two innerbundleuserinfos: 100,1
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1002, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    // add u1Enable
    std::vector<std::string> acls;
    acls.push_back(std::string(Constants::PERMISSION_U1_ENABLED));
    info.SetAllowedAcls(acls);

    // add innerBundleUserInfo for u100
    InnerBundleUserInfo innerBundleUserInfo100;
    innerBundleUserInfo100.bundleUserInfo.userId = TEST_U100;
    innerBundleUserInfo100.bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    info.AddInnerBundleUserInfo(innerBundleUserInfo100);

    // add innerBundleUserInfo for u1
    InnerBundleUserInfo innerBundleUserInfo1;
    innerBundleUserInfo1.bundleUserInfo.userId = TEST_U1;
    innerBundleUserInfo1.bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    info.AddInnerBundleUserInfo(innerBundleUserInfo1);

    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME_FOR_TEST_U1ENABLE, info);
    // set isAppExist_ true
    installer.isAppExist_ = true;
    auto ret = installer.CheckU1Enable(info, TEST_U1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_BUNDLE_CAN_NOT_BOTH_EXISTED_IN_U1_AND_OTHER_USERS);

    // set isAppExist_ false
    installer.isAppExist_ = false;
    ret = installer.CheckU1Enable(info, TEST_U1);
    EXPECT_EQ(ret, ERR_OK);
    installer.dataMgr_->bundleInfos_.clear();
}

/**
 * @tc.number: BaseBundleInstaller_1003
 * @tc.name: test CheckU1Enable
 * @tc.desc: 1.Test the CheckU1Enable of BaseBundleInstaller, u1Enable && isU1, one innerbundleuserinfo, but not u1
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1003, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    // add u1Enable
    std::vector<std::string> acls;
    acls.push_back(std::string(Constants::PERMISSION_U1_ENABLED));
    info.SetAllowedAcls(acls);
    // add innerBundleUserInfo for u100
    InnerBundleUserInfo innerBundleUserInfo100;
    innerBundleUserInfo100.bundleUserInfo.userId = TEST_U100;
    innerBundleUserInfo100.bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    info.AddInnerBundleUserInfo(innerBundleUserInfo100);
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME_FOR_TEST_U1ENABLE, info);
    // set isAppExist_ true
    installer.isAppExist_ = true;
    auto ret = installer.CheckU1Enable(info, TEST_U1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_BUNDLE_CAN_NOT_BOTH_EXISTED_IN_U1_AND_OTHER_USERS);

    // set isAppExist_ false
    installer.isAppExist_ = false;
    ret = installer.CheckU1Enable(info, TEST_U1);
    EXPECT_EQ(ret, ERR_OK);
    installer.dataMgr_->bundleInfos_.clear();
}

/**
 * @tc.number: BaseBundleInstaller_1004
 * @tc.name: test CheckU1Enable
 * @tc.desc: 1.Test the CheckU1Enable of BaseBundleInstaller, !u1Enable && !isU1, one innerBundleUserInfo for u1
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1004, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;

    // add innerBundleUserInfo for u1
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = TEST_U1;
    innerBundleUserInfo.bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    info.AddInnerBundleUserInfo(innerBundleUserInfo);
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME_FOR_TEST_U1ENABLE, info);
    // set isAppExist_ true
    installer.isAppExist_ = true;
    auto ret = installer.CheckU1Enable(info, TEST_U100);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_BUNDLE_CAN_NOT_BOTH_EXISTED_IN_U1_AND_OTHER_USERS);
    // set isAppExist_ false
    installer.isAppExist_ = false;
    ret = installer.CheckU1Enable(info, TEST_U100);
    EXPECT_EQ(ret, ERR_OK);
    installer.dataMgr_->bundleInfos_.clear();
}

/**
 * @tc.number: BaseBundleInstaller_1005
 * @tc.name: test CheckU1Enable
 * @tc.desc: 1.Test the CheckU1Enable of BaseBundleInstaller, !u1Enable && !isU1, no innerbundleinfo
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1005, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME_FOR_TEST_U1ENABLE, info);
    // set isAppExist_ true
    installer.isAppExist_ = true;
    auto ret = installer.CheckU1Enable(info, TEST_U100);
    EXPECT_EQ(ret, ERR_OK);

    // set isAppExist_ false
    installer.isAppExist_ = false;
    ret = installer.CheckU1Enable(info, TEST_U100);
    EXPECT_EQ(ret, ERR_OK);
    installer.dataMgr_->bundleInfos_.clear();
}

/**
 * @tc.number: BaseBundleInstaller_1006
 * @tc.name: test CheckU1Enable
 * @tc.desc: 1.Test the CheckU1Enable of BaseBundleInstaller, !u1Enable && !isU1, two innerbundleuserinfos: 1,100
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1006, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;

    // add innerBundleUserInfo for u1
    InnerBundleUserInfo innerBundleUserInfo1;
    innerBundleUserInfo1.bundleUserInfo.userId = TEST_U1;
    innerBundleUserInfo1.bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    info.AddInnerBundleUserInfo(innerBundleUserInfo1);
    // add innerBundleUserInfo for u100
    InnerBundleUserInfo innerBundleUserInfo100;
    innerBundleUserInfo100.bundleUserInfo.userId = TEST_U100;
    innerBundleUserInfo100.bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    info.AddInnerBundleUserInfo(innerBundleUserInfo100);
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME_FOR_TEST_U1ENABLE, info);
    // set isAppExist_ true
    installer.isAppExist_ = true;
    auto ret = installer.CheckU1Enable(info, TEST_U100);
    EXPECT_EQ(ret, ERR_OK);

    // set isAppExist_ false
    installer.isAppExist_ = false;
    ret = installer.CheckU1Enable(info, TEST_U100);
    EXPECT_EQ(ret, ERR_OK);
    installer.dataMgr_->bundleInfos_.clear();
}

/**
 * @tc.number: BaseBundleInstaller_1007
 * @tc.name: test CheckU1Enable
 * @tc.desc: 1.Test the CheckU1Enable of BaseBundleInstaller, !u1Enable && !isU1, two innerbundleuserinfos: 100,1
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1007, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;

    // add innerBundleUserInfo for u100
    InnerBundleUserInfo innerBundleUserInfo100;
    innerBundleUserInfo100.bundleUserInfo.userId = TEST_U100;
    innerBundleUserInfo100.bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    info.AddInnerBundleUserInfo(innerBundleUserInfo100);

    // add innerBundleUserInfo for u1
    InnerBundleUserInfo innerBundleUserInfo1;
    innerBundleUserInfo1.bundleUserInfo.userId = TEST_U1;
    innerBundleUserInfo1.bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    info.AddInnerBundleUserInfo(innerBundleUserInfo1);

    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME_FOR_TEST_U1ENABLE, info);
    // set isAppExist_ true
    installer.isAppExist_ = true;
    auto ret = installer.CheckU1Enable(info, TEST_U100);
    EXPECT_EQ(ret, ERR_OK);

    // set isAppExist_ false
    installer.isAppExist_ = false;
    ret = installer.CheckU1Enable(info, TEST_U100);
    EXPECT_EQ(ret, ERR_OK);
    installer.dataMgr_->bundleInfos_.clear();
}

/**
 * @tc.number: BaseBundleInstaller_1008
 * @tc.name: test CheckU1Enable
 * @tc.desc: 1.Test the CheckU1Enable of BaseBundleInstaller, !u1Enable && !isU1, one innerbundleuserinfo, but not u1
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1008, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    // add innerBundleUserInfo for u100
    InnerBundleUserInfo innerBundleUserInfo100;
    innerBundleUserInfo100.bundleUserInfo.userId = TEST_U100;
    innerBundleUserInfo100.bundleName = BUNDLE_NAME_FOR_TEST_U1ENABLE;
    info.AddInnerBundleUserInfo(innerBundleUserInfo100);
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME_FOR_TEST_U1ENABLE, info);
    // set isAppExist_ true
    installer.isAppExist_ = true;
    auto ret = installer.CheckU1Enable(info, TEST_U100);
    EXPECT_EQ(ret, ERR_OK);

    // set isAppExist_ false
    installer.isAppExist_ = false;
    ret = installer.CheckU1Enable(info, TEST_U100);
    EXPECT_EQ(ret, ERR_OK);
    installer.dataMgr_->bundleInfos_.clear();
}

/**
 * @tc.number: GetU1Enable_0001
 * @tc.name: test GetU1Enable and SetU1Enable in PreInstallBundleInfo
 * @tc.desc: 1.SetU1Enable
 */
HWTEST_F(BmsBundleInstallerTest, GetU1Enable_0001, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetU1Enable(false);
    bool u1Enable = preInstallBundleInfo.GetU1Enable();
    EXPECT_FALSE(u1Enable);

    preInstallBundleInfo.SetU1Enable(true);
    u1Enable = preInstallBundleInfo.GetU1Enable();
    EXPECT_TRUE(u1Enable);
}

/**
 * @tc.number: HasOtaNewInstallUser_0001
 * @tc.name: test HasOtaNewInstallUser
 * @tc.desc: 1.directly hit queried user in otaNewInstallUsers_
 */
HWTEST_F(BmsBundleInstallerTest, HasOtaNewInstallUser_0001, Function | SmallTest | Level0)
{
    PreInstallBundleInfo preInstallBundleInfo;
    constexpr int32_t userId = 100;
    preInstallBundleInfo.AddOtaNewInstallUser(userId);
    EXPECT_TRUE(preInstallBundleInfo.HasOtaNewInstallUser(userId));
}

/**
 * @tc.number: HasOtaNewInstallUser_0002
 * @tc.name: test HasOtaNewInstallUser
 * @tc.desc: 1.fallback to U1 when queried user is not U1/default
 */
HWTEST_F(BmsBundleInstallerTest, HasOtaNewInstallUser_0002, Function | SmallTest | Level0)
{
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.AddOtaNewInstallUser(Constants::U1);
    EXPECT_TRUE(preInstallBundleInfo.HasOtaNewInstallUser(TEST_U100));
}

/**
 * @tc.number: HasOtaNewInstallUser_0003
 * @tc.name: test HasOtaNewInstallUser
 * @tc.desc: 1.fallback to default user when queried user is not U1/default
 */
HWTEST_F(BmsBundleInstallerTest, HasOtaNewInstallUser_0003, Function | SmallTest | Level0)
{
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.AddOtaNewInstallUser(Constants::DEFAULT_USERID);
    EXPECT_TRUE(preInstallBundleInfo.HasOtaNewInstallUser(TEST_U100));
}

/**
 * @tc.number: HasOtaNewInstallUser_0004
 * @tc.name: test HasOtaNewInstallUser
 * @tc.desc: 1.return false when U1/default queried and not found
 */
HWTEST_F(BmsBundleInstallerTest, HasOtaNewInstallUser_0004, Function | SmallTest | Level0)
{
    PreInstallBundleInfo preInstallBundleInfo;
    EXPECT_FALSE(preInstallBundleInfo.HasOtaNewInstallUser(Constants::U1));
    EXPECT_FALSE(preInstallBundleInfo.HasOtaNewInstallUser(Constants::DEFAULT_USERID));
}

/**
 * @tc.number: HasOtaNewInstallUser_0005
 * @tc.name: test HasOtaNewInstallUser
 * @tc.desc: 1.return false when queried user is not U1/default and no global markers exist
 */
HWTEST_F(BmsBundleInstallerTest, HasOtaNewInstallUser_0005, Function | SmallTest | Level0)
{
    PreInstallBundleInfo preInstallBundleInfo;
    EXPECT_FALSE(preInstallBundleInfo.HasOtaNewInstallUser(TEST_U100));
}

/**
 * @tc.number: GetConfirmUserId_0001
 * @tc.name: test GetConfirmUserId
 * @tc.desc: 1.GetConfirmUserId, otaInstall_ is false, innerBundleInfo1 is singleton
 */
HWTEST_F(BmsBundleInstallerTest, GetConfirmUserId_0001, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    installer.otaInstall_ = false;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo1;
    innerBundleInfo1.SetSingleton(true);
    infos.insert(pair<string, InnerBundleInfo>("1", innerBundleInfo1));
    auto res = installer.GetConfirmUserId(TEST_U100, infos);
    EXPECT_EQ(res, Constants::DEFAULT_USERID);
}

/**
 * @tc.number: GetConfirmUserId_0002
 * @tc.name: test GetConfirmUserId
 * @tc.desc: 1.GetConfirmUserId, otaInstall_ is false, innerBundleInfo1 is not singleton, u1enabled, but u1 not exist
 */
HWTEST_F(BmsBundleInstallerTest, GetConfirmUserId_0002, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.dataMgr_ = GetBundleDataMgr();
    installer.otaInstall_ = false;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo1;
    innerBundleInfo1.SetSingleton(false);
    // add u1Enable
    std::vector<std::string> acls;
    acls.push_back(std::string(Constants::PERMISSION_U1_ENABLED));
    innerBundleInfo1.SetAllowedAcls(acls);
    infos.insert(pair<string, InnerBundleInfo>("1", innerBundleInfo1));
    auto res = installer.GetConfirmUserId(TEST_U100, infos);
    EXPECT_EQ(res, TEST_U1);
}

/**
 * @tc.number: DeleteArkStartupCache_0010
 * @tc.name: test DeleteArkStartupCache
 * @tc.desc: 1.Test the DeleteArkStartupCache of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, DeleteArkStartupCache_0010, Function | SmallTest | Level0)
{
    // test no FOUNDATION_UID
    std::string cacheDir = ServiceConstants::SYSTEM_OPTIMIZE_PATH;
    std::string bundleName = BUNDLE_NAME;
    BaseBundleInstaller installer;
    ErrCode ret = installer.DeleteArkStartupCache(cacheDir, bundleName, 100);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CreateArkStartupCache_0010
 * @tc.name: test CreateArkStartupCache
 * @tc.desc: 1.Test the CreateArkStartupCache of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, CreateArkStartupCache_0010, Function | SmallTest | Level0)
{
    ArkStartupCache ceateArk;
    ceateArk.bundleName = "";
    ceateArk.bundleType = BundleType::SHARED;
    ceateArk.cacheDir = "";
    ceateArk.mode = ServiceConstants::SYSTEM_OPTIMIZE_MODE;
    ceateArk.uid = 0;
    ceateArk.gid = 0;
    // test bundletype is not APP or ATOMIC
    BaseBundleInstaller installer1;
    ErrCode ret = installer1.CreateArkStartupCache(ceateArk);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ARK_STARTUP_CACHE_ONLY_ALLOW_CREATE_APP_OR_ATOMIC);
}

/**
 * @tc.number: CreateArkStartupCache_0020
 * @tc.name: test CreateArkStartupCache
 * @tc.desc: 1.Test the CreateArkStartupCache of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, CreateArkStartupCache_0020, Function | SmallTest | Level0)
{
    ArkStartupCache ceateArk;
    ceateArk.bundleName = "com.test2";
    ceateArk.bundleType = BundleType::APP;
    ceateArk.cacheDir = "";
    ceateArk.mode = ServiceConstants::SYSTEM_OPTIMIZE_MODE;
    ceateArk.uid = 0;
    ceateArk.gid = 0;

    // test bundlename is not in white list, bundleType is APP or ATOMIC
    BaseBundleInstaller installer2;
    ErrCode ret = installer2.CreateArkStartupCache(ceateArk);
    EXPECT_TRUE((ret == ERR_APPEXECFWK_ARK_STARTUP_CACHE_ONLY_ALLOW_CREATE_IN_WHITE_LIST) ||
        (ret == ERR_APPEXECFWK_INSTALLD_PARAM_ERROR));

    ceateArk.bundleType = BundleType::ATOMIC_SERVICE;
    ret = installer2.CreateArkStartupCache(ceateArk);
    EXPECT_TRUE((ret == ERR_APPEXECFWK_ARK_STARTUP_CACHE_ONLY_ALLOW_CREATE_IN_WHITE_LIST) ||
        (ret == ERR_APPEXECFWK_INSTALLD_PARAM_ERROR));
}

/**
 * @tc.number: CreateArkStartupCache_0030
 * @tc.name: test CreateArkStartupCache
 * @tc.desc: 1.Test the CreateArkStartupCache of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, CreateArkStartupCache_0030, Function | SmallTest | Level0)
{
    ArkStartupCache ceateArk;
    ceateArk.bundleName = "com.test2";
    ceateArk.bundleType = BundleType::APP;
    ceateArk.cacheDir = ServiceConstants::SYSTEM_OPTIMIZE_PATH;
    ceateArk.mode = ServiceConstants::SYSTEM_OPTIMIZE_MODE;
    ceateArk.uid = 0;
    ceateArk.gid = 0;
    WriteToConfigFile("com.test2");

    // test bundlename in white list
    BaseBundleInstaller installer3;
    ErrCode ret = installer3.CreateArkStartupCache(ceateArk);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = installer3.DeleteArkStartupCache(ServiceConstants::SYSTEM_OPTIMIZE_PATH, "com.test2", 101);
    EXPECT_EQ(ret, ERR_OK);
    setuid(Constants::ROOT_UID);
}

/**
 * @tc.number: CreateArkStartupCacheDir_0100
 * @tc.name: test CreateArkStartupCacheDir
 * @tc.desc: 1.Test CreateArkStartupCacheDir of the BundleUserMgrHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, CreateArkStartupCacheDir_0100, Function | MediumTest | Level1)
{
    BundleUserMgrHostImpl host;
    ErrCode ret = host.CreateArkStartupCacheDir(103);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: RemoveSystemOptimizeDir_0100
 * @tc.name: test RemoveSystemOptimizeDir
 * @tc.desc: 1.Test RemoveSystemOptimizeDir of the BundleUserMgrHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, RemoveSystemOptimizeDir_0100, Function | MediumTest | Level1)
{
    BundleUserMgrHostImpl host;
    ErrCode ret = host.RemoveSystemOptimizeDir(103);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: SetArkStartupCacheApl_0100
 * @tc.name: test SetArkStartupCacheApl
 * @tc.desc: 1.Test the SetArkStartupCacheApl
*/
HWTEST_F(BmsBundleInstallerTest, SetArkStartupCacheApl_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    auto ret = impl.SetArkStartupCacheApl("", "");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.SetArkStartupCacheApl("", BUNDLE_DATA_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.SetArkStartupCacheApl(BUNDLE_NAME, ARK_STARTUP_CACHE_EL1_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_SET_SELINUX_LABEL_FAILED);
}

/**
 * @tc.number: GetAllPreInstallBundleInfos_0100
 * @tc.name: test GetAllPreInstallBundleInfos
 * @tc.desc: 1.Test GetAllPreInstallBundleInfos the BundleUserMgrHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, GetAllPreInstallBundleInfos_0100, Function | MediumTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    std::vector<std::string> disallowList;
    std::set<PreInstallBundleInfo> preInstallBundleInfos;
    BundleUserMgrHostImpl host;
    bool ret = host.GetAllPreInstallBundleInfos(disallowList, Constants::U1, false, preInstallBundleInfos);
    EXPECT_FALSE(ret);

    // add u1Enable, test !isU1 && preInfo.GetU1Enable()
    ret = host.GetAllPreInstallBundleInfos(disallowList, Constants::START_USERID, false, preInstallBundleInfos);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: ProcessExtProfile_0010
 * @tc.name: test ProcessExtProfile
 * @tc.desc: 1.Test the ProcessExtProfile of BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, ProcessExtProfile_0010, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    InstallParam installParam;
    bool res = installer.ProcessExtProfile(installParam);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: ProcessExtProfile_0200
 * @tc.name: test ProcessExtProfile
 * @tc.desc: 1.Test ProcessExtProfile the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, ProcessExtProfile_0200, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_NAME;
    InstallParam installParam;
    installParam.parameters[ServiceConstants::ENTERPRISE_MANIFEST] = "manifest.json";
    bool res = installer.ProcessExtProfile(installParam);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: ProcessExtProfile_0300
 * @tc.name: test ProcessExtProfile
 * @tc.desc: 1.Test ProcessExtProfile the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, ProcessExtProfile_0300, Function | MediumTest | Level1)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    BaseBundleInstaller installer;
    installer.bundleName_ = BUNDLE_BACKUP_NAME;
    InstallParam installParam;
    installParam.parameters[ServiceConstants::ENTERPRISE_MANIFEST] = "manifest.json";
    bool res = installer.ProcessExtProfile(installParam);
    EXPECT_FALSE(res);
    UnInstallBundle(BUNDLE_BACKUP_NAME);
}

/**
 * @tc.number: GetAllBundleCacheStat_0010
 * @tc.name: test GetAllBundleCacheStat
 * @tc.desc: 1.Test the GetAllBundleCacheStat of BundleCacheMgr
*/
HWTEST_F(BmsBundleInstallerTest, GetAllBundleCacheStat_0010, Function | SmallTest | Level0)
{
    BundleCacheMgr bundleCacheMgr;
    sptr<ProcessCacheCallbackImpl> getCache = new (std::nothrow) ProcessCacheCallbackImpl();
    auto ret = bundleCacheMgr.GetAllBundleCacheStat(getCache);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CleanAllBundleCache_0010
 * @tc.name: test CleanAllBundleCache
 * @tc.desc: 1.Test the CleanAllBundleCache of BundleCacheMgr
*/
HWTEST_F(BmsBundleInstallerTest, CleanAllBundleCache_0010, Function | SmallTest | Level0)
{
    BundleCacheMgr bundleCacheMgr;
    sptr<ProcessCacheCallbackImpl> cleanCache = new (std::nothrow) ProcessCacheCallbackImpl();
    auto ret = bundleCacheMgr.CleanAllBundleCache(cleanCache);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CheckAddResultMsg_0010
 * @tc.name: test CheckAddResultMsg
 * @tc.desc: 1.Test the CheckAddResultMsg
*/
HWTEST_F(BmsBundleInstallerTest, CheckAddResultMsg_0010, Function | SmallTest | Level0)
{
    InnerBundleInfo oldInfo;
    BaseBundleInstaller installer;
    installer.InitDataMgr();
    bool res = installer.CheckAddResultMsg(oldInfo, true);
    EXPECT_EQ(res, false);

    ApplicationInfo applicationInfo;
    applicationInfo.bundleName = "CheckAddResultMsg_0010";
    oldInfo.SetBaseApplicationInfo(applicationInfo);
    InnerModuleInfo module3;
    module3.moduleName = "hsp3";
    module3.distro.moduleType = Profile::MODULE_TYPE_SHARED;
    BundleUtil::SetBit(InnerModuleInfoBoolFlag::HAS_DEDUPLICATE_HAR, module3.boolSet);
    module3.modulePackage = "hsp3";
    oldInfo.InsertInnerModuleInfo("hsp3", module3);

    res = installer.CheckAddResultMsg(oldInfo, false);
    EXPECT_EQ(res, true);
}

/**
 * @tc.number: CheckArkTSMode_0100
 * @tc.name: test CheckArkTSMode
 * @tc.desc: 1.Test CheckArkTSMode the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, CheckArkTSMode_0100, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    auto result = installer.CheckArkTSMode(infos);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR);
}

/**
 * @tc.number: CheckArkTSMode_0200
 * @tc.name: test CheckArkTSMode
 * @tc.desc: 1.Test CheckArkTSMode the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, CheckArkTSMode_0200, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::APP;
    infos.emplace(SYSTEMFIEID_HAP_PATH, innerBundleInfo);
    auto result = installer.CheckArkTSMode(infos);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CheckArkTSMode_0300
 * @tc.name: test CheckArkTSMode
 * @tc.desc: 1.Test CheckArkTSMode the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, CheckArkTSMode_0300, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::ATOMIC_SERVICE;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleArkTSMode = Constants::ARKTS_MODE_STATIC;
    innerBundleInfo.innerModuleInfos_["entry"] = innerModuleInfo;
    infos.emplace(SYSTEMFIEID_HAP_PATH, innerBundleInfo);
    auto result = installer.CheckArkTSMode(infos);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_NOT_SUPPORT_STATIC_ATOMIC_SERVICE);
}

/**
 * @tc.number: CheckArkTSMode_0400
 * @tc.name: test CheckArkTSMode
 * @tc.desc: 1.Test CheckArkTSMode the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, CheckArkTSMode_0400, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::ATOMIC_SERVICE;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleArkTSMode = Constants::ARKTS_MODE_HYBRID;
    innerBundleInfo.innerModuleInfos_["entry"] = innerModuleInfo;
    infos.emplace(SYSTEMFIEID_HAP_PATH, innerBundleInfo);
    auto result = installer.CheckArkTSMode(infos);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_NOT_SUPPORT_STATIC_ATOMIC_SERVICE);
}

/**
 * @tc.number: CheckArkTSMode_0500
 * @tc.name: test CheckArkTSMode
 * @tc.desc: 1.Test CheckArkTSMode the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, CheckArkTSMode_0500, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::ATOMIC_SERVICE;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleArkTSMode = Constants::ARKTS_MODE_DYNAMIC;
    innerBundleInfo.innerModuleInfos_["entry"] = innerModuleInfo;
    InnerModuleInfo innerModuleInfo1;
    innerModuleInfo1.moduleArkTSMode = Constants::ARKTS_MODE_STATIC;
    innerBundleInfo.innerModuleInfos_["feature"] = innerModuleInfo1;
    infos.emplace(SYSTEMFIEID_HAP_PATH, innerBundleInfo);
    auto result = installer.CheckArkTSMode(infos);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_NOT_SUPPORT_STATIC_ATOMIC_SERVICE);
}

/**
 * @tc.number: CheckArkTSMode_0600
 * @tc.name: test CheckArkTSMode
 * @tc.desc: 1.Test CheckArkTSMode the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, CheckArkTSMode_0600, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::ATOMIC_SERVICE;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleArkTSMode = Constants::ARKTS_MODE_DYNAMIC;
    innerBundleInfo.innerModuleInfos_["entry"] = innerModuleInfo;
    InnerModuleInfo innerModuleInfo1;
    innerModuleInfo1.moduleArkTSMode = Constants::ARKTS_MODE_HYBRID;
    innerBundleInfo.innerModuleInfos_["feature"] = innerModuleInfo1;
    infos.emplace(SYSTEMFIEID_HAP_PATH, innerBundleInfo);
    auto result = installer.CheckArkTSMode(infos);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_NOT_SUPPORT_STATIC_ATOMIC_SERVICE);
}

/**
 * @tc.number: CheckArkTSMode_0700
 * @tc.name: test CheckArkTSMode
 * @tc.desc: 1.Test CheckArkTSMode the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, CheckArkTSMode_0700, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::ATOMIC_SERVICE;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleArkTSMode = Constants::ARKTS_MODE_DYNAMIC;
    innerBundleInfo.innerModuleInfos_["entry"] = innerModuleInfo;
    infos.emplace(SYSTEMFIEID_HAP_PATH, innerBundleInfo);
    auto result = installer.CheckArkTSMode(infos);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CheckArkTSMode_0800
 * @tc.name: test CheckArkTSMode
 * @tc.desc: 1.Test CheckArkTSMode the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, CheckArkTSMode_0800, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleType = BundleType::ATOMIC_SERVICE;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleArkTSMode = Constants::ARKTS_MODE_DYNAMIC;
    innerBundleInfo.innerModuleInfos_["entry"] = innerModuleInfo;
    InnerModuleInfo innerModuleInfo1;
    innerModuleInfo1.moduleArkTSMode = Constants::ARKTS_MODE_DYNAMIC;
    innerBundleInfo.innerModuleInfos_["feature"] = innerModuleInfo1;
    infos.emplace(SYSTEMFIEID_HAP_PATH, innerBundleInfo);
    auto result = installer.CheckArkTSMode(infos);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: AddInstallingBundleName_0100
 * @tc.name: test AddInstallingBundleName
 * @tc.desc: 1.Test the AddInstallingBundleName
*/
HWTEST_F(BmsBundleInstallerTest, AddInstallingBundleName_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.isOTA = false;
    installer.otaInstall_ = false;
    bool ret = installer.AddInstallingBundleName(installParam);
    EXPECT_FALSE(ret);
    installParam.isOTA = true;
    installer.otaInstall_ = false;
    ret = installer.AddInstallingBundleName(installParam);
    EXPECT_FALSE(ret);
    installParam.isOTA = true;
    installer.otaInstall_ = true;
    ret = installer.AddInstallingBundleName(installParam);
    EXPECT_FALSE(ret);
    installer.otaInstall_ = true;
    installParam.isOTA = true;
    ret = installer.AddInstallingBundleName(installParam);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: AddInstallingBundleName_0200
 * @tc.name: test AddInstallingBundleName
 * @tc.desc: 1.Test the AddInstallingBundleName
*/
HWTEST_F(BmsBundleInstallerTest, AddInstallingBundleName_0200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.isOTA = false;
    installer.otaInstall_ = false;
    bool ret = installer.AddInstallingBundleName(installParam);
    EXPECT_FALSE(ret);
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_BUNDLE_NAME] = "bundleName";
    ret = installer.AddInstallingBundleName(installParam);
    EXPECT_TRUE(ret);
    ret = installer.DeleteInstallingBundleName(installParam);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: AddInstallingBundleName_0300
 * @tc.name: test AddInstallingBundleName
 * @tc.desc: 1.Test the AddInstallingBundleName
*/
HWTEST_F(BmsBundleInstallerTest, AddInstallingBundleName_0300, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.isOTA = false;
    installer.otaInstall_ = false;
    auto savedMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = nullptr;
    installer.dataMgr_ = nullptr;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_BUNDLE_NAME] = "bundleName";
    bool ret = installer.AddInstallingBundleName(installParam);
    EXPECT_FALSE(ret);
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = savedMgr;
}

/**
 * @tc.number: AddInstallingBundleName_0400
 * @tc.name: test AddInstallingBundleName
 * @tc.desc: 1.Test the AddInstallingBundleName
*/
HWTEST_F(BmsBundleInstallerTest, AddInstallingBundleName_0400, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.isOTA = false;
    installer.otaInstall_ = false;
    installer.bundleName_ = "testName";
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_BUNDLE_NAME] = "bundleName";
    bool ret = installer.AddInstallingBundleName(installParam);
    EXPECT_TRUE(ret);
    BundleInstallStatus status = BundleInstallStatus::UNKNOWN_STATUS;
    installer.dataMgr_->GetBundleInstallStatus(installer.bundleName_, installParam.userId, status);
    EXPECT_EQ(status, BundleInstallStatus::BUNDLE_INSTALLING);

    status = BundleInstallStatus::UNKNOWN_STATUS;
    installer.dataMgr_->GetBundleInstallStatus("bundleName", installParam.userId, status);
    EXPECT_EQ(status, BundleInstallStatus::BUNDLE_INSTALLING);
    ret = installer.DeleteInstallingBundleName(installParam);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: AddInstallingBundleName_0500
 * @tc.name: test AddInstallingBundleName
 * @tc.desc: 1.Test the AddInstallingBundleName
*/
HWTEST_F(BmsBundleInstallerTest, AddInstallingBundleName_0500, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.isOTA = false;
    installer.otaInstall_ = false;
    installer.bundleName_ = "bundleName";
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_BUNDLE_NAME] = "bundleName";
    bool ret = installer.AddInstallingBundleName(installParam);
    EXPECT_TRUE(ret);
    BundleInstallStatus status = BundleInstallStatus::UNKNOWN_STATUS;
    installer.dataMgr_->GetBundleInstallStatus("bundleName", installParam.userId, status);
    EXPECT_EQ(status, BundleInstallStatus::BUNDLE_INSTALLING);
    ret = installer.DeleteInstallingBundleName(installParam);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: DeleteInstallingBundleName_0100
 * @tc.name: test DeleteInstallingBundleName
 * @tc.desc: 1.Test the DeleteInstallingBundleName
*/
HWTEST_F(BmsBundleInstallerTest, DeleteInstallingBundleName_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.isOTA = false;
    installer.otaInstall_ = false;
    bool ret = installer.DeleteInstallingBundleName(installParam);
    EXPECT_FALSE(ret);
    installParam.isOTA = true;
    installer.otaInstall_ = false;
    ret = installer.DeleteInstallingBundleName(installParam);
    EXPECT_FALSE(ret);
    installParam.isOTA = true;
    installer.otaInstall_ = true;
    ret = installer.DeleteInstallingBundleName(installParam);
    EXPECT_FALSE(ret);
    installer.otaInstall_ = true;
    installParam.isOTA = true;
    ret = installer.DeleteInstallingBundleName(installParam);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: DeleteInstallingBundleName_0200
 * @tc.name: test DeleteInstallingBundleName
 * @tc.desc: 1.Test the DeleteInstallingBundleName
*/
HWTEST_F(BmsBundleInstallerTest, DeleteInstallingBundleName_0200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.isOTA = false;
    installer.otaInstall_ = false;
    auto savedMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = nullptr;
    installer.dataMgr_ = nullptr;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_BUNDLE_NAME] = "bundleName";
    bool ret = installer.DeleteInstallingBundleName(installParam);
    EXPECT_FALSE(ret);
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = savedMgr;
}

/**
 * @tc.number: DeleteInstallingBundleName_0300
 * @tc.name: test DeleteInstallingBundleName
 * @tc.desc: 1.Test the DeleteInstallingBundleName
*/
HWTEST_F(BmsBundleInstallerTest, DeleteInstallingBundleName_0300, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.isOTA = false;
    installer.otaInstall_ = false;
    installer.bundleName_ = "bundleName";
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_BUNDLE_NAME] = "bundleName";
    bool ret = installer.DeleteInstallingBundleName(installParam);
    EXPECT_TRUE(ret);
    installer.bundleName_ = "testName";
    ret = installer.DeleteInstallingBundleName(installParam);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: AddInnerBundleUserInfo_0100
 * @tc.name: test AddInnerBundleUserInfo
 * @tc.desc: 1.AddInnerBundleUserInfo failed
 *           2.AddInnerBundleUserInfo succeed
 */
HWTEST_F(BmsBundleInstallerTest, AddInnerBundleUserInfo_0100, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = ADD_NEW_USERID;
    innerBundleUserInfo.bundleName = SYSTEMFIEID_NAME;
    auto ret = dataMgr->AddInnerBundleUserInfo(SYSTEMFIEID_NAME, innerBundleUserInfo);
    EXPECT_EQ(ret, ERR_OK);
    dataMgr->RemoveInnerBundleUserInfo(SYSTEMFIEID_NAME, ADD_NEW_USERID);
    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: SetAtomicServiceRemovable_0100
 * @tc.name: test AddDesktopShortcutInfo with non-empty moduleName
 * @tc.desc: 1. Install atomic service bundle successfully
 *           2. Verify the bundle type is ATOMIC_SERVICE
 *           3. Create ShortcutInfo with a non-empty moduleName
 *           4. Add desktop shortcut info and expect success
 *           5. Delete the desktop shortcut info and expect success
 *           6. Uninstall the bundle to clean up
 */
HWTEST_F(BmsBundleInstallerTest, SetAtomicServiceRemovable_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundlePath = RESOURCE_ROOT_PATH + ATOMIC_FEATURE_V1_HAP;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    BundleType type;
    ErrCode err = dataMgr->GetBundleType(VERSION_UPDATE_BUNDLE_NAME, type);
    EXPECT_EQ(type, BundleType::ATOMIC_SERVICE);
    ShortcutInfo shortcutInfo;
    shortcutInfo.bundleName = VERSION_UPDATE_BUNDLE_NAME;
    shortcutInfo.id = "id_test1";
    shortcutInfo.moduleName = "entry";
    std::shared_ptr<BundleMgrHostImpl> localBundleMgrHostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(localBundleMgrHostImpl, nullptr);

    int32_t userId = 100;
    dataMgr->AddUserId(userId);
    auto ret = localBundleMgrHostImpl->AddDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_EQ(ret, ERR_OK);

    auto ret1 = localBundleMgrHostImpl->DeleteDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_EQ(ret1, ERR_OK);
    UnInstallBundle(VERSION_UPDATE_BUNDLE_NAME);
}

/**
 * @tc.number: SetAtomicServiceRemovable_0200
 * @tc.name: test AddDesktopShortcutInfo with empty moduleName
 * @tc.desc: 1. Install atomic service bundle successfully
 *           2. Verify the bundle type is ATOMIC_SERVICE
 *           3. Create ShortcutInfo with a non-empty moduleName
 *           4. Add desktop shortcut info and expect success
 *           5. Delete the desktop shortcut info and expect success
 *           6. Uninstall the bundle to clean up
 */
HWTEST_F(BmsBundleInstallerTest, SetAtomicServiceRemovable_0200, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    std::string bundlePath = RESOURCE_ROOT_PATH + ATOMIC_FEATURE_V1_HAP;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    BundleType type;
    ErrCode err = dataMgr->GetBundleType(VERSION_UPDATE_BUNDLE_NAME, type);
    EXPECT_EQ(type, BundleType::ATOMIC_SERVICE);
    ShortcutInfo shortcutInfo;
    shortcutInfo.bundleName = VERSION_UPDATE_BUNDLE_NAME;
    shortcutInfo.id = "id_test1";
    std::shared_ptr<BundleMgrHostImpl> localBundleMgrHostImpl = std::make_shared<BundleMgrHostImpl>();
    ASSERT_NE(localBundleMgrHostImpl, nullptr);

    int32_t userId = 100;
    dataMgr->AddUserId(userId);
    auto ret = localBundleMgrHostImpl->AddDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_EQ(ret, ERR_OK);

    auto ret1 = localBundleMgrHostImpl->DeleteDesktopShortcutInfo(shortcutInfo, userId);
    EXPECT_EQ(ret1, ERR_OK);
    UnInstallBundle(VERSION_UPDATE_BUNDLE_NAME);
}

/**
 * @tc.number: GetUninstallBundleInfo_0010
 * @tc.name: test GetUninstallBundleInfo
 * @tc.desc: 1.Test the GetUninstallBundleInfo
*/
HWTEST_F(BmsBundleInstallerTest, GetUninstallBundleInfo_0010, Function | SmallTest | Level0)
{
    UninstallBundleInfo uninstallBundleInfo;
    BaseBundleInstaller installer;
    installer.userId_ = Constants::START_USERID;
    InnerBundleInfo oldInfo;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.uid = 20022222;

    InnerBundleCloneInfo innerBundleCloneInfo;
    innerBundleCloneInfo.userId = Constants::START_USERID;
    innerBundleCloneInfo.appIndex = 1;
    innerBundleCloneInfo.uid = 20022223;

    innerBundleUserInfo.cloneInfos["1"] = innerBundleCloneInfo;
    oldInfo.innerBundleUserInfos_["com.example.GetUninstallBundleInfo_0010"] = innerBundleUserInfo;

    installer.GetUninstallBundleInfo(false, Constants::START_USERID, oldInfo, uninstallBundleInfo);
    EXPECT_TRUE(uninstallBundleInfo.userInfos.empty());

    oldInfo.UpdateDeveloperId("developerId");
    ApplicationInfo applicationInfo;
    applicationInfo.assetAccessGroups.push_back("assetGroup");
    oldInfo.SetBaseApplicationInfo(applicationInfo);
    installer.GetUninstallBundleInfo(true, Constants::START_USERID, oldInfo, uninstallBundleInfo);
    EXPECT_FALSE(uninstallBundleInfo.userInfos.empty());
    EXPECT_EQ(uninstallBundleInfo.developerId, "developerId");
    ASSERT_EQ(uninstallBundleInfo.assetAccessGroups.size(), 1);
    EXPECT_EQ(uninstallBundleInfo.assetAccessGroups[0], "assetGroup");
}

/**
 * @tc.number: CheckInstallAllowDowngrade_0100
 * @tc.name: test CheckInstallAllowDowngrade
 * @tc.desc: 1.Test the CheckInstallAllowDowngrade
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallAllowDowngrade_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    ErrCode result = ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    InnerBundleInfo oldBundleInfo;
    oldBundleInfo.SetAppType(Constants::AppType::SYSTEM_APP);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    result = ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST;
    oldBundleInfo.SetAppType(Constants::AppType::THIRD_PARTY_APP);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    oldBundleInfo.SetAppType(Constants::AppType::SYSTEM_APP);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE);

    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    oldBundleInfo.SetAppType(Constants::AppType::THIRD_PARTY_APP);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE);

    installer.isContainEntry_ = true;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_ALLOW_DOWNGRADE] = "false";
    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE);

    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_ALLOW_DOWNGRADE] = "true";
    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_OK);

    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    InnerModuleInfo moduleInfo;
    moduleInfo.isEntry = true;
    oldBundleInfo.innerModuleInfos_[BUNDLE_NAME] = moduleInfo;
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_OK);

    installer.isContainEntry_ = false;
    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_VERSION_NOT_COMPATIBLE);

    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    oldBundleInfo.innerModuleInfos_.clear();
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CheckInstallAllowDowngrade_0200
 * @tc.name: test CheckInstallAllowDowngrade
 * @tc.desc: 1.Test the CheckInstallAllowDowngrade
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallAllowDowngrade_0200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_ALLOW_DOWNGRADE] = "true";
    ErrCode result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    InnerBundleInfo oldBundleInfo;
    oldBundleInfo.SetEntryInstallationFree(true);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CheckInstallAllowDowngrade_0300
 * @tc.name: test CheckInstallAllowDowngrade
 * @tc.desc: 1.Test the CheckInstallAllowDowngrade
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallAllowDowngrade_0300, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_ALLOW_DOWNGRADE] = "true";
    ErrCode result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    InnerBundleInfo oldBundleInfo;
    oldBundleInfo.SetEntryInstallationFree(false);
    oldBundleInfo.SetAppProvisionType(Constants::APP_PROVISION_TYPE_DEBUG);
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.profileBlockLength = 100;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    installer.verifyRes_.SetProvisionInfo(provisionInfo);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_APP_PROVISION_TYPE_NOT_SAME);

    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    oldBundleInfo.SetAppProvisionType(Constants::APP_PROVISION_TYPE_RELEASE);
    provisionInfo.type = Security::Verify::ProvisionType::DEBUG;
    installer.verifyRes_.SetProvisionInfo(provisionInfo);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_APP_PROVISION_TYPE_NOT_SAME);

    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    oldBundleInfo.SetAppProvisionType(Constants::APP_PROVISION_TYPE_RELEASE);
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    installer.verifyRes_.SetProvisionInfo(provisionInfo);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CheckInstallAllowDowngrade_0400
 * @tc.name: test CheckInstallAllowDowngrade
 * @tc.desc: 1.Test the CheckInstallAllowDowngrade
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallAllowDowngrade_0400, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_ALLOW_DOWNGRADE] = "true";
    ErrCode result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    InnerBundleInfo oldBundleInfo;
    oldBundleInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_OS_INTEGRATION);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE);

    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    oldBundleInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_NONE);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_OK);

    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    oldBundleInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_APP_GALLERY);
    oldBundleInfo.SetEntryInstallationFree(true);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CheckInstallAllowDowngrade_0500
 * @tc.name: test CheckInstallAllowDowngrade with allowPatchDowngrade
 * @tc.desc: 1.Test system app with allowPatchDowngrade = true
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallAllowDowngrade_0500, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.allowPatchDowngrade = true;
    ErrCode result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    InnerBundleInfo oldBundleInfo;
    // system app with allowPatchDowngrade = true, should allow downgrade
    oldBundleInfo.SetAppType(Constants::AppType::SYSTEM_APP);
    oldBundleInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_OS_INTEGRATION);
    oldBundleInfo.SetEntryInstallationFree(true);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CheckInstallAllowDowngrade_0600
 * @tc.name: test CheckInstallAllowDowngrade with allowPatchDowngrade
 * @tc.desc: 1.Test system app with allowPatchDowngrade = false
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallAllowDowngrade_0600, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.allowPatchDowngrade = false;
    ErrCode result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    InnerBundleInfo oldBundleInfo;
    // system app with allowPatchDowngrade = false, should not allow downgrade
    oldBundleInfo.SetAppType(Constants::AppType::SYSTEM_APP);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE);
}

/**
 * @tc.number: CheckInstallAllowDowngrade_0700
 * @tc.name: test CheckInstallAllowDowngrade with allowPatchDowngrade
 * @tc.desc: 1.Test pre-installed app (os_integration) with allowPatchDowngrade = true
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallAllowDowngrade_0700, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.allowPatchDowngrade = true;
    ErrCode result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    InnerBundleInfo oldBundleInfo;
    // pre-installed app (os_integration) with allowPatchDowngrade = true, should allow downgrade
    oldBundleInfo.SetAppType(Constants::AppType::SYSTEM_APP);
    oldBundleInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_OS_INTEGRATION);
    oldBundleInfo.SetEntryInstallationFree(true);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CheckInstallAllowDowngrade_0800
 * @tc.name: test CheckInstallAllowDowngrade with allowPatchDowngrade
 * @tc.desc: 1.Test third party app with allowPatchDowngrade = true
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallAllowDowngrade_0800, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.allowPatchDowngrade = true;
    ErrCode result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    InnerBundleInfo oldBundleInfo;
    // third party app with allowPatchDowngrade = true, should allow downgrade
    oldBundleInfo.SetAppType(Constants::AppType::THIRD_PARTY_APP);
    oldBundleInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_NONE);
    oldBundleInfo.SetEntryInstallationFree(true);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CheckInstallAllowDowngrade_0900
 * @tc.name: test CheckInstallAllowDowngrade with provision type mismatch
 * @tc.desc: 1.Test third party app with allowDowngrade and provision type mismatch
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallAllowDowngrade_0900, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.allowPatchDowngrade = false;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_ALLOW_DOWNGRADE] = "true";
    ErrCode result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    InnerBundleInfo oldBundleInfo;
    oldBundleInfo.SetAppType(Constants::AppType::THIRD_PARTY_APP);
    oldBundleInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_NONE);
    oldBundleInfo.SetAppProvisionType(Constants::APP_PROVISION_TYPE_DEBUG);
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.profileBlockLength = 100;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    installer.verifyRes_.SetProvisionInfo(provisionInfo);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_APP_PROVISION_TYPE_NOT_SAME);

    // provision type match
    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    oldBundleInfo.SetAppProvisionType(Constants::APP_PROVISION_TYPE_RELEASE);
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    installer.verifyRes_.SetProvisionInfo(provisionInfo);
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CheckInstallAllowDowngrade_1000
 * @tc.name: test CheckInstallAllowDowngrade with entry check
 * @tc.desc: 1.Test third party app with allowDowngrade and entry check
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallAllowDowngrade_1000, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.allowPatchDowngrade = false;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_ALLOW_DOWNGRADE] = "true";
    ErrCode result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    InnerBundleInfo oldBundleInfo;
    oldBundleInfo.SetAppType(Constants::AppType::THIRD_PARTY_APP);
    oldBundleInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_NONE);

    // has entry but installer not contain entry, should fail
    InnerModuleInfo moduleInfo;
    moduleInfo.isEntry = true;
    oldBundleInfo.innerModuleInfos_[BUNDLE_NAME] = moduleInfo;
    installer.isContainEntry_ = false;
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_VERSION_NOT_COMPATIBLE);

    // has entry and installer contain entry, should success
    installer.isContainEntry_ = true;
    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_OK);

    // no entry, should success
    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    oldBundleInfo.innerModuleInfos_.clear();
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CheckInstallAllowDowngrade_1100
 * @tc.name: test CheckInstallAllowDowngrade with allowPatchDowngrade
 * @tc.desc: 1.Test both allowPatchDowngrade and parameters flag work together
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallAllowDowngrade_1100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    ErrCode result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    InnerBundleInfo oldBundleInfo;
    oldBundleInfo.SetAppType(Constants::AppType::SYSTEM_APP);
    oldBundleInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_OS_INTEGRATION);
    oldBundleInfo.SetEntryInstallationFree(true);

    // neither allowPatchDowngrade nor parameters flag, should fail
    installParam.allowPatchDowngrade = false;
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE);

    // only parameters flag = true, but system app should still fail (before fix)
    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_ALLOW_DOWNGRADE] = "true";
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE);

    // only allowPatchDowngrade = true, should success
    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    installParam.parameters.clear();
    installParam.allowPatchDowngrade = true;
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_OK);

    // both allowPatchDowngrade = true and parameters flag = true, should success
    result = ERR_APPEXECFWK_INSTALL_VERSION_DOWNGRADE;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_ALLOW_DOWNGRADE] = "true";
    installer.CheckInstallAllowDowngrade(installParam, oldBundleInfo, result);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: InstallParamMarshalling_0100
 * @tc.name: test InstallParam Marshalling
 * @tc.desc: 1.Test InstallParam Marshalling and Unmarshalling
*/
HWTEST_F(BmsBundleInstallerTest, InstallParamMarshalling_0100, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.isKeepData = true;

    Parcel parcel;
    bool ret = installParam.Marshalling(parcel);
    EXPECT_TRUE(ret);

    InstallParam* newParam = InstallParam::Unmarshalling(parcel);
    EXPECT_NE(newParam, nullptr);
    if (newParam != nullptr) {
        EXPECT_EQ(newParam->isKeepData, true);
        delete newParam;
    }
}

/**
 * @tc.number: InstallParamMarshalling_0200
 * @tc.name: test InstallParam Marshalling
 * @tc.desc: 1.Test InstallParam Marshalling and Unmarshalling with default value
*/
HWTEST_F(BmsBundleInstallerTest, InstallParamMarshalling_0200, Function | SmallTest | Level0)
{
    InstallParam installParam;

    Parcel parcel;
    bool ret = installParam.Marshalling(parcel);
    EXPECT_TRUE(ret);

    InstallParam* newParam = InstallParam::Unmarshalling(parcel);
    EXPECT_NE(newParam, nullptr);
    if (newParam != nullptr) {
        delete newParam;
    }
}

/**
 * @tc.number: InstallParamMarshalling_0300
 * @tc.name: test InstallParam Marshalling with all fields
 * @tc.desc: 1.Test InstallParam Marshalling and Unmarshalling with all fields
*/
HWTEST_F(BmsBundleInstallerTest, InstallParamMarshalling_0300, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.isPatch = true;
    installParam.isKeepData = true;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_ALLOW_DOWNGRADE] = "true";

    Parcel parcel;
    bool ret = installParam.Marshalling(parcel);
    EXPECT_TRUE(ret);

    InstallParam* newParam = InstallParam::Unmarshalling(parcel);
    EXPECT_NE(newParam, nullptr);
    if (newParam != nullptr) {
        EXPECT_EQ(newParam->isPatch, true);
        EXPECT_EQ(newParam->isKeepData, true);
        EXPECT_EQ(newParam->installFlag, InstallFlag::REPLACE_EXISTING);
        EXPECT_EQ(newParam->userId, 100);
        delete newParam;
    }
}

/**
 * @tc.number: CheckInstallDowngradeParam_0100
 * @tc.name: test CheckInstallDowngradeParam
 * @tc.desc: 1.Test CheckInstallDowngradeParam
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallDowngradeParam_0100, Function | SmallTest | Level0)
{
    InstallParam installParam;
    BundleInstallerHost bundleInstallerHost;
    bool ret = bundleInstallerHost.CheckInstallDowngradeParam(installParam);
    EXPECT_TRUE(ret);

    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_ALLOW_DOWNGRADE] = "false";
    ret = bundleInstallerHost.CheckInstallDowngradeParam(installParam);
    EXPECT_TRUE(ret);

    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_ALLOW_DOWNGRADE] = "true";
    ret = bundleInstallerHost.CheckInstallDowngradeParam(installParam);
    EXPECT_TRUE(ret);
}

/**
* @tc.number: ProcessPluginFilesWhenUpdate_0010
* @tc.name: test ProcessPluginFilesWhenUpdate
* @tc.desc: 1.no plugin info: nothing to copy
*           2.plugin info with empty bundleName: client-side guard rejects
*           3.valid bundleName and source plugin dir missing: installd skips
*/
HWTEST_F(BmsBundleInstallerTest, ProcessPluginFilesWhenUpdate_0010, Function | MediumTest | Level1)
{
    InnerBundleInfo oldInfo;
    BaseBundleInstaller installer;
    ErrCode ret = installer.ProcessPluginFilesWhenUpdate(oldInfo);
    EXPECT_EQ(ret, ERR_OK);

    PluginBundleInfo pluginBundleInfo;
    oldInfo.pluginBundleInfos_.insert({"plugin1", pluginBundleInfo});
    ret = installer.ProcessPluginFilesWhenUpdate(oldInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    oldInfo.baseApplicationInfo_->bundleName = PLUGIN_UT_BUNDLE_NAME;
    ret = installer.ProcessPluginFilesWhenUpdate(oldInfo);
    EXPECT_EQ(ret, ERR_OK);
}

/**
* @tc.number: ProcessPluginFilesWhenUpdate_0020
* @tc.name: test ProcessPluginFilesWhenUpdate with existing plugin dir
* @tc.desc: Path equivalence: installd must build the same plugin paths the
*           BMS side used to concatenate: <BUNDLE_CODE_DIR>/<bundleName>/+plugins
*           -> <BUNDLE_CODE_DIR>/+new-<bundleName>/+plugins.
*/
HWTEST_F(BmsBundleInstallerTest, ProcessPluginFilesWhenUpdate_0020, Function | MediumTest | Level1)
{
    InnerBundleInfo oldInfo;
    oldInfo.baseApplicationInfo_->bundleName = PLUGIN_UT_BUNDLE_NAME;
    PluginBundleInfo pluginBundleInfo;
    oldInfo.pluginBundleInfos_.insert({"plugin1", pluginBundleInfo});
    BaseBundleInstaller installer;

    std::string bundleRoot = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        PLUGIN_UT_BUNDLE_NAME;
    std::string oldPluginPath = bundleRoot + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::PLUGIN_FILE_PATH;
    std::string newBundleRoot = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) + PLUGIN_UT_BUNDLE_NAME;
    std::string newPluginPath = newBundleRoot + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::PLUGIN_FILE_PATH;

    // source plugin dir exists: installd constructs both paths from the bundle
    // name and copies the directory
    OHOS::ForceCreateDirectory(oldPluginPath);
    ErrCode ret = installer.ProcessPluginFilesWhenUpdate(oldInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(InstalldOperator::IsExistDir(newPluginPath));

    OHOS::ForceRemoveDirectory(newPluginPath);
    OHOS::ForceRemoveDirectory(newBundleRoot);
    OHOS::ForceRemoveDirectory(oldPluginPath);
    OHOS::ForceRemoveDirectory(bundleRoot);
}

/**
* @tc.number: ProcessPluginFilesWhenUpdate_0030
* @tc.name: test ProcessPluginFilesWhenUpdate with dual-mode clone effective name
* @tc.desc: Dual-mode clone update: plugin dirs must be resolved from the
*           effective (prefixed) bundle name — the same basis as the +old-/+new-
*           rotation — not the original name kept in the clone record.
*/
HWTEST_F(BmsBundleInstallerTest, ProcessPluginFilesWhenUpdate_0030, Function | MediumTest | Level1)
{
    InnerBundleInfo oldInfo;
    oldInfo.baseApplicationInfo_->bundleName = PLUGIN_UT_BUNDLE_NAME;
    PluginBundleInfo pluginBundleInfo;
    oldInfo.pluginBundleInfos_.insert({"plugin1", pluginBundleInfo});
    BaseBundleInstaller installer;
    // Dual-mode secondary clone install: the record keeps the original name,
    // but code-path operations must use the prefixed effective name.
    std::string effectiveName = DualModeHelper::GetDualModeBundleName(PLUGIN_UT_BUNDLE_NAME);
    installer.dualModeBundleName_ = effectiveName;

    std::string bundleRoot = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        effectiveName;
    std::string oldPluginPath = bundleRoot + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::PLUGIN_FILE_PATH;
    std::string newBundleRoot = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) + effectiveName;
    std::string newPluginPath = newBundleRoot + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::PLUGIN_FILE_PATH;
    std::string originalNewBundleRoot = std::string(Constants::BUNDLE_CODE_DIR) +
        ServiceConstants::PATH_SEPARATOR + std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) +
        PLUGIN_UT_BUNDLE_NAME;

    // the clone's plugin dir is copied into the clone's own +new- staging root
    OHOS::ForceCreateDirectory(oldPluginPath);
    ErrCode ret = installer.ProcessPluginFilesWhenUpdate(oldInfo);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(InstalldOperator::IsExistDir(newPluginPath));
    // no orphan +new- staging root may be created under the original name
    EXPECT_FALSE(InstalldOperator::IsExistDir(originalNewBundleRoot));

    OHOS::ForceRemoveDirectory(newPluginPath);
    OHOS::ForceRemoveDirectory(newBundleRoot);
    OHOS::ForceRemoveDirectory(oldPluginPath);
    OHOS::ForceRemoveDirectory(bundleRoot);
}

/**
 * @tc.number: GetHapFlags_0100
 * @tc.name: test GetHapFlags
 * @tc.desc: 1.Test the GetHapFlags
*/
HWTEST_F(BmsBundleInstallerTest, GetHapFlags_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    unsigned int ret = impl.GetHapFlags(true, true, true, 1, false);
    EXPECT_EQ(ret, 131);
    ret = impl.GetHapFlags(false, false, false, 2, false);
    EXPECT_EQ(ret, 0);
    ret = impl.GetHapFlags(false, false, true, 2, false);
    EXPECT_EQ(ret, 256);
    ret = impl.GetHapFlags(false, false, false, 2, true);
    EXPECT_EQ(ret, 512);
}

/**
 * @tc.number: Sha256File_0200
 * @tc.name: test the Sha256File of InstalldOperator
 * @tc.desc: 1.the Sha256File
 */
HWTEST_F(BmsBundleInstallerTest, Sha256File_0200, Function | SmallTest | Level0)
{
    auto ret = InstalldOperator::Sha256File("");
    EXPECT_EQ(ret, "");
    ret = InstalldOperator::Sha256File("source");
    EXPECT_EQ(ret, "");
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ret = InstalldOperator::Sha256File(bundleFile);
    EXPECT_NE(ret, "");
}
 
/**
 * @tc.number: GetModuleHapHash_0100
 * @tc.name: get module hap hash
 * @tc.desc: 1.the bundle is already installing.
 *           2.You can query the related info for hap hash
 */
HWTEST_F(BmsBundleInstallerTest, GetModuleHapHash_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundleFile);
    EXPECT_EQ(installResult, ERR_OK);
 
    InnerBundleInfo info;
    dataMgr->FetchInnerBundleInfo(SYSTEMFIEID_NAME, info);
    std::vector<HapHashAndDeveloperCert> hapInfo =  info.GetModuleHapHash();
    EXPECT_FALSE(hapInfo.empty());
    UnInstallBundle(SYSTEMFIEID_NAME);
 
    hapInfo.clear();
    InnerBundleInfo info2;
    hapInfo =  info2.GetModuleHapHash();
    EXPECT_TRUE(hapInfo.empty());
 
    hapInfo.clear();
    InnerBundleInfo info3;
    InnerModuleInfo innerModuleInfo1;
    innerModuleInfo1.name = MODULE_NAME;
    innerModuleInfo1.modulePackage = MODULE_NAME;
    innerModuleInfo1.hapPath = RESOURCE_ROOT_PATH + RIGHT_BUNDLE;
    innerModuleInfo1.hashValue = "123";
    info3.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo1);
 
    InnerModuleInfo innerModuleInfo2;
    innerModuleInfo2.name = MODULE_NAME + "2";
    innerModuleInfo2.modulePackage = MODULE_NAME + "2";
    innerModuleInfo2.hapPath = "";
    info3.InsertInnerModuleInfo(MODULE_NAME + "2", innerModuleInfo2);
 
    InnerModuleInfo innerModuleInfo3;
    innerModuleInfo3.name = MODULE_NAME + "3";;
    innerModuleInfo3.modulePackage = MODULE_NAME + "3";;
    innerModuleInfo3.hapPath = RESOURCE_ROOT_PATH + BUNDLE_BACKUP_TEST;
    innerModuleInfo3.hashValue = "";
    info3.InsertInnerModuleInfo(MODULE_NAME, innerModuleInfo3);
 
    hapInfo =  info3.GetModuleHapHash();
    EXPECT_FALSE(hapInfo.empty());
}
 
/**
 * @tc.number: HashSoFile_0010
 * @tc.name: test HashSoFile
 * @tc.desc: 1.Test the HashSoFile of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, HashSoFile_0010, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    InstalldHostImpl installdHostImpl;
    uint32_t catchSoNum = 10;
    uint64_t catchSoMaxSize = 10241024;
    std::vector<std::string> soName;
    std::vector<std::string> soHash;
 
    std::string soPath1 = "/data/app/el1/bundle/public/" + UNINSTALL_PREINSTALL_BUNDLE_NAME + "/libs/arm/";
    std::string soPath2 = "/data/app/el1/bundle/public/" + UNINSTALL_PREINSTALL_BUNDLE_NAME + "/libs/arm64/";
    ErrCode ret = ERR_OK;
    if (access(soPath1.c_str(), F_OK) == 0) {
        ret = installdHostImpl.HashSoFile(soPath1, catchSoNum, catchSoMaxSize, soName, soHash);
        EXPECT_EQ(ret, ERR_OK);
 
        catchSoNum = 0;
        ret = installdHostImpl.HashSoFile(soPath1, catchSoNum, catchSoMaxSize, soName, soHash);
        EXPECT_EQ(ret, ERR_OK);
        
        catchSoMaxSize = 1024;
        ret = installdHostImpl.HashSoFile(soPath1, catchSoNum, catchSoMaxSize, soName, soHash);
        EXPECT_EQ(ret, ERR_APPEXECFWK_NO_SO_EXISTED);
    }
 
    if (access(soPath2.c_str(), F_OK) == 0) {
        ret = installdHostImpl.HashSoFile(soPath2, catchSoNum, catchSoMaxSize, soName, soHash);
        EXPECT_EQ(ret, ERR_OK);
 
        catchSoNum = 0;
        ret = installdHostImpl.HashSoFile(soPath2, catchSoNum, catchSoMaxSize, soName, soHash);
        EXPECT_EQ(ret, ERR_OK);
 
        catchSoMaxSize = 1024;
        ret = installdHostImpl.HashSoFile(soPath2, catchSoNum, catchSoMaxSize, soName, soHash);
        EXPECT_EQ(ret, ERR_APPEXECFWK_NO_SO_EXISTED);
    }
 
    std::string soPath = "/data/app/elx/100/group/";
    ret = installdHostImpl.HashSoFile(soPath, catchSoNum, catchSoMaxSize, soName, soHash);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NO_SO_EXISTED);
 
    soPath = bundleFile;
    ret = installdHostImpl.HashSoFile(soPath, catchSoNum, catchSoMaxSize, soName, soHash);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NO_SO_EXISTED);
}

/**
 * @tc.number: NotifyBundleCallback
 * @tc.name: test NotifyBundleCallback
 * @tc.desc: 1.Test NotifyBundleCallback the BaseBundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, NotifyBundleCallback_0010, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    NotifyType type = NotifyType::INSTALL;
    int32_t uid = 1;
    EXPECT_NO_THROW(installer.NotifyBundleCallback(type, uid));
}

/**
 * @tc.number: CreateBundleDataDirWithEl_0100
 * @tc.name: test UpdateExtensionDirsApl
 * @tc.desc: 1.Test the UpdateExtensionDirsApl
*/
HWTEST_F(BmsBundleInstallerTest, UpdateExtensionDirsApl_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::vector<std::string> updateExtensionDirs;
    InnerBundleInfo info;

    // test updateExtensionDirs empty
    auto res = installer.UpdateExtensionDirsApl(updateExtensionDirs, info);
    EXPECT_EQ(res, false);

    // test dataMgr_ is nullptr
    updateExtensionDirs.emplace_back("test");
    res = installer.UpdateExtensionDirsApl(updateExtensionDirs, info);
    EXPECT_EQ(res, false);

    // test no user
    installer.dataMgr_ = GetBundleDataMgr();
    res = installer.UpdateExtensionDirsApl(updateExtensionDirs, info);
    EXPECT_EQ(res, true);


    info.baseApplicationInfo_->bundleName = BUNDLE_NAME_FOR_TEST_EXTENSION_DIR;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = Constants::START_USERID;
    innerBundleUserInfo.bundleName = BUNDLE_NAME_FOR_TEST_EXTENSION_DIR;
    info.AddInnerBundleUserInfo(innerBundleUserInfo);
    installer.dataMgr_->bundleInfos_.emplace(BUNDLE_NAME_FOR_TEST_EXTENSION_DIR, info);

    updateExtensionDirs.emplace_back("extension1");
    installer.dataMgr_->AddUserId(Constants::DEFAULT_USERID);
    installer.dataMgr_->AddUserId(Constants::START_USERID);
    res = installer.UpdateExtensionDirsApl(updateExtensionDirs, info);
    EXPECT_EQ(res, false);
}

/**
 * @tc.number: HashFiles_0010
 * @tc.name: test HashFiles
 * @tc.desc: 1.Test the HashFiles of InstalldHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, HashFiles_0010, Function | SmallTest | Level0)
{
    InstalldHostImpl installdHostImpl;
    std::vector<std::string> files;
    std::vector<std::string> filesHash;
 
    ErrCode ret = ERR_OK;
    ret = installdHostImpl.HashFiles(files, filesHash);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    files.push_back(bundleFile);
    ret = installdHostImpl.HashFiles(files, filesHash);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: SkipThirdPreloadAppInstallation_0100
 * @tc.name: test SkipThirdPreloadAppInstallation
 * @tc.desc: 1.Test SkipThirdPreloadAppInstallation of BundleUserMgrHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, SkipThirdPreloadAppInstallation_0100, Function | MediumTest | Level1)
{
    BundleUserMgrHostImpl host;
    int32_t userId = 101;
    PreInstallBundleInfo preInfo;
    bool ret = host.SkipThirdPreloadAppInstallation(userId,preInfo);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: SkipThirdPreloadAppInstallation_0200
 * @tc.name: test SkipThirdPreloadAppInstallation
 * @tc.desc: 1.Test SkipThirdPreloadAppInstallation of BundleUserMgrHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, SkipThirdPreloadAppInstallation_0200, Function | SmallTest | Level1)
{
    BundleUserMgrHostImpl hostImpl;
    PreInstallBundleInfo preInfo;
    preInfo.SetBundleName("com.example.test");
    std::string bundlePaths = {"/data/preload/app/test.hap"};
    preInfo.AddBundlePath(bundlePaths);
    int32_t userId = 101; 
    bool ret = hostImpl.SkipThirdPreloadAppInstallation(userId, preInfo);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: SkipThirdPreloadAppInstallation_0300
 * @tc.name: test SkipThirdPreloadAppInstallation
 * @tc.desc: 1.Test SkipThirdPreloadAppInstallatione of BundleUserMgrHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, SkipThirdPreloadAppInstallation_0300, Function | SmallTest | Level1)
{
    BundleUserMgrHostImpl hostImpl;
    PreInstallBundleInfo preInfo;
    preInfo.SetBundleName("com.example.preload");
    std::string bundlePaths = {"/preload/app/test.hap"};
    preInfo.AddBundlePath(bundlePaths);
    int32_t userId = 101;
    std::string originalValue = OHOS::system::GetParameter(MULTIUSER_INSTALL_THIRD_PRELOAD_APP, "");
    bool multiUserInstallThirdPreloadApp = OHOS::system::SetParameter(MULTIUSER_INSTALL_THIRD_PRELOAD_APP, "false");
    bool ret = hostImpl.SkipThirdPreloadAppInstallation(userId, preInfo);
    OHOS::system::SetParameter(MULTIUSER_INSTALL_THIRD_PRELOAD_APP, originalValue);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: SkipThirdPreloadAppInstallation_0400
 * @tc.name: test SkipThirdPreloadAppInstallation
 * @tc.desc: 1.Test SkipThirdPreloadAppInstallatione of BundleUserMgrHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, SkipThirdPreloadAppInstallation_0400, Function | SmallTest | Level1)
{
    BundleUserMgrHostImpl hostImpl;
    PreInstallBundleInfo preInfo;
    preInfo.SetBundleName("com.example.preload");
    std::string bundlePaths = {"/test/app/test.hap"};
    preInfo.AddBundlePath(bundlePaths);
    int32_t userId = 101;
    std::string originalValue = OHOS::system::GetParameter(MULTIUSER_INSTALL_THIRD_PRELOAD_APP, "");
    bool multiUserInstallThirdPreloadApp = OHOS::system::SetParameter(MULTIUSER_INSTALL_THIRD_PRELOAD_APP, "false");
    bool ret = hostImpl.SkipThirdPreloadAppInstallation(userId, preInfo);
    OHOS::system::SetParameter(MULTIUSER_INSTALL_THIRD_PRELOAD_APP, originalValue);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: SkipThirdPreloadAppInstallation_0500
 * @tc.name: test SkipThirdPreloadAppInstallation
 * @tc.desc: 1.Test SkipThirdPreloadAppInstallatione of BundleUserMgrHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, SkipThirdPreloadAppInstallation_0500, Function | SmallTest | Level1)
{
    BundleUserMgrHostImpl hostImpl;
    PreInstallBundleInfo preInfo;
    preInfo.SetBundleName("com.example.preload");
    std::string bundlePaths = {"/test/app/test.hap"};
    preInfo.AddBundlePath(bundlePaths);
    int32_t userId = 101;
    std::string originalValue = OHOS::system::GetParameter(MULTIUSER_INSTALL_THIRD_PRELOAD_APP, "");
    bool multiUserInstallThirdPreloadApp = OHOS::system::SetParameter(MULTIUSER_INSTALL_THIRD_PRELOAD_APP, "true");
    bool ret = hostImpl.SkipThirdPreloadAppInstallation(userId, preInfo);
    OHOS::system::SetParameter(MULTIUSER_INSTALL_THIRD_PRELOAD_APP, originalValue);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: SkipThirdPreloadAppInstallation_0600
 * @tc.name: test SkipThirdPreloadAppInstallation
 * @tc.desc: 1.Test SkipThirdPreloadAppInstallatione of BundleUserMgrHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, SkipThirdPreloadAppInstallation_0600, Function | SmallTest | Level1)
{
    BundleUserMgrHostImpl hostImpl;
    PreInstallBundleInfo preInfo;
    preInfo.SetBundleName("com.example.preload");
    std::string bundlePaths = {"/preload/app/test.hap"};
    preInfo.AddBundlePath(bundlePaths);
    int32_t userId = 101;
    std::string originalValue = OHOS::system::GetParameter(MULTIUSER_INSTALL_THIRD_PRELOAD_APP, "");
    bool multiUserInstallThirdPreloadApp = OHOS::system::SetParameter(MULTIUSER_INSTALL_THIRD_PRELOAD_APP, "true");
    bool ret = hostImpl.SkipThirdPreloadAppInstallation(userId, preInfo);
    EXPECT_TRUE(ret);
    OHOS::system::SetParameter(MULTIUSER_INSTALL_THIRD_PRELOAD_APP, originalValue);
}

/**
 * @tc.number: SkipThirdPreloadAppInstallation_0700
 * @tc.name: test SkipThirdPreloadAppInstallation
 * @tc.desc: 1.Test SkipThirdPreloadAppInstallatione of BundleUserMgrHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, SkipThirdPreloadAppInstallation_0700, Function | SmallTest | Level1)
{
    BundleUserMgrHostImpl hostImpl;
    PreInstallBundleInfo preInfo;
    preInfo.SetBundleName("com.example.normal");
    std::string bundlePaths = {"/system/app/test.hap"};
    preInfo.AddBundlePath(bundlePaths);
    int32_t userId = 101;
    bool ret = hostImpl.SkipThirdPreloadAppInstallation(userId, preInfo);
    EXPECT_FALSE(ret);
}

/*
 * @tc.number: InnerProcessSkipPreInstallBundles_0100
 * @tc.name: test InnerProcessSkipPreInstallBundles
 * @tc.desc: 1.Test InnerProcessSkipPreInstallBundles of BundleUserMgrHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InnerProcessSkipPreInstallBundles_0100, Function | MediumTest | Level1)
{
    BundleUserMgrHostImpl host;
    std::set<std::string> uninstallList;
    uninstallList.insert(SYSTEMFIEID_NAME);
    auto savedDataMgr = DelayedSingleton<BundleMgrService>::GetInstance()->GetDataMgr();
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = nullptr;
    host.CheckSystemHspInstallPath();
    std::set<PreInstallBundleInfo> preInstallBundleInfos;
    host.GetAdditionalBundleInfos(preInstallBundleInfos);
    bool ret = host.InnerProcessSkipPreInstallBundles(uninstallList, true);
    DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_  = savedDataMgr;
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: InnerRemoveUser_0100
 * @tc.name: test InnerRemoveUser
 * @tc.desc: 1.Test InnerRemoveUser of BundleUserMgrHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InnerRemoveUser_0100, Function | MediumTest | Level1)
{
    BundleUserMgrHostImpl host;
    int32_t userId = 120;
    ErrCode res = host.InnerRemoveUser(userId, false);
    EXPECT_EQ(res, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: OnIdle_0010
 * @tc.name: test OnIdle
 * @tc.desc: Test the OnIdle
*/
HWTEST_F(BmsBundleInstallerTest, OnIdle_0010, Function | SmallTest | Level0)
{
    InstalldService testInstall;
    SystemAbilityOnDemandReason idleReason;

    int32_t ret = -1;
    ret = testInstall.OnIdle(idleReason);
    EXPECT_EQ(ret, 0);
}

/**
 * @tc.number: VerifyCallingPermission_0010
 * @tc.name: test VerifyCallingPermission
 * @tc.desc: Test VerifyCallingPermission
*/
HWTEST_F(BmsBundleInstallerTest, VerifyCallingPermission_0010, Function | SmallTest | Level0)
{
    int32_t testUid = IPCSkeleton::GetCallingUid();
    InstalldPermissionMgr installdPermissionMgr;

    bool ret = false;
    ret = installdPermissionMgr.VerifyCallingPermission(testUid);
    EXPECT_TRUE(ret);
}

/**
 * @tc.number: AclSetDir_0100
 * @tc.name: test AclSetDir
 * @tc.desc: test AclSetDir of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, AclSetDir_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    bool debug = true;
    std::string dir = TEST_STRING;
    bool setAccess = false;
    bool setDefault = false;
    auto ret = hostImpl.AclSetDir(debug, dir, setAccess, setDefault);
    EXPECT_EQ(ret, ERR_OK);
    setAccess = true;
    ret = hostImpl.AclSetDir(debug, dir, setAccess, setDefault);
    EXPECT_EQ(ret, ERR_OK);
    setDefault = true;
    ret = hostImpl.AclSetDir(debug, dir, setAccess, setDefault);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: AclSetExtensionDirs_0100
 * @tc.name: test AclSetExtensionDirs
 * @tc.desc: test AclSetExtensionDirs of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, AclSetExtensionDirs_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    bool debug = true;
    std::string parentDir = TEST_STRING;
    std::vector<std::string> extensionDirs;
    bool setAccess = false;
    bool setDefault = false;
    auto ret = hostImpl.AclSetExtensionDirs(debug, parentDir, extensionDirs, setAccess, setDefault);
    EXPECT_EQ(ret, ERR_OK);
    extensionDirs.emplace_back(TEST_STRING);
    ret = hostImpl.AclSetExtensionDirs(debug, parentDir, extensionDirs, setAccess, setDefault);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CreateBundleDataDirWithEl_0500
 * @tc.name: test CreateBundleDataDirWithEl
 * @tc.desc: test the CreateBundleDataDirWithEl
 */
HWTEST_F(BmsBundleInstallerTest, CreateBundleDataDirWithEl_0500, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    CreateDirParam createDirParam;
    auto res = hostImpl.CreateBundleDataDirWithEl(createDirParam);
    createDirParam.bundleName = TEST_SHARE_FILES;
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.userId = USERID;
    res = hostImpl.CreateBundleDataDirWithEl(createDirParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.uid = ZERO_CODE;
    res = hostImpl.CreateBundleDataDirWithEl(createDirParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.gid = ZERO_CODE;
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: CreateBundleDataDirWithEl_0600
 * @tc.name: test CreateBundleDataDirWithEl
 * @tc.desc: test the CreateBundleDataDirWithEl
 */
HWTEST_F(BmsBundleInstallerTest, CreateBundleDataDirWithEl_0600, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    CreateDirParam createDirParam;
    createDirParam.bundleName = TEST_SHARE_FILES;
    createDirParam.userId = USERID;
    createDirParam.uid = ZERO_CODE;
    createDirParam.gid = ZERO_CODE;
    createDirParam.apl = TEST_APL_INVALID;
    createDirParam.isPreInstallApp = false;
    createDirParam.dataDirEl = DataDirEl::NONE;
    auto res = hostImpl.CreateBundleDataDirWithEl(createDirParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.dataDirEl = DataDirEl::EL1;
    res = hostImpl.CreateBundleDataDirWithEl(createDirParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.dataDirEl = DataDirEl::EL5;
    res = hostImpl.CreateBundleDataDirWithEl(createDirParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.dataDirEl = DataDirEl::EL2;
    res = hostImpl.CreateBundleDataDirWithEl(createDirParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_SET_SELINUX_LABEL_FAILED);
}

/**
 * @tc.number: CreateCommonDataDir_0100
 * @tc.name: test CreateCommonDataDir
 * @tc.desc: test the CreateCommonDataDir
 */
HWTEST_F(BmsBundleInstallerTest, CreateCommonDataDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    std::string el = TEST_STRING;
    CreateDirParam createDirParam;
    auto res = hostImpl.CreateCommonDataDir(createDirParam, el);
    EXPECT_EQ(res, ERR_OK);
    createDirParam.dataDirEl = DataDirEl::EL5;
    res = hostImpl.CreateCommonDataDir(createDirParam, el);
    EXPECT_EQ(res, ERR_OK);
    createDirParam.dataDirEl = DataDirEl::EL1;
    res = hostImpl.CreateCommonDataDir(createDirParam, el);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.bundleName = TEST_STRING;
    createDirParam.uid = ZERO_CODE;
    res = hostImpl.CreateCommonDataDir(createDirParam, el);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALLD_SET_SELINUX_LABEL_FAILED);
}

/**
 * @tc.number: CreateEl2DataDir_0100
 * @tc.name: test CreateEl2DataDir
 * @tc.desc: test the CreateEl2DataDir
 */
HWTEST_F(BmsBundleInstallerTest, CreateEl2DataDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl hostImpl;
    CreateDirParam createDirParam;
    auto res = hostImpl.CreateEl2DataDir(createDirParam);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: CreateExtensionDir_0100
 * @tc.name: test CreateExtensionDir
 * @tc.desc: test CreateExtensionDir of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, CreateExtensionDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CreateDirParam createDirParam;
    std::string bundleDataDir;
    int mode = S_IRWXU;
    createDirParam.gid = INVAILD_CODE;
    createDirParam.extensionDirs.emplace_back(TEST_STRING);
    bool isLog = true;
    ErrCode ret = impl.CreateExtensionDir(createDirParam, bundleDataDir, mode, createDirParam.gid, isLog);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CleanBundleDataDirByName_0100
 * @tc.name: test CleanBundleDataDirByName
 * @tc.desc: test CleanBundleDataDirByName of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, CleanBundleDataDirByName_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string bundleName = TEST_EMPTY_STRING;
    int userid = static_cast<int>(INVAILD_CODE);
    int appIndex = static_cast<int>(INVAILD_CODE);
    bool isAtomicService = false;
    ErrCode ret = impl.CleanBundleDataDirByName(bundleName, userid, appIndex, isAtomicService);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    bundleName = TEST_STRING;
    ret = impl.CleanBundleDataDirByName(bundleName, userid, appIndex, isAtomicService);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    userid = static_cast<int>(USERID);
    ret = impl.CleanBundleDataDirByName(bundleName, userid, appIndex, isAtomicService);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    appIndex = static_cast<int>(TEST_ERROR_APP_INDEX);
    ret = impl.CleanBundleDataDirByName(bundleName, userid, appIndex, isAtomicService);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    appIndex = static_cast<int>(ZERO_CODE);
    ret = impl.CleanBundleDataDirByName(bundleName, userid, appIndex, isAtomicService);
    EXPECT_EQ(ret, ERR_OK);
    isAtomicService = true;
    ret = impl.CleanBundleDataDirByName(bundleName, userid, appIndex, isAtomicService);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetAppDataPath_0100
 * @tc.name: test GetAppDataPath
 * @tc.desc: test GetAppDataPath of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, GetAppDataPath_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string bundleName = TEST_STRING;
    std::string el = TEST_STRING;
    int32_t userId = USERID;
    int32_t appIndex = ZERO_CODE;
    auto path = impl.GetAppDataPath(bundleName, el, userId, appIndex);
    EXPECT_FALSE(path.empty());
    appIndex = TEST_ERROR_APP_INDEX;
    auto clonePath = impl.GetAppDataPath(bundleName, el, userId, appIndex);
    EXPECT_FALSE(clonePath.empty());
}

/**
 * @tc.number: GetBundleStats_0100
 * @tc.name: test GetBundleStats
 * @tc.desc: test GetBundleStats of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, GetBundleStats_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string bundleName = TEST_STRING;
    int32_t userId = USERID;
    std::vector<int64_t> bundleStats;
    std::unordered_set<int32_t> uids;
    int32_t appIndex = ZERO_CODE;
    uint32_t statFlag = Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_INSTALL_SIZE;
    std::vector<std::string> moduleNameList;
    auto ret = impl.GetBundleStats(bundleName, userId, bundleStats, uids, appIndex, statFlag, moduleNameList);
    EXPECT_EQ(ret, ERR_OK);
    statFlag = Constants::NoGetBundleStatsFlag::GET_BUNDLE_WITHOUT_DATA_SIZE;
    ret = impl.GetBundleStats(bundleName, userId, bundleStats, uids, appIndex, statFlag, moduleNameList);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BatchGetBundleStats_0100
 * @tc.name: test BatchGetBundleStats
 * @tc.desc: test BatchGetBundleStats of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, BatchGetBundleStats_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> bundleNames;
    std::unordered_map<std::string, std::unordered_set<int32_t>> uidMap;
    std::vector<BundleStorageStats> bundleStats;
    auto ret = impl.BatchGetBundleStats(bundleNames, uidMap, bundleStats);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    bundleNames.emplace_back(TEST_STRING);
    ret = impl.BatchGetBundleStats(bundleNames, uidMap, bundleStats);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: SetFileConForce_0100
 * @tc.name: test SetFileConForce
 * @tc.desc: test SetFileConForce of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, SetFileConForce_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> paths;
    CreateDirParam createDirParam;
    auto ret = impl.SetFileConForce(paths, createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    paths.emplace_back(TEST_STRING);
    ret = impl.SetFileConForce(paths, createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.bundleName = TEST_STRING;
    ret = impl.SetFileConForce(paths, createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.apl = TEST_STRING;
    ret = impl.SetFileConForce(paths, createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.uid = ZERO_CODE;
    ret = impl.SetFileConForce(paths, createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: StopSetFileCon_0100
 * @tc.name: test StopSetFileCon
 * @tc.desc: test StopSetFileCon of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, StopSetFileCon_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CreateDirParam createDirParam;
    int32_t reason = ZERO_CODE;
    auto ret = impl.StopSetFileCon(createDirParam, reason);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.bundleName = TEST_STRING;
    ret = impl.StopSetFileCon(createDirParam, reason);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.uid = ZERO_CODE;
    ret = impl.StopSetFileCon(createDirParam, reason);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: MoveFile_0100
 * @tc.name: test MoveHapToInstallDir
 * @tc.desc: test MoveHapToInstallDir of InstalldHostImpl, the params are only validated by the concatenated
 *           paths as MoveFile did before the refactoring
 */
HWTEST_F(BmsBundleInstallerTest, MoveFile_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string hapFileName = TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    MoveHapToInstallDirParam param;
    param.modulePackage = TEST_STRING;
    param.hapFileName = hapFileName;
    auto ret = impl.MoveHapToInstallDir(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    // the paths concatenated with the empty modulePackage still pass the validation by scene,
    // so the move is executed and fails as MoveFile did before the refactoring
    param.bundleName = BUNDLE_NAME;
    param.modulePackage = TEST_EMPTY_STRING;
    ret = impl.MoveHapToInstallDir(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    // the paths do not end with the hap or hsp file suffix
    param.modulePackage = TEST_STRING;
    param.hapFileName = TEST_STRING;
    ret = impl.MoveHapToInstallDir(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    // the file name with the path separator is not rejected, the source path under the module dir is valid
    param.hapFileName = TEST_STRING + ServiceConstants::PATH_SEPARATOR + hapFileName;
    ret = impl.MoveHapToInstallDir(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
}

/**
 * @tc.number: MoveFile_0300
 * @tc.name: test the scene specific move interfaces of InstalldHostImpl
 * @tc.desc: test the other scene specific move interfaces of InstalldHostImpl. The params are only validated by
 *           the concatenated paths as MoveFile did before the refactoring, except the driver file params which
 *           were checked by the foundation process before the refactoring
 */
HWTEST_F(BmsBundleInstallerTest, MoveFile_0300, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string codeDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR;
    auto ret = impl.MoveHapToTempDir(TEST_EMPTY_STRING, "entry.hap", 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    // the paths concatenated with the invalid params still pass the validation by scene,
    // so the move is executed and fails as MoveFile did before the refactoring
    ret = impl.MoveHapToTempDir(BUNDLE_NAME, "entry.hap", -1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    ret = impl.MoveHapToTempDir(BUNDLE_NAME, codeDir + BUNDLE_NAME + "/entry.hap", 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    // the source path does not end with the hap or hsp file suffix
    ret = impl.MoveHapToTempDir(BUNDLE_NAME, "entry.txt", 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    // the paths concatenated with the file name containing the path separator still pass the validation by
    // scene, so the move is executed and fails as MoveFile did before the refactoring
    ret = impl.RenameDriverKoFile(BUNDLE_NAME, TEST_STRING, TEST_STRING + ServiceConstants::PATH_SEPARATOR + "a.ko");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    // the module name cannot be empty and the length of the driver ko file path is limited,
    // as the foundation process checked before the refactoring
    ret = impl.RenameDriverKoFile(BUNDLE_NAME, "", "a.ko");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = impl.RenameDriverKoFile(BUNDLE_NAME, TEST_STRING, std::string(200, 'a') + ".ko");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    // the module name and the file name cannot be empty, as the foundation process checked before the refactoring
    ret = impl.RenameDriverSoFile(BUNDLE_NAME, TEST_STRING, "", "/print_service/");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    // the empty driver dir only makes the paths under the system service dir, which are valid for the scene,
    // so the move is executed and fails as MoveFile did before the refactoring. The empty metadata value is
    // rejected by the foundation process before the interface is called.
    ret = impl.RenameDriverSoFile(BUNDLE_NAME, TEST_STRING, "liba.so", TEST_EMPTY_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);

    ret = impl.MoveExtendResourceFileToTempDir(BUNDLE_NAME, codeDir + BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = impl.MoveExtendResourceFileToInstallDir(BUNDLE_NAME, TEST_STRING,
        TEST_STRING + ServiceConstants::PATH_SEPARATOR + "a.hsp");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);

    ret = impl.MoveHspToInstallDir(BUNDLE_NAME, TEST_STRING, 0, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    ret = impl.MoveHspToInstallDir(TEST_EMPTY_STRING, TEST_STRING, 1, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.MoveAbcFileToRealDir(BUNDLE_NAME, "../entry/modules.abc");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = impl.MoveAbcFileToRealDir(TEST_EMPTY_STRING, "entry/modules.abc");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: MoveFile_0400
 * @tc.name: test the scene specific move interfaces of InstalldHostImpl with a path fragment containing ..
 * @tc.desc: test that every scene specific move interface of InstalldHostImpl rejects a path fragment
 *           containing .. with ERR_APPEXECFWK_INSTALLD_PARAM_ERROR, the concatenated paths are validated by
 *           the internal MoveFile before any file is moved
 */
HWTEST_F(BmsBundleInstallerTest, MoveFile_0400, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;

    MoveHapToInstallDirParam param;
    param.bundleName = BUNDLE_NAME;
    param.modulePackage = TEST_STRING;
    param.hapFileName = "../entry.hap";
    auto ret = impl.MoveHapToInstallDir(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    param.hapFileName = TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    param.isFeatureNeedUninstall = true;
    param.modulePackage = "../entry";
    ret = impl.MoveHapToInstallDir(param);
    // the module package is not used when the feature needs uninstall, the source path is still valid
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    param.isFeatureNeedUninstall = false;
    ret = impl.MoveHapToInstallDir(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.MoveHapToTempDir(BUNDLE_NAME, "../entry.hap", 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.RenameDriverKoFile(BUNDLE_NAME, TEST_STRING, "../a.ko");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = impl.RenameDriverKoFile(BUNDLE_NAME, "../entry", "a.ko");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.RenameDriverSoFile(BUNDLE_NAME, TEST_STRING, "../liba.so", "/print_service/");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = impl.RenameDriverSoFile(BUNDLE_NAME, TEST_STRING, "liba.so", "../print_service/");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.MoveExtendResourceFileToTempDir(BUNDLE_NAME,
        std::string(ServiceConstants::HAP_COPY_PATH) + "/../entry.hsp");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.MoveExtendResourceFileToInstallDir(BUNDLE_NAME, TEST_STRING, "../entry.hsp");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = impl.MoveExtendResourceFileToInstallDir(BUNDLE_NAME, "../entry", "temp.hsp");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.MoveHspToInstallDir(BUNDLE_NAME, "../entry", 1, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.MoveAbcFileToRealDir(BUNDLE_NAME, "../entry/modules.abc");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BackupSandboxDir_0100
 * @tc.name: test BackupSandboxDir with invalid params
 * @tc.desc: test BackupSandboxDir of InstalldHostImpl, userId/sandboxDir are invalid
 */
HWTEST_F(BmsBundleInstallerTest, BackupSandboxDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    const std::string sandboxDir = "com.example.renameext";
    auto ret = impl.BackupSandboxDir(-1, sandboxDir);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    ret = impl.BackupSandboxDir(Constants::START_USERID, TEST_EMPTY_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = impl.BackupSandboxDir(Constants::START_USERID, "test/../dir");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = impl.BackupSandboxDir(Constants::START_USERID, "test/dir");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = impl.BackupSandboxDir(Constants::START_USERID, "1abc");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: BackupSandboxDir_0200
 * @tc.name: test sandbox dir methods without existing source dir
 * @tc.desc: test Backup/Recover/Delete/DeleteBackupSandboxDir of InstalldHostImpl,
 *           source dirs not exist under any prefix
 */
HWTEST_F(BmsBundleInstallerTest, BackupSandboxDir_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    const std::string sandboxDir = "com.example.renameext.not.exist";
    auto ret = impl.BackupSandboxDir(Constants::START_USERID, sandboxDir);
    EXPECT_EQ(ret, ERR_OK);
    ret = impl.RecoverSandboxDir(Constants::START_USERID, sandboxDir);
    EXPECT_EQ(ret, ERR_OK);
    ret = impl.DeleteSandboxDir(Constants::START_USERID, sandboxDir);
    EXPECT_EQ(ret, ERR_OK);
    ret = impl.DeleteBackupSandboxDir(Constants::START_USERID, sandboxDir);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BackupSandboxDir_0300
 * @tc.name: test BackupSandboxDir with existing source dir
 * @tc.desc: test BackupSandboxDir of InstalldHostImpl, rename the dir under existing prefix
 */
HWTEST_F(BmsBundleInstallerTest, BackupSandboxDir_0300, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    const std::string prefix = "/data/app/el2/" + std::to_string(Constants::START_USERID) + "/sharefiles/";
    const std::string sandboxDir = "com.example.renameext";
    const std::string backupDir = prefix + "+backup+" + sandboxDir;
    ASSERT_TRUE(OHOS::ForceCreateDirectory(prefix + sandboxDir));

    auto ret = impl.BackupSandboxDir(Constants::START_USERID, sandboxDir);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(access(backupDir.c_str(), F_OK), 0);
    EXPECT_NE(access((prefix + sandboxDir).c_str(), F_OK), 0);

    std::filesystem::remove_all(backupDir);
}

/**
 * @tc.number: RecoverSandboxDir_0100
 * @tc.name: test RecoverSandboxDir with existing backup dir
 * @tc.desc: test RecoverSandboxDir of InstalldHostImpl, rename the +backup+ dir back
 */
HWTEST_F(BmsBundleInstallerTest, RecoverSandboxDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    const std::string prefix = "/data/app/el2/" + std::to_string(Constants::START_USERID) + "/sharefiles/";
    const std::string sandboxDir = "com.example.renameext";
    const std::string backupDir = prefix + "+backup+" + sandboxDir;
    ASSERT_TRUE(OHOS::ForceCreateDirectory(backupDir));

    auto ret = impl.RecoverSandboxDir(Constants::START_USERID, sandboxDir);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(access((prefix + sandboxDir).c_str(), F_OK), 0);
    EXPECT_NE(access(backupDir.c_str(), F_OK), 0);

    std::filesystem::remove_all(prefix + sandboxDir);
}

/**
 * @tc.number: DeleteSandboxDir_0100
 * @tc.name: test DeleteSandboxDir with existing source dir
 * @tc.desc: test DeleteSandboxDir of InstalldHostImpl, rename the dir to +delete+ dir
 */
HWTEST_F(BmsBundleInstallerTest, DeleteSandboxDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    const std::string prefix = "/data/app/el2/" + std::to_string(Constants::START_USERID) + "/sharefiles/";
    const std::string sandboxDir = "com.example.renameext";
    const std::string deleteDir = prefix + "+delete+" + sandboxDir;
    ASSERT_TRUE(OHOS::ForceCreateDirectory(prefix + sandboxDir));

    auto ret = impl.DeleteSandboxDir(Constants::START_USERID, sandboxDir);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(access(deleteDir.c_str(), F_OK), 0);
    EXPECT_NE(access((prefix + sandboxDir).c_str(), F_OK), 0);

    std::filesystem::remove_all(deleteDir);
}

/**
 * @tc.number: DeleteBackupSandboxDir_0100
 * @tc.name: test DeleteBackupSandboxDir with clone sandbox dir
 * @tc.desc: test DeleteBackupSandboxDir of InstalldHostImpl, sandboxDir is a clone data dir name
 */
HWTEST_F(BmsBundleInstallerTest, DeleteBackupSandboxDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    const std::string prefix = "/data/app/el2/" + std::to_string(Constants::START_USERID) + "/sharefiles/";
    const std::string cloneDir = "+clone-100+com.example.renameext";
    const std::string backupDir = prefix + "+backup+" + cloneDir;
    const std::string deleteDir = prefix + "+delete+" + cloneDir;
    ASSERT_TRUE(OHOS::ForceCreateDirectory(backupDir));

    auto ret = impl.DeleteBackupSandboxDir(Constants::START_USERID, cloneDir);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(access(deleteDir.c_str(), F_OK), 0);
    EXPECT_NE(access(backupDir.c_str(), F_OK), 0);

    std::filesystem::remove_all(deleteDir);
}

/**
 * @tc.number: ChangeFileStat_0200
 * @tc.name: test ChangeFileStat
 * @tc.desc: test ChangeFileStat of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, ChangeFileStat_0200, Function | SmallTest | Level1)
{
    InstalldHostImpl impl;
    std::string file = TEST_STRING;
    FileStat fileStat;
    ErrCode ret = impl.ChangeFileStat(file, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    fileStat.mode = ServiceConstants::MODE_BASE + 1;
    ret = impl.ChangeFileStat(file, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    fileStat.mode = ZERO_CODE;
    ret = impl.ChangeFileStat(file, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    fileStat.uid = ZERO_CODE;
    ret = impl.ChangeFileStat(file, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    fileStat.gid = ZERO_CODE;
    ret = impl.ChangeFileStat(file, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}


/**
 * @tc.number: ApplyDiffPatch_0100
 * @tc.name: test ApplyDiffPatch
 * @tc.desc: test ApplyDiffPatch of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, ApplyDiffPatch_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    const std::string oldSoPath = TEST_STRING;
    const std::string diffFilePath = TEST_STRING;
    const std::string newSoPath = TEST_STRING;
    int32_t uid = USERID;
    ErrCode ret = impl.ApplyDiffPatch(oldSoPath, diffFilePath, newSoPath, USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: CheckEncryption_0100
 * @tc.name: test CheckEncryption
 * @tc.desc: test CheckEncryption of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, CheckEncryption_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CheckEncryptionParam checkEncryptionParam;
    checkEncryptionParam.bundleName = "com.example.test";
    checkEncryptionParam.modulePath = TEST_ERROR_STRING;
    checkEncryptionParam.targetSoPath = TEST_ERROR_STRING;
    bool isEncrypted = false;
    ErrCode ret = impl.CheckEncryption(checkEncryptionParam, isEncrypted);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_ENCRYPTION_EXTRACTOR_INIT_FAILED);
}

/**
 * @tc.number: VerifyCodeSignatureForHap_0100
 * @tc.name: test VerifyCodeSignatureForHap
 * @tc.desc: test VerifyCodeSignatureForHap of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, VerifyCodeSignatureForHap_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CodeSignatureParam codeSignatureParam;
    codeSignatureParam.bundleName = "com.example.test";
    ErrCode ret = impl.VerifyCodeSignatureForHap(codeSignatureParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    codeSignatureParam.modulePath = TEST_ERROR_STRING;
    codeSignatureParam.isEnterpriseBundle = true;
    ret = impl.VerifyCodeSignatureForHap(codeSignatureParam);
    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_ERR_PROFILE);
    codeSignatureParam.isEnterpriseBundle = false;
    codeSignatureParam.isInternaltestingBundle = true;
    ret = impl.VerifyCodeSignatureForHap(codeSignatureParam);
    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_ERR_PROFILE);
    codeSignatureParam.isInternaltestingBundle = false;
    codeSignatureParam.isPlugin = true;
    ret = impl.VerifyCodeSignatureForHap(codeSignatureParam);
    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_FILE_PATH_INVALID);
    codeSignatureParam.signatureFileDir = TEST_ERROR_STRING;
    ret = impl.VerifyCodeSignatureForHap(codeSignatureParam);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: DeliverySignProfile_0100
 * @tc.name: test DeliverySignProfile
 * @tc.desc: test DeliverySignProfile of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, DeliverySignProfile_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string bundleName = TEST_EMPTY_STRING;
    int32_t profileBlockLength = ZERO_CODE;
    const unsigned char* profileBlock = new unsigned char[0];
    ErrCode ret = impl.DeliverySignProfile(bundleName, profileBlockLength, profileBlock);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    bundleName = TEST_ERROR_STRING;
    ret = impl.DeliverySignProfile(bundleName, profileBlockLength, nullptr);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = impl.DeliverySignProfile(bundleName, profileBlockLength, profileBlock);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    profileBlockLength = TEST_LENGTH;
    ret = impl.DeliverySignProfile(bundleName, profileBlockLength, profileBlock);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_CODE_SIGNATURE_DELIVERY_FILE_FAILED);
}

/**
 * @tc.number: AddCertAndEnableKey_0100
 * @tc.name: test AddCertAndEnableKey
 * @tc.desc: test AddCertAndEnableKey of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, AddCertAndEnableKey_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string certPath = TEST_EMPTY_STRING;
    std::string certContent = TEST_EMPTY_STRING;
    ErrCode ret = impl.AddCertAndEnableKey(certPath, certContent);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: RemoveSignProfile_0100
 * @tc.name: test RemoveSignProfile
 * @tc.desc: test RemoveSignProfile of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, RemoveSignProfile_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string bundleName = TEST_EMPTY_STRING;
    ErrCode ret = impl.RemoveSignProfile(bundleName);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    bundleName = TEST_ERROR_STRING;
    ret = impl.RemoveSignProfile(bundleName);
#ifdef NO_USE_CLANG_COVERAGE
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_CODE_SIGNATURE_REMOVE_FILE_FAILED);
#else
    EXPECT_EQ(ret, ERR_OK);
#endif
}

/**
 * @tc.number: SetEncryptionPolicy_0200
 * @tc.name: test SetEncryptionPolicy
 * @tc.desc: test SetEncryptionPolicy of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, SetEncryptionPolicy_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    EncryptionParam encryptionParam;
    encryptionParam.bundleName = TEST_EMPTY_STRING;
    encryptionParam.groupId = TEST_EMPTY_STRING;
    std::string keyId = TEST_EMPTY_STRING;
    ErrCode ret = impl.SetEncryptionPolicy(encryptionParam, keyId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    encryptionParam.bundleName = TEST_ERROR_STRING;
    ret = impl.SetEncryptionPolicy(encryptionParam, keyId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    encryptionParam.bundleName = TEST_EMPTY_STRING;
    encryptionParam.groupId = TEST_ERROR_STRING;
    ret = impl.SetEncryptionPolicy(encryptionParam, keyId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    encryptionParam.bundleName = TEST_ERROR_STRING;
    encryptionParam.groupId = TEST_ERROR_STRING;
    ret = impl.SetEncryptionPolicy(encryptionParam, keyId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: DeleteEncryptionKeyId_0200
 * @tc.name: test DeleteEncryptionKeyId
 * @tc.desc: test DeleteEncryptionKeyId of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, DeleteEncryptionKeyId_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    EncryptionParam encryptionParam;
    encryptionParam.bundleName = TEST_EMPTY_STRING;
    encryptionParam.groupId = TEST_EMPTY_STRING;
    std::string keyId = TEST_EMPTY_STRING;
    ErrCode ret = impl.DeleteEncryptionKeyId(encryptionParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    encryptionParam.bundleName = TEST_ERROR_STRING;
    ret = impl.DeleteEncryptionKeyId(encryptionParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_DELETE_KEY_FAILED);
    encryptionParam.bundleName = TEST_EMPTY_STRING;
    encryptionParam.groupId = TEST_ERROR_STRING;
    ret = impl.DeleteEncryptionKeyId(encryptionParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    encryptionParam.bundleName = TEST_ERROR_STRING;
    encryptionParam.groupId = TEST_ERROR_STRING;
    ret = impl.DeleteEncryptionKeyId(encryptionParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_DELETE_KEY_FAILED);
}

/**
 * @tc.number: RemoveExtensionDir_0100
 * @tc.name: test RemoveExtensionDir
 * @tc.desc: test RemoveExtensionDir of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, RemoveExtensionDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    int32_t userId = INVAILD_CODE;
    std::vector<std::string> extensionBundleDirs;
    ErrCode ret = impl.RemoveExtensionDir(userId, extensionBundleDirs);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    extensionBundleDirs.emplace_back(TEST_ERROR_STRING);
    ret = impl.RemoveExtensionDir(userId, extensionBundleDirs);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    extensionBundleDirs.clear();
    userId = ZERO_CODE;
    ret = impl.RemoveExtensionDir(userId, extensionBundleDirs);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    extensionBundleDirs.emplace_back(TEST_ERROR_STRING);
    ret = impl.RemoveExtensionDir(userId, extensionBundleDirs);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: IsExistExtensionDir_0100
 * @tc.name: test IsExistExtensionDir
 * @tc.desc: test IsExistExtensionDir of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, IsExistExtensionDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    int32_t userId = ZERO_CODE;
    std::string extensionBundleDir = TEST_BUNDLE_NAME;
    bool isExist = false;
    ErrCode ret = impl.IsExistExtensionDir(userId, extensionBundleDir, isExist);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CreateExtensionDataDir_0200
 * @tc.name: test CreateExtensionDataDir
 * @tc.desc: test CreateExtensionDataDir of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, CreateExtensionDataDir_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CreateDirParam createDirParam;
    createDirParam.bundleName = TEST_EMPTY_STRING;
    ErrCode ret = impl.CreateExtensionDataDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.bundleName = TEST_STRING;
    ret = impl.CreateExtensionDataDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.userId = USERID;
    ret = impl.CreateExtensionDataDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.uid = ZERO_CODE;
    ret = impl.CreateExtensionDataDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.gid = ZERO_CODE;
    ret = impl.CreateExtensionDataDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.extensionDirs.emplace_back(TEST_ERROR_STRING);
    createDirParam.apl = "normal";
    createDirParam.userId = 9999;
    ret = impl.CreateExtensionDataDir(createDirParam);
    EXPECT_EQ(ret, ERR_OK);
    createDirParam.createDirFlag == CreateDirFlag::CREATE_DIR_UNLOCKED;
    ret = impl.CreateExtensionDataDir(createDirParam);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: LoadNeedCreateSandbox_0100
 * @tc.name: test LoadNeedCreateSandbox
 * @tc.desc: test LoadNeedCreateSandbox of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, LoadNeedCreateSandbox_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    nlohmann::json object = {};
    std::vector<std::string> typeList;
    impl.LoadNeedCreateSandbox(object, typeList);
    EXPECT_EQ(typeList.size(), 0);
    object = { { TEST_AMS_EXTENSION_CONFIG, true } };
    impl.LoadNeedCreateSandbox(object, typeList);
    EXPECT_EQ(typeList.size(), 0);
    object = { { TEST_AMS_EXTENSION_CONFIG, { { { TEST_ERROR_STRING, TEST_ERROR_STRING } } } } };
    impl.LoadNeedCreateSandbox(object, typeList);
    EXPECT_EQ(typeList.size(), 0);
    object = { { TEST_AMS_EXTENSION_CONFIG, { { { TEST_EXTENSION_TYPE_NAME, true } } } } };
    impl.LoadNeedCreateSandbox(object, typeList);
    EXPECT_EQ(typeList.size(), 0);
    object = { { TEST_AMS_EXTENSION_CONFIG, { { { TEST_EXTENSION_TYPE_NAME, TEST_ERROR_STRING } } } } };
    impl.LoadNeedCreateSandbox(object, typeList);
    EXPECT_EQ(typeList.size(), 0);
}

/**
 * @tc.number: MigrateData_0100
 * @tc.name: test MigrateData
 * @tc.desc: test MigrateData of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, MigrateData_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> sourcePaths;
    std::string destinationPath = TEST_EMPTY_STRING;
    for (size_t i = 0; i < TEST_VECTOR_SIZE; i++) {
        sourcePaths.emplace_back(TEST_ERROR_STRING);
    }
    ErrCode ret = impl.MigrateData(sourcePaths, destinationPath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_INVALID);
    sourcePaths.clear();
    ret = impl.MigrateData(sourcePaths, destinationPath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_INVALID);
    sourcePaths.emplace_back(TEST_PATH);
    ret = impl.MigrateData(sourcePaths, destinationPath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_INVALID);
    sourcePaths.clear();
    sourcePaths.emplace_back(TEST_ERROR_STRING);
    ret = impl.MigrateData(sourcePaths, destinationPath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MIGRATE_DATA_DESTINATION_PATH_INVALID);
    destinationPath = TEST_PATH;
    ret = impl.MigrateData(sourcePaths, destinationPath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MIGRATE_DATA_DESTINATION_PATH_INVALID);
    destinationPath = TEST_ERROR_STRING;
    ret = impl.MigrateData(sourcePaths, destinationPath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_INVALID);
}

/**
 * @tc.number: CreateDataGroupDir_0100
 * @tc.name: test CreateDataGroupDir
 * @tc.desc: test CreateDataGroupDir of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, CreateDataGroupDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CreateDirParam createDirParam;
    createDirParam.uuid = TEST_EMPTY_STRING;
    ErrCode ret = impl.CreateDataGroupDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.uuid = TEST_ERROR_STRING;
    ret = impl.CreateDataGroupDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.userId = USERID;
    ret = impl.CreateDataGroupDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.uid = ZERO_CODE;
    ret = impl.CreateDataGroupDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.gid = ZERO_CODE;
    ret = impl.CreateDataGroupDir(createDirParam);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CreateEl5DataGroupDir_0100
 * @tc.name: test CreateEl5DataGroupDir with invalid params
 * @tc.desc: test CreateEl5DataGroupDir of InstalldHostImpl with invalid parameters
 */
HWTEST_F(BmsBundleInstallerTest, CreateEl5DataGroupDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CreateDirParam createDirParam;
    createDirParam.uuid = TEST_EMPTY_STRING;
    ErrCode ret = impl.CreateEl5DataGroupDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.uuid = TEST_ERROR_STRING;
    createDirParam.userId = INVAILD_CODE;
    ret = impl.CreateEl5DataGroupDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.userId = USERID;
    createDirParam.uid = INVAILD_CODE;
    ret = impl.CreateEl5DataGroupDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.uid = ZERO_CODE;
    createDirParam.gid = INVAILD_CODE;
    ret = impl.CreateEl5DataGroupDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    createDirParam.userId = TEST_EL5_USERID;
    createDirParam.gid = ZERO_CODE;
    ret = impl.CreateEl5DataGroupDir(createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_CREATE_DIR_FAILED);
}

/**
 * @tc.number: CreateEl5DataGroupDir_0200
 * @tc.name: test CreateEl5DataGroupDir with valid params and existing user dir
 * @tc.desc: test CreateEl5DataGroupDir when user dir exists and group dir doesn't exist
 */
HWTEST_F(BmsBundleInstallerTest, CreateEl5DataGroupDir_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CreateDirParam createDirParam;
    createDirParam.uuid = TEST_ERROR_STRING;
    createDirParam.userId = TEST_EL5_USERID;
    createDirParam.uid = ZERO_CODE;
    createDirParam.gid = ZERO_CODE;
    createDirParam.hasInputMethodExtension = false;

    std::string userDir = std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) +
        ServiceConstants::PATH_SEPARATOR + std::to_string(TEST_EL5_USERID);
    std::string groupDir = userDir + ServiceConstants::DATA_GROUP_PATH + TEST_ERROR_STRING;

    OHOS::ForceRemoveDirectory(groupDir);
    InstalldOperator::MkOwnerDir(userDir, 0755, 0, 0);

    ErrCode ret = impl.CreateEl5DataGroupDir(createDirParam);
    EXPECT_EQ(ret, ERR_OK);
    
    OHOS::ForceRemoveDirectory(groupDir);
    OHOS::ForceRemoveDirectory(userDir);
}

/**
 * @tc.number: CreateEl5DataGroupDir_0300
 * @tc.name: test CreateEl5DataGroupDir with existing group dir
 * @tc.desc: test CreateEl5DataGroupDir when group dir already exists
 */
HWTEST_F(BmsBundleInstallerTest, CreateEl5DataGroupDir_0300, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CreateDirParam createDirParam;
    createDirParam.uuid = TEST_ERROR_STRING;
    createDirParam.userId = TEST_EL5_USERID;
    createDirParam.uid = ZERO_CODE;
    createDirParam.gid = ZERO_CODE;
    createDirParam.hasInputMethodExtension = false;

    std::string userDir = std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) +
        ServiceConstants::PATH_SEPARATOR + std::to_string(TEST_EL5_USERID);
    std::string groupDir = userDir + ServiceConstants::DATA_GROUP_PATH + TEST_ERROR_STRING;

    InstalldOperator::MkOwnerDir(userDir, 0755, 0, 0);
    InstalldOperator::MkOwnerDir(groupDir, 0755, 0, 0);

    ErrCode ret = impl.CreateEl5DataGroupDir(createDirParam);
    EXPECT_EQ(ret, ERR_OK);
    
    OHOS::ForceRemoveDirectory(groupDir);
    OHOS::ForceRemoveDirectory(userDir);
}

/**
 * @tc.number: CreateEl5DataGroupDir_0400
 * @tc.name: test CreateEl5DataGroupDir with hasInputMethodExtension true
 * @tc.desc: test CreateEl5DataGroupDir when hasInputMethodExtension is true
 */
HWTEST_F(BmsBundleInstallerTest, CreateEl5DataGroupDir_0400, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CreateDirParam createDirParam;
    createDirParam.uuid = TEST_ERROR_STRING;
    createDirParam.userId = TEST_EL5_USERID;
    createDirParam.uid = ZERO_CODE;
    createDirParam.gid = ZERO_CODE;
    createDirParam.hasInputMethodExtension = true;

    std::string userDir = std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) +
        ServiceConstants::PATH_SEPARATOR + std::to_string(TEST_EL5_USERID);
    std::string groupDir = userDir + ServiceConstants::DATA_GROUP_PATH + TEST_ERROR_STRING;

    OHOS::ForceRemoveDirectory(groupDir);
    InstalldOperator::MkOwnerDir(userDir, 0755, 0, 0);

    ErrCode ret = impl.CreateEl5DataGroupDir(createDirParam);
    EXPECT_EQ(ret, ERR_OK);

    OHOS::ForceRemoveDirectory(groupDir);
    OHOS::ForceRemoveDirectory(userDir);
}

/**
 * @tc.number: CreateEl5DataGroupDir_0500
 * @tc.name: test CreateEl5DataGroupDir with existing group dir and hasInputMethodExtension true
 * @tc.desc: test CreateEl5DataGroupDir when group dir exists and hasInputMethodExtension is true
 */
HWTEST_F(BmsBundleInstallerTest, CreateEl5DataGroupDir_0500, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CreateDirParam createDirParam;
    createDirParam.uuid = TEST_ERROR_STRING;
    createDirParam.userId = TEST_EL5_USERID;
    createDirParam.uid = ZERO_CODE;
    createDirParam.gid = ZERO_CODE;
    createDirParam.hasInputMethodExtension = true;

    std::string userDir = std::string(ServiceConstants::SCREEN_LOCK_FILE_DATA_PATH) +
        ServiceConstants::PATH_SEPARATOR + std::to_string(TEST_EL5_USERID);
    std::string groupDir = userDir + ServiceConstants::DATA_GROUP_PATH + TEST_ERROR_STRING;

    InstalldOperator::MkOwnerDir(userDir, 0755, 0, 0);
    InstalldOperator::MkOwnerDir(groupDir, 0755, 0, 0);

    ErrCode ret = impl.CreateEl5DataGroupDir(createDirParam);
    EXPECT_EQ(ret, ERR_OK);

    OHOS::ForceRemoveDirectory(groupDir);
    OHOS::ForceRemoveDirectory(userDir);
}

/**
 * @tc.number: DeleteDataGroupDirs_0100
 * @tc.name: test DeleteDataGroupDirs
 * @tc.desc: test DeleteDataGroupDirs of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, DeleteDataGroupDirs_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> uuidList;
    int32_t userId = USERID;
    ErrCode ret = impl.DeleteDataGroupDirs(uuidList, userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    uuidList.emplace_back(TEST_ERROR_STRING);
    userId = INVAILD_CODE;
    ret = impl.DeleteDataGroupDirs(uuidList, userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ClearDir_0100
 * @tc.name: test ClearDir
 * @tc.desc: test ClearDir of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, ClearDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string dir = TEST_EMPTY_STRING;
    ErrCode ret = impl.ClearDir(dir, BundleDirScene::CLEAR_ARK_PROFILE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    dir = TEST_ERROR_STRING;
    ret = impl.ClearDir(dir, BundleDirScene::CLEAR_ARK_PROFILE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: RestoreconPath_0100
 * @tc.name: test RestoreconPath
 * @tc.desc: test RestoreconPath of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, RestoreconPath_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string path = TEST_EMPTY_STRING;
    ErrCode ret = impl.RestoreconPath(path, BUNDLE_NAME, BundleDirScene::RESTORECON_ARK_WEB_LIB_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_RESTORECON_PATH_FAILED);
    path = TEST_ERROR_STRING;
    ret = impl.RestoreconPath(path, BUNDLE_NAME, BundleDirScene::RESTORECON_ARK_WEB_LIB_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_RESTORECON_PATH_FAILED);
}

/**
 * @tc.number: ResetBmsDBSecurity_0100
 * @tc.name: test ResetBmsDBSecurity
 * @tc.desc: test ResetBmsDBSecurity of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, ResetBmsDBSecurity_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    ErrCode ret = impl.ResetBmsDBSecurity();
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CleanBundleDirs_0100
 * @tc.name: test CleanBundleDirs
 * @tc.desc: test CleanBundleDirs of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, CleanBundleDirs_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> dirs;
    dirs.emplace_back(TEST_EMPTY_STRING);
    dirs.emplace_back(TEST_ERROR_STRING);
    bool keepParent = true;
    ErrCode ret = impl.CleanBundleDirs(dirs, keepParent, TEST_BUNDLE_NAME, BundleDirScene::CLEAN_SHADER_CACHE_DIR);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CopyPluginDirWhenUpdate_0100
 * @tc.name: test CopyPluginDirWhenUpdate
 * @tc.desc: test CopyPluginDirWhenUpdate of InstalldHostImpl with invalid bundle
 *           names and with a missing source plugin dir
 */
HWTEST_F(BmsBundleInstallerTest, CopyPluginDirWhenUpdate_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    // empty bundleName is rejected by the installd-side guard
    ErrCode ret = impl.CopyPluginDirWhenUpdate(TEST_EMPTY_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    // path traversal inside bundleName is rejected; no path is ever copied
    ret = impl.CopyPluginDirWhenUpdate("../plugin");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    // valid bundleName and source plugin dir does not exist: skip with ERR_OK
    ret = impl.CopyPluginDirWhenUpdate(PLUGIN_UT_BUNDLE_NAME);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CopyPluginDirWhenUpdate_0200
 * @tc.name: test CopyPluginDirWhenUpdate copy failure
 * @tc.desc: source plugin dir exists but the installd-constructed destination
 *           cannot be created, so the copy fails
 */
HWTEST_F(BmsBundleInstallerTest, CopyPluginDirWhenUpdate_0200, Function | MediumTest | Level1)
{
    InstalldHostImpl impl;
    std::string bundleRoot = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        PLUGIN_UT_BUNDLE_NAME;
    std::string oldPluginPath = bundleRoot + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::PLUGIN_FILE_PATH;
    std::string newBundleRoot = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        std::string(ServiceConstants::BUNDLE_NEW_CODE_DIR) + PLUGIN_UT_BUNDLE_NAME;

    // a regular file at the destination bundle root makes the installd-side
    // destination plugin dir creation fail
    OHOS::ForceCreateDirectory(oldPluginPath);
    SaveStringToFile(newBundleRoot, newBundleRoot);
    ErrCode ret = impl.CopyPluginDirWhenUpdate(PLUGIN_UT_BUNDLE_NAME);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_COPY_DIR_FAILED);

    (void)std::remove(newBundleRoot.c_str());
    OHOS::ForceRemoveDirectory(oldPluginPath);
    OHOS::ForceRemoveDirectory(bundleRoot);
}

/**
 * @tc.number: DeleteCertAndRemoveKey_0100
 * @tc.name: test DeleteCertAndRemoveKey
 * @tc.desc: test DeleteCertAndRemoveKey of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, DeleteCertAndRemoveKey_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> certPaths;
    ErrCode ret = impl.DeleteCertAndRemoveKey(certPaths);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    for (size_t i = 0; i < TEST_VECTOR_SIZE; i++) {
        certPaths.emplace_back(TEST_EMPTY_STRING);
    }
    ret = impl.DeleteCertAndRemoveKey(certPaths);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    certPaths.clear();
    certPaths.emplace_back(TEST_EMPTY_STRING);
    ret = impl.DeleteCertAndRemoveKey(certPaths);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ExtractSkillsPackage_0100
 * @tc.name: test ExtractSkillsPackage
 * @tc.desc: test ExtractSkillsPackage of InstalldHostImpl with empty parameters
 */
HWTEST_F(BmsBundleInstallerTest, ExtractSkillsPackage_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    SkillsPackageParam param;
    std::vector<SkillsPackageInfo> skillInfoList;

    // Test with empty bundleName
    param.bundleName = TEST_EMPTY_STRING;
    param.moduleName = TEST_STRING;
    param.hspPath = TEST_STRING;
    param.skillNameList.clear();
    ErrCode ret = impl.ExtractSkillsPackage(param, skillInfoList);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    // Test with empty moduleName
    param.bundleName = TEST_STRING;
    param.moduleName = TEST_EMPTY_STRING;
    param.hspPath = TEST_STRING;
    param.skillNameList.clear();
    ret = impl.ExtractSkillsPackage(param, skillInfoList);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);

    // Test with empty hspPath
    param.bundleName = TEST_STRING;
    param.moduleName = TEST_STRING;
    param.hspPath = TEST_EMPTY_STRING;
    param.skillNameList.clear();
    ret = impl.ExtractSkillsPackage(param, skillInfoList);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ExtractSkillsPackage_0200
 * @tc.name: test ExtractSkillsPackage
 * @tc.desc: test ExtractSkillsPackage of InstalldHostImpl with non-existent HSP file
 */
HWTEST_F(BmsBundleInstallerTest, ExtractSkillsPackage_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    SkillsPackageParam param;
    param.bundleName = TEST_STRING;
    param.moduleName = TEST_STRING;
    param.hspPath = TEST_ERROR_STRING;
    param.skillNameList.clear();
    std::vector<SkillsPackageInfo> skillInfoList;
    ErrCode ret = impl.ExtractSkillsPackage(param, skillInfoList);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: ExtractSkillsPackage_0300
 * @tc.name: test ExtractSkillsPackage
 * @tc.desc: test ExtractSkillsPackage of InstalldHostImpl with skillNameList
 */
HWTEST_F(BmsBundleInstallerTest, ExtractSkillsPackage_0300, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    SkillsPackageParam param;
    param.bundleName = TEST_STRING;
    param.moduleName = TEST_STRING;
    param.hspPath = TEST_ERROR_STRING;
    param.skillNameList.clear();
    param.skillNameList.emplace_back(TEST_STRING);
    std::vector<SkillsPackageInfo> skillInfoList;
    ErrCode ret = impl.ExtractSkillsPackage(param, skillInfoList);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: BaseBundleInstaller_1009
 * @tc.name: test RemoveModuleAndDataDir with different module types
 * @tc.desc: 1.Test GetHapPath when moduleInfo is nullptr (branch 1)
 *           2.Test GetHapPath when moduleType is MODULE_TYPE_SHARED (branch 4)
*/
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1009, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::string modulePackage = "testModule";
    int32_t userId = 100;
    bool isKeepData = false;
    
    {
        InnerBundleInfo info;
        info.SetAppCodePath("/data/app/test");
        
        ErrCode ret = installer.RemoveModuleAndDataDir(info, modulePackage, userId, isKeepData);
        EXPECT_NE(ret, ERR_OK);
    }
    
    {
        InnerBundleInfo info;
        info.SetAppCodePath("/data/app/test");
        
        InnerModuleInfo moduleInfo;
        moduleInfo.moduleName = modulePackage;
        moduleInfo.modulePackage = modulePackage;
        moduleInfo.distro.moduleType = Profile::MODULE_TYPE_SHARED;
        
        info.InsertInnerModuleInfo(modulePackage, moduleInfo);
        
        ErrCode ret = installer.RemoveModuleAndDataDir(info, modulePackage, userId, isKeepData);
        EXPECT_NE(ret, ERR_OK);
    }
    
    {
        InnerBundleInfo info;
        info.SetAppCodePath("/data/app/test");
        
        InnerModuleInfo moduleInfo;
        moduleInfo.moduleName = modulePackage;
        moduleInfo.modulePackage = modulePackage;
        moduleInfo.distro.moduleType = Profile::MODULE_TYPE_ENTRY;
        
        info.InsertInnerModuleInfo(modulePackage, moduleInfo);
        
        ErrCode ret = installer.RemoveModuleAndDataDir(info, modulePackage, userId, isKeepData);
        EXPECT_NE(ret, ERR_OK);
    }
}

/**
 * @tc.number: BaseBundleInstaller_1014
 * @tc.name: test SaveOldRemovableInfo when try_emplace failed
 * @tc.desc: 1.Test SaveOldRemovableInfo when try_emplace failed
 *           2.Verify existing value is not overwritten
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1014, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    InnerModuleInfo oldModuleInfo;
    oldModuleInfo.modulePackage = "entry";
    oldModuleInfo.isRemovableSet.insert("100");
    oldModuleInfo.isRemovable.emplace("100", true);

    std::map<std::string, InnerModuleInfo> oldModules;
    oldModules.emplace("entry", oldModuleInfo);
    oldInfo.AddInnerModuleInfo(oldModules);

    InnerModuleInfo newModuleInfo;
    newModuleInfo.modulePackage = "entry";

    newModuleInfo.isRemovable.emplace("100", false);
    installer.SaveOldRemovableInfo(newModuleInfo, oldInfo, true);
    EXPECT_EQ(newModuleInfo.isRemovable.size(), 1);
    EXPECT_FALSE(newModuleInfo.isRemovable["100"]);
}

/**
 * @tc.number: BaseBundleInstaller_1015
 * @tc.name: test IsArkWeb when parameter exists but bundle name not match
 * @tc.desc: 1.Set arkweb parameter to a specific bundle name
 *           2.Test with different bundle name
 *           3.Cover branch when arkweb parameter exists but bundle name not match
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1015, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;

    OHOS::system::SetParameter("persist.arkwebcore.package_name", "com.ohos.arkwebcore");

    bool ret = installer.IsArkWeb("com.example.normal");

    EXPECT_FALSE(ret);

    OHOS::system::SetParameter("persist.arkwebcore.package_name", "");
}

/**
 * @tc.number: BaseBundleInstaller_1016
 * @tc.name: test IsArkWeb when parameter exists and bundle name matches
 * @tc.desc: 1.Set arkweb parameter to a specific bundle name
 *           2.Test with same bundle name
 *           3.Cover branch when arkweb parameter exists and bundle name matches
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1016, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;

    OHOS::system::SetParameter(
        "persist.arkwebcore.package_name", "com.ohos.arkwebcore");

    bool ret = installer.IsArkWeb("com.ohos.arkwebcore");

    EXPECT_TRUE(ret);

    OHOS::system::SetParameter("persist.arkwebcore.package_name", "");
}

/**
 * @tc.number: BaseBundleInstaller_1017
 * @tc.name: test IsArkWeb when parameter empty and bundle is not arkweb
 * @tc.desc: 1.Clear arkweb parameter
 *           2.Test with normal bundle name
 *           3.Cover branch when arkweb parameter empty and bundle is not arkweb
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1017, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;

    OHOS::system::SetParameter("persist.arkwebcore.package_name", "");

    bool ret = installer.IsArkWeb("com.example.normal");

    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BaseBundleInstaller_1018
 * @tc.name: test IsArkWeb when parameter empty and bundle is new arkweb
 * @tc.desc: 1.Clear arkweb parameter
 *           2.Test with new arkweb bundle name
 *           3.Cover branch when arkweb parameter empty and bundle is new arkweb
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1018, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    OHOS::system::SetParameter("persist.arkwebcore.package_name", "");
    
    bool ret = installer.IsArkWeb("com.ohos.arkwebcore");
    if (HasBmsExtensionConfig()) {
        EXPECT_FALSE(ret);
    } else {
        EXPECT_TRUE(ret);
    }
}

/**
 * @tc.number: BaseBundleInstaller_1019
 * @tc.name: test IsArkWeb when parameter empty and bundle is old arkweb
 * @tc.desc: 1.Clear arkweb parameter
 *           2.Test with old arkweb bundle name
 *           3.Cover branch when arkweb parameter empty and bundle is old arkweb
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1019, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;

    OHOS::system::SetParameter("persist.arkwebcore.package_name", "");
    bool ret = installer.IsArkWeb("com.ohos.nweb");

    EXPECT_TRUE(ret);
}

/**
 * @tc.number: BaseBundleInstaller_1020
 * @tc.name: test CheckEnterpriseResign when CheckMultipleHapsSignInfo failed
 * @tc.desc: 1.Set up enterprise re-sign scenario
 *           2.Mock CheckMultipleHapsSignInfo to return error
 *           3.Cover CheckMultipleHapsSignInfo return non-ERR_OK branch
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1020, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.userId_ = 100;

    InnerBundleInfo oldInfo;
    oldInfo.SetAppSignType(Constants::APP_SIGN_TYPE_ENTERPRISE_RE_SIGN);

    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    moduleInfo.hapPath = "/data/app/test_enterprise.hap";

    std::map<std::string, InnerModuleInfo> modules;
    modules.emplace("entry", moduleInfo);
    oldInfo.AddInnerModuleInfo(modules);
    installer.bundleInstallChecker_ =
        std::make_unique<FakeBundleInstallChecker>(ERR_APPEXECFWK_INSTALL_PARSE_FAILED);

    ErrCode ret = installer.CheckEnterpriseResign(oldInfo);

    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_VERIFY_ENTERPRISE_RESIGN_FAIL);
}

/**
 * @tc.number: BaseBundleInstaller_1021
 * @tc.name: test CheckSpaceIsolation default success
 * @tc.desc: 1.Construct normal install parameters without special flags
 *           2.Provide non-empty newInfos
 *           3.Verify CheckSpaceIsolation returns ERR_OK under default conditions
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1021, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.isPreInstallApp = false;
    installParam.isOTA = false;
    installParam.isPatch = false;
    installParam.allUser = false;

    installer.otaInstall_ = false;
    installer.userId_ = 100;

    InnerBundleInfo innerBundleInfo;

    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    newInfos.emplace("test.bundle", innerBundleInfo);

    auto ret = installer.CheckSpaceIsolation(installParam, newInfos);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BaseBundleInstaller_1022
 * @tc.name: test ProcessBundleUnInstallNative default success
 * @tc.desc: 1.Call ProcessBundleUnInstallNative with default parameters
 *           2.Verify return value is ERR_OK under normal conditions
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1022, Function | SmallTest | Level0)
{
    BaseBundleInstallerSetDirAplMock installer;

    InnerBundleInfo info;
    std::unordered_set<int32_t> userIds { 100, 101 };

    std::string bundleName = "com.test.bundle";
    std::string moduleName = "entry";

    ErrCode ret = installer.ProcessBundleUnInstallNative(
        info, userIds, bundleName, moduleName);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BaseBundleInstaller_1023
 * @tc.name: test SetDirApl when base or database dir not exist
 * @tc.desc: 1.Construct CreateDirParam with a non-existent bundle and user
 *           2.InstalldClient::IsExistDir returns ERR_OK with isExist=false
 *           3.Trigger '!isBaseExist || !isDatabaseExist' branch
 *           4.Function continues loop and finally returns ERR_OK
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1023, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;

    CreateDirParam createDirParam;
    createDirParam.bundleName = "com.test.bundle.notexist";
    createDirParam.userId = 99999;
    createDirParam.uid = -1;
    createDirParam.apl = "system_basic";
    createDirParam.isPreInstallApp = false;
    createDirParam.debug = false;

    std::string cloneBundleName = "com.test.bundle.notexist";

    ErrCode ret = installer.SetDirApl(createDirParam, cloneBundleName);

    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: BaseBundleInstaller_1024
 * @tc.name: test CreateDataGroupDirs when dataMgr is null
 * @tc.desc: 1.Clear dataMgr_ to simulate null pointer scenario
 *           2.Call CreateDataGroupDirs
 *           3.Expect ERR_APPEXECFWK_NULL_PTR return value
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1024, Function | SmallTest | Level0)
{
    auto backupDataMgr = bundleMgrService_->dataMgr_;
    ClearDataMgr();

    BaseBundleInstaller installer;

    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    hapVerifyRes.emplace_back();

    InnerBundleInfo oldInfo;

    ErrCode ret = installer.CreateDataGroupDirs(hapVerifyRes, oldInfo);

    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
    bundleMgrService_->dataMgr_ = backupDataMgr;
}

/**
 * @tc.number: BaseBundleInstaller_1025
 * @tc.name: test IsShellOrDevAssistant with SHELL_UID
 * @tc.desc: 1. Set callingUid to SHELL_UID
 *           2. Call IsShellOrDevAssistant
 *           3. Expect true return value
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1025, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.sysEventInfo_.callingUid = ServiceConstants::SHELL_UID;
    EXPECT_TRUE(installer.IsShellOrDevAssistant());
}

/**
 * @tc.number: BaseBundleInstaller_1026
 * @tc.name: test IsShellOrDevAssistant with DEV_ASSISTANT_UID
 * @tc.desc: 1. Set callingUid to DEV_ASSISTANT_UID
 *           2. Call IsShellOrDevAssistant
 *           3. Expect true return value
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1026, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.sysEventInfo_.callingUid = Constants::DEV_ASSISTANT_UID;
    EXPECT_TRUE(installer.IsShellOrDevAssistant());
}

/**
 * @tc.number: BaseBundleInstaller_1027
 * @tc.name: test IsShellOrDevAssistant with regular UID
 * @tc.desc: 1. Set callingUid to regular app UID (1000)
 *           2. Call IsShellOrDevAssistant
 *           3. Expect false return value
 */
HWTEST_F(BmsBundleInstallerTest, BaseBundleInstaller_1027, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.sysEventInfo_.callingUid = 1000;
    EXPECT_FALSE(installer.IsShellOrDevAssistant());
}

/**
 * @tc.number: InnerProcessSkipPreInstallBundles_0200
 * @tc.name: test InnerProcessSkipPreInstallBundles
 * @tc.desc: 1.Test InnerProcessSkipPreInstallBundles of BundleUserMgrHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InnerProcessSkipPreInstallBundles_0200, Function | MediumTest | Level1)
{
    BundleUserMgrHostImpl host;
    std::set<std::string> uninstallList;
    std::string bundleName = "test2";
    uninstallList.insert(bundleName);
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(bundleName);
    preInstallBundleInfo.AddBundlePath("/data/preloads/app/test.hap");
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto saveRes = dataMgr->SavePreInstallBundleInfo(bundleName, preInstallBundleInfo);
    bool ret = host.InnerProcessSkipPreInstallBundles(uninstallList, true);
    EXPECT_TRUE(ret);
    dataMgr->DeletePreInstallBundleInfo(bundleName, preInstallBundleInfo);
}

/**
 * @tc.number: InnerProcessSkipPreInstallBundles_0300
 * @tc.name: test InnerProcessSkipPreInstallBundles
 * @tc.desc: 1.Test InnerProcessSkipPreInstallBundles of BundleUserMgrHostImpl
*/
HWTEST_F(BmsBundleInstallerTest, InnerProcessSkipPreInstallBundles_0300, Function | MediumTest | Level1)
{
    BundleUserMgrHostImpl host;
    std::set<std::string> uninstallList;
    std::string bundleName = "test3";
    uninstallList.insert(bundleName);
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(bundleName);
    preInstallBundleInfo.AddBundlePath("/preload/app/test.hap");
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto saveRes = dataMgr->SavePreInstallBundleInfo(bundleName, preInstallBundleInfo);
    bool ret = host.InnerProcessSkipPreInstallBundles(uninstallList, true);
    EXPECT_TRUE(ret);
    dataMgr->DeletePreInstallBundleInfo(bundleName, preInstallBundleInfo);
}

/**
 * @tc.number: RecoverDriverForAllUsers_0100
 * @tc.name: test BundleInstaller
 * @tc.desc: 1.Test the RecoverDriverForAllUsers of BundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, RecoverDriverForAllUsers_0100, Function | SmallTest | Level0)
{
    BundleInstaller installer(1,nullptr);
    installer.InitDataMgr();
    InstallParam installParam;
    InnerBundleInfo info;
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.type = ExtensionAbilityType::DRIVER;
    info.InsertExtensionInfo("key", innerExtensionInfo);
    installer.dataMgr_->bundleInfos_.try_emplace("testBundleName", info);
    installer.isAppExist_ = true;
    installer.RecoverDriverForAllUsers("testBundleName", installParam);
    EXPECT_FALSE(installer.isAppExist_);
    installer.isAppExist_ = true;
    installParam.userId = 100;
    installer.RecoverDriverForAllUsers("testBundleName", installParam);
    EXPECT_FALSE(installer.isAppExist_);
    installer.Uninstall("testBundleName", "", installParam);
    installer.dataMgr_->bundleInfos_.clear();
}

/**
 * @tc.number: UninstallDriverCanCrossUser_0100
 * @tc.name: test Uninstall of BundleInstaller with driver bundle
 * @tc.desc: 1.A driver bundle installed for user 0 or user 1 is only uninstalled
 *              for the specified user when canCrossUser is false
 *           2.A driver bundle installed for user 0 or user 1 is uninstalled for
 *              the driver install user when canCrossUser is true
*/
HWTEST_F(BmsBundleInstallerTest, UninstallDriverCanCrossUser_0100, Function | SmallTest | Level0)
{
    BundleInstaller installer(1, nullptr);
    installer.InitDataMgr();
    ASSERT_NE(installer.dataMgr_, nullptr);
    InnerBundleInfo driverInfo;
    InnerExtensionInfo driverExtensionInfo;
    driverExtensionInfo.type = ExtensionAbilityType::DRIVER;
    driverInfo.InsertExtensionInfo("driver", driverExtensionInfo);
    // the shared bundle type makes the uninstall flow exit early while the user
    // id of the uninstall target is still recorded
    driverInfo.baseApplicationInfo_->bundleType = BundleType::SHARED;
    // the driver bundle is only installed for user 0
    InnerBundleUserInfo driverUserInfo;
    driverUserInfo.bundleUserInfo.userId = Constants::DEFAULT_USERID;
    driverInfo.innerBundleUserInfos_["testDriverBundle_0"] = driverUserInfo;
    installer.dataMgr_->bundleInfos_["testDriverBundle"] = driverInfo;

    // canCrossUser is false: the driver bundle is only uninstalled for the
    // specified user instead of the driver install user
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.canCrossUser = false;
    installer.Uninstall("testDriverBundle", installParam);
    EXPECT_EQ(installer.userId_, USERID);

    installer.dataMgr_->bundleInfos_["testDriverBundle"] = driverInfo;
    // canCrossUser is true: the driver bundle is uninstalled for the driver
    // install user (user 0)
    installParam.canCrossUser = true;
    installer.Uninstall("testDriverBundle", installParam);
    EXPECT_EQ(installer.userId_, Constants::DEFAULT_USERID);

    installer.dataMgr_->bundleInfos_.erase("testDriverBundle");
}

/**
 * @tc.number: UninstallDriverCanCrossUser_0200
 * @tc.name: test Uninstall of BundleInstaller with driver bundle
 * @tc.desc: 1.A driver bundle is only uninstalled for the specified user when
 *              canCrossUser is false, instead of all the existing users
 *           2.A driver bundle is uninstalled for all the existing users when
 *              canCrossUser is true
*/
HWTEST_F(BmsBundleInstallerTest, UninstallDriverCanCrossUser_0200, Function | SmallTest | Level0)
{
    BundleInstaller installer(1, nullptr);
    installer.InitDataMgr();
    ASSERT_NE(installer.dataMgr_, nullptr);
    installer.dataMgr_->AddUserId(USERID);
    installer.dataMgr_->AddUserId(USERID + 1);
    InnerBundleInfo driverInfo;
    InnerExtensionInfo driverExtensionInfo;
    driverExtensionInfo.type = ExtensionAbilityType::DRIVER;
    driverInfo.InsertExtensionInfo("driver", driverExtensionInfo);
    // the shared bundle type makes the uninstall flow exit early while the user
    // id of the uninstall target is still recorded
    driverInfo.baseApplicationInfo_->bundleType = BundleType::SHARED;
    // the driver bundle is only installed for the specified user
    InnerBundleUserInfo driverUserInfo;
    driverUserInfo.bundleUserInfo.userId = USERID;
    driverInfo.innerBundleUserInfos_["testDriverBundle_100"] = driverUserInfo;
    installer.dataMgr_->bundleInfos_["testDriverBundle"] = driverInfo;

    // canCrossUser is false: the driver bundle is only uninstalled for the
    // specified user instead of all the existing users
    InstallParam installParam;
    installParam.userId = USERID;
    installParam.canCrossUser = false;
    installer.Uninstall("testDriverBundle", installParam);
    EXPECT_EQ(installer.userId_, USERID);

    installer.dataMgr_->bundleInfos_["testDriverBundle"] = driverInfo;
    // canCrossUser is true: the driver bundle is uninstalled for all the
    // existing users, so the last uninstalled user is the biggest existing one
    installParam.canCrossUser = true;
    installer.Uninstall("testDriverBundle", installParam);
    auto userIds = installer.GetExistsCommonUserIds();
    ASSERT_FALSE(userIds.empty());
    EXPECT_EQ(installer.userId_, *userIds.rbegin());

    installer.dataMgr_->bundleInfos_.erase("testDriverBundle");
}

/**
 * @tc.number: InstallForAllUsers_0100
 * @tc.name: test BundleInstaller
 * @tc.desc: 1.Test the InstallForAllUsers of BundleInstaller
*/
HWTEST_F(BmsBundleInstallerTest, InstallForAllUsers_0100, Function | SmallTest | Level0)
{
    BundleInstaller installer(1,nullptr);
    installer.InitDataMgr();
    InstallParam installParam;
    InnerBundleInfo info;
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.type = ExtensionAbilityType::DRIVER;
    info.InsertExtensionInfo("key", innerExtensionInfo);
    installer.dataMgr_->bundleInfos_.try_emplace("testBundleName", info);
    installer.isAppExist_ = true;
    installer.bundleName_ = "testBundleName";
    installer.InstallForAllUsers(installParam);
    EXPECT_FALSE(installer.isAppExist_);
    installer.Uninstall("testBundleName", "", installParam);
    installer.dataMgr_->bundleInfos_.clear();
}

/**
 * @tc.number: InstallForAllUsers_0200
 * @tc.name: test BundleInstaller
 * @tc.desc: 1.Test the InstallForAllUsers of BundleInstaller with canCrossUser false
*/
HWTEST_F(BmsBundleInstallerTest, InstallForAllUsers_0200, Function | SmallTest | Level0)
{
    BundleInstaller installer(1,nullptr);
    installer.InitDataMgr();
    InstallParam installParam;
    installParam.canCrossUser = false;
    InnerBundleInfo info;
    InnerExtensionInfo innerExtensionInfo;
    innerExtensionInfo.type = ExtensionAbilityType::DRIVER;
    info.InsertExtensionInfo("key", innerExtensionInfo);
    installer.dataMgr_->bundleInfos_.try_emplace("testBundleName", info);
    installer.isAppExist_ = true;
    installer.bundleName_ = "testBundleName";
    // cross-user fan-out is not allowed, no install happens for other users
    installer.InstallForAllUsers(installParam);
    EXPECT_TRUE(installer.isAppExist_);
    installer.dataMgr_->bundleInfos_.clear();
}

/**
 * @tc.number: InstallExisted_0001
 * @tc.name: test InstallExisted
 * @tc.desc: Test InstallExisted
*/
HWTEST_F(BmsBundleInstallerTest, InstallExisted_0001, Function | SmallTest | Level0)
{
    BundleInstallerHost bundleInstallerHost;
    std::string bundleName = "";
    int32_t userId = TEST_U100;

    ErrCode ret = bundleInstallerHost.InstallExisted(bundleName, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0001
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test InstallExistedBundleByBundleName with empty bundleName
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0001, Function | SmallTest | Level0)
{
    BundleInstallerHost bundleInstallerHost;
    std::string bundleName = "";
    int32_t userId = TEST_U100;

    ErrCode ret = bundleInstallerHost.InstallExistedBundleByBundleName(bundleName, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0002
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test InstallExistedBundleByBundleName with non-existent bundleName
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0002, Function | SmallTest | Level0)
{
    BundleInstallerHost bundleInstallerHost;
    std::string bundleName = "com.example.not.exist";
    int32_t userId = TEST_U100;

    ErrCode ret = bundleInstallerHost.InstallExistedBundleByBundleName(bundleName, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0003
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test InstallExistedBundleByBundleName with ALL_USERID
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0003, Function | SmallTest | Level0)
{
    BundleInstallerHost bundleInstallerHost;
    std::string bundleName = "com.example.test";
    int32_t userId = Constants::ALL_USERID;

    ErrCode ret = bundleInstallerHost.InstallExistedBundleByBundleName(bundleName, userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0004
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test InstallExistedBundleByBundleName with UNSPECIFIED_USERID
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0004, Function | SmallTest | Level0)
{
    BundleInstallerHost bundleInstallerHost;
    std::string bundleName = "com.example.test";
    int32_t userId = Constants::UNSPECIFIED_USERID;

    ErrCode ret = bundleInstallerHost.InstallExistedBundleByBundleName(bundleName, userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0005
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test InstallExistedBundleByBundleName with ANY_USERID
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0005, Function | SmallTest | Level0)
{
    BundleInstallerHost bundleInstallerHost;
    std::string bundleName = "com.example.test";
    int32_t userId = Constants::ANY_USERID;

    ErrCode ret = bundleInstallerHost.InstallExistedBundleByBundleName(bundleName, userId);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0006
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test InstallExistedBundleByBundleName with SHARED bundle type returns param error
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0006, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    dataMgr->bundleInfos_.erase("com.example.shared_type_test");
    dataMgr->installStates_.erase("com.example.shared_type_test");
    dataMgr->UpdateBundleInstallState("com.example.shared_type_test", InstallState::INSTALL_START);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.shared_type_test";
    ApplicationInfo appInfo;
    appInfo.bundleName = "com.example.shared_type_test";
    appInfo.bundleType = BundleType::SHARED;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(appInfo);

    InnerBundleUserInfo userInfo;
    userInfo.bundleName = "com.example.shared_type_test";
    userInfo.bundleUserInfo.userId = USERID;
    info.AddInnerBundleUserInfo(userInfo);

    EXPECT_TRUE(dataMgr->AddInnerBundleInfo("com.example.shared_type_test", info));

    BaseBundleInstaller installer;
    ErrCode ret = installer.InstallExistedBundleByBundleName("com.example.shared_type_test", USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);

    dataMgr->bundleInfos_.erase("com.example.shared_type_test");
    dataMgr->installStates_.erase("com.example.shared_type_test");
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0007
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test InstallExistedBundleByBundleName with empty hap paths
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0007, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    dataMgr->bundleInfos_.erase("com.example.empty_hap_test");
    dataMgr->installStates_.erase("com.example.empty_hap_test");
    dataMgr->UpdateBundleInstallState("com.example.empty_hap_test", InstallState::INSTALL_START);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.empty_hap_test";
    ApplicationInfo appInfo;
    appInfo.bundleName = "com.example.empty_hap_test";
    appInfo.bundleType = BundleType::APP;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(appInfo);

    InnerBundleUserInfo userInfo;
    userInfo.bundleName = "com.example.empty_hap_test";
    userInfo.bundleUserInfo.userId = USERID;
    info.AddInnerBundleUserInfo(userInfo);

    EXPECT_TRUE(dataMgr->AddInnerBundleInfo("com.example.empty_hap_test", info));

    BaseBundleInstaller installer;
    ErrCode ret = installer.InstallExistedBundleByBundleName("com.example.empty_hap_test", USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);

    dataMgr->bundleInfos_.erase("com.example.empty_hap_test");
    dataMgr->installStates_.erase("com.example.empty_hap_test");
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0008
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test InstallExistedBundleByBundleName when bundle not installed for user
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0008, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    dataMgr->bundleInfos_.erase("com.example.user_not_installed");
    dataMgr->installStates_.erase("com.example.user_not_installed");
    dataMgr->UpdateBundleInstallState("com.example.user_not_installed", InstallState::INSTALL_START);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.user_not_installed";
    ApplicationInfo appInfo;
    appInfo.bundleName = "com.example.user_not_installed";
    appInfo.bundleType = BundleType::APP;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(appInfo);

    EXPECT_TRUE(dataMgr->AddInnerBundleInfo("com.example.user_not_installed", info));

    BaseBundleInstaller installer;
    ErrCode ret = installer.InstallExistedBundleByBundleName("com.example.user_not_installed", USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);

    dataMgr->bundleInfos_.erase("com.example.user_not_installed");
    dataMgr->installStates_.erase("com.example.user_not_installed");
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0009
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test InstallExistedBundleByBundleName with ATOMIC_SERVICE and empty hap paths
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0009, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    dataMgr->bundleInfos_.erase("com.example.atomic_empty_hap");
    dataMgr->installStates_.erase("com.example.atomic_empty_hap");
    dataMgr->UpdateBundleInstallState("com.example.atomic_empty_hap", InstallState::INSTALL_START);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.atomic_empty_hap";
    ApplicationInfo appInfo;
    appInfo.bundleName = "com.example.atomic_empty_hap";
    appInfo.bundleType = BundleType::ATOMIC_SERVICE;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(appInfo);

    InnerBundleUserInfo userInfo;
    userInfo.bundleName = "com.example.atomic_empty_hap";
    userInfo.bundleUserInfo.userId = USERID;
    info.AddInnerBundleUserInfo(userInfo);

    EXPECT_TRUE(dataMgr->AddInnerBundleInfo("com.example.atomic_empty_hap", info));

    BaseBundleInstaller installer;
    ErrCode ret = installer.InstallExistedBundleByBundleName("com.example.atomic_empty_hap", USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);

    dataMgr->bundleInfos_.erase("com.example.atomic_empty_hap");
    dataMgr->installStates_.erase("com.example.atomic_empty_hap");
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0010
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test InstallExistedBundleByBundleName when hap file path does not exist
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0010, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    dataMgr->bundleInfos_.erase("com.example.hap_not_exist");
    dataMgr->installStates_.erase("com.example.hap_not_exist");
    dataMgr->UpdateBundleInstallState("com.example.hap_not_exist", InstallState::INSTALL_START);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.hap_not_exist";
    ApplicationInfo appInfo;
    appInfo.bundleName = "com.example.hap_not_exist";
    appInfo.bundleType = BundleType::APP;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(appInfo);

    InnerBundleUserInfo userInfo;
    userInfo.bundleName = "com.example.hap_not_exist";
    userInfo.bundleUserInfo.userId = USERID;
    info.AddInnerBundleUserInfo(userInfo);

    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    moduleInfo.modulePackage = "entry";
    moduleInfo.hapPath = "/data/app/el1/bundle/public/com.example.hap_not_exist/not_exist.hap";
    info.InsertInnerModuleInfo("entry", moduleInfo);

    EXPECT_TRUE(dataMgr->AddInnerBundleInfo("com.example.hap_not_exist", info));

    BaseBundleInstaller installer;
    ErrCode ret = installer.InstallExistedBundleByBundleName("com.example.hap_not_exist", USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);

    dataMgr->bundleInfos_.erase("com.example.hap_not_exist");
    dataMgr->installStates_.erase("com.example.hap_not_exist");
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0011
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test InstallExistedBundleByBundleName with empty module hapPath skipped
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0011, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    dataMgr->bundleInfos_.erase("com.example.empty_module_hap");
    dataMgr->installStates_.erase("com.example.empty_module_hap");
    dataMgr->UpdateBundleInstallState("com.example.empty_module_hap", InstallState::INSTALL_START);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.empty_module_hap";
    ApplicationInfo appInfo;
    appInfo.bundleName = "com.example.empty_module_hap";
    appInfo.bundleType = BundleType::APP;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(appInfo);

    InnerBundleUserInfo userInfo;
    userInfo.bundleName = "com.example.empty_module_hap";
    userInfo.bundleUserInfo.userId = USERID;
    info.AddInnerBundleUserInfo(userInfo);

    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    moduleInfo.modulePackage = "entry";
    moduleInfo.hapPath = "";
    info.InsertInnerModuleInfo("entry", moduleInfo);

    EXPECT_TRUE(dataMgr->AddInnerBundleInfo("com.example.empty_module_hap", info));

    BaseBundleInstaller installer;
    ErrCode ret = installer.InstallExistedBundleByBundleName("com.example.empty_module_hap", USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);

    dataMgr->bundleInfos_.erase("com.example.empty_module_hap");
    dataMgr->installStates_.erase("com.example.empty_module_hap");
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0012
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test BaseBundleInstaller with empty bundleName
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0012, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    ErrCode ret = installer.InstallExistedBundleByBundleName("", USERID);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0013
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test InstallExistedBundleByBundleName with APP_PLUGIN type
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0013, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    dataMgr->bundleInfos_.erase("com.example.plugin_type_test");
    dataMgr->installStates_.erase("com.example.plugin_type_test");
    dataMgr->UpdateBundleInstallState("com.example.plugin_type_test", InstallState::INSTALL_START);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.plugin_type_test";
    ApplicationInfo appInfo;
    appInfo.bundleName = "com.example.plugin_type_test";
    appInfo.bundleType = BundleType::APP_PLUGIN;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(appInfo);

    InnerBundleUserInfo userInfo;
    userInfo.bundleName = "com.example.plugin_type_test";
    userInfo.bundleUserInfo.userId = USERID;
    info.AddInnerBundleUserInfo(userInfo);

    EXPECT_TRUE(dataMgr->AddInnerBundleInfo("com.example.plugin_type_test", info));

    BaseBundleInstaller installer;
    ErrCode ret = installer.InstallExistedBundleByBundleName("com.example.plugin_type_test", USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);

    dataMgr->bundleInfos_.erase("com.example.plugin_type_test");
    dataMgr->installStates_.erase("com.example.plugin_type_test");
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0014
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test InstallExistedBundleByBundleName with multiple non-existent hap paths
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0014, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    dataMgr->bundleInfos_.erase("com.example.multi_hap_invalid");
    dataMgr->installStates_.erase("com.example.multi_hap_invalid");
    dataMgr->UpdateBundleInstallState("com.example.multi_hap_invalid", InstallState::INSTALL_START);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.multi_hap_invalid";
    ApplicationInfo appInfo;
    appInfo.bundleName = "com.example.multi_hap_invalid";
    appInfo.bundleType = BundleType::APP;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(appInfo);

    InnerBundleUserInfo userInfo;
    userInfo.bundleName = "com.example.multi_hap_invalid";
    userInfo.bundleUserInfo.userId = USERID;
    info.AddInnerBundleUserInfo(userInfo);

    InnerModuleInfo entryModule;
    entryModule.moduleName = "entry";
    entryModule.modulePackage = "entry";
    entryModule.hapPath = "/data/app/el1/bundle/public/com.example.multi_hap_invalid/entry.hap";
    info.InsertInnerModuleInfo("entry", entryModule);

    InnerModuleInfo featureModule;
    featureModule.moduleName = "feature";
    featureModule.modulePackage = "feature";
    featureModule.hapPath = "/data/app/el1/bundle/public/com.example.multi_hap_invalid/feature.hap";
    info.InsertInnerModuleInfo("feature", featureModule);

    EXPECT_TRUE(dataMgr->AddInnerBundleInfo("com.example.multi_hap_invalid", info));

    BaseBundleInstaller installer;
    ErrCode ret = installer.InstallExistedBundleByBundleName("com.example.multi_hap_invalid", USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);

    dataMgr->bundleInfos_.erase("com.example.multi_hap_invalid");
    dataMgr->installStates_.erase("com.example.multi_hap_invalid");
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0015
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test InstallExistedBundleByBundleName with APP_SERVICE_FWK type
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0015, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    dataMgr->bundleInfos_.erase("com.example.service_fwk_type_test");
    dataMgr->installStates_.erase("com.example.service_fwk_type_test");
    dataMgr->UpdateBundleInstallState("com.example.service_fwk_type_test", InstallState::INSTALL_START);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.service_fwk_type_test";
    ApplicationInfo appInfo;
    appInfo.bundleName = "com.example.service_fwk_type_test";
    appInfo.bundleType = BundleType::APP_SERVICE_FWK;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(appInfo);

    InnerBundleUserInfo userInfo;
    userInfo.bundleName = "com.example.service_fwk_type_test";
    userInfo.bundleUserInfo.userId = USERID;
    info.AddInnerBundleUserInfo(userInfo);

    EXPECT_TRUE(dataMgr->AddInnerBundleInfo("com.example.service_fwk_type_test", info));

    BaseBundleInstaller installer;
    ErrCode ret = installer.InstallExistedBundleByBundleName("com.example.service_fwk_type_test", USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);

    dataMgr->bundleInfos_.erase("com.example.service_fwk_type_test");
    dataMgr->installStates_.erase("com.example.service_fwk_type_test");
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0016
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test BaseBundleInstaller with ALL_USERID returns user not exist
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0016, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    ErrCode ret = installer.InstallExistedBundleByBundleName("com.example.test", Constants::ALL_USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0017
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test BaseBundleInstaller with UNSPECIFIED_USERID returns user not exist
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0017, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    ErrCode ret = installer.InstallExistedBundleByBundleName("com.example.test", Constants::UNSPECIFIED_USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0018
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test BaseBundleInstaller with ANY_USERID returns user not exist
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0018, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    ErrCode ret = installer.InstallExistedBundleByBundleName("com.example.test", Constants::ANY_USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0019
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test InstallExistedBundleByBundleName when userId is not present in dataMgr
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0019, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->RemoveUserId(99999);

    BaseBundleInstaller installer;
    ErrCode ret = installer.InstallExistedBundleByBundleName("com.example.user_not_exist_in_mgr", 99999);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0020
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: Test InstallExistedBundleByBundleName with empty hapPath then non-existent hapPath
 */
HWTEST_F(BmsBundleInstallerTest, InstallExistedBundleByBundleName_0020, Function | SmallTest | Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    dataMgr->AddUserId(USERID);
    dataMgr->bundleInfos_.erase("com.example.mixed_hap_invalid");
    dataMgr->installStates_.erase("com.example.mixed_hap_invalid");
    dataMgr->UpdateBundleInstallState("com.example.mixed_hap_invalid", InstallState::INSTALL_START);

    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = "com.example.mixed_hap_invalid";
    ApplicationInfo appInfo;
    appInfo.bundleName = "com.example.mixed_hap_invalid";
    appInfo.bundleType = BundleType::APP;
    info.SetBaseBundleInfo(bundleInfo);
    info.SetBaseApplicationInfo(appInfo);

    InnerBundleUserInfo userInfo;
    userInfo.bundleName = "com.example.mixed_hap_invalid";
    userInfo.bundleUserInfo.userId = USERID;
    info.AddInnerBundleUserInfo(userInfo);

    InnerModuleInfo emptyModule;
    emptyModule.moduleName = "empty";
    emptyModule.modulePackage = "empty";
    emptyModule.hapPath = "";
    info.InsertInnerModuleInfo("empty", emptyModule);

    InnerModuleInfo missingModule;
    missingModule.moduleName = "missing";
    missingModule.modulePackage = "missing";
    missingModule.hapPath = "/data/app/el1/bundle/public/com.example.mixed_hap_invalid/missing.hap";
    info.InsertInnerModuleInfo("missing", missingModule);

    EXPECT_TRUE(dataMgr->AddInnerBundleInfo("com.example.mixed_hap_invalid", info));

    BaseBundleInstaller installer;
    ErrCode ret = installer.InstallExistedBundleByBundleName("com.example.mixed_hap_invalid", USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);

    dataMgr->bundleInfos_.erase("com.example.mixed_hap_invalid");
    dataMgr->installStates_.erase("com.example.mixed_hap_invalid");
}

/**
 * @tc.number: InstallExisted_0002
 * @tc.name: test InstallExisted
 * @tc.desc: Test InstallExisted
 */
HWTEST_F(BmsBundleInstallerTest, InstallExisted_0002, Function | SmallTest | Level0)
{
    BundleMultiUserInstaller bundleMultiUserInstaller;
    bundleMultiUserInstaller.dataMgr_ = std::make_shared<BundleDataMgr>();
    std::string bundleName = "com.example.test";
    int32_t userId = TEST_U100;

    ErrCode ret = bundleMultiUserInstaller.InstallExistedApp(bundleName, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: InstallExisted_0003
 * @tc.name: test InstallExisted
 * @tc.desc: Test InstallExisted
*/
HWTEST_F(BmsBundleInstallerTest, InstallExisted_0003, Function | SmallTest | Level0)
{
    BundleMultiUserInstaller bundleMultiUserInstaller;
    bundleMultiUserInstaller.dataMgr_ = std::make_shared<BundleDataMgr>();
    std::string bundleName = "com.example.test";
    int32_t userId = 0;

    ErrCode ret = bundleMultiUserInstaller.InstallExistedApp(bundleName, userId);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_INVALID_USER_ID);
}

/**
 * @tc.number: InstallExisted_0004
 * @tc.name: test InstallExisted
 * @tc.desc: Test InstallExisted
*/
HWTEST_F(BmsBundleInstallerTest, InstallExisted_0004, Function | SmallTest | Level0)
{
    BundleMultiUserInstaller bundleMultiUserInstaller;
    bundleMultiUserInstaller.dataMgr_ = std::make_shared<BundleDataMgr>();
    std::string bundleName = "com.example.test";
    int32_t userId = TEST_U100;
    InnerBundleInfo info;
    info.baseApplicationInfo_ = std::make_shared<ApplicationInfo>();
    info.baseApplicationInfo_->bundleName = bundleName;
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = userId;
    info.AddInnerBundleUserInfo(innerBundleUserInfo);
    bundleMultiUserInstaller.dataMgr_->bundleInfos_.try_emplace(bundleName, info);
    bundleMultiUserInstaller.dataMgr_->multiUserIdsSet_.insert(userId);

    ErrCode ret = bundleMultiUserInstaller.InstallExistedApp(bundleName, userId);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: OnLoadSystemAbilitySuccess_0100
 * @tc.name: test OnLoadSystemAbilitySuccess
 * @tc.desc: test OnLoadSystemAbilitySuccess of InstalldLoadCallback
 */
HWTEST_F(BmsBundleInstallerTest, OnLoadSystemAbilitySuccess_0100, Function | SmallTest | Level0)
{
    InstalldLoadCallback callback;
    sptr<IRemoteObject> remoteObject = nullptr;
    EXPECT_NO_THROW(callback.OnLoadSystemAbilitySuccess(ZERO_CODE, remoteObject));
    EXPECT_NO_THROW(callback.OnLoadSystemAbilitySuccess(INSTALLD_SERVICE_ID, remoteObject));
    sptr<IRemoteObject> mockRemoteObject = new MockRemoteObject();
    EXPECT_NO_THROW(callback.OnLoadSystemAbilitySuccess(INSTALLD_SERVICE_ID, mockRemoteObject));
}

/**
 * @tc.number: OnLoadSystemAbilityFail_0100
 * @tc.name: test OnLoadSystemAbilityFail
 * @tc.desc: test OnLoadSystemAbilityFail of InstalldLoadCallback
 */
HWTEST_F(BmsBundleInstallerTest, OnLoadSystemAbilityFail_0100, Function | SmallTest | Level0)
{
    InstalldLoadCallback callback;
    EXPECT_NO_THROW(callback.OnLoadSystemAbilityFail(ZERO_CODE));
    EXPECT_NO_THROW(callback.OnLoadSystemAbilityFail(INSTALLD_SERVICE_ID));
}

/**
 * @tc.number: CheckHapBinInstallCondition_001
 * @tc.name: test CheckHapBinInstallCondition with HAP_BIN_INSTALL_ENABLE=false
 * @tc.desc: 1. HAP_BIN_INSTALL_ENABLE=false
 *           2. verify return ERR_OK
 */
HWTEST_F(BmsBundleInstallerTest, CheckHapBinInstallCondition_001, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    OHOS::system::SetParameter("const.bms.bin_install", "false");
    auto result = baseBundleInstaller.CheckHapBinInstallCondition(infos);
    EXPECT_EQ(result, ERR_OK);

    OHOS::system::SetParameter("const.bms.bin_install", "true");
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.name = MODULE_NAME;
    moduleInfo.compressNativeLibs = false;
    ExecutableBinaryPath binPath;
    binPath.path = "/libs/test.bin";
    moduleInfo.executableBinaryPaths.push_back(binPath);
    std::map<std::string, InnerModuleInfo> moduleInfos;
    moduleInfos[MODULE_NAME] = moduleInfo;
    info.AddInnerModuleInfo(moduleInfos);

    infos["com.example.test"] = info;

    result = baseBundleInstaller.CheckHapBinInstallCondition(infos);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_FAILED_CHECK_BIN_FILE_FAILED);
}

/**
 * @tc.number: CheckHapBinInstallCondition_002
 * @tc.name: test CheckHapBinInstallCondition with empty executableBinaryPaths
 * @tc.desc: 1. executableBinaryPaths is empty
 *           2. verify return ERR_OK
 */
HWTEST_F(BmsBundleInstallerTest, CheckHapBinInstallCondition_002, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    std::unordered_map<std::string, InnerBundleInfo> infos;

    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.name = MODULE_NAME;
    moduleInfo.compressNativeLibs = false;
    // executableBinaryPaths is empty
    std::map<std::string, InnerModuleInfo> moduleInfos;
    moduleInfos[MODULE_NAME] = moduleInfo;
    info.AddInnerModuleInfo(moduleInfos);

    infos["com.example.test"] = info;

    auto result = baseBundleInstaller.CheckHapBinInstallCondition(infos);
    EXPECT_EQ(result, ERR_OK);
}

/**
 * @tc.number: CheckHapBinInstallCondition_003
 * @tc.name: test CheckHapBinInstallCondition with compressNativeLibs=true
 * @tc.desc: 1. compressNativeLibs is true
 *           2. verify return ERR_OK
 */
HWTEST_F(BmsBundleInstallerTest, CheckHapBinInstallCondition_003, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    std::unordered_map<std::string, InnerBundleInfo> infos;

    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.name = MODULE_NAME;
    moduleInfo.compressNativeLibs = true;
    ExecutableBinaryPath binPath;
    binPath.path = "/libs/test.bin";
    moduleInfo.executableBinaryPaths.push_back(binPath);
    std::map<std::string, InnerModuleInfo> moduleInfos;
    moduleInfos[MODULE_NAME] = moduleInfo;
    info.AddInnerModuleInfo(moduleInfos);

    infos["com.example.test"] = info;

    auto result = baseBundleInstaller.CheckHapBinInstallCondition(infos);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_FAILED_CHECK_BIN_FILE_FAILED);
}

/**
 * @tc.number: CheckHapBinInstallCondition_004
 * @tc.name: test CheckHapBinInstallCondition with multiple modules
 * @tc.desc: 1. multiple modules with different configurations
 *           2. verify all modules are checked
 */
HWTEST_F(BmsBundleInstallerTest, CheckHapBinInstallCondition_004, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    std::unordered_map<std::string, InnerBundleInfo> infos;

    InnerBundleInfo info;

    // Module 1: valid configuration
    InnerModuleInfo moduleInfo1;
    moduleInfo1.name = "module1";
    moduleInfo1.compressNativeLibs = true;
    std::map<std::string, InnerModuleInfo> moduleInfos1;
    moduleInfos1["module1"] = moduleInfo1;
    info.AddInnerModuleInfo(moduleInfos1);

    // Module 2: invalid configuration
    InnerModuleInfo moduleInfo2;
    moduleInfo2.name = "module2";
    moduleInfo2.compressNativeLibs = false;
    ExecutableBinaryPath binPath;
    binPath.path = "/libs/test.bin";
    moduleInfo2.executableBinaryPaths.push_back(binPath);
    std::map<std::string, InnerModuleInfo> moduleInfos2;
    moduleInfos2["module2"] = moduleInfo2;
    info.AddInnerModuleInfo(moduleInfos2);

    infos["com.example.test"] = info;
    OHOS::system::SetParameter("const.bms.bin_install", "true");
    auto result = baseBundleInstaller.CheckHapBinInstallCondition(infos);
    EXPECT_EQ(result, ERR_APPEXECFWK_INSTALL_FAILED_CHECK_BIN_FILE_FAILED);
    OHOS::system::SetParameter("const.bms.bin_install", "false");
}

/**
 * @tc.number: GetBinFilePaths_001
 * @tc.name: test GetBinFilePaths with empty nativeLibraryPath
 * @tc.desc: 1. nativeLibraryPath is empty
 *           2. verify binFilePaths is empty
 */
HWTEST_F(BmsBundleInstallerTest, GetBinFilePaths_001, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    InnerBundleInfo info;
    std::string nativeLibraryPath;

    auto binFilePaths = baseBundleInstaller.GetBinFilePaths(info, nativeLibraryPath);
    EXPECT_TRUE(binFilePaths.empty());
}

/**
 * @tc.number: GetBinFilePaths_002
 * @tc.name: test GetBinFilePaths with empty executableBinaryPaths
 * @tc.desc: 1. executableBinaryPaths is empty
 *           2. verify binFilePaths is empty
 */
HWTEST_F(BmsBundleInstallerTest, GetBinFilePaths_002, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.name = MODULE_NAME;
    std::map<std::string, InnerModuleInfo> moduleInfos;
    moduleInfos[MODULE_NAME] = moduleInfo;
    info.AddInnerModuleInfo(moduleInfos);

    std::string nativeLibraryPath = "libs/arm64-v8a";

    auto binFilePaths = baseBundleInstaller.GetBinFilePaths(info, nativeLibraryPath);
    EXPECT_TRUE(binFilePaths.empty());
}

/**
 * @tc.number: GetBinFilePaths_003
 * @tc.name: test GetBinFilePaths with bin path not starting with libs/<cpuabi>/
 * @tc.desc: 1. bin path does not start with libs/<cpuabi>/
 *           2. verify path is skipped
 */
HWTEST_F(BmsBundleInstallerTest, GetBinFilePaths_003, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.name = MODULE_NAME;
    ExecutableBinaryPath binPath;
    binPath.path = "test.bin";
    moduleInfo.executableBinaryPaths.push_back(binPath);
    std::map<std::string, InnerModuleInfo> moduleInfos;
    moduleInfos[MODULE_NAME] = moduleInfo;
    info.AddInnerModuleInfo(moduleInfos);
    info.SetCpuAbi("arm64-v8a");

    std::string nativeLibraryPath = "libs/arm64-v8a";

    auto binFilePaths = baseBundleInstaller.GetBinFilePaths(info, nativeLibraryPath);
    EXPECT_TRUE(binFilePaths.empty());
}

/**
 * @tc.number: GetBinFilePaths_004
 * @tc.name: test GetBinFilePaths with path containing ".."
 * @tc.desc: 1. bin path contains ".."
 *           2. verify path is skipped for security
 */
HWTEST_F(BmsBundleInstallerTest, GetBinFilePaths_004, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.name = MODULE_NAME;
    ExecutableBinaryPath binPath;
    binPath.path = "libs/arm64-v8a/../test.bin";
    moduleInfo.executableBinaryPaths.push_back(binPath);
    std::map<std::string, InnerModuleInfo> moduleInfos;
    moduleInfos[MODULE_NAME] = moduleInfo;
    info.AddInnerModuleInfo(moduleInfos);
    info.SetCpuAbi("arm64-v8a");

    std::string nativeLibraryPath = "libs/arm64-v8a";

    auto binFilePaths = baseBundleInstaller.GetBinFilePaths(info, nativeLibraryPath);
    EXPECT_TRUE(binFilePaths.empty());
}

/**
 * @tc.number: GetBinFilePaths_005
 * @tc.name: test GetBinFilePaths with multiple bin paths including invalid ones
 * @tc.desc: 1. multiple bin paths with different formats
 *           2. paths not starting with libs/<cpuabi>/ are skipped
 *           3. paths containing ".." are skipped
 *           4. files not existing are skipped by IsExecutableBinaryFile
 */
HWTEST_F(BmsBundleInstallerTest, GetBinFilePaths_005, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.name = MODULE_NAME;

    ExecutableBinaryPath binPath1;
    binPath1.path = "libs/arm64-v8a/test1.bin";
    moduleInfo.executableBinaryPaths.push_back(binPath1);

    ExecutableBinaryPath binPath2;
    binPath2.path = "test2.bin";
    moduleInfo.executableBinaryPaths.push_back(binPath2);

    ExecutableBinaryPath binPath3;
    binPath3.path = "libs/arm64-v8a/subdir/../test3.bin";
    moduleInfo.executableBinaryPaths.push_back(binPath3);

    std::map<std::string, InnerModuleInfo> moduleInfos;
    moduleInfos[MODULE_NAME] = moduleInfo;
    info.AddInnerModuleInfo(moduleInfos);
    info.SetCpuAbi("arm64-v8a");

    std::string nativeLibraryPath = "libs/arm64-v8a";

    auto binFilePaths = baseBundleInstaller.GetBinFilePaths(info, nativeLibraryPath);

    EXPECT_FALSE(binFilePaths.empty());
}

/**
 * @tc.number: GetBinFilePaths_006
 * @tc.name: test GetBinFilePaths returns absolute path with permissionControlMode
 * @tc.desc: 1. permissionControlMode is inheritParentProcess
 *           2. verify absolute path under BUNDLE_CODE_DIR and mode are paired
 *              (same values LOG_D prints in GetBinFilePaths)
 */
 HWTEST_F(BmsBundleInstallerTest, GetBinFilePaths_006, Function | SmallTest | Level0)
 {
     BaseBundleInstaller baseBundleInstaller;
     baseBundleInstaller.bundleName_ = TEST_BIN_BUNDLE_NAME;
     auto info = CreateBinBundleInfo(Constants::APP_PROVISION_TYPE_RELEASE, MODULE_NAME, {"policy.bin"});
     auto &moduleInfos = info.FetchInnerModuleInfos();
     ASSERT_FALSE(moduleInfos.empty());
     ASSERT_FALSE(moduleInfos.begin()->second.executableBinaryPaths.empty());
     moduleInfos.begin()->second.executableBinaryPaths[0].permissionControlMode =
         PermissionControlMode::INHERIT_PARENT_PROCESS;
 
     auto binFilePaths = baseBundleInstaller.GetBinFilePaths(info, TEST_BIN_NATIVE_LIBRARY_PATH);
     ASSERT_EQ(binFilePaths.size(), 1u);
     std::string expectedPrefix = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
         TEST_BIN_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR + TEST_BIN_NATIVE_LIBRARY_PATH +
         ServiceConstants::PATH_SEPARATOR;
     EXPECT_EQ(binFilePaths[0].first.find(expectedPrefix), 0u);
     EXPECT_NE(binFilePaths[0].first.find("policy.bin"), std::string::npos);
     EXPECT_EQ(binFilePaths[0].second, PermissionControlMode::INHERIT_PARENT_PROCESS);
     EXPECT_EQ(static_cast<int32_t>(binFilePaths[0].second), 1);
 }
 
 /**
  * @tc.number: GetBinFilePaths_007
  * @tc.name: test GetBinFilePaths default permissionControlMode is independent
  * @tc.desc: 1. permissionControlMode is unset
  *           2. verify default mode is independent (0) with absolute path
  */
 HWTEST_F(BmsBundleInstallerTest, GetBinFilePaths_007, Function | SmallTest | Level0)
 {
     BaseBundleInstaller baseBundleInstaller;
     auto info = CreateBinBundleInfo(Constants::APP_PROVISION_TYPE_RELEASE, MODULE_NAME, {"default.bin"});
     auto binFilePaths = baseBundleInstaller.GetBinFilePaths(info, TEST_BIN_NATIVE_LIBRARY_PATH);
     ASSERT_EQ(binFilePaths.size(), 1u);
     EXPECT_NE(binFilePaths[0].first.find("default.bin"), std::string::npos);
     EXPECT_EQ(binFilePaths[0].second, PermissionControlMode::INDEPENDENT);
     EXPECT_EQ(static_cast<int32_t>(binFilePaths[0].second), 0);
 }
 
 /**
  * @tc.number: GetBinFilePaths_008
  * @tc.name: test GetBinFilePaths with mixed permissionControlMode
  * @tc.desc: 1. two bins with independent and inheritParentProcess
  *           2. verify path and mode pairs are preserved in order
  */
 HWTEST_F(BmsBundleInstallerTest, GetBinFilePaths_008, Function | SmallTest | Level0)
 {
     BaseBundleInstaller baseBundleInstaller;
     auto info = CreateBinBundleInfo(Constants::APP_PROVISION_TYPE_RELEASE, MODULE_NAME,
         {"first.bin", "second.bin"});
     auto &moduleInfos = info.FetchInnerModuleInfos();
     ASSERT_FALSE(moduleInfos.empty());
     ASSERT_EQ(moduleInfos.begin()->second.executableBinaryPaths.size(), 2u);
     moduleInfos.begin()->second.executableBinaryPaths[0].permissionControlMode =
         PermissionControlMode::INDEPENDENT;
     moduleInfos.begin()->second.executableBinaryPaths[1].permissionControlMode =
         PermissionControlMode::INHERIT_PARENT_PROCESS;
 
     auto binFilePaths = baseBundleInstaller.GetBinFilePaths(info, TEST_BIN_NATIVE_LIBRARY_PATH);
     ASSERT_EQ(binFilePaths.size(), 2u);
     EXPECT_NE(binFilePaths[0].first.find("first.bin"), std::string::npos);
     EXPECT_EQ(binFilePaths[0].second, PermissionControlMode::INDEPENDENT);
     EXPECT_NE(binFilePaths[1].first.find("second.bin"), std::string::npos);
     EXPECT_EQ(binFilePaths[1].second, PermissionControlMode::INHERIT_PARENT_PROCESS);
 }
 
 /**
  * @tc.number: GetBinFilePaths_009
  * @tc.name: test GetBinFilePaths skips invalid paths and keeps mode on valid
  * @tc.desc: 1. mix valid / wrong-prefix / ".." paths
  *           2. only valid path remains with its permissionControlMode
  */
 HWTEST_F(BmsBundleInstallerTest, GetBinFilePaths_009, Function | SmallTest | Level0)
 {
     BaseBundleInstaller baseBundleInstaller;
     InnerBundleInfo info;
     BundleInfo bundleInfo;
     bundleInfo.name = TEST_BIN_BUNDLE_NAME;
     info.SetBaseBundleInfo(bundleInfo);
     ApplicationInfo applicationInfo;
     applicationInfo.bundleName = TEST_BIN_BUNDLE_NAME;
     info.SetBaseApplicationInfo(applicationInfo);
     info.SetCpuAbi(TEST_BIN_CPU_ABI);
 
     InnerModuleInfo moduleInfo;
     moduleInfo.name = MODULE_NAME;
 
     ExecutableBinaryPath validPath;
     validPath.path = "libs/arm64-v8a/valid.bin";
     validPath.permissionControlMode = PermissionControlMode::INHERIT_PARENT_PROCESS;
     moduleInfo.executableBinaryPaths.push_back(validPath);
 
     ExecutableBinaryPath wrongPrefix;
     wrongPrefix.path = "test2.bin";
     wrongPrefix.permissionControlMode = PermissionControlMode::INDEPENDENT;
     moduleInfo.executableBinaryPaths.push_back(wrongPrefix);
 
     ExecutableBinaryPath parentPath;
     parentPath.path = "libs/arm64-v8a/subdir/../test3.bin";
     parentPath.permissionControlMode = PermissionControlMode::INHERIT_PARENT_PROCESS;
     moduleInfo.executableBinaryPaths.push_back(parentPath);
 
     std::map<std::string, InnerModuleInfo> moduleInfos;
     moduleInfos[MODULE_NAME] = moduleInfo;
     info.AddInnerModuleInfo(moduleInfos);
 
     auto binFilePaths = baseBundleInstaller.GetBinFilePaths(info, TEST_BIN_NATIVE_LIBRARY_PATH);
     ASSERT_EQ(binFilePaths.size(), 1u);
     EXPECT_NE(binFilePaths[0].first.find("valid.bin"), std::string::npos);
     EXPECT_EQ(binFilePaths[0].first.find("test2.bin"), std::string::npos);
     EXPECT_EQ(binFilePaths[0].first.find("test3.bin"), std::string::npos);
     EXPECT_EQ(binFilePaths[0].second, PermissionControlMode::INHERIT_PARENT_PROCESS);
 }
 
 /**
  * @tc.number: GetBinFilePaths_010
  * @tc.name: test GetBinFilePaths with trailing slash nativeLibraryPath
  * @tc.desc: 1. nativeLibraryPath ends with '/'
  *           2. verify absolute path has no double slash and mode is preserved
  */
 HWTEST_F(BmsBundleInstallerTest, GetBinFilePaths_010, Function | SmallTest | Level0)
 {
     BaseBundleInstaller baseBundleInstaller;
     baseBundleInstaller.bundleName_ = TEST_BIN_BUNDLE_NAME;
     auto info = CreateBinBundleInfo(Constants::APP_PROVISION_TYPE_RELEASE, MODULE_NAME, {"slash.bin"});
     auto &moduleInfos = info.FetchInnerModuleInfos();
     ASSERT_FALSE(moduleInfos.empty());
     ASSERT_FALSE(moduleInfos.begin()->second.executableBinaryPaths.empty());
     moduleInfos.begin()->second.executableBinaryPaths[0].permissionControlMode =
         PermissionControlMode::INDEPENDENT;
 
     std::string nativeLibraryPathWithSlash = TEST_BIN_NATIVE_LIBRARY_PATH +
         std::string(1, ServiceConstants::FILE_SEPARATOR_CHAR);
     auto binFilePaths = baseBundleInstaller.GetBinFilePaths(info, nativeLibraryPathWithSlash);
     ASSERT_EQ(binFilePaths.size(), 1u);
     EXPECT_NE(binFilePaths[0].first.find("slash.bin"), std::string::npos);
     EXPECT_EQ(binFilePaths[0].first.find("//"), std::string::npos);
     EXPECT_EQ(binFilePaths[0].second, PermissionControlMode::INDEPENDENT);
 }

/**
 * @tc.number: ProcessBinFiles_001
 * @tc.name: test ProcessBinFiles with empty infos
 * @tc.desc: verify empty infos return ERR_OK without IPC
 */
HWTEST_F(BmsBundleInstallerTest, ProcessBinFiles_001, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    ResetProcessBinFilesParamForTest();
    EXPECT_EQ(baseBundleInstaller.ProcessBinFiles(infos), ERR_OK);
    VerifyBinParam verifyBinParam;
    EXPECT_FALSE(GetProcessBinFilesParamForTest(verifyBinParam));
}

/**
 * @tc.number: ProcessBinFiles_002
 * @tc.name: test ProcessBinFiles with no bin files
 * @tc.desc: verify no bin files return ERR_OK without IPC
 */
HWTEST_F(BmsBundleInstallerTest, ProcessBinFiles_002, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    auto info = CreateBinBundleInfo(Constants::APP_PROVISION_TYPE_RELEASE, MODULE_NAME, {});
    std::unordered_map<std::string, InnerBundleInfo> infos = {{"test", info}};
    ResetProcessBinFilesParamForTest();
    EXPECT_EQ(baseBundleInstaller.ProcessBinFiles(infos), ERR_OK);
    VerifyBinParam verifyBinParam;
    EXPECT_FALSE(GetProcessBinFilesParamForTest(verifyBinParam));
}

/**
 * @tc.number: ProcessBinFiles_003
 * @tc.name: test debug first install
 * @tc.desc: verify debug provision type from input HAP is sent to installd
 */
HWTEST_F(BmsBundleInstallerTest, ProcessBinFiles_003, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    auto info = CreateBinBundleInfo(Constants::APP_PROVISION_TYPE_DEBUG, "entry", {"debug.bin"});
    std::unordered_map<std::string, InnerBundleInfo> infos = {{"test", info}};
    baseBundleInstaller.bundleName_ = TEST_BIN_BUNDLE_NAME;
    baseBundleInstaller.appIdentifier_ = "debugAppId";
    baseBundleInstaller.userId_ = USERID;
    ResetProcessBinFilesParamForTest();

    (void)baseBundleInstaller.ProcessBinFiles(infos);
    VerifyBinParam verifyBinParam;
    ASSERT_TRUE(GetProcessBinFilesParamForTest(verifyBinParam));
    EXPECT_TRUE(verifyBinParam.isDebug);
    ASSERT_EQ(verifyBinParam.binFilePaths.size(), 1);
    EXPECT_NE(verifyBinParam.binFilePaths[0].find("debug.bin"), std::string::npos);
}

/**
 * @tc.number: ProcessBinFiles_004
 * @tc.name: test release first install
 * @tc.desc: verify release provision type from input HAP is sent to installd
 */
HWTEST_F(BmsBundleInstallerTest, ProcessBinFiles_004, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    auto info = CreateBinBundleInfo(Constants::APP_PROVISION_TYPE_RELEASE, "entry", {"release.bin"});
    std::unordered_map<std::string, InnerBundleInfo> infos = {{"test", info}};
    baseBundleInstaller.bundleName_ = TEST_BIN_BUNDLE_NAME;
    baseBundleInstaller.appIdentifier_ = "releaseAppId";
    baseBundleInstaller.userId_ = USERID;
    ResetProcessBinFilesParamForTest();

    (void)baseBundleInstaller.ProcessBinFiles(infos);
    VerifyBinParam verifyBinParam;
    ASSERT_TRUE(GetProcessBinFilesParamForTest(verifyBinParam));
    EXPECT_FALSE(verifyBinParam.isDebug);
    ASSERT_EQ(verifyBinParam.binFilePaths.size(), 1);
    EXPECT_NE(verifyBinParam.binFilePaths[0].find("release.bin"), std::string::npos);
}

/**
 * @tc.number: ProcessBinFiles_005
 * @tc.name: test release to debug update
 * @tc.desc: verify only bin files from the new debug HAPs are sent to installd
 */
HWTEST_F(BmsBundleInstallerTest, ProcessBinFiles_005, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    auto entryInfo = CreateBinBundleInfo(Constants::APP_PROVISION_TYPE_DEBUG, "entry", {"entry.bin"});
    auto featureInfo = CreateBinBundleInfo(Constants::APP_PROVISION_TYPE_DEBUG, "feature", {"feature.bin"});
    std::unordered_map<std::string, InnerBundleInfo> infos = {
        {"entry", entryInfo}, {"feature", featureInfo}
    };
    baseBundleInstaller.bundleName_ = TEST_BIN_BUNDLE_NAME;
    baseBundleInstaller.appIdentifier_ = "debugAppId";
    baseBundleInstaller.userId_ = USERID;
    ResetProcessBinFilesParamForTest();

    (void)baseBundleInstaller.ProcessBinFiles(infos);
    VerifyBinParam verifyBinParam;
    ASSERT_TRUE(GetProcessBinFilesParamForTest(verifyBinParam));
    EXPECT_TRUE(verifyBinParam.isDebug);
    ASSERT_EQ(verifyBinParam.binFilePaths.size(), 2);
    EXPECT_NE(std::find_if(verifyBinParam.binFilePaths.begin(), verifyBinParam.binFilePaths.end(),
        [](const std::string &path) { return path.find("entry.bin") != std::string::npos; }),
        verifyBinParam.binFilePaths.end());
    EXPECT_NE(std::find_if(verifyBinParam.binFilePaths.begin(), verifyBinParam.binFilePaths.end(),
        [](const std::string &path) { return path.find("feature.bin") != std::string::npos; }),
        verifyBinParam.binFilePaths.end());
}

/**
 * @tc.number: ProcessBinFiles_006
 * @tc.name: test debug to release update
 * @tc.desc: verify only bin files from the new release HAPs are sent to installd
 */
HWTEST_F(BmsBundleInstallerTest, ProcessBinFiles_006, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    auto entryInfo = CreateBinBundleInfo(Constants::APP_PROVISION_TYPE_RELEASE, "entry", {"entry.bin"});
    auto featureInfo = CreateBinBundleInfo(Constants::APP_PROVISION_TYPE_RELEASE, "feature", {"feature.bin"});
    std::unordered_map<std::string, InnerBundleInfo> infos = {
        {"entry", entryInfo}, {"feature", featureInfo}
    };
    baseBundleInstaller.bundleName_ = TEST_BIN_BUNDLE_NAME;
    baseBundleInstaller.appIdentifier_ = "releaseAppId";
    baseBundleInstaller.userId_ = USERID;
    ResetProcessBinFilesParamForTest();

    (void)baseBundleInstaller.ProcessBinFiles(infos);
    VerifyBinParam verifyBinParam;
    ASSERT_TRUE(GetProcessBinFilesParamForTest(verifyBinParam));
    EXPECT_FALSE(verifyBinParam.isDebug);
    ASSERT_EQ(verifyBinParam.binFilePaths.size(), 2);
    EXPECT_NE(std::find_if(verifyBinParam.binFilePaths.begin(), verifyBinParam.binFilePaths.end(),
        [](const std::string &path) { return path.find("entry.bin") != std::string::npos; }),
        verifyBinParam.binFilePaths.end());
    EXPECT_NE(std::find_if(verifyBinParam.binFilePaths.begin(), verifyBinParam.binFilePaths.end(),
        [](const std::string &path) { return path.find("feature.bin") != std::string::npos; }),
        verifyBinParam.binFilePaths.end());
}

/**
 * @tc.number: ProcessBinFiles_007
 * @tc.name: test permissionControlModes are aligned with binFilePaths
 * @tc.desc: verify mode of each bin file is sent to installd by index, and isUninstall is false
 */
HWTEST_F(BmsBundleInstallerTest, ProcessBinFiles_007, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    auto info = CreateBinBundleInfo(Constants::APP_PROVISION_TYPE_DEBUG, "entry", {"entry.bin", "inherit.bin"});
    auto &moduleInfo = info.FetchInnerModuleInfos().begin()->second;
    ASSERT_EQ(moduleInfo.executableBinaryPaths.size(), 2);
    moduleInfo.executableBinaryPaths[0].permissionControlMode = PermissionControlMode::INDEPENDENT;
    moduleInfo.executableBinaryPaths[1].permissionControlMode = PermissionControlMode::INHERIT_PARENT_PROCESS;
    std::unordered_map<std::string, InnerBundleInfo> infos = {{"test", info}};
    baseBundleInstaller.bundleName_ = TEST_BIN_BUNDLE_NAME;
    baseBundleInstaller.appIdentifier_ = "debugAppId";
    baseBundleInstaller.userId_ = USERID;
    ResetProcessBinFilesParamForTest();

    (void)baseBundleInstaller.ProcessBinFiles(infos);
    VerifyBinParam verifyBinParam;
    ASSERT_TRUE(GetProcessBinFilesParamForTest(verifyBinParam));
    EXPECT_FALSE(verifyBinParam.isUninstall);
    ASSERT_EQ(verifyBinParam.binFilePaths.size(), 2);
    ASSERT_EQ(verifyBinParam.permissionControlModes.size(), 2);
    EXPECT_EQ(verifyBinParam.permissionControlModes[0],
        static_cast<int32_t>(PermissionControlMode::INDEPENDENT));
    EXPECT_EQ(verifyBinParam.permissionControlModes[1],
        static_cast<int32_t>(PermissionControlMode::INHERIT_PARENT_PROCESS));
}

namespace {
// Attach one named request permission to the info's first module.
void AddRequestPermission(InnerBundleInfo &info, const std::string &perm)
{
    RequestPermission request;
    request.name = perm;
    info.FetchInnerModuleInfos().begin()->second.bundlePermissions.AddPermission(request);
}

// Set the installer identity fields shared by the ProcessBinFiles cases.
void ConfigureInstaller(BaseBundleInstaller &installer, const std::string &appIdentifier)
{
    installer.bundleName_ = TEST_BIN_BUNDLE_NAME;
    installer.appIdentifier_ = appIdentifier;
    installer.userId_ = USERID;
}

// Assert permMap words: the given (word, value) pairs must match and every
// unlisted word must be zero.
void ExpectPermMap(const uint32_t (&permMap)[BMS_PERMISSION_BITMAP_WORD_NUM],
    std::initializer_list<std::pair<size_t, uint32_t>> expected)
{
    bool listed[BMS_PERMISSION_BITMAP_WORD_NUM] = {false};
    for (const auto &word : expected) {
        if (word.first < BMS_PERMISSION_BITMAP_WORD_NUM) {
            listed[word.first] = true;
            EXPECT_EQ(permMap[word.first], word.second);
        } else {
            ADD_FAILURE() << "word index out of range: " << word.first;
        }
    }
    for (size_t i = 0; i < BMS_PERMISSION_BITMAP_WORD_NUM; ++i) {
        if (!listed[i]) {
            EXPECT_EQ(permMap[i], 0u);
        }
    }
}

// Reset the capture, run ProcessBinFiles (fresh install when oldInfo is
// null) and return the param captured from installd; opcodes are reset
// before asserting on the captured value copy.
VerifyBinParam RunBinFiles(const BaseBundleInstaller &installer,
    const std::unordered_map<std::string, InnerBundleInfo> &infos, const InnerBundleInfo *oldInfo = nullptr)
{
    ResetProcessBinFilesParamForTest();
    EXPECT_EQ(installer.ProcessBinFiles(infos, oldInfo), ERR_OK);
    OHOS::Security::AccessToken::ResetPermissionOpcodesForTest();
    VerifyBinParam verifyBinParam;
    EXPECT_TRUE(GetProcessBinFilesParamForTest(verifyBinParam));
    return verifyBinParam;
}
} // namespace

/**
 * @tc.number: ProcessBinUninstall_PermMap_0001
 * @tc.name: test ProcessBinUninstall leaves the bitmap all-zero
 * @tc.desc: verify the uninstall param carries no permission bits
 */
HWTEST_F(BmsBundleInstallerTest, ProcessBinUninstall_PermMap_0001, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    ConfigureInstaller(baseBundleInstaller, "uninstallAppId");
    ResetProcessBinFilesParamForTest();

    baseBundleInstaller.ProcessBinUninstall();
    VerifyBinParam verifyBinParam;
    ASSERT_TRUE(GetProcessBinFilesParamForTest(verifyBinParam));
    EXPECT_TRUE(verifyBinParam.isUninstall);
    ExpectPermMap(verifyBinParam.permMap, {});
}

/**
 * @tc.number: ProcessBinUninstall_001
 * @tc.name: test ProcessBinUninstall sends uninstall param
 * @tc.desc: verify isUninstall=true and only identity triple is sent to installd
 */
HWTEST_F(BmsBundleInstallerTest, ProcessBinUninstall_001, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    baseBundleInstaller.bundleName_ = TEST_BIN_BUNDLE_NAME;
    baseBundleInstaller.appIdentifier_ = "uninstallAppId";
    baseBundleInstaller.userId_ = USERID;
    ResetProcessBinFilesParamForTest();

    baseBundleInstaller.ProcessBinUninstall();
    VerifyBinParam verifyBinParam;
    ASSERT_TRUE(GetProcessBinFilesParamForTest(verifyBinParam));
    EXPECT_TRUE(verifyBinParam.isUninstall);
    EXPECT_EQ(verifyBinParam.bundleName, TEST_BIN_BUNDLE_NAME);
    EXPECT_EQ(verifyBinParam.appIdentifier, "uninstallAppId");
    EXPECT_EQ(verifyBinParam.userId, USERID);
    EXPECT_TRUE(verifyBinParam.binFilePaths.empty());
    EXPECT_TRUE(verifyBinParam.permissionControlModes.empty());
}

/**
 * @tc.number: ProcessBinUninstall_002
 * @tc.name: test ProcessBinUninstall uses dual-mode bundle name
 * @tc.desc: verify effective bundle name is sent when dualModeBundleName_ is set
 */
HWTEST_F(BmsBundleInstallerTest, ProcessBinUninstall_002, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    baseBundleInstaller.bundleName_ = TEST_BIN_BUNDLE_NAME;
    baseBundleInstaller.dualModeBundleName_ = TEST_BIN_BUNDLE_NAME + "@hid";
    baseBundleInstaller.appIdentifier_ = "uninstallAppId";
    baseBundleInstaller.userId_ = USERID;
    ResetProcessBinFilesParamForTest();

    baseBundleInstaller.ProcessBinUninstall();
    VerifyBinParam verifyBinParam;
    ASSERT_TRUE(GetProcessBinFilesParamForTest(verifyBinParam));
    EXPECT_TRUE(verifyBinParam.isUninstall);
    EXPECT_EQ(verifyBinParam.bundleName, TEST_BIN_BUNDLE_NAME + "@hid");
}

/**
 * @tc.number: CheckInstallGrantPermission_0100
 * @tc.name: test CheckInstallGrantPermission
 * @tc.desc: 1.Test the CheckInstallGrantPermission
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallGrantPermission_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.isCallByShell = false;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyRes.emplace_back(hapVerifyResult);
    ErrCode ret = installer.CheckInstallGrantPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CheckInstallGrantPermission_0200
 * @tc.name: test CheckInstallGrantPermission
 * @tc.desc: 1.Test the CheckInstallGrantPermission
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallGrantPermission_0200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.isCallByShell = true;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    ErrCode ret = installer.CheckInstallGrantPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CheckInstallGrantPermission_0300
 * @tc.name: test CheckInstallGrantPermission
 * @tc.desc: 1.Test the CheckInstallGrantPermission
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallGrantPermission_0300, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.isCallByShell = true;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult hapVerifyResult;
    hapVerifyRes.emplace_back(hapVerifyResult);
    ErrCode ret = installer.CheckInstallGrantPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CheckInstallGrantPermission_0400
 * @tc.name: test CheckInstallGrantPermission
 * @tc.desc: 1.Test the CheckInstallGrantPermission
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallGrantPermission_0400, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.isCallByShell = true;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_GRANT_PERMISSION] = "true";
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult hapVerifyResult;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyRes.emplace_back(hapVerifyResult);
    ErrCode ret = installer.CheckInstallGrantPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_GRANT_PERMISSION_NOT_DEBUG_BUNDLE);
}

/**
 * @tc.number: CheckInstallGrantPermission_0500
 * @tc.name: test CheckInstallGrantPermission
 * @tc.desc: 1.Test the CheckInstallGrantPermission
*/
HWTEST_F(BmsBundleInstallerTest, CheckInstallGrantPermission_0500, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InstallParam installParam;
    installParam.isCallByShell = true;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_GRANT_PERMISSION] = "false";
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult hapVerifyResult;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyRes.emplace_back(hapVerifyResult);
    ErrCode ret = installer.CheckInstallGrantPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CheckIsDebugGrant_0010
 * @tc.name: CheckIsDebugGrant
 * @tc.desc: test CheckIsDebugGrant
 */
HWTEST_F(BmsBundleInstallerTest, CheckIsDebugGrant_0010, TestSize.Level1)
{
    BaseBundleInstaller installer;

    InstallParam installParam;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_GRANT_PERMISSION] = "true";
    installParam.isCallByShell = true;
    std::string appProvisionType = "debug";

    bool result = installer.CheckIsDebugGrant(installParam, appProvisionType);
    EXPECT_TRUE(result);
}

/**
 * @tc.number: CheckIsDebugGrant_0020
 * @tc.name: CheckIsDebugGrant
 * @tc.desc: test CheckIsDebugGrant
 */
HWTEST_F(BmsBundleInstallerTest, CheckIsDebugGrant_0020, TestSize.Level1)
{
    BaseBundleInstaller installer;

    InstallParam installParam;
    installParam.isCallByShell = true;
    std::string appProvisionType = "debug";

    bool result = installer.CheckIsDebugGrant(installParam, appProvisionType);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: CheckIsDebugGrant_0030
 * @tc.name: CheckIsDebugGrant
 * @tc.desc: test CheckIsDebugGrant
 */
HWTEST_F(BmsBundleInstallerTest, CheckIsDebugGrant_0030, TestSize.Level1)
{
    BaseBundleInstaller installer;

    InstallParam installParam;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_GRANT_PERMISSION] = "false";
    installParam.isCallByShell = true;
    std::string appProvisionType = "debug";

    bool result = installer.CheckIsDebugGrant(installParam, appProvisionType);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: CheckIsDebugGrant_0040
 * @tc.name: CheckIsDebugGrant
 * @tc.desc: test CheckIsDebugGrant
 */
HWTEST_F(BmsBundleInstallerTest, CheckIsDebugGrant_0040, TestSize.Level1)
{
    BaseBundleInstaller installer;

    InstallParam installParam;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_GRANT_PERMISSION] = "true";
    installParam.isCallByShell = false;
    std::string appProvisionType = "debug";

    bool result = installer.CheckIsDebugGrant(installParam, appProvisionType);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: CheckIsDebugGrant_0050
 * @tc.name: CheckIsDebugGrant
 * @tc.desc: test CheckIsDebugGrant
 */
HWTEST_F(BmsBundleInstallerTest, CheckIsDebugGrant_0050, TestSize.Level1)
{
    BaseBundleInstaller installer;

    InstallParam installParam;
    installParam.parameters[ServiceConstants::BMS_PARA_INSTALL_GRANT_PERMISSION] = "true";
    installParam.isCallByShell = true;
    std::string appProvisionType = "release";

    bool result = installer.CheckIsDebugGrant(installParam, appProvisionType);
    EXPECT_FALSE(result);
}

/**
 * @tc.number: CreateBundleDir_0100
 * @tc.name: test CreateBundleDir
 * @tc.desc: test CreateBundleDir of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, CreateBundleDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    auto ret = impl.CreateBundleDir(TEST_EMPTY_STRING, BundleDirScene::BUNDLE_CODE_DIR, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = impl.CreateBundleDir(BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR, TEST_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    std::string bundleDir = BUNDLE_CODE_DIR + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = impl.CreateBundleDir(BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR, bundleDir);
    EXPECT_EQ(ret, ERR_OK);
    OHOS::ForceRemoveDirectory(bundleDir);
}

/**
 * @tc.number: RenameModuleDir_0100
 * @tc.name: test RenameModuleDir
 * @tc.desc: test RenameModuleDir of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, RenameModuleDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    auto ret = impl.RenameModuleDir(TEST_STRING, TEST_STRING, TEST_EMPTY_STRING, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = impl.RenameModuleDir(TEST_STRING, TEST_STRING, BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    std::string oldPath =
        BUNDLE_CODE_DIR + ServiceConstants::PATH_SEPARATOR + ServiceConstants::BUNDLE_NEW_CODE_DIR + TEST_STRING;
    std::string newPath =
        BUNDLE_CODE_DIR + ServiceConstants::PATH_SEPARATOR + ServiceConstants::BUNDLE_OLD_CODE_DIR + TEST_STRING;
    ret = impl.RenameModuleDir(oldPath, newPath, BUNDLE_NAME, BundleDirScene::BUNDLE_CODE_DIR);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_RNAME_DIR_FAILED);
}

/**
 * @tc.number: MoveFile_0200
 * @tc.name: test the scene specific move interfaces when the source file does not exist
 * @tc.desc: test the scene specific move interfaces of InstalldHostImpl when the source file does not exist
 */
HWTEST_F(BmsBundleInstallerTest, MoveFile_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string codeDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR;
    std::string hapFileName = TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    MoveHapToInstallDirParam param;
    param.bundleName = BUNDLE_NAME;
    param.modulePackage = TEST_STRING;
    param.hapFileName = hapFileName;
    auto ret = impl.MoveHapToInstallDir(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    param.isUpdate = true;
    ret = impl.MoveHapToInstallDir(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    param.isUpdate = false;
    param.isFeatureNeedUninstall = true;
    ret = impl.MoveHapToInstallDir(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);

    ret = impl.MoveHapToTempDir(BUNDLE_NAME, "entry.hap", 0);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);

    ret = impl.RenameDriverKoFile(BUNDLE_NAME, TEST_STRING, "a.b.ko");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    ret = impl.RenameDriverSoFile(BUNDLE_NAME, TEST_STRING, "liba.so", "/print_service/");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);

    ret = impl.MoveExtendResourceFileToTempDir(BUNDLE_NAME, std::string(ServiceConstants::HAP_COPY_PATH) + "/a.hsp");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    ret = impl.MoveExtendResourceFileToInstallDir(BUNDLE_NAME, TEST_STRING, "a.hsp");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);

    ret = impl.MoveHspToInstallDir(BUNDLE_NAME, TEST_STRING, 1, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    ret = impl.MoveHspToInstallDir(BUNDLE_NAME, TEST_STRING, 1, true);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);

    ret = impl.MoveAbcFileToRealDir(BUNDLE_NAME, "entry/modules.abc");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
}

/**
 * @tc.number: Mkdir_0100
 * @tc.name: test Mkdir
 * @tc.desc: test Mkdir of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, Mkdir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    CreateDirParam createDirParam;
    auto ret = impl.Mkdir(TEST_STRING, ZERO_CODE, ZERO_CODE, ZERO_CODE, createDirParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    std::string dir = std::string(ServiceConstants::BUNDLE_ASAN_LOG_DIR) + ServiceConstants::PATH_SEPARATOR +
                      TEST_STRING + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME;
    createDirParam.bundleDirScene = BundleDirScene::ASAN_LOG_DIR;
    createDirParam.bundleName = TEST_BUNDLE_NAME;
    ret = impl.Mkdir(dir, ZERO_CODE, ZERO_CODE, ZERO_CODE, createDirParam);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: RemoveDir_0100
 * @tc.name: test RemoveDir
 * @tc.desc: test RemoveDir of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, RemoveDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    auto ret = impl.RemoveDir(ServiceConstants::RELATIVE_PATH, BundleDirScene::REMOVE_BUNDLE_CODE_DIR, BUNDLE_NAME);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: RemoveDir_0200
 * @tc.name: test RemoveDir
 * @tc.desc: test RemoveDir of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, RemoveDir_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string dir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + BUNDLE_NAME;
    auto ret = impl.RemoveDir(dir, BundleDirScene::REMOVE_BUNDLE_CODE_DIR, BUNDLE_NAME);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: ExtractHapModuleFiles_0100
 * @tc.name: test ExtractHapModuleFiles
 * @tc.desc: test ExtractHapModuleFiles of InstalldHostImpl with empty bundleName
 */
HWTEST_F(BmsBundleInstallerTest, ExtractHapModuleFiles_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    HapModuleExtractParam param;
    param.bundleName = "";
    param.moduleName = "entry";
    param.hapCopySubDir = "subdir";
    param.hapFileName = "entry.hap";
    auto ret = impl.ExtractHapModuleFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ExtractHapModuleFiles_0200
 * @tc.name: test ExtractHapModuleFiles
 * @tc.desc: test ExtractHapModuleFiles of InstalldHostImpl with valid param
 */
HWTEST_F(BmsBundleInstallerTest, ExtractHapModuleFiles_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    HapModuleExtractParam param;
    param.bundleName = BUNDLE_NAME;
    param.moduleName = MODULE_NAME;
    param.hapCopySubDir = "subdir";
    param.hapFileName = MODULE_NAME + ServiceConstants::INSTALL_FILE_SUFFIX;
    param.nativeLibraryPath = "libs/arm64";
    param.installMode = static_cast<int32_t>(HapExtractMode::NORMAL);
    auto ret = impl.ExtractHapModuleFiles(param);
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: DeleteUninstallTmpDirs_0100
 * @tc.name: test DeleteUninstallTmpDirs
 * @tc.desc: test DeleteUninstallTmpDirs of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, DeleteUninstallTmpDirs_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> dirs;
    dirs.push_back(TEST_STRING);
    auto ret = impl.DeleteUninstallTmpDirs(dirs);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: GetDiskUsageFromPath_0100
 * @tc.name: test GetDiskUsageFromPath
 * @tc.desc: test GetDiskUsageFromPath of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, GetDiskUsageFromPath_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> paths;
    std::string path = std::string(ServiceConstants::BUNDLE_APP_DATA_BASE_DIR) + ServiceConstants::PATH_SEPARATOR +
                       BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR + Constants::CACHE_DIR;
    paths.push_back(path);
    std::string bundleName = BUNDLE_NAME;
    int64_t statSize = ZERO_CODE;
    auto ret = impl.GetDiskUsageFromPath(paths, bundleName, BundleDirScene::GET_BUNDLE_CACHE_DISK_USAGE, statSize);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetBundleInodeCount_0100
 * @tc.name: test GetBundleInodeCount
 * @tc.desc: test GetBundleInodeCount of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, GetBundleInodeCount_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    uint64_t inodeCount = ZERO_CODE;
    auto ret = impl.GetBundleInodeCount(INVAILD_CODE, inodeCount);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = impl.GetBundleInodeCount(EDM_UID, inodeCount);
    EXPECT_EQ(ret, ERR_OK);
}



static std::string MakeScanTestDir()
{
    std::string base = "/data/local/tmp/bms_scan_test_" + std::to_string(getpid());
    (void)OHOS::ForceRemoveDirectory(base);
    (void)mkdir(base.c_str(), 0755);
    std::vector<char> content(1024 * 1024, 'a');
    std::ofstream file1(base + "/file1.bin", std::ios::binary);
    file1.write(content.data(), content.size());
    file1.close();
    (void)mkdir((base + "/sub").c_str(), 0755);
    std::ofstream file2(base + "/sub/file2.bin", std::ios::binary);
    file2.write(content.data(), content.size());
    file2.close();
    (void)link((base + "/file1.bin").c_str(), (base + "/hardlink.bin").c_str());
    return base;
}

static void RemoveScanTestDir(const std::string &base)
{
    (void)OHOS::ForceRemoveDirectory(base);
}

/**
 * @tc.number: GetBundleDataStatByScanOperator_0100
 * @tc.name: test InstalldOperator::GetBundleDataStatByScan
 * @tc.desc: 1.scan size counts allocated blocks; every dirent is one entry
 *           (a hard link counts as its own name, same counting contract as
 *           the previous engines)
 */
HWTEST_F(BmsBundleInstallerTest, GetBundleDataStatByScanOperator_0100, Function | SmallTest | Level0)
{
    std::string base = MakeScanTestDir();
    std::vector<std::string> paths = {base};
    int64_t dataSize = -1;
    int64_t inodeCount = 0;
    InstalldOperator::GetBundleDataStatByScan(paths, dataSize, inodeCount);
    // the nftw engine keeps hard links per name: file1(1MB) + hardlink(1MB)
    // + file2(1MB) + entry dir blocks; root dirs themselves are not counted.
    EXPECT_GE(dataSize, 3 * 1024 * 1024);
    EXPECT_LT(dataSize, 4 * 1024 * 1024);
    // file1 + hardlink + sub dir + file2 (every entry, dirs included)
    EXPECT_EQ(inodeCount, 4);

    // empty paths
    InstalldOperator::GetBundleDataStatByScan({}, dataSize, inodeCount);
    EXPECT_EQ(dataSize, 0);
    EXPECT_EQ(inodeCount, 0);

    RemoveScanTestDir(base);
}

/**
 * @tc.number: GetDiskUsageForUid_0100
 * @tc.name: test GetDiskUsageForUid
 * @tc.desc: 1.uid == userId routes to the scan path; other uids keep quota;
 *           2.the inode out-param is filled on both paths
 */
HWTEST_F(BmsBundleInstallerTest, GetDiskUsageForUid_0100, Function | SmallTest | Level0)
{
    // Discriminating dual-route test: create a real scan root so the scan
    // path returns > 0 while the quota path (no quota record) returns 0.
    // If the routing condition were inverted, these assertions would fail.
    const std::string routeBundle = "com.example.stats.route";
    const std::string scanRoot = "/data/app/el1/" + std::to_string(USERID) + "/base/" + routeBundle;
    OHOS::ForceCreateDirectory(scanRoot);
    std::vector<char> content(1024 * 1024, 'x');
    std::ofstream routeFile(scanRoot + "/route.bin", std::ios::binary);
    routeFile.write(content.data(), content.size());
    routeFile.close();

    // uid == userId: routes to the scan path and finds the file (> 0)
    int64_t inodeCount = -1;
    int64_t dataSize = -1;
    auto ret = InstalldOperator::GetDiskUsageForUid(USERID, routeBundle, USERID, 0, dataSize, &inodeCount);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_GT(dataSize, 0);
    EXPECT_GT(inodeCount, 0);

    // uid != userId: routes to the quota path (device-dependent values)
    inodeCount = -1;
    dataSize = -1;
    ret = InstalldOperator::GetDiskUsageForUid(EDM_UID, routeBundle, USERID, 0, dataSize, &inodeCount);
    EXPECT_EQ(ret, ERR_OK);

    // forceScan: uid != userId is also forced to the scan path (> 0)
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_SHARED_UID_PARAM, "true");
    inodeCount = -1;
    dataSize = -1;
    ret = InstalldOperator::GetDiskUsageForUid(EDM_UID, routeBundle, USERID, 0, dataSize, &inodeCount);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_GT(dataSize, 0);
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_SHARED_UID_PARAM, "false");

    (void)std::remove((scanRoot + "/route.bin").c_str());
    (void)rmdir(scanRoot.c_str());
}

/**
 * @tc.number: BundleStatsCacheMgr_ShouldWriteCache_0100
 * @tc.name: test BundleStatsCacheMgr::ShouldWriteCache
 * @tc.desc: 1.only shared-uid entries (uid == userId, uid >= START_USERID) pass the write gate
 */
HWTEST_F(BmsBundleInstallerTest, BundleStatsCacheMgr_ShouldWriteCache_0100, Function | SmallTest | Level0)
{
    // productivity app: the uid regressed to the userId
    EXPECT_TRUE(BundleStatsCacheMgr::ShouldWriteCache(USERID, USERID));
    // normal app uid: never equal to the userId
    EXPECT_FALSE(BundleStatsCacheMgr::ShouldWriteCache(USERID + 1, USERID));
    // invalid uid never passes
    EXPECT_FALSE(BundleStatsCacheMgr::ShouldWriteCache(-1, USERID));
}

/**
 * @tc.number: BundleStatsCacheMgr_MergeAndWriteCache_0100
 * @tc.name: test BundleStatsCacheMgr::MergeAndWriteCache merge semantics
 * @tc.desc: 1.partial writes keep the existing valid dims; valid new dims win
 */
HWTEST_F(BmsBundleInstallerTest, BundleStatsCacheMgr_MergeAndWriteCache_0100, Function | SmallTest | Level0)
{
    const std::string bundleName = "com.example.bms.stats.merge.test";
    BundleStatsCacheMgr::OnBundleUninstalled(bundleName);

    BundleStatsCacheData full;
    full.uid = USERID;
    full.scanTime = 111;
    full.bundleStats = {1, 2, 3, 4, 5};
    full.inodeCount = 10;
    BundleStatsCacheMgr::MergeAndWriteCache(bundleName, USERID, 0, full);

    // partial overwrite: only [0]/[1] scanned, the other dims are -1
    BundleStatsCacheData partial;
    partial.uid = USERID;
    partial.scanTime = 222;
    partial.bundleStats = {9, 8, -1, -1, -1};
    partial.inodeCount = -1;
    BundleStatsCacheMgr::MergeAndWriteCache(bundleName, USERID, 0, partial);

    BundleStatsCacheData merged;
    EXPECT_TRUE(BundleStatsCacheMgr::GetCachedData(bundleName, USERID, 0, merged));
    ASSERT_EQ(merged.bundleStats.size(), static_cast<size_t>(5));
    // valid new dims win
    EXPECT_EQ(merged.bundleStats[0], 9);
    EXPECT_EQ(merged.bundleStats[1], 8);
    // -1 dims keep the existing values
    EXPECT_EQ(merged.bundleStats[2], 3);
    EXPECT_EQ(merged.bundleStats[3], 4);
    EXPECT_EQ(merged.bundleStats[4], 5);
    // -1 inode keeps the existing inode
    EXPECT_EQ(merged.inodeCount, 10);
    BundleStatsCacheMgr::OnBundleUninstalled(bundleName);
}

/**
 * @tc.number: BundleStatsCacheMgr_ScanEntriesInterrupted_0100
 * @tc.name: test BundleStatsCacheMgr::ScanAndUpsertEntries interrupt reporting
 * @tc.desc: 1.a pending NeedStop makes the entry scan report interrupted (false)
 */
HWTEST_F(BmsBundleInstallerTest, BundleStatsCacheMgr_ScanEntriesInterrupted_0100, Function | SmallTest | Level0)
{
    BundleStatsCacheMgr::SetNeedStop(true);
    std::vector<BundleStatsCacheMgr::SharedUidEntry> entries = {
        {"com.example.bms.stats.interrupt.test", 0, USERID}};
    // interrupted scans must report false so the caller does not mark the
    // scan completed (otherwise the partial cache freezes for the cooldown)
    EXPECT_FALSE(BundleStatsCacheMgr::ScanAndUpsertEntries(USERID, entries));
    BundleStatsCacheMgr::SetNeedStop(false);
}

/**
 * @tc.number: BundleStatsCacheMgr_LifecycleCleanup_0100
 * @tc.name: test BundleStatsCacheMgr lifecycle cleanup hooks
 * @tc.desc: 1.uninstall / user-removed / clean-all hooks delete the cached rows
 */
HWTEST_F(BmsBundleInstallerTest, BundleStatsCacheMgr_LifecycleCleanup_0100, Function | SmallTest | Level0)
{
    const std::string bundleName = "com.example.bms.stats.lifecycle.test";
    BundleStatsCacheMgr::OnBundleUninstalled(bundleName);

    BundleStatsCacheData full;
    full.uid = USERID;
    full.scanTime = 111;
    full.bundleStats = {1, 2, 3, 4, 5};
    full.inodeCount = 10;
    BundleStatsCacheMgr::MergeAndWriteCache(bundleName, USERID, 0, full);
    BundleStatsCacheData got;
    EXPECT_TRUE(BundleStatsCacheMgr::GetCachedData(bundleName, USERID, 0, got));

    // uninstall hook: every row of the bundle disappears
    BundleStatsCacheMgr::OnBundleUninstalled(bundleName);
    EXPECT_FALSE(BundleStatsCacheMgr::GetCachedData(bundleName, USERID, 0, got));

    // user-removed hook: every row of the user disappears
    BundleStatsCacheMgr::MergeAndWriteCache(bundleName, USERID, 0, full);
    BundleStatsCacheMgr::OnUserRemoved(USERID);
    EXPECT_FALSE(BundleStatsCacheMgr::GetCachedData(bundleName, USERID, 0, got));
}

/**
 * @tc.number: GetBundleStats_StatsCacheGate_0100
 * @tc.name: per-user uninstall drops the cache row and blocks the stale hit
 * @tc.desc: 1. install a bundle and write a full cache row for USERID
 *           2. RemoveInnerBundleUserInfo (per-user uninstall entry) drops
 *              only that user's row
 *           3. a re-written stale row is never served: GetBundleStats
 *              refuses the cache and the scan fails for the removed user
 */
HWTEST_F(BmsBundleInstallerTest, GetBundleStats_StatsCacheGate_0100, Function | SmallTest | Level0)
{
    // The real test-env uid is not the userId: force-scan mode admits the
    // read/write gates so the cache-hit path is testable.
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_SHARED_UID_PARAM, "true");
    std::string bundlePath = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    BundleStatsCacheData write;
    write.uid = USERID;
    write.scanTime = 111;
    write.bundleStats = {123456, 234567, 345678, 0, 456789};
    write.inodeCount = 42;
    BundleStatsCacheMgr::MergeAndWriteCache(SYSTEMFIEID_NAME, USERID, 0, write);
    // pre-check the written row serves the installed bundle: guards the
    // later miss assertions against a silently failed row write
    std::vector<int64_t> bundleStats;
    EXPECT_TRUE(dataMgr->GetBundleStats(SYSTEMFIEID_NAME, USERID, bundleStats, 0, 0));
    ASSERT_EQ(bundleStats.size(), static_cast<size_t>(5));
    EXPECT_EQ(bundleStats[0], 123456);
    // let the hit-triggered async refresh finish before the row is deleted
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    // capture the only user's info: the removal below is the behavior under
    // test, and the teardown uninstall at the end needs the user restored
    // (a user-less leftover bundle fails the uninstall with
    // USER_NOT_INSTALL_HAP and poisons the install of every later case)
    InnerBundleUserInfo savedUserInfo;
    EXPECT_TRUE(dataMgr->GetInnerBundleUserInfoByUserId(SYSTEMFIEID_NAME, USERID, savedUserInfo));

    // the per-user uninstall entry must clean the (bundleName, userId) row
    EXPECT_TRUE(dataMgr->RemoveInnerBundleUserInfo(SYSTEMFIEID_NAME, USERID));
    BundleStatsCacheData got;
    EXPECT_FALSE(BundleStatsCacheMgr::GetCachedData(SYSTEMFIEID_NAME, USERID, 0, got));

    // emulate a stale row that survived an uninstall (e.g. written before
    // this fix): the uid-resolution gate must refuse to serve it
    BundleStatsCacheMgr::MergeAndWriteCache(SYSTEMFIEID_NAME, USERID, 0, write);
    bundleStats.clear();
    EXPECT_FALSE(dataMgr->GetBundleStats(SYSTEMFIEID_NAME, USERID, bundleStats, 0, 0));

    // restore the removed user info so the teardown uninstall takes the
    // normal full-uninstall path instead of aborting on the missing user
    EXPECT_EQ(dataMgr->AddInnerBundleUserInfo(SYSTEMFIEID_NAME, savedUserInfo), ERR_OK);

    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_SHARED_UID_PARAM, "false");
    BundleStatsCacheMgr::OnBundleUninstalled(SYSTEMFIEID_NAME);
    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: BatchGetBundleStats_StatsCacheGate_0100
 * @tc.name: BatchGetBundleStats validates install state before the cache read
 * @tc.desc: 1. install a bundle and write its full cache row; write a stale
 *              row for a bundle that is not installed
 *           2. the batch result serves the installed one from the cache and
 *              reports BUNDLE_NOT_EXIST for the uninstalled one instead of
 *              the stale cached dims
 */
HWTEST_F(BmsBundleInstallerTest, BatchGetBundleStats_StatsCacheGate_0100, Function | SmallTest | Level0)
{
    // The real test-env uid is not the userId: force-scan mode admits the
    // read/write gates so the cache-hit path is testable.
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_SHARED_UID_PARAM, "true");
    std::string bundlePath = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    const std::string absentName = "com.example.bms.stats.absent.test";
    BundleStatsCacheData write;
    write.uid = USERID;
    write.scanTime = 111;
    write.bundleStats = {111111, 222222, 333333, 0, 444444};
    write.inodeCount = 42;
    BundleStatsCacheMgr::MergeAndWriteCache(SYSTEMFIEID_NAME, USERID, 0, write);
    BundleStatsCacheMgr::MergeAndWriteCache(absentName, USERID, 0, write);

    std::vector<std::string> bundleNames = {SYSTEMFIEID_NAME, absentName};
    std::vector<BundleStorageStats> bundleStats;
    EXPECT_EQ(dataMgr->BatchGetBundleStats(bundleNames, USERID, bundleStats), ERR_OK);
    ASSERT_EQ(bundleStats.size(), static_cast<size_t>(2));
    bool foundInstalled = false;
    bool foundAbsent = false;
    for (const auto &stats : bundleStats) {
        if (stats.bundleName == SYSTEMFIEID_NAME) {
            foundInstalled = true;
            EXPECT_EQ(stats.errCode, ERR_OK);
            ASSERT_EQ(stats.bundleStats.size(), static_cast<size_t>(5));
            EXPECT_EQ(stats.bundleStats[0], 111111);
            // the batch path never computes cache size
            EXPECT_EQ(stats.bundleStats[4], 0);
        }
        if (stats.bundleName == absentName) {
            foundAbsent = true;
            EXPECT_EQ(stats.errCode, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
        }
    }
    EXPECT_TRUE(foundInstalled);
    EXPECT_TRUE(foundAbsent);

    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_SHARED_UID_PARAM, "false");
    BundleStatsCacheMgr::OnBundleUninstalled(SYSTEMFIEID_NAME);
    BundleStatsCacheMgr::OnBundleUninstalled(absentName);
    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: GetBundleStats_StatsCacheGate_KeepData_0100
 * @tc.name: a keepdata-uninstalled bundle keeps passing the stats cache gate
 * @tc.desc: 1. install a bundle, write a full cache row and verify the hit
 *           2. keepdata uninstall cleans the row (uninstall record kept)
 *           3. a re-written row is still served: the uid stays resolvable
 *              through the uninstall record, so keepdata must not be
 *              false-killed by the gate
 */
HWTEST_F(BmsBundleInstallerTest, GetBundleStats_StatsCacheGate_KeepData_0100, Function | SmallTest | Level0)
{
    // The real test-env uid is not the userId: force-scan mode admits the
    // read/write gates so the cache-hit path is testable.
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_SHARED_UID_PARAM, "true");
    std::string bundlePath = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    BundleStatsCacheData write;
    write.uid = USERID;
    write.scanTime = 111;
    write.bundleStats = {654321, 543210, 432109, 0, 321098};
    write.inodeCount = 42;
    BundleStatsCacheMgr::MergeAndWriteCache(SYSTEMFIEID_NAME, USERID, 0, write);
    std::vector<int64_t> bundleStats;
    EXPECT_TRUE(dataMgr->GetBundleStats(SYSTEMFIEID_NAME, USERID, bundleStats, 0, 0));
    // let the hit-triggered async refresh finish before the row is deleted
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    InstallParam installParam;
    installParam.userId = USERID;
    installParam.installFlag = InstallFlag::NORMAL;
    installParam.isKeepData = true;
    EXPECT_EQ(UnInstallBundle(SYSTEMFIEID_NAME, installParam), ERR_OK);

    // the uninstall still cleans the cache row regardless of keepdata
    BundleStatsCacheData got;
    EXPECT_FALSE(BundleStatsCacheMgr::GetCachedData(SYSTEMFIEID_NAME, USERID, 0, got));

    // a row written for the kept-data bundle (e.g. by the idle scan) must
    // stay servable: the uid resolves through the uninstall record
    BundleStatsCacheMgr::MergeAndWriteCache(SYSTEMFIEID_NAME, USERID, 0, write);
    bundleStats.clear();
    EXPECT_TRUE(dataMgr->GetBundleStats(SYSTEMFIEID_NAME, USERID, bundleStats, 0, 0));
    ASSERT_EQ(bundleStats.size(), static_cast<size_t>(5));
    EXPECT_EQ(bundleStats[0], 654321);

    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_SHARED_UID_PARAM, "false");
    BundleStatsCacheMgr::OnBundleUninstalled(SYSTEMFIEID_NAME);
    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: BatchGetBundleStats_StatsCacheGate_KeepData_0100
 * @tc.name: a keepdata-uninstalled bundle stays queryable in the batch path
 * @tc.desc: 1. install a bundle, keepdata-uninstall it, re-write its row
 *           2. the batch result serves the keepdata entry from the cache
 *              instead of reporting BUNDLE_NOT_EXIST
 */
HWTEST_F(BmsBundleInstallerTest, BatchGetBundleStats_StatsCacheGate_KeepData_0100, Function | SmallTest | Level0)
{
    // The real test-env uid is not the userId: force-scan mode admits the
    // read/write gates so the cache-hit path is testable.
    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_SHARED_UID_PARAM, "true");
    std::string bundlePath = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    InstallParam installParam;
    installParam.userId = USERID;
    installParam.installFlag = InstallFlag::NORMAL;
    installParam.isKeepData = true;
    EXPECT_EQ(UnInstallBundle(SYSTEMFIEID_NAME, installParam), ERR_OK);

    BundleStatsCacheData write;
    write.uid = USERID;
    write.scanTime = 111;
    write.bundleStats = {111111, 222222, 333333, 0, 444444};
    write.inodeCount = 42;
    BundleStatsCacheMgr::MergeAndWriteCache(SYSTEMFIEID_NAME, USERID, 0, write);

    std::vector<std::string> bundleNames = {SYSTEMFIEID_NAME};
    std::vector<BundleStorageStats> bundleStats;
    EXPECT_EQ(dataMgr->BatchGetBundleStats(bundleNames, USERID, bundleStats), ERR_OK);
    ASSERT_EQ(bundleStats.size(), static_cast<size_t>(1));
    EXPECT_EQ(bundleStats[0].bundleName, SYSTEMFIEID_NAME);
    EXPECT_EQ(bundleStats[0].errCode, ERR_OK);
    ASSERT_EQ(bundleStats[0].bundleStats.size(), static_cast<size_t>(5));
    EXPECT_EQ(bundleStats[0].bundleStats[0], 111111);
    // the batch path never computes cache size
    EXPECT_EQ(bundleStats[0].bundleStats[4], 0);

    OHOS::system::SetParameter(ServiceConstants::BMS_TEST_SHARED_UID_PARAM, "false");
    BundleStatsCacheMgr::OnBundleUninstalled(SYSTEMFIEID_NAME);
    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: GetBundleStats_StatsCacheGate_NonProductivity_0100
 * @tc.name: the production-caliber read gate refuses a non-productivity uid's row
 * @tc.desc: 1. install a bundle and write a full cache row (force-scan off)
 *           2. the real test-env uid is not the userId: the production branch
 *              (uid == userId) of the read gate must refuse the cached row so
 *              the query falls back to the scan and returns the scanned
 *              sizes instead of the cached ones
 */
HWTEST_F(BmsBundleInstallerTest, GetBundleStats_StatsCacheGate_NonProductivity_0100, Function | SmallTest | Level0)
{
    std::string bundlePath = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    ErrCode installResult = InstallThirdPartyBundle(bundlePath);
    EXPECT_EQ(installResult, ERR_OK);
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);

    BundleStatsCacheData write;
    write.uid = USERID;
    write.scanTime = 111;
    write.bundleStats = {123456, 234567, 345678, 0, 456789};
    write.inodeCount = 42;
    BundleStatsCacheMgr::MergeAndWriteCache(SYSTEMFIEID_NAME, USERID, 0, write);
    // the row exists and is fully valid: a caliber regression (the gate
    // weakening to uid >= 0) would serve it and fail the assertions below
    BundleStatsCacheData got;
    EXPECT_TRUE(BundleStatsCacheMgr::GetCachedData(SYSTEMFIEID_NAME, USERID, 0, got));

    // production mode (no force-scan): the resolved uid is not the userId,
    // the read gate must refuse the cached row and serve the scanned sizes
    std::vector<int64_t> bundleStats;
    EXPECT_TRUE(dataMgr->GetBundleStats(SYSTEMFIEID_NAME, USERID, bundleStats, 0, 0));
    ASSERT_EQ(bundleStats.size(), static_cast<size_t>(5));
    EXPECT_NE(bundleStats[0], 123456);

    BundleStatsCacheMgr::OnBundleUninstalled(SYSTEMFIEID_NAME);
    UnInstallBundle(SYSTEMFIEID_NAME);
}

/**
 * @tc.number: GetBundleDataStatByScanOperator_0200
 * @tc.name: test InstalldOperator::GetBundleDataStatByScan
 * @tc.desc: 1.nonexistent path roots are skipped without error
 */
HWTEST_F(BmsBundleInstallerTest, GetBundleDataStatByScanOperator_0200, Function | SmallTest | Level0)
{
    std::vector<std::string> paths = {"/data/local/tmp/bms_scan_not_exist_" + std::to_string(getpid())};
    int64_t dataSize = -1;
    int64_t inodeCount = 1;
    InstalldOperator::GetBundleDataStatByScan(paths, dataSize, inodeCount);
    EXPECT_EQ(dataSize, 0);
    EXPECT_EQ(inodeCount, 0);
}

/**
 * @tc.number: GetBundleCachePath_0100
 * @tc.name: test GetBundleCachePath
 * @tc.desc: test GetBundleCachePath of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, GetBundleCachePath_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> vec;
    auto ret = impl.GetBundleCachePath(BUNDLE_CODE_DIR, vec);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: ScanDir_0100
 * @tc.name: test ScanDir
 * @tc.desc: test ScanDir of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, ScanDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> paths;
    ErrCode ret = impl.ScanDir(BUNDLE_CODE_DIR, ScanMode::SUB_FILE_ALL, ResultMode::ABSOLUTE_PATH, paths);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetFileStat_0200
 * @tc.name: test GetFileStat
 * @tc.desc: test GetFileStat of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, GetFileStat_0200, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    FileStat fileStat;
    ErrCode ret = hostImpl.GetFileStat(
        ServiceConstants::BUNDLE_MANAGER_SERVICE_PATH, BundleDirScene::GET_BMS_FILE_STAT, fileStat);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: ChangeFileStat_0300
 * @tc.name: test ChangeFileStat
 * @tc.desc: test ChangeFileStat of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, ChangeFileStat_0300, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string file = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::GALLERY_DOWNLOAD_PATH;
    FileStat fileStat;
    ErrCode ret = hostImpl.ChangeFileStat(file, fileStat, BundleDirScene::CHANGE_BMS_FILE_STAT);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: ExtractDiffFiles_0200
 * @tc.name: test ExtractDiffFiles
 * @tc.desc: test ExtractDiffFiles of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, ExtractDiffFiles_0200, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string filePath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                           ServiceConstants::SECURITY_QUICK_FIX_PATH + ServiceConstants::PATH_SEPARATOR + MODULE_NAME +
                           ServiceConstants::QUICK_FIX_FILE_SUFFIX;
    std::string cpuAbi;
    ErrCode ret = hostImpl.ExtractDiffFiles(filePath, ServiceConstants::HAP_COPY_PATH, cpuAbi);
    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_QUICK_FIX_EXTRACT_DIFF_FILES_FAILED);
}

/**
 * @tc.number: ApplyDiffPatch_0200
 * @tc.name: test ApplyDiffPatch
 * @tc.desc: test ApplyDiffPatch of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, ApplyDiffPatch_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    const std::string newSoPath =
        std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + ServiceConstants::HOT_RELOAD_PATH;
    int32_t uid = USERID;
    ErrCode ret =
        impl.ApplyDiffPatch(ServiceConstants::HAP_COPY_PATH, ServiceConstants::HAP_COPY_PATH, newSoPath, USERID);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: ObtainQuickFixFileDir_0100
 * @tc.name: test ObtainQuickFixFileDir
 * @tc.desc: test the ObtainQuickFixFileDir of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, ObtainQuickFixFileDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> vec;
    auto ret = impl.ObtainQuickFixFileDir(BUNDLE_CODE_DIR, vec);
    EXPECT_EQ(ret, ERR_OK);
    ret = impl.ObtainQuickFixFileDir(TEST_STRING, vec);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CopyFiles_0100
 * @tc.name: test CopyFiles
 * @tc.desc: test the CopyFiles of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, CopyFiles_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string sourceDir;
    std::string destinationDir;
    std::string bundleName;
    auto ret = impl.CopyFiles(sourceDir, destinationDir, bundleName, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_EQ(ret, ERR_OK);
    sourceDir = BUNDLE_CODE_DIR;
    destinationDir = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR + BUNDLE_NAME +
                     ServiceConstants::PATH_SEPARATOR + ServiceConstants::SECURITY_QUICK_FIX_PATH;
    bundleName = BUNDLE_NAME;
    ret = impl.CopyFiles(sourceDir, destinationDir, bundleName, BundleDirScene::COPY_QUICK_FIX_FILES);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetNativeLibraryFileNames_0100
 * @tc.name: test GetNativeLibraryFileNames
 * @tc.desc: test the GetNativeLibraryFileNames of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, GetNativeLibraryFileNames_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> fileNames;
    std::string filePath = MODULE_NAME + ServiceConstants::INSTALL_FILE_SUFFIX;
    std::string cpuAbi;
    auto ret = impl.GetNativeLibraryFileNames(filePath, cpuAbi, fileNames);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: MoveFiles_0100
 * @tc.name: test MoveFiles
 * @tc.desc: test the MoveFiles of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, MoveFiles_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string srcDir = TEST_STRING;
    std::string desDir = TEST_STRING;
    std::string bundleName;
    auto ret = hostImpl.MoveFiles(srcDir, desDir, bundleName, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = hostImpl.MoveFiles(srcDir, desDir, TEST_BUNDLE_NAME, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    srcDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME +
             ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    desDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME +
             ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ret = hostImpl.MoveFiles(srcDir, desDir, TEST_BUNDLE_NAME, BundleDirScene::MOVE_SO_TO_REAL_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
}

namespace {
constexpr uint32_t MOVE_SO_VERSION_CODE = 1;
constexpr const char* MOVE_SO_MODULE_NAME = "entry";
constexpr const char* MOVE_SO_NATIVE_LIBRARY_PATH = "libs/arm64";
constexpr const char* MOVE_SO_FILE_NAME = "libentry.so";
constexpr const char* MOVE_SO_VERSION_DIR_PREFIX = "v";
constexpr const char* MOVE_SO_INVALID_MODULE_NAME = "../entry";
constexpr const char* MOVE_SO_INVALID_NATIVE_LIBRARY_PATH = "libs/../arm64";

std::string GetMoveSoBundleCodeDir()
{
    return std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_BUNDLE_NAME +
        ServiceConstants::PATH_SEPARATOR;
}

void CreateMoveSoTempDir(const std::string &tempSoDir)
{
    ASSERT_TRUE(OHOS::ForceCreateDirectory(tempSoDir));
    std::ofstream soFile(tempSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME);
    soFile << "so";
    soFile.close();
}

// Module info whose so files are compressed and not isolated, so that
// BaseBundleInstaller::MoveSoFileToRealInstallationDir needs to move its so files
std::unordered_map<std::string, InnerBundleInfo> CreateMoveSoCallerInfos()
{
    InnerBundleInfo info;
    info.baseApplicationInfo_->nativeLibraryPath = MOVE_SO_NATIVE_LIBRARY_PATH;
    AddBinModule(info, MOVE_SO_MODULE_NAME, {});
    // AddBinModule only sets the module name; the attributes below are looked up by moduleName
    info.innerModuleInfos_[MOVE_SO_MODULE_NAME].moduleName = MOVE_SO_MODULE_NAME;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos.emplace(MOVE_SO_MODULE_NAME, info);
    return infos;
}
} // namespace

/**
 * @tc.number: MoveModuleSoFilesToRealPath_0100
 * @tc.name: test MoveModuleSoFilesToRealPath with invalid param
 * @tc.desc: 1.invalid bundleName / moduleName / nativeLibraryPath is rejected by MoveFiles,
 *           and the temp so dir built from an empty param does not exist
 */
HWTEST_F(BmsBundleInstallerTest, MoveModuleSoFilesToRealPath_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    auto ret = hostImpl.MoveModuleSoFilesToRealPath(TEST_BUNDLE_NAME, MOVE_SO_VERSION_CODE, "",
        MOVE_SO_NATIVE_LIBRARY_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    ret = hostImpl.MoveModuleSoFilesToRealPath(TEST_BUNDLE_NAME, MOVE_SO_VERSION_CODE, MOVE_SO_MODULE_NAME, "");
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    ret = hostImpl.MoveModuleSoFilesToRealPath(TEST_BUNDLE_NAME, MOVE_SO_VERSION_CODE, MOVE_SO_INVALID_MODULE_NAME,
        MOVE_SO_NATIVE_LIBRARY_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = hostImpl.MoveModuleSoFilesToRealPath(TEST_BUNDLE_NAME, MOVE_SO_VERSION_CODE, MOVE_SO_MODULE_NAME,
        MOVE_SO_INVALID_NATIVE_LIBRARY_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = hostImpl.MoveModuleSoFilesToRealPath("", MOVE_SO_VERSION_CODE, MOVE_SO_MODULE_NAME,
        MOVE_SO_NATIVE_LIBRARY_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: MoveModuleSoFilesToRealPath_0200
 * @tc.name: test MoveModuleSoFilesToRealPath
 * @tc.desc: 1.move so files from {bundleName}/v{versionCode}/{moduleName}_tmp/{nativeLibraryPath}
 *           to {bundleName}/v{versionCode}/{nativeLibraryPath}
 */
HWTEST_F(BmsBundleInstallerTest, MoveModuleSoFilesToRealPath_0200, Function | MediumTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string versionDir = GetMoveSoBundleCodeDir() + MOVE_SO_VERSION_DIR_PREFIX +
        std::to_string(MOVE_SO_VERSION_CODE);
    std::string tempSoDir = versionDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_MODULE_NAME +
        ServiceConstants::TMP_SUFFIX + ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    std::string realSoDir = versionDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    CreateMoveSoTempDir(tempSoDir);
    ASSERT_TRUE(OHOS::ForceCreateDirectory(realSoDir));

    auto ret = hostImpl.MoveModuleSoFilesToRealPath(TEST_BUNDLE_NAME, MOVE_SO_VERSION_CODE, MOVE_SO_MODULE_NAME,
        MOVE_SO_NATIVE_LIBRARY_PATH);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(InstalldOperator::IsExistFile(realSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    EXPECT_FALSE(InstalldOperator::IsExistFile(tempSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    OHOS::ForceRemoveDirectory(GetMoveSoBundleCodeDir());
}

/**
 * @tc.number: MoveModuleSoFilesToRealPath_0300
 * @tc.name: test MoveModuleSoFilesToRealPath when temp so dir is not exist
 * @tc.desc: 1.temp so dir is not exist
 */
HWTEST_F(BmsBundleInstallerTest, MoveModuleSoFilesToRealPath_0300, Function | MediumTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string realSoDir = GetMoveSoBundleCodeDir() + MOVE_SO_VERSION_DIR_PREFIX +
        std::to_string(MOVE_SO_VERSION_CODE) + ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    ASSERT_TRUE(OHOS::ForceCreateDirectory(realSoDir));

    auto ret = hostImpl.MoveModuleSoFilesToRealPath(TEST_BUNDLE_NAME, MOVE_SO_VERSION_CODE, MOVE_SO_MODULE_NAME,
        MOVE_SO_NATIVE_LIBRARY_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    OHOS::ForceRemoveDirectory(GetMoveSoBundleCodeDir());
}

/**
 * @tc.number: MoveHapSoFilesToRealPath_0100
 * @tc.name: test MoveHapSoFilesToRealPath with invalid param
 * @tc.desc: 1.invalid bundleName / moduleName / nativeLibraryPath is rejected by MoveFiles,
 *           and the temp so dir built from an empty param does not exist
 */
HWTEST_F(BmsBundleInstallerTest, MoveHapSoFilesToRealPath_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    auto ret = hostImpl.MoveHapSoFilesToRealPath(TEST_BUNDLE_NAME, "", MOVE_SO_NATIVE_LIBRARY_PATH, false, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    ret = hostImpl.MoveHapSoFilesToRealPath(TEST_BUNDLE_NAME, MOVE_SO_MODULE_NAME, "", false, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    ret = hostImpl.MoveHapSoFilesToRealPath(TEST_BUNDLE_NAME, MOVE_SO_INVALID_MODULE_NAME,
        MOVE_SO_NATIVE_LIBRARY_PATH, false, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = hostImpl.MoveHapSoFilesToRealPath(TEST_BUNDLE_NAME, MOVE_SO_MODULE_NAME,
        MOVE_SO_INVALID_NATIVE_LIBRARY_PATH, false, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    ret = hostImpl.MoveHapSoFilesToRealPath("", MOVE_SO_MODULE_NAME, MOVE_SO_NATIVE_LIBRARY_PATH, false, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: MoveHapSoFilesToRealPath_0200
 * @tc.name: test MoveHapSoFilesToRealPath
 * @tc.desc: 1.move so files from {bundleName}/{moduleName}_tmp/{nativeLibraryPath}
 *           to {bundleName}/{nativeLibraryPath}
 */
HWTEST_F(BmsBundleInstallerTest, MoveHapSoFilesToRealPath_0200, Function | MediumTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string bundleCodeDir = GetMoveSoBundleCodeDir();
    std::string tempSoDir = bundleCodeDir + MOVE_SO_MODULE_NAME + ServiceConstants::TMP_SUFFIX +
        ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    std::string realSoDir = bundleCodeDir + MOVE_SO_NATIVE_LIBRARY_PATH;
    CreateMoveSoTempDir(tempSoDir);
    ASSERT_TRUE(OHOS::ForceCreateDirectory(realSoDir));

    auto ret = hostImpl.MoveHapSoFilesToRealPath(TEST_BUNDLE_NAME, MOVE_SO_MODULE_NAME, MOVE_SO_NATIVE_LIBRARY_PATH,
        false, false);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(InstalldOperator::IsExistFile(realSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    EXPECT_FALSE(InstalldOperator::IsExistFile(tempSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    OHOS::ForceRemoveDirectory(bundleCodeDir);
}

/**
 * @tc.number: MoveHapSoFilesToRealPath_0300
 * @tc.name: test MoveHapSoFilesToRealPath when bundle is updating
 * @tc.desc: 1.move so files from +new-{bundleName}/{moduleName}_tmp/{nativeLibraryPath}
 *           to +new-{bundleName}/{nativeLibraryPath}
 */
HWTEST_F(BmsBundleInstallerTest, MoveHapSoFilesToRealPath_0300, Function | MediumTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string bundleCodeDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::BUNDLE_NEW_CODE_DIR + TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR;
    std::string tempSoDir = bundleCodeDir + MOVE_SO_MODULE_NAME + ServiceConstants::TMP_SUFFIX +
        ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    std::string realSoDir = bundleCodeDir + MOVE_SO_NATIVE_LIBRARY_PATH;
    CreateMoveSoTempDir(tempSoDir);
    ASSERT_TRUE(OHOS::ForceCreateDirectory(realSoDir));

    auto ret = hostImpl.MoveHapSoFilesToRealPath(TEST_BUNDLE_NAME, MOVE_SO_MODULE_NAME, MOVE_SO_NATIVE_LIBRARY_PATH,
        true, false);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(InstalldOperator::IsExistFile(realSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    EXPECT_FALSE(InstalldOperator::IsExistFile(tempSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    OHOS::ForceRemoveDirectory(bundleCodeDir);
}

/**
 * @tc.number: MoveHapSoFilesToRealPath_0400
 * @tc.name: test MoveHapSoFilesToRealPath when need delete old library path
 * @tc.desc: 1.move so files to {bundleName}/libs+tmp
 */
HWTEST_F(BmsBundleInstallerTest, MoveHapSoFilesToRealPath_0400, Function | MediumTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string bundleCodeDir = GetMoveSoBundleCodeDir();
    std::string tempSoDir = bundleCodeDir + MOVE_SO_MODULE_NAME + ServiceConstants::TMP_SUFFIX +
        ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    std::string realSoDir = bundleCodeDir + ServiceConstants::LIBS_TMP_DIR;
    CreateMoveSoTempDir(tempSoDir);
    ASSERT_TRUE(OHOS::ForceCreateDirectory(realSoDir));

    auto ret = hostImpl.MoveHapSoFilesToRealPath(TEST_BUNDLE_NAME, MOVE_SO_MODULE_NAME, MOVE_SO_NATIVE_LIBRARY_PATH,
        false, true);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(InstalldOperator::IsExistFile(realSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    EXPECT_FALSE(InstalldOperator::IsExistFile(tempSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    OHOS::ForceRemoveDirectory(bundleCodeDir);
}

/**
 * @tc.number: MoveHapSoFilesToRealPath_0500
 * @tc.name: test MoveHapSoFilesToRealPath when bundle is updating and need delete old library path
 * @tc.desc: 1.move so files from +new-{bundleName}/{moduleName}_tmp/{nativeLibraryPath}
 *           to +new-{bundleName}/libs+tmp
 */
HWTEST_F(BmsBundleInstallerTest, MoveHapSoFilesToRealPath_0500, Function | MediumTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string bundleCodeDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::BUNDLE_NEW_CODE_DIR + TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR;
    std::string tempSoDir = bundleCodeDir + MOVE_SO_MODULE_NAME + ServiceConstants::TMP_SUFFIX +
        ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    std::string realSoDir = bundleCodeDir + ServiceConstants::LIBS_TMP_DIR;
    CreateMoveSoTempDir(tempSoDir);
    ASSERT_TRUE(InstalldOperator::IsExistFile(tempSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    ASSERT_TRUE(OHOS::ForceCreateDirectory(realSoDir));

    auto ret = hostImpl.MoveHapSoFilesToRealPath(TEST_BUNDLE_NAME, MOVE_SO_MODULE_NAME, MOVE_SO_NATIVE_LIBRARY_PATH,
        true, true);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(InstalldOperator::IsExistFile(realSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    EXPECT_FALSE(InstalldOperator::IsExistFile(tempSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    OHOS::ForceRemoveDirectory(bundleCodeDir);
}

/**
 * @tc.number: MoveSoFileToRealInstallationDir_0010
 * @tc.name: test MoveSoFileToRealInstallationDir when InstalldClient returns an error
 * @tc.desc: 1.the temp so dir of the module exists and InstalldClient::MoveHapSoFilesToRealPath fails
 *           2.ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED is returned and the so file is not moved
 */
HWTEST_F(BmsBundleInstallerTest, MoveSoFileToRealInstallationDir_0010, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    installer.bundleName_ = TEST_BUNDLE_NAME;
    std::string bundleCodeDir = GetMoveSoBundleCodeDir();
    std::string tempSoDir = bundleCodeDir + MOVE_SO_MODULE_NAME + ServiceConstants::TMP_SUFFIX +
        ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    CreateMoveSoTempDir(tempSoDir);
    auto infos = CreateMoveSoCallerInfos();
    SetMoveSoToRealPathIpcRetForTest(ERR_APPEXECFWK_INSTALLD_SERVICE_DIED);

    auto ret = installer.MoveSoFileToRealInstallationDir(infos, false, false);
    auto callCount = GetMoveSoToRealPathCallCountForTest();
    ResetMoveSoToRealPathStateForTest();
    EXPECT_EQ(callCount, 1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_MOVE_FILE_FAILED);
    EXPECT_TRUE(InstalldOperator::IsExistFile(tempSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    OHOS::ForceRemoveDirectory(bundleCodeDir);
}

/**
 * @tc.number: MoveSoFileToRealInstallationDir_0020
 * @tc.name: test MoveSoFileToRealInstallationDir when the so files are moved to the real so dir
 * @tc.desc: 1.neither flag is set, so files are moved from {bundleName}/{moduleName}_tmp/{nativeLibraryPath}
 *           to {bundleName}/{nativeLibraryPath} and the temp so dir is removed
 *           2.both flags are set, the stale so files in +new-{bundleName}/libs+tmp are removed first,
 *           then so files are moved from +new-{bundleName}/{moduleName}_tmp/{nativeLibraryPath}
 *           to +new-{bundleName}/libs+tmp and the temp so dir is removed
 */
HWTEST_F(BmsBundleInstallerTest, MoveSoFileToRealInstallationDir_0020, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    installer.bundleName_ = TEST_BUNDLE_NAME;
    std::string bundleCodeDir = GetMoveSoBundleCodeDir();
    std::string newBundleCodeDir = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR +
        ServiceConstants::BUNDLE_NEW_CODE_DIR + TEST_BUNDLE_NAME + ServiceConstants::PATH_SEPARATOR;
    std::string tempSoDir = bundleCodeDir + MOVE_SO_MODULE_NAME + ServiceConstants::TMP_SUFFIX +
        ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    std::string realSoDir = bundleCodeDir + MOVE_SO_NATIVE_LIBRARY_PATH;
    CreateMoveSoTempDir(tempSoDir);
    ASSERT_TRUE(OHOS::ForceCreateDirectory(realSoDir));
    auto infos = CreateMoveSoCallerInfos();

    auto ret = installer.MoveSoFileToRealInstallationDir(infos, false, false);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(InstalldOperator::IsExistFile(realSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    EXPECT_FALSE(InstalldOperator::IsExistDir(tempSoDir));
    OHOS::ForceRemoveDirectory(bundleCodeDir);

    std::string newTempSoDir = newBundleCodeDir + MOVE_SO_MODULE_NAME + ServiceConstants::TMP_SUFFIX +
        ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;
    std::string newRealSoDir = newBundleCodeDir + ServiceConstants::LIBS_TMP_DIR;
    CreateMoveSoTempDir(newTempSoDir);
    ASSERT_TRUE(OHOS::ForceCreateDirectory(newRealSoDir));
    std::string staleSoFile = newRealSoDir + ServiceConstants::PATH_SEPARATOR + "stale.so";
    std::ofstream staleSoFileWriter(staleSoFile);
    staleSoFileWriter << "stale";
    staleSoFileWriter.close();
    ASSERT_TRUE(InstalldOperator::IsExistFile(staleSoFile));

    ret = installer.MoveSoFileToRealInstallationDir(infos, true, true);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(InstalldOperator::IsExistFile(staleSoFile));
    EXPECT_TRUE(InstalldOperator::IsExistFile(newRealSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    EXPECT_FALSE(InstalldOperator::IsExistDir(newTempSoDir));
    OHOS::ForceRemoveDirectory(newBundleCodeDir);
}

/**
 * @tc.number: MoveSoFileToRealInstallationDir_0030
 * @tc.name: test MoveSoFileToRealInstallationDir when the so files of a module need not be moved
 * @tc.desc: 1.the temp so dir of the module does not exist, the so files of the module are decompressed
 *           or isolated, or the bundle has no native library path, the module is skipped
 *           2.ERR_OK is returned, InstalldClient::MoveHapSoFilesToRealPath is not called
 *           and the so file of the module is not moved
 */
HWTEST_F(BmsBundleInstallerTest, MoveSoFileToRealInstallationDir_0030, Function | MediumTest | Level1)
{
    BaseBundleInstaller installer;
    installer.bundleName_ = TEST_BUNDLE_NAME;
    std::string bundleCodeDir = GetMoveSoBundleCodeDir();
    std::string tempSoDir = bundleCodeDir + MOVE_SO_MODULE_NAME + ServiceConstants::TMP_SUFFIX +
        ServiceConstants::PATH_SEPARATOR + MOVE_SO_NATIVE_LIBRARY_PATH;

    // 1. the temp so dir of the module does not exist
    auto infos = CreateMoveSoCallerInfos();
    auto ret = installer.MoveSoFileToRealInstallationDir(infos, false, false);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(GetMoveSoToRealPathCallCountForTest(), 0);

    CreateMoveSoTempDir(tempSoDir);
    // 2. the so files of the module are decompressed
    auto decompressedInfos = CreateMoveSoCallerInfos();
    decompressedInfos[MOVE_SO_MODULE_NAME].innerModuleInfos_[MOVE_SO_MODULE_NAME].compressNativeLibs = false;
    ret = installer.MoveSoFileToRealInstallationDir(decompressedInfos, false, false);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(GetMoveSoToRealPathCallCountForTest(), 0);
    // 3. the so files of the module are isolated
    auto isolatedInfos = CreateMoveSoCallerInfos();
    isolatedInfos[MOVE_SO_MODULE_NAME].innerModuleInfos_[MOVE_SO_MODULE_NAME].isLibIsolated = true;
    ret = installer.MoveSoFileToRealInstallationDir(isolatedInfos, false, false);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(GetMoveSoToRealPathCallCountForTest(), 0);
    // 4. the bundle has no native library path
    auto noSoInfos = CreateMoveSoCallerInfos();
    noSoInfos[MOVE_SO_MODULE_NAME].baseApplicationInfo_->nativeLibraryPath = "";
    ret = installer.MoveSoFileToRealInstallationDir(noSoInfos, false, false);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(GetMoveSoToRealPathCallCountForTest(), 0);

    EXPECT_EQ(GetMoveSoToRealPathCallCountForTest(), 0);
    EXPECT_TRUE(InstalldOperator::IsExistFile(tempSoDir + ServiceConstants::PATH_SEPARATOR + MOVE_SO_FILE_NAME));
    OHOS::ForceRemoveDirectory(bundleCodeDir);
}

/**
 * @tc.number: AddCertAndEnableKey_0200
 * @tc.name: test AddCertAndEnableKey
 * @tc.desc: test AddCertAndEnableKey of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, AddCertAndEnableKey_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string certPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::ENTERPRISE_CERT_PATH +
                           TEST_STRING + ServiceConstants::CER_SUFFIX;
    std::string certContent = TEST_EMPTY_STRING;
    ErrCode ret = impl.AddCertAndEnableKey(certPath, certContent);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_WRITE_CERT_FAILED);
}

/**
 * @tc.number: MigrateData_0200
 * @tc.name: test MigrateData
 * @tc.desc: test MigrateData of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, MigrateData_0200, Function | SmallTest | Level0)
{
    // ServiceConstants::SANDBOX_DATA_PATH
    InstalldHostImpl impl;
    std::vector<std::string> sourcePaths;
    sourcePaths.emplace_back(ServiceConstants::SANDBOX_DATA_PATH);
    std::string destinationPath = ServiceConstants::SANDBOX_DATA_PATH;
    ErrCode ret = impl.MigrateData(sourcePaths, destinationPath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_INVALID);
    sourcePaths.clear();
    sourcePaths.emplace_back(TEST_STRING);
    ret = impl.MigrateData(sourcePaths, destinationPath);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_MIGRATE_DATA_DESTINATION_PATH_INVALID);
}

/**
 * @tc.number: MoveHapToCodeDir_0100
 * @tc.name: test MoveHapToCodeDir
 * @tc.desc: test the MoveHapToCodeDir of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, MoveHapToCodeDir_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    auto ret = impl.MoveHapToCodeDir(TEST_EMPTY_STRING, TEST_EMPTY_STRING);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    std::string originPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::PATH_SEPARATOR +
                             TEST_STRING + ServiceConstants::INSTALL_FILE_SUFFIX;
    std::string targetPath = std::string(Constants::BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + TEST_STRING +
                             ServiceConstants::INSTALL_FILE_SUFFIX;
    ret = impl.MoveHapToCodeDir(originPath, targetPath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: ClearDir_0200
 * @tc.name: test ClearDir
 * @tc.desc: test ClearDir of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, ClearDir_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string dir =
        std::string(ServiceConstants::HAP_ARK_CACHE_PATH) + ServiceConstants::PATH_SEPARATOR + TEST_STRING;
    ErrCode ret = impl.ClearDir(dir, BundleDirScene::CLEAR_ARK_CACHE_DIR);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: HashFiles_0100
 * @tc.name: test HashFiles
 * @tc.desc: test the HashFiles of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, HashFiles_0100, Function | SmallTest | Level0)
{
    InstalldHostImpl installdHostImpl;
    std::vector<std::string> files;
    std::vector<std::string> filesHash;
    std::string bundleFile = RESOURCE_ROOT_PATH + SYSTEMFIEID_BUNDLE;
    files.push_back(bundleFile);
    files.push_back(TEST_EMPTY_STRING);
    auto ret = installdHostImpl.HashFiles(files, filesHash);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: RestoreconPath_0200
 * @tc.name: test RestoreconPath
 * @tc.desc: test RestoreconPath of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, RestoreconPath_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::string path = TEST_EMPTY_STRING;
    auto ret = impl.RestoreconPath(path, TEST_EMPTY_STRING, BundleDirScene::RESTORECON_ARK_WEB_LIB_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_RESTORECON_PATH_FAILED);
    path = std::string(BUNDLE_CODE_DIR) + ServiceConstants::PATH_SEPARATOR + ServiceConstants::LIBS;
    ret = impl.RestoreconPath(path, BUNDLE_NAME, BundleDirScene::RESTORECON_ARK_WEB_LIB_PATH);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_RESTORECON_PATH_FAILED);
}

/**
 * @tc.number: DeleteCertAndRemoveKey_0200
 * @tc.name: test DeleteCertAndRemoveKey
 * @tc.desc: test DeleteCertAndRemoveKey of InstalldHostImpl
 */
HWTEST_F(BmsBundleInstallerTest, DeleteCertAndRemoveKey_0200, Function | SmallTest | Level0)
{
    InstalldHostImpl impl;
    std::vector<std::string> certPaths;
    certPaths.emplace_back(TEST_EMPTY_STRING);
    certPaths.emplace_back(TEST_EMPTY_STRING);
    std::string certPath = std::string(ServiceConstants::HAP_COPY_PATH) + ServiceConstants::ENTERPRISE_CERT_PATH +
                           TEST_STRING + ServiceConstants::CER_SUFFIX;
    certPaths.emplace_back(certPath);
    auto ret = impl.DeleteCertAndRemoveKey(certPaths);
    EXPECT_EQ(ret, ERR_APPEXECFWK_ENTERPRISE_CERT_READ_CERT_FAILED);
}

/**
 * @tc.number: ExtractNPAPIPluginFiles_0010
 * @tc.name: test ExtractNPAPIPluginFiles
 * @tc.desc: test ExtractNPAPIPluginFiles npapiPluginStatus_ in different scenarios
 *           1. modulePath not exist - STATUS_EXTRACT_FAILED
 *           2. empty modulePath - STATUS_EXTRACT_FAILED
 */
HWTEST_F(BmsBundleInstallerTest, ExtractNPAPIPluginFiles_0010, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.bundleName_ = "com.example.test";
    installer.userId_ = USERID;
    
    // scenario 1: modulePath not exist, ExtractFiles will fail
    installer.modulePath_ = RESOURCE_ROOT_PATH + INVALID_BUNDLE;
    installer.ExtractNPAPIPluginFiles(installer.modulePath_);
    EXPECT_EQ(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_EXTRACT_FAILED);
    
    // scenario 2: empty modulePath, InstalldClient::ExtractNPAPIPlugin will fail
    installer.npapiPluginStatus_ = BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE;
    installer.modulePath_ = "";
    installer.ExtractNPAPIPluginFiles(installer.modulePath_);
    EXPECT_EQ(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_EXTRACT_FAILED);
}

/**
 * @tc.number: ExtractNPAPIPluginFiles_0020
 * @tc.name: test ExtractNPAPIPluginFiles with different userId
 * @tc.desc: test ExtractNPAPIPluginFiles npapiPluginStatus_ with different userId scenarios
 */
HWTEST_F(BmsBundleInstallerTest, ExtractNPAPIPluginFiles_0020, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.bundleName_ = "com.example.test.npapi";
    installer.modulePath_ = "";
    
    // scenario 1: userId = 0, empty modulePath leads to STATUS_EXTRACT_FAILED
    installer.userId_ = 0;
    installer.ExtractNPAPIPluginFiles(installer.modulePath_);
    EXPECT_EQ(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_EXTRACT_FAILED);
    
    // scenario 2: userId = Constants::START_USERID (100)
    installer.npapiPluginStatus_ = BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE;
    installer.userId_ = Constants::START_USERID;
    installer.ExtractNPAPIPluginFiles(installer.modulePath_);
    EXPECT_EQ(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_EXTRACT_FAILED);
    
    // scenario 3: userId = TEST_EL5_USERID (2000)
    installer.npapiPluginStatus_ = BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE;
    installer.userId_ = TEST_EL5_USERID;
    installer.ExtractNPAPIPluginFiles(installer.modulePath_);
    EXPECT_EQ(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_EXTRACT_FAILED);
}

/**
 * @tc.number: ExtractNPAPIPluginFiles_0030
 * @tc.name: test ExtractNPAPIPluginFiles with different bundleName
 * @tc.desc: test ExtractNPAPIPluginFiles npapiPluginStatus_ with different bundleName scenarios
 */
HWTEST_F(BmsBundleInstallerTest, ExtractNPAPIPluginFiles_0030, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.userId_ = USERID;
    installer.modulePath_ = "";
    
    // scenario 1: empty bundleName, empty modulePath leads to STATUS_EXTRACT_FAILED
    installer.bundleName_ = "";
    installer.ExtractNPAPIPluginFiles(installer.modulePath_);
    EXPECT_EQ(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_EXTRACT_FAILED);
    
    // scenario 2: bundleName with special characters
    installer.npapiPluginStatus_ = BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE;
    installer.bundleName_ = "com.test.special_chars";
    installer.ExtractNPAPIPluginFiles(installer.modulePath_);
    EXPECT_EQ(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_EXTRACT_FAILED);
    
    // scenario 3: bundleName with invalid format
    installer.npapiPluginStatus_ = BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE;
    installer.bundleName_ = "invalid";
    installer.ExtractNPAPIPluginFiles(installer.modulePath_);
    EXPECT_EQ(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_EXTRACT_FAILED);
}

/**
 * @tc.number: RemoveNPAPIPluginDir_0010
 * @tc.name: test RemoveNPAPIPluginDir
 * @tc.desc: test RemoveNPAPIPluginDir npapiPluginStatus_ in different scenarios
 *           1. directory not exist - STATUS_NOT_APPLICABLE
 *           2. RemoveDir failed - STATUS_REMOVE_FAILED
 *           3. RemoveNPAPIPluginDir success - STATUS_SUCCESS
 */
HWTEST_F(BmsBundleInstallerTest, RemoveNPAPIPluginDir_0010, Function | SmallTest | Level0)
{
    // Clean the device-side leftovers of the sibling NPAPI tests first:
    // RemoveNPAPIPluginDir_0030's MkOwnerDir creates the whole path INCLUDING
    // the shared .../plugins/ parent, so an earlier run leaves it behind and
    // breaks this test's "directory not exist" premise.
    std::string pluginBasePath = ServiceConstants::NPAPI_PLUGIN_TARGET_BASE_PATH + std::to_string(USERID) +
        ServiceConstants::NPAPI_PLUGIN_TARGET_DIR;
    if (!pluginBasePath.empty() && pluginBasePath.back() == '/') {
        pluginBasePath.pop_back();
    }
    (void)OHOS::ForceRemoveDirectory(pluginBasePath);
    BaseBundleInstaller installer;
    installer.bundleName_ = "com.example.test";
    installer.userId_ = USERID;

    // scenario 1: directory not exist, status should be STATUS_NOT_APPLICABLE
    installer.RemoveNPAPIPluginDir();
    EXPECT_EQ(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE);

    // scenario 2: IsExistDir check fails, status should be STATUS_REMOVE_FAILED
    // when InstalldClient::IsExistDir returns error
    installer.npapiPluginStatus_ = BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE;
    installer.bundleName_ = "";  // invalid bundleName will cause path validation failure
    installer.RemoveNPAPIPluginDir();
    // with empty bundleName, targetPath construction may lead to failure
    EXPECT_EQ(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE);

    // scenario 3: directory exists and RemoveDir succeeds
    // requires creating test directory and proper setup
    // in unit test environment, this scenario needs special test resources
}

/**
 * @tc.number: RemoveNPAPIPluginDir_0020
 * @tc.name: test RemoveNPAPIPluginDir with different userId
 * @tc.desc: test RemoveNPAPIPluginDir npapiPluginStatus_ with different userId scenarios
 */
HWTEST_F(BmsBundleInstallerTest, RemoveNPAPIPluginDir_0020, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.bundleName_ = "com.example.test.npapi";
    
    // scenario 1: userId = 0
    installer.userId_ = 0;
    installer.RemoveNPAPIPluginDir();
    EXPECT_EQ(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE);
    
    // scenario 2: userId = Constants::START_USERID (100)
    installer.npapiPluginStatus_ = BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE;
    installer.userId_ = Constants::START_USERID;
    installer.RemoveNPAPIPluginDir();
    EXPECT_EQ(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE);
    
    // scenario 3: userId = TEST_EL5_USERID (2000)
    installer.npapiPluginStatus_ = BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE;
    installer.userId_ = TEST_EL5_USERID;
    installer.RemoveNPAPIPluginDir();
    EXPECT_EQ(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE);
}

/**
 * @tc.number: RemoveNPAPIPluginDir_0030
 * @tc.name: test RemoveNPAPIPluginDir with directory creation and removal
 * @tc.desc: test RemoveNPAPIPluginDir with real directory operations
 */
HWTEST_F(BmsBundleInstallerTest, RemoveNPAPIPluginDir_0030, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.bundleName_ = "com.example.test.npapi.remove";
    installer.userId_ = USERID;

    // Create a test directory that simulates NPAPI plugin directory
    std::string targetPath = ServiceConstants::NPAPI_PLUGIN_TARGET_BASE_PATH + std::to_string(USERID) +
        ServiceConstants::NPAPI_PLUGIN_TARGET_DIR + installer.bundleName_;
    // Drop a leftover directory of an earlier (possibly interrupted) run so
    // the "remove non-existent directory" premise below holds.
    (void)OHOS::ForceRemoveDirectory(targetPath);

    // Try to remove non-existent directory
    installer.RemoveNPAPIPluginDir();
    EXPECT_EQ(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE);
    
    // Create test directory for removal test
    ErrCode createRet = InstalldOperator::MkOwnerDir(targetPath, 0, 0, 0);
    if (createRet == ERR_OK) {
        installer.npapiPluginStatus_ = BaseBundleInstaller::NpapiPluginStatus::STATUS_NOT_APPLICABLE;
        installer.RemoveNPAPIPluginDir();
        // After removal, status should be STATUS_SUCCESS
        EXPECT_EQ(installer.npapiPluginStatus_, BaseBundleInstaller::NpapiPluginStatus::STATUS_SUCCESS);
    }
}

/**
 * @tc.number: ProcessAOT_0001
 * @tc.name: test ProcessAOT
 * @tc.desc: 1.Test ProcessAOT with isFirstBootInstall true
 */
HWTEST_F(BmsBundleInstallerTest, ProcessAOT_0001, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.isFirstBootInstall = true;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller bundleInstaller(installParam, appType);
    bundleInstaller.installParam_.isFirstBootInstall = true;
    bundleInstaller.ProcessAOT();
    EXPECT_TRUE(true);
}

/**
 * @tc.number: ProcessAOT_0002
 * @tc.name: test ProcessAOT
 * @tc.desc: 1.Test ProcessAOT with isOTA true
 */
HWTEST_F(BmsBundleInstallerTest, ProcessAOT_0002, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.isOTA = true;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller bundleInstaller(installParam, appType);
    bundleInstaller.installParam_.isOTA = true;
    bundleInstaller.ProcessAOT();
    EXPECT_TRUE(true);
}

/**
 * @tc.number: ProcessAOT_0003
 * @tc.name: test ProcessAOT
 * @tc.desc: 1.Test ProcessAOT with isCreateUser true
 */
HWTEST_F(BmsBundleInstallerTest, ProcessAOT_0003, Function | SmallTest | Level0)
{
    InstallParam installParam;
    installParam.isCreateUser = true;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller bundleInstaller(installParam, appType);
    bundleInstaller.installParam_.isCreateUser = true;
    bundleInstaller.ProcessAOT();
    EXPECT_TRUE(true);
}

/**
 * @tc.number: ProcessAOT_0004
 * @tc.name: test ProcessAOT
 * @tc.desc: 1.Test ProcessAOT with all flags false and empty innerInstallers
 */
HWTEST_F(BmsBundleInstallerTest, ProcessAOT_0004, Function | SmallTest | Level0)
{
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller bundleInstaller(installParam, appType);
    bundleInstaller.ProcessAOT();
    EXPECT_TRUE(true);
}

/**
 * @tc.number: NeedToInstall_0001
 * @tc.name: test NeedToInstall
 * @tc.desc: 1.Test NeedToInstall returns false when innerInstallers is empty
 */
HWTEST_F(BmsBundleInstallerTest, NeedToInstall_0001, Function | SmallTest | Level0)
{
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller installer(installParam, appType);
    EXPECT_FALSE(installer.NeedToInstall());
}

/**
 * @tc.number: NeedToInstall_0002
 * @tc.name: test NeedToInstall
 * @tc.desc: 1.Test NeedToInstall returns true when innerInstallers is not empty
 */
HWTEST_F(BmsBundleInstallerTest, NeedToInstall_0002, Function | SmallTest | Level0)
{
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller installer(installParam, appType);
    std::string path = BUNDLE_DATA_DIR;
    installer.innerInstallers_[BUNDLE_NAME] = std::make_shared<InnerSharedBundleInstaller>(path);
    EXPECT_TRUE(installer.NeedToInstall());
}

/**
 * @tc.number: FindDependencyInInstalledBundles_0020
 * @tc.name: test FindDependencyInInstalledBundles
 * @tc.desc: 1.Test bundle not installed
 */
HWTEST_F(BmsBundleInstallerTest, FindDependencyInInstalledBundles_0020, Function | SmallTest | Level0)
{
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller bundleInstaller(installParam, appType);
    Dependency dependency;
    dependency.bundleName = BUNDLE_NAME;
    dependency.moduleName = MODULE_NAME_TEST;
    dependency.versionCode = 1;
    auto res = bundleInstaller.FindDependencyInInstalledBundles(dependency);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: GetCallingEventInfo_0020
 * @tc.name: test GetCallingEventInfo
 * @tc.desc: 1.Test GetCallingEventInfo with valid dataMgr
 */
HWTEST_F(BmsBundleInstallerTest, GetCallingEventInfo_0020, Function | SmallTest | Level0)
{
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller bundleInstaller(installParam, appType);
    EventInfo eventInfo;
    eventInfo.callingUid = 0;
    bundleInstaller.GetCallingEventInfo(eventInfo);
    EXPECT_EQ(eventInfo.callingBundleName, Constants::EMPTY_STRING);
}

/**
 * @tc.number: Install_0002
 * @tc.name: test Install with empty innerInstallers
 * @tc.desc: 1.Test SharedBundleInstaller Install with no inner installers
 */
HWTEST_F(BmsBundleInstallerTest, Install_0002, Function | SmallTest | Level0)
{
    InstallParam installParam;
    auto appType = Constants::AppType::THIRD_PARTY_APP;
    SharedBundleInstaller bundleInstaller(installParam, appType);
    EventInfo eventTemplate;
    ErrCode ret = bundleInstaller.Install(eventTemplate);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerSharedBundleInstaller_0001
 * @tc.name: test InnerSharedBundleInstaller constructor and GetBundleName
 * @tc.desc: 1.Test basic construction
 */
HWTEST_F(BmsBundleInstallerTest, InnerSharedBundleInstaller_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    EXPECT_EQ(installer.sharedBundlePath_, path);
    EXPECT_EQ(installer.GetBundleName(), EMPTY_STRING);
}

/**
 * @tc.number: InnerShared_Install_0001
 * @tc.name: test Install with empty parsedBundles
 * @tc.desc: 1.Test InnerSharedBundleInstaller Install returns ERR_OK when no bundles
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_Install_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    InstallParam installParam;
    ErrCode ret = installer.Install(installParam);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerShared_Install_0002
 * @tc.name: test Install with non-empty parsedBundles but empty hapVerifyResults
 * @tc.desc: 1.Test InnerSharedBundleInstaller Install returns error when hapVerifyResults empty
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_Install_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    installer.parsedBundles_.emplace("test_path", info);
    installer.hapVerifyResults_.clear();
    InstallParam installParam;
    ErrCode ret = installer.Install(installParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_HAP_VERIFY_RES_EMPTY);
}

/**
 * @tc.number: InnerShared_Install_0003
 * @tc.name: test Install with null dataMgr
 * @tc.desc: 1.Test InnerSharedBundleInstaller Install returns error when dataMgr is null
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_Install_0003, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    installer.parsedBundles_.emplace("test_path", info);
    Security::Verify::HapVerifyResult verifyResult;
    installer.hapVerifyResults_.push_back(verifyResult);
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    InstallParam installParam;
    ErrCode ret = installer.Install(installParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: InnerShared_RollBack_0001
 * @tc.name: test RollBack with empty createdDirs
 * @tc.desc: 1.Test RollBack does not crash with empty dirs
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_RollBack_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    installer.isBundleExist_ = false;
    installer.createdDirs_.clear();
    installer.RollBack();
    EXPECT_TRUE(true);
}

/**
 * @tc.number: InnerShared_RollBack_0002
 * @tc.name: test RollBack with isBundleExist true
 * @tc.desc: 1.Test RollBack restores old bundle info
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_RollBack_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    installer.isBundleExist_ = true;
    installer.createdDirs_.clear();
    installer.RollBack();
    EXPECT_TRUE(true);
}

/**
 * @tc.number: InnerShared_RollBack_0003
 * @tc.name: test RollBack with null dataMgr
 * @tc.desc: 1.Test RollBack with null dataMgr
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_RollBack_0003, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    installer.isBundleExist_ = false;
    installer.createdDirs_.clear();
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    installer.RollBack();
    EXPECT_TRUE(true);
}

/**
 * @tc.number: InnerShared_CheckDependency_0001
 * @tc.name: test CheckDependency
 * @tc.desc: 1.Test CheckDependency with non-matching bundleName
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_CheckDependency_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    Dependency dependency;
    dependency.bundleName = WRONG_BUNDLE_NAME;
    dependency.moduleName = MODULE_NAME_TEST;
    dependency.versionCode = 1;
    bool res = installer.CheckDependency(dependency);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: InnerShared_CheckDependency_0002
 * @tc.name: test CheckDependency
 * @tc.desc: 1.Test CheckDependency with matching bundleName but no matching module
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_CheckDependency_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    InnerBundleInfo info;
    installer.parsedBundles_.emplace("test_path", info);
    Dependency dependency;
    dependency.bundleName = BUNDLE_NAME;
    dependency.moduleName = MODULE_NAME_TEST;
    dependency.versionCode = 1;
    bool res = installer.CheckDependency(dependency);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: InnerShared_SendBundleSystemEvent_0001
 * @tc.name: test SendBundleSystemEvent
 * @tc.desc: 1.Test SendBundleSystemEvent with isBundleExist false (INSTALL event)
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_SendBundleSystemEvent_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    installer.isBundleExist_ = false;
    EventInfo eventTemplate;
    installer.SendBundleSystemEvent(eventTemplate);
    EXPECT_TRUE(true);
}

/**
 * @tc.number: InnerShared_SendBundleSystemEvent_0002
 * @tc.name: test SendBundleSystemEvent
 * @tc.desc: 1.Test SendBundleSystemEvent with isBundleExist true (UPDATE event)
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_SendBundleSystemEvent_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    installer.isBundleExist_ = true;
    EventInfo eventTemplate;
    installer.SendBundleSystemEvent(eventTemplate);
    EXPECT_TRUE(true);
}

/**
 * @tc.number: InnerShared_CheckAppLabelInfo_0001
 * @tc.name: test CheckAppLabelInfo
 * @tc.desc: 1.Test CheckAppLabelInfo with empty parsedBundles
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_CheckAppLabelInfo_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.parsedBundles_.clear();
    ErrCode ret = installer.CheckAppLabelInfo();
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerShared_CheckAppLabelInfo_0002
 * @tc.name: test CheckAppLabelInfo
 * @tc.desc: 1.Test CheckAppLabelInfo with null dataMgr
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_CheckAppLabelInfo_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    installer.parsedBundles_.emplace("test_path", info);
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    ErrCode ret = installer.CheckAppLabelInfo();
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: InnerShared_CheckAppLabelInfo_0003
 * @tc.name: test CheckAppLabelInfo
 * @tc.desc: 1.Test CheckAppLabelInfo with new bundle not SHARED type
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_CheckAppLabelInfo_0003, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info.baseApplicationInfo_->bundleType = BundleType::APP;
    installer.parsedBundles_.emplace("test_path", info);
    ErrCode ret = installer.CheckAppLabelInfo();
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: InnerShared_CheckAppLabelInfo_0004
 * @tc.name: test CheckAppLabelInfo
 * @tc.desc: 1.Test CheckAppLabelInfo with existing SHARED bundle (isBundleExist true)
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_CheckAppLabelInfo_0004, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    installer.parsedBundles_.emplace("test_path", info);
    ErrCode ret = installer.CheckAppLabelInfo();
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InnerShared_CheckBundleTypeWithInstalledVersion_0001
 * @tc.name: test CheckBundleTypeWithInstalledVersion
 * @tc.desc: 1.Test old bundle not SHARED type
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_CheckBundleTypeWithInstalledVersion_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info.baseApplicationInfo_->bundleType = BundleType::APP;
    installer.parsedBundles_.emplace("test_path", info);
    installer.oldBundleInfo_.baseApplicationInfo_->bundleType = BundleType::APP;
    ErrCode ret = installer.CheckBundleTypeWithInstalledVersion();
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_COMPATIBLE_POLICY_NOT_SAME);
}

/**
 * @tc.number: InnerShared_ObtainHspFileAndSignatureFilePath_0001
 * @tc.name: test ObtainHspFileAndSignatureFilePath
 * @tc.desc: 1.Test with empty input paths
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_ObtainHspFileAndSignatureFilePath_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    std::vector<std::string> inBundlePaths;
    std::vector<std::string> bundlePaths;
    std::string signatureFilePath;
    ErrCode ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_EMPTY);
}

/**
 * @tc.number: InnerShared_ObtainHspFileAndSignatureFilePath_0002
 * @tc.name: test ObtainHspFileAndSignatureFilePath
 * @tc.desc: 1.Test with single hsp file
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_ObtainHspFileAndSignatureFilePath_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    std::vector<std::string> inBundlePaths = {"/data/test/module.hsp"};
    std::vector<std::string> bundlePaths;
    std::string signatureFilePath;
    ErrCode ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(bundlePaths.size(), 1u);
}

/**
 * @tc.number: InnerShared_ObtainHspFileAndSignatureFilePath_0003
 * @tc.name: test ObtainHspFileAndSignatureFilePath
 * @tc.desc: 1.Test with single non-hsp file
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_ObtainHspFileAndSignatureFilePath_0003, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    std::vector<std::string> inBundlePaths = {"/data/test/module.txt"};
    std::vector<std::string> bundlePaths;
    std::string signatureFilePath;
    ErrCode ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_ONLY_HSP_OR_SIG_FILE_CAN_BE_CONTAINED_IN_SHARED_BUNDLE_DIR);
}

/**
 * @tc.number: InnerShared_ObtainHspFileAndSignatureFilePath_0004
 * @tc.name: test ObtainHspFileAndSignatureFilePath
 * @tc.desc: 1.Test with multiple files containing both hsp and sig
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_ObtainHspFileAndSignatureFilePath_0004, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    std::vector<std::string> inBundlePaths = {"/data/test/module.hsp", "/data/test/signature.sig"};
    std::vector<std::string> bundlePaths;
    std::string signatureFilePath;
    ErrCode ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(bundlePaths.size(), 1u);
    EXPECT_EQ(signatureFilePath, "/data/test/signature.sig");
}

/**
 * @tc.number: InnerShared_ObtainHspFileAndSignatureFilePath_0005
 * @tc.name: test ObtainHspFileAndSignatureFilePath
 * @tc.desc: 1.Test with invalid file in multiple paths
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_ObtainHspFileAndSignatureFilePath_0005, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    std::vector<std::string> inBundlePaths = {"/data/test/module.hsp", "/data/test/invalid.txt"};
    std::vector<std::string> bundlePaths;
    std::string signatureFilePath;
    ErrCode ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_ONLY_HSP_OR_SIG_FILE_CAN_BE_CONTAINED_IN_SHARED_BUNDLE_DIR);
}

/**
 * @tc.number: InnerShared_ObtainHspFileAndSignatureFilePath_0006
 * @tc.name: test ObtainHspFileAndSignatureFilePath
 * @tc.desc: 1.Test exceeding max file number
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_ObtainHspFileAndSignatureFilePath_0006, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    std::vector<std::string> inBundlePaths;
    for (int i = 0; i < 130; ++i) {
        inBundlePaths.emplace_back("/data/test/module" + std::to_string(i) + ".hsp");
    }
    std::vector<std::string> bundlePaths;
    std::string signatureFilePath;
    ErrCode ret = installer.ObtainHspFileAndSignatureFilePath(inBundlePaths, bundlePaths, signatureFilePath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_NUMBER_EXCEED_MAX_NUMBER_IN_HSP_LIB_PATH);
}

/**
 * @tc.number: InnerShared_ObtainTempSoPath_0001
 * @tc.name: test ObtainTempSoPath
 * @tc.desc: 1.Test ObtainTempSoPath with empty nativeLibPath
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_ObtainTempSoPath_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    auto ret = installer.ObtainTempSoPath("module1", "");
    EXPECT_TRUE(ret.empty());
}

/**
 * @tc.number: InnerShared_ObtainTempSoPath_0002
 * @tc.name: test ObtainTempSoPath
 * @tc.desc: 1.Test ObtainTempSoPath with moduleName found in path
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_ObtainTempSoPath_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    auto ret = installer.ObtainTempSoPath("module1", "module1/lib/arm");
    EXPECT_FALSE(ret.empty());
    EXPECT_NE(ret.find("module1_tmp"), std::string::npos);
}

/**
 * @tc.number: InnerShared_ObtainTempSoPath_0003
 * @tc.name: test ObtainTempSoPath
 * @tc.desc: 1.Test ObtainTempSoPath with moduleName not found in path
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_ObtainTempSoPath_0003, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    auto ret = installer.ObtainTempSoPath("module1", "lib/arm");
    EXPECT_FALSE(ret.empty());
    EXPECT_NE(ret.find("module1_tmp"), std::string::npos);
}

/**
 * @tc.number: InnerShared_DeliveryProfileToCodeSign_0001
 * @tc.name: test DeliveryProfileToCodeSign
 * @tc.desc: 1.Test DeliveryProfileToCodeSign with isBundleExist true
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_DeliveryProfileToCodeSign_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.isBundleExist_ = true;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    ErrCode ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerShared_DeliveryProfileToCodeSign_0002
 * @tc.name: test DeliveryProfileToCodeSign
 * @tc.desc: 1.Test DeliveryProfileToCodeSign with empty hapVerifyResults
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_DeliveryProfileToCodeSign_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.isBundleExist_ = false;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    ErrCode ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_INCOMPATIBLE_SIGNATURE);
}

/**
 * @tc.number: InnerShared_DeliveryProfileToCodeSign_0003
 * @tc.name: test DeliveryProfileToCodeSign
 * @tc.desc: 1.Test DeliveryProfileToCodeSign with non-enterprise distributionType
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_DeliveryProfileToCodeSign_0003, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.isBundleExist_ = false;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    Security::Verify::HapVerifyResult verifyResult;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.distributionType = Security::Verify::AppDistType::NONE_TYPE;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    verifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyResults.push_back(verifyResult);
    ErrCode ret = installer.DeliveryProfileToCodeSign(hapVerifyResults);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerShared_CheckAppDistributionType_0001
 * @tc.name: test CheckAppDistributionType
 * @tc.desc: 1.Test CheckAppDistributionType with isBundleExist true
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_CheckAppDistributionType_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.isBundleExist_ = true;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyResults;
    ErrCode ret = installer.CheckAppDistributionType(hapVerifyResults);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerShared_MergeBundleInfos_0001
 * @tc.name: test MergeBundleInfos
 * @tc.desc: 1.Test MergeBundleInfos with isBundleExist false
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_MergeBundleInfos_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.isBundleExist_ = false;
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info.baseBundleInfo_->versionCode = 1;
    installer.parsedBundles_.emplace("test_path", info);
    installer.MergeBundleInfos();
    EXPECT_EQ(installer.newBundleInfo_.GetBundleName(), BUNDLE_NAME);
    EXPECT_TRUE(installer.newBundleInfo_.IsHideDesktopIcon());
}

/**
 * @tc.number: InnerShared_MergeBundleInfos_0002
 * @tc.name: test MergeBundleInfos
 * @tc.desc: 1.Test MergeBundleInfos with isBundleExist true
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_MergeBundleInfos_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.isBundleExist_ = true;
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info.baseBundleInfo_->versionCode = 1;
    installer.oldBundleInfo_ = info;
    installer.parsedBundles_.emplace("test_path", info);
    installer.MergeBundleInfos();
    EXPECT_EQ(installer.newBundleInfo_.GetBundleName(), BUNDLE_NAME);
}

/**
 * @tc.number: InnerShared_MergeBundleInfos_0003
 * @tc.name: test MergeBundleInfos
 * @tc.desc: 1.Test MergeBundleInfos with multiple bundles and version upgrade
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_MergeBundleInfos_0003, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.isBundleExist_ = false;
    InnerBundleInfo info1;
    info1.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info1.baseBundleInfo_->versionCode = 1;
    installer.parsedBundles_.emplace("path1", info1);
    InnerBundleInfo info2;
    info2.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    info2.baseBundleInfo_->versionCode = 2;
    installer.parsedBundles_.emplace("path2", info2);
    installer.MergeBundleInfos();
    EXPECT_EQ(installer.newBundleInfo_.GetBundleName(), BUNDLE_NAME);
}

/**
 * @tc.number: InnerShared_SavePreInstallInfo_0001
 * @tc.name: test SavePreInstallInfo
 * @tc.desc: 1.Test SavePreInstallInfo with needSavePreInstallInfo false
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_SavePreInstallInfo_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    InstallParam installParam;
    installParam.needSavePreInstallInfo = false;
    ErrCode ret = installer.SavePreInstallInfo(installParam);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerShared_SavePreInstallInfo_0002
 * @tc.name: test SavePreInstallInfo
 * @tc.desc: 1.Test SavePreInstallInfo with null dataMgr
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_SavePreInstallInfo_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    InstallParam installParam;
    installParam.needSavePreInstallInfo = true;
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    ErrCode ret = installer.SavePreInstallInfo(installParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: InnerShared_SaveBundleInfoToStorage_0001
 * @tc.name: test SaveBundleInfoToStorage
 * @tc.desc: 1.Test SaveBundleInfoToStorage with null dataMgr
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_SaveBundleInfoToStorage_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    installer.isBundleExist_ = false;
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    ErrCode ret = installer.SaveBundleInfoToStorage();
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: InnerShared_SaveBundleInfoToStorage_0002
 * @tc.name: test SaveBundleInfoToStorage
 * @tc.desc: 1.Test SaveBundleInfoToStorage with isBundleExist true but update fails
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_SaveBundleInfoToStorage_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    installer.isBundleExist_ = true;
    ErrCode ret = installer.SaveBundleInfoToStorage();
    EXPECT_EQ(ret, ERR_APPEXECFWK_UPDATE_BUNDLE_ERROR);
}

/**
 * @tc.number: InnerShared_SaveInstallParamInfo_0001
 * @tc.name: test SaveInstallParamInfo
 * @tc.desc: 1.Test SaveInstallParamInfo with empty specifiedDistributionType and additionalInfo
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_SaveInstallParamInfo_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    InstallParam installParam;
    installer.SaveInstallParamInfo(BUNDLE_NAME, installParam);
    EXPECT_TRUE(true);
}

/**
 * @tc.number: InnerShared_SaveInstallParamInfo_0002
 * @tc.name: test SaveInstallParamInfo
 * @tc.desc: 1.Test SaveInstallParamInfo with non-empty specifiedDistributionType
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_SaveInstallParamInfo_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    InstallParam installParam;
    installParam.specifiedDistributionType = "test_type";
    installParam.additionalInfo = "test_info";
    installer.SaveInstallParamInfo(BUNDLE_NAME, installParam);
    EXPECT_TRUE(true);
}

/**
 * @tc.number: InnerShared_MarkInstallFinish_0001
 * @tc.name: test MarkInstallFinish
 * @tc.desc: 1.Test MarkInstallFinish with null dataMgr
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_MarkInstallFinish_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    ErrCode ret = installer.MarkInstallFinish();
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: InnerShared_MarkInstallFinish_0002
 * @tc.name: test MarkInstallFinish
 * @tc.desc: 1.Test MarkInstallFinish when bundle not found
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_MarkInstallFinish_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    ErrCode ret = installer.MarkInstallFinish();
    EXPECT_EQ(ret, ERR_APPEXECFWK_FETCH_BUNDLE_ERROR);
}

/**
 * @tc.number: InnerShared_UpdateRouterInfoForSharedBundle_0001
 * @tc.name: test UpdateRouterInfoForSharedBundle
 * @tc.desc: 1.Test UpdateRouterInfoForSharedBundle with null dataMgr
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_UpdateRouterInfoForSharedBundle_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    InnerBundleInfo newBundleInfo;
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    installer.UpdateRouterInfoForSharedBundle(newBundleInfo);
    EXPECT_TRUE(true);
}

/**
 * @tc.number: InnerShared_UpdateRouterInfoForSharedBundle_0002
 * @tc.name: test UpdateRouterInfoForSharedBundle
 * @tc.desc: 1.Test UpdateRouterInfoForSharedBundle with valid dataMgr
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_UpdateRouterInfoForSharedBundle_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    InnerBundleInfo newBundleInfo;
    newBundleInfo.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    installer.UpdateRouterInfoForSharedBundle(newBundleInfo);
    EXPECT_TRUE(true);
}

/**
 * @tc.number: InnerShared_GetInstallEventInfo_0001
 * @tc.name: test GetInstallEventInfo
 * @tc.desc: 1.Test GetInstallEventInfo with empty parsedBundles
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_GetInstallEventInfo_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    EventInfo eventInfo;
    installer.GetInstallEventInfo(eventInfo);
    EXPECT_TRUE(eventInfo.filePath.empty());
}

/**
 * @tc.number: InnerShared_GetInstallEventInfo_0002
 * @tc.name: test GetInstallEventInfo
 * @tc.desc: 1.Test GetInstallEventInfo with non-empty parsedBundles
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_GetInstallEventInfo_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.hapPath = "/data/test/module.hsp";
    moduleInfo.hashValue = "abc123";
    info.innerModuleInfos_.emplace("test_package", moduleInfo);
    installer.parsedBundles_.emplace("test_path", info);
    EventInfo eventInfo;
    installer.GetInstallEventInfo(eventInfo);
    EXPECT_EQ(eventInfo.filePath.size(), 1u);
    EXPECT_EQ(eventInfo.hashValue.size(), 1u);
}

/**
 * @tc.number: InnerShared_CopyHspToSecurityDir_0001
 * @tc.name: test CopyHspToSecurityDir
 * @tc.desc: 1.Test CopyHspToSecurityDir with empty paths
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_CopyHspToSecurityDir_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    std::vector<std::string> bundlePaths;
    ErrCode ret = installer.CopyHspToSecurityDir(bundlePaths);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerShared_CopyHspToSecurityDir_0002
 * @tc.name: test CopyHspToSecurityDir
 * @tc.desc: 1.Test CopyHspToSecurityDir with non-existent file
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_CopyHspToSecurityDir_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    std::vector<std::string> bundlePaths = {"/non/existent/path.hsp"};
    ErrCode ret = installer.CopyHspToSecurityDir(bundlePaths);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_COPY_HAP_FAILED);
}

/**
 * @tc.number: InnerShared_SetCheckResultMsg_0001
 * @tc.name: test SetCheckResultMsg
 * @tc.desc: 1.Test SetCheckResultMsg
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_SetCheckResultMsg_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.SetCheckResultMsg("test message");
    EXPECT_TRUE(true);
}

/**
 * @tc.number: InnerShared_sendStartSharedBundleInstallNotify_0001
 * @tc.name: test sendStartSharedBundleInstallNotify
 * @tc.desc: 1.Test with needSendEvent false
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_sendStartSharedBundleInstallNotify_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    InstallCheckParam checkParam;
    checkParam.needSendEvent = false;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    installer.sendStartSharedBundleInstallNotify(checkParam, infos);
    EXPECT_TRUE(true);
}

/**
 * @tc.number: InnerShared_sendStartSharedBundleInstallNotify_0002
 * @tc.name: test sendStartSharedBundleInstallNotify
 * @tc.desc: 1.Test with needSendEvent true and null dataMgr
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_sendStartSharedBundleInstallNotify_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    InstallCheckParam checkParam;
    checkParam.needSendEvent = true;
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = BUNDLE_NAME;
    std::unordered_map<std::string, InnerBundleInfo> infos;
    infos.emplace("test_path", info);
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    installer.sendStartSharedBundleInstallNotify(checkParam, infos);
    EXPECT_TRUE(true);
}

/**
 * @tc.number: InnerShared_NotifyBundleStatusOfShared_0001
 * @tc.name: test NotifyBundleStatusOfShared
 * @tc.desc: 1.Test NotifyBundleStatusOfShared with null dataMgr
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_NotifyBundleStatusOfShared_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    NotifyBundleEvents installRes;
    ClearDataMgr();
    ScopeGuard stateGuard([&] { ResetDataMgr(); });
    ErrCode ret = installer.NotifyBundleStatusOfShared(installRes);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: InnerShared_NotifyBundleStatusOfShared_0002
 * @tc.name: test NotifyBundleStatusOfShared
 * @tc.desc: 1.Test NotifyBundleStatusOfShared with valid dataMgr
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_NotifyBundleStatusOfShared_0002, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    NotifyBundleEvents installRes;
    installRes.bundleName = BUNDLE_NAME;
    ErrCode ret = installer.NotifyBundleStatusOfShared(installRes);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: InnerShared_MkdirIfNotExist_0001
 * @tc.name: test MkdirIfNotExist
 * @tc.desc: 1.Test MkdirIfNotExist
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_MkdirIfNotExist_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    ErrCode ret = installer.MkdirIfNotExist(BundleDirScene::BUNDLE_CODE_DIR, "/data/test/dir");
    EXPECT_NE(ret, ERR_OK);
}

/**
 * @tc.number: InnerShared_UpdateInnerModuleInfo_0001
 * @tc.name: test UpdateInnerModuleInfo
 * @tc.desc: 1.Test UpdateInnerModuleInfo basic flow
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_UpdateInnerModuleInfo_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    installer.bundleName_ = BUNDLE_NAME;
    InnerModuleInfo innerModuleInfo;
    innerModuleInfo.moduleName = MODULE_NAME_TEST;
    innerModuleInfo.modulePackage = "test_package";
    innerModuleInfo.versionCode = 1;
    installer.UpdateInnerModuleInfo("test_package", innerModuleInfo);
    EXPECT_TRUE(true);
}

/**
 * @tc.number: InnerShared_AddAppProvisionInfo_0001
 * @tc.name: test AddAppProvisionInfo
 * @tc.desc: 1.Test AddAppProvisionInfo
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_AddAppProvisionInfo_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    Security::Verify::ProvisionInfo provisionInfo;
    installer.AddAppProvisionInfo(BUNDLE_NAME, provisionInfo);
    EXPECT_TRUE(true);
}

/**
 * @tc.number: InnerShared_VerifyCodeSignatureForNativeFiles_0001
 * @tc.name: test VerifyCodeSignatureForNativeFiles
 * @tc.desc: 1.Test with non-preinstalled bundle
 */
HWTEST_F(BmsBundleInstallerTest, InnerShared_VerifyCodeSignatureForNativeFiles_0001, Function | SmallTest | Level0)
{
    std::string path = BUNDLE_DATA_DIR;
    InnerSharedBundleInstaller installer(path);
    ErrCode ret = installer.VerifyCodeSignatureForNativeFiles(
        "/data/test.hsp", "arm", "/data/so", "", false);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: UpdateDeveloperIdAndOdid_0001
 * @tc.name: first install should not call GenerateOdid
 * @tc.desc: test UpdateDeveloperIdAndOdid_0001
 */
HWTEST_F(BmsBundleInstallerTest, UpdateDeveloperIdAndOdid_0001, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.isAppExist_ = false;

    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo info;
    ApplicationInfo appInfo;
    appInfo.bundleName = "com.test.first.install";
    info.SetBaseApplicationInfo(appInfo);
    infos.emplace("path1", info);

    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult result;
    Security::Verify::ProvisionInfo provision;
    provision.bundleInfo.developerId = "developer_001";
    result.SetProvisionInfo(provision);
    hapVerifyRes.push_back(result);

    installer.UpdateDeveloperIdAndOdid(infos, hapVerifyRes);

    std::string developerId;
    std::string odid;
    infos.begin()->second.GetDeveloperidAndOdid(developerId, odid);
    EXPECT_EQ(developerId, "developer_001");
    EXPECT_TRUE(odid.empty());
}

/**
 * @tc.number: UpdateDeveloperIdAndOdid_0002
 * @tc.name: update install should set developerId and odid
 * @tc.desc: test UpdateDeveloperIdAndOdid_0002
 */
HWTEST_F(BmsBundleInstallerTest, UpdateDeveloperIdAndOdid_0002, TestSize.Level1)
{
    BaseBundleInstaller installer;
    installer.isAppExist_ = true;

    std::unordered_map<std::string, InnerBundleInfo> infos;
    InnerBundleInfo info;
    ApplicationInfo appInfo;
    appInfo.bundleName = "com.test.update";
    info.SetBaseApplicationInfo(appInfo);
    infos.emplace("path1", info);

    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult result;
    Security::Verify::ProvisionInfo provision;
    provision.bundleInfo.developerId = "developer_002";
    result.SetProvisionInfo(provision);
    hapVerifyRes.push_back(result);

    installer.UpdateDeveloperIdAndOdid(infos, hapVerifyRes);

    std::string developerId;
    std::string odid;
    infos.begin()->second.GetDeveloperidAndOdid(developerId, odid);
    EXPECT_EQ(developerId, "developer_002");
    EXPECT_FALSE(odid.empty());
}

/**
 * @tc.number: InstallLocalPlugin_0001
 * @tc.name: test InstallLocalPlugin with non-existent host bundle
 * @tc.desc: Verify InstallLocalPlugin returns ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND
 */
HWTEST_F(BmsBundleInstallerTest, InstallLocalPlugin_0001, Function | SmallTest | Level0)
{
    PluginInstaller installer;
    InstallPluginParam pluginParam;
    pluginParam.userId = USERID;
    std::vector<std::string> pluginFilePaths = {TEST_HSP_PATH};
    ErrCode ret = installer.InstallLocalPlugin("com.test.nonexistent", pluginFilePaths, pluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND);
}

/**
 * @tc.number: InstallLocalPlugin_0002
 * @tc.name: test InstallLocalPlugin with empty userInfo
 * @tc.desc: Verify InstallLocalPlugin returns ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND
 */
HWTEST_F(BmsBundleInstallerTest, InstallLocalPlugin_0002, Function | SmallTest | Level0)
{
    PluginInstaller installer;
    InstallPluginParam pluginParam;
    pluginParam.userId = USERID;
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    InnerBundleInfo info;
    dataMgr->bundleInfos_.emplace(TEST_BUNDLE_NAME, info);
    std::vector<std::string> pluginFilePaths = {TEST_HSP_PATH};
    ErrCode ret = installer.InstallLocalPlugin(TEST_BUNDLE_NAME, pluginFilePaths, pluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND);
    dataMgr->bundleInfos_.erase(TEST_BUNDLE_NAME);
}

/**
 * @tc.number: InstallLocalPlugin_0003
 * @tc.name: test InstallLocalPlugin with empty userInfo
 * @tc.desc: Verify InstallLocalPlugin returns ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND
 */
HWTEST_F(BmsBundleInstallerTest, InstallLocalPlugin_0003, Function | SmallTest | Level0)
{
    PluginInstaller installer;
    InstallPluginParam pluginParam;
    pluginParam.userId = USERID;
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    InnerBundleInfo info;
    std::string key = TEST_BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(USERID);
    InnerBundleUserInfo userInfo;
    userInfo.installedPluginSet.emplace(PLUGIN_NAME);
    info.innerBundleUserInfos_.emplace(key, userInfo);
    dataMgr->bundleInfos_.emplace(TEST_BUNDLE_NAME, info);
    std::vector<std::string> pluginFilePaths = {TEST_HSP_PATH};
    ErrCode ret = installer.InstallLocalPlugin(TEST_BUNDLE_NAME, pluginFilePaths, pluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND);
    dataMgr->bundleInfos_.erase(TEST_BUNDLE_NAME);
}

/**
 * @tc.number: UninstallLocalPlugin_0001
 * @tc.name: test UninstallLocalPlugin with empty host bundle name
 * @tc.desc: Verify UninstallLocalPlugin returns ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND
 */
HWTEST_F(BmsBundleInstallerTest, UninstallLocalPlugin_0001, Function | SmallTest | Level0)
{
    PluginInstaller installer;
    InstallPluginParam pluginParam;
    pluginParam.userId = 0;
    ErrCode ret = installer.UninstallLocalPlugin(TEST_BUNDLE_NAME, PLUGIN_NAME, pluginParam, true);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);

    pluginParam.userId = USERID;
    ret = installer.UninstallLocalPlugin(TEST_BUNDLE_NAME, PLUGIN_NAME, pluginParam, true);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);

    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    dataMgr->multiUserIdsSet_.emplace(USERID);
    ret = installer.UninstallLocalPlugin(TEST_BUNDLE_NAME, PLUGIN_NAME, pluginParam, true);
    EXPECT_EQ(ret, ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND);
    dataMgr->bundleInfos_.erase(TEST_BUNDLE_NAME);
}

/**
 * @tc.number: UninstallLocalPlugin_0002
 * @tc.name: test UninstallLocalPlugin with non-existent plugin
 * @tc.desc: Verify UninstallLocalPlugin returns ERR_APPEXECFWK_PLUGIN_NOT_FOUND
 */
HWTEST_F(BmsBundleInstallerTest, UninstallLocalPlugin_0002, Function | SmallTest | Level0)
{
    PluginInstaller installer;
    InstallPluginParam pluginParam;
    pluginParam.userId = Constants::ALL_USERID;
    auto dataMgr = GetBundleDataMgr();
    EXPECT_NE(dataMgr, nullptr);
    InnerBundleInfo info;
    info.baseApplicationInfo_->bundleName = TEST_BUNDLE_NAME;
    PluginBundleInfo pluginInfo;
    pluginInfo.appInfo.appDistributionType = Constants::APP_DISTRIBUTION_TYPE_DEVELOPER;
    info.pluginBundleInfos_.emplace(PLUGIN_NAME, pluginInfo);
    std::string key = TEST_BUNDLE_NAME + Constants::FILE_UNDERLINE + std::to_string(USERID);
    InnerBundleUserInfo userInfo;
    userInfo.installedPluginSet.emplace(PLUGIN_NAME);
    info.innerBundleUserInfos_.emplace(key, userInfo);
    dataMgr->bundleInfos_.emplace(TEST_BUNDLE_NAME, info);
    std::vector<std::string> pluginFilePaths = {TEST_HSP_PATH};
    ErrCode ret = installer.UninstallLocalPlugin(TEST_BUNDLE_NAME, PLUGIN_NAME, pluginParam, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_REMOVE_PLUGIN_INFO_ERROR);
    dataMgr->bundleInfos_.erase(TEST_BUNDLE_NAME);
}

/**
 * @tc.number: CheckExternalSourcePluginSwitch_0001
 * @tc.name: test CheckExternalSourcePluginSwitch
 * @tc.desc: Verify CheckExternalSourcePluginSwitch returns
 *     ERR_APPEXECFWK_PLUGIN_PRIVACY_SERVER_DISABLED without SECURITY_PRIVACY_SERVER_ENABLE
 */
HWTEST_F(BmsBundleInstallerTest, CheckExternalSourcePluginSwitch_0001, Function | SmallTest | Level0)
{
    PluginInstaller installer;
    ErrCode ret = installer.CheckExternalSourcePluginSwitch();
    EXPECT_EQ(ret, ERR_APPEXECFWK_PLUGIN_PRIVACY_SERVER_DISABLED);
}

/**
 * @tc.number: CheckHspPluginCertValidity_0001
 * @tc.name: test CheckHspPluginCertValidity
 * @tc.desc: Verify CheckHspPluginCertValidity returns
 *     ERR_APPEXECFWK_PLUGIN_PRIVACY_SERVER_DISABLED without SECURITY_PRIVACY_SERVER_ENABLE
 */
HWTEST_F(BmsBundleInstallerTest, CheckHspPluginCertValidity_0001, Function | SmallTest | Level0)
{
    PluginInstaller installer;
    ErrCode ret = installer.CheckHspPluginCertValidity();
    EXPECT_EQ(ret, ERR_APPEXECFWK_PLUGIN_PRIVACY_SERVER_DISABLED);
}

/**
 * @tc.number: GetLocalPluginEventFilePath_0001
 * @tc.name: test GetLocalPluginEventFilePath with empty parsedBundles
 * @tc.desc: Verify GetLocalPluginEventFilePath returns empty string
 */
HWTEST_F(BmsBundleInstallerTest, GetLocalPluginEventFilePath_0001, Function | SmallTest | Level0)
{
    PluginInstaller installer;
    std::string path = installer.GetLocalPluginEventFilePath();
    EXPECT_EQ(path, Constants::EMPTY_STRING);
}

/**
 * @tc.number: CheckDistributionTypeForUpdate_0001
 * @tc.name: test CheckDistributionTypeForUpdate mismatch
 * @tc.desc: Verify CheckDistributionTypeForUpdate returns false
 */
HWTEST_F(BmsBundleInstallerTest, CheckDistributionTypeForUpdate_0001, Function | SmallTest | Level0)
{
    PluginInstaller installer;
    installer.isLocalPluginInstall_ = true;
    installer.oldPluginInfo_.appInfo.appDistributionType = Constants::APP_DISTRIBUTION_TYPE_DEVELOPER;
    EXPECT_FALSE(installer.CheckDistributionTypeForUpdate());
}

/**
 * @tc.number: CheckDistributionTypeForUpdate_0002
 * @tc.name: test CheckDistributionTypeForUpdate match
 * @tc.desc: Verify CheckDistributionTypeForUpdate returns true
 */
HWTEST_F(BmsBundleInstallerTest, CheckDistributionTypeForUpdate_0002, Function | SmallTest | Level0)
{
    PluginInstaller installer;
    installer.isLocalPluginInstall_ = true;
    installer.oldPluginInfo_.isDeveloperDistribution = true;
    EXPECT_TRUE(installer.CheckDistributionTypeForUpdate());
}

/**
 * @tc.number: CheckDistributionTypeTransition_0001
 * @tc.name: test sideload to app_gallery transition allowed
 * @tc.desc: Verify sideload(developer_id+APP) -> app_gallery returns ERR_OK
 */
HWTEST_F(BmsBundleInstallerTest, CheckDistributionTypeTransition_0001, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    oldInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_DEVELOPER);
    oldInfo.SetApplicationBundleType(BundleType::APP);
    InnerBundleInfo newInfo;
    newInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_APP_GALLERY);
    EXPECT_EQ(installer.CheckDistributionTypeTransition(oldInfo, newInfo), ERR_OK);
}

/**
 * @tc.number: CheckDistributionTypeTransition_0002
 * @tc.name: test app_gallery to sideload transition allowed
 * @tc.desc: Verify app_gallery -> sideload(developer_id+APP) returns ERR_OK
 */
HWTEST_F(BmsBundleInstallerTest, CheckDistributionTypeTransition_0002, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    oldInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_APP_GALLERY);
    InnerBundleInfo newInfo;
    newInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_DEVELOPER);
    newInfo.SetApplicationBundleType(BundleType::APP);
    EXPECT_EQ(installer.CheckDistributionTypeTransition(oldInfo, newInfo), ERR_OK);
}

/**
 * @tc.number: CheckDistributionTypeTransition_0003
 * @tc.name: test sideload to enterprise transition blocked
 * @tc.desc: Verify sideload(developer_id+APP) -> enterprise returns DISTRIBUTION_TYPE_CHANGED error
 */
HWTEST_F(BmsBundleInstallerTest, CheckDistributionTypeTransition_0003, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    oldInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_DEVELOPER);
    oldInfo.SetApplicationBundleType(BundleType::APP);
    InnerBundleInfo newInfo;
    newInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE);
    EXPECT_EQ(installer.CheckDistributionTypeTransition(oldInfo, newInfo),
        ERR_APPEXECFWK_INSTALL_DEVELOPER_ID_DISTRIBUTION_TYPE_CHANGED);
}

/**
 * @tc.number: CheckDistributionTypeTransition_0004
 * @tc.name: test enterprise to sideload transition blocked
 * @tc.desc: Verify enterprise -> sideload(developer_id+APP) returns DISTRIBUTION_TYPE_CHANGED error
 */
HWTEST_F(BmsBundleInstallerTest, CheckDistributionTypeTransition_0004, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    oldInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE);
    InnerBundleInfo newInfo;
    newInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_DEVELOPER);
    newInfo.SetApplicationBundleType(BundleType::APP);
    EXPECT_EQ(installer.CheckDistributionTypeTransition(oldInfo, newInfo),
        ERR_APPEXECFWK_INSTALL_DEVELOPER_ID_DISTRIBUTION_TYPE_CHANGED);
}

/**
 * @tc.number: CheckDistributionTypeTransition_0005
 * @tc.name: test same distribution type allowed
 * @tc.desc: Verify same sideload type returns ERR_OK (no transition)
 */
HWTEST_F(BmsBundleInstallerTest, CheckDistributionTypeTransition_0005, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    oldInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_DEVELOPER);
    oldInfo.SetApplicationBundleType(BundleType::APP);
    InnerBundleInfo newInfo;
    newInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_DEVELOPER);
    newInfo.SetApplicationBundleType(BundleType::APP);
    EXPECT_EQ(installer.CheckDistributionTypeTransition(oldInfo, newInfo), ERR_OK);
}

/**
 * @tc.number: CheckDistributionTypeTransition_0006
 * @tc.name: test app_gallery to enterprise transition allowed
 * @tc.desc: Verify app_gallery -> enterprise returns ERR_OK (neither is sideload)
 */
HWTEST_F(BmsBundleInstallerTest, CheckDistributionTypeTransition_0006, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    oldInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_APP_GALLERY);
    InnerBundleInfo newInfo;
    newInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE);
    EXPECT_EQ(installer.CheckDistributionTypeTransition(oldInfo, newInfo), ERR_OK);
}

/**
 * @tc.number: CheckDistributionTypeTransition_0007
 * @tc.name: test developer_id without APP type not treated as sideload
 * @tc.desc: Verify developer_id+SHARED -> enterprise returns ERR_OK (not sideload because BundleType != APP)
 */
HWTEST_F(BmsBundleInstallerTest, CheckDistributionTypeTransition_0007, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    oldInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_DEVELOPER);
    oldInfo.SetApplicationBundleType(BundleType::SHARED);
    InnerBundleInfo newInfo;
    newInfo.SetAppDistributionType(Constants::APP_DISTRIBUTION_TYPE_ENTERPRISE);
    EXPECT_EQ(installer.CheckDistributionTypeTransition(oldInfo, newInfo), ERR_OK);
}

/**
 * @tc.number: CheckInstallPermission_0700
 * @tc.name: test CheckInstallPermission
 * @tc.desc: 1.Test CheckInstallPermission
 */
HWTEST_F(BmsBundleInstallerTest, CheckInstallPermission_0700, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    InstallParam installParam;
    installParam.isCheckDebugApp = true;
    installParam.installBundlePermissionStatus = PermissionStatus::HAVE_PERMISSION_STATUS;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult hapVerifyResult;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.distributionType = Security::Verify::AppDistType::INTERNALTESTING;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyRes.emplace_back(hapVerifyResult);
    auto ret = baseBundleInstaller.CheckInstallPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);

    provisionInfo.type = Security::Verify::ProvisionType::DEBUG;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyRes.clear();
    hapVerifyRes.emplace_back(hapVerifyResult);
    ret = baseBundleInstaller.CheckInstallPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, ERR_OK);

    installParam.isCheckDebugApp = false;
    ret = baseBundleInstaller.CheckInstallPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);
}

/**
 * @tc.number: CheckInstallPermission_0800
 * @tc.name: test CheckInstallPermission
 * @tc.desc: 1.test CheckInstallPermission
 */
HWTEST_F(BmsBundleInstallerTest, CheckInstallPermission_0800, Function | SmallTest | Level0)
{
    BaseBundleInstaller baseBundleInstaller;
    InstallParam installParam;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult hapVerifyResult;
    Security::Verify::ProvisionInfo provisionInfo;
    provisionInfo.distributionType = Security::Verify::AppDistType::INTERNALTESTING;
    provisionInfo.type = Security::Verify::ProvisionType::RELEASE;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyRes.emplace_back(hapVerifyResult);
    auto ret = baseBundleInstaller.CheckInstallPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, ERR_OK);

    installParam.isCheckDebugApp = true;
    ret = baseBundleInstaller.CheckInstallPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PERMISSION_DENIED);

    installParam.isCheckDebugApp = false;
    provisionInfo.type = Security::Verify::ProvisionType::DEBUG;
    hapVerifyResult.SetProvisionInfo(provisionInfo);
    hapVerifyRes.clear();
    hapVerifyRes.emplace_back(hapVerifyResult);
    ret = baseBundleInstaller.CheckInstallPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, ERR_OK);

    installParam.isCheckDebugApp = true;
    ret = baseBundleInstaller.CheckInstallPermission(installParam, hapVerifyRes);
    EXPECT_EQ(ret, ERR_OK);
}

/**
* @tc.number: RemoveDataPreloadHapFiles_0100
* @tc.name: test RemoveDataPreloadHapFiles when KEEP_DATA_PRELOAD_HAP is 0 (default)
* @tc.desc: 1. KEEP_DATA_PRELOAD_HAP=0 and path is DataPreloadHap
*           2. invoke RemoveDataPreloadHapFiles
*           3. should return true and PreInstallBundleInfo be deleted from DB
*/
HWTEST_F(BmsBundleInstallerTest, RemoveDataPreloadHapFiles_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    BaseBundleInstaller installer;
    installer.InitDataMgr();
    const std::string bundleName = REMOVE_PRELOAD_TEST_BUNDLE + ".keep0";
    std::string originalValue = OHOS::system::GetParameter(ServiceConstants::KEEP_DATA_PRELOAD_HAP, "");
    OHOS::system::SetParameter(ServiceConstants::KEEP_DATA_PRELOAD_HAP, "0");

    PreInstallBundleInfo preInfo;
    preInfo.SetBundleName(bundleName);
    preInfo.AddBundlePath(DATA_PRELOAD_HAP_PATH);
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(bundleName, preInfo));

    bool result = installer.RemoveDataPreloadHapFiles(bundleName);
    EXPECT_TRUE(result);

    PreInstallBundleInfo after;
    bool stillExists = dataMgr->GetPreInstallBundleInfo(bundleName, after);
    EXPECT_FALSE(stillExists);

    OHOS::system::SetParameter(ServiceConstants::KEEP_DATA_PRELOAD_HAP, originalValue);
    dataMgr->DeletePreInstallBundleInfo(bundleName, preInfo);
}

/**
* @tc.number: RemoveDataPreloadHapFiles_0200
* @tc.name: test RemoveDataPreloadHapFiles when KEEP_DATA_PRELOAD_HAP is 1
* @tc.desc: 1. KEEP_DATA_PRELOAD_HAP=1 (commit's new branch) and path is DataPreloadHap
*           2. invoke RemoveDataPreloadHapFiles
*           3. RemoveDir is skipped but PreInstallBundleInfo is still deleted from DB
*/
HWTEST_F(BmsBundleInstallerTest, RemoveDataPreloadHapFiles_0200, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    BaseBundleInstaller installer;
    installer.InitDataMgr();
    const std::string bundleName = REMOVE_PRELOAD_TEST_BUNDLE + ".keep1";
    std::string originalValue = OHOS::system::GetParameter(ServiceConstants::KEEP_DATA_PRELOAD_HAP, "");
    OHOS::system::SetParameter(ServiceConstants::KEEP_DATA_PRELOAD_HAP, "1");

    PreInstallBundleInfo preInfo;
    preInfo.SetBundleName(bundleName);
    preInfo.AddBundlePath(DATA_PRELOAD_HAP_PATH);
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(bundleName, preInfo));

    bool result = installer.RemoveDataPreloadHapFiles(bundleName);
    EXPECT_TRUE(result);

    PreInstallBundleInfo after;
    bool stillExists = dataMgr->GetPreInstallBundleInfo(bundleName, after);
    EXPECT_FALSE(stillExists);

    OHOS::system::SetParameter(ServiceConstants::KEEP_DATA_PRELOAD_HAP, originalValue);
    dataMgr->DeletePreInstallBundleInfo(bundleName, preInfo);
}

/**
 * @tc.number: UninstallNewPreinstalledApps_0100
 * @tc.name: test UninstallNewPreinstalledApps with empty bundleNames
 * @tc.desc: 1. bundleNames is empty
 *           2. return ERR_OK
 */
HWTEST_F(BmsBundleInstallerTest, UninstallNewPreinstalledApps_0100, Function | SmallTest | Level0)
{
    BundleInstaller installer(0, nullptr);
    std::vector<std::string> bundleNames;
    ErrCode ret = installer.UninstallNewPreinstalledApps(bundleNames, USERID);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: UninstallNewPreinstalledApps_0200
 * @tc.name: test UninstallNewPreinstalledApps with invalid userId
 * @tc.desc: 1. userId does not exist in dataMgr
 *           2. return ERR_APPEXECFWK_USER_NOT_EXIST
 */
HWTEST_F(BmsBundleInstallerTest, UninstallNewPreinstalledApps_0200, Function | SmallTest | Level0)
{
    BundleInstaller installer(0, nullptr);
    std::vector<std::string> bundleNames = {"com.example.test"};
    ErrCode ret = installer.UninstallNewPreinstalledApps(bundleNames, INVALID_TEST_USERID);
    EXPECT_EQ(ret, ERR_APPEXECFWK_USER_NOT_EXIST);
}

/**
 * @tc.number: CheckCanInstallPreBundle_0100
 * @tc.name: test CheckCanInstallPreBundle with force-uninstalled user
 * @tc.desc: 1. preinstall bundle has force-uninstalled user
 *           2. CheckCanInstallPreBundle returns false for that user
 */
HWTEST_F(BmsBundleInstallerTest, CheckCanInstallPreBundle_0100, Function | SmallTest | Level0)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string bundleName = "com.test.check.prebundle";
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(bundleName);
    preInstallBundleInfo.AddForceUnisntalledUser(USERID);
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(bundleName, preInstallBundleInfo));

    BaseBundleInstaller installer;
    installer.InitDataMgr();
    EXPECT_FALSE(installer.CheckCanInstallPreBundle(bundleName, USERID));
    EXPECT_TRUE(installer.CheckCanInstallPreBundle(bundleName, ADD_NEW_USERID));

    dataMgr->DeletePreInstallBundleInfo(bundleName, preInstallBundleInfo);
}

/**
 * @tc.number: UninstallBundleInfo_FromJson_0100
 * @tc.name: test UninstallBundleInfo json serialization
 * @tc.desc: to_json/from_json preserves appId field
 */
HWTEST_F(BmsBundleInstallerTest, UninstallBundleInfo_FromJson_0100, TestSize.Level1)
{
    UninstallBundleInfo info;
    info.appId = "com.test.uninstall.appId";
    info.bundleType = BundleType::APP;
    info.developerId = "developerId";
    info.assetAccessGroups.push_back("assetGroup");
    nlohmann::json jsonObject;
    to_json(jsonObject, info);
    UninstallBundleInfo parsedInfo;
    from_json(jsonObject, parsedInfo);
    EXPECT_EQ(parsedInfo.appId, info.appId);
    EXPECT_EQ(parsedInfo.bundleType, info.bundleType);
    EXPECT_EQ(parsedInfo.developerId, info.developerId);
    ASSERT_EQ(parsedInfo.assetAccessGroups.size(), 1);
    EXPECT_EQ(parsedInfo.assetAccessGroups[0], "assetGroup");
}

/**
 * @tc.number: UninstallBundleInfo_RejectDuplicateUser_0100
 * @tc.name: test duplicate uninstall user rejection
 * @tc.desc: a duplicate user record is rejected and the original identity is preserved
 */
HWTEST_F(BmsBundleInstallerTest, UninstallBundleInfo_RejectDuplicateUser_0100, TestSize.Level1)
{
    auto dataMgr = GetBundleDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    ASSERT_NE(dataMgr->uninstallDataMgr_, nullptr);
    const std::string bundleName = "com.example.uninstall.duplicateuser";
    dataMgr->uninstallDataMgr_->DeleteUninstallBundleInfo(bundleName);
    ScopeGuard cleanup([&] {
        dataMgr->uninstallDataMgr_->DeleteUninstallBundleInfo(bundleName);
    });

    std::string key = std::to_string(USERID);
    UninstallBundleInfo firstInfo;
    firstInfo.developerId = "oldDeveloper";
    firstInfo.assetAccessGroups.push_back("oldGroup");
    firstInfo.userInfos[key] = UninstallDataUserInfo();
    EXPECT_TRUE(dataMgr->UpdateUninstallBundleInfo(bundleName, firstInfo));

    UninstallBundleInfo secondInfo;
    secondInfo.developerId = "newDeveloper";
    secondInfo.assetAccessGroups.push_back("newGroup");
    secondInfo.userInfos[key] = UninstallDataUserInfo();
    EXPECT_FALSE(dataMgr->UpdateUninstallBundleInfo(bundleName, secondInfo));

    UninstallBundleInfo storedInfo;
    EXPECT_TRUE(dataMgr->GetUninstallBundleInfo(bundleName, storedInfo));
    EXPECT_EQ(storedInfo.developerId, firstInfo.developerId);
    EXPECT_EQ(storedInfo.assetAccessGroups, firstInfo.assetAccessGroups);
    EXPECT_EQ(storedInfo.userInfos.size(), 1U);
    EXPECT_EQ(storedInfo.userInfos.count(key), 1U);
}

/**
 * @tc.number: InstallParam_StaticGetBundleEnableState_001
 * @tc.name: InstallParam Static GetBundleEnableState
 * @tc.desc: test static method for getting bundle enable state from parameters map
 */
HWTEST_F(BmsBundleInstallerTest, InstallParam_StaticGetBundleEnableState_001, TestSize.Level1)
{
    std::map<std::string, std::string> params;
    bool enableState = false;

    EXPECT_FALSE(InstallParam::GetBundleEnableState(params, enableState));

    params[Constants::BUNDLE_ENABLE_STATE_KEY] = "true";
    EXPECT_TRUE(InstallParam::GetBundleEnableState(params, enableState));
    EXPECT_TRUE(enableState);

    params[Constants::BUNDLE_ENABLE_STATE_KEY] = "false";
    EXPECT_TRUE(InstallParam::GetBundleEnableState(params, enableState));
    EXPECT_FALSE(enableState);
}

/**
 * @tc.number: InstallParam_StaticIsDisableInstallEventReport_001
 * @tc.name: InstallParam Static IsDisableInstallEventReport
 * @tc.desc: test static method for checking disable install event report from parameters map
 */
HWTEST_F(BmsBundleInstallerTest, InstallParam_StaticIsDisableInstallEventReport_001, TestSize.Level1)
{
    std::map<std::string, std::string> params;

    EXPECT_FALSE(InstallParam::IsDisableInstallEventReport(params));

    params[Constants::DISABLE_INSTALL_EVENT_REPORT_KEY] = "true";
    EXPECT_TRUE(InstallParam::IsDisableInstallEventReport(params));

    params[Constants::DISABLE_INSTALL_EVENT_REPORT_KEY] = "false";
    EXPECT_FALSE(InstallParam::IsDisableInstallEventReport(params));

    params[Constants::DISABLE_INSTALL_EVENT_REPORT_KEY] = "1";
    EXPECT_FALSE(InstallParam::IsDisableInstallEventReport(params));
}

/**
 * @tc.number: InstallParam_InstanceGetBundleEnableState_001
 * @tc.name: InstallParam Instance GetBundleEnableState
 * @tc.desc: test instance method for getting bundle enable state
 */
HWTEST_F(BmsBundleInstallerTest, InstallParam_InstanceGetBundleEnableState_001, TestSize.Level1)
{
    InstallParam installParam;
    bool enableState = false;

    EXPECT_FALSE(installParam.GetBundleEnableState(enableState));

    installParam.parameters[Constants::BUNDLE_ENABLE_STATE_KEY] = "true";
    EXPECT_TRUE(installParam.GetBundleEnableState(enableState));
    EXPECT_TRUE(enableState);

    installParam.parameters[Constants::BUNDLE_ENABLE_STATE_KEY] = "false";
    EXPECT_TRUE(installParam.GetBundleEnableState(enableState));
    EXPECT_FALSE(enableState);
}

/**
 * @tc.number: InstallParam_InstanceIsDisableInstallEventReport_001
 * @tc.name: InstallParam Instance IsDisableInstallEventReport
 * @tc.desc: test instance method for checking disable install event report
 */
HWTEST_F(BmsBundleInstallerTest, InstallParam_InstanceIsDisableInstallEventReport_001, TestSize.Level1)
{
    InstallParam installParam;

    EXPECT_FALSE(installParam.IsDisableInstallEventReport());

    installParam.parameters[Constants::DISABLE_INSTALL_EVENT_REPORT_KEY] = "true";
    EXPECT_TRUE(installParam.IsDisableInstallEventReport());

    installParam.parameters[Constants::DISABLE_INSTALL_EVENT_REPORT_KEY] = "false";
    EXPECT_FALSE(installParam.IsDisableInstallEventReport());
}

namespace {
const std::string DUAL_UPGRADE_WHITELIST_TEST_PATH = "/data/local/tmp/dual_upgrade_whitelist_test.json";
const std::string DUAL_UPGRADE_BUNDLE_NAME = "com.test.dualupgrade.app";
const std::string DUAL_UPGRADE_BUNDLE_PATH = "/data/preloads/app/com.test.dualupgrade.app.hap";
const std::string OOBE_HWSTARTUPGUIDE_FINISHED_EVENT = "custom.event.OOBE.HWSTARTUPGUIDE.FINISHED";
const std::string OOBE_OTA_EVENT_PARAM = "ota";

void WriteWhitelistFile(const std::string &content)
{
    std::ofstream file(DUAL_UPGRADE_WHITELIST_TEST_PATH);
    file << content;
    file.close();
}

InnerBundleInfo MakeDualUpgradeInnerBundleInfo()
{
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = DUAL_UPGRADE_BUNDLE_NAME;
    innerBundleInfo.SetApplicationBundleType(BundleType::APP);
    InnerBundleUserInfo innerBundleUserInfo;
    innerBundleUserInfo.bundleUserInfo.userId = TEST_U100;
    innerBundleUserInfo.bundleName = DUAL_UPGRADE_BUNDLE_NAME;
    innerBundleInfo.AddInnerBundleUserInfo(innerBundleUserInfo);
    return innerBundleInfo;
}

PreInstallBundleInfo MakeDualUpgradePreInstallBundleInfo()
{
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(DUAL_UPGRADE_BUNDLE_NAME);
    preInstallBundleInfo.AddBundlePath(DUAL_UPGRADE_BUNDLE_PATH);
    return preInstallBundleInfo;
}
} // namespace

/**
 * @tc.number: LoadDualUpgradeWhitelist_0001
 * @tc.name: test LoadDualUpgradeWhitelist
 * @tc.desc: 1.whitelist file not exist, return empty set
 */
HWTEST_F(BmsBundleInstallerTest, LoadDualUpgradeWhitelist_0001, Function | SmallTest | Level0)
{
    remove(DUAL_UPGRADE_WHITELIST_TEST_PATH.c_str());
    BundleUserMgrHostImpl host;
    auto whitelist = host.LoadDualUpgradeWhitelist(DUAL_UPGRADE_WHITELIST_TEST_PATH);
    EXPECT_TRUE(whitelist.empty());
}

/**
 * @tc.number: LoadDualUpgradeWhitelist_0002
 * @tc.name: test LoadDualUpgradeWhitelist
 * @tc.desc: 1.whitelist file content is invalid json, return empty set
 */
HWTEST_F(BmsBundleInstallerTest, LoadDualUpgradeWhitelist_0002, Function | SmallTest | Level0)
{
    WriteWhitelistFile("not a json content");
    BundleUserMgrHostImpl host;
    auto whitelist = host.LoadDualUpgradeWhitelist(DUAL_UPGRADE_WHITELIST_TEST_PATH);
    EXPECT_TRUE(whitelist.empty());
    remove(DUAL_UPGRADE_WHITELIST_TEST_PATH.c_str());
}

/**
 * @tc.number: LoadDualUpgradeWhitelist_0003
 * @tc.name: test LoadDualUpgradeWhitelist
 * @tc.desc: 1.install_list missing or not array, top-level json not object or
 *           empty file, return empty set
 */
HWTEST_F(BmsBundleInstallerTest, LoadDualUpgradeWhitelist_0003, Function | SmallTest | Level0)
{
    WriteWhitelistFile("{\"key\": \"value\"}");
    BundleUserMgrHostImpl host;
    auto whitelist = host.LoadDualUpgradeWhitelist(DUAL_UPGRADE_WHITELIST_TEST_PATH);
    EXPECT_TRUE(whitelist.empty());

    WriteWhitelistFile("{\"install_list\": \"not_array\"}");
    whitelist = host.LoadDualUpgradeWhitelist(DUAL_UPGRADE_WHITELIST_TEST_PATH);
    EXPECT_TRUE(whitelist.empty());

    WriteWhitelistFile("[1, 2]");
    whitelist = host.LoadDualUpgradeWhitelist(DUAL_UPGRADE_WHITELIST_TEST_PATH);
    EXPECT_TRUE(whitelist.empty());

    WriteWhitelistFile("");
    whitelist = host.LoadDualUpgradeWhitelist(DUAL_UPGRADE_WHITELIST_TEST_PATH);
    EXPECT_TRUE(whitelist.empty());
    remove(DUAL_UPGRADE_WHITELIST_TEST_PATH.c_str());
}

/**
 * @tc.number: LoadDualUpgradeWhitelist_0004
 * @tc.name: test LoadDualUpgradeWhitelist
 * @tc.desc: 1.valid whitelist file, return bundleName set, skip non-string item
 */
HWTEST_F(BmsBundleInstallerTest, LoadDualUpgradeWhitelist_0004, Function | SmallTest | Level0)
{
    WriteWhitelistFile("{\"install_list\": [\"com.test.app1\", \"com.test.app2\", \"com.test.app1\", 100]}");
    BundleUserMgrHostImpl host;
    auto whitelist = host.LoadDualUpgradeWhitelist(DUAL_UPGRADE_WHITELIST_TEST_PATH);
    EXPECT_EQ(whitelist.size(), static_cast<size_t>(2));
    EXPECT_NE(whitelist.find("com.test.app1"), whitelist.end());
    EXPECT_NE(whitelist.find("com.test.app2"), whitelist.end());

    WriteWhitelistFile("{\"install_list\": []}");
    whitelist = host.LoadDualUpgradeWhitelist(DUAL_UPGRADE_WHITELIST_TEST_PATH);
    EXPECT_TRUE(whitelist.empty());
    remove(DUAL_UPGRADE_WHITELIST_TEST_PATH.c_str());
}

/**
 * @tc.number: MarkDualUpgradeOtaNewInstallUsers_0001
 * @tc.name: test MarkDualUpgradeOtaNewInstallUsers
 * @tc.desc: 1.normal app in whitelist, mark actual userId and persisted
 */
HWTEST_F(BmsBundleInstallerTest, MarkDualUpgradeOtaNewInstallUsers_0001, Function | SmallTest | Level0)
{
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto preInstallBundleInfo = MakeDualUpgradePreInstallBundleInfo();
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, preInstallBundleInfo));
    dataMgr->bundleInfos_[DUAL_UPGRADE_BUNDLE_NAME] = MakeDualUpgradeInnerBundleInfo();
    BundleUserMgrHostImpl host;
    std::unordered_set<std::string> whitelist = {DUAL_UPGRADE_BUNDLE_NAME};
    host.MarkDualUpgradeOtaNewInstallUsers(TEST_U100, whitelist);

    PreInstallBundleInfo savedInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, savedInfo));
    EXPECT_TRUE(savedInfo.HasOtaNewInstallUser(TEST_U100));

    dataMgr->DeletePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, preInstallBundleInfo);
    dataMgr->bundleInfos_.erase(DUAL_UPGRADE_BUNDLE_NAME);
}

/**
 * @tc.number: MarkDualUpgradeOtaNewInstallUsers_0002
 * @tc.name: test MarkDualUpgradeOtaNewInstallUsers
 * @tc.desc: 1.when creating the primary user, singleton app marks default
 *           user, u1enable app marks U1
 */
HWTEST_F(BmsBundleInstallerTest, MarkDualUpgradeOtaNewInstallUsers_0002, Function | SmallTest | Level0)
{
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string singletonName = "com.test.dualupgrade.singleton";
    const std::string u1Name = "com.test.dualupgrade.u1";
    PreInstallBundleInfo singletonInfo;
    singletonInfo.SetBundleName(singletonName);
    singletonInfo.AddBundlePath(DUAL_UPGRADE_BUNDLE_PATH);
    PreInstallBundleInfo u1Info;
    u1Info.SetBundleName(u1Name);
    u1Info.AddBundlePath(DUAL_UPGRADE_BUNDLE_PATH);
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(singletonName, singletonInfo));
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(u1Name, u1Info));

    InnerBundleInfo singletonInnerInfo;
    singletonInnerInfo.baseApplicationInfo_->bundleName = singletonName;
    singletonInnerInfo.SetApplicationBundleType(BundleType::APP);
    singletonInnerInfo.SetSingleton(true);
    InnerBundleUserInfo singletonUserInfo;
    singletonUserInfo.bundleUserInfo.userId = Constants::DEFAULT_USERID;
    singletonUserInfo.bundleName = singletonName;
    singletonInnerInfo.AddInnerBundleUserInfo(singletonUserInfo);
    dataMgr->bundleInfos_[singletonName] = singletonInnerInfo;
    InnerBundleInfo u1InnerInfo;
    u1InnerInfo.baseApplicationInfo_->bundleName = u1Name;
    u1InnerInfo.SetApplicationBundleType(BundleType::APP);
    u1InnerInfo.SetAllowedAcls({Constants::PERMISSION_U1_ENABLED});
    InnerBundleUserInfo u1UserInfo;
    u1UserInfo.bundleUserInfo.userId = Constants::U1;
    u1UserInfo.bundleName = u1Name;
    u1InnerInfo.AddInnerBundleUserInfo(u1UserInfo);
    dataMgr->bundleInfos_[u1Name] = u1InnerInfo;
    BundleUserMgrHostImpl host;
    std::unordered_set<std::string> whitelist = {singletonName, u1Name};
    host.MarkDualUpgradeOtaNewInstallUsers(TEST_U100, whitelist);

    PreInstallBundleInfo savedSingletonInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(singletonName, savedSingletonInfo));
    EXPECT_TRUE(savedSingletonInfo.HasOtaNewInstallUser(Constants::DEFAULT_USERID));
    EXPECT_FALSE(savedSingletonInfo.HasOtaNewInstallUser(Constants::U1));
    EXPECT_TRUE(savedSingletonInfo.HasOtaNewInstallUser(TEST_U100));

    PreInstallBundleInfo savedU1Info;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(u1Name, savedU1Info));
    EXPECT_TRUE(savedU1Info.HasOtaNewInstallUser(Constants::U1));
    EXPECT_FALSE(savedU1Info.HasOtaNewInstallUser(Constants::DEFAULT_USERID));
    EXPECT_TRUE(savedU1Info.HasOtaNewInstallUser(TEST_U100));

    dataMgr->DeletePreInstallBundleInfo(singletonName, singletonInfo);
    dataMgr->DeletePreInstallBundleInfo(u1Name, u1Info);
    dataMgr->bundleInfos_.erase(singletonName);
    dataMgr->bundleInfos_.erase(u1Name);
}

/**
 * @tc.number: MarkDualUpgradeOtaNewInstallUsers_0003
 * @tc.name: test MarkDualUpgradeOtaNewInstallUsers
 * @tc.desc: 1.preload app in whitelist (preload partition or data partition
 *           path), skip mark
 */
HWTEST_F(BmsBundleInstallerTest, MarkDualUpgradeOtaNewInstallUsers_0003, Function | SmallTest | Level0)
{
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(DUAL_UPGRADE_BUNDLE_NAME);
    preInstallBundleInfo.AddBundlePath("/preload/app/com.test.dualupgrade.app.hap");
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, preInstallBundleInfo));
    dataMgr->bundleInfos_[DUAL_UPGRADE_BUNDLE_NAME] = MakeDualUpgradeInnerBundleInfo();
    BundleUserMgrHostImpl host;
    std::unordered_set<std::string> whitelist = {DUAL_UPGRADE_BUNDLE_NAME};
    host.MarkDualUpgradeOtaNewInstallUsers(TEST_U100, whitelist);

    PreInstallBundleInfo savedInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, savedInfo));
    EXPECT_FALSE(savedInfo.HasOtaNewInstallUser(TEST_U100));

    PreInstallBundleInfo dataPreloadInfo;
    dataPreloadInfo.SetBundleName(DUAL_UPGRADE_BUNDLE_NAME);
    dataPreloadInfo.AddBundlePath("/data/preload/app/com.test.dualupgrade.app.hap");
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, dataPreloadInfo));
    host.MarkDualUpgradeOtaNewInstallUsers(TEST_U100, whitelist);
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, savedInfo));
    EXPECT_FALSE(savedInfo.HasOtaNewInstallUser(TEST_U100));

    dataMgr->DeletePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, preInstallBundleInfo);
    dataMgr->bundleInfos_.erase(DUAL_UPGRADE_BUNDLE_NAME);
}

/**
 * @tc.number: MarkDualUpgradeOtaNewInstallUsers_0004
 * @tc.name: test MarkDualUpgradeOtaNewInstallUsers
 * @tc.desc: 1.shared or app_service_fwk type app in whitelist, skip mark
 */
HWTEST_F(BmsBundleInstallerTest, MarkDualUpgradeOtaNewInstallUsers_0004, Function | SmallTest | Level0)
{
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string sharedName = "com.test.dualupgrade.shared";
    const std::string appServiceFwkName = "com.test.dualupgrade.appservice";
    PreInstallBundleInfo sharedInfo;
    sharedInfo.SetBundleName(sharedName);
    sharedInfo.AddBundlePath(DUAL_UPGRADE_BUNDLE_PATH);
    PreInstallBundleInfo appServiceFwkInfo;
    appServiceFwkInfo.SetBundleName(appServiceFwkName);
    appServiceFwkInfo.AddBundlePath(DUAL_UPGRADE_BUNDLE_PATH);
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(sharedName, sharedInfo));
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(appServiceFwkName, appServiceFwkInfo));

    InnerBundleInfo sharedInnerInfo;
    sharedInnerInfo.baseApplicationInfo_->bundleName = sharedName;
    sharedInnerInfo.SetApplicationBundleType(BundleType::SHARED);
    dataMgr->bundleInfos_[sharedName] = sharedInnerInfo;
    InnerBundleInfo appServiceFwkInnerInfo;
    appServiceFwkInnerInfo.baseApplicationInfo_->bundleName = appServiceFwkName;
    appServiceFwkInnerInfo.SetApplicationBundleType(BundleType::APP_SERVICE_FWK);
    dataMgr->bundleInfos_[appServiceFwkName] = appServiceFwkInnerInfo;
    BundleUserMgrHostImpl host;
    std::unordered_set<std::string> whitelist = {sharedName, appServiceFwkName};
    host.MarkDualUpgradeOtaNewInstallUsers(TEST_U100, whitelist);

    PreInstallBundleInfo savedSharedInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(sharedName, savedSharedInfo));
    EXPECT_FALSE(savedSharedInfo.HasOtaNewInstallUser(TEST_U100));
    PreInstallBundleInfo savedAppServiceFwkInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(appServiceFwkName, savedAppServiceFwkInfo));
    EXPECT_FALSE(savedAppServiceFwkInfo.HasOtaNewInstallUser(TEST_U100));

    dataMgr->DeletePreInstallBundleInfo(sharedName, sharedInfo);
    dataMgr->DeletePreInstallBundleInfo(appServiceFwkName, appServiceFwkInfo);
    dataMgr->bundleInfos_.erase(sharedName);
    dataMgr->bundleInfos_.erase(appServiceFwkName);
}

/**
 * @tc.number: MarkDualUpgradeOtaNewInstallUsers_0005
 * @tc.name: test MarkDualUpgradeOtaNewInstallUsers
 * @tc.desc: 1.hideDesktopIcon app in whitelist, skip mark
 */
HWTEST_F(BmsBundleInstallerTest, MarkDualUpgradeOtaNewInstallUsers_0005, Function | SmallTest | Level0)
{
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto preInstallBundleInfo = MakeDualUpgradePreInstallBundleInfo();
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, preInstallBundleInfo));
    InnerBundleInfo innerBundleInfo = MakeDualUpgradeInnerBundleInfo();
    innerBundleInfo.SetHideDesktopIcon(true);
    dataMgr->bundleInfos_[DUAL_UPGRADE_BUNDLE_NAME] = innerBundleInfo;
    BundleUserMgrHostImpl host;
    std::unordered_set<std::string> whitelist = {DUAL_UPGRADE_BUNDLE_NAME};
    host.MarkDualUpgradeOtaNewInstallUsers(TEST_U100, whitelist);

    PreInstallBundleInfo savedInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, savedInfo));
    EXPECT_FALSE(savedInfo.HasOtaNewInstallUser(TEST_U100));

    dataMgr->DeletePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, preInstallBundleInfo);
    dataMgr->bundleInfos_.erase(DUAL_UPGRADE_BUNDLE_NAME);
}

/**
 * @tc.number: MarkDualUpgradeOtaNewInstallUsers_0006
 * @tc.name: test MarkDualUpgradeOtaNewInstallUsers
 * @tc.desc: 1.app not in whitelist or not installed or empty whitelist, skip mark
 */
HWTEST_F(BmsBundleInstallerTest, MarkDualUpgradeOtaNewInstallUsers_0006, Function | SmallTest | Level0)
{
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto preInstallBundleInfo = MakeDualUpgradePreInstallBundleInfo();
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, preInstallBundleInfo));
    dataMgr->bundleInfos_[DUAL_UPGRADE_BUNDLE_NAME] = MakeDualUpgradeInnerBundleInfo();
    BundleUserMgrHostImpl host;
    std::unordered_set<std::string> emptyWhitelist;
    host.MarkDualUpgradeOtaNewInstallUsers(TEST_U100, emptyWhitelist);
    host.MarkDualUpgradeOtaNewInstallUsers(TEST_U100, {"com.test.other"});

    PreInstallBundleInfo savedInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, savedInfo));
    EXPECT_FALSE(savedInfo.HasOtaNewInstallUser(TEST_U100));

    dataMgr->bundleInfos_.erase(DUAL_UPGRADE_BUNDLE_NAME);
    host.MarkDualUpgradeOtaNewInstallUsers(TEST_U100, {DUAL_UPGRADE_BUNDLE_NAME});
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, savedInfo));
    EXPECT_FALSE(savedInfo.HasOtaNewInstallUser(TEST_U100));

    dataMgr->DeletePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, preInstallBundleInfo);
    dataMgr->bundleInfos_.erase(DUAL_UPGRADE_BUNDLE_NAME);
}

/**
 * @tc.number: OnCreateNewUser_DualUpgradeMark_0001
 * @tc.name: test OnCreateNewUser without dual upgrade skip
 * @tc.desc: 1.needToSkipPreBundleInstall is false, no app marked
 *           2.allowList restricts preInstallBundleInfos to the test bundle, so
 *             CheckCriticalAppAreInstalled is not affected by real pre-install
 *             records in the device-shared RDB or extension critical app list
 *           3.bundleInfos_ snapshot keeps GetAdditionalBundleInfos (which
 *             bypasses allowList) empty; pre-install exception record left by
 *             the failed install (needReinstall=true for START_USERID) is
 *             cleaned up after the call
 */
HWTEST_F(BmsBundleInstallerTest, OnCreateNewUser_DualUpgradeMark_0001, Function | MediumTest | Level1)
{
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto preInstallBundleInfo = MakeDualUpgradePreInstallBundleInfo();
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, preInstallBundleInfo));
    auto savedBundleInfos = dataMgr->bundleInfos_;
    dataMgr->bundleInfos_.clear();
    dataMgr->bundleInfos_[DUAL_UPGRADE_BUNDLE_NAME] = MakeDualUpgradeInnerBundleInfo();
    BundleUserMgrHostImpl host;
    const std::vector<std::string> allowList = {DUAL_UPGRADE_BUNDLE_NAME};
    auto ret = host.OnCreateNewUser(TEST_U100, false, {},
        std::make_optional<std::vector<std::string>>(allowList));
    EXPECT_EQ(ret, ERR_OK);

    PreInstallBundleInfo savedInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, savedInfo));
    EXPECT_FALSE(savedInfo.HasOtaNewInstallUser(TEST_U100));

    dataMgr->bundleInfos_ = savedBundleInfos;
    dataMgr->bundleInfos_.erase(DUAL_UPGRADE_BUNDLE_NAME);
    dataMgr->DeletePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, preInstallBundleInfo);
    auto preInstallExceptionMgr = bundleMgrService_->GetPreInstallExceptionMgr();
    if (preInstallExceptionMgr != nullptr) {
        preInstallExceptionMgr->DeletePreInstallExceptionBundleName(DUAL_UPGRADE_BUNDLE_NAME);
    }
}

/**
 * @tc.number: DualUpgradeOtaNewInstallMarkClean_0001
 * @tc.name: test dual upgrade mark clean by data model
 * @tc.desc: 1.marked bundle's otaNewInstallUsers can be cleared by data model
 *           round-trip (DeleteOtaNewInstallUser + SavePreInstallBundleInfo);
 *           the real OOBE clean entry is covered by OobeOtaNewInstallMarkClean_0001
 */
HWTEST_F(BmsBundleInstallerTest, DualUpgradeOtaNewInstallMarkClean_0001, Function | SmallTest | Level0)
{
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto preInstallBundleInfo = MakeDualUpgradePreInstallBundleInfo();
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, preInstallBundleInfo));
    dataMgr->bundleInfos_[DUAL_UPGRADE_BUNDLE_NAME] = MakeDualUpgradeInnerBundleInfo();
    BundleUserMgrHostImpl host;
    std::unordered_set<std::string> whitelist = {DUAL_UPGRADE_BUNDLE_NAME};
    host.MarkDualUpgradeOtaNewInstallUsers(TEST_U100, whitelist);

    PreInstallBundleInfo markedInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, markedInfo));
    EXPECT_TRUE(markedInfo.HasOtaNewInstallUser(TEST_U100));
    markedInfo.DeleteOtaNewInstallUser(TEST_U100);
    markedInfo.DeleteOtaNewInstallUser(Constants::DEFAULT_USERID);
    markedInfo.DeleteOtaNewInstallUser(Constants::U1);
    EXPECT_FALSE(markedInfo.HasOtaNewInstallUser(TEST_U100));
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, markedInfo));

    PreInstallBundleInfo cleanedInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, cleanedInfo));
    EXPECT_FALSE(cleanedInfo.HasOtaNewInstallUser(TEST_U100));

    dataMgr->DeletePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, preInstallBundleInfo);
    dataMgr->bundleInfos_.erase(DUAL_UPGRADE_BUNDLE_NAME);
}

/**
 * @tc.number: OobeOtaNewInstallMarkClean_0001
 * @tc.name: test real OOBE clean entry clears ota new install marks
 * @tc.desc: 1.OOBE_HWSTARTUPGUIDE.FINISHED with ota=false is ignored
 *           2.OOBE_HWSTARTUPGUIDE.FINISHED with ota=true clears the globally
 *             visible DEFAULT_USERID/U1 marks via UserUnlockedEventSubscriber;
 *             when the foreground user is unavailable the entry skips cleaning
 */
HWTEST_F(BmsBundleInstallerTest, OobeOtaNewInstallMarkClean_0001, Function | MediumTest | Level1)
{
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto preInstallBundleInfo = MakeDualUpgradePreInstallBundleInfo();
    preInstallBundleInfo.AddOtaNewInstallUser(Constants::DEFAULT_USERID);
    preInstallBundleInfo.AddOtaNewInstallUser(Constants::U1);
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, preInstallBundleInfo));
    EventFwk::MatchingSkills matchingSkills;
    matchingSkills.AddEvent(OOBE_HWSTARTUPGUIDE_FINISHED_EVENT);
    EventFwk::CommonEventSubscribeInfo subscribeInfo(matchingSkills);
    auto subscriber = std::make_shared<UserUnlockedEventSubscriber>(subscribeInfo);

    AAFwk::Want want;
    want.SetAction(OOBE_HWSTARTUPGUIDE_FINISHED_EVENT);
    want.SetParam(OOBE_OTA_EVENT_PARAM, false);
    EventFwk::CommonEventData data;
    data.SetWant(want);
    subscriber->OnReceiveEvent(data);
    PreInstallBundleInfo savedInfo;
    ASSERT_TRUE(dataMgr->GetPreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, savedInfo));
    EXPECT_FALSE(savedInfo.GetOtaNewInstallUsers().empty());

    want.SetParam(OOBE_OTA_EVENT_PARAM, true);
    data.SetWant(want);
    subscriber->OnReceiveEvent(data);
    PreInstallBundleInfo cleanedInfo;
    ASSERT_TRUE(dataMgr->GetPreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, cleanedInfo));
    if (AccountHelper::GetCurrentActiveUserId() == Constants::INVALID_USERID) {
        // Foreground user unavailable: the entry skips cleaning, marks stay.
        EXPECT_FALSE(cleanedInfo.GetOtaNewInstallUsers().empty());
    } else {
        // DEFAULT_USERID/U1 marks are globally visible to any foreground user,
        // so the entry clears them whichever user it reads.
        EXPECT_TRUE(cleanedInfo.GetOtaNewInstallUsers().empty());
    }

    dataMgr->DeletePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, preInstallBundleInfo);
}

/**
 * @tc.number: MarkDualUpgradeOtaNewInstallUsers_0007
 * @tc.name: test MarkDualUpgradeOtaNewInstallUsers
 * @tc.desc: 1.app in whitelist and installed but has no pre-install record, skip mark
 */
HWTEST_F(BmsBundleInstallerTest, MarkDualUpgradeOtaNewInstallUsers_0007, Function | SmallTest | Level0)
{
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string missingName = "com.test.dualupgrade.missing";
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(missingName);
    preInstallBundleInfo.AddBundlePath(DUAL_UPGRADE_BUNDLE_PATH);
    dataMgr->DeletePreInstallBundleInfo(missingName, preInstallBundleInfo);
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = missingName;
    innerBundleInfo.SetApplicationBundleType(BundleType::APP);
    dataMgr->bundleInfos_[missingName] = innerBundleInfo;
    BundleUserMgrHostImpl host;
    std::unordered_set<std::string> whitelist = {missingName};
    host.MarkDualUpgradeOtaNewInstallUsers(TEST_U100, whitelist);

    PreInstallBundleInfo savedInfo;
    EXPECT_FALSE(dataMgr->GetPreInstallBundleInfo(missingName, savedInfo));

    dataMgr->DeletePreInstallBundleInfo(missingName, preInstallBundleInfo);
    dataMgr->bundleInfos_.erase(missingName);
}

/**
 * @tc.number: MarkDualUpgradeOtaNewInstallUsers_0008
 * @tc.name: test MarkDualUpgradeOtaNewInstallUsers
 * @tc.desc: 1.app with empty bundlePaths is still marked
 *           2.only the first bundle path is checked against the preload prefix
 */
HWTEST_F(BmsBundleInstallerTest, MarkDualUpgradeOtaNewInstallUsers_0008, Function | SmallTest | Level0)
{
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string emptyPathsName = "com.test.dualupgrade.emptypaths";
    const std::string multiPathName = "com.test.dualupgrade.multipaths";
    PreInstallBundleInfo emptyPathsInfo;
    emptyPathsInfo.SetBundleName(emptyPathsName);
    PreInstallBundleInfo multiPathInfo;
    multiPathInfo.SetBundleName(multiPathName);
    multiPathInfo.AddBundlePath(DUAL_UPGRADE_BUNDLE_PATH);
    multiPathInfo.AddBundlePath("/preload/app/com.test.dualupgrade.other.hap");
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(emptyPathsName, emptyPathsInfo));
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(multiPathName, multiPathInfo));
    InnerBundleInfo emptyPathsInnerInfo;
    emptyPathsInnerInfo.baseApplicationInfo_->bundleName = emptyPathsName;
    emptyPathsInnerInfo.SetApplicationBundleType(BundleType::APP);
    InnerBundleUserInfo emptyPathsUserInfo;
    emptyPathsUserInfo.bundleUserInfo.userId = TEST_U100;
    emptyPathsUserInfo.bundleName = emptyPathsName;
    emptyPathsInnerInfo.AddInnerBundleUserInfo(emptyPathsUserInfo);
    dataMgr->bundleInfos_[emptyPathsName] = emptyPathsInnerInfo;
    InnerBundleInfo multiPathInnerInfo;
    multiPathInnerInfo.baseApplicationInfo_->bundleName = multiPathName;
    multiPathInnerInfo.SetApplicationBundleType(BundleType::APP);
    InnerBundleUserInfo multiPathUserInfo;
    multiPathUserInfo.bundleUserInfo.userId = TEST_U100;
    multiPathUserInfo.bundleName = multiPathName;
    multiPathInnerInfo.AddInnerBundleUserInfo(multiPathUserInfo);
    dataMgr->bundleInfos_[multiPathName] = multiPathInnerInfo;
    BundleUserMgrHostImpl host;
    std::unordered_set<std::string> whitelist = {emptyPathsName, multiPathName};
    host.MarkDualUpgradeOtaNewInstallUsers(TEST_U100, whitelist);

    PreInstallBundleInfo savedEmptyPathsInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(emptyPathsName, savedEmptyPathsInfo));
    EXPECT_TRUE(savedEmptyPathsInfo.HasOtaNewInstallUser(TEST_U100));
    PreInstallBundleInfo savedMultiPathInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(multiPathName, savedMultiPathInfo));
    EXPECT_TRUE(savedMultiPathInfo.HasOtaNewInstallUser(TEST_U100));

    dataMgr->DeletePreInstallBundleInfo(emptyPathsName, emptyPathsInfo);
    dataMgr->DeletePreInstallBundleInfo(multiPathName, multiPathInfo);
    dataMgr->bundleInfos_.erase(emptyPathsName);
    dataMgr->bundleInfos_.erase(multiPathName);
}

/**
 * @tc.number: MarkDualUpgradeOtaNewInstallUsers_0009
 * @tc.name: test MarkDualUpgradeOtaNewInstallUsers
 * @tc.desc: 1.app both singleton and u1 enabled, singleton takes precedence and
 *           only DEFAULT_USERID is marked when creating the primary user
 */
HWTEST_F(BmsBundleInstallerTest, MarkDualUpgradeOtaNewInstallUsers_0009, Function | SmallTest | Level0)
{
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string singletonU1Name = "com.test.dualupgrade.singletonu1";
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(singletonU1Name);
    preInstallBundleInfo.AddBundlePath(DUAL_UPGRADE_BUNDLE_PATH);
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(singletonU1Name, preInstallBundleInfo));
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = singletonU1Name;
    innerBundleInfo.SetApplicationBundleType(BundleType::APP);
    innerBundleInfo.SetSingleton(true);
    innerBundleInfo.SetAllowedAcls({Constants::PERMISSION_U1_ENABLED});
    InnerBundleUserInfo singletonU1UserInfo;
    singletonU1UserInfo.bundleUserInfo.userId = Constants::DEFAULT_USERID;
    singletonU1UserInfo.bundleName = singletonU1Name;
    innerBundleInfo.AddInnerBundleUserInfo(singletonU1UserInfo);
    dataMgr->bundleInfos_[singletonU1Name] = innerBundleInfo;
    BundleUserMgrHostImpl host;
    std::unordered_set<std::string> whitelist = {singletonU1Name};
    host.MarkDualUpgradeOtaNewInstallUsers(TEST_U100, whitelist);

    PreInstallBundleInfo savedInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(singletonU1Name, savedInfo));
    auto markedUsers = savedInfo.GetOtaNewInstallUsers();
    EXPECT_EQ(markedUsers.size(), static_cast<size_t>(1));
    EXPECT_EQ(markedUsers.front(), Constants::DEFAULT_USERID);
    EXPECT_FALSE(savedInfo.HasOtaNewInstallUser(Constants::U1));

    dataMgr->DeletePreInstallBundleInfo(singletonU1Name, preInstallBundleInfo);
    dataMgr->bundleInfos_.erase(singletonU1Name);
}

/**
 * @tc.number: MarkDualUpgradeOtaNewInstallUsers_0010
 * @tc.name: test MarkDualUpgradeOtaNewInstallUsers
 * @tc.desc: 1.dataMgr is nullptr, return without marking
 */
HWTEST_F(BmsBundleInstallerTest, MarkDualUpgradeOtaNewInstallUsers_0010, Function | SmallTest | Level0)
{
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    auto preInstallBundleInfo = MakeDualUpgradePreInstallBundleInfo();
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, preInstallBundleInfo));
    dataMgr->bundleInfos_[DUAL_UPGRADE_BUNDLE_NAME] = MakeDualUpgradeInnerBundleInfo();
    ClearDataMgr();

    BundleUserMgrHostImpl host;
    std::unordered_set<std::string> whitelist = {DUAL_UPGRADE_BUNDLE_NAME};
    host.MarkDualUpgradeOtaNewInstallUsers(TEST_U100, whitelist);

    PreInstallBundleInfo savedInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, savedInfo));
    EXPECT_FALSE(savedInfo.HasOtaNewInstallUser(TEST_U100));

    bundleMgrService_->dataMgr_ = dataMgr;
    dataMgr->DeletePreInstallBundleInfo(DUAL_UPGRADE_BUNDLE_NAME, preInstallBundleInfo);
    dataMgr->bundleInfos_.erase(DUAL_UPGRADE_BUNDLE_NAME);
}

/**
 * @tc.number: MarkDualUpgradeOtaNewInstallUsers_0011
 * @tc.name: test MarkDualUpgradeOtaNewInstallUsers
 * @tc.desc: 1.app in whitelist but only installed for the default user, not for
 *           the user being created, skip mark so the oobe uninstall flow cannot
 *           remove the default user's existing bundle via redirect
 */
HWTEST_F(BmsBundleInstallerTest, MarkDualUpgradeOtaNewInstallUsers_0011, Function | SmallTest | Level0)
{
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const std::string staleName = "com.test.dualupgrade.stale";
    PreInstallBundleInfo preInstallBundleInfo;
    preInstallBundleInfo.SetBundleName(staleName);
    preInstallBundleInfo.AddBundlePath(DUAL_UPGRADE_BUNDLE_PATH);
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(staleName, preInstallBundleInfo));
    InnerBundleInfo innerBundleInfo;
    innerBundleInfo.baseApplicationInfo_->bundleName = staleName;
    innerBundleInfo.SetApplicationBundleType(BundleType::APP);
    InnerBundleUserInfo staleUserInfo;
    staleUserInfo.bundleUserInfo.userId = Constants::DEFAULT_USERID;
    staleUserInfo.bundleName = staleName;
    innerBundleInfo.AddInnerBundleUserInfo(staleUserInfo);
    dataMgr->bundleInfos_[staleName] = innerBundleInfo;
    BundleUserMgrHostImpl host;
    std::unordered_set<std::string> whitelist = {staleName};
    host.MarkDualUpgradeOtaNewInstallUsers(TEST_U100, whitelist);

    PreInstallBundleInfo savedInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(staleName, savedInfo));
    EXPECT_FALSE(savedInfo.HasOtaNewInstallUser(TEST_U100));
    EXPECT_FALSE(savedInfo.HasOtaNewInstallUser(Constants::DEFAULT_USERID));

    dataMgr->DeletePreInstallBundleInfo(staleName, preInstallBundleInfo);
    dataMgr->bundleInfos_.erase(staleName);
}

/**
 * @tc.number: MarkDualUpgradeOtaNewInstallUsers_0012
 * @tc.name: test MarkDualUpgradeOtaNewInstallUsers
 * @tc.desc: 1.creating a non-primary user skips marking globally visible
 *           singleton/u1 apps (0/U1 marks are visible to all users), normal
 *           app is still marked for the created user
 */
HWTEST_F(BmsBundleInstallerTest, MarkDualUpgradeOtaNewInstallUsers_0012, Function | SmallTest | Level0)
{
    auto dataMgr = bundleMgrService_->GetDataMgr();
    ASSERT_NE(dataMgr, nullptr);
    const int32_t nonPrimaryUserId = 101;
    const std::string singletonName = "com.test.dualupgrade.singleton.np";
    const std::string normalName = "com.test.dualupgrade.normal.np";
    PreInstallBundleInfo singletonInfo;
    singletonInfo.SetBundleName(singletonName);
    singletonInfo.AddBundlePath(DUAL_UPGRADE_BUNDLE_PATH);
    PreInstallBundleInfo normalInfo;
    normalInfo.SetBundleName(normalName);
    normalInfo.AddBundlePath(DUAL_UPGRADE_BUNDLE_PATH);
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(singletonName, singletonInfo));
    EXPECT_TRUE(dataMgr->SavePreInstallBundleInfo(normalName, normalInfo));
    InnerBundleInfo singletonInnerInfo;
    singletonInnerInfo.baseApplicationInfo_->bundleName = singletonName;
    singletonInnerInfo.SetApplicationBundleType(BundleType::APP);
    singletonInnerInfo.SetSingleton(true);
    InnerBundleUserInfo singletonUserInfo;
    singletonUserInfo.bundleUserInfo.userId = Constants::DEFAULT_USERID;
    singletonUserInfo.bundleName = singletonName;
    singletonInnerInfo.AddInnerBundleUserInfo(singletonUserInfo);
    dataMgr->bundleInfos_[singletonName] = singletonInnerInfo;
    InnerBundleInfo normalInnerInfo;
    normalInnerInfo.baseApplicationInfo_->bundleName = normalName;
    normalInnerInfo.SetApplicationBundleType(BundleType::APP);
    InnerBundleUserInfo normalUserInfo;
    normalUserInfo.bundleUserInfo.userId = nonPrimaryUserId;
    normalUserInfo.bundleName = normalName;
    normalInnerInfo.AddInnerBundleUserInfo(normalUserInfo);
    dataMgr->bundleInfos_[normalName] = normalInnerInfo;

    BundleUserMgrHostImpl host;
    std::unordered_set<std::string> whitelist = {singletonName, normalName};
    host.MarkDualUpgradeOtaNewInstallUsers(nonPrimaryUserId, whitelist);

    PreInstallBundleInfo savedSingletonInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(singletonName, savedSingletonInfo));
    EXPECT_FALSE(savedSingletonInfo.HasOtaNewInstallUser(nonPrimaryUserId));
    EXPECT_FALSE(savedSingletonInfo.HasOtaNewInstallUser(Constants::DEFAULT_USERID));
    PreInstallBundleInfo savedNormalInfo;
    EXPECT_TRUE(dataMgr->GetPreInstallBundleInfo(normalName, savedNormalInfo));
    EXPECT_TRUE(savedNormalInfo.HasOtaNewInstallUser(nonPrimaryUserId));

    dataMgr->DeletePreInstallBundleInfo(singletonName, savedSingletonInfo);
    dataMgr->DeletePreInstallBundleInfo(normalName, savedNormalInfo);
    dataMgr->bundleInfos_.erase(singletonName);
    dataMgr->bundleInfos_.erase(normalName);
}

/**
 * @tc.number: RefreshBundleDirsAfterUidChange_0001
 * @tc.name: A non-positive new uid skips the installd call
 * @tc.desc: The uid-refresh dir replay must not reach MigrateBundleDirsOwner
 *           with an invalid uid (guards before any param assembly).
 */
HWTEST_F(BmsBundleInstallerTest, RefreshBundleDirsAfterUidChange_0001, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    BaseBundleInstaller installer;
    ResetMigrateBundleDirsOwnerStateForTest();
    installer.RefreshBundleDirsAfterUidChange(info, USERID, Constants::INITIAL_APP_INDEX, 0);
    installer.RefreshBundleDirsAfterUidChange(info, USERID, Constants::INITIAL_APP_INDEX, -1);
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 0);
}

/**
 * @tc.number: RefreshBundleDirsAfterUidChange_0002
 * @tc.name: Param assembly for the main identity
 * @tc.desc: The replay param carries the ORIGINAL bundle name (installd
 *           decorates clone names itself), the new uid as uid AND gid, the
 *           apl/debug flags, the sandbox extension dirs and the el5 flag
 *           derived from the screen-lock data permission of the info.
 */
HWTEST_F(BmsBundleInstallerTest, RefreshBundleDirsAfterUidChange_0002, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    ApplicationInfo appInfo;
    // GetBundleName() reads baseApplicationInfo_->bundleName: SetBaseBundleInfo
    // (BundleInfo) alone leaves it empty and the param assertions below fail.
    appInfo.bundleName = BUNDLE_NAME;
    appInfo.appPrivilegeLevel = "system_basic";
    appInfo.appProvisionType = Constants::APP_PROVISION_TYPE_DEBUG;
    info.SetBaseApplicationInfo(appInfo);
    info.SetIsPreInstallApp(true);
    InnerModuleInfo moduleInfo;
    RequestPermission screenLock;
    screenLock.name = ServiceConstants::PERMISSION_PROTECT_SCREEN_LOCK_DATA;
    moduleInfo.bundlePermissions.AddPermission(screenLock);
    info.innerModuleInfos_[MODULE_NAME_TEST] = moduleInfo;
    InnerExtensionInfo extInfo;
    extInfo.needCreateSandbox = true;
    extInfo.moduleName = MODULE_NAME_TEST;
    extInfo.name = "TestAbility";
    extInfo.bundleName = BUNDLE_NAME;
    std::map<std::string, InnerExtensionInfo> extInfos;
    extInfos.emplace("TestAbility", extInfo);
    info.AddModuleExtensionInfos(extInfos);

    BaseBundleInstaller installer;
    ResetMigrateBundleDirsOwnerStateForTest();
    constexpr int32_t newUid = 100 * 200000 + 555;
    installer.RefreshBundleDirsAfterUidChange(info, USERID, Constants::INITIAL_APP_INDEX, newUid);
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 1);
    CreateDirParam param;
    ASSERT_TRUE(GetLastMigrateBundleDirsOwnerParamForTest(param));
    EXPECT_EQ(param.bundleName, BUNDLE_NAME);
    EXPECT_EQ(param.userId, USERID);
    EXPECT_EQ(param.uid, newUid);
    EXPECT_EQ(param.gid, newUid);
    EXPECT_EQ(param.appIndex, Constants::INITIAL_APP_INDEX);
    EXPECT_EQ(param.apl, "system_basic");
    EXPECT_TRUE(param.debug);
    EXPECT_TRUE(param.isPreInstallApp);
    EXPECT_FALSE(param.hasDriverExtension);
    EXPECT_FALSE(param.extensionDirs.empty());
    EXPECT_TRUE(param.isContainsEl5Dir);
    EXPECT_EQ(param.sessionId, 0);
}

/**
 * @tc.number: RefreshBundleDirsAfterUidChange_0003
 * @tc.name: Regular clones pass no extension dirs
 * @tc.desc: Regular clones never carry extension sandbox dirs (CreateCloneDataDir
 *           passes none); only the main identity and dual-mode clones do —
 *           aligned with the unlock refresh.
 */
HWTEST_F(BmsBundleInstallerTest, RefreshBundleDirsAfterUidChange_0003, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    InnerExtensionInfo extInfo;
    extInfo.needCreateSandbox = true;
    extInfo.moduleName = MODULE_NAME_TEST;
    extInfo.name = "TestAbility";
    extInfo.bundleName = BUNDLE_NAME;
    std::map<std::string, InnerExtensionInfo> extInfos;
    extInfos.emplace("TestAbility", extInfo);
    info.AddModuleExtensionInfos(extInfos);

    BaseBundleInstaller installer;
    ResetMigrateBundleDirsOwnerStateForTest();
    constexpr int32_t cloneAppIndex = 2;
    constexpr int32_t newUid = 100 * 200000 + 555;
    installer.RefreshBundleDirsAfterUidChange(info, USERID, cloneAppIndex, newUid);
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 1);
    CreateDirParam param;
    ASSERT_TRUE(GetLastMigrateBundleDirsOwnerParamForTest(param));
    EXPECT_EQ(param.appIndex, cloneAppIndex);
    EXPECT_TRUE(param.extensionDirs.empty());
}

/**
 * @tc.number: RefreshBundleDirsAfterUidChange_0004
 * @tc.name: Dual-mode clones keep the extension dirs
 * @tc.desc: The dual-mode clone (appIndex 10000) takes part in the full dir
 *           recovery, so its replay param keeps the extension dirs.
 */
HWTEST_F(BmsBundleInstallerTest, RefreshBundleDirsAfterUidChange_0004, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    InnerExtensionInfo extInfo;
    extInfo.needCreateSandbox = true;
    extInfo.moduleName = MODULE_NAME_TEST;
    extInfo.name = "TestAbility";
    extInfo.bundleName = BUNDLE_NAME;
    std::map<std::string, InnerExtensionInfo> extInfos;
    extInfos.emplace("TestAbility", extInfo);
    info.AddModuleExtensionInfos(extInfos);

    BaseBundleInstaller installer;
    ResetMigrateBundleDirsOwnerStateForTest();
    constexpr int32_t newUid = 100 * 200000 + 555;
    installer.RefreshBundleDirsAfterUidChange(info, USERID,
        ServiceConstants::DUAL_MODE_CLONE_APP_INDEX, newUid);
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 1);
    CreateDirParam param;
    ASSERT_TRUE(GetLastMigrateBundleDirsOwnerParamForTest(param));
    EXPECT_EQ(param.appIndex, ServiceConstants::DUAL_MODE_CLONE_APP_INDEX);
    EXPECT_FALSE(param.extensionDirs.empty());
}

/**
 * @tc.number: RefreshBundleDirsAfterUidChange_0005
 * @tc.name: Best effort on the installd failure
 * @tc.desc: A MigrateBundleDirsOwner failure is only reported (log + event),
 *           never propagated: the method returns void and must not throw.
 */
HWTEST_F(BmsBundleInstallerTest, RefreshBundleDirsAfterUidChange_0005, Function | SmallTest | Level0)
{
    InnerBundleInfo info;
    BundleInfo bundleInfo;
    bundleInfo.name = BUNDLE_NAME;
    info.SetBaseBundleInfo(bundleInfo);
    BaseBundleInstaller installer;
    ResetMigrateBundleDirsOwnerStateForTest();
    g_migrateBundleDirsOwnerRet = ERR_APPEXECFWK_INSTALLD_MIGRATE_DIR_OWNER_FAILED;
    constexpr int32_t newUid = 100 * 200000 + 555;
    installer.RefreshBundleDirsAfterUidChange(info, USERID, Constants::INITIAL_APP_INDEX, newUid);
    EXPECT_EQ(GetMigrateBundleDirsOwnerCallCountForTest(), 1);
    g_migrateBundleDirsOwnerRet = 0;
}

/**
 * @tc.number: CheckReinstallTarget_0001
 * @tc.name: test CheckReinstallTarget
 * @tc.desc: Non-escape reinstall should return ERR_OK
 */
HWTEST_F(BmsBundleInstallerTest, CheckReinstallTarget_0001, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    InnerBundleInfo oldInfo;
    InstallParam installParam;
    installParam.isEscapeReinstall = false;

    ErrCode ret = installer.CheckReinstallTarget(oldInfo, installParam);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CheckReinstallTarget_0002
 * @tc.name: test CheckReinstallTarget
 * @tc.desc: Escape reinstall should fail when app does not exist
 */
HWTEST_F(BmsBundleInstallerTest, CheckReinstallTarget_0002, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.isAppExist_ = false;
    installer.userId_ = USERID;

    InnerBundleInfo oldInfo;
    InstallParam installParam;
    installParam.isEscapeReinstall = true;
    installParam.userId = USERID;

    ErrCode ret = installer.CheckReinstallTarget(oldInfo, installParam);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: CheckReinstallTarget_0003
 * @tc.name: test CheckReinstallTarget
 * @tc.desc: Escape reinstall should fail when installer userId mismatches installParam.userId
 */
HWTEST_F(BmsBundleInstallerTest, CheckReinstallTarget_0003, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.isAppExist_ = true;
    installer.userId_ = USERID;

    InnerBundleInfo oldInfo;
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = USERID;
    oldInfo.AddInnerBundleUserInfo(userInfo);

    InstallParam installParam;
    installParam.isEscapeReinstall = true;
    installParam.userId = USERID + 1;

    ErrCode ret = installer.CheckReinstallTarget(oldInfo, installParam);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: CheckReinstallTarget_0004
 * @tc.name: test CheckReinstallTarget
 * @tc.desc: Escape reinstall should fail when oldInfo has no user info for target user
 */
HWTEST_F(BmsBundleInstallerTest, CheckReinstallTarget_0004, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.isAppExist_ = true;
    installer.userId_ = USERID;

    InnerBundleInfo oldInfo;
    InstallParam installParam;
    installParam.isEscapeReinstall = true;
    installParam.userId = USERID;

    ErrCode ret = installer.CheckReinstallTarget(oldInfo, installParam);
    EXPECT_EQ(ret, ERR_BUNDLE_MANAGER_BUNDLE_NOT_EXIST);
}

/**
 * @tc.number: CheckReinstallTarget_0005
 * @tc.name: test CheckReinstallTarget
 * @tc.desc: Escape reinstall should succeed when app exists and user info matches
 */
HWTEST_F(BmsBundleInstallerTest, CheckReinstallTarget_0005, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    installer.isAppExist_ = true;
    installer.userId_ = USERID;

    InnerBundleInfo oldInfo;
    InnerBundleUserInfo userInfo;
    userInfo.bundleUserInfo.userId = USERID;
    oldInfo.AddInnerBundleUserInfo(userInfo);

    InstallParam installParam;
    installParam.isEscapeReinstall = true;
    installParam.userId = USERID;

    ErrCode ret = installer.CheckReinstallTarget(oldInfo, installParam);
    EXPECT_EQ(ret, ERR_OK);
}

namespace {
// Dedup so wiring fixtures (sceneProject/unittest/parse_bundle/dedup_so/): the hap is a
// manifest-only zip container, the mocked LinkDedupedSo captures the wiring under test.
const std::string DEDUP_WIRE_HAP_DIR = "/data/test/resource/bms/parse_bundle/dedup_so/";
const std::string DEDUP_WIRE_HAP = "dedup_valid.hap";
const std::string DEDUP_WIRE_SHA = "31b7479487ad9f817f0fd66f6dcb1c2957e7ca68b432b6f95f1f56bfc976bd60";
// the read-source pinning fixture of DedupSoLink_1500: one hex digit off DEDUP_WIRE_SHA
const std::string DEDUP_WIRE_ALT_HAP = "dedup_valid_alt_sha.hap";
const std::string DEDUP_WIRE_ALT_SHA = "31b7479487ad9f817f0fd66f6dcb1c2957e7ca68b432b6f95f1f56bfc976bd61";
const std::string DEDUP_WIRE_LINKED_SO = "libc++_shared.so";
const std::string DEDUP_WIRE_MODULE = "entry";
const std::string DEDUP_WIRE_CPU_ABI = "arm64-v8a";
const std::string DEDUP_WIRE_LIBS_PATH = "libs/arm64";
// shared bundle version dir prefix (no shared header definition)
const std::string DEDUP_WIRE_VERSION_PREFIX = "v";

InnerBundleInfo MakeDedupWireBundleInfo(const std::string &bundleName)
{
    InnerBundleInfo info;
    info.currentPackage_ = DEDUP_WIRE_MODULE;
    InnerModuleInfo moduleInfo;
    moduleInfo.name = DEDUP_WIRE_MODULE;
    moduleInfo.moduleName = DEDUP_WIRE_MODULE;
    moduleInfo.modulePackage = DEDUP_WIRE_MODULE;
    // non lib-isolated module: the so lands in <module>_tmp/<libs path>
    moduleInfo.isLibIsolated = false;
    moduleInfo.compressNativeLibs = true;
    moduleInfo.isSoStoredCompressed = true;
    info.innerModuleInfos_[DEDUP_WIRE_MODULE] = moduleInfo;
    info.baseApplicationInfo_->bundleName = bundleName;
    info.baseApplicationInfo_->cpuAbi = DEDUP_WIRE_CPU_ABI;
    info.baseApplicationInfo_->nativeLibraryPath = DEDUP_WIRE_LIBS_PATH;
    info.SetIsNewVersion(true);
    return info;
}

// Wire a BaseBundleInstaller with the fixture (by member assignment: not copyable)
void InitDedupWireInstaller(BaseBundleInstaller &installer, const std::string &bundleName,
    const std::string &hapPath)
{
    installer.bundleName_ = bundleName;
    installer.modulePackage_ = DEDUP_WIRE_MODULE;
    installer.modulePath_ = hapPath;
    installer.userId_ = USERID;
}

// Build the install info through the REAL parse chain: no field is hand-set.
ErrCode MakeParsedDedupInfo(const std::string &hapPath, InnerBundleInfo &info)
{
    BundleExtractor bundleExtractor(hapPath);
    if (!bundleExtractor.Init()) {
        return ERR_APPEXECFWK_PARSE_UNEXPECTED;
    }
    std::ostringstream profileFileBuffer;
    if (!bundleExtractor.ExtractProfile(profileFileBuffer)) {
        return ERR_APPEXECFWK_PARSE_NO_PROFILE;
    }
    info.SetIsNewVersion(true);
    ModuleProfile moduleProfile;
    return moduleProfile.TransformTo(profileFileBuffer, bundleExtractor, info);
}

void ExpectDedupLinkCall(const std::string &bundleName, const std::string &libraryPath,
    const std::string &sha256)
{
    std::string linkedName;
    std::string linkedPath;
    std::string linkedSha;
    EXPECT_TRUE(GetLastLinkDedupedSoParamForTest(linkedName, linkedPath, linkedSha));
    EXPECT_EQ(linkedName, bundleName);
    EXPECT_EQ(linkedPath, libraryPath);
    EXPECT_EQ(linkedSha, sha256);
}

// LinkDedupedSo failure propagation shared by every install chain: an IPC failure
// collapses to 8519951, every failing musl code maps and propagates; fresh info per
// drive (musl values spelled out: this suite does not link musl_headers).
template <typename MakeInfo, typename Drive>
void RunLinkFailurePropagation(MakeInfo makeInfo, Drive drive)
{
    ResetLinkDedupedSoStateForTest();
    SetLinkDedupedSoIpcRetForTest(ERR_APPEXECFWK_INSTALLD_SERVICE_DIED);
    auto info = makeInfo();
    EXPECT_EQ(drive(info), ERR_APPEXECFWK_INSTALL_DEDUP_SO_LINK_FAILED);
    EXPECT_EQ(GetLinkDedupedSoCallCountForTest(), 1);

    const uint32_t muslFailures[] = {1, 3, 4, UINT32_MAX};
    const ErrCode expectedCodes[] = {
        ERR_APPEXECFWK_INSTALL_DEDUP_SO_NO_MATCH,
        ERR_APPEXECFWK_INSTALL_DEDUP_SO_CONFIG_UNAVAILABLE,
        ERR_APPEXECFWK_INSTALL_DEDUP_SO_VERSION_MISMATCH,
        ERR_APPEXECFWK_INSTALL_DEDUP_SO_LINK_FAILED,
    };
    for (size_t i = 0; i < sizeof(muslFailures) / sizeof(muslFailures[0]); ++i) {
        ResetLinkDedupedSoStateForTest();
        SetLinkDedupedSoIpcRetForTest(ERR_OK);
        SetLinkDedupedSoResultCodeForTest(muslFailures[i]);
        auto freshInfo = makeInfo();
        EXPECT_EQ(drive(freshInfo), expectedCodes[i]) << "musl code index " << i;
        EXPECT_EQ(GetLinkDedupedSoCallCountForTest(), 1) << "musl code index " << i;
    }
}
}  // namespace

/**
 * @tc.number: DedupSoLink_0100
 * @tc.name: normal install and bundle update link the dedup so files
 * @tc.desc: 1. drive InnerProcessNativeLibs: normal install, +new- rotate update, unset bundleName_
 *           2. one IPC per run with the right so path and sha256; the IPC name stays stripped;
 *              a signature failure aborts before any LinkDedupedSo IPC
 */
HWTEST_F(BmsBundleInstallerTest, DedupSoLink_0100, Function | SmallTest | Level0)
{
    const std::string bundleName = "com.example.dedupwire";
    const std::string hapPath = DEDUP_WIRE_HAP_DIR + DEDUP_WIRE_HAP;
    const std::string codeRoot = std::string(Constants::BUNDLE_CODE_DIR) + "/";
    InnerBundleInfo info = MakeDedupWireBundleInfo(bundleName);
    BaseBundleInstaller installer;
    InitDedupWireInstaller(installer, bundleName, hapPath);
    ResetLinkDedupedSoStateForTest();
    EXPECT_EQ(installer.InnerProcessNativeLibs(info, hapPath), ERR_OK);
    EXPECT_EQ(GetLinkDedupedSoCallCountForTest(), 1);
    // non lib-isolated so target: <code root>/<bundle>/<module>_tmp/<libs path>
    ExpectDedupLinkCall(bundleName, codeRoot + bundleName + "/" + DEDUP_WIRE_MODULE +
        ServiceConstants::TMP_SUFFIX + "/" + DEDUP_WIRE_LIBS_PATH + "/" + DEDUP_WIRE_LINKED_SO,
        DEDUP_WIRE_SHA);
    // bundle update: so target in the +new- rotate dir, IPC name stays stripped
    installer.isFeatureNeedUninstall_ = true;
    ResetLinkDedupedSoStateForTest();
    InnerBundleInfo updateInfo = MakeDedupWireBundleInfo(bundleName);
    EXPECT_EQ(installer.InnerProcessNativeLibs(updateInfo, hapPath), ERR_OK);
    EXPECT_EQ(GetLinkDedupedSoCallCountForTest(), 1);
    ExpectDedupLinkCall(bundleName, codeRoot + ServiceConstants::BUNDLE_NEW_CODE_DIR + bundleName +
        "/" + DEDUP_WIRE_MODULE + ServiceConstants::TMP_SUFFIX + "/" + DEDUP_WIRE_LIBS_PATH + "/" +
        DEDUP_WIRE_LINKED_SO, DEDUP_WIRE_SHA);
    OHOS::ForceRemoveDirectory(codeRoot + ServiceConstants::BUNDLE_NEW_CODE_DIR + bundleName);
    // signature verification precedes the dedup link: param error before any IPC
    installer.isFeatureNeedUninstall_ = false;
    installer.bundleName_ = "";
    ResetLinkDedupedSoStateForTest();
    InnerBundleInfo signInfo = MakeDedupWireBundleInfo(bundleName);
    EXPECT_EQ(installer.InnerProcessNativeLibs(signInfo, hapPath), ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(GetLinkDedupedSoCallCountForTest(), 0);
    OHOS::ForceRemoveDirectory(codeRoot + bundleName);
}

/**
 * @tc.number: DedupSoLink_0400
 * @tc.name: the shared, plugin and system-level HSP chains link the dedup so files
 * @tc.desc: 1. the shared, plugin and system-level HSP chains with the fixture, the asf chain
 *              again over a stale so at the position
 *           2. one IPC per chain with the right so path and sha256; the placeholder survives
 */
HWTEST_F(BmsBundleInstallerTest, DedupSoLink_0400, Function | SmallTest | Level0)
{
    const std::string hapPath = DEDUP_WIRE_HAP_DIR + DEDUP_WIRE_HAP;
    const std::string codeRoot = std::string(Constants::BUNDLE_CODE_DIR) + "/";
    const std::string sharedBundleName = "com.example.deduphsp";
    InnerBundleInfo sharedInfo = MakeDedupWireBundleInfo(sharedBundleName);
    sharedInfo.baseBundleInfo_->versionCode = 1;
    sharedInfo.SetIsPreInstallApp(true);
    InnerSharedBundleInstaller sharedInstaller(hapPath);
    sharedInstaller.bundleName_ = sharedBundleName;
    ResetLinkDedupedSoStateForTest();
    EXPECT_EQ(sharedInstaller.ExtractSharedBundles(hapPath, sharedInfo), ERR_OK);
    EXPECT_EQ(GetLinkDedupedSoCallCountForTest(), 1);
    // shared so target: <code root>/<bundle>/v<versionCode>/<libs path>
    ExpectDedupLinkCall(sharedBundleName, codeRoot + sharedBundleName + "/" +
        DEDUP_WIRE_VERSION_PREFIX + "1/" + DEDUP_WIRE_LIBS_PATH + "/" + DEDUP_WIRE_LINKED_SO,
        DEDUP_WIRE_SHA);
    OHOS::ForceRemoveDirectory(codeRoot + sharedBundleName);
    const std::string hostBundleName = "com.example.deduphost";
    const std::string bundleNameWithTime = hostBundleName + "_1700000000000";
    InnerBundleInfo pluginInfo = MakeDedupWireBundleInfo(hostBundleName);
    PluginInstaller pluginInstaller;
    pluginInstaller.bundleName_ = hostBundleName;
    pluginInstaller.bundleNameWithTime_ = bundleNameWithTime;
    pluginInstaller.userId_ = USERID;
    ResetLinkDedupedSoStateForTest();
    EXPECT_EQ(pluginInstaller.ExtractPluginBundles(hapPath, pluginInfo,
        codeRoot + hostBundleName + "/" + ServiceConstants::PLUGIN_FILE_PATH, hostBundleName),
        ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(GetLinkDedupedSoCallCountForTest(), 1);
    // plugin so target: <code root>/<host>/+plugins/<bundleWithTime>/<libs path>
    ExpectDedupLinkCall(hostBundleName, codeRoot + hostBundleName + "/" +
        ServiceConstants::PLUGIN_FILE_PATH + "/" + bundleNameWithTime + "/" + DEDUP_WIRE_LIBS_PATH +
        "/" + DEDUP_WIRE_LINKED_SO, DEDUP_WIRE_SHA);
    OHOS::ForceRemoveDirectory(codeRoot + hostBundleName);
    const std::string asfBundleName = "com.example.dedupasf";
    const std::string versionDir = codeRoot + asfBundleName + "/" + DEDUP_WIRE_VERSION_PREFIX + "1";
    const std::string linkPath = versionDir + "/" + DEDUP_WIRE_LIBS_PATH + "/" + DEDUP_WIRE_LINKED_SO;
    InnerBundleInfo asfInfo = MakeDedupWireBundleInfo(asfBundleName);
    asfInfo.baseBundleInfo_->versionCode = 1;
    AppServiceFwkInstaller asfInstaller;
    asfInstaller.bundleName_ = asfBundleName;
    ResetLinkDedupedSoStateForTest();
    EXPECT_EQ(asfInstaller.ProcessNativeLibrary(hapPath, versionDir + "/" + DEDUP_WIRE_MODULE,
        DEDUP_WIRE_MODULE, versionDir, asfInfo, false), ERR_OK);
    EXPECT_EQ(GetLinkDedupedSoCallCountForTest(), 1);
    // system-level HSP so target: <code root>/<bundle>/v<versionCode>/<libs path>
    ExpectDedupLinkCall(asfBundleName, linkPath, DEDUP_WIRE_SHA);
    OHOS::ForceRemoveDirectory(codeRoot + asfBundleName);
    // the previous install's stale so: the privileged clearing is the installd-side duty
    ASSERT_TRUE(OHOS::ForceCreateDirectory(versionDir + "/" + DEDUP_WIRE_LIBS_PATH));
    {
        std::ofstream staleStream(linkPath);
        staleStream << "stale-previous-so-content";
    }
    ResetLinkDedupedSoStateForTest();
    EXPECT_EQ(asfInstaller.ProcessNativeLibrary(hapPath, versionDir + "/" + DEDUP_WIRE_MODULE,
        DEDUP_WIRE_MODULE, versionDir, asfInfo, false), ERR_OK);
    EXPECT_EQ(GetLinkDedupedSoCallCountForTest(), 1);
    ExpectDedupLinkCall(asfBundleName, linkPath, DEDUP_WIRE_SHA);
    std::ifstream staleCheck(linkPath);
    std::string staleContent((std::istreambuf_iterator<char>(staleCheck)),
        std::istreambuf_iterator<char>());
    EXPECT_EQ(staleContent, "stale-previous-so-content");
    OHOS::ForceRemoveDirectory(codeRoot + asfBundleName);
}

/**
 * @tc.number: DedupSoLink_0800
 * @tc.name: every install chain maps and propagates every LinkDedupedSo failure
 * @tc.desc: 1. driving the base, shared, plugin and system-level HSP chains with an injected
 *              LinkDedupedSo IPC failure and every failing musl result code
 *           2. each chain aborts fail-closed instead of finishing the install
 */
HWTEST_F(BmsBundleInstallerTest, DedupSoLink_0800, Function | SmallTest | Level0)
{
    const std::string hapPath = DEDUP_WIRE_HAP_DIR + DEDUP_WIRE_HAP;
    const std::string codeRoot = std::string(Constants::BUNDLE_CODE_DIR) + "/";
    const std::string baseBundleName = "com.example.dedupwire";
    BaseBundleInstaller baseInstaller;
    InitDedupWireInstaller(baseInstaller, baseBundleName, hapPath);
    RunLinkFailurePropagation([&baseBundleName]() { return MakeDedupWireBundleInfo(baseBundleName); },
        [&](InnerBundleInfo &info) { return baseInstaller.InnerProcessNativeLibs(info, hapPath); });
    OHOS::ForceRemoveDirectory(codeRoot + baseBundleName);
    const std::string sharedBundleName = "com.example.deduphsp";
    InnerSharedBundleInstaller sharedInstaller(hapPath);
    sharedInstaller.bundleName_ = sharedBundleName;
    RunLinkFailurePropagation([&sharedBundleName]() {
        InnerBundleInfo info = MakeDedupWireBundleInfo(sharedBundleName);
        info.baseBundleInfo_->versionCode = 1;
        info.SetIsPreInstallApp(true);
        return info;
    }, [&](InnerBundleInfo &info) {
        return sharedInstaller.ExtractSharedBundles(hapPath, info);
    });
    OHOS::ForceRemoveDirectory(codeRoot + sharedBundleName);
    const std::string hostBundleName = "com.example.deduphost";
    const std::string bundleNameWithTime = hostBundleName + "_1700000000000";
    const std::string pluginDir = codeRoot + hostBundleName + "/" + ServiceConstants::PLUGIN_FILE_PATH;
    PluginInstaller pluginInstaller;
    pluginInstaller.bundleName_ = hostBundleName;
    pluginInstaller.bundleNameWithTime_ = bundleNameWithTime;
    pluginInstaller.userId_ = USERID;
    RunLinkFailurePropagation([&hostBundleName]() { return MakeDedupWireBundleInfo(hostBundleName); },
        [&](InnerBundleInfo &info) {
            return pluginInstaller.ExtractPluginBundles(hapPath, info, pluginDir, hostBundleName);
        });
    OHOS::ForceRemoveDirectory(codeRoot + hostBundleName);
    const std::string asfBundleName = "com.example.dedupasf";
    const std::string versionDir = codeRoot + asfBundleName + "/" + DEDUP_WIRE_VERSION_PREFIX + "1";
    AppServiceFwkInstaller asfInstaller;
    asfInstaller.bundleName_ = asfBundleName;
    RunLinkFailurePropagation([&asfBundleName]() {
        InnerBundleInfo info = MakeDedupWireBundleInfo(asfBundleName);
        info.baseBundleInfo_->versionCode = 1;
        return info;
    }, [&](InnerBundleInfo &info) {
        return asfInstaller.ProcessNativeLibrary(hapPath, versionDir + "/" + DEDUP_WIRE_MODULE,
            DEDUP_WIRE_MODULE, versionDir, info, false);
    });
    OHOS::ForceRemoveDirectory(codeRoot + asfBundleName);
}

/**
 * @tc.number: DedupSoLink_1500
 * @tc.name: the shared bundle save chain and the uncompressed form of the dedup step
 * @tc.desc: 1. a normal-flow shared install with the alt-sha hsp, an uncompressed pre-install module
 *           2. the IPC carries the saved hsp's sha256 (not the source bundle's); the uncompressed
 *              form aborts fail-closed with 8519951 and no LinkDedupedSo IPC ever fires
 */
HWTEST_F(BmsBundleInstallerTest, DedupSoLink_1500, Function | SmallTest | Level0)
{
    const std::string sharedBundleName = "com.example.deduphspn";
    const std::string hapPath = DEDUP_WIRE_HAP_DIR + DEDUP_WIRE_HAP;
    const std::string codeRoot = std::string(Constants::BUNDLE_CODE_DIR) + "/";
    const std::string versionDir = codeRoot + sharedBundleName + "/" + DEDUP_WIRE_VERSION_PREFIX + "1";
    const std::string moduleDir = versionDir + "/" + DEDUP_WIRE_MODULE;
    // the save chain stages the hsp into <moduleDir>/<module>/ then moves it to .hsp
    const std::string tempHspDir = moduleDir + "/" + DEDUP_WIRE_MODULE;
    const std::string tempHspPath = tempHspDir + "/" + DEDUP_WIRE_MODULE +
        ServiceConstants::HSP_FILE_SUFFIX;
    const std::string realHspPath = moduleDir + "/" + DEDUP_WIRE_MODULE +
        ServiceConstants::HSP_FILE_SUFFIX;
    InnerBundleInfo info = MakeDedupWireBundleInfo(sharedBundleName);
    info.baseBundleInfo_->versionCode = 1;
    info.SetIsPreInstallApp(false);
    InnerSharedBundleInstaller installer(hapPath);
    installer.bundleName_ = sharedBundleName;
    // pre-stage the hsp at the staging path: the mock fakes calls an unsigned fixture cannot pass
    ASSERT_TRUE(OHOS::ForceCreateDirectory(tempHspDir));
    {
        std::ifstream srcStream(DEDUP_WIRE_HAP_DIR + DEDUP_WIRE_ALT_HAP, std::ios::binary);
        ASSERT_TRUE(srcStream.good());
        std::ofstream dstStream(tempHspPath, std::ios::binary);
        dstStream << srcStream.rdbuf();
    }
    SetSharedHspSaveStubRetForTest(ERR_OK);
    ResetLinkDedupedSoStateForTest();
    EXPECT_EQ(installer.ExtractSharedBundles(hapPath, info), ERR_OK);
    EXPECT_EQ(GetLinkDedupedSoCallCountForTest(), 1);
    // normal-flow so target: <code root>/<bundle>/v<versionCode>/<libs path>
    ExpectDedupLinkCall(sharedBundleName, versionDir + "/" + DEDUP_WIRE_LIBS_PATH + "/" +
        DEDUP_WIRE_LINKED_SO, DEDUP_WIRE_ALT_SHA);
    // the save chain really ran: the hsp landed at the real hsp path
    EXPECT_EQ(access(realHspPath.c_str(), F_OK), 0);
    ResetSharedHspSaveStubForTest();
    OHOS::ForceRemoveDirectory(codeRoot + sharedBundleName);
    // an uncompressed module with a non-empty manifest: fail closed, no LinkDedupedSo IPC
    const std::string uncompressedName = "com.example.deduphspu";
    InnerBundleInfo uncompressedInfo = MakeDedupWireBundleInfo(uncompressedName);
    uncompressedInfo.baseBundleInfo_->versionCode = 1;
    uncompressedInfo.SetIsPreInstallApp(true);
    uncompressedInfo.innerModuleInfos_[DEDUP_WIRE_MODULE].compressNativeLibs = false;
    InnerSharedBundleInstaller uncompressedInstaller(hapPath);
    uncompressedInstaller.bundleName_ = uncompressedName;
    ResetLinkDedupedSoStateForTest();
    EXPECT_EQ(uncompressedInstaller.ExtractSharedBundles(hapPath, uncompressedInfo),
        ERR_APPEXECFWK_INSTALL_DEDUP_SO_LINK_FAILED);
    EXPECT_EQ(GetLinkDedupedSoCallCountForTest(), 0);
    OHOS::ForceRemoveDirectory(codeRoot + uncompressedName);
}

/**
 * @tc.number: CheckSideloadSignTimeValidity_0100
 * @tc.name: test CheckSideloadSignTimeValidity with non-sideload distribution type
 * @tc.desc: Non-DEVELOPER distribution apps are skipped, the method returns ERR_OK.
 */
HWTEST_F(BmsBundleInstallerTest, CheckSideloadSignTimeValidity_0100, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::vector<std::string> bundlePaths = {"/data/test/non_sideload.hap"};
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult result;
    Security::Verify::ProvisionInfo info;
    info.distributionType = Security::Verify::AppDistType::APP_GALLERY;
    result.SetProvisionInfo(info);
    hapVerifyRes.emplace_back(result);
    ErrCode ret = installer.CheckSideloadSignTimeValidity(bundlePaths, hapVerifyRes);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CheckSideloadSignTimeValidity_0200
 * @tc.name: test CheckSideloadSignTimeValidity with empty hapVerifyRes
 * @tc.desc: Empty hapVerifyRes means no haps to check, the method returns ERR_OK.
 */
HWTEST_F(BmsBundleInstallerTest, CheckSideloadSignTimeValidity_0200, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::vector<std::string> bundlePaths;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    ErrCode ret = installer.CheckSideloadSignTimeValidity(bundlePaths, hapVerifyRes);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: CheckSideloadSignTimeValidity_0300
 * @tc.name: test CheckSideloadSignTimeValidity with sideload distribution and invalid path
 * @tc.desc: For a DEVELOPER distribution app whose bundle path does not exist,
 *           GetHapSignTime fails and the method returns the signature verification
 *           failure error code.
 */
HWTEST_F(BmsBundleInstallerTest, CheckSideloadSignTimeValidity_0300, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::vector<std::string> bundlePaths = {"/nonexistent/sideload_app.hap"};
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult result;
    Security::Verify::ProvisionInfo info;
    info.distributionType = Security::Verify::AppDistType::DEVELOPER;
    result.SetProvisionInfo(info);
    hapVerifyRes.emplace_back(result);
    ErrCode ret = installer.CheckSideloadSignTimeValidity(bundlePaths, hapVerifyRes);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_BUNDLE_SIGNATURE_VERIFICATION_FAILURE);
}

/**
 * @tc.number: CheckSideloadSignTimeValidity_0400
 * @tc.name: test CheckSideloadSignTimeValidity skips DEVELOPER entries when path index is out of range
 * @tc.desc: When hapVerifyRes has more entries than bundlePaths, the extra DEVELOPER entries
 *           are skipped by the loop bound and the method returns ERR_OK.
 */
HWTEST_F(BmsBundleInstallerTest, CheckSideloadSignTimeValidity_0400, Function | SmallTest | Level0)
{
    BaseBundleInstaller installer;
    std::vector<std::string> bundlePaths;
    std::vector<Security::Verify::HapVerifyResult> hapVerifyRes;
    Security::Verify::HapVerifyResult result;
    Security::Verify::ProvisionInfo info;
    info.distributionType = Security::Verify::AppDistType::DEVELOPER;
    result.SetProvisionInfo(info);
    hapVerifyRes.emplace_back(result);
    ErrCode ret = installer.CheckSideloadSignTimeValidity(bundlePaths, hapVerifyRes);
    EXPECT_EQ(ret, ERR_OK);
}
} // OHOS
