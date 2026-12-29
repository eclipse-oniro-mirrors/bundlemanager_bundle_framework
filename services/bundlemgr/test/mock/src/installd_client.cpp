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

#include "installd_client.h"

#include "bundle_constants.h"
#include "bundle_service_constants.h"
#include "installd_death_recipient.h"
#include "parameters.h"
#include "system_ability_definition.h"
#include "system_ability_helper.h"

namespace OHOS {
namespace AppExecFwk {
int32_t g_remainingSuccessfulCalls = 2;
int32_t g_clearSessionProvisionCacheCount = 0;
// Failure injection knob for the ClearInstalldProvisionCache error log branch.
int32_t g_clearSessionProvisionCacheRet = 0;
// Counting/capture knobs for MigrateBundleDirsOwner (uid-refresh dir replay).
int32_t g_migrateBundleDirsOwnerCallCount = 0;
// Failure injection knob for the RefreshBundleDirsAfterUidChange best-effort branch.
int32_t g_migrateBundleDirsOwnerRet = 0;
// LinkDedupedSo knobs: call count, captured params, IPC ret, injected musl code.
// Internal linkage: another mock used by other suites defines the same knob
// names; test files arm them via the *ForTest accessors below, never extern.
static int32_t g_linkDedupedSoCallCount = 0;
static int32_t g_linkDedupedSoIpcRet = ERR_OK;
static uint32_t g_linkDedupedSoResultCode = 0;
// ResolveVnodePath knobs: call count, captured vnode, IPC ret, injected path.
static int32_t g_resolveVnodePathCallCount = 0;
static int32_t g_resolveVnodePathIpcRet = ERR_OK;
static std::string g_resolveVnodePathResult;
static uint64_t g_lastResolveVnodePathVnode = 0;
// MoveSoToRealPath knobs: call count plus an injected IPC ret, so the caller tests can reach the failure
// branch of the foundation callers without a failing installd service. Internal linkage for the same
// reason as the LinkDedupedSo knobs; tests arm them via the *ForTest accessors below, never extern.
static int32_t g_moveSoToRealPathCallCount = 0;
static int32_t g_moveSoToRealPathIpcRet = ERR_OK;
// Shared-HSP save chain stub knob (MoveSharedHspToCodeDir + VerifyCodeSignatureForHap):
// an unsigned fixture cannot pass the signature step, so normal-flow tests stub both
int32_t g_sharedHspSaveStubRet = -1;
bool g_mockCleanBundleDataDirResult = true;
// ParseReconcileCache knobs (query transfer): call recording plus result/param
// injection, so the BundleMgrHostImpl transfer tests can assert without a real
// installd service. Internal linkage for the same reason as the LinkDedupedSo knobs
// above (the installd-host mock keeps its own reconcile-cache call log); tests arm
// them via the *ForTest accessors below, never extern. v12: the retired isExist
// out-param leaves the no-record state to the NOT_EXIST result code.
static std::vector<std::string> g_parseReconcileCacheCalls;
static ErrCode g_parseReconcileCacheRet = ERR_OK;
static ReconcileCacheParam g_parseReconcileCacheParam;
// v13: batch query knobs — call recording plus result-list injection (the
// per-file skip logic lives in the real installd walk, never this client
// boundary). Internal linkage like the single-query knobs above; tests arm
// them via the *ForTest accessors, never extern.
static int32_t g_queryAllReconcileCacheCallCount = 0;
static ErrCode g_queryAllReconcileCacheRet = ERR_OK;
static std::vector<ReconcileCacheParam> g_queryAllReconcileCacheResult;

void ResetParseReconcileCacheStateForTest()
{
    g_parseReconcileCacheCalls.clear();
    g_parseReconcileCacheRet = ERR_OK;
    g_parseReconcileCacheParam = ReconcileCacheParam();
    g_queryAllReconcileCacheCallCount = 0;
    g_queryAllReconcileCacheRet = ERR_OK;
    g_queryAllReconcileCacheResult.clear();
}

int32_t GetParseReconcileCacheCallCountForTest()
{
    return static_cast<int32_t>(g_parseReconcileCacheCalls.size());
}

const std::vector<std::string> &GetParseReconcileCacheCallsForTest()
{
    return g_parseReconcileCacheCalls;
}

bool GetLastParseReconcileCacheParamForTest(std::string &bundleName)
{
    if (g_parseReconcileCacheCalls.empty()) {
        return false;
    }
    bundleName = g_parseReconcileCacheCalls.back();
    return true;
}

void SetParseReconcileCacheResultForTest(ErrCode ret, const ReconcileCacheParam &param)
{
    g_parseReconcileCacheRet = ret;
    g_parseReconcileCacheParam = param;
}

// WriteReconcileCache knobs (create/remove): call recording plus the
// captured params and the passthrough IPC ret. The app-service-fwk suite links
// the REAL installd host impl, whose UID gate rejects in the host environment,
// so its VM-14 assertions observe this client boundary. Internal linkage for
// the same reason as the ParseReconcileCache knobs above; tests arm them via
// the *ForTest accessors below, never extern.
static int32_t g_createReconcileCacheCallCount = 0;
static ErrCode g_lastCreateReconcileCacheRet = ERR_OK;
static ReconcileCacheParam g_lastCreateReconcileCacheParam;
static int32_t g_removeReconcileCacheCallCount = 0;
static ErrCode g_lastRemoveReconcileCacheRet = ERR_OK;
static std::string g_lastRemoveReconcileCacheBundleName;

void ResetWriteReconcileCacheStateForTest()
{
    g_createReconcileCacheCallCount = 0;
    g_lastCreateReconcileCacheRet = ERR_OK;
    g_lastCreateReconcileCacheParam = ReconcileCacheParam();
    g_removeReconcileCacheCallCount = 0;
    g_lastRemoveReconcileCacheRet = ERR_OK;
    g_lastRemoveReconcileCacheBundleName.clear();
}

int32_t GetCreateReconcileCacheCallCountForTest()
{
    return g_createReconcileCacheCallCount;
}

bool GetLastCreateReconcileCacheParamForTest(ReconcileCacheParam &param, ErrCode &ret)
{
    if (g_createReconcileCacheCallCount == 0) {
        return false;
    }
    param = g_lastCreateReconcileCacheParam;
    ret = g_lastCreateReconcileCacheRet;
    return true;
}

int32_t GetRemoveReconcileCacheCallCountForTest()
{
    return g_removeReconcileCacheCallCount;
}

bool GetLastRemoveReconcileCacheParamForTest(std::string &bundleName, ErrCode &ret)
{
    if (g_removeReconcileCacheCallCount == 0) {
        return false;
    }
    bundleName = g_lastRemoveReconcileCacheBundleName;
    ret = g_lastRemoveReconcileCacheRet;
    return true;
}

namespace {
// Capture knob for every IsExistDir query of the current test (pass-coverage
// assertions, e.g. proving the dedicated other-mode rebuild pass queried a
// variant's dir). Test cases reset it before driving the flow under test.
std::vector<std::string> g_isExistDirPaths;
// Applies only to the path configured by the current test.
thread_local std::string g_bootReconcileDataDir;
thread_local int32_t g_bootReconcileDataDirUid = 0;
}

// Test-only helpers for the IsExistDir query captures; declare them in test files.
void ResetIsExistDirPathsForTest()
{
    g_isExistDirPaths.clear();
}

std::vector<std::string> GetIsExistDirPathsForTest()
{
    return g_isExistDirPaths;
}

namespace {
bool g_processBinFilesCalled = false;
VerifyBinParam g_lastVerifyBinParam;
bool g_processBundleInstallNativeCalled = false;
InstallHnpParam g_lastInstallHnpParam;
CreateDirParam g_lastMigrateBundleDirsOwnerParam;
std::string g_lastLinkDedupedSoBundleName;
std::string g_lastLinkDedupedSoLibraryPath;
std::string g_lastLinkDedupedSoSha256;
}

void ResetProcessBinFilesParamForTest()
{
    g_processBinFilesCalled = false;
    g_lastVerifyBinParam = VerifyBinParam();
    g_processBundleInstallNativeCalled = false;
    g_lastInstallHnpParam = InstallHnpParam();
}

bool GetProcessBundleInstallNativeParamForTest(InstallHnpParam &installHnpParam)
{
    if (!g_processBundleInstallNativeCalled) {
        return false;
    }
    installHnpParam = g_lastInstallHnpParam;
    return true;
}

void ResetClearSessionProvisionCacheCountForTest()
{
    g_clearSessionProvisionCacheCount = 0;
    g_clearSessionProvisionCacheRet = 0;
}

int32_t GetClearSessionProvisionCacheCountForTest()
{
    return g_clearSessionProvisionCacheCount;
}

void ResetMigrateBundleDirsOwnerStateForTest()
{
    g_migrateBundleDirsOwnerCallCount = 0;
    g_migrateBundleDirsOwnerRet = 0;
    g_lastMigrateBundleDirsOwnerParam = CreateDirParam();
}

void SetBootReconcileDataDirForTest(const std::string &path, int32_t uid)
{
    g_bootReconcileDataDir = path;
    g_bootReconcileDataDirUid = uid;
}

int32_t GetMigrateBundleDirsOwnerCallCountForTest()
{
    return g_migrateBundleDirsOwnerCallCount;
}

bool GetLastMigrateBundleDirsOwnerParamForTest(CreateDirParam &createDirParam)
{
    if (g_migrateBundleDirsOwnerCallCount == 0) {
        return false;
    }
    createDirParam = g_lastMigrateBundleDirsOwnerParam;
    return true;
}

void ResetLinkDedupedSoStateForTest()
{
    g_linkDedupedSoCallCount = 0;
    g_linkDedupedSoIpcRet = ERR_OK;
    g_linkDedupedSoResultCode = 0;
    g_lastLinkDedupedSoBundleName.clear();
    g_lastLinkDedupedSoLibraryPath.clear();
    g_lastLinkDedupedSoSha256.clear();
}

int32_t GetLinkDedupedSoCallCountForTest()
{
    return g_linkDedupedSoCallCount;
}

bool GetLastLinkDedupedSoParamForTest(std::string &bundleName, std::string &libraryPath, std::string &sha256)
{
    if (g_linkDedupedSoCallCount == 0) {
        return false;
    }
    bundleName = g_lastLinkDedupedSoBundleName;
    libraryPath = g_lastLinkDedupedSoLibraryPath;
    sha256 = g_lastLinkDedupedSoSha256;
    return true;
}

void SetLinkDedupedSoIpcRetForTest(int32_t ipcRet)
{
    g_linkDedupedSoIpcRet = ipcRet;
}

void SetLinkDedupedSoResultCodeForTest(uint32_t resultCode)
{
    g_linkDedupedSoResultCode = resultCode;
}

void ResetResolveVnodePathStateForTest()
{
    g_resolveVnodePathCallCount = 0;
    g_resolveVnodePathIpcRet = ERR_OK;
    g_resolveVnodePathResult.clear();
    g_lastResolveVnodePathVnode = 0;
}

int32_t GetResolveVnodePathCallCountForTest()
{
    return g_resolveVnodePathCallCount;
}

bool GetLastResolveVnodePathVnodeForTest(uint64_t &vnode)
{
    if (g_resolveVnodePathCallCount == 0) {
        return false;
    }
    vnode = g_lastResolveVnodePathVnode;
    return true;
}

void SetResolveVnodePathIpcRetForTest(int32_t ipcRet, const std::string &pathResult)
{
    g_resolveVnodePathIpcRet = ipcRet;
    g_resolveVnodePathResult = pathResult;
}

void ResetMoveSoToRealPathStateForTest()
{
    g_moveSoToRealPathCallCount = 0;
    g_moveSoToRealPathIpcRet = ERR_OK;
}

int32_t GetMoveSoToRealPathCallCountForTest()
{
    return g_moveSoToRealPathCallCount;
}

void SetMoveSoToRealPathIpcRetForTest(int32_t ipcRet)
{
    g_moveSoToRealPathIpcRet = ipcRet;
}

// RenameDriverSoFile knobs: call count plus the captured params, so the driver install tests can assert
// whether the rename is requested without a real installd service. Internal linkage for the same reason as
// the LinkDedupedSo knobs above; tests arm them via the *ForTest accessors below, never extern.
static int32_t g_renameDriverSoFileCallCount = 0;
static std::string g_lastRenameDriverSoFileModuleName;
static std::string g_lastRenameDriverSoFileName;
static std::string g_lastRenameDriverSoFileDriverDir;

void ResetRenameDriverSoFileStateForTest()
{
    g_renameDriverSoFileCallCount = 0;
    g_lastRenameDriverSoFileModuleName.clear();
    g_lastRenameDriverSoFileName.clear();
    g_lastRenameDriverSoFileDriverDir.clear();
}

int32_t GetRenameDriverSoFileCallCountForTest()
{
    return g_renameDriverSoFileCallCount;
}

bool GetLastRenameDriverSoFileParamForTest(std::string &moduleName, std::string &fileName, std::string &driverDir)
{
    if (g_renameDriverSoFileCallCount == 0) {
        return false;
    }
    moduleName = g_lastRenameDriverSoFileModuleName;
    fileName = g_lastRenameDriverSoFileName;
    driverDir = g_lastRenameDriverSoFileDriverDir;
    return true;
}

// Scene specific move knobs (MoveHapToInstallDir / MoveHspToInstallDir): the params of the last call plus a
// return value stub, so the foundation side tests can assert the fragments it assembles for installd without a
// real installd service. The params are captured before validation, so a test also sees an invalid fragment.
// Internal linkage for the same reason as the LinkDedupedSo knobs above; tests arm them via the *ForTest
// accessors below, never extern.
static bool g_moveHapToInstallDirCalled = false;
static MoveHapToInstallDirParam g_lastMoveHapToInstallDirParam;
static bool g_moveHapToInstallDirStubEnabled = false;
static int32_t g_moveHapToInstallDirStubRet = ERR_OK;
static bool g_moveHspToInstallDirCalled = false;
static std::string g_lastMoveHspToInstallDirBundleName;
static std::string g_lastMoveHspToInstallDirModuleName;
static uint32_t g_lastMoveHspToInstallDirVersionCode = 0;
static bool g_lastMoveHspToInstallDirIsEscape = false;
static bool g_moveHspToInstallDirStubEnabled = false;
static int32_t g_moveHspToInstallDirStubRet = ERR_OK;

void ResetSceneMoveStateForTest()
{
    g_moveHapToInstallDirCalled = false;
    g_lastMoveHapToInstallDirParam = MoveHapToInstallDirParam();
    g_moveHapToInstallDirStubEnabled = false;
    g_moveHapToInstallDirStubRet = ERR_OK;
    g_moveHspToInstallDirCalled = false;
    g_lastMoveHspToInstallDirBundleName.clear();
    g_lastMoveHspToInstallDirModuleName.clear();
    g_lastMoveHspToInstallDirVersionCode = 0;
    g_lastMoveHspToInstallDirIsEscape = false;
    g_moveHspToInstallDirStubEnabled = false;
    g_moveHspToInstallDirStubRet = ERR_OK;
}

bool GetLastMoveHapToInstallDirParamForTest(MoveHapToInstallDirParam &param)
{
    if (!g_moveHapToInstallDirCalled) {
        return false;
    }
    param = g_lastMoveHapToInstallDirParam;
    return true;
}

void SetMoveHapToInstallDirStubRetForTest(int32_t stubRet)
{
    g_moveHapToInstallDirStubEnabled = true;
    g_moveHapToInstallDirStubRet = stubRet;
}

bool GetLastMoveHspToInstallDirParamForTest(std::string &bundleName, std::string &moduleName,
    uint32_t &versionCode, bool &isEscape)
{
    if (!g_moveHspToInstallDirCalled) {
        return false;
    }
    bundleName = g_lastMoveHspToInstallDirBundleName;
    moduleName = g_lastMoveHspToInstallDirModuleName;
    versionCode = g_lastMoveHspToInstallDirVersionCode;
    isEscape = g_lastMoveHspToInstallDirIsEscape;
    return true;
}

void SetMoveHspToInstallDirStubRetForTest(int32_t stubRet)
{
    g_moveHspToInstallDirStubEnabled = true;
    g_moveHspToInstallDirStubRet = stubRet;
}

void SetSharedHspSaveStubRetForTest(int32_t stubRet)
{
    g_sharedHspSaveStubRet = stubRet;
}

void ResetSharedHspSaveStubForTest()
{
    g_sharedHspSaveStubRet = -1;
}

bool GetProcessBinFilesParamForTest(VerifyBinParam &verifyBinParam)
{
    if (!g_processBinFilesCalled) {
        return false;
    }
    verifyBinParam = g_lastVerifyBinParam;
    return true;
}

void SetGetBundleInodeCountResult(int32_t remainCalls)
{
    g_remainingSuccessfulCalls = remainCalls;
}

void SetCleanBundleDataDirResult(bool cleanResult)
{
    g_mockCleanBundleDataDirResult = cleanResult;
}

namespace {
int32_t g_setEncryptionPolicyCallCount = 0;
std::string g_lastSetEncryptionPolicyBundleName;
std::string g_firstSetEncryptionPolicyBundleName;
}

// Test-only helpers for SetEncryptionPolicy; declare them extern in test files.
void ResetSetEncryptionPolicyState()
{
    g_setEncryptionPolicyCallCount = 0;
    g_lastSetEncryptionPolicyBundleName.clear();
    g_firstSetEncryptionPolicyBundleName.clear();
}

int32_t GetSetEncryptionPolicyCallCount()
{
    return g_setEncryptionPolicyCallCount;
}

std::string GetLastSetEncryptionPolicyBundleName()
{
    return g_lastSetEncryptionPolicyBundleName;
}

std::string GetFirstSetEncryptionPolicyBundleName()
{
    return g_firstSetEncryptionPolicyBundleName;
}

ErrCode InstalldClient::CreateBundleDir(
    const std::string &bundleName, BundleDirScene scene, const std::string &bundleDir)
{
    if (bundleName.empty() || bundleDir.empty()) {
        APP_LOGE("bundleName or bundleDir is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::CreateBundleDir, bundleName, scene, bundleDir);
}

ErrCode InstalldClient::ExtractHapModuleFiles(const HapModuleExtractParam &param)
{
    if (param.bundleName.empty() || param.moduleName.empty()) {
        APP_LOGE("bundleName or moduleName is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (param.hapCopySubDir.empty()) {
        if (param.hapSrcPath.empty()) {
            APP_LOGE("hapCopySubDir and hapSrcPath are empty");
            return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
        }
    } else if (param.hapFileName.empty()) {
        APP_LOGE("hapFileName is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractHapModuleFiles, param);
}

ErrCode InstalldClient::ExtractSoFiles(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, const std::string &cpuAbi, bool needFakeDecompression,
    bool isSystemApp, bool appendModuleName)
{
    if (bundleName.empty() || hapFilePath.empty() || cpuAbi.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (appendModuleName && moduleName.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractSoFiles, bundleName, moduleName, hapFilePath, cpuAbi,
        needFakeDecompression, isSystemApp, appendModuleName);
}

ErrCode InstalldClient::ExtractQuickFixSoFile(const std::string &bundleName, const std::string &hqfFilePath,
    const std::string &nativeLibraryPath, const std::string &cpuAbi, bool isReplace, int32_t versionCode,
    const std::string &targetPathSuffix)
{
    if (hqfFilePath.empty() || nativeLibraryPath.empty() || cpuAbi.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractQuickFixSoFile, bundleName, hqfFilePath, nativeLibraryPath, cpuAbi,
        isReplace, versionCode, targetPathSuffix);
}

ErrCode InstalldClient::ExtractPluginModuleFiles(const ExtractModuleFilesParam &param)
{
    if (param.hostBundleName.empty() || param.bundleNameWithTime.empty() || param.moduleName.empty() ||
        param.bundlePath.empty() || param.nativeLibraryPath.empty() || param.cpuAbi.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractPluginModuleFiles, param);
}

ErrCode InstalldClient::ExtractServiceModuleFiles(const ExtractModuleFilesParam &param)
{
    if (param.bundleName.empty() || param.moduleName.empty() || param.bundlePath.empty() ||
        param.nativeLibraryPath.empty() || param.cpuAbi.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractServiceModuleFiles, param);
}

ErrCode InstalldClient::ExtractQuickFixRes(const std::string &bundleName, const std::string &moduleName,
    const std::string &hqfFilePath, bool needFakeDecompression)
{
    if (bundleName.empty() || moduleName.empty() || hqfFilePath.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractQuickFixRes, bundleName, moduleName, hqfFilePath, needFakeDecompression);
}

ErrCode InstalldClient::CopyApFile(const std::string &bundleName, const std::string &moduleName, int32_t userId)
{
    if (bundleName.empty() || moduleName.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::CopyApFile, bundleName, moduleName, userId);
}

ErrCode InstalldClient::ExtractResFileDir(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, bool needFakeDecompression, bool isSystemApp,
    bool useNewCodeDir, bool useModuleTmp, const bool hasBuildHash)
{
    if (bundleName.empty() || moduleName.empty() || hapFilePath.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractResFileDir, bundleName, moduleName, hapFilePath,
        needFakeDecompression, isSystemApp, useNewCodeDir, useModuleTmp, hasBuildHash);
}

ErrCode InstalldClient::ExtractNPAPIPlugin(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, int32_t userId)
{
    if (bundleName.empty() || moduleName.empty() || hapFilePath.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractNPAPIPlugin, bundleName, moduleName, hapFilePath, userId);
}

ErrCode InstalldClient::ExtractResourceFiles(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, bool needFakeDecompression, bool useNewCodeDir, bool useModuleTmp)
{
    if (bundleName.empty() || moduleName.empty() || hapFilePath.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractResourceFiles, bundleName, moduleName, hapFilePath,
        needFakeDecompression, useNewCodeDir, useModuleTmp);
}

ErrCode InstalldClient::ExtractArkNative(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, const std::string &cpuAbi,
    bool needFakeDecompression, bool isSystemApp, int32_t userId)
{
    if (bundleName.empty() || moduleName.empty() || hapFilePath.empty() || cpuAbi.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractArkNative, bundleName, moduleName, hapFilePath, cpuAbi,
        needFakeDecompression, isSystemApp, userId);
}

ErrCode InstalldClient::ExtractArkProfile(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, int32_t userId)
{
    if (bundleName.empty() || moduleName.empty() || hapFilePath.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractArkProfile, bundleName, moduleName, hapFilePath, userId);
}

ErrCode InstalldClient::CopyHapToTempPath(const std::string &bundleName, const std::string &hapRealPath,
    const std::string &tempDirName, const std::string &hapFileName)
{
    if (bundleName.empty() || hapRealPath.empty() || tempDirName.empty() || hapFileName.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::CopyHapToTempPath, bundleName, hapRealPath, tempDirName, hapFileName);
}

ErrCode InstalldClient::ExtractSharedModuleFiles(const ExtractModuleFilesParam &param)
{
    if (param.bundleName.empty() || param.moduleName.empty() || param.bundlePath.empty() ||
        param.nativeLibraryPath.empty() || param.cpuAbi.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractSharedModuleFiles, param);
}

ErrCode InstalldClient::ExtractHnpFilesByScene(const ExtractHnpFilesParam &extractHnpFilesParam)
{
    if (extractHnpFilesParam.hnpPackageMap.empty() || extractHnpFilesParam.bundleName.empty() ||
        extractHnpFilesParam.moduleName.empty() || extractHnpFilesParam.srcPath.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractHnpFilesByScene, extractHnpFilesParam);
}

ErrCode InstalldClient::ProcessBundleInstallNative(const InstallHnpParam &installHnpParam)
{
    g_processBundleInstallNativeCalled = true;
    g_lastInstallHnpParam = installHnpParam;
    return CallService(&IInstalld::ProcessBundleInstallNative, installHnpParam);
}

ErrCode InstalldClient::ProcessBundleUnInstallNative(const std::string &userId, const std::string &packageName)
{
    return CallService(&IInstalld::ProcessBundleUnInstallNative, userId, packageName);
}

ErrCode InstalldClient::ExecuteAOT(const AOTArgs &aotArgs, std::vector<uint8_t> &pendSignData)
{
    return CallService(&IInstalld::ExecuteAOT, aotArgs, pendSignData);
}

ErrCode InstalldClient::PendSignAOT(const std::string &anFileName, const std::vector<uint8_t> &signData)
{
    return CallService(&IInstalld::PendSignAOT, anFileName, signData);
}

ErrCode InstalldClient::StopAOT()
{
    return CallService(&IInstalld::StopAOT);
}

ErrCode InstalldClient::DeleteUninstallTmpDirs(const std::vector<std::string> &dirs)
{
    return CallService(&IInstalld::DeleteUninstallTmpDirs, dirs);
}

ErrCode InstalldClient::RenameModuleDir(
    const std::string &oldPath, const std::string &newPath, const std::string &bundleName, BundleDirScene scene)
{
    if (oldPath.empty() || newPath.empty() || bundleName.empty()) {
        APP_LOGE("rename path or bundleName is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::RenameModuleDir, oldPath, newPath, bundleName, scene);
}

ErrCode InstalldClient::RenameModuleInstallDir(const std::string &bundleName, const std::string &moduleName)
{
    if (bundleName.empty() || moduleName.empty()) {
        APP_LOGE("bundleName or moduleName is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::RenameModuleInstallDir, bundleName, moduleName);
}

ErrCode InstalldClient::RenameLibsInstallDir(const std::string &bundleName)
{
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::RenameLibsInstallDir, bundleName);
}

ErrCode InstalldClient::RenameSoInstallDir(const std::string &bundleName, const std::string &relativeSoPath)
{
    if (bundleName.empty() || relativeSoPath.empty()) {
        APP_LOGE("bundleName or relativeSoPath is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::RenameSoInstallDir, bundleName, relativeSoPath);
}

ErrCode InstalldClient::RenameBundleCodeDir(const std::string &bundleName, CodeDirRenameOp op)
{
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::RenameBundleCodeDir, bundleName, op);
}

ErrCode InstalldClient::RenameSkillModuleInstallDir(const std::string &bundleName, const std::string &moduleName)
{
    if (bundleName.empty() || moduleName.empty()) {
        APP_LOGE("bundleName or moduleName is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::RenameSkillModuleInstallDir, bundleName, moduleName);
}

ErrCode InstalldClient::RenameSkillModuleTempDir(const std::string &bundleName, const std::string &moduleName)
{
    if (bundleName.empty() || moduleName.empty()) {
        APP_LOGE("bundleName or moduleName is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::RenameSkillModuleTempDir, bundleName, moduleName);
}

ErrCode InstalldClient::CreateBundleDataDir(const CreateDirParam &createDirParam)
{
    if (createDirParam.bundleName.empty() || createDirParam.userId < 0
        || createDirParam.uid < 0 || createDirParam.gid < 0) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::CreateBundleDataDir, createDirParam);
}

ErrCode InstalldClient::CreateBundleDataDirWithVector(const std::vector<CreateDirParam> &createDirParams)
{
    return ERR_OK;
}

ErrCode InstalldClient::RemoveBundleDataDir(
    const std::string &bundleName, const int userId, bool isAtomicService, const bool async)
{
    if (bundleName.empty() || userId < 0) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::RemoveBundleDataDir, bundleName, userId, isAtomicService, async);
}

ErrCode InstalldClient::RemoveModuleDataDir(const std::string &ModuleName, const int userid)
{
    if (ModuleName.empty() || userid < 0) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::RemoveModuleDataDir, ModuleName, userid);
}

ErrCode InstalldClient::RemoveDir(
    const std::string &dir, BundleDirScene scene, const std::string &bundleName, bool async)
{
    if (dir.empty()) {
        APP_LOGE("dir removed is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::RemoveDir, dir, scene, bundleName, async);
}

ErrCode InstalldClient::CleanBundleDataDir(const std::string &bundleDir, const std::string &bundleName, int32_t userId)
{
    if (bundleDir.empty()) {
        APP_LOGE("bundle dir is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (bundleName.empty()) {
        APP_LOGE("bundle name is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (userId < 0) {
        APP_LOGE("userId is invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (!g_mockCleanBundleDataDirResult) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::CleanBundleDataDir, bundleDir, bundleName, userId);
}

ErrCode InstalldClient::CleanBundleDirs(const std::vector<std::string> &dirs, bool keepParent,
    const std::string &bundleName, BundleDirScene scene)
{
    if (dirs.empty()) {
        APP_LOGE("dirs is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::CleanBundleDirs, dirs, keepParent, bundleName, scene);
}


ErrCode InstalldClient::GetBundleInodeCount(int32_t uid, uint64_t &inodeCount,
    const std::string &bundleName, const int32_t userId, const int32_t appIndex)
{
    if (g_remainingSuccessfulCalls <= 0) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    g_remainingSuccessfulCalls = g_remainingSuccessfulCalls - 1;
    return CallService(&IInstalld::GetBundleInodeCount, uid, inodeCount,
        bundleName, userId, appIndex);
}

ErrCode InstalldClient::CleanBundleDataDirByName(
    const std::string &bundleName, const int userid, const int appIndex, const bool isAtomicService)
{
    if (bundleName.empty() || userid < 0 || appIndex < 0 || appIndex > Constants::INITIAL_SANDBOX_APP_INDEX) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::CleanBundleDataDirByName, bundleName, userid, appIndex, isAtomicService);
}

ErrCode InstalldClient::GetBundleStats(const std::string &bundleName, const int32_t userId,
    std::vector<int64_t> &bundleStats, const std::unordered_set<int32_t> &uids, const int32_t appIndex,
    const uint32_t statFlag, const std::vector<std::string> &moduleNameList, int64_t *inodeCount)
{
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::GetBundleStats, bundleName, userId, bundleStats,
        uids, appIndex, statFlag, moduleNameList, inodeCount);
}

ErrCode InstalldClient::BatchGetBundleStats(const std::vector<std::string> &bundleNames,
    const std::unordered_map<std::string, std::unordered_set<int32_t>> &uidMap,
    std::vector<BundleStorageStats> &bundleStats, const int32_t userId)
{
    if (bundleNames.empty() || uidMap.empty()) {
        APP_LOGE("bundleNames or uidMap is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::BatchGetBundleStats, bundleNames, uidMap, bundleStats, userId);
}

ErrCode InstalldClient::GetAllBundleStats(std::vector<int64_t> &bundleStats,
    const std::vector<int32_t> &uids, const std::vector<std::string> &bundleNames, const int32_t userId)
{
    if (uids.empty()) {
        APP_LOGE("uids is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::GetAllBundleStats, bundleStats, uids, bundleNames, userId);
}

ErrCode InstalldClient::SetDirApl(const std::string &dir, const std::string &bundleName, const std::string &apl,
    bool isPreInstallApp, bool debug, int32_t uid)
{
    if (dir.empty() || bundleName.empty() || apl.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::SetDirApl, dir, bundleName, apl, isPreInstallApp, debug, uid);
}

ErrCode InstalldClient::SetDirsApl(const CreateDirParam &createDirParam, bool isExtensionDir)
{
    if (createDirParam.bundleName.empty() || createDirParam.userId < 0
        || createDirParam.uid < 0 || createDirParam.extensionDirs.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::SetDirsApl, createDirParam, isExtensionDir);
}

ErrCode InstalldClient::SetFileConForce(const std::vector<std::string> &paths, const CreateDirParam &createDirParam)
{
    if (paths.empty()) {
        APP_LOGE("paths are empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::SetFileConForce, paths, createDirParam);
}

ErrCode InstalldClient::StopSetFileCon(const CreateDirParam &createDirParam, int32_t reason)
{
    return CallService(&IInstalld::StopSetFileCon, createDirParam, reason);
}

ErrCode InstalldClient::SetArkStartupCacheApl(const std::string &bundleName, const std::string &dir)
{
    if (bundleName.empty() || dir.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::SetArkStartupCacheApl, bundleName, dir);
}

ErrCode InstalldClient::GetBundleCachePath(const std::string &dir, std::vector<std::string> &cachePath)
{
    if (dir.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::GetBundleCachePath, dir, cachePath);
}

void InstalldClient::ResetInstalldProxy()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if ((installdProxy_ != nullptr) && (installdProxy_->AsObject() != nullptr)) {
        installdProxy_->AsObject()->RemoveDeathRecipient(recipient_);
    }
    installdProxy_ = nullptr;
}

sptr<IInstalld> InstalldClient::GetInstalldProxy()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (installdProxy_ == nullptr) {
        sptr<IInstalld> tempProxy =
            iface_cast<IInstalld>(SystemAbilityHelper::GetSystemAbility(INSTALLD_SERVICE_ID));
        if ((tempProxy == nullptr) || (tempProxy->AsObject() == nullptr)) {
            APP_LOGE("the installd proxy or remote object is null");
            return nullptr;
        }
        recipient_ = new (std::nothrow) InstalldDeathRecipient();
        if (recipient_ == nullptr) {
            APP_LOGE("the death recipient is nullptr");
            return nullptr;
        }
        tempProxy->AsObject()->AddDeathRecipient(recipient_);
        installdProxy_ = tempProxy;
    }
    return installdProxy_;
}

ErrCode InstalldClient::ScanDir(
    const std::string &dir, ScanMode scanMode, ResultMode resultMode, std::vector<std::string> &paths)
{
    if (dir.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::ScanDir, dir, scanMode, resultMode, paths);
}

ErrCode InstalldClient::MoveHapToInstallDir(const MoveHapToInstallDirParam &moveHapToInstallDirParam)
{
    // capture knob: see the scene specific move knobs above
    g_moveHapToInstallDirCalled = true;
    g_lastMoveHapToInstallDirParam = moveHapToInstallDirParam;
    if (g_moveHapToInstallDirStubEnabled) {
        return g_moveHapToInstallDirStubRet;
    }
    if (moveHapToInstallDirParam.bundleName.empty() || moveHapToInstallDirParam.modulePackage.empty() ||
        moveHapToInstallDirParam.hapFileName.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::MoveHapToInstallDir, moveHapToInstallDirParam);
}

ErrCode InstalldClient::MoveHapToTempDir(const std::string &bundleName, const std::string &hapFileName,
    int32_t hapIndex)
{
    if (bundleName.empty() || hapFileName.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::MoveHapToTempDir, bundleName, hapFileName, hapIndex);
}

ErrCode InstalldClient::RenameDriverKoFile(const std::string &bundleName, const std::string &moduleName,
    const std::string &fileName)
{
    if (bundleName.empty() || moduleName.empty() || fileName.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::RenameDriverKoFile, bundleName, moduleName, fileName);
}

ErrCode InstalldClient::RenameDriverSoFile(const std::string &bundleName, const std::string &moduleName,
    const std::string &fileName, const std::string &driverDir)
{
    if (bundleName.empty() || moduleName.empty() || fileName.empty() || driverDir.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    g_renameDriverSoFileCallCount++;
    g_lastRenameDriverSoFileModuleName = moduleName;
    g_lastRenameDriverSoFileName = fileName;
    g_lastRenameDriverSoFileDriverDir = driverDir;
    return CallService(&IInstalld::RenameDriverSoFile, bundleName, moduleName, fileName, driverDir);
}

ErrCode InstalldClient::MoveExtendResourceFileToTempDir(const std::string &bundleName, const std::string &srcFilePath)
{
    if (bundleName.empty() || srcFilePath.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::MoveExtendResourceFileToTempDir, bundleName, srcFilePath);
}

ErrCode InstalldClient::MoveExtendResourceFileToInstallDir(const std::string &bundleName,
    const std::string &moduleName, const std::string &tempFileName)
{
    if (bundleName.empty() || moduleName.empty() || tempFileName.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::MoveExtendResourceFileToInstallDir, bundleName, moduleName, tempFileName);
}

ErrCode InstalldClient::MoveHspToInstallDir(const std::string &bundleName, const std::string &moduleName,
    uint32_t versionCode, bool isEscape)
{
    // capture knob: see the scene specific move knobs above
    g_moveHspToInstallDirCalled = true;
    g_lastMoveHspToInstallDirBundleName = bundleName;
    g_lastMoveHspToInstallDirModuleName = moduleName;
    g_lastMoveHspToInstallDirVersionCode = versionCode;
    g_lastMoveHspToInstallDirIsEscape = isEscape;
    if (g_moveHspToInstallDirStubEnabled) {
        return g_moveHspToInstallDirStubRet;
    }
    if (bundleName.empty() || moduleName.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::MoveHspToInstallDir, bundleName, moduleName, versionCode, isEscape);
}

ErrCode InstalldClient::MoveAbcFileToRealDir(const std::string &bundleName, const std::string &abcRelativePath)
{
    if (bundleName.empty() || abcRelativePath.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::MoveAbcFileToRealDir, bundleName, abcRelativePath);
}

ErrCode InstalldClient::BackupSandboxDir(int32_t userId, const std::string &sandboxDir)
{
    if (userId < 0 || sandboxDir.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::BackupSandboxDir, userId, sandboxDir);
}

ErrCode InstalldClient::RecoverSandboxDir(int32_t userId, const std::string &sandboxDir)
{
    if (userId < 0 || sandboxDir.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::RecoverSandboxDir, userId, sandboxDir);
}

ErrCode InstalldClient::DeleteSandboxDir(int32_t userId, const std::string &sandboxDir)
{
    if (userId < 0 || sandboxDir.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::DeleteSandboxDir, userId, sandboxDir);
}

ErrCode InstalldClient::DeleteBackupSandboxDir(int32_t userId, const std::string &sandboxDir)
{
    if (userId < 0 || sandboxDir.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::DeleteBackupSandboxDir, userId, sandboxDir);
}

ErrCode InstalldClient::CopyPluginHsp(const std::string &hostBundleName, const std::string &bundleName,
    const std::string &moduleName, const std::string &sourceHspPath, const std::string &sourceSignaturePath)
{
    if (hostBundleName.empty() || bundleName.empty() || moduleName.empty() || sourceHspPath.empty() ||
        sourceSignaturePath.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::CopyPluginHsp, hostBundleName, bundleName, moduleName, sourceHspPath,
        sourceSignaturePath);
}

ErrCode InstalldClient::CopyServiceHsp(const std::string &bundleName, const std::string &moduleName,
    const std::string &sourceHspPath, uint32_t versionCode)
{
    if (bundleName.empty() || moduleName.empty() || sourceHspPath.empty() || versionCode == 0) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::CopyServiceHsp, bundleName, moduleName, sourceHspPath, versionCode);
}

ErrCode InstalldClient::CopyHapToInstallPath(const CopyHapToInstallPathParam &copyHapToInstallPathParam)
{
    if (copyHapToInstallPathParam.bundleName.empty() || copyHapToInstallPathParam.moduleName.empty() ||
        copyHapToInstallPathParam.hapFileName.empty() || copyHapToInstallPathParam.srcHapPath.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::CopyHapToInstallPath, copyHapToInstallPathParam);
}

ErrCode InstalldClient::CopyPgoFile(const std::string &bundleName, const std::string &moduleName,
    const std::string &pgoFileName, const std::string &pgoFileDir, int32_t userId)
{
    if (bundleName.empty() || moduleName.empty() || pgoFileName.empty() || pgoFileDir.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::CopyPgoFile, bundleName, moduleName, pgoFileName, pgoFileDir, userId);
}

ErrCode InstalldClient::CopySkillHsp(const std::string &bundleName, const std::string &moduleName,
    const std::string &hspFileName, const std::string &sourceTempDir, bool isUpdate)
{
    if (bundleName.empty() || moduleName.empty() || hspFileName.empty() || sourceTempDir.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::CopySkillHsp, bundleName, moduleName, hspFileName, sourceTempDir, isUpdate);
}

ErrCode InstalldClient::CopySharedHsp(const std::string &bundleName, const std::string &moduleName,
    const std::string &sourceHspPath, uint32_t versionCode, const std::string &sourceSignaturePath)
{
    if (bundleName.empty() || moduleName.empty() || sourceHspPath.empty() || sourceSignaturePath.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::CopySharedHsp, bundleName, moduleName, sourceHspPath,
        versionCode, sourceSignaturePath);
}

ErrCode InstalldClient::Mkdir(const std::string &dir, const int32_t mode, const int32_t uid, const int32_t gid,
    const CreateDirParam &createDirParam)
{
    if (dir.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::Mkdir, dir, mode, uid, gid, createDirParam);
}

ErrCode InstalldClient::GetFileStat(const std::string &file, BundleDirScene scene, FileStat &fileStat)
{
    if (file.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (file == g_bootReconcileDataDir && scene == BundleDirScene::GET_USER_DATA_FILE_STAT) {
        fileStat.isDir = true;
        fileStat.uid = g_bootReconcileDataDirUid;
        return ERR_OK;
    }

    return CallService(&IInstalld::GetFileStat, file, scene, fileStat);
}

ErrCode InstalldClient::ChangeFileStat(const std::string &file, FileStat &fileStat, BundleDirScene scene)
{
    if (file.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::ChangeFileStat, file, fileStat, scene);
}

ErrCode InstalldClient::ExtractDiffFiles(const std::string &filePath, const std::string &targetPath,
    const std::string &cpuAbi)
{
    if (filePath.empty() || targetPath.empty() || cpuAbi.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractDiffFiles, filePath, targetPath, cpuAbi);
}

ErrCode InstalldClient::ApplyDiffPatch(const std::string &oldSoPath, const std::string &diffFilePath,
    const std::string &newSoPath, int32_t uid)
{
    if (oldSoPath.empty() || diffFilePath.empty() || newSoPath.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ApplyDiffPatch, oldSoPath, diffFilePath, newSoPath, uid);
}

ErrCode InstalldClient::IsExistDir(const std::string &dir, bool &isExist)
{
    g_isExistDirPaths.emplace_back(dir);
    return CallService(&IInstalld::IsExistDir, dir, isExist);
}

ErrCode InstalldClient::IsExistFile(const std::string &path, bool &isExist)
{
    return CallService(&IInstalld::IsExistFile, path, isExist);
}

ErrCode InstalldClient::IsExistApFile(const std::string &path, bool &isExist)
{
    return CallService(&IInstalld::IsExistApFile, path, isExist);
}

ErrCode InstalldClient::IsDirEmpty(const std::string &dir, bool &isDirEmpty)
{
    return CallService(&IInstalld::IsDirEmpty, dir, isDirEmpty);
}

ErrCode InstalldClient::ObtainQuickFixFileDir(const std::string &dir, std::vector<std::string> &dirVec)
{
    return CallService(&IInstalld::ObtainQuickFixFileDir, dir, dirVec);
}

ErrCode InstalldClient::CopyFiles(const std::string &sourceDir, const std::string &destinationDir,
    const std::string &bundleName, BundleDirScene scene)
{
    return CallService(&IInstalld::CopyFiles, sourceDir, destinationDir, bundleName, scene);
}

ErrCode InstalldClient::CopyExtendProfileFile(
    const std::string &bundleName, const std::string &profileSourceRelativePath, bool isUpdate)
{
    if (bundleName.empty() || profileSourceRelativePath.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::CopyExtendProfileFile, bundleName, profileSourceRelativePath, isUpdate);
}

ErrCode InstalldClient::CopyExtendResourceFile(const std::string &bundleName, const std::string &moduleName)
{
    if (bundleName.empty() || moduleName.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::CopyExtendResourceFile, bundleName, moduleName);
}

ErrCode InstalldClient::CopyHqfFile(const std::string &bundleName, const std::string &moduleName,
    const std::string &hqfSourceRelativePath, uint32_t versionCode, const QuickFixTargetParam &targetParam)
{
    if (bundleName.empty() || moduleName.empty() || hqfSourceRelativePath.empty() ||
        (targetParam.type != QuickFixType::PATCH && targetParam.type != QuickFixType::HOT_RELOAD) ||
        (targetParam.type == QuickFixType::HOT_RELOAD && !targetParam.targetPathSuffix.empty())) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(
        &IInstalld::CopyHqfFile, bundleName, moduleName, hqfSourceRelativePath, versionCode, targetParam);
}


ErrCode InstalldClient::GetNativeLibraryFileNames(const std::string &filePath, const std::string &cpuAbi,
    std::vector<std::string> &fileNames)
{
    return CallService(&IInstalld::GetNativeLibraryFileNames, filePath, cpuAbi, fileNames);
}

ErrCode InstalldClient::VerifyCodeSignature(const CodeSignatureParam &codeSignatureParam)
{
    if (codeSignatureParam.modulePath.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::VerifyCodeSignature, codeSignatureParam);
}

ErrCode InstalldClient::CheckEncryption(const CheckEncryptionParam &checkEncryptionParam, bool &isEncryption)
{
    if (checkEncryptionParam.modulePath.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::CheckEncryption, checkEncryptionParam, isEncryption);
}

ErrCode InstalldClient::MoveModuleSoFilesToRealPath(const std::string &bundleName, uint32_t versionCode,
    const std::string &moduleName, const std::string &nativeLibraryPath)
{
    if (bundleName.empty() || moduleName.empty() || nativeLibraryPath.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    g_moveSoToRealPathCallCount++;
    if (g_moveSoToRealPathIpcRet != ERR_OK) {
        return g_moveSoToRealPathIpcRet;
    }
    return CallService(&IInstalld::MoveModuleSoFilesToRealPath, bundleName, versionCode, moduleName,
        nativeLibraryPath);
}

ErrCode InstalldClient::MoveHapSoFilesToRealPath(const std::string &bundleName, const std::string &moduleName,
    const std::string &nativeLibraryPath, bool isBundleUpdate, bool needDeleteOldLibraryPath)
{
    if (bundleName.empty() || moduleName.empty() || nativeLibraryPath.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    g_moveSoToRealPathCallCount++;
    if (g_moveSoToRealPathIpcRet != ERR_OK) {
        return g_moveSoToRealPathIpcRet;
    }
    return CallService(&IInstalld::MoveHapSoFilesToRealPath, bundleName, moduleName, nativeLibraryPath,
        isBundleUpdate, needDeleteOldLibraryPath);
}

ErrCode InstalldClient::ExtractDriverSoFiles(const std::string &srcPath,
    const std::unordered_multimap<std::string, std::string> &dirMap)
{
    if (srcPath.empty() || dirMap.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractDriverSoFiles, srcPath, dirMap);
}

ErrCode InstalldClient::ExtractDriverKoFiles(const ExtractParam &extractParam,
    const std::unordered_multimap<std::string, std::string> &dirMap)
{
    if (extractParam.srcPath.empty() || dirMap.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractDriverKoFiles, extractParam, dirMap);
}

ErrCode InstalldClient::ExtractEncryptedSoFiles(const std::string &hapPath, const std::string &realSoFilesPath,
    const std::string &cpuAbi, const std::string &tmpSoPath, int32_t uid)
{
    if (hapPath.empty() || tmpSoPath.empty() || cpuAbi.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::ExtractEncryptedSoFiles, hapPath, realSoFilesPath, cpuAbi, tmpSoPath, uid);
}

ErrCode InstalldClient::VerifyCodeSignatureForHap(const CodeSignatureParam &codeSignatureParam)
{
    // stub knob: see g_sharedHspSaveStubRet (normal-flow shared install tests)
    if (g_sharedHspSaveStubRet >= 0) {
        return g_sharedHspSaveStubRet;
    }
    if (codeSignatureParam.modulePath.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::VerifyCodeSignatureForHap, codeSignatureParam);
}

ErrCode InstalldClient::DeliverySignProfile(const std::string &bundleName, int32_t profileBlockLength,
    const unsigned char *profileBlock, int32_t sessionId)
{
    if (bundleName.empty() || profileBlock == nullptr) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::DeliverySignProfile, bundleName, profileBlockLength, profileBlock,
        sessionId);
}

ErrCode InstalldClient::RemoveSignProfile(const std::string &bundleName)
{
    if (bundleName.empty()) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::RemoveSignProfile, bundleName);
}

ErrCode InstalldClient::AddCertAndEnableKey(const std::string &certPath, const std::string &certContent)
{
    if (certPath.empty() || certContent.empty()) {
        APP_LOGE("certPath or certContent is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::AddCertAndEnableKey, certPath, certContent);
}

ErrCode InstalldClient::GetEnterpriseCertInfo(const std::string &certPath, EnterpriseCertInfo &certInfo)
{
    if (certPath.empty() || certPath.size() > Constants::BMS_MAX_PATH_LENGTH) {
        APP_LOGE("cert path is empty or too long, size: %{public}zu", certPath.size());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::GetEnterpriseCertInfo, certPath, std::ref(certInfo));
}

ErrCode InstalldClient::SetEncryptionPolicy(const EncryptionParam &encryptionParam, std::string &keyId)
{
    if (encryptionParam.bundleName.empty() && encryptionParam.groupId.empty()) {
        APP_LOGE("bundleName is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    g_setEncryptionPolicyCallCount++;
    if (encryptionParam.encryptionDirType == EncryptionDirType::APP) {
        if (g_firstSetEncryptionPolicyBundleName.empty()) {
            g_firstSetEncryptionPolicyBundleName = encryptionParam.bundleName;
        }
        g_lastSetEncryptionPolicyBundleName = encryptionParam.bundleName;
    }
    keyId = "mockedKeyId";
    return ERR_OK;
}

ErrCode InstalldClient::RemoveExtensionDir(int32_t userId, const std::vector<std::string> &extensionBundleDirs)
{
    if (extensionBundleDirs.empty() || userId < 0) {
        APP_LOGE("extensionBundleDirs is empty or userId is invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::RemoveExtensionDir, userId, extensionBundleDirs);
}

ErrCode InstalldClient::IsExistExtensionDir(int32_t userId, const std::string &extensionBundleDir, bool &isExist)
{
    if (extensionBundleDir.empty() || userId < 0) {
        APP_LOGE("extensionBundleDir is empty or userId is invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::IsExistExtensionDir, userId, extensionBundleDir, isExist);
}

ErrCode InstalldClient::CreateExtensionDataDir(const CreateDirParam &createDirParam)
{
    if (createDirParam.bundleName.empty() || createDirParam.userId < 0
        || createDirParam.uid < 0 || createDirParam.gid < 0 || createDirParam.extensionDirs.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::CreateExtensionDataDir, createDirParam);
}

ErrCode InstalldClient::CreatePrintServiceDir(const std::string &bundleName, int32_t userId,
    int32_t appIndex, int32_t appUid)
{
    if (bundleName.empty() || userId < 0 || appIndex < 0 || appUid < 0) {
        APP_LOGE("invalid params");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::CreatePrintServiceDir, bundleName, userId, appIndex, appUid);
}

ErrCode InstalldClient::DeleteEncryptionKeyId(const EncryptionParam &encryptionParam)
{
    if (encryptionParam.bundleName.empty() && encryptionParam.groupId.empty()) {
        APP_LOGE("param error");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::DeleteEncryptionKeyId, encryptionParam);
}

bool InstalldClient::StartInstalldService()
{
    return GetInstalldProxy() != nullptr;
}

ErrCode InstalldClient::GetExtensionSandboxTypeList(std::vector<std::string> &typeList)
{
    return CallService(&IInstalld::GetExtensionSandboxTypeList, typeList);
}

ErrCode InstalldClient::AddUserDirDeleteDfx(int32_t userId)
{
    return CallService(&IInstalld::AddUserDirDeleteDfx, userId);
}

ErrCode InstalldClient::MigrateData(const std::vector<std::string> &sourcePaths, const std::string &destinationPath)
{
    if (sourcePaths.empty()) {
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_INVALID;
    }
    if (destinationPath.empty()) {
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_DESTINATION_PATH_INVALID;
    }
    return CallService(&IInstalld::MigrateData, sourcePaths, destinationPath);
}

ErrCode InstalldClient::GetDiskUsageFromPath(const std::vector<std::string> &path, const std::string &bundleName,
    BundleDirScene scene, int64_t &statSize, int64_t timeoutMs)
{
    if (path.empty()) {
        APP_LOGE("path is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::GetDiskUsageFromPath, path, bundleName, scene, statSize, timeoutMs);
}

ErrCode InstalldClient::MoveHapToCodeDir(const std::string &originPath, const std::string &targetPath)
{
    if (originPath.empty() || targetPath.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::MoveHapToCodeDir, originPath, targetPath);
}

ErrCode InstalldClient::MovePluginHspToCodeDir(const std::string &hostBundleName,
    const std::string &pluginBundleName, const std::string &moduleName, const std::string &sourceHspPath)
{
    if (hostBundleName.empty() || pluginBundleName.empty() || moduleName.empty() || sourceHspPath.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::MovePluginHspToCodeDir, hostBundleName, pluginBundleName, moduleName,
        sourceHspPath);
}

ErrCode InstalldClient::MoveSharedHspToCodeDir(const std::string &bundleName, const std::string &moduleName,
    const std::string &sourceHspPath, uint32_t versionCode)
{
    // stub knob: see g_sharedHspSaveStubRet (normal-flow shared install tests)
    if (g_sharedHspSaveStubRet >= 0) {
        return g_sharedHspSaveStubRet;
    }
    if (bundleName.empty() || moduleName.empty() || sourceHspPath.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return CallService(&IInstalld::MoveSharedHspToCodeDir, bundleName, moduleName, sourceHspPath, versionCode);
}

ErrCode InstalldClient::CreateDataGroupDirs(const std::vector<CreateDirParam> &params)
{
    if (params.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::CreateDataGroupDirs, params);
}

ErrCode InstalldClient::DeleteDataGroupDirs(const std::vector<std::string> &uuidList, int32_t userId)
{
    if (uuidList.empty() || userId < 0) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::DeleteDataGroupDirs, uuidList, userId);
}

ErrCode InstalldClient::LoadInstalls()
{
    return CallService(&IInstalld::LoadInstalls);
}

ErrCode InstalldClient::ClearDir(const std::string &dir, BundleDirScene scene)
{
    return CallService(&IInstalld::ClearDir, dir, scene);
}

ErrCode InstalldClient::HashSoFile(const std::string& soPath, uint32_t catchSoNum, uint64_t catchSoMaxSize,
    std::vector<std::string> &soName, std::vector<std::string> &soHash)
{
    return CallService(&IInstalld::HashSoFile, soPath, catchSoNum, catchSoMaxSize, soName, soHash);
}

ErrCode InstalldClient::HashFiles(const std::vector<std::string> &files, std::vector<std::string> &filesHash)
{
    return CallService(&IInstalld::HashFiles, files, filesHash);
}

ErrCode InstalldClient::RestoreconPath(const std::string &path, const std::string &bundleName, BundleDirScene scene)
{
    return CallService(&IInstalld::RestoreconPath, path, bundleName, scene);
}

ErrCode InstalldClient::ResetBmsDBSecurity()
{
    return CallService(&IInstalld::ResetBmsDBSecurity);
}

ErrCode InstalldClient::CopyPluginDirWhenUpdate(const std::string &bundleName)
{
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::CopyPluginDirWhenUpdate, bundleName);
}

ErrCode InstalldClient::ProcessBinFiles(const VerifyBinParam &verifyBinParam)
{
    g_processBinFilesCalled = true;
    g_lastVerifyBinParam = verifyBinParam;
    return CallService(&IInstalld::ProcessBinFiles, verifyBinParam);
}

ErrCode InstalldClient::DeleteCertAndRemoveKey(const std::vector<std::string> &certPaths)
{
    if (certPaths.empty() || certPaths.size() > ServiceConstants::MAX_ENTERPRISE_RESIGN_CERT_NUM) {
        APP_LOGE("certPaths is empty or exceed max cert num:%{public}zu", certPaths.size());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::DeleteCertAndRemoveKey, certPaths);
}

ErrCode InstalldClient::ExtractSkillsPackage(const SkillsPackageParam &param,
    std::vector<SkillsPackageInfo> &skillInfoList)
{
    return CallService(&IInstalld::ExtractSkillsPackage, param, skillInfoList);
}

ErrCode InstalldClient::GetTopNLargestItemsInAppDataDir(const std::string &bundleName, const int32_t appIndex,
    const int32_t userId, const int32_t timeout, std::string &largestItems)
{
    if (bundleName.empty()) {
        APP_LOGE("bundleName is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    // Opt-in test seam: only bms_app_data_monitor_test sets persist.bms.test.scan_app_data. When it
    // is on, return a fixed sample payload so the monitor's report path (per-scan report cap
    // counting + LARGE_FILES truncation) becomes reachable in unit tests. Every other test target
    // leaves it off and keeps observing the original CallService-failure behaviour.
    if (OHOS::system::GetBoolParameter(ServiceConstants::SCAN_APP_DATA_TEST_PARAM, false)) {
        largestItems = R"({"items":[{"path":"/data/app/el2/100/base/com.test/largest/a","size":2147483648},)"
            R"({"path":"/data/app/el2/100/base/com.test/largest/b","size":1073741824}]})";
        return ERR_OK;
    }
    return CallService(&IInstalld::GetTopNLargestItemsInAppDataDir, bundleName, appIndex, userId, timeout,
        largestItems);
}

ErrCode InstalldClient::GetAppDataFileCategoryStats(const std::string &bundleName, const int32_t appIndex,
    const int32_t userId, const int32_t timeout, std::string &extStatsJson)
{
    if (bundleName.empty()) {
        APP_LOGE_NOFUNC("bundleName is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    if (OHOS::system::GetBoolParameter(ServiceConstants::SCAN_FILE_CATEGORY_TEST_PARAM, false)) {
        extStatsJson = R"({"extensions":[)"
            R"({"extension":"so","totalSize":5242880,"dirs":[)"
            R"({"path":"/d**a/app/el2/100/base/com.test/files","size":3145728},)"
            R"({"path":"/d**a/app/el2/100/base/com.test/cache","size":2097152}]},)"
            R"({"extension":"json","totalSize":1048576,"dirs":[)"
            R"({"path":"/d**a/app/el2/100/base/com.test/data","size":1048576}]}]})";
        return ERR_OK;
    }
    return CallService(&IInstalld::GetAppDataFileCategoryStats, bundleName, appIndex, userId, timeout,
        extStatsJson);
}

// Sentinel sizes returned by the scan_file_category test seam below; each must stay distinct so a
// mis-wired output parameter would stand out when tests inspect the reported values.
namespace {
constexpr int64_t TEST_SEAM_CACHE_SIZE = 111;
constexpr int64_t TEST_SEAM_FILES_SIZE = 222;
constexpr int64_t TEST_SEAM_DATABASE_SIZE = 333;
}  // namespace

ErrCode InstalldClient::GetAppDataDirCategorySizes(const std::string &bundleName, const int32_t appIndex,
    const int32_t userId, const int32_t timeout,
    int64_t &cacheSize, int64_t &filesSize, int64_t &databaseSize)
{
    if (bundleName.empty()) {
        APP_LOGE_NOFUNC("GetDirCategorySizes: bundleName is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    // Opt-in test seam shared with GetAppDataFileCategoryStats: only bms_app_data_monitor_test sets
    // persist.bms.test.scan_file_category. Fixed sizes let the monitor's report path carry the three
    // INT64 fields in unit tests. Every other test target keeps the CallService-failure behaviour.
    if (OHOS::system::GetBoolParameter(ServiceConstants::SCAN_FILE_CATEGORY_TEST_PARAM, false)) {
        // Independent failure switch so a test can exercise the monitor's "sizes failed -> report
        // the event with zero sizes" path while the extension-stats seam still succeeds.
        if (OHOS::system::GetBoolParameter(ServiceConstants::SCAN_DIR_SIZES_FAIL_TEST_PARAM, false)) {
            return ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED;
        }
        cacheSize = TEST_SEAM_CACHE_SIZE;
        filesSize = TEST_SEAM_FILES_SIZE;
        databaseSize = TEST_SEAM_DATABASE_SIZE;
        return ERR_OK;
    }
    return CallService(&IInstalld::GetAppDataDirCategorySizes, bundleName, appIndex, userId, timeout,
        cacheSize, filesSize, databaseSize);
}

ErrCode InstalldClient::DeleteOldCacheFiles(
    const std::vector<std::string> &paths, const uint64_t cacheSize, uint64_t &cleanedSize)
{
    if (paths.empty()) {
        APP_LOGE("paths is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::DeleteOldCacheFiles, paths, cacheSize, cleanedSize);
}

ErrCode InstalldClient::GetCacheDiskUsageFromPath(const std::vector<std::string> &paths,
    int64_t &statSize, int64_t timeoutMs)
{
    if (paths.empty()) {
        APP_LOGE("paths is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::GetCacheDiskUsageFromPath, paths, statSize, timeoutMs);
}

void InstalldClient::OnLoadSystemAbilitySuccess(const sptr<IRemoteObject>& remoteObject) {}

ErrCode InstalldClient::ClearSessionProvisionCache(int32_t sessionId)
{
    // Counting stub for BundleSpmManager tests: under SPM OFF the facade short-circuits on
    // session id 0 before reaching here, so callers assert the count stays 0.
    g_clearSessionProvisionCacheCount++;
    return g_clearSessionProvisionCacheRet;
}

ErrCode InstalldClient::MigrateBundleDirsOwner(const CreateDirParam &createDirParam)
{
    g_migrateBundleDirsOwnerCallCount++;
    g_lastMigrateBundleDirsOwnerParam = createDirParam;
    if (!g_bootReconcileDataDir.empty() && g_migrateBundleDirsOwnerRet == ERR_OK) {
        g_bootReconcileDataDirUid = createDirParam.uid;
    }
    return g_migrateBundleDirsOwnerRet;
}

ErrCode InstalldClient::LinkDedupedSo(const std::string &bundleName, const std::string &libraryPath,
    const std::string &sha256, uint32_t &resultCode)
{
    g_linkDedupedSoCallCount++;
    g_lastLinkDedupedSoBundleName = bundleName;
    g_lastLinkDedupedSoLibraryPath = libraryPath;
    g_lastLinkDedupedSoSha256 = sha256;
    resultCode = g_linkDedupedSoResultCode;
    return g_linkDedupedSoIpcRet;
}

ErrCode InstalldClient::ResolveVnodePath(uint64_t vnode, std::string &path)
{
    if (vnode == 0) {
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    g_resolveVnodePathCallCount++;
    g_lastResolveVnodePathVnode = vnode;
    path = g_resolveVnodePathResult;
    return g_resolveVnodePathIpcRet;
}

void InstalldClient::OnLoadSystemAbilityFail() {}

ErrCode InstalldClient::CopyAbcFile(const std::string &bundleName, int32_t userId,
    const std::string &abcRelativePath)
{
    if (bundleName.empty() || abcRelativePath.empty()) {
        APP_LOGE("bundleName or abcRelativePath is empty");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    return CallService(&IInstalld::CopyAbcFile, bundleName, userId, abcRelativePath);
}

ErrCode InstalldClient::BundleInstallFinished(const std::string &bundleName)
{
    return CallService(&IInstalld::BundleInstallFinished, bundleName);
}

ErrCode InstalldClient::CreateReconcileCache(const ReconcileCacheParam &param)
{
    ErrCode ret = CallService(&IInstalld::CreateReconcileCache, param);
    // Record the write attempt at this client boundary (result included): the
    // host impl may reject it, but "the pipeline asked for a cache write with
    // these params" is the fact the VM-14 assertions check.
    ++g_createReconcileCacheCallCount;
    g_lastCreateReconcileCacheParam = param;
    g_lastCreateReconcileCacheRet = ret;
    return ret;
}

ErrCode InstalldClient::RemoveReconcileCache(const std::string &bundleName)
{
    if (bundleName.empty() || bundleName.size() > Constants::BMS_MAX_PATH_LENGTH) {
        APP_LOGE("bundleName is empty or too long, size: %{public}zu", bundleName.size());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    ErrCode ret = CallService(&IInstalld::RemoveReconcileCache, bundleName);
    ++g_removeReconcileCacheCallCount;
    g_lastRemoveReconcileCacheBundleName = bundleName;
    g_lastRemoveReconcileCacheRet = ret;
    return ret;
}

ErrCode InstalldClient::ParseReconcileCache(const std::string &bundleName,
    ReconcileCacheParam &param)
{
    if (bundleName.empty() || bundleName.size() > Constants::BMS_MAX_PATH_LENGTH) {
        APP_LOGE("bundleName is empty or too long, size: %{public}zu", bundleName.size());
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    // Test double form: record the transfer call and inject the armed result so the
    // BundleMgrHostImpl query tests stay independent of the real installd service.
    // v12: the armed ret IS the wire state — ERR_OK delivers the record param,
    // NOT_EXIST stands for the no-record state, anything else is a failure.
    g_parseReconcileCacheCalls.push_back(bundleName);
    if (g_parseReconcileCacheRet != ERR_OK) {
        return g_parseReconcileCacheRet;
    }
    param = g_parseReconcileCacheParam;
    return ERR_OK;
}

ErrCode InstalldClient::QueryAllReconcileCache(std::vector<ReconcileCacheParam> &params)
{
    // Test double form (v13): record the transfer call and inject the armed
    // list — ERR_OK delivers the records, anything else is the walk-level
    // failure. The skip-on-parse-failure semantics live installd-side.
    ++g_queryAllReconcileCacheCallCount;
    if (g_queryAllReconcileCacheRet != ERR_OK) {
        return g_queryAllReconcileCacheRet;
    }
    params = g_queryAllReconcileCacheResult;
    return ERR_OK;
}

int32_t GetQueryAllReconcileCacheCallCountForTest()
{
    return g_queryAllReconcileCacheCallCount;
}

void SetQueryAllReconcileCacheResultForTest(ErrCode ret, const std::vector<ReconcileCacheParam> &params)
{
    g_queryAllReconcileCacheRet = ret;
    g_queryAllReconcileCacheResult = params;
}

ErrCode InstalldClient::BatchCreateReconcileCache(const std::vector<ReconcileCacheParam> &params,
    int32_t &failedCount)
{
    // Mirror of the caller-side pre-check in InstalldProxy::BatchCreateReconcileCache:
    // the mock environment routes CallService to the local stub host, so the
    // real proxy (where an out-of-bound count is refused before the wire)
    // never executes here — without this mirror the batch-boundary contract
    // (invalid caller input, host never reached) is unobservable in tests.
    // Keep this mirror (branch, error code, failedCount=0) in sync when the
    // proxy-side pre-check changes: installd_proxy.cpp is the source of truth.
    failedCount = 0;
    int32_t count = static_cast<int32_t>(params.size());
    if (count < 0 || count > MAX_RECONCILE_CACHE_PARCEL_COUNT) {
        APP_LOGE("invalid reconcile cache count %{public}d", count);
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    // v15 batch create: forward through the in-process stub chain (client ->
    // local stub host via the IPC framework, no proxy and no parcel wire) so
    // the lifecycle observation holds — the mock host impl records the batch,
    // mirroring the single-record forwarding form; the per-record fan-out
    // lives installd-side.
    return CallService(&IInstalld::BatchCreateReconcileCache, params, std::ref(failedCount));
}
}  // namespace AppExecFwk
}  // namespace OHOS
