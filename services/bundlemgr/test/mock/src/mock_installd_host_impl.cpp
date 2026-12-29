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

#include "installd/installd_host_impl.h"

#include <cstdint>
#include <vector>

#include "app_log_wrapper.h"
#include "mock_installd_move_args.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
bool g_processBinFilesCalled = false;
VerifyBinParam g_lastVerifyBinParam;
bool g_migrateBundleDirsOwnerCalled = false;
CreateDirParam g_lastMigrateBundleDirsOwnerParam;
MockInstalldMoveArgs g_lastMoveArgs;

// Reconcile cache hook observability: the full call history is recorded (not
// only the last call) so multi-call assertions — e.g. the OTA rebuild walking
// every bundle — can verify each call independently (v11: one single shared
// copy per bundle, no user dimension).
struct MockReconcileCacheCall {
    ReconcileCacheParam param;  // CreateReconcileCache: the full record
    std::string bundleName;     // Remove/ParseReconcileCache: addressing name
    // Shared monotonic counter stamped on every recorded single-record op,
    // so assertions can order calls ACROSS the create/remove vectors (e.g.
    // the by-param version uninstall must Remove before it rebuilds with
    // Create).
    uint64_t seq = 0;
};
std::vector<MockReconcileCacheCall> g_createReconcileCacheCalls;
std::vector<MockReconcileCacheCall> g_removeReconcileCacheCalls;
std::vector<MockReconcileCacheCall> g_parseReconcileCacheCalls;
uint64_t g_reconcileCacheOpSeq = 0;
ErrCode g_mockReconcileCacheResult = ERR_OK;
// v13: batch query observability — call count plus an armable result list
// (per-file failure skipping is installd-side walk logic, outside this mock).
int32_t g_queryAllReconcileCacheCallCount = 0;
std::vector<ReconcileCacheParam> g_mockQueryAllReconcileCacheResult;
// v15: batch create observability — call count plus the full record list of
// every call (the OTA walk now hands the whole list over in one transfer).
int32_t g_batchCreateReconcileCacheCallCount = 0;
std::vector<std::vector<ReconcileCacheParam>> g_batchCreateReconcileCacheParams;
}  // namespace

void ResetMockInstalldReconcileCache()
{
    g_createReconcileCacheCalls.clear();
    g_removeReconcileCacheCalls.clear();
    g_parseReconcileCacheCalls.clear();
    g_reconcileCacheOpSeq = 0;
    g_mockReconcileCacheResult = ERR_OK;
    g_queryAllReconcileCacheCallCount = 0;
    g_mockQueryAllReconcileCacheResult.clear();
    g_batchCreateReconcileCacheCallCount = 0;
    g_batchCreateReconcileCacheParams.clear();
}

void SetMockReconcileCacheResult(ErrCode result)
{
    g_mockReconcileCacheResult = result;
}

int32_t GetMockInstalldCreateReconcileCacheCallCount()
{
    return static_cast<int32_t>(g_createReconcileCacheCalls.size());
}

bool GetMockInstalldCreateReconcileCacheCall(size_t index, ReconcileCacheParam &param)
{
    if (index >= g_createReconcileCacheCalls.size()) {
        return false;
    }
    param = g_createReconcileCacheCalls[index].param;
    return true;
}

bool GetMockInstalldCreateReconcileCacheCallSeq(size_t index, uint64_t &seq)
{
    if (index >= g_createReconcileCacheCalls.size()) {
        return false;
    }
    seq = g_createReconcileCacheCalls[index].seq;
    return true;
}

int32_t GetMockInstalldBatchCreateReconcileCacheCallCount()
{
    return g_batchCreateReconcileCacheCallCount;
}

int32_t GetMockInstalldBatchCreateReconcileCacheParamCount(size_t callIndex)
{
    if (callIndex >= g_batchCreateReconcileCacheParams.size()) {
        return -1;
    }
    return static_cast<int32_t>(g_batchCreateReconcileCacheParams[callIndex].size());
}

bool GetMockInstalldBatchCreateReconcileCacheParam(size_t callIndex, size_t paramIndex,
    ReconcileCacheParam &param)
{
    if (callIndex >= g_batchCreateReconcileCacheParams.size()) {
        return false;
    }
    const auto &params = g_batchCreateReconcileCacheParams[callIndex];
    if (paramIndex >= params.size()) {
        return false;
    }
    param = params[paramIndex];
    return true;
}

int32_t GetMockInstalldRemoveReconcileCacheCallCount()
{
    return static_cast<int32_t>(g_removeReconcileCacheCalls.size());
}

bool GetMockInstalldRemoveReconcileCacheCall(size_t index, std::string &bundleName)
{
    if (index >= g_removeReconcileCacheCalls.size()) {
        return false;
    }
    bundleName = g_removeReconcileCacheCalls[index].bundleName;
    return true;
}

bool GetMockInstalldRemoveReconcileCacheCallSeq(size_t index, uint64_t &seq)
{
    if (index >= g_removeReconcileCacheCalls.size()) {
        return false;
    }
    seq = g_removeReconcileCacheCalls[index].seq;
    return true;
}

void ResetMockInstalldMigrateBundleDirsOwnerParam()
{
    g_migrateBundleDirsOwnerCalled = false;
    g_lastMigrateBundleDirsOwnerParam = CreateDirParam();
}

bool GetMockInstalldMigrateBundleDirsOwnerParam(CreateDirParam &createDirParam)
{
    if (!g_migrateBundleDirsOwnerCalled) {
        return false;
    }
    createDirParam = g_lastMigrateBundleDirsOwnerParam;
    return true;
}

void ResetMockInstalldMoveArgs()
{
    g_lastMoveArgs = MockInstalldMoveArgs();
}

bool GetMockInstalldMoveArgs(MockInstalldMoveArgs &args)
{
    args = g_lastMoveArgs;
    return args.moveHapToInstallDirCalled || args.moveHapToTempDirCalled || args.renameDriverKoFileCalled ||
           args.renameDriverSoFileCalled || args.moveExtendResourceFileToTempDirCalled ||
           args.moveExtendResourceFileToInstallDirCalled || args.moveHspToInstallDirCalled ||
           args.moveAbcFileToRealDirCalled;
}

void ResetMockInstalldProcessBinFilesParam()
{
    g_processBinFilesCalled = false;
    g_lastVerifyBinParam = VerifyBinParam();
}

bool GetMockInstalldProcessBinFilesParam(VerifyBinParam &verifyBinParam)
{
    if (!g_processBinFilesCalled) {
        return false;
    }
    verifyBinParam = g_lastVerifyBinParam;
    return true;
}

InstalldHostImpl::InstalldHostImpl()
{
    APP_LOGI("installd service instance is created");
}

InstalldHostImpl::~InstalldHostImpl()
{
    APP_LOGI("installd service instance is destroyed");
}

ErrCode InstalldHostImpl::CreateBundleDir(
    const std::string &bundleName, BundleDirScene scene, const std::string &bundleDir)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractQuickFixRes(const std::string &bundleName, const std::string &moduleName,
    const std::string &hqfFilePath, bool needFakeDecompression)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractSoFiles(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, const std::string &cpuAbi, bool needFakeDecompression,
    bool isSystemApp, bool appendModuleName)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractArkProfile(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, int32_t userId)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractArkNative(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, const std::string &cpuAbi,
    bool needFakeDecompression, bool isSystemApp, int32_t userId)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractResourceFiles(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, bool needFakeDecompression, bool useNewCodeDir, bool useModuleTmp)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractResFileDir(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, bool needFakeDecompression, bool isSystemApp,
    bool useNewCodeDir, bool useModuleTmp, const bool hasBuildHash)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractHapModuleFiles(const HapModuleExtractParam &param)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractNPAPIPlugin(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, int32_t userId)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractHnpFilesByScene(const ExtractHnpFilesParam &extractHnpFilesParam)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractSharedModuleFiles(const ExtractModuleFilesParam &param)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ProcessBundleInstallNative(const InstallHnpParam &installHnpParam)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ProcessBundleUnInstallNative(const std::string &userId, const std::string &packageName)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::RenameModuleDir(
    const std::string &oldPath, const std::string &newPath, const std::string &bundleName, BundleDirScene scene)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::RenameModuleInstallDir(const std::string &bundleName, const std::string &moduleName)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::RenameLibsInstallDir(const std::string &bundleName)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::RenameSoInstallDir(const std::string &bundleName, const std::string &relativeSoPath)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::RenameBundleCodeDir(const std::string &bundleName, CodeDirRenameOp op)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::RenameSkillModuleInstallDir(const std::string &bundleName, const std::string &moduleName)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::RenameSkillModuleTempDir(const std::string &bundleName, const std::string &moduleName)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CreateBundleDataDir(const CreateDirParam &createDirParam)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CreateSharefilesDataDirEl2(const CreateDirParam &createDirParam)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CreateBundleDataDirWithVector(const std::vector<CreateDirParam> &createDirParams)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::RemoveBundleDataDir(
    const std::string &bundleName, const int userId, bool isAtomicService, const bool async)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::RemoveModuleDataDir(const std::string &ModuleDir, const int userid)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::RemoveDir(
    const std::string &dir, BundleDirScene scene, const std::string &bundleName, bool async)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetDiskUsageFromPath(const std::vector<std::string> &path, const std::string &bundleName,
    BundleDirScene scene, int64_t &statSize, int64_t timeoutMs)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CleanBundleDataDir(const std::string &dataDir, const std::string &bundleName, int32_t userId)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CleanBundleDirs(const std::vector<std::string> &dirs, bool keepParent,
    const std::string &bundleName, BundleDirScene scene)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CleanBundleDataDirByName(const std::string &bundleName, const int userid,
    const int appIndex, const bool isAtomicService)
{
    return ERR_OK;
}

std::string InstalldHostImpl::GetBundleDataDir(const std::string &el, const int userid) const
{
    return "";
}

ErrCode InstalldHostImpl::GetBundleInodeCount(int32_t uid, uint64_t &inodeCount,
    const std::string &bundleName, const int32_t userId, const int32_t appIndex)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetBundleStats(
    const std::string &bundleName, const int32_t userId, std::vector<int64_t> &bundleStats,
    const std::unordered_set<int32_t> &uids, const int32_t appIndex, const uint32_t statFlag,
    const std::vector<std::string> &moduleNameList, int64_t *inodeCount)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::BatchGetBundleStats(const std::vector<std::string> &bundleNames,
    const std::unordered_map<std::string, std::unordered_set<int32_t>> &uidMap,
    std::vector<BundleStorageStats> &bundleStats, const int32_t userId)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetAllBundleStats(std::vector<int64_t> &bundleStats,
    const std::vector<int32_t> &uids, const std::vector<std::string> &bundleNames,
    const int32_t userId)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::SetFileConForce(const std::vector<std::string> &paths, const CreateDirParam &createDirParam)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::StopSetFileCon(const CreateDirParam &createDirParam, int32_t reason)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::SetDirApl(const std::string &dir, const std::string &bundleName, const std::string &apl,
    bool isPreInstallApp, bool debug, int32_t uid)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::SetDirsApl(const CreateDirParam &createDirParam, bool isExtensionDir)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::SetArkStartupCacheApl(const std::string &bundleName, const std::string &dir)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetBundleCachePath(const std::string &dir, std::vector<std::string> &cachePath)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ScanDir(
    const std::string &dir, ScanMode scanMode, ResultMode resultMode, std::vector<std::string> &paths)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::MoveHapToInstallDir(const MoveHapToInstallDirParam &moveHapToInstallDirParam)
{
    g_lastMoveArgs.moveHapToInstallDirCalled = true;
    g_lastMoveArgs.moveHapToInstallDirParam = moveHapToInstallDirParam;
    return ERR_OK;
}

ErrCode InstalldHostImpl::MoveHapToTempDir(const std::string &bundleName, const std::string &hapFileName,
    int32_t hapIndex)
{
    g_lastMoveArgs.moveHapToTempDirCalled = true;
    g_lastMoveArgs.tempDirBundleName = bundleName;
    g_lastMoveArgs.tempDirHapFileName = hapFileName;
    g_lastMoveArgs.tempDirHapIndex = hapIndex;
    return ERR_OK;
}

ErrCode InstalldHostImpl::RenameDriverKoFile(const std::string &bundleName, const std::string &moduleName,
    const std::string &fileName)
{
    g_lastMoveArgs.renameDriverKoFileCalled = true;
    g_lastMoveArgs.koBundleName = bundleName;
    g_lastMoveArgs.koModuleName = moduleName;
    g_lastMoveArgs.koFileName = fileName;
    return ERR_OK;
}

ErrCode InstalldHostImpl::RenameDriverSoFile(const std::string &bundleName, const std::string &moduleName,
    const std::string &fileName, const std::string &driverDir)
{
    g_lastMoveArgs.renameDriverSoFileCalled = true;
    g_lastMoveArgs.soBundleName = bundleName;
    g_lastMoveArgs.soModuleName = moduleName;
    g_lastMoveArgs.soFileName = fileName;
    g_lastMoveArgs.soDriverDir = driverDir;
    return ERR_OK;
}

ErrCode InstalldHostImpl::MoveExtendResourceFileToTempDir(const std::string &bundleName,
    const std::string &srcFilePath)
{
    g_lastMoveArgs.moveExtendResourceFileToTempDirCalled = true;
    g_lastMoveArgs.toTempDirBundleName = bundleName;
    g_lastMoveArgs.toTempDirSrcFilePath = srcFilePath;
    return ERR_OK;
}

ErrCode InstalldHostImpl::MoveExtendResourceFileToInstallDir(const std::string &bundleName,
    const std::string &moduleName, const std::string &tempFileName)
{
    g_lastMoveArgs.moveExtendResourceFileToInstallDirCalled = true;
    g_lastMoveArgs.toInstallDirBundleName = bundleName;
    g_lastMoveArgs.toInstallDirModuleName = moduleName;
    g_lastMoveArgs.toInstallDirTempFileName = tempFileName;
    return ERR_OK;
}

ErrCode InstalldHostImpl::MoveHspToInstallDir(const std::string &bundleName, const std::string &moduleName,
    uint32_t versionCode, bool isEscape)
{
    g_lastMoveArgs.moveHspToInstallDirCalled = true;
    g_lastMoveArgs.hspBundleName = bundleName;
    g_lastMoveArgs.hspModuleName = moduleName;
    g_lastMoveArgs.hspVersionCode = versionCode;
    g_lastMoveArgs.hspIsEscape = isEscape;
    return ERR_OK;
}

ErrCode InstalldHostImpl::MoveAbcFileToRealDir(const std::string &bundleName, const std::string &abcRelativePath)
{
    g_lastMoveArgs.moveAbcFileToRealDirCalled = true;
    g_lastMoveArgs.abcBundleName = bundleName;
    g_lastMoveArgs.abcRelativePath = abcRelativePath;
    return ERR_OK;
}

ErrCode InstalldHostImpl::BackupSandboxDir(int32_t userId, const std::string &sandboxDir)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::RecoverSandboxDir(int32_t userId, const std::string &sandboxDir)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::DeleteSandboxDir(int32_t userId, const std::string &sandboxDir)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::DeleteBackupSandboxDir(int32_t userId, const std::string &sandboxDir)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopySharedHsp(const std::string &bundleName, const std::string &moduleName,
    const std::string &sourceHspPath, uint32_t versionCode, const std::string &sourceSignaturePath)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyServiceHsp(const std::string &bundleName, const std::string &moduleName,
    const std::string &sourceHspPath, uint32_t versionCode)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopySkillHsp(const std::string &bundleName, const std::string &moduleName,
    const std::string &hspFileName, const std::string &sourceTempDir, bool isUpdate)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyPluginHsp(const std::string &hostBundleName, const std::string &bundleName,
    const std::string &moduleName, const std::string &sourceHspPath, const std::string &sourceSignaturePath)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyHapToInstallPath(const CopyHapToInstallPathParam &copyHapToInstallPathParam)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::Mkdir(const std::string &dir, const int32_t mode, const int32_t uid, const int32_t gid,
    const CreateDirParam &createDirParam)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetFileStat(const std::string &file, BundleDirScene scene, FileStat &fileStat)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ChangeFileStat(const std::string &file, FileStat &fileStat, BundleDirScene scene)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractDiffFiles(const std::string &filePath, const std::string &targetPath,
    const std::string &cpuAbi)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ApplyDiffPatch(const std::string &oldSoPath, const std::string &diffFilePath,
    const std::string &newSoPath, int32_t uid)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::IsExistDir(const std::string &dir, bool &isExist)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::IsExistFile(const std::string &path, bool &isExist)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::IsExistApFile(const std::string &path, bool &isExist)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::IsDirEmpty(const std::string &dir, bool &isDirEmpty)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ObtainQuickFixFileDir(const std::string &dir, std::vector<std::string> &dirVec)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyFiles(const std::string &sourceDir, const std::string &destinationDir,
    const std::string &bundleName, BundleDirScene scene)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyHqfFile(const std::string &bundleName, const std::string &moduleName,
    const std::string &hqfSourceRelativePath, uint32_t versionCode, const QuickFixTargetParam &targetParam)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyExtendResourceFile(const std::string &bundleName, const std::string &moduleName)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyExtendProfileFile(
    const std::string &bundleName, const std::string &profileSourceRelativePath, bool isUpdate)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractQuickFixSoFile(const std::string &bundleName, const std::string &hqfFilePath,
    const std::string &nativeLibraryPath, const std::string &cpuAbi, bool isReplace, int32_t versionCode,
    const std::string &targetPathSuffix)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractPluginModuleFiles(const ExtractModuleFilesParam &param)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractServiceModuleFiles(const ExtractModuleFilesParam &param)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyApFile(const std::string &bundleName, const std::string &moduleName, int32_t userId)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyHapToTempPath(const std::string &bundleName, const std::string &hapRealPath,
    const std::string &tempDirName, const std::string &hapFileName)
{
    return ERR_OK;
}
ErrCode InstalldHostImpl::ExecuteAOT(const AOTArgs &aotArgs, std::vector<uint8_t> &pendSignData)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::PendSignAOT(const std::string &anFileName, const std::vector<uint8_t> &signData)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::StopAOT()
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::DeleteUninstallTmpDirs(const std::vector<std::string> &dirs)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetNativeLibraryFileNames(const std::string &filePath, const std::string &cpuAbi,
    std::vector<std::string> &fileNames)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::VerifyCodeSignature(const CodeSignatureParam &codeSignatureParam)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CheckEncryption(const CheckEncryptionParam &checkEncryptionParam, bool &isEncryption)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::MoveFiles(const std::string &srcDir, const std::string &desDir,
    const std::string &bundleName, BundleDirScene scene)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::MoveModuleSoFilesToRealPath(const std::string &bundleName, uint32_t versionCode,
    const std::string &moduleName, const std::string &nativeLibraryPath)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::MoveHapSoFilesToRealPath(const std::string &bundleName, const std::string &moduleName,
    const std::string &nativeLibraryPath, bool isBundleUpdate, bool needDeleteOldLibraryPath)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractDriverSoFiles(const std::string &srcPath,
    const std::unordered_multimap<std::string, std::string> &dirMap)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractEncryptedSoFiles(const std::string &hapPath, const std::string &realSoFilesPath,
    const std::string &cpuAbi, const std::string &tmpSoPath, int32_t uid)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractDriverKoFiles(const ExtractParam &extractParam,
    const std::unordered_multimap<std::string, std::string> &dirMap)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::VerifyCodeSignatureForHap(const CodeSignatureParam &codeSignatureParam)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::DeliverySignProfile(const std::string &bundleName, int32_t profileBlockLength,
    const unsigned char *profileBlock, int32_t sessionId)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::RemoveSignProfile(const std::string &bundleName)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::AddCertAndEnableKey(const std::string &certPath, const std::string &certContent)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetEnterpriseCertInfo(const std::string &certPath, EnterpriseCertInfo &certInfo)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::SetEncryptionPolicy(const EncryptionParam &encryptionParam, std::string &keyId)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::DeleteEncryptionKeyId(const EncryptionParam &encryptionParam)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::RemoveExtensionDir(int32_t userId, const std::vector<std::string> &extensionBundleDirs)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::IsExistExtensionDir(int32_t userId, const std::string &extensionBundleDir, bool &isExist)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CreateExtensionDataDir(const CreateDirParam &createDirParam)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetExtensionSandboxTypeList(std::vector<std::string> &typeList)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CreatePrintServiceDir(const std::string &bundleName, int32_t userId,
    int32_t appIndex, int32_t appUid)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::MigrateData(const std::vector<std::string> &sourcePaths, const std::string &destinationPath)
{
    if (sourcePaths.empty()) {
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_INVALID;
    }
    if (destinationPath.empty()) {
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_DESTINATION_PATH_INVALID;
    }
    return ERR_OK;
}

ErrCode InstalldHostImpl::AddUserDirDeleteDfx(int32_t userId)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::MoveHapToCodeDir(const std::string &originPath, const std::string &targetPath)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::MoveSharedHspToCodeDir(const std::string &bundleName, const std::string &moduleName,
    const std::string &sourceHspPath, uint32_t versionCode)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::MovePluginHspToCodeDir(const std::string &hostBundleName,
    const std::string &pluginBundleName, const std::string &moduleName, const std::string &sourceHspPath)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CreateDataGroupDirs(const std::vector<CreateDirParam> &params)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::DeleteDataGroupDirs(const std::vector<std::string> &uuidList, int32_t userId)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ClearDir(const std::string &dir, BundleDirScene scene)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::HashSoFile(const std::string& soPath, uint32_t catchSoNum, uint64_t catchSoMaxSize,
    std::vector<std::string> &soName, std::vector<std::string> &soHash)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::HashFiles(const std::vector<std::string> &files, std::vector<std::string> &filesHash)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::RestoreconPath(const std::string &path, const std::string &bundleName, BundleDirScene scene)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ResetBmsDBSecurity()
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyPluginDirWhenUpdate(const std::string &bundleName)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::DeleteCertAndRemoveKey(const std::vector<std::string> &certPaths)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CheckExternalSourcePluginSwitch(int32_t &outSwitchStatus)
{
    outSwitchStatus = 0;
    return ERR_OK;
}

ErrCode InstalldHostImpl::CheckHspPluginCertValidity(const std::string &bundleName, int32_t sessionId)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ProcessBinFiles(const VerifyBinParam &verifyBinParam)
{
    g_processBinFilesCalled = true;
    g_lastVerifyBinParam = verifyBinParam;
    return ERR_OK;
}

ErrCode InstalldHostImpl::ExtractSkillsPackage(const SkillsPackageParam &param,
    std::vector<SkillsPackageInfo> &skillInfoList)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetTopNLargestItemsInAppDataDir(const std::string &bundleName, const int32_t appIndex,
    const int32_t userId, const int32_t timeout, std::string &largestItems)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetAppDataFileCategoryStats(const std::string &bundleName, const int32_t appIndex,
    const int32_t userId, const int32_t timeout, std::string &categoryStatsJson)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetAppDataDirCategorySizes(const std::string &bundleName, const int32_t appIndex,
    const int32_t userId, const int32_t timeout,
    int64_t &cacheSize, int64_t &filesSize, int64_t &databaseSize)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::DeleteOldCacheFiles(
    const std::vector<std::string> &paths, const uint64_t cacheSize, uint64_t &cleanedSize)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CopyPgoFile(const std::string &bundleName, const std::string &moduleName,
    const std::string &pgoFileName, const std::string &pgoFileDir, int32_t userId)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::ClearSessionProvisionCache(int32_t sessionId)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::MigrateBundleDirsOwner(const CreateDirParam &createDirParam)
{
    g_migrateBundleDirsOwnerCalled = true;
    g_lastMigrateBundleDirsOwnerParam = createDirParam;
    return ERR_OK;
}

ErrCode InstalldHostImpl::GetCacheDiskUsageFromPath(const std::vector<std::string> &paths,
    int64_t &statSize, int64_t timeoutMs)
{
    return ERR_OK;
}
ErrCode InstalldHostImpl::CopyAbcFile(const std::string &bundleName, int32_t userId,
    const std::string &abcRelativePath)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::CheckAppSideLoadingAsync(int32_t userId)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::BundleInstallFinished(const std::string &bundleName)
{
    return ERR_OK;
}

ErrCode InstalldHostImpl::LinkDedupedSo(const std::string &bundleName, const std::string &libraryPath,
    const std::string &sha256, uint32_t &resultCode)
{
    resultCode = 0;
    return ERR_OK;
}

ErrCode InstalldHostImpl::CreateReconcileCache(const ReconcileCacheParam &param)
{
    MockReconcileCacheCall call;
    call.param = param;
    call.seq = g_reconcileCacheOpSeq++;
    g_createReconcileCacheCalls.push_back(call);
    return g_mockReconcileCacheResult;
}

ErrCode InstalldHostImpl::RemoveReconcileCache(const std::string &bundleName)
{
    MockReconcileCacheCall call;
    call.bundleName = bundleName;
    call.seq = g_reconcileCacheOpSeq++;
    g_removeReconcileCacheCalls.push_back(call);
    return g_mockReconcileCacheResult;
}

ErrCode InstalldHostImpl::ParseReconcileCache(const std::string &bundleName,
    ReconcileCacheParam &param)
{
    MockReconcileCacheCall call;
    call.bundleName = bundleName;
    call.seq = g_reconcileCacheOpSeq++;
    g_parseReconcileCacheCalls.push_back(call);
    param = ReconcileCacheParam();
    return g_mockReconcileCacheResult;
}

ErrCode InstalldHostImpl::QueryAllReconcileCache(std::vector<ReconcileCacheParam> &params)
{
    // v13 batch query: record the call, hand back the armed list on success
    // (the walk itself is real installd code, never this mock).
    ++g_queryAllReconcileCacheCallCount;
    if (g_mockReconcileCacheResult != ERR_OK) {
        return g_mockReconcileCacheResult;
    }
    params = g_mockQueryAllReconcileCacheResult;
    return ERR_OK;
}

ErrCode InstalldHostImpl::BatchCreateReconcileCache(const std::vector<ReconcileCacheParam> &params,
    int32_t &failedCount)
{
    // v15 batch create: record the call plus the whole record list (the
    // per-record fan-out is real installd-side logic, never this mock). The
    // armed result knob drives the return code — a non-ERR_OK arm means the
    // transfer itself failed (failedCount is left untouched, mirroring the
    // real host, which only writes it on success).
    ++g_batchCreateReconcileCacheCallCount;
    g_batchCreateReconcileCacheParams.push_back(params);
    if (g_mockReconcileCacheResult != ERR_OK) {
        return g_mockReconcileCacheResult;
    }
    failedCount = 0;
    return ERR_OK;
}

// ResolveVnodePath is the privileged installd-side path resolution used only by
// the FS_VERITY_ERROR auto-recover flow (ExecuteRecoverMgr). The 4 test targets
// that link this mock (bms_cache_file_test / bms_bundle_navigation_test /
// bms_install_daemon_test / bms_extend_resource_manager_test) never drive that
// flow, so a no-op stub suffices to satisfy the InstalldHostImpl vtable added
// when ResolveVnodePath was declared as a non-inline override. The actual
// vnode-resolution behavior is unit-tested at the InstalldClient layer via the
// separate mock knobs in mock/src/installd_client.cpp.
ErrCode InstalldHostImpl::ResolveVnodePath(uint64_t vnode, std::string &path)
{
    path.clear();
    return ERR_OK;
}

int32_t GetMockInstalldQueryAllReconcileCacheCallCount()
{
    return g_queryAllReconcileCacheCallCount;
}

void SetMockInstalldQueryAllReconcileCacheResult(const std::vector<ReconcileCacheParam> &params)
{
    g_mockQueryAllReconcileCacheResult = params;
}
}  // namespace AppExecFwk
}  // namespace OHOS
