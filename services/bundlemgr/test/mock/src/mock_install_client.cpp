/*
 * Copyright (c) 2023-2026 Huawei Device Co., Ltd.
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
#include "mock_enterprise_cert_record.h"

namespace OHOS {
namespace AppExecFwk {
int32_t retIndex = 0;
std::vector<int32_t> retList = {};
bool g_isDir = false;
ErrCode g_errCode = ERR_OK;
bool g_vectorEmpty = true;
// LinkDedupedSo knobs: call count, captured last params, installd IPC ret
// and the injected musl result code. Internal linkage: another mock used by
// other suites defines the same knob names; test files arm them via the
// *ForTest accessors below, never extern.
static int32_t g_linkDedupedSoCallCount = 0;
static int32_t g_linkDedupedSoIpcRet = ERR_OK;
static uint32_t g_linkDedupedSoResultCode = 0;
namespace {
std::string g_lastLinkDedupedSoBundleName;
std::string g_lastLinkDedupedSoLibraryPath;
std::string g_lastLinkDedupedSoSha256;
}
ErrCode g_testErrCode = ERR_OK;
uint64_t g_inodeCount = 0;
std::vector<std::string> g_addedCertPaths = {};
std::vector<std::string> g_addedCertContents = {};
std::vector<std::string> g_deletedCertPaths = {};
// Return sequence dedicated to AddCertAndEnableKey (not the shared retList).
std::vector<int32_t> g_addCertRetList = {};
int32_t g_addCertRetIndex = 0;

void ClearCertRecordForTest()
{
    g_addedCertPaths.clear();
    g_addedCertContents.clear();
    g_deletedCertPaths.clear();
}

void SetAddCertRetListForTest(const std::vector<int32_t> &list)
{
    g_addCertRetList = list;
    g_addCertRetIndex = 0;
}

void SetTestReturnValue(const std::vector<int32_t> &list)
{
    retList = list;
    retIndex = 0;
}

void SetInodeCountValue(uint64_t count, uint32_t value)
{
    g_inodeCount = count;
    g_testErrCode = value;
}

void SetIsDirForTest(bool value)
{
    g_isDir = value;
}

void SetErrCodeForTest(ErrCode value)
{
    g_errCode = value;
}

void SetVectorEmptyForTest(bool value)
{
    g_vectorEmpty = value;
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

ErrCode InstalldClient::CreateBundleDir(
    const std::string &bundleName, BundleDirScene scene, const std::string &bundleDir)
{
    return 0;
}

ErrCode InstalldClient::ExtractHapModuleFiles(const HapModuleExtractParam &param)
{
    return 0;
}

ErrCode InstalldClient::ExtractQuickFixSoFile(const std::string &bundleName, const std::string &hqfFilePath,
    const std::string &nativeLibraryPath, const std::string &cpuAbi, bool isReplace, int32_t versionCode,
    const std::string &targetPathSuffix)
{
    return 0;
}

ErrCode InstalldClient::ExtractQuickFixRes(const std::string &bundleName, const std::string &moduleName,
    const std::string &hqfFilePath, bool needFakeDecompression)
{
    return 0;
}

ErrCode InstalldClient::ExtractSoFiles(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, const std::string &cpuAbi, bool needFakeDecompression,
    bool isSystemApp, bool appendModuleName)
{
    return 0;
}

ErrCode InstalldClient::ExtractPluginModuleFiles(const ExtractModuleFilesParam &param)
{
    return 0;
}

ErrCode InstalldClient::ExtractServiceModuleFiles(const ExtractModuleFilesParam &param)
{
    return 0;
}

ErrCode InstalldClient::CopyApFile(const std::string &bundleName, const std::string &moduleName, int32_t userId)
{
    return 0;
}

ErrCode InstalldClient::CopyHapToTempPath(const std::string &bundleName, const std::string &hapRealPath,
    const std::string &tempDirName, const std::string &hapFileName)
{
    return 0;
}

ErrCode InstalldClient::ExtractArkProfile(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, int32_t userId)
{
    return 0;
}

ErrCode InstalldClient::ExtractArkNative(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, const std::string &cpuAbi,
    bool needFakeDecompression, bool isSystemApp, int32_t userId)
{
    return 0;
}

ErrCode InstalldClient::ExtractResourceFiles(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, bool needFakeDecompression, bool useNewCodeDir, bool useModuleTmp)
{
    return 0;
}

ErrCode InstalldClient::ExtractResFileDir(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, bool needFakeDecompression, bool isSystemApp,
    bool useNewCodeDir, bool useModuleTmp, const bool hasBuildHash)
{
    return 0;
}

ErrCode InstalldClient::ExtractNPAPIPlugin(const std::string &bundleName, const std::string &moduleName,
    const std::string &hapFilePath, int32_t userId)
{
    return 0;
}

ErrCode InstalldClient::ExtractSharedModuleFiles(const ExtractModuleFilesParam &param)
{
    return 0;
}

ErrCode InstalldClient::ExtractHnpFilesByScene(const ExtractHnpFilesParam &extractHnpFilesParam)
{
    return 0;
}

namespace {
// Capture knobs for ProcessBundleInstallNative (HNP install param
// assertions). Internal linkage only: the sibling mock installd_client.cpp
// used by other suites defines the same names; tests reach this state
// exclusively through the *ForTest accessors below.
bool g_processBundleInstallNativeCalled = false;
int32_t g_processBundleInstallNativeCallCount = 0;
InstallHnpParam g_lastInstallHnpParam;
}

void ResetProcessBundleInstallNativeParamForTest()
{
    g_processBundleInstallNativeCalled = false;
    g_processBundleInstallNativeCallCount = 0;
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

int32_t GetProcessBundleInstallNativeCallCountForTest()
{
    return g_processBundleInstallNativeCallCount;
}

ErrCode InstalldClient::ProcessBundleInstallNative(const InstallHnpParam &installHnpParam)
{
    g_processBundleInstallNativeCalled = true;
    ++g_processBundleInstallNativeCallCount;
    g_lastInstallHnpParam = installHnpParam;
    return 0;
}

ErrCode InstalldClient::ProcessBundleUnInstallNative(const std::string &userId, const std::string &packageName)
{
    return 0;
}

ErrCode InstalldClient::ExecuteAOT(const AOTArgs &aotArgs, std::vector<uint8_t> &pendSignData)
{
    return 0;
}

ErrCode InstalldClient::PendSignAOT(const std::string &anFileName, const std::vector<uint8_t> &signData)
{
    return 0;
}

ErrCode InstalldClient::StopAOT()
{
    return 0;
}

ErrCode InstalldClient::DeleteUninstallTmpDirs(const std::vector<std::string> &dirs)
{
    return ERR_OK;
}

ErrCode InstalldClient::RenameModuleDir(
    const std::string &oldPath, const std::string &newPath, const std::string &bundleName, BundleDirScene scene)
{
    return 0;
}

ErrCode InstalldClient::RenameModuleInstallDir(const std::string &bundleName, const std::string &moduleName)
{
    return 0;
}

ErrCode InstalldClient::RenameLibsInstallDir(const std::string &bundleName)
{
    return 0;
}

ErrCode InstalldClient::RenameSoInstallDir(const std::string &bundleName, const std::string &relativeSoPath)
{
    return 0;
}

ErrCode InstalldClient::RenameBundleCodeDir(const std::string &bundleName, CodeDirRenameOp op)
{
    return 0;
}

ErrCode InstalldClient::RenameSkillModuleInstallDir(const std::string &bundleName, const std::string &moduleName)
{
    return 0;
}

ErrCode InstalldClient::RenameSkillModuleTempDir(const std::string &bundleName, const std::string &moduleName)
{
    return 0;
}

ErrCode InstalldClient::CreateBundleDataDir(const CreateDirParam &createDirParam)
{
    return 0;
}

ErrCode InstalldClient::CreateBundleDataDirWithVector(const std::vector<CreateDirParam> &createDirParams)
{
    return ERR_OK;
}

ErrCode InstalldClient::RemoveBundleDataDir(
    const std::string &bundleName, const int32_t userId, bool isAtomicService, const bool async)
{
    if (bundleName.empty()) {
        return -1;
    }
    return 0;
}

ErrCode InstalldClient::RemoveModuleDataDir(const std::string &ModuleName, const int userid)
{
    return 0;
}

ErrCode InstalldClient::RemoveDir(
    const std::string &dir, BundleDirScene scene, const std::string &bundleName, bool async)
{
    if (dir.empty()) {
        return -1;
    }
    return 0;
}

ErrCode InstalldClient::GetDiskUsageFromPath(const std::vector<std::string> &path, const std::string &bundleName,
    BundleDirScene scene, int64_t &statSize, int64_t timeoutMs)
{
    return 0;
}

ErrCode InstalldClient::GetBundleInodeCount(int32_t uid, uint64_t &inodeCount,
    const std::string &bundleName, const int32_t userId, const int32_t appIndex)
{
    if (g_testErrCode != ERR_OK) {
        inodeCount = 0;
        return g_testErrCode;
    }
    inodeCount = g_inodeCount;
    return ERR_OK;
}

ErrCode InstalldClient::CleanBundleDataDir(const std::string &bundleDir, const std::string &bundleName, int32_t userId)
{
    return 0;
}

ErrCode InstalldClient::CleanBundleDirs(const std::vector<std::string> &dirs, bool keepParent,
    const std::string &bundleName, BundleDirScene scene)
{
    return 0;
}

ErrCode InstalldClient::CleanBundleDataDirByName(const std::string &bundleName, const int userid, const int appIndex,
    const bool isAtomicService)
{
    if (bundleName.empty()) {
        return -1;
    }
    return 0;
}

ErrCode InstalldClient::GetBundleStats(const std::string &bundleName, const int32_t userId,
    std::vector<int64_t> &bundleStats, const std::unordered_set<int32_t> &uids,
    const int32_t appIndex, const uint32_t statFlag, const std::vector<std::string> &moduleNameList,
    int64_t *inodeCount)
{
    return 0;
}

ErrCode InstalldClient::BatchGetBundleStats(const std::vector<std::string> &bundleNames,
    const std::unordered_map<std::string, std::unordered_set<int32_t>> &uidMap,
    std::vector<BundleStorageStats> &bundleStats, const int32_t userId)
{
    return 0;
}

ErrCode InstalldClient::GetAllBundleStats(std::vector<int64_t> &bundleStats, const std::vector<int32_t> &uids,
    const std::vector<std::string> &bundleNames, const int32_t userId)
{
    return 0;
}

ErrCode InstalldClient::LoadInstalls()
{
    return 0;
}

ErrCode InstalldClient::SetDirApl(const std::string &dir, const std::string &bundleName, const std::string &apl,
    bool isPreInstallApp, bool debug, int32_t uid)
{
    if (retIndex >= 0 && retIndex < static_cast<int32_t>(retList.size())) {
        return retList[retIndex++];
    }
    return 0;
}

ErrCode InstalldClient::SetDirsApl(const CreateDirParam &createDirParam, bool isExtensionDir)
{
    if (createDirParam.bundleName.empty() || createDirParam.userId < 0
        || createDirParam.uid < 0 || createDirParam.extensionDirs.empty()) {
        APP_LOGE("params are invalid");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }

    return 0;
}

ErrCode InstalldClient::SetArkStartupCacheApl(const std::string &bundleName, const std::string &dir)
{
    return 0;
}

ErrCode InstalldClient::GetBundleCachePath(const std::string &dir, std::vector<std::string> &cachePath)
{
    return 0;
}

void InstalldClient::ResetInstalldProxy()
{
    return;
}

sptr<IInstalld> InstalldClient::GetInstalldProxy()
{
    return nullptr;
}

ErrCode InstalldClient::ScanDir(
    const std::string &dir, ScanMode scanMode, ResultMode resultMode, std::vector<std::string> &paths)
{
    if (!g_vectorEmpty) {
        paths.emplace_back("");
    }
    return 0;
}

ErrCode InstalldClient::MoveHapToInstallDir(const MoveHapToInstallDirParam &moveHapToInstallDirParam)
{
    return 0;
}

ErrCode InstalldClient::MoveHapToTempDir(const std::string &bundleName, const std::string &hapFileName,
    int32_t hapIndex)
{
    return 0;
}

ErrCode InstalldClient::RenameDriverKoFile(const std::string &bundleName, const std::string &moduleName,
    const std::string &fileName)
{
    return 0;
}

ErrCode InstalldClient::RenameDriverSoFile(const std::string &bundleName, const std::string &moduleName,
    const std::string &fileName, const std::string &driverDir)
{
    return 0;
}

ErrCode InstalldClient::MoveExtendResourceFileToTempDir(const std::string &bundleName, const std::string &srcFilePath)
{
    return 0;
}

ErrCode InstalldClient::MoveExtendResourceFileToInstallDir(const std::string &bundleName,
    const std::string &moduleName, const std::string &tempFileName)
{
    return 0;
}

ErrCode InstalldClient::MoveHspToInstallDir(const std::string &bundleName, const std::string &moduleName,
    uint32_t versionCode, bool isEscape)
{
    return 0;
}

ErrCode InstalldClient::MoveAbcFileToRealDir(const std::string &bundleName, const std::string &abcRelativePath)
{
    return 0;
}

ErrCode InstalldClient::BackupSandboxDir(int32_t userId, const std::string &sandboxDir)
{
    return 0;
}

ErrCode InstalldClient::RecoverSandboxDir(int32_t userId, const std::string &sandboxDir)
{
    return 0;
}

ErrCode InstalldClient::DeleteSandboxDir(int32_t userId, const std::string &sandboxDir)
{
    return 0;
}

ErrCode InstalldClient::DeleteBackupSandboxDir(int32_t userId, const std::string &sandboxDir)
{
    return 0;
}

ErrCode InstalldClient::CopySharedHsp(const std::string &bundleName, const std::string &moduleName,
    const std::string &sourceHspPath, uint32_t versionCode, const std::string &sourceSignaturePath)
{
    return 0;
}

ErrCode InstalldClient::CopyServiceHsp(const std::string &bundleName, const std::string &moduleName,
    const std::string &sourceHspPath, uint32_t versionCode)
{
    return 0;
}

ErrCode InstalldClient::CopySkillHsp(const std::string &bundleName, const std::string &moduleName,
    const std::string &hspFileName, const std::string &sourceTempDir, bool isUpdate)
{
    return 0;
}

ErrCode InstalldClient::CopyPluginHsp(const std::string &hostBundleName, const std::string &bundleName,
    const std::string &moduleName, const std::string &sourceHspPath, const std::string &sourceSignaturePath)
{
    return 0;
}

ErrCode InstalldClient::CopyPgoFile(const std::string &bundleName, const std::string &moduleName,
    const std::string &pgoFileName, const std::string &pgoFileDir, int32_t userId)
{
    return 0;
}

ErrCode InstalldClient::CopyHapToInstallPath(const CopyHapToInstallPathParam &copyHapToInstallPathParam)
{
    return 0;
}

ErrCode InstalldClient::Mkdir(const std::string &dir, const int32_t mode, const int32_t uid, const int32_t gid,
    const CreateDirParam &createDirParam)
{
    if (retIndex >= 0 && retIndex < static_cast<int32_t>(retList.size())) {
        return retList[retIndex++];
    }
    return 0;
}

ErrCode InstalldClient::GetFileStat(const std::string &file, BundleDirScene scene, FileStat &fileStat)
{
    fileStat.isDir = g_isDir;
    return g_errCode;
}

ErrCode InstalldClient::ChangeFileStat(const std::string &file, FileStat &fileStat, BundleDirScene scene)
{
    return 0;
}

ErrCode InstalldClient::ExtractDiffFiles(
    const std::string &filePath, const std::string &targetPath, const std::string &cpuAbi)
{
    return 0;
}

ErrCode InstalldClient::ApplyDiffPatch(
    const std::string &oldSoPath, const std::string &diffFilePath, const std::string &newSoPath, int32_t uid)
{
    return 0;
}

ErrCode InstalldClient::IsExistDir(const std::string &dir, bool &isExist)
{
    if (retIndex >= 0 && retIndex < static_cast<int32_t>(retList.size())) {
        ErrCode ret = retList[retIndex++];
        if (retIndex >= 0 && retIndex < static_cast<int32_t>(retList.size())) {
            isExist = retList[retIndex++];
        }
        return ret;
    }
    return 0;
}

ErrCode InstalldClient::IsExistFile(const std::string &path, bool &isExist)
{
    return 0;
}

ErrCode InstalldClient::IsExistApFile(const std::string &path, bool &isExist)
{
    return 0;
}

ErrCode InstalldClient::IsDirEmpty(const std::string &dir, bool &isDirEmpty)
{
    return 0;
}

ErrCode InstalldClient::ObtainQuickFixFileDir(const std::string &dir, std::vector<std::string> &dirVec)
{
    return 0;
}

ErrCode InstalldClient::CopyFiles(const std::string &sourceDir, const std::string &destinationDir,
    const std::string &bundleName, BundleDirScene scene)
{
    return 0;
}

ErrCode InstalldClient::CopyHqfFile(const std::string &bundleName, const std::string &moduleName,
    const std::string &hqfSourceRelativePath, uint32_t versionCode, const QuickFixTargetParam &targetParam)
{
    return 0;
}

ErrCode InstalldClient::CopyExtendResourceFile(const std::string &bundleName, const std::string &moduleName)
{
    return 0;
}

ErrCode InstalldClient::CopyExtendProfileFile(
    const std::string &bundleName, const std::string &profileSourceRelativePath, bool isUpdate)
{
    return 0;
}

ErrCode InstalldClient::GetNativeLibraryFileNames(const std::string &filePath, const std::string &cpuAbi,
    std::vector<std::string> &fileNames)
{
    return 0;
}

ErrCode InstalldClient::VerifyCodeSignature(const CodeSignatureParam &codeSignatureParam)
{
    return ERR_OK;
}

ErrCode InstalldClient::CheckEncryption(const CheckEncryptionParam &checkEncryptionParam, bool &isEncryption)
{
    return ERR_OK;
}

ErrCode InstalldClient::MoveModuleSoFilesToRealPath(const std::string &bundleName, uint32_t versionCode,
    const std::string &moduleName, const std::string &nativeLibraryPath)
{
    return ERR_OK;
}

ErrCode InstalldClient::MoveHapSoFilesToRealPath(const std::string &bundleName, const std::string &moduleName,
    const std::string &nativeLibraryPath, bool isBundleUpdate, bool needDeleteOldLibraryPath)
{
    return ERR_OK;
}

bool InstalldClient::StartInstalldService()
{
    return GetInstalldProxy() != nullptr;
}

ErrCode InstalldClient::ExtractDriverSoFiles(const std::string &srcPath,
    const std::unordered_multimap<std::string, std::string> &dirMap)
{
    return ERR_OK;
}

ErrCode InstalldClient::ExtractDriverKoFiles(const ExtractParam &extractParam,
    const std::unordered_multimap<std::string, std::string> &dirMap)
{
    return ERR_OK;
}

ErrCode InstalldClient::ExtractEncryptedSoFiles(const std::string &hapPath, const std::string &realSoFilesPath,
    const std::string &cpuAbi, const std::string &tmpSoPath, int32_t uid)
{
    return ERR_OK;
}

ErrCode InstalldClient::VerifyCodeSignatureForHap(const CodeSignatureParam &codeSignatureParam)
{
    return ERR_OK;
}

ErrCode InstalldClient::DeliverySignProfile(const std::string &bundleName, int32_t profileBlockLength,
    const unsigned char *profileBlock, int32_t sessionId)
{
    return ERR_OK;
}

ErrCode InstalldClient::RemoveSignProfile(const std::string &bundleName)
{
    return ERR_OK;
}

ErrCode InstalldClient::AddCertAndEnableKey(const std::string &certPath, const std::string &certContent)
{
    g_addedCertPaths.push_back(certPath);
    g_addedCertContents.push_back(certContent);
    if (g_addCertRetIndex >= 0 && g_addCertRetIndex < static_cast<int32_t>(g_addCertRetList.size())) {
        return g_addCertRetList[g_addCertRetIndex++];
    }
    return ERR_OK;
}

ErrCode InstalldClient::GetEnterpriseCertInfo(const std::string &certPath, EnterpriseCertInfo &certInfo)
{
    return ERR_OK;
}

ErrCode InstalldClient::SetEncryptionPolicy(const EncryptionParam &encryptionParam, std::string &keyId)
{
    if (retIndex >= 0 && retIndex < static_cast<int32_t>(retList.size())) {
        return retList[retIndex++];
    }
    return ERR_OK;
}

ErrCode InstalldClient::DeleteEncryptionKeyId(const EncryptionParam &encryptionParam)
{
    return ERR_OK;
}

ErrCode InstalldClient::RemoveExtensionDir(int32_t userId, const std::vector<std::string> &extensionBundleDirs)
{
    return ERR_OK;
}

ErrCode InstalldClient::IsExistExtensionDir(int32_t userId, const std::string &extensionBundleDir, bool &isExist)
{
    return ERR_OK;
}

ErrCode InstalldClient::CreateExtensionDataDir(const CreateDirParam &createDirParam)
{
    return ERR_OK;
}

ErrCode InstalldClient::CreatePrintServiceDir(const std::string &bundleName, int32_t userId,
    int32_t appIndex, int32_t appUid)
{
    return ERR_OK;
}

ErrCode InstalldClient::MigrateData(const std::vector<std::string> &sourcePaths, const std::string &destinationPath)
{
    if (sourcePaths.empty()) {
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_SOURCE_PATH_INVALID;
    }
    if (destinationPath.empty()) {
        return ERR_BUNDLE_MANAGER_MIGRATE_DATA_DESTINATION_PATH_INVALID;
    }
    return ERR_OK;
}

ErrCode InstalldClient::GetExtensionSandboxTypeList(std::vector<std::string> &typeList)
{
    return ERR_OK;
}

ErrCode InstalldClient::AddUserDirDeleteDfx(int32_t userId)
{
    return ERR_OK;
}

ErrCode InstalldClient::MoveHapToCodeDir(const std::string &originPath, const std::string &targetPath)
{
    return ERR_OK;
}

ErrCode InstalldClient::MoveSharedHspToCodeDir(const std::string &bundleName, const std::string &moduleName,
    const std::string &sourceHspPath, uint32_t versionCode)
{
    return ERR_OK;
}

ErrCode InstalldClient::MovePluginHspToCodeDir(const std::string &hostBundleName,
    const std::string &pluginBundleName, const std::string &moduleName, const std::string &sourceHspPath)
{
    return ERR_OK;
}

ErrCode InstalldClient::CreateDataGroupDirs(const std::vector<CreateDirParam> &params)
{
    return ERR_OK;
}

ErrCode InstalldClient::DeleteDataGroupDirs(const std::vector<std::string> &uuidList, int32_t userId)
{
    return ERR_OK;
}

ErrCode InstalldClient::ClearDir(const std::string &dir, BundleDirScene scene)
{
    return ERR_OK;
}

ErrCode InstalldClient::HashSoFile(const std::string& soPath, uint32_t catchSoNum, uint64_t catchSoMaxSize,
    std::vector<std::string> &soName, std::vector<std::string> &soHash)
{
    return ERR_OK;
}

ErrCode InstalldClient::HashFiles(const std::vector<std::string> &files, std::vector<std::string> &filesHash)
{
    return ERR_OK;
}

ErrCode InstalldClient::RestoreconPath(const std::string &path, const std::string &bundleName, BundleDirScene scene)
{
    return ERR_OK;
}

ErrCode InstalldClient::ResetBmsDBSecurity()
{
    return ERR_OK;
}

ErrCode InstalldClient::CopyPluginDirWhenUpdate(const std::string &bundleName)
{
    return ERR_OK;
}

ErrCode InstalldClient::DeleteCertAndRemoveKey(const std::vector<std::string> &certPaths)
{
    for (const auto &path : certPaths) {
        g_deletedCertPaths.push_back(path);
    }
    return ERR_OK;
}

ErrCode InstalldClient::SetFileConForce(const std::vector<std::string> &paths, const CreateDirParam &createDirParam)
{
    return 0;
}

ErrCode InstalldClient::StopSetFileCon(const CreateDirParam &createDirParam, int32_t reason)
{
    return 0;
}

ErrCode InstalldClient::ProcessBinFiles(const VerifyBinParam &verifyBinParam)
{
    return ERR_OK;
}

ErrCode InstalldClient::ExtractSkillsPackage(const SkillsPackageParam &param,
    std::vector<SkillsPackageInfo> &skillInfoList)
{
    return ERR_OK;
}

ErrCode InstalldClient::GetTopNLargestItemsInAppDataDir(const std::string &bundleName, const int32_t appIndex,
    const int32_t userId, const int32_t timeout, std::string &largestItems)
{
    return ERR_OK;
}

ErrCode InstalldClient::GetAppDataFileCategoryStats(const std::string &bundleName, const int32_t appIndex,
    const int32_t userId, const int32_t timeout, std::string &categoryStatsJson)
{
    return ERR_OK;
}

ErrCode InstalldClient::GetAppDataDirCategorySizes(const std::string &bundleName, const int32_t appIndex,
    const int32_t userId, const int32_t timeout,
    int64_t &cacheSize, int64_t &filesSize, int64_t &databaseSize)
{
    return ERR_OK;
}

ErrCode InstalldClient::DeleteOldCacheFiles(
    const std::vector<std::string> &paths, const uint64_t cacheSize, uint64_t &cleanedSize)
{
    return ERR_OK;
}

ErrCode InstalldClient::GetCacheDiskUsageFromPath(const std::vector<std::string> &paths,
    int64_t &statSize, int64_t timeoutMs)
{
    return ERR_OK;
}

ErrCode InstalldClient::CopyAbcFile(const std::string &bundleName, int32_t userId,
    const std::string &abcRelativePath)
{
    return 0;
}

ErrCode InstalldClient::BundleInstallFinished(const std::string &bundleName)
{
    return ERR_OK;
}

ErrCode InstalldClient::ClearSessionProvisionCache(int32_t sessionId)
{
    return ERR_OK;
}

ErrCode InstalldClient::MigrateBundleDirsOwner(const CreateDirParam &createDirParam)
{
    return ERR_OK;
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

ErrCode InstalldClient::CreateReconcileCache(const ReconcileCacheParam &param)
{
    // best-effort cache maintenance is out of scope here; the record is a
    // single shared copy per bundle (v11, no user dimension)
    return ERR_OK;
}

ErrCode InstalldClient::RemoveReconcileCache(const std::string &bundleName)
{
    return ERR_OK;
}

ErrCode InstalldClient::ParseReconcileCache(const std::string &bundleName,
    ReconcileCacheParam &param)
{
    param = ReconcileCacheParam();
    return ERR_OK;
}
ErrCode InstalldClient::QueryAllReconcileCache(std::vector<ReconcileCacheParam> &params)
{
    // best-effort cache maintenance is out of scope here (v13 batch query
    // transfer double — the walk itself lives in the real installd)
    params.clear();
    return ERR_OK;
}

ErrCode InstalldClient::BatchCreateReconcileCache(const std::vector<ReconcileCacheParam> &params,
    int32_t &failedCount)
{
    // best-effort cache maintenance is out of scope here (v15 batch create
    // transfer double — the per-record fan-out lives in the real installd)
    failedCount = 0;
    return ERR_OK;
}
}  // namespace AppExecFwk
}  // namespace OHOS
