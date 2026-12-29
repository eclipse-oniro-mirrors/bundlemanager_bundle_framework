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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_INSTALLD_HOST_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_INSTALLD_HOST_H

#include <mutex>
#include <string>

#include "event_handler.h"
#include "event_runner.h"
#include "iremote_stub.h"
#include "ipc/critical_manager.h"
#include "ipc/installd_interface.h"

namespace OHOS {
namespace AppExecFwk {
class InstalldHost : public IRemoteStub<IInstalld> {
public:
    InstalldHost();
    virtual ~InstalldHost() override;

    virtual int OnRemoteRequest(
        uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) override;

    void SetMemMgrStatus(bool started);
    bool IsCritical();
private:
    /**
     * @brief Handles the CreateBundleDir function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleCreateBundleDir(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the ExtractHapModuleFiles function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleExtractHapModuleFiles(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the CopyHapToTempPath function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleCopyHapToTempPath(MessageParcel &data, MessageParcel &reply);
    bool HandleExtractSoFiles(MessageParcel &data, MessageParcel &reply);
    bool HandleExtractHnpFilesByScene(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the HandleExtractQuickFixSoFile function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleExtractQuickFixSoFile(MessageParcel &data, MessageParcel &reply);
    bool HandleExtractResFileDir(MessageParcel &data, MessageParcel &reply);
    bool HandleExtractNPAPIPlugin(MessageParcel &data, MessageParcel &reply);

    bool HandleExtractQuickFixRes(MessageParcel &data, MessageParcel &reply);
    bool HandleExtractResourceFiles(MessageParcel &data, MessageParcel &reply);
    bool HandleExtractArkNative(MessageParcel &data, MessageParcel &reply);
    bool HandleExtractArkProfile(MessageParcel &data, MessageParcel &reply);
    bool HandleProcessBundleInstallNative(MessageParcel &data, MessageParcel &reply);
    bool HandleProcessBundleUnInstallNative(MessageParcel &data, MessageParcel &reply);

    bool HandleExtractPluginModuleFiles(MessageParcel &data, MessageParcel &reply);

    /**
     * @brief Handles the ExtractServiceModuleFiles function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleExtractServiceModuleFiles(MessageParcel &data, MessageParcel &reply);

    bool HandleExtractSharedModuleFiles(MessageParcel &data, MessageParcel &reply);

    bool HandleExecuteAOT(MessageParcel &data, MessageParcel &reply);

    bool HandlePendSignAOT(MessageParcel &data, MessageParcel &reply);

    bool HandleStopAOT(MessageParcel &data, MessageParcel &reply);

    bool HandleDeleteUninstallTmpDirs(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the CopyApFile function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleCopyApFile(MessageParcel &data, MessageParcel &reply);

    /**
     * @brief Handles the RenameModuleDir function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleRenameModuleDir(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the RenameModuleInstallDir function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleRenameModuleInstallDir(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the RenameLibsInstallDir function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleRenameLibsInstallDir(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the RenameSoInstallDir function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleRenameSoInstallDir(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the RenameBundleCodeDir function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleRenameBundleCodeDir(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the RenameSkillModuleInstallDir function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleRenameSkillModuleInstallDir(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the RenameSkillModuleTempDir function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleRenameSkillModuleTempDir(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the CreateBundleDataDir function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleCreateBundleDataDir(MessageParcel &data, MessageParcel &reply);

    bool HandleCreateBundleDataDirWithVector(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the RemoveBundleDataDir function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleRemoveBundleDataDir(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the RemoveModuleDataDir function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleRemoveModuleDataDir(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the RemoveDir function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleRemoveDir(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the GetDiskUsage function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleGetDiskUsageFromPath(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the GetDiskUsage function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleGetBundleInodeCount(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the CleanBundleDataDir function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleCleanBundleDataDir(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the CleanBundleDataDirByName function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleCleanBundleDataDirByName(MessageParcel &data, MessageParcel &reply);

    bool HandleCleanBundleDirs(MessageParcel &data, MessageParcel &reply);
    /**
     * @brief Handles the CleanBundleDataDir function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleGetBundleStats(MessageParcel &data, MessageParcel &reply);

    bool HandleBatchGetBundleStats(MessageParcel &data, MessageParcel &reply);

    bool HandleGetAllBundleStats(MessageParcel &data, MessageParcel &reply);

    /**
     * @brief Handles the set dir apl function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleSetDirApl(MessageParcel &data, MessageParcel &reply);

    /**
     * @brief Handles the set dirs apl function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleSetDirsApl(MessageParcel &data, MessageParcel &reply);

    bool HandleSetFileConForce(MessageParcel &data, MessageParcel &reply);

    bool HandleStopSetFileCon(MessageParcel &data, MessageParcel &reply);

    /**
     * @brief Handles the set dir apl function called from a IInstalld proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleSetArkStartupCacheApl(MessageParcel &data, MessageParcel &reply);

    /**
     * @brief Handles the all GetBundleCachePath function.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleGetBundleCachePath(MessageParcel &data, MessageParcel &reply);

    bool HandleScanDir(MessageParcel &data, MessageParcel &reply);

    /**
     * @brief Handles the GetTopNLargestItemsInAppDataDir function.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleGetTopNLargestItemsInAppDataDir(MessageParcel &data, MessageParcel &reply);

    /**
     * @brief Handles the GetAppDataFileCategoryStats function.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleGetAppDataFileCategoryStats(MessageParcel &data, MessageParcel &reply);

    /**
     * @brief Handles the GetAppDataDirCategorySizes function.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleGetAppDataDirCategorySizes(MessageParcel &data, MessageParcel &reply);

    bool HandleMoveHapToInstallDir(MessageParcel &data, MessageParcel &reply);

    bool HandleMoveHapToTempDir(MessageParcel &data, MessageParcel &reply);

    bool HandleRenameDriverKoFile(MessageParcel &data, MessageParcel &reply);

    bool HandleRenameDriverSoFile(MessageParcel &data, MessageParcel &reply);

    bool HandleMoveExtendResourceFileToTempDir(MessageParcel &data, MessageParcel &reply);

    bool HandleMoveExtendResourceFileToInstallDir(MessageParcel &data, MessageParcel &reply);

    bool HandleMoveHspToInstallDir(MessageParcel &data, MessageParcel &reply);

    bool HandleMoveAbcFileToRealDir(MessageParcel &data, MessageParcel &reply);

    bool HandleBackupSandboxDir(MessageParcel &data, MessageParcel &reply);

    bool HandleRecoverSandboxDir(MessageParcel &data, MessageParcel &reply);

    bool HandleDeleteSandboxDir(MessageParcel &data, MessageParcel &reply);

    bool HandleDeleteBackupSandboxDir(MessageParcel &data, MessageParcel &reply);

    bool HandleCopyPluginHsp(MessageParcel &data, MessageParcel &reply);

    bool HandleCopyServiceHsp(MessageParcel &data, MessageParcel &reply);

    bool HandleCopyHapToInstallPath(MessageParcel &data, MessageParcel &reply);

    bool HandleCopyPgoFile(MessageParcel &data, MessageParcel &reply);

    bool HandleCopySkillHsp(MessageParcel &data, MessageParcel &reply);

    bool HandleCopySharedHsp(MessageParcel &data, MessageParcel &reply);

    bool HandleMkdir(MessageParcel &data, MessageParcel &reply);

    bool HandleGetFileStat(MessageParcel &data, MessageParcel &reply);

    bool HandleChangeFileStat(MessageParcel &data, MessageParcel &reply);

    bool HandleExtractDiffFiles(MessageParcel &data, MessageParcel &reply);

    bool HandleApplyDiffPatch(MessageParcel &data, MessageParcel &reply);

    bool HandleIsExistDir(MessageParcel &data, MessageParcel &reply);

    bool HandleIsExistFile(MessageParcel &data, MessageParcel &reply);

    bool HandleIsExistApFile(MessageParcel &data, MessageParcel &reply);

    bool HandleIsDirEmpty(MessageParcel &data, MessageParcel &reply);

    bool HandObtainQuickFixFileDir(MessageParcel &data, MessageParcel &reply);

    bool HandCopyFiles(MessageParcel &data, MessageParcel &reply);

    bool HandleCopyExtendProfileFile(MessageParcel &data, MessageParcel &reply);

    bool HandleCopyExtendResourceFile(MessageParcel &data, MessageParcel &reply);

    bool HandleCopyHqfFile(MessageParcel &data, MessageParcel &reply);

    bool HandGetNativeLibraryFileNames(MessageParcel &data, MessageParcel &reply);

    bool HandVerifyCodeSignature(MessageParcel &data, MessageParcel &reply);

    bool HandleCheckEncryption(MessageParcel &data, MessageParcel &reply);

    bool HandMoveModuleSoFilesToRealPath(MessageParcel &data, MessageParcel &reply);

    bool HandMoveHapSoFilesToRealPath(MessageParcel &data, MessageParcel &reply);

    bool HandExtractDriverSoFiles(MessageParcel &data, MessageParcel &reply);

    bool HandleExtractDriverKoFiles(MessageParcel &data, MessageParcel &reply);

    bool HandExtractEncryptedSoFiles(MessageParcel &data, MessageParcel &reply);

    bool HandVerifyCodeSignatureForHap(MessageParcel &data, MessageParcel &reply);

    bool HandDeliverySignProfile(MessageParcel &data, MessageParcel &reply);

    bool HandRemoveSignProfile(MessageParcel &data, MessageParcel &reply);

    bool HandleAddCertAndEnableKey(MessageParcel &data, MessageParcel &reply);

    bool HandleGetEnterpriseCertInfo(MessageParcel &data, MessageParcel &reply);

    bool HandleCreateReconcileCache(MessageParcel &data, MessageParcel &reply);

    bool HandleRemoveReconcileCache(MessageParcel &data, MessageParcel &reply);

    bool HandleParseReconcileCache(MessageParcel &data, MessageParcel &reply);

    bool HandleQueryAllReconcileCache(MessageParcel &data, MessageParcel &reply);
    bool HandleBatchCreateReconcileCache(MessageParcel &data, MessageParcel &reply);

    bool HandleSetEncryptionDir(MessageParcel &data, MessageParcel &reply);

    bool HandleDeleteEncryptionKeyId(MessageParcel &data, MessageParcel &reply);

    bool HandleRemoveExtensionDir(MessageParcel &data, MessageParcel &reply);

    bool HandleIsExistExtensionDir(MessageParcel &data, MessageParcel &reply);

    bool HandleCreateExtensionDataDir(MessageParcel &data, MessageParcel &reply);

    bool HandleGetExtensionSandboxTypeList(MessageParcel &data, MessageParcel &reply);

    bool HandleAddUserDirDeleteDfx(MessageParcel &data, MessageParcel &reply);

    bool HandleMoveHapToCodeDir(MessageParcel &data, MessageParcel &reply);

    bool HandleMovePluginHspToCodeDir(MessageParcel &data, MessageParcel &reply);

    bool HandleMoveSharedHspToCodeDir(MessageParcel &data, MessageParcel &reply);

    bool HandleMigrateData(MessageParcel &data, MessageParcel &reply);

    bool HandleCreateDataGroupDirs(MessageParcel &data, MessageParcel &reply);

    bool HandleDeleteDataGroupDirs(MessageParcel &data, MessageParcel &reply);

    bool HandleLoadInstalls(MessageParcel &data, MessageParcel &reply);

    bool HandleClearDir(MessageParcel &data, MessageParcel &reply);

    bool HandleHashSoFile(MessageParcel &data, MessageParcel &reply);

    bool HandleHashFiles(MessageParcel &data, MessageParcel &reply);

    bool HandleRestoreconPath(MessageParcel &data, MessageParcel &reply);

    bool HandleProcessBinFiles(MessageParcel &data, MessageParcel &reply);

    bool HandleCheckExternalSourcePluginSwitch(MessageParcel &data, MessageParcel &reply);

    bool HandleCheckHspPluginCertValidity(MessageParcel &data, MessageParcel &reply);

    bool HandleCheckAppSideLoadingAsync(MessageParcel &data, MessageParcel &reply);

    bool HandleResetBmsDBSecurity(MessageParcel &data, MessageParcel &reply);

    bool HandleCopyPluginDirWhenUpdate(MessageParcel &data, MessageParcel &reply);

    /**
     * @brief Handles the ExtractSkillsPackage function called from a Installd proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleExtractSkillsPackage(MessageParcel &data, MessageParcel &reply);

    bool HandleDeleteCertAndRemoveKey(MessageParcel &data, MessageParcel &reply);

    /**
     * @brief Handles the DeleteOldCacheFiles function called from a Installd proxy object.
     * @param data Indicates the data to be read.
     * @param reply Indicates the reply to be sent;
     * @return Returns true if called successfully; returns false otherwise.
     */
    bool HandleDeleteOldCacheFiles(MessageParcel &data, MessageParcel &reply);

    bool HandleGetCacheDiskUsageFromPath(MessageParcel &data, MessageParcel &reply);

    bool HandleCreatePrintServiceDir(MessageParcel &data, MessageParcel &reply);

    bool HandleCopyAbcFile(MessageParcel &data, MessageParcel &reply);

    bool HandleBundleInstallFinished(MessageParcel &data, MessageParcel &reply);

    bool HandleClearSessionProvisionCache(MessageParcel &data, MessageParcel &reply);

    bool HandleMigrateBundleDirsOwner(MessageParcel &data, MessageParcel &reply);

    bool HandleLinkDedupedSo(MessageParcel &data, MessageParcel &reply);

    bool HandleResolveVnodePath(MessageParcel &data, MessageParcel &reply);
};
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_IPC_INSTALLD_HOST_H
