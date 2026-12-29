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

#include "ipc/installd_host.h"

#include <atomic>

#include "app_log_tag_wrapper.h"
#include "ashmem.h"
#include "bundle_constants.h"
#include "bundle_framework_services_ipc_interface_code.h"
#include "bundle_memory_guard.h"
#include "skills_installer/skills_package_info.h"
#include "ipc/copy_hap_to_install_path_param.h"
#include "ipc/move_hap_to_install_dir_param.h"
#include "ipc/reconcile_cache_param.h"
#include "ipc/skills_package_param.h"
#include "ipc/verify_bin_param.h"
#include "mem_mgr_client.h"
#include "parcel_macro.h"
#include "string_ex.h"
#include "system_ability_definition.h"
#include "system_ability_helper.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr int16_t MAX_BATCH_QUERY_BUNDLE_SIZE = 1000;
constexpr int16_t MAX_BUNDLE_SA_UID_SIZE = 10;
constexpr int16_t BUNDLE_UID_SIZE = 1;
constexpr uint16_t MAX_VEC_SIZE = 1024;
constexpr size_t MAX_PARCEL_CAPACITY_OF_ASHMEM = 1024 * 1024 * 1024; // allow max 1GB data size
constexpr size_t MAX_IPC_REWDATA_SIZE = 120 * 1024 * 1024; // max ipc raw data size 120MB
const std::string INSTALLD_ASHMEM_NAME = "installdAshmemName";
std::atomic<int32_t> g_installdAshmemNum = 0;

ErrCode WriteParcelIntoAshmem(MessageParcel &tempParcel, MessageParcel &reply)
{
    size_t dataSize = tempParcel.GetDataSize();
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem(
        (INSTALLD_ASHMEM_NAME + std::to_string(g_installdAshmemNum++)).c_str(), dataSize);
    if (ashmem == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "Create shared memory failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    if (!ashmem->MapReadAndWriteAshmem()) {
        LOG_E(BMS_TAG_INSTALLD, "Map shared memory fail");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    int32_t offset = 0;
    if (!ashmem->WriteToAshmem(reinterpret_cast<uint8_t *>(tempParcel.GetData()), dataSize, offset)) {
        LOG_E(BMS_TAG_INSTALLD, "Write parcel info to shared memory fail");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    if (!reply.WriteAshmem(ashmem)) {
        LOG_E(BMS_TAG_INSTALLD, "Write ashmem to MessageParcel fail");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    return ERR_OK;
}

template <typename T>
ErrCode WriteVectorToParcelIntelligent(const std::vector<T> &parcelableVector, MessageParcel &reply)
{
    if (parcelableVector.size() > MAX_VEC_SIZE) {
        LOG_E(BMS_TAG_INSTALLD, "Parcelable vector size too large");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    MessageParcel tempParcel;
    (void)tempParcel.SetMaxCapacity(MAX_PARCEL_CAPACITY_OF_ASHMEM);
    if (!tempParcel.WriteInt32(static_cast<int32_t>(parcelableVector.size()))) {
        LOG_E(BMS_TAG_INSTALLD, "Write Parcelable vector size failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    for (const auto &parcelable : parcelableVector) {
        if (!tempParcel.WriteParcelable(&parcelable)) {
            LOG_E(BMS_TAG_INSTALLD, "Write Parcelable vector failed");
            return ERR_APPEXECFWK_PARCEL_ERROR;
        }
    }

    size_t dataSize = tempParcel.GetDataSize();
    if (!reply.WriteInt32(static_cast<int32_t>(dataSize))) {
        LOG_E(BMS_TAG_INSTALLD, "Write Parcelable vector data size failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    if (dataSize > MAX_IPC_REWDATA_SIZE) {
        LOG_I(BMS_TAG_INSTALLD, "Parcelable vector data is too large, use ashmem");
        return WriteParcelIntoAshmem(tempParcel, reply);
    }
    if (!reply.WriteRawData(reinterpret_cast<uint8_t *>(tempParcel.GetData()), dataSize)) {
        LOG_E(BMS_TAG_INSTALLD, "Write Parcelable vector raw data failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    return ERR_OK;
}
}

InstalldHost::InstalldHost()
{
    LOG_NOFUNC_I(BMS_TAG_INSTALLD, "installd host created");
}

InstalldHost::~InstalldHost()
{
    LOG_NOFUNC_I(BMS_TAG_INSTALLD, "installd host destroyed");
}

void InstalldHost::SetMemMgrStatus(bool started)
{
    CriticalManager::GetInstance().SetMemMgrStatus(started);
}

bool InstalldHost::IsCritical()
{
    return CriticalManager::GetInstance().IsCritical();
}

int InstalldHost::OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option)
{
    BundleMemoryGuard memoryGuard;
    LOG_D(BMS_TAG_INSTALLD, "installd host receives message from client, code = %{public}d, flags = %{public}d",
        code, option.GetFlags());
    std::u16string descripter = InstalldHost::GetDescriptor();
    std::u16string remoteDescripter = data.ReadInterfaceToken();
    if (descripter != remoteDescripter) {
        LOG_E(BMS_TAG_INSTALLD, "descripter is not matched");
        return OHOS::ERR_APPEXECFWK_PARCEL_ERROR;
    }
    CriticalManager::GetInstance().BeforeRequest();
    errno = 0;
    bool result = true;
    switch (code) {
        case static_cast<uint32_t>(InstalldInterfaceCode::CREATE_BUNDLE_DIR):
            result = this->HandleCreateBundleDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_HAP_MODULE_FILES):
            result = this->HandleExtractHapModuleFiles(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::RENAME_MODULE_DIR):
            result = this->HandleRenameModuleDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::RENAME_MODULE_INSTALL_DIR):
            result = this->HandleRenameModuleInstallDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::RENAME_LIBS_INSTALL_DIR):
            result = this->HandleRenameLibsInstallDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::RENAME_SO_INSTALL_DIR):
            result = this->HandleRenameSoInstallDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::RENAME_BUNDLE_CODE_DIR):
            result = this->HandleRenameBundleCodeDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::RENAME_SKILL_MODULE_INSTALL_DIR):
            result = this->HandleRenameSkillModuleInstallDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::RENAME_SKILL_MODULE_TEMP_DIR):
            result = this->HandleRenameSkillModuleTempDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::CREATE_BUNDLE_DATA_DIR):
            result = this->HandleCreateBundleDataDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::REMOVE_BUNDLE_DATA_DIR):
            result = this->HandleRemoveBundleDataDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::REMOVE_MODULE_DATA_DIR):
            result = this->HandleRemoveModuleDataDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::CLEAN_BUNDLE_DATA_DIR):
            result = this->HandleCleanBundleDataDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::CLEAN_BUNDLE_DATA_DIR_BY_NAME):
            result = this->HandleCleanBundleDataDirByName(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::SET_DIR_APL):
            result = this->HandleSetDirApl(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::SET_DIRS_APL):
            result = this->HandleSetDirsApl(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::SET_FILE_CON_FORCE):
            result = HandleSetFileConForce(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::STOP_SET_FILE_CON):
            result = HandleStopSetFileCon(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::REMOVE_DIR):
            result = this->HandleRemoveDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::GET_BUNDLE_STATS):
            result = this->HandleGetBundleStats(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::BATCH_GET_BUNDLE_STATS):
            result = this->HandleBatchGetBundleStats(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::GET_ALL_BUNDLE_STATS):
            result = this->HandleGetAllBundleStats(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::GET_BUNDLE_CACHE_PATH):
            result = this->HandleGetBundleCachePath(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::SCAN_DIR):
            result = this->HandleScanDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::GET_TOP_N_LARGEST_ITEMS_IN_APP_DATA_DIR):
            result = this->HandleGetTopNLargestItemsInAppDataDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::GET_APP_DATA_FILE_CATEGORY_STATS):
            result = this->HandleGetAppDataFileCategoryStats(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::GET_APP_DATA_DIR_CATEGORY_SIZES):
            result = this->HandleGetAppDataDirCategorySizes(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::MOVE_HAP_TO_INSTALL_DIR):
            result = this->HandleMoveHapToInstallDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::MOVE_HAP_TO_TEMP_DIR):
            result = this->HandleMoveHapToTempDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::RENAME_DRIVER_KO_FILE):
            result = this->HandleRenameDriverKoFile(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::RENAME_DRIVER_SO_FILE):
            result = this->HandleRenameDriverSoFile(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::MOVE_EXTEND_RESOURCE_FILE_TO_TEMP_DIR):
            result = this->HandleMoveExtendResourceFileToTempDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::MOVE_EXTEND_RESOURCE_FILE_TO_INSTALL_DIR):
            result = this->HandleMoveExtendResourceFileToInstallDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::MOVE_HSP_TO_INSTALL_DIR):
            result = this->HandleMoveHspToInstallDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::MOVE_ABC_FILE_TO_REAL_DIR):
            result = this->HandleMoveAbcFileToRealDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::BACKUP_SANDBOX_DIR):
            result = this->HandleBackupSandboxDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::RECOVER_SANDBOX_DIR):
            result = this->HandleRecoverSandboxDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::DELETE_SANDBOX_DIR):
            result = this->HandleDeleteSandboxDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::DELETE_BACKUP_SANDBOX_DIR):
            result = this->HandleDeleteBackupSandboxDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::COPY_PLUGIN_HSP):
            result = this->HandleCopyPluginHsp(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::COPY_SERVICE_HSP):
            result = this->HandleCopyServiceHsp(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::COPY_HAP_TO_INSTALL_PATH):
            result = this->HandleCopyHapToInstallPath(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::COPY_PGO_FILE):
            result = this->HandleCopyPgoFile(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::COPY_SKILL_HSP):
            result = this->HandleCopySkillHsp(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::COPY_SHARED_HSP):
            result = this->HandleCopySharedHsp(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::MOVE_HAP_TO_CODE_DIR):
            result = this->HandleMoveHapToCodeDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::MOVE_PLUGIN_HSP_TO_CODE_DIR):
            result = this->HandleMovePluginHspToCodeDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::MOVE_SHARED_HSP_TO_CODE_DIR):
            result = this->HandleMoveSharedHspToCodeDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::MKDIR):
            result = this->HandleMkdir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::GET_FILE_STAT):
            result = this->HandleGetFileStat(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::CHANGE_FILE_STAT):
            result = HandleChangeFileStat(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_DIFF_FILES):
            result = this->HandleExtractDiffFiles(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::APPLY_DIFF_PATCH):
            result = this->HandleApplyDiffPatch(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::IS_EXIST_DIR):
            result = this->HandleIsExistDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::IS_DIR_EMPTY):
            result = this->HandleIsDirEmpty(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::OBTAIN_QUICK_FIX_DIR):
            result = this->HandObtainQuickFixFileDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::COPY_FILES):
            result = this->HandCopyFiles(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_RES_FILE_DIR):
            result = this->HandleExtractResFileDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_SO_FILES):
            result = this->HandleExtractSoFiles(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_HNP_FILES_BY_SCENE):
            result = this->HandleExtractHnpFilesByScene(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_QUICK_FIX_SO_FILE):
            result = this->HandleExtractQuickFixSoFile(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_QUICK_FIX_RES):
            result = this->HandleExtractQuickFixRes(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::COPY_AP_FILE_NEW):
            result = this->HandleCopyApFile(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_NPAPI_PLUGIN):
            result = this->HandleExtractNPAPIPlugin(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_RESOURCE_FILES):
            result = this->HandleExtractResourceFiles(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_ARK_NATIVE):
            result = this->HandleExtractArkNative(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_ARK_PROFILE):
            result = this->HandleExtractArkProfile(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::COPY_HAP_TO_TEMP_PATH):
            result = this->HandleCopyHapToTempPath(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::INSTALL_NATIVE):
            result = this->HandleProcessBundleInstallNative(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_PLUGIN_MODULE_FILES):
            result = this->HandleExtractPluginModuleFiles(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_SERVICE_MODULE_FILES):
            result = this->HandleExtractServiceModuleFiles(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_SHARED_MODULE_FILES):
            result = this->HandleExtractSharedModuleFiles(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::UNINSTALL_NATIVE):
            result = this->HandleProcessBundleUnInstallNative(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::GET_NATIVE_LIBRARY_FILE_NAMES):
            result = this->HandGetNativeLibraryFileNames(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXECUTE_AOT):
            result = this->HandleExecuteAOT(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::PEND_SIGN_AOT):
            result = this->HandlePendSignAOT(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::IS_EXIST_FILE):
            result = this->HandleIsExistFile(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::IS_EXIST_AP_FILE):
            result = this->HandleIsExistApFile(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::VERIFY_CODE_SIGNATURE):
            result = this->HandVerifyCodeSignature(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::CHECK_ENCRYPTION):
            result = this->HandleCheckEncryption(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::MOVE_MODULE_SO_FILES_TO_REAL_PATH):
            result = this->HandMoveModuleSoFilesToRealPath(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::MOVE_HAP_SO_FILES_TO_REAL_PATH):
            result = this->HandMoveHapSoFilesToRealPath(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_DRIVER_SO_FILE):
            result = this->HandExtractDriverSoFiles(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_TARGET_RAW_FILES):
            result = this->HandleExtractDriverKoFiles(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_CODED_SO_FILE):
            result = this->HandExtractEncryptedSoFiles(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::VERIFY_CODE_SIGNATURE_FOR_HAP):
            result = this->HandVerifyCodeSignatureForHap(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::DELIVERY_SIGN_PROFILE):
            result = this->HandDeliverySignProfile(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::REMOVE_SIGN_PROFILE):
            result = this->HandRemoveSignProfile(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::ADD_CERT_AND_ENABLE_KEY):
            result = this->HandleAddCertAndEnableKey(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::GET_ENTERPRISE_CERT_INFO):
            result = this->HandleGetEnterpriseCertInfo(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::CREATE_RECONCILE_CACHE):
            result = this->HandleCreateReconcileCache(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::REMOVE_RECONCILE_CACHE):
            result = this->HandleRemoveReconcileCache(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::PARSE_RECONCILE_CACHE):
            result = this->HandleParseReconcileCache(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::QUERY_ALL_RECONCILE_CACHE):
            result = this->HandleQueryAllReconcileCache(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::BATCH_CREATE_RECONCILE_CACHE):
            result = this->HandleBatchCreateReconcileCache(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::CREATE_BUNDLE_DATA_DIR_WITH_VECTOR):
            result = this->HandleCreateBundleDataDirWithVector(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::STOP_AOT):
            result = this->HandleStopAOT(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::SET_ENCRYPTION_DIR):
            result = this->HandleSetEncryptionDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::DELETE_ENCRYPTION_KEY_ID):
            result = this->HandleDeleteEncryptionKeyId(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::REMOVE_EXTENSION_DIR):
            result = this->HandleRemoveExtensionDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::IS_EXIST_EXTENSION_DIR):
            result = this->HandleIsExistExtensionDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::CREATE_EXTENSION_DATA_DIR):
            result = this->HandleCreateExtensionDataDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::GET_EXTENSION_SANDBOX_TYPE_LIST):
            result = this->HandleGetExtensionSandboxTypeList(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::ADD_USER_DIR_DELETE_DFX):
            result = this->HandleAddUserDirDeleteDfx(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::DELETE_UNINSTALL_TMP_DIRS):
            result = this->HandleDeleteUninstallTmpDirs(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::GET_DISK_USAGE_FROM_PATH):
            result = HandleGetDiskUsageFromPath(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::GET_BUNDLE_FILE_COUNT):
            result = this->HandleGetBundleInodeCount(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::CREATE_DATA_GROUP_DIRS):
            result = HandleCreateDataGroupDirs(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::DELETE_DATA_GROUP_DIRS):
            result = HandleDeleteDataGroupDirs(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::MIGRATE_DATA):
            result = HandleMigrateData(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::SET_ARK_STARTUP_CACHE_DIR_APL):
            result = this->HandleSetArkStartupCacheApl(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::LOAD_INSTALLS):
            result = HandleLoadInstalls(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::GET_SO_HASH):
            result = HandleHashSoFile(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::GET_FILES_HASH):
            result = HandleHashFiles(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::CLEAR_DIR):
            result = HandleClearDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::RESTORE_CON_LIBS):
            result = HandleRestoreconPath(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::RESTORE_CON_BMSDB):
            result = HandleResetBmsDBSecurity(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::CLEAN_BUNDLE_DIRS):
            result = this->HandleCleanBundleDirs(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::COPY_PLUGIN_DIR_WHEN_UPDATE):
            result = HandleCopyPluginDirWhenUpdate(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::EXTRACT_SKILLS_PACKAGE):
            result = HandleExtractSkillsPackage(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::DELETE_CERT_AND_REMOVE_KEY):
            result = HandleDeleteCertAndRemoveKey(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::PROCESS_BIN_FILES):
            result = HandleProcessBinFiles(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::CHECK_EXTERNAL_SOURCE_PLUGIN_SWITCH):
            result = HandleCheckExternalSourcePluginSwitch(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::CHECK_HSP_PLUGIN_CERT_VALIDITY):
            result = HandleCheckHspPluginCertValidity(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::CHECK_APP_SIDE_LOADING_ASYNC):
            result = HandleCheckAppSideLoadingAsync(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::DELETE_OLD_CACHE_FILES):
            result = HandleDeleteOldCacheFiles(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::CLEAR_SESSION_PROVISION_CACHE):
            result = HandleClearSessionProvisionCache(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::MIGRATE_BUNDLE_DIRS_OWNER):
            result = HandleMigrateBundleDirsOwner(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::GET_CACHE_DISK_USAGE_FROM_PATH):
            result = HandleGetCacheDiskUsageFromPath(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::COPY_EXTEND_PROFILE_FILE):
            result = HandleCopyExtendProfileFile(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::COPY_ABC_FILE):
            result = HandleCopyAbcFile(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::COPY_EXTEND_RESOURCE_FILE):
            result = HandleCopyExtendResourceFile(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::CREATE_PRINT_SERVICE_DIR):
            result = HandleCreatePrintServiceDir(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::BUNDLE_INSTALL_FINISHED):
            result = HandleBundleInstallFinished(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::COPY_HQF_FILE):
            result = HandleCopyHqfFile(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::LINK_DEDUPED_SO):
            result = HandleLinkDedupedSo(data, reply);
            break;
        case static_cast<uint32_t>(InstalldInterfaceCode::RESOLVE_VNODE_PATH):
            result = HandleResolveVnodePath(data, reply);
            break;
        default :
            LOG_W(BMS_TAG_INSTALLD, "installd host receives unknown code, code = %{public}u", code);
            int ret = IPCObjectStub::OnRemoteRequest(code, data, reply, option);
            CriticalManager::GetInstance().AfterRequest();
            return ret;
    }
    LOG_D(BMS_TAG_INSTALLD, "installd host finish to process message from client");
    CriticalManager::GetInstance().AfterRequest();
    return result ? NO_ERROR : OHOS::ERR_APPEXECFWK_PARCEL_ERROR;
}

bool InstalldHost::HandleCreateBundleDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t scene = data.ReadInt32();
    std::string bundleDir = Str16ToStr8(data.ReadString16());
    LOG_NOFUNC_I(BMS_TAG_INSTALLD, "CreateBundleDir bundleName=%{public}s scene=%{public}d dir=%{public}s",
        bundleName.c_str(), scene, bundleDir.c_str());
    ErrCode result = CreateBundleDir(bundleName, static_cast<BundleDirScene>(scene), bundleDir);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExtractHapModuleFiles(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<HapModuleExtractParam> info(data.ReadParcelable<HapModuleExtractParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }
    ErrCode result = ExtractHapModuleFiles(*info);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExtractHnpFilesByScene(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<ExtractHnpFilesParam> info(data.ReadParcelable<ExtractHnpFilesParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelable ExtractHnpFilesParam failed");
        return false;
    }

    ErrCode result = ExtractHnpFilesByScene(*info);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExtractQuickFixSoFile(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string hqfFilePath = Str16ToStr8(data.ReadString16());
    std::string nativeLibraryPath = Str16ToStr8(data.ReadString16());
    std::string cpuAbi = Str16ToStr8(data.ReadString16());
    bool isReplace = data.ReadBool();
    int32_t versionCode = data.ReadInt32();
    std::string targetPathSuffix = Str16ToStr8(data.ReadString16());

    ErrCode result = ExtractQuickFixSoFile(
        bundleName, hqfFilePath, nativeLibraryPath, cpuAbi, isReplace, versionCode, targetPathSuffix);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExtractQuickFixRes(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string hqfFilePath = Str16ToStr8(data.ReadString16());
    bool needFakeDecompression = data.ReadBool();
    ErrCode result = ExtractQuickFixRes(bundleName, moduleName, hqfFilePath, needFakeDecompression);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExtractSoFiles(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string hapFilePath = Str16ToStr8(data.ReadString16());
    std::string cpuAbi = Str16ToStr8(data.ReadString16());
    bool needFakeDecompression = data.ReadBool();
    bool isSystemApp = data.ReadBool();
    bool appendModuleName = data.ReadBool();
    ErrCode result = ExtractSoFiles(bundleName, moduleName, hapFilePath, cpuAbi, needFakeDecompression,
        isSystemApp, appendModuleName);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCopyApFile(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    int32_t userId = data.ReadInt32();

    ErrCode result = CopyApFile(bundleName, moduleName, userId);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCopyHapToTempPath(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string hapRealPath = Str16ToStr8(data.ReadString16());
    std::string tempDirName = Str16ToStr8(data.ReadString16());
    std::string hapFileName = Str16ToStr8(data.ReadString16());

    ErrCode result = CopyHapToTempPath(bundleName, hapRealPath, tempDirName, hapFileName);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExtractArkProfile(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string hapFilePath = Str16ToStr8(data.ReadString16());
    int32_t userId = data.ReadInt32();
    ErrCode result = ExtractArkProfile(bundleName, moduleName, hapFilePath, userId);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExtractArkNative(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string hapFilePath = Str16ToStr8(data.ReadString16());
    std::string cpuAbi = Str16ToStr8(data.ReadString16());
    bool needFakeDecompression = data.ReadBool();
    bool isSystemApp = data.ReadBool();
    int32_t userId = data.ReadInt32();
    ErrCode result = ExtractArkNative(bundleName, moduleName, hapFilePath, cpuAbi, needFakeDecompression,
        isSystemApp, userId);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExtractResourceFiles(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string hapFilePath = Str16ToStr8(data.ReadString16());
    bool needFakeDecompression = data.ReadBool();
    bool useNewCodeDir = data.ReadBool();
    bool useModuleTmp = data.ReadBool();
    ErrCode result = ExtractResourceFiles(bundleName, moduleName, hapFilePath, needFakeDecompression,
        useNewCodeDir, useModuleTmp);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExtractResFileDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string hapFilePath = Str16ToStr8(data.ReadString16());
    bool needFakeDecompression = data.ReadBool();
    bool isSystemApp = data.ReadBool();
    bool useNewCodeDir = data.ReadBool();
    bool useModuleTmp = data.ReadBool();
    bool hasBuildHash = data.ReadBool();
    ErrCode result = ExtractResFileDir(bundleName, moduleName, hapFilePath, needFakeDecompression, isSystemApp,
        useNewCodeDir, useModuleTmp, hasBuildHash);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExtractNPAPIPlugin(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string hapFilePath = Str16ToStr8(data.ReadString16());
    int32_t userId = data.ReadInt32();
    ErrCode result = ExtractNPAPIPlugin(bundleName, moduleName, hapFilePath, userId);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExtractPluginModuleFiles(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<ExtractModuleFilesParam> param(data.ReadParcelable<ExtractModuleFilesParam>());
    if (param == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }

    ErrCode result = ExtractPluginModuleFiles(*param);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExtractServiceModuleFiles(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<ExtractModuleFilesParam> info(data.ReadParcelable<ExtractModuleFilesParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }

    ErrCode result = ExtractServiceModuleFiles(*info);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExtractSharedModuleFiles(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<ExtractModuleFilesParam> param(data.ReadParcelable<ExtractModuleFilesParam>());
    if (param == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }
    ErrCode result = ExtractSharedModuleFiles(*param);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleProcessBundleInstallNative(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<InstallHnpParam> info(data.ReadParcelable<InstallHnpParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }

    ErrCode result = ProcessBundleInstallNative(*info);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleProcessBundleUnInstallNative(MessageParcel &data, MessageParcel &reply)
{
    std::string userId = Str16ToStr8(data.ReadString16());
    std::string packageName = Str16ToStr8(data.ReadString16());

    ErrCode result = ProcessBundleUnInstallNative(userId, packageName);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExecuteAOT(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<AOTArgs> aotArgs(data.ReadParcelable<AOTArgs>());
    if (aotArgs == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }

    std::vector<uint8_t> pendSignData;
    ErrCode result = ExecuteAOT(*aotArgs, pendSignData);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (result == ERR_APPEXECFWK_INSTALLD_SIGN_AOT_DISABLE) {
        if (!reply.WriteUInt8Vector(pendSignData)) {
            LOG_E(BMS_TAG_INSTALLD, "WriteParcelable ExecuteAOT failed");
            return false;
        }
    }
    return true;
}

bool InstalldHost::HandlePendSignAOT(MessageParcel &data, MessageParcel &reply)
{
    std::string anFileName = Str16ToStr8(data.ReadString16());
    std::vector<uint8_t> signData;
    if (!data.ReadUInt8Vector(&signData)) {
        LOG_E(BMS_TAG_INSTALLD, "ReadUInt8Vector PendSignAOT failed");
        return false;
    }
    ErrCode result = PendSignAOT(anFileName, signData);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleStopAOT(MessageParcel &data, MessageParcel &reply)
{
    ErrCode result = StopAOT();
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleDeleteUninstallTmpDirs(MessageParcel &data, MessageParcel &reply)
{
    uint32_t size = 0;
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Uint32, data, size);
    uint32_t maxSize = 1000;
    if (size > maxSize) {
        LOG_E(BMS_TAG_INSTALLD, "size too large");
        return false;
    }
    std::vector<std::string> dirs;
    dirs.reserve(size);
    for (uint32_t i = 0; i < size; i++) {
        std::string dir;
        READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(String, data, dir);
        dirs.emplace_back(dir);
    }
    ErrCode result = DeleteUninstallTmpDirs(dirs);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleRenameModuleDir(MessageParcel &data, MessageParcel &reply)
{
    std::string oldPath = Str16ToStr8(data.ReadString16());
    std::string newPath = Str16ToStr8(data.ReadString16());
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t scene = data.ReadInt32();
    ErrCode result = RenameModuleDir(oldPath, newPath, bundleName, static_cast<BundleDirScene>(scene));
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleRenameModuleInstallDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    ErrCode result = RenameModuleInstallDir(bundleName, moduleName);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleRenameLibsInstallDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    ErrCode result = RenameLibsInstallDir(bundleName);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleRenameSoInstallDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string relativeSoPath = Str16ToStr8(data.ReadString16());
    ErrCode result = RenameSoInstallDir(bundleName, relativeSoPath);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleRenameBundleCodeDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t op = data.ReadInt32();
    ErrCode result = RenameBundleCodeDir(bundleName, static_cast<CodeDirRenameOp>(op));
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleRenameSkillModuleInstallDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    ErrCode result = RenameSkillModuleInstallDir(bundleName, moduleName);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleRenameSkillModuleTempDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    ErrCode result = RenameSkillModuleTempDir(bundleName, moduleName);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCreateBundleDataDir(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<CreateDirParam> info(data.ReadParcelable<CreateDirParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }
    ErrCode result = CreateBundleDataDir(*info);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCreateBundleDataDirWithVector(MessageParcel &data, MessageParcel &reply)
{
    auto createDirParamSize = data.ReadInt32();
    if (createDirParamSize <= 0 || createDirParamSize > Constants::MAX_APP_UID) {
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_PARCEL_ERROR);
        return false;
    }
    std::vector<CreateDirParam> createDirParams;
    for (int32_t index = 0; index < createDirParamSize; ++index) {
        std::unique_ptr<CreateDirParam> info(data.ReadParcelable<CreateDirParam>());
        if (info == nullptr) {
            LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
            return false;
        }
        createDirParams.emplace_back(*info);
    }

    ErrCode result = CreateBundleDataDirWithVector(createDirParams);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleRemoveBundleDataDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t userId = data.ReadInt32();
    bool isAtomicService = data.ReadBool();
    bool async = data.ReadBool();
    ErrCode result = RemoveBundleDataDir(bundleName, userId, isAtomicService, async);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleRemoveModuleDataDir(MessageParcel &data, MessageParcel &reply)
{
    std::string moduleName = Str16ToStr8(data.ReadString16());
    int userId = data.ReadInt32();
    ErrCode result = RemoveModuleDataDir(moduleName, userId);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleRemoveDir(MessageParcel &data, MessageParcel &reply)
{
    std::string removedDir = Str16ToStr8(data.ReadString16());
    int32_t scene = data.ReadInt32();
    std::string bundleName = Str16ToStr8(data.ReadString16());
    bool async = data.ReadBool();
    ErrCode result = RemoveDir(removedDir, static_cast<BundleDirScene>(scene), bundleName, async);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleGetDiskUsageFromPath(MessageParcel &data, MessageParcel &reply)
{
    auto cachePathSize = data.ReadUint32();
    if (cachePathSize == 0 || cachePathSize > Constants::MAX_CACHE_DIR_SIZE) {
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_PARCEL_ERROR);
        return false;
    }
    std::vector<std::string> cachePaths;
    cachePaths.reserve(cachePathSize);
    for (uint32_t i = 0; i < cachePathSize; i++) {
        std::string path;
        READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(String, data, path);
        cachePaths.emplace_back(path);
    }
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t scene = data.ReadInt32();
    int64_t timeoutMs = data.ReadInt64();
    int64_t statSize = 0;
    ErrCode result =
        GetDiskUsageFromPath(cachePaths, bundleName, static_cast<BundleDirScene>(scene), statSize, timeoutMs);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (!reply.WriteInt64(statSize)) {
        LOG_E(BMS_TAG_INSTALLD, "HandleGetDiskUsageFromPath write failed");
        return false;
    }
    return true;
}
bool InstalldHost::HandleGetBundleInodeCount(MessageParcel &data, MessageParcel &reply)
{
    LOG_NOFUNC_D(BMS_TAG_INSTALLD, "HandleGetBundleInodeCount start");
    int32_t uid = data.ReadInt32();
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t userId = data.ReadInt32();
    int32_t appIndex = data.ReadInt32();
    uint64_t inodeCount = 0;
    ErrCode result = GetBundleInodeCount(uid, inodeCount, bundleName, userId, appIndex);
    if (!reply.WriteInt32(result)) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLD, "Handle Get Inode Count write result failed");
        return false;
    }
    if (result == ERR_OK) {
        if (!reply.WriteUint64(inodeCount)) {
            LOG_NOFUNC_E(BMS_TAG_INSTALLD, "Handle Get Inode Count write inodeCount failed");
            return false;
        }
    }
    return true;
}

bool InstalldHost::HandleCleanBundleDataDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleDir = Str16ToStr8(data.ReadString16());
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t userId = data.ReadInt32();
    ErrCode result = CleanBundleDataDir(bundleDir, bundleName, userId);
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCleanBundleDataDirByName(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int userid = data.ReadInt32();
    int appIndex = data.ReadInt32();
    bool isAtomicService = data.ReadBool();
    ErrCode result = CleanBundleDataDirByName(bundleName, userid, appIndex, isAtomicService);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCleanBundleDirs(MessageParcel &data, MessageParcel &reply)
{
    uint32_t dirSize = data.ReadUint32();
    if (dirSize == 0 || dirSize > MAX_VEC_SIZE) {
        APP_LOGE("dir count is error");
        return false;
    }
    std::vector<std::string> dirs;
    for (uint32_t i = 0; i < dirSize; i++) {
        std::string path;
        READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(String, data, path);
        dirs.emplace_back(path);
    }
    
    bool keepParent = data.ReadBool();
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t scene = data.ReadInt32();
    ErrCode result = CleanBundleDirs(dirs, keepParent, bundleName, static_cast<BundleDirScene>(scene));
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleGetBundleStats(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t userId = data.ReadInt32();
    std::unordered_set<int32_t> uids;
    int32_t uidSize = data.ReadInt32();
    if (uidSize < BUNDLE_UID_SIZE || uidSize > (MAX_BUNDLE_SA_UID_SIZE + BUNDLE_UID_SIZE)) {
        LOG_E(BMS_TAG_INSTALLD, "uidSize out of range");
        return false;
    }
    for (int32_t i = 0; i < uidSize; ++i) {
        int32_t uid = data.ReadInt32();
        uids.emplace(uid);
    }
    int32_t appIndex = data.ReadInt32();
    uint32_t statFlag = data.ReadUint32();
    std::vector<std::string> moduleNameList;
    if (!data.ReadStringVector(&moduleNameList)) {
        return false;
    }
    std::vector<int64_t> bundleStats;
    int64_t inodeCount = -1;
    ErrCode result = GetBundleStats(bundleName, userId, bundleStats, uids, appIndex, statFlag,
        moduleNameList, &inodeCount);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (!reply.WriteInt64Vector(bundleStats)) {
        LOG_E(BMS_TAG_INSTALLD, "HandleGetBundleStats write failed");
        return false;
    }
    if (!reply.WriteInt64(inodeCount)) {
        LOG_E(BMS_TAG_INSTALLD, "HandleGetBundleStats write inodeCount failed");
        return false;
    }
    return true;
}

bool InstalldHost::HandleBatchGetBundleStats(MessageParcel &data, MessageParcel &reply)
{
    int32_t size = 0;
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, data, size);
    if (size < 0 || size > MAX_BATCH_QUERY_BUNDLE_SIZE) {
        LOG_E(BMS_TAG_INSTALLD, "size out of range");
        return false;
    }
    std::vector<std::string> bundleNames;
    bundleNames.reserve(size);
    for (int32_t i = 0; i < size; i++) {
        std::string bundleName = Str16ToStr8(data.ReadString16());
        bundleNames.emplace_back(bundleName);
    }
    std::unordered_map<std::string, std::unordered_set<int32_t>> uidMap;
    int32_t uidMapSize = data.ReadInt32();
    if (uidMapSize < 0 || uidMapSize > MAX_BATCH_QUERY_BUNDLE_SIZE) {
        LOG_E(BMS_TAG_INSTALLD, "param invalid");
        return false;
    }
    for (int32_t i = 0; i < uidMapSize; ++i) {
        std::string bundleName = Str16ToStr8(data.ReadString16());
        int32_t uidSize = data.ReadInt32();
        if (uidSize < BUNDLE_UID_SIZE || uidSize > (MAX_BUNDLE_SA_UID_SIZE + BUNDLE_UID_SIZE)) {
            LOG_E(BMS_TAG_INSTALLD, "uidSize out of range");
            return false;
        }
        std::unordered_set<int32_t> uidSet;
        for (int32_t j = 0; j < uidSize; ++j) {
            int32_t uid = data.ReadInt32();
            uidSet.emplace(uid);
        }
        uidMap.emplace(bundleName, uidSet);
    }
    int32_t userId = data.ReadInt32();
    std::vector<BundleStorageStats> bundleStats;
    ErrCode result = BatchGetBundleStats(bundleNames, uidMap, bundleStats, userId);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    int32_t statsSize = static_cast<int32_t>(bundleStats.size());
    if (!reply.WriteInt32(statsSize)) {
        LOG_E(BMS_TAG_INSTALLD, "Write bundleStats size failed");
        return false;
    }
    for (const auto &stat : bundleStats) {
        if (!reply.WriteParcelable(&stat)) {
            LOG_E(BMS_TAG_INSTALLD, "Write BundleStats failed");
            return false;
        }
    }
    return true;
}

bool InstalldHost::HandleGetAllBundleStats(MessageParcel &data, MessageParcel &reply)
{
    auto uidSize = data.ReadInt32();
    if (uidSize == 0 || uidSize > Constants::CAPACITY_SIZE) {
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_PARCEL_ERROR);
        return false;
    }
    std::vector<int32_t> uids;
    for (int32_t index = 0; index < uidSize; ++index) {
        int32_t uid = data.ReadInt32();
        uids.emplace_back(uid);
    }
    std::vector<std::string> bundleNames;
    int32_t nameSize = data.ReadInt32();
    if (nameSize < 0 || nameSize > Constants::CAPACITY_SIZE) {
        LOG_E(BMS_TAG_INSTALLD, "HandleGetAllBundleStats nameSize out of range");
        return false;
    }
    for (int32_t index = 0; index < nameSize; ++index) {
        bundleNames.push_back(Str16ToStr8(data.ReadString16()));
    }
    int32_t userId = data.ReadInt32();
    std::vector<int64_t> bundleStats;
    ErrCode result = GetAllBundleStats(bundleStats, uids, bundleNames, userId);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (!reply.WriteInt64Vector(bundleStats)) {
        LOG_E(BMS_TAG_INSTALLD, "HandleGetAllBundleStats write failed");
        return false;
    }
    return true;
}

bool InstalldHost::HandleSetDirApl(MessageParcel &data, MessageParcel &reply)
{
    std::string dataDir = Str16ToStr8(data.ReadString16());
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string apl = Str16ToStr8(data.ReadString16());
    bool isPreInstallApp = data.ReadBool();
    bool debug = data.ReadBool();
    int32_t uid = data.ReadInt32();
    ErrCode result = SetDirApl(dataDir, bundleName, apl, isPreInstallApp, debug, uid);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleSetDirsApl(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<CreateDirParam> info(data.ReadParcelable<CreateDirParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }

    bool isExtensionDir = data.ReadBool();
    ErrCode result = SetDirsApl(*info, isExtensionDir);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleSetFileConForce(MessageParcel &data, MessageParcel &reply)
{
    uint32_t pathSize = data.ReadUint32();
    if (pathSize == 0 || pathSize > MAX_VEC_SIZE) {
        APP_LOGE("path count is error");
        return false;
    }
    std::vector<std::string> paths;
    for (uint32_t i = 0; i < pathSize; ++i) {
        std::string path = Str16ToStr8(data.ReadString16());
        paths.emplace_back(path);
    }
    std::unique_ptr<CreateDirParam> info(data.ReadParcelable<CreateDirParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }
    ErrCode result = SetFileConForce(paths, *info);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleStopSetFileCon(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<CreateDirParam> info(data.ReadParcelable<CreateDirParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }
    int32_t reason = data.ReadInt32();
    ErrCode result = StopSetFileCon(*info, reason);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleSetArkStartupCacheApl(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string dataDir = Str16ToStr8(data.ReadString16());
    ErrCode result = SetArkStartupCacheApl(bundleName, dataDir);
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleGetBundleCachePath(MessageParcel &data, MessageParcel &reply)
{
    std::string dir = Str16ToStr8(data.ReadString16());
    std::vector<std::string> cachePath;
    ErrCode result = GetBundleCachePath(dir, cachePath);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (!reply.WriteStringVector(cachePath)) {
        LOG_E(BMS_TAG_INSTALLD, "fail to GetBundleCachePath from reply");
        return false;
    }
    return true;
}

bool InstalldHost::HandleScanDir(MessageParcel &data, MessageParcel &reply)
{
    std::string dir = Str16ToStr8(data.ReadString16());
    ScanMode scanMode = static_cast<ScanMode>(data.ReadInt32());
    ResultMode resultMode = static_cast<ResultMode>(data.ReadInt32());
    std::vector<std::string> paths;
    ErrCode result = ScanDir(dir, scanMode, resultMode, paths);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (!reply.WriteStringVector(paths)) {
        LOG_E(BMS_TAG_INSTALLD, "fail to Scan from reply");
        return false;
    }

    return true;
}

bool InstalldHost::HandleGetTopNLargestItemsInAppDataDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t appIndex = data.ReadInt32();
    int32_t userId = data.ReadInt32();
    int32_t timeout = data.ReadInt32();

    LOG_D(BMS_TAG_INSTALLD, "get top N -n %{public}s, -a %{public}d, -u %{public}d, -t %{public}d",
        bundleName.c_str(), appIndex, userId, timeout);

    std::string largestItems;
    ErrCode result = GetTopNLargestItemsInAppDataDir(bundleName, appIndex, userId, timeout, largestItems);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);

    // Use WriteRawData to handle large JSON strings (bypass IPC size limit)
    size_t dataSize = largestItems.size();
    if (!reply.WriteUint64(dataSize)) {
        LOG_E(BMS_TAG_INSTALLD, "failed to write largestItems data size");
        return false;
    }
    if (dataSize > 0) {
        if (!reply.WriteRawData(reinterpret_cast<const uint8_t *>(largestItems.c_str()), dataSize)) {
            LOG_E(BMS_TAG_INSTALLD, "failed to write largestItems raw data, size: %{public}zu", dataSize);
            return false;
        }
    }

    LOG_D(BMS_TAG_INSTALLD, "HandleGetTopNLargestItemsInAppDataDir: returned JSON string, size: %{public}zu",
        largestItems.size());

    return true;
}

bool InstalldHost::HandleGetAppDataFileCategoryStats(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t appIndex = data.ReadInt32();
    int32_t userId = data.ReadInt32();
    int32_t timeout = data.ReadInt32();

    LOG_NOFUNC_D(BMS_TAG_INSTALLD,
        "GetAppDataFileCategoryStats -n %{public}s, -a %{public}d, -u %{public}d, -t %{public}d",
        bundleName.c_str(), appIndex, userId, timeout);

    std::string categoryStatsJson;
    ErrCode result = GetAppDataFileCategoryStats(bundleName, appIndex, userId, timeout, categoryStatsJson);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);

    size_t dataSize = categoryStatsJson.size();
    if (!reply.WriteUint64(dataSize)) {
        LOG_NOFUNC_E(BMS_TAG_INSTALLD, "failed to write categoryStatsJson data size");
        return false;
    }
    if (dataSize > 0) {
        if (!reply.WriteRawData(reinterpret_cast<const uint8_t *>(categoryStatsJson.c_str()), dataSize)) {
            LOG_NOFUNC_E(BMS_TAG_INSTALLD, "failed to write categoryStatsJson raw data, size: %{public}zu", dataSize);
            return false;
        }
    }

    LOG_NOFUNC_D(BMS_TAG_INSTALLD, "HandleGetAppDataFileCategoryStats: returned JSON string, size: %{public}zu",
        categoryStatsJson.size());

    return true;
}

bool InstalldHost::HandleGetAppDataDirCategorySizes(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t appIndex = data.ReadInt32();
    int32_t userId = data.ReadInt32();
    int32_t timeout = data.ReadInt32();

    LOG_NOFUNC_D(BMS_TAG_INSTALLD,
        "GetDirCategorySizes -n %{public}s, -a %{public}d, -u %{public}d, -t %{public}d",
        bundleName.c_str(), appIndex, userId, timeout);

    int64_t cacheSize = 0;
    int64_t filesSize = 0;
    int64_t databaseSize = 0;
    ErrCode result = GetAppDataDirCategorySizes(bundleName, appIndex, userId, timeout,
        cacheSize, filesSize, databaseSize);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int64, reply, cacheSize);
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int64, reply, filesSize);
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int64, reply, databaseSize);
    return true;
}

bool InstalldHost::HandleMoveHapToInstallDir(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<MoveHapToInstallDirParam> info(data.ReadParcelable<MoveHapToInstallDirParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "MoveHapToInstallDir readParcelableInfo failed");
        return false;
    }

    ErrCode result = MoveHapToInstallDir(*info);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleMoveHapToTempDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string hapFileName = Str16ToStr8(data.ReadString16());
    int32_t hapIndex = data.ReadInt32();

    ErrCode result = MoveHapToTempDir(bundleName, hapFileName, hapIndex);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleRenameDriverKoFile(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string fileName = Str16ToStr8(data.ReadString16());

    ErrCode result = RenameDriverKoFile(bundleName, moduleName, fileName);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleRenameDriverSoFile(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string fileName = Str16ToStr8(data.ReadString16());
    std::string driverDir = Str16ToStr8(data.ReadString16());

    ErrCode result = RenameDriverSoFile(bundleName, moduleName, fileName, driverDir);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleMoveExtendResourceFileToTempDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string srcFilePath = Str16ToStr8(data.ReadString16());

    ErrCode result = MoveExtendResourceFileToTempDir(bundleName, srcFilePath);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleMoveExtendResourceFileToInstallDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string tempFileName = Str16ToStr8(data.ReadString16());

    ErrCode result = MoveExtendResourceFileToInstallDir(bundleName, moduleName, tempFileName);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleMoveHspToInstallDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    uint32_t versionCode = data.ReadUint32();
    bool isEscape = data.ReadBool();

    ErrCode result = MoveHspToInstallDir(bundleName, moduleName, versionCode, isEscape);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleMoveAbcFileToRealDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string abcRelativePath = Str16ToStr8(data.ReadString16());

    ErrCode result = MoveAbcFileToRealDir(bundleName, abcRelativePath);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleBackupSandboxDir(MessageParcel &data, MessageParcel &reply)
{
    int32_t userId = data.ReadInt32();
    std::string sandboxDir = Str16ToStr8(data.ReadString16());
    ErrCode result = BackupSandboxDir(userId, sandboxDir);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleRecoverSandboxDir(MessageParcel &data, MessageParcel &reply)
{
    int32_t userId = data.ReadInt32();
    std::string sandboxDir = Str16ToStr8(data.ReadString16());
    ErrCode result = RecoverSandboxDir(userId, sandboxDir);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleDeleteSandboxDir(MessageParcel &data, MessageParcel &reply)
{
    int32_t userId = data.ReadInt32();
    std::string sandboxDir = Str16ToStr8(data.ReadString16());
    ErrCode result = DeleteSandboxDir(userId, sandboxDir);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleDeleteBackupSandboxDir(MessageParcel &data, MessageParcel &reply)
{
    int32_t userId = data.ReadInt32();
    std::string sandboxDir = Str16ToStr8(data.ReadString16());
    ErrCode result = DeleteBackupSandboxDir(userId, sandboxDir);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCopySharedHsp(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string sourceHspPath = Str16ToStr8(data.ReadString16());
    uint32_t versionCode = static_cast<uint32_t>(data.ReadUint32());
    std::string sourceSignaturePath = Str16ToStr8(data.ReadString16());

    ErrCode result = CopySharedHsp(bundleName, moduleName, sourceHspPath, versionCode, sourceSignaturePath);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCopyServiceHsp(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string sourceHspPath = Str16ToStr8(data.ReadString16());
    uint32_t versionCode = static_cast<uint32_t>(data.ReadUint32());

    ErrCode result = CopyServiceHsp(bundleName, moduleName, sourceHspPath, versionCode);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCopySkillHsp(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string hspFileName = Str16ToStr8(data.ReadString16());
    std::string sourceTempDir = Str16ToStr8(data.ReadString16());
    bool isUpdate = data.ReadBool();

    ErrCode result = CopySkillHsp(bundleName, moduleName, hspFileName, sourceTempDir, isUpdate);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCopyPgoFile(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string pgoFileName = Str16ToStr8(data.ReadString16());
    std::string pgoFileDir = Str16ToStr8(data.ReadString16());
    int32_t userId = data.ReadInt32();

    ErrCode result = CopyPgoFile(bundleName, moduleName, pgoFileName, pgoFileDir, userId);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCopyHapToInstallPath(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<CopyHapToInstallPathParam> info(data.ReadParcelable<CopyHapToInstallPathParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }

    ErrCode result = CopyHapToInstallPath(*info);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCopyPluginHsp(MessageParcel &data, MessageParcel &reply)
{
    std::string hostBundleName = Str16ToStr8(data.ReadString16());
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string sourceHspPath = Str16ToStr8(data.ReadString16());
    std::string sourceSignaturePath = Str16ToStr8(data.ReadString16());

    ErrCode result = CopyPluginHsp(hostBundleName, bundleName, moduleName, sourceHspPath, sourceSignaturePath);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleMkdir(MessageParcel &data, MessageParcel &reply)
{
    std::string dir = Str16ToStr8(data.ReadString16());
    int32_t mode = data.ReadInt32();
    int32_t uid = data.ReadInt32();
    int32_t gid = data.ReadInt32();
    std::unique_ptr<CreateDirParam> info(data.ReadParcelable<CreateDirParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }
    ErrCode result = Mkdir(dir, mode, uid, gid, *info);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleGetFileStat(MessageParcel &data, MessageParcel &reply)
{
    std::string file = Str16ToStr8(data.ReadString16());
    int32_t scene = data.ReadInt32();
    FileStat fileStat;
    ErrCode result = GetFileStat(file, static_cast<BundleDirScene>(scene), fileStat);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (!reply.WriteParcelable(&fileStat)) {
        LOG_E(BMS_TAG_INSTALLD, "fail to GetFileStat from reply");
        return false;
    }

    return true;
}

bool InstalldHost::HandleChangeFileStat(MessageParcel &data, MessageParcel &reply)
{
    std::string file = Str16ToStr8(data.ReadString16());
    std::unique_ptr<FileStat> info(data.ReadParcelable<FileStat>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }
    int32_t scene = data.ReadInt32();

    ErrCode result = ChangeFileStat(file, *info, static_cast<BundleDirScene>(scene));
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExtractDiffFiles(MessageParcel &data, MessageParcel &reply)
{
    std::string filePath = Str16ToStr8(data.ReadString16());
    std::string targetPath = Str16ToStr8(data.ReadString16());
    std::string cpuAbi = Str16ToStr8(data.ReadString16());
    ErrCode result = ExtractDiffFiles(filePath, targetPath, cpuAbi);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleApplyDiffPatch(MessageParcel &data, MessageParcel &reply)
{
    std::string oldSoPath = Str16ToStr8(data.ReadString16());
    std::string diffFilePath = Str16ToStr8(data.ReadString16());
    std::string newSoPath = Str16ToStr8(data.ReadString16());
    int32_t uid = data.ReadInt32();

    ErrCode result = ApplyDiffPatch(oldSoPath, diffFilePath, newSoPath, uid);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleIsExistDir(MessageParcel &data, MessageParcel &reply)
{
    std::string path = Str16ToStr8(data.ReadString16());
    bool isExist = false;
    ErrCode result = IsExistDir(path, isExist);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (!reply.WriteBool(isExist)) {
        LOG_E(BMS_TAG_INSTALLD, "fail to IsExistDir from reply");
        return false;
    }
    return true;
}

bool InstalldHost::HandleIsExistFile(MessageParcel &data, MessageParcel &reply)
{
    std::string path = Str16ToStr8(data.ReadString16());
    bool isExist = false;
    ErrCode result = IsExistFile(path, isExist);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (!reply.WriteBool(isExist)) {
        LOG_E(BMS_TAG_INSTALLD, "fail to IsExistFile from reply");
        return false;
    }
    return true;
}

bool InstalldHost::HandleIsExistApFile(MessageParcel &data, MessageParcel &reply)
{
    std::string path = Str16ToStr8(data.ReadString16());
    bool isExist = false;
    ErrCode result = IsExistApFile(path, isExist);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (!reply.WriteBool(isExist)) {
        LOG_E(BMS_TAG_INSTALLD, "fail to IsExistApFile from reply");
        return false;
    }
    return true;
}

bool InstalldHost::HandleIsDirEmpty(MessageParcel &data, MessageParcel &reply)
{
    std::string dir = Str16ToStr8(data.ReadString16());
    bool isDirEmpty = false;
    ErrCode result = IsDirEmpty(dir, isDirEmpty);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (!reply.WriteBool(isDirEmpty)) {
        LOG_E(BMS_TAG_INSTALLD, "write isDirEmpty failed");
        return false;
    }
    return true;
}

bool InstalldHost::HandObtainQuickFixFileDir(MessageParcel &data, MessageParcel &reply)
{
    std::string dir = Str16ToStr8(data.ReadString16());
    std::vector<std::string> dirVec;
    ErrCode result = ObtainQuickFixFileDir(dir, dirVec);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if ((result == ERR_OK) && !reply.WriteStringVector(dirVec)) {
        LOG_E(BMS_TAG_INSTALLD, "fail to obtain quick fix file dir from reply");
        return false;
    }
    return true;
}

bool InstalldHost::HandCopyFiles(MessageParcel &data, MessageParcel &reply)
{
    std::string sourceDir = Str16ToStr8(data.ReadString16());
    std::string destinationDir = Str16ToStr8(data.ReadString16());
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t scene = data.ReadInt32();

    ErrCode result = CopyFiles(sourceDir, destinationDir, bundleName, static_cast<BundleDirScene>(scene));
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCopyHqfFile(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string hqfSourceRelativePath = Str16ToStr8(data.ReadString16());
    uint32_t versionCode = data.ReadUint32();
    QuickFixTargetParam targetParam;
    targetParam.type = static_cast<QuickFixType>(data.ReadInt32());
    targetParam.targetPathSuffix = Str16ToStr8(data.ReadString16());
    ErrCode result = CopyHqfFile(bundleName, moduleName, hqfSourceRelativePath, versionCode, targetParam);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCopyExtendResourceFile(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    ErrCode result = CopyExtendResourceFile(bundleName, moduleName);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCopyExtendProfileFile(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string profileSourceRelativePath = Str16ToStr8(data.ReadString16());
    bool isUpdate = data.ReadBool();
    ErrCode result = CopyExtendProfileFile(bundleName, profileSourceRelativePath, isUpdate);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandGetNativeLibraryFileNames(MessageParcel &data, MessageParcel &reply)
{
    std::string filePath = Str16ToStr8(data.ReadString16());
    std::string cupAbi = Str16ToStr8(data.ReadString16());
    std::vector<std::string> fileNames;
    ErrCode result = GetNativeLibraryFileNames(filePath, cupAbi, fileNames);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if ((result == ERR_OK) && !reply.WriteStringVector(fileNames)) {
        LOG_E(BMS_TAG_INSTALLD, "fail to obtain fileNames from reply");
        return false;
    }
    return true;
}

bool InstalldHost::HandVerifyCodeSignature(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<CodeSignatureParam> info(data.ReadParcelable<CodeSignatureParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }

    ErrCode result = VerifyCodeSignature(*info);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCheckEncryption(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<CheckEncryptionParam> info(data.ReadParcelable<CheckEncryptionParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }

    bool isEncryption = false;
    ErrCode result = CheckEncryption(*info, isEncryption);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (!reply.WriteBool(isEncryption)) {
        LOG_E(BMS_TAG_INSTALLD, "write isEncryption failed");
        return false;
    }
    return true;
}

bool InstalldHost::HandMoveModuleSoFilesToRealPath(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    uint32_t versionCode = data.ReadUint32();
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string nativeLibraryPath = Str16ToStr8(data.ReadString16());

    ErrCode result = MoveModuleSoFilesToRealPath(bundleName, versionCode, moduleName, nativeLibraryPath);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandMoveHapSoFilesToRealPath(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string nativeLibraryPath = Str16ToStr8(data.ReadString16());
    bool isBundleUpdate = data.ReadBool();
    bool needDeleteOldLibraryPath = data.ReadBool();

    ErrCode result = MoveHapSoFilesToRealPath(bundleName, moduleName, nativeLibraryPath, isBundleUpdate,
        needDeleteOldLibraryPath);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}


bool InstalldHost::HandExtractDriverSoFiles(MessageParcel &data, MessageParcel &reply)
{
    std::string srcPath = Str16ToStr8(data.ReadString16());
    int32_t size = data.ReadInt32();
    if (size < 0 || size > Constants::MAX_JSON_ARRAY_LENGTH) {
        LOG_E(BMS_TAG_INSTALLD, "HandExtractDriverSoFiles invalid size: %{public}d", size);
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
        return false;
    }
    std::unordered_multimap<std::string, std::string> dirMap;
    CONTAINER_SECURITY_VERIFY(data, size, &dirMap);
    for (int32_t index = 0; index < size; ++index) {
        std::string originalDir = Str16ToStr8(data.ReadString16());
        std::string destinedDir = Str16ToStr8(data.ReadString16());
        dirMap.emplace(originalDir, destinedDir);
    }

    ErrCode result = ExtractDriverSoFiles(srcPath, dirMap);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExtractDriverKoFiles(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<ExtractParam> extractParam(data.ReadParcelable<ExtractParam>());
    if (extractParam == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "HandleExtractDriverKoFiles read extractParam failed");
        return false;
    }
    int32_t size = data.ReadInt32();
    if (size < 0 || size > Constants::MAX_JSON_ARRAY_LENGTH) {
        LOG_E(BMS_TAG_INSTALLD, "HandleExtractDriverKoFiles invalid size: %{public}d", size);
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
        return false;
    }
    std::unordered_multimap<std::string, std::string> dirMap;
    CONTAINER_SECURITY_VERIFY(data, size, &dirMap);
    for (int32_t index = 0; index < size; ++index) {
        std::string originalDir = Str16ToStr8(data.ReadString16());
        std::string destinedDir = Str16ToStr8(data.ReadString16());
        dirMap.emplace(originalDir, destinedDir);
    }

    ErrCode result = ExtractDriverKoFiles(*extractParam, dirMap);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandExtractEncryptedSoFiles(MessageParcel &data, MessageParcel &reply)
{
    std::string hapPath = Str16ToStr8(data.ReadString16());
    std::string realSoFilesPath = Str16ToStr8(data.ReadString16());
    std::string cpuAbi = Str16ToStr8(data.ReadString16());
    std::string tmpSoPath = Str16ToStr8(data.ReadString16());
    int32_t uid = data.ReadInt32();

    ErrCode result = ExtractEncryptedSoFiles(hapPath, realSoFilesPath, cpuAbi, tmpSoPath, uid);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandVerifyCodeSignatureForHap(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<CodeSignatureParam> info(data.ReadParcelable<CodeSignatureParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }

    ErrCode result = VerifyCodeSignatureForHap(*info);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandDeliverySignProfile(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t profileBlockLength = data.ReadInt32();
    if (profileBlockLength <= 0 || profileBlockLength > Constants::MAX_PARCEL_CAPACITY) {
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_PARCEL_ERROR);
        return false;
    }
    auto dataInfo = data.ReadRawData(profileBlockLength);
    if (!dataInfo) {
        LOG_E(BMS_TAG_INSTALLD, "readRawData failed");
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_PARCEL_ERROR);
        return false;
    }
    const unsigned char *profileBlock = reinterpret_cast<const unsigned char *>(dataInfo);
    if (profileBlock == nullptr) {
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_PARCEL_ERROR);
        return false;
    }
    int32_t sessionId = 0;
    READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, data, sessionId);
    ErrCode result = DeliverySignProfile(bundleName, profileBlockLength, profileBlock, sessionId);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandRemoveSignProfile(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());

    ErrCode result = RemoveSignProfile(bundleName);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleAddCertAndEnableKey(MessageParcel &data, MessageParcel &reply)
{
    std::string certPath = Str16ToStr8(data.ReadString16());
    size_t dataSize = data.ReadUint32();
    if (dataSize == 0 || dataSize > Constants::CAPACITY_SIZE) {
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_PARCEL_ERROR);
        return false;
    }
    const char *content = reinterpret_cast<const char *>(data.ReadRawData(dataSize));
    if (!content) {
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_PARCEL_ERROR);
        return false;
    }
    std::string certContent(content, dataSize);
    if (certPath.empty() || certContent.empty() || certPath.size() > Constants::BMS_MAX_PATH_LENGTH ||
        certContent.size() > Constants::CAPACITY_SIZE) {
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_PARCEL_ERROR);
        return false;
    }
    ErrCode result = AddCertAndEnableKey(certPath, certContent);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleGetEnterpriseCertInfo(MessageParcel &data, MessageParcel &reply)
{
    std::string certPath = Str16ToStr8(data.ReadString16());
    if (certPath.empty() || certPath.size() > Constants::BMS_MAX_PATH_LENGTH) {
        LOG_E(BMS_TAG_INSTALLD, "cert path is empty or too long, size: %{public}zu", certPath.size());
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
        return false;
    }
    EnterpriseCertInfo certInfo;
    ErrCode result = GetEnterpriseCertInfo(certPath, certInfo);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (result == ERR_OK && !reply.WriteParcelable(&certInfo)) {
        LOG_E(BMS_TAG_INSTALLD, "write cert info failed");
        return false;
    }
    return true;
}

bool InstalldHost::HandleCreateReconcileCache(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<ReconcileCacheParam> param(data.ReadParcelable<ReconcileCacheParam>());
    if (param == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelable reconcile cache param failed");
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_PARCEL_ERROR);
        return false;
    }
    ErrCode result = CreateReconcileCache(*param);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleRemoveReconcileCache(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    ErrCode result = RemoveReconcileCache(bundleName);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleParseReconcileCache(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    ReconcileCacheParam param;
    ErrCode result = ParseReconcileCache(bundleName, param);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (result != ERR_OK) {
        return true;
    }
    if (!reply.WriteParcelable(&param)) {
        LOG_E(BMS_TAG_INSTALLD, "write reconcile cache param failed");
        return false;
    }
    return true;
}

bool InstalldHost::HandleQueryAllReconcileCache(MessageParcel &data, MessageParcel &reply)
{
    // v13 batch query: no request payload; the reply carries the count and
    // the record list only when the result is ERR_OK (per-file failures were
    // skipped inside the walk — they never fail the transfer).
    std::vector<ReconcileCacheParam> params;
    ErrCode result = QueryAllReconcileCache(params);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (result != ERR_OK) {
        return true;
    }
    if (!reply.WriteInt32(static_cast<int32_t>(params.size()))) {
        LOG_E(BMS_TAG_INSTALLD, "write reconcile cache count failed");
        return false;
    }
    for (const auto &param : params) {
        if (!reply.WriteParcelable(&param)) {
            LOG_E(BMS_TAG_INSTALLD, "write reconcile cache param failed");
            return false;
        }
    }
    return true;
}

bool InstalldHost::HandleBatchCreateReconcileCache(MessageParcel &data, MessageParcel &reply)
{
    // v15 batch create: the whole list is read and validated before any
    // record is processed — a transfer failure rejects the batch with no
    // partial writes (the per-record fan-out runs installd-side after).
    int32_t count = 0;
    if (!data.ReadInt32(count)) {
        LOG_E(BMS_TAG_INSTALLD, "read reconcile cache count failed");
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_PARCEL_ERROR);
        return false;
    }
    if (count < 0 || count > MAX_RECONCILE_CACHE_PARCEL_COUNT) {
        LOG_E(BMS_TAG_INSTALLD, "invalid reconcile cache count %{public}d", count);
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_PARCEL_ERROR);
        return false;
    }
    std::vector<ReconcileCacheParam> params;
    params.reserve(static_cast<size_t>(count));
    for (int32_t i = 0; i < count; ++i) {
        std::unique_ptr<ReconcileCacheParam> param(data.ReadParcelable<ReconcileCacheParam>());
        if (param == nullptr) {
            LOG_E(BMS_TAG_INSTALLD, "readParcelable reconcile cache param failed");
            WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_PARCEL_ERROR);
            return false;
        }
        params.push_back(std::move(*param));
    }
    int32_t failedCount = 0;
    ErrCode result = BatchCreateReconcileCache(params, failedCount);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (result == ERR_OK && !reply.WriteInt32(failedCount)) {
        LOG_E(BMS_TAG_INSTALLD, "write reconcile cache failedCount failed");
        return false;
    }
    return true;
}

bool InstalldHost::HandleSetEncryptionDir(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<EncryptionParam> info(data.ReadParcelable<EncryptionParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }
    std::string keyId = "";

    ErrCode result = SetEncryptionPolicy(*info, keyId);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (!reply.WriteString(keyId)) {
        LOG_E(BMS_TAG_INSTALLD, "write keyId failed");
        return false;
    }
    return true;
}

bool InstalldHost::HandleDeleteEncryptionKeyId(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<EncryptionParam> info(data.ReadParcelable<EncryptionParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }

    ErrCode result = DeleteEncryptionKeyId(*info);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleRemoveExtensionDir(MessageParcel &data, MessageParcel &reply)
{
    int32_t userId = data.ReadInt32();
    int32_t extensionBundleDirSize = data.ReadInt32();
    if (extensionBundleDirSize <= 0 || extensionBundleDirSize > MAX_BATCH_QUERY_BUNDLE_SIZE) {
        APP_LOGE("extensionBundleDirs count is error");
        return false;
    }
    std::vector<std::string> extensionBundleDirs;
    for (int32_t i = 0; i < extensionBundleDirSize; i++) {
        std::string extensionBundleDir = data.ReadString();
        if (extensionBundleDir.empty()) {
            APP_LOGE("extensionBundleDirs %{public}d is empty", i);
            return false;
        }
        extensionBundleDirs.push_back(extensionBundleDir);
    }
    ErrCode result = RemoveExtensionDir(userId, extensionBundleDirs);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleIsExistExtensionDir(MessageParcel &data, MessageParcel &reply)
{
    int32_t userId = data.ReadInt32();
    std::string extensionBundleDir = Str16ToStr8(data.ReadString16());

    bool isExist = false;
    ErrCode result = IsExistExtensionDir(userId, extensionBundleDir, isExist);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (!reply.WriteBool(isExist)) {
        LOG_E(BMS_TAG_INSTALLD, "fail to write bool from reply");
        return false;
    }
    return true;
}

bool InstalldHost::HandleGetExtensionSandboxTypeList(MessageParcel &data, MessageParcel &reply)
{
    std::vector<std::string> typeList;
    ErrCode result = GetExtensionSandboxTypeList(typeList);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (result == ERR_OK) {
        if (!reply.WriteStringVector(typeList)) {
            APP_LOGE("write failed");
            return false;
        }
    }
    return true;
}

bool InstalldHost::HandleAddUserDirDeleteDfx(MessageParcel &data, MessageParcel &reply)
{
    int32_t userId = data.ReadInt32();
    ErrCode result = AddUserDirDeleteDfx(userId);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (result != ERR_OK) {
        return false;
    }
    return true;
}

bool InstalldHost::HandleCreateExtensionDataDir(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<CreateDirParam> info(data.ReadParcelable<CreateDirParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }
    ErrCode result = CreateExtensionDataDir(*info);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleMoveHapToCodeDir(MessageParcel &data, MessageParcel &reply)
{
    std::string originPath = Str16ToStr8(data.ReadString16());
    std::string targetPath = Str16ToStr8(data.ReadString16());

    ErrCode result = MoveHapToCodeDir(originPath, targetPath);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleMoveSharedHspToCodeDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string sourceHspPath = Str16ToStr8(data.ReadString16());
    uint32_t versionCode = static_cast<uint32_t>(data.ReadUint32());

    ErrCode result = MoveSharedHspToCodeDir(bundleName, moduleName, sourceHspPath, versionCode);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleMovePluginHspToCodeDir(MessageParcel &data, MessageParcel &reply)
{
    std::string hostBundleName = Str16ToStr8(data.ReadString16());
    std::string pluginBundleName = Str16ToStr8(data.ReadString16());
    std::string moduleName = Str16ToStr8(data.ReadString16());
    std::string sourceHspPath = Str16ToStr8(data.ReadString16());

    ErrCode result = MovePluginHspToCodeDir(hostBundleName, pluginBundleName, moduleName, sourceHspPath);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCreateDataGroupDirs(MessageParcel &data, MessageParcel &reply)
{
    auto dataGroupSize = data.ReadUint32();
    if (dataGroupSize == 0 || dataGroupSize > MAX_VEC_SIZE) {
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_PARCEL_ERROR);
        return false;
    }
    std::vector<CreateDirParam> params;
    for (uint32_t index = 0; index < dataGroupSize; ++index) {
        std::unique_ptr<CreateDirParam> info(data.ReadParcelable<CreateDirParam>());
        if (info == nullptr) {
            LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
            return false;
        }
        params.emplace_back(*info);
    }

    ErrCode result = CreateDataGroupDirs(params);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleDeleteDataGroupDirs(MessageParcel &data, MessageParcel &reply)
{
    uint32_t uuidSize = data.ReadUint32();
    if (uuidSize == 0 || uuidSize > MAX_VEC_SIZE) {
        APP_LOGE("uuidSize count is error");
        return false;
    }
    std::vector<std::string> uuidList;
    for (uint32_t i = 0; i < uuidSize; i++) {
        std::string uuid = data.ReadString();
        if (uuid.empty()) {
            APP_LOGE("uuid %{public}d is empty", i);
            return false;
        }
        uuidList.emplace_back(uuid);
    }
    int32_t userId = data.ReadInt32();
    ErrCode result = DeleteDataGroupDirs(uuidList, userId);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleMigrateData(MessageParcel &data, MessageParcel &reply)
{
    int32_t size = data.ReadInt32();
    if (size < 0 || size > Constants::MAX_JSON_ARRAY_LENGTH) {
        LOG_E(BMS_TAG_INSTALLD, "HandleMigrateData invalid size: %{public}d", size);
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
        return false;
    }
    std::vector<std::string> sourcePaths;
    CONTAINER_SECURITY_VERIFY(data, size, &sourcePaths);
    for (int32_t index = 0; index < size; ++index) {
        std::string path = Str16ToStr8(data.ReadString16());
        sourcePaths.emplace_back(path);
    }
    std::string destinationPath = Str16ToStr8(data.ReadString16());
    ErrCode result = MigrateData(sourcePaths, destinationPath);

    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleLoadInstalls(MessageParcel &data, MessageParcel &reply)
{
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_OK);
    return true;
}

bool InstalldHost::HandleClearDir(MessageParcel &data, MessageParcel &reply)
{
    std::string dir = data.ReadString();
    int32_t scene = data.ReadInt32();
    ErrCode result = ClearDir(dir, static_cast<BundleDirScene>(scene));
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleHashSoFile(MessageParcel &data, MessageParcel &reply)
{
    std::string soPath = data.ReadString();
    uint32_t catchSoNum = data.ReadUint32();
    uint64_t catchSoMaxSize = data.ReadUint64();
    std::vector<std::string> soName;
    std::vector<std::string> soHash;
    ErrCode result = HashSoFile(soPath, catchSoNum, catchSoMaxSize, soName, soHash);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    
    if (!reply.WriteStringVector(soName)) {
        LOG_E(BMS_TAG_INSTALLD, "fail to get so name from reply");
        return false;
    }
    if (!reply.WriteStringVector(soHash)) {
        LOG_E(BMS_TAG_INSTALLD, "fail to get so hash from reply");
        return false;
    }
    return true;
}

bool InstalldHost::HandleHashFiles(MessageParcel &data, MessageParcel &reply)
{
    int32_t size = data.ReadInt32();
    if (size < 0 || size > Constants::MAX_JSON_ARRAY_LENGTH) {
        LOG_E(BMS_TAG_INSTALLD, "HandleHashFiles invalid size: %{public}d", size);
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
        return false;
    }
    std::vector<std::string> files;
    CONTAINER_SECURITY_VERIFY(data, size, &files);
    for (int32_t index = 0; index < size; ++index) {
        std::string path = Str16ToStr8(data.ReadString16());
        files.emplace_back(path);
    }
    std::vector<std::string> filesHash;
    ErrCode result = HashFiles(files, filesHash);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (!reply.WriteStringVector(filesHash)) {
        LOG_E(BMS_TAG_INSTALLD, "fail to get so name from reply");
        return false;
    }
    return true;
}

bool InstalldHost::HandleRestoreconPath(MessageParcel &data, MessageParcel &reply)
{
    std::string path = data.ReadString();
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t scene = data.ReadInt32();
    ErrCode result = RestoreconPath(path, bundleName, static_cast<BundleDirScene>(scene));
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleProcessBinFiles(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<VerifyBinParam> verifyBinParam(data.ReadParcelable<VerifyBinParam>());
    if (verifyBinParam == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "fail to read VerifyBinParam from data");
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
        return false;
    }

    ErrCode result = ProcessBinFiles(*verifyBinParam);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCheckExternalSourcePluginSwitch(MessageParcel &data, MessageParcel &reply)
{
    int32_t outSwitchStatus = 0;
    ErrCode result = CheckExternalSourcePluginSwitch(outSwitchStatus);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (result == ERR_OK) {
        if (!reply.WriteInt32(outSwitchStatus)) {
            LOG_E(BMS_TAG_INSTALLD, "fail to write outSwitchStatus");
            return false;
        }
    }
    return true;
}

bool InstalldHost::HandleCheckHspPluginCertValidity(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t sessionId = data.ReadInt32();
    ErrCode result = CheckHspPluginCertValidity(bundleName, sessionId);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCheckAppSideLoadingAsync(MessageParcel &data, MessageParcel &reply)
{
    int32_t userId = data.ReadInt32();
    ErrCode result = CheckAppSideLoadingAsync(userId);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleResetBmsDBSecurity(MessageParcel &data, MessageParcel &reply)
{
    ErrCode result = ResetBmsDBSecurity();
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCopyPluginDirWhenUpdate(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    ErrCode result = CopyPluginDirWhenUpdate(bundleName);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleExtractSkillsPackage(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<SkillsPackageParam> param(data.ReadParcelable<SkillsPackageParam>());
    if (param == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "HandleExtractSkillsPackage: read SkillsPackageParam failed");
        WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
        return false;
    }

    std::vector<SkillsPackageInfo> skillInfoList;
    ErrCode result = ExtractSkillsPackage(*param, skillInfoList);
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (result != ERR_OK) {
        return true;
    }
    return WriteVectorToParcelIntelligent<SkillsPackageInfo>(skillInfoList, reply) == ERR_OK;
}

bool InstalldHost::HandleDeleteCertAndRemoveKey(MessageParcel &data, MessageParcel &reply)
{
    int32_t pathSize = data.ReadInt32();
    if (pathSize <= 0 || pathSize > ServiceConstants::MAX_ENTERPRISE_RESIGN_CERT_NUM) {
        APP_LOGE("pathSize is error");
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
        return false;
    }
    std::vector<std::string> certPaths;
    certPaths.reserve(pathSize);
    CONTAINER_SECURITY_VERIFY(data, pathSize, &certPaths);
    for (int32_t i = 0; i < pathSize; i++) {
        std::string path = Str16ToStr8(data.ReadString16());
        if (path.empty() || path.size() > Constants::BMS_MAX_PATH_LENGTH) {
            APP_LOGE("path is empty or size is too large");
            WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
            return false;
        }
        certPaths.emplace_back(std::move(path));
    }

    ErrCode result = DeleteCertAndRemoveKey(certPaths);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleDeleteOldCacheFiles(MessageParcel &data, MessageParcel &reply)
{
    int32_t pathSize = data.ReadInt32();
    if (pathSize <= 0 || pathSize > MAX_VEC_SIZE) {
        APP_LOGE("pathSize is error");
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
        return false;
    }
    std::vector<std::string> paths;
    paths.reserve(pathSize);
    CONTAINER_SECURITY_VERIFY(data, pathSize, &paths);
    for (int32_t i = 0; i < pathSize; i++) {
        std::string path = Str16ToStr8(data.ReadString16());
        if (path.empty() || path.size() > Constants::BMS_MAX_PATH_LENGTH) {
            APP_LOGE("path is empty or size is too large");
            WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
            return false;
        }
        paths.emplace_back(std::move(path));
    }
    uint64_t cacheSize = data.ReadUint64();
    uint64_t cleanedSize = 0;
    ErrCode result = DeleteOldCacheFiles(paths, cacheSize, cleanedSize);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Uint64, reply, cleanedSize);
    return true;
}

bool InstalldHost::HandleGetCacheDiskUsageFromPath(MessageParcel &data, MessageParcel &reply)
{
    auto cachePathSize = data.ReadUint32();
    if (cachePathSize == 0 || cachePathSize > Constants::MAX_CACHE_DIR_SIZE) {
        WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, ERR_APPEXECFWK_PARCEL_ERROR);
        return false;
    }
    std::vector<std::string> cachePaths;
    cachePaths.reserve(cachePathSize);
    for (uint32_t i = 0; i < cachePathSize; i++) {
        std::string path;
        READ_PARCEL_AND_RETURN_FALSE_IF_FAIL(String, data, path);
        cachePaths.emplace_back(path);
    }
    int64_t timeoutMs = data.ReadInt64();
    int64_t statSize = 0;
    auto result = GetCacheDiskUsageFromPath(cachePaths, statSize, timeoutMs);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Int64, reply, statSize);
    return true;
}

bool InstalldHost::HandleCreatePrintServiceDir(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t userId = data.ReadInt32();
    int32_t appIndex = data.ReadInt32();
    int32_t appUid = data.ReadInt32();
    ErrCode result = CreatePrintServiceDir(bundleName, userId, appIndex, appUid);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleCopyAbcFile(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    int32_t userId = data.ReadInt32();
    std::string abcRelativePath = Str16ToStr8(data.ReadString16());

    ErrCode result = CopyAbcFile(bundleName, userId, abcRelativePath);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleBundleInstallFinished(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    ErrCode result = BundleInstallFinished(bundleName);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleClearSessionProvisionCache(MessageParcel &data, MessageParcel &reply)
{
    int32_t sessionId = data.ReadInt32();
    ErrCode result = ClearSessionProvisionCache(sessionId);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleMigrateBundleDirsOwner(MessageParcel &data, MessageParcel &reply)
{
    std::unique_ptr<CreateDirParam> info(data.ReadParcelable<CreateDirParam>());
    if (info == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "readParcelableInfo failed");
        return false;
    }
    ErrCode result = MigrateBundleDirsOwner(*info);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    return true;
}

bool InstalldHost::HandleLinkDedupedSo(MessageParcel &data, MessageParcel &reply)
{
    std::string bundleName = Str16ToStr8(data.ReadString16());
    std::string libraryPath = Str16ToStr8(data.ReadString16());
    std::string sha256 = Str16ToStr8(data.ReadString16());
    uint32_t resultCode = 0;
    ErrCode result = LinkDedupedSo(bundleName, libraryPath, sha256, resultCode);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    WRITE_PARCEL_AND_RETURN_FALSE_IF_FAIL(Uint32, reply, resultCode);
    return true;
}

bool InstalldHost::HandleResolveVnodePath(MessageParcel &data, MessageParcel &reply)
{
    uint64_t vnode = data.ReadUint64();
    std::string path;
    ErrCode result = ResolveVnodePath(vnode, path);
    WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL(Int32, reply, result);
    if (!reply.WriteString16(Str8ToStr16(path))) {
        LOG_E(BMS_TAG_INSTALLD, "[EXEC_FIX] fail to write resolved path to reply");
        return false;
    }
    return true;
}
}  // namespace AppExecFwk
}  // namespace OHOS
