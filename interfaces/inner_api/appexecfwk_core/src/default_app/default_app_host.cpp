/*
 * Copyright (c) 2022-2025 Huawei Device Co., Ltd.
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

#include "default_app_host.h"

#include <cstdint>

#include "app_log_tag_wrapper.h"
#include "app_log_wrapper.h"
#include "appexecfwk_errors.h"
#include "bundle_framework_core_ipc_interface_code.h"
#include "bundle_memory_guard.h"
#include "hitrace_meter.h"
#include "ipc_types.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr size_t MAX_PARCEL_CAPACITY_OF_ASHMEM = 1024 * 1024 * 1024; // max allow 1 GB resource size
constexpr size_t MAX_IPC_ALLOWED_CAPACITY = 100 * 1024 * 1024; // max ipc size 100MB
const std::string DEFAULT_APP_ASHMEM_NAME = "defaultAppAshmemName";
}
DefaultAppHost::DefaultAppHost()
{
    LOG_D(BMS_TAG_DEFAULT, "create DefaultAppHost");
}

DefaultAppHost::~DefaultAppHost()
{
    LOG_D(BMS_TAG_DEFAULT, "destroy DefaultAppHost");
}

int DefaultAppHost::OnRemoteRequest(
    uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option)
{
    BundleMemoryGuard memoryGuard;
    LOG_I(BMS_TAG_DEFAULT, "DefaultAppHost OnRemoteRequest, message code : %{public}u", code);
    std::u16string descriptor = DefaultAppHost::GetDescriptor();
    std::u16string remoteDescriptor = data.ReadInterfaceToken();
    if (descriptor != remoteDescriptor) {
        LOG_E(BMS_TAG_DEFAULT, "descriptor invalid");
        return OBJECT_NULL;
    }

    switch (code) {
        case static_cast<uint32_t>(DefaultAppInterfaceCode::IS_DEFAULT_APPLICATION):
            return HandleIsDefaultApplication(data, reply);
        case static_cast<uint32_t>(DefaultAppInterfaceCode::GET_DEFAULT_APPLICATION):
            return HandleGetDefaultApplication(data, reply);
        case static_cast<uint32_t>(DefaultAppInterfaceCode::SET_DEFAULT_APPLICATION):
            return HandleSetDefaultApplication(data, reply);
        case static_cast<uint32_t>(DefaultAppInterfaceCode::RESET_DEFAULT_APPLICATION):
            return HandleResetDefaultApplication(data, reply);
        case static_cast<uint32_t>(DefaultAppInterfaceCode::SET_DEFAULT_APPLICATION_FOR_APP_CLONE):
            return HandleSetDefaultApplicationForAppClone(data, reply);
        case static_cast<uint32_t>(DefaultAppInterfaceCode::SET_DEFAULT_APPLICATION_FOR_CUSTOM):
            return HandleSetDefaultApplicationForCustom(data, reply);
        case static_cast<uint32_t>(DefaultAppInterfaceCode::GET_DEFAULT_APPLICATION_CANDIDATES):
            return HandleGetDefaultApplicationCandidates(data, reply);
        case static_cast<uint32_t>(DefaultAppInterfaceCode::GET_PRESET_DEFAULT_APPLICATIONS):
            return HandleGetPresetDefaultApplications(data, reply);
        default:
            LOG_W(BMS_TAG_DEFAULT, "DefaultAppHost receive unknown code, code =  %{public}d", code);
            return IPCObjectStub::OnRemoteRequest(code, data, reply, option);
    }
}

ErrCode DefaultAppHost::HandleIsDefaultApplication(Parcel& data, Parcel& reply)
{
    LOG_I(BMS_TAG_DEFAULT, "begin to HandleIsDefaultApplication");
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    std::string type = data.ReadString();
    bool isDefaultApp = false;
    ErrCode ret = IsDefaultApplication(type, isDefaultApp);
    if (!reply.WriteInt32(ret)) {
        LOG_E(BMS_TAG_DEFAULT, "write ret failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    if (ret == ERR_OK) {
        if (!reply.WriteBool(isDefaultApp)) {
            LOG_E(BMS_TAG_DEFAULT, "write isDefaultApp failed");
            return ERR_APPEXECFWK_PARCEL_ERROR;
        }
    }
    return ERR_OK;
}

ErrCode DefaultAppHost::HandleGetDefaultApplication(Parcel& data, Parcel& reply)
{
    LOG_I(BMS_TAG_DEFAULT, "begin to HandleGetDefaultApplication");
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    int32_t userId = data.ReadInt32();
    std::string type = data.ReadString();
    BundleInfo bundleInfo;
    ErrCode ret = GetDefaultApplication(userId, type, bundleInfo);
    if (!reply.WriteInt32(ret)) {
        LOG_E(BMS_TAG_DEFAULT, "write ret failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    if (ret == ERR_OK) {
        if (!reply.WriteParcelable(&bundleInfo)) {
            LOG_E(BMS_TAG_DEFAULT, "write bundleInfo failed");
            return ERR_APPEXECFWK_PARCEL_ERROR;
        }
    }
    return ERR_OK;
}

ErrCode DefaultAppHost::HandleSetDefaultApplication(Parcel& data, Parcel& reply)
{
    LOG_I(BMS_TAG_DEFAULT, "begin to HandleSetDefaultApplication");
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    int32_t userId = data.ReadInt32();
    std::string type = data.ReadString();
    std::unique_ptr<Want> want(data.ReadParcelable<Want>());
    if (want == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "ReadParcelable<Want> failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    want->AdoptAllLegacyFd(AAFwk::FdTraversalMode::RECURSIVE);
    ErrCode ret = SetDefaultApplication(userId, type, *want);
    if (!reply.WriteInt32(ret)) {
        LOG_E(BMS_TAG_DEFAULT, "write ret failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    return ERR_OK;
}

ErrCode DefaultAppHost::HandleResetDefaultApplication(Parcel& data, Parcel& reply)
{
    LOG_I(BMS_TAG_DEFAULT, "begin to HandleResetDefaultApplication");
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    int32_t userId = data.ReadInt32();
    std::string type = data.ReadString();
    ErrCode ret = ResetDefaultApplication(userId, type);
    if (!reply.WriteInt32(ret)) {
        LOG_E(BMS_TAG_DEFAULT, "write ret failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    return ERR_OK;
}

ErrCode DefaultAppHost::HandleSetDefaultApplicationForAppClone(Parcel& data, Parcel& reply)
{
    LOG_I(BMS_TAG_DEFAULT, "begin to HandleSetDefaultApplicationForAppClone");
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    int32_t userId = data.ReadInt32();
    int32_t appIndex = data.ReadInt32();
    std::string type = data.ReadString();
    std::unique_ptr<Want> want(data.ReadParcelable<Want>());
    if (want == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "ReadParcelable<Want> failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    ErrCode ret = SetDefaultApplicationForAppClone(userId, appIndex, type, *want);
    if (!reply.WriteInt32(ret)) {
        LOG_E(BMS_TAG_DEFAULT, "write ret failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    return ERR_OK;
}

ErrCode DefaultAppHost::HandleSetDefaultApplicationForCustom(Parcel& data, Parcel& reply)
{
    LOG_NOFUNC_I(BMS_TAG_DEFAULT, "begin to HandleSetDefaultApplicationForCustom");
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    int32_t userId = data.ReadInt32();
    std::string type = data.ReadString();
    std::unique_ptr<Want> want(data.ReadParcelable<Want>());
    if (want == nullptr) {
        LOG_NOFUNC_E(BMS_TAG_DEFAULT, "ReadParcelable<Want> failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    ErrCode ret = SetDefaultApplicationForCustom(userId, type, *want);
    if (!reply.WriteInt32(ret)) {
        LOG_NOFUNC_E(BMS_TAG_DEFAULT, "write ret failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    return ERR_OK;
}

ErrCode DefaultAppHost::HandleGetDefaultApplicationCandidates(MessageParcel& data, MessageParcel& reply)
{
    LOG_I(BMS_TAG_DEFAULT, "begin to HandleGetDefaultApplicationCandidates");
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    int32_t userId = data.ReadInt32();
    std::string type = data.ReadString();
    int32_t abilityFlags = data.ReadInt32();
    std::vector<AbilityInfo> abilityInfos;
    ErrCode ret = GetDefaultApplicationCandidates(userId, type, abilityFlags, abilityInfos);
    if (!reply.WriteInt32(ret)) {
        LOG_E(BMS_TAG_DEFAULT, "write ret failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    if (ret != ERR_OK) {
        return ERR_OK;
    }
    return WriteVectorToParcel<AbilityInfo>(abilityInfos, reply);
}

ErrCode DefaultAppHost::HandleGetPresetDefaultApplications(MessageParcel& data, MessageParcel& reply)
{
    LOG_I(BMS_TAG_DEFAULT, "begin to HandleGetPresetDefaultApplications");
    HITRACE_METER_NAME_EX(HITRACE_LEVEL_INFO, HITRACE_TAG_APP, __PRETTY_FUNCTION__, nullptr);
    std::string appType = data.ReadString();
    std::map<std::string, BundleInfo> bundleInfos;
    ErrCode ret = GetPresetDefaultApplications(appType, bundleInfos);
    if (ret == ERR_OK && bundleInfos.size() > static_cast<size_t>(INT32_MAX)) {
        LOG_E(BMS_TAG_DEFAULT, "preset app count %{public}zu exceeds INT32_MAX", bundleInfos.size());
        ret = ERR_APPEXECFWK_PARCEL_ERROR;
        bundleInfos.clear();
    }
    if (!reply.WriteInt32(ret)) {
        LOG_E(BMS_TAG_DEFAULT, "write ret failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    if (ret != ERR_OK) {
        return ERR_OK;
    }
    if (!reply.WriteInt32(static_cast<int32_t>(bundleInfos.size()))) {
        LOG_E(BMS_TAG_DEFAULT, "write size failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    for (auto& item : bundleInfos) {
        if (!reply.WriteString(item.first)) {
            LOG_E(BMS_TAG_DEFAULT, "write type failed");
            return ERR_APPEXECFWK_PARCEL_ERROR;
        }
        if (!reply.WriteParcelable(&item.second)) {
            LOG_E(BMS_TAG_DEFAULT, "write BundleInfo failed");
            return ERR_APPEXECFWK_PARCEL_ERROR;
        }
    }
    return ERR_OK;
}

int32_t DefaultAppHost::AllocatAshmemNum()
{
    std::lock_guard<std::mutex> lock(bundleAshmemMutex_);
    return ashmemNum_++;
}

ErrCode DefaultAppHost::WriteParcelableIntoAshmem(MessageParcel& tempParcel, MessageParcel& reply)
{
    size_t dataSize = tempParcel.GetDataSize();
    sptr<Ashmem> ashmem = Ashmem::CreateAshmem(
        (DEFAULT_APP_ASHMEM_NAME + std::to_string(AllocatAshmemNum())).c_str(), dataSize);
    if (ashmem == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "Create shared memory failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }

    if (!ashmem->MapReadAndWriteAshmem()) {
        LOG_E(BMS_TAG_DEFAULT, "Map shared memory fail");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    int32_t offset = 0;
    if (!ashmem->WriteToAshmem(reinterpret_cast<uint8_t *>(tempParcel.GetData()), dataSize, offset)) {
        LOG_E(BMS_TAG_DEFAULT, "Write info to shared memory fail");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }

    if (!reply.WriteAshmem(ashmem)) {
        LOG_E(BMS_TAG_DEFAULT, "Write ashmem to reply fail");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    return ERR_OK;
}

template<typename T>
ErrCode DefaultAppHost::WriteVectorToParcel(std::vector<T>& parcelVector, MessageParcel& reply)
{
    MessageParcel tempParcel;
    (void)tempParcel.SetMaxCapacity(MAX_PARCEL_CAPACITY_OF_ASHMEM);
    if (!tempParcel.WriteInt32(parcelVector.size())) {
        LOG_E(BMS_TAG_DEFAULT, "write failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }

    for (auto &parcel : parcelVector) {
        if (!tempParcel.WriteParcelable(&parcel)) {
            LOG_E(BMS_TAG_DEFAULT, "write failed");
            return ERR_APPEXECFWK_PARCEL_ERROR;
        }
    }
    std::vector<T>().swap(parcelVector);

    size_t dataSize = tempParcel.GetDataSize();
    if (!reply.WriteUint32(dataSize)) {
        LOG_E(BMS_TAG_DEFAULT, "write failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }

    if (dataSize > MAX_IPC_ALLOWED_CAPACITY) {
        LOG_I(BMS_TAG_DEFAULT, "datasize is too large, use ashmem");
        return WriteParcelableIntoAshmem(tempParcel, reply);
    }
    if (!reply.WriteRawData(reinterpret_cast<uint8_t *>(tempParcel.GetData()), dataSize)) {
        LOG_E(BMS_TAG_DEFAULT, "write parcel failed");
        return ERR_APPEXECFWK_PARCEL_ERROR;
    }
    return ERR_OK;
}
}
}
