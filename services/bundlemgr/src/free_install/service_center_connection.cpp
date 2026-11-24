/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#include "service_center_connection.h"

#include "app_log_tag_wrapper.h"

namespace OHOS {
namespace AppExecFwk {
ServiceCenterConnection::~ServiceCenterConnection()
{
    LOG_I(BMS_TAG_DEFAULT, "ServiceCenterConnection destory");
}

void ServiceCenterConnection::OnAbilityConnectDone(
    const AppExecFwk::ElementName &element, const sptr<IRemoteObject> &remoteObject, int32_t resultCode)
{
    std::lock_guard<std::mutex> callbackLock(callbackMutex_);
    LOG_I(BMS_TAG_DEFAULT, "OnAbilityConnectDone start");
    if (resultCode != ERR_OK) {
        LOG_E(BMS_TAG_DEFAULT, "OnAbilityConnectDone resultCode = %{public}d", resultCode);
        UpdateConnectState(ServiceCenterConnectState::DISCONNECTED);
        return;
    }

    if (remoteObject == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "OnAbilityConnectDone remoteObject is nullptr");
        UpdateConnectState(ServiceCenterConnectState::DISCONNECTED);
        return;
    }
    sptr<ServiceCenterDeathRecipient> deathRecipient =
        new (std::nothrow) ServiceCenterDeathRecipient(connectAbilityMgr_, active_);
    if (deathRecipient == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "Failed to create ServiceCenterDeathRecipient");
    } else if (!remoteObject->AddDeathRecipient(deathRecipient)) {
        LOG_E(BMS_TAG_DEFAULT, "Failed to add AbilityManagerDeathRecipient");
    }
    {
        std::lock_guard<std::mutex> lock(remoteObjectMutex_);
        serviceCenterRemoteObject_ = remoteObject;
        deathRecipient_ = deathRecipient;
    }
    UpdateConnectState(ServiceCenterConnectState::CONNECTED);
    LOG_I(BMS_TAG_DEFAULT, "OnAbilityConnectDone end");
}

void ServiceCenterConnection::OnAbilityDisconnectDone(const AppExecFwk::ElementName &element, int32_t resultCode)
{
    std::lock_guard<std::mutex> callbackLock(callbackMutex_);
    LOG_I(BMS_TAG_DEFAULT, "OnAbilityDisconnectDone start");
    sptr<IRemoteObject> remoteObject;
    sptr<ServiceCenterDeathRecipient> deathRecipient;
    {
        std::lock_guard<std::mutex> lock(remoteObjectMutex_);
        remoteObject = serviceCenterRemoteObject_;
        deathRecipient = deathRecipient_;
    }
    if (remoteObject != nullptr && deathRecipient != nullptr) {
        remoteObject->RemoveDeathRecipient(deathRecipient);
    }
    {
        std::lock_guard<std::mutex> lock(remoteObjectMutex_);
        serviceCenterRemoteObject_ = nullptr;
    }
    UpdateConnectState(ServiceCenterConnectState::DISCONNECTED);
    LOG_I(BMS_TAG_DEFAULT, "OnAbilityDisconnectDone end");
}

void ServiceCenterConnection::UpdateConnectState(int32_t state)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!active_->load()) {
        return;
    }
    connectState_ = state;
    cv_.notify_all();
}

sptr<IRemoteObject> ServiceCenterConnection::GetRemoteObject()
{
    std::lock_guard<std::mutex> lock(remoteObjectMutex_);
    return active_->load() ? serviceCenterRemoteObject_ : nullptr;
}
}  // namespace AppExecFwk
}  // namespace OHOS