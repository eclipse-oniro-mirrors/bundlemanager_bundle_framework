/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#ifndef FS_VERITY_EVENT_LISTENER_H
#define FS_VERITY_EVENT_LISTENER_H

#include <memory>
#include <string>

#include "execute_recover_mgr.h"
#include "hisysevent_listener.h"

namespace OHOS {
namespace AppExecFwk {
class ExecuteRecoverMgr;
/**
 * @brief Listener for hiview FS_VERITY_ERROR events.
 *
 * Subscribes to hiview FS_VERITY_ERROR events containing a vnode (inode number)
 * identifying a corrupted file. On event arrival, extracts the vnode and forwards
 * it directly to ExecuteRecoverMgr::OnExecuteRecover (no std::function indirection:
 * the listener holds a shared_ptr<ExecuteRecoverMgr> set at construction time).
 *
 * The recover mgr is set by RegisterFsVerityListener (TASK-3) before listener
 * registration. OnServiceDied logs a warning; hiview service auto-recovery is
 * handled by the platform (Open-1: subscription recovery semantics deferred).
 */
class FsVerityEventListener : public HiviewDFX::HiSysEventListener {
public:
    FsVerityEventListener() = default;
    explicit FsVerityEventListener(std::shared_ptr<ExecuteRecoverMgr> recoverMgr);
    ~FsVerityEventListener() override = default;

    /**
     * @brief Register the FS_VERITY_ERROR event listener with hiview.
     *
     * Idempotent: on first call initializes ExecuteRecoverMgr (load pending
     * reinstall items from previous boot — AC-1.3), creates a FsVerityEventListener
     * instance passing the recover mgr, and subscribes to hiview
     * KERNEL_VFS/FS_VERITY_ERROR events via HiSysEventManager::AddListener.
     * Subsequent calls log a warning and return without re-subscribing. On
     * AddListener failure the listener is reset so a later retry can re-register.
     *
     * Called at the end of BMSEventHandler::AfterBmsStart (HISYSEVENT_ENABLE).
     */
    static void RegisterFsVerityListener();

    /**
     * @brief Called by HiSysEventManager when an event is delivered.
     * Parses the event, checks domain/eventName, extracts vnode, forwards to
     * ExecuteRecoverMgr::OnExecuteRecover directly.
     * @param sysEvent The event record from hiview.
     */
    void OnEvent(std::shared_ptr<HiviewDFX::HiSysEventRecord> sysEvent) override;

    /**
     * @brief Called by HiSysEventManager when the hiview service dies.
     * Logs a warning; the platform auto-restarts hiview and re-establishes
     * the listener subscription.
     */
    void OnServiceDied() override;

private:
    std::shared_ptr<ExecuteRecoverMgr> recoverMgr_;
};
} // namespace AppExecFwk
} // namespace OHOS

#endif // FS_VERITY_EVENT_LISTENER_H
