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

#include "fs_verity_event_listener.h"

#include <cerrno>
#include <cstdlib>
#include <regex>

#include "app_log_tag_wrapper.h"
#include "execute_recover_mgr.h"
#include "hisysevent_manager.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
// Hiview event contract: domain and event name for fsverity corruption events.
// These constants match the hiview FS_VERITY_ERROR event definition (external dependency).
// Per proposal EB-1: hiview reports FS_VERITY_ERROR events with a MSG field containing
// the corrupted file's vnode embedded as "vnode[<inode_number>]".
// {
//   domain_: "KERNEL_VFS",
//   name_: "FS_VERITY_ERROR",
//   FUNCTION: "",
//   LINE: "",
//   MSG: "FS verity:page error, vnode[11878] page[480]",
//   MSG: "FS verity:check descriptor failed,vnode[11878] err=E_HM_INVAL",
// }
constexpr const char* FS_VERITY_EVENT_DOMAIN = "KERNEL_VFS";
constexpr const char* FS_VERITY_EVENT_NAME = "FS_VERITY_ERROR";
constexpr const char* FS_VERITY_PARAM_MSG = "MSG";
const std::regex VNODE_PATTERN(R"(vnode\[([0-9]+)\])");
// VNODE_PATTERN has one capture group for the inode number: match[0] is the
// full match ("vnode[<inode>]") and match[1] is the captured inode digits.
// A valid match therefore yields exactly this many elements.
constexpr size_t VNODE_EXPECTED_MATCH_SIZE = 2;
} // namespace

FsVerityEventListener::FsVerityEventListener(std::shared_ptr<ExecuteRecoverMgr> recoverMgr)
    : recoverMgr_(std::move(recoverMgr)) {}

void FsVerityEventListener::OnEvent(std::shared_ptr<HiviewDFX::HiSysEventRecord> sysEvent)
{
    if (sysEvent == nullptr) {
        LOG_E(BMS_TAG_DEFAULT, "[EXEC_FIX] OnEvent: sysEvent is null");
        return;
    }
    std::string domain = sysEvent->GetDomain();
    std::string eventName = sysEvent->GetEventName();
    if (domain != FS_VERITY_EVENT_DOMAIN || eventName != FS_VERITY_EVENT_NAME) {
        LOG_W(BMS_TAG_DEFAULT, "[EXEC_FIX] OnEvent: %{public}s, skip", eventName.c_str());
        return;
    }
    // The vnode is embedded in the MSG field as "vnode[<inode_number>]", not a
    // separate param. Extract MSG and parse the vnode with a regex.
    std::string msg;
    int ret = sysEvent->GetParamValue(FS_VERITY_PARAM_MSG, msg);
    if (ret != 0 || msg.empty()) {
        LOG_W(BMS_TAG_DEFAULT, "[EXEC_FIX] OnEvent: MSG param missing or empty, ret=%{public}d", ret);
        return;
    }
    // msg is the hiview event MSG field, an external/user-content string that may
    // contain file paths or other user content → must be {private} per OH-9 (HARD).
    LOG_I(BMS_TAG_DEFAULT, "[EXEC_FIX] OnEvent: received FS_VERITY_ERROR, msg=%{private}s", msg.c_str());
    std::smatch match;
    if (!std::regex_search(msg, match, VNODE_PATTERN) || match.size() < VNODE_EXPECTED_MATCH_SIZE) {
        LOG_W(BMS_TAG_DEFAULT, "[EXEC_FIX] OnEvent: vnode not found in MSG=%{private}s", msg.c_str());
        return;
    }
    // Parse the vnode string (inode number) to uint64_t. Exceptions are disabled
    // (-fno-exceptions), so use strtoull + errno instead of std::stoull.
    std::string vnodeStr = match[1].str();
    errno = 0;
    char *endPtr = nullptr;
    uint64_t vnode = strtoull(vnodeStr.c_str(), &endPtr, 10);
    if (errno != 0 || endPtr == vnodeStr.c_str() || *endPtr != '\0') {
        LOG_W(BMS_TAG_DEFAULT, "[EXEC_FIX] OnEvent: vnode parse failed, vnode=%{public}s", vnodeStr.c_str());
        return;
    }
    // Direct call — no std::function indirection. The listener holds the recover mgr
    // set at construction time (RegisterFsVerityListener). Unit tests override
    // OnExecuteRecover via a MockExecuteRecoverMgr subclass to observe forwarding.
    if (recoverMgr_ != nullptr) {
        recoverMgr_->OnExecuteRecover(vnode);
    } else {
        LOG_W(BMS_TAG_DEFAULT, "[EXEC_FIX] OnEvent: recoverMgr not set, vnode=%{public}llu",
            static_cast<unsigned long long>(vnode));
    }
}

void FsVerityEventListener::OnServiceDied()
{
    LOG_W(BMS_TAG_DEFAULT, "[EXEC_FIX] OnServiceDied: hiview service disconnected, will auto-recover");
}

void FsVerityEventListener::RegisterFsVerityListener()
{
    static std::shared_ptr<FsVerityEventListener> fsVerityListener;
    if (fsVerityListener != nullptr) {
        LOG_W(BMS_TAG_DEFAULT, "[EXEC_FIX] FsVerityEventListener already registered, skip");
        return;
    }
    // Initialize ExecuteRecoverMgr (static so the instance persists across the
    // listener lifetime). Init loads the persisted block list and triggers a
    // one-shot restart retry of entries that failed due to a service exception.
    static std::shared_ptr<ExecuteRecoverMgr> executeRecoverMgr = std::make_shared<ExecuteRecoverMgr>();
    executeRecoverMgr->Init();

    // Pass the recover mgr to the listener; OnEvent calls OnExecuteRecover directly.
    fsVerityListener = std::make_shared<FsVerityEventListener>(executeRecoverMgr);
    std::vector<HiviewDFX::ListenerRule> rules;
    rules.emplace_back(FS_VERITY_EVENT_DOMAIN, FS_VERITY_EVENT_NAME);
    int32_t ret = HiviewDFX::HiSysEventManager::AddListener(fsVerityListener, rules);
    if (ret != 0) {
        LOG_E(BMS_TAG_DEFAULT, "[EXEC_FIX] AddListener failed, ret=%{public}d", ret);
        fsVerityListener.reset();
        return;
    }
    LOG_I(BMS_TAG_DEFAULT, "[EXEC_FIX] AddListener success");
}
} // namespace AppExecFwk
} // namespace OHOS
