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

#ifndef EXECUTE_RECOVER_MGR_H
#define EXECUTE_RECOVER_MGR_H

#include <cstdint>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "appexecfwk_errors.h"

namespace OHOS {
namespace AppExecFwk {

/**
 * @brief Manages fsverity corruption auto-recovery.
 *
 * Receives FS_VERITY_ERROR events (vnode) from hiview via FsVerityEventListener,
 * resolves vnode→path via InstalldClient::ResolveVnodePath, locates the affected
 * bundleName and userIds via BundleDataMgr, enqueues (vnode,bundleName,userId)
 * into inflightSet_ (one entry per userId), and triggers reinstall via
 * ExecuteReinstall (TASK-4).
 *
 * State ownership: owner=ExecuteRecoverMgr; key=(vnode,bundleName,userId).
 * Invariant (vnode dedup, single set): OnExecuteRecover rejects an event whose
 * vnode is already inflight (any phase) before doing any installd IPC or full
 * scan. EnqueueReinstall phase 2 rejects an entry already in inflightSet_ for
 * the same (vnode,bundleName,userId). During execution the entry stays in
 * inflightSet_; a ScopeGuard removes it on completion (all exit paths). The
 * actual invariant is "no vnode is re-resolved / re-installed while inflight",
 * not "an entry exists in at most one set".
 *
 * Trigger timing: reinstall is triggered immediately when an FS_VERITY_ERROR event
 * arrives. inflightSet_ is in-memory only and does not survive BMS restart.
 *
 * Production path calls ResolveVnodeToBundle / DoExecuteReinstall directly.
 * DoExecuteReinstall is virtual (protected) so unit tests can override the
 * reinstall-execution step via a test subclass; the resolve step
 * (ResolveVnodeToBundle) is tested by injecting a mock IInstalld proxy and a
 * mock BundleDataMgr at the dependency boundary — no test hooks live on this class.
 */
class ExecuteRecoverMgr : public std::enable_shared_from_this<ExecuteRecoverMgr> {
public:
    ExecuteRecoverMgr();
    virtual ~ExecuteRecoverMgr();

    /**
     * @brief Initialize the manager.
     * Called during AfterBmsStart before event subscription.
     * S-002: OnExecuteRecover / ExecuteReinstall capture shared_from_this(), so
     * Init() must only be called on an ExecuteRecoverMgr owned by a shared_ptr
     * (the sole production caller holds it via make_shared). Calling Init() on
     * a stack/temporary object triggers shared_from_this()'s abort. Do not make
     * this a Create() factory without auditing all test fixtures (which build
     * shared_ptr mocks); the comment records the invariant.
     */
    void Init();

    /**
     * @brief Called by FsVerityEventListener when an FS_VERITY_ERROR event arrives.
     * Resolves vnode→path→bundleName+userIds, enqueues reinstall for each userId.
     * Virtual so the listener unit test (MockExecuteRecoverMgr) can override it to
     * observe forwarding without a real BundleDataMgr/InstalldClient dependency.
     * @param vnode The vnode (inode number) from the hiview event.
     */
    virtual void OnExecuteRecover(uint64_t vnode);

    /**
     * @brief Add (vnode,bundleName,userId) to inflightSet_.
     * Two-phase enqueue (caller drives both phases):
     *   Phase 1 (vnode only, bundleName=="" userId==-1): reserves a placeholder
     *     entry so a concurrent event for the SAME vnode is rejected up front
     *     (vnode-level dedup, before any installd IPC / full scan).
     *   Phase 2 (bundleName+userId filled in): the placeholder is upgraded to a
     *     fully-resolved entry. One entry per userId (multi-user fan-out).
     * Dedup: if an entry for this vnode is already inflight (any phase), returns
     * false so the caller (OnExecuteRecover) skips spawning a redundant worker.
     * @return true if the entry was newly added, false if already inflight.
     */
    bool EnqueueReinstall(uint64_t vnode, const std::string& bundleName, int32_t userId);

    /**
     * @brief Execute reinstall for (vnode,bundleName,userId).
     * The (vnode,bundleName,userId) entry must already be in inflightSet_
     * (placed there by EnqueueReinstall phase 2). On completion (success or
     * failure) the entry is removed from inflightSet_.
     * @return ERR_OK on success, error code on failure.
     */
    ErrCode ExecuteReinstall(uint64_t vnode, const std::string& bundleName, int32_t userId);

    // --- Test inspection helpers ---

    bool IsInflight(uint64_t vnode, const std::string& bundleName, int32_t userId) const;
    bool IsInflightByBundle(const std::string& bundleName, int32_t userId) const;
    size_t InflightCount() const;

protected:
    // Virtual so unit tests (MockExecuteRecoverMgr) can override the
    // reinstall-execution step without a production test hook. ResolveVnodeToBundle
    // and DoResolveVnodePath stay private/non-virtual: they are tested by injecting
    // a mock IInstalld proxy + mock BundleDataMgr at the dependency boundary.
    virtual ErrCode DoExecuteReinstall(const std::string& bundleName, int32_t userId);

private:
    ErrCode ResolveVnodeToBundle(uint64_t vnode, std::string& bundleName,
        std::set<int32_t>& userIds);
    ErrCode DoResolveVnodePath(uint64_t vnode, std::string& path);
    // Core reinstall lifecycle for the event-driven path (ExecuteReinstall).
    // The (vnode,bundleName,userId) entry must already be in inflightSet_
    // (reserved by EnqueueReinstall phase 2 / OnExecuteRecover phase 2); this
    // method removes it on completion (all exit paths via ScopeGuard). On a
    // service-exception failure it only logs an error — no persistence, no
    // restart-retry queue (the entry is dropped; a fresh FS_VERITY_ERROR event
    // re-triggers the reinstall when the .so is next accessed).
    ErrCode ExecuteReinstallCore(uint64_t vnode, const std::string& bundleName, int32_t userId);

    mutable std::mutex mutex_;
    // R-{replan}: a single inflight queue keyed by (vnode, bundleName, userId).
    // pendingSet_ was removed: the new design enqueues directly into inflightSet_
    // in two phases (phase 1: vnode placeholder (vnode,"",-1); phase 2: upgraded
    // to (vnode,bundleName,userId) per userId) and dedups by vnode. An event for
    // a vnode already inflight (any phase) is rejected up front, before any
    // installd IPC or full scan — the vnode is the dedup key because a corrupted
    // file's inode is stable while the file exists.
    // InflightKey: a (vnode, bundleName, userId) entry in inflightSet_.
    struct InflightKey {
        uint64_t vnode;
        std::string bundleName;
        int32_t userId;
        bool operator<(const InflightKey& other) const
        {
            if (vnode != other.vnode) {
                return vnode < other.vnode;
            }
            if (bundleName != other.bundleName) {
                return bundleName < other.bundleName;
            }
            return userId < other.userId;
        }
    };
    std::set<InflightKey> inflightSet_;
};

} // namespace AppExecFwk
} // namespace OHOS

#endif // EXECUTE_RECOVER_MGR_H
