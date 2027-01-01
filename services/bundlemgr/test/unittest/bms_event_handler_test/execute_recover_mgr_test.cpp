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

#include <gtest/gtest.h>
#include <chrono>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "appexecfwk_errors.h"
// IInstalld / IRemoteProxy are needed only for their public interface (the test
// subclasses IRemoteProxy<IInstalld>); include them OUTSIDE the private→public
// macro so their private sections are not perturbed.
#include "iremote_proxy.h"
#include "ipc/installd_interface.h"
#define private public
#include "bundle_mgr_service.h"   // BundleDataMgr::bundleInfos_ access
#include "installd_client.h"      // InstalldClient::installdProxy_ access
#include "inner_bundle_info.h"   // InnerBundleInfo + InnerBundleUserInfo complete types
#undef private

#include "execute_recover_mgr.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;

namespace {
const std::string TEST_BUNDLE_NAME = "com.example.testapp";
const uint64_t TEST_VNODE = 12345;
// DoResolveVnodePath (mocked) returns a so/abc file path under the bundle's codePath.
// ResolveVnodeToBundle matches by codePath prefix (path.find(codePath)==0) to locate
// the bundle, so the test bundle's codePath must be a prefix of the mocked path.
const std::string TEST_CODE_PATH = "/data/app/el1/bundle/public/com.example.testapp";
const std::string TEST_RESOLVED_PATH =
    "/data/app/el1/bundle/public/com.example.testapp/libs/arm64/libnative.so";
const int32_t TEST_USER_ID_1 = 100;
const int32_t TEST_USER_ID_2 = 101;
// R-{replan}: a second vnode for direct-enqueue tests that enqueue the SAME
// bundleName under two distinct userIds. The new inflightSet_ dedups by vnode,
// so two enqueues for the same bundle (different userIds) must use distinct
// vnodes (a real fault event for one corrupted .so yields one vnode → one
// bundle → all its userIds; two distinct .so files yield two distinct vnodes).
const uint64_t TEST_VNODE_2 = 54321;
const int32_t POLL_INTERVAL_MS = 5;
const int32_t POLL_TIMEOUT_MS = 2000;

// Poll a condition until it returns true or the timeout elapses.
template<typename Pred>
bool WaitForCondition(Pred pred, int32_t timeoutMs = POLL_TIMEOUT_MS)
{
    for (int32_t elapsed = 0; elapsed < timeoutMs; elapsed += POLL_INTERVAL_MS) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(POLL_INTERVAL_MS));
    }
    return pred();
}

// Build an InnerBundleInfo whose codePath is a prefix of the mock-resolved so/abc
// path and whose GetInnerBundleInfoUsers returns the given userIds. Bypasses
// BundleDataMgr::AddInnerBundleInfo's install-state precondition by direct
// emplace into bundleInfos_ (same pattern as SkillDirTestGuard tests). DoResolveVnodePath
// returns a so/abc file path under codePath, and ResolveVnodeToBundle matches by
// codePath prefix, so the bundle's codePath must be set (not hapPath).
InnerBundleInfo BuildFsVerityBundle(const std::string &bundleName, const std::string &codePath,
    const std::set<int32_t> &userIds)
{
    ApplicationInfo appInfo;
    appInfo.bundleName = bundleName;
    appInfo.codePath = codePath;
    InnerBundleInfo info;
    info.SetBaseApplicationInfo(appInfo);
    for (int32_t userId : userIds) {
        InnerBundleUserInfo userInfo;
        userInfo.bundleName = bundleName;
        userInfo.bundleUserInfo.userId = userId;
        info.AddInnerBundleUserInfo(userInfo);
    }
    return info;
}
} // namespace

// Mock IInstalld proxy: maps vnode→resolved path (boundary mock, injected into
// InstalldClient::installdProxy_). Returns error for unknown vnodes. Mirrors the
// SkillDirInstalldProxy / GuardRecoveryInstalldProxy convention in bms_event_handler_test.cpp.
class FsVerityInstalldProxy : public IRemoteProxy<IInstalld> {
public:
    FsVerityInstalldProxy() : IRemoteProxy<IInstalld>(nullptr) {}

    ErrCode ResolveVnodePath(uint64_t vnode, std::string &path) override
    {
        auto it = vnodeToPath.find(vnode);
        if (it != vnodeToPath.end()) {
            path = it->second;
            return resolveRet;
        }
        path.clear();
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    }

    std::map<uint64_t, std::string> vnodeToPath;
    ErrCode resolveRet = ERR_OK;
};

// RAII guard: swaps in a mock BundleDataMgr + mock IInstalld proxy for the test
// scope, restores the originals on destruction. Mirrors SkillDirTestGuard.
class FsVerityTestGuard {
public:
    explicit FsVerityTestGuard(const std::shared_ptr<BundleDataMgr> &dataMgr)
        : oldDataMgr_(DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_),
          oldProxy_(InstalldClient::GetInstance()->installdProxy_)
    {
        DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = dataMgr;
        proxy_ = new (std::nothrow) FsVerityInstalldProxy();
        InstalldClient::GetInstance()->installdProxy_ = proxy_;
    }

    ~FsVerityTestGuard()
    {
        InstalldClient::GetInstance()->installdProxy_ = oldProxy_;
        DelayedSingleton<BundleMgrService>::GetInstance()->dataMgr_ = oldDataMgr_;
    }

    sptr<FsVerityInstalldProxy> proxy_ = nullptr;

private:
    std::shared_ptr<BundleDataMgr> oldDataMgr_;
    sptr<IInstalld> oldProxy_;
};

// Test subclass: overrides the (protected virtual) DoExecuteReinstall step so tests
// control reinstall execution without a production Set*Fn hook. The default (no
// executor set) returns ERR_OK, matching the previous SetUp default.
//
class MockExecuteRecoverMgr : public ExecuteRecoverMgr {
public:
    using Executor = std::function<ErrCode(const std::string&, int32_t)>;
    void SetExecutor(Executor fn) { executor_ = std::move(fn); }
    void ResetExecutor() { executor_ = {}; }

    ErrCode DoExecuteReinstall(const std::string &bundleName, int32_t userId) override
    {
        if (executor_) {
            return executor_(bundleName, userId);
        }
        return ERR_OK;
    }

private:
    Executor executor_;
};

class ExecuteRecoverMgrTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

    std::shared_ptr<MockExecuteRecoverMgr> mgr_;
};

void ExecuteRecoverMgrTest::SetUpTestCase() {}
void ExecuteRecoverMgrTest::TearDownTestCase() {}

void ExecuteRecoverMgrTest::SetUp()
{
    mgr_ = std::make_shared<MockExecuteRecoverMgr>();
    ASSERT_NE(mgr_, nullptr);
}

void ExecuteRecoverMgrTest::TearDown()
{
    mgr_.reset();
}

/**
 * @tc.number: OnExecuteRecover_001
 * @tc.name: OnExecuteRecover with valid vnode resolves and enqueues
 * @tc.desc: Given a vnode the mock installd proxy resolves to a path matching a
 *           bundle with 2 userIds, When OnExecuteRecover is called, Then both
 *           (bundleName,userId) pairs are added to inflightSet_ (AC-1.1).
 */
HWTEST_F(ExecuteRecoverMgrTest, OnExecuteRecover_001, TestSize.Level1)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_.emplace(TEST_BUNDLE_NAME,
        BuildFsVerityBundle(TEST_BUNDLE_NAME, TEST_CODE_PATH, {TEST_USER_ID_1, TEST_USER_ID_2}));
    FsVerityTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);
    guard.proxy_->vnodeToPath[TEST_VNODE] = TEST_RESOLVED_PATH;

    // Block the detached reinstall threads so the enqueued entries stay in
    // pending+inflight while assertions run; release and wait for completion so
    // no detached thread outlives the fixture.
    auto proceed = std::make_shared<std::promise<void>>();
    std::shared_future<void> proceedFut = proceed->get_future();
    mgr_->SetExecutor([proceedFut](const std::string&, int32_t) -> ErrCode {
        proceedFut.wait();
        return ERR_OK;
    });

    mgr_->OnExecuteRecover(TEST_VNODE);
    // Both detached threads enter ExecuteReinstall (entries now inflight via
    // phase 2, blocked in DoExecuteReinstall) before asserting inflight state.
    EXPECT_TRUE(WaitForCondition([&]() { return mgr_->InflightCount() == 2; }));
    EXPECT_TRUE(mgr_->IsInflight(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1));
    EXPECT_TRUE(mgr_->IsInflight(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_2));
    EXPECT_EQ(mgr_->InflightCount(), 2u);

    proceed->set_value();
    EXPECT_TRUE(WaitForCondition([&]() { return mgr_->InflightCount() == 0; }));
}

/**
 * @tc.number: OnExecuteRecover_002
 * @tc.name: OnExecuteRecover with unresolved vnode does not enqueue
 * @tc.desc: Given a vnode the mock installd proxy cannot resolve (returns error),
 *           When OnExecuteRecover is called, Then nothing is added to inflightSet_ (AC-1.2).
 */
HWTEST_F(ExecuteRecoverMgrTest, OnExecuteRecover_002, TestSize.Level1)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    FsVerityTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);
    // "nonexistent_vnode" is absent from vnodeToPath → proxy returns error → no enqueue.
    mgr_->OnExecuteRecover(99999);  // nonexistent vnode
    EXPECT_EQ(mgr_->InflightCount(), 0u);
}

/**
 * @tc.number: OnExecuteRecover_003
 * @tc.name: OnExecuteRecover with empty vnode does nothing
 * @tc.desc: Given an empty vnode string, When OnExecuteRecover is called, Then
 *           nothing happens (no crash, no enqueue).
 */
HWTEST_F(ExecuteRecoverMgrTest, OnExecuteRecover_003, TestSize.Level1)
{
    mgr_->OnExecuteRecover(0);  // empty vnode
    EXPECT_EQ(mgr_->InflightCount(), 0u);
}

/**
 * @tc.number: OnExecuteRecover_004
 * @tc.name: OnExecuteRecover with a resolved path matching no bundle does not enqueue
 * @tc.desc: Given a vnode the mock installd proxy resolves to a path that matches
 *           no installed bundle, When OnExecuteRecover is called, Then nothing is
 *           enqueued (AC-1.2 boundary).
 */
HWTEST_F(ExecuteRecoverMgrTest, OnExecuteRecover_004, TestSize.Level1)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    FsVerityTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);
    // Resolves to a path that matches no bundle in the (empty) dataMgr → BUNDLE_NOT_EXIST.
    guard.proxy_->vnodeToPath[88888] = "/data/app/el1/bundle/public/100/no.such.bundle/x.hap";
    mgr_->OnExecuteRecover(88888);  // resolves but matches no bundle
    EXPECT_EQ(mgr_->InflightCount(), 0u);
}

/**
 * @tc.number: OnExecuteRecover_005
 * @tc.name: OnExecuteRecover with a bundle whose codePath matches but has no user records does not enqueue
 * @tc.desc: R-14 coverage gap: Given a vnode the mock installd proxy resolves to a path whose prefix matches
 *           a bundle's codePath, but the bundle has NO InnerBundleUserInfo records (so
 *           GetInnerBundleInfoUsers succeeds with an empty userId set), When OnExecuteRecover is called,
 *           Then nothing is enqueued and no worker task is spawned (the empty-userIds guard at
 *           execute_recover_mgr.cpp:142). This closes the R-14 gap where the "codePath matches but no user
 *           records" boundary (a valid installed-but-user-cleaned state) had no regression coverage.
 *
 *           Note on the sibling branch at execute_recover_mgr.cpp:118 (GetInnerBundleInfoUsers returns
 *           false because the bundle was removed between the GetAllInnerBundleInfos snapshot and the
 *           GetInnerBundleInfoUsers refetch): that path is a genuine TOCTOU window — the snapshot at :97
 *           is a copy taken inside ResolveVnodeToBundle, and the refetch at :118 re-reads the live
 *           bundleInfos_ map. It is not deterministically reachable through the concrete BundleDataMgr
 *           (both reads happen synchronously on the same thread, so seeding then erasing before
 *           OnExecuteRecover removes the bundle from the snapshot too, and the empty-dataMgr path is
 *           already covered by OnExecuteRecover_004). Driving it would require a mock BundleDataMgr
 *           seam; BundleDataMgr's query methods are non-virtual, so we cover the deterministically
 *           reachable empty-userIds boundary here instead.
 */
HWTEST_F(ExecuteRecoverMgrTest, OnExecuteRecover_005, TestSize.Level1)
{
    auto dataMgr = std::make_shared<BundleDataMgr>();
    FsVerityTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);
    // Bundle with a matching codePath but NO user records — GetInnerBundleInfoUsers returns true with
    // an empty userId set, which the empty-userIds guard at execute_recover_mgr.cpp:142 must reject.
    dataMgr->bundleInfos_.emplace(TEST_BUNDLE_NAME,
        BuildFsVerityBundle(TEST_BUNDLE_NAME, TEST_CODE_PATH, {}));
    guard.proxy_->vnodeToPath[TEST_VNODE] = TEST_RESOLVED_PATH;

    mgr_->OnExecuteRecover(TEST_VNODE);

    // No user records → nothing enqueued, no matter that the codePath matched.
    EXPECT_EQ(mgr_->InflightCount(), 0u);
    EXPECT_FALSE(mgr_->IsInflight(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1));
    EXPECT_FALSE(mgr_->IsInflight(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_2));
}

/**
 * @tc.number: EnqueueReinstall_001
 * @tc.name: EnqueueReinstall deduplicates same (bundleName,userId)
 * @tc.desc: Given (bundleName,userId) already in inflightSet_, When EnqueueReinstall
 *           is called again, Then it is NOT added twice (AC-4.1). CC-8: the first
 *           call returns true (newly enqueued), the duplicate returns false (used
 *           by OnExecuteRecover to skip spawning a redundant worker thread).
 */
HWTEST_F(ExecuteRecoverMgrTest, EnqueueReinstall_001, TestSize.Level1)
{
    EXPECT_TRUE(mgr_->EnqueueReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1));
    EXPECT_EQ(mgr_->InflightCount(), 1u);
    // Enqueue again — should be deduplicated (CC-8: returns false so the caller
    // skips spawning a redundant ExecuteReinstall worker).
    EXPECT_FALSE(mgr_->EnqueueReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1));
    EXPECT_EQ(mgr_->InflightCount(), 1u);
}

/**
 * @tc.number: EnqueueReinstall_002
 * @tc.name: EnqueueReinstall allows different userIds for same bundleName
 * @tc.desc: Given (bundleName,userId1) in inflightSet_, When EnqueueReinstall is
 *           called with (bundleName,userId2), Then both are in inflightSet_.
 */
HWTEST_F(ExecuteRecoverMgrTest, EnqueueReinstall_002, TestSize.Level1)
{
    mgr_->EnqueueReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    mgr_->EnqueueReinstall(TEST_VNODE_2, TEST_BUNDLE_NAME, TEST_USER_ID_2);
    EXPECT_EQ(mgr_->InflightCount(), 2u);
}

/**
 * @tc.number: ExecuteReinstall_001
 * @tc.name: ExecuteReinstall moves from pending to inflight and back
 * @tc.desc: Given (bundleName,userId) in inflightSet_, When ExecuteReinstall is
 *           called, Then the pair is removed from both sets after completion (AC-3.1
 *           success path).
 */
HWTEST_F(ExecuteRecoverMgrTest, ExecuteReinstall_001, TestSize.Level1)
{
    mgr_->EnqueueReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    EXPECT_TRUE(mgr_->IsInflight(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1));
    ErrCode ret = mgr_->ExecuteReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    EXPECT_EQ(ret, ERR_OK);
    // After completion the entry is removed from inflightSet_ (no inflightSet_).
    EXPECT_FALSE(mgr_->IsInflight(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1));
}

/**
 * @tc.number: ExecuteReinstall_002
 * @tc.name: ExecuteReinstall with failure still removes from sets
 * @tc.desc: Given (bundleName,userId) in inflightSet_ and reinstall returns failure,
 *           When ExecuteReinstall is called, Then the pair is removed from both sets
 *           and bms does not crash (AC-3.2, AC-6.1).
 */
HWTEST_F(ExecuteRecoverMgrTest, ExecuteReinstall_002, TestSize.Level1)
{
    // Override with failing executor
    mgr_->SetExecutor([](const std::string&, int32_t) -> ErrCode {
        return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID;
    });
    mgr_->EnqueueReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    ErrCode ret = mgr_->ExecuteReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    EXPECT_NE(ret, ERR_OK);
    EXPECT_FALSE(mgr_->IsInflight(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1));
}

/**
 * @tc.number: ExecuteReinstall_003
 * @tc.name: After completion, re-enqueue is allowed (no longer inflight)
 * @tc.desc: Given (bundleName,userId) completed ExecuteReinstall (removed from
 *           inflightSet_ and inflightSet_), When EnqueueReinstall is called again
 *           with the same pair, Then it is accepted (not rejected as inflight).
 *           Note: this complements ExecuteReinstall_ConcurrentInflight_001, which
 *           exercises the AC-4.2 inflight-rejection path while the pair is still
 *           inflight.
 */
HWTEST_F(ExecuteRecoverMgrTest, ExecuteReinstall_003, TestSize.Level1)
{
    mgr_->EnqueueReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    ErrCode ret = mgr_->ExecuteReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    EXPECT_EQ(ret, ERR_OK);
    // After completion, the pair is no longer inflight, so re-enqueue is allowed.
    mgr_->EnqueueReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    EXPECT_TRUE(mgr_->IsInflight(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1));
}

/**
 * @tc.number: ExecuteReinstall_RequiresInflight_001
 * @tc.name: ExecuteReinstall without a pre-inflight entry returns error and does not run the executor
 * @tc.desc: R-{replan}: the dedup moved from pair-level (ExecuteReinstallCore rejecting an
 *           already-inflight pair) to vnode-level (OnExecuteRecover/EnqueueReinstall rejecting
 *           an event whose vnode is already inflight). ExecuteReinstallCore now REQUIRES the
 *           (vnode,bundle,userId) entry to already be in inflightSet_ (reserved by
 *           EnqueueReinstall phase 2 / OnExecuteRecover phase 2); an absent entry means the
 *           caller did not reserve the vnode, so it refuses to run an untracked reinstall
 *           (would bypass vnode dedup) and returns ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR
 *           WITHOUT calling DoExecuteReinstall. This replaces the old
 *           ExecuteReinstall_ConcurrentInflight_001 (pair-level AC-4.2 rejection), whose
 *           premise no longer holds; the new vnode-level dedup is covered by
 *           EnqueueReinstall_001 (duplicate enqueue returns false).
 */
HWTEST_F(ExecuteRecoverMgrTest, ExecuteReinstall_RequiresInflight_001, TestSize.Level1)
{
    bool executorCalled = false;
    mgr_->SetExecutor([&executorCalled](const std::string&, int32_t) -> ErrCode {
        executorCalled = true;
        return ERR_OK;
    });
    // No EnqueueReinstall → no (vnode,bundle,userId) entry in inflightSet_.
    ErrCode ret = mgr_->ExecuteReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR);
    // The executor must NOT run for an untracked reinstall.
    EXPECT_FALSE(executorCalled);
    EXPECT_EQ(mgr_->InflightCount(), 0u);
}

/**
 * @tc.number: ExecuteReinstall_004
 * @tc.name: ExecuteReinstall with empty bundleName returns error
 * @tc.desc: Given empty bundleName, When ExecuteReinstall is called, Then returns
 *           PARAM_ERROR.
 */
HWTEST_F(ExecuteRecoverMgrTest, ExecuteReinstall_004, TestSize.Level1)
{
    // Empty bundleName → ExecuteReinstallCore returns PARAM_ERROR before the
    // inflight check, so no EnqueueReinstall/placeholder is needed.
    ErrCode ret = mgr_->ExecuteReinstall(TEST_VNODE, "", TEST_USER_ID_1);
    EXPECT_NE(ret, ERR_OK);
}

// ============================================================================
// TASK-4: AC tests for reinstall execution, result handling, concurrency,
//         multi-user, dual-mode, and fault injection paths.
// ============================================================================

/**
 * @tc.number: ExecuteReinstall_LocalHapDamaged_001
 * @tc.name: ExecuteReinstall with local hap damaged error still removes from sets
 * @tc.desc: Given (bundleName,userId) in inflightSet_ and reinstall returns
 *           ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID (8519690, hap file not found),
 *           When ExecuteReinstall is called, Then the pair is removed from both sets
 *           and bms does not crash (AC-6.1, AC-2.3).
 */
HWTEST_F(ExecuteRecoverMgrTest, ExecuteReinstall_LocalHapDamaged_001, TestSize.Level1)
{
    mgr_->SetExecutor([](const std::string&, int32_t) -> ErrCode {
        return ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID; // 8519690
    });
    mgr_->EnqueueReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    ErrCode ret = mgr_->ExecuteReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
    EXPECT_FALSE(mgr_->IsInflight(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1));
}

/**
 * @tc.number: ExecuteReinstall_MultiUser_001
 * @tc.name: Multiple userIds are reinstalled independently
 * @tc.desc: Given (bundleName,userId1) and (bundleName,userId2) in inflightSet_,
 *           When ExecuteReinstall is called for each, Then both are removed from
 *           inflightSet_ after completion (AC-5.1).
 */
HWTEST_F(ExecuteRecoverMgrTest, ExecuteReinstall_MultiUser_001, TestSize.Level1)
{
    mgr_->EnqueueReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    mgr_->EnqueueReinstall(TEST_VNODE_2, TEST_BUNDLE_NAME, TEST_USER_ID_2);
    EXPECT_EQ(mgr_->InflightCount(), 2u);

    ErrCode ret1 = mgr_->ExecuteReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    EXPECT_EQ(ret1, ERR_OK);
    EXPECT_FALSE(mgr_->IsInflight(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1));
    EXPECT_TRUE(mgr_->IsInflight(TEST_VNODE_2, TEST_BUNDLE_NAME, TEST_USER_ID_2));

    ErrCode ret2 = mgr_->ExecuteReinstall(TEST_VNODE_2, TEST_BUNDLE_NAME, TEST_USER_ID_2);
    EXPECT_EQ(ret2, ERR_OK);
    EXPECT_FALSE(mgr_->IsInflight(TEST_VNODE_2, TEST_BUNDLE_NAME, TEST_USER_ID_2));
    EXPECT_EQ(mgr_->InflightCount(), 0u);
}

/**
 * @tc.number: ExecuteReinstall_DualMode_001
 * @tc.name: Dual-mode params are transparently passed through executor
 * @tc.desc: Given a bundleName that requires dual-mode handling, When
 *           ExecuteReinstall is called, Then the executor receives the correct
 *           bundleName and userId (AC-5.2).
 *           Note: Actual DualModeSwitchGuard is inside InstallExistedBundleByBundleName;
 *           this test verifies the ExecuteRecoverMgr passes params correctly.
 */
HWTEST_F(ExecuteRecoverMgrTest, ExecuteReinstall_DualMode_001, TestSize.Level1)
{
    std::string capturedBundleName;
    int32_t capturedUserId = -1;
    mgr_->SetExecutor([&capturedBundleName, &capturedUserId](
        const std::string &bundleName, int32_t userId) -> ErrCode {
        capturedBundleName = bundleName;
        capturedUserId = userId;
        return ERR_OK;
    });
    const std::string dualModeBundle = "com.example.dualmode";
    const int32_t dualModeUserId = 200;
    mgr_->EnqueueReinstall(TEST_VNODE, dualModeBundle, dualModeUserId);
    ErrCode ret = mgr_->ExecuteReinstall(TEST_VNODE, dualModeBundle, dualModeUserId);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(capturedBundleName, dualModeBundle);
    EXPECT_EQ(capturedUserId, dualModeUserId);
}

/**
 * @tc.number: ExecuteReinstall_TypeBoundary_001
 * @tc.name: Non-APP/ATOMIC_SERVICE bundle type returns error from executor
 * @tc.desc: Given a bundleName whose type is not APP or ATOMIC_SERVICE, When
 *           ExecuteReinstall is called and the executor returns
 *           ERR_APPEXECFWK_INSTALL_PARAM_ERROR, Then the pair is removed from sets
 *           and bms does not crash (AC-2.2).
 *           Note: Type check is inside InstallExistedBundleByBundleName; this test
 *           verifies the error is handled gracefully.
 */
HWTEST_F(ExecuteRecoverMgrTest, ExecuteReinstall_TypeBoundary_001, TestSize.Level1)
{
    mgr_->SetExecutor([](const std::string&, int32_t) -> ErrCode {
        return ERR_APPEXECFWK_INSTALL_PARAM_ERROR; // invalid bundle type
    });
    mgr_->EnqueueReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    ErrCode ret = mgr_->ExecuteReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
    EXPECT_FALSE(mgr_->IsInflight(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1));
}

/**
 * @tc.number: ExecuteReinstall_Success_DataPreserved_001
 * @tc.name: Successful reinstall preserves data (mocked executor returns OK)
 * @tc.desc: Given (bundleName,userId) in inflightSet_, When ExecuteReinstall
 *           succeeds (mock returns ERR_OK), Then the pair is removed from both
 *           sets (AC-2.1, AC-3.1).
 *           Note: Actual data preservation is handled by
 *           InstallExistedBundleByBundleName (REPLACE_EXISTING + withCopyHaps); this
 *           test verifies the ExecuteRecoverMgr completes the lifecycle.
 */
HWTEST_F(ExecuteRecoverMgrTest, ExecuteReinstall_Success_DataPreserved_001, TestSize.Level1)
{
    mgr_->EnqueueReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    ErrCode ret = mgr_->ExecuteReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(mgr_->IsInflight(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1));
    EXPECT_EQ(mgr_->InflightCount(), 0u);
    EXPECT_EQ(mgr_->InflightCount(), 0u);
}

/**
 * @tc.number: EnqueueReinstall_Duplicate_001
 * @tc.name: Duplicate event for pending item is discarded with warning
 * @tc.desc: Given (bundleName,userId) already in inflightSet_, When EnqueueReinstall
 *           is called again with the same pair, Then it is NOT added twice (AC-4.1).
 */
HWTEST_F(ExecuteRecoverMgrTest, EnqueueReinstall_Duplicate_001, TestSize.Level1)
{
    mgr_->EnqueueReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    EXPECT_EQ(mgr_->InflightCount(), 1u);
    // Duplicate enqueue — should be discarded
    mgr_->EnqueueReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    EXPECT_EQ(mgr_->InflightCount(), 1u);
}

/**
 * @tc.number: ExecuteReinstall_InternalError_001
 * @tc.name: Internal error from executor is handled gracefully
 * @tc.desc: Given (bundleName,userId) in inflightSet_ and executor returns
 *           ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR, When ExecuteReinstall is called,
 *           Then the pair is removed from both sets and bms does not crash (AC-3.2,
 *           AC-6.1).
 */
HWTEST_F(ExecuteRecoverMgrTest, ExecuteReinstall_InternalError_001, TestSize.Level1)
{
    mgr_->SetExecutor([](const std::string&, int32_t) -> ErrCode {
        return ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR;
    });
    mgr_->EnqueueReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    ErrCode ret = mgr_->ExecuteReinstall(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INTERNAL_ERROR);
    EXPECT_FALSE(mgr_->IsInflight(TEST_VNODE, TEST_BUNDLE_NAME, TEST_USER_ID_1));
}

/**
 * @tc.number: OnExecuteRecover_MultiUser_001
 * @tc.name: OnExecuteRecover with multi-user bundle enqueues for all userIds
 * @tc.desc: Given a vnode the mock installd proxy resolves to a bundle with multiple
 *           userIds, When OnExecuteRecover is called, Then reinstall is enqueued for
 *           each userId independently (AC-5.1).
 */
HWTEST_F(ExecuteRecoverMgrTest, OnExecuteRecover_MultiUser_001, TestSize.Level1)
{
    const uint64_t multiUserVnode = 67890;
    const int32_t userId3 = 102;
    auto dataMgr = std::make_shared<BundleDataMgr>();
    dataMgr->bundleInfos_.emplace(TEST_BUNDLE_NAME, BuildFsVerityBundle(TEST_BUNDLE_NAME,
        TEST_CODE_PATH, {TEST_USER_ID_1, TEST_USER_ID_2, userId3}));
    FsVerityTestGuard guard(dataMgr);
    ASSERT_NE(guard.proxy_, nullptr);
    guard.proxy_->vnodeToPath[multiUserVnode] = TEST_RESOLVED_PATH;

    auto proceed = std::make_shared<std::promise<void>>();
    std::shared_future<void> proceedFut = proceed->get_future();
    mgr_->SetExecutor([proceedFut](const std::string&, int32_t) -> ErrCode {
        proceedFut.wait();
        return ERR_OK;
    });

    mgr_->OnExecuteRecover(multiUserVnode);
    EXPECT_TRUE(WaitForCondition([&]() { return mgr_->InflightCount() == 3; }));
    EXPECT_TRUE(mgr_->IsInflight(multiUserVnode, TEST_BUNDLE_NAME, TEST_USER_ID_1));
    EXPECT_TRUE(mgr_->IsInflight(multiUserVnode, TEST_BUNDLE_NAME, TEST_USER_ID_2));
    EXPECT_TRUE(mgr_->IsInflight(multiUserVnode, TEST_BUNDLE_NAME, userId3));
    EXPECT_EQ(mgr_->InflightCount(), 3u);

    proceed->set_value();
    EXPECT_TRUE(WaitForCondition([&]() { return mgr_->InflightCount() == 0; }));
}
