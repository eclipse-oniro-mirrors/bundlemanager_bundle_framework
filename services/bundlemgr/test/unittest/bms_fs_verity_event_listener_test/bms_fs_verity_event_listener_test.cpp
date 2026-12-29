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
#include <memory>
#include <string>
#include <vector>

#define private public
#include "bundle_mgr_service.h"
#include "installd_client.h"
#include "inner_bundle_info.h"
#undef private

#include "fs_verity_event_listener.h"
#include "execute_recover_mgr.h"
#include "hisysevent_record.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;

namespace {
const uint64_t TEST_VNODE = 12345;
const uint64_t TEST_VNODE_99999 = 99999;

// Mock subclass overriding the (public virtual) OnExecuteRecover so listener tests
// observe forwarding without a real BundleDataMgr/InstalldClient dependency. The
// listener holds shared_ptr<ExecuteRecoverMgr> and calls OnExecuteRecover directly
// (no std::function indirection); this mock captures the vnode.
class MockExecuteRecoverMgr : public ExecuteRecoverMgr {
public:
    void OnExecuteRecover(uint64_t vnode) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        capturedVnodes_.push_back(vnode);
        callCount_++;
    }

    bool WasCalled() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return callCount_ > 0;
    }

    size_t CallCount() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return callCount_;
    }

    std::vector<uint64_t> CapturedVnodes() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return capturedVnodes_;
    }

private:
    mutable std::mutex mutex_;
    size_t callCount_ = 0;
    std::vector<uint64_t> capturedVnodes_;
};
} // namespace

class BmsFsVerityEventListenerTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

    std::shared_ptr<MockExecuteRecoverMgr> mockMgr_;
    std::shared_ptr<FsVerityEventListener> listener_;
};

void BmsFsVerityEventListenerTest::SetUpTestCase() {}
void BmsFsVerityEventListenerTest::TearDownTestCase() {}

void BmsFsVerityEventListenerTest::SetUp()
{
    mockMgr_ = std::make_shared<MockExecuteRecoverMgr>();
    ASSERT_NE(mockMgr_, nullptr);
    // Inject the mock recover mgr via the listener constructor — OnEvent will call
    // mockMgr_->OnExecuteRecover directly (no std::function callback).
    listener_ = std::make_shared<FsVerityEventListener>(mockMgr_);
    ASSERT_NE(listener_, nullptr);
}

void BmsFsVerityEventListenerTest::TearDown()
{
    listener_.reset();
    mockMgr_.reset();
}

/**
 * @tc.number: FsVerityEventListener_0100
 * @tc.name: OnEvent with valid FS_VERITY_ERROR event
 * @tc.desc: Given a HiSysEventRecord with domain=KERNEL_VFS, name=FS_VERITY_ERROR, MSG containing
 *           "vnode[12345]", When OnEvent is called, Then ExecuteRecoverMgr::OnExecuteRecover is
 *           invoked with vnode="12345" (forwarding verified via MockExecuteRecoverMgr).
 */
HWTEST_F(BmsFsVerityEventListenerTest, FsVerityEventListener_0100, TestSize.Level1)
{
    std::string json = R"({"domain_":"KERNEL_VFS","name_":"FS_VERITY_ERROR",)"
        R"("MSG":"[VFS:xxx:324]FS verity:page error, vnode[12345] page[403]"})";
    auto record = std::make_shared<HiviewDFX::HiSysEventRecord>(json);
    listener_->OnEvent(record);
    EXPECT_TRUE(mockMgr_->WasCalled());
    auto captured = mockMgr_->CapturedVnodes();
    ASSERT_EQ(captured.size(), 1u);
    EXPECT_EQ(captured[0], 12345ULL);
}

/**
 * @tc.number: FsVerityEventListener_0200
 * @tc.name: OnEvent with non-FS_VERITY_ERROR event
 * @tc.desc: Given a HiSysEventRecord with domain=KERNEL_VFS but different event name,
 *           When OnEvent is called, Then ExecuteRecoverMgr::OnExecuteRecover is NOT invoked.
 */
HWTEST_F(BmsFsVerityEventListenerTest, FsVerityEventListener_0200, TestSize.Level1)
{
    std::string json = R"({"domain_":"KERNEL_VFS","name_":"SOME_OTHER_EVENT",)"
        R"("MSG":"[VFS:xxx:324]FS verity:page error, vnode[12345] page[403]"})";
    auto record = std::make_shared<HiviewDFX::HiSysEventRecord>(json);
    listener_->OnEvent(record);
    EXPECT_FALSE(mockMgr_->WasCalled());
}

/**
 * @tc.number: FsVerityEventListener_0300
 * @tc.name: OnEvent with missing MSG param
 * @tc.desc: Given a HiSysEventRecord with FS_VERITY_ERROR domain/name but no MSG param,
 *           When OnEvent is called, Then ExecuteRecoverMgr::OnExecuteRecover is NOT invoked.
 */
HWTEST_F(BmsFsVerityEventListenerTest, FsVerityEventListener_0300, TestSize.Level1)
{
    std::string json = R"({"domain_":"KERNEL_VFS","name_":"FS_VERITY_ERROR"})";
    auto record = std::make_shared<HiviewDFX::HiSysEventRecord>(json);
    listener_->OnEvent(record);
    EXPECT_FALSE(mockMgr_->WasCalled());
}

/**
 * @tc.number: FsVerityEventListener_0400
 * @tc.name: OnEvent with null sysEvent
 * @tc.desc: Given a null HiSysEventRecord,
 *           When OnEvent is called, Then no crash and OnExecuteRecover is NOT invoked.
 */
HWTEST_F(BmsFsVerityEventListenerTest, FsVerityEventListener_0400, TestSize.Level1)
{
    listener_->OnEvent(nullptr);
    EXPECT_FALSE(mockMgr_->WasCalled());
}

/**
 * @tc.number: FsVerityEventListener_0500
 * @tc.name: OnEvent with wrong domain
 * @tc.desc: Given a HiSysEventRecord with correct event name but wrong domain,
 *           When OnEvent is called, Then ExecuteRecoverMgr::OnExecuteRecover is NOT invoked.
 */
HWTEST_F(BmsFsVerityEventListenerTest, FsVerityEventListener_0500, TestSize.Level1)
{
    std::string json = R"({"domain_":"WRONG_DOMAIN","name_":"FS_VERITY_ERROR",)"
        R"("MSG":"[VFS:xxx:324]FS verity:page error, vnode[12345] page[403]"})";
    auto record = std::make_shared<HiviewDFX::HiSysEventRecord>(json);
    listener_->OnEvent(record);
    EXPECT_FALSE(mockMgr_->WasCalled());
}

/**
 * @tc.number: FsVerityEventListener_0600
 * @tc.name: OnEvent with MSG not containing vnode pattern
 * @tc.desc: Given a HiSysEventRecord with FS_VERITY_ERROR domain/name and a MSG field
 *           that does NOT contain "vnode[<number>]", When OnEvent is called, Then
 *           ExecuteRecoverMgr::OnExecuteRecover is NOT invoked (vnode unparseable).
 */
HWTEST_F(BmsFsVerityEventListenerTest, FsVerityEventListener_0600, TestSize.Level1)
{
    std::string json = R"({"domain_":"KERNEL_VFS","name_":"FS_VERITY_ERROR",)"
        R"("MSG":"[VFS:xxx:324]FS verity:page error, no vnode info"})";
    auto record = std::make_shared<HiviewDFX::HiSysEventRecord>(json);
    listener_->OnEvent(record);
    EXPECT_FALSE(mockMgr_->WasCalled());
}
