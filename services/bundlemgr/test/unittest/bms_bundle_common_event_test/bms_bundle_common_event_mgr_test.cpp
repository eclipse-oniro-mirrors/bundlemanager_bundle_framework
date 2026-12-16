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
#define private public

#include <gtest/gtest.h>
#include "string_wrapper.h"
#include <chrono>
#include <condition_variable>
#include <future>
#include <limits>
#include <mutex>
#include <thread>
#include <vector>
#include <atomic>
#include <functional>

#include "bundle_common_event_mgr.h"
#include "bundle_resource_change_type.h"
#include "app_log_wrapper.h"
#include "bundle_common_event.h"
#include "common_event_manager.h"
#include "common_event_subscribe_info.h"
#include "common_event_subscriber.h"
#include "matching_skills.h"
#include "scope_guard.h"

using namespace testing::ext;
using namespace std::chrono_literals;
using namespace OHOS;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace {
const std::string TEST_APP_ID = "com.test.app_test_appId";
const std::string TEST_APP_ID_2 = "com.test.app2_app_test_appId";
const std::string TEST_APP_ID_3 = "com.test.app3_app_test_appId";
const std::string TEST_DATA = "test data for disposed rule";
const int32_t TEST_USER_ID = 100;
const int32_t TEST_USER_ID_2 = 101;
const int32_t TEST_APP_INDEX = 0;
const int32_t TEST_APP_INDEX_2 = 1;
const int32_t WAIT_TIME_MS = 100;
const int32_t LONGER_WAIT_TIME_MS = 500;
constexpr const char* UNINSTALLED_DATA_CLEARED_ACTION = "usual.event.PACKAGE_UNINSTALLED_DATA_CLEARED";
constexpr const char* PACKAGE_REMOVED_ACTION = "usual.event.PACKAGE_REMOVED";

thread_local bool g_captureUninstalledPublish = false;
thread_local EventFwk::CommonEventData g_publishedUninstalledEvent;
thread_local EventFwk::CommonEventPublishInfo g_publishedUninstalledInfo;
thread_local int32_t g_uninstalledPublishCount = 0;
// PACKAGE_REMOVED goes through PublishCommonEventAsUser, unlike the data-cleared
// events above which use the two-argument PublishCommonEvent.
thread_local bool g_capturePackageRemovedPublish = false;
thread_local EventFwk::CommonEventData g_publishedPackageRemovedEvent;
thread_local int32_t g_packageRemovedPublishCount = 0;
// Sandbox install/uninstall events also use the two-argument PublishCommonEvent.
thread_local bool g_captureSandboxPublish = false;
thread_local EventFwk::CommonEventData g_publishedSandboxEvent;
thread_local int32_t g_sandboxPublishCount = 0;
// Cache clean result events (PACKAGE_CACHE_CLEAN_REPORTED) also use
// PublishCommonEventAsUser; capture is armed per test and observed on the
// calling thread (synchronous NotifyCleanCacheEvent path).
thread_local bool g_captureCleanCachePublish = false;
thread_local EventFwk::CommonEventData g_publishedCleanCacheEvent;
thread_local EventFwk::CommonEventPublishInfo g_publishedCleanCacheInfo;
thread_local int32_t g_cleanCachePublishCount = 0;
}  // namespace

// Preserve the original publish path unless a new test explicitly enables capture.
namespace EventFwk {
bool CommonEventManager::PublishCommonEvent(const CommonEventData &data,
    const CommonEventPublishInfo &publishInfo)
{
    if (g_captureSandboxPublish &&
        (data.GetWant().GetAction() == COMMON_EVENT_SANDBOX_PACKAGE_REMOVED ||
            data.GetWant().GetAction() == COMMON_EVENT_SANDBOX_PACKAGE_ADDED)) {
        g_publishedSandboxEvent = data;
        ++g_sandboxPublishCount;
        return true;
    }
    if (!g_captureUninstalledPublish || data.GetWant().GetAction() != UNINSTALLED_DATA_CLEARED_ACTION) {
        return NewPublishCommonEvent(data, publishInfo) == ERR_OK;
    }
    g_publishedUninstalledEvent = data;
    g_publishedUninstalledInfo = publishInfo;
    ++g_uninstalledPublishCount;
    return true;
}

bool CommonEventManager::PublishCommonEventAsUser(const CommonEventData &data,
    const CommonEventPublishInfo &publishInfo, const int32_t &userId)
{
    if (g_captureCleanCachePublish && data.GetWant().GetAction() == PACKAGE_CACHE_CLEAN_REPORTED) {
        g_publishedCleanCacheEvent = data;
        g_publishedCleanCacheInfo = publishInfo;
        ++g_cleanCachePublishCount;
        return true;
    }
    if (!g_capturePackageRemovedPublish || data.GetWant().GetAction() != PACKAGE_REMOVED_ACTION) {
        return NewPublishCommonEventAsUser(data, publishInfo, userId) == ERR_OK;
    }
    g_publishedPackageRemovedEvent = data;
    ++g_packageRemovedPublishCount;
    return true;
}
} // namespace EventFwk

class BmsBundleCommonEventMgrTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();

    std::shared_ptr<BundleCommonEventMgr> eventMgr_;
};

void BmsBundleCommonEventMgrTest::SetUpTestCase()
{
    APP_LOGI("BmsBundleCommonEventMgrTest::SetUpTestCase");
}

void BmsBundleCommonEventMgrTest::TearDownTestCase()
{
    APP_LOGI("BmsBundleCommonEventMgrTest::TearDownTestCase");
}

void BmsBundleCommonEventMgrTest::SetUp()
{
    eventMgr_ = std::make_shared<BundleCommonEventMgr>();
    APP_LOGI("BmsBundleCommonEventMgrTest::SetUp");
}

void BmsBundleCommonEventMgrTest::TearDown()
{
    APP_LOGI("BmsBundleCommonEventMgrTest::TearDown");
}

/**
 * @tc.name: SubmitEventAsync_001
 * @tc.desc: Test submitting a single async event
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, SubmitEventAsync_001, TestSize.Level1)
{
    APP_LOGI("SubmitEventAsync_001 start");

    std::atomic<bool> eventExecuted{false};
    auto publishFunc = [&eventExecuted]() {
        eventExecuted.store(true);
    };

    eventMgr_->SubmitEventAsync(publishFunc);

    // Wait for event to be processed
    std::this_thread::sleep_for(std::chrono::milliseconds(WAIT_TIME_MS));

    EXPECT_TRUE(eventExecuted.load());
    APP_LOGI("SubmitEventAsync_001 end");
}

/**
 * @tc.name: SubmitEventAsync_002
 * @tc.desc: Test submitting multiple async events
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, SubmitEventAsync_002, TestSize.Level1)
{
    APP_LOGI("SubmitEventAsync_002 start");

    std::atomic<int> executionCount{0};
    const int eventCount = 10;

    for (int i = 0; i < eventCount; ++i) {
        auto publishFunc = [&executionCount]() {
            executionCount.fetch_add(1);
        };
        eventMgr_->SubmitEventAsync(publishFunc);
    }

    // Wait for all events to be processed
    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    EXPECT_EQ(executionCount.load(), eventCount);
    APP_LOGI("SubmitEventAsync_002 end");
}

/**
 * @tc.name: SubmitEventAsync_003
 * @tc.desc: Test submitting empty event function
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, SubmitEventAsync_003, TestSize.Level1)
{
    APP_LOGI("SubmitEventAsync_003 start");

    BundleCommonEventMgr::EventPublishFunc emptyFunc;
    eventMgr_->SubmitEventAsync(emptyFunc);

    // Wait for processing
    std::this_thread::sleep_for(std::chrono::milliseconds(WAIT_TIME_MS));

    // Should not crash
    EXPECT_TRUE(true);
    APP_LOGI("SubmitEventAsync_003 end");
}

/**
 * @tc.name: SubmitEventAsync_004
 * @tc.desc: Test submitting events exceeding batch size
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, SubmitEventAsync_004, TestSize.Level1)
{
    APP_LOGI("SubmitEventAsync_004 start");

    std::atomic<int> executionCount{0};
    const int eventCount = 50; // More than MAX_EVENTS_PER_BATCH (20)

    for (int i = 0; i < eventCount; ++i) {
        auto publishFunc = [&executionCount]() {
            executionCount.fetch_add(1);
        };
        eventMgr_->SubmitEventAsync(publishFunc);
    }

    // Wait for all events to be processed
    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    EXPECT_EQ(executionCount.load(), eventCount);
    APP_LOGI("SubmitEventAsync_004 end");
}

/**
 * @tc.name: NotifySetDisposedRuleAsync_001
 * @tc.desc: Test async notification for setting disposed rule with basic parameters
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, NotifySetDisposedRuleAsync_001, TestSize.Level1)
{
    APP_LOGI("NotifySetDisposedRuleAsync_001 start");

    eventMgr_->NotifySetDisposedRuleAsync(TEST_APP_ID, TEST_USER_ID, TEST_DATA, TEST_APP_INDEX);

    // Wait for async processing
    std::this_thread::sleep_for(std::chrono::milliseconds(WAIT_TIME_MS));

    // Should not crash
    EXPECT_TRUE(true);
    APP_LOGI("NotifySetDisposedRuleAsync_001 end");
}

/**
 * @tc.name: NotifySetDisposedRuleAsync_002
 * @tc.desc: Test multiple async notifications for setting disposed rules
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, NotifySetDisposedRuleAsync_002, TestSize.Level1)
{
    APP_LOGI("NotifySetDisposedRuleAsync_002 start");

    const int notificationCount = 10;
    for (int i = 0; i < notificationCount; ++i) {
        eventMgr_->NotifySetDisposedRuleAsync(TEST_APP_ID, TEST_USER_ID + i, TEST_DATA, TEST_APP_INDEX + i);
    }

    // Wait for all notifications
    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    // Should not crash
    EXPECT_TRUE(true);
    APP_LOGI("NotifySetDisposedRuleAsync_002 end");
}

/**
 * @tc.name: NotifySetDisposedRuleAsync_003
 * @tc.desc: Test async notification with different app IDs
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, NotifySetDisposedRuleAsync_003, TestSize.Level1)
{
    APP_LOGI("NotifySetDisposedRuleAsync_003 start");

    eventMgr_->NotifySetDisposedRuleAsync(TEST_APP_ID, TEST_USER_ID, TEST_DATA, TEST_APP_INDEX);
    eventMgr_->NotifySetDisposedRuleAsync(TEST_APP_ID_2, TEST_USER_ID_2, TEST_DATA, TEST_APP_INDEX_2);
    eventMgr_->NotifySetDisposedRuleAsync(TEST_APP_ID_3, TEST_USER_ID, TEST_DATA, TEST_APP_INDEX);

    // Wait for all notifications
    std::this_thread::sleep_for(std::chrono::milliseconds(WAIT_TIME_MS));

    // Should not crash
    EXPECT_TRUE(true);
    APP_LOGI("NotifySetDisposedRuleAsync_003 end");
}

/**
 * @tc.name: NotifySetDisposedRuleAsync_004
 * @tc.desc: Test async notification exceeding batch size
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, NotifySetDisposedRuleAsync_004, TestSize.Level1)
{
    APP_LOGI("NotifySetDisposedRuleAsync_004 start");

    const int notificationCount = 30; // More than MAX_EVENTS_PER_BATCH (20)
    for (int i = 0; i < notificationCount; ++i) {
        eventMgr_->NotifySetDisposedRuleAsync(TEST_APP_ID, TEST_USER_ID + i, TEST_DATA, TEST_APP_INDEX);
    }

    // Wait for all notifications
    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    // Should not crash
    EXPECT_TRUE(true);
    APP_LOGI("NotifySetDisposedRuleAsync_004 end");
}

/**
 * @tc.name: NotifyDeleteDisposedRuleAsync_001
 * @tc.desc: Test async notification for deleting disposed rule with basic parameters
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, NotifyDeleteDisposedRuleAsync_001, TestSize.Level1)
{
    APP_LOGI("NotifyDeleteDisposedRuleAsync_001 start");

    eventMgr_->NotifyDeleteDisposedRuleAsync(TEST_APP_ID, TEST_USER_ID, TEST_APP_INDEX);

    // Wait for async processing
    std::this_thread::sleep_for(std::chrono::milliseconds(WAIT_TIME_MS));

    // Should not crash
    EXPECT_TRUE(true);
    APP_LOGI("NotifyDeleteDisposedRuleAsync_001 end");
}

/**
 * @tc.name: NotifyDeleteDisposedRuleAsync_002
 * @tc.desc: Test multiple async notifications for deleting disposed rules
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, NotifyDeleteDisposedRuleAsync_002, TestSize.Level1)
{
    APP_LOGI("NotifyDeleteDisposedRuleAsync_002 start");

    const int notificationCount = 15;
    for (int i = 0; i < notificationCount; ++i) {
        eventMgr_->NotifyDeleteDisposedRuleAsync(TEST_APP_ID, TEST_USER_ID + i, TEST_APP_INDEX + i);
    }

    // Wait for all notifications
    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    // Should not crash
    EXPECT_TRUE(true);
    APP_LOGI("NotifyDeleteDisposedRuleAsync_002 end");
}

/**
 * @tc.name: NotifyDeleteDisposedRuleAsync_003
 * @tc.desc: Test mixed async notifications (set and delete)
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, NotifyDeleteDisposedRuleAsync_003, TestSize.Level1)
{
    APP_LOGI("NotifyDeleteDisposedRuleAsync_003 start");

    // Mix of set and delete operations
    for (int i = 0; i < 5; ++i) {
        eventMgr_->NotifySetDisposedRuleAsync(TEST_APP_ID, TEST_USER_ID + i, TEST_DATA, TEST_APP_INDEX);
        eventMgr_->NotifyDeleteDisposedRuleAsync(TEST_APP_ID_2, TEST_USER_ID + i, TEST_APP_INDEX_2);
    }

    // Wait for all notifications
    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    // Should not crash
    EXPECT_TRUE(true);
    APP_LOGI("NotifyDeleteDisposedRuleAsync_003 end");
}

/**
 * @tc.name: NotifyDeleteDisposedRuleAsync_004
 * @tc.desc: Test async notification exceeding batch size
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, NotifyDeleteDisposedRuleAsync_004, TestSize.Level1)
{
    APP_LOGI("NotifyDeleteDisposedRuleAsync_004 start");

    const int notificationCount = 35; // More than MAX_EVENTS_PER_BATCH (20)
    for (int i = 0; i < notificationCount; ++i) {
        eventMgr_->NotifyDeleteDisposedRuleAsync(TEST_APP_ID, TEST_USER_ID + i, TEST_APP_INDEX + i);
    }

    // Wait for all notifications
    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    // Should not crash
    EXPECT_TRUE(true);
    APP_LOGI("NotifyDeleteDisposedRuleAsync_004 end");
}

/**
 * @tc.name: ProcessEventQueue_001
 * @tc.desc: Test event queue processing with batch size limit
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, ProcessEventQueue_001, TestSize.Level1)
{
    APP_LOGI("ProcessEventQueue_001 start");

    std::atomic<int> executionCount{0};
    // Submit exactly MAX_EVENTS_PER_BATCH events
    const int eventCount = 20; // MAX_EVENTS_PER_BATCH

    for (int i = 0; i < eventCount; ++i) {
        auto publishFunc = [&executionCount]() {
            executionCount.fetch_add(1);
        };
        eventMgr_->SubmitEventAsync(publishFunc);
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    EXPECT_EQ(executionCount.load(), eventCount);
    APP_LOGI("ProcessEventQueue_001 end");
}

/**
 * @tc.name: ProcessEventQueue_002
 * @tc.desc: Test event queue processing with multiple batches
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, ProcessEventQueue_002, TestSize.Level1)
{
    APP_LOGI("ProcessEventQueue_002 start");

    std::atomic<int> executionCount{0};
    // Submit more than MAX_EVENTS_PER_BATCH events
    const int eventCount = 45; // More than 2 batches

    for (int i = 0; i < eventCount; ++i) {
        auto publishFunc = [&executionCount]() {
            executionCount.fetch_add(1);
        };
        eventMgr_->SubmitEventAsync(publishFunc);
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    EXPECT_EQ(executionCount.load(), eventCount);
    APP_LOGI("ProcessEventQueue_002 end");
}

/**
 * @tc.name: ProcessEventQueue_003
 * @tc.desc: Test concurrent event submissions
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, ProcessEventQueue_003, TestSize.Level1)
{
    APP_LOGI("ProcessEventQueue_003 start");

    std::atomic<int> executionCount{0};
    const int threadCount = 5;
    const int eventsPerThread = 10;

    std::vector<std::thread> threads;
    for (int t = 0; t < threadCount; ++t) {
        threads.emplace_back([this, &executionCount, eventsPerThread]() {
            for (int i = 0; i < eventsPerThread; ++i) {
                auto publishFunc = [&executionCount]() {
                    executionCount.fetch_add(1);
                };
                eventMgr_->SubmitEventAsync(publishFunc);
            }
        });
    }

    for (auto& thread : threads) {
        thread.join();
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    EXPECT_EQ(executionCount.load(), threadCount * eventsPerThread);
    APP_LOGI("ProcessEventQueue_003 end");
}

/**
 * @tc.name: ProcessEventQueue_004
 * @tc.desc: Test event queue processing state management
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, ProcessEventQueue_004, TestSize.Level1)
{
    APP_LOGI("ProcessEventQueue_004 start");

    std::atomic<bool> firstEventProcessed{false};
    std::atomic<bool> secondEventProcessed{false};

    // Submit first event
    eventMgr_->SubmitEventAsync([&firstEventProcessed]() {
        firstEventProcessed.store(true);
    });

    // Wait a bit
    std::this_thread::sleep_for(std::chrono::milliseconds(WAIT_TIME_MS));

    // Submit second event
    eventMgr_->SubmitEventAsync([&secondEventProcessed]() {
        secondEventProcessed.store(true);
    });

    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    EXPECT_TRUE(firstEventProcessed.load());
    EXPECT_TRUE(secondEventProcessed.load());
    APP_LOGI("ProcessEventQueue_004 end");
}

/**
 * @tc.name: ProcessEventQueue_005
 * @tc.desc: Test event queue with rapid submissions
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, ProcessEventQueue_005, TestSize.Level1)
{
    APP_LOGI("ProcessEventQueue_005 start");

    std::atomic<int> executionCount{0};
    const int eventCount = 100;

    // Submit events rapidly without delay
    for (int i = 0; i < eventCount; ++i) {
        auto publishFunc = [&executionCount]() {
            executionCount.fetch_add(1);
        };
        eventMgr_->SubmitEventAsync(publishFunc);
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    EXPECT_EQ(executionCount.load(), eventCount);
    APP_LOGI("ProcessEventQueue_005 end");
}

/**
 * @tc.name: StartAsyncProcessingIfNeeded_001
 * @tc.desc: Test that processing starts only once for multiple submissions
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, StartAsyncProcessingIfNeeded_001, TestSize.Level1)
{
    APP_LOGI("StartAsyncProcessingIfNeeded_001 start");

    std::atomic<int> executionCount{0};

    // Submit multiple events rapidly before processing starts
    for (int i = 0; i < 5; ++i) {
        auto publishFunc = [&executionCount]() {
            executionCount.fetch_add(1);
        };
        eventMgr_->SubmitEventAsync(publishFunc);
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    EXPECT_EQ(executionCount.load(), 5);
    APP_LOGI("StartAsyncProcessingIfNeeded_001 end");
}

/**
 * @tc.name: EdgeCase_001
 * @tc.desc: Test with empty string parameters
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, EdgeCase_001, TestSize.Level1)
{
    APP_LOGI("EdgeCase_001 start");

    const std::string emptyAppId = "";
    const std::string emptyData = "";

    eventMgr_->NotifySetDisposedRuleAsync(emptyAppId, TEST_USER_ID, emptyData, TEST_APP_INDEX);
    eventMgr_->NotifyDeleteDisposedRuleAsync(emptyAppId, TEST_USER_ID, TEST_APP_INDEX);

    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    // Should not crash
    EXPECT_TRUE(true);
    APP_LOGI("EdgeCase_001 end");
}

/**
 * @tc.name: EdgeCase_002
 * @tc.desc: Test with negative user ID
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, EdgeCase_002, TestSize.Level1)
{
    APP_LOGI("EdgeCase_002 start");

    const int32_t negativeUserId = -1;

    eventMgr_->NotifySetDisposedRuleAsync(TEST_APP_ID, negativeUserId, TEST_DATA, TEST_APP_INDEX);
    eventMgr_->NotifyDeleteDisposedRuleAsync(TEST_APP_ID, negativeUserId, TEST_APP_INDEX);

    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    // Should not crash
    EXPECT_TRUE(true);
    APP_LOGI("EdgeCase_002 end");
}

/**
 * @tc.name: EdgeCase_003
 * @tc.desc: Test with extreme app index values
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, EdgeCase_003, TestSize.Level1)
{
    APP_LOGI("EdgeCase_003 start");

    const int32_t maxAppIndex = 999;
    const int32_t negativeAppIndex = -1;

    eventMgr_->NotifySetDisposedRuleAsync(TEST_APP_ID, TEST_USER_ID, TEST_DATA, maxAppIndex);
    eventMgr_->NotifyDeleteDisposedRuleAsync(TEST_APP_ID, TEST_USER_ID, negativeAppIndex);

    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    // Should not crash
    EXPECT_TRUE(true);
    APP_LOGI("EdgeCase_003 end");
}

/**
 * @tc.name: EdgeCase_004
 * @tc.desc: Test event submission during processing
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, EdgeCase_004, TestSize.Level1)
{
    APP_LOGI("EdgeCase_004 start");

    std::atomic<int> executionCount{0};
    std::atomic<bool> startedProcessing{false};

    // Submit initial batch
    for (int i = 0; i < 10; ++i) {
        auto publishFunc = [&executionCount, &startedProcessing]() {
            startedProcessing.store(true);
            executionCount.fetch_add(1);
        };
        eventMgr_->SubmitEventAsync(publishFunc);
    }

    // Wait for processing to start
    std::this_thread::sleep_for(std::chrono::milliseconds(10));

    // Submit more events while processing
    for (int i = 0; i < 15; ++i) {
        auto publishFunc = [&executionCount]() {
            executionCount.fetch_add(1);
        };
        eventMgr_->SubmitEventAsync(publishFunc);
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    EXPECT_EQ(executionCount.load(), 25);
    APP_LOGI("EdgeCase_004 end");
}

/**
 * @tc.name: PerformanceTest_001
 * @tc.desc: Test performance with large number of events
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, PerformanceTest_001, TestSize.Level1)
{
    APP_LOGI("PerformanceTest_001 start");

    std::atomic<int> executionCount{0};
    const int eventCount = 200;

    auto startTime = std::chrono::steady_clock::now();

    for (int i = 0; i < eventCount; ++i) {
        auto publishFunc = [&executionCount]() {
            executionCount.fetch_add(1);
        };
        eventMgr_->SubmitEventAsync(publishFunc);
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    auto endTime = std::chrono::steady_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(endTime - startTime);

    EXPECT_EQ(executionCount.load(), eventCount);
    APP_LOGI("PerformanceTest_001 processed %{public}d events in %{public}lld ms",
        eventCount, static_cast<long long>(duration.count()));
    APP_LOGI("PerformanceTest_001 end");
}

/**
 * @tc.name: StressTest_001
 * @tc.desc: Stress test with rapid concurrent submissions
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, StressTest_001, TestSize.Level1)
{
    APP_LOGI("StressTest_001 start");

    std::atomic<int> executionCount{0};
    const int threadCount = 10;
    const int eventsPerThread = 50;

    std::vector<std::thread> threads;
    for (int t = 0; t < threadCount; ++t) {
        threads.emplace_back([this, &executionCount, eventsPerThread]() {
            for (int i = 0; i < eventsPerThread; ++i) {
                auto publishFunc = [&executionCount]() {
                    executionCount.fetch_add(1);
                };
                eventMgr_->SubmitEventAsync(publishFunc);
                // Small delay to simulate realistic usage
                std::this_thread::sleep_for(std::chrono::microseconds(100));
            }
        });
    }

    for (auto& thread : threads) {
        thread.join();
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(LONGER_WAIT_TIME_MS));

    EXPECT_EQ(executionCount.load(), threadCount * eventsPerThread);
    APP_LOGI("StressTest_001 end");
}

HWTEST_F(BmsBundleCommonEventMgrTest, NotifyUninstalledBundleCleared_KeepData_001, TestSize.Level1)
{
    g_captureUninstalledPublish = true;
    ScopeGuard restorePublish([] { g_captureUninstalledPublish = false; });
    g_uninstalledPublishCount = 0;

    NotifyBundleEvents installResult;
    installResult.bundleName = "com.test.keepdata";
    installResult.uid = 20000001;
    installResult.accessTokenId = 12345;
    installResult.appId = "com.test.keepdata_appId";
    installResult.appIdentifier = "com.test.keepdata_appIdentifier";
    installResult.bundleType = static_cast<int32_t>(BundleType::APP);
    installResult.keepData = false;
    installResult.appIndex = 0;
    installResult.developerId = "developerId";
    installResult.SetAssetAccessGroups({"group1", "group2"});
    eventMgr_->NotifyUninstalledBundleCleared(installResult);

    EXPECT_EQ(g_uninstalledPublishCount, 1);
    auto want = g_publishedUninstalledEvent.GetWant();
    EXPECT_EQ(g_publishedUninstalledInfo.GetSubscriberPermissions(),
        std::vector<std::string>({Constants::LISTEN_BUNDLE_CHANGE}));
    EXPECT_EQ(g_publishedUninstalledInfo.GetSubscriberType(),
        static_cast<int32_t>(EventFwk::SubscriberType::SYSTEM_SUBSCRIBER_TYPE));
    EXPECT_FALSE(want.GetBoolParam("keepData", true));
    EXPECT_EQ(want.GetAction(), UNINSTALLED_DATA_CLEARED_ACTION);
    EXPECT_EQ(want.GetIntParam(Constants::UID, -1), installResult.uid);
    EXPECT_EQ(want.GetIntParam("userId", -1), -1);
    EXPECT_EQ(want.GetStringParam("developerId"), "developerId");
    EXPECT_EQ(want.GetStringParam("assetAccessGroups"), "group1,group2");
    EXPECT_EQ(want.GetStringParam("appId"), installResult.appId);
    EXPECT_EQ(want.GetIntParam("resultCode", -1), installResult.resultCode);
    EXPECT_EQ(want.GetIntParam("accessTokenId", -1), static_cast<int32_t>(installResult.accessTokenId));
    EXPECT_EQ(want.GetIntParam("bundleType", -1), installResult.bundleType);
    EXPECT_EQ(want.GetStringParam("appIdentifier"), installResult.appIdentifier);
    EXPECT_EQ(want.GetIntParam("appIndex", -1), installResult.appIndex);
}

HWTEST_F(BmsBundleCommonEventMgrTest, NotifyUninstalledBundleCleared_OldRecord_002, TestSize.Level1)
{
    g_captureUninstalledPublish = true;
    ScopeGuard restorePublish([] { g_captureUninstalledPublish = false; });
    g_uninstalledPublishCount = 0;

    NotifyBundleEvents installResult;
    installResult.bundleName = "com.test.keepdata.oldrecord";
    installResult.uid = 20000002;
    installResult.appId = "com.test.keepdata.oldrecord_appId";
    installResult.bundleType = static_cast<int32_t>(BundleType::APP);
    installResult.keepData = false;
    eventMgr_->NotifyUninstalledBundleCleared(installResult);

    EXPECT_EQ(g_uninstalledPublishCount, 1);
    auto want = g_publishedUninstalledEvent.GetWant();
    EXPECT_EQ(g_publishedUninstalledInfo.GetSubscriberPermissions(),
        std::vector<std::string>({Constants::LISTEN_BUNDLE_CHANGE}));
    EXPECT_EQ(g_publishedUninstalledInfo.GetSubscriberType(),
        static_cast<int32_t>(EventFwk::SubscriberType::SYSTEM_SUBSCRIBER_TYPE));
    EXPECT_FALSE(want.GetBoolParam("keepData", true));
    EXPECT_EQ(want.GetAction(), UNINSTALLED_DATA_CLEARED_ACTION);
    EXPECT_EQ(want.GetStringParam("developerId"), "");
    EXPECT_EQ(want.GetStringParam("assetAccessGroups"), "");
    EXPECT_EQ(want.GetStringParam("appId"), installResult.appId);
    EXPECT_EQ(want.GetIntParam("userId", -1), -1);
}

HWTEST_F(BmsBundleCommonEventMgrTest, NotifyBundleStatus_PackageRemovedOldAppIds_001, TestSize.Level1)
{
    g_capturePackageRemovedPublish = true;
    ScopeGuard restorePublish([] { g_capturePackageRemovedPublish = false; });
    g_packageRemovedPublishCount = 0;

    NotifyBundleEvents installResult;
    installResult.type = NotifyType::UNINSTALL_BUNDLE;
    installResult.resultCode = ERR_OK;
    installResult.bundleName = "com.test.oldappids";
    installResult.uid = 20000003;
    installResult.oldAppIds = {"appId1", "appId2"};
    eventMgr_->NotifyBundleStatus(installResult, nullptr);

    EXPECT_EQ(g_packageRemovedPublishCount, 1);
    auto want = g_publishedPackageRemovedEvent.GetWant();
    EXPECT_EQ(want.GetAction(), PACKAGE_REMOVED_ACTION);
    EXPECT_TRUE(want.HasParameter("oldAppIds"));
    EXPECT_EQ(want.GetStringArrayParam("oldAppIds"), std::vector<std::string>({"appId1", "appId2"}));

    // A record without an appId history keeps the oldAppIds key absent.
    installResult.oldAppIds = {};
    eventMgr_->NotifyBundleStatus(installResult, nullptr);
    EXPECT_EQ(g_packageRemovedPublishCount, 2);
    want = g_publishedPackageRemovedEvent.GetWant();
    EXPECT_FALSE(want.HasParameter("oldAppIds"));
}

/**
 * @tc.number: NotifySandboxAppStatus_OldAppIds_001
 * @tc.name: test NotifySandboxAppStatus uninstall carries oldAppIds
 * @tc.desc: 1.a SANDBOX_PACKAGE_REMOVED event carries the record's oldAppIds
 */
HWTEST_F(BmsBundleCommonEventMgrTest, NotifySandboxAppStatus_OldAppIds_001, TestSize.Level1)
{
    g_captureSandboxPublish = true;
    ScopeGuard restorePublish([] { g_captureSandboxPublish = false; });
    g_sandboxPublishCount = 0;

    InnerBundleInfo info;
    info.AddOldAppId("appId1");
    info.AddOldAppId("appId2");
    eventMgr_->NotifySandboxAppStatus(info, 20000004, TEST_USER_ID, SandboxInstallType::UNINSTALL);

    EXPECT_EQ(g_sandboxPublishCount, 1);
    auto want = g_publishedSandboxEvent.GetWant();
    EXPECT_EQ(want.GetAction(), COMMON_EVENT_SANDBOX_PACKAGE_REMOVED);
    EXPECT_TRUE(want.HasParameter("oldAppIds"));
    EXPECT_EQ(want.GetStringArrayParam("oldAppIds"), std::vector<std::string>({"appId1", "appId2"}));
}

/**
 * @tc.number: NotifySandboxAppStatus_OldAppIds_002
 * @tc.name: test NotifySandboxAppStatus uninstall without oldAppIds
 * @tc.desc: 1.a record without an appId history keeps the oldAppIds key absent
 */
HWTEST_F(BmsBundleCommonEventMgrTest, NotifySandboxAppStatus_OldAppIds_002, TestSize.Level1)
{
    g_captureSandboxPublish = true;
    ScopeGuard restorePublish([] { g_captureSandboxPublish = false; });
    g_sandboxPublishCount = 0;

    InnerBundleInfo info;
    eventMgr_->NotifySandboxAppStatus(info, 20000005, TEST_USER_ID, SandboxInstallType::UNINSTALL);

    EXPECT_EQ(g_sandboxPublishCount, 1);
    auto want = g_publishedSandboxEvent.GetWant();
    EXPECT_EQ(want.GetAction(), COMMON_EVENT_SANDBOX_PACKAGE_REMOVED);
    EXPECT_FALSE(want.HasParameter("oldAppIds"));
}

/**
 * @tc.number: NotifySandboxAppStatus_OldAppIds_003
 * @tc.name: test NotifySandboxAppStatus install does not carry oldAppIds
 * @tc.desc: 1.a SANDBOX_PACKAGE_ADDED event keeps the oldAppIds key absent even with history
 */
HWTEST_F(BmsBundleCommonEventMgrTest, NotifySandboxAppStatus_OldAppIds_003, TestSize.Level1)
{
    g_captureSandboxPublish = true;
    ScopeGuard restorePublish([] { g_captureSandboxPublish = false; });
    g_sandboxPublishCount = 0;

    InnerBundleInfo info;
    info.AddOldAppId("appId1");
    eventMgr_->NotifySandboxAppStatus(info, 20000006, TEST_USER_ID, SandboxInstallType::INSTALL);

    EXPECT_EQ(g_sandboxPublishCount, 1);
    auto want = g_publishedSandboxEvent.GetWant();
    EXPECT_EQ(want.GetAction(), COMMON_EVENT_SANDBOX_PACKAGE_ADDED);
    EXPECT_FALSE(want.HasParameter("oldAppIds"));
}

HWTEST_F(BmsBundleCommonEventMgrTest, ThemeTimestamp_ThemeWant, TestSize.Level1)
{
    const uint32_t type = static_cast<uint32_t>(BundleResourceChangeType::SYSTEM_THEME_CHANGE);
    const int64_t timestamp = 2147483648LL;
    const auto want = BundleCommonEventMgr::CreateBundleResourcesChangedWant(TEST_USER_ID, type, timestamp);
    EXPECT_EQ(want.GetAction(), "usual.event.BUNDLE_RESOURCES_CHANGED");
    EXPECT_EQ(want.GetIntParam("userId", -1), TEST_USER_ID);
    EXPECT_EQ(want.GetIntParam("bundleResourceChangeType", -1), static_cast<int32_t>(type));
    EXPECT_TRUE(want.HasParameter("themeTimestamp"));
    ASSERT_NE(AAFwk::IString::Query(want.GetParams().GetParam("themeTimestamp")), nullptr);
    EXPECT_EQ(want.GetStringParam("themeTimestamp"), std::to_string(timestamp));
}

HWTEST_F(BmsBundleCommonEventMgrTest, ThemeTimestamp_CombinedWant, TestSize.Level1)
{
    const uint32_t type = static_cast<uint32_t>(BundleResourceChangeType::SYSTEM_THEME_CHANGE) |
        static_cast<uint32_t>(BundleResourceChangeType::SYSTEM_LANGUE_CHANGE);
    const auto want = BundleCommonEventMgr::CreateBundleResourcesChangedWant(TEST_USER_ID, type, 1250);
    EXPECT_TRUE(want.HasParameter("themeTimestamp"));
    ASSERT_NE(AAFwk::IString::Query(want.GetParams().GetParam("themeTimestamp")), nullptr);
    EXPECT_EQ(want.GetStringParam("themeTimestamp"), "1250");
}

// Exercise the existing public string path on ARM32 without changing Want itself.
HWTEST_F(BmsBundleCommonEventMgrTest, ThemeTimestamp_StringParcelBoundaries, TestSize.Level1)
{
    const uint32_t type = static_cast<uint32_t>(BundleResourceChangeType::SYSTEM_THEME_CHANGE);
    const int64_t values[] = {0, 2147483648LL, INT64_MAX};
    for (const int64_t timestamp : values) {
        const auto want = BundleCommonEventMgr::CreateBundleResourcesChangedWant(TEST_USER_ID, type, timestamp);
        const AAFwk::Want copy(want);
        ASSERT_NE(AAFwk::IString::Query(copy.GetParams().GetParam("themeTimestamp")), nullptr);
        EXPECT_EQ(copy.GetStringParam("themeTimestamp"), std::to_string(timestamp));
        Parcel parcel;
        ASSERT_TRUE(copy.Marshalling(parcel));
        std::unique_ptr<AAFwk::Want> restored(AAFwk::Want::Unmarshalling(parcel));
        ASSERT_NE(restored, nullptr);
        ASSERT_NE(AAFwk::IString::Query(restored->GetParams().GetParam("themeTimestamp")), nullptr);
        EXPECT_EQ(restored->GetStringParam("themeTimestamp"), std::to_string(timestamp));
    }
}

HWTEST_F(BmsBundleCommonEventMgrTest, ThemeTimestamp_NonThemeWantOmitsField, TestSize.Level1)
{
    const uint32_t type = static_cast<uint32_t>(BundleResourceChangeType::SYSTEM_LANGUE_CHANGE);
    const auto want = BundleCommonEventMgr::CreateBundleResourcesChangedWant(TEST_USER_ID, type, 1250);
    EXPECT_FALSE(want.HasParameter("themeTimestamp"));
    EXPECT_EQ(want.GetIntParam("userId", -1), TEST_USER_ID);
    EXPECT_EQ(want.GetIntParam("bundleResourceChangeType", -1), static_cast<int32_t>(type));
}

/**
 * @tc.name: NotifyCleanCacheEvent_Parameters_001
 * @tc.desc: Test the cache clean event carries all five fields and is published
 *   with the system subscriber type for the caller's userId
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, NotifyCleanCacheEvent_Parameters_001, TestSize.Level1)
{
    g_captureCleanCachePublish = true;
    ScopeGuard restorePublish([] { g_captureCleanCachePublish = false; });
    g_cleanCachePublishCount = 0;

    CleanCacheEventParams params;
    params.callerApp = "com.test.cleaner";
    params.userId = TEST_USER_ID;
    params.apiName = "cleanAllBundleCacheAndGetSize";
    params.cleanedAppCount = 3;
    params.cleanedSize = 123456789;
    eventMgr_->NotifyCleanCacheEvent(params);

    EXPECT_EQ(g_cleanCachePublishCount, 1);
    auto want = g_publishedCleanCacheEvent.GetWant();
    EXPECT_EQ(want.GetAction(), PACKAGE_CACHE_CLEAN_REPORTED);
    EXPECT_EQ(want.GetStringParam("callerAPP"), "com.test.cleaner");
    EXPECT_EQ(want.GetIntParam("userId", -1), TEST_USER_ID);
    EXPECT_EQ(want.GetStringParam("apiName"), "cleanAllBundleCacheAndGetSize");
    EXPECT_EQ(want.GetIntParam("cleanedAppCount", -1), 3);
    EXPECT_EQ(want.GetStringParam("cleanedSize"), "123456789");
    EXPECT_EQ(g_publishedCleanCacheInfo.GetSubscriberType(),
        static_cast<int32_t>(EventFwk::SubscriberType::SYSTEM_SUBSCRIBER_TYPE));
}

/**
 * @tc.name: NotifyCleanCacheEvent_SizeString_002
 * @tc.desc: Test the uint64 cleanedSize is published verbatim as a decimal
 *   string param (Want::GetLongParam returns long, 32-bit on ILP32 targets,
 *   so an int64 value cannot round-trip through it), covering values beyond
 *   int32, the int64 boundary and the full uint64 range
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, NotifyCleanCacheEvent_SizeString_002, TestSize.Level1)
{
    g_captureCleanCachePublish = true;
    ScopeGuard restorePublish([] { g_captureCleanCachePublish = false; });

    CleanCacheEventParams params;
    params.callerApp = "com.test.cleaner";
    params.userId = TEST_USER_ID;
    params.apiName = "CleanBundleCacheFilesAutomatic";
    params.cleanedAppCount = 1;
    g_cleanCachePublishCount = 0;

    params.cleanedSize = 42;
    eventMgr_->NotifyCleanCacheEvent(params);
    EXPECT_EQ(g_cleanCachePublishCount, 1);
    EXPECT_EQ(g_publishedCleanCacheEvent.GetWant().GetStringParam("cleanedSize"), "42");

    // The int64 boundary survives verbatim (a long-typed param would read -1
    // on ILP32 targets); the expected literal comes from numeric_limits.
    params.cleanedSize = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    eventMgr_->NotifyCleanCacheEvent(params);
    EXPECT_EQ(g_cleanCachePublishCount, 2);
    EXPECT_EQ(g_publishedCleanCacheEvent.GetWant().GetStringParam("cleanedSize"),
        std::to_string(std::numeric_limits<int64_t>::max()));

    // The string encoding preserves the full uint64 range.
    params.cleanedSize = std::numeric_limits<uint64_t>::max();
    eventMgr_->NotifyCleanCacheEvent(params);
    EXPECT_EQ(g_cleanCachePublishCount, 3);
    EXPECT_EQ(g_publishedCleanCacheEvent.GetWant().GetStringParam("cleanedSize"),
        std::to_string(std::numeric_limits<uint64_t>::max()));
}

/**
 * @tc.name: NotifyCleanCacheEvent_EmptyFields_003
 * @tc.desc: Test empty callerApp/apiName strings are carried as empty values
 *   without any field being dropped from the want
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, NotifyCleanCacheEvent_EmptyFields_003, TestSize.Level1)
{
    g_captureCleanCachePublish = true;
    ScopeGuard restorePublish([] { g_captureCleanCachePublish = false; });
    g_cleanCachePublishCount = 0;

    CleanCacheEventParams params;
    params.userId = TEST_USER_ID_2;
    params.cleanedAppCount = 0;
    params.cleanedSize = 1;
    eventMgr_->NotifyCleanCacheEvent(params);

    EXPECT_EQ(g_cleanCachePublishCount, 1);
    auto want = g_publishedCleanCacheEvent.GetWant();
    EXPECT_EQ(want.GetAction(), PACKAGE_CACHE_CLEAN_REPORTED);
    EXPECT_TRUE(want.HasParameter("callerAPP"));
    EXPECT_EQ(want.GetStringParam("callerAPP"), "");
    EXPECT_TRUE(want.HasParameter("apiName"));
    EXPECT_EQ(want.GetStringParam("apiName"), "");
    EXPECT_EQ(want.GetIntParam("cleanedAppCount", -1), 0);
    EXPECT_EQ(want.GetIntParam("userId", -1), TEST_USER_ID_2);
    EXPECT_EQ(want.GetStringParam("cleanedSize"), "1");
}

/**
 * @tc.name: NotifyCleanCacheEventAsync_NoCrash_001
 * @tc.desc: Test the async wrapper enqueues the publish through the event queue
 *   without crashing (event content is verified by the synchronous tests)
 * @tc.type: FUNC
 */
HWTEST_F(BmsBundleCommonEventMgrTest, NotifyCleanCacheEventAsync_NoCrash_001, TestSize.Level1)
{
    CleanCacheEventParams params;
    params.callerApp = "com.test.cleaner";
    params.userId = TEST_USER_ID;
    params.apiName = "cleanBundleCacheFilesAndGetSize";
    params.cleanedAppCount = 1;
    params.cleanedSize = 2048;
    eventMgr_->NotifyCleanCacheEventAsync(params);

    // Wait for the async queue to drain.
    std::this_thread::sleep_for(std::chrono::milliseconds(WAIT_TIME_MS));
    EXPECT_TRUE(true);
}

} // namespace OHOS
