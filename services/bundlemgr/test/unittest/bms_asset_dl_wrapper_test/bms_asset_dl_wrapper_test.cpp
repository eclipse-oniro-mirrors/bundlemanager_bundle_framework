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
#include "asset_dl_wrapper.h"

#include <dlfcn.h>

#include <string>
#include <unistd.h>
#include <vector>

#include <gtest/gtest.h>

using namespace testing::ext;
using namespace OHOS::AppExecFwk;

namespace {
// One record per call that reached the injected function; ret is returned to the wrapper.
struct MockAssetUpdateAppIdCall {
    std::string newAppId;
    std::vector<std::string> oldAppIds;
    bool oldAppIdsIsNull = false;
    int32_t userId = 0;
    std::string bundleName;
    int32_t appIndex = 0;
};
std::vector<MockAssetUpdateAppIdCall> g_mockCalls;
int32_t g_mockRet = 0;

int32_t MockAssetUpdateAppId(const char *newAppId, const AssetOldAppIdList *oldAppIds,
    int32_t userId, const char *bundleName, int32_t appIndex)
{
    MockAssetUpdateAppIdCall call;
    if (newAppId != nullptr) {
        call.newAppId = newAppId;
    }
    if (oldAppIds == nullptr) {
        call.oldAppIdsIsNull = true;
    } else {
        for (uint32_t i = 0; i < oldAppIds->oldAppIdCount; ++i) {
            call.oldAppIds.push_back(oldAppIds->oldAppIdList[i]);
        }
    }
    call.userId = userId;
    if (bundleName != nullptr) {
        call.bundleName = bundleName;
    }
    call.appIndex = appIndex;
    g_mockCalls.push_back(call);
    return g_mockRet;
}

void ResetMock(int32_t ret)
{
    g_mockCalls.clear();
    g_mockRet = ret;
}

// The operator so comes with the asset component, which not every image
// ships (full standard images do, trimmed products do not). Probe the same
// paths the wrapper dlopens so cases below can accept the outcome of either.
constexpr const char *ASSET_OPERATOR_SO_PATHS[] = {
    "/system/lib64/libasset_dl_operator.dylib.so",
    "/system/lib/libasset_dl_operator.dylib.so",
};

bool IsAssetOperatorSoShipped()
{
    for (const char *path : ASSET_OPERATOR_SO_PATHS) {
        if (access(path, F_OK) == 0) {
            return true;
        }
    }
    return false;
}
}  // namespace

class BmsAssetDlWrapperTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override {}
    void TearDown() override
    {
        // The seam is process-wide singleton state; restore the production
        // resolution after every case so cases cannot leak into each other.
        AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(nullptr);
    }
};

/**
 * @tc.number: AssetDlWrapper_UpdateAppId_0100
 * @tc.name: test UpdateAppId without the operator so
 * @tc.desc: 1.the production path resolves through dlopen: without the asset
 *           component the wrapper returns ERR_ASSET_SO_LOAD_FAILED, with it
 *           the call reaches the operator and must not report the so missing
 */
HWTEST_F(BmsAssetDlWrapperTest, AssetDlWrapper_UpdateAppId_0100, Function | SmallTest | Level0)
{
    // The seam is unset, so the wrapper takes the production path. The result
    // depends on whether the image ships the asset component, so both shapes
    // are accepted: dlopen fails cleanly without the so, and with it the call
    // reaches the operator. Call-scoped loading keeps no state between calls,
    // so the case is order-independent. ERR_ASSET_SYMBOL_NOT_FOUND (-101)
    // needs a real so without the entry symbol and stays covered by
    // system-test environments only.
    auto &wrapper = AssetDlWrapper::GetInstance();
    std::vector<std::string> oldAppIds {"oldAppId"};
    int32_t ret = wrapper.UpdateAppId("newAppId", oldAppIds, 100, "com.test.app", 0);
    if (IsAssetOperatorSoShipped()) {
        EXPECT_NE(ret, ERR_ASSET_SO_LOAD_FAILED);
    } else {
        EXPECT_EQ(ret, ERR_ASSET_SO_LOAD_FAILED);
    }
}

/**
 * @tc.number: AssetDlWrapper_UpdateAppId_0200
 * @tc.name: test UpdateAppId forwards every argument to the injected function
 * @tc.desc: 1.inject a mock through the test seam and check all five arguments and the return code
 */
HWTEST_F(BmsAssetDlWrapperTest, AssetDlWrapper_UpdateAppId_0200, Function | SmallTest | Level0)
{
    ResetMock(42);
    AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(&MockAssetUpdateAppId);
    std::vector<std::string> oldAppIds {"appId1", "appId2"};
    int32_t ret = AssetDlWrapper::GetInstance().UpdateAppId(
        "newAppId", oldAppIds, 100, "com.test.app", 10000);
    EXPECT_EQ(ret, 42);
    ASSERT_EQ(g_mockCalls.size(), static_cast<size_t>(1));
    EXPECT_EQ(g_mockCalls[0].newAppId, "newAppId");
    EXPECT_EQ(g_mockCalls[0].oldAppIds, oldAppIds);
    EXPECT_EQ(g_mockCalls[0].userId, 100);
    EXPECT_EQ(g_mockCalls[0].bundleName, "com.test.app");
    EXPECT_EQ(g_mockCalls[0].appIndex, 10000);
}

/**
 * @tc.number: AssetDlWrapper_UpdateAppId_0300
 * @tc.name: test UpdateAppId with an empty candidate list
 * @tc.desc: 1.an empty old appIds list is forwarded as a null candidate list
 */
HWTEST_F(BmsAssetDlWrapperTest, AssetDlWrapper_UpdateAppId_0300, Function | SmallTest | Level0)
{
    ResetMock(0);
    AssetDlWrapper::GetInstance().SetUpdateAppIdFuncForTest(&MockAssetUpdateAppId);
    std::vector<std::string> oldAppIds;
    int32_t ret = AssetDlWrapper::GetInstance().UpdateAppId(
        "newAppId", oldAppIds, 100, "com.test.app", 0);
    EXPECT_EQ(ret, 0);
    ASSERT_EQ(g_mockCalls.size(), static_cast<size_t>(1));
    EXPECT_TRUE(g_mockCalls[0].oldAppIds.empty());
    EXPECT_TRUE(g_mockCalls[0].oldAppIdsIsNull);
}

/**
 * @tc.number: AssetDlWrapper_UpdateAppId_0400
 * @tc.name: test SetUpdateAppIdFuncForTest restores the production resolution
 * @tc.desc: 1.after resetting the seam to nullptr the wrapper goes back to the
 *           dlopen path and never consults the injected function again
 */
HWTEST_F(BmsAssetDlWrapperTest, AssetDlWrapper_UpdateAppId_0400, Function | SmallTest | Level0)
{
    ResetMock(0);
    auto &wrapper = AssetDlWrapper::GetInstance();
    wrapper.SetUpdateAppIdFuncForTest(&MockAssetUpdateAppId);
    std::vector<std::string> oldAppIds {"appId1"};
    EXPECT_EQ(wrapper.UpdateAppId("newAppId", oldAppIds, 100, "com.test.app", 0), 0);
    ASSERT_EQ(g_mockCalls.size(), static_cast<size_t>(1));

    wrapper.SetUpdateAppIdFuncForTest(nullptr);
    ResetMock(7);
    int32_t ret = wrapper.UpdateAppId("newAppId", oldAppIds, 100, "com.test.app", 0);
    EXPECT_NE(ret, 7);
    EXPECT_EQ(g_mockCalls.size(), static_cast<size_t>(0));
}

/**
 * @tc.number: AssetDlWrapper_UpdateAppId_0500
 * @tc.name: test the operator so stays mapped after the wrapper's dlclose
 * @tc.desc: 1.the wrapper loads the operator with RTLD_NODELETE, so the
 *           mapping survives the internal dlclose: an RTLD_NOLOAD probe
 *           must return the existing handle instead of failing
 */
HWTEST_F(BmsAssetDlWrapperTest, AssetDlWrapper_UpdateAppId_0500, Function | SmallTest | Level0)
{
    if (!IsAssetOperatorSoShipped()) {
        // Trimmed image: the wrapper never dlopens anything, so there is no
        // mapping whose survival this case could assert.
        return;
    }
    auto &wrapper = AssetDlWrapper::GetInstance();
    std::vector<std::string> oldAppIds {"oldAppId"};
    int32_t ret = wrapper.UpdateAppId("newAppId", oldAppIds, 100, "com.test.app", 0);
    EXPECT_NE(ret, ERR_ASSET_SO_LOAD_FAILED);
    // The wrapper dlclosed its handle inside the call above, so this no-load
    // probe succeeds only because the mapping was kept with RTLD_NODELETE.
    bool stillMapped = false;
    for (const char *path : ASSET_OPERATOR_SO_PATHS) {
        void *probe = dlopen(path, RTLD_NOW | RTLD_NOLOAD);
        if (probe != nullptr) {
            dlclose(probe);
            stillMapped = true;
        }
    }
    EXPECT_TRUE(stillMapped);
}
