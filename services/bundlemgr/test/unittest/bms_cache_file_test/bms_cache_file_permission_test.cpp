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
#include <string>

#include "appexecfwk_errors.h"
#include "installd/installd_host_impl.h"
#include "ipc/reconcile_cache_param.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;
namespace OHOS {
namespace {
const std::string TEST_BUNDLE_NAME = "com.example.cachefile";
}  // namespace

// This target compiles with BUNDLE_FRAMEWORK_RETURN_FALSE, so the permission
// mock rejects every caller: all three reconcile cache IPC entries must refuse
// non-foundation callers before touching any parameter or file.
class BmsCacheFilePermissionTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() {}
    void TearDown() {}
};

/**
 * @tc.number: ReconcileCachePermission_0100
 * @tc.name: create refuses non-foundation callers
 * @tc.desc: 1. CreateReconcileCache returns PERMISSION_DENIED before validation
 */
HWTEST_F(BmsCacheFilePermissionTest, ReconcileCachePermission_0100, Function | SmallTest | Level1)
{
    sptr<InstalldHostImpl> hostImpl = sptr<InstalldHostImpl>(new InstalldHostImpl());
    ASSERT_NE(hostImpl, nullptr);
    ReconcileCacheParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    EXPECT_EQ(hostImpl->CreateReconcileCache(param),
        ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ReconcileCachePermission_0200
 * @tc.name: remove refuses non-foundation callers
 * @tc.desc: 1. RemoveReconcileCache returns PERMISSION_DENIED before validation
 */
HWTEST_F(BmsCacheFilePermissionTest, ReconcileCachePermission_0200, Function | SmallTest | Level1)
{
    sptr<InstalldHostImpl> hostImpl = sptr<InstalldHostImpl>(new InstalldHostImpl());
    ASSERT_NE(hostImpl, nullptr);
    EXPECT_EQ(hostImpl->RemoveReconcileCache(TEST_BUNDLE_NAME),
        ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ReconcileCachePermission_0300
 * @tc.name: parse refuses non-foundation callers
 * @tc.desc: 1. ParseReconcileCache returns PERMISSION_DENIED before validation
 */
HWTEST_F(BmsCacheFilePermissionTest, ReconcileCachePermission_0300, Function | SmallTest | Level1)
{
    sptr<InstalldHostImpl> hostImpl = sptr<InstalldHostImpl>(new InstalldHostImpl());
    ASSERT_NE(hostImpl, nullptr);
    ReconcileCacheParam param;
    // v12: the isExist out-param is retired — the state set (missing record /
    // parse failure / IO failure) is fully encoded in the return code now, so
    // the permission-gate assertion is the return value alone.
    EXPECT_EQ(hostImpl->ParseReconcileCache(TEST_BUNDLE_NAME, param),
        ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ReconcileCachePermission_0400
 * @tc.name: batch query refuses non-foundation callers
 * @tc.desc: 1. QueryAllReconcileCache returns PERMISSION_DENIED before the
 *              cache directory is walked (v13: the installd-only batch
 *              surface shares the trusted-caller contract)
 */
HWTEST_F(BmsCacheFilePermissionTest, ReconcileCachePermission_0400, Function | SmallTest | Level1)
{
    sptr<InstalldHostImpl> hostImpl = sptr<InstalldHostImpl>(new InstalldHostImpl());
    ASSERT_NE(hostImpl, nullptr);
    std::vector<ReconcileCacheParam> params;
    EXPECT_EQ(hostImpl->QueryAllReconcileCache(params),
        ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}

/**
 * @tc.number: ReconcileCachePermission_0500
 * @tc.name: batch create refuses non-foundation callers
 * @tc.desc: 1. BatchCreateReconcileCache returns PERMISSION_DENIED before any
 *              record is processed (v15: the batch create surface shares the
 *              trusted-caller contract with the single-record and batch
 *              query entries)
 */
HWTEST_F(BmsCacheFilePermissionTest, ReconcileCachePermission_0500, Function | SmallTest | Level1)
{
    sptr<InstalldHostImpl> hostImpl = sptr<InstalldHostImpl>(new InstalldHostImpl());
    ASSERT_NE(hostImpl, nullptr);
    std::vector<ReconcileCacheParam> params;
    int32_t failedCount = 0;
    EXPECT_EQ(hostImpl->BatchCreateReconcileCache(params, failedCount),
        ERR_APPEXECFWK_INSTALLD_PERMISSION_DENIED);
}
}  // namespace OHOS
