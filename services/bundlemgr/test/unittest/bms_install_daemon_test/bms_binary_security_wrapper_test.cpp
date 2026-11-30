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

#include <dlfcn.h>

#define private public
#include "installd/binary_security_wrapper.h"
#undef private

using namespace testing::ext;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace {
const std::string TEST_BUNDLE_NAME = "com.ohos.test";
const std::string TEST_APP_IDENTIFIER = "test.app.identifier";
const int32_t TEST_USER_ID = 100;
const int32_t TEST_APP_INDEX = 0;
const std::string TEST_BIN_FILE_PATH = "/data/app/el1/bundle/public/com.ohos.test/bin/test.so";
}

class BmsBinarySecurityWrapperTest : public testing::Test {
public:
    BmsBinarySecurityWrapperTest();
    ~BmsBinarySecurityWrapperTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

BmsBinarySecurityWrapperTest::BmsBinarySecurityWrapperTest()
{}

BmsBinarySecurityWrapperTest::~BmsBinarySecurityWrapperTest()
{}

void BmsBinarySecurityWrapperTest::SetUpTestCase()
{}

void BmsBinarySecurityWrapperTest::TearDownTestCase()
{}

void BmsBinarySecurityWrapperTest::SetUp()
{}

void BmsBinarySecurityWrapperTest::TearDown()
{}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_001
 * @tc.name: test GetInstance
 * @tc.desc: 1. verify singleton pattern works correctly
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_001, Function | SmallTest | Level0)
{
    auto& instance1 = BinarySecurityWrapper::GetInstance();
    auto& instance2 = BinarySecurityWrapper::GetInstance();
    EXPECT_EQ(&instance1, &instance2);
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_002
 * @tc.name: test LoadLibraryNoLock when handle is nullptr
 * @tc.desc: 1. LoadLibraryNoLock returns result based on dlopen
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_002, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;

    bool ret = instance.LoadLibraryNoLock();
    if (ret) {
        EXPECT_NE(instance.handle_, nullptr);
        EXPECT_NE(instance.processHapBinInstallFunc_, nullptr);
        instance.UnloadLibrary();
    } else {
        EXPECT_EQ(instance.handle_, nullptr);
    }

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_003
 * @tc.name: test LoadLibraryNoLock when handle already exists
 * @tc.desc: 1. LoadLibraryNoLock returns true when handle is not nullptr
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_003, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;

    bool loadRet = instance.LoadLibraryNoLock();
    if (loadRet) {
        EXPECT_NE(instance.handle_, nullptr);
        bool ret = instance.LoadLibraryNoLock();
        EXPECT_TRUE(ret);
        instance.UnloadLibrary();
    }

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_004
 * @tc.name: test LoadLibraryNoLock when dlopen fails
 * @tc.desc: 1. LoadLibraryNoLock returns false when dlopen fails
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_004, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;

    bool ret = instance.LoadLibraryNoLock();
    if (!ret) {
        EXPECT_EQ(instance.handle_, nullptr);
    }

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_005
 * @tc.name: test UnloadLibrary
 * @tc.desc: 1. UnloadLibrary sets handle to nullptr
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_005, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;

    bool loadRet = instance.LoadLibraryNoLock();
    if (loadRet) {
        EXPECT_NE(instance.handle_, nullptr);
        instance.UnloadLibrary();
        EXPECT_EQ(instance.handle_, nullptr);
        EXPECT_EQ(instance.processHapBinInstallFunc_, nullptr);
    }

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_006
 * @tc.name: test UnloadLibrary when handle is nullptr
 * @tc.desc: 1. UnloadLibrary handles nullptr case
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_006, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;

    instance.handle_ = nullptr;
    instance.UnloadLibrary();
    EXPECT_EQ(instance.handle_, nullptr);

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_009
 * @tc.name: test BinFileInfo struct
 * @tc.desc: 1. BinFileInfo can be created and assigned
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_009, Function | SmallTest | Level0)
{
    constexpr int32_t inheritParentProcess = 1;
    constexpr int32_t independent = 0;
    BinFileInfo info1;
    info1.path = TEST_BIN_FILE_PATH;
    info1.permissionControlMode = inheritParentProcess;
    EXPECT_EQ(info1.path, TEST_BIN_FILE_PATH);
    EXPECT_EQ(info1.permissionControlMode, inheritParentProcess);

    BinFileInfo info2;
    info2 = info1;
    EXPECT_EQ(info2.path, TEST_BIN_FILE_PATH);
    EXPECT_EQ(info2.permissionControlMode, inheritParentProcess);

    BinFileInfo info3 = info1;
    EXPECT_EQ(info3.path, TEST_BIN_FILE_PATH);
    EXPECT_EQ(info3.permissionControlMode, inheritParentProcess);
    EXPECT_EQ(BinFileInfo().permissionControlMode, independent);
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_031
 * @tc.name: test ResolveProcessHapBinUninstallNoLock with null handle
 * @tc.desc: 1. ResolveProcessHapBinUninstallNoLock returns false when handle_ is null
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_031, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;
    instance.processHapBinUninstallFunc_ = nullptr;

    bool ret = instance.ResolveProcessHapBinUninstallNoLock();
    EXPECT_FALSE(ret);

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_032
 * @tc.name: test ProcessHapBinUninstall without library
 * @tc.desc: 1. ProcessHapBinUninstall returns permission error when library unavailable
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_032, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;
    instance.processHapBinUninstallFunc_ = nullptr;

    ErrCode ret = instance.ProcessHapBinUninstall(
        TEST_BUNDLE_NAME, TEST_APP_IDENTIFIER, TEST_USER_ID, TEST_APP_INDEX);
    if (ret == ERR_OK) {
        EXPECT_NE(instance.handle_, nullptr);
    } else {
        EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_VERIFY_BIN_PERMISSION);
    }

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_033
 * @tc.name: test ProcessHapBinUninstall with handle and func ready
 * @tc.desc: 1. ProcessHapBinUninstall takes read-lock fast path when handle_ and func are valid
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_033, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    BinarySecurityWrapper::ProcessHapBinUninstallFunc originalFunc =
        instance.processHapBinUninstallFunc_;

    auto stubFunc = [](const std::string&, const std::string&, int32_t, int32_t) -> int32_t {
        return ERR_OK;
    };
    instance.handle_ = dlopen(nullptr, RTLD_LAZY);
    ASSERT_NE(instance.handle_, nullptr);
    instance.processHapBinUninstallFunc_ = stubFunc;

    ErrCode ret = instance.ProcessHapBinUninstall(
        TEST_BUNDLE_NAME, TEST_APP_IDENTIFIER, TEST_USER_ID, TEST_APP_INDEX);
    EXPECT_EQ(ret, ERR_OK);

    instance.UnloadLibrary();
    instance.processHapBinUninstallFunc_ = originalFunc;
    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_034
 * @tc.name: test ProcessHapBinUninstall fast path when func returns error
 * @tc.desc: 1. ProcessHapBinUninstall propagates non-OK result from func
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_034, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    BinarySecurityWrapper::ProcessHapBinUninstallFunc originalFunc =
        instance.processHapBinUninstallFunc_;

    auto stubFunc = [](const std::string&, const std::string&, int32_t, int32_t) -> int32_t {
        return ERR_APPEXECFWK_INSTALL_FAILED_VERIFY_BIN_PERMISSION;
    };
    instance.handle_ = dlopen(nullptr, RTLD_LAZY);
    ASSERT_NE(instance.handle_, nullptr);
    instance.processHapBinUninstallFunc_ = stubFunc;

    ErrCode ret = instance.ProcessHapBinUninstall(
        TEST_BUNDLE_NAME, TEST_APP_IDENTIFIER, TEST_USER_ID, TEST_APP_INDEX);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_VERIFY_BIN_PERMISSION);

    instance.UnloadLibrary();
    instance.processHapBinUninstallFunc_ = originalFunc;
    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_035
 * @tc.name: test HasNoResolvedSymbolsNoLock when processHapBinUninstallFunc_ is set
 * @tc.desc: 1. HasNoResolvedSymbolsNoLock returns false when processHapBinUninstallFunc_ is non-null
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_035, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    BinarySecurityWrapper::ProcessHapBinUninstallFunc originalFunc =
        instance.processHapBinUninstallFunc_;
    instance.handle_ = nullptr;
    instance.processHapBinInstallFunc_ = nullptr;
    instance.requestIndependentBinarySwitchAsyncFunc_ = nullptr;
    instance.checkHspPluginCertValidityFunc_ = nullptr;
    instance.checkAppSideLoadingAsyncFunc_ = nullptr;
    instance.processHapBinUninstallFunc_ =
        reinterpret_cast<BinarySecurityWrapper::ProcessHapBinUninstallFunc>(0x1);

    EXPECT_FALSE(instance.HasNoResolvedSymbolsNoLock());

    instance.processHapBinUninstallFunc_ = originalFunc;
    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_036
 * @tc.name: test UnloadLibraryNoLock resets processHapBinUninstallFunc_
 * @tc.desc: 1. UnloadLibraryNoLock resets processHapBinUninstallFunc_ to nullptr
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_036, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    BinarySecurityWrapper::ProcessHapBinUninstallFunc originalFunc =
        instance.processHapBinUninstallFunc_;
    instance.handle_ = dlopen(nullptr, RTLD_LAZY);
    ASSERT_NE(instance.handle_, nullptr);
    instance.processHapBinUninstallFunc_ =
        reinterpret_cast<BinarySecurityWrapper::ProcessHapBinUninstallFunc>(0x1);

    instance.UnloadLibraryNoLock();
    EXPECT_EQ(instance.handle_, nullptr);
    EXPECT_EQ(instance.processHapBinUninstallFunc_, nullptr);

    instance.handle_ = originalHandle;
    instance.processHapBinUninstallFunc_ = originalFunc;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_010
 * @tc.name: test LoadLibraryNoLock twice after reset
 * @tc.desc: 1. LoadLibraryNoLock can be called multiple times after reset
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_010, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;
    bool ret1 = instance.LoadLibraryNoLock();
    instance.UnloadLibrary();
    bool ret2 = instance.LoadLibraryNoLock();
    EXPECT_EQ(ret1, ret2);

    if (ret2) {
        instance.UnloadLibrary();
    }

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_012
 * @tc.name: test HasNoResolvedSymbolsNoLock when all func ptrs are null
 * @tc.desc: 1. HasNoResolvedSymbolsNoLock returns true
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_012, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;
    instance.processHapBinInstallFunc_ = nullptr;
    instance.requestIndependentBinarySwitchAsyncFunc_ = nullptr;
    instance.checkHspPluginCertValidityFunc_ = nullptr;

    EXPECT_TRUE(instance.HasNoResolvedSymbolsNoLock());

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_014
 * @tc.name: test ResolveSymbolNoLock with null func param
 * @tc.desc: 1. ResolveSymbolNoLock returns false when func is nullptr
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_014, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();
    bool ret = instance.ResolveSymbolNoLock("test", nullptr);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_015
 * @tc.name: test ResolveSymbolNoLock with null symbolName
 * @tc.desc: 1. ResolveSymbolNoLock returns false when symbolName is nullptr
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_015, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();
    void* dummy = nullptr;
    bool ret = instance.ResolveSymbolNoLock(nullptr, &dummy);
    EXPECT_FALSE(ret);
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_016
 * @tc.name: test ResolveSymbolNoLock when handle is null
 * @tc.desc: 1. ResolveSymbolNoLock returns false when handle_ is nullptr
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_016, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;
    void* dummy = nullptr;

    bool ret = instance.ResolveSymbolNoLock("test", &dummy);
    EXPECT_FALSE(ret);

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_018
 * @tc.name: test ResolveProcessHapBinInstallNoLock with null handle
 * @tc.desc: 1. ResolveProcessHapBinInstallNoLock returns false when handle_ is null
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_018, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;
    instance.processHapBinInstallFunc_ = nullptr;

    bool ret = instance.ResolveProcessHapBinInstallNoLock();
    EXPECT_FALSE(ret);

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_019
 * @tc.name: test ResolveRequestIndependentBinarySwitchAsyncNoLock with null handle
 * @tc.desc: 1. ResolveRequestIndependentBinarySwitchAsyncNoLock returns false when handle_ is null
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_019, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;
    instance.requestIndependentBinarySwitchAsyncFunc_ = nullptr;

    bool ret = instance.ResolveRequestIndependentBinarySwitchAsyncNoLock();
    EXPECT_FALSE(ret);

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_020
 * @tc.name: test ResolveCheckHspPluginCertValidityNoLock with null handle
 * @tc.desc: 1. ResolveCheckHspPluginCertValidityNoLock returns false when handle_ is null
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_020, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;
    instance.checkHspPluginCertValidityFunc_ = nullptr;

    bool ret = instance.ResolveCheckHspPluginCertValidityNoLock();
    EXPECT_FALSE(ret);

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_026
 * @tc.name: test ResolveCheckAppSideLoadingAsyncNoLock with null handle
 * @tc.desc: 1. ResolveCheckAppSideLoadingAsyncNoLock returns false when handle_ is null
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_026, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;
    instance.checkAppSideLoadingAsyncFunc_ = nullptr;

    bool ret = instance.ResolveCheckAppSideLoadingAsyncNoLock();
    EXPECT_FALSE(ret);

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_027
 * @tc.name: test CheckAppSideLoadingAsync without library
 * @tc.desc: 1. CheckAppSideLoadingAsync returns false when library unavailable
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_027, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;
    instance.checkAppSideLoadingAsyncFunc_ = nullptr;

    bool ret = instance.CheckAppSideLoadingAsync(100);
    EXPECT_FALSE(ret);

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_028
 * @tc.name: test HasNoResolvedSymbolsNoLock when checkAppSideLoadingAsyncFunc_ is set
 * @tc.desc: 1. HasNoResolvedSymbolsNoLock returns false when checkAppSideLoadingAsyncFunc_ is non-null
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_028, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    BinarySecurityWrapper::CheckAppSideLoadingAsyncFunc originalFunc =
        instance.checkAppSideLoadingAsyncFunc_;
    instance.handle_ = nullptr;
    instance.processHapBinInstallFunc_ = nullptr;
    instance.requestIndependentBinarySwitchAsyncFunc_ = nullptr;
    instance.checkHspPluginCertValidityFunc_ = nullptr;
    instance.checkAppSideLoadingAsyncFunc_ =
        reinterpret_cast<BinarySecurityWrapper::CheckAppSideLoadingAsyncFunc>(0x1);

    EXPECT_FALSE(instance.HasNoResolvedSymbolsNoLock());

    instance.checkAppSideLoadingAsyncFunc_ = originalFunc;
    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_029
 * @tc.name: test UnloadLibraryNoLock resets checkAppSideLoadingAsyncFunc_
 * @tc.desc: 1. UnloadLibraryNoLock resets checkAppSideLoadingAsyncFunc_ to nullptr
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_029, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    BinarySecurityWrapper::CheckAppSideLoadingAsyncFunc originalFunc =
        instance.checkAppSideLoadingAsyncFunc_;
    instance.handle_ = dlopen(nullptr, RTLD_LAZY);
    ASSERT_NE(instance.handle_, nullptr);
    instance.checkAppSideLoadingAsyncFunc_ =
        reinterpret_cast<BinarySecurityWrapper::CheckAppSideLoadingAsyncFunc>(0x1);

    instance.UnloadLibraryNoLock();
    EXPECT_EQ(instance.handle_, nullptr);
    EXPECT_EQ(instance.checkAppSideLoadingAsyncFunc_, nullptr);

    instance.handle_ = originalHandle;
    instance.checkAppSideLoadingAsyncFunc_ = originalFunc;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_030
 * @tc.name: test CheckAppSideLoadingAsync with handle and func ready
 * @tc.desc: 1. CheckAppSideLoadingAsync takes read-lock fast path when handle_ and func are valid
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_030, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    BinarySecurityWrapper::CheckAppSideLoadingAsyncFunc originalFunc =
        instance.checkAppSideLoadingAsyncFunc_;

    auto stubFunc = [](int32_t) -> bool { return true; };
    instance.handle_ = dlopen(nullptr, RTLD_LAZY);
    ASSERT_NE(instance.handle_, nullptr);
    instance.checkAppSideLoadingAsyncFunc_ = stubFunc;

    bool ret = instance.CheckAppSideLoadingAsync(TEST_USER_ID);
    EXPECT_TRUE(ret);

    instance.UnloadLibrary();
    instance.checkAppSideLoadingAsyncFunc_ = originalFunc;
    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_021
 * @tc.name: test UnloadLibraryNoLock when handle is null
 * @tc.desc: 1. UnloadLibraryNoLock handles nullptr handle gracefully
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_021, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;

    instance.UnloadLibraryNoLock();
    EXPECT_EQ(instance.handle_, nullptr);

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_022
 * @tc.name: test UnloadLibraryNoLock after load resets handle and func ptrs
 * @tc.desc: 1. UnloadLibraryNoLock resets handle_ and all func ptrs to nullptr
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_022, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = dlopen(nullptr, RTLD_LAZY);
    ASSERT_NE(instance.handle_, nullptr);

    instance.UnloadLibraryNoLock();
    EXPECT_EQ(instance.handle_, nullptr);
    EXPECT_EQ(instance.processHapBinInstallFunc_, nullptr);
    EXPECT_EQ(instance.requestIndependentBinarySwitchAsyncFunc_, nullptr);
    EXPECT_EQ(instance.checkHspPluginCertValidityFunc_, nullptr);

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_023
 * @tc.name: test RequestIndependentBinarySwitchAsync without library
 * @tc.desc: 1. RequestIndependentBinarySwitchAsync returns permission error when library unavailable
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_023, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;

    int32_t outSwitchStatus = 0;
    ErrCode ret = instance.RequestIndependentBinarySwitchAsync(outSwitchStatus);

    if (ret == ERR_OK) {
        EXPECT_NE(instance.handle_, nullptr);
    } else {
        EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_VERIFY_BIN_PERMISSION);
    }

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_024
 * @tc.name: test CheckHspPluginCertValidity without library
 * @tc.desc: 1. CheckHspPluginCertValidity returns permission error when library unavailable
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_024, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = nullptr;

    Security::Verify::HspPlugin hspPlugin{};
    ErrCode ret = instance.CheckHspPluginCertValidity(hspPlugin);

    if (ret == ERR_OK) {
        EXPECT_NE(instance.handle_, nullptr);
    } else {
        EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_VERIFY_BIN_PERMISSION);
    }

    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_025
 * @tc.name: test UnloadLibrary delegates to UnloadLibraryNoLock
 * @tc.desc: 1. UnloadLibrary resets handle_ and func ptrs to nullptr
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_025, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    instance.handle_ = dlopen(nullptr, RTLD_LAZY);
    ASSERT_NE(instance.handle_, nullptr);

    instance.UnloadLibrary();
    EXPECT_EQ(instance.handle_, nullptr);
    EXPECT_EQ(instance.processHapBinInstallFunc_, nullptr);
    EXPECT_EQ(instance.requestIndependentBinarySwitchAsyncFunc_, nullptr);
    EXPECT_EQ(instance.checkHspPluginCertValidityFunc_, nullptr);
    EXPECT_EQ(instance.checkAppSideLoadingAsyncFunc_, nullptr);

    instance.handle_ = originalHandle;
}

namespace {
// capture sink for the ProcessHapBinInstall stub func (plain function pointer,
// no captures allowed); anonymous namespace keeps the symbol TU-local
HapBinInstallParam g_lastHapBinInstallParam;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_037
 * @tc.name: test ProcessHapBinInstall without a resolvable library
 * @tc.desc: 1. point the wrapper at a handle that cannot resolve the SDK
 *              symbols, so the real libsps_binary_security_sdk.z.so is never
 *              dlopened even when the host happens to have it
 *           2. verify the call fails closed with the permission error and
 *              both the handle and the func pointer are restored afterwards
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_037, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    BinarySecurityWrapper::ProcessHapBinInstallFunc originalFunc = instance.processHapBinInstallFunc_;

    instance.handle_ = dlopen(nullptr, RTLD_LAZY);
    ASSERT_NE(instance.handle_, nullptr);
    instance.processHapBinInstallFunc_ = nullptr;

    HapBinInstallParam hapBinInstallParam;
    hapBinInstallParam.bundleName = TEST_BUNDLE_NAME;
    hapBinInstallParam.appIdentifier = TEST_APP_IDENTIFIER;
    hapBinInstallParam.userId = TEST_USER_ID;
    hapBinInstallParam.appIndex = TEST_APP_INDEX;
    ErrCode ret = instance.ProcessHapBinInstall(hapBinInstallParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FAILED_VERIFY_BIN_PERMISSION);

    // The failed resolve path unloads (dlclose's and nulls) the handle itself
    // only when no other symbol is currently resolved; close our own handle
    // just in case the wrapper kept it, then restore the saved state.
    if (instance.handle_ != nullptr) {
        dlclose(instance.handle_);
    }
    instance.processHapBinInstallFunc_ = originalFunc;
    instance.handle_ = originalHandle;
}

/**
 * @tc.number: BmsBinarySecurityWrapperTest_038
 * @tc.name: test ProcessHapBinInstall passes the param struct through
 * @tc.desc: 1. inject a stub func and take the read-lock fast path
 *           2. verify the whole HapBinInstallParam incl. permMap reaches the sdk entry
 */
HWTEST_F(BmsBinarySecurityWrapperTest, BmsBinarySecurityWrapperTest_038, Function | SmallTest | Level0)
{
    BinarySecurityWrapper& instance = BinarySecurityWrapper::GetInstance();

    void* originalHandle = instance.handle_;
    BinarySecurityWrapper::ProcessHapBinInstallFunc originalFunc =
        instance.processHapBinInstallFunc_;

    auto stubFunc = [](const HapBinInstallParam &hapBinInstallParam) -> int32_t {
        g_lastHapBinInstallParam = hapBinInstallParam;
        return ERR_OK;
    };
    instance.handle_ = dlopen(nullptr, RTLD_LAZY);
    ASSERT_NE(instance.handle_, nullptr);
    instance.processHapBinInstallFunc_ = stubFunc;

    HapBinInstallParam hapBinInstallParam;
    hapBinInstallParam.bundleName = TEST_BUNDLE_NAME;
    hapBinInstallParam.appIdentifier = TEST_APP_IDENTIFIER;
    hapBinInstallParam.userId = TEST_USER_ID;
    hapBinInstallParam.appIndex = TEST_APP_INDEX;
    hapBinInstallParam.sessionId = 9;
    BinFileInfo binFileInfo;
    binFileInfo.path = "/data/app/el1/bundle/public/com.ohos.test/libs/arm64-v8a/test.bin";
    binFileInfo.permissionControlMode = 1;
    hapBinInstallParam.binFileInfos.push_back(binFileInfo);
    hapBinInstallParam.permMap[0] = 1u << 5;

    ErrCode ret = instance.ProcessHapBinInstall(hapBinInstallParam);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(g_lastHapBinInstallParam.bundleName, TEST_BUNDLE_NAME);
    EXPECT_EQ(g_lastHapBinInstallParam.appIdentifier, TEST_APP_IDENTIFIER);
    EXPECT_EQ(g_lastHapBinInstallParam.userId, TEST_USER_ID);
    EXPECT_EQ(g_lastHapBinInstallParam.appIndex, TEST_APP_INDEX);
    EXPECT_EQ(g_lastHapBinInstallParam.sessionId, 9);
    ASSERT_EQ(g_lastHapBinInstallParam.binFileInfos.size(), 1);
    EXPECT_EQ(g_lastHapBinInstallParam.binFileInfos[0].path, binFileInfo.path);
    EXPECT_EQ(g_lastHapBinInstallParam.binFileInfos[0].permissionControlMode, 1);
    EXPECT_EQ(g_lastHapBinInstallParam.permMap[0], 1u << 5);

    instance.UnloadLibrary();
    instance.processHapBinInstallFunc_ = originalFunc;
    instance.handle_ = originalHandle;
}
} // OHOS
