/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include <cstdlib>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <future>
#include <unistd.h>
#include <unordered_map>

#include <gtest/gtest.h>
#define private public
#define protected public
#include "bundle_mgr_proxy.h"
#include "bundle_installer_proxy.h"
#include "peer_holder.h"
#undef private
#undef protected

#include "app_log_wrapper.h"
#include "appexecfwk_errors.h"
#include "bundle_constants.h"
#include "bundle_file_util.h"
#include "bundle_stream_installer_host.h"
#include "if_system_ability_manager.h"
#include "installer_helper.h"
#include "ipc_object_stub.h"
#include "iservice_registry.h"
#include "mock_status_receiver.h"
#include "scope_guard.h"
#include "system_ability_definition.h"

using namespace testing::ext;

namespace OHOS {
namespace AppExecFwk {

class MockCertInfoReplyStub : public IPCObjectStub {
public:
    explicit MockCertInfoReplyStub(const std::vector<int32_t> &replyInts)
        : IPCObjectStub(u""), replyInts_(replyInts) {}
    ~MockCertInfoReplyStub() override = default;
    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply,
        MessageOption &option) override
    {
        (void)code;
        (void)data;
        (void)option;
        for (const int32_t value : replyInts_) {
            if (!reply.WriteInt32(value)) {
                return ERR_APPEXECFWK_IPC_REPLY_ERROR;
            }
        }
        return ERR_OK;
    }
private:
    std::vector<int32_t> replyInts_;
};

class MockStreamInstaller : public BundleStreamInstallerHost {
public:
    void SetInstallerId(uint32_t installerId) override
    {
        installerId_ = installerId;
    }

    uint32_t GetInstallerId() const override
    {
        return installerId_;
    }

    bool Install() override
    {
        installCalled = true;
        return true;
    }

    bool installCalled = false;

private:
    uint32_t installerId_ = 0;
};

class MockStreamInstallerReplyStub : public IPCObjectStub {
public:
    MockStreamInstallerReplyStub() : IPCObjectStub(u""), streamInstaller(new MockStreamInstaller()) {}

    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) override
    {
        switch (static_cast<BundleInstallerInterfaceCode>(code)) {
            case BundleInstallerInterfaceCode::CREATE_STREAM_INSTALLER:
                ++createCalls;
                return reply.WriteBool(true) && reply.WriteUint32(streamId) &&
                    reply.WriteRemoteObject(streamInstaller->AsObject()) ? ERR_OK : ERR_APPEXECFWK_IPC_REPLY_ERROR;
            case BundleInstallerInterfaceCode::DESTORY_STREAM_INSTALLER:
                if (data.ReadInterfaceToken() != IBundleInstaller::GetDescriptor()) {
                    return ERR_APPEXECFWK_PARCEL_ERROR;
                }
                ++destroyCalls;
                destroyedId = data.ReadUint32();
                return ERR_OK;
            default:
                return IPCObjectStub::OnRemoteRequest(code, data, reply, option);
        }
    }

    static constexpr uint32_t streamId = 7;
    sptr<MockStreamInstaller> streamInstaller;
    uint32_t createCalls = 0;
    uint32_t destroyCalls = 0;
    uint32_t destroyedId = 0;
};

class BmsBundleInstallerProxyTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    static sptr<IBundleMgr> GetBundleMgrProxy();
    static sptr<IBundleInstaller> GetInstallerProxy();
    void SetUp();
    void TearDown();
};

void BmsBundleInstallerProxyTest::SetUpTestCase()
{}

void BmsBundleInstallerProxyTest::TearDownTestCase()
{}

void BmsBundleInstallerProxyTest::SetUp()
{}

void BmsBundleInstallerProxyTest::TearDown()
{}

sptr<IBundleMgr> BmsBundleInstallerProxyTest::GetBundleMgrProxy()
{
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (!systemAbilityManager) {
        APP_LOGE("fail to get system ability mgr.");
        return nullptr;
    }

    sptr<IRemoteObject> remoteObject = systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    if (!remoteObject) {
        APP_LOGE("fail to get bundle manager proxy.");
        return nullptr;
    }

    APP_LOGI("get bundle manager proxy success.");
    return iface_cast<IBundleMgr>(remoteObject);
}

sptr<IBundleInstaller> BmsBundleInstallerProxyTest::GetInstallerProxy()
{
    sptr<IBundleMgr> bundleMgrProxy = GetBundleMgrProxy();
    if (!bundleMgrProxy) {
        APP_LOGE("bundle mgr proxy is nullptr.");
        return nullptr;
    }

    sptr<IBundleInstaller> installerProxy = bundleMgrProxy->GetBundleInstaller();
    if (!installerProxy) {
        APP_LOGE("fail to get bundle installer proxy");
        return nullptr;
    }

    APP_LOGI("get bundle installer proxy success.");
    return installerProxy;
}

/**
 * @tc.number: Install_0100
 * @tc.name: test the Install
 * @tc.desc: 1. statusReceiver is nullptr
 *           2. test Install
 */
HWTEST_F(BmsBundleInstallerProxyTest, Install_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundlePath = "bundlePath";
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    sptr<IStatusReceiver> statusReceiver = nullptr;
    auto res = bundleInstallerProxy.Install(bundlePath, installParam, statusReceiver);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: Install_0200
 * @tc.name: test the Install
 * @tc.desc: 1. write parcel failed
 *           2. test Install
 */
HWTEST_F(BmsBundleInstallerProxyTest, Install_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundlePath = "bundlePath";
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    ASSERT_NE(statusReceiver, nullptr);
    auto res = bundleInstallerProxy.Install(bundlePath, installParam, statusReceiver);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: Install_0300
 * @tc.name: test the Install
 * @tc.desc: 1. statusReceiver is nullptr
 *           2. test Install
 */
HWTEST_F(BmsBundleInstallerProxyTest, Install_0300, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundlePath = "bundlePath";
    std::vector<std::string> bundleFilePaths;
    bundleFilePaths.emplace_back(bundlePath);
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    sptr<IStatusReceiver> statusReceiver = nullptr;
    auto res = bundleInstallerProxy.Install(bundleFilePaths, installParam, statusReceiver);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: Install_0400
 * @tc.name: test the Install
 * @tc.desc: 1. write parcel failed
 *           2. test Install
 */
HWTEST_F(BmsBundleInstallerProxyTest, Install_0400, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundlePath = "bundlePath";
    std::vector<std::string> bundleFilePaths;
    bundleFilePaths.emplace_back(bundlePath);
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    ASSERT_NE(statusReceiver, nullptr);
    auto res = bundleInstallerProxy.Install(bundleFilePaths, installParam, statusReceiver);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: Recover_0100
 * @tc.name: test the Recover
 * @tc.desc: 1. statusReceiver is nullptr
 *           2. test Recover
 */
HWTEST_F(BmsBundleInstallerProxyTest, Recover_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "bundleName";
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    sptr<IStatusReceiver> statusReceiver = nullptr;
    auto res = bundleInstallerProxy.Recover(bundleName, installParam, statusReceiver);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: Recover_0200
 * @tc.name: test the Recover
 * @tc.desc: 1. write parcel failed
 *           2. test Recover
 */
HWTEST_F(BmsBundleInstallerProxyTest, Recover_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "bundleName";
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    auto res = bundleInstallerProxy.Recover(bundleName, installParam, statusReceiver);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: Uninstall_0100
 * @tc.name: test the Uninstall
 * @tc.desc: 1. statusReceiver is nullptr
 *           2. test Uninstall
 */
HWTEST_F(BmsBundleInstallerProxyTest, Uninstall_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "bundleName";
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    sptr<IStatusReceiver> statusReceiver = nullptr;
    auto res = bundleInstallerProxy.Uninstall(bundleName, installParam, statusReceiver);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: Uninstall_0200
 * @tc.name: test the Uninstall
 * @tc.desc: 1. write parcel failed
 *           2. test Uninstall
 */
HWTEST_F(BmsBundleInstallerProxyTest, Uninstall_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "bundleName";
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    auto res = bundleInstallerProxy.Uninstall(bundleName, installParam, statusReceiver);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: Uninstall_0300
 * @tc.name: test the Uninstall
 * @tc.desc: 1. statusReceiver is nullptr
 *           2. test Uninstall
 */
HWTEST_F(BmsBundleInstallerProxyTest, Uninstall_0300, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "bundleName";
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    sptr<IStatusReceiver> statusReceiver = nullptr;
    std::string modulePackage = "modulePackage";
    auto res = bundleInstallerProxy.Uninstall(bundleName, modulePackage, installParam, statusReceiver);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: Uninstall_0400
 * @tc.name: test the Uninstall
 * @tc.desc: 1. write parcel failed
 *           2. test Uninstall
 */
HWTEST_F(BmsBundleInstallerProxyTest, Uninstall_0400, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "bundleName";
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    std::string modulePackage = "modulePackage";
    auto res = bundleInstallerProxy.Uninstall(bundleName, modulePackage, installParam, statusReceiver);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: Uninstall_0500
 * @tc.name: test the Uninstall
 * @tc.desc: 1. statusReceiver is nullptr
 *           2. test Uninstall
 */
HWTEST_F(BmsBundleInstallerProxyTest, Uninstall_0500, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    UninstallParam uninstallParam;
    sptr<IStatusReceiver> statusReceiver = nullptr;
    auto res = bundleInstallerProxy.Uninstall(uninstallParam, statusReceiver);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: Uninstall_0600
 * @tc.name: test the Uninstall
 * @tc.desc: 1. write parcel failed
 *           2. test Uninstall
 */
HWTEST_F(BmsBundleInstallerProxyTest, Uninstall_0600, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    UninstallParam uninstallParam;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    auto res = bundleInstallerProxy.Uninstall(uninstallParam, statusReceiver);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: InstallSandboxApp_0100
 * @tc.name: test the InstallSandboxApp
 * @tc.desc: 1. InstallHmpBundle failed
 *           2. test InstallSandboxApp
 */
HWTEST_F(BmsBundleInstallerProxyTest, InstallSandboxApp_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "";
    int32_t dlpType = 1;
    int32_t userId = 1;
    int32_t appIndex = 1;
    auto res = bundleInstallerProxy.InstallSandboxApp(bundleName, dlpType, userId, appIndex);
    EXPECT_EQ(res, ERR_APPEXECFWK_SANDBOX_INSTALL_SEND_REQUEST_ERROR);
}

/**
 * @tc.number: UninstallSandboxApp_0100
 * @tc.name: test the UninstallSandboxApp
 * @tc.desc: 1. send request fail
 *           2. test UninstallSandboxApp
 */
HWTEST_F(BmsBundleInstallerProxyTest, UninstallSandboxApp_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "bundleName";
    int32_t userId = 1;
    int32_t appIndex = 1;
    auto res = bundleInstallerProxy.UninstallSandboxApp(bundleName, userId, appIndex);
    EXPECT_EQ(res, ERR_APPEXECFWK_SANDBOX_INSTALL_SEND_REQUEST_ERROR);
}

/**
 * @tc.number: CreateStreamInstaller_0100
 * @tc.name: test the CreateStreamInstaller
 * @tc.desc: 1. receiver is nullptr
 *           2. test CreateStreamInstaller
 */
HWTEST_F(BmsBundleInstallerProxyTest, CreateStreamInstaller_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    sptr<IStatusReceiver> statusReceiver = nullptr;
    std::vector<std::string> originHapPaths;
    auto res = bundleInstallerProxy.CreateStreamInstaller(installParam, statusReceiver, originHapPaths);
    ASSERT_EQ(res, nullptr);
}

/**
 * @tc.number: CreateStreamInstaller_0200
 * @tc.name: test the CreateStreamInstaller
 * @tc.desc: 1. write parcel failed
 *           2. test CreateStreamInstaller
 */
HWTEST_F(BmsBundleInstallerProxyTest, CreateStreamInstaller_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    std::vector<std::string> originHapPaths;
    auto res = bundleInstallerProxy.CreateStreamInstaller(installParam, statusReceiver, originHapPaths);
    ASSERT_EQ(res, nullptr);
}

/**
 * @tc.number: DestoryBundleStreamInstaller_0100
 * @tc.name: test the DestoryBundleStreamInstaller
 * @tc.desc: 1. send request fail
 *           2. test DestoryBundleStreamInstaller
 */
HWTEST_F(BmsBundleInstallerProxyTest, DestoryBundleStreamInstaller_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    uint32_t streamInstallerId = 100;
    auto res = bundleInstallerProxy.DestoryBundleStreamInstaller(streamInstallerId);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: UninstallAndRecover_0100
 * @tc.name: test the UninstallAndRecover
 * @tc.desc: 1. statusReceiver is nullptr
 *           2. test UninstallAndRecover
 */
HWTEST_F(BmsBundleInstallerProxyTest, UninstallAndRecover_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "bundleName";
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    const sptr<IStatusReceiver> statusReceiver = nullptr;
    auto res = bundleInstallerProxy.UninstallAndRecover(bundleName, installParam, statusReceiver);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: UninstallAndRecover_0200
 * @tc.name: test the UninstallAndRecover
 * @tc.desc: 1. statusReceiver is nullptr
 *           2. write parcel failed
 */
HWTEST_F(BmsBundleInstallerProxyTest, UninstallAndRecover_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "bundleName";
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    const sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();
    auto res = bundleInstallerProxy.UninstallAndRecover(bundleName, installParam, statusReceiver);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: StreamInstall_0100
 * @tc.name: test the StreamInstall
 * @tc.desc: 1. nullptr status receiver
 *           2. test StreamInstall
 */
HWTEST_F(BmsBundleInstallerProxyTest, StreamInstall_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "bundleName";
    std::vector<std::string> bundleFilePaths;
    bundleFilePaths.emplace_back(bundleName);
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    const sptr<IStatusReceiver> statusReceiver = nullptr;
    auto res = bundleInstallerProxy.StreamInstall(bundleFilePaths, installParam, statusReceiver);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_PARAM_ERROR);
}

/**
 * @tc.number: StreamInstall_0200
 * @tc.name: test the StreamInstall
 * @tc.desc: 1. check file failed
 *           2. test StreamInstall
 */
HWTEST_F(BmsBundleInstallerProxyTest, StreamInstall_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "bundleName";
    std::vector<std::string> bundleFilePaths;
    bundleFilePaths.emplace_back(bundleName);
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    const sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();;
    auto res = bundleInstallerProxy.StreamInstall(bundleFilePaths, installParam, statusReceiver);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: StreamInstall_0300
 * @tc.name: test the StreamInstall
 * @tc.desc: 1. nullptr stream installer
 *           2. test StreamInstall
 */
HWTEST_F(BmsBundleInstallerProxyTest, StreamInstall_0300, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::vector<std::string> bundleFilePaths;
    EXPECT_TRUE(bundleFilePaths.empty());
    InstallParam installParam;
    installParam.installFlag = InstallFlag::REPLACE_EXISTING;
    installParam.userId = 100;
    const sptr<IStatusReceiver> statusReceiver = new (std::nothrow) MockStatusReceiver();;
    auto res = bundleInstallerProxy.StreamInstall(bundleFilePaths, installParam, statusReceiver);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: StreamInstall_0400
 * @tc.name: Oversized main package returns the size error before creating a stream installer
 */
HWTEST_F(BmsBundleInstallerProxyTest, StreamInstall_0400, Function | MediumTest | Level1)
{
    char path[] = "/data/local/tmp/bms_stream_XXXXXX.hap";
    int fd = mkstemps(path, 4);
    ASSERT_GE(fd, 0);
    ScopeGuard cleanup([fd, &path] {
        close(fd);
        unlink(path);
    });
    ASSERT_EQ(ftruncate(fd, BundleFileUtil::GetMaxInstallPackageSize() + 1), 0);

    sptr<MockStreamInstallerReplyStub> remote = new MockStreamInstallerReplyStub();
    BundleInstallerProxy proxy(remote);
    sptr<IStatusReceiver> receiver = new MockStatusReceiver();
    EXPECT_EQ(proxy.StreamInstall({path}, InstallParam{}, receiver), ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE);
    EXPECT_EQ(remote->createCalls, 0U);
}

/**
 * @tc.number: StreamInstall_0500
 * @tc.name: Oversized package status maps to the JS installation business error
 */
HWTEST_F(BmsBundleInstallerProxyTest, StreamInstall_0500, Function | MediumTest | Level1)
{
    std::unordered_map<int32_t, int32_t> proxyErrors;
    InstallerHelper::CreateProxyErrCode(proxyErrors);
    const auto status = proxyErrors.find(ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE);
    ASSERT_NE(status, proxyErrors.end());
    EXPECT_EQ(status->second, IStatusReceiver::ERR_INSTALL_INVALID_HAP_SIZE);

    InstallResult result;
    result.resultCode = status->second;
    result.innerCode = ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE;
    InstallerHelper::ConvertInstallResult(result);
    EXPECT_EQ(result.resultCode, ERROR_INSTALL_HAP_FILEPATH_INVALID);
    EXPECT_EQ(result.innerCode, ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE);
}

/**
 * @tc.number: WriteFile_0100
 * @tc.name: test the WriteFile
 * @tc.desc: 1. open the hap file
 *           2. test WriteFile
 */
HWTEST_F(BmsBundleInstallerProxyTest, WriteFile_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string path = "path";
    int32_t outputFd = 0;
    auto res = bundleInstallerProxy.WriteFile(path, outputFd);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: WriteFile_0200
 * @tc.name: test the WriteFile
 * @tc.desc: 1. invalid file descriptor
 *           2. test WriteFile
 */
HWTEST_F(BmsBundleInstallerProxyTest, WriteFile_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string path = "/";
    int32_t outputFd = 0;
    auto res = bundleInstallerProxy.WriteFile(path, outputFd);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_DISK_MEM_INSUFFICIENT);
}

/**
 * @tc.number: WriteHapFileToStream_0100
 * @tc.name: test the WriteHapFileToStream
 * @tc.desc: 1. stream installer nullptr
 *           2. test WriteHapFileToStream
 */
HWTEST_F(BmsBundleInstallerProxyTest, WriteHapFileToStream_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<IBundleStreamInstaller> streamInstaller = nullptr;
    std::string path = "path";
    auto res = bundleInstallerProxy.WriteHapFileToStream(streamInstaller, path);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: WriteHapFileToStream_0200
 * @tc.name: test the WriteHapFileToStream
 * @tc.desc: 1. invalid file descriptor
 *           2. test WriteHapFileToStream
 */
HWTEST_F(BmsBundleInstallerProxyTest, WriteHapFileToStream_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(systemAbilityManager, nullptr);
    sptr<IRemoteObject> remoteObject =
        systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    sptr<IBundleStreamInstaller> streamInstaller = iface_cast<IBundleStreamInstaller>(remoteObject);
    std::string path = "/";
    auto res = bundleInstallerProxy.WriteHapFileToStream(streamInstaller, path);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: WriteSignatureFileToStream_0100
 * @tc.name: test the WriteSignatureFileToStream
 * @tc.desc: 1. stream installer nullptr
 *           2. test WriteSignatureFileToStream
 */
HWTEST_F(BmsBundleInstallerProxyTest, WriteSignatureFileToStream_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<IBundleStreamInstaller> streamInstaller = nullptr;
    std::string path = "path";
    std::string moduleName = "moduleName";
    auto res = bundleInstallerProxy.WriteSignatureFileToStream(streamInstaller, path, moduleName);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: WriteSignatureFileToStream_0200
 * @tc.name: test the WriteSignatureFileToStream
 * @tc.desc: 1. invalid file descriptor
 *           2. test WriteSignatureFileToStream
 */
HWTEST_F(BmsBundleInstallerProxyTest, WriteSignatureFileToStream_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(systemAbilityManager, nullptr);
    sptr<IRemoteObject> remoteObject =
        systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    sptr<IBundleStreamInstaller> streamInstaller = iface_cast<IBundleStreamInstaller>(remoteObject);
    std::string path = "/";
    std::string moduleName = "moduleName";
    auto res = bundleInstallerProxy.WriteSignatureFileToStream(streamInstaller, path, moduleName);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: WriteSharedFileToStream_0100
 * @tc.name: test the WriteSharedFileToStream
 * @tc.desc: 1. stream installer nullptr
 *           2. test WriteSharedFileToStream
 */
HWTEST_F(BmsBundleInstallerProxyTest, WriteSharedFileToStream_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<IBundleStreamInstaller> streamInstaller = nullptr;
    std::string path = "path";
    uint32_t index = 1;
    auto res = bundleInstallerProxy.WriteSharedFileToStream(streamInstaller, path, index);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: WriteSharedFileToStream_0200
 * @tc.name: test the WriteSharedFileToStream
 * @tc.desc: 1. invalid file descriptor
 *           2. test WriteSharedFileToStream
 */
HWTEST_F(BmsBundleInstallerProxyTest, WriteSharedFileToStream_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(systemAbilityManager, nullptr);
    sptr<IRemoteObject> remoteObject =
        systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    sptr<IBundleStreamInstaller> streamInstaller = iface_cast<IBundleStreamInstaller>(remoteObject);
    std::string path = "/";
    uint32_t index = 1;
    auto res = bundleInstallerProxy.WriteSharedFileToStream(streamInstaller, path, index);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: WritePgoFileToStream_0100
 * @tc.name: test the WritePgoFileToStream
 * @tc.desc: 1. stream installer nullptr
 *           2. test WritePgoFileToStream
 */
HWTEST_F(BmsBundleInstallerProxyTest, WritePgoFileToStream_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<IBundleStreamInstaller> streamInstaller = nullptr;
    std::string path = "path";
    std::string moduleName = "moduleName";
    auto res = bundleInstallerProxy.WritePgoFileToStream(streamInstaller, path, moduleName);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: WritePgoFileToStream_0200
 * @tc.name: test the WritePgoFileToStream
 * @tc.desc: 1. invalid file descriptor
 *           2. test WritePgoFileToStream
 */
HWTEST_F(BmsBundleInstallerProxyTest, WritePgoFileToStream_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(systemAbilityManager, nullptr);
    sptr<IRemoteObject> remoteObject =
        systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    sptr<IBundleStreamInstaller> streamInstaller = iface_cast<IBundleStreamInstaller>(remoteObject);
    std::string path = "/";
    std::string moduleName = "moduleName";
    auto res = bundleInstallerProxy.WritePgoFileToStream(streamInstaller, path, moduleName);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: CopySignatureFileToService_0100
 * @tc.name: test the CopySignatureFileToService
 * @tc.desc: 1. stream installer nullptr
 *           2. test CopySignatureFileToService
 */
HWTEST_F(BmsBundleInstallerProxyTest, CopySignatureFileToService_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<IBundleStreamInstaller> streamInstaller = nullptr;
    InstallParam installParam;
    auto res = bundleInstallerProxy.CopySignatureFileToService(streamInstaller, installParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: CopySignatureFileToService_0200
 * @tc.name: test the CopySignatureFileToService
 * @tc.desc: 1. verifyCodeParams of installParam empty
 *           2. test CopySignatureFileToService
 */
HWTEST_F(BmsBundleInstallerProxyTest, CopySignatureFileToService_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(systemAbilityManager, nullptr);
    sptr<IRemoteObject> remoteObject =
        systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    sptr<IBundleStreamInstaller> streamInstaller = iface_cast<IBundleStreamInstaller>(remoteObject);
    InstallParam installParam;
    EXPECT_TRUE(installParam.verifyCodeParams.empty());
    auto res = bundleInstallerProxy.CopySignatureFileToService(streamInstaller, installParam);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: CopySignatureFileToService_0300
 * @tc.name: test the CopySignatureFileToService
 * @tc.desc: 1. check filePath signature file failed
 *           2. test CopySignatureFileToService
 */
HWTEST_F(BmsBundleInstallerProxyTest, CopySignatureFileToService_0300, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(systemAbilityManager, nullptr);
    sptr<IRemoteObject> remoteObject =
        systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    sptr<IBundleStreamInstaller> streamInstaller = iface_cast<IBundleStreamInstaller>(remoteObject);
    InstallParam installParam;
    std::string testModuleName = "testModuleName";
    installParam.verifyCodeParams.emplace(testModuleName, testModuleName);
    EXPECT_FALSE(installParam.verifyCodeParams.empty());
    auto res = bundleInstallerProxy.CopySignatureFileToService(streamInstaller, installParam);
    EXPECT_EQ(res, ERR_BUNDLEMANAGER_INSTALL_CODE_SIGNATURE_FILE_IS_INVALID);
}

/**
 * @tc.number: CopyPgoFileToService_0100
 * @tc.name: test the CopyPgoFileToService
 * @tc.desc: 1. stream installer nullptr
 *           2. test CopyPgoFileToService
 */
HWTEST_F(BmsBundleInstallerProxyTest, CopyPgoFileToService_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<IBundleStreamInstaller> streamInstaller = nullptr;
    InstallParam installParam;
    auto res = bundleInstallerProxy.CopyPgoFileToService(streamInstaller, installParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: CopyPgoFileToService_0200
 * @tc.name: test the CopyPgoFileToService
 * @tc.desc: 1. pgoParams of installParam empty
 *           2. test CopyPgoFileToService
 */
HWTEST_F(BmsBundleInstallerProxyTest, CopyPgoFileToService_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(systemAbilityManager, nullptr);
    sptr<IRemoteObject> remoteObject =
        systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    sptr<IBundleStreamInstaller> streamInstaller = iface_cast<IBundleStreamInstaller>(remoteObject);
    InstallParam installParam;
    EXPECT_TRUE(installParam.pgoParams.empty());
    auto res = bundleInstallerProxy.CopyPgoFileToService(streamInstaller, installParam);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: CopyPgoFileToService_0300
 * @tc.name: test the CopyPgoFileToService
 * @tc.desc: 1. system running normally
 *           2. test CopyPgoFileToService
 */
HWTEST_F(BmsBundleInstallerProxyTest, CopyPgoFileToService_0300, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(systemAbilityManager, nullptr);
    sptr<IRemoteObject> remoteObject =
        systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    sptr<IBundleStreamInstaller> streamInstaller = iface_cast<IBundleStreamInstaller>(remoteObject);
    InstallParam installParam;
    std::string testModuleName = "testModuleName";
    installParam.pgoParams.emplace(testModuleName, testModuleName);
    EXPECT_FALSE(installParam.pgoParams.empty());
    auto res = bundleInstallerProxy.CopyPgoFileToService(streamInstaller, installParam);
    EXPECT_EQ(res, ERR_OK);
}

/**
 * @tc.number: GetFileNameByFilePath_0100
 * @tc.name: test the GetFileNameByFilePath
 * @tc.desc: 1. write file to stream failed
 *           2. test GetFileNameByFilePath
 */
HWTEST_F(BmsBundleInstallerProxyTest, GetFileNameByFilePath_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string filePath = "filePath";
    std::string fileName = "fileName";
    auto res = bundleInstallerProxy.GetFileNameByFilePath(filePath, fileName);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: SendInstallRequest_0100
 * @tc.name: test the SendInstallRequest
 * @tc.desc: 1. Remote() is nullptr
 *           2. test SendInstallRequest
 */
HWTEST_F(BmsBundleInstallerProxyTest, SendInstallRequest_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    BundleInstallerInterfaceCode code = BundleInstallerInterfaceCode::INSTALL;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    auto res = bundleInstallerProxy.SendInstallRequest(code, data, reply, option);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: InstallCloneApp_0100
 * @tc.name: test the InstallCloneApp
 * @tc.desc: 1. send request fail
 *           2. test InstallCloneApp
 */
HWTEST_F(BmsBundleInstallerProxyTest, InstallCloneApp_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "bundleName";
    int32_t userId = 100;
    int32_t appIndex = 1;
    auto res = bundleInstallerProxy.InstallCloneApp(bundleName, userId, appIndex);
    EXPECT_EQ(res, ERR_APPEXECFWK_CLONE_INSTALL_SEND_REQUEST_ERROR);
}

/**
 * @tc.number: UninstallCloneApp_0100
 * @tc.name: test the UninstallCloneApp
 * @tc.desc: 1. send request fail
 *           2. test UninstallCloneApp
 */
HWTEST_F(BmsBundleInstallerProxyTest, UninstallCloneApp_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "bundleName";
    int32_t userId = 100;
    int32_t appIndex = 1;
    DestroyAppCloneParam destroyAppCloneParam;
    auto res = bundleInstallerProxy.UninstallCloneApp(bundleName, userId, appIndex, destroyAppCloneParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_CLONE_UNINSTALL_SEND_REQUEST_ERROR);
}

/**
 * @tc.number: InstallExisted_0100
 * @tc.name: test the InstallExisted
 * @tc.desc: 1. send request fail
 *           2. test InstallExisted
 */
HWTEST_F(BmsBundleInstallerProxyTest, InstallExisted_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "bundleName";
    int32_t userId = 100;
    auto res = bundleInstallerProxy.InstallExisted(bundleName, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_EXISTED_WRITE_PARCEL_ERROR);
}

/**
 * @tc.number: InstallPlugin_0100
 * @tc.name: test the InstallPlugin
 * @tc.desc: 1. send request fail
 *           2. test InstallPlugin
 */
HWTEST_F(BmsBundleInstallerProxyTest, InstallPlugin_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string hostBundleName = "bundleName";
    InstallPluginParam installPluginParam;
    installPluginParam.userId = 100;
    std::vector<std::string> pluginFilePaths;
    pluginFilePaths.emplace_back("bundlePath");
    auto res = bundleInstallerProxy.InstallPlugin(hostBundleName, pluginFilePaths, installPluginParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: UninstallPlugin_0100
 * @tc.name: test the UninstallPlugin
 * @tc.desc: 1. send request fail
 *           2. test UninstallPlugin
 */
HWTEST_F(BmsBundleInstallerProxyTest, UninstallPlugin_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string hostBundleName = "bundleName";
    InstallPluginParam installPluginParam;
    installPluginParam.userId = 100;
    std::string pluginBundleName = "pluginName";
    auto res = bundleInstallerProxy.UninstallPlugin(hostBundleName, pluginBundleName, installPluginParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: UninstallPlugin_0200
 * @tc.name: UninstallPlugin
 * @tc.desc: 1.Test the UninstallPlugin of IBundleInstaller
 */
HWTEST_F(BmsBundleInstallerProxyTest, UninstallPlugin_0200, Function | SmallTest | Level1)
{
    sptr<IBundleInstaller> installerProxy = GetInstallerProxy();
    if (!installerProxy) {
        APP_LOGE("bundle mgr proxy is nullptr.");
        EXPECT_EQ(installerProxy, nullptr);
    }
    std::string pluginBundleName = "pluginName";
    InstallPluginParam installPluginParam;
    installPluginParam.userId = 100;
    ErrCode ret = installerProxy->UninstallPlugin("", pluginBundleName, installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_HOST_APPLICATION_NOT_FOUND);
}

/**
 * @tc.number: InstallPlugin_0200
 * @tc.name: InstallPlugin
 * @tc.desc: 1.Test the InstallPlugin of IBundleInstaller
 */
HWTEST_F(BmsBundleInstallerProxyTest, InstallPlugin_0200, Function | SmallTest | Level1)
{
    sptr<IBundleInstaller> installerProxy = GetInstallerProxy();
    if (!installerProxy) {
        APP_LOGE("bundle mgr proxy is nullptr.");
        EXPECT_EQ(installerProxy, nullptr);
    }
    std::string hostBundleName = "bundleNameTest";
    std::vector<std::string> pluginFilePaths;
    pluginFilePaths.emplace_back("pluginPath1");
    pluginFilePaths.emplace_back("pluginPath2");
    InstallPluginParam installPluginParam;
    installPluginParam.userId = 100;
    int32_t ret = installerProxy->InstallPlugin(hostBundleName, pluginFilePaths,
        installPluginParam);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: InstallByBundleName_0200
 * @tc.name: InstallByBundleName
 * @tc.desc: 1.Test the InstallByBundleName of IBundleInstaller
 */
HWTEST_F(BmsBundleInstallerProxyTest, InstallByBundleName_0200, Function | SmallTest | Level1)
{
    sptr<IBundleInstaller> installerProxy = GetInstallerProxy();
    if (!installerProxy) {
        APP_LOGE("bundle mgr proxy is nullptr.");
        EXPECT_EQ(installerProxy, nullptr);
    }
    InstallParam installParam;
    bool ret = installerProxy->InstallByBundleName("", installParam, nullptr);
    EXPECT_EQ(ret, false);
}

/**
 * @tc.number: WriteExtProfileFileToStream_0100
 * @tc.name: test the WriteExtProfileFileToStream
 * @tc.desc: 1. stream installer nullptr
 *           2. test WriteExtProfileFileToStream
 */
HWTEST_F(BmsBundleInstallerProxyTest, WriteExtProfileFileToStream_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<IBundleStreamInstaller> streamInstaller = nullptr;
    std::string path = "path";
    auto res = bundleInstallerProxy.WriteExtProfileFileToStream(streamInstaller, path);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}
 
/**
* @tc.number: WriteExtProfileFileToStream_0200
* @tc.name: test the WriteExtProfileFileToStream
* @tc.desc: 1. invalid file descriptor
*           2. test WriteExtProfileFileToStream
*/
HWTEST_F(BmsBundleInstallerProxyTest, WriteExtProfileFileToStream_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(systemAbilityManager, nullptr);
    sptr<IRemoteObject> remoteObject =
        systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    sptr<IBundleStreamInstaller> streamInstaller = iface_cast<IBundleStreamInstaller>(remoteObject);
    std::string path = "/";
    auto res = bundleInstallerProxy.WriteExtProfileFileToStream(streamInstaller, path);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: CopyExtProfileFileToService_0100
 * @tc.name: test the CopyExtProfileFileToService
 * @tc.desc: 1. stream installer nullptr
 *           2. test CopyExtProfileFileToService
 */
HWTEST_F(BmsBundleInstallerProxyTest, CopyExtProfileFileToService_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<IBundleStreamInstaller> streamInstaller = nullptr;
    InstallParam installParam;
    auto res = bundleInstallerProxy.CopyExtProfileFileToService(streamInstaller, installParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
* @tc.number: CopyExtProfileFileToService_0200
* @tc.name: test the CopyExtProfileFileToService
* @tc.desc: 1. pgoParams of installParam empty
*           2. test CopyExtProfileFileToService
*/
HWTEST_F(BmsBundleInstallerProxyTest, CopyExtProfileFileToService_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(systemAbilityManager, nullptr);
    sptr<IRemoteObject> remoteObject =
        systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    sptr<IBundleStreamInstaller> streamInstaller = iface_cast<IBundleStreamInstaller>(remoteObject);
    InstallParam installParam;
    auto res = bundleInstallerProxy.CopyExtProfileFileToService(streamInstaller, installParam);
    EXPECT_EQ(res, ERR_OK);
}
 
/**
* @tc.number: CopyExtProfileFileToService_0300
* @tc.name: test the CopyExtProfileFileToService
* @tc.desc: 1. system running normally
*           2. test CopyExtProfileFileToService
*/
HWTEST_F(BmsBundleInstallerProxyTest, CopyExtProfileFileToService_0300, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    ASSERT_NE(systemAbilityManager, nullptr);
    sptr<IRemoteObject> remoteObject =
        systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    sptr<IBundleStreamInstaller> streamInstaller = iface_cast<IBundleStreamInstaller>(remoteObject);
    InstallParam installParam;
    installParam.parameters["ohos.bms.param.enterpriseManifest"] = "manifest.json";
    auto res = bundleInstallerProxy.CopyExtProfileFileToService(streamInstaller, installParam);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

/**
 * @tc.number: UninstallEnterpriseReSignatureCert_0100
 * @tc.name: test the UninstallEnterpriseReSignatureCert
 * @tc.desc: 1. certAlias is empty
 *           2. test UninstallEnterpriseReSignatureCert
 */
HWTEST_F(BmsBundleInstallerProxyTest, UninstallEnterpriseReSignatureCert_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string certAlias = "";
    int32_t userId = 100;
    auto res = bundleInstallerProxy.UninstallEnterpriseReSignatureCert(certAlias, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
}

/**
 * @tc.number: UninstallEnterpriseReSignatureCert_0200
 * @tc.name: test the UninstallEnterpriseReSignatureCert
 * @tc.desc: 1. userId error
 *           2. test UninstallEnterpriseReSignatureCert
 */
HWTEST_F(BmsBundleInstallerProxyTest, UninstallEnterpriseReSignatureCert_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string certAlias = "aaa.cer";
    int32_t userId = 0;
    auto res = bundleInstallerProxy.UninstallEnterpriseReSignatureCert(certAlias, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
}

/**
 * @tc.number: UninstallEnterpriseReSignatureCert_0300
 * @tc.name: test the UninstallEnterpriseReSignatureCert
 * @tc.desc: 1. send request failed
 *           2. test UninstallEnterpriseReSignatureCert
 */
HWTEST_F(BmsBundleInstallerProxyTest, UninstallEnterpriseReSignatureCert_0300, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string certAlias = "aaa.cer";
    int32_t userId = 100;
    auto res = bundleInstallerProxy.UninstallEnterpriseReSignatureCert(certAlias, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_ENTERPRISE_CERT_SEND_REQUEST_ERROR);
}

/**
 * @tc.number: GetEnterpriseReSignatureCert_0100
 * @tc.name: test the GetEnterpriseReSignatureCert
 * @tc.desc: 1. userId error
 *           2. test GetEnterpriseReSignatureCert
 */
HWTEST_F(BmsBundleInstallerProxyTest, GetEnterpriseReSignatureCert_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    int32_t userId = 0;
    std::vector<std::string> certificateAlias;
    auto res = bundleInstallerProxy.GetEnterpriseReSignatureCert(userId, certificateAlias);
    EXPECT_EQ(res, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
}

/**
 * @tc.number: GetEnterpriseReSignatureCert_0200
 * @tc.name: test the GetEnterpriseReSignatureCert
 * @tc.desc: 1. userId error
 *           2. test GetEnterpriseReSignatureCert
 */
HWTEST_F(BmsBundleInstallerProxyTest, GetEnterpriseReSignatureCert_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    int32_t userId = 100;
    std::vector<std::string> certificateAlias;
    auto res = bundleInstallerProxy.GetEnterpriseReSignatureCert(userId, certificateAlias);
    EXPECT_EQ(res, ERR_APPEXECFWK_ENTERPRISE_CERT_SEND_REQUEST_ERROR);
}

/**
 * @tc.number: GetEnterpriseReSignatureCertInfo_0100
 * @tc.name: test the GetEnterpriseReSignatureCertInfo
 * @tc.desc: 1. userId error
 *           2. test GetEnterpriseReSignatureCertInfo
 */
HWTEST_F(BmsBundleInstallerProxyTest, GetEnterpriseReSignatureCertInfo_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    int32_t userId = 0;
    std::vector<EnterpriseCertInfo> certInfos;
    auto res = bundleInstallerProxy.GetEnterpriseReSignatureCertInfo(userId, certInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_ENTERPRISE_CERT_PARAM_ERROR);
}

/**
 * @tc.number: GetEnterpriseReSignatureCertInfo_0200
 * @tc.name: test the GetEnterpriseReSignatureCertInfo
 * @tc.desc: 1. send request failed
 *           2. test GetEnterpriseReSignatureCertInfo
 */
HWTEST_F(BmsBundleInstallerProxyTest, GetEnterpriseReSignatureCertInfo_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    int32_t userId = 100;
    std::vector<EnterpriseCertInfo> certInfos;
    auto res = bundleInstallerProxy.GetEnterpriseReSignatureCertInfo(userId, certInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_ENTERPRISE_CERT_SEND_REQUEST_ERROR);
}

/**
 * @tc.number: GetEnterpriseReSignatureCertInfo_0300
 * @tc.name: test the GetEnterpriseReSignatureCertInfo
 * @tc.desc: 1. reply cert info size exceeds the maximum limit
 *           2. test GetEnterpriseReSignatureCertInfo
 */
HWTEST_F(BmsBundleInstallerProxyTest, GetEnterpriseReSignatureCertInfo_0300, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object(new MockCertInfoReplyStub(
        {ERR_OK, Constants::MAX_ENTERPRISE_RESIGN_CERT_NUM + 1}));
    BundleInstallerProxy bundleInstallerProxy(object);
    int32_t userId = 100;
    std::vector<EnterpriseCertInfo> certInfos;
    auto res = bundleInstallerProxy.GetEnterpriseReSignatureCertInfo(userId, certInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_ENTERPRISE_CERT_READ_PARCEL_ERROR);
}

/**
 * @tc.number: GetEnterpriseReSignatureCertInfo_0400
 * @tc.name: test the GetEnterpriseReSignatureCertInfo
 * @tc.desc: 1. reply cert info size is negative
 *           2. test GetEnterpriseReSignatureCertInfo
 */
HWTEST_F(BmsBundleInstallerProxyTest, GetEnterpriseReSignatureCertInfo_0400, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object(new MockCertInfoReplyStub({ERR_OK, -1}));
    BundleInstallerProxy bundleInstallerProxy(object);
    int32_t userId = 100;
    std::vector<EnterpriseCertInfo> certInfos;
    auto res = bundleInstallerProxy.GetEnterpriseReSignatureCertInfo(userId, certInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_ENTERPRISE_CERT_READ_PARCEL_ERROR);
}

/**
 * @tc.number: GetEnterpriseReSignatureCertInfo_0500
 * @tc.name: test the GetEnterpriseReSignatureCertInfo
 * @tc.desc: 1. reply carries a business errcode
 *           2. test GetEnterpriseReSignatureCertInfo passes the errcode through
 */
HWTEST_F(BmsBundleInstallerProxyTest, GetEnterpriseReSignatureCertInfo_0500, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object(new MockCertInfoReplyStub(
        {ERR_APPEXECFWK_ENTERPRISE_CERT_DEVICE_ERROR}));
    BundleInstallerProxy bundleInstallerProxy(object);
    int32_t userId = 100;
    std::vector<EnterpriseCertInfo> certInfos;
    auto res = bundleInstallerProxy.GetEnterpriseReSignatureCertInfo(userId, certInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_ENTERPRISE_CERT_DEVICE_ERROR);
}

/**
 * @tc.number: GetEnterpriseReSignatureCertInfo_0600
 * @tc.name: test the GetEnterpriseReSignatureCertInfo
 * @tc.desc: 1. reply announces one cert but carries no parcelable payload
 *           2. test GetEnterpriseReSignatureCertInfo returns read parcel error
 */
HWTEST_F(BmsBundleInstallerProxyTest, GetEnterpriseReSignatureCertInfo_0600, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object(new MockCertInfoReplyStub({ERR_OK, 1}));
    BundleInstallerProxy bundleInstallerProxy(object);
    int32_t userId = 100;
    std::vector<EnterpriseCertInfo> certInfos;
    auto res = bundleInstallerProxy.GetEnterpriseReSignatureCertInfo(userId, certInfos);
    EXPECT_EQ(res, ERR_APPEXECFWK_ENTERPRISE_CERT_READ_PARCEL_ERROR);
}

/**
 * @tc.number: UninstallNewPreinstalledApps_0100
 * @tc.name: test the UninstallNewPreinstalledApps
 * @tc.desc: 1. bundleNames size exceeds the maximum limit
 *           2. test UninstallNewPreinstalledApps
 */
HWTEST_F(BmsBundleInstallerProxyTest, UninstallNewPreinstalledApps_0100, Function | MediumTest | Level1)
{
    constexpr size_t bundleNameLimit = 200;
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::vector<std::string> bundleNames(bundleNameLimit + 1, "com.example.preinstalled");

    auto res = bundleInstallerProxy.UninstallNewPreinstalledApps(bundleNames);

    EXPECT_EQ(res, ERR_APPEXECFWK_UNINSTALL_PARAM_ERROR);
}

/**
 * @tc.number: DestroyCliSandboxApp_0100
 * @tc.name: test the DestroyCliSandboxApp
 * @tc.desc: 1. send request fail
 *           2. test DestroyCliSandboxApp
 */
HWTEST_F(BmsBundleInstallerProxyTest, DestroyCliSandboxApp_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string creatorBundleName = "com.example.caller";
    std::string envCallerBundleName = "com.example.envcaller";
    std::string bundleName = "com.example.bundle";
    int32_t userId = 100;
    int32_t appIndex = 1;
    auto res = bundleInstallerProxy.DestroyCliSandboxApp(
        creatorBundleName, envCallerBundleName, bundleName, userId, appIndex);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: CreateCliSandboxApp_0100
 * @tc.name: test the CreateCliSandboxApp
 * @tc.desc: 1. envCreatorBundleName is empty
 *           2. test CreateCliSandboxApp
 */
HWTEST_F(BmsBundleInstallerProxyTest, CreateCliSandboxApp_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string creatorBundleName = "com.example.creator";
    std::string envCreatorBundleName = "";
    std::string bundleName = "com.example.bundle";
    int32_t userId = 100;
    int32_t appIndex = 0;
    auto res = bundleInstallerProxy.CreateCliSandboxApp(
        creatorBundleName, envCreatorBundleName, bundleName, userId, appIndex);
    EXPECT_EQ(res, ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_INVALID_ENV_CREATOR_BUNDLE_NAME);
}

/**
 * @tc.number: CreateCliSandboxApp_0200
 * @tc.name: test the CreateCliSandboxApp
 * @tc.desc: 1. bundleName is empty
 *           2. test CreateCliSandboxApp
 */
HWTEST_F(BmsBundleInstallerProxyTest, CreateCliSandboxApp_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string creatorBundleName = "com.example.creator";
    std::string envCreatorBundleName = "com.example.envcreator";
    std::string bundleName = "";
    int32_t userId = 100;
    int32_t appIndex = 0;
    auto res = bundleInstallerProxy.CreateCliSandboxApp(
        creatorBundleName, envCreatorBundleName, bundleName, userId, appIndex);
    EXPECT_EQ(res, ERR_APPEXECFWK_CLI_SANDBOX_INSTALL_INVALID_BUNDLE_NAME);
}

/**
 * @tc.number: CreateCliSandboxApp_0300
 * @tc.name: test the CreateCliSandboxApp
 * @tc.desc: 1. valid params but remote object unavailable
 *           2. test CreateCliSandboxApp
 */
HWTEST_F(BmsBundleInstallerProxyTest, CreateCliSandboxApp_0300, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string creatorBundleName = "com.example.creator";
    std::string envCreatorBundleName = "com.example.envcreator";
    std::string bundleName = "com.example.bundle";
    int32_t userId = 100;
    int32_t appIndex = 0;
    auto res = bundleInstallerProxy.CreateCliSandboxApp(
        creatorBundleName, envCreatorBundleName, bundleName, userId, appIndex);
    EXPECT_EQ(res, ERR_APPEXECFWK_NULL_PTR);
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0100
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: 1. remote object is nullptr
 *           2. test InstallExistedBundleByBundleName returns write/send parcel error
 */
HWTEST_F(BmsBundleInstallerProxyTest, InstallExistedBundleByBundleName_0100, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "com.example.test";
    int32_t userId = 100;
    auto res = bundleInstallerProxy.InstallExistedBundleByBundleName(bundleName, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_EXISTED_WRITE_PARCEL_ERROR);
}

/**
 * @tc.number: InstallExistedBundleByBundleName_0200
 * @tc.name: test InstallExistedBundleByBundleName
 * @tc.desc: 1. remote object is nullptr (empty bundleName still written to parcel)
 *           2. test InstallExistedBundleByBundleName returns write/send parcel error
 */
HWTEST_F(BmsBundleInstallerProxyTest, InstallExistedBundleByBundleName_0200, Function | MediumTest | Level1)
{
    sptr<IRemoteObject> object;
    BundleInstallerProxy bundleInstallerProxy(object);
    std::string bundleName = "";
    int32_t userId = 100;
    auto res = bundleInstallerProxy.InstallExistedBundleByBundleName(bundleName, userId);
    EXPECT_EQ(res, ERR_APPEXECFWK_INSTALL_EXISTED_WRITE_PARCEL_ERROR);
}
}
}