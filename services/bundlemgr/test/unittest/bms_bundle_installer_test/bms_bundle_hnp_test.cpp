/*
 * Copyright (c) 2025-2026 Huawei Device Co., Ltd.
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
#define protected public
#include <gtest/gtest.h>

#include <chrono>
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <filesystem>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <vector>

#include "accesstoken_kit.h"
#include "bundle_info.h"
#include "bundle_installer_host.h"
#include "bundle_mgr_service.h"
#include "bundle_multiuser_installer.h"
#include "directory_ex.h"
#include "file_ex.h"
#include "hmp_bundle_installer.h"
#include "install_param.h"
#include "installd/installd_service.h"
#include "installd_client.h"
#include "message_parcel.h"
#include "mock_status_receiver.h"
#include "parameter.h"
#include "parameters.h"
#include "permission_bitmap_helper.h"
#include "plugin_installer.h"
#include "scope_guard.h"
#include "shared/shared_bundle_installer.h"
#include "system_bundle_installer.h"
#include "utd_handler.h"
#include "want.h"
#include "uninstall_bundle_info.h"
#include "installd/installd_permission_mgr.h"
#include "bundle_cache_mgr.h"
#include "process_cache_callback_host.h"

using namespace testing::ext;
using namespace std::chrono_literals;
using namespace OHOS::AppExecFwk;
using OHOS::DelayedSingleton;

namespace OHOS {
namespace AppExecFwk {
void SetInodeCountValue(uint64_t count, uint32_t value);
void ResetProcessBundleInstallNativeParamForTest();
bool GetProcessBundleInstallNativeParamForTest(InstallHnpParam &installHnpParam);
int32_t GetProcessBundleInstallNativeCallCountForTest();
}
namespace {
const int32_t USERID = 100;

// Build one InnerModuleInfo carrying the named request permissions.
InnerModuleInfo MakeModule(const std::string &name, std::initializer_list<std::string> perms)
{
    InnerModuleInfo module;
    module.moduleName = name;
    for (const auto &perm : perms) {
        RequestPermission request;
        request.name = perm;
        module.bundlePermissions.AddPermission(request);
    }
    return module;
}

// Build one hnp module: one "public/example.hnp" package plus the named
// request permissions.
InnerModuleInfo MakeHnpModule(const std::string &name, std::initializer_list<std::string> perms)
{
    InnerModuleInfo module = MakeModule(name, perms);
    HnpPackage hnp;
    hnp.package = "example.hnp";
    hnp.type = "public";
    module.hnpPackages.push_back(hnp);
    module.moduleHnpsPath = "/tmp/" + name + "/hnps";
    return module;
}

// Register test opcode mappings in one call.
void SetOpcodes(std::initializer_list<std::pair<std::string, uint32_t>> mappings)
{
    for (const auto &mapping : mappings) {
        OHOS::Security::AccessToken::SetPermissionOpcodeForTest(mapping.first, mapping.second);
    }
}

// Assert bitmap words: the given (word, value) pairs must match and every
// unlisted word must be zero.
void ExpectBitmap(const uint32_t (&bitmap)[BMS_PERMISSION_BITMAP_WORD_NUM],
    std::initializer_list<std::pair<size_t, uint32_t>> expected)
{
    bool listed[BMS_PERMISSION_BITMAP_WORD_NUM] = {false};
    for (const auto &word : expected) {
        if (word.first < BMS_PERMISSION_BITMAP_WORD_NUM) {
            listed[word.first] = true;
            EXPECT_EQ(bitmap[word.first], word.second);
        } else {
            ADD_FAILURE() << "word index out of range: " << word.first;
        }
    }
    for (size_t i = 0; i < BMS_PERMISSION_BITMAP_WORD_NUM; ++i) {
        if (!listed[i]) {
            EXPECT_EQ(bitmap[i], 0u);
        }
    }
}

// Reset the capture, install the batch and return the captured
// InstallHnpParam; opcodes are reset before asserting on the captured
// value copy.
InstallHnpParam RunInstallNative(BaseBundleInstaller &installer, const InnerBundleInfo &info)
{
    ResetProcessBundleInstallNativeParamForTest();
    EXPECT_EQ(installer.ProcessBundleInstallNative(info, USERID, true), ERR_OK);
    OHOS::Security::AccessToken::ResetPermissionOpcodesForTest();
    InstallHnpParam installHnpParam;
    EXPECT_TRUE(GetProcessBundleInstallNativeParamForTest(installHnpParam));
    return installHnpParam;
}

// Write the pre-bitmap InstallHnpParam fields (the sequence ReadFromParcel
// consumes before permissionBitmapLen) with empty hnpPaths, sessionId 0 and
// isSideloadApp false.
bool WriteBaseParcelFields(Parcel &parcel)
{
    return parcel.WriteString16(u"100") && parcel.WriteString16(u"/tmp/hnps") &&
        parcel.WriteString16(u"/tmp/module/module.hap") && parcel.WriteString16(u"arm64-v8a") &&
        parcel.WriteString16(u"com.example.hnp") && parcel.WriteString16(u"appIdentifier") &&
        parcel.WriteInt32(0) && parcel.WriteInt32(0) && parcel.WriteBool(false);
}
}  // namespace

class BmsBundleHnpTest : public testing::Test {
public:
    BmsBundleHnpTest();
    ~BmsBundleHnpTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
private:
};

BmsBundleHnpTest::BmsBundleHnpTest()
{}

BmsBundleHnpTest::~BmsBundleHnpTest()
{}

void BmsBundleHnpTest::SetUpTestCase()
{}

void BmsBundleHnpTest::TearDownTestCase()
{}

void BmsBundleHnpTest::SetUp()
{}

void BmsBundleHnpTest::TearDown()
{
    // Reset even when a test aborts on an ASSERT_* before its own cleanup;
    // leaked opcode mappings would otherwise bleed into later cases.
    OHOS::Security::AccessToken::ResetPermissionOpcodesForTest();
}

HWTEST_F(BmsBundleHnpTest, GetInnerModuleInfoHnpInfo_0001, Function | SmallTest | Level3)
{
    InnerBundleInfo info;

    // empty info -> should return nullopt
    auto ret = info.GetInnerModuleInfoHnpInfo("");
    EXPECT_EQ(ret, std::nullopt);

    // prepare a module with hnpPackages
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "moduleA";
    HnpPackage pkg;
    pkg.package = "example.hnp";
    pkg.type = "public";
    moduleInfo.hnpPackages.push_back(pkg);
    moduleInfo.moduleHnpsPath = "/tmp/moduleA/hnps";
    info.innerModuleInfos_.try_emplace("moduleA", moduleInfo);

    // query by module name
    auto ret2 = info.GetInnerModuleInfoHnpInfo("moduleA");
    EXPECT_NE(ret2, std::nullopt);
    EXPECT_EQ((*ret2)[0].package, "example.hnp");
    EXPECT_EQ((*ret2)[0].type, "public");

    // query with empty moduleName should return the first non-empty hnpPackages
    auto ret3 = info.GetInnerModuleInfoHnpInfo("");
    EXPECT_NE(ret3, std::nullopt);

    // query non-existing module should return nullopt
    auto ret4 = info.GetInnerModuleInfoHnpInfo("nonExistModule");
    EXPECT_EQ(ret4, std::nullopt);
}

HWTEST_F(BmsBundleHnpTest, GetInnerModuleInfoHnpPath_0001, Function | SmallTest | Level3)
{
    InnerBundleInfo info;

    // empty info -> empty path
    std::string path = info.GetInnerModuleInfoHnpPath("");
    EXPECT_EQ(path, "");

    // module exists but hnpPackages empty -> still empty path
    InnerModuleInfo emptyModule;
    emptyModule.moduleName = "moduleB";
    info.innerModuleInfos_.try_emplace("moduleB", emptyModule);
    std::string path2 = info.GetInnerModuleInfoHnpPath("moduleB");
    EXPECT_EQ(path2, "");

    // module with hnpPackages should return moduleHnpsPath
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "moduleC";
    HnpPackage pkg;
    pkg.package = "example.hnp";
    pkg.type = "private";
    moduleInfo.hnpPackages.push_back(pkg);
    moduleInfo.moduleHnpsPath = "/opt/moduleC/hnps";
    info.innerModuleInfos_.try_emplace("moduleC", moduleInfo);

    std::string path3 = info.GetInnerModuleInfoHnpPath("moduleC");
    EXPECT_EQ(path3, "/opt/moduleC/hnps");
}

HWTEST_F(BmsBundleHnpTest, ProcessBundleInstallNative_0001, Function | SmallTest | Level3)
{
    BaseBundleInstaller installer;
    InnerBundleInfo info;

    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    info.innerModuleInfos_.try_emplace("entry", moduleInfo);

    info.SetCurrentModulePackage("feature");
    ErrCode ret = installer.ProcessBundleInstallNative(info, USERID, false);
    EXPECT_EQ(ret, ERR_OK);

    info.SetCurrentModulePackage("entry");
    ret = installer.ProcessBundleInstallNative(info, USERID, true);
    EXPECT_EQ(ret, ERR_OK);

    EXPECT_FALSE(installer.isHnpInstalled_);
}

HWTEST_F(BmsBundleHnpTest, ProcessBundleInstallNative_0002, Function | SmallTest | Level3)
{
    BaseBundleInstaller installer;
    InnerBundleInfo info;

    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    std::string bundleName = "com.example.hnp";
    HnpPackage pkg;
    pkg.package = "example.hnp";
    pkg.type = "public";
    moduleInfo.hnpPackages.push_back(pkg);
    moduleInfo.moduleHnpsPath = "/tmp/entry/hnps";
    info.innerModuleInfos_.try_emplace("entry", moduleInfo);
    info.SetCurrentModulePackage("entry");

    ErrCode ret = installer.ProcessBundleInstallNative(info, USERID, true);
    EXPECT_EQ(ret, ERR_OK);
    
    EXPECT_TRUE(installer.isHnpInstalled_);

    std::unordered_set<int32_t> userIds = { 100 };
    installer.RollbackHnpInstall(bundleName, userIds);
    ret = installer.ProcessBundleInstallNative(info, USERID, true);
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: FillHnpPermissionBitmap_0001
 * @tc.name: test FillHnpPermissionBitmap encodes request permissions
 * @tc.desc: 1. register opcode mappings for known permissions
 *           2. verify bits/len encoded, unknown and out-of-range skipped
 */
HWTEST_F(BmsBundleHnpTest, FillHnpPermissionBitmap_0001, Function | SmallTest | Level3)
{
    SetOpcodes({{"ohos.permission.INTERNET", 5}, {"ohos.permission.CAMERA", 40},
        {"ohos.permission.OUT_OF_RANGE", 2048}});

    BaseBundleInstaller installer;
    InnerBundleInfo info;
    info.innerModuleInfos_.try_emplace("entry", MakeModule("entry",
        {"ohos.permission.INTERNET", "ohos.permission.CAMERA",
        "ohos.permission.OUT_OF_RANGE", "com.example.self.defined"}));
    info.SetCurrentModulePackage("entry");

    InstallHnpParam installHnpParam;
    installer.FillHnpPermissionBitmap(info, installHnpParam);
    // Reset before asserting: the bitmap is already a value copy, so opcode
    // state is no longer needed even if an ASSERT below aborts the case.
    OHOS::Security::AccessToken::ResetPermissionOpcodesForTest();
    // opcode 5 -> word0 bit5; opcode 40 -> word1 bit8
    ExpectBitmap(installHnpParam.permissionBitmap, {{0, 1u << 5}, {1, 1u << 8}});
    EXPECT_EQ(installHnpParam.permissionBitmapLen, 2u);
}

/**
 * @tc.number: FillHnpPermissionBitmap_0002
 * @tc.name: test FillHnpPermissionBitmap boundary opcodes
 * @tc.desc: 1. register the first (0) and last (2047) encodable opcodes
 *           2. verify both extremes are encoded and the right len
 */
HWTEST_F(BmsBundleHnpTest, FillHnpPermissionBitmap_0002, Function | SmallTest | Level3)
{
    SetOpcodes({{"ohos.permission.FIRST", 0}, {"ohos.permission.LAST", 2047}});
    BaseBundleInstaller installer;

    InnerBundleInfo info;
    info.innerModuleInfos_.try_emplace("entry",
        MakeModule("entry", {"ohos.permission.FIRST", "ohos.permission.LAST"}));
    info.SetCurrentModulePackage("entry");

    InstallHnpParam installHnpParam;
    installer.FillHnpPermissionBitmap(info, installHnpParam);
    // Reset before asserting: the bitmap is already a value copy.
    OHOS::Security::AccessToken::ResetPermissionOpcodesForTest();
    // opcode 0 -> word0 bit0; opcode 2047 -> word63 bit31
    ExpectBitmap(installHnpParam.permissionBitmap, {{0, 1u}, {63, 1u << 31}});
    EXPECT_EQ(installHnpParam.permissionBitmapLen, BMS_PERMISSION_BITMAP_WORD_NUM);
}

/**
 * @tc.number: FillHnpPermissionBitmap_0003
 * @tc.name: test FillHnpPermissionBitmap excludes feature module permissions
 * @tc.desc: 1. register opcode mappings for the entry and feature permissions
 *           2. info carries entry{INTERNET} and feature{LOCATION} modules
 *           3. verify the bitmap only holds the installing entry module's
 *              permission: the feature's LOCATION bit stays clear
 */
HWTEST_F(BmsBundleHnpTest, FillHnpPermissionBitmap_0003, Function | SmallTest | Level3)
{
    SetOpcodes({{"ohos.permission.INTERNET", 5}, {"ohos.permission.LOCATION", 64}});
    BaseBundleInstaller installer;

    InnerBundleInfo info;
    info.innerModuleInfos_.try_emplace("entry", MakeModule("entry", {"ohos.permission.INTERNET"}));
    info.innerModuleInfos_.try_emplace("feature", MakeModule("feature", {"ohos.permission.LOCATION"}));
    info.SetCurrentModulePackage("entry");

    InstallHnpParam installHnpParam;
    installer.FillHnpPermissionBitmap(info, installHnpParam);
    // Reset before asserting: the bitmap is already a value copy.
    OHOS::Security::AccessToken::ResetPermissionOpcodesForTest();
    // The fill is current-module scoped: entry keeps INTERNET (word0 bit5)
    // while feature's LOCATION (word2 bit0) never leaks into the bitmap.
    ExpectBitmap(installHnpParam.permissionBitmap, {{0, 1u << 5}});
    EXPECT_EQ(installHnpParam.permissionBitmapLen, 1u);
}

/**
 * @tc.number: ProcessBundleInstallNative_0003
 * @tc.name: test install native package carries the permission bitmap
 * @tc.desc: 1. register an opcode mapping and build a hnp module with a
 *              request permission
 *           2. verify the captured InstallHnpParam carries the encoded bitmap
 */
HWTEST_F(BmsBundleHnpTest, ProcessBundleInstallNative_0003, Function | SmallTest | Level3)
{
    SetOpcodes({{"ohos.permission.INTERNET", 5}});
    BaseBundleInstaller installer;
    InnerBundleInfo info;
    info.innerModuleInfos_.try_emplace("entry", MakeHnpModule("entry", {"ohos.permission.INTERNET"}));
    info.SetCurrentModulePackage("entry");

    InstallHnpParam installHnpParam = RunInstallNative(installer, info);
    EXPECT_EQ(installHnpParam.permissionBitmap[0], 1u << 5);
    EXPECT_EQ(installHnpParam.permissionBitmapLen, 1u);
}

/**
 * @tc.number: ProcessBundleInstallNative_0004
 * @tc.name: test install native fans the entry bitmap out to all users
 * @tc.desc: 1. register an opcode mapping and build a hnp entry module
 *           2. install for two users via the multi-user overload
 *           3. verify the captured InstallHnpParam serves one of the users
 *              and still carries the same entry-only bitmap
 */
HWTEST_F(BmsBundleHnpTest, ProcessBundleInstallNative_0004, Function | SmallTest | Level3)
{
    SetOpcodes({{"ohos.permission.INTERNET", 5}});
    BaseBundleInstaller installer;

    InnerBundleInfo info;
    info.innerModuleInfos_.try_emplace("entry", MakeHnpModule("entry", {"ohos.permission.INTERNET"}));
    info.SetCurrentModulePackage("entry");

    ResetProcessBundleInstallNativeParamForTest();
    std::unordered_set<int32_t> userIds = { 100, 101 };
    ErrCode ret = installer.ProcessBundleInstallNative(info, userIds);
    OHOS::Security::AccessToken::ResetPermissionOpcodesForTest();
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(GetProcessBundleInstallNativeCallCountForTest(), 2);
    InstallHnpParam installHnpParam;
    EXPECT_TRUE(GetProcessBundleInstallNativeParamForTest(installHnpParam));
    // unordered_set iteration order is unspecified, so the captured call may
    // serve either user; the bitmap must be the same entry-only bits.
    EXPECT_TRUE(installHnpParam.userId == "100" || installHnpParam.userId == "101");
    EXPECT_EQ(installHnpParam.permissionBitmap[0], 1u << 5);
    EXPECT_EQ(installHnpParam.permissionBitmapLen, 1u);
}

/**
 * @tc.number: InstallHnpParamParcel_0001
 * @tc.name: test InstallHnpParam parcel roundtrip with bitmap
 * @tc.desc: 1. fill all fields including the permission bitmap
 *           2. verify marshalling/unmarshalling keeps the bitmap and len
 */
HWTEST_F(BmsBundleHnpTest, InstallHnpParamParcel_0001, Function | SmallTest | Level3)
{
    InstallHnpParam param;
    param.userId = "100";
    param.hnpRootPath = "/tmp/hnps";
    param.hapPath = "/tmp/module/module.hap";
    param.cpuAbi = "arm64-v8a";
    param.packageName = "com.example.hnp";
    param.appIdentifier = "appIdentifier";
    param.hnpPaths = {"public/example.hnp"};
    param.sessionId = 7;
    param.isSideloadApp = true;
    param.permissionBitmap[0] = 0x21;
    param.permissionBitmap[63] = 0x80000000;
    param.permissionBitmapLen = 64;

    Parcel parcel;
    ASSERT_TRUE(param.Marshalling(parcel));
    parcel.RewindRead(0);
    InstallHnpParam *read = InstallHnpParam::Unmarshalling(parcel);
    ASSERT_NE(read, nullptr);
    EXPECT_EQ(read->userId, param.userId);
    EXPECT_EQ(read->hnpRootPath, param.hnpRootPath);
    EXPECT_EQ(read->hapPath, param.hapPath);
    EXPECT_EQ(read->cpuAbi, param.cpuAbi);
    EXPECT_EQ(read->packageName, param.packageName);
    EXPECT_EQ(read->appIdentifier, param.appIdentifier);
    ASSERT_EQ(read->hnpPaths.size(), param.hnpPaths.size());
    EXPECT_EQ(read->hnpPaths[0], param.hnpPaths[0]);
    EXPECT_EQ(read->sessionId, param.sessionId);
    EXPECT_EQ(read->isSideloadApp, param.isSideloadApp);
    ExpectBitmap(read->permissionBitmap, {{0, 0x21u}, {63, 0x80000000u}});
    EXPECT_EQ(read->permissionBitmapLen, 64u);
    delete read;
}

/**
 * @tc.number: InstallHnpParamParcel_0002
 * @tc.name: test InstallHnpParam rejects out-of-range bitmap len
 * @tc.desc: 1. write a parcel whose permissionBitmapLen exceeds the word num
 *           2. verify Unmarshalling fails closed
 */
HWTEST_F(BmsBundleHnpTest, InstallHnpParamParcel_0002, Function | SmallTest | Level3)
{
    Parcel parcel;
    ASSERT_TRUE(WriteBaseParcelFields(parcel));
    ASSERT_TRUE(parcel.WriteUint32(BMS_PERMISSION_BITMAP_WORD_NUM + 1)); // invalid len
    EXPECT_EQ(InstallHnpParam::Unmarshalling(parcel), nullptr);
}

/**
 * @tc.number: InstallHnpParamParcel_0003
 * @tc.name: test InstallHnpParam parcel roundtrip with empty bitmap
 * @tc.desc: 1. fill the base fields but leave the bitmap empty (len 0)
 *           2. verify len 0 means "no permission carried" and words stay zero
 */
HWTEST_F(BmsBundleHnpTest, InstallHnpParamParcel_0003, Function | SmallTest | Level3)
{
    InstallHnpParam param;
    param.userId = "100";
    param.hnpRootPath = "/tmp/hnps";
    param.hapPath = "/tmp/module/module.hap";
    param.cpuAbi = "arm64-v8a";
    param.packageName = "com.example.hnp";
    param.appIdentifier = "appIdentifier";
    param.sessionId = 0;
    param.isSideloadApp = false;
    param.permissionBitmapLen = 0;

    Parcel parcel;
    ASSERT_TRUE(param.Marshalling(parcel));
    parcel.RewindRead(0);
    InstallHnpParam *read = InstallHnpParam::Unmarshalling(parcel);
    ASSERT_NE(read, nullptr);
    EXPECT_EQ(read->userId, param.userId);
    EXPECT_EQ(read->packageName, param.packageName);
    EXPECT_EQ(read->permissionBitmapLen, 0u);
    ExpectBitmap(read->permissionBitmap, {});
    delete read;
}

/**
 * @tc.number: InstallHnpParamParcel_0004
 * @tc.name: test InstallHnpParam rejects a legacy-format parcel
 * @tc.desc: 1. write the pre-bitmap field set (an old writer without the
 *              bitmap tail)
 *           2. verify Unmarshalling fails closed instead of reading garbage
 */
HWTEST_F(BmsBundleHnpTest, InstallHnpParamParcel_0004, Function | SmallTest | Level3)
{
    Parcel parcel;
    ASSERT_TRUE(WriteBaseParcelFields(parcel));
    // a legacy writer stops here: no permissionBitmapLen / bitmap words
    EXPECT_EQ(InstallHnpParam::Unmarshalling(parcel), nullptr);
}

HWTEST_F(BmsBundleHnpTest, ProcessBundleUnInstallNative_0001, Function | SmallTest | Level3)
{
    BaseBundleInstaller installer;
    InnerBundleInfo info;

    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "entry";
    std::string bundleName = "com.example.hnp";
    HnpPackage pkg;
    pkg.package = "example.hnp";
    pkg.type = "public";
    moduleInfo.hnpPackages.push_back(pkg);
    moduleInfo.moduleHnpsPath = "/tmp/entry/hnps";
    info.innerModuleInfos_.try_emplace("entry", moduleInfo);
    info.SetCurrentModulePackage("entry");

    ErrCode ret = installer.ProcessBundleUnInstallNative(info, USERID, bundleName, moduleInfo.moduleName);
    EXPECT_EQ(ret, ERR_OK);

    std::unordered_set<int32_t> userIds = { 100 };
    ret = installer.ProcessBundleUnInstallNative(info, userIds, bundleName, moduleInfo.moduleName);
    EXPECT_EQ(ret, ERR_OK);
}

HWTEST_F(BmsBundleHnpTest, ExtractHnpFileDir_0001, Function | SmallTest | Level3)
{
    BaseBundleInstaller installer;
    installer.modulePath_ = "/tmp/modulePath/module.hap";

    std::map<std::string, std::string> hnpPackageMap;
    hnpPackageMap.emplace("example.hnp", "public");

    std::string unsupportedAbi = "unsupported_abi";
    ErrCode ret = installer.ExtractHnpFileDir(unsupportedAbi, hnpPackageMap, false, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_NATIVE_HNP_EXTRACT_FAILED);

    std::string supportedAbi = "arm64-v8a";
    ret = installer.ExtractHnpFileDir(supportedAbi, hnpPackageMap, false, false);
    EXPECT_EQ(ret, ERR_OK);
}

HWTEST_F(BmsBundleHnpTest, ExtractModule_0001, Function | SmallTest | Level3)
{
    BaseBundleInstaller installer;
    installer.modulePath_ = "/tmp/modulePath/module.hap";
    InnerBundleInfo info;
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "moduleA";

    HnpPackage pkg;
    pkg.package = "example.hnp";
    pkg.type = "test";
    moduleInfo.hnpPackages.push_back(pkg);
    HnpPackage pkg2;
    pkg2.package = "example2.hnp";
    pkg2.type = "private";
    moduleInfo.hnpPackages.push_back(pkg2);
    HnpPackage pkg3;
    pkg3.package = "example3.hnp";
    pkg3.type = "public";
    moduleInfo.hnpPackages.push_back(pkg3);
    HnpPackage pkg4;
    pkg4.package = "com../../example4.hnp";
    pkg4.type = "public";
    moduleInfo.hnpPackages.push_back(pkg4);

    moduleInfo.moduleHnpsPath = "/tmp/moduleA/hnps";
    info.innerModuleInfos_.try_emplace("moduleA", moduleInfo);
    info.SetCurrentModulePackage("moduleA");
    std::string unsupportedAbi = "unsupported_abi";
    info.SetCpuAbi(unsupportedAbi);

    ErrCode ret = installer.ExtractModule(info, "/tmp/modulePath");
    EXPECT_EQ(ret, ERR_APPEXECFWK_NATIVE_HNP_EXTRACT_FAILED);

    std::string supportedAbi = "arm64-v8a";
    info.SetCpuAbi(supportedAbi);
    ret = installer.ExtractModule(info, "/tmp/modulePath");
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.number: GetBundleCacheSizeByAppIndex_0010
 * @tc.name: test GetBundleCacheSizeByAppIndex
 * @tc.desc: 1.Test the GetBundleCacheSizeByAppIndex of BundleCacheMgr
*/
HWTEST_F(BmsBundleHnpTest, GetBundleCacheSizeByAppIndex_0010, Function | SmallTest | Level0)
{
    std::string bundleName = "com.example.testapp";
    int32_t userId = 100;
    int32_t appIndex = 0;
    std::vector<std::string> moduleNames = {"entry", "feature"};
    uint64_t cacheStat = 0;
    BundleCacheMgr bundleCacheMgr;
    bundleCacheMgr.GetBundleCacheSizeByAppIndex(bundleName, userId, appIndex, moduleNames, cacheStat);
    EXPECT_GE(cacheStat, 0);
}

/**
 * @tc.number: GetBundleCacheSizeByAppIndex_0020
 * @tc.name: test GetBundleCacheSizeByAppIndex
 * @tc.desc: 1.Test the GetBundleCacheSizeByAppIndex of BundleCacheMgr
*/
HWTEST_F(BmsBundleHnpTest, GetBundleCacheSizeByAppIndex_0020, Function | SmallTest | Level0)
{
    std::string bundleName = "com.example.testapp";
    BundleCacheMgr bundleCacheMgr;
    int32_t invalidAppIndex = -1;
    std::vector<std::string> moduleNames;
    uint64_t cacheStat = 0;
    bundleCacheMgr.GetBundleCacheSizeByAppIndex(bundleName, USERID, invalidAppIndex, moduleNames, cacheStat);
    EXPECT_EQ(cacheStat, 0);
}

/**
 * @tc.number: GetBundleInodeCount_0010
 * @tc.name: test GetBundleInodeCount
 * @tc.desc: 1.Test the GetBundleInodeCount of BundleCacheMgr
*/
HWTEST_F(BmsBundleHnpTest, GetBundleInodeCount_0010, Function | SmallTest | Level0)
{
    int32_t uid = 20010001;
    uint64_t inodeCount = 0;
    SetInodeCountValue(100, 0);
    BundleCacheMgr bundleCacheMgr;
    ErrCode result = bundleCacheMgr.GetBundleInodeCount(uid, inodeCount);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_EQ(inodeCount, 100);
}

/**
 * @tc.number: GetBundleInodeCount_0020
 * @tc.name: test GetBundleInodeCount
 * @tc.desc: 1.Test the GetBundleInodeCount of BundleCacheMgr
*/
HWTEST_F(BmsBundleHnpTest, GetBundleInodeCount_0020, Function | SmallTest | Level0)
{
    int32_t uid = -1;
    uint64_t inodeCount = 100;
    BundleCacheMgr bundleCacheMgr;
    ErrCode result = bundleCacheMgr.GetBundleInodeCount(uid, inodeCount);
    EXPECT_EQ(result, ERR_BUNDLE_MANAGER_INVALID_UID);
    EXPECT_EQ(inodeCount, 0);
}

/**
 * @tc.number: GetBundleInodeCount_0030
 * @tc.name: test GetBundleInodeCount
 * @tc.desc: 1.Test the GetBundleInodeCount of BundleCacheMgr
*/
HWTEST_F(BmsBundleHnpTest, GetBundleInodeCount_0030, Function | MediumTest | Level0)
{
    int32_t uid = 0;
    uint64_t inodeCount = 0;
    SetInodeCountValue(50, 0);
    BundleCacheMgr bundleCacheMgr;
    ErrCode result = bundleCacheMgr.GetBundleInodeCount(uid, inodeCount);
    EXPECT_EQ(result, ERR_OK);
    EXPECT_EQ(inodeCount, 50);
}

/**
 * @tc.number: GetBundleInodeCount_0040
 * @tc.name: test GetBundleInodeCount
 * @tc.desc: 1.Test the GetBundleInodeCount of BundleCacheMgr
*/
HWTEST_F(BmsBundleHnpTest, GetBundleInodeCount_0040, Function | SmallTest | Level0)
{
    int32_t uid = 20010001;
    uint64_t inodeCount = 0;
    SetInodeCountValue(150, 1);
    BundleCacheMgr bundleCacheMgr;
    ErrCode result = bundleCacheMgr.GetBundleInodeCount(uid, inodeCount);
    EXPECT_EQ(result, 1);
    EXPECT_GE(inodeCount, 0);
}
} // OHOS
