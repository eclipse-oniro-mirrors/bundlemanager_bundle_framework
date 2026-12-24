/*
 * Copyright (c) 2024-2026 Huawei Device Co., Ltd.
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
#ifdef BMS_X86_64_VIRT_ADAPT_TESTS
#include <chrono>
#endif
#include <map>
#include <sstream>
#include <string>
#ifdef BMS_X86_64_VIRT_ADAPT_TESTS
#include <thread>
#endif

#include "bundle_mgr_service.h"
#include "installd_host.h"
#define private public
#include "installd/installd_host_impl.h"
#include "installd/installd_operator.h"
#include "bundle_service_constants.h"
#include "string_ex.h"
#undef private
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include "ipc/hap_module_extract_param.h"
#include "ipc/move_hap_to_install_dir_param.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace {
// Self-signed EC P-256 certificate in DER format, subject: O=TestEnterpriseOrg, CN=testorg.cer.
const unsigned char TEST_CERT_DER[] = {
    0x30, 0x82, 0x01, 0xb9, 0x30, 0x82, 0x01, 0x5f, 0xa0, 0x03, 0x02, 0x01,
    0x02, 0x02, 0x14, 0x59, 0x46, 0x0a, 0xd7, 0x63, 0x64, 0x79, 0x35, 0x27,
    0x47, 0xb5, 0xbd, 0x15, 0x9d, 0x09, 0xa9, 0xd5, 0xc1, 0x21, 0x33, 0x30,
    0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x32, 0x31, 0x1a, 0x30, 0x18, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x11,
    0x54, 0x65, 0x73, 0x74, 0x45, 0x6e, 0x74, 0x65, 0x72, 0x70, 0x72, 0x69,
    0x73, 0x65, 0x4f, 0x72, 0x67, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0c, 0x0b, 0x74, 0x65, 0x73, 0x74, 0x6f, 0x72, 0x67, 0x2e,
    0x63, 0x65, 0x72, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x31, 0x31,
    0x30, 0x30, 0x38, 0x35, 0x39, 0x32, 0x34, 0x5a, 0x17, 0x0d, 0x32, 0x37,
    0x31, 0x31, 0x31, 0x30, 0x30, 0x38, 0x35, 0x39, 0x32, 0x34, 0x5a, 0x30,
    0x32, 0x31, 0x1a, 0x30, 0x18, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x11,
    0x54, 0x65, 0x73, 0x74, 0x45, 0x6e, 0x74, 0x65, 0x72, 0x70, 0x72, 0x69,
    0x73, 0x65, 0x4f, 0x72, 0x67, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0c, 0x0b, 0x74, 0x65, 0x73, 0x74, 0x6f, 0x72, 0x67, 0x2e,
    0x63, 0x65, 0x72, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
    0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x75, 0xb7, 0xe2, 0x8b, 0x70, 0xc1,
    0x8a, 0x3b, 0x67, 0x92, 0x47, 0x45, 0xef, 0xda, 0xbc, 0x3d, 0x65, 0x3c,
    0xe1, 0xe6, 0xec, 0x4e, 0x66, 0x9e, 0xf3, 0x66, 0x4c, 0x34, 0x9a, 0xe2,
    0x7e, 0x14, 0x62, 0x70, 0xeb, 0x80, 0x1c, 0x9f, 0x1a, 0xc5, 0x20, 0x6b,
    0xe6, 0x81, 0x3c, 0x2e, 0xd3, 0xb4, 0xda, 0xbf, 0x9e, 0xe9, 0x2a, 0x2c,
    0x9c, 0x83, 0xf9, 0x18, 0x5a, 0x6e, 0x41, 0xd8, 0x2d, 0xae, 0xa3, 0x53,
    0x30, 0x51, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04,
    0x14, 0xfa, 0xbd, 0x96, 0x2e, 0x0a, 0x08, 0xe4, 0xed, 0x81, 0xd8, 0xa7,
    0x0c, 0xf5, 0x8c, 0x47, 0x5d, 0x03, 0x57, 0xa9, 0x5f, 0x30, 0x1f, 0x06,
    0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xfa, 0xbd,
    0x96, 0x2e, 0x0a, 0x08, 0xe4, 0xed, 0x81, 0xd8, 0xa7, 0x0c, 0xf5, 0x8c,
    0x47, 0x5d, 0x03, 0x57, 0xa9, 0x5f, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d,
    0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30,
    0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03,
    0x48, 0x00, 0x30, 0x45, 0x02, 0x21, 0x00, 0xd6, 0x19, 0x75, 0xaf, 0x21,
    0x00, 0x12, 0x99, 0x6a, 0x5a, 0x90, 0x05, 0x4c, 0xbc, 0xc7, 0x7d, 0x80,
    0xe0, 0x87, 0x46, 0xbc, 0xdf, 0x72, 0x7e, 0x1c, 0x86, 0x8f, 0xd3, 0x6b,
    0xfb, 0x56, 0x91, 0x02, 0x20, 0x7d, 0x61, 0x81, 0x44, 0xd7, 0x8e, 0x37,
    0x37, 0x6a, 0xb0, 0x8a, 0x00, 0x96, 0xb9, 0x7d, 0xb6, 0xe1, 0x04, 0x90,
    0x63, 0xc5, 0xb6, 0x89, 0xfe, 0x0a, 0xb1, 0x19, 0x4f, 0x76, 0xfd, 0x79,
    0xc2
};
// Self-signed EC P-256 certificate in PEM format, subject has no Organization, CN=TestCommonName.
const char *TEST_CERT_PEM_NO_ORG =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBhzCCAS2gAwIBAgIUL9mq1HyhsrHOcS5zY48o5uPfwcAwCgYIKoZIzj0EAwIw\n"
    "GTEXMBUGA1UEAwwOVGVzdENvbW1vbk5hbWUwHhcNMjYxMTEwMDg1OTI1WhcNMjcx\n"
    "MTEwMDg1OTI1WjAZMRcwFQYDVQQDDA5UZXN0Q29tbW9uTmFtZTBZMBMGByqGSM49\n"
    "AgEGCCqGSM49AwEHA0IABOO15VjxE7FHIs4oGBf80htfXTOMrBPnuH4C9mKpM0EG\n"
    "S7sz317ng1garLdkpQ2Tyy8n+VQrGDi0FEiFTWg48SijUzBRMB0GA1UdDgQWBBRo\n"
    "amNZz3mYqr/g+nOaPFLXyLGIPjAfBgNVHSMEGDAWgBRoamNZz3mYqr/g+nOaPFLX\n"
    "yLGIPjAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQDCYBYYbYDq\n"
    "MbO5v4QaCfNaGX71CrVnb8ace2HdnLykjgIgWPVhF47HUpGambd9I4o0J8/N8ffY\n"
    "rF9QF5jZ2q3Z0Rg=\n"
    "-----END CERTIFICATE-----\n";
// TEST_CERT_DER notAfter: 2027-11-10 08:59:24 UTC, in milliseconds.
const int64_t TEST_CERT_DER_NOT_AFTER_MS = 1825837164000LL;
// TEST_CERT_PEM_NO_ORG notAfter: 2027-11-10 08:59:25 UTC, in milliseconds.
const int64_t TEST_CERT_PEM_NOT_AFTER_MS = 1825837165000LL;
}  // namespace

class BmsInstalldHostTest : public testing::Test {
public:
    BmsInstalldHostTest();
    ~BmsInstalldHostTest();
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

BmsInstalldHostTest::BmsInstalldHostTest()
{}

BmsInstalldHostTest::~BmsInstalldHostTest()
{}

void BmsInstalldHostTest::SetUpTestCase()
{}

void BmsInstalldHostTest::TearDownTestCase()
{
}

void BmsInstalldHostTest::SetUp()
{}

void BmsInstalldHostTest::TearDown()
{}

/**
 * @tc.number: HandleCreateBundleDir
 * @tc.name: test HandleCreateBundleDir
 * @tc.desc: 1.HandleCreateBundleDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleCreateBundleDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleCreateBundleDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleProcessBundleInstallNative_0100
 * @tc.name: test HandleProcessBundleInstallNative
 * @tc.desc: 1.HandleProcessBundleInstallNative test
 */
HWTEST_F(BmsInstalldHostTest, HandleProcessBundleInstallNative_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleProcessBundleInstallNative(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleProcessBundleUnInstallNative_0100
 * @tc.name: test HandleProcessBundleUnInstallNative
 * @tc.desc: 1.HandleProcessBundleUnInstallNative test
 */
HWTEST_F(BmsInstalldHostTest, HandleProcessBundleUnInstallNative_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleProcessBundleUnInstallNative(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleExecuteAOT_0100
 * @tc.name: test HandleExecuteAOT
 * @tc.desc: 1.HandleExecuteAOT test
 */
HWTEST_F(BmsInstalldHostTest, HandleExecuteAOT_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleExecuteAOT(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandlePendSignAOT_0100
 * @tc.name: test HandlePendSignAOT
 * @tc.desc: 1.HandlePendSignAOT test
 */
HWTEST_F(BmsInstalldHostTest, HandlePendSignAOT_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandlePendSignAOT(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleStopAOT_0100
 * @tc.name: test HandleStopAOT
 * @tc.desc: 1.HandleStopAOT test
 */
HWTEST_F(BmsInstalldHostTest, HandleStopAOT_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleStopAOT(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleRenameModuleDir_0100
 * @tc.name: test HandleRenameModuleDir
 * @tc.desc: 1.HandleRenameModuleDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleRenameModuleDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleRenameModuleDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleRenameModuleInstallDir_0100
 * @tc.name: test HandleRenameModuleInstallDir
 * @tc.desc: 1.HandleRenameModuleInstallDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleRenameModuleInstallDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleRenameModuleInstallDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleRenameLibsInstallDir_0100
 * @tc.name: test HandleRenameLibsInstallDir
 * @tc.desc: 1.HandleRenameLibsInstallDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleRenameLibsInstallDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleRenameLibsInstallDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleRenameSoInstallDir_0100
 * @tc.name: test HandleRenameSoInstallDir
 * @tc.desc: 1.HandleRenameSoInstallDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleRenameSoInstallDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleRenameSoInstallDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleRenameBundleCodeDir_0100
 * @tc.name: test HandleRenameBundleCodeDir
 * @tc.desc: 1.HandleRenameBundleCodeDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleRenameBundleCodeDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleRenameBundleCodeDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleRenameSkillModuleInstallDir_0100
 * @tc.name: test HandleRenameSkillModuleInstallDir
 * @tc.desc: 1.HandleRenameSkillModuleInstallDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleRenameSkillModuleInstallDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleRenameSkillModuleInstallDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleRenameSkillModuleTempDir_0100
 * @tc.name: test HandleRenameSkillModuleTempDir
 * @tc.desc: 1.HandleRenameSkillModuleTempDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleRenameSkillModuleTempDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleRenameSkillModuleTempDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleCreateBundleDataDir_0100
 * @tc.name: test HandleCreateBundleDataDir
 * @tc.desc: 1.HandleCreateBundleDataDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleCreateBundleDataDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleCreateBundleDataDir(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleCreateBundleDataDirWithVector_0100
 * @tc.name: test HandleCreateBundleDataDirWithVector
 * @tc.desc: 1.HandleCreateBundleDataDirWithVector test
 */
HWTEST_F(BmsInstalldHostTest, HandleCreateBundleDataDirWithVector_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleCreateBundleDataDirWithVector(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleRemoveBundleDataDir_0100
 * @tc.name: test HandleRemoveBundleDataDir
 * @tc.desc: 1.HandleRemoveBundleDataDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleRemoveBundleDataDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleRemoveBundleDataDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleRemoveModuleDataDir_0100
 * @tc.name: test HandleRemoveModuleDataDir
 * @tc.desc: 1.HandleRemoveModuleDataDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleRemoveModuleDataDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleRemoveModuleDataDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleRemoveDir_0100
 * @tc.name: test HandleRemoveDir
 * @tc.desc: 1.HandleRemoveDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleRemoveDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleRemoveDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleGetBundleInodeCount_0100
 * @tc.name: test HandleGetBundleInodeCount
 * @tc.desc: 1.HandleGetBundleInodeCount test
 */
HWTEST_F(BmsInstalldHostTest, HandleGetBundleInodeCount_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleGetBundleInodeCount(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleCleanBundleDataDir_0100
 * @tc.name: test HandleCleanBundleDataDir
 * @tc.desc: 1.HandleCleanBundleDataDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleCleanBundleDataDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleCleanBundleDataDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleCleanBundleDataDirByName_0100
 * @tc.name: test HandleCleanBundleDataDirByName
 * @tc.desc: 1.HandleCleanBundleDataDirByName test
 */
HWTEST_F(BmsInstalldHostTest, HandleCleanBundleDataDirByName_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleCleanBundleDataDirByName(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleGetBundleStats_0100
 * @tc.name: test HandleGetBundleStats
 * @tc.desc: 1.HandleGetBundleStats test
 */
HWTEST_F(BmsInstalldHostTest, HandleGetBundleStats_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleGetBundleStats(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleGetAllBundleStats_0100
 * @tc.name: test HandleGetAllBundleStats
 * @tc.desc: 1.HandleGetAllBundleStats test
 */
HWTEST_F(BmsInstalldHostTest, HandleGetAllBundleStats_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleGetAllBundleStats(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleSetDirApl_0100
 * @tc.name: test HandleSetDirApl
 * @tc.desc: 1.HandleSetDirApl test
 */
HWTEST_F(BmsInstalldHostTest, HandleSetDirApl_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleSetDirApl(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleGetBundleCachePath_0100
 * @tc.name: test HandleGetBundleCachePath
 * @tc.desc: 1.HandleGetBundleCachePath test
 */
HWTEST_F(BmsInstalldHostTest, HandleGetBundleCachePath_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleGetBundleCachePath(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleScanDir_0100
 * @tc.name: test HandleScanDir
 * @tc.desc: 1.HandleScanDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleScanDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleScanDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleMoveFile_0100
 * @tc.name: test the scene specific move handlers with empty parcel
 * @tc.desc: 1.HandleMoveHapToInstallDir with empty parcel should return false
 *           2.other scene specific move handlers with empty parcel should return true
 */
HWTEST_F(BmsInstalldHostTest, HandleMoveFile_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    // MoveHapToInstallDirParam is a Parcelable, ReadParcelable returns nullptr when the parcel is empty.
    bool res = installdHost.HandleMoveHapToInstallDir(data, reply);
    EXPECT_FALSE(res);
    res = installdHost.HandleMoveHapToTempDir(data, reply);
    EXPECT_TRUE(res);
    res = installdHost.HandleRenameDriverKoFile(data, reply);
    EXPECT_TRUE(res);
    res = installdHost.HandleRenameDriverSoFile(data, reply);
    EXPECT_TRUE(res);
    res = installdHost.HandleMoveExtendResourceFileToTempDir(data, reply);
    EXPECT_TRUE(res);
    res = installdHost.HandleMoveExtendResourceFileToInstallDir(data, reply);
    EXPECT_TRUE(res);
    res = installdHost.HandleMoveHspToInstallDir(data, reply);
    EXPECT_TRUE(res);
    res = installdHost.HandleMoveAbcFileToRealDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleMoveFile_0200
 * @tc.name: test HandleMoveHapToInstallDir with valid MoveHapToInstallDirParam
 * @tc.desc: 1.write valid MoveHapToInstallDirParam to parcel
 *           2.HandleMoveHapToInstallDir should return true (may fail due to permission)
 */
HWTEST_F(BmsInstalldHostTest, HandleMoveFile_0200, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    MoveHapToInstallDirParam param;
    param.bundleName = "com.example.test";
    param.modulePackage = "entry";
    param.hapFileName = "entry.hap";
    // Must use WriteParcelable so ReadParcelable can see the object flag before Unmarshalling.
    ASSERT_TRUE(data.WriteParcelable(&param));
    bool res = installdHost.HandleMoveHapToInstallDir(data, reply);
    // Will return true if handled (even if permission denied)
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleMoveSharedHspToCodeDir_0100
 * @tc.name: test HandleMoveSharedHspToCodeDir
 * @tc.desc: 1.HandleMoveSharedHspToCodeDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleMoveSharedHspToCodeDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleMoveSharedHspToCodeDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleCopyServiceHsp_0100
 * @tc.name: test HandleCopyServiceHsp
 * @tc.desc: 1.HandleCopyServiceHsp test
 */
HWTEST_F(BmsInstalldHostTest, HandleCopyServiceHsp_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleCopyServiceHsp(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleCopySharedHsp_0100
 * @tc.name: test HandleCopySharedHsp
 * @tc.desc: 1.HandleCopySharedHsp test
 */
HWTEST_F(BmsInstalldHostTest, HandleCopySharedHsp_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleCopySharedHsp(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleCopySkillHsp_0100
 * @tc.name: test HandleCopySkillHsp
 * @tc.desc: 1.HandleCopySkillHsp test
 */
HWTEST_F(BmsInstalldHostTest, HandleCopySkillHsp_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleCopySkillHsp(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleCopyPluginHsp_0100
 * @tc.name: test HandleCopyPluginHsp
 * @tc.desc: 1.HandleCopyPluginHsp test
 */
HWTEST_F(BmsInstalldHostTest, HandleCopyPluginHsp_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleCopyPluginHsp(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleMovePluginHspToCodeDir_0100
 * @tc.name: test HandleMovePluginHspToCodeDir
 * @tc.desc: 1.HandleMovePluginHspToCodeDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleMovePluginHspToCodeDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleMovePluginHspToCodeDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleMkdir_0100
 * @tc.name: test HandleMkdir
 * @tc.desc: 1.HandleMkdir test
 */
HWTEST_F(BmsInstalldHostTest, HandleMkdir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleMkdir(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleGetFileStat_0100
 * @tc.name: test HandleGetFileStat
 * @tc.desc: 1.HandleGetFileStat test
 */
HWTEST_F(BmsInstalldHostTest, HandleGetFileStat_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleGetFileStat(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleExtractDiffFiles_0100
 * @tc.name: test HandleExtractDiffFiles
 * @tc.desc: 1.HandleExtractDiffFiles test
 */
HWTEST_F(BmsInstalldHostTest, HandleExtractDiffFiles_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleExtractDiffFiles(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleApplyDiffPatch_0100
 * @tc.name: test HandleApplyDiffPatch
 * @tc.desc: 1.HandleApplyDiffPatch test
 */
HWTEST_F(BmsInstalldHostTest, HandleApplyDiffPatch_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleApplyDiffPatch(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleIsExistDir_0100
 * @tc.name: test HandleIsExistDir
 * @tc.desc: 1.HandleIsExistDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleIsExistDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleIsExistDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleIsExistFile_0100
 * @tc.name: test HandleIsExistFile
 * @tc.desc: 1.HandleIsExistFile test
 */
HWTEST_F(BmsInstalldHostTest, HandleIsExistFile_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleIsExistFile(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleIsExistApFile_0100
 * @tc.name: test HandleIsExistApFile
 * @tc.desc: 1.HandleIsExistApFile test
 */
HWTEST_F(BmsInstalldHostTest, HandleIsExistApFile_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleIsExistApFile(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleIsDirEmpty_0100
 * @tc.name: test HandleIsDirEmpty
 * @tc.desc: 1.HandleIsDirEmpty test
 */
HWTEST_F(BmsInstalldHostTest, HandleIsDirEmpty_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleIsDirEmpty(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandObtainQuickFixFileDir_0100
 * @tc.name: test HandObtainQuickFixFileDir
 * @tc.desc: 1.HandObtainQuickFixFileDir test
 */
HWTEST_F(BmsInstalldHostTest, HandObtainQuickFixFileDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandObtainQuickFixFileDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandCopyFiles_0100
 * @tc.name: test HandCopyFiles
 * @tc.desc: 1.HandCopyFiles test
 */
HWTEST_F(BmsInstalldHostTest, HandCopyFiles_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandCopyFiles(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandGetNativeLibraryFileNames_0100
 * @tc.name: test HandGetNativeLibraryFileNames
 * @tc.desc: 1.HandGetNativeLibraryFileNames test
 */
HWTEST_F(BmsInstalldHostTest, HandGetNativeLibraryFileNames_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandGetNativeLibraryFileNames(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandVerifyCodeSignature_0100
 * @tc.name: test HandVerifyCodeSignature
 * @tc.desc: 1.HandVerifyCodeSignature test
 */
HWTEST_F(BmsInstalldHostTest, HandVerifyCodeSignature_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandVerifyCodeSignature(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleCheckEncryption_0100
 * @tc.name: test HandleCheckEncryption
 * @tc.desc: 1.HandleCheckEncryption test
 */
HWTEST_F(BmsInstalldHostTest, HandleCheckEncryption_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleCheckEncryption(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandMoveModuleSoFilesToRealPath_0100
 * @tc.name: test HandMoveModuleSoFilesToRealPath
 * @tc.desc: 1.HandMoveModuleSoFilesToRealPath test
 */
HWTEST_F(BmsInstalldHostTest, HandMoveModuleSoFilesToRealPath_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandMoveModuleSoFilesToRealPath(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandMoveHapSoFilesToRealPath_0100
 * @tc.name: test HandMoveHapSoFilesToRealPath
 * @tc.desc: 1.HandMoveHapSoFilesToRealPath test
 */
HWTEST_F(BmsInstalldHostTest, HandMoveHapSoFilesToRealPath_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandMoveHapSoFilesToRealPath(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandExtractDriverSoFiles_0100
 * @tc.name: test HandExtractDriverSoFiles
 * @tc.desc: 1.HandExtractDriverSoFiles test
 */
HWTEST_F(BmsInstalldHostTest, HandExtractDriverSoFiles_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandExtractDriverSoFiles(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandExtractEncryptedSoFiles_0100
 * @tc.name: test HandExtractEncryptedSoFiles
 * @tc.desc: 1.HandExtractEncryptedSoFiles test
 */
HWTEST_F(BmsInstalldHostTest, HandExtractEncryptedSoFiles_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandExtractEncryptedSoFiles(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandVerifyCodeSignatureForHap_0100
 * @tc.name: test HandVerifyCodeSignatureForHap
 * @tc.desc: 1.HandVerifyCodeSignatureForHap test
 */
HWTEST_F(BmsInstalldHostTest, HandVerifyCodeSignatureForHap_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandVerifyCodeSignatureForHap(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandDeliverySignProfile_0100
 * @tc.name: test HandDeliverySignProfile
 * @tc.desc: 1.HandDeliverySignProfile test
 */
HWTEST_F(BmsInstalldHostTest, HandDeliverySignProfile_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandDeliverySignProfile(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleAddCertAndEnableKey_0100
 * @tc.name: test HandleAddCertAndEnableKey
 * @tc.desc: 1.HandleAddCertAndEnableKey test
 */
HWTEST_F(BmsInstalldHostTest, HandleAddCertAndEnableKey_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleAddCertAndEnableKey(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandRemoveSignProfile_0100
 * @tc.name: test HandRemoveSignProfile
 * @tc.desc: 1.HandRemoveSignProfile test
 */
HWTEST_F(BmsInstalldHostTest, HandRemoveSignProfile_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandRemoveSignProfile(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleSetEncryptionDir_0100
 * @tc.name: test HandleSetEncryptionDir
 * @tc.desc: 1.HandleSetEncryptionDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleSetEncryptionDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleSetEncryptionDir(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleDeleteEncryptionKeyId_0100
 * @tc.name: test HandleDeleteEncryptionKeyId
 * @tc.desc: 1.HandleDeleteEncryptionKeyId test
 */
HWTEST_F(BmsInstalldHostTest, HandleDeleteEncryptionKeyId_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleDeleteEncryptionKeyId(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleRemoveExtensionDir_0100
 * @tc.name: test HandleRemoveExtensionDir
 * @tc.desc: 1.HandleRemoveExtensionDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleRemoveExtensionDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleRemoveExtensionDir(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleIsExistExtensionDir_0100
 * @tc.name: test HandleIsExistExtensionDir
 * @tc.desc: 1.HandleIsExistExtensionDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleIsExistExtensionDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleIsExistExtensionDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleCreateExtensionDataDir_0100
 * @tc.name: test HandleCreateExtensionDataDir
 * @tc.desc: 1.HandleCreateExtensionDataDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleCreateExtensionDataDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleCreateExtensionDataDir(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleGetExtensionSandboxTypeList_0100
 * @tc.name: test HandleGetExtensionSandboxTypeList
 * @tc.desc: 1.HandleGetExtensionSandboxTypeList test
 */
HWTEST_F(BmsInstalldHostTest, HandleGetExtensionSandboxTypeList_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleGetExtensionSandboxTypeList(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleMigrateData_0100
 * @tc.name: test HandleMigrateData
 * @tc.desc: 1.HandleMigrateData test
 */
HWTEST_F(BmsInstalldHostTest, HandleMigrateData_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleMigrateData(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleAddUserDirDeleteDfx
 * @tc.name: test HandleAddUserDirDeleteDfx
 * @tc.desc: 1.HandleAddUserDirDeleteDfx test
 */
HWTEST_F(BmsInstalldHostTest, HandleAddUserDirDeleteDfx_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleAddUserDirDeleteDfx(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleMoveHapToCodeDir
 * @tc.name: test HandleMoveHapToCodeDir
 * @tc.desc: 1.HandleMoveHapToCodeDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleMoveHapToCodeDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleMoveHapToCodeDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleLoadInstalls_0100
 * @tc.name: test LoadInstalls
 * @tc.desc: 1.LoadInstalls test
 */
HWTEST_F(BmsInstalldHostTest, HandleLoadInstalls_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleLoadInstalls(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleSetArkStartupCacheApl_0100
 * @tc.name: test HandleSetArkStartupCacheApl
 * @tc.desc: 1.HandleSetArkStartupCacheApl test
 */
HWTEST_F(BmsInstalldHostTest, HandleSetArkStartupCacheApl_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    data.WriteString16(Str8ToStr16("com.example.test"));
    data.WriteString16(Str8ToStr16("/data/app/el1/100/system_optimize/com.example/ark_startup_cache/"));
    bool res = installdHost.HandleSetArkStartupCacheApl(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: SetCritical_0100
 * @tc.name: test SetCritical_0100
 * @tc.desc: SetCritical_0100
 */
HWTEST_F(BmsInstalldHostTest, BeforeAfterRequest_0100, Function | SmallTest | Level1)
{
    auto &criticalManager = CriticalManager::GetInstance();
    criticalManager.SetMemMgrStatus(true);
    criticalManager.counter_ = 0;
    criticalManager.critical_ = false;

    criticalManager.BeforeRequest();
    EXPECT_EQ(criticalManager.counter_, 1);
    EXPECT_TRUE(criticalManager.critical_);

    criticalManager.BeforeRequest();
    EXPECT_EQ(criticalManager.counter_, 2);
    EXPECT_TRUE(criticalManager.critical_);

    criticalManager.BeforeRequest();
    EXPECT_EQ(criticalManager.counter_, 3);
    EXPECT_TRUE(criticalManager.critical_);

    criticalManager.AfterRequest();
    EXPECT_EQ(criticalManager.counter_, 2);
    EXPECT_TRUE(criticalManager.critical_);

    criticalManager.AfterRequest();
    EXPECT_EQ(criticalManager.counter_, 1);
    EXPECT_TRUE(criticalManager.critical_);

    criticalManager.AfterRequest();
    EXPECT_EQ(criticalManager.counter_, 0);
#ifdef BMS_X86_64_VIRT_ADAPT_TESTS
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (criticalManager.IsCritical() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    EXPECT_FALSE(criticalManager.IsCritical());
#else
    std::this_thread::sleep_for(std::chrono::milliseconds(6000));
    EXPECT_FALSE(criticalManager.critical_);
#endif
}

/**
 * @tc.number: SetMemMgrStatus_0100
 * @tc.name: test SetMemMgrStatus_0100
 * @tc.desc: SetMemMgrStatus_0100
 */
HWTEST_F(BmsInstalldHostTest, SetMemMgrStatus_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    installdHost.SetMemMgrStatus(true);
    EXPECT_TRUE(CriticalManager::GetInstance().memMgrStarted_);
    installdHost.SetMemMgrStatus(false);
    EXPECT_FALSE(CriticalManager::GetInstance().memMgrStarted_);

    auto &criticalManager = CriticalManager::GetInstance();
    criticalManager.SetMemMgrStatus(true);
    EXPECT_TRUE(criticalManager.memMgrStarted_);
    criticalManager.SetMemMgrStatus(false);
    EXPECT_FALSE(criticalManager.memMgrStarted_);
}

/**
 * @tc.number: HandleResetBmsDBSecurity_0100
 * @tc.name: test HandleResetBmsDBSecurity_0100
 * @tc.desc: 1.HandleResetBmsDBSecurity_0100 test
 */
HWTEST_F(BmsInstalldHostTest, HandleResetBmsDBSecurity_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleResetBmsDBSecurity(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: InstalldHost_HandleCopyPluginDirWhenUpdate_0100
 * @tc.name: test HandleCopyPluginDirWhenUpdate with valid parcel
 * @tc.desc: 1.write bundleName into parcel
 *           2.mock permission auto-passes, valid bundleName, source plugin dir
 *             does not exist -> skip copy, reply ERR_OK
 */
HWTEST_F(BmsInstalldHostTest, InstalldHost_HandleCopyPluginDirWhenUpdate_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHost;
    MessageParcel data;
    MessageParcel reply;
    std::string bundleName = "com.test.valid";

    // The handler is invoked directly, so no interface token is written here:
    // the first String16 it reads is the bundleName.
    data.WriteString16(Str8ToStr16(bundleName));

    bool res = installdHost.HandleCopyPluginDirWhenUpdate(data, reply);
    EXPECT_TRUE(res);
    EXPECT_EQ(reply.ReadInt32(), static_cast<int32_t>(ERR_OK));
}

/**
 * @tc.number: InstalldHost_HandleCopyPluginDirWhenUpdate_0200
 * @tc.name: test HandleCopyPluginDirWhenUpdate with empty parcel
 * @tc.desc: 1.empty parcel (no fields) -> reads defaults (bundleName="")
 *           2.invalid bundleName -> reply code falls into the
 *             ERR_APPEXECFWK_INSTALLD_PARAM_ERROR code range
 */
HWTEST_F(BmsInstalldHostTest, InstalldHost_HandleCopyPluginDirWhenUpdate_0200, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleCopyPluginDirWhenUpdate(data, reply);
    EXPECT_TRUE(res);
    // The reply code is packed by WRITE_PARCEL_ERRCODE_ERRNO_RETURN_FALSE_IF_FAIL:
    // every installd error code reserves ERRNO_MAX_SIZE space for a residual thread
    // errno (e.g. ENOENT left by the preceding test's stat()), so the written value
    // may be ERR_APPEXECFWK_INSTALLD_PARAM_ERROR + errno. Match the code range
    // instead of the bare value.
    int32_t replyCode = reply.ReadInt32();
    EXPECT_GE(replyCode, static_cast<int32_t>(ERR_APPEXECFWK_INSTALLD_PARAM_ERROR));
    EXPECT_LT(replyCode,
        static_cast<int32_t>(ERR_APPEXECFWK_INSTALLD_PARAM_ERROR + ERRNO_MAX_SIZE));
}

/**
 * @tc.number: HandleHashFiles_0100
 * @tc.name: test HandleHashFiles
 * @tc.desc: 1.HandleHashFiles test
 */
HWTEST_F(BmsInstalldHostTest, HandleHashFiles_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleHashFiles(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleHashSoFile_0100
 * @tc.name: test HandleHashSoFile
 * @tc.desc: 1.HandleHashSoFile test
 */
HWTEST_F(BmsInstalldHostTest, HandleHashSoFile_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleHashSoFile(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleDeleteCertAndRemoveKey_0100
 * @tc.name: test HandleDeleteCertAndRemoveKey
 * @tc.desc: 1.HandleDeleteCertAndRemoveKey test
 */
HWTEST_F(BmsInstalldHostTest, HandleDeleteCertAndRemoveKey_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleDeleteCertAndRemoveKey(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleExtractSkillsPackage_0100
 * @tc.name: test HandleExtractSkillsPackage
 * @tc.desc: 1.HandleExtractSkillsPackage test
 */
HWTEST_F(BmsInstalldHostTest, HandleExtractSkillsPackage_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleExtractSkillsPackage(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleExtractSkillsPackage_0200
 * @tc.name: test HandleExtractSkillsPackage with valid SkillsPackageParam
 * @tc.desc: 1. write valid SkillsPackageParam to parcel
 *           2. HandleExtractSkillsPackage should process (may fail due to permission)
 */
HWTEST_F(BmsInstalldHostTest, HandleExtractSkillsPackage_0200, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    // Handle* is called after OnRemoteRequest consumes the token; do not write InterfaceToken here.
    SkillsPackageParam param;
    param.bundleName = "com.example.test";
    param.moduleName = "testModule";
    param.hspPath = "/data/app/el1/skills/public/com.example.test/testModule.hsp";
    param.skillNameList.push_back("skill1");
    // Must use WriteParcelable so ReadParcelable can see the object flag before Unmarshalling.
    ASSERT_TRUE(data.WriteParcelable(&param));
    bool res = installdHost.HandleExtractSkillsPackage(data, reply);
    // Will return true if handled (even if permission denied)
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleDeleteOldCacheFiles_0100
 * @tc.name: test HandleDeleteOldCacheFiles
 * @tc.desc: 1.HandleDeleteOldCacheFiles test
 */
HWTEST_F(BmsInstalldHostTest, HandleDeleteOldCacheFiles_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleDeleteOldCacheFiles(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleDeleteOldCacheFiles_0200
 * @tc.name: test HandleDeleteOldCacheFiles
 * @tc.desc: 1.HandleDeleteOldCacheFiles test
 */
HWTEST_F(BmsInstalldHostTest, HandleDeleteOldCacheFiles_0200, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    data.WriteInt32(1);
    data.WriteString16(Str8ToStr16(""));
    data.WriteUint64(UINT64_MAX);
    MessageParcel reply;
    bool res = installdHost.HandleDeleteOldCacheFiles(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleDeleteOldCacheFiles_0300
 * @tc.name: test HandleDeleteOldCacheFiles
 * @tc.desc: 1.HandleDeleteOldCacheFiles test
 */
HWTEST_F(BmsInstalldHostTest, HandleDeleteOldCacheFiles_0300, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    data.WriteInt32(1);
    data.WriteString16(Str8ToStr16("/data/test"));
    data.WriteUint64(UINT64_MAX);
    MessageParcel reply;
    bool res = installdHost.HandleDeleteOldCacheFiles(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleCopyAbcFile_0100
 * @tc.name: test HandleCopyAbcFile with valid param
 * @tc.desc: 1.HandleCopyAbcFile param is valid
 */
HWTEST_F(BmsInstalldHostTest, HandleCopyAbcFile_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    std::string bundleName = "com.example.test";
    int32_t userId = 100;
    std::string abcRelativePath = "/data/storage/el1/bundle/entry/ets/entry.abc";
    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(userId);
    data.WriteString16(Str8ToStr16(abcRelativePath));
    bool res = installdHost.HandleCopyAbcFile(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleGetCacheDiskUsageFromPath_0100
 * @tc.name: test HandleGetCacheDiskUsageFromPath
 * @tc.desc: 1.HandleGetCacheDiskUsageFromPath test
 */
HWTEST_F(BmsInstalldHostTest, HandleGetCacheDiskUsageFromPath_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleGetCacheDiskUsageFromPath(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleExtractQuickFixRes_0100
 * @tc.name: test HandleExtractQuickFixRes
 * @tc.desc: 1.HandleExtractQuickFixRes test
 */
HWTEST_F(BmsInstalldHostTest, HandleExtractQuickFixRes_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    data.WriteString16(Str8ToStr16("com.example.test"));
    data.WriteString16(Str8ToStr16("entry"));
    data.WriteString16(Str8ToStr16("/data/test.hqf"));
    data.WriteBool(false);
    bool res = installdHost.HandleExtractQuickFixRes(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleExtractArkProfile_0100
 * @tc.name: test HandleExtractArkProfile
 * @tc.desc: 1.HandleExtractArkProfile test
 */
HWTEST_F(BmsInstalldHostTest, HandleExtractArkProfile_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    data.WriteString16(Str8ToStr16("com.example.test"));
    data.WriteString16(Str8ToStr16("entry"));
    data.WriteString16(Str8ToStr16("/data/test.hap"));
    data.WriteInt32(100);
    bool res = installdHost.HandleExtractArkProfile(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleExtractArkNative_0100
 * @tc.name: test HandleExtractArkNative
 * @tc.desc: 1.HandleExtractArkNative test
 */
HWTEST_F(BmsInstalldHostTest, HandleExtractArkNative_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    data.WriteString16(Str8ToStr16("com.example.test"));
    data.WriteString16(Str8ToStr16("entry"));
    data.WriteString16(Str8ToStr16("/data/test.hap"));
    data.WriteString16(Str8ToStr16("arm64-v8a"));
    data.WriteBool(false);
    data.WriteBool(false);
    data.WriteInt32(100);
    bool res = installdHost.HandleExtractArkNative(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleExtractNPAPIPlugin_0100
 * @tc.name: test HandleExtractNPAPIPlugin
 * @tc.desc: 1.HandleExtractNPAPIPlugin test
 */
HWTEST_F(BmsInstalldHostTest, HandleExtractNPAPIPlugin_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    data.WriteString16(Str8ToStr16("com.example.test"));
    data.WriteString16(Str8ToStr16("entry"));
    data.WriteString16(Str8ToStr16("/data/test.hap"));
    data.WriteInt32(100);
    bool res = installdHost.HandleExtractNPAPIPlugin(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleGetCacheDiskUsageFromPath_0200
 * @tc.name: test HandleGetCacheDiskUsageFromPath
 * @tc.desc: 1.HandleGetCacheDiskUsageFromPath test
 */
HWTEST_F(BmsInstalldHostTest, HandleGetCacheDiskUsageFromPath_0200, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    data.WriteUint32(1);
    data.WriteString("/data/test");
    data.WriteInt64(-1);
    MessageParcel reply;
    bool res = installdHost.HandleGetCacheDiskUsageFromPath(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleCheckExternalSourcePluginSwitch_0100
 * @tc.name: test HandleCheckExternalSourcePluginSwitch
 * @tc.desc: 1.HandleCheckExternalSourcePluginSwitch test
 */
HWTEST_F(BmsInstalldHostTest, HandleCheckExternalSourcePluginSwitch_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleCheckExternalSourcePluginSwitch(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleCopyPgoFile_0100
 * @tc.name: test HandleCopyPgoFile with valid param
 * @tc.desc: 1.HandleCopyPgoFile param is valid
 */
HWTEST_F(BmsInstalldHostTest, HandleCopyPgoFile_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    std::string bundleName = "com.example.test";
    std::string moduleName = "entry";
    std::string pgoFileName = "entry.ap";
    std::string pgoFileDir = "12345_67890";
    int32_t userId = 100;
    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteString16(Str8ToStr16(moduleName));
    data.WriteString16(Str8ToStr16(pgoFileName));
    data.WriteString16(Str8ToStr16(pgoFileDir));
    data.WriteInt32(userId);
    bool res = installdHost.HandleCopyPgoFile(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleExtractHnpFilesByScene_0100
 * @tc.name: test HandleExtractHnpFilesByScene
 * @tc.desc: 1.HandleExtractHnpFilesByScene test
 */
HWTEST_F(BmsInstalldHostTest, HandleExtractHnpFilesByScene_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleExtractHnpFilesByScene(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleCheckHspPluginCertValidity_0100
 * @tc.name: test HandleCheckHspPluginCertValidity with valid param
 * @tc.desc: 1.HandleCheckHspPluginCertValidity param is valid
 */
HWTEST_F(BmsInstalldHostTest, HandleCheckHspPluginCertValidity_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    std::string bundleName = "com.example.test";
    int32_t sessionId = 12345;
    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(sessionId);
    bool res = installdHost.HandleCheckHspPluginCertValidity(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleCheckAppSideLoadingAsync_0100
 * @tc.name: test HandleCheckAppSideLoadingAsync with valid param
 * @tc.desc: 1.HandleCheckAppSideLoadingAsync reads userId and writes ErrCode
 */
HWTEST_F(BmsInstalldHostTest, HandleCheckAppSideLoadingAsync_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    int32_t userId = 100;
    data.WriteInt32(userId);
    bool res = installdHost.HandleCheckAppSideLoadingAsync(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: InstalldHostImpl_GetAppDataFileCategoryStats_0100
 * @tc.name: invalid bundleName returns PARAM_ERROR
 * @tc.desc: 1. bundleName contains path traversal chars
 *           2. IsFileNameValid fails, returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR
 */
HWTEST_F(BmsInstalldHostTest, InstalldHostImpl_GetAppDataFileCategoryStats_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string extStatsJson;
    ErrCode ret = hostImpl.GetAppDataFileCategoryStats("abc/../etc", 0, 100, 30, extStatsJson);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldHostImpl_GetAppDataFileCategoryStats_0200
 * @tc.name: invalid userId returns PARAM_ERROR
 * @tc.desc: 1. valid bundleName but userId < 0
 *           2. returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR
 */
HWTEST_F(BmsInstalldHostTest, InstalldHostImpl_GetAppDataFileCategoryStats_0200, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string extStatsJson;
    ErrCode ret = hostImpl.GetAppDataFileCategoryStats("com.test.valid", 0, -1, 30, extStatsJson);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldHostImpl_GetAppDataFileCategoryStats_0300
 * @tc.name: valid input with non-existent paths returns ERR_OK with empty extensions
 * @tc.desc: 1. valid bundleName and userId, but data dir paths don't exist
 *           2. GetBundleDataDirPaths succeeds, scan finds no files, returns ERR_OK
 */
HWTEST_F(BmsInstalldHostTest, InstalldHostImpl_GetAppDataFileCategoryStats_0300, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string extStatsJson;
    ErrCode ret = hostImpl.GetAppDataFileCategoryStats("com.test.nodata", 0, 999, 30, extStatsJson);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(extStatsJson.empty());

    nlohmann::json parsed = nlohmann::json::parse(extStatsJson, nullptr, false, true);
    ASSERT_FALSE(parsed.is_discarded());
    ASSERT_TRUE(parsed.is_object());
    ASSERT_TRUE(parsed.contains("extensions"));
    ASSERT_TRUE(parsed["extensions"].is_array());
    EXPECT_EQ(parsed["extensions"].size(), 0u);
}

/**
 * @tc.number: InstalldHostImpl_GetAppDataDirCategorySizes_0100
 * @tc.name: invalid bundleName returns PARAM_ERROR
 * @tc.desc: 1. bundleName contains path traversal chars
 *           2. IsFileNameValid fails, returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR
 */
HWTEST_F(BmsInstalldHostTest, InstalldHostImpl_GetAppDataDirCategorySizes_0100, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    int64_t cacheSize = 1;
    int64_t filesSize = 1;
    int64_t databaseSize = 1;
    ErrCode ret = hostImpl.GetAppDataDirCategorySizes("abc/../etc", 0, 100, 30, cacheSize, filesSize, databaseSize);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(cacheSize, 0);
    EXPECT_EQ(filesSize, 0);
    EXPECT_EQ(databaseSize, 0);
}

/**
 * @tc.number: InstalldHostImpl_GetAppDataDirCategorySizes_0200
 * @tc.name: invalid userId returns PARAM_ERROR
 * @tc.desc: 1. valid bundleName but userId < 0
 *           2. returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR
 */
HWTEST_F(BmsInstalldHostTest, InstalldHostImpl_GetAppDataDirCategorySizes_0200, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    int64_t cacheSize = 1;
    int64_t filesSize = 1;
    int64_t databaseSize = 1;
    ErrCode ret = hostImpl.GetAppDataDirCategorySizes("com.test.valid", 0, -1, 30, cacheSize, filesSize, databaseSize);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(cacheSize, 0);
    EXPECT_EQ(filesSize, 0);
    EXPECT_EQ(databaseSize, 0);
}

/**
 * @tc.number: InstalldHostImpl_GetAppDataDirCategorySizes_0300
 * @tc.name: valid input with non-existent paths returns ERR_OK with zero sizes
 * @tc.desc: 1. valid bundleName and userId, but data dir paths don't exist
 *           2. walk of non-existent dirs yields 0, returns ERR_OK
 */
HWTEST_F(BmsInstalldHostTest, InstalldHostImpl_GetAppDataDirCategorySizes_0300, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    int64_t cacheSize = -1;
    int64_t filesSize = -1;
    int64_t databaseSize = -1;
    ErrCode ret = hostImpl.GetAppDataDirCategorySizes(
        "com.test.nodata", 0, 999, 30, cacheSize, filesSize, databaseSize);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(cacheSize, 0);
    EXPECT_EQ(filesSize, 0);
    EXPECT_EQ(databaseSize, 0);
}

/**
 * @tc.number: InstalldHostImpl_GetAppDataDirCategorySizes_0400
 * @tc.name: empty bundleName returns PARAM_ERROR
 * @tc.desc: 1. bundleName is empty string
 *           2. IsFileNameValid returns false for empty string
 *           3. returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR
 */
HWTEST_F(BmsInstalldHostTest, InstalldHostImpl_GetAppDataDirCategorySizes_0400, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    int64_t cacheSize = 1;
    int64_t filesSize = 1;
    int64_t databaseSize = 1;
    ErrCode ret = hostImpl.GetAppDataDirCategorySizes("", 0, 100, 30, cacheSize, filesSize, databaseSize);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
    EXPECT_EQ(cacheSize, 0);
    EXPECT_EQ(filesSize, 0);
    EXPECT_EQ(databaseSize, 0);
}

/**
 * @tc.number: InstalldHostImpl_GetAppDataDirCategorySizes_0500
 * @tc.name: appIndex > 0 uses clone dir naming and returns ERR_OK with zero sizes
 * @tc.desc: 1. valid bundleName with appIndex > 0 (clone app)
 *           2. BundleCloneCommonHelper::GetCloneDataDir dir has no data on device
 *           3. returns ERR_OK with zero sizes
 */
HWTEST_F(BmsInstalldHostTest, InstalldHostImpl_GetAppDataDirCategorySizes_0500, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    int64_t cacheSize = -1;
    int64_t filesSize = -1;
    int64_t databaseSize = -1;
    ErrCode ret = hostImpl.GetAppDataDirCategorySizes(
        "com.test.nodata", 10, 999, 30, cacheSize, filesSize, databaseSize);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(cacheSize, 0);
    EXPECT_EQ(filesSize, 0);
    EXPECT_EQ(databaseSize, 0);
}

/**
 * @tc.number: InstalldHostImpl_GetAppDataDirCategorySizes_0600
 * @tc.name: real dirs are scanned and summed per category
 * @tc.desc: 1. create base/{cache,files}, base/haps/<module>/{cache,files} and database dirs
 *              under /data/app/el2/100 with files of known sizes
 *           2. ListSubDirs enumerates haps module dirs from disk, sizes summed per group
 *           3. only FTW_F file bytes are counted: cache=1000+500, files=2000+700, database=3000
 */
HWTEST_F(BmsInstalldHostTest, InstalldHostImpl_GetAppDataDirCategorySizes_0600, Function | SmallTest | Level1)
{
    const std::string bundleName = "com.test.dircategory";
    const std::string baseDir = "/data/app/el2/100/base/" + bundleName;
    const std::string databaseDir = "/data/app/el2/100/database/" + bundleName;
    auto writeBytes = [](const std::string &path, size_t size) {
        std::filesystem::create_directories(std::filesystem::path(path).parent_path());
        std::ofstream file(path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(file.is_open());
        file << std::string(size, 'a');
    };
    writeBytes(baseDir + "/cache/c1", 1000);
    writeBytes(baseDir + "/files/f1", 2000);
    writeBytes(baseDir + "/haps/entry/cache/c2", 500);
    writeBytes(baseDir + "/haps/feature/files/f2", 700);
    writeBytes(databaseDir + "/d1", 3000);

    InstalldHostImpl hostImpl;
    int64_t cacheSize = 0;
    int64_t filesSize = 0;
    int64_t databaseSize = 0;
    ErrCode ret = hostImpl.GetAppDataDirCategorySizes(
        bundleName, 0, 100, 30, cacheSize, filesSize, databaseSize);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(cacheSize, 1500);
    EXPECT_EQ(filesSize, 2700);
    EXPECT_EQ(databaseSize, 3000);

    std::error_code ec;
    std::filesystem::remove_all(baseDir, ec);
    std::filesystem::remove_all(databaseDir, ec);
}

/**
 * @tc.number: InstalldHostImpl_GetAppDataFileCategoryStats_0400
 * @tc.name: empty bundleName returns PARAM_ERROR
 * @tc.desc: 1. bundleName is empty string
 *           2. IsFileNameValid returns false for empty string
 *           3. returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR
 */
HWTEST_F(BmsInstalldHostTest, InstalldHostImpl_GetAppDataFileCategoryStats_0400, Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    std::string extStatsJson;
    ErrCode ret = hostImpl.GetAppDataFileCategoryStats("", 0, 100, 30, extStatsJson);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldHost_HandleGetAppDataFileCategoryStats_0100
 * @tc.name: test HandleGetAppDataFileCategoryStats with valid parcel data
 * @tc.desc: 1. write valid bundleName/appIndex/userId/timeout to parcel
 *           2. handler reads them, calls GetAppDataFileCategoryStats, writes result
 *           3. returns true
 */
HWTEST_F(BmsInstalldHostTest, InstalldHost_HandleGetAppDataFileCategoryStats_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    std::string bundleName = "com.test.valid";
    int32_t appIndex = 0;
    int32_t userId = 999;
    int32_t timeout = 30;

    data.WriteInterfaceToken(installdHost.GetDescriptor());
    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(appIndex);
    data.WriteInt32(userId);
    data.WriteInt32(timeout);

    bool res = installdHost.HandleGetAppDataFileCategoryStats(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: InstalldHost_HandleGetAppDataFileCategoryStats_0200
 * @tc.name: handler handles empty parcel without crashing
 * @tc.desc: 1. empty parcel (no fields) -> reads defaults (bundleName="", ints=0)
 *           2. stub GetAppDataFileCategoryStats returns ERR_OK (default impl)
 *           3. handler writes result to reply, returns true
 */
HWTEST_F(BmsInstalldHostTest, InstalldHost_HandleGetAppDataFileCategoryStats_0200, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;

    bool res = installdHost.HandleGetAppDataFileCategoryStats(data, reply);
    EXPECT_TRUE(res);
    ErrCode result = reply.ReadInt32();
    EXPECT_EQ(result, ERR_OK);
    uint64_t dataSize = reply.ReadUint64();
    EXPECT_EQ(dataSize, 0u);
}

/**
 * @tc.number: InstalldHost_HandleGetAppDataDirCategorySizes_0100
 * @tc.name: test HandleGetAppDataDirCategorySizes with valid parcel data
 * @tc.desc: 1. write valid bundleName/appIndex/userId/timeout to parcel
 *           2. handler reads them, calls GetAppDataDirCategorySizes, writes result and sizes
 *           3. returns true
 */
HWTEST_F(BmsInstalldHostTest, InstalldHost_HandleGetAppDataDirCategorySizes_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    std::string bundleName = "com.test.valid";
    int32_t appIndex = 0;
    int32_t userId = 999;
    int32_t timeout = 30;

    data.WriteInterfaceToken(installdHost.GetDescriptor());
    data.WriteString16(Str8ToStr16(bundleName));
    data.WriteInt32(appIndex);
    data.WriteInt32(userId);
    data.WriteInt32(timeout);

    bool res = installdHost.HandleGetAppDataDirCategorySizes(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: InstalldHost_HandleGetAppDataDirCategorySizes_0200
 * @tc.name: handler handles empty parcel without crashing
 * @tc.desc: 1. empty parcel (no fields) -> reads defaults (bundleName="", ints=0)
 *           2. stub GetAppDataDirCategorySizes returns ERR_OK (default impl)
 *           3. handler writes result and zero sizes to reply, returns true
 */
HWTEST_F(BmsInstalldHostTest, InstalldHost_HandleGetAppDataDirCategorySizes_0200, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;

    bool res = installdHost.HandleGetAppDataDirCategorySizes(data, reply);
    EXPECT_TRUE(res);
    ErrCode result = reply.ReadInt32();
    EXPECT_EQ(result, ERR_OK);
    EXPECT_EQ(reply.ReadInt64(), 0);
    EXPECT_EQ(reply.ReadInt64(), 0);
    EXPECT_EQ(reply.ReadInt64(), 0);
}

/**
 * @tc.number: InstalldOperator_GetBundleDataDirPaths_Failure_0100
 * @tc.name: GetBundleDataDirPaths returns false for invalid input
 * @tc.desc: 1. empty bundleName -> returns false
 *           2. negative userId -> returns false
 */
HWTEST_F(BmsInstalldHostTest, InstalldOperator_GetBundleDataDirPaths_Failure_0100, Function | SmallTest | Level1)
{
    std::vector<std::string> paths;
    EXPECT_FALSE(InstalldOperator::GetBundleDataDirPaths("", 0, 100, paths));
    EXPECT_TRUE(paths.empty());
    EXPECT_FALSE(InstalldOperator::GetBundleDataDirPaths("com.test", 0, -1, paths));
}

/**
 * @tc.number: HandleExtractPluginModuleFiles_0100
 * @tc.name: test HandleExtractPluginModuleFiles
 * @tc.desc: 1.HandleExtractPluginModuleFiles test with valid params
 */
HWTEST_F(BmsInstalldHostTest, HandleExtractPluginModuleFiles_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    ExtractModuleFilesParam param;
    param.hostBundleName = "com.example.test";
    param.bundleNameWithTime = "com.example.plugin_20260101";
    param.moduleName = "entry";
    param.bundlePath = "/data/app/el1/bundle/public/com.example.plugin/entry.hap";
    param.nativeLibraryPath = "libs";
    param.cpuAbi = "arm64";
    param.needFakeDecompression = false;
    param.isSystemApp = false;
    data.WriteParcelable(&param);
    bool res = installdHost.HandleExtractPluginModuleFiles(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleExtractPluginModuleFiles_0200
 * @tc.name: test HandleExtractPluginModuleFiles
 * @tc.desc: 1.HandleExtractPluginModuleFiles test with empty data
 */
HWTEST_F(BmsInstalldHostTest, HandleExtractPluginModuleFiles_0200, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleExtractPluginModuleFiles(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleExtractServiceModuleFiles_0100
 * @tc.name: test HandleExtractServiceModuleFiles
 * @tc.desc: 1.HandleExtractServiceModuleFiles test with empty parcel data
 */
HWTEST_F(BmsInstalldHostTest, HandleExtractServiceModuleFiles_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleExtractServiceModuleFiles(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleExtractServiceModuleFiles_0200
 * @tc.name: test HandleExtractServiceModuleFiles
 * @tc.desc: 1.HandleExtractServiceModuleFiles test with valid param
 */
HWTEST_F(BmsInstalldHostTest, HandleExtractServiceModuleFiles_0200, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    ExtractModuleFilesParam param;
    param.bundleName = "com.example.test";
    param.moduleName = "entry";
    param.bundlePath = "/data/test/test.hsp";
    param.nativeLibraryPath = "lib/arm64";
    param.cpuAbi = "arm64-v8a";
    param.versionCode = 100;
    param.needFakeDecompression = false;
    param.isSystemApp = false;
    data.WriteParcelable(&param);
    bool res = installdHost.HandleExtractServiceModuleFiles(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleExtractSharedModuleFiles_0100
 * @tc.name: test HandleExtractSharedModuleFiles
 * @tc.desc: 1.HandleExtractSharedModuleFiles test with valid params
*/
HWTEST_F(BmsInstalldHostTest, HandleExtractSharedModuleFiles_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    ExtractModuleFilesParam param;
    param.bundleName = "com.example.test";
    param.versionCode = 100;
    param.moduleName = "entry";
    param.bundlePath = "/data/app/el1/bundle/public/com.example.test/entry.hsp";
    param.nativeLibraryPath = "libs/arm64";
    param.cpuAbi = "arm64";
    data.WriteParcelable(&param);
    bool res = installdHost.HandleExtractSharedModuleFiles(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleExtractSharedModuleFiles_0200
 * @tc.name: test HandleExtractSharedModuleFiles
 * @tc.desc: 1.HandleExtractSharedModuleFiles test with empty data
*/
HWTEST_F(BmsInstalldHostTest, HandleExtractSharedModuleFiles_0200, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleExtractSharedModuleFiles(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: InstalldHostImpl_ExtractSharedModuleFiles_InvalidBundlePath_0100
 * @tc.name: invalid bundlePath returns PARAM_ERROR
 * @tc.desc: 1. bundlePath contains path traversal chars
 *           2. IsFileNameValid fails, returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR
 */
HWTEST_F(BmsInstalldHostTest, InstalldHostImpl_ExtractSharedModuleFiles_InvalidBundlePath_0100,
    Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    ExtractModuleFilesParam param;
    param.bundleName = "com.example.test";
    param.versionCode = 100;
    param.moduleName = "entry";
    param.bundlePath = "../invalid.hsp";
    param.nativeLibraryPath = "libs/arm64";
    param.cpuAbi = "arm64";
    ErrCode ret = hostImpl.ExtractSharedModuleFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldHostImpl_ExtractSharedModuleFiles_InvalidModuleName_0100
 * @tc.name: invalid moduleName returns PARAM_ERROR
 * @tc.desc: 1. moduleName contains path traversal chars
 *           2. IsFileNameValid fails, returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR
 */
HWTEST_F(BmsInstalldHostTest, InstalldHostImpl_ExtractSharedModuleFiles_InvalidModuleName_0100,
    Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    ExtractModuleFilesParam param;
    param.bundleName = "com.example.test";
    param.versionCode = 100;
    param.moduleName = "../invalid";
    param.bundlePath = "/data/app/el1/bundle/public/com.example.test/entry.hsp";
    param.nativeLibraryPath = "libs/arm64";
    param.cpuAbi = "arm64";
    ErrCode ret = hostImpl.ExtractSharedModuleFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldHostImpl_ExtractSharedModuleFiles_InvalidNativeLibraryPath_0100
 * @tc.name: invalid nativeLibraryPath returns PARAM_ERROR
 * @tc.desc: 1. nativeLibraryPath contains path traversal chars
 *           2. IsFileNameValid fails, returns ERR_APPEXECFWK_INSTALLD_PARAM_ERROR
 */
HWTEST_F(BmsInstalldHostTest, InstalldHostImpl_ExtractSharedModuleFiles_InvalidNativeLibraryPath_0100,
    Function | SmallTest | Level1)
{
    InstalldHostImpl hostImpl;
    ExtractModuleFilesParam param;
    param.bundleName = "com.example.test";
    param.versionCode = 100;
    param.moduleName = "entry";
    param.bundlePath = "/data/app/el1/bundle/public/com.example.test/entry.hsp";
    param.nativeLibraryPath = "../invalid";
    param.cpuAbi = "arm64";
    ErrCode ret = hostImpl.ExtractSharedModuleFiles(param);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: InstalldOperator_IsDualModeCloneName_0100
 * @tc.name: test IsDualModeCloneName dual-mode prefix detection
 * @tc.desc: Only the exact dual-mode clone prefix "+clone-10000+" (appIndex
 *           == DUAL_MODE_CLONE_APP_INDEX) matches; plain names, ordinary
 *           clone names and sandbox names do not. Keep the prefix in sync
 *           with DualModeHelper::IsDualModeCloneKey.
 */
HWTEST_F(BmsInstalldHostTest, InstalldOperator_IsDualModeCloneName_0100,
    Function | SmallTest | Level1)
{
    // dual-mode clone name: positive
    EXPECT_TRUE(InstalldOperator::IsDualModeCloneName("+clone-10000+com.example.app"));
    // plain name: negative
    EXPECT_FALSE(InstalldOperator::IsDualModeCloneName("com.example.app"));
    // ordinary clone data dir (appIndex != 10000): negative
    EXPECT_FALSE(InstalldOperator::IsDualModeCloneName("+clone-1+com.example.app"));
    // sandbox composite: negative
    EXPECT_FALSE(InstalldOperator::IsDualModeCloneName("100_com.example.app"));
    // clone key format: negative
    EXPECT_FALSE(InstalldOperator::IsDualModeCloneName("1clone_com.example.app"));
    // boundary: empty is false; the bare prefix matches (same as
    // DualModeHelper::IsDualModeCloneKey — no suffix emptiness check there)
    EXPECT_FALSE(InstalldOperator::IsDualModeCloneName(""));
    EXPECT_TRUE(InstalldOperator::IsDualModeCloneName("+clone-10000+"));
}

/**
 * @tc.number: HandleExtractHapModuleFiles_0100
 * @tc.name: test HandleExtractHapModuleFiles
 * @tc.desc: 1.HandleExtractHapModuleFiles test with empty parcel data
 */
HWTEST_F(BmsInstalldHostTest, HandleExtractHapModuleFiles_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleExtractHapModuleFiles(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleExtractHapModuleFiles_0200
 * @tc.name: test HandleExtractHapModuleFiles
 * @tc.desc: 1.HandleExtractHapModuleFiles test with valid param
 */
HWTEST_F(BmsInstalldHostTest, HandleExtractHapModuleFiles_0200, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    HapModuleExtractParam param;
    param.bundleName = "com.example.test";
    param.moduleName = "entry";
    param.hapCopySubDir = "subdir";
    param.hapFileName = "entry.hap";
    data.WriteParcelable(&param);
    bool res = installdHost.HandleExtractHapModuleFiles(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: HandleCreatePrintServiceDir_0100
 * @tc.name: test HandleCreatePrintServiceDir
 * @tc.desc: 1.HandleCreatePrintServiceDir test
 */
HWTEST_F(BmsInstalldHostTest, HandleCreatePrintServiceDir_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    data.WriteString16(Str8ToStr16("com.test.bundle"));
    data.WriteInt32(100);
    data.WriteInt32(0);
    data.WriteInt32(12400);
    bool res = installdHost.HandleCreatePrintServiceDir(data, reply);
    EXPECT_TRUE(res);
}

/**
 * @tc.number: InstalldOperator_GetOriginalBundleName_0100
 * @tc.name: test GetOriginalBundleName decoration stripping
 * @tc.desc: Strips the clone data dir "+clone-<N>+<name>", the sandbox
 *           "<N>_<name>", the clone key "<N>clone_<name>" and the dual-mode
 *           prefixed name back to the original bundle name; plain names pass
 *           through; malformed inputs fail closed.
 */
HWTEST_F(BmsInstalldHostTest, InstalldOperator_GetOriginalBundleName_0100,
    Function | SmallTest | Level1)
{
    std::string name;
    // plain name: passthrough
    EXPECT_TRUE(InstalldOperator::GetOriginalBundleName("com.example.app", name));
    EXPECT_EQ(name, "com.example.app");
    // clone data dir "+clone-<N>+<name>"
    EXPECT_TRUE(InstalldOperator::GetOriginalBundleName("+clone-1+com.example.app", name));
    EXPECT_EQ(name, "com.example.app");
    // sandbox "<N>_<name>"
    EXPECT_TRUE(InstalldOperator::GetOriginalBundleName("100_com.example.app", name));
    EXPECT_EQ(name, "com.example.app");
    // nested: clone data dir wrapping a sandbox name (sandbox of a clone)
    EXPECT_TRUE(InstalldOperator::GetOriginalBundleName("+clone-1+2_com.example.app", name));
    EXPECT_EQ(name, "com.example.app");
    // malformed: empty / all digits
    EXPECT_FALSE(InstalldOperator::GetOriginalBundleName("", name));
    EXPECT_FALSE(InstalldOperator::GetOriginalBundleName("12345", name));
}

/**
 * @tc.number: InstalldOperator_IsValidBundleName_0100
 * @tc.name: test IsValidBundleName delegates to GetOriginalBundleName
 * @tc.desc: The validation runs the full strip-and-check chain: decorated
 *           names valid iff their stripped remainder is a legal bundle name.
 */
HWTEST_F(BmsInstalldHostTest, InstalldOperator_IsValidBundleName_0100,
    Function | SmallTest | Level1)
{
    EXPECT_TRUE(InstalldOperator::IsValidBundleName("com.example.app"));
    EXPECT_TRUE(InstalldOperator::IsValidBundleName("+clone-1+com.example.app"));
    EXPECT_TRUE(InstalldOperator::IsValidBundleName("100_com.example.app"));
    EXPECT_FALSE(InstalldOperator::IsValidBundleName(""));
    EXPECT_FALSE(InstalldOperator::IsValidBundleName("12345"));
    // a stripped remainder that is not a legal name (starts with a digit)
    EXPECT_FALSE(InstalldOperator::IsValidBundleName("+clone-1+123_app"));
}

/**
 * @tc.number: HandleGetEnterpriseCertInfo_0100
 * @tc.name: test HandleGetEnterpriseCertInfo
 * @tc.desc: 1.HandleGetEnterpriseCertInfo test with invalid cert path
 */
HWTEST_F(BmsInstalldHostTest, HandleGetEnterpriseCertInfo_0100, Function | SmallTest | Level1)
{
    InstalldHost installdHost;
    MessageParcel data;
    MessageParcel reply;
    bool res = installdHost.HandleGetEnterpriseCertInfo(data, reply);
    EXPECT_FALSE(res);
}

/**
 * @tc.number: HandleGetEnterpriseCertInfo_0200
 * @tc.name: test HandleGetEnterpriseCertInfo
 * @tc.desc: 1.HandleGetEnterpriseCertInfo test with valid path but cert file not exist,
 *           business layer fails to read cert and writes errcode
 */
HWTEST_F(BmsInstalldHostTest, HandleGetEnterpriseCertInfo_0200, Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    MessageParcel data;
    MessageParcel reply;
    std::string certPath = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::ENTERPRISE_CERT_PATH + "100/not_exist.cer";
    ASSERT_TRUE(data.WriteString16(Str8ToStr16(certPath)));
    bool res = installdHostImpl.HandleGetEnterpriseCertInfo(data, reply);
    EXPECT_TRUE(res);
    EXPECT_EQ(reply.ReadInt32(), ERR_APPEXECFWK_ENTERPRISE_CERT_READ_CERT_FAILED);
}

/**
 * @tc.number: InstalldOperator_ParseEnterpriseCertInfo_Failure_0100
 * @tc.name: ParseEnterpriseCertInfo returns failed for invalid cert data
 * @tc.desc: 1. empty cert data
 *           2. garbage cert data
 */
HWTEST_F(BmsInstalldHostTest, InstalldOperator_ParseEnterpriseCertInfo_Failure_0100,
    Function | SmallTest | Level1)
{
    std::string subjectOrg;
    int64_t notAfter = 0;
    std::vector<unsigned char> emptyData;
    EXPECT_EQ(InstalldOperator::ParseEnterpriseCertInfo(emptyData, subjectOrg, notAfter),
        ERR_APPEXECFWK_ENTERPRISE_CERT_READ_CERT_FAILED);

    std::vector<unsigned char> garbageData = {'n', 'o', 't', ' ', 'a', ' ', 'c', 'e', 'r', 't'};
    EXPECT_EQ(InstalldOperator::ParseEnterpriseCertInfo(garbageData, subjectOrg, notAfter),
        ERR_APPEXECFWK_ENTERPRISE_CERT_READ_CERT_FAILED);
}

/**
 * @tc.number: InstalldOperator_ParseEnterpriseCertInfo_Success_0100
 * @tc.name: ParseEnterpriseCertInfo parses DER cert with Organization
 * @tc.desc: 1. DER cert data parsed
 *           2. subjectOrg is Organization and notAfter is millisecond timestamp
 */
HWTEST_F(BmsInstalldHostTest, InstalldOperator_ParseEnterpriseCertInfo_Success_0100,
    Function | SmallTest | Level1)
{
    std::vector<unsigned char> certData(TEST_CERT_DER, TEST_CERT_DER + sizeof(TEST_CERT_DER));
    std::string subjectOrg;
    int64_t notAfter = 0;
    ErrCode ret = InstalldOperator::ParseEnterpriseCertInfo(certData, subjectOrg, notAfter);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(subjectOrg, "TestEnterpriseOrg");
    EXPECT_EQ(notAfter, TEST_CERT_DER_NOT_AFTER_MS);
}

/**
 * @tc.number: InstalldOperator_ParseEnterpriseCertInfo_Success_0200
 * @tc.name: ParseEnterpriseCertInfo falls back to CommonName when Organization is absent
 * @tc.desc: 1. PEM cert data without Organization parsed
 *           2. subjectOrg falls back to CommonName
 */
HWTEST_F(BmsInstalldHostTest, InstalldOperator_ParseEnterpriseCertInfo_Success_0200,
    Function | SmallTest | Level1)
{
    std::string pemStr(TEST_CERT_PEM_NO_ORG);
    std::vector<unsigned char> certData(pemStr.begin(), pemStr.end());
    std::string subjectOrg;
    int64_t notAfter = 0;
    ErrCode ret = InstalldOperator::ParseEnterpriseCertInfo(certData, subjectOrg, notAfter);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(subjectOrg, "TestCommonName");
    EXPECT_EQ(notAfter, TEST_CERT_PEM_NOT_AFTER_MS);
}

/**
 * @tc.number: InstalldOperator_ParseEnterpriseCertFile_Failure_0100
 * @tc.name: ParseEnterpriseCertFile returns failed when cert file does not exist
 * @tc.desc: 1. cert file does not exist
 */
HWTEST_F(BmsInstalldHostTest, InstalldOperator_ParseEnterpriseCertFile_Failure_0100,
    Function | SmallTest | Level1)
{
    std::string certPath = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::ENTERPRISE_CERT_PATH + "100/not_exist.cer";
    std::string subjectOrg;
    int64_t notAfter = 0;
    EXPECT_EQ(InstalldOperator::ParseEnterpriseCertFile(certPath, subjectOrg, notAfter),
        ERR_APPEXECFWK_ENTERPRISE_CERT_READ_CERT_FAILED);
}

/**
 * @tc.number: InstalldHostImpl_GetEnterpriseCertInfo_0100
 * @tc.name: test GetEnterpriseCertInfo of InstalldHostImpl
 * @tc.desc: 1. cert path containing path traversal is rejected
 */
HWTEST_F(BmsInstalldHostTest, InstalldHostImpl_GetEnterpriseCertInfo_0100,
    Function | SmallTest | Level1)
{
    InstalldHostImpl installdHostImpl;
    EnterpriseCertInfo certInfo;
    std::string certPath = std::string(ServiceConstants::HAP_COPY_PATH) +
        ServiceConstants::ENTERPRISE_CERT_PATH + "100/../evil.cer";
    ErrCode ret = installdHostImpl.GetEnterpriseCertInfo(certPath, certInfo);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALLD_PARAM_ERROR);
}

/**
 * @tc.number: EnterpriseCertInfo_Marshalling_0100
 * @tc.name: test Marshalling and Unmarshalling of EnterpriseCertInfo
 * @tc.desc: 1. parcel round trip keeps certAlias, enterpriseName and notAfter
 */
HWTEST_F(BmsInstalldHostTest, EnterpriseCertInfo_Marshalling_0100, Function | SmallTest | Level1)
{
    EnterpriseCertInfo info;
    info.certAlias = "alias.cer";
    info.enterpriseName = "TestEnterpriseOrg";
    info.notAfter = TEST_CERT_DER_NOT_AFTER_MS;
    MessageParcel parcel;
    EXPECT_TRUE(info.Marshalling(parcel));
    std::unique_ptr<EnterpriseCertInfo> out(EnterpriseCertInfo::Unmarshalling(parcel));
    EXPECT_NE(out, nullptr);
    if (out != nullptr) {
        EXPECT_EQ(out->certAlias, "alias.cer");
        EXPECT_EQ(out->enterpriseName, "TestEnterpriseOrg");
        EXPECT_EQ(out->notAfter, TEST_CERT_DER_NOT_AFTER_MS);
    }
}

/**
 * @tc.number: EnterpriseCertInfo_Unmarshalling_Failure_0100
 * @tc.name: test Unmarshalling of EnterpriseCertInfo
 * @tc.desc: 1. parcel without the notAfter field fails to unmarshal
 */
HWTEST_F(BmsInstalldHostTest, EnterpriseCertInfo_Unmarshalling_Failure_0100, Function | SmallTest | Level1)
{
    MessageParcel parcel;
    EXPECT_TRUE(parcel.WriteString16(Str8ToStr16("alias.cer")));
    EXPECT_TRUE(parcel.WriteString16(Str8ToStr16("TestEnterpriseOrg")));
    EXPECT_EQ(EnterpriseCertInfo::Unmarshalling(parcel), nullptr);
}

} // OHOS
