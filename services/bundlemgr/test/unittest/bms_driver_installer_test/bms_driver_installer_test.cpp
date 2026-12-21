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

#include "bundle_install_checker.h"
#include "driver/driver_installer.h"
#include "inner_bundle_info.h"
#include "extension_ability_info.h"
#include "mock_print_driver_check.h"

// driver_installer.cpp is excluded from the target sources and compiled here directly
#include "../../../src/driver/driver_installer.cpp"

namespace {
using namespace OHOS::AppExecFwk;

constexpr uint32_t PRINT_DRIVER_TEST_VERSION_CODE = 123;
constexpr int32_t EXPECTED_CHECK_CALL_COUNT = 2;

InnerBundleInfo MakePrintDriverBundleInfo()
{
    InnerBundleInfo info;
    info.baseBundleInfo_ = std::make_shared<BundleInfo>();
    // GetBundleName() reads baseApplicationInfo_->bundleName (not baseBundleInfo_->name),
    // and the default-constructed ApplicationInfo has an empty bundleName.
    info.baseApplicationInfo_->bundleName = "com.example.printdriver";
    info.baseBundleInfo_->name = "com.example.printdriver";
    info.baseBundleInfo_->versionName = "1.2.3";
    info.baseBundleInfo_->versionCode = PRINT_DRIVER_TEST_VERSION_CODE;
    info.baseBundleInfo_->signatureInfo.appIdentifier = "appIdentifier123";
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "driver_module";
    RequestPermission permission;
    permission.name = "ohos.permission.PRINT_JOB";
    BundlePermissions bundlePermissions;
    bundlePermissions.AddPermission(permission);
    moduleInfo.bundlePermissions = bundlePermissions;
    info.innerModuleInfos_["driver_module"] = moduleInfo;
    info.currentPackage_ = "driver_module";

    InnerExtensionInfo extInfo;
    extInfo.type = ExtensionAbilityType::DRIVER;
    extInfo.moduleName = "driver_module";
    Metadata meta;
    meta.name = "cupsFilter";
    meta.resource = "libs/libprint.so";
    meta.value = "/system/lib/";
    extInfo.metadata = {meta};
    info.baseExtensionInfos_["extPrint"] = extInfo;
    return info;
}
}  // namespace

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::AppExecFwk;

class BmsDriverInstallerTest : public testing::Test {
public:
    void TearDown() override
    {
        OHOS::AppExecFwk::PrintDriverCheckMock::Reset();
    }
};

// === CreateDriverSoDestinedDir ===

TEST_F(BmsDriverInstallerTest, CreateDriverSoDestinedDir_EmptyBundleName)
{
    DriverInstaller installer;
    std::string result = installer.CreateDriverSoDestinedDir("", "module", "file", "/dest", false);
    EXPECT_TRUE(result.empty());
}

TEST_F(BmsDriverInstallerTest, CreateDriverSoDestinedDir_EmptyModuleName)
{
    DriverInstaller installer;
    std::string result = installer.CreateDriverSoDestinedDir("bundle", "", "file", "/dest", false);
    EXPECT_TRUE(result.empty());
}

TEST_F(BmsDriverInstallerTest, CreateDriverSoDestinedDir_EmptyFileName)
{
    DriverInstaller installer;
    std::string result = installer.CreateDriverSoDestinedDir("bundle", "module", "", "/dest", false);
    EXPECT_TRUE(result.empty());
}

TEST_F(BmsDriverInstallerTest, CreateDriverSoDestinedDir_EmptyDestinedDir)
{
    DriverInstaller installer;
    std::string result = installer.CreateDriverSoDestinedDir("bundle", "module", "file", "", false);
    EXPECT_TRUE(result.empty());
}

TEST_F(BmsDriverInstallerTest, CreateDriverSoDestinedDir_DotDotInDestinedDir)
{
    DriverInstaller installer;
    std::string result = installer.CreateDriverSoDestinedDir("bundle", "module", "file", "/dest/../etc", false);
    EXPECT_TRUE(result.empty());
}

TEST_F(BmsDriverInstallerTest, CreateDriverSoDestinedDir_IsModuleExisted_True)
{
    DriverInstaller installer;
    std::string result = installer.CreateDriverSoDestinedDir("bundle", "module", "file", "/dest/", true);
    EXPECT_FALSE(result.empty());
    // Should contain TEMP_PREFIX "temp_"
    EXPECT_NE(result.find("temp_"), std::string::npos);
}

TEST_F(BmsDriverInstallerTest, CreateDriverSoDestinedDir_IsModuleExisted_False)
{
    DriverInstaller installer;
    std::string result = installer.CreateDriverSoDestinedDir("bundle", "module", "file", "/dest/", false);
    EXPECT_FALSE(result.empty());
    // Should NOT contain TEMP_PREFIX
    EXPECT_EQ(result.find("temp_"), std::string::npos);
}

TEST_F(BmsDriverInstallerTest, CreateDriverSoDestinedDir_NoTrailingSeparator)
{
    DriverInstaller installer;
    std::string result = installer.CreateDriverSoDestinedDir("bundle", "module", "file", "/dest", false);
    EXPECT_FALSE(result.empty());
    // Should have appended separator
    EXPECT_NE(result.find("/"), std::string::npos);
}

TEST_F(BmsDriverInstallerTest, CreateDriverSoDestinedDir_WithTrailingSeparator)
{
    DriverInstaller installer;
    std::string result = installer.CreateDriverSoDestinedDir("bundle", "module", "file", "/dest/", false);
    EXPECT_FALSE(result.empty());
}

// === FilterDriverSoFile ===

TEST_F(BmsDriverInstallerTest, FilterDriverSoFile_MetadataNotInProperties)
{
    DriverInstaller installer;
    InnerBundleInfo info;
    Metadata meta;
    meta.name = "unknownProperty";
    meta.resource = "libs/test.so";
    meta.value = "/system/lib/";
    std::unordered_multimap<std::string, std::string> dirMap;
    ErrCode ret = installer.FilterDriverSoFile(info, meta, dirMap, false);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_TRUE(dirMap.empty());
}

TEST_F(BmsDriverInstallerTest, FilterDriverSoFile_RelativePathInOriginalDir)
{
    DriverInstaller installer;
    InnerBundleInfo info;
    Metadata meta;
    meta.name = "cupsFilter";
    meta.resource = "../test.so";
    meta.value = "/system/lib/";
    std::unordered_multimap<std::string, std::string> dirMap;
    ErrCode ret = installer.FilterDriverSoFile(info, meta, dirMap, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

TEST_F(BmsDriverInstallerTest, FilterDriverSoFile_RelativePathInDestinedDir)
{
    DriverInstaller installer;
    InnerBundleInfo info;
    Metadata meta;
    meta.name = "cupsFilter";
    meta.resource = "libs/test.so";
    meta.value = "/system/../lib/";
    std::unordered_multimap<std::string, std::string> dirMap;
    ErrCode ret = installer.FilterDriverSoFile(info, meta, dirMap, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

TEST_F(BmsDriverInstallerTest, FilterDriverSoFile_EmptyOriginalDirVec)
{
    DriverInstaller installer;
    InnerBundleInfo info;
    Metadata meta;
    meta.name = "cupsFilter";
    meta.resource = "";
    meta.value = "/system/lib/";
    std::unordered_multimap<std::string, std::string> dirMap;
    ErrCode ret = installer.FilterDriverSoFile(info, meta, dirMap, false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_INVALID);
}

TEST_F(BmsDriverInstallerTest, FilterDriverSoFile_ValidMetadata)
{
    DriverInstaller installer;
    InnerBundleInfo info;
    // Set up bundle name and current module package for info
    info.baseBundleInfo_ = std::make_shared<BundleInfo>();
    info.baseBundleInfo_->name = "com.test.driver";
    InnerModuleInfo moduleInfo;
    moduleInfo.moduleName = "driver_module";
    info.innerModuleInfos_["driver_module"] = moduleInfo;
    info.currentPackage_ = "driver_module";

    Metadata meta;
    meta.name = "cupsFilter";
    meta.resource = "libs/test.so";
    meta.value = "/system/lib/";
    std::unordered_multimap<std::string, std::string> dirMap;
    ErrCode ret = installer.FilterDriverSoFile(info, meta, dirMap, false);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(dirMap.size(), 1u);
}

// === CopyAllDriverFile ===

TEST_F(BmsDriverInstallerTest, CopyAllDriverFile_EmptyNewInfos)
{
    DriverInstaller installer;
    InnerBundleInfo oldInfo;
    std::unordered_map<std::string, InnerBundleInfo> newInfos;
    ErrCode ret = installer.CopyAllDriverFile(newInfos, oldInfo);
    EXPECT_EQ(ret, ERR_OK);
}

// === RemoveDriverSoFile ===

TEST_F(BmsDriverInstallerTest, RemoveDriverSoFile_EmptyModuleName_NoCrash)
{
    DriverInstaller installer;
    InnerBundleInfo info;
    // Should not crash with empty moduleName - iterates all extensions
    EXPECT_NO_THROW(installer.RemoveDriverSoFile(info, "", false));
    // No assertion needed - just checking no crash
}

TEST_F(BmsDriverInstallerTest, RemoveDriverSoFile_NonDriverExtension_Skipped)
{
    DriverInstaller installer;
    InnerBundleInfo info;
    InnerExtensionInfo extInfo;
    extInfo.type = ExtensionAbilityType::FORM;  // Not DRIVER
    extInfo.moduleName = "module";
    info.baseExtensionInfos_["ext1"] = extInfo;
    // Should skip non-DRIVER extensions without crash
    EXPECT_NO_THROW(installer.RemoveDriverSoFile(info, "module", false));
}

// === CopyDriverSoFile ===

TEST_F(BmsDriverInstallerTest, CopyDriverSoFile_NoDriverMetadata_ErrOk)
{
    DriverInstaller installer;
    InnerBundleInfo info;
    info.baseBundleInfo_ = std::make_shared<BundleInfo>();
    info.baseBundleInfo_->name = "com.example.nodriver";
    ErrCode ret = installer.CopyDriverSoFile(info, "srcPath", false);
    EXPECT_EQ(ret, ERR_OK);
}

TEST_F(BmsDriverInstallerTest, CopyDriverSoFile_PrintDriverDeniedByCheck)
{
    OHOS::AppExecFwk::PrintDriverCheckMock::SetMockResult(-1);
    DriverInstaller installer;
    InnerBundleInfo info = MakePrintDriverBundleInfo();
    ErrCode ret = installer.CopyDriverSoFile(info, "srcPath", false);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
}

TEST_F(BmsDriverInstallerTest, CheckDriverInstallAllowedByPrint_MockAllowed)
{
    OHOS::AppExecFwk::PrintDriverCheckMock::SetMockResult(1);
    DriverInstaller installer;
    InnerBundleInfo info = MakePrintDriverBundleInfo();
    ErrCode ret = installer.CheckDriverInstallAllowedByPrint(info);
    EXPECT_EQ(ret, ERR_OK);
}

TEST_F(BmsDriverInstallerTest, CheckDriverInstallAllowedByPrint_MockDenied)
{
    OHOS::AppExecFwk::PrintDriverCheckMock::SetMockResult(-1);
    DriverInstaller installer;
    InnerBundleInfo info = MakePrintDriverBundleInfo();
    ErrCode ret = installer.CheckDriverInstallAllowedByPrint(info);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_GRANT_REQUEST_PERMISSIONS_FAILED);
    auto driverInfo = OHOS::AppExecFwk::PrintDriverCheckMock::GetLastDriverInfo();
    EXPECT_EQ(driverInfo.bundleName, "com.example.printdriver");
    EXPECT_EQ(driverInfo.appIdentifier, "appIdentifier123");
    EXPECT_EQ(driverInfo.versionName, "1.2.3");
    EXPECT_EQ(driverInfo.versionCode, PRINT_DRIVER_TEST_VERSION_CODE);
    ASSERT_EQ(driverInfo.permissions.size(), static_cast<size_t>(1));
    EXPECT_EQ(driverInfo.permissions[0], "ohos.permission.PRINT_JOB");
}

TEST_F(BmsDriverInstallerTest, CheckDriverInstallAllowedByPrint_HandleCached_SecondCallSkipsDlopen)
{
    OHOS::AppExecFwk::PrintDriverCheckMock::SetMockResult(1);
    DriverInstaller installer;
    InnerBundleInfo info = MakePrintDriverBundleInfo();
    ErrCode ret = installer.CheckDriverInstallAllowedByPrint(info);
    EXPECT_EQ(ret, ERR_OK);
    ret = installer.CheckDriverInstallAllowedByPrint(info);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(OHOS::AppExecFwk::PrintDriverCheckMock::GetCheckCallCount(), EXPECTED_CHECK_CALL_COUNT);
    EXPECT_EQ(OHOS::AppExecFwk::PrintDriverCheckMock::GetDlopenCount(), 1);
}

TEST_F(BmsDriverInstallerTest, CheckDriverInstallAllowedByPrint_SymbolMissing_AllowedByDefault)
{
    OHOS::AppExecFwk::PrintDriverCheckMock::SetDlMode(OHOS::AppExecFwk::PrintDriverCheckMock::DlMode::MISSING_SYMBOL);
    DriverInstaller installer;
    InnerBundleInfo info = MakePrintDriverBundleInfo();
    ErrCode ret = installer.CheckDriverInstallAllowedByPrint(info);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_EQ(OHOS::AppExecFwk::PrintDriverCheckMock::GetDlopenCount(), 1);
    EXPECT_EQ(OHOS::AppExecFwk::PrintDriverCheckMock::GetCheckCallCount(), 0);
}

TEST_F(BmsDriverInstallerTest, CheckDriverInstallAllowedByPrint_Unavailable_AllowedByDefault)
{
    OHOS::AppExecFwk::PrintDriverCheckMock::SetDlMode(OHOS::AppExecFwk::PrintDriverCheckMock::DlMode::FAIL);
    DriverInstaller installer;
    InnerBundleInfo info = MakePrintDriverBundleInfo();
    ErrCode ret = installer.CheckDriverInstallAllowedByPrint(info);
    EXPECT_EQ(ret, ERR_OK);
}

// === IsPrintOrScanDriver (gate predicate deciding whether the print check runs) ===

TEST_F(BmsDriverInstallerTest, IsPrintOrScanDriver_PrintMetadata_True)
{
    InnerBundleInfo info = MakePrintDriverBundleInfo();
    EXPECT_TRUE(IsPrintOrScanDriver(info));
}

TEST_F(BmsDriverInstallerTest, IsPrintOrScanDriver_NonPrintDriver_False)
{
    InnerBundleInfo info;
    info.baseBundleInfo_ = std::make_shared<BundleInfo>();
    info.baseBundleInfo_->name = "com.example.koDriver";
    InnerExtensionInfo extInfo;
    extInfo.type = ExtensionAbilityType::DRIVER;
    extInfo.moduleName = "driver_module";
    Metadata meta;
    // "externalDriverSource" is not in the print/scan property list -> not a print/scan driver.
    meta.name = "externalDriverSource";
    meta.resource = "resources/rawfile/driver.ko";
    extInfo.metadata = {meta};
    info.baseExtensionInfos_["extKo"] = extInfo;
    EXPECT_FALSE(IsPrintOrScanDriver(info));

    // Non-driver extension carrying print metadata must also report false.
    InnerBundleInfo info2;
    info2.baseBundleInfo_ = std::make_shared<BundleInfo>();
    info2.baseBundleInfo_->name = "com.example.notdriver";
    InnerExtensionInfo extInfo2;
    extInfo2.type = ExtensionAbilityType::FORM;
    extInfo2.moduleName = "module";
    Metadata meta2;
    meta2.name = "cupsFilter";
    extInfo2.metadata = {meta2};
    info2.baseExtensionInfos_["extForm"] = extInfo2;
    EXPECT_FALSE(IsPrintOrScanDriver(info2));
}
