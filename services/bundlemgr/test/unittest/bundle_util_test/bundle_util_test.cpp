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

#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <unistd.h>
#include <vector>
#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include <libxml/globals.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xmlstring.h>

#include "bundle_file_util.h"
#include "bundle_service_constants.h"
#include "bundle_util.h"
#ifdef CONFIG_POLOCY_ENABLE
#include "config_policy_utils.h"
#endif
#include "file_ex.h"
#include "elf.h"
#define private public
#include "histogram_util.h"
#undef private
#include "parameters.h"
#include "scope_guard.h"
#include "xml_util.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace AppExecFwk {
namespace {
char g_cfgErrorName[] { "\0" };
const char* DISPLAY_MANAGER_CONFIG_PATH_DEFAULT = "/sys_prod/etc/window/resources/display_manager_config.xml";
const char* APPLIST_WHITELIST_DIR_DEFAULT = "/sys_prod/etc/user_center/";
const std::string TEST_FILE_PATH = "/data/local/tmp/test_elf_file";
}
}  // namespace

class BundleUtilTest : public testing::Test {
public:
    void SetUp() override
    {
        tempFile = "/data/local/tmp/orphan_nodes_info";
        std::ofstream file(tempFile);
        file << "10 20";
        file.close();
    }
    void TearDown() override
    {
        std::remove(tempFile.c_str());
        std::remove(TEST_FILE_PATH.c_str());
    }
    bool MakeTestDisPlayManagerConfigFile(const std::string &path);
    bool MakeTestWhiteListConfigFile(const std::string &path);
    std::string tempFile;
};

bool BundleUtilTest::MakeTestDisPlayManagerConfigFile(const std::string &path)
{
    xmlDocPtr doc = xmlNewDoc(BAD_CAST("1.0"));
    xmlNodePtr root_node = xmlNewNode(nullptr, BAD_CAST("Configs"));
    xmlDocSetRootElement(doc, root_node);
    xmlNodePtr displays_node = xmlNewChild(root_node, nullptr, BAD_CAST("displays"), nullptr);
    xmlNewChild(root_node, nullptr, BAD_CAST("errorNode"), nullptr);
    xmlNodePtr errorNode = xmlNewChild(root_node, nullptr, BAD_CAST("errorNode"), nullptr);
    errorNode->type = XML_COMMENT_NODE;
    xmlNodePtr display_node = xmlNewChild(displays_node, nullptr, BAD_CAST("display"), nullptr);
    xmlNewChild(display_node, nullptr, BAD_CAST("physicalId"), BAD_CAST("1"));
    xmlNewChild(display_node, nullptr, BAD_CAST("logicalId"), BAD_CAST("1"));
    xmlNewChild(display_node, nullptr, BAD_CAST("name"), BAD_CAST("testName"));
    auto ret = xmlSaveFormatFileEnc(path.c_str(), doc, "UTF-8", 1);
    xmlFreeDoc(doc);
    if (ret == -1) {
        return false;
    } else {
        return true;
    }
}

bool BundleUtilTest::MakeTestWhiteListConfigFile(const std::string &path)
{
    xmlDocPtr doc = xmlNewDoc(BAD_CAST("1.0"));
    xmlNodePtr root_node = xmlNewNode(nullptr, BAD_CAST("AppList"));
    xmlDocSetRootElement(doc, root_node);
    xmlNodePtr allowedNode = xmlNewChild(root_node, nullptr, BAD_CAST("allowed"), nullptr);
    xmlNewProp(allowedNode, BAD_CAST("name"), BAD_CAST("com.test.test"));
    auto ret = xmlSaveFormatFileEnc(path.c_str(), doc, "UTF-8", 1);
    xmlFreeDoc(doc);
    if (ret == -1) {
        return false;
    } else {
        return true;
    }
}

static const unsigned char TEST_ZIP_DATA[] = {
    0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x76, 0x5b, 0xb0, 0x5c, 0xfd, 0x04,
    0xc6, 0x54, 0x13, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x66, 0x69,
    0x6c, 0x65, 0x31, 0x2e, 0x68, 0x61, 0x70, 0x74, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x68,
    0x61, 0x70, 0x20, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x50, 0x4b, 0x03, 0x04, 0x14, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x76, 0x5b, 0xb0, 0x5c, 0x28, 0x55, 0x9d, 0x77, 0x13, 0x00, 0x00, 0x00,
    0x13, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x66, 0x69, 0x6c, 0x65, 0x32, 0x2e, 0x68, 0x73,
    0x70, 0x74, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x68, 0x73, 0x70, 0x20, 0x63, 0x6f, 0x6e,
    0x74, 0x65, 0x6e, 0x74, 0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x76, 0x5b,
    0xb0, 0x5c, 0xdf, 0xa9, 0x7d, 0x76, 0x13, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x09, 0x00,
    0x00, 0x00, 0x66, 0x69, 0x6c, 0x65, 0x33, 0x2e, 0x74, 0x78, 0x74, 0x74, 0x68, 0x69, 0x73, 0x20,
    0x69, 0x73, 0x20, 0x74, 0x78, 0x74, 0x20, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x50, 0x4b,
    0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x76, 0x5b, 0xb0, 0x5c, 0xcb, 0xef, 0xd8, 0x07,
    0x11, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x70, 0x61, 0x63, 0x6b,
    0x2e, 0x69, 0x6e, 0x66, 0x6f, 0x74, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x70, 0x61, 0x63,
    0x6b, 0x20, 0x69, 0x6e, 0x66, 0x6f, 0x50, 0x4b, 0x01, 0x02, 0x14, 0x00, 0x14, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x76, 0x5b, 0xb0, 0x5c, 0xfd, 0x04, 0xc6, 0x54, 0x13, 0x00, 0x00, 0x00, 0x13, 0x00,
    0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x66, 0x69, 0x6c, 0x65, 0x31, 0x2e, 0x68, 0x61, 0x70, 0x50, 0x4b, 0x01,
    0x02, 0x14, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x76, 0x5b, 0xb0, 0x5c, 0x28, 0x55, 0x9d,
    0x77, 0x13, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x01, 0x3a, 0x00, 0x00, 0x00, 0x66, 0x69, 0x6c, 0x65, 0x32,
    0x2e, 0x68, 0x73, 0x70, 0x50, 0x4b, 0x01, 0x02, 0x14, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x76, 0x5b, 0xb0, 0x5c, 0xdf, 0xa9, 0x7d, 0x76, 0x13, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00,
    0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x01, 0x74, 0x00,
    0x00, 0x00, 0x66, 0x69, 0x6c, 0x65, 0x33, 0x2e, 0x74, 0x78, 0x74, 0x50, 0x4b, 0x01, 0x02, 0x14,
    0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x76, 0x5b, 0xb0, 0x5c, 0xcb, 0xef, 0xd8, 0x07, 0x11,
    0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x80, 0x01, 0xae, 0x00, 0x00, 0x00, 0x70, 0x61, 0x63, 0x6b, 0x2e, 0x69, 0x6e,
    0x66, 0x6f, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x04, 0x00, 0xdc, 0x00,
    0x00, 0x00, 0xe6, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const size_t TEST_ZIP_DATA_LEN = sizeof(TEST_ZIP_DATA);

static const unsigned char TEST_EMPTY_ZIP_DATA[] = {
    0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const size_t TEST_EMPTY_ZIP_DATA_LEN = sizeof(TEST_EMPTY_ZIP_DATA);

static const unsigned char TEST_SUBDIR_ZIP_DATA[] = {
    0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x86, 0x5b, 0xb0, 0x5c, 0xfd, 0x04,
    0xc6, 0x54, 0x13, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x73, 0x75,
    0x62, 0x64, 0x69, 0x72, 0x2f, 0x66, 0x69, 0x6c, 0x65, 0x31, 0x2e, 0x68, 0x61, 0x70, 0x74, 0x68,
    0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x68, 0x61, 0x70, 0x20, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e,
    0x74, 0x50, 0x4b, 0x01, 0x02, 0x14, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x86, 0x5b, 0xb0,
    0x5c, 0xfd, 0x04, 0xc6, 0x54, 0x13, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x01, 0x00, 0x00, 0x00, 0x00, 0x73,
    0x75, 0x62, 0x64, 0x69, 0x72, 0x2f, 0x66, 0x69, 0x6c, 0x65, 0x31, 0x2e, 0x68, 0x61, 0x70, 0x50,
    0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x3e, 0x00, 0x00, 0x00, 0x41,
    0x00, 0x00, 0x00, 0x00, 0x00,
};
static const size_t TEST_SUBDIR_ZIP_DATA_LEN = sizeof(TEST_SUBDIR_ZIP_DATA);

static bool WriteEmbeddedFile(const std::string &path, const unsigned char *data, size_t len)
{
    std::ofstream ofs(path, std::ios::binary);
    if (!ofs) {
        return false;
    }
    ofs.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
    return ofs.good();
}

static const std::string TEST_APP_FILE_PATH = "/data/local/tmp/test_valid.app";
static const std::string TEST_ZIP_FILE_PATH = "/data/local/tmp/test_util.zip";
static const std::string TEST_OUT_DIR_PATH = "/data/local/tmp/test_util_out";

/**
 * @tc.number: GetOrphanNodes_FileNotExists
 * @tc.name: test the GetOrphanNodes_FileNotExists.
 * @tc.desc: test the GetOrphanNodes_FileNotExists.
 */
HWTEST_F(BundleUtilTest, GetOrphanNodes_FileNotExists, TestSize.Level2)
{
    std::vector<int64_t> numbers;
    EXPECT_FALSE(BundleUtil::GetOrphanNodes("/notexist/file", numbers));
}

/**
 * @tc.number: GetOrphanNodes_FileEmpty
 * @tc.name: test the GetOrphanNodes_FileEmpty.
 * @tc.desc: test the GetOrphanNodes_FileEmpty.
 */
HWTEST_F(BundleUtilTest, GetOrphanNodes_FileEmpty, TestSize.Level2)
{
    std::ofstream file(tempFile);
    file.close();
    std::vector<int64_t> numbers;
    EXPECT_FALSE(BundleUtil::GetOrphanNodes(tempFile, numbers));
}

/**
 * @tc.number: GetOrphanNodes_FileTooBig
 * @tc.name: test the GetOrphanNodes_FileTooBig.
 * @tc.desc: test the GetOrphanNodes_FileTooBig.
 */
HWTEST_F(BundleUtilTest, GetOrphanNodes_FileTooBig, TestSize.Level2)
{
    std::ofstream file(tempFile);
    for (int i = 0; i < (1024 * 1024 + 1); ++i) {
        file << "1 ";
    }
    file.close();
    std::vector<int64_t> numbers;
    EXPECT_FALSE(BundleUtil::GetOrphanNodes(tempFile, numbers));
}

/**
 * @tc.number: GetOrphanNodes_FileDataInsufficient
 * @tc.name: test the GetOrphanNodes_FileDataInsufficient.
 * @tc.desc: test the GetOrphanNodes_FileDataInsufficient.
 */
HWTEST_F(BundleUtilTest, GetOrphanNodes_FileDataInsufficient, TestSize.Level2)
{
    std::ofstream file(tempFile);
    file << "10";
    file.close();
    std::vector<int64_t> numbers;
    EXPECT_FALSE(BundleUtil::GetOrphanNodes(tempFile, numbers));
}

/**
 * @tc.number: GetOrphanNodes_FileDataValid
 * @tc.name: test the GetOrphanNodes_FileDataValid.
 * @tc.desc: test the GetOrphanNodes_FileDataValid.
 */
HWTEST_F(BundleUtilTest, GetOrphanNodes_FileDataValid, TestSize.Level2)
{
    std::ofstream file(tempFile);
    file << "10 20";
    file.close();
    std::vector<int64_t> numbers;
    EXPECT_TRUE(BundleUtil::GetOrphanNodes(tempFile, numbers));
    EXPECT_EQ(numbers.size(), 2);
    EXPECT_EQ(numbers[0], 10);
    EXPECT_EQ(numbers[1], 20);
}

/**
 * @tc.number: GetWhiteListPathByDisplayNameTest
 * @tc.name: test the GetWhiteListPathByDisplayName.
 * @tc.desc: test the GetWhiteListPathByDisplayName.
 */
HWTEST_F(BundleUtilTest, GetWhiteListPathByDisplayNameTest, TestSize.Level2)
{
    std::string displayName = "displayName";
    std::string displayNameDefaultPath = std::string(APPLIST_WHITELIST_DIR_DEFAULT) + "applist"
        + std::string(ServiceConstants::UNDER_LINE) + displayName + std::string(ServiceConstants::XML_FILE_SUFFIX);
#ifdef CONFIG_POLOCY_ENABLE
    ConfigPolicyUtilsMock cfgPolicyUtils;
    cfgPolicyUtils.whiteListConfigPath = nullptr;
    auto path = XmlUtil::GetWhiteListPathByDisplayName(displayName);
    EXPECT_EQ(path, displayNameDefaultPath);

    cfgPolicyUtils.whiteListConfigPath = g_cfgErrorName;
    path = XmlUtil::GetWhiteListPathByDisplayName(displayName);
    EXPECT_EQ(path, displayNameDefaultPath);

    std::string overLengthStr(257, 'c');
    cfgPolicyUtils.whiteListConfigPath = overLengthStr.data();
    path = XmlUtil::GetWhiteListPathByDisplayName(displayName);
    EXPECT_EQ(path, displayNameDefaultPath);

    std::string ansStr = "abc";
    cfgPolicyUtils.whiteListConfigPath = ansStr.data();
    path = XmlUtil::GetWhiteListPathByDisplayName(displayName);
    EXPECT_EQ(path, ansStr);
#else
    auto path = XmlUtil::GetWhiteListPathByDisplayName(displayName);
    EXPECT_EQ(path, displayNameDefaultPath);
#endif
}

/**
 * @tc.number: GetDisplayManagerConfigPathTest
 * @tc.name: test the GetDisplayManagerConfigPath.
 * @tc.desc: test the GetDisplayManagerConfigPath.
 */
HWTEST_F(BundleUtilTest, GetDisplayManagerConfigPathTest, TestSize.Level2)
{
#ifdef CONFIG_POLOCY_ENABLE
    ConfigPolicyUtilsMock cfgPolicyUtils;
    cfgPolicyUtils.displayManagerConfigPath = nullptr;
    auto path = XmlUtil::GetDisplayManagerConfigPath();
    EXPECT_EQ(path, DISPLAY_MANAGER_CONFIG_PATH_DEFAULT);

    cfgPolicyUtils.displayManagerConfigPath = g_cfgErrorName;
    path = XmlUtil::GetDisplayManagerConfigPath();
    EXPECT_EQ(path, DISPLAY_MANAGER_CONFIG_PATH_DEFAULT);

    std::string overLengthStr(257, 'c');
    cfgPolicyUtils.displayManagerConfigPath = overLengthStr.data();
    path = XmlUtil::GetDisplayManagerConfigPath();
    EXPECT_EQ(path, DISPLAY_MANAGER_CONFIG_PATH_DEFAULT);

    std::string ansStr = "abc";
    cfgPolicyUtils.displayManagerConfigPath = ansStr.data();
    path = XmlUtil::GetDisplayManagerConfigPath();
    EXPECT_EQ(path, ansStr);
#else
    auto path = XmlUtil::GetDisplayManagerConfigPath();
    EXPECT_EQ(path, DISPLAY_MANAGER_CONFIG_PATH_DEFAULT);
#endif
}

/**
 * @tc.number: GetDisplaysMapFromConfigXmlTest
 * @tc.name: test the GetDisplaysMapFromConfigXml.
 * @tc.desc: test the GetDisplaysMapFromConfigXml.
 */
HWTEST_F(BundleUtilTest, GetDisplaysMapFromConfigXmlTest, TestSize.Level2)
{
#ifdef CONFIG_POLOCY_ENABLE
    std::string errorNamePath = "/data/test/ErrorName.xml";
    ConfigPolicyUtilsMock cfgPolicyUtils;
    cfgPolicyUtils.displayManagerConfigPath = errorNamePath.data();
    std::unordered_map<std::string, uint64_t> displaysMap;
    auto res = XmlUtil::GetDisplaysMapFromConfigXml(displaysMap);
    EXPECT_FALSE(res);
    EXPECT_TRUE(displaysMap.empty());

    xmlDocPtr doc = xmlNewDoc(BAD_CAST("1.0"));
    xmlNodePtr root_node = xmlNewNode(nullptr, BAD_CAST("ErrorName"));
    xmlDocSetRootElement(doc, root_node);
    auto ret = xmlSaveFormatFileEnc(errorNamePath.c_str(), doc, "UTF-8", 1);
    xmlFreeDoc(doc);
    EXPECT_TRUE(ret);
    res = XmlUtil::GetDisplaysMapFromConfigXml(displaysMap);
    EXPECT_FALSE(res);
    EXPECT_TRUE(displaysMap.empty());
    BundleUtil::DeleteDir(errorNamePath);

    std::string path = "/data/test/display_manager_config.xml";
    cfgPolicyUtils.displayManagerConfigPath = path.data();
    EXPECT_TRUE(MakeTestDisPlayManagerConfigFile(path));
    res = XmlUtil::GetDisplaysMapFromConfigXml(displaysMap);
    EXPECT_TRUE(res);
    EXPECT_FALSE(displaysMap.empty());
    BundleUtil::DeleteDir(path);
#else
    std::unordered_map<std::string, uint64_t> displaysMap;
    auto res = XmlUtil::GetDisplaysMapFromConfigXml(displaysMap);
    EXPECT_TRUE(res);
#endif
}

/**
 * @tc.number: PatchReadWhiteListXmlTest_0001
 * @tc.name: test the PatchReadWhiteListXml.
 * @tc.desc: test the PatchReadWhiteListXml.
 */
HWTEST_F(BundleUtilTest, PatchReadWhiteListXmlTest_0001, TestSize.Level2)
{
#ifdef CONFIG_POLOCY_ENABLE
    std::unordered_map<uint64_t, std::vector<std::string>> logicalIdWhiteListMap;
    ConfigPolicyUtilsMock cfgPolicyUtils;
    std::string emptyConfigsPath = "/data/test/EmptyConfigs.xml";
    cfgPolicyUtils.whiteListConfigPath = emptyConfigsPath.data();
    auto res = XmlUtil::PatchReadWhiteListXml(logicalIdWhiteListMap);
    EXPECT_FALSE(res);
    EXPECT_TRUE(logicalIdWhiteListMap.empty());

    xmlDocPtr doc = xmlNewDoc(BAD_CAST("1.0"));
    xmlNodePtr root_node = xmlNewNode(nullptr, BAD_CAST("Configs"));
    xmlDocSetRootElement(doc, root_node);
    auto ret = xmlSaveFormatFileEnc(emptyConfigsPath.c_str(), doc, "UTF-8", 1);
    xmlFreeDoc(doc);
    EXPECT_TRUE(ret);
    res = XmlUtil::PatchReadWhiteListXml(logicalIdWhiteListMap);
    EXPECT_FALSE(res);
    EXPECT_TRUE(logicalIdWhiteListMap.empty());
    BundleUtil::DeleteDir(emptyConfigsPath);
#else
    std::unordered_map<uint64_t, std::vector<std::string>> logicalIdWhiteListMap;
    auto res = XmlUtil::PatchReadWhiteListXml(logicalIdWhiteListMap);
    EXPECT_FALSE(res);
#endif
}

/**
 * @tc.number: PatchReadWhiteListXmlTest_0002
 * @tc.name: test the PatchReadWhiteListXml.
 * @tc.desc: test the PatchReadWhiteListXml.
 */
HWTEST_F(BundleUtilTest, PatchReadWhiteListXmlTest_0002, TestSize.Level2)
{
#ifdef CONFIG_POLOCY_ENABLE
    std::unordered_map<uint64_t, std::vector<std::string>> logicalIdWhiteListMap;
    ConfigPolicyUtilsMock cfgPolicyUtils;

    std::string displayConfigsPath = "/data/test/display_manager_config.xml";
    std::string whiteListPath = "/data/test/applist_testName.xml";
    cfgPolicyUtils.displayManagerConfigPath = displayConfigsPath.data();
    cfgPolicyUtils.whiteListConfigPath = whiteListPath.data();
    EXPECT_TRUE(MakeTestDisPlayManagerConfigFile(displayConfigsPath));
    std::ofstream emptyFile(whiteListPath);
    emptyFile.close();
    auto res = XmlUtil::PatchReadWhiteListXml(logicalIdWhiteListMap);
    EXPECT_TRUE(res);
    EXPECT_FALSE(logicalIdWhiteListMap.empty());
    BundleUtil::DeleteDir(whiteListPath);
    logicalIdWhiteListMap.clear();

    xmlDocPtr doc = xmlNewDoc(BAD_CAST("1.0"));
    xmlNodePtr root_node = xmlNewNode(nullptr, BAD_CAST("ErrorName"));
    xmlDocSetRootElement(doc, root_node);
    auto ret = xmlSaveFormatFileEnc(whiteListPath.c_str(), doc, "UTF-8", 1);
    xmlFreeDoc(doc);
    EXPECT_TRUE(ret);
    res = XmlUtil::PatchReadWhiteListXml(logicalIdWhiteListMap);
    EXPECT_FALSE(res);
    EXPECT_TRUE(logicalIdWhiteListMap.empty());
    BundleUtil::DeleteDir(whiteListPath);

    EXPECT_TRUE(MakeTestWhiteListConfigFile(whiteListPath));
    res = XmlUtil::PatchReadWhiteListXml(logicalIdWhiteListMap);
    EXPECT_TRUE(res);
    EXPECT_FALSE(logicalIdWhiteListMap.empty());
    BundleUtil::DeleteDir(displayConfigsPath);
    BundleUtil::DeleteDir(whiteListPath);
#else
    std::unordered_map<uint64_t, std::vector<std::string>> logicalIdWhiteListMap;
    auto res = XmlUtil::PatchReadWhiteListXml(logicalIdWhiteListMap);
    EXPECT_FALSE(res);
#endif
}

/**
 * @tc.number: ParseStrToUllTest
 * @tc.name: test the ParseStrToUll.
 * @tc.desc: test the ParseStrToUll.
 */
HWTEST_F(BundleUtilTest, ParseStrToUllTest, TestSize.Level1)
{
    std::string input = "12345";
    uint64_t result = XmlUtil::ParseStrToUll(input);
    EXPECT_EQ(result, 12345u);

    input = "abc123";
    result = XmlUtil::ParseStrToUll(input);
    EXPECT_EQ(result, 0u);

    input = "123abc";
    result = XmlUtil::ParseStrToUll(input);
    EXPECT_EQ(result, 0u);

    input = "";
    result = XmlUtil::ParseStrToUll(input);
    EXPECT_EQ(result, 0u);

    input = "18446744073709551615";
    result = XmlUtil::ParseStrToUll(input);
    EXPECT_EQ(result, 18446744073709551615ULL);

    input = "18446744073709551616";
    result = XmlUtil::ParseStrToUll(input);
    EXPECT_EQ(result, 0u);

    input = " 123 ";
    result = XmlUtil::ParseStrToUll(input);
    EXPECT_EQ(result, 0u);
}

/**
 * @tc.number: IsValidNode
 * @tc.name: test the IsValidNode.
 * @tc.desc: test the IsValidNode.
 */
HWTEST_F(BundleUtilTest, IsValidNodeTest, TestSize.Level2)
{
    xmlNode emptyNode;
    auto result = XmlUtil::IsValidNode(emptyNode);
    ASSERT_EQ(false, result);

    const xmlChar xmlStringText[] = { 't', 'e', 'x', 't', 0 };
    xmlNode node;
    node.name = xmlStringText;
    node.type = XML_TEXT_NODE;
    result = XmlUtil::IsValidNode(node);
    ASSERT_EQ(true, result);

    node.type = XML_COMMENT_NODE;
    result = XmlUtil::IsValidNode(node);
    ASSERT_EQ(false, result);
}

/**
 * @tc.number: ParseDisplaysMapTest
 * @tc.name: test the ParseDisplaysMapTest.
 * @tc.desc: test the ParseDisplaysMapTest.
 */
HWTEST_F(BundleUtilTest, ParseDisplaysMapTest, TestSize.Level2)
{
    xmlNodePtr displaysNode = xmlNewNode(nullptr, BAD_CAST("displays"));
    xmlNodePtr displayNode = xmlNewChild(displaysNode, nullptr, BAD_CAST("display"), nullptr);
    xmlNewChild(displayNode, nullptr, BAD_CAST("logicalId"), BAD_CAST("201"));
    xmlNewChild(displayNode, nullptr, BAD_CAST("name"), BAD_CAST(""));
    xmlNewChild(displayNode, nullptr, BAD_CAST("dpi"), BAD_CAST("300"));
    xmlNodePtr errorNode = xmlNewChild(displayNode, nullptr, BAD_CAST("errorNode"), BAD_CAST(""));
    errorNode->type = XML_COMMENT_NODE;
    xmlNodePtr emptyContentNode = xmlNewChild(displayNode, nullptr, BAD_CAST("emptyContentNode"), BAD_CAST(""));
    emptyContentNode->type = XML_ENTITY_NODE;
    xmlNodePtr errorDisplayNode = xmlNewChild(displaysNode, nullptr, BAD_CAST("display"), nullptr);
    errorDisplayNode->type = XML_COMMENT_NODE;

    std::unordered_map<std::string, uint64_t> displaysMap;
    XmlUtil::ParseDisplaysMap(displaysNode, displaysMap);
    ASSERT_EQ(displaysMap.size(), 1);
    xmlFreeNode(displaysNode);
}

/**
 * @tc.number: ParseAllowedNodeConfigTest
 * @tc.name: test the ParseAllowedNodeConfigTest.
 * @tc.desc: test the ParseAllowedNodeConfigTest.
 */
HWTEST_F(BundleUtilTest, ParseAllowedNodeConfigTest, TestSize.Level2)
{
    xmlNodePtr appListNode = xmlNewNode(nullptr, BAD_CAST("AppList"));
    xmlNodePtr allowedNode = xmlNewChild(appListNode, nullptr, BAD_CAST("allowed"), nullptr);
    xmlNewProp(allowedNode, BAD_CAST("name"), BAD_CAST("testName"));
    xmlNewChild(appListNode, nullptr, BAD_CAST("allowed"), nullptr);
    xmlNewChild(appListNode, nullptr, BAD_CAST("otherNode"), nullptr);
    xmlNodePtr errorNode = xmlNewChild(appListNode, nullptr, BAD_CAST("errorNode"), BAD_CAST(""));
    errorNode->type = XML_COMMENT_NODE;

    std::vector<std::string> bundleNames;
    XmlUtil::ParseAllowedNodeConfig(appListNode, bundleNames);
    ASSERT_EQ(bundleNames.size(), 1);
    xmlFreeNode(appListNode);
}

/**
 * @tc.number: CheckOrphanNOdeUseRateIsSufficient_Normal
 * @tc.name: test the CheckOrphanNOdeUseRateIsSufficient_Normal.
 * @tc.desc: test the CheckOrphanNOdeUseRateIsSufficient_Normal.
 */
HWTEST_F(BundleUtilTest, CheckOrphanNOdeUseRateIsSufficient_Normal, TestSize.Level2)
{
    EXPECT_TRUE(BundleUtil::CheckOrphanNodeUseRateIsSufficient());
}

/**
 * @tc.number: IsExecutableBinaryFile_001
 * @tc.name: test IsExecutableBinaryFile with empty file
 * @tc.desc: 1. file is empty
 *           2. return false
 */
HWTEST_F(BundleUtilTest, IsExecutableBinaryFile_001, TestSize.Level2)
{
    std::ofstream file(TEST_FILE_PATH);
    file.close();
    EXPECT_FALSE(BundleUtil::IsExecutableBinaryFile(TEST_FILE_PATH));
}

/**
 * @tc.number: IsExecutableBinaryFile_002
 * @tc.name: test IsExecutableBinaryFile with non-ELF file
 * @tc.desc: 1. file content is not ELF format
 *           2. return false
 */
HWTEST_F(BundleUtilTest, IsExecutableBinaryFile_002, TestSize.Level2)
{
    std::ofstream file(TEST_FILE_PATH, std::ios::binary);
    const char *data = "Not an ELF file content";
    file.write(data, strlen(data));
    file.close();
    EXPECT_FALSE(BundleUtil::IsExecutableBinaryFile(TEST_FILE_PATH));
}

/**
 * @tc.number: IsExecutableBinaryFile_003
 * @tc.name: test IsExecutableBinaryFile with invalid ELF class
 * @tc.desc: 1. ELF magic is correct but class is invalid
 *           2. return false
 */
HWTEST_F(BundleUtilTest, IsExecutableBinaryFile_003, TestSize.Level2)
{
    std::ofstream file(TEST_FILE_PATH, std::ios::binary);
    unsigned char data[EI_NIDENT] = {0};
    data[EI_MAG0] = ELFMAG0;
    data[EI_MAG1] = ELFMAG1;
    data[EI_MAG2] = ELFMAG2;
    data[EI_MAG3] = ELFMAG3;
    data[EI_CLASS] = 0;
    file.write(reinterpret_cast<char*>(data), sizeof(data));
    file.close();
    EXPECT_FALSE(BundleUtil::IsExecutableBinaryFile(TEST_FILE_PATH));
}

/**
 * @tc.number: IsExecutableBinaryFile_004
 * @tc.name: test IsExecutableBinaryFile with ELF64 shared library
 * @tc.desc: 1. ELF64 file with ET_DYN type and e_entry=0
 *           2. return false (not executable)
 */
HWTEST_F(BundleUtilTest, IsExecutableBinaryFile_004, TestSize.Level2)
{
    std::ofstream file(TEST_FILE_PATH, std::ios::binary);
    Elf64_Ehdr ehdr = {};
    ehdr.e_ident[EI_MAG0] = ELFMAG0;
    ehdr.e_ident[EI_MAG1] = ELFMAG1;
    ehdr.e_ident[EI_MAG2] = ELFMAG2;
    ehdr.e_ident[EI_MAG3] = ELFMAG3;
    ehdr.e_ident[EI_CLASS] = ELFCLASS64;
    ehdr.e_type = ET_DYN;
    ehdr.e_entry = 0;
    file.write(reinterpret_cast<char*>(&ehdr), sizeof(ehdr));
    file.close();
    EXPECT_FALSE(BundleUtil::IsExecutableBinaryFile(TEST_FILE_PATH));
}

/**
 * @tc.number: IsExecutableBinaryFile_005
 * @tc.name: test IsExecutableBinaryFile with ELF64 executable
 * @tc.desc: 1. ELF64 file with ET_EXEC type
 *           2. return true
 */
HWTEST_F(BundleUtilTest, IsExecutableBinaryFile_005, TestSize.Level2)
{
    std::ofstream file(TEST_FILE_PATH, std::ios::binary);
    Elf64_Ehdr ehdr = {};
    ehdr.e_ident[EI_MAG0] = ELFMAG0;
    ehdr.e_ident[EI_MAG1] = ELFMAG1;
    ehdr.e_ident[EI_MAG2] = ELFMAG2;
    ehdr.e_ident[EI_MAG3] = ELFMAG3;
    ehdr.e_ident[EI_CLASS] = ELFCLASS64;
    ehdr.e_type = ET_EXEC;
    ehdr.e_entry = 0x1000;
    file.write(reinterpret_cast<char*>(&ehdr), sizeof(ehdr));
    file.close();
    EXPECT_TRUE(BundleUtil::IsExecutableBinaryFile(TEST_FILE_PATH));
}

/**
 * @tc.number: IsExecutableBinaryFile_006
 * @tc.name: test IsExecutableBinaryFile with ELF64 PIE executable
 * @tc.desc: 1. ELF64 file with ET_DYN type and e_entry!=0
 *           2. return true
 */
HWTEST_F(BundleUtilTest, IsExecutableBinaryFile_006, TestSize.Level2)
{
    std::ofstream file(TEST_FILE_PATH, std::ios::binary);
    Elf64_Ehdr ehdr = {};
    ehdr.e_ident[EI_MAG0] = ELFMAG0;
    ehdr.e_ident[EI_MAG1] = ELFMAG1;
    ehdr.e_ident[EI_MAG2] = ELFMAG2;
    ehdr.e_ident[EI_MAG3] = ELFMAG3;
    ehdr.e_ident[EI_CLASS] = ELFCLASS64;
    ehdr.e_type = ET_DYN;
    ehdr.e_entry = 0x1000;
    file.write(reinterpret_cast<char*>(&ehdr), sizeof(ehdr));
    file.close();
    EXPECT_TRUE(BundleUtil::IsExecutableBinaryFile(TEST_FILE_PATH));
}

/**
 * @tc.number: IsExecutableBinaryFile_007
 * @tc.name: test IsExecutableBinaryFile with ELF32 executable
 * @tc.desc: 1. ELF32 file with ET_EXEC type
 *           2. return true
 */
HWTEST_F(BundleUtilTest, IsExecutableBinaryFile_007, TestSize.Level2)
{
    std::ofstream file(TEST_FILE_PATH, std::ios::binary);
    Elf32_Ehdr ehdr = {};
    ehdr.e_ident[EI_MAG0] = ELFMAG0;
    ehdr.e_ident[EI_MAG1] = ELFMAG1;
    ehdr.e_ident[EI_MAG2] = ELFMAG2;
    ehdr.e_ident[EI_MAG3] = ELFMAG3;
    ehdr.e_ident[EI_CLASS] = ELFCLASS32;
    ehdr.e_type = ET_EXEC;
    ehdr.e_entry = 0x1000;
    file.write(reinterpret_cast<char*>(&ehdr), sizeof(ehdr));
    file.close();
    EXPECT_TRUE(BundleUtil::IsExecutableBinaryFile(TEST_FILE_PATH));
}

/**
 * @tc.number: IsExecutableBinaryFile_008
 * @tc.name: test IsExecutableBinaryFile with ELF32 PIE executable
 * @tc.desc: 1. ELF32 file with ET_DYN type and e_entry!=0
 *           2. return true
 */
HWTEST_F(BundleUtilTest, IsExecutableBinaryFile_008, TestSize.Level2)
{
    std::ofstream file(TEST_FILE_PATH, std::ios::binary);
    Elf32_Ehdr ehdr = {};
    ehdr.e_ident[EI_MAG0] = ELFMAG0;
    ehdr.e_ident[EI_MAG1] = ELFMAG1;
    ehdr.e_ident[EI_MAG2] = ELFMAG2;
    ehdr.e_ident[EI_MAG3] = ELFMAG3;
    ehdr.e_ident[EI_CLASS] = ELFCLASS32;
    ehdr.e_type = ET_DYN;
    ehdr.e_entry = 0x1000;
    file.write(reinterpret_cast<char*>(&ehdr), sizeof(ehdr));
    file.close();
    EXPECT_TRUE(BundleUtil::IsExecutableBinaryFile(TEST_FILE_PATH));
}

/**
 * @tc.number: CheckAppFilePath_001
 * @tc.name: test CheckAppFilePath with empty path
 * @tc.desc: 1. path is empty
 *           2. return ERR_APPEXECFWK_INSTALL_FILE_PATH_EMPTY
 */
HWTEST_F(BundleUtilTest, CheckAppFilePath_001, TestSize.Level2)
{
    std::string realPath;
    auto ret = BundleUtil::CheckAppFilePath("", realPath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_EMPTY);
}

/**
 * @tc.number: CheckAppFilePath_002
 * @tc.name: test CheckAppFilePath with too long path
 * @tc.desc: 1. path length exceeds PATH_MAX_SIZE
 *           2. return ERR_APPEXECFWK_INSTALL_INVALID_FILE_NAME_SIZE
 */
HWTEST_F(BundleUtilTest, CheckAppFilePath_002, TestSize.Level2)
{
    std::string longPath(ServiceConstants::PATH_MAX_SIZE + 1, 'a');
    longPath += ".app";
    std::string realPath;
    auto ret = BundleUtil::CheckAppFilePath(longPath, realPath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INVALID_FILE_NAME_SIZE);
}

/**
 * @tc.number: CheckAppFilePath_003
 * @tc.name: test CheckAppFilePath with non-app file
 * @tc.desc: 1. file suffix is not .app
 *           2. return ERR_APPEXECFWK_INSTALL_INVALID_HAP_NAME
 */
HWTEST_F(BundleUtilTest, CheckAppFilePath_003, TestSize.Level2)
{
    std::string realPath;
    auto ret = BundleUtil::CheckAppFilePath("/data/local/tmp/test.hap", realPath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_INVALID_HAP_NAME);
}

/**
 * @tc.number: CheckAppFilePath_004
 * @tc.name: test CheckAppFilePath with invalid real path
 * @tc.desc: 1. file does not exist
 *           2. return ERR_APPEXECFWK_INSTALL_FILE_PATH_IS_NOT_REAL
 */
HWTEST_F(BundleUtilTest, CheckAppFilePath_004, TestSize.Level2)
{
    std::string realPath;
    auto ret = BundleUtil::CheckAppFilePath("/data/local/tmp/not_exist_file.app", realPath);
    EXPECT_EQ(ret, ERR_APPEXECFWK_INSTALL_FILE_PATH_IS_NOT_REAL);
}

/**
 * @tc.number: CheckAppFilePath_005
 * @tc.name: test CheckAppFilePath with valid app file
 * @tc.desc: 1. file exists and is valid .app
 *           2. return ERR_OK and real path
 */
HWTEST_F(BundleUtilTest, CheckAppFilePath_005, TestSize.Level2)
{
    EXPECT_TRUE(WriteEmbeddedFile(TEST_APP_FILE_PATH, TEST_ZIP_DATA, TEST_ZIP_DATA_LEN));
    std::string realPath;
    auto ret = BundleUtil::CheckAppFilePath(TEST_APP_FILE_PATH, realPath);
    EXPECT_EQ(ret, ERR_OK);
    EXPECT_FALSE(realPath.empty());
    std::remove(TEST_APP_FILE_PATH.c_str());
}

/**
 * @tc.number: PackageSizeLimit_001
 * @tc.name: Check package size limits for installation and archive query
 * @tc.desc: Verify the install request limit and archive query behavior using sparse files.
 */
HWTEST_F(BundleUtilTest, PackageSizeLimit_001, TestSize.Level2)
{
    constexpr int64_t limit = 200LL * 1024 * 1024 * 1024;
    EXPECT_EQ(BundleFileUtil::GetMaxInstallPackageSize(), limit);

    char hapPath[] = "/data/local/tmp/bms_package_limit_XXXXXX.hap";
    int fd = mkstemps(hapPath, 4);
    ASSERT_GE(fd, 0);
    ScopeGuard cleanupHap([&] {
        close(fd);
        unlink(hapPath);
    });
    std::string realPath;
    ASSERT_EQ(ftruncate(fd, limit), 0);
    EXPECT_EQ(BundleUtil::CheckFilePath(hapPath, realPath), ERR_OK);
    EXPECT_TRUE(BundleFileUtil::CheckFilePath(hapPath, realPath));
    EXPECT_EQ(BundleUtil::CheckFilePath(hapPath, realPath, PackageCheckMode::ARCHIVE_QUERY), ERR_OK);
    ASSERT_EQ(ftruncate(fd, limit + 1), 0);
    EXPECT_EQ(BundleUtil::CheckFilePath(hapPath, realPath), ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE);
    EXPECT_FALSE(BundleFileUtil::CheckFilePath(hapPath, realPath));
    EXPECT_EQ(BundleUtil::CheckFilePath(hapPath, realPath, PackageCheckMode::ARCHIVE_QUERY), ERR_OK);

    char appPath[] = "/data/local/tmp/bms_package_limit_XXXXXX.app";
    int appFd = mkstemps(appPath, 4);
    ASSERT_GE(appFd, 0);
    ScopeGuard cleanupApp([&] {
        close(appFd);
        unlink(appPath);
    });
    ASSERT_EQ(ftruncate(appFd, limit), 0);
    EXPECT_EQ(BundleUtil::CheckAppFilePath(appPath, realPath, PackageCheckMode::ARCHIVE_QUERY), ERR_OK);
    ASSERT_EQ(ftruncate(appFd, limit + 1), 0);
    EXPECT_EQ(BundleUtil::CheckAppFilePath(appPath, realPath), ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE);
    EXPECT_EQ(BundleUtil::CheckAppFilePath(appPath, realPath, PackageCheckMode::ARCHIVE_QUERY), ERR_OK);
}

/**
 * @tc.number: InstallFilePathResult_001
 * @tc.desc: Distinguish invalid paths from oversized files and directory entries.
 */
HWTEST_F(BundleUtilTest, InstallFilePathResult_001, TestSize.Level2)
{
    char dir[] = "/data/local/tmp/bms_install_path_XXXXXX";
    ASSERT_NE(mkdtemp(dir), nullptr);
    ScopeGuard cleanupDir([&dir] { rmdir(dir); });
    const std::string missing = std::string(dir) + "/missing.hap";
    const std::string package = std::string(dir) + "/package.hap";
    const std::string signature = std::string(dir) + "/package.sig";
    std::vector<std::string> realPaths;
    bool sizeExceeded = true;
    auto check = [&realPaths, &sizeExceeded](const std::vector<std::string> &paths, bool valid, bool oversized) {
        realPaths.clear();
        EXPECT_EQ(BundleFileUtil::CheckInstallFilePaths(paths, realPaths, sizeExceeded), valid);
        EXPECT_EQ(sizeExceeded, oversized);
        std::vector<std::string> legacyPaths;
        EXPECT_EQ(BundleFileUtil::CheckFilePath(paths, legacyPaths), valid);
    };
    check({missing}, false, false);

    int fd = open(package.c_str(), O_CREAT | O_EXCL | O_RDWR, 0600);
    ASSERT_GE(fd, 0);
    ScopeGuard cleanupFile([fd, &package, &signature] {
        close(fd);
        unlink(package.c_str());
        unlink(signature.c_str());
    });
    const int64_t legacyLimit = BundleFileUtil::LEGACY_INSTALL_PACKAGE_SIZE_LIMIT;
    const int64_t limit = BundleFileUtil::GetMaxInstallPackageSize();
    for (int64_t size : {int64_t{1}, legacyLimit, legacyLimit + 1, limit}) {
        ASSERT_EQ(ftruncate(fd, size), 0);
        check({package}, true, false);
        ASSERT_EQ(realPaths.size(), 1);
    }

    ASSERT_EQ(ftruncate(fd, limit + 1), 0);
    check({package}, false, true);
    check({dir}, false, true);
    check({package, missing}, false, true);
    check({missing, package}, false, false);
    EXPECT_TRUE(realPaths.empty());

    ASSERT_EQ(rename(package.c_str(), signature.c_str()), 0);
    ASSERT_EQ(ftruncate(fd, legacyLimit), 0);
    check({signature}, true, false);
    ASSERT_EQ(ftruncate(fd, legacyLimit + 1), 0);
    check({signature}, false, true);
    check({dir}, false, true);
    EXPECT_TRUE(realPaths.empty());
}

/**
 * @tc.number: PreInstallPackageSize_001
 * @tc.name: Check the preinstalled HAP and HSP size limit
 * @tc.desc: Verify the inclusive 4 GiB boundary and preserve filtering during directory scans.
 */
HWTEST_F(BundleUtilTest, PreInstallPackageSize_001, TestSize.Level2)
{
    constexpr int64_t limit = 4LL * 1024 * 1024 * 1024;
    char dir[] = "/data/local/tmp/bms_preinstall_limit_XXXXXX";
    ASSERT_NE(mkdtemp(dir), nullptr);
    ScopeGuard cleanupDir([&] { rmdir(dir); });
    for (const auto *fileName : { "test.hap", "test.hsp" }) {
        const std::string path = std::string(dir) + "/" + fileName;
        int fd = open(path.c_str(), O_CREAT | O_EXCL | O_RDWR, 0600);
        ASSERT_GE(fd, 0);
        ScopeGuard cleanupFile([&] {
            close(fd);
            unlink(path.c_str());
        });

        std::vector<std::string> realPaths;
        ASSERT_EQ(ftruncate(fd, limit), 0);
        EXPECT_EQ(BundleUtil::CheckFilePath({path}, realPaths, false, PackageCheckMode::PREINSTALL), ERR_OK);
        realPaths.clear();
        ASSERT_EQ(BundleUtil::CheckFilePath({dir}, realPaths, false, PackageCheckMode::PREINSTALL), ERR_OK);
        EXPECT_EQ(realPaths.size(), 1U);

        ASSERT_EQ(ftruncate(fd, limit + 1), 0);
        realPaths.clear();
        EXPECT_EQ(BundleUtil::CheckFilePath({path}, realPaths, false, PackageCheckMode::PREINSTALL),
            ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE);
        EXPECT_EQ(BundleUtil::CheckFilePath({dir}, realPaths, false, PackageCheckMode::PREINSTALL), ERR_OK);
        EXPECT_TRUE(realPaths.empty());
        EXPECT_EQ(BundleUtil::CheckFilePath({path}, realPaths), ERR_OK);
    }
}

/**
 * @tc.number: InstallPackageTotalSize_001
 * @tc.name: Check the combined size of HAP and HSP files
 * @tc.desc: Cover the 4 GiB boundary and the 200 GiB request limit.
 */
HWTEST_F(BundleUtilTest, InstallPackageTotalSize_001, TestSize.Level2)
{
    constexpr int64_t gib = 1024LL * 1024 * 1024;
    constexpr int64_t limit = 200 * gib;

    char hapPath[] = "/data/local/tmp/bms_package_total_XXXXXX.hap";
    int hapFd = mkstemps(hapPath, 4);
    ASSERT_GE(hapFd, 0);
    ScopeGuard cleanupHap([&] {
        close(hapFd);
        unlink(hapPath);
    });

    char hspPath[] = "/data/local/tmp/bms_package_total_XXXXXX.hsp";
    int hspFd = mkstemps(hspPath, 4);
    ASSERT_GE(hspFd, 0);
    ScopeGuard cleanupHsp([&] {
        close(hspFd);
        unlink(hspPath);
    });

    int64_t totalSize = 0;
    ASSERT_EQ(ftruncate(hapFd, 3 * gib), 0);
    ASSERT_EQ(ftruncate(hspFd, gib), 0);
    ASSERT_EQ(BundleUtil::AccumulateInstallPackageSize({hapPath}, totalSize), ERR_OK);
    ASSERT_EQ(BundleUtil::AccumulateInstallPackageSize({hspPath}, totalSize), ERR_OK);
    EXPECT_EQ(totalSize, 4 * gib);
    EXPECT_FALSE(BundleUtil::IsLargeInstallPackage(totalSize));
    EXPECT_TRUE(BundleUtil::IsLargeInstallPackage(totalSize + 1));
    EXPECT_EQ(BundleUtil::CheckAppInstancePackageSize({hapPath, hspPath}), ERR_OK);
    // The app instance limit applies to each package, not to the combined size.
    constexpr int64_t legacyLimit = 4 * gib;
    ASSERT_EQ(ftruncate(hspFd, gib + 1), 0);
    EXPECT_EQ(BundleUtil::CheckAppInstancePackageSize({hapPath, hspPath}), ERR_OK);
    ASSERT_EQ(ftruncate(hspFd, legacyLimit), 0);
    EXPECT_EQ(BundleUtil::CheckAppInstancePackageSize({hapPath, hspPath}), ERR_OK);
    ASSERT_EQ(ftruncate(hspFd, legacyLimit + 1), 0);
    EXPECT_EQ(BundleUtil::CheckAppInstancePackageSize({hapPath, hspPath}),
        ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE);
    ASSERT_EQ(ftruncate(hspFd, gib), 0);

    ASSERT_EQ(ftruncate(hapFd, limit - gib), 0);
    totalSize = 0;
    ASSERT_EQ(BundleUtil::AccumulateInstallPackageSize({hapPath, hspPath}, totalSize), ERR_OK);
    EXPECT_EQ(totalSize, limit);

    ASSERT_EQ(ftruncate(hspFd, gib + 1), 0);
    totalSize = 0;
    EXPECT_EQ(BundleUtil::AccumulateInstallPackageSize({hapPath, hspPath}, totalSize),
        ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE);
}

/**
 * @tc.number: LegacyInstallPackageSize_001
 * @tc.name: LegacyInstallPackageSize
 * @tc.desc: Legacy install entries reject an HSP above 4 GiB.
 */
HWTEST_F(BundleUtilTest, LegacyInstallPackageSize_001, TestSize.Level2)
{
    constexpr int64_t limit = 4LL * 1024 * 1024 * 1024;
    char path[] = "/data/local/tmp/bms_legacy_install_XXXXXX.hsp";
    int fd = mkstemps(path, 4);
    ASSERT_GE(fd, 0);
    ScopeGuard cleanup([&] {
        close(fd);
        unlink(path);
    });
    std::string realPath;
    ASSERT_EQ(ftruncate(fd, limit), 0);
    EXPECT_EQ(BundleUtil::CheckFilePath(path, realPath, PackageCheckMode::LEGACY_INSTALL), ERR_OK);
    ASSERT_EQ(ftruncate(fd, limit + 1), 0);
    EXPECT_EQ(BundleUtil::CheckFilePath(path, realPath, PackageCheckMode::LEGACY_INSTALL),
        ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE);
    EXPECT_EQ(BundleUtil::CheckFilePath(path, realPath, PackageCheckMode::INSTALL), ERR_OK);
}

/**
 * @tc.number: LegacyInstallDirectoryPackageSize_001
 * @tc.name: Reject oversized packages by type during directory scans
 * @tc.desc: Reject oversized HAP and HSP files regardless of suffix casing.
 */
HWTEST_F(BundleUtilTest, LegacyInstallDirectoryPackageSize_001, TestSize.Level2)
{
    constexpr int64_t limit = 4LL * 1024 * 1024 * 1024;
    char dir[] = "/data/local/tmp/bms_legacy_install_dir_XXXXXX";
    ASSERT_NE(mkdtemp(dir), nullptr);
    ScopeGuard cleanupDir([&] { rmdir(dir); });

    const std::string validPath = std::string(dir) + "/valid.hsp";
    const int validFd = open(validPath.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600);
    ASSERT_GE(validFd, 0);
    ScopeGuard cleanupValid([&] {
        close(validFd);
        unlink(validPath.c_str());
    });

    for (const char *name : {"test.hsp", "test.HSP", "test.HsP", "test.HAP"}) {
        const std::string path = std::string(dir) + "/" + name;
        const int fd = open(path.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600);
        ASSERT_GE(fd, 0);
        ScopeGuard cleanupFile([&] {
            close(fd);
            unlink(path.c_str());
        });

        std::vector<std::string> realPaths;
        ASSERT_EQ(ftruncate(fd, limit), 0);
        EXPECT_EQ(BundleUtil::CheckFilePath({dir}, realPaths, true, PackageCheckMode::LEGACY_INSTALL), ERR_OK);
        EXPECT_EQ(realPaths.size(), 2U);

        ASSERT_EQ(ftruncate(fd, limit + 1), 0);
        realPaths.clear();
        EXPECT_EQ(BundleUtil::CheckFilePath({dir}, realPaths, true, PackageCheckMode::LEGACY_INSTALL),
            ERR_APPEXECFWK_INSTALL_INVALID_HAP_SIZE);
        realPaths.clear();
        EXPECT_EQ(BundleUtil::CheckFilePath({dir}, realPaths, false, PackageCheckMode::PREINSTALL), ERR_OK);
        EXPECT_EQ(realPaths.size(), 1U);
    }
}

/**
 * @tc.number: DecompressToFile_001
 * @tc.name: test DecompressToFile with mkdir failure
 * @tc.desc: 1. output directory parent does not exist
 *           2. return false
 */
HWTEST_F(BundleUtilTest, DecompressToFile_001, TestSize.Level2)
{
    EXPECT_TRUE(WriteEmbeddedFile(TEST_ZIP_FILE_PATH, TEST_ZIP_DATA, TEST_ZIP_DATA_LEN));
    std::vector<std::string> filePaths;
    bool ret = BundleUtil::DecompressToFile(TEST_ZIP_FILE_PATH, "/nonexistent_dir_12345/output", filePaths);
    EXPECT_FALSE(ret);
    std::remove(TEST_ZIP_FILE_PATH.c_str());
}

/**
 * @tc.number: DecompressToFile_002
 * @tc.name: test DecompressToFile with invalid zip file
 * @tc.desc: 1. zip file is not a valid zip
 *           2. return false
 */
HWTEST_F(BundleUtilTest, DecompressToFile_002, TestSize.Level2)
{
    const std::string invalidZip = "/data/local/tmp/test_invalid.zip";
    std::ofstream ofs(invalidZip);
    ofs << "this is not a zip file";
    ofs.close();

    BundleUtil::DeleteDir(TEST_OUT_DIR_PATH);
    std::vector<std::string> filePaths;
    bool ret = BundleUtil::DecompressToFile(invalidZip, TEST_OUT_DIR_PATH, filePaths);
    EXPECT_FALSE(ret);
    std::remove(invalidZip.c_str());
    BundleUtil::DeleteDir(TEST_OUT_DIR_PATH);
}

/**
 * @tc.number: DecompressToFile_003
 * @tc.name: test DecompressToFile with empty zip
 * @tc.desc: 1. zip file has no entries
 *           2. return true and empty filePaths
 */
HWTEST_F(BundleUtilTest, DecompressToFile_003, TestSize.Level2)
{
    const std::string emptyZipPath = "/data/local/tmp/test_empty.zip";
    EXPECT_TRUE(WriteEmbeddedFile(emptyZipPath, TEST_EMPTY_ZIP_DATA, TEST_EMPTY_ZIP_DATA_LEN));
    BundleUtil::DeleteDir(TEST_OUT_DIR_PATH);
    std::vector<std::string> filePaths;
    bool ret = BundleUtil::DecompressToFile(emptyZipPath, TEST_OUT_DIR_PATH, filePaths);
    EXPECT_TRUE(ret);
    EXPECT_TRUE(filePaths.empty());
    std::remove(emptyZipPath.c_str());
    BundleUtil::DeleteDir(TEST_OUT_DIR_PATH);
}

/**
 * @tc.number: DecompressToFile_004
 * @tc.name: test DecompressToFile with valid zip and no filter
 * @tc.desc: 1. zip contains hap, hsp, txt, pack.info
 *           2. return true and collect all files except pack.info
 */
HWTEST_F(BundleUtilTest, DecompressToFile_004, TestSize.Level2)
{
    EXPECT_TRUE(WriteEmbeddedFile(TEST_ZIP_FILE_PATH, TEST_ZIP_DATA, TEST_ZIP_DATA_LEN));
    BundleUtil::DeleteDir(TEST_OUT_DIR_PATH);
    std::vector<std::string> filePaths;
    bool ret = BundleUtil::DecompressToFile(TEST_ZIP_FILE_PATH, TEST_OUT_DIR_PATH, filePaths);
    EXPECT_TRUE(ret);
    EXPECT_EQ(filePaths.size(), 3);
    std::remove(TEST_ZIP_FILE_PATH.c_str());
    BundleUtil::DeleteDir(TEST_OUT_DIR_PATH);
}

/**
 * @tc.number: DecompressToFile_005
 * @tc.name: test DecompressToFile with valid zip and filter suffixes
 * @tc.desc: 1. zip contains hap, hsp, txt
 *           2. filter by .hap and .hsp
 *           3. return true and only collect matching files
 */
HWTEST_F(BundleUtilTest, DecompressToFile_005, TestSize.Level2)
{
    EXPECT_TRUE(WriteEmbeddedFile(TEST_ZIP_FILE_PATH, TEST_ZIP_DATA, TEST_ZIP_DATA_LEN));
    BundleUtil::DeleteDir(TEST_OUT_DIR_PATH);
    std::vector<std::string> filePaths;
    std::vector<std::string> filters = { ".hap", ".hsp" };
    bool ret = BundleUtil::DecompressToFile(TEST_ZIP_FILE_PATH, TEST_OUT_DIR_PATH, filePaths, filters);
    EXPECT_TRUE(ret);
    EXPECT_EQ(filePaths.size(), 2);
    std::remove(TEST_ZIP_FILE_PATH.c_str());
    BundleUtil::DeleteDir(TEST_OUT_DIR_PATH);
}

/**
 * @tc.number: DecompressToFile_006
 * @tc.name: test DecompressToFile with zip containing subdir path
 * @tc.desc: 1. zip entry contains subdir/file.hap
 *           2. fopen fails because subdir does not exist
 *           3. return false
 */
HWTEST_F(BundleUtilTest, DecompressToFile_006, TestSize.Level2)
{
    const std::string subdirZipPath = "/data/local/tmp/test_subdir.zip";
    EXPECT_TRUE(WriteEmbeddedFile(subdirZipPath, TEST_SUBDIR_ZIP_DATA, TEST_SUBDIR_ZIP_DATA_LEN));
    BundleUtil::DeleteDir(TEST_OUT_DIR_PATH);
    std::vector<std::string> filePaths;
    bool ret = BundleUtil::DecompressToFile(subdirZipPath, TEST_OUT_DIR_PATH, filePaths);
    EXPECT_FALSE(ret);
    std::remove(subdirZipPath.c_str());
    BundleUtil::DeleteDir(TEST_OUT_DIR_PATH);
}

/**
 * @tc.number: DecompressToFile_007
 * @tc.name: test DecompressToFile with illegal path in zip
 * @tc.desc: 1. zip entry contains ../test.hap
 *           2. IsValidFileName should return false
 *           3. return false
 */
HWTEST_F(BundleUtilTest, DecompressToFile_007, TestSize.Level2)
{
    const std::string illegalPathZip = "/data/local/tmp/test_illegal_path.zip";
    static const unsigned char illegalPathZipData[] = {
        // Local file header (30 bytes)
        0x50, 0x4b, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x0b, 0x00, 0x00, 0x00,
        // Filename: ../test.hap (11 bytes)
        0x2e, 0x2e, 0x2f, 0x74, 0x65, 0x73, 0x74, 0x2e, 0x68, 0x61, 0x70,
        // Data: hello (5 bytes)
        0x68, 0x65, 0x6c, 0x6c, 0x6f,
        // Central directory header (46 bytes)
        0x50, 0x4b, 0x01, 0x02, 0x14, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // Filename: ../test.hap (11 bytes)
        0x2e, 0x2e, 0x2f, 0x74, 0x65, 0x73, 0x74, 0x2e, 0x68, 0x61, 0x70,
        // End of central directory (22 bytes)
        0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
        0x39, 0x00, 0x00, 0x00, 0x2e, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    EXPECT_TRUE(WriteEmbeddedFile(illegalPathZip, illegalPathZipData, sizeof(illegalPathZipData)));
    BundleUtil::DeleteDir(TEST_OUT_DIR_PATH);
    std::vector<std::string> filePaths;
    bool ret = BundleUtil::DecompressToFile(illegalPathZip, TEST_OUT_DIR_PATH, filePaths);
    EXPECT_FALSE(ret);
    std::remove(illegalPathZip.c_str());
    BundleUtil::DeleteDir(TEST_OUT_DIR_PATH);
}

/**
 * @tc.number: DecompressToFile_008
 * @tc.name: test DecompressToFile with corrupted zip global info
 * @tc.desc: 1. zip file has valid signatures but no valid central directory
 *           2. return false
 */
HWTEST_F(BundleUtilTest, DecompressToFile_008, TestSize.Level2)
{
    const std::string badGlobalZip = "/data/local/tmp/test_bad_global.zip";
    static const unsigned char badGlobalZipData[] = {
        // Local file header
        0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x61, 0x2e, 0x68, 0x61, 0x70, 0x68, 0x65, 0x6c, 0x6c, 0x6f,
        // EOCD: 1 entry, cd_size=0, cd_offset=0
        0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    EXPECT_TRUE(WriteEmbeddedFile(badGlobalZip, badGlobalZipData, sizeof(badGlobalZipData)));
    BundleUtil::DeleteDir(TEST_OUT_DIR_PATH);
    std::vector<std::string> filePaths;
    bool ret = BundleUtil::DecompressToFile(badGlobalZip, TEST_OUT_DIR_PATH, filePaths);
    EXPECT_FALSE(ret);
    std::remove(badGlobalZip.c_str());
    BundleUtil::DeleteDir(TEST_OUT_DIR_PATH);
}

/**
 * @tc.number: DecompressToFile_009
 * @tc.name: test DecompressToFile with zip triggering unzGoToNextFile failure
 * @tc.desc: 1. zip file claims 2 entries but only has 1 central directory entry
 *           2. unzGoToNextFile should fail, return false
 */
HWTEST_F(BundleUtilTest, DecompressToFile_009, TestSize.Level2)
{
    const std::string badNextZip = "/data/local/tmp/test_bad_next.zip";
    static const unsigned char badNextZipData[] = {
        // Local file header (40 bytes total)
        0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x61, 0x2e, 0x68, 0x61, 0x70, 0x68, 0x65, 0x6c, 0x6c, 0x6f,
        // Central directory entry 1 (51 bytes)
        0x50, 0x4b, 0x01, 0x02, 0x14, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x61, 0x2e, 0x68, 0x61, 0x70,
        // EOCD: claims 2 entries, cd_size=51 (0x33), cd_offset=40 (0x28)
        0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x02, 0x00,
        0x33, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    EXPECT_TRUE(WriteEmbeddedFile(badNextZip, badNextZipData, sizeof(badNextZipData)));
    BundleUtil::DeleteDir(TEST_OUT_DIR_PATH);
    std::vector<std::string> filePaths;
    bool ret = BundleUtil::DecompressToFile(badNextZip, TEST_OUT_DIR_PATH, filePaths);
    EXPECT_FALSE(ret);
    std::remove(badNextZip.c_str());
    BundleUtil::DeleteDir(TEST_OUT_DIR_PATH);
}

/**
 * @tc.number: HistogramUtilTest_0010
 * @tc.name: test HistogramUtil::ConvertErrorCodeToHistogramEnumeration
 * @tc.desc: 1. test common error code
 *           2. test error code need to be converted
 */
HWTEST_F(BundleUtilTest, HistogramUtilTest_0010, TestSize.Level2)
{
    int32_t errorCode = static_cast<int32_t>(CommonErrorType::OPERATION_FAILED);
    HistogramUtil::ConvertErrorCodeToHistogramEnumeration(errorCode);
    EXPECT_EQ(errorCode, static_cast<int32_t>(CommonErrorType::OPERATION_FAILED));
    errorCode = 801;
    HistogramUtil::ConvertErrorCodeToHistogramEnumeration(errorCode);
    EXPECT_EQ(errorCode, static_cast<int32_t>(CommonErrorType::UNSUPPORTED_FEATURE_ERRCODE));
    errorCode = -1;
    HistogramUtil::ConvertErrorCodeToHistogramEnumeration(errorCode);
    EXPECT_EQ(errorCode, static_cast<int32_t>(CommonErrorType::OPERATION_FAILED));
}

/**
 * @tc.number: IsVmEnabled_0100
 * @tc.name: test the IsVmEnabled.
 * @tc.desc: test the IsVmEnabled of BundleUtil.
 */
HWTEST_F(BundleUtilTest, IsVmEnabled_0100, TestSize.Level2)
{
    auto isEnableHmos = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, false);
    if (isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false");
    }
    auto isEnableFusion = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_FUSION, false);
    if (isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "false");
    }
    auto isEnableVm = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_VM, false);
    if (isEnableVm) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_VM, "false");
    }
    auto ret = BundleUtil::IsVmEnabled();
    EXPECT_FALSE(ret);
    if (isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "true");
    }
    if (isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "true");
    }
    if (isEnableVm) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_VM, "true");
    }
}

/**
 * @tc.number: IsVmEnabled_0200
 * @tc.name: test the IsVmEnabled.
 * @tc.desc: test the IsVmEnabled of BundleUtil.
 */
HWTEST_F(BundleUtilTest, IsVmEnabled_0200, TestSize.Level2)
{
    auto isEnableHmos = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, false);
    if (isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false");
    }
    auto isEnableFusion = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_FUSION, false);
    if (!isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "true");
    }
    auto isEnableVm = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_VM, false);
    if (isEnableVm) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_VM, "false");
    }
    auto ret = BundleUtil::IsVmEnabled();
    EXPECT_TRUE(ret);
    if (isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "true");
    }
    if (!isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "false");
    }
    if (isEnableVm) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_VM, "true");
    }
}

/**
 * @tc.number: IsVmEnabled_0300
 * @tc.name: test the IsVmEnabled.
 * @tc.desc: test the IsVmEnabled of BundleUtil.
 */
HWTEST_F(BundleUtilTest, IsVmEnabled_0300, TestSize.Level2)
{
    auto isEnableHmos = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, false);
    if (!isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "true");
    }
    auto isEnableFusion = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_FUSION, false);
    if (isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "false");
    }
    auto isEnableVm = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_VM, false);
    if (isEnableVm) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_VM, "false");
    }
    auto ret = BundleUtil::IsVmEnabled();
    EXPECT_TRUE(ret);
    if (!isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false");
    }
    if (isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "true");
    }
    if (isEnableVm) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_VM, "true");
    }
}

/**
 * @tc.number: IsVmEnabled_0400
 * @tc.name: test the IsVmEnabled.
 * @tc.desc: test the IsVmEnabled of BundleUtil.
 */
HWTEST_F(BundleUtilTest, IsVmEnabled_0400, TestSize.Level2)
{
    auto isEnableHmos = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, false);
    if (!isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "true");
    }
    auto isEnableFusion = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_FUSION, false);
    if (!isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "true");
    }
    auto isEnableVm = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_VM, false);
    if (isEnableVm) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_VM, "false");
    }
    auto ret = BundleUtil::IsVmEnabled();
    EXPECT_TRUE(ret);
    if (!isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false");
    }
    if (!isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "false");
    }
    if (isEnableVm) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_VM, "true");
    }
}

/**
 * @tc.number: IsVmEnabled_0500
 * @tc.name: test the IsVmEnabled with VM enabled.
 * @tc.desc: test the IsVmEnabled when only VM is true.
 */
HWTEST_F(BundleUtilTest, IsVmEnabled_0500, TestSize.Level2)
{
    auto isEnableHmos = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, false);
    if (isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false");
    }
    auto isEnableFusion = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_FUSION, false);
    if (isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "false");
    }
    auto isEnableVm = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_VM, false);
    if (!isEnableVm) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_VM, "true");
    }
    auto ret = BundleUtil::IsVmEnabled();
    EXPECT_TRUE(ret);
    if (isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "true");
    }
    if (isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "true");
    }
    if (!isEnableVm) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_VM, "false");
    }
}

/**
 * @tc.number: IsVmEnabled_0600
 * @tc.name: test the IsVmEnabled with HMOS and VM both enabled.
 * @tc.desc: test the IsVmEnabled when HMOS and VM are both true (dual mode).
 */
HWTEST_F(BundleUtilTest, IsVmEnabled_0600, TestSize.Level2)
{
    auto isEnableHmos = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, false);
    if (!isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "true");
    }
    auto isEnableFusion = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_FUSION, false);
    if (isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "false");
    }
    auto isEnableVm = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_VM, false);
    if (!isEnableVm) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_VM, "true");
    }
    auto ret = BundleUtil::IsVmEnabled();
    EXPECT_TRUE(ret);
    if (!isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false");
    }
    if (isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "true");
    }
    if (!isEnableVm) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_VM, "false");
    }
}

/**
 * @tc.number: IsVmEnabled_0700
 * @tc.name: test the IsVmEnabled with FUSION and VM enabled.
 * @tc.desc: test the IsVmEnabled when FUSION and VM are true, HMOS is false (FTT).
 */
HWTEST_F(BundleUtilTest, IsVmEnabled_0700, TestSize.Level2)
{
    auto isEnableHmos = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, false);
    if (isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false");
    }
    auto isEnableFusion = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_FUSION, false);
    if (!isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "true");
    }
    auto isEnableVm = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_VM, false);
    if (!isEnableVm) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_VM, "true");
    }
    auto ret = BundleUtil::IsVmEnabled();
    EXPECT_TRUE(ret);
    if (isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "true");
    }
    if (!isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "false");
    }
    if (!isEnableVm) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_VM, "false");
    }
}

/**
 * @tc.number: IsVmEnabled_0800
 * @tc.name: test the IsVmEnabled with all three enabled.
 * @tc.desc: test the IsVmEnabled when HMOS, FUSION and VM are all true (TTT).
 */
HWTEST_F(BundleUtilTest, IsVmEnabled_0800, TestSize.Level2)
{
    auto isEnableHmos = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, false);
    if (!isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "true");
    }
    auto isEnableFusion = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_FUSION, false);
    if (!isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "true");
    }
    auto isEnableVm = OHOS::system::GetBoolParameter(ServiceConstants::ENABLE_VM, false);
    if (!isEnableVm) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_VM, "true");
    }
    auto ret = BundleUtil::IsVmEnabled();
    EXPECT_TRUE(ret);
    if (!isEnableHmos) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_HMOS_SERVICE_BROKER, "false");
    }
    if (!isEnableFusion) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_FUSION, "false");
    }
    if (!isEnableVm) {
        OHOS::system::SetParameter(ServiceConstants::ENABLE_VM, "false");
    }
}

/**
 * @tc.number: IsFileNameValid_0100
 * @tc.name: test the IsFileNameValid.
 * @tc.desc: test IsFileNameValid with empty string returns false.
 */
HWTEST_F(BundleUtilTest, IsFileNameValid_0100, TestSize.Level2)
{
    EXPECT_FALSE(BundleUtil::IsFileNameValid(""));
}

/**
 * @tc.number: IsFileNameValid_0200
 * @tc.name: test the IsFileNameValid.
 * @tc.desc: test IsFileNameValid with parent dir returns false.
 */
HWTEST_F(BundleUtilTest, IsFileNameValid_0200, TestSize.Level2)
{
    EXPECT_FALSE(BundleUtil::IsFileNameValid(".."));
}

/**
 * @tc.number: IsFileNameValid_0300
 * @tc.name: test the IsFileNameValid.
 * @tc.desc: test IsFileNameValid with ../ path traversal returns false.
 */
HWTEST_F(BundleUtilTest, IsFileNameValid_0300, TestSize.Level2)
{
    EXPECT_FALSE(BundleUtil::IsFileNameValid("../../../etc/passwd"));
}

/**
 * @tc.number: IsFileNameValid_0400
 * @tc.name: test the IsFileNameValid.
 * @tc.desc: test IsFileNameValid with /.. returns false.
 */
HWTEST_F(BundleUtilTest, IsFileNameValid_0400, TestSize.Level2)
{
    EXPECT_FALSE(BundleUtil::IsFileNameValid("abc/../etc"));
}

/**
 * @tc.number: IsFileNameValid_0500
 * @tc.name: test the IsFileNameValid.
 * @tc.desc: test IsFileNameValid with //.. returns false.
 */
HWTEST_F(BundleUtilTest, IsFileNameValid_0500, TestSize.Level2)
{
    EXPECT_FALSE(BundleUtil::IsFileNameValid("abc//.."));
}

/**
 * @tc.number: IsFileNameValid_0600
 * @tc.name: test the IsFileNameValid.
 * @tc.desc: test IsFileNameValid with backslash returns false.
 */
HWTEST_F(BundleUtilTest, IsFileNameValid_0600, TestSize.Level2)
{
    EXPECT_FALSE(BundleUtil::IsFileNameValid("abc\\windows"));
}

/**
 * @tc.number: IsFileNameValid_0700
 * @tc.name: test the IsFileNameValid.
 * @tc.desc: test IsFileNameValid with embedded null byte returns false.
 */
HWTEST_F(BundleUtilTest, IsFileNameValid_0700, TestSize.Level2)
{
    std::string withNull("abc");
    withNull.push_back('\0');
    withNull.append("def");
    EXPECT_FALSE(BundleUtil::IsFileNameValid(withNull));
}

/**
 * @tc.number: IsFileNameValid_0800
 * @tc.name: test the IsFileNameValid.
 * @tc.desc: test IsFileNameValid with control characters returns false.
 */
HWTEST_F(BundleUtilTest, IsFileNameValid_0800, TestSize.Level2)
{
    std::string withCtrl("abc");
    withCtrl.push_back(static_cast<char>(0x01));
    EXPECT_FALSE(BundleUtil::IsFileNameValid(withCtrl));
}

/**
 * @tc.number: IsFileNameValid_0900
 * @tc.name: test the IsFileNameValid.
 * @tc.desc: test IsFileNameValid with valid file name returns true.
 */
HWTEST_F(BundleUtilTest, IsFileNameValid_0900, TestSize.Level2)
{
    EXPECT_TRUE(BundleUtil::IsFileNameValid("valid_file.txt"));
}

/**
 * @tc.number: IsFileNameValid_1000
 * @tc.name: test the IsFileNameValid.
 * @tc.desc: test IsFileNameValid with valid path returns true.
 */
HWTEST_F(BundleUtilTest, IsFileNameValid_1000, TestSize.Level2)
{
    EXPECT_TRUE(BundleUtil::IsFileNameValid("lib/arm64-v8a"));
}

/**
 * @tc.number: IsFileNameValid_1100
 * @tc.name: test the IsFileNameValid.
 * @tc.desc: test IsFileNameValid with moduleName like path returns true.
 */
HWTEST_F(BundleUtilTest, IsFileNameValid_1100, TestSize.Level2)
{
    EXPECT_TRUE(BundleUtil::IsFileNameValid("entry"));
}

/**
 * @tc.number: CreateFileDescriptor_Exclusive_0100
 * @tc.name: test exclusive file creation.
 * @tc.desc: verify existing files and symbolic links are rejected in exclusive mode.
 */
HWTEST_F(BundleUtilTest, CreateFileDescriptor_Exclusive_0100, TestSize.Level2)
{
    char dir[] = "/data/local/tmp/bms_bundle_util_fd_XXXXXX";
    ASSERT_NE(mkdtemp(dir), nullptr);
    const std::string filePath = std::string(dir) + "/output.so";
    const std::string linkPath = std::string(dir) + "/link.so";
    std::vector<int32_t> fds;
    ScopeGuard cleanup([&] {
        BundleUtil::CloseFileDescriptor(fds);
        unlink(linkPath.c_str());
        unlink(filePath.c_str());
        rmdir(dir);
    });

    int32_t fd = BundleUtil::CreateFileDescriptor(filePath, 0, true);
    ASSERT_GE(fd, 0);
    fds.push_back(fd);
    const std::string content = "original";
    ASSERT_EQ(write(fd, content.data(), content.size()), static_cast<ssize_t>(content.size()));
    BundleUtil::CloseFileDescriptor(fds);

    fd = BundleUtil::CreateFileDescriptor(filePath, 0, true);
    fds.push_back(fd);
    EXPECT_LT(fd, 0);
    ASSERT_EQ(symlink(filePath.c_str(), linkPath.c_str()), 0);
    fd = BundleUtil::CreateFileDescriptor(linkPath, 0, true);
    fds.push_back(fd);
    EXPECT_LT(fd, 0);

    fd = BundleUtil::CreateFileDescriptor(filePath, 0);
    ASSERT_GE(fd, 0);
    fds.push_back(fd);
    std::string buffer(content.size(), '\0');
    ASSERT_EQ(read(fd, buffer.data(), buffer.size()), static_cast<ssize_t>(buffer.size()));
    EXPECT_EQ(buffer, content);
}

/**
 * @tc.number: CloseFileDescriptor_0100
 * @tc.name: test the CloseFileDescriptor.
 * @tc.desc: test CloseFileDescriptor closes fd 0 and positive fds, skips negative ones and clears the vector.
 */
HWTEST_F(BundleUtilTest, CloseFileDescriptor_0100, TestSize.Level2)
{
    struct RestoreGuard {
        int32_t savedStdin;
        RestoreGuard() : savedStdin(dup(0)) {}
        ~RestoreGuard()
        {
            if (savedStdin >= 0) {
                dup2(savedStdin, 0);
                close(savedStdin);
            }
            std::remove("/data/local/tmp/bundle_util_close_fd_0");
            std::remove("/data/local/tmp/bundle_util_close_fd_1");
        }
    } guard;

    ASSERT_GE(guard.savedStdin, 0);
    close(0);
    int32_t fdZero = BundleUtil::CreateFileDescriptor("/data/local/tmp/bundle_util_close_fd_0", 0);
    int32_t fdOther = BundleUtil::CreateFileDescriptor("/data/local/tmp/bundle_util_close_fd_1", 0);
    ASSERT_EQ(fdZero, 0);
    ASSERT_GE(fdOther, 0);

    std::vector<int32_t> fdVec = { fdZero, fdOther, -1 };
    BundleUtil::CloseFileDescriptor(fdVec);

    EXPECT_EQ(fcntl(0, F_GETFD), -1);
    EXPECT_EQ(fcntl(fdOther, F_GETFD), -1);
    EXPECT_TRUE(fdVec.empty());
}

/**
 * @tc.number: IsJsonNestedWithinDepth_0100
 * @tc.name: test the IsJsonNestedWithinDepth.
 * @tc.desc: test IsJsonNestedWithinDepth with nesting depth within and over the limit.
 */
HWTEST_F(BundleUtilTest, IsJsonNestedWithinDepth_0100, TestSize.Level2)
{
    auto jsonOfDepth = [](uint32_t depth) {
        std::string s;
        for (uint32_t i = 0; i < depth; ++i) {
            s += "[";
        }
        for (uint32_t i = 0; i < depth; ++i) {
            s += "]";
        }
        return nlohmann::json::parse(s, nullptr, false, true);
    };
    // the root counts as level 1, so 1000 brackets put the innermost node at depth 1000
    EXPECT_TRUE(BundleUtil::IsJsonNestedWithinDepth(jsonOfDepth(1000)));
    EXPECT_FALSE(BundleUtil::IsJsonNestedWithinDepth(jsonOfDepth(1001)));
    // custom limit
    EXPECT_TRUE(BundleUtil::IsJsonNestedWithinDepth(jsonOfDepth(2), 2));
    EXPECT_FALSE(BundleUtil::IsJsonNestedWithinDepth(jsonOfDepth(3), 2));
    // scalars are at depth 1
    EXPECT_TRUE(BundleUtil::IsJsonNestedWithinDepth(nlohmann::json("scalar")));
    // a child always sits one level below its parent, even a scalar leaf:
    // a one-element array puts the leaf at depth 2
    EXPECT_FALSE(BundleUtil::IsJsonNestedWithinDepth(nlohmann::json::parse(R"([1])"), 1));
    // wide-but-flat input stays at depth 2 no matter how many elements it has
    std::string wide = "[";
    for (int i = 0; i < 2000; ++i) {
        wide += (i == 0) ? "1" : ",1";
    }
    wide += "]";
    EXPECT_TRUE(BundleUtil::IsJsonNestedWithinDepth(
        nlohmann::json::parse(wide, nullptr, false, true), 2));
}

/**
 * @tc.number: IsJsonNestedWithinDepth_0200
 * @tc.name: test the IsJsonNestedWithinDepth string overload.
 * @tc.desc: test the raw-text depth gate rejects over-deep input and does
 *           not count brackets inside strings, escapes or comments.
 */
HWTEST_F(BundleUtilTest, IsJsonNestedWithinDepth_0200, TestSize.Level2)
{
    auto textOfDepth = [](uint32_t depth) {
        std::string s;
        for (uint32_t i = 0; i < depth; ++i) {
            s += "[";
        }
        for (uint32_t i = 0; i < depth; ++i) {
            s += "]";
        }
        return s;
    };
    // brackets of the root container put it at depth 1
    EXPECT_TRUE(BundleUtil::IsJsonNestedWithinDepth(textOfDepth(1000)));
    EXPECT_FALSE(BundleUtil::IsJsonNestedWithinDepth(textOfDepth(1001)));
    // custom limit
    EXPECT_TRUE(BundleUtil::IsJsonNestedWithinDepth(textOfDepth(2), 2));
    EXPECT_FALSE(BundleUtil::IsJsonNestedWithinDepth(textOfDepth(3), 2));
    // flat text carries no nesting (plain std::string: a const char* argument
    // would be ambiguous between the json and std::string overloads)
    EXPECT_TRUE(BundleUtil::IsJsonNestedWithinDepth(std::string("")));
    EXPECT_TRUE(BundleUtil::IsJsonNestedWithinDepth(std::string("123")));
    // limit 0 rejects everything, mirroring the DOM overload
    EXPECT_FALSE(BundleUtil::IsJsonNestedWithinDepth(std::string("123"), 0));
    // brackets inside string literals do not count, no matter how many
    std::string bracketsOnlyInValue(1000, '[');
    EXPECT_TRUE(BundleUtil::IsJsonNestedWithinDepth(
        std::string(R"({"k":")") + bracketsOnlyInValue + std::string(R"("})"), 2));
    // an escaped quote must not end the string literal
    EXPECT_TRUE(BundleUtil::IsJsonNestedWithinDepth(std::string(R"({"k":"\"[[["})"), 2));
    // brackets inside comments do not count: the parser is invoked with
    // ignore_comments = true, so both comment forms must be skipped
    EXPECT_TRUE(BundleUtil::IsJsonNestedWithinDepth(
        std::string(R"({"a":1 /* [[[[[[[[[[ */,"b":2})"), 2));
    EXPECT_TRUE(BundleUtil::IsJsonNestedWithinDepth(
        std::string(R"({"a":1, // [[[[[[[[[[
"b":2})"), 2));
    // closing brackets may not drive the depth below zero
    EXPECT_TRUE(BundleUtil::IsJsonNestedWithinDepth(std::string("]]]{}"), 5));
}

/**
 * @tc.number: IsJsonDumpWithinLength_0100
 * @tc.name: test the IsJsonDumpWithinLength.
 * @tc.desc: test IsJsonDumpWithinLength accepts values within the limit and rejects
 *           oversized, escape-inflated or over-deep values.
 */
HWTEST_F(BundleUtilTest, IsJsonDumpWithinLength_0100, TestSize.Level2)
{
    // normal value: within the limit
    EXPECT_TRUE(BundleUtil::IsJsonDumpWithinLength(nlohmann::json::parse(R"({"k":"v"})")));

    // escape inflation: 682 control chars re-escape to 682 * 6 + 2 = 4094, accepted;
    // 700 control chars dump to 4202 and are rejected
    std::string escaped;
    for (int i = 0; i < 682; ++i) {
        escaped += "\\u0001";
    }
    EXPECT_TRUE(BundleUtil::IsJsonDumpWithinLength(
        nlohmann::json::parse("\"" + escaped + "\"", nullptr, false, true)));

    std::string escapedOver;
    for (int i = 0; i < 700; ++i) {
        escapedOver += "\\u0001";
    }
    EXPECT_FALSE(BundleUtil::IsJsonDumpWithinLength(
        nlohmann::json::parse("\"" + escapedOver + "\"", nullptr, false, true)));

    // over-deep but small value: rejected by the fixed internal depth guard, never dumped
    std::string deep;
    for (int i = 0; i < 1001; ++i) {
        deep += "[";
    }
    for (int i = 0; i < 1001; ++i) {
        deep += "]";
    }
    EXPECT_FALSE(BundleUtil::IsJsonDumpWithinLength(
        nlohmann::json::parse(deep, nullptr, false, true)));

    // custom limit: a 10-char string dumps to 12 chars
    EXPECT_FALSE(BundleUtil::IsJsonDumpWithinLength(
        nlohmann::json::parse("\"" + std::string(10, 'a') + "\"", nullptr, false, true), 8));
    EXPECT_TRUE(BundleUtil::IsJsonDumpWithinLength(
        nlohmann::json::parse("\"" + std::string(10, 'a') + "\"", nullptr, false, true), 12));
}
} // OHOS