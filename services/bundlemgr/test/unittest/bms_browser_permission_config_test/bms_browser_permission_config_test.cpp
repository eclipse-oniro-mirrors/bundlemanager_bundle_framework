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
#include <cstdlib>
#include <fstream>
#include <gtest/gtest.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#define private public
#include "browser_permission_config.h"
#undef private

using namespace testing::ext;

namespace OHOS {
namespace AppExecFwk {
namespace {
const char* VERSION_FILE = "/version.txt";
const char* CONF_FILE = "/default_browser.conf";
constexpr size_t OVERSIZE_FILE_SIZE = 5 * 1024;
}  // namespace

class BmsBrowserPermissionConfigTest : public testing::Test {
public:
    void SetUp() override
    {
        char tmpl[] = "/data/local/tmp/bms_browser_permission_config_XXXXXX";
        char *result = mkdtemp(tmpl);
        ASSERT_NE(result, nullptr);
        baseDir_ = result;
        prefabDir_ = baseDir_ + "/prefab";
        downloadDir_ = baseDir_ + "/download";
        constexpr mode_t dirMode = S_IRWXU | S_IRWXG | S_IROTH | S_IXOTH;
        ASSERT_EQ(mkdir(prefabDir_.c_str(), dirMode), 0);
        ASSERT_EQ(mkdir(downloadDir_.c_str(), dirMode), 0);
    }

    void TearDown() override
    {
        CleanDirs();
    }

    void CleanDirs()
    {
        for (const auto &dir : {prefabDir_, downloadDir_}) {
            if (dir.empty()) {
                continue;
            }
            std::remove((dir + VERSION_FILE).c_str());
            std::remove((dir + CONF_FILE).c_str());
            rmdir(dir.c_str());
        }
        if (!baseDir_.empty()) {
            rmdir(baseDir_.c_str());
        }
    }

    void WriteFile(const std::string &path, const std::string &content)
    {
        std::ofstream file(path);
        ASSERT_TRUE(file.is_open());
        file << content;
        file.close();
    }

    std::string baseDir_;
    std::string prefabDir_;
    std::string downloadDir_;
};

/**
 * @tc.number: ArkwebPushGlobalVersion_ConstructValidThenToString
 * @tc.name: test ArkwebPushGlobalVersion constructed from a 4-segment version string.
 * @tc.desc: test ArkwebPushGlobalVersion.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, ArkwebPushGlobalVersion_ConstructValidThenToString,
    Function | SmallTest | Level1)
{
    ArkwebPushGlobalVersion version("1.2.3.4");
    EXPECT_EQ(version.ToString(), "1.2.3.4");
}

/**
 * @tc.number: ArkwebPushGlobalVersion_ConstructInvalidThenToStringEmpty
 * @tc.name: test ArkwebPushGlobalVersion rejects versions that are not exactly 4 non-empty digit segments.
 * @tc.desc: test ArkwebPushGlobalVersion.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, ArkwebPushGlobalVersion_ConstructInvalidThenToStringEmpty,
    Function | SmallTest | Level1)
{
    EXPECT_EQ(ArkwebPushGlobalVersion("1.2.3").ToString(), "");
    EXPECT_EQ(ArkwebPushGlobalVersion("1.2.3.4.5").ToString(), "");
    EXPECT_EQ(ArkwebPushGlobalVersion("1..3.4").ToString(), "");
    EXPECT_EQ(ArkwebPushGlobalVersion("1.2.3.").ToString(), "");
    EXPECT_EQ(ArkwebPushGlobalVersion("1.2.a.4").ToString(), "");
    EXPECT_EQ(ArkwebPushGlobalVersion("1.2.3.4x").ToString(), "");
    EXPECT_EQ(ArkwebPushGlobalVersion("-1.2.3.4").ToString(), "");
    EXPECT_EQ(ArkwebPushGlobalVersion("1.0.0.-0").ToString(), "");
    EXPECT_EQ(ArkwebPushGlobalVersion("").ToString(), "");
}

/**
 * @tc.number: ArkwebPushGlobalVersion_DefaultConstructThenToStringEmpty
 * @tc.name: test a default constructed ArkwebPushGlobalVersion is invalid.
 * @tc.desc: test ArkwebPushGlobalVersion.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, ArkwebPushGlobalVersion_DefaultConstructThenToStringEmpty,
    Function | SmallTest | Level1)
{
    ArkwebPushGlobalVersion version;
    EXPECT_EQ(version.ToString(), "");
    EXPECT_FALSE(version >= ArkwebPushGlobalVersion("1.0.0.0"));
}

/**
 * @tc.number: ArkwebPushGlobalVersion_GreaterOrEqualWhenHigher
 * @tc.name: test a higher version is greater than or equal to a lower one.
 * @tc.desc: test ArkwebPushGlobalVersion.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, ArkwebPushGlobalVersion_GreaterOrEqualWhenHigher,
    Function | SmallTest | Level1)
{
    EXPECT_TRUE(ArkwebPushGlobalVersion("2.0.0.0") >= ArkwebPushGlobalVersion("1.9.9.9"));
    EXPECT_FALSE(ArkwebPushGlobalVersion("1.9.9.9") >= ArkwebPushGlobalVersion("2.0.0.0"));
}

/**
 * @tc.number: ArkwebPushGlobalVersion_GreaterOrEqualWhenEqual
 * @tc.name: test equal versions are greater than or equal to each other.
 * @tc.desc: test ArkwebPushGlobalVersion.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, ArkwebPushGlobalVersion_GreaterOrEqualWhenEqual,
    Function | SmallTest | Level1)
{
    ArkwebPushGlobalVersion version("1.2.3.4");
    EXPECT_TRUE(version >= ArkwebPushGlobalVersion("1.2.3.4"));
    EXPECT_TRUE(ArkwebPushGlobalVersion("1.2.3.4") >= version);
}

/**
 * @tc.number: ArkwebPushGlobalVersion_GreaterOrEqualWhenNumericNotLexical
 * @tc.name: test segments compare numerically instead of lexicographically.
 * @tc.desc: test ArkwebPushGlobalVersion.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, ArkwebPushGlobalVersion_GreaterOrEqualWhenNumericNotLexical,
    Function | SmallTest | Level1)
{
    EXPECT_TRUE(ArkwebPushGlobalVersion("1.10.0.0") >= ArkwebPushGlobalVersion("1.9.0.0"));
    EXPECT_FALSE(ArkwebPushGlobalVersion("1.9.0.0") >= ArkwebPushGlobalVersion("1.10.0.0"));
}

/**
 * @tc.number: ArkwebPushGlobalVersion_GreaterOrEqualPerSegment
 * @tc.name: test each segment dominates the lower order segments of the other version.
 * @tc.desc: test ArkwebPushGlobalVersion.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, ArkwebPushGlobalVersion_GreaterOrEqualPerSegment,
    Function | SmallTest | Level1)
{
    EXPECT_TRUE(ArkwebPushGlobalVersion("1.3.0.0") >= ArkwebPushGlobalVersion("1.2.9.9"));
    EXPECT_TRUE(ArkwebPushGlobalVersion("1.2.4.0") >= ArkwebPushGlobalVersion("1.2.3.9"));
    EXPECT_TRUE(ArkwebPushGlobalVersion("1.2.3.5") >= ArkwebPushGlobalVersion("1.2.3.4"));
    EXPECT_FALSE(ArkwebPushGlobalVersion("1.2.3.4") >= ArkwebPushGlobalVersion("1.2.3.5"));
}

/**
 * @tc.number: ArkwebPushGlobalVersion_GreaterOrEqualWithInvalidOperand
 * @tc.name: test an invalid version is not greater than or equal to a valid one and vice versa.
 * @tc.desc: test ArkwebPushGlobalVersion.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, ArkwebPushGlobalVersion_GreaterOrEqualWithInvalidOperand,
    Function | SmallTest | Level1)
{
    EXPECT_TRUE(ArkwebPushGlobalVersion("1.2.3.4") >= ArkwebPushGlobalVersion("1.2.3"));
    EXPECT_FALSE(ArkwebPushGlobalVersion("1.2.3") >= ArkwebPushGlobalVersion("1.2.3.4"));
    EXPECT_TRUE(ArkwebPushGlobalVersion("1.2.3.4") >= ArkwebPushGlobalVersion(""));
    EXPECT_FALSE(ArkwebPushGlobalVersion("") >= ArkwebPushGlobalVersion("1.2.3.4"));
    EXPECT_TRUE(ArkwebPushGlobalVersion("") >= ArkwebPushGlobalVersion(""));
}

/**
 * @tc.number: ParseVersionWhenValidThenReturnsVersion
 * @tc.name: test ParseVersion parses the version= line of version.txt.
 * @tc.desc: test ParseVersion.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, ParseVersionWhenValidThenReturnsVersion, Function | SmallTest | Level1)
{
    WriteFile(prefabDir_ + VERSION_FILE, "version=1.2.3.4\n");
    ArkwebPushGlobalVersion version = BrowserPermissionConfig::ParseVersion(prefabDir_ + VERSION_FILE);
    EXPECT_EQ(version.ToString(), "1.2.3.4");
}

/**
 * @tc.number: ParseVersionWhenCrLfThenTrimsCarriageReturn
 * @tc.name: test ParseVersion accepts a CRLF terminated version line.
 * @tc.desc: test ParseVersion.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, ParseVersionWhenCrLfThenTrimsCarriageReturn, Function | SmallTest | Level1)
{
    WriteFile(prefabDir_ + VERSION_FILE, "version=5.6.7.8\r\n");
    ArkwebPushGlobalVersion version = BrowserPermissionConfig::ParseVersion(prefabDir_ + VERSION_FILE);
    EXPECT_EQ(version.ToString(), "5.6.7.8");
}

/**
 * @tc.number: ParseVersionWhenFileMissingThenInvalid
 * @tc.name: test ParseVersion returns an invalid ArkwebPushGlobalVersion when version.txt is missing.
 * @tc.desc: test ParseVersion.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, ParseVersionWhenFileMissingThenInvalid, Function | SmallTest | Level1)
{
    std::string path = prefabDir_ + VERSION_FILE;
    ArkwebPushGlobalVersion version = BrowserPermissionConfig::ParseVersion(path);
    EXPECT_EQ(version.ToString(), "");
}

/**
 * @tc.number: ParseVersionWhenNoVersionLineThenInvalid
 * @tc.name: test ParseVersion returns an invalid ArkwebPushGlobalVersion without a version= line.
 * @tc.desc: test ParseVersion.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, ParseVersionWhenNoVersionLineThenInvalid, Function | SmallTest | Level1)
{
    WriteFile(prefabDir_ + VERSION_FILE, "foo=bar\nbaz=qux\n");
    ArkwebPushGlobalVersion version = BrowserPermissionConfig::ParseVersion(prefabDir_ + VERSION_FILE);
    EXPECT_EQ(version.ToString(), "");
}

/**
 * @tc.number: ParseVersionWhenBlankLineThenSkipsLine
 * @tc.name: test ParseVersion skips an empty line before the version= line.
 * @tc.desc: test ParseVersion.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, ParseVersionWhenBlankLineThenSkipsLine, Function | SmallTest | Level1)
{
    WriteFile(prefabDir_ + VERSION_FILE, "\nversion=1.2.3.4\n");
    ArkwebPushGlobalVersion version = BrowserPermissionConfig::ParseVersion(prefabDir_ + VERSION_FILE);
    EXPECT_EQ(version.ToString(), "1.2.3.4");
}

/**
 * @tc.number: ParseVersionWhenInvalidContentThenInvalid
 * @tc.name: test ParseVersion returns an invalid ArkwebPushGlobalVersion when the version value is invalid.
 * @tc.desc: test ParseVersion.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, ParseVersionWhenInvalidContentThenInvalid, Function | SmallTest | Level1)
{
    WriteFile(prefabDir_ + VERSION_FILE, "version=1.2.3\n");
    ArkwebPushGlobalVersion version = BrowserPermissionConfig::ParseVersion(prefabDir_ + VERSION_FILE);
    EXPECT_EQ(version.ToString(), "");
}

/**
 * @tc.number: ParseVersionWhenPathIsDirectoryThenInvalid
 * @tc.name: test ParseVersion returns an invalid ArkwebPushGlobalVersion when path is not a regular file.
 * @tc.desc: test ParseVersion.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, ParseVersionWhenPathIsDirectoryThenInvalid, Function | SmallTest | Level1)
{
    std::string path = prefabDir_;
    ArkwebPushGlobalVersion version = BrowserPermissionConfig::ParseVersion(path);
    EXPECT_EQ(version.ToString(), "");
}

/**
 * @tc.number: ParseVersionWhenFileTooLargeThenInvalid
 * @tc.name: test ParseVersion returns an invalid ArkwebPushGlobalVersion when version.txt exceeds 4 KB.
 * @tc.desc: test ParseVersion.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, ParseVersionWhenFileTooLargeThenInvalid, Function | SmallTest | Level1)
{
    std::string path = prefabDir_ + VERSION_FILE;
    std::string content(OVERSIZE_FILE_SIZE, 'a');
    WriteFile(path, content);
    ArkwebPushGlobalVersion version = BrowserPermissionConfig::ParseVersion(path);
    EXPECT_EQ(version.ToString(), "");
}

/**
 * @tc.number: IsConfEnabledWhenEnableTrueThenReturnsTrue
 * @tc.name: test IsConfEnabled returns true when conf contains enable=true.
 * @tc.desc: test IsConfEnabled.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, IsConfEnabledWhenEnableTrueThenReturnsTrue, Function | SmallTest | Level1)
{
    std::string confPath = downloadDir_ + CONF_FILE;
    WriteFile(confPath, "enable=true\n");
    EXPECT_TRUE(BrowserPermissionConfig::IsConfEnabled(confPath));
}

/**
 * @tc.number: IsConfEnabledWhenEnableFalseThenReturnsFalse
 * @tc.name: test IsConfEnabled returns false when conf contains enable=false.
 * @tc.desc: test IsConfEnabled.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, IsConfEnabledWhenEnableFalseThenReturnsFalse, Function | SmallTest | Level1)
{
    std::string confPath = downloadDir_ + CONF_FILE;
    WriteFile(confPath, "enable=false\n");
    EXPECT_FALSE(BrowserPermissionConfig::IsConfEnabled(confPath));
}

/**
 * @tc.number: IsConfEnabledWhenEmptyFileThenReturnsFalse
 * @tc.name: test IsConfEnabled returns false when conf is empty.
 * @tc.desc: test IsConfEnabled.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, IsConfEnabledWhenEmptyFileThenReturnsFalse, Function | SmallTest | Level1)
{
    std::string confPath = downloadDir_ + CONF_FILE;
    WriteFile(confPath, "");
    EXPECT_FALSE(BrowserPermissionConfig::IsConfEnabled(confPath));
}

/**
 * @tc.number: IsConfEnabledWhenFileMissingThenReturnsFalse
 * @tc.name: test IsConfEnabled returns false when conf is missing.
 * @tc.desc: test IsConfEnabled.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, IsConfEnabledWhenFileMissingThenReturnsFalse, Function | SmallTest | Level1)
{
    std::string confPath = downloadDir_ + CONF_FILE;
    bool enabled = BrowserPermissionConfig::IsConfEnabled(confPath);
    EXPECT_FALSE(enabled);
}

/**
 * @tc.number: IsConfEnabledWhenPathIsDirectoryThenReturnsFalse
 * @tc.name: test IsConfEnabled returns false when path is not a regular file.
 * @tc.desc: test IsConfEnabled.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, IsConfEnabledWhenPathIsDirectoryThenReturnsFalse,
    Function | SmallTest | Level1)
{
    std::string confPath = downloadDir_;
    bool enabled = BrowserPermissionConfig::IsConfEnabled(confPath);
    EXPECT_FALSE(enabled);
}

/**
 * @tc.number: IsConfEnabledWhenFileTooLargeThenReturnsFalse
 * @tc.name: test IsConfEnabled returns false when default_browser.conf exceeds 4 KB.
 * @tc.desc: test IsConfEnabled.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, IsConfEnabledWhenFileTooLargeThenReturnsFalse, Function | SmallTest | Level1)
{
    std::string confPath = downloadDir_ + CONF_FILE;
    std::string content(OVERSIZE_FILE_SIZE, 'a');
    WriteFile(confPath, content);
    bool enabled = BrowserPermissionConfig::IsConfEnabled(confPath);
    EXPECT_FALSE(enabled);
}

/**
 * @tc.number: IsConfEnabledWhenLeadingSpaceThenReturnsFalse
 * @tc.name: test IsConfEnabled returns false when enable=true has a leading space.
 * @tc.desc: test IsConfEnabled.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, IsConfEnabledWhenLeadingSpaceThenReturnsFalse, Function | SmallTest | Level1)
{
    std::string confPath = downloadDir_ + CONF_FILE;
    WriteFile(confPath, " enable=true\n");
    EXPECT_FALSE(BrowserPermissionConfig::IsConfEnabled(confPath));
}

/**
 * @tc.number: IsConfEnabledWhenEnableTruePrefixThenReturnsTrue
 * @tc.name: test IsConfEnabled returns true when a line starts with enable=true.
 * @tc.desc: test IsConfEnabled.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, IsConfEnabledWhenEnableTruePrefixThenReturnsTrue,
    Function | SmallTest | Level1)
{
    std::string confPath = downloadDir_ + CONF_FILE;
    WriteFile(confPath, "enable=true_extra\n");
    EXPECT_TRUE(BrowserPermissionConfig::IsConfEnabled(confPath));
}

/**
 * @tc.number: IsConfEnabledWhenLaterLineEnableTrueThenReturnsTrue
 * @tc.name: test IsConfEnabled returns true when a later line contains enable=true.
 * @tc.desc: test IsConfEnabled.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, IsConfEnabledWhenLaterLineEnableTrueThenReturnsTrue,
    Function | SmallTest | Level1)
{
    std::string confPath = downloadDir_ + CONF_FILE;
    WriteFile(confPath, "foo=bar\nenable=true\n");
    EXPECT_TRUE(BrowserPermissionConfig::IsConfEnabled(confPath));
}

/**
 * @tc.number: IsPermissionCheckEnabledWhenBothVersionInvalidThenReturnsFalse
 * @tc.name: test IsPermissionCheckEnabled returns false when both versions are invalid.
 * @tc.desc: test IsPermissionCheckEnabled.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, IsPermissionCheckEnabledWhenBothVersionInvalidThenReturnsFalse,
    Function | SmallTest | Level1)
{
    WriteFile(downloadDir_ + CONF_FILE, "enable=true\n");
    EXPECT_FALSE(BrowserPermissionConfig::IsPermissionCheckEnabled(prefabDir_, downloadDir_));
}

/**
 * @tc.number: IsPermissionCheckEnabledWhenOnlyPrefabValidThenUsesPrefab
 * @tc.name: test IsPermissionCheckEnabled uses the prefab directory when only the prefab version is valid.
 * @tc.desc: test IsPermissionCheckEnabled.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, IsPermissionCheckEnabledWhenOnlyPrefabValidThenUsesPrefab,
    Function | SmallTest | Level1)
{
    WriteFile(prefabDir_ + VERSION_FILE, "version=1.0.0.0\n");
    WriteFile(prefabDir_ + CONF_FILE, "enable=true\n");
    WriteFile(downloadDir_ + CONF_FILE, "enable=false\n");
    EXPECT_TRUE(BrowserPermissionConfig::IsPermissionCheckEnabled(prefabDir_, downloadDir_));
}

/**
 * @tc.number: IsPermissionCheckEnabledWhenOnlyDownloadValidThenUsesDownload
 * @tc.name: test IsPermissionCheckEnabled uses the download directory when only the download version is valid.
 * @tc.desc: test IsPermissionCheckEnabled.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, IsPermissionCheckEnabledWhenOnlyDownloadValidThenUsesDownload,
    Function | SmallTest | Level1)
{
    WriteFile(downloadDir_ + VERSION_FILE, "version=1.0.0.0\n");
    WriteFile(prefabDir_ + CONF_FILE, "enable=false\n");
    WriteFile(downloadDir_ + CONF_FILE, "enable=true\n");
    EXPECT_TRUE(BrowserPermissionConfig::IsPermissionCheckEnabled(prefabDir_, downloadDir_));
}

/**
 * @tc.number: IsPermissionCheckEnabledWhenBothValidPrefabHigherThenUsesPrefab
 * @tc.name: test IsPermissionCheckEnabled uses the prefab directory when the prefab version is higher.
 * @tc.desc: test IsPermissionCheckEnabled.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, IsPermissionCheckEnabledWhenBothValidPrefabHigherThenUsesPrefab,
    Function | SmallTest | Level1)
{
    WriteFile(prefabDir_ + VERSION_FILE, "version=2.0.0.0\n");
    WriteFile(downloadDir_ + VERSION_FILE, "version=1.0.0.0\n");
    WriteFile(prefabDir_ + CONF_FILE, "enable=true\n");
    WriteFile(downloadDir_ + CONF_FILE, "enable=false\n");
    EXPECT_TRUE(BrowserPermissionConfig::IsPermissionCheckEnabled(prefabDir_, downloadDir_));
}

/**
 * @tc.number: IsPermissionCheckEnabledWhenBothValidDownloadHigherThenUsesDownload
 * @tc.name: test IsPermissionCheckEnabled uses the download directory when the download version is higher.
 * @tc.desc: test IsPermissionCheckEnabled.
 */
HWTEST_F(BmsBrowserPermissionConfigTest, IsPermissionCheckEnabledWhenBothValidDownloadHigherThenUsesDownload,
    Function | SmallTest | Level1)
{
    WriteFile(prefabDir_ + VERSION_FILE, "version=1.0.0.0\n");
    WriteFile(downloadDir_ + VERSION_FILE, "version=2.0.0.0\n");
    WriteFile(prefabDir_ + CONF_FILE, "enable=false\n");
    WriteFile(downloadDir_ + CONF_FILE, "enable=true\n");
    EXPECT_TRUE(BrowserPermissionConfig::IsPermissionCheckEnabled(prefabDir_, downloadDir_));
}

}  // namespace AppExecFwk
}  // namespace OHOS
