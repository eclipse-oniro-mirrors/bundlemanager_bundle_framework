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

#include "browser_permission_config.h"

#include <charconv>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <sys/stat.h>
#include <tuple>

#include "app_log_tag_wrapper.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr const char* ARKWEB_PUSH_GLOBAL_PREFAB = "/system/etc/ArkWebPushGlobal/generic";
constexpr const char* ARKWEB_PUSH_GLOBAL_DOWNLOAD =
    "/data/service/el1/public/update/param_service/install/system/etc/ArkWebPushGlobal/generic";
constexpr const char* VERSION_FILE_NAME = "version.txt";
constexpr const char* DEFAULT_BROWSER_CONF_NAME = "default_browser.conf";
constexpr const char* ENABLE_TRUE = "enable=true";
constexpr const char* VERSION_PREFIX = "version=";
constexpr int32_t VERSION_FIELD_COUNT = 4;
constexpr off_t MAX_CONFIG_FILE_SIZE = 4 * 1024;

bool IsRegularFileWithinSizeLimit(const std::string& path)
{
    struct stat st;
    if (stat(path.c_str(), &st) != 0) {
        return false;
    }
    return S_ISREG(st.st_mode) && st.st_size <= MAX_CONFIG_FILE_SIZE;
}
}  // namespace

ArkwebPushGlobalVersion::ArkwebPushGlobalVersion(const std::string& version)
{
    uint32_t fields[VERSION_FIELD_COUNT] = {0};
    auto& [major, minor, build, revision] = fields;
    size_t begin = 0;
    int32_t count = 0;
    for (size_t i = 0; i <= version.size(); ++i) {
        if (i < version.size() && version[i] != '.') {
            continue;
        }
        if (count == VERSION_FIELD_COUNT) {
            return;
        }
        auto result = std::from_chars(version.data() + begin, version.data() + i, fields[count]);
        if (result.ec != std::errc{} || result.ptr != version.data() + i) {
            return;
        }
        ++count;
        begin = i + 1;
    }
    if (count != VERSION_FIELD_COUNT) {
        return;
    }
    major_ = major;
    minor_ = minor;
    build_ = build;
    revision_ = revision;
    valid_ = true;
}

bool ArkwebPushGlobalVersion::IsValid() const
{
    return valid_;
}

bool ArkwebPushGlobalVersion::operator>=(const ArkwebPushGlobalVersion& other) const
{
    return std::tie(major_, minor_, build_, revision_) >=
        std::tie(other.major_, other.minor_, other.build_, other.revision_);
}

std::string ArkwebPushGlobalVersion::ToString() const
{
    if (!valid_) {
        return "";
    }
    return std::to_string(major_) + "." + std::to_string(minor_) + "." + std::to_string(build_) + "." +
        std::to_string(revision_);
}

ArkwebPushGlobalVersion BrowserPermissionConfig::ParseVersion(const std::string& path)
{
    ArkwebPushGlobalVersion version;
    if (!IsRegularFileWithinSizeLimit(path)) {
        return version;
    }
    std::ifstream file(path);
    std::string line;
    size_t prefixLen = strlen(VERSION_PREFIX);
    while (std::getline(file, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.rfind(VERSION_PREFIX, 0) == 0) {
            version = ArkwebPushGlobalVersion(line.substr(prefixLen));
            break;
        }
    }
    return version;
}

bool BrowserPermissionConfig::IsPermissionCheckEnabled()
{
    return IsPermissionCheckEnabled(ARKWEB_PUSH_GLOBAL_PREFAB, ARKWEB_PUSH_GLOBAL_DOWNLOAD);
}

bool BrowserPermissionConfig::IsPermissionCheckEnabled(const std::string& prefabDir, const std::string& downloadDir)
{
    ArkwebPushGlobalVersion prefabVersion = ParseVersion(prefabDir + "/" + VERSION_FILE_NAME);
    ArkwebPushGlobalVersion downloadVersion = ParseVersion(downloadDir + "/" + VERSION_FILE_NAME);
    if (!prefabVersion.IsValid() && !downloadVersion.IsValid()) {
        LOG_I(BMS_TAG_DEFAULT, "no valid version, permission check disabled");
        return false;
    }
    std::string confDir;
    if (!prefabVersion.IsValid()) {
        confDir = downloadDir;
    } else if (!downloadVersion.IsValid()) {
        confDir = prefabDir;
    } else {
        confDir = (downloadVersion >= prefabVersion) ? downloadDir : prefabDir;
    }
    LOG_I(BMS_TAG_DEFAULT,
        "use default_browser.conf in %{private}s, prefabVersion: %{public}s, downloadVersion: %{public}s",
        confDir.c_str(), prefabVersion.ToString().c_str(), downloadVersion.ToString().c_str());
    return IsConfEnabled(confDir + "/" + DEFAULT_BROWSER_CONF_NAME);
}

bool BrowserPermissionConfig::IsConfEnabled(const std::string& path)
{
    std::ifstream file;
    if (IsRegularFileWithinSizeLimit(path)) {
        file.open(path);
    }
    if (!file.is_open()) {
        LOG_I(BMS_TAG_DEFAULT, "default_browser.conf not open, permission check disabled");
        return false;
    }
    std::string line;
    while (std::getline(file, line)) {
        if (line.rfind(ENABLE_TRUE, 0) == 0) {
            return true;
        }
    }
    return false;
}
} // namespace AppExecFwk
} // namespace OHOS
