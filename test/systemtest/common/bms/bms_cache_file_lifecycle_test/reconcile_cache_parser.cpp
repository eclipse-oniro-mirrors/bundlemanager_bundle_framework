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

#include "reconcile_cache_parser.h"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <sys/stat.h>
#include <unistd.h>

namespace OHOS {
namespace AppExecFwk {
namespace {
// Mirror of the writer-side layout constants (see the sync note in the
// header). Values match installd_operator.cpp Encode/Decode.
constexpr uint8_t CACHE_MAGIC[] = {'B', 'C', 'A', 'C'};
constexpr uint32_t CACHE_HEADER_SIZE = sizeof(CACHE_MAGIC) + sizeof(uint32_t) * 2;
// Little-endian u32 field assembly: 8 bits per byte of the wire format.
constexpr uint32_t BITS_PER_BYTE = 8;
// v4 (v13): the userIds set rides after the module list. No format-3
// payload exists on any device — the cache feature ships with this change.
constexpr uint32_t CACHE_FORMAT_VERSION = 4;
constexpr uint32_t MAX_CACHE_STRING_BYTES = 64 * 1024;
constexpr uint32_t MAX_CACHE_MODULE_COUNT = 1024;
constexpr uint32_t MAX_CACHE_USER_COUNT = 1024;
constexpr uint64_t MAX_CACHE_FILE_BYTES = 1024 * 1024;

bool ReadU32(const uint8_t *&cursor, const uint8_t *end, uint32_t &value)
{
    if (cursor == nullptr || end == nullptr || static_cast<size_t>(end - cursor) < sizeof(uint32_t)) {
        return false;
    }
    value = 0;
    for (uint32_t i = 0; i < sizeof(uint32_t); ++i) {
        value |= static_cast<uint32_t>(cursor[i]) << (i * BITS_PER_BYTE);
    }
    cursor += sizeof(uint32_t);
    return true;
}

bool ReadStringField(const uint8_t *&cursor, const uint8_t *end, std::string &value)
{
    uint32_t length = 0;
    if (!ReadU32(cursor, end, length) || length > MAX_CACHE_STRING_BYTES ||
        static_cast<uint32_t>(end - cursor) < length) {
        return false;
    }
    value.assign(reinterpret_cast<const char *>(cursor), length);
    cursor += length;
    return true;
}

bool DecodeRecord(const std::vector<uint8_t> &payload, ReconcileCacheRecord &record, std::string &error)
{
    if (payload.size() < CACHE_HEADER_SIZE ||
        memcmp(payload.data(), CACHE_MAGIC, sizeof(CACHE_MAGIC)) != 0) {
        error = "bad magic or file smaller than header";
        return false;
    }
    const uint8_t *cursor = payload.data() + sizeof(CACHE_MAGIC);
    const uint8_t *end = payload.data() + payload.size();
    uint32_t formatVersion = 0;
    uint32_t payloadSize = 0;
    if (!ReadU32(cursor, end, formatVersion) || !ReadU32(cursor, end, payloadSize) ||
        formatVersion != CACHE_FORMAT_VERSION ||
        payloadSize != static_cast<uint32_t>(end - cursor)) {
        error = "format version or payload size mismatch";
        return false;
    }
    if (!ReadStringField(cursor, end, record.bundleName) ||
        !ReadStringField(cursor, end, record.entryModuleName) ||
        !ReadStringField(cursor, end, record.entryAbilityName)) {
        error = "string field truncated";
        return false;
    }
    uint32_t versionCode = 0;
    if (!ReadU32(cursor, end, versionCode)) {
        error = "versionCode truncated";
        return false;
    }
    record.versionCode = versionCode;
    if (cursor >= end) {
        error = "entryVisible truncated";
        return false;
    }
    record.entryVisible = (*cursor != 0);
    ++cursor;
    if (cursor >= end) {
        error = "isSystemApp truncated";
        return false;
    }
    record.isSystemApp = (*cursor != 0);
    ++cursor;
    if (!ReadU32(cursor, end, record.bundleType)) {
        error = "bundleType truncated";
        return false;
    }
    uint32_t moduleCount = 0;
    if (!ReadU32(cursor, end, moduleCount) || moduleCount > MAX_CACHE_MODULE_COUNT) {
        error = "module count invalid";
        return false;
    }
    record.modules.resize(moduleCount);
    for (uint32_t i = 0; i < moduleCount; ++i) {
        if (!ReadStringField(cursor, end, record.modules[i].moduleName) ||
            !ReadStringField(cursor, end, record.modules[i].hapPath)) {
            error = "module field truncated";
            return false;
        }
    }
    // v4 (v13): the user set rides after the module list. A value beyond
    // int32 is a corrupt record, not a user id.
    uint32_t userCount = 0;
    if (!ReadU32(cursor, end, userCount) || userCount > MAX_CACHE_USER_COUNT) {
        error = "user count invalid";
        return false;
    }
    record.userIds.resize(userCount);
    for (uint32_t i = 0; i < userCount; ++i) {
        uint32_t userId = 0;
        if (!ReadU32(cursor, end, userId) ||
            userId > static_cast<uint32_t>(std::numeric_limits<int32_t>::max())) {
            error = "user field truncated";
            return false;
        }
        record.userIds[i] = static_cast<int32_t>(userId);
    }
    // A complete record must consume the payload exactly: a half-written
    // file (never produced by the atomic replace, but asserted here so any
    // regression is caught) leaves trailing bytes or hits a truncation above.
    if (cursor != end) {
        error = "trailing bytes after record";
        return false;
    }
    return true;
}
}  // namespace

bool ParseReconcileCacheFile(const std::string &path, ReconcileCacheRecord &record, std::string &error)
{
    struct stat st = {};
    if (stat(path.c_str(), &st) != 0) {
        error = "stat failed, errno: " + std::to_string(errno);
        return false;
    }
    if (!S_ISREG(st.st_mode) || st.st_size <= 0 || static_cast<uint64_t>(st.st_size) > MAX_CACHE_FILE_BYTES) {
        error = "not a regular file or size abnormal, size: " + std::to_string(st.st_size);
        return false;
    }
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        error = "open failed, errno: " + std::to_string(errno);
        return false;
    }
    const auto size = static_cast<size_t>(st.st_size);
    std::vector<uint8_t> buffer(size);
    size_t totalRead = 0;
    while (totalRead < size) {
        ssize_t readSize = read(fd, buffer.data() + totalRead, size - totalRead);
        if (readSize < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (readSize == 0) {
            break;
        }
        totalRead += static_cast<size_t>(readSize);
    }
    close(fd);
    if (totalRead != size) {
        error = "read incomplete";
        return false;
    }
    return DecodeRecord(buffer, record, error);
}
}  // namespace AppExecFwk
}  // namespace OHOS
