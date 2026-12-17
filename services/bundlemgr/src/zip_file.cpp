/*
 * Copyright (c) 2021-2022 Huawei Device Co., Ltd.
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

#include "zip_file.h"

#include <ostream>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>
#include <memory>
#include <sys/stat.h>
#include <utility>

#include "app_log_wrapper.h"
#include "bundle_service_constants.h"
#include "securec.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
constexpr uint32_t MAX_FILE_PATH = 4096;
constexpr uint64_t MAX_ZIP64_ENTRIES = 655350;
constexpr uint32_t UNZIP_BUFFER_SIZE = 1024;
constexpr uint32_t UNZIP_BUF_IN_LEN = 160 * UNZIP_BUFFER_SIZE;   // in  buffer length: 160KB
constexpr uint32_t UNZIP_BUF_OUT_LEN = 320 * UNZIP_BUFFER_SIZE;  // out buffer length: 320KB
constexpr uint32_t LOCAL_HEADER_SIGNATURE = 0x04034b50;
constexpr uint32_t CENTRAL_SIGNATURE = 0x02014b50;
constexpr uint32_t EOCD_SIGNATURE = 0x06054b50;
constexpr uint32_t DATA_DESC_SIGNATURE = 0x08074b50;
constexpr uint32_t FLAG_DATA_DESC = 0x8;
constexpr size_t FILE_READ_COUNT = 1;
// A descriptor stores compressed and uncompressed size fields of equal width.
constexpr size_t ZIP_DESCRIPTOR_SIZE_FIELD_COUNT = 2;

constexpr uint32_t ZIP64_EOCD_SIGNATURE = 0x06064b50;
constexpr uint32_t ZIP64_LOCATOR_SIGNATURE = 0x07064b50;
constexpr uint16_t ZIP64_EXTRA_ID = 0x0001;
constexpr uint32_t ZIP32_SENTINEL = UINT32_MAX;
constexpr uint16_t ZIP16_SENTINEL = UINT16_MAX;
constexpr size_t ZIP_BYTE_BITS = 8;
// Extra fields start with a uint16_t tag and a uint16_t payload length.
constexpr size_t ZIP_EXTRA_HEADER_SIZE = sizeof(uint16_t) + sizeof(uint16_t);
// The ZIP64 record size excludes the signature and the record-size field itself.
constexpr size_t ZIP64_EOCD_HEADER_SIZE = sizeof(uint32_t) + sizeof(uint64_t);

struct __attribute__((packed)) Zip64EndDirLocator {
    uint32_t signature = 0;
    uint32_t numDiskWithZip64EndDir = 0;
    uint64_t offset = 0;
    uint32_t totalDisks = 0;
};

struct __attribute__((packed)) Zip64EndDir {
    uint32_t signature = 0;
    uint64_t sizeOfZip64EndDir = 0;
    uint16_t versionMade = 0;
    uint16_t versionNeeded = 0;
    uint32_t numDisk = 0;
    uint32_t startDiskofCentralDir = 0;
    uint64_t totalEntriesInThisDisk = 0;
    uint64_t totalEntries = 0;
    uint64_t sizeOfCentralDir = 0;
    uint64_t offset = 0;
};

struct Zip64ExtraRequirements {
    bool uncompressedSize = false;
    bool compressedSize = false;
    bool offset = false;
    bool disk = false;
    bool local = false;
};

struct DescriptorRange {
    uint64_t start = 0;
    uint64_t limit = 0;
};

struct InflateOutputState {
    uint64_t produced = 0;
    uLong crc = crc32(0, Z_NULL, 0);
};

bool SeekFile(FILE *file, uint64_t offset)
{
    return file != nullptr && offset <= static_cast<uint64_t>(std::numeric_limits<off_t>::max()) &&
        fseeko(file, static_cast<off_t>(offset), SEEK_SET) == 0;
}

bool ReadZip64Value(const std::vector<uint8_t> &extra, size_t &cursor, size_t end, bool needed, uint64_t &value)
{
    if (!needed) {
        return true;
    }
    if (end - cursor < sizeof(value)) {
        return false;
    }
    value = 0;
    for (size_t i = 0; i < sizeof(value); ++i) {
        value |= static_cast<uint64_t>(extra[cursor++]) << (ZIP_BYTE_BITS * i);
    }
    return true;
}

bool IsZeroPadding(const std::vector<uint8_t> &extra, size_t pos)
{
    if (!std::all_of(extra.begin() + pos, extra.end(), [](uint8_t byte) { return byte == 0; })) {
        APP_LOGE("ZIP64 extra has an incomplete header at byte %{public}zu", pos);
        return false;
    }
    return true;
}

// ZIP on-disk fields retain their format widths. Only the normalized values are 64 bit.
bool ReadZip64Extra(const std::vector<uint8_t> &extra, const Zip64ExtraRequirements &required, ZipEntry &entry)
{
    bool found = false;
    size_t pos = 0;
    while (pos < extra.size()) {
        if (extra.size() - pos < ZIP_EXTRA_HEADER_SIZE) {
            if (!IsZeroPadding(extra, pos)) {
                return false;
            }
            break;
        }
        uint16_t id = extra[pos] | (static_cast<uint16_t>(extra[pos + 1]) << ZIP_BYTE_BITS);
        const size_t sizePos = pos + sizeof(id);
        uint16_t size = extra[sizePos] | (static_cast<uint16_t>(extra[sizePos + 1]) << ZIP_BYTE_BITS);
        pos += ZIP_EXTRA_HEADER_SIZE;
        if (size > extra.size() - pos) {
            APP_LOGE("ZIP64 extra field extends past its declared range at byte %{public}zu", pos);
            return false;
        }
        if (id != ZIP64_EXTRA_ID) {
            pos += size;
            continue;
        }
        if (found) {
            APP_LOGE("duplicate ZIP64 extra field");
            return false;
        }
        found = true;
        size_t cursor = pos;
        size_t end = pos + size;
        // Unlike central extra fields, a local ZIP64 field must contain both sizes.
        if (!ReadZip64Value(extra, cursor, end, required.uncompressedSize || required.local, entry.uncompressedSize) ||
            !ReadZip64Value(extra, cursor, end, required.compressedSize || required.local, entry.compressedSize) ||
            !ReadZip64Value(extra, cursor, end, required.offset, entry.localHeaderOffset)) {
            APP_LOGE("ZIP64 extra is missing a required size or offset at byte %{public}zu", pos);
            return false;
        }
        if (required.disk && (end - cursor < sizeof(uint32_t) ||
            !std::all_of(extra.begin() + cursor, extra.begin() + cursor + sizeof(uint32_t), [](uint8_t byte) {
                return byte == 0;
            }))) {
            APP_LOGE("ZIP64 extra has an invalid disk number at byte %{public}zu", cursor);
            return false;
        }
        pos += size;
    }
    entry.hasZip64Extra = found;
    return found || !(required.uncompressedSize || required.compressedSize || required.offset || required.disk);
}

bool CheckEndDirectory(const EndDir &endDir)
{
    return endDir.signature == EOCD_SIGNATURE && endDir.commentLen == 0 && endDir.numDisk == 0 &&
        endDir.startDiskOfCentralDir == 0 && endDir.totalEntriesInThisDisk == endDir.totalEntries;
}

bool ReadZip64EndRecord(FILE *file, uint64_t start, uint64_t locatorOffset,
    const Zip64EndDirLocator &locator, Zip64EndDir &record)
{
    if (locator.numDiskWithZip64EndDir != 0 || locator.totalDisks != 1 || locator.offset > locatorOffset ||
        locatorOffset - locator.offset < sizeof(record) || !SeekFile(file, start + locator.offset) ||
        fread(&record, sizeof(record), 1, file) != 1) {
        APP_LOGE("invalid ZIP64 locator or failed reading end record at offset %{public}llu",
            static_cast<unsigned long long>(locator.offset));
        return false;
    }
    if (record.signature != ZIP64_EOCD_SIGNATURE ||
        record.sizeOfZip64EndDir < sizeof(record) - ZIP64_EOCD_HEADER_SIZE ||
        record.sizeOfZip64EndDir != locatorOffset - locator.offset - ZIP64_EOCD_HEADER_SIZE ||
        record.numDisk != 0 || record.startDiskofCentralDir != 0 ||
        record.totalEntriesInThisDisk != record.totalEntries) {
        APP_LOGE("invalid ZIP64 end record at offset %{public}llu, signature=%{public}x, size=%{public}llu",
            static_cast<unsigned long long>(locator.offset), record.signature,
            static_cast<unsigned long long>(record.sizeOfZip64EndDir));
        return false;
    }
    return true;
}

bool CheckZip64DirectoryAgreement(const EndDir &endDir, const Zip64EndDir &record)
{
    return (endDir.offset == ZIP32_SENTINEL || endDir.offset == record.offset) &&
        (endDir.sizeOfCentralDir == ZIP32_SENTINEL || endDir.sizeOfCentralDir == record.sizeOfCentralDir) &&
        (endDir.totalEntries == ZIP16_SENTINEL || endDir.totalEntries == record.totalEntries);
}

bool MatchDataDescriptor(FILE *file, uint64_t pos, uint64_t limit, size_t sizeBytes, const ZipEntry &zipEntry)
{
    uint32_t crc = 0;
    uint64_t compressedSize = 0;
    uint64_t uncompressedSize = 0;
    if (pos > limit || limit - pos < sizeof(crc) + sizeBytes * ZIP_DESCRIPTOR_SIZE_FIELD_COUNT ||
        !SeekFile(file, pos)) {
        return false;
    }
    return fread(&crc, sizeof(crc), 1, file) == 1 &&
        fread(&compressedSize, sizeBytes, 1, file) == 1 &&
        fread(&uncompressedSize, sizeBytes, 1, file) == 1 && crc == zipEntry.crc &&
        compressedSize == zipEntry.compressedSize && uncompressedSize == zipEntry.uncompressedSize;
}

bool MatchStreamingDescriptor(FILE *file, const DescriptorRange &range, size_t sizeBytes,
    uint32_t first, const ZipEntry &zipEntry)
{
    // The optional signature can also be the CRC of an unsigned descriptor.
    return MatchDataDescriptor(file, range.start, range.limit, sizeBytes, zipEntry) ||
        (first == DATA_DESC_SIGNATURE &&
        MatchDataDescriptor(file, range.start + sizeof(first), range.limit, sizeBytes, zipEntry));
}

bool CheckStreamingDescriptor(FILE *file, uint64_t pos, uint64_t limit, bool zip64Sizes, const ZipEntry &zipEntry)
{
    uint32_t first = 0;
    if (pos > limit || limit - pos < sizeof(first) || !SeekFile(file, pos) ||
        fread(&first, sizeof(first), 1, file) != 1) {
        return false;
    }
    const DescriptorRange range {pos, limit};
    if (zip64Sizes && MatchStreamingDescriptor(file, range, sizeof(uint64_t), first, zipEntry)) {
        return true;
    }
    return MatchStreamingDescriptor(file, range, sizeof(uint32_t), first, zipEntry);
}

bool CheckLocalFileName(FILE *file, uint16_t nameSize, const std::string &expectedName)
{
    std::string fileName;
    fileName.reserve(MAX_FILE_PATH);
    fileName.resize(MAX_FILE_PATH - 1);
    size_t fileLength = (nameSize >= MAX_FILE_PATH) ? (MAX_FILE_PATH - 1) : nameSize;
    if (fileLength != expectedName.length()) {
        APP_LOGE("check local header file name size failed");
        return false;
    }
    if (fread(&(fileName[0]), fileLength, FILE_READ_COUNT, file) != FILE_READ_COUNT) {
        APP_LOGE("check local header read file name failed, error: %{public}d", errno);
        return false;
    }
    fileName.resize(fileLength);
    if (expectedName != fileName) {
        APP_LOGE("check local header file name corrupted");
        return false;
    }
    return true;
}

bool ReadInflateInput(FILE *file, z_stream &zstream, BytePtr buffer, uint64_t &remaining)
{
    if (zstream.avail_in != 0 || remaining == 0) {
        return true;
    }
    size_t count = static_cast<size_t>(std::min<uint64_t>(remaining, UNZIP_BUF_IN_LEN));
    size_t actual = fread(buffer, 1, count, file);
    if (actual != count) {
        int readErr = errno;
        int streamError = ferror(file);
        APP_LOGE("unzip inflated short read, expected=%{public}zu, actual=%{public}zu, "
            "ferror=%{public}d, errno=%{public}d", count, actual, streamError, streamError ? readErr : 0);
        return false;
    }
    remaining -= count;
    zstream.next_in = buffer;
    zstream.avail_in = static_cast<uInt>(count);
    return true;
}

bool WriteInflateOutput(const ZipEntry &entry, std::ostream &dest, BytePtr buffer, size_t count,
    InflateOutputState &state)
{
    if (count > entry.uncompressedSize - state.produced) {
        APP_LOGE("unzip inflated output exceeds size, expected=%{public}llu, produced=%{public}llu, "
            "chunk=%{public}zu", static_cast<unsigned long long>(entry.uncompressedSize),
            static_cast<unsigned long long>(state.produced), count);
        return false;
    }
    if (count == 0) {
        return true;
    }
    dest.write(reinterpret_cast<const char *>(buffer), count);
    if (!dest.good()) {
        APP_LOGE("unzip inflated write failed, state=%{public}d", static_cast<int>(dest.rdstate()));
        return false;
    }
    state.produced += count;
    state.crc = crc32(state.crc, buffer, static_cast<uInt>(count));
    return true;
}

bool CheckInflateResult(const ZipEntry &entry, const z_stream &zstream, uint64_t remaining,
    uint64_t produced, uLong crc)
{
    if (remaining != 0 || zstream.avail_in != 0) {
        APP_LOGE("unzip inflated compressed size mismatch, unread=%{public}llu, unused=%{public}u",
            static_cast<unsigned long long>(remaining), zstream.avail_in);
        return false;
    }
    if (produced != entry.uncompressedSize) {
        APP_LOGE("unzip inflated output size mismatch, expected=%{public}llu, actual=%{public}llu",
            static_cast<unsigned long long>(entry.uncompressedSize), static_cast<unsigned long long>(produced));
        return false;
    }
    if (crc != entry.crc) {
        APP_LOGE("unzip inflated CRC mismatch, expected=%{public}u, actual=%{public}lu", entry.crc, crc);
        return false;
    }
    return true;
}

bool InflateEntryData(const ZipEntry &entry, std::ostream &dest, FILE *file, z_stream &zstream)
{
    Byte *const input = zstream.next_in;
    Byte *const output = zstream.next_out;
    uint64_t remaining = entry.compressedSize;
    InflateOutputState state;
    int zlibErr = Z_OK;
    while (zlibErr == Z_OK) {
        if (!ReadInflateInput(file, zstream, input, remaining)) {
            return false;
        }
        zstream.next_out = output;
        zstream.avail_out = UNZIP_BUF_OUT_LEN;
        uInt availableBefore = zstream.avail_in;
        zlibErr = inflate(&zstream, Z_NO_FLUSH);
        size_t count = UNZIP_BUF_OUT_LEN - zstream.avail_out;
        if (!WriteInflateOutput(entry, dest, output, count, state)) {
            return false;
        }
        if (zlibErr == Z_STREAM_END) {
            return CheckInflateResult(entry, zstream, remaining, state.produced, state.crc);
        }
        if (zlibErr != Z_OK) {
            APP_LOGE("unzip inflated failed, zlib code=%{public}d", zlibErr);
            return false;
        }
        if (count == 0 && availableBefore == zstream.avail_in) {
            APP_LOGE("unzip inflated made no progress, unread=%{public}llu, unused=%{public}u",
                static_cast<unsigned long long>(remaining), zstream.avail_in);
            return false;
        }
    }
    return false;
}
}  // namespace

ZipEntry::ZipEntry(const CentralDirEntry &centralEntry)
{
    compressionMethod = centralEntry.compressionMethod;
    uncompressedSize = centralEntry.uncompressedSize;
    compressedSize = centralEntry.compressedSize;
    localHeaderOffset = centralEntry.localHeaderOffset;
    crc = centralEntry.crc;
    flags = centralEntry.flags;
}

ZipFile::ZipFile(const std::string &pathName, bool parallel) : pathName_(pathName), parallel_(parallel)
{
    APP_LOGD("create instance from %{private}s, parallel mode is %{private}d", pathName_.c_str(), parallel_);
}

ZipFile::~ZipFile()
{
    Close();
}

void ZipFile::SetContentLocation(const ZipPos start, const uint64_t length)
{
    APP_LOGD("set content location start position(%{public}llu), length(%{public}llu)",
        static_cast<unsigned long long>(start), static_cast<unsigned long long>(length));
    fileStartPos_ = start;
    fileLength_ = length;
    autoDetectLength_ = length == 0;
}

bool ZipFile::ReadEndDirectory(uint64_t &eocdPos)
{
    if (fileLength_ < sizeof(EndDir)) {
        APP_LOGE("ZIP is too short for an end record, size=%{public}llu",
            static_cast<unsigned long long>(fileLength_));
        return false;
    }
    eocdPos = fileLength_ - sizeof(EndDir);
    if (!SeekFile(file_, fileStartPos_ + eocdPos) || fread(&endDir_, sizeof(endDir_), 1, file_) != 1) {
        APP_LOGE("failed reading ZIP end record at offset %{public}llu", static_cast<unsigned long long>(eocdPos));
        return false;
    }
    if (!CheckEndDirectory(endDir_)) {
        APP_LOGE("invalid ZIP end record at offset %{public}llu, signature=%{public}x, comment length=%{public}u",
            static_cast<unsigned long long>(eocdPos), endDir_.signature, endDir_.commentLen);
        return false;
    }
    return true;
}

bool ZipFile::ParseEndDirectory()
{
    uint64_t eocdPos = 0;
    if (!ReadEndDirectory(eocdPos)) {
        return false;
    }
    uint64_t offset = endDir_.offset;
    centralDirSize_ = endDir_.sizeOfCentralDir;
    totalEntries_ = endDir_.totalEntries;
    uint64_t metadataOffset = eocdPos;
    Zip64EndDirLocator locator {};
    hasZip64EndDirectory_ = eocdPos >= sizeof(locator) &&
        SeekFile(file_, fileStartPos_ + eocdPos - sizeof(locator)) &&
        fread(&locator, sizeof(locator), 1, file_) == 1 && locator.signature == ZIP64_LOCATOR_SIGNATURE;
    // Without a locator, exactly 65535 entries retains the legacy ZIP interpretation.
    // ParseAllEntries verifies that all directory records are complete.
    if (!hasZip64EndDirectory_ && (offset == ZIP32_SENTINEL || centralDirSize_ == ZIP32_SENTINEL)) {
        APP_LOGE("ZIP end record uses ZIP64 fields without a ZIP64 locator");
        return false;
    }
    if (hasZip64EndDirectory_) {
        Zip64EndDir record {};
        if (!ReadZip64EndRecord(file_, fileStartPos_, eocdPos - sizeof(locator), locator, record)) {
            return false;
        }
        if (!CheckZip64DirectoryAgreement(endDir_, record)) {
            APP_LOGE("ZIP32 and ZIP64 end record directory fields disagree");
            return false;
        }
        offset = record.offset;
        centralDirSize_ = record.sizeOfCentralDir;
        totalEntries_ = record.totalEntries;
        metadataOffset = locator.offset;
    }
    if (offset > metadataOffset || centralDirSize_ > metadataOffset - offset ||
        totalEntries_ > centralDirSize_ / sizeof(CentralDirEntry)) {
        APP_LOGE("ZIP directory out of bounds, offset=%{public}llu, bytes=%{public}llu, entries=%{public}llu",
            static_cast<unsigned long long>(offset), static_cast<unsigned long long>(centralDirSize_),
            static_cast<unsigned long long>(totalEntries_));
        return false;
    }
    if (!CheckCentralDirectoryLimits()) {
        return false;
    }
    centralDirPos_ = fileStartPos_ + offset;
    return true;
}

bool ZipFile::CheckCentralDirectoryLimits() const
{
    if (hasZip64EndDirectory_ && totalEntries_ > MAX_ZIP64_ENTRIES) {
        APP_LOGE("ZIP64 central directory exceeds entry limit: %{public}llu",
            static_cast<unsigned long long>(totalEntries_));
        return false;
    }
    return true;
}

bool ZipFile::ReadCentralEntryFields(const CentralDirEntry &directoryEntry, uint64_t currentPos,
    ZipEntry &entry) const
{
    std::string fileName(directoryEntry.nameSize, '\0');
    bool needOffset = directoryEntry.localHeaderOffset == ZIP32_SENTINEL;
    bool needDisk = directoryEntry.diskNumStart == ZIP16_SENTINEL;
    bool needSizes = directoryEntry.uncompressedSize == ZIP32_SENTINEL ||
        directoryEntry.compressedSize == ZIP32_SENTINEL;
    bool readExtra = hasZip64EndDirectory_ || needSizes || needOffset || needDisk;
    std::vector<uint8_t> extra(readExtra ? directoryEntry.extraSize : 0);
    if (fread(&fileName[0], 1, fileName.size(), file_) != fileName.size() || fileName.find('\0') != std::string::npos ||
        (!extra.empty() && fread(extra.data(), 1, extra.size(), file_) != extra.size())) {
        APP_LOGE("invalid ZIP entry name or unreadable extra at offset %{public}llu",
            static_cast<unsigned long long>(currentPos));
        return false;
    }
    entry = ZipEntry(directoryEntry);
    entry.fileName = std::move(fileName);
    if (readExtra && !ReadZip64Extra(extra, {directoryEntry.uncompressedSize == ZIP32_SENTINEL,
        directoryEntry.compressedSize == ZIP32_SENTINEL, needOffset, needDisk}, entry)) {
        return false;
    }
    return true;
}

bool ZipFile::ReadCentralDirectoryEntry(uint64_t &currentPos, uint64_t &remaining, ZipEntry &entry) const
{
    CentralDirEntry directoryEntry {};
    if (remaining < sizeof(directoryEntry) || !SeekFile(file_, currentPos) ||
        fread(&directoryEntry, sizeof(directoryEntry), 1, file_) != 1) {
        APP_LOGE("failed reading ZIP central header at offset %{public}llu",
            static_cast<unsigned long long>(currentPos));
        return false;
    }
    if (directoryEntry.signature != CENTRAL_SIGNATURE || directoryEntry.nameSize == 0 ||
        directoryEntry.nameSize >= MAX_FILE_PATH) {
        APP_LOGE("invalid ZIP central header at offset %{public}llu, signature=%{public}x, name length=%{public}u",
            static_cast<unsigned long long>(currentPos), directoryEntry.signature, directoryEntry.nameSize);
        return false;
    }
    uint64_t entrySize = sizeof(directoryEntry) + static_cast<uint64_t>(directoryEntry.nameSize) +
        directoryEntry.extraSize + directoryEntry.commentSize;
    if (entrySize > remaining ||
        (directoryEntry.diskNumStart != 0 && directoryEntry.diskNumStart != ZIP16_SENTINEL)) {
        APP_LOGE("invalid ZIP central entry range or disk at offset %{public}llu, disk=%{public}u",
            static_cast<unsigned long long>(currentPos), directoryEntry.diskNumStart);
        return false;
    }
    if (!ReadCentralEntryFields(directoryEntry, currentPos, entry)) {
        return false;
    }
    uint64_t dataLimit = centralDirPos_ - fileStartPos_;
    if (entry.localHeaderOffset > dataLimit || sizeof(LocalHeader) > dataLimit - entry.localHeaderOffset ||
        entry.compressedSize > dataLimit - entry.localHeaderOffset - sizeof(LocalHeader)) {
        APP_LOGE("ZIP local header or data out of bounds, local offset=%{public}llu, bytes=%{public}llu",
            static_cast<unsigned long long>(entry.localHeaderOffset),
            static_cast<unsigned long long>(entry.compressedSize));
        return false;
    }
    currentPos += entrySize;
    remaining -= entrySize;
    return true;
}

bool ZipFile::ParseAllEntries()
{
    uint64_t currentPos = centralDirPos_;
    uint64_t remaining = centralDirSize_;
    for (uint64_t i = 0; i < totalEntries_; ++i) {
        ZipEntry currentEntry;
        if (!ReadCentralDirectoryEntry(currentPos, remaining, currentEntry)) {
            APP_LOGE("failed parsing ZIP entry %{public}llu at offset %{public}llu",
                static_cast<unsigned long long>(i), static_cast<unsigned long long>(currentPos));
            return false;
        }
        entriesMap_.insert_or_assign(currentEntry.fileName, std::move(currentEntry));
    }
    // Legacy archives can include a digital signature or padding after their directory entries.
    if (hasZip64EndDirectory_ && remaining != 0) {
        APP_LOGE("ZIP64 central directory has %{public}llu trailing bytes at offset %{public}llu",
            static_cast<unsigned long long>(remaining), static_cast<unsigned long long>(currentPos));
        return false;
    }
    return true;
}

bool ZipFile::OpenFile(std::string &realPath)
{
    if (pathName_.length() > PATH_MAX) {
        APP_LOGE("path length(%{public}u) longer than max length(%{public}d)",
            static_cast<unsigned int>(pathName_.length()),
            PATH_MAX);
        return false;
    }
    char resolvedPath[PATH_MAX] = {};
    if (realpath(pathName_.c_str(), resolvedPath) == nullptr) {
        APP_LOGE("transform real path: %{private}s error: %{public}d", pathName_.c_str(), errno);
        return false;
    }

    realPath.assign(resolvedPath);

    FILE *tmpFile = fopen(realPath.c_str(), "rb");
    if (tmpFile == nullptr) {
        APP_LOGE("open file(%{private}s) failed, error: %{public}d", pathName_.c_str(), errno);
        return false;
    }

    struct stat st {};
    if (fstat(fileno(tmpFile), &st) != 0 || st.st_size < 0 ||
        fileStartPos_ > static_cast<uint64_t>(st.st_size)) {
        fclose(tmpFile);
        return false;
    }
    uint64_t available = static_cast<uint64_t>(st.st_size) - fileStartPos_;
    if (autoDetectLength_) {
        fileLength_ = available;
    }
    if (fileLength_ > available) {
        fclose(tmpFile);
        return false;
    }

    file_ = tmpFile;
    return true;
}

bool ZipFile::OpenParallelFiles(const std::string &realPath)
{
    for (int32_t i = 0; i < concurrency_; i++) {
        FILE *tmpFile = fopen(realPath.c_str(), "rb");
        if (tmpFile != nullptr) {
            files_.push_back(tmpFile);
            continue;
        }
        APP_LOGE("open file(%{private}s) failed, error: %{public}d", pathName_.c_str(), errno);
        isOpen_ = true;
        Close();
        return false;
    }
    return true;
}

bool ZipFile::Open()
{
    APP_LOGD("open: %{private}s", pathName_.c_str());
    if (isOpen_) {
        APP_LOGE("has already opened");
        return true;
    }
    std::string realPath;
    if (!OpenFile(realPath) || (parallel_ && !OpenParallelFiles(realPath))) {
        return false;
    }
    bool result = ParseEndDirectory() && ParseAllEntries();
    // Mark ownership before Close so every opened stream is released on failure.
    isOpen_ = true;
    if (!result) {
        Close();
    }
    return result;
}

void ZipFile::Close()
{
    APP_LOGD("close: %{private}s", pathName_.c_str());

    if (!isOpen_ || file_ == nullptr) {
        APP_LOGW("file is not opened");
        return;
    }

    entriesMap_.clear();
    isOpen_ = false;

    if (fclose(file_) != 0) {
        APP_LOGW("close failed err: %{public}d", errno);
    }
    file_ = nullptr;
    if (parallel_) {
        for (size_t i = 0; i < files_.size(); i++) {
            if (fclose(files_[i]) != 0) {
                APP_LOGW("close failed err: %{public}d", errno);
            }
            files_[i] = nullptr;
        }
        files_.clear();
    }
}

// Get all file zipEntry in this file
const ZipEntryMap &ZipFile::GetAllEntries() const
{
    return entriesMap_;
}

bool ZipFile::HasEntry(const std::string &entryName) const
{
    return entriesMap_.find(entryName) != entriesMap_.end();
}

bool ZipFile::IsDirExist(const std::string &dir) const
{
    APP_LOGD("target dir: %{public}s", dir.c_str());
    if (dir.empty()) {
        APP_LOGE("target dir is empty");
        return false;
    }

    auto tempDir = dir;
    if (tempDir.back() != ServiceConstants::FILE_SEPARATOR_CHAR) {
        tempDir.push_back(ServiceConstants::FILE_SEPARATOR_CHAR);
    }

    for (const auto &item : entriesMap_) {
        if (item.first.find(tempDir) == 0) {
            APP_LOGD("find target dir, fileName : %{public}s", item.first.c_str());
            return true;
        }
    }
    APP_LOGD("target dir not found, dir : %{public}s", dir.c_str());
    return false;
}

bool ZipFile::GetEntry(const std::string &entryName, ZipEntry &resultEntry) const
{
    APP_LOGD("get entry by name: %{public}s", entryName.c_str());
    auto iter = entriesMap_.find(entryName);
    if (iter != entriesMap_.end()) {
        resultEntry = iter->second;
        APP_LOGD("get entry succeed");
        return true;
    }
    APP_LOGE("get entry failed");
    return false;
}

size_t ZipFile::GetLocalHeaderSize(const uint16_t nameSize, const uint16_t extraSize) const
{
    return sizeof(LocalHeader) + nameSize + extraSize;
}

bool ZipFile::CheckDataDescInternal(const ZipEntry &zipEntry, const LocalHeader &localHeader, FILE *file) const
{
    uint32_t crcLocal = localHeader.crc;
    ZipEntry localEntry;
    localEntry.compressedSize = localHeader.compressedSize;
    localEntry.uncompressedSize = localHeader.uncompressedSize;
    const bool localUsesZip64Sizes = localHeader.compressedSize == ZIP32_SENTINEL ||
        localHeader.uncompressedSize == ZIP32_SENTINEL;
    if (hasZip64EndDirectory_ || zipEntry.hasZip64Extra || localUsesZip64Sizes) {
        std::vector<uint8_t> extra(localHeader.extraSize);
        uint64_t extraPos = fileStartPos_ + zipEntry.localHeaderOffset + sizeof(LocalHeader) + localHeader.nameSize;
        if (!SeekFile(file, extraPos) ||
            (!extra.empty() && fread(extra.data(), 1, extra.size(), file) != extra.size()) ||
            !ReadZip64Extra(extra, {localHeader.uncompressedSize == ZIP32_SENTINEL,
                localHeader.compressedSize == ZIP32_SENTINEL, false, false, true}, localEntry)) {
            APP_LOGE("invalid ZIP64 local extra at offset %{public}llu", static_cast<unsigned long long>(extraPos));
            return false;
        }
    }
    if (localHeader.flags & FLAG_DATA_DESC) {
        // Streaming local sizes may be unknown (zero), but any known size must agree.
        if ((localEntry.compressedSize != 0 && localEntry.compressedSize != zipEntry.compressedSize) ||
            (localEntry.uncompressedSize != 0 && localEntry.uncompressedSize != zipEntry.uncompressedSize)) {
            APP_LOGE("ZIP streaming local sizes disagree at offset %{public}llu",
                static_cast<unsigned long long>(zipEntry.localHeaderOffset));
            return false;
        }
        uint64_t descPos = GetEntryDataOffset(zipEntry, localHeader.extraSize) + zipEntry.compressedSize;
        // An entry can use ZIP64 only for its offset and still have a 64-bit descriptor.
        const bool zip64Sizes = zipEntry.hasZip64Extra || localEntry.hasZip64Extra;
        if (!CheckStreamingDescriptor(file, descPos, centralDirPos_, zip64Sizes, zipEntry)) {
            APP_LOGE("invalid ZIP data descriptor at offset %{public}llu", static_cast<unsigned long long>(descPos));
            return false;
        }
        return true;
    }
    if ((localHeader.compressedSize != ZIP32_SENTINEL &&
        localHeader.compressedSize != zipEntry.compressedSize) ||
        (localHeader.uncompressedSize != ZIP32_SENTINEL &&
        localHeader.uncompressedSize != zipEntry.uncompressedSize)) {
        APP_LOGE("ZIP local and central sizes disagree at offset %{public}llu",
            static_cast<unsigned long long>(zipEntry.localHeaderOffset));
        return false;
    }
    if (crcLocal != zipEntry.crc || localEntry.compressedSize != zipEntry.compressedSize ||
        localEntry.uncompressedSize != zipEntry.uncompressedSize) {
        APP_LOGE("ZIP local CRC or size mismatch at offset %{public}llu",
            static_cast<unsigned long long>(zipEntry.localHeaderOffset));
        return false;
    }
    return true;
}

bool ZipFile::CheckDataDesc(const ZipEntry &zipEntry, const LocalHeader &localHeader) const
{
    return CheckDataDescInternal(zipEntry, localHeader, file_);
}

bool ZipFile::ReadLocalHeader(const ZipEntry &zipEntry, FILE *file, LocalHeader &localHeader) const
{
    if (zipEntry.localHeaderOffset > fileLength_ ||
        sizeof(LocalHeader) > fileLength_ - zipEntry.localHeaderOffset) {
        APP_LOGE("check local file header offset overflow");
        return false;
    }

    if (!SeekFile(file, fileStartPos_ + zipEntry.localHeaderOffset)) {
        APP_LOGE("check local header seek failed, error: %{public}d", errno);
        return false;
    }

    if (fread(&localHeader, sizeof(LocalHeader), FILE_READ_COUNT, file) != FILE_READ_COUNT) {
        APP_LOGE("check local header read localheader failed, error: %{public}d", errno);
        return false;
    }
    return true;
}

bool ZipFile::CheckCoherencyLocalHeaderInternal(const ZipEntry &zipEntry, uint16_t &extraSize, FILE *file) const
{
    std::lock_guard<std::mutex> guard(checkCoherencyLocalHeaderInternalMutex_);
    LocalHeader localHeader {};
    if (!ReadLocalHeader(zipEntry, file, localHeader)) {
        return false;
    }

    if ((localHeader.signature != LOCAL_HEADER_SIGNATURE) ||
        (zipEntry.compressionMethod != localHeader.compressionMethod) || localHeader.flags != zipEntry.flags ||
        (localHeader.flags & 1) != 0) {
        APP_LOGE("invalid ZIP local signature, compression method or flags at offset %{public}llu",
            static_cast<unsigned long long>(zipEntry.localHeaderOffset));
        return false;
    }

    // current only support store and Z_DEFLATED method
    if ((zipEntry.compressionMethod != Z_DEFLATED) && (zipEntry.compressionMethod != 0)) {
        APP_LOGE("check local header compressionMethod(%{public}d) not support", zipEntry.compressionMethod);
        return false;
    }

    uint64_t headerSize = GetLocalHeaderSize(localHeader.nameSize, localHeader.extraSize);
    uint64_t limit = centralDirPos_ - fileStartPos_;
    if (localHeader.nameSize >= MAX_FILE_PATH || zipEntry.localHeaderOffset > limit ||
        headerSize > limit - zipEntry.localHeaderOffset ||
        zipEntry.compressedSize > limit - zipEntry.localHeaderOffset - headerSize) {
        APP_LOGE("ZIP local header or payload out of bounds at offset %{public}llu",
            static_cast<unsigned long long>(zipEntry.localHeaderOffset));
        return false;
    }
    if (!CheckLocalFileName(file, localHeader.nameSize, zipEntry.fileName)) {
        return false;
    }
    if (!CheckDataDescInternal(zipEntry, localHeader, file)) {
        APP_LOGE("check data desc failed");
        return false;
    }

    extraSize = localHeader.extraSize;
    return true;
}

bool ZipFile::CheckCoherencyLocalHeader(const ZipEntry &zipEntry, uint16_t &extraSize) const
{
    return CheckCoherencyLocalHeaderInternal(zipEntry, extraSize, file_);
}


bool ZipFile::SeekToEntryStartInternal(const ZipEntry &zipEntry, const uint16_t extraSize, FILE *file) const
{
    uint64_t headerSize = GetLocalHeaderSize(zipEntry.fileName.length(), extraSize);
    uint64_t limit = centralDirPos_ - fileStartPos_;
    if (zipEntry.localHeaderOffset > limit || headerSize > limit - zipEntry.localHeaderOffset ||
        zipEntry.compressedSize > limit - zipEntry.localHeaderOffset - headerSize) {
        return false;
    }
    return SeekFile(file, fileStartPos_ + zipEntry.localHeaderOffset + headerSize);
}

bool ZipFile::SeekToEntryStart(const ZipEntry &zipEntry, const uint16_t extraSize) const
{
    return SeekToEntryStartInternal(zipEntry, extraSize, file_);
}

bool ZipFile::UnzipWithStore(const ZipEntry &zipEntry, const uint16_t extraSize, std::ostream &dest, FILE *file,
    size_t maxUncompressedSize) const
{
    if (maxUncompressedSize != 0 && zipEntry.uncompressedSize > maxUncompressedSize) {
        APP_LOGE("unzip store output exceeds limit %{public}zu", maxUncompressedSize);
        return false;
    }
    if (zipEntry.compressedSize != zipEntry.uncompressedSize) {
        APP_LOGE("unzip store size mismatch, compressed=%{public}llu, uncompressed=%{public}llu",
            static_cast<unsigned long long>(zipEntry.compressedSize),
            static_cast<unsigned long long>(zipEntry.uncompressedSize));
        return false;
    }
    if (!SeekToEntryStartInternal(zipEntry, extraSize, file)) {
        APP_LOGE("unzip store seek or data range invalid");
        return false;
    }
    uint64_t remainSize = zipEntry.compressedSize;
    std::vector<Byte> readBuffer(UNZIP_BUF_OUT_LEN);
    uLong crc = crc32(0, Z_NULL, 0);
    while (remainSize > 0) {
        size_t readLen = static_cast<size_t>(std::min<uint64_t>(remainSize, readBuffer.size()));
        size_t actual = fread(readBuffer.data(), 1, readLen, file);
        if (actual != readLen) {
            int readErr = errno;
            int streamError = ferror(file);
            APP_LOGE("unzip store short read, expected=%{public}zu, actual=%{public}zu, "
                "ferror=%{public}d, errno=%{public}d", readLen, actual, streamError, streamError ? readErr : 0);
            return false;
        }
        dest.write(reinterpret_cast<const char *>(readBuffer.data()), readLen);
        if (!dest.good()) {
            APP_LOGE("unzip store write failed, state=%{public}d", static_cast<int>(dest.rdstate()));
            return false;
        }
        crc = crc32(crc, readBuffer.data(), static_cast<uInt>(readLen));
        remainSize -= readLen;
    }
    if (crc != zipEntry.crc) {
        APP_LOGE("unzip store CRC mismatch, expected=%{public}u, actual=%{public}lu", zipEntry.crc, crc);
        return false;
    }
    return true;
}

bool ZipFile::InitZStream(z_stream &zstream) const
{
    // init zlib stream
    if (memset_s(&zstream, sizeof(z_stream), 0, sizeof(z_stream))) {
        APP_LOGE("unzip stream buffer init failed");
        return false;
    }
    int32_t zlibErr = inflateInit2(&zstream, -MAX_WBITS);
    if (zlibErr != Z_OK) {
        APP_LOGE("unzip inflated init failed, zlib code=%{public}d", zlibErr);
        return false;
    }

    BytePtr bufOut = new (std::nothrow) Byte[UNZIP_BUF_OUT_LEN];
    if (bufOut == nullptr) {
        APP_LOGE("unzip inflated new out buffer failed");
        inflateEnd(&zstream);
        return false;
    }

    BytePtr bufIn = new (std::nothrow) Byte[UNZIP_BUF_IN_LEN];
    if (bufIn == nullptr) {
        APP_LOGE("unzip inflated new in buffer failed");
        delete[] bufOut;
        inflateEnd(&zstream);
        return false;
    }
    zstream.next_out = bufOut;
    zstream.next_in = bufIn;
    zstream.avail_out = UNZIP_BUF_OUT_LEN;
    return true;
}

bool ZipFile::UnzipWithInflated(const ZipEntry &zipEntry, const uint16_t extraSize, std::ostream &dest,
    FILE *file, size_t maxUncompressedSize) const
{
    if (maxUncompressedSize != 0 && zipEntry.uncompressedSize > maxUncompressedSize) {
        APP_LOGE("unzip inflated output exceeds limit %{public}zu", maxUncompressedSize);
        return false;
    }
    if (!SeekToEntryStartInternal(zipEntry, extraSize, file)) {
        APP_LOGE("unzip inflated seek or data range invalid");
        return false;
    }
    z_stream zstream {};
    if (!InitZStream(zstream)) {
        return false;
    }
    std::unique_ptr<Byte[]> bufIn(zstream.next_in);
    std::unique_ptr<Byte[]> bufOut(zstream.next_out);
    bool result = InflateEntryData(zipEntry, dest, file, zstream);
    inflateEnd(&zstream);
    return result;
}

ZipPos ZipFile::GetEntryDataOffset(const ZipEntry &zipEntry, const uint16_t extraSize) const
{
    // get entry data offset relative file
    ZipPos offset = zipEntry.localHeaderOffset;

    offset += GetLocalHeaderSize(zipEntry.fileName.length(), extraSize);
    offset += fileStartPos_;

    return offset;
}

bool ZipFile::GetDataOffsetRelative(const std::string &file, ZipPos &offset, uint64_t &length) const
{
    APP_LOGD("get data relative offset for file %{private}s", file.c_str());

    ZipEntry zipEntry;
    if (!GetEntry(file, zipEntry)) {
        APP_LOGE("extract file: not find file");
        return false;
    }

    uint16_t extraSize = 0;
    if (!CheckCoherencyLocalHeaderInternal(zipEntry, extraSize, file_)) {
        APP_LOGE("check coherency local header failed");
        return false;
    }

    offset = GetEntryDataOffset(zipEntry, extraSize);
    length = zipEntry.compressedSize;
    if (offset + length > fileStartPos_ + fileLength_) {
        APP_LOGE("check entry data offset failed, offset(%{public}llu) + length(%{public}llu) > "
            "zip content end(%{public}llu)",
            offset,
            static_cast<unsigned long long>(length),
            fileStartPos_ + fileLength_);
        return false;
    }
    return true;
}

bool ZipFile::ExtractFile(const std::string &file, std::ostream &dest, size_t maxUncompressedSize) const
{
    APP_LOGD("extract file %{private}s", file.c_str());

    ZipEntry zipEntry;
    if (!GetEntry(file, zipEntry)) {
        APP_LOGE("extract file: not find file");
        return false;
    }

    uint16_t extraSize = 0;
    if (!CheckCoherencyLocalHeaderInternal(zipEntry, extraSize, file_)) {
        APP_LOGE("check coherency local header failed");
        return false;
    }

    bool ret = true;
    if (zipEntry.compressionMethod == 0) {
        ret = UnzipWithStore(zipEntry, extraSize, dest, file_, maxUncompressedSize);
    } else {
        ret = UnzipWithInflated(zipEntry, extraSize, dest, file_, maxUncompressedSize);
    }

    return ret;
}

void ZipFile::GetFileHandler(int32_t &resourceId) const
{
    resourceId %= concurrency_;
    while (!mtxes_[resourceId].try_lock()) {
        resourceId = (resourceId + 1) % concurrency_;
    }
}

void ZipFile::ReleaseFileHandler(const int32_t resourceId) const
{
    mtxes_[resourceId].unlock();
}

bool ZipFile::ExtractFileParallel(const std::string &file, std::ostream &dest, size_t maxUncompressedSize) const
{
    APP_LOGD("extract file %{private}s", file.c_str());

    ZipEntry zipEntry;
    if (!GetEntry(file, zipEntry)) {
        APP_LOGE("extract file: not find file");
        return false;
    }

    int resourceId = sched_getcpu();
    APP_LOGD("get file handler with initial id %{private}d", resourceId);
    GetFileHandler(resourceId);
    APP_LOGD("get file handler id %{private}d success", resourceId);

    uint16_t extraSize = 0;
    if (!CheckCoherencyLocalHeaderInternal(zipEntry, extraSize, files_[resourceId])) {
        APP_LOGE("check coherency local header failed");
        ReleaseFileHandler(resourceId);
        return false;
    }

    bool ret = true;
    if (zipEntry.compressionMethod == 0) {
        ret = UnzipWithStore(zipEntry, extraSize, dest, files_[resourceId], maxUncompressedSize);
    } else {
        ret = UnzipWithInflated(zipEntry, extraSize, dest, files_[resourceId], maxUncompressedSize);
    }

    APP_LOGD("release file handler id %{private}d", resourceId);
    ReleaseFileHandler(resourceId);
    APP_LOGD("release file handler id %{private}d success", resourceId);

    return ret;
}
}  // namespace AppExecFwk
}  // namespace OHOS
