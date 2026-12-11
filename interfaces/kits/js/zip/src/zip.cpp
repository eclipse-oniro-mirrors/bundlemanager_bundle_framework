/*
 * Copyright (c) 2022-2025 Huawei Device Co., Ltd.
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
#include "zip.h"

#include <fcntl.h>
#include <list>
#include <mutex>
#include <stdio.h>
#include <string>
#include <unordered_map>
#include <unistd.h>
#include <vector>

#include "app_log_wrapper.h"
#include "appexecfwk_errors.h"
#include "bundle_errors.h"
#include "business_error_map.h"
#include "directory_ex.h"
#include "event_handler.h"
#include "ffrt.h"
#include "file_path.h"
#include "zip_internal.h"
#include "zip_reader.h"
#include "zip_writer.h"

using namespace OHOS::AppExecFwk;

namespace OHOS {
namespace AppExecFwk {
namespace LIBZIP {
std::string BuildBusinessErrorMessage(int32_t err, const std::string &detailMessage)
{
    std::string errMessage = BusinessErrorNS::ERR_MSG_BUSINESS_ERROR;
    auto iter = errMessage.find("$");
    if (iter != std::string::npos) {
        errMessage = errMessage.replace(iter, 1, std::to_string(err));
    }

    if (!detailMessage.empty()) {
        errMessage += detailMessage;
        return errMessage;
    }

    std::unordered_map<int32_t, const char*> errMap;
    BusinessErrorMap::GetErrMap(errMap);
    if (errMap.find(err) != errMap.end()) {
        errMessage += errMap[err];
    }
    return errMessage;
}

namespace {
using FilterCallback = std::function<bool(const FilePath &)>;
using DirectoryCreator = std::function<bool(FilePath &, FilePath &)>;
using WriterFactory = std::function<std::unique_ptr<WriterDelegate>(FilePath &, FilePath &)>;

const std::string SEPARATOR = "/";
const char HIDDEN_SEPARATOR = '.';
const std::string ZIP = ".zip";

struct UnzipParam {
    FilterCallback filterCB = nullptr;
    bool logSkippedFiles = false;
};

struct ZipResult {
    ErrCode errCode = ERR_OK;
    std::string detailMessage;
};

ZipResult MakeZipResult(ErrCode errCode, const std::string &detailMessage = "")
{
    return ZipResult { errCode, detailMessage };
}

bool HasZipResultFailed(const ZipResult &ret, std::mutex &retMutex)
{
    std::lock_guard<std::mutex> lock(retMutex);
    return ret.errCode != ERR_OK;
}

void SetFirstZipError(ZipResult &ret, std::mutex &retMutex, const ZipResult &result)
{
    std::lock_guard<std::mutex> lock(retMutex);
    if (ret.errCode == ERR_OK) {
        ret = result;
    }
}

class FfrtTaskWaiter {
public:
    explicit FfrtTaskWaiter(std::vector<ffrt::dependence> &handles) : handles_(handles) {}
    ~FfrtTaskWaiter()
    {
        Wait();
    }

    void Wait()
    {
        if (!waited_) {
            ffrt::wait(handles_);
            waited_ = true;
        }
    }

private:
    std::vector<ffrt::dependence> &handles_;
    bool waited_ = false;
};

bool IsHiddenFile(const FilePath &filePath)
{
    FilePath localFilePath = filePath;
    if (!localFilePath.Value().empty()) {
        return localFilePath.Value()[0] == HIDDEN_SEPARATOR;
    } else {
        return false;
    }
}
bool ExcludeNoFilesFilter(const FilePath &filePath)
{
    return true;
}

bool ExcludeHiddenFilesFilter(const FilePath &filePath)
{
    return !IsHiddenFile(filePath);
}

std::vector<FileAccessor::DirectoryContentEntry> ListDirectoryContent(const FilePath &filePath, bool& isSuccess)
{
    FilePath curPath = filePath;
    std::vector<FileAccessor::DirectoryContentEntry> fileDirectoryVector;
    std::vector<std::string> filelist;
    isSuccess = FilePath::GetZipAllDirFiles(curPath.Value(), filelist);
    if (isSuccess) {
        APP_LOGD("f.size=%{public}zu", filelist.size());
        for (size_t i = 0; i < filelist.size(); i++) {
            std::string str(filelist[i]);
            if (!str.empty()) {
                fileDirectoryVector.push_back(
                    FileAccessor::DirectoryContentEntry(FilePath(str), FilePath::DirectoryExists(FilePath(str))));
            }
        }
    }
    return fileDirectoryVector;
}

// Creates a directory at |extractDir|/|entryPath|, including any parents.
bool CreateDirectory(FilePath &extractDir, FilePath &entryPath)
{
    std::string path = extractDir.Value();
    if (EndsWith(path, SEPARATOR)) {
        return FilePath::CreateDirectory(FilePath(extractDir.Value() + entryPath.Value()));
    } else {
        return FilePath::CreateDirectory(FilePath(extractDir.Value() + "/" + entryPath.Value()));
    }
}

// Creates a WriterDelegate that can write a file at |extractDir|/|entryPath|.
std::unique_ptr<WriterDelegate> CreateFilePathWriterDelegate(FilePath &extractDir, FilePath entryPath)
{
    if (EndsWith(extractDir.Value(), SEPARATOR)) {
        return std::make_unique<FilePathWriterDelegate>(FilePath(extractDir.Value() + entryPath.Value()));
    } else {
        return std::make_unique<FilePathWriterDelegate>(FilePath(extractDir.Value() + "/" + entryPath.Value()));
    }
}
}  // namespace

ZipParams::ZipParams(const std::vector<FilePath>& srcDir, const FilePath& destFile)
    : srcDir_(srcDir), destFile_(destFile)
{}

// Does not take ownership of |fd|.
ZipParams::ZipParams(const std::vector<FilePath> &srcDir, int destFd) : srcDir_(srcDir), destFd_(destFd)
{}

FilePath FilePathEndIsSeparator(FilePath paramPath)
{
    bool endIsSeparator = EndsWith(paramPath.Value(), SEPARATOR);
    if (FilePath::IsDir(paramPath)) {
        if (!endIsSeparator) {
            paramPath.AppendSeparator();
        }
    }
    return paramPath;
}

bool Zip(const ZipParams &params, const OPTIONS &options)
{
    const std::vector<std::pair<FilePath, FilePath>> *filesToAdd = &params.GetFilesTozip();
    std::vector<std::pair<FilePath, FilePath>> allRelativeFiles;
    FilePath srcDir = params.SrcDir().front();
    FilePath paramPath = FilePathEndIsSeparator(srcDir);
    if (filesToAdd->empty()) {
        filesToAdd = &allRelativeFiles;
        std::list<FileAccessor::DirectoryContentEntry> entries;
        if (EndsWith(paramPath.Value(), SEPARATOR)) {
            entries.push_back(FileAccessor::DirectoryContentEntry(srcDir, true));
            FilterCallback filterCallback = params.GetFilterCallback();
            for (auto iter = entries.begin(); iter != entries.end(); ++iter) {
                if (iter != entries.begin() && ((!params.GetIncludeHiddenFiles() && IsHiddenFile(iter->path)) ||
                    (filterCallback && !filterCallback(iter->path)))) {
                    continue;
                }
                if (iter != entries.begin()) {
                    FilePath relativePath;
                    FilePath paramsSrcPath = options.keepTopLevelFolder ? srcDir.DirName() : srcDir;
                    if (paramsSrcPath.AppendRelativePath(iter->path, &relativePath)) {
                        allRelativeFiles.push_back(std::make_pair(relativePath, iter->path));
                    }
                }
                if (iter->isDirectory) {
                    bool isSuccess = false;
                    std::vector<FileAccessor::DirectoryContentEntry> subEntries =
                        ListDirectoryContent(iter->path, isSuccess);
                    entries.insert(entries.end(), subEntries.begin(), subEntries.end());
                }
            }
        } else {
            allRelativeFiles.push_back(std::make_pair(paramPath.BaseName(), paramPath));
        }
    }
    std::unique_ptr<ZipWriter> zipWriter = nullptr;
    if (params.DestFd() != kInvalidPlatformFile) {
        zipWriter = std::make_unique<ZipWriter>(ZipWriter::InitZipFileWithFd(params.DestFd()));
    } else {
        zipWriter = std::make_unique<ZipWriter>(ZipWriter::InitZipFileWithFile(params.DestFile()));
    }
    if (zipWriter == nullptr) {
        APP_LOGE("Init zipWriter failed");
        return false;
    }
    return zipWriter->WriteEntries(*filesToAdd, options);
}

void GetZipsAllRelativeFilesInner(const ZipParams &params, const FilePath &iterPath,
    std::list<FileAccessor::DirectoryContentEntry> &entries,
    std::vector<std::pair<FilePath, FilePath>> &allRelativeFiles, bool keepTopLevelFolder)
{
    FilterCallback filterCallback = params.GetFilterCallback();
    for (auto iter = entries.begin(); iter != entries.end(); ++iter) {
        if (iter != entries.begin() && ((!params.GetIncludeHiddenFiles() && IsHiddenFile(iter->path)) ||
            (filterCallback && !filterCallback(iter->path)))) {
            continue;
        }
        if (iter != entries.begin()) {
            FilePath relativePath;
            FilePath paramsSrcPath = keepTopLevelFolder ? iterPath.DirName() : iterPath;
            if (paramsSrcPath.AppendRelativePath(iter->path, &relativePath)) {
                allRelativeFiles.push_back(std::make_pair(relativePath, iter->path));
            }
        }
        if (iter->isDirectory) {
            bool isSuccess = false;
            std::vector<FileAccessor::DirectoryContentEntry> subEntries = ListDirectoryContent(iter->path, isSuccess);
            entries.insert(entries.end(), subEntries.begin(), subEntries.end());
        }
    }
}

void GetZipsAllRelativeFiles(const ZipParams &params, std::vector<std::pair<FilePath, FilePath>> &allRelativeFiles,
    std::vector<FilePath> &srcFiles, bool keepTopLevelFolder)
{
    std::list<FileAccessor::DirectoryContentEntry> entries;
    for (auto iterPath = srcFiles.begin(); iterPath != srcFiles.end(); ++iterPath) {
        FilePath paramPath = FilePathEndIsSeparator(*iterPath);
        if (!EndsWith(paramPath.Value(), SEPARATOR)) {
            allRelativeFiles.push_back(std::make_pair(paramPath.BaseName(), paramPath));
            continue;
        }
        entries.clear();
        entries.push_back(FileAccessor::DirectoryContentEntry(*iterPath, true));
        GetZipsAllRelativeFilesInner(params, *iterPath, entries, allRelativeFiles, keepTopLevelFolder);
    }
}

bool Zips(const ZipParams &params, const OPTIONS &options)
{
    const std::vector<std::pair<FilePath, FilePath>> *filesToAdd = &params.GetFilesTozip();
    std::vector<std::pair<FilePath, FilePath>> allRelativeFiles;
    std::vector<FilePath> srcFiles = params.SrcDir();
    if (filesToAdd->empty()) {
        filesToAdd = &allRelativeFiles;
        GetZipsAllRelativeFiles(params, allRelativeFiles, srcFiles, options.keepTopLevelFolder);
    }
    std::unique_ptr<ZipWriter> zipWriter = nullptr;
    if (params.DestFd() != kInvalidPlatformFile) {
        zipWriter = std::make_unique<ZipWriter>(ZipWriter::InitZipFileWithFd(params.DestFd()));
    } else {
        zipWriter = std::make_unique<ZipWriter>(ZipWriter::InitZipFileWithFile(params.DestFile()));
    }
    if (zipWriter == nullptr) {
        APP_LOGE("Init zipWriter failed");
        return false;
    }
    return zipWriter->WriteEntries(*filesToAdd, options);
}

ZipResult UnzipWithFilterAndWriters(const PlatformFile &srcFile, FilePath &destDir, WriterFactory writerFactory,
    DirectoryCreator directoryCreator, UnzipParam &unzipParam, bool needChangePathSeparator)
{
    APP_LOGD("destDir=%{private}s", destDir.Value().c_str());
    ZipReader reader(needChangePathSeparator);
    if (!reader.OpenFromPlatformFile(srcFile)) {
        APP_LOGI("decompressFile failed: source file is not in ZIP format or is damaged");
        return MakeZipResult(ERR_ZLIB_SRC_FILE_FORMAT_ERROR, "source file is not in ZIP format or is damaged");
    }
    while (reader.HasMore()) {
        if (!reader.OpenCurrentEntryInZip()) {
            APP_LOGI("decompressFile failed: source file is damaged");
            return MakeZipResult(ERR_ZLIB_SRC_FILE_FORMAT_ERROR, "source file is damaged");
        }
        const FilePath &constEntryPath = reader.CurrentEntryInfo()->GetFilePath();
        FilePath entryPath = constEntryPath;
        if (reader.CurrentEntryInfo()->IsUnsafe()) {
            APP_LOGI("decompressFile failed: ZIP entry path contains a relative path, entry=%{private}s",
                entryPath.Value().c_str());
            return MakeZipResult(ERR_ZLIB_SRC_FILE_FORMAT_ERROR, "ZIP entry path contains a relative path");
        }
        // callback
        if (unzipParam.filterCB(entryPath)) {
            if (reader.CurrentEntryInfo()->IsDirectory()) {
                if (!directoryCreator(destDir, entryPath)) {
                    APP_LOGI("decompressFile failed: create output directory failed, entry=%{private}s",
                        entryPath.Value().c_str());
                    return MakeZipResult(ERR_ZLIB_DEST_FILE_DISABLED, "create output directory failed");
                }
            } else {
                std::unique_ptr<WriterDelegate> writer = writerFactory(destDir, entryPath);
                if (!writer->PrepareOutput()) {
                    APP_LOGE("decompressFile failed: target file creation or opening failed, entry=%{private}s",
                        entryPath.Value().c_str());
                    return MakeZipResult(ERR_ZLIB_DEST_FILE_DISABLED, "target file creation or opening failed");
                }
                if (!reader.ExtractCurrentEntry(writer.get(), std::numeric_limits<uint64_t>::max())) {
                    APP_LOGI("decompressFile failed: ZIP entry data extraction failed, "
                        "source file may be damaged, entry=%{private}s", entryPath.Value().c_str());
                    return MakeZipResult(ERR_ZLIB_SRC_FILE_FORMAT_ERROR,
                        "ZIP entry data extraction failed, source file may be damaged");
                }
            }
        } else if (unzipParam.logSkippedFiles) {
            APP_LOGI("Skipped file");
        }

        if (!reader.AdvanceToNextEntry()) {
            APP_LOGI("decompressFile failed: source file is damaged");
            return MakeZipResult(ERR_ZLIB_SRC_FILE_FORMAT_ERROR, "source file is damaged");
        }
    }
    return MakeZipResult(ERR_OK);
}

ZipResult UnzipWithFilterAndWritersParallel(const FilePath &srcFile, FilePath &destDir, WriterFactory writerFactory,
    DirectoryCreator directoryCreator, UnzipParam &unzipParam, bool needChangePathSeparator)
{
    APP_LOGD("destDir=%{private}s", destDir.Value().c_str());
    ZipParallelReader reader(needChangePathSeparator);
    FilePath src = srcFile;

    if (!reader.Open(src)) {
        APP_LOGI("decompressFile failed: source file is not in ZIP format or is damaged");
        return MakeZipResult(ERR_ZLIB_SRC_FILE_FORMAT_ERROR, "source file is not in ZIP format or is damaged");
    }
    ZipResult ret = MakeZipResult(ERR_OK);
    std::mutex retMutex;
    std::vector<ffrt::dependence> handles;
    FfrtTaskWaiter taskWaiter(handles);
    for (int32_t i = 0; i < reader.num_entries(); i++) {
        if (!reader.OpenCurrentEntryInZip()) {
            APP_LOGI("decompressFile failed: source file is damaged");
            return MakeZipResult(ERR_ZLIB_SRC_FILE_FORMAT_ERROR, "source file is damaged");
        }
        const FilePath &constEntryPath = reader.CurrentEntryInfo()->GetFilePath();
        FilePath entryPath = constEntryPath;
        if (reader.CurrentEntryInfo()->IsUnsafe()) {
            APP_LOGI("decompressFile failed: ZIP entry path contains a relative path, entry=%{private}s",
                entryPath.Value().c_str());
            return MakeZipResult(ERR_ZLIB_SRC_FILE_FORMAT_ERROR, "ZIP entry path contains a relative path");
        }
        unz_file_pos position = {};
        if (!reader.GetCurrentEntryPos(position)) {
            APP_LOGI("decompressFile failed: source file is damaged");
            return MakeZipResult(ERR_ZLIB_SRC_FILE_FORMAT_ERROR, "source file is damaged");
        }
        bool isDirectory = reader.CurrentEntryInfo()->IsDirectory();
        ffrt::task_handle handle = ffrt::submit_h([&, position, isDirectory, entryPath] () {
            if (HasZipResultFailed(ret, retMutex)) {
                return;
            }
            int resourceId = sched_getcpu();
            unzFile zipFile = reader.GetZipHandler(resourceId);
            if (!reader.GotoEntry(zipFile, position)) {
                APP_LOGI("decompressFile failed: source file is damaged");
                reader.ReleaseZipHandler(resourceId);
                SetFirstZipError(ret, retMutex, MakeZipResult(ERR_ZLIB_SRC_FILE_FORMAT_ERROR,
                    "source file is damaged"));
                return;
            }
            FilePath taskEntryPath = entryPath;
            if (unzipParam.filterCB(taskEntryPath)) {
                if (isDirectory) {
                    if (!directoryCreator(destDir, taskEntryPath)) {
                        APP_LOGI("decompressFile failed: create output directory failed, entry=%{private}s",
                            taskEntryPath.Value().c_str());
                        reader.ReleaseZipHandler(resourceId);
                        SetFirstZipError(ret, retMutex, MakeZipResult(ERR_ZLIB_DEST_FILE_DISABLED,
                            "create output directory failed"));
                        return;
                    }
                } else {
                    std::unique_ptr<WriterDelegate> writer = writerFactory(destDir, taskEntryPath);
                    if (!writer->PrepareOutput()) {
                        APP_LOGE("decompressFile failed: target file creation or opening failed, entry=%{private}s",
                            taskEntryPath.Value().c_str());
                        reader.ReleaseZipHandler(resourceId);
                        SetFirstZipError(ret, retMutex, MakeZipResult(ERR_ZLIB_DEST_FILE_DISABLED,
                            "target file creation or opening failed"));
                        return;
                    }
                    if (!reader.ExtractEntry(writer.get(), zipFile, std::numeric_limits<uint64_t>::max())) {
                        APP_LOGI("decompressFile failed: ZIP entry data extraction failed, "
                            "source file may be damaged, entry=%{private}s", taskEntryPath.Value().c_str());
                        reader.ReleaseZipHandler(resourceId);
                        SetFirstZipError(ret, retMutex, MakeZipResult(ERR_ZLIB_SRC_FILE_FORMAT_ERROR,
                            "ZIP entry data extraction failed, source file may be damaged"));
                        return;
                    }
                }
            } else if (unzipParam.logSkippedFiles) {
                APP_LOGI("Skipped file");
            }
            reader.ReleaseZipHandler(resourceId);
        }, {}, {});
        handles.push_back(std::move(handle));
        if (!reader.AdvanceToNextEntry()) {
            APP_LOGI("decompressFile failed: source file is damaged");
            return MakeZipResult(ERR_ZLIB_SRC_FILE_FORMAT_ERROR, "source file is damaged");
        }
    }
    taskWaiter.Wait();
    return ret;
}

ZipResult UnzipWithFilterCallback(
    const FilePath &srcFile, const FilePath &destDir, const OPTIONS &options, UnzipParam &unzipParam)
{
    FilePath src = srcFile;
    if (!FilePathCheckValid(src.Value())) {
        APP_LOGI("decompressFile failed: source file path is invalid");
        return MakeZipResult(ERR_ZLIB_SRC_FILE_DISABLED, "source file path is invalid");
    }

    FilePath dest = destDir;

    APP_LOGD("srcFile=%{private}s, destFile=%{private}s", src.Value().c_str(), dest.Value().c_str());

    if (!FilePath::PathIsValid(srcFile)) {
        APP_LOGI("decompressFile failed: source file does not exist or cannot be accessed");
        return MakeZipResult(ERR_ZLIB_SRC_FILE_DISABLED, "source file does not exist or cannot be accessed");
    }

    ZipResult ret = MakeZipResult(ERR_OK);
    bool needChangePathSeparator = false;
    if (options.pathSeparatorStrategy == PathSeparatorStrategy::PATH_SEPARATOR_STRATEGY_REPLACE_BACKSLASH) {
        needChangePathSeparator = true;
    }
    if (options.parallel == PARALLEL_STRATEGY_PARALLEL_DECOMPRESSION) {
        ret = UnzipWithFilterAndWritersParallel(src,
            dest,
            std::bind(&CreateFilePathWriterDelegate, std::placeholders::_1, std::placeholders::_2),
            std::bind(&CreateDirectory, std::placeholders::_1, std::placeholders::_2),
            unzipParam,
            needChangePathSeparator);
    } else {
        PlatformFile zipFd = open(src.Value().c_str(), S_IREAD, O_CREAT);
        if (zipFd == kInvalidPlatformFile) {
            APP_LOGE("decompressFile failed: source file opening failed, errno=%{public}d", errno);
            return MakeZipResult(ERR_ZLIB_SRC_FILE_DISABLED, "source file opening failed");
        }
        fdsan_exchange_owner_tag(zipFd, 0, LOG_DOMAIN);

        ret = UnzipWithFilterAndWriters(zipFd,
            dest,
            std::bind(&CreateFilePathWriterDelegate, std::placeholders::_1, std::placeholders::_2),
            std::bind(&CreateDirectory, std::placeholders::_1, std::placeholders::_2),
            unzipParam,
            needChangePathSeparator);

        fdsan_close_with_tag(zipFd, LOG_DOMAIN);
    }
    return ret;
}

bool Unzip(const std::string &srcFile, const std::string &destFile, OPTIONS options,
    std::shared_ptr<ZlibCallbackInfoBase> zlibCallbackInfo)
{
    if (zlibCallbackInfo == nullptr) {
        APP_LOGE("zlibCallbackInfo is nullptr");
        return false;
    }
    FilePath srcFileDir(srcFile);
    FilePath destDir(destFile);
    if ((destDir.Value().size() == 0) || FilePath::HasRelativePathBaseOnAPIVersion(destFile)) {
        APP_LOGI("decompressFile failed: destination path is empty or contains relative path");
        zlibCallbackInfo->OnZipUnZipFinish(ERR_ZLIB_DEST_FILE_DISABLED,
            "destination path is empty or contains relative path");
        return false;
    }
    if ((srcFileDir.Value().size() == 0) || FilePath::HasRelativePathBaseOnAPIVersion(srcFile)) {
        APP_LOGI("decompressFile failed: source path is empty or contains relative path");
        zlibCallbackInfo->OnZipUnZipFinish(ERR_ZLIB_SRC_FILE_DISABLED,
            "source path is empty or contains relative path");
        return false;
    }
    if (!FilePath::PathIsValid(srcFileDir)) {
        APP_LOGI("decompressFile failed: source file does not exist or cannot be accessed");
        zlibCallbackInfo->OnZipUnZipFinish(ERR_ZLIB_SRC_FILE_DISABLED,
            "source file does not exist or cannot be accessed");
        return false;
    }
    if (FilePath::DirectoryExists(destDir)) {
        if (!FilePath::PathIsWriteable(destDir)) {
            APP_LOGI("decompressFile failed: destination directory is not writable");
            zlibCallbackInfo->OnZipUnZipFinish(ERR_ZLIB_DEST_FILE_DISABLED,
                "destination directory is not writable");
            return false;
        }
    } else {
        APP_LOGI("decompressFile failed: destination path is not an existing directory");
        zlibCallbackInfo->OnZipUnZipFinish(ERR_ZLIB_DEST_FILE_DISABLED,
            "destination path is not an existing directory");
        return false;
    }
    auto innerTask = [srcFileDir, destDir, options, zlibCallbackInfo]() {
        UnzipParam unzipParam {
            .filterCB = ExcludeNoFilesFilter,
            .logSkippedFiles = true
        };
        APP_LOGI_NOFUNC("ZlibDiag Unzip begin");
        ZipResult result = UnzipWithFilterCallback(srcFileDir, destDir, options, unzipParam);
        APP_LOGI_NOFUNC("ZlibDiag Unzip end, ret=%{public}d", result.errCode);
        if (zlibCallbackInfo != nullptr) {
            zlibCallbackInfo->OnZipUnZipFinish(result.errCode, result.detailMessage);
        }
    };
    zlibCallbackInfo->DoTask(innerTask);
    return true;
}

ErrCode ZipWithFilterCallback(const FilePath &srcDir, const FilePath &destFile,
    const OPTIONS &options, FilterCallback filterCB)
{
    FilePath destPath = destFile;
    if (!FilePath::DirectoryExists(destPath.DirName())) {
        APP_LOGE("The destPath not exist");
        return ERR_ZLIB_DEST_FILE_DISABLED;
    }
    if (!FilePath::PathIsWriteable(destPath.DirName())) {
        APP_LOGE("The destPath not writeable");
        return ERR_ZLIB_DEST_FILE_DISABLED;
    }

    if (!FilePath::PathIsValid(srcDir)) {
        APP_LOGI("srcDir isn't Exist");
        return ERR_ZLIB_SRC_FILE_DISABLED;
    } else {
        if (!FilePath::PathIsReadable(srcDir)) {
            APP_LOGI("srcDir not readable");
            return ERR_ZLIB_SRC_FILE_DISABLED;
        }
    }

    std::vector<FilePath> srcFile = {srcDir};
    ZipParams params(srcFile, FilePath(destPath.CheckDestDirTail()));
    params.SetFilterCallback(filterCB);
    bool result = Zip(params, options);
    if (result) {
        return ERR_OK;
    } else {
        return ERR_ZLIB_DEST_FILE_DISABLED;
    }
}

ErrCode ZipsWithFilterCallback(const std::vector<FilePath> &srcFiles, const FilePath &destFile,
    const OPTIONS &options, FilterCallback filterCB)
{
    FilePath destPath = destFile;
    if (!FilePath::DirectoryExists(destPath.DirName())) {
        APP_LOGE("The destPath not exist");
        return ERR_ZLIB_DEST_FILE_DISABLED;
    }
    if (!FilePath::PathIsWriteable(destPath.DirName())) {
        APP_LOGE("The destPath not writeable");
        return ERR_ZLIB_DEST_FILE_DISABLED;
    }

    for (auto iter = srcFiles.begin(); iter != srcFiles.end(); ++iter) {
        if (!FilePath::PathIsValid(*iter)) {
            APP_LOGI("srcDir isn't Exist");
            return ERR_ZLIB_SRC_FILE_DISABLED;
        } else {
            if (!FilePath::PathIsReadable(*iter)) {
                APP_LOGI("srcDir not readable");
                return ERR_ZLIB_SRC_FILE_DISABLED;
            }
        }
    }

    ZipParams params(srcFiles, FilePath(destPath.CheckDestDirTail()));
    params.SetFilterCallback(filterCB);
    bool result = Zips(params, options);
    if (result) {
        return ERR_OK;
    } else {
        return ERR_ZLIB_DEST_FILE_DISABLED;
    }
}

bool Zip(const std::string &srcPath, const std::string &destPath, const OPTIONS &options,
    bool includeHiddenFiles, std::shared_ptr<ZlibCallbackInfoBase> zlibCallbackInfo)
{
    if (zlibCallbackInfo == nullptr) {
        return false;
    }
    FilePath srcDir(srcPath);
    FilePath destFile(destPath);
    APP_LOGD("srcDir=%{private}s, destFile=%{private}s", srcDir.Value().c_str(), destFile.Value().c_str());

    if ((srcDir.Value().size() == 0) || FilePath::HasRelativePathBaseOnAPIVersion(srcPath)) {
        zlibCallbackInfo->OnZipUnZipFinish(ERR_ZLIB_SRC_FILE_DISABLED);
        return false;
    }
    if ((destFile.Value().size() == 0) || FilePath::HasRelativePathBaseOnAPIVersion(destPath)) {
        zlibCallbackInfo->OnZipUnZipFinish(ERR_ZLIB_DEST_FILE_DISABLED);
        return false;
    }

    auto innerTask = [srcDir, destFile, includeHiddenFiles, zlibCallbackInfo, options]() {
        APP_LOGI_NOFUNC("ZlibDiag Zip begin, includeHidden=%{public}d", static_cast<int>(includeHiddenFiles));
        if (includeHiddenFiles) {
            ErrCode err = ZipWithFilterCallback(srcDir, destFile, options, ExcludeNoFilesFilter);
            APP_LOGI_NOFUNC("ZlibDiag Zip end, ret=%{public}d", err);
            if (zlibCallbackInfo != nullptr) {
                zlibCallbackInfo->OnZipUnZipFinish(err);
            }
        } else {
            ErrCode err = ZipWithFilterCallback(srcDir, destFile, options, ExcludeHiddenFilesFilter);
            APP_LOGI_NOFUNC("ZlibDiag Zip end, ret=%{public}d", err);
            if (zlibCallbackInfo != nullptr) {
                zlibCallbackInfo->OnZipUnZipFinish(err);
            }
        }
    };

    zlibCallbackInfo->DoTask(innerTask);
    return true;
}

bool ZipFileIsValid(const std::string &srcFile)
{
    if ((srcFile.size() == 0) || FilePath::HasRelativePathBaseOnAPIVersion(srcFile)) {
        APP_LOGE("srcFile len is 0 or ../");
        return false;
    }
    if (!FilePathCheckValid(srcFile)) {
        APP_LOGE("FilePathCheckValid return false");
        return false;
    }
    FilePath srcFileDir(srcFile);
    if (!FilePath::PathIsValid(srcFileDir)) {
        APP_LOGE("PathIsValid return false");
        return false;
    }
    if (!FilePath::PathIsReadable(srcFileDir)) {
        APP_LOGE("PathIsReadable return false");
        return false;
    }
    return true;
}

ErrCode GetOriginalSize(PlatformFile zipFd, int64_t &originalSize)
{
    ZipReader reader;
    if (!reader.OpenFromPlatformFile(zipFd)) {
        APP_LOGE("Failed to open, not ZIP format or damaged");
        return ERR_ZLIB_SRC_FILE_FORMAT_ERROR;
    }
    int64_t totalSize = 0;
    while (reader.HasMore()) {
        if (!reader.OpenCurrentEntryInZip()) {
            APP_LOGE("Failed to open the current file in zip");
            return ERR_ZLIB_SRC_FILE_FORMAT_ERROR;
        }
        const FilePath &constEntryPath = reader.CurrentEntryInfo()->GetFilePath();
        FilePath entryPath = constEntryPath;
        if (reader.CurrentEntryInfo()->IsUnsafe()) {
            APP_LOGE("Found an unsafe file in zip");
            return ERR_ZLIB_SRC_FILE_FORMAT_ERROR;
        }
        totalSize += reader.CurrentEntryInfo()->GetOriginalSize();
        if (!reader.AdvanceToNextEntry()) {
            APP_LOGE("Failed to advance to the next file");
            return ERR_ZLIB_SRC_FILE_FORMAT_ERROR;
        }
    }
    originalSize = totalSize;
    return ERR_OK;
}

ErrCode GetOriginalSize(const std::string &srcFile, int64_t &originalSize)
{
    if (!ZipFileIsValid(srcFile)) {
        return ERR_ZLIB_SRC_FILE_DISABLED;
    }
    PlatformFile zipFd = open(srcFile.c_str(), S_IREAD, O_CREAT);
    if (zipFd == kInvalidPlatformFile) {
        APP_LOGE("Failed to open file, errno: %{public}d, %{public}s", errno, strerror(errno));
        return ERR_ZLIB_SRC_FILE_DISABLED;
    }
    fdsan_exchange_owner_tag(zipFd, 0, LOG_DOMAIN);
    ErrCode ret = GetOriginalSize(zipFd, originalSize);
    fdsan_close_with_tag(zipFd, LOG_DOMAIN);
    return ret;
}

bool Zips(const std::vector<std::string> &srcFiles, const std::string &destPath, const OPTIONS &options,
    bool includeHiddenFiles, std::shared_ptr<ZlibCallbackInfoBase> zlibCallbackInfo)
{
    if (zlibCallbackInfo == nullptr) {
        return false;
    }
    if (FilePath::HasRelativePathBaseOnAPIVersion(srcFiles)) {
        zlibCallbackInfo->OnZipUnZipFinish(ERR_ZLIB_SRC_FILE_DISABLED);
        return false;
    }
    std::vector<FilePath> srcFilesPath;
    for (auto iter = srcFiles.begin(); iter != srcFiles.end(); ++iter) {
        FilePath srcFile(*iter);
        if (srcFile.Value().size() == 0) {
            zlibCallbackInfo->OnZipUnZipFinish(ERR_ZLIB_SRC_FILE_DISABLED);
            return false;
        }
        srcFilesPath.push_back(srcFile);
    }
    FilePath destFile(destPath);
    if ((destFile.Value().size() == 0) || FilePath::HasRelativePathBaseOnAPIVersion(destPath)) {
        zlibCallbackInfo->OnZipUnZipFinish(ERR_ZLIB_DEST_FILE_DISABLED);
        return false;
    }

    auto innerTask = [srcFilesPath, destFile, includeHiddenFiles, zlibCallbackInfo, options]() {
        APP_LOGI_NOFUNC("ZlibDiag Zip begin, fileCnt=%{public}zu, includeHidden=%{public}d",
            srcFilesPath.size(), static_cast<int>(includeHiddenFiles));
        if (includeHiddenFiles) {
            ErrCode err = ZipsWithFilterCallback(srcFilesPath, destFile, options, ExcludeNoFilesFilter);
            APP_LOGI_NOFUNC("ZlibDiag Zip end, ret=%{public}d", err);
            if (zlibCallbackInfo != nullptr) {
                zlibCallbackInfo->OnZipUnZipFinish(err);
            }
        } else {
            ErrCode err = ZipsWithFilterCallback(srcFilesPath, destFile, options, ExcludeHiddenFilesFilter);
            APP_LOGI_NOFUNC("ZlibDiag Zip end, ret=%{public}d", err);
            if (zlibCallbackInfo != nullptr) {
                zlibCallbackInfo->OnZipUnZipFinish(err);
            }
        }
    };

    zlibCallbackInfo->DoTask(innerTask);
    return true;
}
}  // namespace LIBZIP
}  // namespace AppExecFwk
}  // namespace OHOS
