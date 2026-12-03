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

#include <gtest/gtest.h>

#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "app_log_tag_wrapper.h"
#include "appexecfwk_errors.h"
#include "ipc_object_stub.h"
#include "quick_fix_manager_proxy.h"

using namespace testing::ext;

namespace OHOS {
namespace AppExecFwk {
namespace {
// Capacity (bytes) a test pipe is shrunk to via F_SETPIPE_SZ so that a write larger than
// the pipe deterministically yields a short write or blocks inside write().
constexpr int32_t PIPE_SHRINK_SIZE = 4096;

// Buffer size for reading/writing operations in test helper functions.
constexpr size_t BUFFER_SIZE = 4096;

// Repeating alarm interval in milliseconds for EINTR retry tests.
constexpr int32_t ALARM_INTERVAL_MS = 10;

// Microseconds per millisecond for timer conversion.
constexpr int32_t US_PER_MS = 1000;

// The proxy's CopyFiles does the real fopen/read/write itself; only the IPC step
// (CreateFd) is replaced so the read/write error branches can be exercised without a
// real binder peer. CreateFd is a private virtual of QuickFixManagerProxy, so it can be
// overridden here without touching production code or exposing private members.
class TestableQuickFixProxy : public QuickFixManagerProxy {
public:
    enum CreateFdMode {
        MODE_OK = 0,             // open a fresh writable dest file (normal copy path)
        MODE_FAIL = 1,           // CreateFd fails before any read/write
        MODE_READONLY_DEST = 2,  // hand back a read-only fd so write() fails with EBADF
        MODE_PIPE_PARTIAL = 3,   // hand back a tiny non-blocking pipe write end (short write)
        MODE_PIPE_BLOCKING_INTR = 4, // hand back a blocking pipe write end smaller than the
                                     // source (write blocks, then EINTR via SIGALRM, then retry)
    };

    explicit TestableQuickFixProxy(const sptr<IRemoteObject> &object) : QuickFixManagerProxy(object) {}

    ErrCode CreateFd(const std::string &fileName, int32_t &fd, std::string &path) override
    {
        switch (createFdMode_) {
            case MODE_FAIL:
                return CreateFailFd(fd);
            case MODE_READONLY_DEST:
                return CreateReadOnlyDestFd(fileName, fd, path);
            case MODE_PIPE_PARTIAL:
                return CreatePipePartialFd(fileName, fd, path);
            case MODE_PIPE_BLOCKING_INTR:
                return CreateBlockingIntrFd(fileName, fd, path);
            case MODE_OK:
            default:
                return CreateNormalFd(fileName, fd, path);
        }
    }

    CreateFdMode createFdMode_ = MODE_OK;
    std::string destDir_;
    std::string readOnlyPath_;
    // The most recent dest fd returned to CopyFiles; -1 when CreateFd did not succeed.
    int32_t lastDestFd_ = -1;
    // For MODE_PIPE_PARTIAL / MODE_PIPE_BLOCKING_INTR: read end of the pipe handed to
    // CopyFiles, and the actual capacity the write end was shrunk to (used by the test to
    // gate on the environment). These are written by the main thread inside CreateFd and
    // read concurrently by the drainer thread, so they are atomic to avoid a data race.
    std::atomic<int32_t> pipeReadFd_ { -1 };
    std::atomic<int32_t> pipeWriteCapacity_ { -1 };

private:
    ErrCode CreateFailFd(int32_t &fd)
    {
        fd = -1;
        return ERR_BUNDLEMANAGER_QUICK_FIX_CREATE_FD_FAILED;
    }

    ErrCode CreateReadOnlyDestFd(const std::string &fileName, int32_t &fd, std::string &path)
    {
        const std::string destPath = destDir_ + "/dest_" + fileName;
        int32_t newFd = open(readOnlyPath_.c_str(), O_RDONLY, 0644);
        if (newFd < 0) {
            fd = -1;
            return ERR_BUNDLEMANAGER_QUICK_FIX_CREATE_FD_FAILED;
        }
        // Mirror the real CreateFd: take ownership under the quick-fix fdsan tag so the
        // proxy's fdsan_close_with_tag() calls match the owner tag.
        (void)fdsan_exchange_owner_tag(newFd, 0, BMS_FDSAN_QUICK_FIX_TAG);
        fd = newFd;
        path = destPath;
        // Record the handed-out dest fd so a test can later prove it was closed exactly once.
        lastDestFd_ = newFd;
        return ERR_OK;
    }

    ErrCode CreateNormalFd(const std::string &fileName, int32_t &fd, std::string &path)
    {
        const std::string destPath = destDir_ + "/dest_" + fileName;
        int32_t newFd = open(destPath.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (newFd < 0) {
            fd = -1;
            return ERR_BUNDLEMANAGER_QUICK_FIX_CREATE_FD_FAILED;
        }
        // Mirror the real CreateFd: take ownership under the quick-fix fdsan tag so the
        // proxy's fdsan_close_with_tag() calls match the owner tag.
        (void)fdsan_exchange_owner_tag(newFd, 0, BMS_FDSAN_QUICK_FIX_TAG);
        fd = newFd;
        path = destPath;
        // Record the handed-out dest fd so a test can later prove it was closed exactly once.
        lastDestFd_ = newFd;
        return ERR_OK;
    }

    ErrCode CreatePipePartialFd(const std::string &fileName, int32_t &fd, std::string &path)
    {
        int pipeFds[2] = { -1, -1 };
        if (pipe(pipeFds) != 0) {
            fd = -1;
            return ERR_BUNDLEMANAGER_QUICK_FIX_CREATE_FD_FAILED;
        }
        // Shrink the pipe and make the write end non-blocking so that a write larger
        // than the pipe capacity deterministically returns a positive partial count
        // (short write) instead of accepting the whole buffer or blocking.
        (void)fcntl(pipeFds[1], F_SETPIPE_SZ, PIPE_SHRINK_SIZE);
        int writeFlags = fcntl(pipeFds[1], F_GETFL);
        if (writeFlags >= 0) {
            (void)fcntl(pipeFds[1], F_SETFL, writeFlags | O_NONBLOCK);
        }
        // Make the read end non-blocking too so the test's drain read returns whatever
        // is buffered instead of blocking if fewer bytes than expected were written.
        int readFlags = fcntl(pipeFds[0], F_GETFL);
        if (readFlags >= 0) {
            (void)fcntl(pipeFds[0], F_SETFL, readFlags | O_NONBLOCK);
        }
        pipeReadFd_ = pipeFds[0];
        pipeWriteCapacity_ = fcntl(pipeFds[1], F_GETPIPE_SZ);
        // Take ownership of the write end under the quick-fix fdsan tag so the proxy's
        // fdsan_close_with_tag() on the write-failure path matches the owner tag.
        (void)fdsan_exchange_owner_tag(pipeFds[1], 0, BMS_FDSAN_QUICK_FIX_TAG);
        fd = pipeFds[1];
        path = destDir_ + "/dest_" + fileName;
        lastDestFd_ = pipeFds[1];
        return ERR_OK;
    }

    ErrCode CreateBlockingIntrFd(const std::string &fileName, int32_t &fd, std::string &path)
    {
        int pipeFds[2] = { -1, -1 };
        if (pipe(pipeFds) != 0) {
            fd = -1;
            return ERR_BUNDLEMANAGER_QUICK_FIX_CREATE_FD_FAILED;
        }
        // Shrink the pipe but keep BOTH ends blocking: a write larger than the pipe
        // capacity blocks inside write() until the test drains the read end, so a
        // SIGALRM delivered without SA_RESTART makes that blocking write return
        // -1/EINTR (the EINTR-retry branch under test). Do NOT set O_NONBLOCK here.
        (void)fcntl(pipeFds[1], F_SETPIPE_SZ, PIPE_SHRINK_SIZE);
        pipeReadFd_ = pipeFds[0];
        pipeWriteCapacity_ = fcntl(pipeFds[1], F_GETPIPE_SZ);
        // Take ownership of the write end under the quick-fix fdsan tag so the proxy's
        // fdsan_close_with_tag() on the success path matches the owner tag.
        (void)fdsan_exchange_owner_tag(pipeFds[1], 0, BMS_FDSAN_QUICK_FIX_TAG);
        fd = pipeFds[1];
        path = destDir_ + "/dest_" + fileName;
        lastDestFd_ = pipeFds[1];
        return ERR_OK;
    }
};

// Bumped by the SIGALRM handler of the EINTR retry test; proves the repeating timer
// actually fired while the proxy thread was blocked in write(). Plain volatile
// sig_atomic_t only (the handler must stay async-signal-safe).
volatile sig_atomic_t g_sigalrmCount = 0;

// RAII guard that restores the SIGALRM disposition and disarms ITIMER_REAL. It is
// activated only after sigaction() succeeds, and its destructor runs on every exit path
// (normal return, ASSERT_* early return, GTEST_SKIP), so the process-global signal
// environment is never left modified for later test cases.
class SignalEnvGuard {
public:
    ~SignalEnvGuard()
    {
        if (!active_) {
            return;
        }
        struct itimerval zero = {};
        (void)setitimer(ITIMER_REAL, &zero, nullptr);
        (void)sigaction(SIGALRM, &oldSa_, nullptr);
    }

    void Activate(const struct sigaction &oldSa)
    {
        oldSa_ = oldSa;
        active_ = true;
    }

private:
    struct sigaction oldSa_ = {};
    bool active_ = false;
};

// Shared atomic state for the EINTR retry case (BmsBundleQuickFixProxyTest_1200), plus the
// drainer-thread helpers that operate on it. They are split out so the HWTEST_F body stays
// small and its nesting shallow; each keeps the exact waiting/draining semantics of the
// original inline drainer.
struct EintrTestState {
    std::atomic<bool> ioctlSupported { true };
    std::atomic<bool> pipeFullObserved { false };
    std::atomic<bool> newAlarmObserved { false };
    std::atomic<int32_t> fullAvail { -1 };
    std::atomic<bool> copyDone { false };
    std::atomic<bool> publishTimedOut { false };
};

// Waits until CreateFd publishes a valid pipe read fd, or until CopyFiles() has returned
// (copyDone). A bounded initial wait is followed by an unbounded poll that keys only on the
// read fd: once the fd is published a blocked write() can always be released, and copyDone
// proves no blocked write can remain. Sets publishTimedOut and returns false when the fd was
// never published (only reachable via copyDone).
bool WaitForPipePublished(const TestableQuickFixProxy &proxy,
                          EintrTestState &state,
                          int32_t &readFd,
                          int32_t &capacity)
{
    const auto publishDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (std::chrono::steady_clock::now() < publishDeadline) {
        readFd = proxy.pipeReadFd_.load();
        capacity = proxy.pipeWriteCapacity_.load();
        if (readFd >= 0 && capacity > 0) {
            break;
        }
        if (state.copyDone.load()) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    while (readFd < 0) {
        if (state.copyDone.load()) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        readFd = proxy.pipeReadFd_.load();
        capacity = proxy.pipeWriteCapacity_.load();
    }
    if (readFd < 0) {
        state.publishTimedOut.store(true);
        return false;
    }
    return true;
}

// Phase 1: poll FIONREAD until the pipe is full (write blocked at capacity).
void WaitPipeFull(int32_t readFd, int32_t capacity, EintrTestState &state)
{
    if (readFd < 0 || capacity <= 0) {
        return;
    }
    const auto fullDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (std::chrono::steady_clock::now() < fullDeadline) {
        int avail = 0;
        if (ioctl(readFd, FIONREAD, &avail) != 0) {
            state.ioctlSupported.store(false);
            break;
        }
        if (avail >= capacity) {
            state.fullAvail.store(static_cast<int32_t>(avail));
            state.pipeFullObserved.store(true);
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

// Phase 2: only once the pipe is full, wait for at least one NEW SIGALRM so the
// interruption is proven to occur while write() is blocked on the full pipe.
void WaitNewAlarm(EintrTestState &state)
{
    if (!state.pipeFullObserved.load()) {
        return;
    }
    const int baseline = static_cast<int>(g_sigalrmCount);
    const auto alarmDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (std::chrono::steady_clock::now() < alarmDeadline) {
        if (static_cast<int>(g_sigalrmCount) > baseline) {
            state.newAlarmObserved.store(true);
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

// Reason the EINTR branch cannot be exercised in the current environment; NONE means the
// test may proceed. The caller maps each non-NONE value to a GTEST_SKIP() so the skip is
// registered by the test body itself (a GTEST_SKIP inside a helper would only return there).
enum class EintrSkipReason {
    NONE,
    PUBLISH_TIMEOUT,
    NO_IOCTL,
    UNKNOWN_CAPACITY,
    PIPE_TOO_LARGE,
    PIPE_NOT_FULL,
};

EintrSkipReason CheckEintrEnvironment(const EintrTestState &state, int32_t pipeCapacity, size_t contentSize)
{
    if (state.publishTimedOut.load()) {
        return EintrSkipReason::PUBLISH_TIMEOUT;
    }
    if (!state.ioctlSupported.load()) {
        return EintrSkipReason::NO_IOCTL;
    }
    if (pipeCapacity <= 0) {
        return EintrSkipReason::UNKNOWN_CAPACITY;
    }
    if (pipeCapacity >= static_cast<int32_t>(contentSize)) {
        return EintrSkipReason::PIPE_TOO_LARGE;
    }
    if (!state.pipeFullObserved.load()) {
        return EintrSkipReason::PIPE_NOT_FULL;
    }
    return EintrSkipReason::NONE;
}

// Installs a SIGALRM handler WITHOUT SA_RESTART (so an interrupted write() returns -1/EINTR
// instead of being restarted) and captures the previous disposition in oldSa. Returns the
// sigaction() result (0 on success); the caller keeps the RAII guard and the ASSERT.
int InstallSigAlarmNoRestart(struct sigaction &oldSa)
{
    struct sigaction sa = {};
    sa.sa_handler = [](int) { g_sigalrmCount++; };
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;  // deliberately no SA_RESTART
    return sigaction(SIGALRM, &sa, &oldSa);
}

// Arms a repeating ALARM_INTERVAL_MS ITIMER_REAL so a blocked write() is interrupted at least once.
// Returns the setitimer() result (0 on success).
int ArmRepeatingAlarm()
{
    struct itimerval timer = {};
    timer.it_value.tv_usec = ALARM_INTERVAL_MS * US_PER_MS;
    timer.it_interval.tv_usec = ALARM_INTERVAL_MS * US_PER_MS;
    return setitimer(ITIMER_REAL, &timer, nullptr);
}

// Blocks SIGALRM in the calling (drainer) thread so the process-directed signal is always
// delivered to the main thread blocked in write() and never interrupts the drain read().
void BlockSigAlrmInThisThread()
{
    sigset_t alrmSet;
    sigemptyset(&alrmSet);
    sigaddset(&alrmSet, SIGALRM);
    (void)pthread_sigmask(SIG_BLOCK, &alrmSet, nullptr);
}

// Phase 3: drain the pipe read end until `wanted` bytes are collected or the write end is
// closed, retrying on EINTR. Always called so a blocked write() is released and join() returns.
void DrainPipe(int32_t readFd, size_t wanted, std::string &drained)
{
    if (readFd < 0) {
        return;
    }
    char buffer[BUFFER_SIZE];
    while (drained.size() < wanted) {
        ssize_t got = read(readFd, buffer, sizeof(buffer));
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (got == 0) {
            break;  // write end closed by the proxy
        }
        drained.append(buffer, static_cast<size_t>(got));
    }
}

// Drainer thread entry: blocks SIGALRM, waits for pipe published, confirms pipe full,
// waits for a fresh alarm, then drains. Extracted to reduce test function size.
void RunDrainerThread(TestableQuickFixProxy &proxy, std::string &drained,
                      EintrTestState &state, size_t wanted)
{
    BlockSigAlrmInThisThread();
    int32_t readFd = -1;
    int32_t capacity = -1;
    if (!WaitForPipePublished(proxy, state, readFd, capacity)) {
        return;
    }
    WaitPipeFull(readFd, capacity, state);
    WaitNewAlarm(state);
    DrainPipe(readFd, wanted, drained);
}

std::string CreateTempDir()
{
    char tmpl[] = "/data/test/bmsqfproxy_XXXXXX";
    char *result = mkdtemp(tmpl);
    if (result == nullptr) {
        return "";
    }
    return std::string(result);
}

void RemoveDirRecursive(const std::string &dir)
{
    DIR *handle = opendir(dir.c_str());
    if (handle == nullptr) {
        return;
    }
    struct dirent *entry = nullptr;
    while ((entry = readdir(handle)) != nullptr) {
        const std::string name = entry->d_name;
        if (name == "." || name == "..") {
            continue;
        }
        const std::string full = dir + "/" + name;
        struct stat info = {};
        if (lstat(full.c_str(), &info) == 0 && S_ISDIR(info.st_mode)) {
            RemoveDirRecursive(full);
        } else {
            (void)unlink(full.c_str());
        }
    }
    (void)closedir(handle);
    (void)rmdir(dir.c_str());
}

bool WriteFile(const std::string &path, const std::string &content)
{
    FILE *fp = fopen(path.c_str(), "w");
    if (fp == nullptr) {
        return false;
    }
    size_t written = fwrite(content.data(), 1, content.size(), fp);
    (void)fclose(fp);
    return written == content.size();
}

bool ReadFile(const std::string &path, std::string &content)
{
    FILE *fp = fopen(path.c_str(), "r");
    if (fp == nullptr) {
        return false;
    }
    char buffer[BUFFER_SIZE] = {0};
    size_t count = 0;
    while ((count = fread(buffer, 1, sizeof(buffer), fp)) > 0) {
        content.append(buffer, count);
    }
    (void)fclose(fp);
    return true;
}

// Returns true iff fd is already closed: fcntl(F_GETFD) fails with EBADF.
// A double close would abort the process via fdsan before this is ever reached,
// so a passing call also proves the fd was closed exactly once.
bool IsFdClosed(int32_t fd)
{
    errno = 0;
    int ret = fcntl(fd, F_GETFD);
    return (ret == -1) && (errno == EBADF);
}

// Returns true iff some descriptor in this process still refers to `path`.
// Scans /proc/self/fd and compares each link target with realpath(path), so the check is
// immune to unrelated descriptors being opened/closed concurrently by the test runtime
// (a plain fd-count comparison is not). Returns false when /proc/self/fd is unavailable.
bool IsPathOpen(const std::string &path)
{
    char resolved[PATH_MAX] = {0};
    if (realpath(path.c_str(), resolved) == nullptr) {
        return false;
    }
    DIR *dir = opendir("/proc/self/fd");
    if (dir == nullptr) {
        return false;
    }
    bool found = false;
    struct dirent *entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        if (entry->d_name[0] == '.') {
            continue;
        }
        const std::string link = std::string("/proc/self/fd/") + entry->d_name;
        char target[PATH_MAX] = {0};
        ssize_t len = readlink(link.c_str(), target, sizeof(target) - 1);
        if (len <= 0) {
            continue;
        }
        target[len] = '\0';
        if (std::string(target) == resolved) {
            found = true;
            break;
        }
    }
    (void)closedir(dir);
    return found;
}

// Asserts the EINTR-retry outcome for BmsBundleQuickFixProxyTest_1200. EXPECT_* failures are
// still registered when raised from this helper. The ASSERT_* calls return from this helper
// on failure, which mirrors the original in-test ASSERT behaviour: the remaining checks that
// depend on the failed precondition are skipped, exactly as before.
void VerifyEintrResult(const EintrTestState &state,
                       int32_t pipeCapacity,
                       const std::string &drained,
                       const std::string &content,
                       ErrCode ret,
                       const std::vector<std::string> &destFiles,
                       const std::string &expectedDestPath,
                       int32_t lastDestFd)
{
    ASSERT_TRUE(ret == ERR_OK || ret == ERR_BUNDLEMANAGER_QUICK_FIX_WRITE_FILE_FAILED)
        << "unexpected ret: " << ret;
    // Condition 1 proven: the pipe was observed filled to (at least) its capacity, i.e.
    // the proxy's write() reached the capacity limit and blocked.
    EXPECT_GE(state.fullAvail.load(), pipeCapacity);
    // Condition 2 proven: a fresh SIGALRM was delivered while the pipe stayed full, i.e.
    // the interruption happened inside the blocked write() (not before it). Together these
    // two assertions rule out the old "drained too early -> write never blocked" false pass.
    EXPECT_TRUE(state.newAlarmObserved.load()) <<
        "no SIGALRM arrived while write() was blocked on the full pipe";
    EXPECT_GT(static_cast<int>(g_sigalrmCount), 0);
    // All bytes reached the drain side only through the interrupted-then-retried write.
    EXPECT_EQ(drained.size(), content.size());
    EXPECT_EQ(drained, content);
    // Output param must match the return code: destFiles.emplace_back runs only after a
    // successful fsync, so on the pipe (fsync-failure) path nothing is delivered.
    if (ret == ERR_OK) {
        ASSERT_EQ(destFiles.size(), static_cast<size_t>(1));
        EXPECT_EQ(destFiles[0], expectedDestPath);
    } else {
        EXPECT_TRUE(destFiles.empty());
    }
    // The pipe write end (dest fd) must be closed exactly once on either path.
    ASSERT_GE(lastDestFd, 0);
    EXPECT_TRUE(IsFdClosed(lastDestFd));
}
} // namespace

class BmsBundleQuickFixProxyTest : public testing::Test {
public:
    void SetUp() override
    {
        tempDir_ = CreateTempDir();
        ASSERT_FALSE(tempDir_.empty()) << "failed to create temp dir under /data/test";
    }

    void TearDown() override
    {
        if (!tempDir_.empty()) {
            RemoveDirRecursive(tempDir_);
        }
    }

    std::unique_ptr<TestableQuickFixProxy> CreateProxy()
    {
        sptr<IRemoteObject> remote = new (std::nothrow) IPCObjectStub(u"");
        auto proxy = std::make_unique<TestableQuickFixProxy>(remote);
        proxy->destDir_ = tempDir_;
        return proxy;
    }

    std::string tempDir_;
};

/**
 * @tc.number: BmsBundleQuickFixProxyTest_0100
 * @tc.name: CopyFiles normal path
 * @tc.desc: valid source file is copied to the dest fd and dest path is reported; ERR_OK
 */
HWTEST_F(BmsBundleQuickFixProxyTest, BmsBundleQuickFixProxyTest_0100, Function | SmallTest | Level1)
{
    const std::string content = "quick fix payload content for normal copy";
    const std::string srcPath = tempDir_ + "/normal.hqf";
    ASSERT_TRUE(WriteFile(srcPath, content));

    auto proxy = CreateProxy();
    ASSERT_NE(proxy, nullptr);
    proxy->createFdMode_ = TestableQuickFixProxy::MODE_OK;

    std::vector<std::string> sourceFiles { srcPath };
    std::vector<std::string> destFiles;
    ErrCode ret = proxy->CopyFiles(sourceFiles, destFiles);

    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(destFiles.size(), static_cast<size_t>(1));
    EXPECT_EQ(destFiles[0], tempDir_ + "/dest_normal.hqf");
    std::string copied;
    ASSERT_TRUE(ReadFile(destFiles[0], copied));
    EXPECT_EQ(copied, content);
    // Source file must remain after a successful copy.
    EXPECT_EQ(access(srcPath.c_str(), F_OK), 0);
}

/**
 * @tc.number: BmsBundleQuickFixProxyTest_0200
 * @tc.name: CopyFiles read error path
 * @tc.desc: read() returns -1 (EIO on /proc/self/mem) -> OPEN_SOURCE_FILE_FAILED, file not delivered
 */
HWTEST_F(BmsBundleQuickFixProxyTest, BmsBundleQuickFixProxyTest_0200, Function | SmallTest | Level1)
{
    // Precondition: /proc/self/mem must be openable and its first read must fail with -1.
    // If the sandbox forbids it, skip rather than produce an environment-dependent failure.
    FILE *memFp = fopen("/proc/self/mem", "r");
    if (memFp == nullptr) {
        GTEST_SKIP() << "/proc/self/mem not openable in this environment";
    }
    char probe[16] = {0};
    ssize_t probeRet = read(fileno(memFp), probe, sizeof(probe));
    (void)fclose(memFp);
    if (probeRet != -1) {
        GTEST_SKIP() << "/proc/self/mem read did not return -1 in this environment";
    }

    // A .hqf symlink pointing at an unreadable regular file passes CheckFilePath
    // (suffix + realpath + S_ISREG) but makes read() fail, hitting the read-error branch.
    const std::string linkPath = tempDir_ + "/readfail.hqf";
    ASSERT_EQ(symlink("/proc/self/mem", linkPath.c_str()), 0);

    auto proxy = CreateProxy();
    ASSERT_NE(proxy, nullptr);
    proxy->createFdMode_ = TestableQuickFixProxy::MODE_OK;

    std::vector<std::string> sourceFiles { linkPath };
    std::vector<std::string> destFiles;
    ErrCode ret = proxy->CopyFiles(sourceFiles, destFiles);

    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_QUICK_FIX_OPEN_SOURCE_FILE_FAILED);
    EXPECT_TRUE(destFiles.empty());
}

/**
 * @tc.number: BmsBundleQuickFixProxyTest_0300
 * @tc.name: CopyFiles write error path
 * @tc.desc: write() fails (EBADF on read-only dest fd) -> WRITE_FILE_FAILED, file not delivered
 */
HWTEST_F(BmsBundleQuickFixProxyTest, BmsBundleQuickFixProxyTest_0300, Function | SmallTest | Level1)
{
    const std::string srcPath = tempDir_ + "/writefail.hqf";
    ASSERT_TRUE(WriteFile(srcPath, "content that must fail to be written"));

    auto proxy = CreateProxy();
    ASSERT_NE(proxy, nullptr);
    proxy->createFdMode_ = TestableQuickFixProxy::MODE_READONLY_DEST;
    // A read-only fd on an existing file makes write() return -1/EBADF deterministically.
    proxy->readOnlyPath_ = srcPath;

    std::vector<std::string> sourceFiles { srcPath };
    std::vector<std::string> destFiles;
    ErrCode ret = proxy->CopyFiles(sourceFiles, destFiles);

    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_QUICK_FIX_WRITE_FILE_FAILED);
    EXPECT_TRUE(destFiles.empty());
}

/**
 * @tc.number: BmsBundleQuickFixProxyTest_0400
 * @tc.name: CopyFiles empty source
 * @tc.desc: empty sourceFiles -> PARAM_ERROR and no dest delivered
 */
HWTEST_F(BmsBundleQuickFixProxyTest, BmsBundleQuickFixProxyTest_0400, Function | SmallTest | Level1)
{
    auto proxy = CreateProxy();
    ASSERT_NE(proxy, nullptr);
    std::vector<std::string> sourceFiles;
    std::vector<std::string> destFiles;
    ErrCode ret = proxy->CopyFiles(sourceFiles, destFiles);
    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_QUICK_FIX_PARAM_ERROR);
    EXPECT_TRUE(destFiles.empty());
}

/**
 * @tc.number: BmsBundleQuickFixProxyTest_0500
 * @tc.name: CopyFiles invalid path
 * @tc.desc: non-existent source path fails CheckFilePath -> PARAM_ERROR
 */
HWTEST_F(BmsBundleQuickFixProxyTest, BmsBundleQuickFixProxyTest_0500, Function | SmallTest | Level1)
{
    auto proxy = CreateProxy();
    ASSERT_NE(proxy, nullptr);
    std::vector<std::string> sourceFiles { tempDir_ + "/notExist.hqf" };
    std::vector<std::string> destFiles;
    ErrCode ret = proxy->CopyFiles(sourceFiles, destFiles);
    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_QUICK_FIX_PARAM_ERROR);
    EXPECT_TRUE(destFiles.empty());
}

/**
 * @tc.number: BmsBundleQuickFixProxyTest_0600
 * @tc.name: CopyFiles CreateFd failure
 * @tc.desc: CreateFd returns an error -> CopyFiles propagates it and delivers no file
 */
HWTEST_F(BmsBundleQuickFixProxyTest, BmsBundleQuickFixProxyTest_0600, Function | SmallTest | Level1)
{
    const std::string srcPath = tempDir_ + "/cfdfail.hqf";
    ASSERT_TRUE(WriteFile(srcPath, "data for create fd failure"));

    auto proxy = CreateProxy();
    ASSERT_NE(proxy, nullptr);
    proxy->createFdMode_ = TestableQuickFixProxy::MODE_FAIL;

    std::vector<std::string> sourceFiles { srcPath };
    std::vector<std::string> destFiles;
    ErrCode ret = proxy->CopyFiles(sourceFiles, destFiles);

    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_QUICK_FIX_CREATE_FD_FAILED);
    EXPECT_TRUE(destFiles.empty());
}

/**
 * @tc.number: BmsBundleQuickFixProxyTest_0700
 * @tc.name: CopyFiles normal path closes dest fd exactly once without leaking
 * @tc.desc: after a successful copy the dest fd handed out by CreateFd is closed
 *           (fcntl F_GETFD -> EBADF; a double close would abort via fdsan) and no
 *           descriptor still refers to the source or dest path (no leak).
 */
HWTEST_F(BmsBundleQuickFixProxyTest, BmsBundleQuickFixProxyTest_0700, Function | SmallTest | Level1)
{
    const std::string content = "fd lifecycle payload for normal copy";
    const std::string srcPath = tempDir_ + "/fdnormal.hqf";
    ASSERT_TRUE(WriteFile(srcPath, content));

    auto proxy = CreateProxy();
    ASSERT_NE(proxy, nullptr);
    proxy->createFdMode_ = TestableQuickFixProxy::MODE_OK;

    std::vector<std::string> sourceFiles { srcPath };
    std::vector<std::string> destFiles;
    ErrCode ret = proxy->CopyFiles(sourceFiles, destFiles);

    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(destFiles.size(), static_cast<size_t>(1));
    EXPECT_EQ(destFiles[0], tempDir_ + "/dest_fdnormal.hqf");
    // dest fd must be closed exactly once: fdsan aborts on a second close, and EBADF
    // proves the single close actually happened.
    ASSERT_GE(proxy->lastDestFd_, 0);
    EXPECT_TRUE(IsFdClosed(proxy->lastDestFd_));
    // No fd leak: neither the source FILE* nor the dest fd may stay open after success.
    EXPECT_FALSE(IsPathOpen(srcPath));
    EXPECT_FALSE(IsPathOpen(destFiles[0]));
}

/**
 * @tc.number: BmsBundleQuickFixProxyTest_0800
 * @tc.name: CopyFiles read-error path closes both fds exactly once without leaking
 * @tc.desc: read() returns -1 (/proc/self/mem) -> the newly added read-error close path
 *           closes source FILE* and dest fd; dest fd reports EBADF and no fd leaks.
 */
HWTEST_F(BmsBundleQuickFixProxyTest, BmsBundleQuickFixProxyTest_0800, Function | SmallTest | Level1)
{
    // Precondition: /proc/self/mem must be openable and its first read must fail with -1.
    FILE *memFp = fopen("/proc/self/mem", "r");
    if (memFp == nullptr) {
        GTEST_SKIP() << "/proc/self/mem not openable in this environment";
    }
    char probe[16] = {0};
    ssize_t probeRet = read(fileno(memFp), probe, sizeof(probe));
    (void)fclose(memFp);
    if (probeRet != -1) {
        GTEST_SKIP() << "/proc/self/mem read did not return -1 in this environment";
    }

    // A .hqf symlink to an unreadable regular file passes CheckFilePath but makes read()
    // fail, hitting the read-error branch that closes source FILE* and dest fd.
    const std::string linkPath = tempDir_ + "/fdreadfail.hqf";
    ASSERT_EQ(symlink("/proc/self/mem", linkPath.c_str()), 0);

    auto proxy = CreateProxy();
    ASSERT_NE(proxy, nullptr);
    proxy->createFdMode_ = TestableQuickFixProxy::MODE_OK;

    std::vector<std::string> sourceFiles { linkPath };
    std::vector<std::string> destFiles;
    ErrCode ret = proxy->CopyFiles(sourceFiles, destFiles);

    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_QUICK_FIX_OPEN_SOURCE_FILE_FAILED);
    EXPECT_TRUE(destFiles.empty());
    // The dest fd created before the read failure must be closed exactly once.
    ASSERT_GE(proxy->lastDestFd_, 0);
    EXPECT_TRUE(IsFdClosed(proxy->lastDestFd_));
    // Both the source FILE* and the dest fd must be released on the read-error path.
    EXPECT_FALSE(IsPathOpen(linkPath));
}

/**
 * @tc.number: BmsBundleQuickFixProxyTest_0900
 * @tc.name: CopyFiles write-failure path closes both fds exactly once without leaking
 * @tc.desc: write() fails (EBADF on read-only dest fd) -> the newly added write-failure
 *           close path closes source FILE* and dest fd; dest fd reports EBADF and no fd leaks.
 */
HWTEST_F(BmsBundleQuickFixProxyTest, BmsBundleQuickFixProxyTest_0900, Function | SmallTest | Level1)
{
    const std::string srcPath = tempDir_ + "/fdwritefail.hqf";
    ASSERT_TRUE(WriteFile(srcPath, "content whose write must fail"));

    auto proxy = CreateProxy();
    ASSERT_NE(proxy, nullptr);
    proxy->createFdMode_ = TestableQuickFixProxy::MODE_READONLY_DEST;
    // A read-only fd on an existing file makes write() return -1/EBADF deterministically.
    proxy->readOnlyPath_ = srcPath;

    std::vector<std::string> sourceFiles { srcPath };
    std::vector<std::string> destFiles;
    ErrCode ret = proxy->CopyFiles(sourceFiles, destFiles);

    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_QUICK_FIX_WRITE_FILE_FAILED);
    EXPECT_TRUE(destFiles.empty());
    // The dest fd created before the write failure must be closed exactly once.
    ASSERT_GE(proxy->lastDestFd_, 0);
    EXPECT_TRUE(IsFdClosed(proxy->lastDestFd_));
    // Both the source FILE* and the dest fd must be released on the write-failure path.
    // The dest fd points at srcPath here, so this also catches a leaked dest descriptor.
    EXPECT_FALSE(IsPathOpen(srcPath));
}

/**
 * @tc.number: BmsBundleQuickFixProxyTest_1000
 * @tc.name: CopyFiles multi-file iteration
 * @tc.desc: two valid .hqf files are copied in order; both dest paths and contents are
 *           reported, exercising the for-loop back-edge over hqfFilePaths.
 */
HWTEST_F(BmsBundleQuickFixProxyTest, BmsBundleQuickFixProxyTest_1000, Function | SmallTest | Level1)
{
    const std::string contentA = "first hqf payload";
    const std::string contentB = "second hqf payload, slightly longer than the first";
    const std::string srcA = tempDir_ + "/multi_a.hqf";
    const std::string srcB = tempDir_ + "/multi_b.hqf";
    ASSERT_TRUE(WriteFile(srcA, contentA));
    ASSERT_TRUE(WriteFile(srcB, contentB));

    auto proxy = CreateProxy();
    ASSERT_NE(proxy, nullptr);
    proxy->createFdMode_ = TestableQuickFixProxy::MODE_OK;

    std::vector<std::string> sourceFiles { srcA, srcB };
    std::vector<std::string> destFiles;
    ErrCode ret = proxy->CopyFiles(sourceFiles, destFiles);

    EXPECT_EQ(ret, ERR_OK);
    ASSERT_EQ(destFiles.size(), static_cast<size_t>(2));
    EXPECT_EQ(destFiles[0], tempDir_ + "/dest_multi_a.hqf");
    EXPECT_EQ(destFiles[1], tempDir_ + "/dest_multi_b.hqf");
    std::string copiedA;
    std::string copiedB;
    ASSERT_TRUE(ReadFile(destFiles[0], copiedA));
    ASSERT_TRUE(ReadFile(destFiles[1], copiedB));
    EXPECT_EQ(copiedA, contentA);
    EXPECT_EQ(copiedB, contentB);
    // Both source files must remain after a successful multi-file copy.
    EXPECT_EQ(access(srcA.c_str(), F_OK), 0);
    EXPECT_EQ(access(srcB.c_str(), F_OK), 0);
}

/**
 * @tc.number: BmsBundleQuickFixProxyTest_1100
 * @tc.name: CopyFiles short-write positive branch
 * @tc.desc: a non-blocking pipe shrunk below the read size forces write() to return a
 *           positive partial count (short write -> written += writeRet and inner-loop
 *           back-edge), then the retry write() hits a full pipe (EAGAIN) -> WRITE_FILE_FAILED.
 */
HWTEST_F(BmsBundleQuickFixProxyTest, BmsBundleQuickFixProxyTest_1100, Function | SmallTest | Level1)
{
    // Content length must exceed both PIPE_BUF (4096) and the shrunk pipe capacity so the
    // first write() returns a positive partial count instead of a full write or EAGAIN.
    const std::string content(8192, 'Q');
    const std::string srcPath = tempDir_ + "/shortwrite.hqf";
    ASSERT_TRUE(WriteFile(srcPath, content));

    auto proxy = CreateProxy();
    ASSERT_NE(proxy, nullptr);
    proxy->createFdMode_ = TestableQuickFixProxy::MODE_PIPE_PARTIAL;

    std::vector<std::string> sourceFiles { srcPath };
    std::vector<std::string> destFiles;
    ErrCode ret = proxy->CopyFiles(sourceFiles, destFiles);

    // Environment gate: the pipe must have been shrunk below the content length, otherwise
    // the first write would be a full write and the short-write branch would not be hit.
    const int32_t partialCapacity = proxy->pipeWriteCapacity_.load();
    const int32_t partialReadFd = proxy->pipeReadFd_.load();
    if (partialCapacity <= 0 ||
        partialCapacity >= static_cast<int32_t>(content.size())) {
        if (partialReadFd >= 0) {
            (void)close(partialReadFd);
        }
        GTEST_SKIP() << "cannot shrink pipe below content length in this environment";
    }

    EXPECT_EQ(ret, ERR_BUNDLEMANAGER_QUICK_FIX_WRITE_FILE_FAILED);
    EXPECT_TRUE(destFiles.empty());
    // The short write must have transferred exactly the pipe capacity (positive partial),
    // proving the inner-loop short-write branch ran before the retry failed with EAGAIN.
    ASSERT_GE(partialReadFd, 0);
    const size_t capacity = static_cast<size_t>(partialCapacity);
    std::string drained(capacity, '\0');
    ssize_t got = read(partialReadFd, &drained[0], drained.size());
    EXPECT_EQ(got, static_cast<ssize_t>(capacity));
    if (got > 0) {
        drained.resize(static_cast<size_t>(got));
        EXPECT_EQ(drained, content.substr(0, static_cast<size_t>(got)));
    }
    (void)close(partialReadFd);
    // The pipe write end (dest fd) must be closed exactly once by the write-failure path.
    ASSERT_GE(proxy->lastDestFd_, 0);
    EXPECT_TRUE(IsFdClosed(proxy->lastDestFd_));
}

/**
 * @tc.number: BmsBundleQuickFixProxyTest_1200
 * @tc.name: CopyFiles write EINTR retry delivers full content on a pipe dest
 * @tc.desc: a blocking pipe write end smaller than the source makes write() block; a
 *           repeating SIGALRM installed WITHOUT SA_RESTART interrupts it -> write returns
 *           -1/EINTR -> the retry loop continues and rewrites; the test drains the pipe
 *           read end so the retry completes and the full content is delivered through the
 *           interrupted write. Because fsync() is not supported on a pipe (EINVAL), the
 *           fixed CopyFiles may return either ERR_OK or WRITE_FILE_FAILED; this case
 *           focuses on the write-EINTR retry behavior, not on overall copy success.
 */
HWTEST_F(BmsBundleQuickFixProxyTest, BmsBundleQuickFixProxyTest_1200, Function | SmallTest | Level1)
{
    // Content exceeds any plausible pipe capacity so at least one write blocks and can be interrupted.
    const std::string content(131072, 'R');
    const std::string srcPath = tempDir_ + "/eintr.hqf";
    ASSERT_TRUE(WriteFile(srcPath, content));

    auto proxy = CreateProxy();
    ASSERT_NE(proxy, nullptr);
    proxy->createFdMode_ = TestableQuickFixProxy::MODE_PIPE_BLOCKING_INTR;
    g_sigalrmCount = 0;

    // Install SIGALRM handler WITHOUT SA_RESTART; RAII guard restores on all exit paths.
    SignalEnvGuard signalGuard;
    struct sigaction oldSa = {};
    ASSERT_EQ(InstallSigAlarmNoRestart(oldSa), 0);
    signalGuard.Activate(oldSa);
    ASSERT_EQ(ArmRepeatingAlarm(), 0);

    // Drain thread confirms pipe filled, waits for SIGALRM, then drains.
    std::string drained;
    drained.reserve(content.size());
    EintrTestState state;
    std::thread drainer([&proxy, &drained, &state, wanted = content.size()]() {
        RunDrainerThread(*proxy, drained, state, wanted);
    });

    std::vector<std::string> destFiles;
    ErrCode ret = proxy->CopyFiles({ srcPath }, destFiles);
    state.copyDone.store(true);

    drainer.join();
    const int32_t pipeReadFd = proxy->pipeReadFd_.load();
    if (pipeReadFd >= 0) {
        (void)close(pipeReadFd);
    }

    // Environment gates: GTEST_SKIP must stay in test body; CheckEintrEnvironment classifies.
    const int32_t pipeCapacity = proxy->pipeWriteCapacity_.load();
    switch (CheckEintrEnvironment(state, pipeCapacity, content.size())) {
        case EintrSkipReason::PUBLISH_TIMEOUT:
            GTEST_SKIP() << "CreateFd did not publish pipe fds within fallback timeout";
        case EintrSkipReason::NO_IOCTL:
            GTEST_SKIP() << "FIONREAD not supported on pipe read end in this environment";
        case EintrSkipReason::UNKNOWN_CAPACITY:
            GTEST_SKIP() << "pipe capacity unknown in this environment";
        case EintrSkipReason::PIPE_TOO_LARGE:
            GTEST_SKIP() << "cannot shrink pipe below content length in this environment";
        case EintrSkipReason::PIPE_NOT_FULL:
            GTEST_SKIP() << "pipe never filled within timeout; blocked write not observed";
        case EintrSkipReason::NONE:
            break;
    }

    VerifyEintrResult(state, pipeCapacity, drained, content, ret, destFiles,
                      tempDir_ + "/dest_eintr.hqf", proxy->lastDestFd_);
}
} // AppExecFwk
} // OHOS
