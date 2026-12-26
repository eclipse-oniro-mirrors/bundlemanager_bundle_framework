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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_TEST_MOCK_INSTALLD_MOVE_ARGS_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_TEST_MOCK_INSTALLD_MOVE_ARGS_H

#include <cstdint>
#include <string>

#include "ipc/move_hap_to_install_dir_param.h"

namespace OHOS {
namespace AppExecFwk {
// The params of the last call received by the mock installd host impl for every scene specific move interface.
// The called flags tell which interfaces were called since the last reset.
struct MockInstalldMoveArgs {
    bool moveHapToInstallDirCalled = false;
    MoveHapToInstallDirParam moveHapToInstallDirParam;
    bool moveHapToTempDirCalled = false;
    std::string tempDirBundleName;
    std::string tempDirHapFileName;
    int32_t tempDirHapIndex = 0;
    bool renameDriverKoFileCalled = false;
    std::string koBundleName;
    std::string koModuleName;
    std::string koFileName;
    bool renameDriverSoFileCalled = false;
    std::string soBundleName;
    std::string soModuleName;
    std::string soFileName;
    std::string soDriverDir;
    bool moveExtendResourceFileToTempDirCalled = false;
    std::string toTempDirBundleName;
    std::string toTempDirSrcFilePath;
    bool moveExtendResourceFileToInstallDirCalled = false;
    std::string toInstallDirBundleName;
    std::string toInstallDirModuleName;
    std::string toInstallDirTempFileName;
    bool moveHspToInstallDirCalled = false;
    std::string hspBundleName;
    std::string hspModuleName;
    uint32_t hspVersionCode = 0;
    bool hspIsEscape = false;
    bool moveAbcFileToRealDirCalled = false;
    std::string abcBundleName;
    std::string abcRelativePath;
};

void ResetMockInstalldMoveArgs();
// Returns false when none of the interfaces was called since the last reset.
bool GetMockInstalldMoveArgs(MockInstalldMoveArgs &args);
}  // namespace AppExecFwk
}  // namespace OHOS

#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_TEST_MOCK_INSTALLD_MOVE_ARGS_H
