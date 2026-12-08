/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#include "bundle_data_storage_rdb.h"

#include "app_log_wrapper.h"
#include "bundle_constants.h"
#include "bundle_exception_handler.h"
#include "bundle_sandbox_app_helper.h"
#include "user_record_key_helper.h"

namespace OHOS {
namespace AppExecFwk {
static std::map<std::string, InnerBundleInfo> INNER_BUNDLE_INFOS;

namespace {
// Mirrors the user-record branch of GetStorageKey (bundle_data_storage_rdb.cpp): owner-user
// records are keyed u<userId>+<name> so same-name records of different owners do not
// collapse in the in-memory map. The dual-mode branch is deliberately NOT mirrored here:
// existing dual-mode tests rely on the long-standing plain-bundleName keying of this mock.
std::string GetMockStorageKey(const InnerBundleInfo &innerBundleInfo)
{
    if (innerBundleInfo.GetRecordUserId() != Constants::INVALID_USERID) {
        return UserRecordKeyHelper::MakeUserRecordKey(
            innerBundleInfo.GetRecordUserId(), innerBundleInfo.GetBundleName());
    }
    return innerBundleInfo.GetBundleName();
}
}  // namespace

BundleDataStorageRdb::BundleDataStorageRdb()
{
    INNER_BUNDLE_INFOS.emplace("test.placeholder", InnerBundleInfo());
}

BundleDataStorageRdb::~BundleDataStorageRdb()
{}

bool BundleDataStorageRdb::LoadAllData(std::map<std::string, InnerBundleInfo> &infos)
{
    infos = INNER_BUNDLE_INFOS;
    return true;
}

bool BundleDataStorageRdb::ReplaceInstalledIdentity(const std::string &key, const InnerBundleUserInfo &expected,
    const InnerBundleUserInfo &replacement)
{
    auto it = INNER_BUNDLE_INFOS.find(key);
    InnerBundleUserInfo user;
    if (it == INNER_BUNDLE_INFOS.end() || !it->second.GetInnerBundleUserInfo(expected.bundleUserInfo.userId, user) ||
        !user.HasSameInstalledIdentity(expected)) {
        return false;
    }
    user.ReplaceIdentity(replacement);
    it->second.AddInnerBundleUserInfo(user);
    return true;
}

bool BundleDataStorageRdb::SaveStorageBundleInfo(const InnerBundleInfo &innerBundleInfo)
{
    std::string storageKey = GetMockStorageKey(innerBundleInfo);
    // Mirrors the empty-key rejection of the real storage: an empty key is not a
    // record identity and would collapse every nameless record into one "" row.
    if (storageKey.empty()) {
        return false;
    }
    INNER_BUNDLE_INFOS[storageKey] = innerBundleInfo;
    return true;
}

ErrCode BundleDataStorageRdb::SaveStorageBundleInfoWithCode(const InnerBundleInfo &innerBundleInfo)
{
    std::string storageKey = GetMockStorageKey(innerBundleInfo);
    if (storageKey.empty()) {
        return ERR_APPEXECFWK_SERVICE_INTERNAL_ERROR;
    }
    INNER_BUNDLE_INFOS[storageKey] = innerBundleInfo;
    return ERR_OK;
}

bool BundleDataStorageRdb::DeleteStorageBundleInfo(const InnerBundleInfo &innerBundleInfo)
{
    std::string storageKey = GetMockStorageKey(innerBundleInfo);
    if (storageKey.empty()) {
        return false;
    }
    auto ret = INNER_BUNDLE_INFOS.erase(storageKey);
    if (ret == 0) {
        return false;
    }
    return true;
}

void BundleDataStorageRdb::TransformStrToInfo(
    const std::map<std::string, std::string> &datas,
    std::map<std::string, InnerBundleInfo> &infos)
{}

void BundleDataStorageRdb::UpdateDataBase(std::map<std::string, InnerBundleInfo> &infos)
{}
}  // namespace AppExecFwk
}  // namespace OHOS
