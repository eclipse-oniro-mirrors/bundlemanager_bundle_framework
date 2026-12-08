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

#include "user_record_key_helper.h"

#include <limits>

#include "bundle_constants.h"
#include "bundle_service_constants.h"

namespace OHOS {
namespace AppExecFwk {
namespace {
// Mirror of CheckBundleNameIsValid (bundle_profile.cpp). A second extern definition with a
// different body exists in module_profile.cpp, so linking that shared symbol here would make
// the effective rule link-order dependent; the rule source for record-key anti-collision is
// the bundle_profile.cpp variant: 7~128 chars, letter-first, charset excluding "+" (and "/"),
// so a key-shaped string can never be a legal bundleName.
bool IsValidBundleNameSegment(const std::string &bundleName)
{
    if (bundleName.empty()) {
        return false;
    }
    if (bundleName.size() < Constants::MIN_BUNDLE_NAME || bundleName.size() > Constants::MAX_BUNDLE_NAME) {
        return false;
    }
    char head = bundleName.at(0);
    if (head < 'A' || ('Z' < head && head < 'a') || head > 'z') {
        return false;
    }
    for (const auto &c : bundleName) {
        if (c < '.' || c == '/' || ('9' < c && c < 'A') || ('Z' < c && c < '_') || c == '`' || c > 'z') {
            return false;
        }
    }
    return true;
}

// Mirror of DualModeHelper::IsDualModeCloneKey (dual_mode_helper.cpp). Kept local so this
// helper stays link-light and usable from both the foundation and installd processes (the
// dual-mode helper TU is not part of install_daemon_sources). Both build the prefix from the
// same ServiceConstants values, so the format has a single value source.
bool IsDualModeCloneKeyPrefix(const std::string &key)
{
    // Built once per process (C++11 magic static: thread-safe lazy init): the
    // three pieces are constexpr ServiceConstants values, so the prefix never
    // changes and re-concatenating (and re-allocating) it on every call was
    // pure waste. A function-local static keeps the single ServiceConstants
    // value source (no duplicated literal) and avoids static-init-order
    // pitfalls; both processes (foundation/installd) get their own instance.
    static const std::string dualModePrefix = std::string(ServiceConstants::CLONE_PREFIX) +
        std::to_string(ServiceConstants::DUAL_MODE_CLONE_APP_INDEX) +
        ServiceConstants::USER_RECORD_KEY_SEPARATOR;
    return key.find(dualModePrefix) == 0;
}
}  // namespace

std::string UserRecordKeyHelper::MakeUserRecordKey(int32_t userId, const std::string &bundleName)
{
    // Foolproof: a non-positive userId (Constants::INVALID_USERID and other
    // negatives, plus DEFAULT_USERID(0) - the 0 user is outside the isolate domain
    // and always keeps the shared layout, FR-24 0-user exemption) or an illegal
    // bundleName must never produce a routable key - the empty string marks
    // "cannot build". The read side (IsUserRecordKey/ParseUserRecordKey) stays
    // lenient for "u0+..." shapes so a corrupt/historical row is still classified
    // as a user-record row instead of being misread as a bare shared name; the
    // loader's containment guard then skips it (two-level posture, design 2.2(2)).
    if (userId <= 0 || !IsValidBundleNameSegment(bundleName)) {
        return "";
    }
    return std::string(ServiceConstants::USER_RECORD_KEY_PREFIX) + std::to_string(userId) +
        ServiceConstants::USER_RECORD_KEY_SEPARATOR + bundleName;
}

bool UserRecordKeyHelper::ParseUserRecordKey(const std::string &key, int32_t &userId,
    std::string &bundleName)
{
    if (!IsUserRecordKey(key)) {
        return false;
    }
    // IsUserRecordKey guarantees the layout "u" + digits + "+": the first "+" ends the
    // digit segment, so its position is the separator.
    const size_t separatorPos = key.find(ServiceConstants::USER_RECORD_KEY_SEPARATOR);
    int32_t parsedUserId = 0;
    for (size_t pos = 1; pos < separatorPos; ++pos) {
        if (key[pos] < '0' || key[pos] > '9') {
            return false;  // defensive: the shape check already guarantees digits
        }
        const int32_t digit = key[pos] - '0';
        if (parsedUserId > (std::numeric_limits<int32_t>::max() - digit) / 10) {
            return false;  // digit segment overflows int32: dirty key
        }
        parsedUserId = parsedUserId * 10 + digit;
    }
    const std::string parsedName = key.substr(separatorPos + 1);
    if (!IsValidBundleNameSegment(parsedName)) {
        return false;
    }
    // Commit the outputs only on success so callers may rely on untouched values.
    userId = parsedUserId;
    bundleName = parsedName;
    return true;
}

bool UserRecordKeyHelper::IsUserRecordKey(const std::string &key)
{
    // Shape check only: "u" + non-empty digits + "+". Segment legality (int32 range,
    // bundle-name rules) is validated by ParseUserRecordKey.
    if (key.empty() || key.at(0) != ServiceConstants::USER_RECORD_KEY_PREFIX[0]) {
        return false;
    }
    size_t pos = 1;
    while (pos < key.size() && key[pos] >= '0' && key[pos] <= '9') {
        ++pos;
    }
    return pos > 1 && pos < key.size() &&
        key[pos] == ServiceConstants::USER_RECORD_KEY_SEPARATOR[0];
}

bool UserRecordKeyHelper::IsLegacyRecordKey(const std::string &key)
{
    return !IsUserRecordKey(key) && !IsDualModeCloneKeyPrefix(key);
}
}  // namespace AppExecFwk
}  // namespace OHOS
