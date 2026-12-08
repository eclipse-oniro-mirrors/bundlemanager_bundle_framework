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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_USER_RECORD_KEY_HELPER_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_USER_RECORD_KEY_HELPER_H

#include <cstdint>
#include <string>

namespace OHOS {
namespace AppExecFwk {

// Key helper for user-isolate bundle records, parallel to dual_mode_helper.h (the other
// prefixed-key family). One user-record key identifies a single (owner user, bundleName)
// isolate record across RDB storage, the in-memory isolate layer and the install state
// guard map:
//     key layout: "u" + <decimal userId> + "+" + <bundleName>, e.g. "u100+com.example.x"
// Anti-collision: a legal bundleName starts with a letter and its charset excludes "+"
// (CheckBundleNameIsValid, bundle_profile.cpp), so a prefixed key never collides with a
// plain record key; "u" and the dual-mode prefix "+clone-" differ at the first character,
// so the two prefixed families are distinguishable in both directions.
class UserRecordKeyHelper {
public:
    // Build the user-record key for (userId, bundleName).
    // Returns an empty string when userId is non-positive (negatives incl.
    // Constants::INVALID_USERID, plus DEFAULT_USERID(0) - the 0 user never
    // isolates, FR-24) or bundleName fails the bundle-name rules; callers must
    // treat empty as "cannot build".
    static std::string MakeUserRecordKey(int32_t userId, const std::string &bundleName);

    // Parse a user-record key back to (userId, bundleName). Strict validation: a
    // digit-only userId segment without int32 overflow, and a name segment satisfying
    // the bundle-name rules. Returns false for any other input; on failure the outputs
    // keep their previous values.
    static bool ParseUserRecordKey(const std::string &key, int32_t &userId, std::string &bundleName);

    // Whether the key has the user-record prefix shape: "u" + non-empty digits + "+".
    // Shape check only (used for layer routing); use ParseUserRecordKey for full
    // validation of the segments.
    static bool IsUserRecordKey(const std::string &key);

    // Whether the key is a legacy shared-layer key: a plain bundleName that is neither
    // user-record prefixed nor dual-mode clone prefixed.
    static bool IsLegacyRecordKey(const std::string &key);
};
}  // namespace AppExecFwk
}  // namespace OHOS

#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_USER_RECORD_KEY_HELPER_H
