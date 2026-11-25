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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_PERMISSION_BITMAP_HELPER_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_PERMISSION_BITMAP_HELPER_H

#include <cstdint>

namespace OHOS {
namespace AppExecFwk {
// Keep in sync with HNP_PERMISSION_BITMAP_WORD_NUM in appspawn
// (interfaces/innerkits/hnp/include/hnp_api.h) and with the permMap word
// count of HapBinInstallParam in libsps_binary_security_sdk (BSS).
// 64 words = 32 bits each = 2048 opcode bits in total.
constexpr uint32_t BMS_PERMISSION_BITMAP_WORD_NUM = 64;
constexpr uint32_t BMS_PERMISSION_BITMAP_WORD_BITS = 32;
constexpr uint32_t BMS_PERMISSION_BITMAP_MAX_OPCODE =
    BMS_PERMISSION_BITMAP_WORD_NUM * BMS_PERMISSION_BITMAP_WORD_BITS;

// Bit layout agreed with the hnp/bss teams: word w carries opcodes
// [w * 32, w * 32 + 32); inside a word bit b is opcode w * 32 + b, i.e. the
// low bit holds the smaller opcode.
// Returns false when opcode is out of range and nothing is encoded.
inline bool AddPermissionToBitmap(uint32_t opcode, uint32_t (&bitmap)[BMS_PERMISSION_BITMAP_WORD_NUM])
{
    if (opcode >= BMS_PERMISSION_BITMAP_MAX_OPCODE) {
        return false;
    }
    bitmap[opcode / BMS_PERMISSION_BITMAP_WORD_BITS] |= 1u << (opcode % BMS_PERMISSION_BITMAP_WORD_BITS);
    return true;
}

// Length of the non-zero prefix: the index of the last non-zero word plus
// one; 0 means nothing encoded. (A sparse bitmap still pays for the whole
// prefix, e.g. only word 63 set yields 64.)
inline uint32_t GetPermissionBitmapValidWords(const uint32_t (&bitmap)[BMS_PERMISSION_BITMAP_WORD_NUM])
{
    uint32_t validWords = 0;
    for (uint32_t i = 0; i < BMS_PERMISSION_BITMAP_WORD_NUM; ++i) {
        if (bitmap[i] != 0) {
            validWords = i + 1;
        }
    }
    return validWords;
}
}  // namespace AppExecFwk
}  // namespace OHOS
#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_PERMISSION_BITMAP_HELPER_H
