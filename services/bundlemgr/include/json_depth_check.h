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

#ifndef FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_JSON_DEPTH_CHECK_H
#define FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_JSON_DEPTH_CHECK_H

#include <cstdint>
#include <string>

namespace OHOS {
namespace AppExecFwk {
// Lexical nesting-depth gate for untrusted json text, applied BEFORE
// nlohmann::json::parse(): the recursive-descent parser (and later the
// recursive DOM copy/dump/destroy) recurses per nesting level, so hostile
// input must be rejected while it is still a flat string. A DOM-level check
// cannot help here: it needs the built DOM, and the stack overflows before
// that exists.
// The scan itself must stay iterative and constant-memory: brackets inside
// string literals and comments do not count (the parser is invoked with
// ignore_comments = true, so both must be skipped to avoid false rejects).
// Only container nesting is counted: the brackets of the root container put
// it at depth 1. Mismatched brackets are left to the authoritative parser.

// Scan state shared by the stepping helpers below: each helper consumes one
// character per call, which keeps every function small enough for a header.
struct JsonScanState {
    bool inString = false;         // inside a "..." literal
    bool escaped = false;          // previous literal char was a backslash
    bool inLineComment = false;    // inside a "//" comment
    bool inBlockComment = false;   // inside a slash-star comment
    bool starPending = false;      // previous comment char was '*'
    bool pendingSlash = false;     // a '/' may still open a comment
    uint32_t depth = 0;            // current container nesting depth
};

// Returns true while the scan is still inside a string literal: an escaped
// quote must not terminate it.
inline bool StepStringLiteral(char c, bool &escaped)
{
    if (escaped) {
        escaped = false;
    } else if (c == '\\') {
        escaped = true;
    } else if (c == '"') {
        return false;
    }
    return true;
}

// Returns true while the scan is still inside a line comment: only a
// newline terminates it.
inline bool StepLineComment(char c)
{
    return c != '\n';
}

// Returns true while the scan is still inside a block comment: a star
// directly followed by a slash terminates it.
inline bool StepBlockComment(char c, bool &starPending)
{
    if (starPending && c == '/') {
        starPending = false;
        return false;
    }
    starPending = (c == '*');
    return true;
}

// Consumes a character while a comment is open; returns true when the
// character belongs to a comment.
inline bool StepComment(char c, JsonScanState &state)
{
    if (state.inLineComment) {
        state.inLineComment = StepLineComment(c);
        return true;
    }
    if (state.inBlockComment) {
        state.inBlockComment = StepBlockComment(c, state.starPending);
        return true;
    }
    return false;
}

// Resolves a pending '/' against the current character: a following '/' or
// star opens a comment. Returns true when the character was consumed here.
inline bool StepCommentStart(char c, JsonScanState &state)
{
    if (state.pendingSlash) {
        state.pendingSlash = false;
        state.inLineComment = (c == '/');
        state.inBlockComment = (c == '*');
        return state.inLineComment || state.inBlockComment;
    }
    state.pendingSlash = (c == '/');
    return state.pendingSlash;
}

// Applies a character seen outside comments and strings: a quote opens a
// string literal and brackets change the nesting depth. Returns true when
// the depth exceeds maxDepth.
inline bool StepTopLevel(char c, JsonScanState &state, uint32_t maxDepth)
{
    if (c == '"') {
        state.inString = true;
    } else if (c == '[' || c == '{') {
        ++state.depth;
    } else if ((c == ']' || c == '}') && state.depth > 0) {
        --state.depth;
    }
    return state.depth > maxDepth;
}

// Advances the whole scan by one character; returns false when the nesting
// depth exceeds maxDepth.
inline bool StepJsonScan(char c, JsonScanState &state, uint32_t maxDepth)
{
    if (StepComment(c, state)) {
        return true;
    }
    if (state.inString) {
        state.inString = StepStringLiteral(c, state.escaped);
        return true;
    }
    return StepCommentStart(c, state) || !StepTopLevel(c, state, maxDepth);
}

// Returns whether the raw json text nests within maxDepth; see the block
// comment above for why this must run before nlohmann::json::parse().
inline bool IsJsonDepthAllowed(const std::string &content, uint32_t maxDepth)
{
    if (maxDepth == 0) {
        return false;
    }
    JsonScanState state;
    for (char c : content) {
        if (!StepJsonScan(c, state, maxDepth)) {
            return false;
        }
    }
    return true;
}
}  // namespace AppExecFwk
}  // namespace OHOS

#endif  // FOUNDATION_APPEXECFWK_SERVICES_BUNDLEMGR_INCLUDE_JSON_DEPTH_CHECK_H
