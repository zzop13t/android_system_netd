/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <cstdint>

namespace android::net {

// Owns the adblock_OUTPUT chains.
//
// The ad-blocking daemon owns the NFQUEUE instances but never touches iptables:
// netd installs and removes the chain so the two cannot race for the xtables
// lock, and so the chain keeps the same ordering guarantees as the rest of the
// netd rules.
class AdblockController {
  public:
    // Protocol bits reported back to the caller.
    static constexpr int kDns = 1 << 0;
    static constexpr int kHttp = 1 << 1;
    static constexpr int kHttps = 1 << 2;
    static constexpr int kQuic = 1 << 3;

    // Installs or refreshes the chain and returns the mask of protocols that
    // are actually being filtered, or a negative errno on failure. A partial
    // mask is not an error: a kernel without xt_string can still filter DNS
    // and plain HTTP.
    static int Setup(bool ipv4, bool ipv6, bool quic);

    // Removes the jump and the chain. Safe to call when nothing is installed.
    static int Teardown();
};

}  // namespace android::net
