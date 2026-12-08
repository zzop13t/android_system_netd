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

#define LOG_TAG "AdblockController"

#include "AdblockController.h"

#include <errno.h>

#include <string>
#include <vector>

#include <android-base/stringprintf.h>
#include <log/log.h>

#include "NetdConstants.h"

namespace android::net {
namespace {

constexpr char kChain[] = "adblock_OUTPUT";
constexpr char kParentChain[] = "OUTPUT";
constexpr char kDnsQueue[] = "40";
constexpr char kTcpQueue[] = "41";

// Only the first few packets of each connection are queued: enough to read the
// ClientHello or the request head, never the rest of the transfer.
constexpr char kConnBytes[] =
        "-m connbytes --connbytes 1:6 --connbytes-dir original --connbytes-mode packets";
constexpr char kConnBytesQuic[] =
        "-m connbytes --connbytes 1:3 --connbytes-dir original --connbytes-mode packets";

bool HasJump(IptablesTarget target) {
    std::string output;
    const std::string command = android::base::StringPrintf("*filter\n-S %s\nCOMMIT\n", kParentChain);
    if (execIptablesRestoreWithOutput(target, command, &output) != 0) {
        return false;
    }
    const std::string needle = std::string("-j ") + kChain;
    return output.find(needle) != std::string::npos;
}

std::vector<std::string> BuildRules(bool quic, bool withStringMatch) {
    std::vector<std::string> rules;
    rules.push_back(android::base::StringPrintf(
            "-A %s -p udp --dport 53 -j NFQUEUE --queue-num %s --queue-bypass", kChain, kDnsQueue));
    rules.push_back(android::base::StringPrintf(
            "-A %s -p tcp --dport 53 -j NFQUEUE --queue-num %s --queue-bypass", kChain, kDnsQueue));
    rules.push_back(android::base::StringPrintf(
            "-A %s -p tcp --dport 80 %s -j NFQUEUE --queue-num %s --queue-bypass", kChain,
            kConnBytes, kTcpQueue));

    if (withStringMatch) {
        for (const char* port : {"443", "8443", "853"}) {
            // iptables-restore does not understand single quotes; the hex
            // string must be double quoted or it fails with "Invalid hex block".
            rules.push_back(android::base::StringPrintf(
                    "-A %s -p tcp --dport %s %s -m string --algo bm --hex-string \"|16 03|\" "
                    "-j NFQUEUE --queue-num %s --queue-bypass",
                    kChain, port, kConnBytes, kTcpQueue));
        }
    } else {
        for (const char* port : {"443", "8443", "853"}) {
            rules.push_back(android::base::StringPrintf(
                    "-A %s -p tcp --dport %s %s -j NFQUEUE --queue-num %s --queue-bypass", kChain,
                    port, kConnBytes, kTcpQueue));
        }
    }

    if (quic) {
        // Dropping the first packets of a QUIC flow makes the client retry
        // over TCP, where the SNI is visible. No userspace queue is involved:
        // there is nothing to decide, and a queue without a listener would be
        // bypassed and therefore do nothing.
        for (const char* port : {"443", "8443"}) {
            rules.push_back(android::base::StringPrintf(
                    "-A %s -p udp --dport %s %s -j DROP", kChain, port, kConnBytesQuic));
        }
    }
    return rules;
}

// Applies one complete chain in a single iptables-restore transaction, so the
// chain is either the old one or the new one at every instant.
int ApplyRules(IptablesTarget target, const std::vector<std::string>& rules) {
    const bool hasJump = HasJump(target);
    std::string command = "*filter\n";
    command += android::base::StringPrintf(":%s -\n", kChain);
    command += android::base::StringPrintf("-F %s\n", kChain);
    for (const std::string& rule : rules) {
        command += rule;
        command += "\n";
    }
    if (!hasJump) {
        command += android::base::StringPrintf("-A %s -j %s\n", kParentChain, kChain);
    }
    command += "COMMIT\n";
    if (execIptablesRestore(target, command) != 0) {
        ALOGE("failed to install %s on %s", kChain, target == V4 ? "ipv4" : "ipv6");
        return -EREMOTEIO;
    }
    return 0;
}

int SetupTarget(IptablesTarget target, bool quic) {
    // Full rule set first, then fall back to a rule set without xt_string, and
    // finally to DNS plus plain HTTP. Every step narrows what is inspected
    // instead of silently widening it to whole connections.
    if (ApplyRules(target, BuildRules(quic, true)) == 0) {
        return AdblockController::kDns | AdblockController::kHttp | AdblockController::kHttps |
               (quic ? AdblockController::kQuic : 0);
    }
    if (ApplyRules(target, BuildRules(quic, false)) == 0) {
        ALOGW("xt_string unavailable, TLS is matched by port only");
        return AdblockController::kDns | AdblockController::kHttp | AdblockController::kHttps |
               (quic ? AdblockController::kQuic : 0);
    }
    std::vector<std::string> minimal = BuildRules(false, false);
    minimal.resize(3);  // DNS over UDP/TCP and plain HTTP.
    if (ApplyRules(target, minimal) == 0) {
        ALOGW("connbytes unavailable, only DNS and HTTP are inspected");
        return AdblockController::kDns | AdblockController::kHttp;
    }
    return -EREMOTEIO;
}

}  // namespace

int AdblockController::Setup(bool ipv4, bool ipv6, bool quic) {
    if (!ipv4 && !ipv6) {
        return -EINVAL;
    }
    int result = -EREMOTEIO;
    if (ipv4) {
        result = SetupTarget(V4, quic);
        if (result < 0) {
            return result;
        }
    }
    if (ipv6) {
        const int v6 = SetupTarget(V6, quic);
        if (v6 < 0) {
            return v6;
        }
        result = ipv4 ? (result & v6) : v6;
    }
    return result;
}

int AdblockController::Teardown() {
    int result = 0;
    for (IptablesTarget target : {V4, V6}) {
        const bool hasJump = HasJump(target);
        std::string command = "*filter\n";
        command += android::base::StringPrintf(":%s -\n", kChain);
        if (hasJump) {
            command += android::base::StringPrintf("-D %s -j %s\n", kParentChain, kChain);
        }
        command += android::base::StringPrintf("-F %s\n", kChain);
        command += android::base::StringPrintf("-X %s\n", kChain);
        command += "COMMIT\n";
        if (execIptablesRestore(target, command) != 0) {
            ALOGE("failed to remove %s on %s", kChain, target == V4 ? "ipv4" : "ipv6");
            result = -EREMOTEIO;
        }
    }
    return result;
}

}  // namespace android::net
