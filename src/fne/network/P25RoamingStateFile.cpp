// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "fne/network/P25RoamingStateFile.h"

using namespace network;
using namespace network::roaming;

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>

#if defined(_WIN32)
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif // defined(_WIN32)

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

namespace {
    /** @brief First field of the header line. */
    const char* const STATE_MAGIC = "DVMP25ROAMSTATE";
    /** @brief State token of a radio inhibited unit. */
    const char* const STATE_INHIBITED = "INHIBITED";
    /** @brief State token of a unit with a pending Radio Uninhibit. */
    const char* const STATE_UNINHIBIT_PENDING = "UNINHIBIT_PENDING";
} // namespace

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Encodes the contents as file text. */

std::string P25RoamingStateFile::encode(const Contents& contents)
{
    std::string text;
    text.reserve(128U + contents.home.size() * 64U + contents.inhibit.size() * 32U);
    text += "# DVM FNE P25 roaming home state, written by the FNE; do not edit\n";

    char line[ROAM_STATE_MAX_LINE + 1U];
    ::snprintf(line, sizeof(line), "%s,%u,%05X,%03X\n", STATE_MAGIC, ROAM_STATE_VERSION, contents.netId & ROAM_MAX_WACN,
        contents.sysId & ROAM_MAX_SYSID);
    text += line;

    const size_t homeCount = std::min<size_t>(contents.home.size(), ROAM_STATE_MAX_RECORDS);
    for (size_t i = 0U; i < homeCount; i++) {
        const HomeEntry& e = contents.home[i];
        ::snprintf(line, sizeof(line), "H,%u,%05X,%03X,%02X,%u,%u,%llu\n", e.unitId & ROAM_MAX_UNIT_ID, e.serving.netId & ROAM_MAX_WACN,
            e.serving.sysId & ROAM_MAX_SYSID, e.serving.rfssId, e.peerId, e.gateway ? 2U : (e.upstream ? 1U : 0U), (unsigned long long)e.expiresAtMs);
        text += line;
    }

    const size_t inhibitCount = std::min<size_t>(contents.inhibit.size(), ROAM_STATE_MAX_RECORDS);
    for (size_t i = 0U; i < inhibitCount; i++) {
        const InhibitEntry& e = contents.inhibit[i];
        ::snprintf(line, sizeof(line), "I,%u,%s\n", e.unitId & ROAM_MAX_UNIT_ID, e.uninhibitPending ? STATE_UNINHIBIT_PENDING : STATE_INHIBITED);
        text += line;
    }

    ::snprintf(line, sizeof(line), "END,%u,%u\n", (uint32_t)homeCount, (uint32_t)inhibitCount);
    text += line;
    return text;
}

/* Decodes file text. */

bool P25RoamingStateFile::decode(const std::string& text, Contents& contents, std::string& error)
{
    // a file the FNE wrote always ends with its END line and a line end; anything else was cut short
    if (text.empty() || text.back() != '\n') {
        error = "truncated, no final line end";
        return false;
    }

    Contents out;
    bool header = false;
    bool ended = false;
    uint32_t lineNo = 0U;
    size_t pos = 0U;
    while (pos < text.size()) {
        const size_t eol = text.find('\n', pos);
        std::string line = text.substr(pos, eol - pos);
        pos = eol + 1U;
        lineNo++;

        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }

        if (line.size() > ROAM_STATE_MAX_LINE) {
            error = "line " + std::to_string(lineNo) + " too long";
            return false;
        }

        if (line.empty() || line[0U] == '#') {
            continue;
        }

        if (ended) {
            error = "line " + std::to_string(lineNo) + " after the END line";
            return false;
        }

        const std::vector<std::string> f = split(line);
        uint64_t value = 0U;
        if (!header) {
            uint32_t netId = 0U;
            uint32_t sysId = 0U;
            if (f.size() != 4U || f[0U] != STATE_MAGIC || !parseDec(f[1U], 0xFFFFFFFFULL, value)) {
                error = "line " + std::to_string(lineNo) + " is not a home state file header";
                return false;
            }

            if (value != ROAM_STATE_VERSION) {
                error = "unsupported version " + f[1U];
                return false;
            }

            if (!parseHex(f[2U], 5U, netId) || !parseHex(f[3U], 3U, sysId)) {
                error = "line " + std::to_string(lineNo) + " malformed system identity";
                return false;
            }

            out.netId = netId;
            out.sysId = sysId;
            header = true;
            continue;
        }

        if (f[0U] == "H") {
            HomeEntry e;
            uint32_t netId = 0U;
            uint32_t sysId = 0U;
            uint32_t rfssId = 0U;
            uint64_t unitId = 0U;
            uint64_t peerId = 0U;
            uint64_t expires = 0U;
            if (f.size() != 8U || !parseDec(f[1U], ROAM_MAX_UNIT_ID, unitId) || !parseHex(f[2U], 5U, netId) || !parseHex(f[3U], 3U, sysId) ||
                !parseHex(f[4U], 2U, rfssId) || !parseDec(f[5U], 0xFFFFFFFFULL, peerId) || (f[6U] != "0" && f[6U] != "1" && f[6U] != "2") ||
                !parseDec(f[7U], UINT64_MAX, expires)) {
                error = "line " + std::to_string(lineNo) + " malformed home location record";
                return false;
            }

            if (out.home.size() >= ROAM_STATE_MAX_RECORDS) {
                error = "more than " + std::to_string(ROAM_STATE_MAX_RECORDS) + " home location records";
                return false;
            }

            e.unitId = (uint32_t)unitId;
            e.serving.netId = netId;
            e.serving.sysId = sysId;
            e.serving.rfssId = (uint8_t)rfssId;
            e.peerId = (uint32_t)peerId;
            e.upstream = (f[6U] == "1" || f[6U] == "2");
            e.gateway = (f[6U] == "2");
            e.expiresAtMs = expires;
            out.home.push_back(e);
        }
        else if (f[0U] == "I") {
            InhibitEntry e;
            uint64_t unitId = 0U;
            if (f.size() != 3U || !parseDec(f[1U], ROAM_MAX_UNIT_ID, unitId) || (f[2U] != STATE_INHIBITED && f[2U] != STATE_UNINHIBIT_PENDING)) {
                error = "line " + std::to_string(lineNo) + " malformed radio inhibit record";
                return false;
            }

            if (out.inhibit.size() >= ROAM_STATE_MAX_RECORDS) {
                error = "more than " + std::to_string(ROAM_STATE_MAX_RECORDS) + " radio inhibit records";
                return false;
            }

            e.unitId = (uint32_t)unitId;
            e.uninhibitPending = (f[2U] == STATE_UNINHIBIT_PENDING);
            out.inhibit.push_back(e);
        }
        else if (f[0U] == "END") {
            uint64_t homeCount = 0U;
            uint64_t inhibitCount = 0U;
            if (f.size() != 3U || !parseDec(f[1U], ROAM_STATE_MAX_RECORDS, homeCount) || !parseDec(f[2U], ROAM_STATE_MAX_RECORDS, inhibitCount)) {
                error = "line " + std::to_string(lineNo) + " malformed END line";
                return false;
            }

            // the counts catch lines lost from the middle of the file
            if (homeCount != out.home.size() || inhibitCount != out.inhibit.size()) {
                error = "END line counts " + f[1U] + "," + f[2U] + " do not match the " + std::to_string(out.home.size()) + "," +
                    std::to_string(out.inhibit.size()) + " records read";
                return false;
            }

            ended = true;
        }
        else {
            error = "line " + std::to_string(lineNo) + " unknown record type";
            return false;
        }
    }

    if (!header) {
        error = "no header line";
        return false;
    }

    if (!ended) {
        error = "truncated, no END line";
        return false;
    }

    contents = out;
    return true;
}

/* Reads a home state file. */

bool P25RoamingStateFile::read(const std::string& path, std::string& text, bool& missing, std::string& error)
{
    missing = false;
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) {
        // only a file that does not exist is a first start; one that exists but cannot be opened is an error
        std::FILE* probe = std::fopen(path.c_str(), "rb");
        if (probe == nullptr && errno == ENOENT) {
            missing = true;
            error = "does not exist";
            return false;
        }

        if (probe != nullptr) {
            std::fclose(probe);
        }

        error = "cannot be opened";
        return false;
    }

    // the size is checked before anything is read, so an oversized file costs no memory
    file.seekg(0, std::ios::end);
    const std::streamoff size = file.tellg();
    if (size < 0) {
        error = "cannot be read";
        return false;
    }

    if ((uint64_t)size > ROAM_STATE_MAX_BYTES) {
        error = "larger than " + std::to_string(ROAM_STATE_MAX_BYTES) + " bytes";
        return false;
    }

    std::string out((size_t)size, '\0');
    file.seekg(0, std::ios::beg);
    if (size > 0 && !file.read(&out[0U], size)) {
        error = "cannot be read";
        return false;
    }

    text.swap(out);
    return true;
}

/* Writes a home state file atomically. */

bool P25RoamingStateFile::write(const std::string& path, const std::string& text, std::string& error)
{
    if (path.empty()) {
        error = "no path";
        return false;
    }

    // in the same directory, so the rename never crosses a file system
    const std::string temp = path + ".tmp";

#if defined(_WIN32)
    {
        std::ofstream file(temp, std::ios::binary | std::ios::trunc);
        if (file.fail()) {
            error = "cannot create " + temp;
            return false;
        }

        file.write(text.data(), (std::streamsize)text.size());
        file.flush();
        const bool ok = file.good();
        file.close();
        if (!ok) {
            std::remove(temp.c_str());
            error = "cannot write " + temp;
            return false;
        }
    }

    if (!::MoveFileExA(temp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        std::remove(temp.c_str());
        error = "cannot replace " + path;
        return false;
    }
#else
    // A temporary file left by an interrupted save is removed first, so the new one is created afresh with owner-only
    //  permissions (O_EXCL also refuses to follow a link planted in its place).
    ::unlink(temp.c_str());
    const int fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_TRUNC, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        error = "cannot create " + temp + " (" + std::string(::strerror(errno)) + ")";
        return false;
    }

    size_t done = 0U;
    while (done < text.size()) {
        const ssize_t n = ::write(fd, text.data() + done, text.size() - done);
        if (n < 0 && errno == EINTR) {
            continue;
        }

        if (n <= 0) {
            error = "cannot write " + temp + " (" + std::string(::strerror(errno)) + ")";
            ::close(fd);
            ::unlink(temp.c_str());
            return false;
        }

        done += (size_t)n;
    }

    if (::close(fd) != 0) {
        error = "cannot write " + temp + " (" + std::string(::strerror(errno)) + ")";
        ::unlink(temp.c_str());
        return false;
    }

    if (::rename(temp.c_str(), path.c_str()) != 0) {
        error = "cannot replace " + path + " (" + std::string(::strerror(errno)) + ")";
        ::unlink(temp.c_str());
        return false;
    }
#endif // defined(_WIN32)

    return true;
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Parses a decimal field. */

bool P25RoamingStateFile::parseDec(const std::string& text, uint64_t max, uint64_t& value)
{
    if (text.empty() || text.size() > 20U) {
        return false;
    }

    uint64_t out = 0U;
    for (char c : text) {
        if (c < '0' || c > '9') {
            return false;
        }

        const uint64_t digit = (uint64_t)(c - '0');
        if (out > (UINT64_MAX - digit) / 10U) {
            return false;
        }

        out = out * 10U + digit;
    }

    if (out > max) {
        return false;
    }

    value = out;
    return true;
}

/* Parses a hexadecimal field. */

bool P25RoamingStateFile::parseHex(const std::string& text, uint32_t digits, uint32_t& value)
{
    if (text.empty() || text.size() > digits || digits > 8U) {
        return false;
    }

    uint32_t out = 0U;
    for (char c : text) {
        uint32_t nibble = 0U;
        if (c >= '0' && c <= '9') {
            nibble = (uint32_t)(c - '0');
        }
        else if (c >= 'A' && c <= 'F') {
            nibble = (uint32_t)(c - 'A') + 10U;
        }
        else if (c >= 'a' && c <= 'f') {
            nibble = (uint32_t)(c - 'a') + 10U;
        }
        else {
            return false;
        }

        out = (out << 4) | nibble;
    }

    value = out;
    return true;
}

/* Splits a line at commas. */

std::vector<std::string> P25RoamingStateFile::split(const std::string& line)
{
    std::vector<std::string> fields;
    size_t start = 0U;
    while (true) {
        const size_t comma = line.find(',', start);
        if (comma == std::string::npos) {
            fields.push_back(line.substr(start));
            break;
        }

        fields.push_back(line.substr(start, comma - start));
        start = comma + 1U;
    }

    return fields;
}
