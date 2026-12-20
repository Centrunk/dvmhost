// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/p25/issi/SIPHeaderFields.h"
#include "common/p25/issi/SIPMessage.h"
#include "common/Utils.h"

#include <cstring>
#include <utility>
#include <vector>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

namespace
{
    // Warning role names, in WarningRole order from HOME (TIA-102.BACA-B-2 3.5.18)
    const WarningRole::E WARNING_ROLES[] = {
        WarningRole::HOME, WarningRole::SERVING, WarningRole::CALLED_HOME, WarningRole::CALLED_SERV,
        WarningRole::CALLING_HOME, WarningRole::CALLING_SERV, WarningRole::GROUP_HOME, WarningRole::GROUP_SERV,
        WarningRole::FNE_HOME, WarningRole::FNE_SERV, WarningRole::LISTENING, WarningRole::UNKNOWN
    };
    const char* const WARNING_ROLE_NAMES[] = {
        "Home", "Serving", "CalledHome", "CalledServ", "CallingHome", "CallingServ", "GroupHome", "GroupServ",
        "FNEhome", "FNEserv", "Listening", "Unknown"
    };
    const uint32_t WARNING_ROLE_COUNT = sizeof(WARNING_ROLES) / sizeof(WARNING_ROLES[0]);

    // the CSeq sequence number is below 2^31 (RFC 3261 8.1.1.5)
    const uint32_t CSEQ_MAX = 0x7FFFFFFFU;
    // longest decimal field read, in digits; enough for CSEQ_MAX and ISSI_SIP_PRIORITY_MAX
    const uint32_t DECIMAL_MAX_DIGITS = 10U;

    /* Removes leading and trailing spaces and horizontal tabs. */
    std::string trim(const std::string& text)
    {
        size_t start = text.find_first_not_of(" \t");
        if (start == std::string::npos)
            return std::string();

        size_t end = text.find_last_not_of(" \t");
        return text.substr(start, end - start + 1U);
    }

    /* Reads a decimal number of 1 to DECIMAL_MAX_DIGITS digits that is at most a given maximum. */
    bool readDecimal(const std::string& text, uint32_t max, uint32_t& value)
    {
        if (text.empty() || text.length() > DECIMAL_MAX_DIGITS)
            return false;

        uint64_t result = 0U;
        for (char c : text) {
            if (c < '0' || c > '9')
                return false;
            result = (result * 10U) + (uint64_t)(c - '0');
        }

        if (result > max)
            return false;

        value = (uint32_t)result;
        return true;
    }

    /*
    ** Splits the header parameters that follow a header element (";" name ["=" value] ...) into lower-cased
    ** names and their values as received. Fails on an empty parameter or a name that is not a token.
    */
    bool splitParams(const std::string& text, std::vector<std::pair<std::string, std::string>>& params)
    {
        std::vector<std::pair<std::string, std::string>> result;
        std::string rest = trim(text);
        if (rest.empty()) {
            params = result;
            return true;
        }

        if (rest[0U] != ';')
            return false;

        size_t start = 1U;
        while (true) {
            size_t next = rest.find(';', start);
            std::string param = trim(rest.substr(start, (next == std::string::npos) ? std::string::npos : next - start));
            if (param.empty())
                return false;

            size_t equals = param.find('=');
            std::string name = trim(param.substr(0U, equals));
            std::string value = (equals == std::string::npos) ? std::string() : trim(param.substr(equals + 1U));
            if (!SIPMessage::isToken(name))
                return false;

            result.push_back(std::make_pair(strtolower(name), value));
            if (next == std::string::npos)
                break;

            start = next + 1U;
        }

        params = result;
        return true;
    }

    /* Finds the role named by a text, compared without regard to case. */
    WarningRole::E findRole(const std::string& text)
    {
        const std::string lower = strtolower(text);
        for (uint32_t i = 0U; i < WARNING_ROLE_COUNT; i++) {
            if (lower == strtolower(WARNING_ROLE_NAMES[i]))
                return WARNING_ROLES[i];
        }

        return WarningRole::NONE;
    }

    /* Checks that a Warning condition text can be written: no colon, quote, backslash or control character. */
    bool isConditionText(const std::string& text)
    {
        if (!SIPMessage::isLineText(text) || text.find_first_of(":\"\\") != std::string::npos)
            return false;

        return trim(text) == text;
    }
} // namespace

// ---------------------------------------------------------------------------
//  SIPCSeq Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the SIPCSeq class, sequence 0 with no method. */

SIPCSeq::SIPCSeq() :
    m_number(0U),
    m_method()
{
    /* stub */
}

/* Creates a CSeq value. */

SIPCSeq SIPCSeq::make(uint32_t number, const std::string& method)
{
    SIPCSeq cseq;
    cseq.m_number = number;
    cseq.m_method = method;
    return cseq;
}

/* Decodes a CSeq header value. */

bool SIPCSeq::decode(const std::string& text)
{
    std::string value = trim(text);
    size_t space = value.find_first_of(" \t");
    if (space == std::string::npos)
        return false;

    uint32_t number = 0U;
    std::string method = trim(value.substr(space + 1U));
    if (!readDecimal(value.substr(0U, space), CSEQ_MAX, number) || !SIPMessage::isToken(method))
        return false;

    m_number = number;
    m_method = method;
    return true;
}

/* Encodes this CSeq header value. */

bool SIPCSeq::encode(std::string& text) const
{
    if (m_number > CSEQ_MAX || !SIPMessage::isToken(m_method))
        return false;

    text = std::to_string(m_number) + " " + m_method;
    return true;
}

// ---------------------------------------------------------------------------
//  SIPVia Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the SIPVia class, with the bare domain and no branch. */

SIPVia::SIPVia() :
    m_domain(),
    m_branch()
{
    /* stub */
}

/* Creates a Via element. */

SIPVia SIPVia::make(const ISSIDomain& domain, const std::string& branch)
{
    SIPVia via;
    via.m_domain = domain;
    via.m_branch = branch;
    return via;
}

/* Decodes one Via header element. */

bool SIPVia::decode(const std::string& text)
{
    std::string value = trim(text);
    size_t space = value.find_first_of(" \t");
    if (space == std::string::npos)
        return false;

    // sent-protocol: only SIP/2.0 over UDP is part of the ISSI profile (TIA-102.BACA-B 3.2)
    std::string protocol = value.substr(0U, space);
    if (strtolower(protocol) != strtolower(std::string(ISSI_SIP_VERSION) + "/UDP"))
        return false;

    // sent-by: an ISSI domain name, with no port
    std::string rest = trim(value.substr(space + 1U));
    size_t semicolon = rest.find(';');
    ISSIDomain domain;
    if (!domain.decode(trim(rest.substr(0U, semicolon))))
        return false;

    std::vector<std::pair<std::string, std::string>> params;
    if (!splitParams((semicolon == std::string::npos) ? std::string() : rest.substr(semicolon), params))
        return false;

    // exactly one branch, a token starting with the RFC 3261 magic cookie
    std::string branch;
    bool hasBranch = false;
    for (const auto& param : params) {
        if (param.first != "branch")
            continue;

        if (hasBranch || !SIPMessage::isToken(param.second) ||
            param.second.compare(0U, ::strlen(ISSI_SIP_BRANCH_COOKIE), ISSI_SIP_BRANCH_COOKIE) != 0)
            return false;

        branch = param.second;
        hasBranch = true;
    }

    if (!hasBranch)
        return false;

    m_domain = domain;
    m_branch = branch;
    return true;
}

/* Encodes this Via header element. */

bool SIPVia::encode(std::string& text) const
{
    if (!SIPMessage::isToken(m_branch) || m_branch.compare(0U, ::strlen(ISSI_SIP_BRANCH_COOKIE), ISSI_SIP_BRANCH_COOKIE) != 0)
        return false;

    std::string domain;
    if (!m_domain.encode(domain))
        return false;

    text = std::string(ISSI_SIP_VERSION) + "/UDP " + domain + ";branch=" + m_branch;
    return true;
}

// ---------------------------------------------------------------------------
//  SIPNameAddr Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the SIPNameAddr class, naming "sip:p25dr" with no tag. */

SIPNameAddr::SIPNameAddr() :
    m_uri(),
    m_tag()
{
    /* stub */
}

/* Creates a name-addr element. */

SIPNameAddr SIPNameAddr::make(const ISSIUri& uri, const std::string& tag)
{
    SIPNameAddr nameAddr;
    nameAddr.m_uri = uri;
    nameAddr.m_tag = tag;
    return nameAddr;
}

/* Decodes one name-addr header element. */

bool SIPNameAddr::decode(const std::string& text)
{
    std::string value = trim(text);
    size_t open = value.find('<');
    if (open == std::string::npos)
        return false;

    // the display name, when present, is a quoted string or a run of tokens; it is not kept
    std::string display = trim(value.substr(0U, open));
    if (!display.empty()) {
        if (display[0U] == '"') {
            if (display.length() < 2U || display.back() != '"' || !SIPMessage::isLineText(display))
                return false;
        }
        else {
            size_t start = 0U;
            while (start < display.length()) {
                size_t end = display.find_first_of(" \t", start);
                std::string word = display.substr(start, (end == std::string::npos) ? std::string::npos : end - start);
                if (!word.empty() && !SIPMessage::isToken(word))
                    return false;
                if (end == std::string::npos)
                    break;
                start = end + 1U;
            }
        }
    }

    size_t close = value.find('>', open + 1U);
    if (close == std::string::npos)
        return false;

    ISSIUri uri;
    if (!uri.decode(value.substr(open + 1U, close - open - 1U)))
        return false;

    std::vector<std::pair<std::string, std::string>> params;
    if (!splitParams(value.substr(close + 1U), params))
        return false;

    std::string tag;
    bool hasTag = false;
    for (const auto& param : params) {
        if (param.first != "tag")
            continue;

        if (hasTag || !SIPMessage::isToken(param.second))
            return false;

        tag = param.second;
        hasTag = true;
    }

    m_uri = uri;
    m_tag = tag;
    return true;
}

/* Encodes this name-addr header element, without a display name. */

bool SIPNameAddr::encode(std::string& text) const
{
    if (!m_tag.empty() && !SIPMessage::isToken(m_tag))
        return false;

    std::string uri;
    if (!m_uri.encode(uri))
        return false;

    std::string encoded = "<" + uri + ">";
    if (!m_tag.empty())
        encoded += ";tag=" + m_tag;

    text = encoded;
    return true;
}

// ---------------------------------------------------------------------------
//  SIPWarning Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the SIPWarning class, condition code 0 with no text or role. */

SIPWarning::SIPWarning() :
    m_domain(),
    m_conditionCode(0U),
    m_conditionText(),
    m_role(WarningRole::NONE)
{
    /* stub */
}

/* Creates a Warning element. */

SIPWarning SIPWarning::make(const ISSIDomain& domain, uint8_t conditionCode, const std::string& conditionText,
    WarningRole::E role)
{
    SIPWarning warning;
    warning.m_domain = domain;
    warning.m_conditionCode = conditionCode;
    warning.m_conditionText = conditionText;
    warning.m_role = role;
    return warning;
}

/* Decodes one Warning header element. */

bool SIPWarning::decode(const std::string& text)
{
    // warn-code SP warn-agent SP warn-text; only the 399 code with an rfss-name agent carries a P25 condition
    std::string value = trim(text);
    if (value.length() < 4U || value[3U] != ' ')
        return false;

    uint32_t code = 0U;
    if (!readDecimal(value.substr(0U, 3U), 999U, code) || code != ISSI_SIP_WARNING_CODE)
        return false;

    size_t agentEnd = value.find(' ', 4U);
    if (agentEnd == std::string::npos)
        return false;

    ISSIDomain domain;
    if (!domain.decode(value.substr(4U, agentEnd - 4U)) || domain.getType() != DomainType::RFSS)
        return false;

    // the warn-text is one quoted string holding no quote, backslash or control character
    std::string quoted = value.substr(agentEnd + 1U);
    if (quoted.length() < 2U || quoted[0U] != '"' || quoted.back() != '"')
        return false;

    std::string inner = quoted.substr(1U, quoted.length() - 2U);
    if (!SIPMessage::isLineText(inner) || inner.find_first_of("\"\\") != std::string::npos)
        return false;

    const size_t prefixLength = ::strlen(ISSI_SIP_WARNING_PREFIX);
    if (inner.length() < prefixLength + ISSI_SIP_CONDITION_CODE_DIGITS ||
        strtolower(inner.substr(0U, prefixLength)) != strtolower(ISSI_SIP_WARNING_PREFIX))
        return false;

    uint32_t conditionCode = 0U;
    if (!ISSIDomain::readHex(inner, prefixLength, ISSI_SIP_CONDITION_CODE_DIGITS, conditionCode))
        return false;

    // What follows is nothing, ": text", ": role" or ": text: role" (TIA-102.BACA-B-2 puts a space after each
    // colon; the base text did not, so the space is optional). The text holds no colon, so a single part is a
    // role when it names one and a text otherwise.
    std::string rest = inner.substr(prefixLength + ISSI_SIP_CONDITION_CODE_DIGITS);
    std::vector<std::string> parts;
    size_t start = 0U;
    while (start < rest.length()) {
        if (rest[start] != ':')
            return false;

        size_t next = rest.find(':', start + 1U);
        std::string part = trim(rest.substr(start + 1U, (next == std::string::npos) ? std::string::npos : next - start - 1U));
        if (part.empty())
            return false;

        parts.push_back(part);
        if (next == std::string::npos)
            break;

        start = next;
    }

    std::string conditionText;
    WarningRole::E role = WarningRole::NONE;
    if (parts.size() == 1U) {
        role = findRole(parts[0U]);
        if (role == WarningRole::NONE)
            conditionText = parts[0U];
    }
    else if (parts.size() == 2U) {
        conditionText = parts[0U];
        role = findRole(parts[1U]);
        if (role == WarningRole::NONE)
            return false;
    }
    else if (parts.size() > 2U) {
        return false;
    }

    m_domain = domain;
    m_conditionCode = (uint8_t)conditionCode;
    m_conditionText = conditionText;
    m_role = role;
    return true;
}

/* Encodes this Warning header element. */

bool SIPWarning::encode(std::string& text) const
{
    // A text that names a role would read back as that role, so it is refused rather than written ambiguously.
    if (!isConditionText(m_conditionText) || (!m_conditionText.empty() && findRole(m_conditionText) != WarningRole::NONE))
        return false;

    const char* roleName = nullptr;
    if (m_role != WarningRole::NONE) {
        for (uint32_t i = 0U; i < WARNING_ROLE_COUNT; i++) {
            if (WARNING_ROLES[i] == m_role) {
                roleName = WARNING_ROLE_NAMES[i];
                break;
            }
        }

        if (roleName == nullptr)
            return false;
    }

    std::string domain;
    if (m_domain.getType() != DomainType::RFSS || !m_domain.encode(domain))
        return false;

    std::string encoded = std::to_string(ISSI_SIP_WARNING_CODE) + " " + domain + " \"" + ISSI_SIP_WARNING_PREFIX;
    ISSIDomain::appendHex(encoded, m_conditionCode, ISSI_SIP_CONDITION_CODE_DIGITS);
    if (!m_conditionText.empty())
        encoded += ": " + m_conditionText;
    if (roleName != nullptr)
        encoded += std::string(": ") + roleName;
    encoded += "\"";

    text = encoded;
    return true;
}

// ---------------------------------------------------------------------------
//  SIPPriority Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the SIPPriority class, priority 1 of a non-emergency call. */

SIPPriority::SIPPriority() :
    m_value(1U),
    m_emergency(false)
{
    /* stub */
}

/* Creates a Priority value. */

SIPPriority SIPPriority::make(uint32_t value, bool emergency)
{
    SIPPriority priority;
    priority.m_value = value;
    priority.m_emergency = emergency;
    return priority;
}

/* Decodes a Priority header value. */

bool SIPPriority::decode(const std::string& text)
{
    // The RFC 3261 priority names are not used by the ISSI and are refused.
    std::string value = trim(text);
    size_t semicolon = value.find(';');
    if (semicolon == std::string::npos || semicolon + 2U != value.length())
        return false;

    uint32_t priority = 0U;
    if (!readDecimal(value.substr(0U, semicolon), ISSI_SIP_PRIORITY_MAX, priority) || priority == 0U)
        return false;

    char kind = value[semicolon + 1U];
    if (kind != 'e' && kind != 'E' && kind != 'a' && kind != 'A')
        return false;

    m_value = priority;
    m_emergency = (kind == 'e' || kind == 'E');
    return true;
}

/* Encodes this Priority header value. */

bool SIPPriority::encode(std::string& text) const
{
    if (m_value == 0U || m_value > ISSI_SIP_PRIORITY_MAX)
        return false;

    text = std::to_string(m_value) + (m_emergency ? ";e" : ";a");
    return true;
}
