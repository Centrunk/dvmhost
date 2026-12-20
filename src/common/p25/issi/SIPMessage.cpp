// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/p25/issi/SIPMessage.h"
#include "common/Utils.h"

#include <cstring>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

namespace
{
    // long names of the headers the ISSI profile uses or the codec must recognise (TIA-102.BACA-B 3.5)
    const char* const LONG_NAMES[] = {
        "Accept", "Allow", "Call-ID", "Contact", "Content-Disposition", "Content-Encoding", "Content-Length",
        "Content-Type", "CSeq", "Date", "Expires", "From", "Max-Forwards", "MIME-Version", "Priority",
        "Record-Route", "Route", "Subject", "Supported", "To", "Via", "Warning"
    };
    const uint32_t LONG_NAME_COUNT = sizeof(LONG_NAMES) / sizeof(LONG_NAMES[0]);

    // compact header names and their long forms (RFC 3261 7.3.3, 20)
    const char COMPACT_NAMES[] = { 'i', 'm', 'e', 'l', 'c', 'f', 's', 'k', 't', 'v' };
    const char* const COMPACT_LONG_NAMES[] = {
        "Call-ID", "Contact", "Content-Encoding", "Content-Length", "Content-Type", "From", "Subject", "Supported",
        "To", "Via"
    };
    const uint32_t COMPACT_NAME_COUNT = sizeof(COMPACT_NAMES) / sizeof(COMPACT_NAMES[0]);

    // headers whose value is a comma-separated list of elements, each kept as its own entry (RFC 3261 7.3.1)
    const char* const LIST_HEADERS[] = { "Via", "Route", "Record-Route", "Contact", "Warning" };
    const uint32_t LIST_HEADER_COUNT = sizeof(LIST_HEADERS) / sizeof(LIST_HEADERS[0]);

    const char CONTENT_LENGTH[] = "Content-Length";

    // longest Content-Length accepted, in digits; any longer value exceeds every datagram
    const uint32_t CONTENT_LENGTH_MAX_DIGITS = 10U;

    /* Checks that a character is a token character (RFC 3261 25.1). */
    bool isTokenChar(char c)
    {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
            return true;

        return ::strchr("-.!%*_+`'~", c) != nullptr && c != '\0';
    }

    /* Removes leading and trailing spaces and horizontal tabs. */
    std::string trim(const std::string& text)
    {
        size_t start = text.find_first_not_of(" \t");
        if (start == std::string::npos)
            return std::string();

        size_t end = text.find_last_not_of(" \t");
        return text.substr(start, end - start + 1U);
    }

    /* Checks whether a header, by its stored name, is a list header. */
    bool isListHeader(const std::string& name)
    {
        for (uint32_t i = 0U; i < LIST_HEADER_COUNT; i++) {
            if (name == LIST_HEADERS[i])
                return true;
        }

        return false;
    }

    /*
    ** Splits a header value at the commas that lie outside quoted strings and angle brackets. Fails on an
    ** empty element, an unclosed quoted string or unbalanced angle brackets.
    */
    bool splitList(const std::string& value, std::vector<std::string>& elements)
    {
        std::vector<std::string> result;
        bool quoted = false;
        bool escaped = false;
        bool bracketed = false;
        size_t start = 0U;
        for (size_t i = 0U; i <= value.length(); i++) {
            if (i < value.length()) {
                char c = value[i];
                if (quoted) {
                    if (escaped)
                        escaped = false;
                    else if (c == '\\')
                        escaped = true;
                    else if (c == '"')
                        quoted = false;
                    continue;
                }

                if (c == '"') {
                    quoted = true;
                    continue;
                }

                if (c == '<') {
                    if (bracketed)
                        return false;
                    bracketed = true;
                    continue;
                }

                if (c == '>') {
                    if (!bracketed)
                        return false;
                    bracketed = false;
                    continue;
                }

                if (c != ',' || bracketed)
                    continue;
            }

            std::string element = trim(value.substr(start, i - start));
            if (element.empty())
                return false;

            result.push_back(element);
            start = i + 1U;
        }

        if (quoted || bracketed)
            return false;

        elements = result;
        return true;
    }
} // namespace

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the SIPMessage class, an empty request. */

SIPMessage::SIPMessage() :
    m_method(),
    m_requestUri(),
    m_statusCode(0U),
    m_reasonPhrase(),
    m_body(),
    m_headers()
{
    /* stub */
}

/* Creates a request. */

SIPMessage SIPMessage::request(const std::string& method, const std::string& requestUri)
{
    SIPMessage message;
    message.m_method = method;
    message.m_requestUri = requestUri;
    return message;
}

/* Creates a response. */

SIPMessage SIPMessage::response(uint16_t statusCode, const std::string& reasonPhrase)
{
    SIPMessage message;
    message.m_statusCode = statusCode;
    message.m_reasonPhrase = reasonPhrase;
    return message;
}

/* Decodes a SIP message from one datagram. */

bool SIPMessage::decode(const uint8_t* data, uint32_t length, const char** reason)
{
    const char* fault = nullptr;
    if (reason != nullptr)
        *reason = nullptr;

    if (data == nullptr || length == 0U) {
        if (reason != nullptr)
            *reason = "empty datagram";
        return false;
    }

    if (length > ISSI_SIP_MAX_MESSAGE_LENGTH) {
        if (reason != nullptr)
            *reason = "datagram too large";
        return false;
    }

    // Split the head into lines, ending at the first empty line that follows the start line. A line ends in
    // CRLF or a bare LF; a CR anywhere else in the head is malformed.
    std::vector<std::string> lines;
    uint32_t offset = 0U;
    bool headEnded = false;
    while (offset < length) {
        uint32_t lineEnd = offset;
        while (lineEnd < length && data[lineEnd] != '\n')
            lineEnd++;

        if (lineEnd == length) {
            fault = "header section not terminated by an empty line";
            break;
        }

        uint32_t textEnd = lineEnd;
        if (textEnd > offset && data[textEnd - 1U] == '\r')
            textEnd--;

        std::string line((const char*)data + offset, textEnd - offset);
        offset = lineEnd + 1U;

        if (!isLineText(line)) {
            fault = "control character in header section";
            break;
        }

        if (line.empty()) {
            // empty lines before the start line are skipped (RFC 3261 7.5)
            if (lines.empty())
                continue;

            headEnded = true;
            break;
        }

        // a line starting with white space continues the previous header line (RFC 3261 7.3.1)
        if (line[0U] == ' ' || line[0U] == '\t') {
            if (lines.size() < 2U) {
                fault = "continuation line without a header";
                break;
            }

            lines.back() += ' ';
            lines.back() += trim(line);
            continue;
        }

        if (lines.size() > ISSI_SIP_MAX_HEADER_LINES) {
            fault = "too many header lines";
            break;
        }

        lines.push_back(line);
    }

    if (fault == nullptr && !headEnded)
        fault = "header section not terminated by an empty line";

    SIPMessage decoded;
    int64_t contentLength = -1;
    if (fault == nullptr && !decodeStartLine(lines[0U], decoded))
        fault = "malformed start line";

    for (size_t i = 1U; fault == nullptr && i < lines.size(); i++) {
        if (!decodeHeaderLine(lines[i], decoded, contentLength))
            fault = "malformed header line";
    }

    // Without Content-Length the body runs to the end of the datagram; with it, any octets past the stated
    // length are discarded and a stated length past the datagram is malformed (RFC 3261 18.3).
    if (fault == nullptr) {
        uint32_t available = length - offset;
        if (contentLength < 0)
            decoded.m_body.assign((const char*)data + offset, available);
        else if ((uint64_t)contentLength > available)
            fault = "Content-Length exceeds the datagram";
        else
            decoded.m_body.assign((const char*)data + offset, (size_t)contentLength);
    }

    if (fault != nullptr) {
        if (reason != nullptr)
            *reason = fault;
        return false;
    }

    *this = decoded;
    return true;
}

/* Encodes this SIP message. */

bool SIPMessage::encode(std::string& text) const
{
    std::string encoded;
    if (isRequest()) {
        // the Request-URI is a single token of printable characters with no white space
        if (!isToken(m_method) || m_requestUri.empty() || !isLineText(m_requestUri) ||
            m_requestUri.find_first_of(" \t") != std::string::npos)
            return false;

        encoded = m_method + " " + m_requestUri + " " + ISSI_SIP_VERSION;
    }
    else {
        if (m_statusCode < 100U || m_statusCode > 699U || !isLineText(m_reasonPhrase))
            return false;

        encoded = std::string(ISSI_SIP_VERSION) + " " + std::to_string(m_statusCode) + " " + m_reasonPhrase;
    }

    encoded += "\r\n";

    // a header that would add a line or change the start of the next one is refused, never escaped
    for (const Header& header : m_headers) {
        if (header.name == CONTENT_LENGTH)
            continue;

        if (!isToken(header.name) || !isLineText(header.value))
            return false;

        encoded += header.name + ": " + header.value + "\r\n";
    }

    encoded += std::string(CONTENT_LENGTH) + ": " + std::to_string(m_body.length()) + "\r\n\r\n";
    encoded += m_body;

    if (encoded.length() > ISSI_SIP_MAX_MESSAGE_LENGTH)
        return false;

    text = encoded;
    return true;
}

/* Appends a header entry. */

void SIPMessage::addHeader(const std::string& name, const std::string& value)
{
    m_headers.push_back(Header { canonicalName(name), value });
}

/* Removes every entry of a header. */

void SIPMessage::removeHeaders(const std::string& name)
{
    const std::string stored = canonicalName(name);

    std::vector<Header> kept;
    for (const Header& header : m_headers) {
        if (header.name != stored)
            kept.push_back(header);
    }

    m_headers = kept;
}

/* Gets the value of the first entry of a header. */

const std::string* SIPMessage::getHeader(const std::string& name) const
{
    const std::string stored = canonicalName(name);
    for (const Header& header : m_headers) {
        if (header.name == stored)
            return &header.value;
    }

    return nullptr;
}

/* Gets the values of every entry of a header, in message order. */

std::vector<std::string> SIPMessage::getHeaders(const std::string& name) const
{
    const std::string stored = canonicalName(name);

    std::vector<std::string> values;
    for (const Header& header : m_headers) {
        if (header.name == stored)
            values.push_back(header.value);
    }

    return values;
}

/* Maps a header name to the form it is stored in. */

std::string SIPMessage::canonicalName(const std::string& name)
{
    const std::string lower = strtolower(name);
    if (lower.length() == 1U) {
        for (uint32_t i = 0U; i < COMPACT_NAME_COUNT; i++) {
            if (lower[0U] == COMPACT_NAMES[i])
                return COMPACT_LONG_NAMES[i];
        }
    }

    for (uint32_t i = 0U; i < LONG_NAME_COUNT; i++) {
        if (lower == strtolower(LONG_NAMES[i]))
            return LONG_NAMES[i];
    }

    return name;
}

/* Checks that a text is a non-empty SIP token (RFC 3261 25.1). */

bool SIPMessage::isToken(const std::string& text)
{
    if (text.empty())
        return false;

    for (char c : text) {
        if (!isTokenChar(c))
            return false;
    }

    return true;
}

/* Checks that a text can be written on one line. */

bool SIPMessage::isLineText(const std::string& text)
{
    for (char c : text) {
        unsigned char u = (unsigned char)c;
        if ((u < 0x20U && c != '\t') || u == 0x7FU)
            return false;
    }

    return true;
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Decodes a request or status line. */

bool SIPMessage::decodeStartLine(const std::string& line, SIPMessage& message)
{
    // the three elements are separated by exactly one space; only a reason phrase may hold spaces
    size_t first = line.find(' ');
    if (first == std::string::npos || first == 0U)
        return false;

    std::string head = line.substr(0U, first);
    if (strtolower(head) == strtolower(ISSI_SIP_VERSION)) {
        // status line: SIP-Version SP 3DIGIT SP Reason-Phrase; a missing reason phrase is tolerated
        std::string rest = line.substr(first + 1U);
        if (rest.length() < 3U || (rest.length() > 3U && rest[3U] != ' '))
            return false;

        uint32_t code = 0U;
        for (uint32_t i = 0U; i < 3U; i++) {
            if (rest[i] < '0' || rest[i] > '9')
                return false;
            code = (code * 10U) + (uint32_t)(rest[i] - '0');
        }

        if (code < 100U || code > 699U)
            return false;

        message.m_statusCode = (uint16_t)code;
        message.m_reasonPhrase = (rest.length() > 4U) ? rest.substr(4U) : std::string();
        return true;
    }

    // request line: Method SP Request-URI SP SIP-Version
    size_t second = line.find(' ', first + 1U);
    if (second == std::string::npos || second == first + 1U)
        return false;

    std::string uri = line.substr(first + 1U, second - first - 1U);
    std::string version = line.substr(second + 1U);
    if (!isToken(head) || uri.find('\t') != std::string::npos || strtolower(version) != strtolower(ISSI_SIP_VERSION))
        return false;

    message.m_method = head;
    message.m_requestUri = uri;
    return true;
}

/* Appends a decoded header line, splitting a list header into its elements. */

bool SIPMessage::decodeHeaderLine(const std::string& line, SIPMessage& message, int64_t& contentLength)
{
    size_t colon = line.find(':');
    if (colon == std::string::npos)
        return false;

    // white space may separate the name from the colon (RFC 3261 7.3.1)
    std::string name = trim(line.substr(0U, colon));
    std::string value = trim(line.substr(colon + 1U));
    if (!isToken(name))
        return false;

    name = canonicalName(name);

    // Content-Length sets the body length; repeated, every value must agree
    if (name == CONTENT_LENGTH) {
        if (value.empty() || value.length() > CONTENT_LENGTH_MAX_DIGITS)
            return false;

        int64_t stated = 0;
        for (char c : value) {
            if (c < '0' || c > '9')
                return false;
            stated = (stated * 10) + (c - '0');
        }

        if (contentLength >= 0 && contentLength != stated)
            return false;

        contentLength = stated;
        return true;
    }

    if (!isListHeader(name)) {
        message.m_headers.push_back(Header { name, value });
        return true;
    }

    std::vector<std::string> elements;
    if (!splitList(value, elements))
        return false;

    for (const std::string& element : elements) {
        message.m_headers.push_back(Header { name, element });
    }

    return true;
}
