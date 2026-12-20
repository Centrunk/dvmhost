// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/p25/issi/ISSISdp.h"
#include "common/p25/issi/SIPMessage.h"

#include <cstdlib>

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

namespace
{
    const char NETWORK_TYPE[] = "IN";
    const char ADDRESS_TYPE[] = "IP4";
    const char MEDIA_AUDIO[] = "audio";
    const char TRANSPORT_RTP_AVP[] = "RTP/AVP";
    const char ATTRIBUTE_RTPMAP[] = "rtpmap:";
    const char ATTRIBUTE_INACTIVE[] = "inactive";

    // longest decimal port or payload type accepted, in digits
    const uint32_t PORT_MAX_DIGITS = 5U;
    const uint32_t PT_MAX_DIGITS = 3U;
    const uint32_t CLOCK_RATE_MAX_DIGITS = 9U;

    /* Removes leading and trailing spaces and horizontal tabs. */
    std::string trim(const std::string& text)
    {
        size_t start = text.find_first_not_of(" \t");
        if (start == std::string::npos)
            return std::string();

        size_t end = text.find_last_not_of(" \t");
        return text.substr(start, end - start + 1U);
    }

    /* Splits a text into the fields separated by runs of spaces. */
    std::vector<std::string> splitFields(const std::string& text)
    {
        std::vector<std::string> fields;

        size_t start = text.find_first_not_of(' ');
        while (start != std::string::npos) {
            size_t end = text.find(' ', start);
            if (end == std::string::npos)
                end = text.length();

            fields.push_back(text.substr(start, end - start));
            start = text.find_first_not_of(' ', end);
        }

        return fields;
    }

    /* Checks that a text is 1 to maxDigits decimal digits. */
    bool isDigits(const std::string& text, uint32_t maxDigits)
    {
        if (text.empty() || text.length() > maxDigits)
            return false;

        for (char c : text) {
            if (c < '0' || c > '9')
                return false;
        }

        return true;
    }

    /* Reads a decimal number of 1 to maxDigits digits no greater than maxValue. */
    bool readNumber(const std::string& text, uint32_t maxDigits, uint32_t maxValue, uint32_t& value)
    {
        if (!isDigits(text, maxDigits))
            return false;

        unsigned long number = ::strtoul(text.c_str(), nullptr, 10);
        if (number > maxValue)
            return false;

        value = (uint32_t)number;
        return true;
    }

    /* Checks that a text can be an rtpmap encoding name: no space, slash or control character. */
    bool isEncodingName(const std::string& text)
    {
        if (text.empty() || !SIPMessage::isLineText(text))
            return false;

        return text.find_first_of(" \t/") == std::string::npos;
    }

    /* Sets the failure reason when the caller asked for one. */
    bool fail(const char** reason, const char* text)
    {
        if (reason != nullptr)
            *reason = text;

        return false;
    }
} // namespace

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the ISSISdp class. */

ISSISdp::ISSISdp() :
    m_sessionId(),
    m_sessionVersion(),
    m_originAddress(),
    m_sessionName(),
    m_connectionAddress(),
    m_port(0U),
    m_inactive(false),
    m_formats()
{
    /* stub */
}

/* Decodes an SDP announcement. */

bool ISSISdp::decode(const std::string& content, const char** reason)
{
    ISSISdp sdp;

    bool hasVersion = false;
    bool hasOrigin = false;
    bool hasName = false;
    bool hasTime = false;
    bool hasMedia = false;
    std::string sessionConnection;
    std::string mediaConnection;
    std::vector<std::string> rtpmaps;

    size_t start = 0U;
    while (start < content.length()) {
        size_t end = content.find('\n', start);
        if (end == std::string::npos)
            end = content.length();

        std::string line = content.substr(start, end - start);
        start = end + 1U;

        if (!line.empty() && line[line.length() - 1U] == '\r')
            line.erase(line.length() - 1U);

        if (!SIPMessage::isLineText(line))
            return fail(reason, "control character in SDP line");

        line = trim(line);
        if (line.empty())
            continue;

        if (line.length() < 2U || line[1U] != '=')
            return fail(reason, "SDP line is not type=value");

        const char type = line[0U];
        const std::string value = trim(line.substr(2U));
        switch (type) {
        case 'v':
            if (hasVersion || value != "0")
                return fail(reason, "SDP version is not one v=0");
            hasVersion = true;
            break;
        case 'o':
            if (hasOrigin || hasMedia || !decodeOrigin(value, sdp))
                return fail(reason, "SDP origin is malformed or repeated");
            hasOrigin = true;
            break;
        case 's':
            if (hasName || hasMedia || value.empty())
                return fail(reason, "SDP session name is empty or repeated");
            sdp.m_sessionName = value;
            hasName = true;
            break;
        case 't':
            if (hasTime || hasMedia)
                return fail(reason, "SDP time is repeated");
            hasTime = true;
            break;
        case 'c':
            {
                std::vector<std::string> fields = splitFields(value);
                if (fields.size() != 3U || fields[0U] != NETWORK_TYPE || fields[1U] != ADDRESS_TYPE ||
                    !isIPv4Address(fields[2U]))
                    return fail(reason, "SDP connection is not a unicast IPv4 address");

                std::string& connection = hasMedia ? mediaConnection : sessionConnection;
                if (!connection.empty())
                    return fail(reason, "SDP connection is repeated");
                connection = fields[2U];
            }
            break;
        case 'm':
            if (hasMedia)
                return fail(reason, "SDP has more than one media description");
            if (!decodeMedia(value, sdp))
                return fail(reason, "SDP media is not RTP/AVP audio");
            hasMedia = true;
            break;
        case 'a':
            if (value.compare(0U, sizeof(ATTRIBUTE_RTPMAP) - 1U, ATTRIBUTE_RTPMAP) == 0) {
                rtpmaps.push_back(value.substr(sizeof(ATTRIBUTE_RTPMAP) - 1U));
            }
            else if (value == ATTRIBUTE_INACTIVE) {
                sdp.m_inactive = true;
            }
            break;
        default:
            // lines the ISSI does not use are discarded (TIA-102.BACA-B 3.7.1)
            break;
        }
    }

    if (!hasVersion || !hasOrigin || !hasName || !hasTime || !hasMedia)
        return fail(reason, "SDP lacks a v=, o=, s=, t= or m= line");

    sdp.m_connectionAddress = mediaConnection.empty() ? sessionConnection : mediaConnection;
    if (sdp.m_connectionAddress.empty())
        return fail(reason, "SDP lacks a c= line");

    for (const std::string& rtpmap : rtpmaps) {
        if (!decodeRtpmap(rtpmap, sdp))
            return fail(reason, "SDP rtpmap is malformed or repeated");
    }

    *this = sdp;
    return true;
}

/* Encodes this SDP announcement. */

bool ISSISdp::encode(std::string& content) const
{
    if (!isDigits(m_sessionId, ISSI_SDP_MAX_ID_DIGITS) || !isDigits(m_sessionVersion, ISSI_SDP_MAX_ID_DIGITS) ||
        !isIPv4Address(m_originAddress) || !isIPv4Address(m_connectionAddress))
        return false;
    if (trim(m_sessionName).empty() || trim(m_sessionName) != m_sessionName || !SIPMessage::isLineText(m_sessionName))
        return false;
    if (m_formats.empty() || m_formats.size() > ISSI_SDP_MAX_FORMATS)
        return false;

    std::string media = "m=audio " + std::to_string(m_port) + " " + TRANSPORT_RTP_AVP;
    std::string attributes;
    for (size_t i = 0U; i < m_formats.size(); i++) {
        const Format& format = m_formats[i];
        if (format.payloadType > ISSI_SDP_PT_MAX || !isEncodingName(format.encodingName) || format.clockRate == 0U)
            return false;

        for (size_t j = 0U; j < i; j++) {
            if (m_formats[j].payloadType == format.payloadType)
                return false;
        }

        media += " " + std::to_string(format.payloadType);
        attributes += "a=rtpmap:" + std::to_string(format.payloadType) + " " + format.encodingName + "/" +
            std::to_string(format.clockRate) + "\r\n";
    }

    if (m_inactive)
        attributes += "a=inactive\r\n";

    content = "v=0\r\n"
        "o=- " + m_sessionId + " " + m_sessionVersion + " IN IP4 " + m_originAddress + "\r\n"
        "s=" + m_sessionName + "\r\n"
        "c=IN IP4 " + m_connectionAddress + "\r\n"
        "t=0 0\r\n" +
        media + "\r\n" +
        attributes;
    return true;
}

/* Gets whether this announcement is a Type 2 offer or answer. */

bool ISSISdp::isType2() const
{
    if (m_port == ISSI_SDP_TYPE2_LEGACY_PORT)
        return true;

    return m_port == ISSI_SDP_TYPE2_PORT && m_inactive;
}

/* Appends a media format with its rtpmap attribute. */

void ISSISdp::addFormat(uint8_t payloadType, const std::string& encodingName, uint32_t clockRate)
{
    m_formats.push_back(Format { payloadType, encodingName, clockRate });
}

/* Checks that a text is a dotted-quad IPv4 address. */

bool ISSISdp::isIPv4Address(const std::string& text)
{
    uint32_t octets = 0U;

    size_t start = 0U;
    while (true) {
        size_t end = text.find('.', start);
        if (end == std::string::npos)
            end = text.length();

        // decimal-uchar has no leading zero (RFC 4566 9)
        const std::string octet = text.substr(start, end - start);
        uint32_t value = 0U;
        if (!readNumber(octet, 3U, 255U, value) || (octet.length() > 1U && octet[0U] == '0'))
            return false;

        octets++;
        if (end == text.length())
            break;

        start = end + 1U;
    }

    return octets == 4U;
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Decodes the value of an o= line. */

bool ISSISdp::decodeOrigin(const std::string& value, ISSISdp& sdp)
{
    std::vector<std::string> fields = splitFields(value);
    if (fields.size() != 6U)
        return false;

    if (!isDigits(fields[1U], ISSI_SDP_MAX_ID_DIGITS) || !isDigits(fields[2U], ISSI_SDP_MAX_ID_DIGITS) ||
        fields[3U] != NETWORK_TYPE || fields[4U] != ADDRESS_TYPE || !isIPv4Address(fields[5U]))
        return false;

    sdp.m_sessionId = fields[1U];
    sdp.m_sessionVersion = fields[2U];
    sdp.m_originAddress = fields[5U];
    return true;
}

/* Decodes the value of an m= line. */

bool ISSISdp::decodeMedia(const std::string& value, ISSISdp& sdp)
{
    std::vector<std::string> fields = splitFields(value);
    if (fields.size() < 4U || fields.size() - 3U > ISSI_SDP_MAX_FORMATS)
        return false;

    uint32_t port = 0U;
    if (fields[0U] != MEDIA_AUDIO || !readNumber(fields[1U], PORT_MAX_DIGITS, 65535U, port) ||
        fields[2U] != TRANSPORT_RTP_AVP)
        return false;

    std::vector<Format> formats;
    for (size_t i = 3U; i < fields.size(); i++) {
        uint32_t payloadType = 0U;
        if (!readNumber(fields[i], PT_MAX_DIGITS, ISSI_SDP_PT_MAX, payloadType))
            return false;

        for (const Format& format : formats) {
            if (format.payloadType == payloadType)
                return false;
        }

        formats.push_back(Format { (uint8_t)payloadType, std::string(), 0U });
    }

    sdp.m_port = (uint16_t)port;
    sdp.m_formats = formats;
    return true;
}

/* Decodes the value of an a=rtpmap attribute and names the matching format. */

bool ISSISdp::decodeRtpmap(const std::string& value, ISSISdp& sdp)
{
    std::vector<std::string> fields = splitFields(value);
    if (fields.size() != 2U)
        return false;

    // encoding name "/" clock rate, with optional encoding parameters the ISSI does not define
    const std::string& encoding = fields[1U];
    size_t slash = encoding.find('/');
    if (slash == std::string::npos)
        return false;

    size_t next = encoding.find('/', slash + 1U);
    if (next == std::string::npos)
        next = encoding.length();

    const std::string name = encoding.substr(0U, slash);
    const std::string rate = encoding.substr(slash + 1U, next - slash - 1U);

    uint32_t payloadType = 0U;
    uint32_t clockRate = 0U;
    if (!readNumber(fields[0U], PT_MAX_DIGITS, ISSI_SDP_PT_MAX, payloadType) || !isEncodingName(name) ||
        !readNumber(rate, CLOCK_RATE_MAX_DIGITS, 999999999U, clockRate) || clockRate == 0U)
        return false;

    for (Format& format : sdp.m_formats) {
        if (format.payloadType != payloadType)
            continue;

        if (!format.encodingName.empty())
            return false;

        format.encodingName = name;
        format.clockRate = clockRate;
        return true;
    }

    // an rtpmap for a format the m= line does not list names nothing and is discarded
    return true;
}
