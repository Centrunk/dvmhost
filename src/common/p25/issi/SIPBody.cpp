// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/p25/issi/SIPBody.h"
#include "common/Utils.h"

using namespace p25;
using namespace p25::issi;
using namespace p25::issi::defines;

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

namespace
{
    const char CONTENT_TYPE[] = "Content-Type";
    const char CONTENT_DISPOSITION[] = "Content-Disposition";
    const char MIME_VERSION[] = "MIME-Version";

    // a boundary holds 1 to 70 characters (RFC 2046 5.1.1)
    const size_t BOUNDARY_MAX_LENGTH = 70U;

    /* Removes leading and trailing spaces and horizontal tabs. */
    std::string trim(const std::string& text)
    {
        size_t start = text.find_first_not_of(" \t");
        if (start == std::string::npos)
            return std::string();

        size_t end = text.find_last_not_of(" \t");
        return text.substr(start, end - start + 1U);
    }

    /* Splits text into lines ending in CRLF or a bare LF; the last line may have no ending. */
    std::vector<std::string> splitLines(const std::string& text)
    {
        std::vector<std::string> lines;
        size_t start = 0U;
        while (start < text.length()) {
            size_t end = text.find('\n', start);
            if (end == std::string::npos) {
                lines.push_back(text.substr(start));
                break;
            }

            size_t textEnd = end;
            if (textEnd > start && text[textEnd - 1U] == '\r')
                textEnd--;

            lines.push_back(text.substr(start, textEnd - start));
            start = end + 1U;
        }

        return lines;
    }
} // namespace

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Reads the bodies of a SIP message. */

bool SIPBody::decode(const SIPMessage& message, std::vector<Part>& parts, const char** reason)
{
    if (reason != nullptr)
        *reason = nullptr;

    const std::string& body = message.getBody();
    const std::string* contentType = message.getHeader(CONTENT_TYPE);
    const std::string* disposition = message.getHeader(CONTENT_DISPOSITION);

    std::vector<Part> result;
    if (body.empty()) {
        parts = result;
        return true;
    }

    const std::string type = (contentType != nullptr) ? mediaType(*contentType) : std::string();
    if (type != ISSI_SIP_MULTIPART_MIXED) {
        if (type.compare(0U, 10U, "multipart/") == 0) {
            if (reason != nullptr)
                *reason = "unsupported multipart subtype";
            return false;
        }

        // a body with no Content-Type is kept untyped; the TIA-102.CACC REGISTER examples send one
        Part part;
        part.contentType = (contentType != nullptr) ? *contentType : std::string();
        part.contentDisposition = (disposition != nullptr) ? *disposition : std::string();
        part.content = body;
        result.push_back(part);

        parts = result;
        return true;
    }

    std::string boundary;
    if (!readBoundary(*contentType, boundary)) {
        if (reason != nullptr)
            *reason = "missing or malformed multipart boundary";
        return false;
    }

    // The first delimiter starts the body or a line; any text before it is a preamble (RFC 2046 5.1.1).
    const std::string dash = "--" + boundary;
    const std::string lineDash = "\n" + dash;
    size_t pos = 0U;
    if (body.compare(0U, dash.length(), dash) != 0) {
        size_t found = body.find(lineDash);
        if (found == std::string::npos) {
            if (reason != nullptr)
                *reason = "multipart body holds no delimiter";
            return false;
        }

        pos = found + 1U;
    }

    const char* fault = nullptr;
    while (true) {
        size_t after = pos + dash.length();

        // the close delimiter ends the parts; any text after it is an epilogue
        if (body.compare(after, 2U, "--") == 0) {
            if (result.empty())
                fault = "multipart body holds no part";
            break;
        }

        // a delimiter line may carry transport padding before its line ending
        while (after < body.length() && (body[after] == ' ' || body[after] == '\t'))
            after++;

        size_t partStart = std::string::npos;
        if (body.compare(after, 2U, "\r\n") == 0)
            partStart = after + 2U;
        else if (body.compare(after, 1U, "\n") == 0)
            partStart = after + 1U;

        if (partStart == std::string::npos) {
            fault = "malformed multipart delimiter line";
            break;
        }

        size_t next = body.find(lineDash, partStart);
        if (next == std::string::npos) {
            fault = "multipart body has no close delimiter";
            break;
        }

        // the line ending before a delimiter belongs to the delimiter, not to the part
        size_t partEnd = next;
        if (partEnd > partStart && body[partEnd - 1U] == '\r')
            partEnd--;

        if (result.size() >= ISSI_SIP_MAX_BODY_PARTS) {
            fault = "too many body parts";
            break;
        }

        Part part;
        if (!decodePart(body.substr(partStart, partEnd - partStart), part)) {
            fault = "malformed body part";
            break;
        }

        result.push_back(part);
        pos = next + 1U;
    }

    if (fault != nullptr) {
        if (reason != nullptr)
            *reason = fault;
        return false;
    }

    parts = result;
    return true;
}

/* Writes bodies into a SIP message. */

bool SIPBody::encode(const std::vector<Part>& parts, const std::string& disposition, SIPMessage& message)
{
    if (!SIPMessage::isLineText(disposition) || parts.size() > ISSI_SIP_MAX_BODY_PARTS)
        return false;

    // a part type or disposition that would add a line or nest another multipart body is refused
    for (const Part& part : parts) {
        if (trim(part.contentType).empty() || !SIPMessage::isLineText(part.contentType) ||
            !SIPMessage::isLineText(part.contentDisposition) ||
            mediaType(part.contentType).compare(0U, 10U, "multipart/") == 0)
            return false;
    }

    SIPMessage written = message;
    written.removeHeaders(CONTENT_TYPE);
    written.removeHeaders(CONTENT_DISPOSITION);
    written.removeHeaders(MIME_VERSION);

    if (parts.empty()) {
        written.setBody(std::string());
        message = written;
        return true;
    }

    if (parts.size() == 1U) {
        if (!parts[0U].contentDisposition.empty())
            return false;

        written.addHeader(CONTENT_TYPE, parts[0U].contentType);
        if (!disposition.empty())
            written.addHeader(CONTENT_DISPOSITION, disposition);

        written.setBody(parts[0U].content);
        message = written;
        return true;
    }

    // Each part is "--boundary", its headers, an empty line, its content and the line ending that starts the
    // next delimiter; the close delimiter ends the body with no line ending, as in the TIA-102.CACC examples.
    const std::string dash = std::string("--") + ISSI_SIP_BODY_BOUNDARY;
    std::string body;
    for (const Part& part : parts) {
        // content holding a delimiter would end the part early (RFC 2046 5.1.1)
        if (part.content.compare(0U, dash.length(), dash) == 0 || part.content.find("\n" + dash) != std::string::npos)
            return false;

        body += dash + "\r\n";
        body += std::string(CONTENT_TYPE) + ": " + part.contentType + "\r\n";
        if (!part.contentDisposition.empty())
            body += std::string(CONTENT_DISPOSITION) + ": " + part.contentDisposition + "\r\n";

        body += "\r\n" + part.content + "\r\n";
    }

    body += dash + "--";

    written.addHeader(CONTENT_TYPE, std::string(ISSI_SIP_MULTIPART_MIXED) + "; boundary=\"" + ISSI_SIP_BODY_BOUNDARY + "\"");
    if (!disposition.empty())
        written.addHeader(CONTENT_DISPOSITION, disposition);
    written.addHeader(MIME_VERSION, ISSI_SIP_MIME_VERSION);
    written.setBody(body);

    message = written;
    return true;
}

/* Gets the media type of a Content-Type value, lower-cased and without parameters. */

std::string SIPBody::mediaType(const std::string& contentType)
{
    return strtolower(trim(contentType.substr(0U, contentType.find(';'))));
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Reads the boundary parameter of a multipart Content-Type value. */

bool SIPBody::readBoundary(const std::string& contentType, std::string& boundary)
{
    // split the parameters at the semicolons that lie outside quoted strings
    std::vector<std::string> params;
    bool quoted = false;
    size_t start = contentType.find(';');
    if (start == std::string::npos)
        return false;

    start++;
    for (size_t i = start; i <= contentType.length(); i++) {
        if (i < contentType.length()) {
            if (contentType[i] == '"')
                quoted = !quoted;
            if (quoted || contentType[i] != ';')
                continue;
        }

        params.push_back(trim(contentType.substr(start, i - start)));
        start = i + 1U;
    }

    if (quoted)
        return false;

    std::string found;
    bool hasBoundary = false;
    for (const std::string& param : params) {
        size_t equals = param.find('=');
        if (equals == std::string::npos || strtolower(trim(param.substr(0U, equals))) != "boundary")
            continue;

        if (hasBoundary)
            return false;

        std::string value = trim(param.substr(equals + 1U));
        if (value.length() >= 2U && value[0U] == '"' && value.back() == '"') {
            value = value.substr(1U, value.length() - 2U);
        }
        else if (!SIPMessage::isToken(value)) {
            return false;
        }

        if (value.empty() || value.length() > BOUNDARY_MAX_LENGTH || value.back() == ' ' ||
            !SIPMessage::isLineText(value) || value.find_first_of("\"\\") != std::string::npos)
            return false;

        found = value;
        hasBoundary = true;
    }

    if (!hasBoundary)
        return false;

    boundary = found;
    return true;
}

/* Reads one body part: its headers, an empty line and its content. */

bool SIPBody::decodePart(const std::string& text, Part& part)
{
    Part decoded;

    // An empty part, or one with no headers, starts with no header line (RFC 2046 5.1.1).
    size_t contentStart = std::string::npos;
    if (text.empty()) {
        contentStart = 0U;
    }
    else if (text.compare(0U, 2U, "\r\n") == 0) {
        contentStart = 2U;
    }
    else if (text.compare(0U, 1U, "\n") == 0) {
        contentStart = 1U;
    }
    else {
        size_t crlf = text.find("\r\n\r\n");
        size_t lf = text.find("\n\n");
        if (crlf != std::string::npos && (lf == std::string::npos || crlf < lf))
            contentStart = crlf + 4U;
        else if (lf != std::string::npos)
            contentStart = lf + 2U;
        else
            return false;

        // only Content-Type (or its compact form) and Content-Disposition are kept; other headers are skipped
        bool hasType = false;
        std::vector<std::string> lines = splitLines(text.substr(0U, contentStart));
        bool inHeader = false;
        std::string* last = nullptr;
        for (const std::string& line : lines) {
            if (line.empty())
                continue;

            if (!SIPMessage::isLineText(line))
                return false;

            // a folded line continues the previous header, kept or skipped
            if (line[0U] == ' ' || line[0U] == '\t') {
                if (!inHeader)
                    return false;
                if (last != nullptr)
                    *last += " " + trim(line);
                continue;
            }

            size_t colon = line.find(':');
            if (colon == std::string::npos)
                return false;

            std::string name = SIPMessage::canonicalName(trim(line.substr(0U, colon)));
            std::string value = trim(line.substr(colon + 1U));
            if (!SIPMessage::isToken(name))
                return false;

            inHeader = true;
            last = nullptr;
            if (name == CONTENT_TYPE) {
                if (hasType)
                    return false;
                decoded.contentType = value;
                last = &decoded.contentType;
                hasType = true;
            }
            else if (name == CONTENT_DISPOSITION) {
                decoded.contentDisposition = value;
                last = &decoded.contentDisposition;
            }
        }
    }

    decoded.content = text.substr(contentStart);
    part = decoded;
    return true;
}
