// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
/**
 * @file SIPMessage.h
 * @ingroup p25_issi
 * @file SIPMessage.cpp
 * @ingroup p25_issi
 */
#if !defined(__P25_ISSI__SIP_MESSAGE_H__)
#define  __P25_ISSI__SIP_MESSAGE_H__

#include "common/Defines.h"
#include "common/p25/issi/ISSIDefines.h"

#include <string>
#include <vector>

namespace p25
{
    namespace issi
    {
        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Represents one SIP message as carried in one ISSI UDP datagram (TIA-102.BACA-B 2.2.4, RFC 3261 7):
         *  a request or status line, an ordered header list and a body.
         *
         *  Decoding accepts long and compact header names in any case and stores the long name; lines ending in
         *  CRLF or in a bare LF; folded header lines; and leading empty lines. The list headers (Via, Route,
         *  Record-Route, Contact and Warning) are split into one entry per comma-separated element. Content-Length sets
         *  the body length (the rest of the datagram when absent, RFC 3261 18.3) and is not kept as a header.
         *
         *  Encoding writes CRLF line endings and the header names as stored, one header per entry, followed by a
         *  Content-Length computed from the body, as the TIA-102.CACC examples do. No field is checked against
         *  the ISSI profile here; that belongs to the transaction layer.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPMessage {
        public:
            /**
             * @brief Represents one SIP header entry.
             * @ingroup p25_issi
             */
            struct Header {
                std::string name;                       //!< Header name; the long form for the known headers
                std::string value;                      //!< Header value, without surrounding white space
            };

            /**
             * @brief Initializes a new instance of the SIPMessage class, an empty request.
             */
            SIPMessage();

            /**
             * @brief Creates a request.
             * @param method Method token (case-sensitive, RFC 3261 7.1).
             * @param requestUri Request-URI text.
             * @returns SIPMessage Request with no headers and no body.
             */
            static SIPMessage request(const std::string& method, const std::string& requestUri);
            /**
             * @brief Creates a response.
             * @param statusCode Status code (100 - 699).
             * @param reasonPhrase Reason phrase.
             * @returns SIPMessage Response with no headers and no body.
             */
            static SIPMessage response(uint16_t statusCode, const std::string& reasonPhrase);

            /**
             * @brief Decodes a SIP message from one datagram.
             * @param[in] data Datagram bytes.
             * @param length Datagram length in bytes (at most ISSI_SIP_MAX_MESSAGE_LENGTH).
             * @param[out] reason When not null, set on failure to a static text naming the fault; never freed.
             * @returns bool True, if the datagram holds a well formed SIP message; otherwise false, and this
             *  instance is left unchanged.
             */
            bool decode(const uint8_t* data, uint32_t length, const char** reason = nullptr);
            /**
             * @brief Encodes this SIP message.
             * @param[out] text Encoded message bytes.
             * @returns bool True, if every field can be written without changing the message structure and the
             *  result fits ISSI_SIP_MAX_MESSAGE_LENGTH; otherwise false, and text is left unchanged.
             */
            bool encode(std::string& text) const;

            /**
             * @brief Gets whether this message is a request.
             * @returns bool True, if this message is a request; false, if it is a response.
             */
            bool isRequest() const { return m_statusCode == 0U; }

            /**
             * @brief Appends a header entry. A Content-Length entry is accepted but never encoded.
             * @param name Header name; a compact or differently cased known name is stored in long form.
             * @param value Header value.
             */
            void addHeader(const std::string& name, const std::string& value);
            /**
             * @brief Removes every entry of a header.
             * @param name Header name, in any known form.
             */
            void removeHeaders(const std::string& name);
            /**
             * @brief Gets the value of the first entry of a header.
             * @param name Header name, in any known form.
             * @returns const std::string* Value of the first entry, or nullptr when the header is absent; valid
             *  until the header list next changes.
             */
            const std::string* getHeader(const std::string& name) const;
            /**
             * @brief Gets the values of every entry of a header, in message order.
             * @param name Header name, in any known form.
             * @returns std::vector<std::string> Values of every entry; empty when the header is absent.
             */
            std::vector<std::string> getHeaders(const std::string& name) const;
            /**
             * @brief Gets every header entry, in message order.
             * @returns const std::vector<Header>& Header entries.
             */
            const std::vector<Header>& headers() const { return m_headers; }

            /**
             * @brief Maps a header name to the form it is stored in: a compact or differently cased known name
             *  becomes its long form, and any other name is kept as given.
             * @param name Header name.
             * @returns std::string Stored form of the name.
             */
            static std::string canonicalName(const std::string& name);
            /**
             * @brief Checks that a text is a non-empty SIP token (RFC 3261 25.1).
             * @param text Text to check.
             * @returns bool True, if every character is a token character; otherwise false.
             */
            static bool isToken(const std::string& text);
            /**
             * @brief Checks that a text can be written on one line: no line break and no control character other
             *  than horizontal tab.
             * @param text Text to check.
             * @returns bool True, if the text can be written on one line; otherwise false.
             */
            static bool isLineText(const std::string& text);

        public:
            /**
             * @brief Method token of a request (case-sensitive); empty for a response.
             */
            DECLARE_RO_PROPERTY(std::string, method, Method);
            /**
             * @brief Request-URI text of a request; empty for a response.
             */
            DECLARE_RO_PROPERTY(std::string, requestUri, RequestUri);
            /**
             * @brief Status code of a response (100 - 699); 0 for a request.
             */
            DECLARE_RO_PROPERTY(uint16_t, statusCode, StatusCode);
            /**
             * @brief Reason phrase of a response; empty for a request.
             */
            DECLARE_RO_PROPERTY(std::string, reasonPhrase, ReasonPhrase);
            /**
             * @brief Message body bytes (SDP, ISSI or multipart text); empty when the message has none.
             */
            DECLARE_PROPERTY(std::string, body, Body);

        private:
            std::vector<Header> m_headers;              //!< Header entries, in message order

            /**
             * @brief Decodes a request or status line.
             * @param[in] line Start line, without its line ending.
             * @param[out] message Message the start line is written to.
             * @returns bool True, if the line is a well formed SIP/2.0 request or status line; otherwise false.
             */
            static bool decodeStartLine(const std::string& line, SIPMessage& message);
            /**
             * @brief Appends a decoded header line, splitting a list header into its elements.
             * @param[in] line Unfolded header line.
             * @param[out] message Message the entries are appended to.
             * @param[in,out] contentLength Content-Length value; -1 until one is read.
             * @returns bool True, if the line is a well formed header line; otherwise false.
             */
            static bool decodeHeaderLine(const std::string& line, SIPMessage& message, int64_t& contentLength);
        };
    } // namespace issi
} // namespace p25

#endif // __P25_ISSI__SIP_MESSAGE_H__
