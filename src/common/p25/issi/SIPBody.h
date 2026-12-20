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
 * @file SIPBody.h
 * @ingroup p25_issi
 * @file SIPBody.cpp
 * @ingroup p25_issi
 */
#if !defined(__P25_ISSI__SIP_BODY_H__)
#define  __P25_ISSI__SIP_BODY_H__

#include "common/Defines.h"
#include "common/p25/issi/ISSIDefines.h"
#include "common/p25/issi/SIPMessage.h"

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
         * @brief Implements the reading and writing of the bodies of an ISSI SIP message (TIA-102.BACA-B-2 3.5.7):
         *  a single body typed by the message's Content-Type, or several bodies in a multipart/mixed body
         *  (RFC 2046 5.1).
         *
         *  Decoding accepts any multipart/mixed boundary, CRLF or bare LF line endings, a preamble and an
         *  epilogue. Encoding uses the fixed ISSI boundary and writes the bytes the TIA-102.CACC examples show,
         *  with no line ending after the close delimiter.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPBody {
        public:
            /**
             * @brief Represents one body of a SIP message.
             * @ingroup p25_issi
             */
            struct Part {
                std::string contentType;                //!< Media type as received; empty when the body states none
                std::string contentDisposition;         //!< Content-Disposition as received; empty when absent
                std::string content;                    //!< Body bytes
            };

            /**
             * @brief Reads the bodies of a SIP message.
             * @param[in] message Decoded SIP message.
             * @param[out] parts Bodies in message order; empty when the message has no body.
             * @param[out] reason When not null, set on failure to a static text naming the fault; never freed.
             * @returns bool True, if the bodies are well formed; otherwise false, and parts is left unchanged.
             */
            static bool decode(const SIPMessage& message, std::vector<Part>& parts, const char** reason = nullptr);
            /**
             * @brief Writes bodies into a SIP message, replacing its body and its Content-Type,
             *  Content-Disposition and MIME-Version headers.
             * @param[in] parts Bodies in message order; none removes the body.
             * @param disposition Content-Disposition of the message; empty for none. A single body is written with
             *  this disposition and may state none of its own.
             * @param[in,out] message SIP message to write into.
             * @returns bool True, if every body can be written without changing the body structure; otherwise
             *  false, and message is left unchanged.
             */
            static bool encode(const std::vector<Part>& parts, const std::string& disposition, SIPMessage& message);

            /**
             * @brief Gets the media type of a Content-Type value, lower-cased and without parameters.
             * @param contentType Content-Type value.
             * @returns std::string Media type, such as "application/sdp".
             */
            static std::string mediaType(const std::string& contentType);

        private:
            /**
             * @brief Reads the boundary parameter of a multipart Content-Type value.
             * @param contentType Content-Type value.
             * @param[out] boundary Boundary, without quotes.
             * @returns bool True, if exactly one valid boundary is present (RFC 2046 5.1.1); otherwise false.
             */
            static bool readBoundary(const std::string& contentType, std::string& boundary);
            /**
             * @brief Reads one body part: its headers, an empty line and its content.
             * @param[in] text Body part text between two delimiters.
             * @param[out] part Body part read.
             * @returns bool True, if the body part is well formed; otherwise false.
             */
            static bool decodePart(const std::string& text, Part& part);
        };
    } // namespace issi
} // namespace p25

#endif // __P25_ISSI__SIP_BODY_H__
