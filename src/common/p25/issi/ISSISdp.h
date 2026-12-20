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
 * @file ISSISdp.h
 * @ingroup p25_issi
 * @file ISSISdp.cpp
 * @ingroup p25_issi
 */
#if !defined(__P25_ISSI__ISSI_SDP_H__)
#define  __P25_ISSI__ISSI_SDP_H__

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
         * @brief Represents the SDP announcement of an ISSI call (TIA-102.BACA-B 3.7, RFC 4566): one IPv4 session
         *  with one audio media description and its rtpmap attributes.
         *
         *  Decoding accepts the session lines in any order, as the TIA-102.CACC examples write t= before c=; CRLF
         *  or bare LF line endings; a c= line at session or media level; a=inactive at either level; and the
         *  "a= " spelling of the B-2 ABNF. Lines the ISSI does not use are skipped (TIA-102.BACA-B 3.7.1). A second
         *  media description is refused, since the ISSI carries one audio stream. The session name is kept as
         *  received; the TIA-102.CACC examples spell the group call name "TIA-P25-Groupcall".
         *
         *  Encoding writes the lines in RFC 4566 order, as the TIA-102.BACA-B 3.7.3 examples do. Whether the
         *  formats offered or answered are acceptable is left to the call layer.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API ISSISdp {
        public:
            /**
             * @brief Represents one media format of the media description.
             * @ingroup p25_issi
             */
            struct Format {
                uint8_t payloadType;                    //!< RTP payload type (0 - 127)
                std::string encodingName;               //!< rtpmap encoding name; empty when no rtpmap names the format
                uint32_t clockRate;                     //!< rtpmap clock rate in Hz; 0 when no rtpmap names it
            };

            /**
             * @brief Initializes a new instance of the ISSISdp class, with no media formats.
             */
            ISSISdp();

            /**
             * @brief Decodes an SDP announcement.
             * @param content SDP body bytes.
             * @param[out] reason When not null, set on failure to a static text naming the fault; never freed.
             * @returns bool True, if the announcement holds one each of the v=0, o=, s=, t= and c= lines and one
             *  audio media description with 1 to ISSI_SDP_MAX_FORMATS formats; otherwise false, and this instance is
             *  left unchanged.
             */
            bool decode(const std::string& content, const char** reason = nullptr);
            /**
             * @brief Encodes this SDP announcement.
             * @param[out] content SDP body bytes.
             * @returns bool True, if every field is valid for its line; otherwise false, and content is left
             *  unchanged.
             */
            bool encode(std::string& content) const;

            /**
             * @brief Gets whether this announcement is a Type 2 offer or answer, which asks for no RTP resource:
             *  port 65534 with a=inactive, or port 0 from an older RFSS (TIA-102.BACA-B 3.7.1).
             * @returns bool True, if this announcement is Type 2; otherwise false.
             */
            bool isType2() const;

            /**
             * @brief Gets the media formats, in m= line order (the order of preference of an offer).
             * @returns const std::vector<Format>& Media formats.
             */
            const std::vector<Format>& formats() const { return m_formats; }
            /**
             * @brief Appends a media format with its rtpmap attribute.
             * @param payloadType RTP payload type (0 - 127).
             * @param encodingName rtpmap encoding name.
             * @param clockRate rtpmap clock rate in Hz.
             */
            void addFormat(uint8_t payloadType, const std::string& encodingName,
                uint32_t clockRate = defines::ISSI_SDP_CLOCK_RATE);
            /**
             * @brief Removes every media format.
             */
            void clearFormats() { m_formats.clear(); }

            /**
             * @brief Checks that a text is a dotted-quad IPv4 address (RFC 4566 9, IP4-address).
             * @param text Text to check.
             * @returns bool True, if the text is an IPv4 address; otherwise false.
             */
            static bool isIPv4Address(const std::string& text);

        public:
            /**
             * @brief o= session id: 1 to ISSI_SDP_MAX_ID_DIGITS decimal digits.
             */
            DECLARE_PROPERTY(std::string, sessionId, SessionId);
            /**
             * @brief o= session version: 1 to ISSI_SDP_MAX_ID_DIGITS decimal digits.
             */
            DECLARE_PROPERTY(std::string, sessionVersion, SessionVersion);
            /**
             * @brief o= IPv4 address of the host that created the session.
             */
            DECLARE_PROPERTY(std::string, originAddress, OriginAddress);
            /**
             * @brief s= session name, such as TIA-P25-U2UCall or TIA-P25-GroupCall.
             */
            DECLARE_PROPERTY(std::string, sessionName, SessionName);
            /**
             * @brief c= IPv4 address that receives the RTP stream.
             */
            DECLARE_PROPERTY(std::string, connectionAddress, ConnectionAddress);
            /**
             * @brief m= RTP port that receives the RTP stream; 65534 or 0 in a Type 2 offer or answer.
             */
            DECLARE_PROPERTY(uint16_t, port, Port);
            /**
             * @brief Flag indicating the announcement carries a=inactive.
             */
            DECLARE_PROPERTY(bool, inactive, Inactive);

        private:
            std::vector<Format> m_formats;              //!< Media formats, in m= line order

            /**
             * @brief Decodes the value of an o= line.
             * @param value Line value, after "o=".
             * @param[in,out] sdp Announcement the origin is written to.
             * @returns bool True, if the value is a well formed IPv4 origin; otherwise false.
             */
            static bool decodeOrigin(const std::string& value, ISSISdp& sdp);
            /**
             * @brief Decodes the value of an m= line.
             * @param value Line value, after "m=".
             * @param[in,out] sdp Announcement the port and formats are written to.
             * @returns bool True, if the value is a well formed RTP/AVP audio media line; otherwise false.
             */
            static bool decodeMedia(const std::string& value, ISSISdp& sdp);
            /**
             * @brief Decodes the value of an a=rtpmap attribute and names the matching format.
             * @param value Attribute value, after "rtpmap:".
             * @param[in,out] sdp Announcement whose format is named.
             * @returns bool True, if the value is a well formed rtpmap and names no format twice; an rtpmap for a
             *  format the m= line does not list is discarded. Otherwise false.
             */
            static bool decodeRtpmap(const std::string& value, ISSISdp& sdp);
        };
    } // namespace issi
} // namespace p25

#endif // __P25_ISSI__ISSI_SDP_H__
