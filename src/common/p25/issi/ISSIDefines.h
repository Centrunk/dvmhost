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
 * @defgroup p25_issi Inter-RF Subsystem Interface
 * @brief Implementation for the SIP signalling of the TIA-102.BACA-B Project 25 standard.
 * @ingroup p25
 *
 * @file ISSIDefines.h
 * @ingroup p25_issi
 */
#if !defined(__P25_ISSI__ISSI_DEFINES_H__)
#define  __P25_ISSI__ISSI_DEFINES_H__

#include "common/Defines.h"

// Shorthand macro to p25::issi::defines -- keeps source code that doesn't use "using" concise
#define P25ISSIDEF p25::issi::defines
namespace p25
{
    namespace issi
    {
        namespace defines
        {
            // ---------------------------------------------------------------------------
            //  Constants
            // ---------------------------------------------------------------------------

            /**
             * @addtogroup p25_issi
             * @{
             */

            /** @brief Literal ending every ISSI domain name (TIA-102.BACA-B 3.4.1.1). */
            const char      ISSI_DOMAIN_SUFFIX[] = "p25dr";
            /** @brief URI scheme of every ISSI SIP URI (TIA-102.BACA-B 3.4.1). */
            const char      ISSI_URI_SCHEME[] = "sip:";

            /** @brief UDP port of ISSI SIP signalling (TIA-102.BACA-B 3.2). */
            const uint16_t  ISSI_SIP_PORT = 5060U;

            /** @brief Number of hexadecimal digits of a WACN ID in an ISSI name (20-bit). */
            const uint32_t  ISSI_WACN_ID_DIGITS = 5U;
            /** @brief Number of hexadecimal digits of a System ID in an ISSI name (12-bit). */
            const uint32_t  ISSI_SYS_ID_DIGITS = 3U;
            /** @brief Number of hexadecimal digits of a Unit ID in an SU radical (24-bit). */
            const uint32_t  ISSI_UNIT_ID_DIGITS = 6U;
            /** @brief Number of hexadecimal digits of a Group ID in an SG radical (16-bit). */
            const uint32_t  ISSI_GROUP_ID_DIGITS = 4U;
            /** @brief Number of hexadecimal digits of an RFSS ID of 255 or less. */
            const uint32_t  ISSI_RFSS_ID_SHORT_DIGITS = 2U;
            /** @brief Number of hexadecimal digits of an RFSS ID greater than 255 (an RFSS with no RF sites). */
            const uint32_t  ISSI_RFSS_ID_LONG_DIGITS = 4U;

            /** @brief Largest WACN ID. */
            const uint32_t  ISSI_WACN_ID_MAX = 0xFFFFFU;
            /** @brief Largest System ID. */
            const uint32_t  ISSI_SYS_ID_MAX = 0xFFFU;
            /** @brief Largest Unit ID. */
            const uint32_t  ISSI_UNIT_ID_MAX = 0xFFFFFFU;
            /** @brief Largest Group ID. */
            const uint32_t  ISSI_GROUP_ID_MAX = 0xFFFFU;
            /** @brief Largest RFSS ID written with two hexadecimal digits. */
            const uint32_t  ISSI_RFSS_ID_SHORT_MAX = 0xFFU;
            /** @brief Largest RFSS ID. */
            const uint32_t  ISSI_RFSS_ID_MAX = 0xFFFFU;
            /** @brief Reserved RFSS ID $00, never named (TIA-102.BACA-B 3.4.1.1). */
            const uint32_t  ISSI_RFSS_ID_RESERVED_LOW = 0x00U;
            /** @brief Reserved RFSS ID $FF, never named (TIA-102.BACA-B 3.4.1.1). */
            const uint32_t  ISSI_RFSS_ID_RESERVED_HIGH = 0xFFU;

            /** @brief Longest ISSI SIP URI accepted or produced, in characters; an engineering bound, not normative. */
            const uint32_t  ISSI_URI_MAX_LENGTH = 256U;

            /** @brief SIP version of every ISSI start line (TIA-102.BACA-B 3.1). */
            const char      ISSI_SIP_VERSION[] = "SIP/2.0";
            /**
             * @brief Largest SIP message accepted or produced, in bytes; one message fills one UDP datagram
             *  (TIA-102.BACA-B 2.2.4). An engineering bound, not normative.
             */
            const uint32_t  ISSI_SIP_MAX_MESSAGE_LENGTH = 16384U;
            /** @brief Most header lines accepted in one SIP message, after unfolding; an engineering bound, not normative. */
            const uint32_t  ISSI_SIP_MAX_HEADER_LINES = 64U;

            /** @brief Magic cookie starting every Via branch parameter (RFC 3261 8.1.1.7, TIA-102.BACA-B 3.4.1.3). */
            const char      ISSI_SIP_BRANCH_COOKIE[] = "z9hG4bK";
            /** @brief Warning code carrying a P25 condition code (TIA-102.BACA-B 3.5.18). */
            const uint16_t  ISSI_SIP_WARNING_CODE = 399U;
            /** @brief Prefix of the P25 condition in an ISSI Warning text (TIA-102.BACA-B 3.5.18). */
            const char      ISSI_SIP_WARNING_PREFIX[] = "TIA-P25-ISSI-";
            /** @brief Number of hexadecimal digits of a P25 condition code in a Warning text. */
            const uint32_t  ISSI_SIP_CONDITION_CODE_DIGITS = 2U;
            /** @brief Largest Priority header value accepted; an engineering bound, as the ISSI grammar sets none. */
            const uint32_t  ISSI_SIP_PRIORITY_MAX = 999999999U;

            /** @brief Boundary of every ISSI multipart body (TIA-102.BACA-B-2 3.5.7). */
            const char      ISSI_SIP_BODY_BOUNDARY[] = "P25 ISSI body boundary";
            /** @brief Media type of a message holding several bodies (TIA-102.BACA-B-2 3.5.7). */
            const char      ISSI_SIP_MULTIPART_MIXED[] = "multipart/mixed";
            /** @brief Media type of an SDP body (TIA-102.BACA-B-2 3.5.7). */
            const char      ISSI_SIP_CONTENT_SDP[] = "application/sdp";
            /** @brief Media type of an ISSI parameter body (TIA-102.BACA-B-2 3.5.7). */
            const char      ISSI_SIP_CONTENT_ISSI[] = "application/x-tia-p25-issi";
            /** @brief Media type of a supplementary data body (TIA-102.BACA-B-2 3.5.7, TIA-102.BACD-B). */
            const char      ISSI_SIP_CONTENT_SUPDAT[] = "application/x-tia-p25-supdat";
            /** @brief MIME-Version value of a message holding several bodies (TIA-102.BACA-B 3.5.12). */
            const char      ISSI_SIP_MIME_VERSION[] = "1.0";
            /** @brief Content-Disposition of an SDP or ISSI body, as the TIA-102.CACC examples write it (TIA-102.BACA-B 3.5.5). */
            const char      ISSI_SIP_DISPOSITION_REQUIRED[] = "session; handling=required";
            /** @brief Most body parts accepted in one multipart body; an engineering bound, not normative. */
            const uint32_t  ISSI_SIP_MAX_BODY_PARTS = 8U;
            /** @brief Most parameter lines accepted in one X-TIA-P25-ISSI body; an engineering bound, not normative. */
            const uint32_t  ISSI_BODY_MAX_PARAMETERS = 128U;

            // SDP (TIA-102.BACA-B 3.7)
            /** @brief Session name of a unit to unit call (TIA-102.BACA-B 3.7.2.1.3). */
            const char      ISSI_SDP_U2U_CALL[] = "TIA-P25-U2UCall";
            /** @brief Session name of a group call (TIA-102.BACA-B 3.7.2.1.3). */
            const char      ISSI_SDP_GROUP_CALL[] = "TIA-P25-GroupCall";
            /** @brief Encoding name of the Full Rate vocoder mode (TIA-102.BACA-B-2 Table 26). */
            const char      ISSI_SDP_FULL_RATE[] = "X-TIA-P25-FullRate";
            /** @brief Encoding name of the Half Rate vocoder mode (TIA-102.BACA-B-2 Table 26). */
            const char      ISSI_SDP_HALF_RATE[] = "X-TIA-P25-HalfRate";
            /** @brief Encoding name of the Native vocoder mode (TIA-102.BACA-B-2 Table 26). */
            const char      ISSI_SDP_NATIVE[] = "X-TIA-P25-Native";
            /** @brief Encoding name of Full Rate in older RFSS implementations (TIA-102.BACA-B-2 Table 26 note). */
            const char      ISSI_SDP_IMBE[] = "X-TIA-P25-IMBE";
            /** @brief RTP payload type of the Full Rate vocoder mode (TIA-102.BACA-B-2 Table 26). */
            const uint8_t   ISSI_SDP_PT_FULL_RATE = 100U;
            /** @brief RTP payload type of the Half Rate vocoder mode (TIA-102.BACA-B-2 Table 26). */
            const uint8_t   ISSI_SDP_PT_HALF_RATE = 101U;
            /** @brief RTP payload type of the Native vocoder mode (TIA-102.BACA-B-2 Table 26). */
            const uint8_t   ISSI_SDP_PT_NATIVE = 102U;
            /** @brief Highest RTP payload type (RFC 3551 3). */
            const uint8_t   ISSI_SDP_PT_MAX = 127U;
            /** @brief RTP clock rate of every ISSI vocoder mode, in Hz (TIA-102.BACA-B-2 3.7.2.2.2). */
            const uint32_t  ISSI_SDP_CLOCK_RATE = 8000U;
            /** @brief RTP port of a Type 2 offer or answer, which carries a=inactive (TIA-102.BACA-B 3.7.1). */
            const uint16_t  ISSI_SDP_TYPE2_PORT = 65534U;
            /** @brief RTP port of a Type 2 offer or answer in older RFSS implementations (TIA-102.BACA-B 3.7.1). */
            const uint16_t  ISSI_SDP_TYPE2_LEGACY_PORT = 0U;
            /** @brief Most media formats accepted on one m= line; an engineering bound, not normative. */
            const uint32_t  ISSI_SDP_MAX_FORMATS = 16U;
            /** @brief Most digits accepted in an o= session id or version; an engineering bound, not normative. */
            const uint32_t  ISSI_SDP_MAX_ID_DIGITS = 20U;

            /** @} */

            // TIA-102.BACA-B 3.4.1.1
            /** @brief ISSI domain name forms. */
            namespace DomainType {
                /** @brief ISSI domain name forms. */
                enum E : uint8_t {
                    BARE = 0U,                          //!< "p25dr" alone
                    SYSTEM = 1U,                        //!< system-name: System ID and WACN ID
                    RFSS = 2U                           //!< rfss-name: RFSS ID, System ID and WACN ID
                };
            }

            // TIA-102.BACA-B 3.4.1.2, TIA-102.BACD-B 3.4
            /** @brief ISSI radical names (the user part of an ISSI SIP URI). */
            namespace RadicalType {
                /** @brief ISSI radical names (the user part of an ISSI SIP URI). */
                enum E : uint8_t {
                    NONE = 0U,                          //!< No radical (a REGISTER Request-URI)
                    SUID = 1U,                          //!< su-id: WACN ID, System ID and Unit ID
                    SGID = 2U,                          //!< sg-id: WACN ID, System ID and Group ID
                    GROUP_CALL = 3U,                    //!< TIA-P25-Groupcall
                    U2U_ORIG = 4U,                      //!< TIA-P25-U2Uorig
                    U2U_DEST = 5U,                      //!< TIA-P25-U2Udest
                    SDM_SAP = 6U,                       //!< TIA-P25-SDMsap
                    RFSS_CAPABILITY = 7U                //!< TIA-P25-RFSSCapability
                };
            }

            // TIA-102.BACA-B 3.4.1.3, TIA-102.BACD-B 3.4
            /** @brief Values of the ISSI "user" URI parameter. */
            namespace UserType {
                /** @brief Values of the ISSI "user" URI parameter. */
                enum E : uint8_t {
                    NONE = 0U,                          //!< No user parameter
                    SU = 1U,                            //!< TIA-P25-SU
                    SG = 2U,                            //!< TIA-P25-SG
                    SD_SU = 3U,                         //!< TIA-P25-SD-SU
                    SD_SG = 4U,                         //!< TIA-P25-SD-SG
                    SD_SGFNE = 5U,                      //!< TIA-P25-SD-SGFNE
                    SDMON_SU = 6U,                      //!< TIA-P25-SDMON-SU
                    SDMON_SG = 7U,                      //!< TIA-P25-SDMON-SG
                    SDMON_SGFNE = 8U,                   //!< TIA-P25-SDMON-SGFNE
                    RFSS = 9U                           //!< TIA-P25-RFSS
                };
            }

            // TIA-102.BACA-B-2 3.5.18
            /** @brief Roles an RFSS may state in an ISSI Warning. */
            namespace WarningRole {
                /** @brief Roles an RFSS may state in an ISSI Warning. */
                enum E : uint8_t {
                    NONE = 0U,                          //!< No role stated
                    HOME = 1U,                          //!< Home
                    SERVING = 2U,                       //!< Serving
                    CALLED_HOME = 3U,                   //!< CalledHome
                    CALLED_SERV = 4U,                   //!< CalledServ
                    CALLING_HOME = 5U,                  //!< CallingHome
                    CALLING_SERV = 6U,                  //!< CallingServ
                    GROUP_HOME = 7U,                    //!< GroupHome
                    GROUP_SERV = 8U,                    //!< GroupServ
                    FNE_HOME = 9U,                      //!< FNEhome
                    FNE_SERV = 10U,                     //!< FNEserv
                    LISTENING = 11U,                    //!< Listening
                    UNKNOWN = 12U                       //!< Unknown
                };
            }
        } // namespace defines
    } // namespace issi
} // namespace p25

#endif // __P25_ISSI__ISSI_DEFINES_H__
