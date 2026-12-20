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

            // SIP methods (TIA-102.BACA-B 3.3, TIA-102.BACD-B); method names are case-sensitive
            /** @brief INVITE method. */
            const char      ISSI_SIP_INVITE[] = "INVITE";
            /** @brief ACK method. */
            const char      ISSI_SIP_ACK[] = "ACK";
            /** @brief BYE method. */
            const char      ISSI_SIP_BYE[] = "BYE";
            /** @brief CANCEL method. */
            const char      ISSI_SIP_CANCEL[] = "CANCEL";
            /** @brief REGISTER method. */
            const char      ISSI_SIP_REGISTER[] = "REGISTER";
            /** @brief MESSAGE method. */
            const char      ISSI_SIP_MESSAGE[] = "MESSAGE";
            /** @brief OPTIONS method. */
            const char      ISSI_SIP_OPTIONS[] = "OPTIONS";

            /** @brief Max-Forwards value of every request sent (TIA-102.BACA-B 3.5.11). */
            const uint32_t  ISSI_SIP_MAX_FORWARDS = 70U;

            // SIP transactions (RFC 3261 17, TIA-102.BACA-B Annex B)
            /** @brief Default round trip estimate T1, in milliseconds (TIA-102.BACA-B Table 58, RFC 3261 Table 4). */
            const uint32_t  ISSI_SIP_T1_MS = 500U;
            /** @brief Default largest retransmission interval T2, in milliseconds (TIA-102.BACA-B Table 58). */
            const uint32_t  ISSI_SIP_T2_MS = 4000U;
            /**
             * @brief Default longest time a message stays in the network T4, in milliseconds (RFC 3261 Table 4);
             *  TIA-102.BACA-B does not set it.
             */
            const uint32_t  ISSI_SIP_T4_MS = 5000U;
            /** @brief Multiple of T1 that Timers B, F, H and J run for on UDP (RFC 3261 Table 4). */
            const uint32_t  ISSI_SIP_TIMEOUT_T1_MULTIPLE = 64U;
            /** @brief Shortest Timer D on UDP, in milliseconds (RFC 3261 17.1.1.2). */
            const uint32_t  ISSI_SIP_TIMER_D_MIN_MS = 32000U;
            /** @brief Largest T1, T2 or T4 accepted, in milliseconds; an engineering bound, not normative. */
            const uint32_t  ISSI_SIP_TIMER_MAX_MS = 60000U;
            /** @brief Most live server transactions; a request beyond it is dropped. An engineering bound. */
            const uint32_t  ISSI_SIP_MAX_SERVER_TRANSACTIONS = 1024U;

            // TIA-102.BACA-B 3.5.1, 3.5.2 and 5
            /**
             * @brief Allow header value: the methods every RFSS supports, and OPTIONS (TIA-102.BACA-B 3.5.2).
             *  MESSAGE is left out, as supplementary data is not supported.
             */
            const char      ISSI_SIP_ALLOW[] = "ACK, BYE, CANCEL, INVITE, REGISTER, OPTIONS";
            /**
             * @brief Accept header value: the body types every RFSS accepts (TIA-102.BACA-B 3.5.1). Supplementary
             *  and packet data bodies are left out, as neither service is supported.
             */
            const char      ISSI_SIP_ACCEPT[] = "application/sdp;level=1, application/x-tia-p25-issi";
            /** @brief Most digits accepted in an Expires value, whose largest value is 4294967295 (RFC 3261 20.19). */
            const uint32_t  ISSI_SIP_EXPIRES_MAX_DIGITS = 10U;
            /** @brief Vocoder modes an r-vocodermode list can name: 0 full rate, 1 half rate, 2 native (3.8.4.8). */
            const uint32_t  ISSI_REGISTER_VOCODER_MODES = 3U;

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

            // RFC 3261 17.1 and 17.2, RFC 6026 7
            /** @brief States of a SIP transaction. */
            namespace TransactionState {
                /** @brief States of a SIP transaction. */
                enum E : uint8_t {
                    TRYING = 0U,                        //!< Non-INVITE request sent or received, no response yet
                    CALLING = 1U,                       //!< INVITE sent, no response yet
                    PROCEEDING = 2U,                    //!< Provisional response sent or received, or INVITE received
                    COMPLETED = 3U,                     //!< Final response (non-2xx to an INVITE) sent or received
                    ACCEPTED = 4U,                      //!< 2xx to an INVITE sent or received (RFC 6026)
                    CONFIRMED = 5U,                     //!< ACK received for a non-2xx final response to an INVITE
                    TERMINATED = 6U                     //!< Finished; the owner destroys the transaction
                };
            }

            // RFC 3261 17.1.4 and 17.2.4
            /** @brief Reasons a SIP transaction terminated without completing. */
            namespace TransactionError {
                /** @brief Reasons a SIP transaction terminated without completing. */
                enum E : uint8_t {
                    NONE = 0U,                          //!< No error
                    TIMEOUT = 1U,                       //!< Client: Timer F, or Timer B of an INVITE, expired
                    TRANSPORT = 2U,                     //!< A request or response could not be sent
                    UNANSWERED = 3U,                    //!< Server: the TU gave no final response in 64*T1
                    NO_ACK = 4U                         //!< INVITE server: no ACK for the final response in 64*T1
                };
            }

            // TIA-102.BACA-B 5.2
            /** @brief Variants of the SIP REGISTER request. */
            namespace RegisterType {
                /** @brief Variants of the SIP REGISTER request. */
                enum E : uint8_t {
                    REGISTER = 0U,                      //!< Register-Register: a Contact and a non-zero Expires
                    QUERY = 1U,                         //!< Register-Query: neither Contact nor Expires
                    DEREGISTER = 2U                     //!< Register-Deregister: a Contact and Expires 0
                };
            }

            // TIA-102.BACA-B-2 Table 24 and TIA-102.BACA-B Annex A Table 57
            /** @brief P25 condition codes of mobility management, and the general codes it uses. */
            namespace ConditionCode {
                /** @brief P25 condition codes of mobility management, and the general codes it uses. */
                enum E : uint8_t {
                    MME_SU_REG_DISALLOWED = 0x18U,      //!< 403: the SU's home refuses its registration
                    MME_SG_REG_DISALLOWED = 0x1AU,      //!< 403: the SG's home refuses its registration
                    MME_MUST_CONFIRM_SU_PRESENCE = 0x1BU, //!< 403: unconfirmed registration of an SU served elsewhere
                    GEN_PROC_UNSUPPORTED = 0x1CU,       //!< 403: the requested procedure is not supported
                    MME_SG_UNKNOWN = 0x21U,             //!< 404: the SG is not known
                    MME_SU_UNKNOWN = 0x22U,             //!< 404: the SU is not known
                    MME_OBJECT_UNKNOWN = 0x2DU,         //!< 404: a mobility object other than an SU or SG is not known
                    MME_OBJECT_REG_DISALLOWED = 0x2EU,  //!< 403: the object's home refuses its registration
                    MME_SU_AUTHEN_REQUIRED = 0x2FU,     //!< 403: the SU's home requires it to be authenticated
                    MME_PROCESSING_HOME_QUERY = 0x55U,  //!< 183: a serving RFSS is still answering a Home Query
                    MME_SU_INFO_NOT_AUTHOR = 0x56U,     //!< 403: the querier may not have the SU's profile
                    MME_OBJ_NOT_REG_AT_SERV = 0x57U,    //!< 403: the object is not registered at that serving RFSS
                    GEN_MANUF_DISCRETION = 0xFFU        //!< Any status: a condition the standard does not name
                };
            }
        } // namespace defines
    } // namespace issi
} // namespace p25

#endif // __P25_ISSI__ISSI_DEFINES_H__
