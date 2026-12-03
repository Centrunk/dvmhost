// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
/**
 * @file P25RoamingSuppData.h
 * @ingroup network_core
 * @file P25RoamingSuppData.cpp
 * @ingroup network_core
 */
#if !defined(__P25_ROAMING_SUPP_DATA_H__)
#define __P25_ROAMING_SUPP_DATA_H__

#include "common/Defines.h"
#include "common/network/P25Roaming.h"

#include <cstdint>

namespace network
{
    namespace roaming
    {
        // ---------------------------------------------------------------------------
        //  Constants
        // ---------------------------------------------------------------------------

        /**
         * @addtogroup network_core
         * @{
         */

        /** @brief First ROAMING sub-function reserved for supplementary data (0x60 - 0x6F). */
        const uint8_t ROAM_SD_SUBFUNC_FIRST = 0x60U;
        /** @brief Last ROAMING sub-function reserved for supplementary data (0x60 - 0x6F). */
        const uint8_t ROAM_SD_SUBFUNC_LAST = 0x6FU;

        /** @brief Length of an SD_REQ, SD_RSP or SD_SRSP before its parameter octets, in bytes. */
        const uint32_t MSG_ROAM_SD_FIXED_LEN = 49U;
        /** @brief Largest number of SD parameter octets (Enhanced Radio Unit Monitor, BACD Table 10). */
        const uint32_t ROAM_SD_MAX_PARAMS = 11U;
        /** @brief Largest SD_REQ, SD_RSP or SD_SRSP in bytes. */
        const uint32_t MSG_ROAM_SD_MAX_LEN = MSG_ROAM_SD_FIXED_LEN + ROAM_SD_MAX_PARAMS;
        /** @brief Total SD_INTEREST_REG and SD_INTEREST_DEREG length in bytes. */
        const uint32_t MSG_ROAM_SD_INTEREST_LEN = 19U;
        /** @brief Total SD_INTEREST_REG_RSP length in bytes. */
        const uint32_t MSG_ROAM_SD_INTEREST_REG_RSP_LEN = 24U;
        /** @brief Total SD_INTEREST_DEREG_RSP length in bytes. */
        const uint32_t MSG_ROAM_SD_INTEREST_DEREG_RSP_LEN = 20U;

        /** @brief SD destination flags bit 7: the destination is a group (SGID); clear names a unit (SUID). */
        const uint8_t ROAM_SD_DEST_GROUP = 0x80U;

        /** @brief SD_End2End_Timeout: time the calling serving RFSS waits for the response to a request it sent, in
         *  milliseconds (BACD 5.6, Table 35 default). */
        const uint32_t ROAM_SD_END2END_TIMEOUT_MS = 3800U;
        /** @brief SD_CalledHome_Timeout: time the destination home RFSS waits for responses from the destination serving
         *  RFSSs, in milliseconds (BACD 5.6, Table 35 default). */
        const uint32_t ROAM_SD_CALLED_HOME_TIMEOUT_MS = 3500U;
        /** @brief SD_CalledServing_Timeout: time a destination serving RFSS waits for the secondary response after it
         *  sent an error response, in milliseconds (BACD 5.6, Table 35 default). */
        const uint32_t ROAM_SD_CALLED_SERVING_TIMEOUT_MS = 3800U;
        /** @brief Time a destination serving FNE waits for its site hosts to answer a delivery before it answers
         *  SDE_UNSUCCESSFUL_FWD, in milliseconds (BACD 5.4.4 "local timeout", local policy; kept below
         *  SD_CalledHome_Timeout so the error response reaches the destination home first). */
        const uint32_t ROAM_SD_LOCAL_TIMEOUT_MS = 3000U;
        /** @brief Time a finished transaction is kept to answer a repeated request with the same final response, in
         *  milliseconds. */
        const uint32_t ROAM_SD_LINGER_MS = 3800U;
        /** @brief Time after which an FNE discards a transaction it relays without a timer of its own (calling home,
         *  transit), in milliseconds. */
        const uint32_t ROAM_SD_GUARD_MS = 10000U;

        /** @} */

        /**
         * @brief Supplementary data functions (TIA-102.BACD-B 3.9.3 Table 8; B-2 adds individual regroup). The values
         *  are DVM's encoding of the BACD function names.
         * @ingroup network_core
         */
        namespace SuppDataFunction {
            /** @brief Functions */
            enum E : uint8_t {
                EMERG_ALARM = 0x01U,                    //!< e-alarm: Emergency Alarm (mobile SU to group)
                EMERG_ALARM_CANCEL = 0x02U,             //!< e-acan: Emergency Alarm Cancel (SU to group)
                GROUP_EMERG_CANCEL = 0x03U,             //!< e-gcan: Group Emergency Cancel (SU to group)
                CALL_ALERT = 0x04U,                     //!< c-alert: Call Alert (SU to SU)
                SHORT_MESSAGE = 0x05U,                  //!< msg: Short Message (SU to SU, or mobile SU to group)
                STATUS_QUERY = 0x06U,                   //!< s-qry: Status Query (SU to mobile SU)
                STATUS_UPDATE = 0x07U,                  //!< s-up: Status Update (mobile SU to SU or to group)
                RADIO_UNIT_MONITOR = 0x08U,             //!< r-um: Radio Unit Monitor (SU to mobile SU)
                RADIO_CHECK = 0x09U,                    //!< r-chk: Radio Check (console SU to mobile SU)
                RADIO_DETACH = 0x0AU,                   //!< r-det: Radio Detach (console SU to mobile SU)
                RADIO_INHIBIT = 0x0BU,                  //!< r-inh: Radio Inhibit (console SU to mobile SU)
                RADIO_UNINHIBIT = 0x0CU,                //!< r-uinh: Radio Un-inhibit (console SU to mobile SU)
                INDIV_REGROUP = 0x0DU,                  //!< i-rgrp: Individual Regroup (console SU to mobile SU; B-2)
                INDIV_REGROUP_CANCEL = 0x0EU            //!< i-rcan: Individual Regroup Cancel (console SU to mobile SU; B-2)
            };
        }

        /**
         * @brief Role a supplementary data request asks its receiver to take (BACD 5.3.3, 3.5.32). The destination home
         *  role covers the called, group and FNE home; the destination serving role the called and group serving.
         * @ingroup network_core
         */
        namespace SuppDataRole {
            /** @brief Roles */
            enum E : uint8_t {
                CALLING_SERVING = 0U,                   //!< Host to its FNE: complete the calling serving RFSS
                CALLING_HOME = 1U,                      //!< Home of the source SU
                CALLED_HOME = 2U,                       //!< Home of the destination SU or group
                CALLED_SERVING = 3U                     //!< Serving RFSS of the destination (FNE, then its hosts)
            };
        }

        /**
         * @brief Supplementary data result and condition codes (TIA-102.BACD-B 3.5.41, Table 6). SDE_RESPONSE_TIMEOUT
         *  and SDE_UNSUCCESSFUL_FWD travel inside an SD response; every other failure is a hop-level rejection.
         * @ingroup network_core
         */
        namespace SuppDataResult {
            /** @brief Result Codes */
            enum E : uint8_t {
                SUCCESS = 0x00U,                        //!< Success
                SDE_CALLING_INHIBITED = 0x13U,          //!< Calling SU radio inhibited
                SDE_CALLING_NR = 0x14U,                 //!< Calling SU not registered with its home (mandatory)
                SDE_CALLED_NR = 0x15U,                  //!< Called SU not registered
                SDE_CALLING_NOT_AUTH = 0x16U,           //!< Calling SU not authorized for supplementary data
                SDE_CALLED_NOT_AUTH = 0x17U,            //!< Called SU not authorized for supplementary data
                SDE_CALLED_INHIBITED = 0x1DU,           //!< Called SU radio inhibited
                SDE_CALLING_UNKNOWN = 0x1EU,            //!< Calling SU unknown to its home
                SDE_CALLED_UNKNOWN = 0x1FU,             //!< Called SU or General FNE address unknown
                SDE_HOME_RFSS_UNKNOWN = 0x20U,          //!< Home of the called SU, group or General FNE unknown
                SDE_GROUP_UNKNOWN = 0x21U,              //!< Group unknown at its home, or not registered at the serving (mandatory)
                SDE_SU_NR_AT_SERVING = 0x23U,           //!< Serving RFSS has not registered the called SU
                SDE_REQUEST_UNKNOWN = 0x70U,            //!< Response matches no request
                SDE_OBSOLETE_UNKNOWN_ROLE = 0x71U,      //!< Obsolete; accepted
                SDE_OBSOLETE_GROUP_UNKNOWN = 0x72U,     //!< Obsolete (use SDE_GROUP_UNKNOWN); accepted
                SDE_OBSOLETE_CALLED_UNKNOWN = 0x73U,    //!< Obsolete (use SDE_CALLED_UNKNOWN); accepted
                SDE_NULL_TARGET = 0x74U,                //!< No destination serving RFSS has interest
                SDE_TRANSPORT_FAILURE = 0x75U,          //!< No destination serving RFSS took the request
                SDE_PREVIOUS_RESPONDER = 0x76U,         //!< Another destination serving RFSS already responded
                SDE_RESPONSE_TIMEOUT = 0x77U,           //!< No response within SD_CalledHome_Timeout (mandatory)
                SDE_UNSUCCESSFUL_FWD = 0x78U,           //!< No endpoint at the destination serving responded (mandatory)
                SDE_DOWNSTREAM_TIMEOUT = 0x79U          //!< Timeout or local-policy failure toward a downstream RFSS
            };
        }

        /**
         * @brief Results of the Group SD interest registration (TIA-102.BACA-B 5.5.1, 5.5.4, Annex A values).
         * @ingroup network_core
         */
        namespace SuppDataInterestResult {
            /** @brief Result Codes */
            enum E : uint8_t {
                SUCCESS = 0x00U,                        //!< Registered or deregistered
                GEN_PROC_UNSUPPORTED = 0x1CU,           //!< Procedure not supported
                MME_OBJECT_UNKNOWN = 0x2DU,             //!< The group is not homed at the receiving RFSS
                MME_OBJECT_REG_DISALLOWED = 0x2EU,      //!< The group home disallows the registration
                MME_OBJ_NOT_REG_AT_SERV = 0x57U         //!< No interest from the named serving RFSS is registered
            };
        }

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Decoded supplementary data request, response or secondary response (SD_REQ, SD_RSP, SD_SRSP). Fields a
         *  sub-function does not carry are ignored.
         * @ingroup network_core
         */
        struct DVM_COMMON_API SuppDataMessage {
            uint8_t subFunc = 0U;                       //!< ROAMING sub-function (NET_SUBFUNC::ROAM_SD_*).
            uint8_t version = ROAM_VERSION;             //!< Message version.
            uint8_t hopCount = ROAM_DEFAULT_HOP_COUNT;  //!< Remaining FNE hops.
            uint32_t txnId = 0U;                        //!< Hop transaction ID chosen by the sender of the hop's request.
            uint32_t tagSeq = 0U;                       //!< SD tag sequence number chosen by the calling serving RFSS (BACD 3.9.2).
            RfssIdentity tagRfss;                       //!< Calling serving RFSS identity of the SD tag (BACD 3.9.2).
            SUID source;                                //!< Source SU.
            bool groupDest = false;                     //!< Flag indicating the destination is a group.
            SUID destUnit;                              //!< Destination SU (when groupDest is false).
            SGID destGroup;                             //!< Destination group (when groupDest is true).
            SGID affGroup;                              //!< Group the source SU is affiliated to; all zero when not affiliated
                                                        //!<  (BACD 3.9.5).
            uint8_t function = 0U;                      //!< Function (SuppDataFunction::E).
            uint8_t targetRole = 0U;                    //!< Role asked of the receiver (SuppDataRole::E; SD_REQ).
            uint8_t result = 0U;                        //!< Result (SuppDataResult::E; SD_RSP and SD_SRSP).
            RfssIdentity serving;                       //!< Destination serving RFSS a group-addressed request is sent to (SD_REQ
                                                        //!<  with target role CALLED_SERVING); all zero otherwise.
            uint8_t paramLen = 0U;                      //!< Number of parameter octets (BACD 3.9.6 Table 9).
            uint8_t params[ROAM_SD_MAX_PARAMS] = { 0U }; //!< Parameter octets, copied unchanged at every hop.
        };

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Decoded Group SD interest registration message (SD_INTEREST_*; TIA-102.BACA-B mobility object class 4).
         * @ingroup network_core
         */
        struct DVM_COMMON_API SuppDataInterestMessage {
            uint8_t subFunc = 0U;                       //!< ROAMING sub-function (NET_SUBFUNC::ROAM_SD_INTEREST_*).
            uint8_t version = ROAM_VERSION;             //!< Message version.
            uint8_t hopCount = ROAM_DEFAULT_HOP_COUNT;  //!< Remaining FNE hops.
            uint32_t txnId = 0U;                        //!< Transaction ID chosen by the request originator.
            SGID sgid;                                  //!< Group the interest is in.
            RfssIdentity serving;                       //!< Serving RFSS expressing the interest.
            uint8_t result = 0U;                        //!< Result (SuppDataInterestResult::E; responses).
            uint32_t expires = 0U;                      //!< Registration lifetime in seconds (successful SD_INTEREST_REG_RSP).
        };

        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Encodes and decodes the DVM P25 supplementary data messages (NET_FUNC::ROAMING sub-functions
         *  0x60 - 0x6F). Decoders are bounded: the length is checked before any field is read, every field is range
         *  checked, and outputs are written only on success.
         * @ingroup network_core
         */
        class DVM_COMMON_API RoamingSuppData {
        public:
            /**
             * @brief Gets whether a ROAMING sub-function lies in the supplementary data range.
             * @param subFunc ROAMING sub-function.
             * @returns bool True for 0x60 - 0x6F; otherwise, false.
             */
            static bool isSuppDataSubFunc(uint8_t subFunc);
            /**
             * @brief Gets whether a received ROAMING message belongs to supplementary data: a supplementary data
             *  sub-function, or a ROAM_GEN_RSP rejecting one.
             * @param subFunc ROAMING sub-function.
             * @param[in] data Message bytes.
             * @param length Available length in bytes.
             * @returns bool True if supplementary data must process the message; otherwise, false.
             */
            static bool isSuppDataMessage(uint8_t subFunc, const uint8_t* data, uint32_t length);
            /**
             * @brief Gets whether a sub-function is SD_REQ, SD_RSP or SD_SRSP.
             * @param subFunc ROAMING sub-function.
             * @returns bool True for a transaction message; otherwise, false.
             */
            static bool isTransaction(uint8_t subFunc);
            /**
             * @brief Gets whether a sub-function is a Group SD interest registration message.
             * @param subFunc ROAMING sub-function.
             * @returns bool True for SD_INTEREST_*; otherwise, false.
             */
            static bool isInterest(uint8_t subFunc);
            /**
             * @brief Gets the exact length of a Group SD interest registration message.
             * @param subFunc ROAMING sub-function.
             * @returns uint32_t Length in bytes, or 0 for a sub-function that is not an interest message.
             */
            static uint32_t interestLength(uint8_t subFunc);
            /**
             * @brief Encodes an SD_REQ, SD_RSP or SD_SRSP.
             * @param msg Message to encode.
             * @param[out] buffer Output buffer.
             * @param bufferLen Output buffer length in bytes.
             * @returns uint32_t Bytes written (MSG_ROAM_SD_FIXED_LEN plus the parameter octets), or 0 for an unknown
             *  sub-function, out-of-range field or short buffer.
             */
            static uint32_t encode(const SuppDataMessage& msg, uint8_t* buffer, uint32_t bufferLen);
            /**
             * @brief Decodes an SD_REQ, SD_RSP or SD_SRSP.
             * @param subFunc ROAMING sub-function from the FNE header.
             * @param[in] data Message bytes.
             * @param length Available length in bytes; must equal MSG_ROAM_SD_FIXED_LEN plus the parameter length the
             *  message states.
             * @param[out] msg Decoded message; written only when the result is RoamDecode::OK.
             * @returns RoamDecode::E Decode status.
             */
            static RoamDecode::E decode(uint8_t subFunc, const uint8_t* data, uint32_t length, SuppDataMessage& msg);
            /**
             * @brief Encodes a Group SD interest registration message.
             * @param msg Message to encode.
             * @param[out] buffer Output buffer.
             * @param bufferLen Output buffer length in bytes.
             * @returns uint32_t Bytes written, or 0 for an unknown sub-function, out-of-range field or short buffer.
             */
            static uint32_t encodeInterest(const SuppDataInterestMessage& msg, uint8_t* buffer, uint32_t bufferLen);
            /**
             * @brief Decodes a Group SD interest registration message.
             * @param subFunc ROAMING sub-function from the FNE header.
             * @param[in] data Message bytes.
             * @param length Available length in bytes; must equal interestLength(subFunc).
             * @param[out] msg Decoded message; written only when the result is RoamDecode::OK.
             * @returns RoamDecode::E Decode status.
             */
            static RoamDecode::E decodeInterest(uint8_t subFunc, const uint8_t* data, uint32_t length, SuppDataInterestMessage& msg);
            /**
             * @brief Checks whether a function code is a defined supplementary data function.
             * @param function Function code.
             * @returns bool True if defined; otherwise, false.
             */
            static bool isKnownFunction(uint8_t function);
            /**
             * @brief Checks whether a result code is a defined supplementary data result (the obsolete codes included).
             * @param result Result code.
             * @returns bool True if defined; otherwise, false.
             */
            static bool isKnownResult(uint8_t result);
            /**
             * @brief Checks whether a result travels inside an SD response (success, SDE_RESPONSE_TIMEOUT or
             *  SDE_UNSUCCESSFUL_FWD) rather than as a hop-level rejection (BACD Table 6 note 7).
             * @param result Result code.
             * @returns bool True for an SD response result; otherwise, false.
             */
            static bool isResponseResult(uint8_t result);
            /**
             * @brief Checks whether a function may be addressed to a group (BACD 2.1.1 Table 1).
             * @param function Function code.
             * @returns bool True for the three emergency functions, short message and status update; otherwise, false.
             */
            static bool groupAddressable(uint8_t function);
            /**
             * @brief Checks whether a function may be addressed to a unit (BACD 2.1.1 Table 1).
             * @param function Function code.
             * @returns bool True for every function except the three emergency functions; otherwise, false.
             */
            static bool unitAddressable(uint8_t function);
            /**
             * @brief Checks the number of parameter octets of a request (BACD 3.9.6 Table 9, Table 10; B-1 Table 1, B-2
             *  Table 9).
             * @param function Function code.
             * @param length Number of parameter octets.
             * @returns bool True if the function's request takes that many octets; otherwise, false.
             */
            static bool requestParamsValid(uint8_t function, uint8_t length);
            /**
             * @brief Checks the number of parameter octets of a successful response (BACD 3.9.6 Table 9; B-2 Table 9).
             * @param function Function code.
             * @param length Number of parameter octets.
             * @returns bool True if the function's response takes that many octets; otherwise, false.
             */
            static bool responseParamsValid(uint8_t function, uint8_t length);
            /**
             * @brief Gets the BACD name of a function for logs.
             * @param function Function code.
             * @returns const char* BACD function name, or "unknown".
             */
            static const char* functionName(uint8_t function);

        private:
            /**
             * @brief Checks the fields of an SD_REQ, SD_RSP or SD_SRSP against their ranges.
             * @param msg Message to check.
             * @returns bool True if every field the sub-function carries is in range; otherwise, false.
             */
            static bool validate(const SuppDataMessage& msg);
            /**
             * @brief Checks the fields of a Group SD interest registration message against their ranges.
             * @param msg Message to check.
             * @returns bool True if every field the sub-function carries is in range; otherwise, false.
             */
            static bool validateInterest(const SuppDataInterestMessage& msg);
            /**
             * @brief Checks that a SUID names an assigned system and a nonzero Unit ID and fits its field widths.
             * @param suid SUID to check.
             * @returns bool True if valid; otherwise, false.
             */
            static bool validParty(const SUID& suid);
            /**
             * @brief Checks that an SGID names an assigned system and a nonzero Group ID and fits its field widths.
             * @param sgid SGID to check.
             * @returns bool True if valid; otherwise, false.
             */
            static bool validGroup(const SGID& sgid);
            /**
             * @brief Checks whether an RFSS identity is all zero.
             * @param rfss RFSS identity to check.
             * @returns bool True if every field is zero; otherwise, false.
             */
            static bool isZero(const RfssIdentity& rfss);
            /**
             * @brief Checks whether an SGID is all zero.
             * @param sgid SGID to check.
             * @returns bool True if every field is zero; otherwise, false.
             */
            static bool isZero(const SGID& sgid);
        };
    } // namespace roaming
} // namespace network

#endif // __P25_ROAMING_SUPP_DATA_H__
