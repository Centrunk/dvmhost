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
 * @file P25RoamingGroupCall.h
 * @ingroup network_core
 * @file P25RoamingGroupCall.cpp
 * @ingroup network_core
 */
#if !defined(__P25_ROAMING_GROUP_CALL_H__)
#define __P25_ROAMING_GROUP_CALL_H__

#include "common/Defines.h"
#include "common/network/roaming/P25Roaming.h"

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

        /** @brief First ROAMING sub-function reserved for group call control (0x50 - 0x5F). */
        const uint8_t ROAM_GRP_CALL_SUBFUNC_FIRST = 0x50U;
        /** @brief Last ROAMING sub-function reserved for group call control (0x50 - 0x5F). */
        const uint8_t ROAM_GRP_CALL_SUBFUNC_LAST = 0x5FU;

        /** @brief Total ROAM_GRP_CALL_SETUP length in bytes. */
        const uint32_t MSG_ROAM_GRP_CALL_SETUP_LEN = 31U;
        /** @brief Total ROAM_GRP_CALL_RESULT length in bytes. */
        const uint32_t MSG_ROAM_GRP_CALL_RESULT_LEN = 31U;
        /** @brief Total ROAM_GRP_PTT_REQUEST length in bytes. */
        const uint32_t MSG_ROAM_GRP_PTT_REQUEST_LEN = 36U;
        /** @brief Total ROAM_GRP_PTT_GRANT length in bytes. */
        const uint32_t MSG_ROAM_GRP_PTT_GRANT_LEN = 35U;
        /** @brief Total ROAM_GRP_PTT_START length in bytes. */
        const uint32_t MSG_ROAM_GRP_PTT_START_LEN = 36U;
        /** @brief Total ROAM_GRP_PTT_DENY length in bytes. */
        const uint32_t MSG_ROAM_GRP_PTT_DENY_LEN = 36U;
        /** @brief Total ROAM_GRP_PTT_END length in bytes. */
        const uint32_t MSG_ROAM_GRP_PTT_END_LEN = 35U;
        /** @brief Total ROAM_GRP_CALL_RELEASE length in bytes. */
        const uint32_t MSG_ROAM_GRP_CALL_RELEASE_LEN = 25U;
        /** @brief Total ROAM_GRP_CALL_RELEASE_ACK length in bytes (the octets of the GRP_CALL_RELEASE it acknowledges). */
        const uint32_t MSG_ROAM_GRP_CALL_RELEASE_ACK_LEN = 25U;
        /** @brief Total ROAM_GRP_PTT_WAIT length in bytes. */
        const uint32_t MSG_ROAM_GRP_PTT_WAIT_LEN = 35U;
        /** @brief Total ROAM_GRP_CALL_MODIFY length in bytes. */
        const uint32_t MSG_ROAM_GRP_CALL_MODIFY_LEN = 32U;
        /** @brief Total ROAM_GRP_CALL_MODIFY_ACK length in bytes (the octets of the GRP_CALL_MODIFY it acknowledges). */
        const uint32_t MSG_ROAM_GRP_CALL_MODIFY_ACK_LEN = 32U;
        /** @brief Total ROAM_GRP_HOST_RF_STATUS length in bytes. */
        const uint32_t MSG_ROAM_GRP_HOST_RF_STATUS_LEN = 7U;
        /** @brief Total ROAM_GRP_HOST_FLOOR_WAIT length in bytes. */
        const uint32_t MSG_ROAM_GRP_HOST_FLOOR_WAIT_LEN = 21U;
        /** @brief Largest group call message in bytes. */
        const uint32_t MSG_ROAM_GRP_CALL_MAX_LEN = 36U;
        static_assert(MSG_ROAM_GRP_CALL_MAX_LEN <= MSG_ROAM_ANY_MAX_LEN, "MSG_ROAM_ANY_MAX_LEN must cover group call messages");

        /** @brief GRP_CALL_SETUP flags bit 7: confirmed group call (c-groupcalltype, from g-ccsetupT; BACA 3.8.5.6).
         *  GRP_CALL_RESULT flags bit 7, sent only on a link that negotiated confirmed group calls: the serving RFSS runs
         *  the confirmed call procedures for the segment (its RF flag is its real RF resource state and it takes
         *  GRP_PTT_WAIT). */
        const uint8_t ROAM_GRP_CALL_FLAG_CONFIRMED = 0x80U;
        /** @brief GRP_CALL_SETUP, GRP_CALL_RESULT and GRP_CALL_MODIFY flags bit 6: RF resource available at the serving
         *  RFSS (c-resavail, BACA 3.8.5.2, 6.6.1.2.1, 6.6.1.3.2). */
        const uint8_t ROAM_GRP_CALL_FLAG_RF_AVAILABLE = 0x40U;
        /** @brief GRP_HOST_RF_STATUS flags bit 7: the site host can grant a voice channel now. */
        const uint8_t ROAM_GRP_HOST_RF_AVAILABLE = 0x80U;
        /** @brief GRP_CALL_RESULT flags bit 5: the call carries protected audio (the Protected value of the 200 OK,
         *  BACA 6.6.1.2.2). */
        const uint8_t ROAM_GRP_CALL_FLAG_PROTECTED = 0x20U;

        /** @brief Service options bit 7: emergency (BACA 7.7 "E"). */
        const uint8_t ROAM_GRP_SVC_EMERGENCY = 0x80U;
        /** @brief Service options bit 6: protected audio (BACA 7.7 "P"). */
        const uint8_t ROAM_GRP_SVC_PROTECTED = 0x40U;
        /** @brief Service options bits 2 - 0: priority level 0 - 7 (BACA 7.7). */
        const uint8_t ROAM_GRP_SVC_PRIORITY_MASK = 0x07U;

        /** @brief Tgchhangtime: time without voice after which the group home releases every segment of a call, in
         *  milliseconds (BACA 6.6.1.3.1, 6.6.7, Annex B default). */
        const uint32_t ROAM_GRP_CALL_HANG_TIME_MS = 30000U;
        /** @brief Time a GRP_CALL_SETUP sender waits for its GRP_CALL_RESULT, in milliseconds (DVM policy, equal to the
         *  Annex B Tgchstartconfirmed default: an unanswered setup counts as an unreachable peer). */
        const uint32_t ROAM_GRP_CALL_SETUP_TIMEOUT_MS = 5000U;
        /** @brief Time without voice or call control after which a serving or transit FNE drops a segment, in
         *  milliseconds (4 x Theartbeat, BACA 7.9.10 and Annex B). */
        const uint32_t ROAM_GRP_CALL_IDLE_TIMEOUT_MS = 40000U;
        /** @brief Trequest: repeat interval of an unanswered PTT_REQUEST, in milliseconds (BACA 7.8.2.1, Annex B). */
        const uint32_t ROAM_GRP_PTT_REQUEST_INTERVAL_MS = 500U;
        /** @brief RequestTimeout: time without a grant or deny after the first PTT_REQUEST, in milliseconds
         *  (BACA 7.10.1, Annex B); DVM policy treats expiry as a deny. */
        const uint32_t ROAM_GRP_PTT_REQUEST_TIMEOUT_MS = 1000U;
        /** @brief Time without voice after which a granted or announced talk spurt counts as ended, in milliseconds
         *  (DVM; replaces TEndLoss and TFirstPacketTime, which assume per-packet RTP timing). */
        const uint32_t ROAM_GRP_PTT_LOSS_TIMEOUT_MS = 1000U;
        /** @brief WaitTimeout: time a serving RFSS waits for the grant or denial after a PTT_WAIT before it requests the
         *  floor again, in milliseconds (BACA 7.9.5, 7.10.2, Annex B default). */
        const uint32_t ROAM_GRP_PTT_WAIT_TIMEOUT_MS = 5000U;
        /** @brief g-ccsetupT value of an infinite confirmed call setup time (BACA 3.8.1.7). */
        const uint16_t ROAM_GRP_CCSETUPT_INFINITE = 32767U;
        /** @brief Time a confirmed call setup time unit (g-ccsetupT) stands for, in milliseconds (tenths of seconds,
         *  BACA 3.8.1.7). */
        const uint32_t ROAM_GRP_CCSETUPT_UNIT_MS = 100U;

        /** @} */

        /**
         * @brief Group call result and failure codes (TIA-102.BACA-B 3.5.18 values used by group calls).
         * @ingroup network_core
         */
        namespace GroupCallResult {
            /** @brief Result Codes */
            enum E : uint8_t {
                SUCCESS = 0x00U,                        //!< Segment established
                VCE_NO_RTP = 0x0AU,                     //!< No media resource
                VCE_SG_NOT_REG = 0x19U,                 //!< The serving RFSS is not registered for the SGID
                GEN_PROC_UNSUPPORTED = 0x1CU,           //!< Procedure not supported
                VCE_SG_UNKNOWN = 0x21U,                 //!< Unknown target group
                VCE_COLLIDING_CALL = 0x28U,             //!< Colliding setup in the opposite direction lost (BACA 6.6.3)
                VCE_CANNOT_PROTECT_AUDIO = 0x2BU,       //!< The group does not take protected audio
                VCE_CANNOT_UNPROTECT_AUDIO = 0x2CU      //!< The group does not take clear audio
            };
        }

        /**
         * @brief PTT_DENY reasons (DVM; a BACA PTT Transmit Deny carries no reason). The reason is informational: the
         *  decoder reads an undefined value as UNSPECIFIED, so a denial from a newer peer still takes effect.
         * @ingroup network_core
         */
        namespace GroupPttDeny {
            /** @brief Reasons */
            enum E : uint8_t {
                UNSPECIFIED = 0U,                       //!< The floor is denied for a reason not stated (or an undefined value)
                BUSY = 1U,                              //!< Another talker holds the floor and may not be interrupted
                PROTECTION = 2U,                        //!< The protected state of the talk spurt is not allowed (g-sec)
                NOT_ALLOWED = 3U,                       //!< The group service profile does not allow the talk spurt
                NO_SEGMENT = 4U,                        //!< No established segment for the request
                PREEMPTED = 5U                          //!< A talker of higher precedence took the floor
            };
        }

        /**
         * @brief Scope of a GRP_CALL_RELEASE.
         * @ingroup network_core
         */
        namespace GroupReleaseScope {
            /** @brief Scope */
            enum E : uint8_t {
                SEGMENT = 0U,                           //!< Only the named segment ends (BACA 6.6.5, 6.6.6)
                CALL = 1U                               //!< The group home releases the whole call (BACA 6.6.7)
            };
        }

        /**
         * @brief GRP_CALL_RELEASE reasons (DVM; a SIP BYE carries no reason). The reason is informational: the decoder
         *  reads a value above NO_MEMBERS as NORMAL, so a release from a newer peer still ends the segment or call.
         * @ingroup network_core
         */
        namespace GroupReleaseReason {
            /** @brief Reasons */
            enum E : uint8_t {
                NORMAL = 0U,                            //!< Ended normally (also an undefined value)
                HANG_TIME = 1U,                         //!< Tgchhangtime expired at the group home
                NO_RESPONSE = 2U,                       //!< A neighbour did not answer in time
                LINK_DOWN = 3U,                         //!< Connectivity to a neighbour was lost
                DEREGISTERED = 4U,                      //!< The serving RFSS is no longer registered for the group
                NO_MEMBERS = 5U                         //!< The serving RFSS holds no affiliation to the group
            };
        }

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Decoded group call message. Fields that a sub-function does not carry are ignored. The two site host
         *  messages (HOST_RF_STATUS, HOST_FLOOR_WAIT) carry only the common header (segment ID 0) and their own fields.
         * @ingroup network_core
         */
        struct DVM_COMMON_API GroupCallMessage {
            uint8_t subFunc = 0U;                       //!< ROAMING sub-function (NET_SUBFUNC::ROAM_GRP_CALL_*, ROAM_GRP_PTT_*).
            uint8_t version = ROAM_VERSION;             //!< Message version.
            uint8_t hopCount = ROAM_DEFAULT_HOP_COUNT;  //!< Remaining FNE hops.
            uint32_t segmentId = 0U;                    //!< Segment ID chosen by the sender of the segment's GRP_CALL_SETUP
                                                        //!<  (common header transaction ID field).
            uint32_t callId = 0U;                       //!< Call ID chosen by the RFSS that originated the call.
            SGID sgid;                                  //!< Group of the call.
            RfssIdentity serving;                       //!< Serving RFSS at the far end of the segment from the group home.
            RfssIdentity origin;                        //!< RFSS that originated the call (SETUP, RESULT).
            uint8_t flags = 0U;                         //!< Flags (ROAM_GRP_CALL_FLAG_*; SETUP, RESULT, MODIFY;
                                                        //!<  ROAM_GRP_HOST_RF_AVAILABLE, HOST_RF_STATUS).
            uint8_t serviceOptions = 0U;                //!< Service options (ROAM_GRP_SVC_*; SETUP, PTT_REQUEST, PTT_START).
            uint8_t result = 0U;                        //!< Result (GroupCallResult::E, RESULT).
            SUID talker;                                //!< Talker (PTT messages, HOST_FLOOR_WAIT); all zero when unknown
                                                        //!<  (PTT_START, PTT_END only).
            uint32_t streamId = 0U;                     //!< Stream ID the talk spurt's voice carries (PTT messages).
            uint8_t reason = 0U;                        //!< Reason (GroupPttDeny::E for PTT_DENY, GroupReleaseReason::E for
                                                        //!<  GRP_CALL_RELEASE).
            uint8_t scope = 0U;                         //!< Release scope (GroupReleaseScope::E, GRP_CALL_RELEASE).
            uint16_t sequence = 0U;                     //!< Modification sequence number chosen by the sender, one more for
                                                        //!<  each new modification of the segment (GRP_CALL_MODIFY).
        };

        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Encodes and decodes the DVM P25 group call control messages (NET_FUNC::ROAMING sub-functions
         *  0x50 - 0x5F). Decoders are bounded: the length is checked before any field is read, every field is range
         *  checked, and outputs are written only on success.
         * @ingroup network_core
         */
        class DVM_COMMON_API P25RoamingGroupCall {
        public:
            /**
             * @brief Gets whether a ROAMING sub-function lies in the group call range.
             * @param subFunc ROAMING sub-function.
             * @returns bool True for 0x50 - 0x5F; otherwise, false.
             */
            static bool isGroupCallSubFunc(uint8_t subFunc);
            /**
             * @brief Gets whether a received ROAMING message belongs to group call control: a group call sub-function,
             *  or a ROAM_GEN_RSP rejecting one.
             * @param subFunc ROAMING sub-function.
             * @param[in] data Message bytes.
             * @param length Available length in bytes.
             * @returns bool True if group call control must process the message; otherwise, false.
             */
            static bool isGroupCallMessage(uint8_t subFunc, const uint8_t* data, uint32_t length);
            /**
             * @brief Gets whether a group call sub-function is one exchanged between a site host and its own FNE
             *  (HOST_RF_STATUS, HOST_FLOOR_WAIT); such a message never crosses an FNE link.
             * @param subFunc ROAMING sub-function.
             * @returns bool True for a site host group call sub-function; otherwise, false.
             */
            static bool isHostSubFunc(uint8_t subFunc);
            /**
             * @brief Gets the exact length of a group call message.
             * @param subFunc ROAMING sub-function.
             * @returns uint32_t Length in bytes, or 0 for a sub-function that is not a defined group call message.
             */
            static uint32_t messageLength(uint8_t subFunc);
            /**
             * @brief Encodes a group call message.
             * @param msg Message to encode.
             * @param[out] buffer Output buffer.
             * @param bufferLen Output buffer length in bytes.
             * @returns uint32_t Bytes written, or 0 for an unknown sub-function, out-of-range field or short buffer.
             */
            static uint32_t encode(const GroupCallMessage& msg, uint8_t* buffer, uint32_t bufferLen);
            /**
             * @brief Decodes a group call message.
             * @param subFunc ROAMING sub-function from the FNE header.
             * @param[in] data Message bytes.
             * @param length Available length in bytes; must equal messageLength(subFunc).
             * @param[out] msg Decoded message; written only when the result is RoamDecode::OK.
             * @returns RoamDecode::E Decode status.
             */
            static RoamDecode::E decode(uint8_t subFunc, const uint8_t* data, uint32_t length, GroupCallMessage& msg);
            /**
             * @brief Checks whether a result code is a defined group call result (GroupCallResult::E).
             * @param result Result code.
             * @returns bool True if defined; otherwise, false.
             */
            static bool isKnownResult(uint8_t result);

        private:
            /**
             * @brief Checks the fields of a message against their ranges.
             * @param msg Message to check.
             * @returns bool True if every field the sub-function carries is in range; otherwise, false.
             */
            static bool validate(const GroupCallMessage& msg);
        };
    } // namespace roaming
} // namespace network

#endif // __P25_ROAMING_GROUP_CALL_H__
