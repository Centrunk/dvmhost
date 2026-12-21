// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2023-2026 Bryan Biedenkapp, N2PLL
 *
 */
/**
 * @file RTPFNEHeader.h
 * @ingroup network_core
 * @file RTPFNEHeader.cpp
 * @ingroup network_core
 */
#if !defined(__RTP_FNE_HEADER_H__)
#define __RTP_FNE_HEADER_H__

#include "common/Defines.h"
#include "common/network/RTPExtensionHeader.h"

#include <chrono>
#include <random>
#include <string>

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

#define RTP_FNE_HEADER_LENGTH_BYTES 16
#define RTP_FNE_HEADER_LENGTH_EXT_LEN 4

#define RTP_END_OF_CALL_SEQ 65535

namespace network
{
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /**
     * @brief Network Functions
     * @ingroup network_core
     */
    namespace NET_FUNC {
        enum ENUM : uint8_t {
            ILLEGAL = 0xFFU,                        //!< Illegal Function

            PROTOCOL = 0x00U,                       //!< Digital Protocol Function

            MASTER = 0x01U,                         //!< Network Master Function

            RPTL = 0x60U,                           //!< Repeater Login
            RPTK = 0x61U,                           //!< Repeater Authorisation
            RPTC = 0x62U,                           //!< Repeater Configuration

            RPT_DISC = 0x70U,                       //!< Repeater Disconnect
            MST_DISC = 0x71U,                       //!< Master Disconnect

            PING = 0x74U,                           //!< Ping
            PONG = 0x75U,                           //!< Pong

            GRANT_REL = 0x79U,                      //!< Grant Release
            GRANT_REQ = 0x7AU,                      //!< Grant Request
            INCALL_CTRL = 0x7BU,                    //!< In-Call Control
            KEY_REQ = 0x7CU,                        //!< Encryption Key TEK Request
            KEY_RSP = 0x7DU,                        //!< Encryption Key TEK Response

            ACK = 0x7EU,                            //!< Packet Acknowledge
            NAK = 0x7FU,                            //!< Packet Negative Acknowledge

            KEY_KEK_REQ = 0x80U,                    //!< Encryption Key LLA/UKEK Request
            KEY_KEK_RSP = 0x81U,                    //!< Encryption Key LLA/UKEK Response

            SUBSCRIBER_OP = 0x84U,                  //!< Subscriber Operation Query Function
            RADIO_ALIAS_SYNC = 0x85U,               //!< Radio Alias List Sync
            PROVISION = 0x86U,                      //!< One-shot Peer Configuration Provisioning

            KEYS_INVENTORY = 0x8EU,                 //!< Encryption Key Container Inventory
            KEYS_UPDATE = 0x8FU,                    //!< Encryption Key Container Update

            TRANSFER = 0x90U,                       //!< Network Transfer Function

            ANNOUNCE = 0x91U,                       //!< Network Announce Function

            REPL = 0x92U,                           //!< FNE Replication Function
            NET_TREE = 0x93U,                       //!< FNE Network Tree Function

            ROAMING = 0x94U                         //!< P25 Roaming Mobility Function
        };
    };

    /**
     * @brief Network Sub-Functions
     * @ingroup network_core
     */
    namespace NET_SUBFUNC {
        enum ENUM : uint8_t {
            NOP = 0xFFU,                            //!< No Operation Sub-Function

            PROTOCOL_SUBFUNC_DMR = 0x00U,           //!< DMR
            PROTOCOL_SUBFUNC_P25 = 0x01U,           //!< P25
            PROTOCOL_SUBFUNC_NXDN = 0x02U,          //!< NXDN
            PROTOCOL_SUBFUNC_P25_P2 = 0x03U,        //!< P25 Phase 2
            PROTOCOL_SUBFUNC_ANALOG = 0x0FU,        //!< Analog

            MASTER_SUBFUNC_WL_RID = 0x00U,          //!< Whitelist RIDs
            MASTER_SUBFUNC_BL_RID = 0x01U,          //!< Blacklist RIDs
            MASTER_SUBFUNC_ACTIVE_TGS = 0x02U,      //!< Active TGIDs
            MASTER_SUBFUNC_DEACTIVE_TGS = 0x03U,    //!< Deactive TGIDs
            MASTER_SUBFUNC_TG_ADMIT = 0x04U,        //!< Talkgroup RID Admission Lists
            MASTER_HA_PARAMS = 0xA3U,               //!< HA Parameters

            KEYS_UPDATE_STATUS = 0x04U,             //!< Key Update Status Response

            TRANSFER_SUBFUNC_ACTIVITY = 0x01U,      //!< Activity Log Transfer
            TRANSFER_SUBFUNC_DIAG = 0x02U,          //!< Diagnostic Log Transfer
            TRANSFER_SUBFUNC_STATUS = 0x03U,        //!< Status Transfer
            TRANSFER_SUBFUNC_PATCH_STATUS = 0x04U,  //!< Console Patch Status Transfer

            SUBSCRIBER_OP_OPERATION = 0x00U,        //!< Subscriber Operation Result Query
            SUBSCRIBER_OP_P25_STATUS = 0x01U,       //!< P25 Subscriber Status Query
            SUBSCRIBER_OP_START = 0x02U,            //!< Start Subscriber Operation
            SUBSCRIBER_OP_PROXY_REQUEST = 0x03U,    //!< Proxied Subscriber Operation Result Query
            SUBSCRIBER_OP_PROXY_RESPONSE = 0x04U,   //!< Proxied Subscriber Operation Result Response

            ANNC_SUBFUNC_GRP_AFFIL = 0x00U,         //!< Announce Group Affiliation
            ANNC_SUBFUNC_UNIT_REG = 0x01U,          //!< Announce Unit Registration
            ANNC_SUBFUNC_UNIT_DEREG = 0x02U,        //!< Announce Unit Deregistration
            ANNC_SUBFUNC_GRP_UNAFFIL = 0x03U,       //!< Announce Group Affiliation Removal
            ANNC_SUBFUNC_UNIT_REG_SUID = 0x04U,     //!< Announce Foreign Unit Registration (SUID)
            ANNC_SUBFUNC_UNIT_DEREG_SUID = 0x05U,   //!< Announce Foreign Unit Deregistration (SUID)
            ANNC_SUBFUNC_GRP_AFFIL_SUID = 0x06U,    //!< Announce Foreign Group Affiliation (SUID)
            // ANNOUNCE 0x07 is reserved (roaming::ROAM_ANNC_SUBFUNC_RESERVED): never sent and never handled
            ANNC_SUBFUNC_AFFILS = 0x90U,            //!< Update All Affiliations
            ANNC_SUBFUNC_UNIT_REGS = 0x91U,         //!< Update All Unit Registrations
            ANNC_SUBFUNC_UNIT_REGS_SUID = 0x92U,    //!< Update All Foreign Unit Registrations (SUID)
            ANNC_SUBFUNC_AFFILS_SUID = 0x93U,       //!< Update All Foreign Affiliations (SUID)
            ANNC_SUBFUNC_SITE_VC = 0x9AU,           //!< Announce Site VCs

            REPL_TALKGROUP_LIST = 0x00U,            //!< FNE Replication Talkgroup Transfer
            REPL_RID_LIST = 0x01U,                  //!< FNE Replication Radio ID Transfer
            REPL_PEER_LIST = 0x02U,                 //!< FNE Replication Peer List Transfer
            REPL_RID_ALIAS_LIST = 0x03U,            //!< FNE Replication Radio Alias Transfer

            REPL_ACT_PEER_LIST = 0xA2U,             //!< FNE Replication Active Peer List Transfer
            REPL_HA_PARAMS = 0xA3U,                 //!< FNE Replication HA Parameters
            REPL_PATCH_STATUS = 0xA4U,              //!< FNE Replication Patch Status Transfer

            NET_TREE_LIST = 0x00U,                  //!< FNE Network Tree List
            NET_TREE_DISC = 0x01U,                  //!< FNE Network Tree Disconnect

            ROAM_SERVING_REG = 0x00U,               //!< P25 Roaming Serving Registration (serving to home)
            ROAM_SERVING_REG_RSP = 0x01U,           //!< P25 Roaming Serving Registration Response (home to serving)
            ROAM_SERVING_DEREG = 0x02U,             //!< P25 Roaming Serving Deregistration (serving to home)
            ROAM_SERVING_DEREG_RSP = 0x03U,         //!< P25 Roaming Serving Deregistration Response (home to serving)
            ROAM_HOME_DEREG = 0x04U,                //!< P25 Roaming Home Deregistration (home to serving)
            ROAM_HOME_DEREG_RSP = 0x05U,            //!< P25 Roaming Home Deregistration Response (serving to home)
            ROAM_QUERY = 0x06U,                     //!< P25 Roaming Query (home to serving)
            ROAM_QUERY_RSP = 0x07U,                 //!< P25 Roaming Query Response (serving to home)
            ROAM_GRP_SERVING_REG = 0x08U,           //!< P25 Roaming Group Serving Registration (serving to group home)
            ROAM_GRP_SERVING_REG_RSP = 0x09U,       //!< P25 Roaming Group Serving Registration Response (group home to serving)
            ROAM_GRP_SERVING_DEREG = 0x0AU,         //!< P25 Roaming Group Serving Deregistration (serving to group home)
            ROAM_GRP_SERVING_DEREG_RSP = 0x0BU,     //!< P25 Roaming Group Serving Deregistration Response (group home to serving)
            ROAM_GRP_HOME_DEREG = 0x0CU,            //!< P25 Roaming Group Home Deregistration (group home to serving)
            ROAM_GRP_HOME_DEREG_RSP = 0x0DU,        //!< P25 Roaming Group Home Deregistration Response (serving to group home)
            ROAM_GRP_QUERY = 0x0EU,                 //!< P25 Roaming Group Home Query (group home to serving)
            ROAM_GRP_QUERY_RSP = 0x0FU,             //!< P25 Roaming Group Home Query Response (serving to group home)
            ROAM_HOST_GRP_AFFIL = 0x10U,            //!< P25 Roaming Host Group Affiliation Report (site host to its FNE)
            ROAM_HOST_GRP_AFFIL_RSP = 0x11U,        //!< P25 Roaming Host Group Affiliation Report Response (FNE to site host)
            ROAM_HOST_GRP_UNAFFIL = 0x12U,          //!< P25 Roaming Host Group Affiliation Removal Report (site host to its FNE; not answered)
            ROAM_HOST_GRP_STATUS = 0x13U,           //!< P25 Roaming Host Group Status (FNE to site host; unsolicited)
            ROAM_HOST_WUID_QUERY = 0x14U,           //!< P25 Roaming Host WUID Binding Query (site host to its FNE; system WUID links only)
            ROAM_HOST_WUID_QUERY_RSP = 0x15U,       //!< P25 Roaming Host WUID Binding Query Response (FNE to site host)
            ROAM_HOST_WUID_RANGES = 0x17U,          //!< P25 Roaming Host Visitor WUID Ranges (FNE to site host; unsolicited, not answered)
            ROAM_ISGW_ROLE = 0x20U,                 //!< P25 Roaming ISSI Gateway Role (home FNE to gateway; unsolicited, not answered)
            ROAM_ISGW_STATUS = 0x22U,               //!< P25 Roaming ISSI Gateway Status (gateway to home FNE; unsolicited, not answered)
            ROAM_ISGW_ENVELOPE = 0x24U,             //!< P25 Roaming ISSI Gateway Envelope: a ROAMING message for one remote system (either direction)
            ROAM_CALL_SETUP = 0x40U,                //!< P25 Roaming SU-to-SU Call Setup (toward the called side)
            ROAM_CALL_PROGRESS = 0x41U,             //!< P25 Roaming SU-to-SU Call Progress (toward the calling side)
            ROAM_CALL_RESULT = 0x43U,               //!< P25 Roaming SU-to-SU Call Result (toward the calling side)
            ROAM_CALL_CONFIRM = 0x44U,              //!< P25 Roaming SU-to-SU Call Confirm (toward the called side)
            ROAM_CALL_RELEASE = 0x46U,              //!< P25 Roaming SU-to-SU Call Release (either direction)
            ROAM_CALL_RELEASE_ACK = 0x47U,          //!< P25 Roaming SU-to-SU Call Release Acknowledgement (answers ROAM_CALL_RELEASE)
            ROAM_GRP_CALL_SETUP = 0x50U,            //!< P25 Roaming Group Call Segment Setup (serving to group home, or group home to serving)
            ROAM_GRP_CALL_RESULT = 0x51U,           //!< P25 Roaming Group Call Segment Setup Result (answers ROAM_GRP_CALL_SETUP)
            ROAM_GRP_PTT_REQUEST = 0x52U,           //!< P25 Roaming Group PTT Transmit Request (serving to group home)
            ROAM_GRP_PTT_GRANT = 0x53U,             //!< P25 Roaming Group PTT Transmit Grant (group home to serving)
            ROAM_GRP_PTT_START = 0x54U,             //!< P25 Roaming Group PTT Transmit Start (group home to the other servings)
            ROAM_GRP_PTT_DENY = 0x55U,              //!< P25 Roaming Group PTT Transmit Deny (group home to serving)
            ROAM_GRP_PTT_END = 0x56U,               //!< P25 Roaming Group PTT Transmit End (either direction)
            ROAM_GRP_PTT_WAIT = 0x57U,              //!< P25 Roaming Group PTT Transmit Wait (group home to serving; confirmed group calls)
            ROAM_GRP_CALL_RELEASE = 0x58U,          //!< P25 Roaming Group Call Release of a segment or the whole call (either direction)
            ROAM_GRP_CALL_RELEASE_ACK = 0x59U,      //!< P25 Roaming Group Call Release Acknowledgement (answers ROAM_GRP_CALL_RELEASE)
            ROAM_GRP_CALL_MODIFY = 0x5AU,           //!< P25 Roaming Group Call Segment Modification: RF resource state (serving to group home)
            ROAM_GRP_CALL_MODIFY_ACK = 0x5BU,       //!< P25 Roaming Group Call Segment Modification Acknowledgement (answers ROAM_GRP_CALL_MODIFY)
            ROAM_GRP_HOST_RF_STATUS = 0x5CU,        //!< P25 Roaming Host RF Resource Status (site host to its FNE; not answered)
            ROAM_GRP_HOST_FLOOR_WAIT = 0x5DU,       //!< P25 Roaming Host Group Floor Wait (FNE to site host; unsolicited)
            ROAM_SD_REQ = 0x60U,                    //!< P25 Roaming Supplementary Data Request (toward the destination)
            ROAM_SD_RSP = 0x61U,                    //!< P25 Roaming Supplementary Data Response (toward the source)
            ROAM_SD_SRSP = 0x63U,                   //!< P25 Roaming Supplementary Data Secondary Response (destination home toward destination servings)
            ROAM_SD_INTEREST_REG = 0x64U,           //!< P25 Roaming Group SD Interest Registration (serving to group home)
            ROAM_SD_INTEREST_REG_RSP = 0x65U,       //!< P25 Roaming Group SD Interest Registration Response (group home to serving)
            ROAM_SD_INTEREST_DEREG = 0x66U,         //!< P25 Roaming Group SD Interest Deregistration (serving to group home)
            ROAM_SD_INTEREST_DEREG_RSP = 0x67U,     //!< P25 Roaming Group SD Interest Deregistration Response (group home to serving)
            ROAM_GEN_RSP = 0x7FU                    //!< P25 Roaming General Response (unsupported request)
        };
    };

    /**
     * @brief Network In-Call Control
     * @ingroup network_core
     */
    namespace NET_ICC {
        enum ENUM : uint8_t {
            NOP = 0xFFU,                            //!< No Operation Sub-Function

            BUSY_DENY = 0x00U,                      //!< Busy Deny
            REJECT_TRAFFIC = 0x01U,                 //!< Reject Active Traffic

            // DMR Reverse Channel Commands
            DMR_RC_CEASE_TRANSMIT = 0xD2U,          //!< DMR Reverse Channel: Cease Transmission
            DMR_RC_REQUEST_CEASE_TRANSMIT = 0xD3U,  //!< DMR Reverse Channel: Request Cease Transmission
            DMR_RC_MAXIMUM_POWER = 0xD4U,           //!< DMR Reverse Channel: Maximum Power
            DMR_RC_MINIMUM_POWER = 0xD5U,           //!< DMR Reverse Channel: Minimum Power
            DMR_RC_POWER_INCREASE_ONE_STEP = 0xD6U, //!< DMR Reverse Channel: Increase Power One Step
            DMR_RC_POWER_DECREASE_ONE_STEP = 0xD7U, //!< DMR Reverse Channel: Decrease Power One Step
        };
    };

    namespace frame
    {
        // ---------------------------------------------------------------------------
        //  Constants
        // ---------------------------------------------------------------------------

        const uint8_t DVM_FRAME_START = 0xFEU;

        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Represents the FNE RTP Extension header.
         * \code{.unparsed}
         * Byte 0               1               2               3
         * Bit  7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 
         *     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *     | Encoded RTP Extension Header                                  |
         *     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *     | Payload CRC-16                | Function      | Sub-function  |
         *     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *     | Stream ID                                                     |
         *     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *     | Peer ID                                                       |
         *     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *     | Message Length                                                |
         *     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * 20 bytes (16 bytes without RTP Extension Header)
         * \endcode
         */
        class DVM_COMMON_API RTPFNEHeader : public RTPExtensionHeader {
        public:
            /**
             * @brief Initializes a new instance of the RTPFNEHeader class.
             */
            RTPFNEHeader();
            /**
             * @brief Finalizes a instance of the RTPFNEHeader class.
             */
            ~RTPFNEHeader();

            /**
             * @brief Decode a RTP header.
             * @param[in] data Buffer containing RTP FNE header to decode.
             */
            bool decode(const uint8_t* data) override;
            /**
             * @brief Encode a RTP header.
             * @param[out] data Buffer to encode an RTP FNE header.
             */
            void encode(uint8_t* data) override;

        public:
            /**
             * @brief Traffic payload packet CRC-16.
             */
            DECLARE_PROPERTY(uint16_t, crc16, CRC);
            /**
             * @brief Function.
             */
            DECLARE_PROPERTY(NET_FUNC::ENUM, func, Function);
            /**
             * @brief Sub-function.
             */
            DECLARE_PROPERTY(NET_SUBFUNC::ENUM, subFunc, SubFunction);
            /**
             * @brief Traffic Stream ID.
             */
            DECLARE_PROPERTY(uint32_t, streamId, StreamId);
            /**
             * @brief Traffic Peer ID.
             */
            DECLARE_PROPERTY(uint32_t, peerId, PeerId);
            /**
             * @brief Traffic Message Length.
             */
            DECLARE_PROPERTY(uint32_t, messageLength, MessageLength);
        };
    } // namespace frame
} // namespace network

#endif // __RTP_FNE_HEADER_H__
