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
 * @file P25Roaming.h
 * @ingroup network_core
 * @file P25Roaming.cpp
 * @ingroup network_core
 */
#if !defined(__P25_ROAMING_H__)
#define __P25_ROAMING_H__

#include "common/Defines.h"
#include "common/json/json.h"

#include <cstdint>
#include <vector>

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

        /** @brief Highest ROAMING protocol version this build implements, carried in common header byte 0. A link uses
         *  the version negotiated at login (the lower of both ends' offers, never above this); the decoders accept only a
         *  version this build implements. */
        const uint8_t ROAM_VERSION = 1U;
        /** @brief Lowest ROAMING protocol version; a login offering a lower version offers nothing. */
        const uint8_t ROAM_MIN_VERSION = 1U;
        /** @brief Hop count set by a ROAMING message originator; each forwarding FNE decrements it. */
        const uint8_t ROAM_DEFAULT_HOP_COUNT = 8U;

        /** @brief Length of the ROAMING common header (version, hop count, transaction ID) in bytes. */
        const uint32_t ROAM_HEADER_LEN = 6U;

        /** @brief Total ROAM_SERVING_REG length in bytes. */
        const uint32_t MSG_ROAM_SERVING_REG_LEN = 21U;
        /** @brief Total ROAM_SERVING_REG_RSP length in bytes. */
        const uint32_t MSG_ROAM_SERVING_REG_RSP_LEN = 21U;
        /** @brief Total ROAM_SERVING_REG_RSP length in bytes when it carries the unit service profile (sent only on
         *  links that negotiated unit call control). */
        const uint32_t MSG_ROAM_SERVING_REG_RSP_PROFILE_LEN = 27U;
        /** @brief Total ROAM_SERVING_REG length in bytes when it carries the WUID the serving host holds for the unit
         *  (sent only by a site host to its own FNE on a link that negotiated system WUIDs). */
        const uint32_t MSG_ROAM_SERVING_REG_WUID_LEN = 24U;
        /** @brief Total length in bytes of a successful ROAM_SERVING_REG_RSP carrying the system WUID but no unit service
         *  profile (sent only by an FNE to its own site host on a link that negotiated system WUIDs). */
        const uint32_t MSG_ROAM_SERVING_REG_RSP_WUID_LEN = 24U;
        /** @brief Total length in bytes of a successful ROAM_SERVING_REG_RSP carrying the unit service profile and the
         *  system WUID (sent only by an FNE to its own site host on a link that negotiated system WUIDs). */
        const uint32_t MSG_ROAM_SERVING_REG_RSP_PROFILE_WUID_LEN = 30U;
        /** @brief Total ROAM_SERVING_DEREG length in bytes. */
        const uint32_t MSG_ROAM_SERVING_DEREG_LEN = 20U;
        /** @brief Total ROAM_SERVING_DEREG_RSP length in bytes. */
        const uint32_t MSG_ROAM_SERVING_DEREG_RSP_LEN = 15U;
        /** @brief Total ROAM_HOME_DEREG length in bytes. */
        const uint32_t MSG_ROAM_HOME_DEREG_LEN = 15U;
        /** @brief Total ROAM_HOME_DEREG_RSP length in bytes. */
        const uint32_t MSG_ROAM_HOME_DEREG_RSP_LEN = 15U;
        /** @brief Total ROAM_QUERY length in bytes. */
        const uint32_t MSG_ROAM_QUERY_LEN = 15U;
        /** @brief Total ROAM_QUERY_RSP length in bytes. */
        const uint32_t MSG_ROAM_QUERY_RSP_LEN = 16U;
        /** @brief Total ROAM_GEN_RSP length in bytes. */
        const uint32_t MSG_ROAM_GEN_RSP_LEN = 8U;
        /** @brief Largest unit mobility ROAMING message (sub-functions $00 - $07 and $7F) in bytes: a
         *  ROAM_SERVING_REG_RSP carrying the unit service profile and the system WUID. */
        const uint32_t MSG_ROAM_MAX_LEN = 30U;

        /** @brief Total ROAM_GRP_SERVING_REG length in bytes. */
        const uint32_t MSG_ROAM_GRP_SERVING_REG_LEN = 19U;
        /** @brief Total ROAM_GRP_SERVING_REG_RSP length in bytes. */
        const uint32_t MSG_ROAM_GRP_SERVING_REG_RSP_LEN = 39U;
        /** @brief Total ROAM_GRP_SERVING_DEREG length in bytes. */
        const uint32_t MSG_ROAM_GRP_SERVING_DEREG_LEN = 19U;
        /** @brief Total ROAM_GRP_SERVING_DEREG_RSP, ROAM_GRP_HOME_DEREG_RSP and ROAM_GRP_QUERY_RSP length in bytes. */
        const uint32_t MSG_ROAM_GRP_RSP_LEN = 14U;
        /** @brief Total ROAM_GRP_HOME_DEREG length in bytes. */
        const uint32_t MSG_ROAM_GRP_HOME_DEREG_LEN = 20U;
        /** @brief Total ROAM_GRP_QUERY length in bytes. */
        const uint32_t MSG_ROAM_GRP_QUERY_LEN = 20U;
        /** @brief Largest ROAMING message of unit mobility, group mobility, unit call control, group call control and
         *  Group SD interest registration (ROAM_GRP_SERVING_REG_RSP), in bytes; the write limit for every ROAMING
         *  sub-function outside the supplementary data range, which is bounded by MSG_ROAM_SD_MAX_LEN instead because an
         *  SD_REQ, SD_RSP or SD_SRSP carries parameter octets beyond this limit, and ROAM_HOST_WUID_RANGES, which only an
         *  FNE writes (bounded by MSG_ROAM_HOST_WUID_RANGES_MAX_LEN). */
        const uint32_t MSG_ROAM_ANY_MAX_LEN = 39U;

        /** @brief Total ROAM_HOST_GRP_AFFIL and ROAM_HOST_GRP_UNAFFIL length in bytes. */
        const uint32_t MSG_ROAM_HOST_GRP_REPORT_LEN = 21U;
        /** @brief Total ROAM_HOST_GRP_AFFIL_RSP and ROAM_HOST_GRP_STATUS length in bytes. */
        const uint32_t MSG_ROAM_HOST_GRP_STATUS_LEN = 35U;
        /** @brief Total ROAM_HOST_WUID_QUERY length in bytes. */
        const uint32_t MSG_ROAM_HOST_WUID_QUERY_LEN = 9U;
        /** @brief Total ROAM_HOST_WUID_QUERY_RSP length in bytes. */
        const uint32_t MSG_ROAM_HOST_WUID_QUERY_RSP_LEN = 25U;
        /** @brief Length of the fixed part of ROAM_HOST_WUID_RANGES (common header, range count) in bytes. */
        const uint32_t MSG_ROAM_HOST_WUID_RANGES_HDR_LEN = 7U;
        /** @brief Length of one ROAM_HOST_WUID_RANGES range (first WUID 3, last WUID 3) in bytes. */
        const uint32_t ROAM_HOST_WUID_RANGE_LEN = 6U;
        /** @brief Most ranges one ROAM_HOST_WUID_RANGES carries; a message naming more is malformed. */
        const uint32_t ROAM_HOST_WUID_RANGES_MAX = 16U;
        /** @brief Largest ROAM_HOST_WUID_RANGES length in bytes. */
        const uint32_t MSG_ROAM_HOST_WUID_RANGES_MAX_LEN = MSG_ROAM_HOST_WUID_RANGES_HDR_LEN + ROAM_HOST_WUID_RANGES_MAX * ROAM_HOST_WUID_RANGE_LEN;
        /** @brief Total ROAM_ISGW_ROLE length (common header, role, epoch) in bytes. */
        const uint32_t MSG_ROAM_ISGW_ROLE_LEN = 11U;
        /** @brief Total ROAM_ISGW_STATUS length (common header, flags, role held, epoch held) in bytes. */
        const uint32_t MSG_ROAM_ISGW_STATUS_LEN = 12U;
        /** @brief Length of ROAM_ISGW_ENVELOPE before the message it carries (common header, epoch, remote WACN ID and
         *  System ID, carried sub-function) in bytes. */
        const uint32_t MSG_ROAM_ISGW_ENVELOPE_HDR_LEN = 16U;
        /** @brief Largest ROAMING message one ROAM_ISGW_ENVELOPE carries, in bytes; an engineering bound above every
         *  ROAMING message length (the protocol message headers assert they fit). */
        const uint32_t ROAM_ISGW_INNER_MAX_LEN = 128U;
        static_assert(MSG_ROAM_HOST_WUID_RANGES_MAX_LEN <= ROAM_ISGW_INNER_MAX_LEN, "ROAM_ISGW_INNER_MAX_LEN must cover ROAM_HOST_WUID_RANGES");
        static_assert(MSG_ROAM_ANY_MAX_LEN <= ROAM_ISGW_INNER_MAX_LEN, "ROAM_ISGW_INNER_MAX_LEN must cover every mobility message");
        /** @brief Largest ROAM_ISGW_ENVELOPE length in bytes. */
        const uint32_t MSG_ROAM_ISGW_ENVELOPE_MAX_LEN = MSG_ROAM_ISGW_ENVELOPE_HDR_LEN + ROAM_ISGW_INNER_MAX_LEN;
        /** @brief ROAM_ISGW_STATUS flags bit: the gateway is ready to serve (its SIP socket is bound and its configuration
         *  valid). The other bits are written 0 and ignored when read. */
        const uint8_t ROAM_ISGW_READY = 0x80U;
        /** @brief Most remote systems an ISSI gateway lists in its RPTC isgw object; a longer list is refused. */
        const uint32_t ROAM_ISGW_MAX_SYSTEMS = 64U;
        /** @brief Interval at which a site host repeats the group affiliation report of every unit it holds affiliated to a
         *  group homed in another system, in milliseconds. */
        const uint32_t ROAM_HOST_GRP_REFRESH_MS = 60000U;
        /** @brief Time after which an FNE drops a host group affiliation report that was not repeated, in milliseconds
         *  (three refresh intervals). */
        const uint32_t ROAM_HOST_GRP_EXPIRY_MS = 180000U;

        /** @brief ANNOUNCE sub-function 0x07, reserved: it has no message format, is never sent and is never handled (an
         *  FNE logs a received one as unsupported). It is classified as P25 roaming content like the SUID announcements,
         *  so it is never written to a link that did not negotiate P25 roaming. */
        const uint8_t ROAM_ANNC_SUBFUNC_RESERVED = 0x07U;

        /** @brief Length of UNIT_REG_SUID and UNIT_DEREG_SUID announcements in bytes. */
        const uint32_t MSG_ANNC_UNIT_REG_SUID_LEN = 8U;
        /** @brief Length of a GRP_AFFIL_SUID announcement in bytes. */
        const uint32_t MSG_ANNC_GRP_AFFIL_SUID_LEN = 11U;
        /** @brief Length of the entry count that starts a bulk SUID announcement in bytes. */
        const uint32_t MSG_ANNC_SUID_BULK_HDR_LEN = 4U;
        /** @brief Length of a NET_FUNC::GRANT_REQ message in bytes (equals MSG_HDR_SIZE). Bytes 4-8 (home WACN ID and
         *  System ID) and the byte 19 party flags of a GRANT_REQ, and bytes 4-8 of a GRANT_REL, are reserved and must be
         *  zero unless the master answered P25 roaming capable; an FNE drops a request or release naming another system
         *  unless P25 roaming is enabled and negotiated on the link, and drops party flags without bytes 4-8. */
        const uint32_t ROAM_GRANT_REQ_LEN = 24U;
        /** @brief GRANT_REQ byte 19 flag: the destination is a party of the system in bytes 4-8: with the unit-to-unit flag
         *  a unit named by its home Unit ID, without it (P25 only) a group named by its Group ID (bytes 15-17 hold the
         *  16-bit Group ID of the SGID). */
        const uint8_t ROAM_GRANT_REQ_DST = 0x40U;
        /** @brief GRANT_REQ byte 19 flag: the source is a unit of this system; set only with ROAM_GRANT_REQ_DST. Without
         *  it a flagged request's source is a unit of the system in bytes 4-8. */
        const uint8_t ROAM_GRANT_REQ_SRC_OWN = 0x20U;
        /** @brief Length of the talker SUID field in bytes: an SUID field group (WACN ID 3, System ID 2, Unit ID 3) naming
         *  a talker of a third system on a group homed in another system. It is carried only on a link whose RPTC ACK
         *  carried CONFIG_ACK_TALKER_SUID: in the packet pad that follows a P25 message, and in GRANT_REQ bytes 24 - 31.
         *  All eight bytes zero name no talker. */
        const uint32_t ROAM_TALKER_SUID_LEN = 8U;
        /** @brief Length of a GRANT_REQ whose source is named in full by the talker SUID field in bytes 24 - 31. */
        const uint32_t ROAM_GRANT_REQ_TALKER_LEN = ROAM_GRANT_REQ_LEN + ROAM_TALKER_SUID_LEN;

        /** @brief Largest WACN ID (20-bit). */
        const uint32_t ROAM_MAX_WACN = 0xFFFFFU;
        /** @brief Largest System ID (12-bit). */
        const uint32_t ROAM_MAX_SYSID = 0xFFFU;
        /** @brief Largest Unit ID (24-bit). */
        const uint32_t ROAM_MAX_UNIT_ID = 0xFFFFFFU;
        /** @brief Largest Group ID (16-bit) of an SGID (BACA 1.4). */
        const uint32_t ROAM_MAX_GROUP_ID = 0xFFFFU;
        /** @brief First WACN ID of the protected range that must never be configured (BEE00 - BEEFF). */
        const uint32_t ROAM_WACN_PROTECTED_START = 0xBEE00U;
        /** @brief Last WACN ID of the protected range that must never be configured (BEE00 - BEEFF). */
        const uint32_t ROAM_WACN_PROTECTED_END = 0xBEEFFU;

        /** @brief Home registration lifetimes must be greater than this many seconds (BACA 5.5.1(2a)(i)). */
        const uint32_t ROAM_MIN_EXPIRES = 14400U;
        /** @brief Default home registration lifetime returned as expires, in seconds. */
        const uint32_t ROAM_DEFAULT_EXPIRES = 18000U;
        /** @brief Default time a host waits for a Serving Registration response, in milliseconds. */
        const uint32_t ROAM_DEFAULT_HOME_TIMEOUT_MS = 5000U;
        /** @brief RetryTime after a FAILED Serving Registration, in milliseconds (BACA 5.5 Gen Req 10, Table 58). */
        const uint32_t ROAM_RETRY_TIME_MS = 10000U;
        /** @brief Percentage of expires after which a serving host refreshes its Serving Registration. */
        const uint32_t ROAM_REFRESH_PERCENT = 80U;
        /** @brief Time after which an FNE discards a forwarded transaction with no response, in milliseconds. */
        const uint32_t ROAM_FNE_PENDING_TIMEOUT_MS = 10000U;

        /** @brief Version this build offers in the RPTC p25Roaming JSON object: the ROAMING protocol version
         *  (ROAM_VERSION). A peer may offer any version of at least ROAM_MIN_VERSION; the link uses the lower of the two. */
        const uint32_t ROAM_CONFIG_VERSION = ROAM_VERSION;
        /** @brief RPTC ACK payload byte 0 flag: master uses the alternate diagnostics port. */
        const uint8_t CONFIG_ACK_ALT_DIAG_PORT = 0x80U;
        /** @brief RPTC ACK payload byte 0 flag: master is P25 roaming capable. */
        const uint8_t CONFIG_ACK_ROAMING_CAPABLE = 0x40U;
        /** @brief Length of the extended RPTC ACK payload (flags 1, WACN 3, System ID 2, negotiated ROAMING protocol
         *  version 1) in bytes. */
        const uint32_t CONFIG_ACK_ROAMING_LEN = 7U;
        /** @brief Length of the extended RPTC ACK payload sent by a master built before the version octet (flags 1, WACN
         *  3, System ID 2) in bytes; such a payload negotiates ROAMING protocol version 1. */
        const uint32_t CONFIG_ACK_ROAMING_V1_LEN = 6U;
        /** @brief RPTC ACK payload byte 0 flag: master supports unit call control (the unit service profile in the
         *  Serving Registration Response and the CALL_* sub-functions); meaningful only with CONFIG_ACK_ROAMING_CAPABLE. */
        const uint8_t CONFIG_ACK_UNIT_CALL = 0x20U;
        /** @brief Value of the RPTC p25Roaming "unitCall" member this build offers; any value of at least 1 offers unit
         *  call control. */
        const uint32_t ROAM_CONFIG_UNIT_CALL_VERSION = 1U;
        /** @brief RPTC ACK payload byte 0 flag: the master assigns the working unit IDs of this site's roaming units for
         *  the whole system (the WUID field of ROAM_SERVING_REG and ROAM_SERVING_REG_RSP); meaningful only with
         *  CONFIG_ACK_ROAMING_CAPABLE and CONFIG_ACK_UNIT_CALL, and set only toward a site host that offered it. */
        const uint8_t CONFIG_ACK_SYSTEM_WUID = 0x10U;
        /** @brief Value of the RPTC p25Roaming "systemWuid" member this build offers; any value of at least 1 offers to
         *  take system WUIDs from the master. */
        const uint32_t ROAM_CONFIG_SYSTEM_WUID_VERSION = 1U;
        /** @brief RPTC ACK payload byte 0 flag: the master runs the confirmed group call procedures (GRP_PTT_WAIT,
         *  GRP_CALL_MODIFY and the real RF resource state of a segment; the site host RF status and floor wait toward a
         *  host); meaningful only with CONFIG_ACK_ROAMING_CAPABLE and CONFIG_ACK_UNIT_CALL. */
        const uint8_t CONFIG_ACK_CONFIRMED_GROUP = 0x08U;
        /** @brief Value of the RPTC p25Roaming "groupCallConfirmed" member this build offers with unit call control; any
         *  value of at least 1 offers the confirmed group call procedures. */
        const uint32_t ROAM_CONFIG_CONFIRMED_GROUP_VERSION = 1U;
        /** @brief RPTC ACK payload byte 0 flag: the master writes and reads the talker SUID field (ROAM_TALKER_SUID_LEN) on
         *  this link; meaningful only with CONFIG_ACK_ROAMING_CAPABLE, and set only toward a peer whose RPTC
         *  configuration carried "p25TalkerSuid": true. */
        const uint8_t CONFIG_ACK_TALKER_SUID = 0x04U;
        /** @brief RPTC ACK payload byte 0 flag: the master writes and reads the group call permission bits of the
         *  SERVING_REG_RSP flags octet (ROAM_FLAG_GROUP_CALL_DENIED, ROAM_FLAG_EMERGENCY_GROUP_CALL_DENIED) on this link;
         *  meaningful only with CONFIG_ACK_ROAMING_CAPABLE, and set only toward a peer that offered it. */
        const uint8_t CONFIG_ACK_GROUP_CALL_PERMISSION = 0x02U;
        /** @brief Value of the RPTC p25Roaming "groupCallPermission" member this build offers with roaming; any value of
         *  at least 1 offers the group call permission bits. */
        const uint32_t ROAM_CONFIG_GROUP_CALL_PERMISSION_VERSION = 1U;
        /** @brief Value of the RPTC p25Roaming "wuidRanges" member this build offers with roaming; any value of at least 1
         *  asks the master for the roaming WUID ranges of its system (ROAM_HOST_WUID_RANGES). No ACK bit answers it: a
         *  master that does not send them leaves the host with its own configured range only. */
        const uint32_t ROAM_CONFIG_WUID_RANGES_VERSION = 1U;
        /** @brief Value of the "version" member of the RPTC p25Roaming "isgw" object this build writes; any value of at least
         *  1 offers the peer as an ISSI gateway for the remote systems the object lists. */
        const uint32_t ROAM_CONFIG_ISGW_VERSION = 1U;
        /** @brief RPTC ACK byte 0 flag: the master admits the peer as an ISSI gateway (set only with
         *  CONFIG_ACK_ROAMING_CAPABLE, and only for a peer that offered an "isgw" object). */
        const uint8_t CONFIG_ACK_ISGW = 0x01U;
        /** @brief Largest assignable working unit ID (TIA-102.AABD-B A.5.2.2 Table 18-5: assignable units $000001 -
         *  $FFFFFB); $FFFFFC and above are reserved addresses. */
        const uint32_t ROAM_MAX_WUID = 0xFFFFFBU;

        /** @brief QUERY_RSP interested value: the serving side still needs the SU registered (0 means it does not; no
         *  other value is defined). */
        const uint8_t ROAM_INTERESTED = 1U;

        /** @brief SERVING_REG_RSP flags bit 7: radio inhibited (BACA 3.8.2.15 u-radinhib). */
        const uint8_t ROAM_FLAG_RADIO_INHIBITED = 0x80U;
        /** @brief SERVING_REG_RSP flags bit 6: the SU may not initiate non-emergency group calls (BACA 3.8.2.4 u-gcall 0 or
         *  2); written only on a link that negotiated CONFIG_ACK_GROUP_CALL_PERMISSION, so clear means permitted. */
        const uint8_t ROAM_FLAG_GROUP_CALL_DENIED = 0x40U;
        /** @brief SERVING_REG_RSP flags bit 5: the SU may not initiate emergency group calls (BACA 3.8.2.4 u-gcall 0 or 1);
         *  written only on a link that negotiated CONFIG_ACK_GROUP_CALL_PERMISSION, so clear means permitted. */
        const uint8_t ROAM_FLAG_EMERGENCY_GROUP_CALL_DENIED = 0x20U;
        /** @brief Largest u-upri value (BACA 3.8.2.6); 0 means the home did not state a priority. */
        const uint8_t ROAM_MAX_UNIT_PRIORITY = 10U;

        // group service profile attribute presence bits (GRP_SERVING_REG_RSP bytes 18 - 19, BACA 3.8.1 Table 27); an
        //  absent attribute takes its BACA default
        /** @brief Group service profile presence bit: g-access (BACA 3.8.1.1). */
        const uint16_t ROAM_GSP_ACCESS = 0x0001U;
        /** @brief Group service profile presence bit: g-agroup (BACA 3.8.1.2). */
        const uint16_t ROAM_GSP_AGROUP = 0x0002U;
        /** @brief Group service profile presence bit: g-pri (BACA 3.8.1.3). */
        const uint16_t ROAM_GSP_PRIORITY = 0x0004U;
        /** @brief Group service profile presence bit: g-ecap (BACA 3.8.1.4). */
        const uint16_t ROAM_GSP_ECAP = 0x0008U;
        /** @brief Group service profile presence bit: g-eprempt (BACA 3.8.1.5). */
        const uint16_t ROAM_GSP_EPREEMPT = 0x0010U;
        /** @brief Group service profile presence bit: g-rfhangt (BACA 3.8.1.6). */
        const uint16_t ROAM_GSP_RFHANGT = 0x0020U;
        /** @brief Group service profile presence bit: g-ccsetupT (BACA 3.8.1.7). */
        const uint16_t ROAM_GSP_CCSETUPT = 0x0040U;
        /** @brief Group service profile presence bit: g-intmode (BACA 3.8.1.8). */
        const uint16_t ROAM_GSP_INTMODE = 0x0080U;
        /** @brief Group service profile presence bit: g-sec (BACA 3.8.1.9). */
        const uint16_t ROAM_GSP_SEC = 0x0100U;
        /** @brief Group service profile presence bit: g-ic (BACA 3.8.1.10). */
        const uint16_t ROAM_GSP_IC = 0x0200U;
        /** @brief Group service profile presence bit: g-icsecstart (BACA 3.8.1.11). */
        const uint16_t ROAM_GSP_ICSECSTART = 0x0400U;
        /** @brief Every defined group service profile presence bit; any other bit is malformed. */
        const uint16_t ROAM_GSP_ALL = 0x07FFU;

        /** @brief Lowest g-pri value (BACA 3.8.1.3). */
        const uint8_t ROAM_GSP_MIN_PRIORITY = 1U;
        /** @brief Highest g-pri value (BACA 3.8.1.3). */
        const uint8_t ROAM_GSP_MAX_PRIORITY = 10U;
        /** @brief Largest g-rfhangt and g-ccsetupT value, in tenths of seconds (BACA 3.8.1.6, 3.8.1.7). */
        const uint16_t ROAM_GSP_MAX_TIME = 32767U;
        /** @brief Largest g-intmode value: 2, always allowed (BACA 3.8.1.8). */
        const uint8_t ROAM_GSP_MAX_INTMODE = 2U;
        /** @brief g-sec value: clear mode calls only (BACA 3.8.1.9). */
        const uint8_t ROAM_GSP_SEC_CLEAR = 1U;
        /** @brief g-sec value: secure mode calls only (BACA 3.8.1.9). */
        const uint8_t ROAM_GSP_SEC_SECURE = 2U;
        /** @brief g-sec value: clear and secure mode calls; the default when absent (BACA 3.8.1.9). */
        const uint8_t ROAM_GSP_SEC_BOTH = 3U;

        /** @} */

        /**
         * @brief ROAMING result codes (TIA-102.BACA-B Annex A / 6 failure code values).
         * @ingroup network_core
         */
        namespace RoamResult {
            /** @brief Result Codes */
            enum E : uint8_t {
                SUCCESS = 0x00U,                        //!< Success
                MME_SU_REG_DISALLOWED = 0x18U,          //!< Serving system not permitted to serve the SU
                MME_SG_REG_DISALLOWED = 0x1AU,          //!< Serving system not authorized for the SG
                MME_MUST_CONFIRM_SU_PRESENCE = 0x1BU,   //!< Home requires a confirmed presence
                GEN_PROC_UNSUPPORTED = 0x1CU,           //!< Procedure not supported
                MME_SG_UNKNOWN = 0x21U,                 //!< SG not homed at the home, or of no interest at the serving
                MME_SU_UNKNOWN = 0x22U,                 //!< SU unknown at the home (also "Not Found")
                MME_SU_AUTHEN_REQUIRED = 0x2FU,         //!< SU authentication required
                MME_PROCESSING_HOME_QUERY = 0x55U,      //!< Provisional answer to a Home Query: the serving side is checking
                                                        //!<  (QUERY_RSP only; never final)
                MME_OBJ_NOT_REG_AT_SERV = 0x57U,        //!< Object not registered at the named serving RFSS
                DVM_RETRY_LATER = 0xE0U                 //!< DVM-local, not a TIA-102 value (BACA-B assigns no condition
                                                        //!<  code in $87 - $FE): the FNE is inside its start-up WUID
                                                        //!<  hold-off and cannot assign a new system WUID yet. Sent only
                                                        //!<  by an FNE to its own site host in SERVING_REG_RSP; never
                                                        //!<  relayed to or accepted from an FNE link
            };
        }

        /**
         * @brief Serving Registration presence values (BACA 5.5.1(1)).
         * @ingroup network_core
         */
        namespace RoamPresence {
            /** @brief Presence */
            enum E : uint8_t {
                NOT_CONFIRMED = 0U,                     //!< Presence not confirmed (timer refresh)
                CONFIRMED = 1U                          //!< Presence confirmed by an SU registration on air
            };
        }

        /**
         * @brief Serving Registration Response access values (BACA 3.8.2.1 u-access).
         * @ingroup network_core
         */
        namespace RoamAccess {
            /** @brief Access */
            enum E : uint8_t {
                NONE = 0U,                              //!< No access
                FULL = 1U,                              //!< Full access
                EMERGENCY_ONLY = 2U                     //!< Emergency access only
            };
        }

        /**
         * @brief Home Deregistration qualifier values (BACA 5.5.5).
         * @ingroup network_core
         */
        namespace RoamQualifier {
            /** @brief Qualifier */
            enum E : uint8_t {
                ROAMED = 0U,                            //!< The SU registered at another serving RFSS
                NON_ROAMED = 1U                         //!< The SU is no longer authorized (policy removal)
            };
        }

        /**
         * @brief Query type values (BACA 2.1.4.1.4).
         * @ingroup network_core
         */
        namespace RoamQueryType {
            /** @brief Query Type */
            enum E : uint8_t {
                NORMAL_HOME = 0U,                       //!< Normal Home query
                FORCED = 1U,                            //!< Forced query (serving host commands re-registration)
                CONFIRMED = 2U,                         //!< Confirmed query (an SU's presence is checked on air, answered
                                                        //!<  first with MME_PROCESSING_HOME_QUERY; an SG is answered from
                                                        //!<  the affiliation state)
                SERVING = 3U                            //!< Serving query (unsupported; never applies to an SG)
            };
        }

        /**
         * @brief Unit-to-unit call permission values (BACA 3.8.2.5 u-ucall; absent means none).
         * @ingroup network_core
         */
        namespace RoamUnitCall {
            /** @brief Unit-to-unit Call Permission */
            enum E : uint8_t {
                NONE = 0U,                              //!< No unit-to-unit call permission
                RECEIVE = 1U,                           //!< May receive unit-to-unit calls
                INITIATE = 2U,                          //!< May initiate unit-to-unit calls
                BOTH = 3U                               //!< May receive and initiate unit-to-unit calls
            };
        }

        /**
         * @brief Group call permission values (BACA 3.8.2.4 u-gcall; absent means both).
         * @ingroup network_core
         */
        namespace RoamGroupCall {
            /** @brief Group Call Permission */
            enum E : uint8_t {
                NONE = 0U,                              //!< No group call permission
                NON_EMERGENCY = 1U,                     //!< May initiate non-emergency group calls only
                EMERGENCY = 2U,                         //!< May initiate emergency group calls only
                BOTH = 3U                               //!< May initiate emergency and non-emergency group calls
            };
        }

        /**
         * @brief Availability check attribute values (BACA 3.8.2.13 u-availcheck; absent means both).
         * @ingroup network_core
         */
        namespace RoamAvailCheck {
            /** @brief Availability Check */
            enum E : uint8_t {
                AVAILABILITY_ONLY = 1U,                 //!< The SU supports only an availability check
                DIRECT_ONLY = 2U,                       //!< The SU supports only a direct call
                BOTH = 3U                               //!< The SU supports both
            };
        }

        /**
         * @brief Call set-up preference values (BACA 3.8.2.14 u-prefsetup; absent means availability check).
         * @ingroup network_core
         */
        namespace RoamPrefSetup {
            /** @brief Call Set-up Preference */
            enum E : uint8_t {
                AVAILABILITY_CHECK = 0U,                //!< The calling SU prefers an availability check of the called SU
                DIRECT = 1U                             //!< The calling SU prefers a direct call
            };
        }

        /**
         * @brief Registration status of a group homed in another system, as an FNE reports it to a site host in
         *  ROAM_HOST_GRP_AFFIL_RSP and ROAM_HOST_GRP_STATUS. Values 0 - 6 equal the FNE's group serving state.
         * @ingroup network_core
         */
        namespace RoamGroupStatus {
            /** @brief Group Status */
            enum E : uint8_t {
                REGISTERING = 0U,                       //!< The FNE's Serving Registration of the group is unanswered
                REGISTERED = 1U,                        //!< The group home accepted; the group service profile is valid
                UNREACHABLE = 2U,                       //!< No answer or no link toward the group home, or the registration
                                                        //!<  lapsed; the FNE retries no sooner than RetryTime
                DISALLOWED = 3U,                        //!< The group home answered MME_SG_REG_DISALLOWED
                UNKNOWN = 4U,                           //!< The group home answered MME_SG_UNKNOWN
                UNSUPPORTED = 5U,                       //!< The group home, or a link toward it, has no group mobility
                HOME_DEREGISTERED = 6U,                 //!< The group home deregistered the group
                REJECTED = 7U                           //!< The FNE did not take the report (a group of this system, or an
                                                        //!<  invalid group or unit)
            };
        }

        /**
         * @brief ISSI gateway roles (ROAM_ISGW_ROLE and ROAM_ISGW_STATUS).
         * @ingroup network_core
         */
        namespace RoamIsgwRole {
            /** @brief ISSI Gateway Role */
            enum E : uint8_t {
                STANDBY = 0U,                           //!< Logged in to the home; sends and answers no ISSI traffic
                ACTIVE = 1U                             //!< The one gateway of the set that serves the remote systems
            };
        }

        /**
         * @brief ROAMING decode status.
         * @ingroup network_core
         */
        namespace RoamDecode {
            /** @brief Decode Status */
            enum E : uint8_t {
                OK = 0U,                                //!< Decoded
                MALFORMED_LENGTH = 1U,                  //!< Length does not match the sub-function
                BAD_VERSION = 2U,                       //!< Version is not one this build implements (ROAM_MIN_VERSION -
                                                        //!<  ROAM_VERSION)
                OUT_OF_RANGE = 3U,                      //!< WACN ID, System ID, access or flags out of range
                UNKNOWN_SUBFUNC = 4U                    //!< Sub-function is not a known ROAMING sub-function
            };
        }

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief P25 Subscriber Unit ID: WACN ID, System ID and Unit ID (TIA-102.BACA-B 2.1.3.1.1).
         * @ingroup network_core
         */
        struct DVM_COMMON_API SUID {
            uint32_t netId = 0U;                        //!< WACN ID (20-bit).
            uint32_t sysId = 0U;                        //!< System ID (12-bit).
            uint32_t unitId = 0U;                       //!< Unit ID (24-bit).

            /**
             * @brief Packs the SUID into its 64-bit table key, (WACN << 36) | (SysID << 24) | UnitID.
             * @returns uint64_t Packed SUID.
             */
            uint64_t pack() const;
            /**
             * @brief Unpacks a 64-bit SUID table key.
             * @param key Packed SUID.
             * @returns SUID Unpacked SUID.
             */
            static SUID unpack(uint64_t key);
            /**
             * @brief Checks the WACN ID, System ID and Unit ID ranges.
             * @returns bool True if every field fits its width; otherwise, false.
             */
            bool valid() const;
            /**
             * @brief Compares two SUIDs.
             * @param other SUID to compare.
             * @returns bool True if all fields are equal; otherwise, false.
             */
            bool operator==(const SUID& other) const;
            /**
             * @brief Checks the WACN ID and System ID ranges.
             * @param netId WACN ID.
             * @param sysId System ID.
             * @returns bool True if the WACN ID is at most $FFFFF and the System ID at most $FFF; otherwise, false.
             */
            static bool validSystem(uint32_t netId, uint32_t sysId);
            /**
             * @brief Checks that a WACN ID and System ID are both assigned (nonzero) and within range.
             * @param netId WACN ID.
             * @param sysId System ID.
             * @returns bool True if neither is zero and both pass validSystem(); otherwise, false.
             */
            static bool validIdentity(uint32_t netId, uint32_t sysId);
            /**
             * @brief Packs a WACN ID and System ID into a 32-bit system table key.
             * @param netId WACN ID.
             * @param sysId System ID.
             * @returns uint32_t (WACN << 12) | SysID.
             */
            static uint32_t systemKey(uint32_t netId, uint32_t sysId);
        };

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Identity of an RFSS: WACN ID, System ID and RFSS ID (TIA-102.BACA-B 3.4.1.1).
         * @ingroup network_core
         */
        struct DVM_COMMON_API RfssIdentity {
            uint32_t netId = 0U;                        //!< WACN ID (20-bit).
            uint32_t sysId = 0U;                        //!< System ID (12-bit).
            uint8_t rfssId = 0U;                        //!< RFSS ID.

            /**
             * @brief Checks the WACN ID and System ID ranges.
             * @returns bool True if both fit their widths; otherwise, false.
             */
            bool valid() const;
            /**
             * @brief Compares two RFSS identities.
             * @param other RFSS identity to compare.
             * @returns bool True if all fields are equal; otherwise, false.
             */
            bool operator==(const RfssIdentity& other) const;
        };

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief P25 Subscriber Group ID: WACN ID, System ID and Group ID (TIA-102.BACA-B 1.4, 2.1.3.1.2).
         * @ingroup network_core
         */
        struct DVM_COMMON_API SGID {
            uint32_t netId = 0U;                        //!< WACN ID (20-bit).
            uint32_t sysId = 0U;                        //!< System ID (12-bit).
            uint32_t groupId = 0U;                      //!< Group ID (16-bit).

            /**
             * @brief Packs the SGID into its 48-bit table key, (WACN << 28) | (SysID << 16) | GroupID.
             * @returns uint64_t Packed SGID.
             */
            uint64_t pack() const;
            /**
             * @brief Unpacks a 48-bit SGID table key.
             * @param key Packed SGID.
             * @returns SGID Unpacked SGID.
             */
            static SGID unpack(uint64_t key);
            /**
             * @brief Checks the WACN ID, System ID and Group ID ranges.
             * @returns bool True if every field fits its width; otherwise, false.
             */
            bool valid() const;
            /**
             * @brief Compares two SGIDs.
             * @param other SGID to compare.
             * @returns bool True if all fields are equal; otherwise, false.
             */
            bool operator==(const SGID& other) const;
        };

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Group service profile returned by a group home with a successful Serving Registration
         *  (TIA-102.BACA-B 3.8.1, Table 27). Each attribute is valid whether present or not: an absent attribute holds
         *  its BACA default, except g-pri (no default; 0 when absent) and g-agroup (no announcement group).
         * @ingroup network_core
         */
        struct DVM_COMMON_API GroupServiceProfile {
            uint16_t present = 0U;                      //!< Presence bits of the attributes the home sent (ROAM_GSP_*).
            uint8_t access = 1U;                        //!< g-access: 1 non-emergency calls may be placed, 0 they may not.
            SGID announcementGroup;                     //!< g-agroup: announcement group SGID (valid only when present).
            uint8_t priority = 0U;                      //!< g-pri: 1 (lowest) - 10 (highest); 0 when absent (local policy).
            uint8_t emergencyCapable = 1U;              //!< g-ecap: 1 emergency calls allowed, 0 not allowed.
            uint8_t emergencyPreemption = 0U;           //!< g-eprempt: 1 ruthless, 0 non-ruthless preemption.
            uint16_t rfHangTime = 0U;                   //!< g-rfhangt: RF hang time in tenths of seconds (0 = transmission trunked).
            uint16_t ccSetupTime = 0U;                  //!< g-ccsetupT: 0 unconfirmed; 1 - 32766 confirmed with setup time in
                                                        //!<  tenths of seconds; 32767 confirmed, infinite.
            uint8_t interruptMode = 0U;                 //!< g-intmode: 0 never, 1 by SU priority, 2 always.
            uint8_t security = ROAM_GSP_SEC_BOTH;       //!< g-sec: 1 clear only, 2 secure only, 3 both.
            uint8_t interconnect = 0U;                  //!< g-ic: 1 PSTN sourced calls allowed, 0 not allowed.
            uint8_t interconnectSecure = 0U;            //!< g-icsecstart: 1 interconnect calls start secure, 0 clear.

            /**
             * @brief Checks whether the home sent an attribute.
             * @param attribute Presence bit (ROAM_GSP_*).
             * @returns bool True if present; otherwise, false.
             */
            bool has(uint16_t attribute) const { return (present & attribute) != 0U; }
            /**
             * @brief Checks the presence bits and the range of every present attribute.
             * @returns bool True if only defined presence bits are set and every present attribute is in range;
             *  otherwise, false.
             */
            bool valid() const;
        };

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Unit-to-unit part of the user service profile a home RFSS gives with a successful Serving Registration
         *  (BACA 3.8.2). Default values are BACA's values for absent attributes.
         * @ingroup network_core
         */
        struct DVM_COMMON_API UnitProfile {
            uint8_t unitCall = RoamUnitCall::NONE;      //!< u-ucall (RoamUnitCall::E).
            uint8_t priority = 0U;                      //!< u-upri 1 - 10; 0 when not stated (serving local policy).
            bool fullDuplex = false;                    //!< u-dup: true for a full duplex SU.
            bool secure = false;                        //!< u-sec: true for an SU capable of secure operation.
            uint8_t availCheck = RoamAvailCheck::BOTH;  //!< u-availcheck (RoamAvailCheck::E).
            uint8_t prefSetup = RoamPrefSetup::AVAILABILITY_CHECK; //!< u-prefsetup (RoamPrefSetup::E).
            uint8_t groupCall = RoamGroupCall::BOTH;    //!< u-gcall (RoamGroupCall::E) a home states for its unit. It is
                                                        //!<  not one of the profile octets: it travels as the group call
                                                        //!<  permission bits of the SERVING_REG_RSP flags octet (see
                                                        //!<  P25Roaming::groupCallFlags()), so a decoded profile holds BOTH.

            /**
             * @brief Checks every attribute against its range.
             * @returns bool True if every attribute is in range; otherwise, false.
             */
            bool valid() const;
            /**
             * @brief Compares two profiles.
             * @param other Profile to compare.
             * @returns bool True if all attributes are equal; otherwise, false.
             */
            bool operator==(const UnitProfile& other) const;
        };

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Decoded ROAMING mobility message. Fields that a sub-function does not carry are ignored.
         * @ingroup network_core
         */
        struct DVM_COMMON_API RoamingMessage {
            uint8_t subFunc = 0U;                       //!< ROAMING sub-function (NET_SUBFUNC::ROAM_*).
            uint8_t version = ROAM_VERSION;             //!< Message version.
            uint8_t hopCount = ROAM_DEFAULT_HOP_COUNT;  //!< Remaining FNE hops.
            uint32_t txnId = 0U;                        //!< Transaction ID chosen by the request originator.
            SUID suid;                                  //!< Subject SUID (unit mobility sub-functions).
            SGID sgid;                                  //!< Subject SGID (group mobility sub-functions); in a successful
                                                        //!<  HOST_WUID_QUERY_RSP the group homed in another system the bound
                                                        //!<  unit is affiliated to at its site (Group ID 0 for none).
            GroupServiceProfile profile;                //!< Group service profile (GRP_SERVING_REG_RSP).
            RfssIdentity serving;                       //!< Serving RFSS identity (SERVING_REG, SERVING_DEREG, GRP_SERVING_REG,
                                                        //!<  GRP_SERVING_DEREG, and the addressed serving RFSS of GRP_HOME_DEREG
                                                        //!<  and GRP_QUERY).
            uint8_t presence = 0U;                      //!< Presence (RoamPresence::E).
            uint8_t result = 0U;                        //!< Result code (RoamResult::E).
            uint32_t expires = 0U;                      //!< Home registration lifetime in seconds.
            uint8_t access = 0U;                        //!< Access (RoamAccess::E).
            uint8_t flags = 0U;                         //!< Service flags (ROAM_FLAG_RADIO_INHIBITED,
                                                        //!<  ROAM_FLAG_GROUP_CALL_DENIED,
                                                        //!<  ROAM_FLAG_EMERGENCY_GROUP_CALL_DENIED).
            uint8_t qualifier = 0U;                     //!< Home Deregistration qualifier (RoamQualifier::E).
            uint8_t queryType = 0U;                     //!< Query type (RoamQueryType::E).
            uint8_t interested = 0U;                    //!< 1 if the serving side still needs the SU registered.
            uint8_t rejectedSubFunc = 0U;               //!< Rejected request sub-function (ROAM_GEN_RSP).
            bool hasUnitProfile = false;                //!< Flag indicating a successful SERVING_REG_RSP carries the
                                                        //!<  unit service profile (27-byte form).
            UnitProfile unitProfile;                    //!< Unit service profile (SERVING_REG_RSP with hasUnitProfile).
            bool hasWuid = false;                       //!< Flag indicating a SERVING_REG, or a successful SERVING_REG_RSP,
                                                        //!<  carries the system WUID field (site host to its own FNE only,
                                                        //!<  on a link that negotiated system WUIDs).
            uint32_t wuid = 0U;                         //!< System WUID (with hasWuid): in a SERVING_REG the WUID the host
                                                        //!<  holds for the unit, in a SERVING_REG_RSP the WUID the FNE
                                                        //!<  assigned; 0 for none (0 - ROAM_MAX_WUID). A HOST_WUID_QUERY and
                                                        //!<  its response always carry the WUID asked about (1 -
                                                        //!<  ROAM_MAX_WUID) without hasWuid.
            uint8_t groupStatus = 0U;                 //!< Group status (RoamGroupStatus::E; HOST_GRP_AFFIL_RSP and
                                                        //!<  HOST_GRP_STATUS, which also carry profile).
        };

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief One SUID announcement entry; talkgroup is used only by GRP_AFFIL_SUID and AFFILS_SUID.
         * @ingroup network_core
         */
        struct DVM_COMMON_API SuidAnnouncement {
            SUID suid;                                  //!< Foreign SU.
            uint32_t talkgroup = 0U;                    //!< Local talkgroup ID.
        };

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief P25 identity a peer offered in its RPTC p25Roaming object.
         * @ingroup network_core
         */
        struct DVM_COMMON_API RoamingPeerConfig {
            uint32_t netId = 0U;                        //!< Peer WACN ID.
            uint32_t sysId = 0U;                        //!< Peer System ID.
            uint8_t rfssId = 0U;                        //!< Peer RFSS ID (0 for a downstream FNE).
            bool roaming = true;                        //!< Flag indicating the peer offers P25 roaming; false when the
                                                        //!<  identity is offered for the login identity check only.
            bool unitCall = false;                      //!< Flag indicating the peer offers unit call control.
            uint8_t version = ROAM_VERSION;             //!< ROAMING protocol version the link uses: the lower of the peer's
                                                        //!<  offered version and ROAM_VERSION.
            bool systemWuid = false;                    //!< Flag indicating the peer offers to take system WUIDs from the
                                                        //!<  master (offered with roaming and unit call control only).
            uint32_t wuidStart = 0U;                    //!< First WUID of the peer's own roaming WUID pool (with systemWuid).
            uint32_t wuidEnd = 0U;                      //!< Last WUID of the peer's own roaming WUID pool (with systemWuid).
            bool confirmedGroup = false;                //!< Flag indicating the peer offers the confirmed group call
                                                        //!<  procedures (offered with roaming and unit call control only).
            bool groupCallPermission = false;           //!< Flag indicating the peer offers the group call permission
                                                        //!<  bits of the SERVING_REG_RSP flags octet (offered with roaming).
            bool wuidRanges = false;                    //!< Flag indicating the peer takes the roaming WUID ranges of the
                                                        //!<  master's system (ROAM_HOST_WUID_RANGES; offered with roaming).
            bool isgw = false;                          //!< Flag indicating the peer offers itself as an ISSI gateway
                                                        //!<  (offered with roaming).
            std::vector<RfssIdentity> isgwSystems;      //!< Remote systems the ISSI gateway serves (WACN ID and System ID;
                                                        //!<  RFSS ID 0), in offered order; empty unless isgw.
        };

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Inclusive range of roaming working unit IDs carried by ROAM_HOST_WUID_RANGES.
         * @ingroup network_core
         */
        struct DVM_COMMON_API WuidRange {
            uint32_t start = 0U;                        //!< First WUID of the range (1 - ROAM_MAX_WUID).
            uint32_t end = 0U;                          //!< Last WUID of the range (start - ROAM_MAX_WUID).

            /**
             * @brief Determines whether the range is assignable: 0 < start <= end <= ROAM_MAX_WUID.
             * @returns bool True if the range is valid; otherwise, false.
             */
            bool valid() const { return start != 0U && start <= end && end <= ROAM_MAX_WUID; }
            /**
             * @brief Compares two ranges.
             * @param other Range to compare with.
             * @returns bool True if both ranges name the same first and last WUID; otherwise, false.
             */
            bool operator==(const WuidRange& other) const { return start == other.start && end == other.end; }
        };

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief ROAMING message carried between a home FNE and an ISSI gateway for one remote system
         *  (ROAM_ISGW_ENVELOPE).
         * @ingroup network_core
         */
        struct DVM_COMMON_API IsgwEnvelope {
            uint32_t epoch = 0U;                        //!< Election epoch the sender holds (non-zero).
            uint32_t netId = 0U;                        //!< WACN ID of the remote system the message concerns.
            uint32_t sysId = 0U;                        //!< System ID of the remote system the message concerns.
            uint8_t subFunc = 0U;                       //!< ROAMING sub-function of the carried message (never an ISGW
                                                        //!<  sub-function).
            std::vector<uint8_t> message;               //!< Carried ROAMING message, its common header first
                                                        //!<  (ROAM_HEADER_LEN - ROAM_ISGW_INNER_MAX_LEN bytes).
        };

        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Encodes and decodes the DVM P25 roaming wire formats. Decoders are bounded:
         *  every length is checked before any field is read, and outputs are written only on success.
         * @ingroup network_core
         */
        class DVM_COMMON_API P25Roaming {
        public:
            /**
             * @brief Gets the exact length of a ROAMING message (for SERVING_REG_RSP, the form without the unit
             *  service profile).
             * @param subFunc ROAMING sub-function.
             * @returns uint32_t Length in bytes, or 0 for an unknown sub-function.
             */
            static uint32_t messageLength(uint8_t subFunc);
            /**
             * @brief Classifies a ROAMING sub-function; even codes are requests, odd codes are responses.
             * @param subFunc ROAMING sub-function.
             * @returns bool True for a request; otherwise, false.
             */
            static bool isRequest(uint8_t subFunc);
            /**
             * @brief Classifies a ROAMING sub-function as group mobility (subject is an SGID).
             * @param subFunc ROAMING sub-function.
             * @returns bool True for ROAM_GRP_* sub-functions; otherwise, false.
             */
            static bool isGroup(uint8_t subFunc);
            /**
             * @brief Gets the request sub-function a general response rejects: a GEN_RSP names it in byte 6.
             * @param subFunc ROAMING sub-function of the received message.
             * @param[in] data Message bytes.
             * @param length Message length in bytes.
             * @param[out] rejected Rejected request sub-function; written only on success.
             * @returns bool True if the message is a complete GEN_RSP; otherwise, false.
             */
            static bool rejectedSubFunc(uint8_t subFunc, const uint8_t* data, uint32_t length, uint8_t& rejected);
            /**
             * @brief Classifies a ROAMING sub-function as a site host's group mobility exchange with its own FNE (subject is
             *  an SGID; never relayed between FNEs).
             * @param subFunc ROAMING sub-function.
             * @returns bool True for ROAM_HOST_GRP_* sub-functions; otherwise, false.
             */
            static bool isHostGroup(uint8_t subFunc);
            /**
             * @brief Classifies a ROAMING sub-function as a site host's WUID binding exchange with its own FNE (subject is
             *  a system WUID; sent only on a link that negotiated system WUIDs, never relayed between FNEs).
             * @param subFunc ROAMING sub-function.
             * @returns bool True for ROAM_HOST_WUID_QUERY and ROAM_HOST_WUID_QUERY_RSP; otherwise, false.
             */
            static bool isHostWuid(uint8_t subFunc);
            /**
             * @brief Classifies a ROAMING sub-function as an exchange between a home FNE and an ISSI gateway (sent only on a
             *  link the home admitted as a gateway, never relayed between FNEs).
             * @param subFunc ROAMING sub-function.
             * @returns bool True for ROAM_ISGW_ROLE, ROAM_ISGW_STATUS and ROAM_ISGW_ENVELOPE; otherwise, false.
             */
            static bool isIsgw(uint8_t subFunc);
            /**
             * @brief Encodes a ROAMING message. A SERVING_REG_RSP with hasUnitProfile set is written in its 27-byte form;
             *  a SERVING_REG with hasWuid set in its 24-byte form, and a SERVING_REG_RSP with hasWuid set in its 24-byte
             *  (no profile) or 30-byte (with profile) form.
             * @param msg Message to encode.
             * @param[out] buffer Output buffer.
             * @param bufferLen Output buffer length in bytes.
             * @returns uint32_t Bytes written, or 0 for an unknown sub-function, out-of-range field, a profile or WUID on a
             *  failure response, a WUID above ROAM_MAX_WUID, or a short buffer.
             */
            static uint32_t encode(const RoamingMessage& msg, uint8_t* buffer, uint32_t bufferLen);
            /**
             * @brief Decodes a ROAMING message.
             * @param subFunc ROAMING sub-function from the FNE header.
             * @param[in] data Message bytes.
             * @param length Available length in bytes; must equal messageLength(subFunc), or for SERVING_REG
             *  MSG_ROAM_SERVING_REG_WUID_LEN, or for SERVING_REG_RSP MSG_ROAM_SERVING_REG_RSP_PROFILE_LEN (a successful
             *  response carrying the unit service profile), MSG_ROAM_SERVING_REG_RSP_WUID_LEN or
             *  MSG_ROAM_SERVING_REG_RSP_PROFILE_WUID_LEN (a successful response carrying the system WUID).
             * @param[out] msg Decoded message; written only when the result is RoamDecode::OK.
             * @returns RoamDecode::E Decode status.
             */
            static RoamDecode::E decode(uint8_t subFunc, const uint8_t* data, uint32_t length, RoamingMessage& msg);
            /**
             * @brief Decodes only the ROAMING common header (used to answer an unknown request).
             * @param[in] data Message bytes.
             * @param length Available length in bytes; at least ROAM_HEADER_LEN.
             * @param[out] version Message version.
             * @param[out] hopCount Hop count.
             * @param[out] txnId Transaction ID.
             * @returns RoamDecode::E RoamDecode::OK or RoamDecode::MALFORMED_LENGTH.
             */
            static RoamDecode::E decodeHeader(const uint8_t* data, uint32_t length, uint8_t& version, uint8_t& hopCount, uint32_t& txnId);

            /**
             * @brief Gets the exact length of a single SUID announcement.
             * @param subFunc Announcement sub-function.
             * @returns uint32_t 8 or 11, or 0 if the sub-function is not a single SUID form.
             */
            static uint32_t announcementLength(uint8_t subFunc);
            /**
             * @brief Gets the entry size of a bulk SUID announcement.
             * @param subFunc Announcement sub-function.
             * @returns uint32_t 8 (UNIT_REGS_SUID) or 11 (AFFILS_SUID), or 0 otherwise.
             */
            static uint32_t bulkEntryLength(uint8_t subFunc);
            /**
             * @brief Encodes a single SUID announcement.
             * @param subFunc Announcement sub-function.
             * @param entry Announcement entry.
             * @param[out] buffer Output buffer.
             * @param bufferLen Output buffer length in bytes.
             * @returns uint32_t Bytes written, or 0 on an unknown form, out-of-range field or short buffer.
             */
            static uint32_t encodeSuidAnnouncement(uint8_t subFunc, const SuidAnnouncement& entry, uint8_t* buffer, uint32_t bufferLen);
            /**
             * @brief Decodes a single SUID announcement.
             * @param subFunc Announcement sub-function.
             * @param[in] data Announcement bytes.
             * @param length Available length in bytes; must equal announcementLength(subFunc).
             * @param[out] entry Decoded entry; written only on success.
             * @returns bool True if decoded; otherwise, false.
             */
            static bool decodeSuidAnnouncement(uint8_t subFunc, const uint8_t* data, uint32_t length, SuidAnnouncement& entry);
            /**
             * @brief Encodes a bulk SUID announcement (count, then entries).
             * @param subFunc ANNC_SUBFUNC_UNIT_REGS_SUID or ANNC_SUBFUNC_AFFILS_SUID.
             * @param entries Entries to encode.
             * @returns std::vector<uint8_t> Encoded payload, or empty on an unknown form, out-of-range entry or oversize payload.
             */
            static std::vector<uint8_t> encodeSuidBulk(uint8_t subFunc, const std::vector<SuidAnnouncement>& entries);
            /**
             * @brief Decodes a bulk SUID announcement; the count is validated against the length before any entry is read.
             * @param subFunc ANNC_SUBFUNC_UNIT_REGS_SUID or ANNC_SUBFUNC_AFFILS_SUID.
             * @param[in] data Announcement bytes.
             * @param length Available length in bytes.
             * @param[out] entries Decoded entries; written only on success.
             * @returns bool True if decoded; otherwise, false.
             */
            static bool decodeSuidBulk(uint8_t subFunc, const uint8_t* data, uint32_t length, std::vector<SuidAnnouncement>& entries);
            /**
             * @brief Builds the RPTC p25Roaming JSON object.
             * @param netId WACN ID.
             * @param sysId System ID.
             * @param rfssId RFSS ID (0 for a downstream FNE).
             * @param roaming Flag indicating the peer offers P25 roaming; when false the object carries
             *  "roaming": false and offers the identity for the login identity check only. When true the object also
             *  carries "groupCallPermission": 1, as this build always reads the group call permission bits.
             * @param unitCall Flag indicating the peer offers unit call control; adds "unitCall": 1 and
             *  "groupCallConfirmed": 1 when roaming is offered.
             * @param systemWuid Flag indicating the peer offers to take system WUIDs from the master; adds "systemWuid": 1,
             *  "wuidStart" and "wuidEnd" when roaming and unit call control are offered.
             * @param wuidStart First WUID of the peer's own roaming WUID pool (with systemWuid).
             * @param wuidEnd Last WUID of the peer's own roaming WUID pool (with systemWuid).
             * @param wuidRanges Flag indicating the peer takes the roaming WUID ranges of the master's system; adds
             *  "wuidRanges": 1 when roaming is offered.
             * @param isgwSystems Remote systems the peer serves as an ISSI gateway; when roaming is offered and the list is
             *  not empty, adds "isgw": { "version": 1, "systems": [ { "netId", "sysId" }, ... ] }.
             * @returns json::object p25Roaming object.
             */
            static json::object buildConfig(uint32_t netId, uint32_t sysId, uint8_t rfssId, bool roaming = true, bool unitCall = false,
                bool systemWuid = false, uint32_t wuidStart = 0U, uint32_t wuidEnd = 0U, bool wuidRanges = false,
                const std::vector<RfssIdentity>& isgwSystems = std::vector<RfssIdentity>());
            /**
             * @brief Parses the RPTC p25Roaming object; a missing object or a version below ROAM_MIN_VERSION means not
             *  capable.
             * @param config RPTC configuration JSON.
             * @param[out] peer Offered identity; written only on success. Its version is the lower of the offered version
             *  and ROAM_VERSION.
             * @returns bool True if an object of version ROAM_MIN_VERSION or later with non-zero, in-range identity was
             *  found; otherwise, false. An absent "roaming" member means the peer offers roaming; a present one must be a
             *  boolean. An absent "unitCall" member means no unit call control; a present one must be a number, and any
             *  value of at least ROAM_CONFIG_UNIT_CALL_VERSION offers it (the link uses the one version this build has).
             *  The "systemWuid", "wuidStart" and "wuidEnd" members follow the same rule: absent means none, present must
             *  be a number; systemWuid offers system WUIDs only with roaming, unit call control and a pool both given.
             *  "groupCallConfirmed" follows the same rule and is an offer only with roaming and unit call control.
             *  "groupCallPermission" and "wuidRanges" follow the same rule and are an offer only with roaming.
             *  An absent "isgw" member offers no ISSI gateway; a present one must be an object whose "version" is a number
             *  and whose "systems" is an array of 1 - ROAM_ISGW_MAX_SYSTEMS objects, each with a "netId" and "sysId"
             *  naming a valid system outside BEE00 - BEEFF, no two alike and none the peer's own. It is an offer only
             *  with roaming and a version of at least ROAM_CONFIG_ISGW_VERSION.
             */
            static bool parseConfig(const json::object& config, RoamingPeerConfig& peer);
            /**
             * @brief Encodes ROAM_HOST_WUID_RANGES: the roaming WUID ranges an FNE knows for its system, sent to its own site
             *  host. No ranges is a valid message (it withdraws the ranges sent before).
             * @param version ROAMING protocol version negotiated for the link.
             * @param ranges Ranges to carry, in order (at most ROAM_HOST_WUID_RANGES_MAX, each valid()).
             * @param[out] buffer Output buffer.
             * @param bufferLen Output buffer length in bytes.
             * @returns uint32_t Bytes written (MSG_ROAM_HOST_WUID_RANGES_HDR_LEN plus ROAM_HOST_WUID_RANGE_LEN per range), or
             *  0 for an unknown version, too many ranges, an invalid range or a short buffer.
             */
            static uint32_t encodeHostWuidRanges(uint8_t version, const std::vector<WuidRange>& ranges, uint8_t* buffer, uint32_t bufferLen);
            /**
             * @brief Decodes ROAM_HOST_WUID_RANGES.
             * @param[in] data Message bytes.
             * @param length Available length in bytes; must equal MSG_ROAM_HOST_WUID_RANGES_HDR_LEN plus
             *  ROAM_HOST_WUID_RANGE_LEN for each range the count octet names.
             * @param[out] ranges Decoded ranges; written only when the result is RoamDecode::OK.
             * @returns RoamDecode::E RoamDecode::OK; MALFORMED_LENGTH for a truncated, padded or over-long message;
             *  BAD_VERSION; or OUT_OF_RANGE for a count above ROAM_HOST_WUID_RANGES_MAX or a range that is not valid().
             */
            static RoamDecode::E decodeHostWuidRanges(const uint8_t* data, uint32_t length, std::vector<WuidRange>& ranges);
            /**
             * @brief Sorts ranges by first WUID and joins those that overlap or adjoin, dropping invalid ones.
             * @param ranges Ranges in any order.
             * @returns std::vector<WuidRange> Disjoint, non-adjoining valid ranges in ascending order.
             */
            static std::vector<WuidRange> mergeWuidRanges(std::vector<WuidRange> ranges);
            /**
             * @brief Encodes ROAM_ISGW_ROLE: the role the home FNE gives an ISSI gateway for an election epoch.
             * @param version ROAMING protocol version negotiated for the link.
             * @param role Role (RoamIsgwRole::E).
             * @param epoch Election epoch (non-zero); every change of the active gateway takes a new one.
             * @param[out] buffer Output buffer.
             * @param bufferLen Output buffer length in bytes.
             * @returns uint32_t MSG_ROAM_ISGW_ROLE_LEN, or 0 for an unknown version or role, epoch 0 or a short buffer.
             */
            static uint32_t encodeIsgwRole(uint8_t version, uint8_t role, uint32_t epoch, uint8_t* buffer, uint32_t bufferLen);
            /**
             * @brief Decodes ROAM_ISGW_ROLE.
             * @param[in] data Message bytes.
             * @param length Available length in bytes; must equal MSG_ROAM_ISGW_ROLE_LEN.
             * @param[out] role Role (RoamIsgwRole::E); written only when the result is RoamDecode::OK.
             * @param[out] epoch Election epoch; written only when the result is RoamDecode::OK.
             * @returns RoamDecode::E RoamDecode::OK; MALFORMED_LENGTH; BAD_VERSION; or OUT_OF_RANGE for an undefined role
             *  or epoch 0.
             */
            static RoamDecode::E decodeIsgwRole(const uint8_t* data, uint32_t length, uint8_t& role, uint32_t& epoch);
            /**
             * @brief Encodes ROAM_ISGW_STATUS: an ISSI gateway's readiness and the role and epoch it holds, sent at login, on
             *  every change, and in answer to every ROAM_ISGW_ROLE.
             * @param version ROAMING protocol version negotiated for the link.
             * @param ready Flag indicating the gateway is ready to serve.
             * @param role Role the gateway holds (RoamIsgwRole::E).
             * @param epoch Election epoch of that role; 0 before the gateway has been given one, when the role must be
             *  RoamIsgwRole::STANDBY.
             * @param[out] buffer Output buffer.
             * @param bufferLen Output buffer length in bytes.
             * @returns uint32_t MSG_ROAM_ISGW_STATUS_LEN, or 0 for an unknown version or role, an active role without an
             *  epoch, or a short buffer.
             */
            static uint32_t encodeIsgwStatus(uint8_t version, bool ready, uint8_t role, uint32_t epoch, uint8_t* buffer, uint32_t bufferLen);
            /**
             * @brief Decodes ROAM_ISGW_STATUS.
             * @param[in] data Message bytes.
             * @param length Available length in bytes; must equal MSG_ROAM_ISGW_STATUS_LEN.
             * @param[out] ready Flag indicating the gateway is ready to serve; written only when the result is
             *  RoamDecode::OK.
             * @param[out] role Role held (RoamIsgwRole::E); written only when the result is RoamDecode::OK.
             * @param[out] epoch Epoch held; written only when the result is RoamDecode::OK.
             * @returns RoamDecode::E RoamDecode::OK; MALFORMED_LENGTH; BAD_VERSION; or OUT_OF_RANGE for an undefined role
             *  or an active role with epoch 0.
             */
            static RoamDecode::E decodeIsgwStatus(const uint8_t* data, uint32_t length, bool& ready, uint8_t& role, uint32_t& epoch);
            /**
             * @brief Encodes ROAM_ISGW_ENVELOPE around a ROAMING message for one remote system.
             * @param version ROAMING protocol version negotiated for the link.
             * @param envelope Envelope: a non-zero epoch, a remote system with a valid identity outside BEE00 - BEEFF, and a
             *  carried message of ROAM_HEADER_LEN - ROAM_ISGW_INNER_MAX_LEN bytes whose sub-function is not an ISGW one.
             * @param[out] buffer Output buffer.
             * @param bufferLen Output buffer length in bytes.
             * @returns uint32_t Bytes written (MSG_ROAM_ISGW_ENVELOPE_HDR_LEN plus the carried message), or 0 for an unknown
             *  version, an envelope that breaks a rule above, or a short buffer.
             */
            static uint32_t encodeIsgwEnvelope(uint8_t version, const IsgwEnvelope& envelope, uint8_t* buffer, uint32_t bufferLen);
            /**
             * @brief Decodes ROAM_ISGW_ENVELOPE. The carried message is copied as received; its own decoder checks it.
             * @param[in] data Message bytes.
             * @param length Available length in bytes: MSG_ROAM_ISGW_ENVELOPE_HDR_LEN plus ROAM_HEADER_LEN -
             *  ROAM_ISGW_INNER_MAX_LEN.
             * @param[out] envelope Envelope; written only when the result is RoamDecode::OK.
             * @returns RoamDecode::E RoamDecode::OK; MALFORMED_LENGTH for a carried message too short or too long;
             *  BAD_VERSION; OUT_OF_RANGE for epoch 0 or a remote system that is invalid or in BEE00 - BEEFF; or
             *  UNKNOWN_SUBFUNC for a carried ISGW sub-function.
             */
            static RoamDecode::E decodeIsgwEnvelope(const uint8_t* data, uint32_t length, IsgwEnvelope& envelope);
            /**
             * @brief Encodes the RPTC ACK payload.
             * @param[out] payload Output buffer (payload byte 0 is packet byte 6).
             * @param payloadLen Output buffer length in bytes.
             * @param capable Flag indicating the master answers P25 roaming capable.
             * @param netId Master WACN ID.
             * @param sysId Master System ID.
             * @param unitCall Flag indicating the master supports unit call control (sets CONFIG_ACK_UNIT_CALL when capable).
             * @param version ROAMING protocol version negotiated for the link (ROAM_MIN_VERSION - ROAM_VERSION), written as
             *  payload byte 6 when capable.
             * @param systemWuid Flag indicating the master assigns this site's roaming WUIDs (sets CONFIG_ACK_SYSTEM_WUID
             *  when capable with unit call control).
             * @param confirmedGroup Flag indicating the master runs the confirmed group call procedures (sets
             *  CONFIG_ACK_CONFIRMED_GROUP when capable with unit call control).
             * @param talkerSuid Flag indicating the master carries the talker SUID field on the link (sets
             *  CONFIG_ACK_TALKER_SUID when capable).
             * @param groupCallPermission Flag indicating the master writes and reads the group call permission bits on the
             *  link (sets CONFIG_ACK_GROUP_CALL_PERMISSION when capable).
             * @param isgw Flag indicating the master admits the peer as an ISSI gateway (sets CONFIG_ACK_ISGW when capable).
             * @returns uint32_t 1 (not capable) or CONFIG_ACK_ROAMING_LEN (capable), or 0 on a short buffer, out-of-range
             *  identity or version.
             */
            static uint32_t encodeConfigAck(uint8_t* payload, uint32_t payloadLen, bool capable, uint32_t netId, uint32_t sysId,
                bool unitCall = false, uint8_t version = ROAM_VERSION, bool systemWuid = false, bool confirmedGroup = false,
                bool talkerSuid = false, bool groupCallPermission = false, bool isgw = false);
            /**
             * @brief Decodes the RPTC ACK payload. A capable payload of CONFIG_ACK_ROAMING_V1_LEN bytes, or one whose byte
             *  6 is zero (the ACK frame's trailing zero padding behind a master built before the version octet),
             *  negotiates version 1; bytes after the version octet are ignored.
             * @param[in] payload Payload bytes (packet byte 6 onward).
             * @param length Available payload length in bytes.
             * @param[out] capable Flag indicating the master is P25 roaming capable.
             * @param[out] netId Master WACN ID (when capable).
             * @param[out] sysId Master System ID (when capable).
             * @param[out] unitCall Optional flag indicating the master supports unit call control (written on success;
             *  false when not capable).
             * @param[out] version Optional ROAMING protocol version for the link (written on success when capable): the lower
             *  of the master's version octet and ROAM_VERSION.
             * @param[out] systemWuid Optional flag indicating the master assigns this site's roaming WUIDs (written on
             *  success; true only with the roaming capable and unit call control bits also set).
             * @param[out] confirmedGroup Optional flag indicating the master runs the confirmed group call procedures
             *  (written on success; true only with the roaming capable and unit call control bits also set).
             * @param[out] talkerSuid Optional flag indicating the master carries the talker SUID field on the link
             *  (written on success; true only with the roaming capable bit also set).
             * @param[out] groupCallPermission Optional flag indicating the master writes and reads the group call
             *  permission bits on the link (written on success; true only with the roaming capable bit also set).
             * @param[out] isgw Optional flag indicating the master admits the peer as an ISSI gateway (written on success;
             *  true only with the roaming capable bit also set).
             * @returns bool True if the payload is well formed (capable or not); false if empty, truncated or out of
             *  range.
             */
            static bool decodeConfigAck(const uint8_t* payload, uint32_t length, bool& capable, uint32_t& netId, uint32_t& sysId,
                bool* unitCall = nullptr, uint8_t* version = nullptr, bool* systemWuid = nullptr, bool* confirmedGroup = nullptr,
                bool* talkerSuid = nullptr, bool* groupCallPermission = nullptr, bool* isgw = nullptr);
            /**
             * @brief Gives the SERVING_REG_RSP flags bits that state a group call permission (BACA 3.8.2.4 u-gcall).
             * @param groupCall Group call permission (RoamGroupCall::E).
             * @returns uint8_t ROAM_FLAG_GROUP_CALL_DENIED and ROAM_FLAG_EMERGENCY_GROUP_CALL_DENIED as the permission
             *  requires: none for RoamGroupCall::BOTH (or an undefined value), so a message stating BOTH is byte for
             *  byte the one sent before the attribute existed.
             */
            static uint8_t groupCallFlags(uint8_t groupCall);
            /**
             * @brief Reads the group call permission a SERVING_REG_RSP flags octet states.
             * @param flags Flags octet.
             * @returns uint8_t Group call permission (RoamGroupCall::E); RoamGroupCall::BOTH when neither bit is set,
             *  which is also what an absent u-gcall means.
             */
            static uint8_t groupCallPermission(uint8_t flags);
            /**
             * @brief Tests whether a group call permission allows a group call of the given kind.
             * @param groupCall Group call permission (RoamGroupCall::E).
             * @param emergency Flag indicating an emergency group call.
             * @returns bool True if the SU may initiate the call; otherwise, false.
             */
            static bool groupCallPermitted(uint8_t groupCall, bool emergency);
            /**
             * @brief Checks whether a ROAMING protocol version is one this build implements.
             * @param version Version from a message's common header.
             * @returns bool True for ROAM_MIN_VERSION - ROAM_VERSION; otherwise, false.
             */
            static bool knownVersion(uint8_t version);
            /**
             * @brief Answers a received ROAMING message whose version this build does not implement: a request (even
             *  sub-function) carrying a complete common header is answered GEN_RSP GEN_PROC_UNSUPPORTED naming it, with
             *  its transaction ID (bytes 2-5); a response is dropped. The answer is encoded in ROAM_VERSION.
             * @param subFunc Received sub-function.
             * @param[in] data Received message.
             * @param length Received message length in bytes.
             * @param[out] buffer GEN_RSP output buffer.
             * @param bufferLen Output buffer length in bytes.
             * @returns uint32_t GEN_RSP length, or 0 when the message is not answered (a response, a short header, or
             *  a known version).
             */
            static uint32_t encodeVersionReject(uint8_t subFunc, const uint8_t* data, uint32_t length, uint8_t* buffer,
                uint32_t bufferLen);
            /**
             * @brief Writes the source WACN ID and System ID into a GRANT_REQ message (bytes 4-6 and 7-8).
             * @param[in,out] buffer GRANT_REQ buffer.
             * @param length Buffer length in bytes; at least ROAM_GRANT_REQ_LEN.
             * @param netId Source WACN ID (0 = own system).
             * @param sysId Source System ID (0 = own system).
             * @returns bool True if written; false if the buffer is short or the identity is out of range (buffer
             *  unchanged).
             */
            static bool encodeGrantSource(uint8_t* buffer, uint32_t length, uint32_t netId, uint32_t sysId);
            /**
             * @brief Reads the source WACN ID and System ID from a GRANT_REQ message.
             * @param[in] buffer GRANT_REQ bytes.
             * @param length Available length in bytes; at least ROAM_GRANT_REQ_LEN.
             * @param[out] netId Source WACN ID (0 = own system).
             * @param[out] sysId Source System ID (0 = own system).
             * @returns bool True if read and in range; otherwise, false.
             */
            static bool decodeGrantSource(const uint8_t* buffer, uint32_t length, uint32_t& netId, uint32_t& sysId);
            /**
             * @brief Writes the talker SUID field (ROAM_TALKER_SUID_LEN bytes) at an offset of a message.
             * @param[in,out] buffer Message buffer.
             * @param length Buffer length in bytes.
             * @param offset Byte offset of the field.
             * @param talker Talker to name; a SUID that is not a talker of an assigned system clears the field to zero.
             * @returns bool True if a talker was written; false if the field was cleared, or the buffer does not hold the
             *  field (buffer unchanged).
             */
            static bool encodeTalkerSuid(uint8_t* buffer, uint32_t length, uint32_t offset, const SUID& talker);
            /**
             * @brief Reads the talker SUID field (ROAM_TALKER_SUID_LEN bytes) at an offset of a message.
             * @param[in] buffer Message bytes.
             * @param length Available length in bytes.
             * @param offset Byte offset of the field.
             * @param[out] talker Talker named by the field (written only on success).
             * @returns bool True if the buffer holds the field and it names a talker: an assigned WACN ID and System ID
             *  and a nonzero, in-range Unit ID; false for a short buffer, a zero field or an out-of-range one.
             */
            static bool decodeTalkerSuid(const uint8_t* buffer, uint32_t length, uint32_t offset, SUID& talker);

            /**
             * @brief Reads an untrusted JSON number as an exact unsigned 32-bit integer.
             * @param object JSON object holding the field.
             * @param[in] key Field name.
             * @param required Flag indicating a missing field is an error; otherwise it reads as 0.
             * @param[out] value Field value; 0 when the field is absent.
             * @returns bool True if absent (and not required) or a non-negative, integral number no greater than 4294967295; otherwise, false.
             */
            static bool readConfigNumber(const json::object& object, const char* key, bool required, uint32_t& value);

            /**
             * @brief Checks that a SUID names an assigned system and a nonzero Unit ID, as every party of a call or
             *  of a supplementary data transaction does.
             * @param suid SUID to check.
             * @returns bool True if the SUID is a valid party; otherwise, false.
             */
            static bool validParty(const SUID& suid);

        private:
            friend class P25RoamingCall;
            friend class P25RoamingGroupCall;
            friend class P25RoamingSuppData;

            /**
             * @brief Writes a SUID field group. The caller must have proven the buffer holds the 8-byte group at offset.
             * @param suid SUID to write.
             * @param[out] buffer Output buffer.
             * @param offset Byte offset of the group.
             */
            static void writeSUID(const SUID& suid, uint8_t* buffer, uint32_t offset);
            /**
             * @brief Reads and range-checks a SUID field group. The caller must have proven the buffer holds the 8-byte
             *  group at offset.
             * @param[in] buffer Input buffer (length already validated).
             * @param offset Byte offset of the group.
             * @param[out] suid Decoded SUID.
             * @returns bool True if the WACN ID and System ID are in range; otherwise, false.
             */
            static bool readSUID(const uint8_t* buffer, uint32_t offset, SUID& suid);
            /**
             * @brief Writes an RFSS identity field group. The caller must have proven the buffer holds the 6-byte group
             *  at offset.
             * @param rfss RFSS identity to write.
             * @param[out] buffer Output buffer.
             * @param offset Byte offset of the group.
             */
            static void writeRfss(const RfssIdentity& rfss, uint8_t* buffer, uint32_t offset);
            /**
             * @brief Reads and range-checks an RFSS identity field group. The caller must have proven the buffer holds
             *  the 6-byte group at offset.
             * @param[in] buffer Input buffer (length already validated).
             * @param offset Byte offset of the group.
             * @param[out] rfss Decoded RFSS identity.
             * @returns bool True if the WACN ID and System ID are in range; otherwise, false.
             */
            static bool readRfss(const uint8_t* buffer, uint32_t offset, RfssIdentity& rfss);
            /**
             * @brief Reads the "isgw" member of an RPTC p25Roaming object.
             * @param[in] roam p25Roaming object.
             * @param netId WACN ID the peer offers as its own, which it may not list.
             * @param sysId System ID the peer offers as its own, which it may not list.
             * @param[out] isgw Flag indicating the object offers the peer as an ISSI gateway.
             * @param[out] systems Remote systems listed, in order; empty unless isgw.
             * @returns bool True if the member is absent or well formed; otherwise, false, and the outputs are not
             *  meaningful.
             */
            static bool readIsgwConfig(const json::object& roam, uint32_t netId, uint32_t sysId, bool& isgw,
                std::vector<RfssIdentity>& systems);
            /**
             * @brief Writes an SGID field group (WACN ID 3, System ID 2, Group ID 2). The caller must have proven the
             *  buffer holds the 7-byte group at offset.
             * @param sgid SGID to write.
             * @param[out] buffer Output buffer.
             * @param offset Byte offset of the group.
             */
            static void writeSGID(const SGID& sgid, uint8_t* buffer, uint32_t offset);
            /**
             * @brief Reads and range-checks an SGID field group. The caller must have proven the buffer holds the 7-byte
             *  group at offset.
             * @param[in] buffer Input buffer (length already validated).
             * @param offset Byte offset of the group.
             * @param[out] sgid Decoded SGID.
             * @returns bool True if the WACN ID and System ID are in range; otherwise, false.
             */
            static bool readSGID(const uint8_t* buffer, uint32_t offset, SGID& sgid);
            /**
             * @brief Writes one SUID announcement entry.
             * @param withTalkgroup Flag indicating the GRP_AFFIL_SUID layout.
             * @param entry Entry to write.
             * @param[out] buffer Output buffer.
             * @param offset Byte offset of the entry.
             */
            static void writeAnnouncementEntry(bool withTalkgroup, const SuidAnnouncement& entry, uint8_t* buffer, uint32_t offset);
            /**
             * @brief Reads and range-checks one SUID announcement entry.
             * @param withTalkgroup Flag indicating the GRP_AFFIL_SUID layout.
             * @param[in] buffer Input buffer (length already validated).
             * @param offset Byte offset of the entry.
             * @param[out] entry Decoded entry.
             * @returns bool True if the WACN ID and System ID are in range; otherwise, false.
             */
            static bool readAnnouncementEntry(bool withTalkgroup, const uint8_t* buffer, uint32_t offset, SuidAnnouncement& entry);
            /**
             * @brief Writes a group service profile field group (presence 2, then every attribute; an absent attribute
             *  is written as zero).
             * @param profile Profile to write (already validated).
             * @param[out] buffer Output buffer.
             * @param offset Byte offset of the group.
             */
            static void writeProfile(const GroupServiceProfile& profile, uint8_t* buffer, uint32_t offset);
            /**
             * @brief Reads and range-checks a group service profile field group; an absent attribute must be zero on the
             *  wire and reads as its BACA default.
             * @param[in] buffer Input buffer (length already validated).
             * @param offset Byte offset of the group.
             * @param[out] profile Decoded profile.
             * @returns bool True if the presence bits are defined, every present attribute is in range and every absent
             *  attribute is zero; otherwise, false.
             */
            static bool readProfile(const uint8_t* buffer, uint32_t offset, GroupServiceProfile& profile);
            /**
             * @brief Checks a SERVING_REG_RSP access value (byte 19); the encoder writes and the decoder accepts only a
             *  defined one, so an undefined value is never read as a grant of service.
             * @param access Access value (RoamAccess::E).
             * @returns bool True for RoamAccess::NONE, FULL or EMERGENCY_ONLY; otherwise, false.
             */
            static bool validAccess(uint8_t access);
            /**
             * @brief Checks a SERVING_REG_RSP flags octet (byte 20); the encoder writes and the decoder accepts only the
             *  defined bits.
             * @param flags Flags octet.
             * @returns bool True if no bit other than ROAM_FLAG_RADIO_INHIBITED, ROAM_FLAG_GROUP_CALL_DENIED and
             *  ROAM_FLAG_EMERGENCY_GROUP_CALL_DENIED is set; otherwise, false.
             */
            static bool validFlags(uint8_t flags);
        };
    } // namespace roaming
} // namespace network

#endif // __P25_ROAMING_H__
