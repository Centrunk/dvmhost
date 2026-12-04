// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */

/*
 * Golden byte tests for the P25 host with allowRoaming off (the default).
 *
 * Every expected byte string in this file was produced by origin/r06a02_dev at
 * commit 358856740f42fdc64798654ba428dc8b3199a52f (the base of the roaming
 * work), by a temporary Catch2 driver (tests/p25/ZZGoldCapture_Host.cpp, built
 * only in a scratch worktree of that commit and never committed). The driver
 * built the same harness as P25GoldenHarness below (authoritative duplex
 * p25::Control, NAC $293, site WACN $BB800 / System $001 defaults, file-less
 * lookups) with a network::Network forced to RUNNING and aimed at a loopback
 * UDP sink (DatagramSink: traffic on port P, metadata on P + 1), and fed the
 * inputs below in the same order:
 *
 *  - (e) RF channels 1 and 2, HostTestHooks::p25ConfigureU2U(control, true),
 *    talkgroup 2001 enabled; the raw ISPs below through
 *    HostTestHooks::p25ProcessRawTSBK: U_REG from 1001 and 1002, abbreviated
 *    GRP_AFF of 1001 to 2001, GRP_VCH of 1001 to 2001 (then
 *    p25ReleaseGrant(2001)), UU_VCH from 1001 to 1002 and UU_ANS (proceed)
 *    from 1002. After each step every on-air TSDU was drained with
 *    Control::getFrame() and decoded with TSBKFactory (the 12 raw TSBK octets
 *    with CRC are pinned, EOT and non-TSDU frames skipped), and every datagram
 *    on both sink ports was collected.
 *  - (f) a fresh harness; calibration LDU1 and LDU2 frames (tag $00, control
 *    $01, NID stamped by HostTestHooks::p25StampRFFrameNID) and a sync+NID TDU
 *    through Control::processFrame; then announceUnitRegistration(1001),
 *    announceUnitDeregistration(1001) and announceGroupAffiliation(1001, 2001)
 *    on the network itself (the calls the DMR and NXDN controllers make).
 *  - (g) a fresh harness; one confirmed, one block, USER_DATA PDU of 30 octets
 *    $A0..$BD from LLID 1001, assembled with p25::data::Assembler, encoded
 *    with status bits and passed to Control::processFrame.
 *
 * Capture level: on-air bytes at the decoded TSBK; network bytes as the UDP
 * datagrams the host network writes. The DMR and NXDN unit registration
 * announcements are captured at the network encoder (the base takes no
 * protocol argument; this tree passes the protocol, and with a master that
 * did not negotiate roaming it must still send the 3 octet form).
 *
 * Masked fields: octets 4 to 7 of every datagram (RTP timestamp) and octets 20
 * to 23 of the voice, data and TSDU datagrams (random stream ID). In the
 * UU_ANS relay datagram the air frame (octets 56 to 100) and the header CRC
 * (octets 16 and 17) are masked too: HostTestHooks::p25ProcessRawTSBK hands
 * the controller a 2 octet frame, and the relay copies the RF frame from
 * that buffer, so those octets are stack contents in both trees (a hook
 * limitation, not product behaviour; a real RF frame is copied whole).
 *
 * Not exercised here: the LOC_REG_RSP Site ID octet, the extended group
 * affiliation Group ID offset and the explicit U2U grant opcode (the known,
 * intended differences) are not reached by these inputs.
 *
 * These are regression goldens: they pin that the host with roaming off emits
 * exactly what the base did. They do not, on their own, show conformance to
 * any standard.
 */

#include "host/Defines.h"
#include "common/lookups/ChannelLookup.h"
#include "common/lookups/IdenTableLookup.h"
#include "common/lookups/RSSIInterpolator.h"
#include "common/lookups/RadioIdLookup.h"
#include "common/lookups/RadioAliasLookup.h"
#include "common/lookups/TalkgroupRulesLookup.h"
#include "common/network/NetRPC.h"
#include "common/network/Network.h"
#include "common/p25/P25Defines.h"
#include "common/p25/Sync.h"
#include "common/p25/lc/tsbk/TSBKFactory.h"
#include "host/modem/Modem.h"
#include "modem/port/IModemPort.h"
#include "host/HostTestHooks.h"

#include <catch2/catch_test_macros.hpp>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

extern network::NetRPC* g_RPC;
#include "host/p25/Control.h"

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /** @brief LDU1 payload bytes from firmware calibration constants (copied from tests/p25/HostControl_Tests.cpp; no leading tag/control octets). */
    const uint8_t CAL_P25_LDU1_1K[p25::defines::P25_LDU_FRAME_LENGTH_BYTES] = {
        0x55U, 0x75U, 0xF5U, 0xFFU, 0x77U, 0xFFU, 0x29U, 0x35U, 0x54U, 0x7BU, 0xCBU, 0x19U, 0x4DU, 0x0DU, 0xCEU, 0x24U, 0xA1U, 0x24U,
        0x0DU, 0x43U, 0x3CU, 0x0BU, 0xE1U, 0xB9U, 0x18U, 0x44U, 0xFCU, 0xC1U, 0x62U, 0x96U, 0x27U, 0x60U, 0xE4U, 0xE2U, 0x4AU, 0x10U,
        0x90U, 0xD4U, 0x33U, 0xC0U, 0xBEU, 0x1BU, 0x91U, 0x84U, 0x4CU, 0xFCU, 0x16U, 0x29U, 0x62U, 0x76U, 0x0EU, 0xC0U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x03U, 0x89U, 0x28U, 0x49U, 0x0DU, 0x43U, 0x3CU, 0x02U, 0xF8U, 0x6EU, 0x46U, 0x11U, 0x3FU, 0xC1U, 0x62U, 0x94U,
        0x89U, 0xD8U, 0x39U, 0x00U, 0x00U, 0x00U, 0x00U, 0x1CU, 0x38U, 0x24U, 0xA1U, 0x24U, 0x35U, 0x0CU, 0xF0U, 0x2FU, 0x86U, 0xE4U,
        0x18U, 0x44U, 0xFFU, 0x05U, 0x8AU, 0x58U, 0x9DU, 0x83U, 0xB0U, 0x00U, 0x00U, 0x00U, 0x00U, 0x70U, 0xE2U, 0x4AU, 0x12U, 0x40U,
        0xD4U, 0x33U, 0xC0U, 0xBEU, 0x1BU, 0x91U, 0x84U, 0x4FU, 0xF0U, 0x16U, 0x29U, 0x62U, 0x76U, 0x0EU, 0x6DU, 0xE5U, 0xD5U, 0x48U,
        0xADU, 0xE3U, 0x89U, 0x28U, 0x49U, 0x0DU, 0x43U, 0x3CU, 0x08U, 0xF8U, 0x6EU, 0x46U, 0x11U, 0x3FU, 0xC1U, 0x62U, 0x96U, 0x24U,
        0xD8U, 0x3BU, 0xA1U, 0x41U, 0xC2U, 0xD2U, 0xBAU, 0x38U, 0x90U, 0xA1U, 0x24U, 0x35U, 0x0CU, 0xF0U, 0x2FU, 0x86U, 0xE4U, 0x60U,
        0x44U, 0xFFU, 0x05U, 0x8AU, 0x58U, 0x9DU, 0x83U, 0x94U, 0xC8U, 0xFBU, 0x02U, 0x35U, 0xA4U, 0xE2U, 0x4AU, 0x12U, 0x43U, 0x50U,
        0x33U, 0xC0U, 0xBEU, 0x1BU, 0x91U, 0x84U, 0x4FU, 0xF0U, 0x58U, 0x29U, 0x62U, 0x76U, 0x0EU, 0xC0U, 0x00U, 0x00U, 0x00U, 0x0CU,
        0x89U, 0x28U, 0x49U, 0x0DU, 0x43U, 0x3CU, 0x0BU, 0xE1U, 0xB8U, 0x46U, 0x11U, 0x3FU, 0xC1U, 0x62U, 0x96U, 0x27U, 0x60U, 0xE4U
    };

    /** @brief LDU2 payload bytes from firmware calibration constants (copied from tests/p25/HostControl_Tests.cpp; no leading tag/control octets). */
    const uint8_t CAL_P25_LDU2_1K[p25::defines::P25_LDU_FRAME_LENGTH_BYTES] = {
        0x55U, 0x75U, 0xF5U, 0xFFU, 0x77U, 0xFFU, 0x29U, 0x3AU, 0xB8U, 0xA4U, 0xEFU, 0xB0U, 0x9AU, 0x8AU, 0xCEU, 0x24U, 0xA1U, 0x24U,
        0x0DU, 0x43U, 0x3CU, 0x0BU, 0xE1U, 0xB9U, 0x18U, 0x44U, 0xFCU, 0xC1U, 0x62U, 0x96U, 0x27U, 0x60U, 0xECU, 0xE2U, 0x4AU, 0x10U,
        0x90U, 0xD4U, 0x33U, 0xC0U, 0xBEU, 0x1BU, 0x91U, 0x84U, 0x4CU, 0xFCU, 0x16U, 0x29U, 0x62U, 0x76U, 0x0EU, 0x40U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x03U, 0x89U, 0x28U, 0x49U, 0x0DU, 0x43U, 0x3CU, 0x02U, 0xF8U, 0x6EU, 0x46U, 0x11U, 0x3FU, 0xC1U, 0x62U, 0x94U,
        0x89U, 0xD8U, 0x3BU, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x38U, 0x24U, 0xA1U, 0x24U, 0x35U, 0x0CU, 0xF0U, 0x2FU, 0x86U, 0xE4U,
        0x18U, 0x44U, 0xFFU, 0x05U, 0x8AU, 0x58U, 0x9DU, 0x83U, 0x90U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0xE2U, 0x4AU, 0x12U, 0x40U,
        0xD4U, 0x33U, 0xC0U, 0xBEU, 0x1BU, 0x91U, 0x84U, 0x4FU, 0xF0U, 0x16U, 0x29U, 0x62U, 0x76U, 0x0EU, 0xE0U, 0xE0U, 0x00U, 0x00U,
        0x00U, 0x03U, 0x89U, 0x28U, 0x49U, 0x0DU, 0x43U, 0x3CU, 0x08U, 0xF8U, 0x6EU, 0x46U, 0x11U, 0x3FU, 0xC1U, 0x62U, 0x96U, 0x24U,
        0xD8U, 0x39U, 0xAEU, 0x8BU, 0x48U, 0xB6U, 0x49U, 0x38U, 0x90U, 0xA1U, 0x24U, 0x35U, 0x0CU, 0xF0U, 0x2FU, 0x86U, 0xE4U, 0x60U,
        0x44U, 0xFFU, 0x05U, 0x8AU, 0x58U, 0x9DU, 0x83U, 0xB9U, 0xA8U, 0xF4U, 0xF1U, 0xFDU, 0x60U, 0xE2U, 0x4AU, 0x12U, 0x43U, 0x50U,
        0x33U, 0xC0U, 0xBEU, 0x1BU, 0x91U, 0x84U, 0x4FU, 0xF0U, 0x58U, 0x29U, 0x62U, 0x76U, 0x0EU, 0x40U, 0x00U, 0x00U, 0x00U, 0x0CU,
        0x89U, 0x28U, 0x49U, 0x0DU, 0x43U, 0x3CU, 0x0BU, 0xE1U, 0xB8U, 0x46U, 0x11U, 0x3FU, 0xC1U, 0x62U, 0x96U, 0x27U, 0x60U, 0xECU
    };


    /** @brief Base TSDU sequence pinned for one input step (decoded raw TSBKs, 12 octets each). */
    typedef std::vector<const char*> AirGolden;

    /** @brief U_REG ISP from unit 1001 (WACN $BB800, System $001). */
    const char* const IN_U_REG_A = "AC0000BB8000010003E9E723";
    /** @brief U_REG ISP from unit 1002 (WACN $BB800, System $001). */
    const char* const IN_U_REG_B = "AC0000BB8000010003EAD740";
    /** @brief Abbreviated GRP_AFF ISP of unit 1001 to group 2001. */
    const char* const IN_GRP_AFF = "A80000000107D10003E9AD1A";
    /** @brief GRP_VCH ISP of unit 1001 to group 2001 (priority 4). */
    const char* const IN_GRP_VCH = "800004000007D10003E99491";
    /** @brief UU_VCH ISP from unit 1001 to unit 1002 (priority 4). */
    const char* const IN_UU_VCH = "840004000003EA0003E98254";
    /** @brief UU_ANS ISP (proceed) from unit 1002 to unit 1001. */
    const char* const IN_UU_ANS = "850004200003E90003EA2858";
    /** @brief TDU frame (tag, control, sync and NID) fed in scenario (f). */
    const char* const IN_TDU = "03015575F5FF77FF2933385DDCA33B5B80000000";
    /** @brief Confirmed PDU air frame (tag, control, frame) fed in scenario (g). */
    const char* const IN_PDU =
        "01015575F5FF77FF293CD782F80AECDCB1088A365922B5052226922223C0888A"
        "8BC489B488BE7F692F42A85C6DF40772C98DF0F0EBD48BC6F12D00D008FFC762"
        "CB9BC08E273F4D31488AB679393FF028EC3CE333448A5C123B517A8A2C222222"
        "22872DB2238888B6E9FC888888865C0222222222360000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000";

    /** @brief Unit registration announcement datagram for unit 1001. */
    const char* const GOLD_ANNC_UREG_1001 =
        "9056FFFF5893650B0000000100FE0004F5C89101000000000000000100000003"
        "0003E9";
    /** @brief Unit registration announcement datagram for unit 1002. */
    const char* const GOLD_ANNC_UREG_1002 =
        "9056FFFF5893650E0000000100FE0004C5AB9101000000000000000100000003"
        "0003EA";
    /** @brief Group affiliation announcement datagram (1001 to 2001). */
    const char* const GOLD_ANNC_GAFF =
        "9056FFFF589365100000000100FE0004D5949100000000000000000100000006"
        "0003E90007D1";
    /** @brief Unit deregistration announcement datagram for unit 1001. */
    const char* const GOLD_ANNC_UDEREG_1001 =
        "9056FFFF589365260000000100FE0004F5C89102000000000000000100000003"
        "0003E9";
    /** @brief GRP_AFF ISP relay datagram. */
    const char* const GOLD_NET_GRP_AFF =
        "9056FFFF589365100000000100FE0004F8B0000124C96AEA000000010000004D"
        "50323544280003E90007D100010000000BB800000000072D5575F5FF77FF2937"
        "FB21452AEBB30487E262E28D0EA29882B226A1288A23388AA4248A1A3C2F7C00"
        "00000000010000000000000000";
    /** @brief GRP_VCH relay datagram. */
    const char* const GOLD_NET_GRP_VCH =
        "9056FFFF589365130000000100FE0004E991000199A7E986000000010000004D"
        "50323544000003E90007D100010000000BB800000000072D5575F5FF77FF2937"
        "FB21452AEBB304888BA2E28379922C22B2266D88B38B388A9C48B8B23C2F7DA0"
        "00000000010000000000000000";
    /** @brief UU_VCH relay datagram. */
    const char* const GOLD_NET_UU_VCH =
        "9056FFFF589365170000000100FE0004599C000107DE5BD0000000010000004D"
        "50323544050003E90003EA00010000000BB800000000072D5575F5FF77FF2937"
        "FB21452AEBB3078888A29283EE92222262266D30B088A88A9380B88AFA2F7BC0"
        "00000000010000000000000000";
    /** @brief UU_ANS answer request datagram. */
    const char* const GOLD_NET_UU_ANS_REQ =
        "9056FFFF5893651A0000000100FE000495DC000137D4850F000000010000004D"
        "50323544040003EA0003E900010000000BB800000000072D5575F5FF77FF2937"
        "FB21452AEBB30488B8A2E28AB592C2226226A130B888A88AA7B88B0AF72FAFF0"
        "00000000010000000000000000";
    /** @brief UU_ANS ISP relay datagram (air frame masked, see the file comment). */
    const char* const GOLD_NET_UU_ANS_ISP =
        "9056FFFF5893651A0000000100FE0004EDC70001F3595785000000010000004D"
        "50323544050003EA0003E900010010000BB800000000072D009AC24FC6DC92EB"
        "0000000000000000A0D31A24FF7F000060C31A24FF7F0000AFE1D9E77E5A0000"
        "4264408E000000000000000000";
    /** @brief RF LDU1 network datagram. */
    const char* const GOLD_NET_LDU1 =
        "905600009871D6000000000100FE000449E70001A4ECD03800000001000000C9"
        "503235440000000100000100010000000BB80000000005B26200000000000000"
        "000009B0880CC621F680A82600006309B0880CC621F680A82601000064000004"
        "0009B0880CC621F680A8260000650000010009B0880CC621F680A82601006600"
        "00010009B0880CC621F680A826000067AB22FF0009B0880CC621F680A8260100"
        "6841813E0009B0880CC621F680A826000069E915110009B0880CC621F680A826"
        "01006A00000009B0880CC621F680A82600000000020000000000000000000000"
        "000000000000000000";
    /** @brief RF LDU2 network datagram. */
    const char* const GOLD_NET_LDU2 =
        "905600019871D63C0000000100FE000489730001A4ECD03800000001000000BD"
        "503235440000000100000100010000000BB8000000000AB26B00000000000000"
        "000009B0880CC621F680A82601006C09B0880CC621F680A8260000006D000000"
        "0009B0880CC621F680A82601006E0000000009B0880CC621F680A82600006F00"
        "00000009B0880CC621F680A8260100708000000009B0880CC621F680A8260000"
        "71ACB8A40009B0880CC621F680A8260100729BDC750009B0880CC621F680A826"
        "00007300000009B0880CC621F680A82601000000000000000000000000";
    /** @brief RF TDU network datagram. */
    const char* const GOLD_NET_TDU =
        "9056FFFF9871D6780000000100FE000483C30001A4ECD0380000000100000020"
        "503235440000000100000100010000000BB80000000003180000000000000000";
    /** @brief PDU network datagrams (header block, then data blocks). */
    const char* const GOLD_NET_PDU[4U] = {
        "90560000669531800000000100FE000451030001870A89BD0000000100000039"
        "503235448000000000001900000000000000000003000C31C42228D5922B5052"
        "22692222302222A2F1226D222F7F692F400000000000000000",
        "90560001669531BC0000000100FE00044FF70001870A89BD0000000100000039"
        "503235448000000000001900000000000000000003010C312A85C6DF405CB263"
        "7C3C3AF522F1F12D00D008FFC762CA6F000000000000000000",
        "90560002669531F80000000100FE0004EA520001870A89BD0000000100000039"
        "503235448000000000001900000000000000000003020C312389CFD34C5222B6"
        "79393FF028EC3CE0CD12297048ED45EA200000000000000000",
        "9056FFFF669532340000000100FE00047BF10001870A89BD0000000100000039"
        "503235448000000000001900000000000000000003030C312C22222222872DB2"
        "222222DBA7F222222215C02222222223600000000000000000"
    };

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Converts a hexadecimal string literal to bytes.
     * @param hex Hexadecimal digits, two per octet.
     * @returns std::vector<uint8_t> Decoded bytes.
     */
    std::vector<uint8_t> fromHex(const char* hex)
    {
        std::vector<uint8_t> out;
        const size_t len = ::strlen(hex);
        for (size_t i = 0U; i + 1U < len; i += 2U) {
            out.push_back((uint8_t)std::stoul(std::string(hex + i, 2U), nullptr, 16));
        }

        return out;
    }

    /**
     * @brief Copies a datagram with the given octet ranges cleared.
     * @param datagram Datagram bytes.
     * @param ranges Inclusive octet ranges to clear.
     * @returns std::vector<uint8_t> Masked datagram.
     */
    std::vector<uint8_t> mask(std::vector<uint8_t> datagram, const std::vector<std::pair<size_t, size_t>>& ranges)
    {
        for (const std::pair<size_t, size_t>& range : ranges) {
            for (size_t i = range.first; i <= range.second && i < datagram.size(); i++) {
                datagram[i] = 0x00U;
            }
        }

        return datagram;
    }

    /** @brief Mask for an announcement datagram (RTP timestamp only). */
    const std::vector<std::pair<size_t, size_t>> MASK_ANNC = { { 4U, 7U } };
    /** @brief Mask for a call datagram (RTP timestamp and stream ID). */
    const std::vector<std::pair<size_t, size_t>> MASK_CALL = { { 4U, 7U }, { 20U, 23U } };
    /** @brief Mask for the UU_ANS relay datagram (adds the header CRC and the air frame). */
    const std::vector<std::pair<size_t, size_t>> MASK_UU_ANS_ISP = { { 4U, 7U }, { 16U, 17U }, { 20U, 23U }, { 56U, 100U } };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Modem port that accepts every write and never returns data.
     * @ingroup host_p25
     */
    class GoldenModemPort final : public modem::port::IModemPort {
    public:
        /**
         * @brief Opens the port.
         * @returns bool Always true.
         */
        bool open() override { return true; }
        /**
         * @brief Reads from the port.
         * @param[out] buffer Unused.
         * @param length Unused.
         * @returns int Always zero.
         */
        int read(uint8_t* buffer, uint32_t length) override { (void)buffer; (void)length; return 0; }
        /**
         * @brief Writes to the port.
         * @param[in] buffer Unused.
         * @param length Number of bytes offered.
         * @returns int The offered length.
         */
        int write(const uint8_t* buffer, uint32_t length) override { (void)buffer; return (int)length; }
        /**
         * @brief Closes the port.
         */
        void close() override { }
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Loopback UDP sink bound to a port and the port above it (traffic and metadata).
     * @ingroup host_p25
     */
    class DatagramSink {
    public:
        /**
         * @brief Initializes a new instance of the DatagramSink class.
         */
        DatagramSink() :
            m_trafficFd(-1),
            m_metadataFd(-1),
            m_port(0U)
        {
            /* stub */
        }
        /**
         * @brief Finalizes a instance of the DatagramSink class.
         */
        ~DatagramSink()
        {
            closeSockets();
        }

        /**
         * @brief Binds the two loopback sockets on adjacent ports.
         * @returns bool True if both sockets were bound, otherwise false.
         */
        bool open()
        {
            for (uint32_t attempt = 0U; attempt < 50U; attempt++) {
                m_trafficFd = ::socket(AF_INET, SOCK_DGRAM, 0);
                m_metadataFd = ::socket(AF_INET, SOCK_DGRAM, 0);
                sockaddr_in addr = {};
                addr.sin_family = AF_INET;
                addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                socklen_t addrLen = sizeof(addr);
                if (m_trafficFd >= 0 && m_metadataFd >= 0 && ::bind(m_trafficFd, (sockaddr*)&addr, sizeof(addr)) == 0 &&
                    ::getsockname(m_trafficFd, (sockaddr*)&addr, &addrLen) == 0) {
                    m_port = ntohs(addr.sin_port);
                    addr.sin_port = htons((uint16_t)(m_port + 1U));
                    if (m_port < 65535U && ::bind(m_metadataFd, (sockaddr*)&addr, sizeof(addr)) == 0) {
                        return true;
                    }
                }

                closeSockets();
            }

            return false;
        }

        /**
         * @brief Collects every datagram waiting on one socket.
         * @param metadata Flag selecting the metadata (port + 1) socket.
         * @returns std::vector<std::vector<uint8_t>> Datagrams in arrival order.
         */
        std::vector<std::vector<uint8_t>> drain(bool metadata)
        {
            std::vector<std::vector<uint8_t>> out;
            pollfd pfd = { metadata ? m_metadataFd : m_trafficFd, POLLIN, 0 };
            while (::poll(&pfd, 1, 150) > 0) {
                uint8_t buffer[4096U];
                ssize_t len = ::recv(pfd.fd, buffer, sizeof(buffer), 0);
                if (len <= 0) {
                    break;
                }

                out.push_back(std::vector<uint8_t>(buffer, buffer + len));
            }

            return out;
        }

        /**
         * @brief Gets the traffic port (the metadata port is one above).
         * @returns uint16_t Traffic port.
         */
        uint16_t port() const { return m_port; }

    private:
        int m_trafficFd;                        //!< Traffic socket.
        int m_metadataFd;                       //!< Metadata (port + 1) socket.
        uint16_t m_port;                        //!< Bound traffic port.

        /**
         * @brief Closes both sockets.
         */
        void closeSockets()
        {
            if (m_trafficFd >= 0) {
                ::close(m_trafficFd);
            }
            if (m_metadataFd >= 0) {
                ::close(m_metadataFd);
            }

            m_trafficFd = -1;
            m_metadataFd = -1;
        }
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Host network forced to the running state and aimed at a loopback sink, without a login exchange.
     * @ingroup host_p25
     */
    class LoopbackHostNetwork final : public network::Network {
    public:
        /**
         * @brief Initializes a new instance of the LoopbackHostNetwork class (peer 1).
         */
        LoopbackHostNetwork() : network::Network("127.0.0.1", 1U, 0U, 1U, "test", true, false, true, true, true, true,
            true, true, false, false, false, false, false)
        {
            /* stub */
        }

        /**
         * @brief Points the network at a loopback port and marks it running.
         * @param port Destination traffic port.
         * @returns bool True if the socket was opened, otherwise false.
         */
        bool loop(uint16_t port)
        {
            if (network::udp::Socket::lookup("127.0.0.1", port, m_addr, m_addrLen) != 0) {
                return false;
            }
            if (!m_socket->open(m_addr.ss_family)) {
                return false;
            }

            m_enabled = true;
            m_status = network::NET_STAT_RUNNING;
            return true;
        }
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Authoritative duplex P25 controller with roaming off and a loopback network.
     * @ingroup host_p25
     */
    class P25GoldenHarness {
    public:
        /**
         * @brief Initializes a new instance of the P25GoldenHarness class.
         */
        P25GoldenHarness() :
            m_rpc("127.0.0.1", 1U, 0U, "test", false),
            m_modem(new GoldenModemPort(), false, false, false, false, false, false, 0U, 0U, 0U, 1024U, 4096U, 1024U,
                true, true, false, false, false, false),
            m_chLookup(),
            m_ridLookup("", 0U, false, false),
            m_ridAliasLookup("", 0U, false),
            m_tidLookup("", 0U, false, false),
            m_idenLookup("", 0U),
            m_rssiMapper(),
            m_network(),
            m_control(nullptr)
        {
            g_RPC = &m_rpc;
            m_modem.setModeParams(false, true, false);
            m_ridAliasLookup.clear();
            m_control = new p25::Control(true, 0x293U, 1U, 4096U, &m_modem, &m_network, 5U, 2U, true, &m_chLookup,
                &m_ridLookup, &m_ridAliasLookup, &m_tidLookup, &m_idenLookup, &m_rssiMapper, false, false, false, true, true);
        }
        /**
         * @brief Finalizes a instance of the P25GoldenHarness class.
         */
        ~P25GoldenHarness()
        {
            delete m_control;
            g_RPC = nullptr;
        }

        network::NetRPC m_rpc;                  //!< RPC stub required by the controller.
        modem::Modem m_modem;                   //!< Modem over the accepting port.
        lookups::ChannelLookup m_chLookup;      //!< RF channel lookup.
        lookups::RadioIdLookup m_ridLookup;     //!< Radio ID lookup.
        lookups::RadioAliasLookup m_ridAliasLookup; //!< Radio alias lookup.
        lookups::TalkgroupRulesLookup m_tidLookup; //!< Talkgroup rules lookup.
        lookups::IdenTableLookup m_idenLookup;  //!< Identity table lookup.
        lookups::RSSIInterpolator m_rssiMapper; //!< RSSI mapper.
        LoopbackHostNetwork m_network;          //!< Host network aimed at the sink.
        p25::Control* m_control;                //!< P25 controller.
    };

    /**
     * @brief Drains every on-air TSDU and returns the decoded raw TSBK octets.
     * @param control P25 controller.
     * @returns std::vector<std::vector<uint8_t>> Raw TSBKs (12 octets with CRC) in queue order.
     */
    std::vector<std::vector<uint8_t>> drainAir(p25::Control& control)
    {
        std::vector<std::vector<uint8_t>> out;
        uint8_t frame[p25::defines::P25_PDU_FRAME_LENGTH_BYTES + 2U];
        uint32_t len = 0U;
        while ((len = control.getFrame(frame)) > 0U) {
            if (frame[0U] == modem::TAG_EOT || len != p25::defines::P25_TSDU_FRAME_LENGTH_BYTES + 2U) {
                continue;
            }

            std::unique_ptr<p25::lc::TSBK> tsbk = p25::lc::tsbk::TSBKFactory::createTSBK(frame + 2U);
            if (tsbk == nullptr || tsbk->getDecodedRaw() == nullptr) {
                out.push_back(std::vector<uint8_t>());
                continue;
            }

            out.push_back(std::vector<uint8_t>(tsbk->getDecodedRaw(), tsbk->getDecodedRaw() + p25::defines::P25_TSBK_LENGTH_BYTES));
        }

        return out;
    }

    /**
     * @brief Checks the drained on-air TSBKs against a base sequence.
     * @param actual Drained TSBKs.
     * @param expected Base raw TSBKs as hexadecimal strings.
     */
    void checkAir(const std::vector<std::vector<uint8_t>>& actual, const AirGolden& expected)
    {
        REQUIRE(actual.size() == expected.size());
        for (size_t i = 0U; i < expected.size(); i++) {
            INFO("on-air TSBK " << i);
            CHECK(actual[i] == fromHex(expected[i]));
        }
    }
} // namespace

TEST_CASE("P25 host with roaming off sends the base on-air and network bytes for registration, affiliation, group grant and U2U", "[p25][host][golden][nonroaming]")
{
    using namespace p25::defines;

    DatagramSink sink;
    REQUIRE(sink.open());
    P25GoldenHarness h;
    REQUIRE(h.m_network.loop(sink.port()));
    h.m_chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
    REQUIRE(h.m_chLookup.initializeRFCh(1U));
    h.m_chLookup.setRFChData(2U, lookups::VoiceChData(1U, 2U, "", 0U, ""));
    REQUIRE(h.m_chLookup.initializeRFCh(2U));
    HostTestHooks::p25ConfigureU2U(*h.m_control, true);
    h.m_tidLookup.addEntry(2001U, 0U, true);
    drainAir(*h.m_control);
    sink.drain(false);
    sink.drain(true);

    // U_REG: ACK of the U_REG, then U_REG_RSP (accept), each sent twice; 3 octet announcement
    std::vector<uint8_t> raw = fromHex(IN_U_REG_A);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*h.m_control, raw.data()));
    checkAir(drainAir(*h.m_control), { "A000ECBB8000010003E961D3", "A000ECBB8000010003E961D3", "AC0000010003E90003E9DDC2", "AC0000010003E90003E9DDC2" });
    CHECK(sink.drain(false).empty());
    std::vector<std::vector<uint8_t>> md = sink.drain(true);
    REQUIRE(md.size() == 1U);
    CHECK(mask(md[0U], MASK_ANNC) == mask(fromHex(GOLD_ANNC_UREG_1001), MASK_ANNC));

    raw = fromHex(IN_U_REG_B);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*h.m_control, raw.data()));
    checkAir(drainAir(*h.m_control), { "A000ECBB8000010003EA51B0", "A000ECBB8000010003EA51B0", "AC0000010003EA0003EA767D", "AC0000010003EA0003EA767D" });
    CHECK(sink.drain(false).empty());
    md = sink.drain(true);
    REQUIRE(md.size() == 1U);
    CHECK(mask(md[0U], MASK_ANNC) == mask(fromHex(GOLD_ANNC_UREG_1002), MASK_ANNC));

    // abbreviated GRP_AFF: ACK, then GRP_AFF_RSP; ISP relay and 6 octet affiliation announcement
    raw = fromHex(IN_GRP_AFF);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*h.m_control, raw.data()));
    checkAir(drainAir(*h.m_control), { "A000E8BB8000010003E96EBE", "A000E8BB8000010003E96EBE", "A80080FFFE07D10003E9A155", "A80080FFFE07D10003E9A155" });
    std::vector<std::vector<uint8_t>> tr = sink.drain(false);
    REQUIRE(tr.size() == 1U);
    CHECK(mask(tr[0U], MASK_CALL) == mask(fromHex(GOLD_NET_GRP_AFF), MASK_CALL));
    md = sink.drain(true);
    REQUIRE(md.size() == 1U);
    CHECK(mask(md[0U], MASK_ANNC) == mask(fromHex(GOLD_ANNC_GAFF), MASK_ANNC));

    // GRP_VCH: IOSP_GRP_VCH grant on channel 1-1; ISP relay
    raw = fromHex(IN_GRP_VCH);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*h.m_control, raw.data()));
    checkAir(drainAir(*h.m_control), { "800004100107D10003E9E64A", "800004100107D10003E9E64A" });
    tr = sink.drain(false);
    REQUIRE(tr.size() == 1U);
    CHECK(mask(tr[0U], MASK_CALL) == mask(fromHex(GOLD_NET_GRP_VCH), MASK_CALL));
    CHECK(sink.drain(true).empty());
    HostTestHooks::p25ReleaseGrant(*h.m_control, 2001U);
    CHECK(drainAir(*h.m_control).empty());
    CHECK(sink.drain(false).empty());

    // UU_VCH: answer request (UU_ANS OSP) to the target; ISP relay
    raw = fromHex(IN_UU_VCH);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*h.m_control, raw.data()));
    checkAir(drainAir(*h.m_control), { "850004000003EA0003E9ED11", "850004000003EA0003E9ED11" });
    tr = sink.drain(false);
    REQUIRE(tr.size() == 1U);
    CHECK(mask(tr[0U], MASK_CALL) == mask(fromHex(GOLD_NET_UU_VCH), MASK_CALL));

    // UU_ANS (proceed): UU_VCH grant on air; answer request and UU_ANS ISP relays
    raw = fromHex(IN_UU_ANS);
    REQUIRE(HostTestHooks::p25ProcessRawTSBK(*h.m_control, raw.data()));
    checkAir(drainAir(*h.m_control), { "840010010003E90003EAA353", "840010010003E90003EAA353" });
    tr = sink.drain(false);
    REQUIRE(tr.size() == 2U);
    CHECK(mask(tr[0U], MASK_CALL) == mask(fromHex(GOLD_NET_UU_ANS_REQ), MASK_CALL));
    CHECK(mask(tr[1U], MASK_UU_ANS_ISP) == mask(fromHex(GOLD_NET_UU_ANS_ISP), MASK_UU_ANS_ISP));
}

TEST_CASE("P25 host with roaming off sends RF group voice and 3-octet announcements to an older FNE with the base bytes", "[p25][host][golden][nonroaming]")
{
    using namespace p25::defines;

    DatagramSink sink;
    REQUIRE(sink.open());
    P25GoldenHarness h;
    REQUIRE(h.m_network.loop(sink.port()));
    h.m_control->reset();

    uint8_t ldu1[P25_LDU_FRAME_LENGTH_BYTES + 2U];
    uint8_t ldu2[P25_LDU_FRAME_LENGTH_BYTES + 2U];
    ldu1[0U] = modem::TAG_DATA;
    ldu1[1U] = 0x01U;
    ::memcpy(ldu1 + 2U, CAL_P25_LDU1_1K, P25_LDU_FRAME_LENGTH_BYTES);
    ldu2[0U] = modem::TAG_DATA;
    ldu2[1U] = 0x01U;
    ::memcpy(ldu2 + 2U, CAL_P25_LDU2_1K, P25_LDU_FRAME_LENGTH_BYTES);
    HostTestHooks::p25StampRFFrameNID(*h.m_control, ldu1, DUID::LDU1);
    HostTestHooks::p25StampRFFrameNID(*h.m_control, ldu2, DUID::LDU2);

    // the TDU input is pinned; tag $00 is fed (the base driver dumped it with tag $03 and then set $00)
    std::vector<uint8_t> tdu = fromHex(IN_TDU);
    std::vector<uint8_t> built(P25_TDU_FRAME_LENGTH_BYTES + 2U, 0x00U);
    built[0U] = modem::TAG_EOT;
    built[1U] = 0x01U;
    p25::Sync::addP25Sync(built.data() + 2U);
    HostTestHooks::p25StampRFFrameNID(*h.m_control, built.data(), DUID::TDU);
    CHECK(built == tdu);
    tdu[0U] = modem::TAG_DATA;

    REQUIRE(h.m_control->processFrame(ldu1, sizeof(ldu1)));
    std::vector<std::vector<uint8_t>> tr = sink.drain(false);
    REQUIRE(tr.size() == 1U);
    CHECK(mask(tr[0U], MASK_CALL) == mask(fromHex(GOLD_NET_LDU1), MASK_CALL));

    REQUIRE(h.m_control->processFrame(ldu2, sizeof(ldu2)));
    tr = sink.drain(false);
    REQUIRE(tr.size() == 1U);
    CHECK(mask(tr[0U], MASK_CALL) == mask(fromHex(GOLD_NET_LDU2), MASK_CALL));

    REQUIRE(h.m_control->processFrame(tdu.data(), (uint32_t)tdu.size()));
    tr = sink.drain(false);
    REQUIRE(tr.size() == 1U);
    CHECK(mask(tr[0U], MASK_CALL) == mask(fromHex(GOLD_NET_TDU), MASK_CALL));
    CHECK(sink.drain(true).empty());

    // DMR and NXDN controllers pass their protocol; a master that did not negotiate roaming still gets 3 octets
    REQUIRE(h.m_network.announceUnitRegistration(1001U, network::NET_SUBFUNC::PROTOCOL_SUBFUNC_DMR));
    std::vector<std::vector<uint8_t>> md = sink.drain(true);
    REQUIRE(md.size() == 1U);
    CHECK(mask(md[0U], MASK_ANNC) == mask(fromHex(GOLD_ANNC_UREG_1001), MASK_ANNC));

    REQUIRE(h.m_network.announceUnitRegistration(1001U, network::NET_SUBFUNC::PROTOCOL_SUBFUNC_NXDN));
    md = sink.drain(true);
    REQUIRE(md.size() == 1U);
    CHECK(mask(md[0U], MASK_ANNC) == mask(fromHex(GOLD_ANNC_UREG_1001), MASK_ANNC));

    REQUIRE(h.m_network.announceUnitDeregistration(1001U, network::NET_SUBFUNC::PROTOCOL_SUBFUNC_NXDN));
    md = sink.drain(true);
    REQUIRE(md.size() == 1U);
    CHECK(mask(md[0U], MASK_ANNC) == mask(fromHex(GOLD_ANNC_UDEREG_1001), MASK_ANNC));

    REQUIRE(h.m_network.announceGroupAffiliation(1001U, 2001U));
    md = sink.drain(true);
    REQUIRE(md.size() == 1U);
    CHECK(mask(md[0U], MASK_ANNC) == mask(fromHex(GOLD_ANNC_GAFF), MASK_ANNC));
    CHECK(sink.drain(false).empty());
}

TEST_CASE("P25 host with roaming off relays an RF confirmed PDU to the network with the base bytes", "[p25][host][golden][nonroaming][pdu]")
{
    DatagramSink sink;
    REQUIRE(sink.open());
    P25GoldenHarness h;
    REQUIRE(h.m_network.loop(sink.port()));
    h.m_control->reset();

    std::vector<uint8_t> frame = fromHex(IN_PDU);
    REQUIRE(frame.size() == p25::defines::P25_PDU_FRAME_LENGTH_BYTES + 2U);
    REQUIRE(h.m_control->processFrame(frame.data(), (uint32_t)frame.size()));
    for (uint32_t i = 0U; i < 10U; i++) {
        h.m_control->clock();
    }

    // base: four datagrams, RTP sequence 0, 1, 2 and end of call
    std::vector<std::vector<uint8_t>> tr = sink.drain(false);
    REQUIRE(tr.size() == 4U);
    for (size_t i = 0U; i < 4U; i++) {
        INFO("PDU datagram " << i);
        CHECK(mask(tr[i], MASK_CALL) == mask(fromHex(GOLD_NET_PDU[i]), MASK_CALL));
    }
}
