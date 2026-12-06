// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Bryan Biedenkapp, N2PLL
 *
 */
#if !defined(__HOST_TEST_ACCESS_H__)
#define __HOST_TEST_ACCESS_H__

#include "host/dmr/Control.h"
#include "host/dmr/Slot.h"
#include "host/nxdn/Control.h"
#include "host/p25/Control.h"
#include "host/p25/phase2/Control.h"
#include "host/p25/phase2/Slot.h"
#include "host/p25/packet/Voice.h"

// ---------------------------------------------------------------------------
//  Class Declaration
// ---------------------------------------------------------------------------

/**
 * @brief Provides test-only access to internal members of host protocol control classes.
 * This class centralizes friend-based accessors and utility helpers used by
 * Catch2 host tests for DMR, P25, and NXDN.
 */
class HostTestHooks {
public:
    /**
     * @name Digital Mobile Radio (DMR)
     * @brief DMR accessors and RF/network call setup helpers.
     */
    /**
     * @brief Gets slot 1 instance from the DMR control object.
     * @param control DMR control instance.
     * @return dmr::Slot* Pointer to slot 1.
     */
    static dmr::Slot* dmrSlot1(const dmr::Control& control);
    /**
     * @brief Gets slot 2 instance from the DMR control object.
     * @param control DMR control instance.
     * @return dmr::Slot* Pointer to slot 2.
     */
    static dmr::Slot* dmrSlot2(const dmr::Control& control);
    /**
     * @brief Gets the current network state for a DMR slot.
     * @param slot DMR slot instance.
     * @return RPT_NET_STATE Current network state.
     */
    static RPT_NET_STATE dmrNetState(const dmr::Slot& slot);
    /**
     * @brief Gets the current RF state for a DMR slot.
     * @param slot DMR slot instance.
     * @return RPT_RF_STATE Current RF state.
     */
    static RPT_RF_STATE dmrRFState(const dmr::Slot& slot);
    /**
     * @brief Gets the currently permitted destination ID for a DMR slot.
     * @param slot DMR slot instance.
     * @return uint32_t Permitted destination ID.
     */
    static uint32_t dmrPermittedDstId(const dmr::Slot& slot);
    /**
     * @brief Gets the DMR network watchdog timer for a slot.
     * @param slot DMR slot instance.
     * @return Timer& Reference to the network watchdog timer.
     */
    static Timer& dmrNetworkWatchdog(dmr::Slot& slot);
    /**
     * @brief Gets the DMR network talkgroup hang timer for a slot.
     * @param slot DMR slot instance.
     * @return Timer& Reference to the network TG hang timer.
     */
    static Timer& dmrNetTGHang(dmr::Slot& slot);
    /**
     * @brief Gets the DMR RF talkgroup hang timer for a slot.
     * @param slot DMR slot instance.
     * @return Timer& Reference to the RF TG hang timer.
     */
    static Timer& dmrRFTGHang(dmr::Slot& slot);
    /**
     * @brief Gets the retained DMR RF destination for a slot.
     * @param slot DMR slot instance.
     * @return uint32_t Last RF destination ID.
     */
    static uint32_t dmrRFLastDstId(const dmr::Slot& slot);
    /**
     * @brief Gets the DMR RF loss watchdog timer for a slot.
     * @param slot DMR slot instance.
     * @return Timer& Reference to the RF loss watchdog timer.
     */
    static Timer& dmrRFLossWatchdog(dmr::Slot& slot);
    /**
     * @brief Forces a DMR slot into active RF call state for tests.
     * @param slot DMR slot instance.
     * @param srcId Source ID to apply to slot state.
     * @param dstId Destination ID to apply to slot state.
     */
    static void dmrSetRFCall(dmr::Slot& slot, uint32_t srcId, uint32_t dstId);
    /**
     * @brief Forces a DMR slot into residual RF talkgroup hang state for tests.
     * @param slot DMR slot instance.
     * @param srcId Source ID to retain as the last RF source.
     * @param dstId Destination ID to retain as the last RF destination.
     */
    static void dmrSetRFHang(dmr::Slot& slot, uint32_t srcId, uint32_t dstId);
    /**
     * @brief Returns a DMR slot to RF listening state after a synthetic RF call.
     * @param slot DMR slot instance.
     */
    static void dmrClearRFCall(dmr::Slot& slot);
    /**
     * @brief Forces a DMR slot into RF rejected state for tests.
     * @param slot DMR slot instance.
     */
    static void dmrSetRFRejected(dmr::Slot& slot);
    /**
     * @brief Injects a synthetic DMR network voice call into a slot.
     * @param slot DMR slot instance.
     * @param srcId Source ID for synthetic call.
     * @param dstId Destination ID for synthetic call.
     * @param group True for group call, false for private call.
     */
    static void dmrStartNetVoiceCall(dmr::Slot& slot, uint32_t srcId, uint32_t dstId, bool group = true);
    /**
     * @brief Injects an FNE-generated DMR voice grant response.
     * @param slot Slot receiving the network CSBK.
     * @param srcId Calling subscriber ID.
     * @param dstId Called subscriber or talkgroup ID.
     * @param group True for a talkgroup grant; false for a private grant.
     * @param emergency Emergency service flag carried by the grant.
     */
    static void dmrProcessNetworkGrant(dmr::Slot& slot, uint32_t srcId, uint32_t dstId,
        bool group, bool emergency = false);
    /**
     * @brief Injects a synthetic DMR RF voice call frame into a slot.
     * @param slot DMR slot instance.
     * @param srcId Source ID for synthetic call.
     * @param dstId Destination ID for synthetic call.
     * @param group True for group call, false for private call.
     * @param encrypted True to mark the synthetic call as encrypted.
     * @return bool True if frame processing succeeds.
     */
    static bool dmrStartRFVoiceCall(dmr::Slot& slot, uint32_t srcId, uint32_t dstId,
        bool group = true, bool encrypted = false);
    /**
     * @brief Injects a synthetic DMR RF voice-sync frame into a slot.
     * @param slot DMR slot instance.
     * @return bool True if frame processing succeeds.
     */
    static bool dmrProcessRFVoiceSync(dmr::Slot& slot);
    /**
     * @brief Detaches the shared DMR network pointer during test-fixture teardown.
     */
    static void dmrDetachNetwork();
    /**
     * @brief Configures one slot as a Tier III control channel for tests.
     * @param control DMR controller to configure.
     * @param channelNo Control-channel number.
     * @param tsccSlot Control-channel slot number.
     * @param dedicated True to configure a dedicated TSCC.
     */
    static void dmrEnableTier3(dmr::Control& control, uint32_t channelNo, uint8_t tsccSlot,
        bool dedicated = false);
    /**
     * @brief Occupies a specific DMR payload channel and slot for tests.
     * @param slot DMR slot sharing the affiliation table.
     * @param channelNo Payload-channel number.
     * @param slotNo Payload-channel slot number.
     * @param srcId Source ID associated with the grant.
     * @param dstId Destination ID associated with the grant.
     * @return True when the payload resource is granted.
     */
    static bool dmrSeedGrant(dmr::Slot& slot, uint32_t channelNo, uint8_t slotNo,
        uint32_t srcId, uint32_t dstId);
    /**
     * @brief Gets the active Tier III payload destination for a slot.
     */
    static uint32_t dmrPayloadDstId(const dmr::Slot& slot);
    /**
     * @brief Tests whether the shared DMR affiliation table contains a grant.
     */
    static bool dmrIsGranted(const dmr::Slot& slot, uint32_t dstId);
    /**
     * @brief Tests whether a DMR grant is classified as group traffic.
     * @param slot DMR control-channel slot.
     * @param dstId Granted destination ID.
     * @return True when the grant is a group grant.
     */
    static bool dmrIsGroupGrant(const dmr::Slot& slot, uint32_t dstId);
    /**
     * @brief Registers a DMR subscriber on the local Tier III site.
     * @param slot DMR control-channel slot.
     * @param unitId Subscriber ID to register.
     */
    static void dmrRegisterUnit(dmr::Slot& slot, uint32_t unitId);
    /**
     * @brief Deregisters a DMR subscriber through the shared registration table (fires the production
     *  deregistration callback installed by Slot::init()).
     * @param slot DMR slot.
     * @param unitId Subscriber ID to deregister.
     */
    static void dmrUnitDereg(dmr::Slot& slot, uint32_t unitId);
    /**
     * @brief Starts a synthetic DMR Tier III OACSU transaction.
     * @param slot DMR control-channel slot.
     * @param callerId Calling subscriber ID.
     * @param calledId Called subscriber ID.
     * @param serviceOptions Voice service options.
     * @return True when the transaction is accepted.
     */
    static bool dmrBeginU2UOACSU(dmr::Slot& slot, uint32_t callerId,
        uint32_t calledId, uint8_t serviceOptions = 0U);
    /**
     * @brief Returns the number of pending DMR OACSU transactions.
     * @param slot DMR control-channel slot.
     * @return Number of pending transactions.
     */
    static size_t dmrPendingU2UOACSU(const dmr::Slot& slot);
    /**
     * @brief Delivers a synthetic called-unit OACSU response.
     * @param slot DMR control-channel slot.
     * @param calledId Called subscriber ID.
     * @param callerId Calling subscriber ID.
     * @param accepted Whether the called unit accepted the request.
     * @return True when a matching transaction was processed.
     */
    static bool dmrRespondU2UOACSU(dmr::Slot& slot, uint32_t calledId,
        uint32_t callerId, bool accepted);
    /**
     * @brief Cancels a synthetic pending DMR OACSU transaction.
     * @param slot DMR control-channel slot.
     * @param callerId Calling subscriber ID.
     * @return True when a transaction was cancelled.
     */
    static bool dmrCancelU2UOACSU(dmr::Slot& slot, uint32_t callerId);
    /** @} */

    /**
     * @name Project 25 (P25)
     * @brief P25 accessors and RF/network call setup helpers.
     */
    /**
     * @brief Gets the current network state for P25 control.
     * @param control P25 control instance.
     * @return RPT_NET_STATE Current network state.
     */
    static RPT_NET_STATE p25NetState(const p25::Control& control);
    /**
     * @brief Gets the current RF state for P25 control.
     * @param control P25 control instance.
     * @return RPT_RF_STATE Current RF state.
     */
    static RPT_RF_STATE p25RFState(const p25::Control& control);
    /**
     * @brief Gets the last P25 network destination ID.
     * @param control P25 control instance.
     * @return uint32_t Last network destination ID.
     */
    static uint32_t p25NetLastDstId(const p25::Control& control);
    /**
     * @brief Gets the last P25 network source ID.
     * @param control P25 control instance.
     * @return uint32_t Last network source ID.
     */
    static uint32_t p25NetLastSrcId(const p25::Control& control);
    static uint8_t p25NetAlgId(const p25::Control& control);
    static uint32_t p25NetKId(const p25::Control& control);
    static void p25NetMI(const p25::Control& control, uint8_t* mi);
    /**
     * @brief Gets the air addresses of the two parties of a permitted unit-to-unit call on a voice channel host.
     * @param control P25 controller.
     * @param[out] srcAddress Address of the calling party.
     * @param[out] dstAddress Address of the called party.
     */
    static void p25PermittedUnitAddresses(const p25::Control& control, uint32_t& srcAddress, uint32_t& dstAddress);
    /**
     * @brief Gets the currently permitted P25 destination ID.
     * @param control P25 control instance.
     * @return uint32_t Permitted destination ID.
     */
    static uint32_t p25PermittedDstId(const p25::Control& control);
    /**
     * @brief Names an RF terminator's link control for the network as the host does before sending it.
     * @param control P25 control instance.
     * @param[in,out] lc Terminator link control; rewritten with the network naming.
     * @param[in,out] controlByte Network control byte; naming flags are added.
     * @return bool True if the terminator can be named; otherwise, false.
     */
    static bool p25RfTerminatorNetworkNaming(const p25::Control& control, p25::lc::LC& lc, uint8_t& controlByte);
    /**
     * @brief Hands an In-Call Control command from the network to a P25 controller.
     * @param control P25 control instance.
     * @param command In-Call Control command.
     * @param dstId Destination ID of the call the command names.
     */
    static void p25ProcessInCallCtrl(p25::Control& control, network::NET_ICC::ENUM command, uint32_t dstId);
    /**
     * @brief Gets whether P25 tail is currently active on idle transition.
     * @param control P25 control instance.
     * @return bool True if tail-on-idle is set.
     */
    static bool p25TailOnIdle(const p25::Control& control);
    /**
     * @brief Gets the P25 network watchdog timer.
     * @param control P25 control instance.
     * @return Timer& Reference to the network watchdog timer.
     */
    static Timer& p25NetworkWatchdog(p25::Control& control);
    /**
     * @brief Gets the P25 network talkgroup hang timer.
     * @param control P25 control instance.
     * @return Timer& Reference to the network TG hang timer.
     */
    static Timer& p25NetTGHang(p25::Control& control);
    /**
     * @brief Gets the P25 RF talkgroup hang timer.
     * @param control P25 control instance.
     * @return Timer& Reference to the RF TG hang timer.
     */
    static Timer& p25RFTGHang(p25::Control& control);
    /**
     * @brief Gets the P25 RF loss watchdog timer.
     * @param control P25 control instance.
     * @return Timer& Reference to the RF loss watchdog timer.
     */
    static Timer& p25RFLossWatchdog(p25::Control& control);
    /**
     * @brief Configures P25 RF grant talkgroup steering for a test.
     * @param control P25 control instance.
     * @param enabled Flag indicating whether RF grant steering is enabled.
     * @param dedicated Flag indicating whether the control channel is dedicated.
     */
    static void p25ConfigureRFGrantSteering(p25::Control& control, bool enabled, bool dedicated);
    /**
     * @brief Configures whether a dedicated P25 control channel carries voice.
     * @param control P25 control instance.
     * @param enabled Flag indicating voice on the control channel is enabled.
     */
    static void p25SetVoiceOnControl(p25::Control& control, bool enabled);
    /**
     * @brief Gives a P25 voice channel host the control channel it reports to, as the host configuration does.
     * @param control P25 control instance.
     * @param controlCh Control channel data (RPC address and port).
     * @param notifyCC Flag indicating the host notifies the control channel of call terminations and grant touches.
     */
    static void p25SetControlChannel(p25::Control& control, const ::lookups::VoiceChData& controlCh, bool notifyCC);
    /**
     * @brief Runs P25 network-voice admission for a test call.
     * @param control P25 control instance.
     * @param srcId Source radio ID.
     * @param dstId Destination ID.
     * @returns bool True when the network voice frame must be discarded.
     */
    static bool p25CheckNetworkVoiceAdmission(p25::Control& control, uint32_t srcId, uint32_t dstId);
    /**
     * @brief Tests whether the P25 affiliation table contains a grant.
     * @param control P25 control instance.
     * @param dstId Destination ID to test.
     * @returns bool True if the destination is granted; otherwise, false.
     */
    static bool p25IsGranted(const p25::Control& control, uint32_t dstId);
    /**
     * @brief Seeds a P25 grant for a steering-policy test.
     * @param control P25 control instance.
     * @param srcId Source radio ID.
     * @param dstId Destination ID.
     * @param netGranted Flag indicating whether the grant originated from the network.
     * @returns bool True if the grant was created; otherwise, false.
     */
    static bool p25SeedGrant(p25::Control& control, uint32_t srcId, uint32_t dstId, bool netGranted);
    /**
     * @brief Seeds a P25 unit-to-unit grant for a call-procedure test.
     * @param control P25 control instance.
     * @param srcId Source radio ID.
     * @param dstId Destination radio ID.
     * @returns bool True if the grant was created; otherwise, false.
     */
    static bool p25SeedU2UGrant(p25::Control& control, uint32_t srcId, uint32_t dstId);
    /**
     * @brief Airs a P25 unit-to-unit voice channel grant between two parties, as unit call control does on an
     *  authoritative control channel.
     * @param control P25 control instance.
     * @param src Source party (address and home identity).
     * @param dst Destination party (address and home identity).
     * @param serviceOptions Service options of the grant.
     * @returns bool True if the grant was aired; otherwise, false.
     */
    static bool p25WriteUnitGrant(p25::Control& control, const p25::UnitParty& src, const p25::UnitParty& dst,
        uint8_t serviceOptions);
    /**
     * @brief Airs an alternate multiple block trunking packet immediately, as the control channel helpers do.
     * @param control P25 control instance.
     * @param ambt Packet to air.
     */
    static void p25WriteAMBT(p25::Control& control, p25::lc::AMBT* ambt);
    /**
     * @brief Airs a P25 unit-to-unit answer request for a call set up by unit call control.
     * @param control P25 control instance.
     * @param caller Calling party (address and home identity).
     * @param called Called party (address and home identity).
     * @param serviceOptions Service options of the request.
     */
    static void p25WriteUUAnsReq(p25::Control& control, const p25::UnitParty& caller, const p25::UnitParty& called,
        uint8_t serviceOptions);
    /**
     * @brief Configures P25 unit-to-unit call-procedure policy for a test.
     * @param control P25 control instance.
     * @param availabilityCheck Flag indicating whether the availability check is enabled.
     */
    static void p25ConfigureU2U(p25::Control& control, bool availabilityCheck);
    /**
     * @brief Registers a P25 unit for a call-procedure test.
     * @param control P25 control instance.
     * @param srcId Radio ID to register.
     */
    static void p25RegisterUnit(p25::Control& control, uint32_t srcId);
    /**
     * @brief Sets P25 site data on the controller and the TSBK/LC encoders.
     * @param control P25 controller.
     * @param siteData Site data to apply.
     */
    static void p25SetSiteData(p25::Control& control, const p25::SiteData& siteData);
    /**
     * @brief Configures P25 roaming registration and enables control signaling.
     * @param control P25 controller.
     * @param allow Flag indicating whether roaming registration is allowed.
     * @param sysIds Permitted home System IDs (empty permits any in the WACN).
     * @param wuidStart First roaming WUID (inclusive).
     * @param wuidEnd Last roaming WUID (inclusive).
     * @param enableControl Flag indicating the host runs a control channel while roaming is configured.
     * @returns bool True if the configuration was applied; otherwise, false.
     */
    static bool p25ConfigureRoaming(p25::Control& control, bool allow, const std::vector<uint32_t>& sysIds,
        uint32_t wuidStart, uint32_t wuidEnd, bool enableControl = true);
    /**
     * @brief Gets the P25 roaming WUID lookup.
     * @param control P25 controller.
     * @returns p25::lookups::P25WuidLookup* WUID lookup.
     */
    static p25::lookups::P25WuidLookup* p25WuidLookup(p25::Control& control);
    /**
     * @brief Determines whether a unit is registered.
     * @param control P25 controller.
     * @param srcId Unit or working unit ID.
     * @returns bool True if registered; otherwise, false.
     */
    static bool p25IsUnitReg(const p25::Control& control, uint32_t srcId);
    /**
     * @brief Determines whether a unit is affiliated to a talkgroup.
     * @param control P25 controller.
     * @param srcId Unit or working unit ID.
     * @param dstId Talkgroup ID.
     * @returns bool True if affiliated; otherwise, false.
     */
    static bool p25IsGroupAff(const p25::Control& control, uint32_t srcId, uint32_t dstId);
    /**
     * @brief Parses a roaming group map as setOptions() does.
     * @param node roamingGroupMap configuration node.
     * @param[out] groupMap Parsed map.
     * @returns bool True if the map is valid; otherwise, false.
     */
    static bool p25ParseRoamingGroupMap(yaml::Node& node, std::unordered_map<uint64_t, uint32_t>& groupMap);
    /**
     * @brief Sets the roaming group map and the strict group policy.
     * @param control P25 controller.
     * @param node roamingGroupMap configuration node.
     * @param strict Flag indicating unmapped groups homed elsewhere are refused.
     * @returns bool True if the map is valid; otherwise, false.
     */
    static bool p25SetRoamingGroupMap(p25::Control& control, yaml::Node& node, bool strict);
    /**
     * @brief Applies the groups a host with no control channel holds without affiliated units, as setOptions does.
     * @param control P25 controller.
     */
    static void p25UpdateRoamingGroupInterest(p25::Control& control);
    /**
     * @brief Resolves a group named by its home identity to this site's working talkgroup.
     * @param control P25 controller.
     * @param netId Group home WACN ID.
     * @param sysId Group home System ID.
     * @param groupId Group ID.
     * @param[out] wgid Working talkgroup.
     * @returns bool True if the group is homed here or mapped; otherwise, false.
     */
    static bool p25ResolveRoamingGroup(p25::Control& control, uint32_t netId, uint32_t sysId, uint32_t groupId, uint32_t& wgid);
    /**
     * @brief Injects a decoded alternate MBT into P25 control signaling.
     * @param control P25 control instance.
     * @param ambt Decoded AMBT.
     * @returns bool True if the AMBT was accepted; otherwise, false.
     */
    static bool p25ProcessAMBT(p25::Control& control, std::unique_ptr<p25::lc::AMBT> ambt);
    /**
     * @brief De-registers a unit through the affiliation table.
     * @param control P25 controller.
     * @param srcId Unit or working unit ID.
     * @param automatic Flag indicating timer-driven de-registration.
     */
    static void p25UnitDereg(p25::Control& control, uint32_t srcId, bool automatic);
    /**
     * @brief Installs the unit de-registration callback normally installed by setOptions().
     * @param control P25 controller.
     */
    static void p25InstallUnitDeregCallback(p25::Control& control);
    /**
     * @brief Installs the grant release callback normally installed by setOptions(), which releases the network grant
     *  and clears the permit on the grant's remote voice channel host.
     * @param control P25 controller.
     */
    static void p25InstallGrantReleaseCallback(p25::Control& control);
    /**
     * @brief Parses a roaming home System ID list as setOptions() does.
     * @param node roamingSysIds configuration node.
     * @param[out] sysIds Parsed System IDs.
     * @returns bool True if the node is absent or a list of clean hexadecimal System IDs; otherwise, false.
     */
    static bool p25ParseRoamingSysIds(yaml::Node& node, std::vector<uint32_t>& sysIds);
    /**
     * @brief Sets whether unauthorized RIDs are automatically inhibited.
     * @param control P25 controller.
     * @param inhibit Flag indicating whether unauthorized RIDs are inhibited.
     */
    static void p25SetInhibitUnauth(p25::Control& control, bool inhibit);
    /**
     * @brief Runs the automatic inhibit of a source ID on a denial.
     * @param control P25 controller.
     * @param srcId Source Radio ID that was denied.
     */
    static void p25DenialInhibit(p25::Control& control, uint32_t srcId);
    /**
     * @brief Hands the controller a ROAM_HOST_WUID_RANGES its FNE sent, as the roaming callback does.
     * @param control P25 controller.
     * @param[in] data Message bytes.
     * @param length Message length in bytes.
     */
    static void p25ProcessFneWuidRanges(p25::Control& control, const uint8_t* data, uint32_t length);
    /**
     * @brief Writes an acknowledgement sourced by the FNE, without a SUID, kept off the network.
     * @param control P25 controller.
     * @param dstId Target address at this site (an own Unit ID or a WUID).
     * @param service Service being acknowledged.
     * @param extended Flag indicating the caller asks for the extended addressing form.
     */
    static void p25WriteAckFNE(p25::Control& control, uint32_t dstId, uint32_t service, bool extended);
    /**
     * @brief Sets the unit registration timeout applied to subsequent registrations.
     * @param control P25 controller.
     * @param seconds Unit registration timeout in seconds.
     */
    static void p25SetUnitRegTimeout(p25::Control& control, uint32_t seconds);
    /**
     * @brief Clocks the P25 site data, affiliation and network announcement timers.
     * @param control P25 controller.
     * @param ms Elapsed time in milliseconds.
     */
    static void p25ClockSiteData(p25::Control& control, uint32_t ms);
    /**
     * @brief Sets roamingAllowUnverified.
     * @param control P25 controller.
     * @param allow Flag indicating FAILED roamers are admitted with REG_FAIL.
     */
    static void p25SetRoamingAllowUnverified(p25::Control& control, bool allow);
    /**
     * @brief Gets the P25 roaming client.
     * @param control P25 controller.
     * @returns p25::RoamingClient* Roaming client.
     */
    static p25::RoamingClient* p25RoamingClient(p25::Control& control);
    /**
     * @brief Gets the ROAMING protocol version the host encodes its messages with.
     * @param control P25 controller.
     * @returns uint8_t Negotiated version, or the implemented one without a network or a usable version.
     */
    static uint8_t p25RoamingVersion(const p25::Control& control);
    /**
     * @brief Gets the P25 roaming group client.
     * @param control P25 controller.
     * @returns p25::RoamingGroupClient* Roaming group client.
     */
    static p25::RoamingGroupClient* p25RoamingGroupClient(p25::Control& control);
    /**
     * @brief Gets the network instance the P25 controller currently references.
     * @param control P25 controller.
     * @returns network::Network* Referenced network, or nullptr once detached.
     */
    static network::Network* p25Network(const p25::Control& control);
    /**
     * @brief Resolves a network SUID to its on-air target address.
     * @param control P25 controller.
     * @param suid SUID.
     * @param[out] rfTarget On-air address.
     * @returns bool True if the SU can be addressed here; otherwise, false.
     */
    static bool p25ResolveNetworkTarget(p25::Control& control, const network::roaming::SUID& suid, uint32_t& rfTarget);
    /**
     * @brief Sets whether TSBK requests are acknowledged with ACK_RSP_FNE (ackRequests).
     * @param control P25 controller.
     * @param ack Flag indicating requests are acknowledged.
     */
    static void p25SetAckTSBKRequests(p25::Control& control, bool ack);
    /**
     * @brief Sets whether network voice of another system carries the explicit source ID link control
     *  (allowExplicitSourceId).
     * @param control P25 controller.
     * @param allow Flag indicating the explicit source ID link control is sent.
     */
    static void p25SetAllowExplicitSourceId(p25::Control& control, bool allow);
    /**
     * @brief Writes an RF voice LDU1 to the network using the given link control.
     * @param control P25 controller.
     * @param lc Link control to place in the RF voice state.
     */
    static void p25WriteVoiceNetwork(p25::Control& control, const p25::lc::LC& lc);
    /**
     * @brief Arms the RF voice call termination timer for a finished call as the RF terminator does.
     * @param control P25 controller.
     * @param srcId On-air source address of the finished RF call.
     * @param dstId Destination address of the finished RF call.
     */
    static void p25ArmCallTermination(p25::Control& control, uint32_t srcId, uint32_t dstId);
    /**
     * @brief Runs an armed RF voice call termination timer out and clocks the controller.
     * @param control P25 controller.
     */
    static void p25RunOutCallTermination(p25::Control& control);
    /**
     * @brief Writes a received RF TDULC to the air and the network.
     * @param control P25 controller.
     * @param lc Terminator link control as received.
     */
    static void p25WriteRFTDULC(p25::Control& control, p25::lc::TDULC* lc);
    /**
     * @brief Releases a network-made grant toward the network as the grant release callback installed by
     *  setOptions() (which the harness does not call) does.
     * @param control P25 controller.
     * @param srcId On-air source address of the grant.
     * @param dstId Destination address of the grant.
     * @param unitToUnit Flag indicating an individual-call grant.
     */
    static void p25WriteNetworkGrantRelease(p25::Control& control, uint32_t srcId, uint32_t dstId, bool unitToUnit);
    /**
     * @brief Writes the RF terminator of a call to the air and the network using the given link control.
     * @param control P25 controller.
     * @param lc Link control to place in the RF voice state.
     */
    static void p25WriteTerminator(p25::Control& control, const p25::lc::LC& lc);
    /**
     * @brief Writes an RF PDU block to the network using the given data header.
     * @param control P25 controller.
     * @param header PDU data header to place in the RF assembler.
     * @param extendedAddress Flag indicating the PDU uses extended addressing.
     */
    static void p25WriteDataNetwork(p25::Control& control, const p25::data::DataHeader& header, bool extendedAddress);
    /**
     * @brief Processes RF SNDCP control data using the given data header.
     * @param control P25 controller.
     * @param header PDU data header to place in the RF assembler.
     * @param[in] userData SNDCP control PDU user data.
     * @param length Length of the SNDCP control PDU user data in bytes.
     * @returns bool True if the SNDCP control data was processed; false if it was rejected (unsupported, undecodable or a
     *  roaming WUID). Forwarding is governed separately by the network write path.
     */
    static bool p25ProcessSNDCPControl(p25::Control& control, const p25::data::DataHeader& header, const uint8_t* userData,
        uint32_t length);
    /**
     * @brief Processes an RF conventional data registration using the given data header.
     * @param control P25 controller.
     * @param header PDU data header to place in the RF assembler.
     * @param extendedAddress Flag indicating the PDU uses extended addressing.
     * @param[in] userData Conventional registration PDU user data.
     * @param length Length of the user data in bytes.
     * @returns bool True if the registration was accepted for forwarding; otherwise, false.
     */
    static bool p25ProcessConvDataReg(p25::Control& control, const p25::data::DataHeader& header, bool extendedAddress,
        const uint8_t* userData, uint32_t length);
    /**
     * @brief Checks whether local SNDCP state exists for a logical link ID.
     * @param control P25 controller.
     * @param llId Logical link ID.
     * @returns bool True if SNDCP state is initialized for the LLID; otherwise, false.
     */
    static bool p25IsSNDCPInitialized(p25::Control& control, uint32_t llId);
    /**
     * @brief Sets whether LLA is required before unit registration.
     * @param control P25 controller.
     * @param required Flag indicating whether LLA is required.
     */
    static void p25SetRequireLLAForReg(p25::Control& control, bool required);
    /**
     * @brief Injects an independently encoded raw TSBK into P25 control signaling.
     * @param control P25 control instance.
     * @param raw Raw 12-byte TSBK including CRC.
     * @returns bool True if the TSBK was accepted; otherwise, false.
     */
    static bool p25ProcessRawTSBK(p25::Control& control, const uint8_t* raw);
    /**
     * @brief Injects an independently encoded raw TSBK through P25 network processing.
     * @param control P25 control instance.
     * @param raw Raw 12-byte TSBK including CRC.
     * @returns bool True if the network TSBK was accepted; otherwise, false.
     */
    static bool p25ProcessNetworkRawTSBK(p25::Control& control, const uint8_t* raw);
    /**
     * @brief Emits a P25 deny response through the RF control-signaling path.
     * @param control P25 control instance.
     * @param srcId Source radio ID.
     * @param dstId Destination ID.
     */
    static void p25WriteDenyResponse(p25::Control& control, uint32_t srcId, uint32_t dstId);
    /**
     * @brief Tests whether one P25 private grant owns the specified RID pair.
     * @param control P25 control instance.
     * @param srcId One participant RID.
     * @param dstId The other participant RID.
     * @returns bool True if the pair resolves to an active private grant.
     */
    static bool p25IsU2UGranted(const p25::Control& control, uint32_t srcId, uint32_t dstId);
    /**
     * @brief Gets the current source RID advertised for a P25 private grant.
     * @param control P25 control instance.
     * @param srcId One private-call participant.
     * @param dstId The other private-call participant.
     * @returns uint32_t Current advertised source RID, or zero.
     */
    static uint32_t p25U2UGrantSource(const p25::Control& control, uint32_t srcId, uint32_t dstId);
    /**
     * @brief Gets the current target RID advertised for a P25 private grant.
     * @param control P25 control instance.
     * @param srcId One private-call participant.
     * @param dstId The other private-call participant.
     * @returns uint32_t Current advertised target RID, or zero.
     */
    static uint32_t p25U2UGrantTarget(const p25::Control& control, uint32_t srcId, uint32_t dstId);
    /**
     * @brief Gets the number of pending P25 U2U availability transactions.
     * @param control P25 control instance.
     * @returns size_t Number of pending transactions.
     */
    static size_t p25PendingU2UCount(const p25::Control& control);
    /**
     * @brief Gets the number of P25 unit-to-unit calls held by unit call control.
     * @param control P25 control instance.
     * @returns size_t Number of call records.
     */
    static size_t p25UnitCallCount(const p25::Control& control);
    /**
     * @brief Gets the number of P25 supplementary data requests waiting for the FNE's response.
     * @param control P25 control instance.
     * @returns size_t Number of pending requests.
     */
    static size_t p25SuppDataRequestCount(const p25::Control& control);
    /**
     * @brief Tells P25 unit call control a unit-to-unit grant is being released, as the grant release callback
     *  installed by setOptions() (which the harness does not call) does.
     * @param control P25 control instance.
     * @param dstId Grant owner address.
     */
    static void p25UnitCallGrantReleased(p25::Control& control, uint32_t dstId);
    /**
     * @brief Finds a group grant request on a group homed in another system that P25 group call control waits on.
     * @param control P25 control instance.
     * @param srcId Requesting unit (on-air address).
     * @param wgid Local talkgroup.
     * @param[out] netSrcId Requester as the GRANT_REQ names it.
     * @param[out] roamFlags GRANT_REQ byte 19 party flags.
     * @param[out] sgid Group named by the GRANT_REQ.
     * @returns bool True if such a request is pending; otherwise, false.
     */
    static bool p25GroupCallRequest(const p25::Control& control, uint32_t srcId, uint32_t wgid, uint32_t& netSrcId, uint8_t& roamFlags,
        network::roaming::SGID& sgid);
    /**
     * @brief Gets the number of group grant requests P25 group call control waits on.
     * @param control P25 control instance.
     * @returns size_t Number of pending requests.
     */
    static size_t p25GroupCallRequestCount(const p25::Control& control);
    /**
     * @brief Finds the group homed in another system P25 group call control granted a talkgroup for.
     * @param control P25 control instance.
     * @param wgid Local talkgroup.
     * @param[out] sgid Group homed in another system.
     * @returns bool True if the talkgroup is granted for such a group; otherwise, false.
     */
    static bool p25GroupCallGrant(const p25::Control& control, uint32_t wgid, network::roaming::SGID& sgid);
    /**
     * @brief Tells P25 group call control a grant is being released, as the grant release callback installed by
     *  setOptions() (which the harness does not call) does.
     * @param control P25 control instance.
     * @param wgid Talkgroup of the grant.
     * @returns bool True if the grant was made for a group homed in another system; otherwise, false.
     */
    static bool p25GroupCallGrantReleased(p25::Control& control, uint32_t wgid);
    /**
     * @brief Gets P25 unit call control, to drive its public entry points directly.
     * @param control P25 control instance.
     * @returns p25::UnitCallControl* Unit call control (owned by the P25 control).
     */
    static p25::UnitCallControl* p25UnitCall(p25::Control& control);
    /**
     * @brief Gets P25 group call control, to drive its public entry points directly.
     * @param control P25 control instance.
     * @returns p25::GroupCallControl* Group call control (owned by the P25 control).
     */
    static p25::GroupCallControl* p25GroupCall(p25::Control& control);
    /**
     * @brief Gets P25 supplementary data control, to drive its public entry points directly.
     * @param control P25 control instance.
     * @returns p25::SuppDataControl* Supplementary data control (owned by the P25 control).
     */
    static p25::SuppDataControl* p25SuppData(p25::Control& control);
    /**
     * @brief Gets the number of deliveries P25 supplementary data control holds (waiting for the destination
     *  unit's acknowledgement, or answered and lingering).
     * @param control P25 control instance.
     * @returns size_t Number of delivery records.
     */
    static size_t p25SuppDataDeliveryCount(const p25::Control& control);
    /**
     * @brief Names a unit by its on-air address at this site, as P25 control does for RF requests.
     * @param control P25 control instance.
     * @param address Address on air.
     * @param[out] party Unit party.
     * @returns bool True if the address names a unit here; otherwise, false.
     */
    static bool p25AirUnitParty(const p25::Control& control, uint32_t address, p25::UnitParty& party);
    /**
     * @brief Gets the group homed in another system the current P25 voice channel permit names.
     * @param control P25 control instance.
     * @returns network::roaming::SGID Group; Group ID 0 when the permit names none.
     */
    static network::roaming::SGID p25PermittedGroup(const p25::Control& control);
    /**
     * @brief Finds the local talkgroup a group homed in another system is served on at this P25 site.
     * @param control P25 control instance.
     * @param sgid Group named by its home identity.
     * @param[out] wgid Local talkgroup.
     * @returns bool True if the group is served here; otherwise, false.
     */
    static bool p25RoamingGroupHeld(const p25::Control& control, const network::roaming::SGID& sgid, uint32_t& wgid);
    /**
     * @brief Delivers a voice-channel permit RPC request to a P25 controller through its wire form.
     * @param control P25 controller.
     * @param req Permit request body.
     * @returns bool True if the controller replied OK; otherwise, false.
     */
    static bool p25PermitTG(p25::Control& control, json::object& req);
    /**
     * @brief Tests a network destination against the current P25 voice-channel permit.
     * @param control P25 controller.
     * @param dstId Destination as the network message names it.
     * @param dstSuid Flag indicating the destination is named by its home identity.
     * @param netId Message header WACN ID.
     * @param sysId Message header System ID.
     * @param srcSuid Flag indicating the source is named by its home identity.
     * @returns bool True if the destination is a permitted party; otherwise, false.
     */
    static bool p25IsPermittedNetworkTarget(const p25::Control& control, uint32_t dstId, bool dstSuid, uint32_t netId, uint32_t sysId,
        bool srcSuid = false);
    /**
     * @brief Names the parties of unit-to-unit voice from RF for the network, as a P25 controller does.
     * @param control P25 controller.
     * @param srcId On-air source address.
     * @param dstId On-air destination address.
     * @param[out] naming Network identities and message header flags.
     * @returns bool True if the voice can be named for the network; otherwise, false.
     */
    static bool p25RfUnitVoiceNaming(const p25::Control& control, uint32_t srcId, uint32_t dstId, p25::UnitNaming& naming);
    /**
     * @brief Advances P25 U2U availability transaction timers.
     * @param control P25 control instance.
     * @param ms Elapsed milliseconds.
     */
    static void p25ClockU2U(p25::Control& control, uint32_t ms);
    /**
     * @brief Sets whether P25 SNDCP support is enabled.
     * @param control P25 control instance.
     * @param enabled True to enable SNDCP support; otherwise, false.
     */
    static void p25SetSNDCPSupport(p25::Control& control, bool enabled);
    /**
     * @brief Tests whether the P25 voice channel holds an SNDCP data permit.
     * @param control P25 control instance.
     * @returns bool True if a data permit is held; otherwise, false.
     */
    static bool p25PermittedData(const p25::Control& control);
    /**
     * @brief Advances the P25 data channel keep-alive and permit hold timers.
     * @param control P25 control instance.
     * @param ms Elapsed milliseconds.
     */
    static void p25HandleDataChannelKeepAlive(p25::Control& control, uint32_t ms);
    /**
     * @brief Sets the remaining P25 native-modem PDU pacing guard.
     * @param control P25 control instance.
     * @param ms Remaining pacing guard in milliseconds (0 clears it).
     */
    static void p25SetRFPDUPacing(p25::Control& control, uint32_t ms);
    /**
     * @brief Queues a tagged DMR frame for transmission to the modem.
     * @param control DMR control instance.
     * @param slotNo DMR slot number (1 or 2).
     * @param[in] data Tagged frame data.
     */
    static void dmrAddFrame(dmr::Control& control, uint32_t slotNo, const uint8_t* data);
    /**
     * @brief Queues a tagged P25 frame for transmission to the modem.
     * @param control P25 control instance.
     * @param[in] data Tagged frame data.
     * @param length Length of the tagged frame in bytes.
     * @returns bool True if the frame was queued; otherwise, false.
     */
    static bool p25AddFrame(p25::Control& control, const uint8_t* data, uint32_t length);
    /**
     * @brief Copies the encoded data block that follows a response header out of a received RF PDU.
     * @param[in] rfPDU Received RF PDU bits, starting with the preamble.
     * @param rfPDUBits Number of valid bits held in rfPDU.
     * @param[out] block Buffer of at least P25_PDU_FEC_LENGTH_BYTES receiving the encoded block.
     * @returns bool True if the data block was received and copied; otherwise, false.
     */
    static bool p25ResponseDataBlock(const uint8_t* rfPDU, uint32_t rfPDUBits, uint8_t* block);
    /**
     * @brief Queues a tagged NXDN frame for transmission to the modem.
     * @param control NXDN control instance.
     * @param[in] data Tagged frame data.
     */
    static void nxdnAddFrame(nxdn::Control& control, const uint8_t* data);
    /**
     * @brief Sets the modem's reported DMR ring buffer space.
     * @param modem Modem instance.
     * @param slotNo DMR slot number (1 or 2).
     * @param space Reported DMR space in bytes.
     */
    static void modemSetDMRSpace(modem::Modem& modem, uint32_t slotNo, uint32_t space);
    /**
     * @brief Sets the modem's reported P25 ring buffer space.
     * @param modem Modem instance.
     * @param space Reported P25 space in bytes.
     */
    static void modemSetP25Space(modem::Modem& modem, uint32_t space);
    /**
     * @brief Sets the modem's reported NXDN ring buffer space.
     * @param modem Modem instance.
     * @param space Reported NXDN space in bytes.
     */
    static void modemSetNXDNSpace(modem::Modem& modem, uint32_t space);
    /**
     * @brief Sets the modem protocol version reported by the test fixture.
     * @param modem Modem instance.
     * @param version Modem protocol version.
     */
    static void modemSetProtocolVersion(modem::Modem& modem, uint8_t version);
    /**
     * @brief Stores an MFID transaction for P25 control-signaling tests.
     */
    static void p25StoreMFId(p25::Control& control, uint32_t srcId, uint32_t dstId,
        uint8_t lco, uint8_t mfId, uint32_t timeoutSeconds);
    /**
     * @brief Resolves an MFID transaction with a caller-provided fallback.
     */
    static uint8_t p25TransactionMFId(const p25::Control& control, uint32_t srcId,
        uint32_t dstId, uint8_t lco, uint8_t fallback);
    /**
     * @brief Tests whether an exact MFID transaction exists.
     */
    static bool p25HasMFIdTransaction(const p25::Control& control, uint32_t srcId,
        uint32_t dstId, uint8_t lco);
    /**
     * @brief Clears one exact MFID transaction.
     */
    static void p25ClearMFId(p25::Control& control, uint32_t srcId, uint32_t dstId, uint8_t lco);
    /**
     * @brief Clears MFID transactions by LCO and optional subscriber.
     */
    static void p25ClearMFIds(p25::Control& control, uint8_t lco, uint32_t subscriberId = 0U);
    /**
     * @brief Gets the legacy ambient MFID compatibility value.
     */
    static uint8_t p25LastMFId(const p25::Control& control);
    /**
     * @brief Sets the legacy ambient MFID compatibility value.
     */
    static void p25SetLastMFId(p25::Control& control, uint8_t mfId);
    /**
     * @brief Sets whether a group affiliation requires the unit to be registered.
     * @param control P25 control instance.
     * @param verifyReg Flag indicating a group affiliation from an unregistered unit is denied.
     */
    static void p25SetVerifyReg(p25::Control& control, bool verifyReg);
    /**
     * @brief Sets whether a refused group affiliation is followed by a unit registration command.
     * @param control P25 control instance.
     * @param demand Flag indicating a refused group affiliation demands unit registration.
     */
    static void p25SetDemandUnitRegForRefusedAff(p25::Control& control, bool demand);
    /**
     * @brief Releases a P25 grant for a steering-policy test.
     * @param control P25 control instance.
     * @param dstId Destination ID to release.
     * @returns bool True if the grant was released; otherwise, false.
     */
    static bool p25ReleaseGrant(p25::Control& control, uint32_t dstId);
    /**
     * @brief Releases the active P25 private grant involving a radio ID.
     * @param control P25 control instance.
     * @param unitId RID of either private-call participant.
     * @returns bool True if a private grant was released.
     */
    static bool p25ReleaseU2UGrant(p25::Control& control, uint32_t unitId);
    /**
     * @brief Applies the P25 voice-channel grant-release policy.
     * @param control P25 control instance.
     * @param dstId Destination-keyed grant owner reported by the voice channel.
     */
    static void p25VoiceChannelReleaseGrant(p25::Control& control, uint32_t dstId);
    /**
     * @brief Writes a P25 RF TDULC channel-release frame.
     * @param control P25 control instance.
     * @param group True for group traffic, false for private traffic.
     * @param srcId Source subscriber ID.
     * @param dstId Selected destination ID.
     */
    static void p25WriteRFChannelRelease(p25::Control& control, bool group,
        uint32_t srcId, uint32_t dstId);
    /**
     * @brief Gets the last P25 RF destination ID.
     * @param control P25 control instance.
     * @returns uint32_t Last RF destination ID.
     */
    static uint32_t p25RFLastDstId(const p25::Control& control);
    /**
     * @brief Forces P25 control network state and last IDs for targeted recovery-path tests.
     * @param control P25 control instance.
     * @param netState Network state to set.
     * @param srcId Last network source ID to set.
     * @param dstId Last network destination ID to set.
     */
    static void p25SetNetState(p25::Control& control, RPT_NET_STATE netState, uint32_t srcId, uint32_t dstId);
    /**
     * @brief Forces P25 control into active RF call state for tests.
     * @param control P25 control instance.
     * @param srcId Source ID to apply to control state.
     * @param dstId Destination ID to apply to control state.
     */
    static void p25SetRFCall(p25::Control& control, uint32_t srcId, uint32_t dstId);
    /**
     * @brief Returns P25 control to the RF listening state after a synthetic RF call.
     * @param control P25 control instance.
     */
    static void p25ClearRFCall(p25::Control& control);
    /**
     * @brief Forces P25 control into RF rejected state for tests.
     * @param control P25 control instance.
     */
    static void p25SetRFRejected(p25::Control& control);
    /**
     * @brief Encodes a valid P25 NID for a given DUID into a test RF frame.
     * @param control P25 control instance.
     * @param frame RF frame buffer (tag and data) to update.
     * @param duid DUID to encode into frame NID bits.
     */
    static void p25StampRFFrameNID(p25::Control& control, uint8_t* frame, p25::defines::DUID::E duid);

    /** 
     * @brief Gets a P25 Phase 2 slot for tests. 
     * @param control P25 Phase 2 control instance.
     * @param slotNo Slot number to retrieve.
     * @return p25::phase2::Slot& Reference to the requested Phase 2 slot.
     */
    static p25::phase2::Slot& p25P2Slot(p25::phase2::Control& control, uint32_t slotNo);
    /** 
     * @brief Gets P25 Phase 2 RF state. 
     * @param slot P25 Phase 2 slot instance.
     * @return RPT_RF_STATE Current RF state of the slot.
     */
    static RPT_RF_STATE p25P2RFState(const p25::phase2::Slot& slot);
    /** 
     * @brief Forces P25 Phase 2 RF state for recovery-path tests. 
     * @param slot P25 Phase 2 slot instance.
     * @param state RF state to set for the slot.
     */
    static void p25P2SetRFState(p25::phase2::Slot& slot, RPT_RF_STATE state);
    /** 
     * @brief Gets P25 Phase 2 last source ID. 
     * @param slot P25 Phase 2 slot instance.
     * @return uint32_t Last source ID of the slot.
     */
    static uint32_t p25P2LastSrcId(const p25::phase2::Slot& slot);
    /** 
     * @brief Gets P25 Phase 2 last destination ID. 
     * @param slot P25 Phase 2 slot instance.
     * @return uint32_t Last destination ID of the slot.
     */
    static uint32_t p25P2LastDstId(const p25::phase2::Slot& slot);
    /** 
     * @brief Gets P25 Phase 2 RF scramble offset. 
     * @param slot P25 Phase 2 slot instance.
     * @return uint16_t RF scramble offset of the slot.
     */
    static uint16_t p25P2RFScrambleOffset(const p25::phase2::Slot& slot);
    /** 
     * @brief Gets P25 Phase 2 network scramble offset. 
     * @param slot P25 Phase 2 slot instance.
     * @return uint16_t Network scramble offset of the slot.
     */
    static uint16_t p25P2NetScrambleOffset(const p25::phase2::Slot& slot);
    /** 
     * @brief Gets whether P25 Phase 2 ESS is complete. 
     * @param slot P25 Phase 2 slot instance.
     * @return bool True if ESS is complete, false otherwise.
     */
    static bool p25P2ESSComplete(const p25::phase2::Slot& slot);
    /** 
     * @brief Gets P25 Phase 2 ESS algorithm ID. 
     * @param slot P25 Phase 2 slot instance.
     * @return uint8_t ESS algorithm ID of the slot.
     */
    static uint8_t p25P2ESSAlgId(const p25::phase2::Slot& slot);
    /** 
     * @brief Gets P25 Phase 2 ESS key ID. 
     * @param slot P25 Phase 2 slot instance.
     * @return uint16_t ESS key ID of the slot.
     */
    static uint16_t p25P2ESSKeyId(const p25::phase2::Slot& slot);
    /** 
     * @brief Copies P25 Phase 2 ESS MI. 
     * @param slot P25 Phase 2 slot instance.
     * @param mi Buffer to copy the ESS MI into.
     */
    static void p25P2ESSMI(const p25::phase2::Slot& slot, uint8_t* mi);
    /** 
     * @brief Gets the RF VCH lifecycle state. 
     * @param slot P25 Phase 2 slot instance.
     * @return p25::phase2::Slot::VCH_STATE RF VCH lifecycle state of the slot.
     */
    static p25::phase2::Slot::VCH_STATE p25P2RFVCHState(const p25::phase2::Slot& slot);
    /** 
     * @brief Gets the network VCH lifecycle state. 
     * @param slot P25 Phase 2 slot instance.
     * @return p25::phase2::Slot::VCH_STATE Network VCH lifecycle state of the slot.
     */
    static p25::phase2::Slot::VCH_STATE p25P2NetVCHState(const p25::phase2::Slot& slot);
    /** 
     * @brief Gets the decoded Phase 2 DUID. 
     * @param slot P25 Phase 2 slot instance.
     * @return p25::defines::P2_DUID::E Decoded Phase 2 DUID of the slot.
     */
    static p25::defines::P2_DUID::E p25P2DUID(const p25::phase2::Slot& slot);
    /** 
     * @brief Gets the decoded inbound FACCH PTT count. 
     * @param slot P25 Phase 2 slot instance.
     * @return uint8_t Decoded inbound FACCH PTT count of the slot.
     */
    static uint8_t p25P2RFPTTCount(const p25::phase2::Slot& slot);
    /**
     * @brief Gets the number of RF frames received.
     * @param slot P25 Phase 2 slot instance.
     * @return uint32_t Number of RF frames received by the slot.
     */
    static uint32_t p25P2RFFrames(const p25::phase2::Slot& slot);
    /**
     * @brief Gets the number of network frames received.
     * @param slot P25 Phase 2 slot instance.
     * @return uint32_t Number of network frames received by the slot.
     */
    static uint32_t p25P2NetFrames(const p25::phase2::Slot& slot);
    /**
     * @brief Gets the number of network frames lost.
     * @param slot P25 Phase 2 slot instance.
     * @return uint32_t Number of network frames lost by the slot.
     */
    static uint32_t p25P2NetLost(const p25::phase2::Slot& slot);
    /**
     * @brief Gets the number of network frames missed.
     * @param slot P25 Phase 2 slot instance.
     * @return uint32_t Number of network frames missed by the slot.
     */
    static uint32_t p25P2NetMissed(const p25::phase2::Slot& slot);
    /**
     * @brief Gets the number of RF bits received.
     * @param slot P25 Phase 2 slot instance.
     * @return uint32_t Number of RF bits received by the slot.
     */
    static uint32_t p25P2RFBits(const p25::phase2::Slot& slot);
    /**
     * @brief Gets the number of network bits received.
     * @param slot P25 Phase 2 slot instance.
     * @return uint32_t Number of network bits received by the slot.
     */
    static uint32_t p25P2NetBits(const p25::phase2::Slot& slot);
    /**
     * @brief Gets the number of RF errors.
     * @param slot P25 Phase 2 slot instance.
     * @return uint32_t Number of RF errors of the slot.
     */
    static uint32_t p25P2RFErrs(const p25::phase2::Slot& slot);
    /**
     * @brief Gets the number of network errors.
     * @param slot P25 Phase 2 slot instance.
     * @return uint32_t Number of network errors of the slot.
     */
    static uint32_t p25P2NetErrs(const p25::phase2::Slot& slot);

    /**
     * @brief Injects a synthetic P25 network call start via voice packet path.
     * @param control P25 control instance.
     * @param lc Link control data for synthetic call.
     * @param lsd Low speed data for synthetic call.
     */
    static void p25StartNetCall(p25::Control& control, const p25::lc::LC& lc, const p25::data::LowSpeedData& lsd);
    static void p25UpdateNetEncryption(p25::Control& control, const p25::lc::LC& lc, const p25::data::LowSpeedData& lsd);
    /**
     * @brief Injects synthetic P25 network call termination via voice packet path.
     * @param control P25 control instance.
     * @param lc Link control data for synthetic termination.
     * @param duid DUID to use for termination frame.
     * @return bool True if termination processing succeeds.
     */
    static bool p25TerminateNetCall(p25::Control& control, const p25::lc::LC& lc, p25::defines::DUID::E duid = p25::defines::DUID::TDU);
    /**
     * @brief Attempts to write a synthetic P25 RF voice frame to the network.
     * @param control P25 control instance.
     * @param srcId Source radio ID.
     * @param dstId Destination radio or talkgroup ID.
     * @param group True for group traffic; false for unit-to-unit traffic.
     */
    static void p25WriteRFVoiceToNetwork(p25::Control& control, uint32_t srcId, uint32_t dstId, bool group);
    /**
     * @brief Tests whether ungranted voice from RF may be granted only on request through roaming call control.
     * @param control P25 control instance.
     * @param srcId On-air source address.
     * @param dstId On-air destination address.
     * @param group True for group voice; false for unit-to-unit voice.
     * @param emergency True for an emergency call.
     * @returns bool True if the voice takes no self-grant.
     */
    static bool p25RFRoamingGrantRequired(p25::Control& control, uint32_t srcId, uint32_t dstId, bool group, bool emergency);
    /**
     * @brief Processes one queued P25 network frame.
     * @param control P25 control instance.
     */
    static void p25ProcessNetworkQueue(p25::Control& control);
    /**
     * @brief Configures synthetic P25 OTA radio-alias transmission.
     * @param control P25 control instance.
     * @param enabled Flag indicating alias transmission is enabled.
     * @param motorola Flag indicating Motorola TDULCs are selected.
     */
    static void p25ConfigureRadioAlias(p25::Control& control, bool enabled, bool motorola);
    /**
     * @brief Applies one synthetic Harris radio-alias scheduling step.
     * @param control P25 control instance.
     * @param lc Link control candidate to modify.
     * @param phase Alias conveyance phase.
     * @return bool True when the candidate was replaced by an alias LC.
     */
    static bool p25ApplyRadioAlias(p25::Control& control, p25::lc::LC& lc, uint8_t& phase);
    /**
     * @brief Queues Motorola radio-alias TDULCs for a synthetic completed call.
     * @param control P25 control instance.
     * @param lc Completed-call link control.
     */
    static void p25WriteMotorolaAlias(p25::Control& control, const p25::lc::LC& lc);
    /**
     * @brief Selects the next secondary active talkgroup for a P25 voice channel.
     */
    static bool p25NextActiveTalkgroups(p25::Control& control, const std::vector<uint32_t>& activeTG,
        uint8_t& groupUpdtIndex, const uint32_t& dstId, uint32_t& dstIdB, bool& hasDstIdB);
    /** @} */

    /**
     * @name NXDN
     * @brief NXDN accessors and RF/network call setup helpers.
     */
    /**
     * @brief Gets the current network state for NXDN control.
     * @param control NXDN control instance.
     * @return RPT_NET_STATE Current network state.
     */
    static RPT_NET_STATE nxdnNetState(const nxdn::Control& control);
    /**
     * @brief Gets the current RF state for NXDN control.
     * @param control NXDN control instance.
     * @return RPT_RF_STATE Current RF state.
     */
    static RPT_RF_STATE nxdnRFState(const nxdn::Control& control);
    /**
     * @brief Gets the last NXDN network destination ID.
     * @param control NXDN control instance.
     * @return uint32_t Last network destination ID.
     */
    static uint32_t nxdnNetLastDstId(const nxdn::Control& control);
    /**
     * @brief Gets the last NXDN network source ID.
     * @param control NXDN control instance.
     * @return uint32_t Last network source ID.
     */
    static uint32_t nxdnNetLastSrcId(const nxdn::Control& control);
    static uint8_t nxdnNetAlgId(const nxdn::Control& control);
    static uint8_t nxdnNetKId(const nxdn::Control& control);
    static void nxdnNetMI(const nxdn::Control& control, uint8_t* mi);
    /**
     * @brief Gets the currently permitted NXDN destination ID.
     * @param control NXDN control instance.
     * @return uint32_t Permitted destination ID.
     */
    static uint32_t nxdnPermittedDstId(const nxdn::Control& control);
    /**
     * @brief Gets the NXDN network watchdog timer.
     * @param control NXDN control instance.
     * @return Timer& Reference to the network watchdog timer.
     */
    static Timer& nxdnNetworkWatchdog(nxdn::Control& control);
    /**
     * @brief Gets the NXDN network talkgroup hang timer.
     * @param control NXDN control instance.
     * @return Timer& Reference to the network TG hang timer.
     */
    static Timer& nxdnNetTGHang(nxdn::Control& control);
    /**
     * @brief Gets the NXDN RF talkgroup hang timer.
     * @param control NXDN control instance.
     * @return Timer& Reference to the RF TG hang timer.
     */
    static Timer& nxdnRFTGHang(nxdn::Control& control);
    /**
     * @brief Gets the retained NXDN RF destination.
     * @param control NXDN control instance.
     * @return uint32_t Last RF destination ID.
     */
    static uint32_t nxdnRFLastDstId(const nxdn::Control& control);
    /**
     * @brief Gets the NXDN RF loss watchdog timer.
     * @param control NXDN control instance.
     * @return Timer& Reference to the RF loss watchdog timer.
     */
    static Timer& nxdnRFLossWatchdog(nxdn::Control& control);
    /**
     * @brief Forces NXDN control into active RF call state for tests.
     * @param control NXDN control instance.
     * @param srcId Source ID to apply to control state.
     * @param dstId Destination ID to apply to control state.
     */
    static void nxdnSetRFCall(nxdn::Control& control, uint32_t srcId, uint32_t dstId);
    /**
     * @brief Forces NXDN control into residual RF talkgroup hang state for tests.
     * @param control NXDN control instance.
     * @param srcId Source ID to retain as the last RF source.
     * @param dstId Destination ID to retain as the last RF destination.
     */
    static void nxdnSetRFHang(nxdn::Control& control, uint32_t srcId, uint32_t dstId);
    /**
     * @brief Returns NXDN control to RF listening state after a synthetic RF call.
     * @param control NXDN control instance.
     */
    static void nxdnClearRFCall(nxdn::Control& control);
    /**
     * @brief Forces NXDN control into RF rejected state for tests.
     * @param control NXDN control instance.
     */
    static void nxdnSetRFRejected(nxdn::Control& control);
    /**
     * @brief Injects a synthetic NXDN RF call start frame.
     * @param control NXDN control instance.
     * @param srcId Source ID for synthetic call.
     * @param dstId Destination ID for synthetic call.
     * @param group True for group call, false for individual call.
     * @param encrypted True to mark the synthetic call as encrypted.
     * @return bool True if frame processing succeeds.
     */
    static bool nxdnStartRFCall(nxdn::Control& control, uint32_t srcId, uint32_t dstId,
        bool group = true, bool encrypted = false);
    /**
     * @brief Sets whether NXDN legacy radios are auto-registered to groups on voice traffic.
     * @param control NXDN control instance.
     * @param enabled True to auto-register legacy radios.
     */
    static void nxdnSetLegacyGroupReg(nxdn::Control& control, bool enabled);
    /**
     * @brief Injects a synthetic NXDN network call start frame.
     * @param control NXDN control instance.
     * @param lc Link control data for synthetic call start.
     * @return bool True if network processing succeeds.
     */
    static bool nxdnStartNetCall(nxdn::Control& control, const nxdn::lc::RTCH& lc);
    /** @} */

    /**
     * @name P25 loopback harness
     * @brief Helpers used by the P25 roaming loopback harness.
     */
    /** @{ */
    /**
     * @brief Clocks the P25 data handler, which dispatches an RF PDU held by the native modem pacing guard.
     * @param control P25 controller.
     * @param ms Milliseconds.
     */
    static void p25ClockData(p25::Control& control, uint32_t ms);
    /**
     * @brief Tests whether an RF PDU is held by, or still spaced by, the native modem pacing guard.
     * @param control P25 controller.
     * @returns bool True if a PDU is held or the guard is running.
     */
    static bool p25RFPDUPaced(p25::Control& control);
    /** @} */
};

#endif // __HOST_TEST_ACCESS_H__
