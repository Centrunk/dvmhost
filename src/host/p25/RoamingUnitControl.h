// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Modem Host Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
/**
 * @file RoamingUnitControl.h
 * @ingroup host_p25
 * @file RoamingUnitControl.cpp
 * @ingroup host_p25
 */
#if !defined(__P25_ROAMING_UNIT_CONTROL_H__)
#define __P25_ROAMING_UNIT_CONTROL_H__

#include "Defines.h"
#include "common/p25/lc/TSBK.h"
#include "p25/RoamingClient.h"
#include "p25/lookups/P25WuidLookup.h"

#include <cstdint>
#include <map>
#include <mutex>

namespace p25
{
    // ---------------------------------------------------------------------------
    //  Class Prototypes
    // ---------------------------------------------------------------------------

    class HOST_SW_API Control;

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Implements roaming SU control at a control channel host: the classification of an inbound source as a
     *  roaming SU (an SU homed to another system, of this or another WACN, served under a pool WUID), the service
     *  policy applied to a roaming SU and to services addressed to one, the classification of a unit registration by
     *  its SUID (roaming SU, Home SU inside the roaming pool) with the local admission checks and Serving
     *  Registration dispatch of a roaming SU's registration, the admission outcome policy (accept, hold,
     *  unverified, deny), the release of its WUID and registration, and the refusal of packet data to a roaming SU.
     *  Every answer on air is written by ControlSignaling.
     *
     *  Threading: processInbound(), processUnit(), processTarget(), processRegistrationRequest(),
     *  processRegistrationResponse(), processRegistration(), processDeregistration() and isHomeRegistration() run
     *  on the modem RF frame thread (ControlSignaling::process()); isPacketDataRefused() and isPacketDataLocal()
     *  run there from the packet data processing (Data). isRoamingUnit() and homeIdentity() are asked by
     *  ControlSignaling on the RF frame thread, and on the host main loop when it writes an answer driven by a
     *  roaming outcome. processOutcome() runs on the host main loop as the RoamingClient outcome callback (from
     *  the client's roaming message handling and clocking, after the client's mutex is released), and inline on
     *  the RF frame thread from processRegistration() when the client sends nothing. release() runs on the host
     *  main loop from the RoamingClient home deregistration and forced expiry callbacks, and on either thread
     *  from processOutcome(). processWuidBinding() runs on the host main loop as the RoamingClient WUID binding
     *  callback and processLocationGroup() as the RoamingGroupClient outcome callback (through RoamingGroupControl).
     *  The only state of its own is the table of location registrations waiting for the FNE, guarded by m_mutex,
     *  which is never held across a call out; the WUID table, the affiliation table and the roaming clients it
     *  uses keep their own protection.
     * @ingroup host_p25
     */
    class HOST_SW_API RoamingUnitControl {
    public:
        /**
         * @brief Initializes a new instance of the RoamingUnitControl class.
         * @param p25 Instance of the Control class.
         */
        explicit RoamingUnitControl(Control* p25);

        /**
         * @brief Classifies the source of an inbound TSBK as a roaming SU and applies the roaming SU service policy
         *  to it (processUnit()) and to a service addressed to a pool WUID (processTarget()). U_REG_REQ and
         *  U_DE_REG_REQ carry the SUID rather than the WUID (TIA-102.AABC-D 2.3.28) and are never classified as
         *  from a roaming SU here; an extended unit-to-unit request or answer names the other unit by its full
         *  identity, so its target is not tested as a pool WUID.
         * @param tsbk Inbound TSBK.
         * @param srcId Source address of the TSBK.
         * @param dstId Destination address of the TSBK.
         * @param extendedUnitTarget Flag indicating the TSBK is an extended unit-to-unit request or answer.
         * @param[out] roamingSrc Set to true when the source is a roaming SU (a pool WUID); otherwise, false.
         * @returns bool True if the TSBK may continue to normal processing; false if the roaming SU policy fully
         *  processed it.
         */
        bool processInbound(lc::TSBK* tsbk, uint32_t srcId, uint32_t dstId, bool extendedUnitTarget, bool& roamingSrc);
        /**
         * @brief Applies the roaming SU service policy to an inbound TSBK from a pool WUID.
         *  Services a roaming SU may use across the network name it by its home identity (group
         *  voice, unit call control, supplementary data, emergency alarm); every other service is
         *  denied or answered locally, and nothing carrying a pool WUID is written to the network.
         * @param tsbk Inbound TSBK.
         * @param srcId Source address (WUID) of the TSBK.
         * @param dstId Destination address of the TSBK.
         * @returns bool True if the TSBK may continue to normal processing; false if the gate fully processed it.
         */
        bool processUnit(lc::TSBK* tsbk, uint32_t srcId, uint32_t dstId);
        /**
         * @brief Applies the roaming SU service policy to an inbound TSBK addressed to a pool WUID.
         *  Reached only for what supplementary data control did not take (no control channel, a
         *  source it does not serve, or a response matching no delivery it aired): unit-addressed
         *  requests are denied (DENY_SYS_UNSUPPORTED_SVC) and responses are consumed without
         *  forwarding, so no pool WUID reaches the network as a target.
         * @param tsbk Inbound TSBK.
         * @param srcId Source address of the TSBK.
         * @param dstId Target address (pool WUID) of the TSBK.
         * @returns bool True if the TSBK may continue to normal processing; false if the gate fully processed it.
         */
        bool processTarget(lc::TSBK* tsbk, uint32_t srcId, uint32_t dstId);
        /**
         * @brief Processes a unit registration request from a roaming SU (another home WACN ID or System ID):
         *  applies the local admission checks, answering a local denial at once, then requests a Serving
         *  Registration from the home and applies the FAILED policy at once when the client sends nothing.
         * @param suid Roaming SUID from the unit registration request.
         */
        void processRegistration(const lookups::P25WuidLookup::SUID& suid);
        /**
         * @brief Processes the roaming part of a unit registration request that is not answered by an LLA
         *  authentication demand. Without roaming the request is a home request, left to the response written as
         *  before; with roaming it is classified by processRegistrationResponse().
         * @param netId WACN ID of the requesting SUID.
         * @param sysId System ID of the requesting SUID.
         * @param unitId Unit ID of the requesting SUID.
         * @returns bool True if the request was answered here; false if the home response is to be written as
         *  before.
         */
        bool processRegistrationRequest(uint32_t netId, uint32_t sysId, uint32_t unitId);
        /**
         * @brief Classifies a unit registration request by its SUID (TIA-102.AABD-B 6.2, 6.4.1.1) and answers every
         *  request that is not a plain Home SU registration: a roaming SU (another home WACN ID or System ID; an SU
         *  of another WACN is always answered in the extended format) is processed by processRegistration(), and a
         *  Home SU whose Unit ID lies inside the roaming WUID pool is refused.
         * @param netId WACN ID of the requesting SUID.
         * @param sysId System ID of the requesting SUID.
         * @param unitId Unit ID of the requesting SUID.
         * @returns bool True if the request was answered here; false for a Home SU, whose response is written as
         *  before.
         */
        bool processRegistrationResponse(uint32_t netId, uint32_t sysId, uint32_t unitId);
        /**
         * @brief Processes the roaming part of a unit de-registration request: an SU homed to another system is
         *  de-registered by its roaming WUID, and a Home SUID whose Unit ID lies in the roaming pool is ignored.
         * @param tsbk Inbound U_DE_REG_REQ TSBK.
         * @param srcId Source address (SUID Unit ID) of the TSBK.
         * @returns bool True if the request was fully processed here; false if it is a home request to be
         *  processed as before.
         */
        bool processDeregistration(lc::TSBK* tsbk, uint32_t srcId);
        /**
         * @brief Tests whether a unit registration request is a home request, handled as without roaming: every
         *  request is when roaming is not allowed, otherwise a request whose SUID names this site's WACN ID and
         *  System ID.
         * @param netId WACN ID of the requesting SUID.
         * @param sysId System ID of the requesting SUID.
         * @returns bool True if the request is a home request; otherwise, false.
         */
        bool isHomeRegistration(uint32_t netId, uint32_t sysId) const;
        /**
         * @brief Tests whether an address at this site is the WUID of a roaming SU (a pool WUID). Such an SU is
         *  authorized by its home system rather than this site's RID ACL, is local only (its WUID is never named
         *  to the network), and is answered by its home identity.
         * @param address On-air address.
         * @returns bool True if the address lies in the site's roaming WUID pool; otherwise, false.
         */
        bool isRoamingUnit(uint32_t address) const;
        /**
         * @brief Finds the home identity of the roaming SU holding a WUID at this site, which names it in every
         *  answer addressed by SUID (an extended acknowledgement, a de-registration acknowledgement).
         * @param wuid On-air address.
         * @param[out] suid Home identity (SUID) of the roaming SU.
         * @returns bool True if the address is a pool WUID assigned to a roaming SU; otherwise, false.
         */
        bool homeIdentity(uint32_t wuid, lookups::P25WuidLookup::SUID& suid) const;
        /**
         * @brief Tests whether packet data service (a conventional data registration or SNDCP control data) is
         *  refused to a logical link: packet data is not served to a roaming SU, since no data service names its
         *  WUID by its home identity.
         * @param llId Logical link ID of the request.
         * @returns bool True if the logical link is a pool WUID and the request is to be denied; otherwise, false.
         */
        bool isPacketDataRefused(uint32_t llId) const;
        /**
         * @brief Tests whether a packet data unit from RF is kept off the network because it names a roaming SU, since
         *  no data service names its WUID by its home identity. The LLID is the source of an unextended PDU and the
         *  destination of an extended-address PDU, whose source is the source LLID.
         * @param llId Logical link ID of the data header.
         * @param extendedAddress Flag indicating the PDU uses extended addressing.
         * @param srcLLId Source logical link ID of an extended-address PDU.
         * @returns bool True if the PDU must not be written to the network; otherwise, false.
         */
        bool isPacketDataLocal(uint32_t llId, bool extendedAddress, uint32_t srcLLId) const;
        /**
         * @brief Applies a Serving Registration outcome on air.
         * @param suid Roaming SUID.
         * @param outcome Outcome.
         * @param profile Service profile from the home.
         * @param onAir Flag indicating an SU request is waiting for an on-air answer.
         * @returns bool True if the SU is (still) admitted locally; otherwise, false.
         */
        bool processOutcome(const network::roaming::SUID& suid, RoamingClient::Outcome outcome,
            const RoamingClient::Profile& profile, bool onAir);
        /**
         * @brief Releases a roaming SU's WUID and registration with no on-air or ROAMING message.
         * @param suid Roaming SUID.
         */
        void release(const lookups::P25WuidLookup::SUID& suid);
        /**
         * @brief Applies the FNE's answer to the WUID binding query of a location registration waiting here: a WUID
         *  the FNE binds to a roaming SU this site may serve leads to a Serving Registration of that SU with presence
         *  confirmed; anything else commands the unit to register (U_REG_CMD).
         * @param wuid System WUID the location registration came from.
         * @param bound Flag indicating the FNE binds the WUID to an SU.
         * @param suid SU the WUID names (with bound).
         * @param sgid Group homed in another system the SU is affiliated to at the site serving it (Group ID 0 for none).
         */
        void processWuidBinding(uint32_t wuid, bool bound, const network::roaming::SUID& suid, const network::roaming::SGID& sgid);
        /**
         * @brief Completes a location registration waiting for the registration of its group homed in another system.
         * @param wuid WUID of the unit.
         * @param wgid Working group ID the unit holds.
         * @param status Group status (network::roaming::RoamGroupStatus::E).
         * @param[out] accepted Set to true when the location registration was accepted; otherwise, false.
         * @returns bool True if the outcome belonged to a waiting location registration; otherwise, false.
         */
        bool processLocationGroup(uint32_t wuid, uint32_t wgid, uint8_t status, bool& accepted);

    private:
        /** @brief Owning P25 control instance. */
        Control* m_p25;

        /**
         * @brief Step a location registration from a WUID not held here is waiting for.
         */
        enum class LocationStage : uint8_t {
            BINDING,                                //!< The FNE is asked which SU the WUID names.
            HOME,                                   //!< The Serving Registration of that SU waits for its home.
            GROUP                                   //!< The registration of the SU's group homed in another system waits.
        };

        /**
         * @brief Location registration (abbreviated LOC_REG_REQ) from a WUID this site does not hold, waiting for the FNE.
         * @ingroup host_p25
         */
        struct LocationRegistration {
            uint32_t wuid = 0U;                     //!< System WUID the request came from.
            uint32_t wgid = 0U;                     //!< Group address of the request (the unit's WGID).
            bool grp = true;                        //!< Flag indicating the request's group address names a talkgroup.
            network::roaming::SUID suid;            //!< SU the FNE binds the WUID to (from LocationStage::HOME).
            network::roaming::SGID sgid;            //!< Group homed in another system the SU is affiliated to (Group ID
                                                    //!<  0 for none).
            LocationStage stage = LocationStage::BINDING;   //!< Step waited for.
            bool inhibit = false;                   //!< Flag indicating the home reports the SU radio inhibited; the
                                                    //!<  command follows the answer to the request.
        };
        /** @brief Guards m_locations. */
        std::mutex m_mutex;
        /** @brief Location registrations waiting for the FNE, by WUID. */
        std::map<uint32_t, LocationRegistration> m_locations;

        /**
         * @brief Applies the local admission checks of a roaming SU's home system: a WACN ID in BEE00 - BEEFF is always
         *  refused, an invalid WACN ID or System ID is refused, and a non-empty roamingSysIds must name the system. A
         *  home of another WACN is checked exactly as a home of another system of this WACN.
         * @param netId Home WACN ID.
         * @param sysId Home System ID.
         * @returns const char* Reason for the denial, or nullptr when the home passes.
         */
        const char* homeDenial(uint32_t netId, uint32_t sysId) const;
        /**
         * @brief Accepts a roaming SU the home authorized: answers REG_ACCEPT, runs the radio inhibit procedure when
         *  the profile is inhibited, and announces the SUID (TIA-102.AABD-B 13.3).
         * @param suid Roaming SUID.
         * @param profile Service profile from the home.
         * @returns uint32_t WUID, or 0 when the pool is exhausted (nothing is sent on air).
         */
        uint32_t accept(const lookups::P25WuidLookup::SUID& suid, const RoamingClient::Profile& profile);
        /**
         * @brief Assigns (or reuses) a roaming SU's WUID and records its unit registration. When the FNE assigns this
         *  site's roaming WUIDs the SU takes the WUID the FNE assigned with the profile, or without one keeps only a
         *  WUID it already holds here; otherwise the WUID comes from this site's own pool.
         * @param suid Roaming SUID.
         * @param profile Service profile carrying the FNE's WUID assignment, or nullptr for none.
         * @returns uint32_t WUID, or 0 when no WUID can be assigned (pool exhausted, or no FNE assignment).
         */
        uint32_t admit(const lookups::P25WuidLookup::SUID& suid, const RoamingClient::Profile* profile = nullptr);
        /**
         * @brief Applies the system WUID the FNE gave with a refresh of a roamer held here. A different WUID moves the
         *  roamer to it and commands the unit, still using the old one, to register again; no WUID, or one another unit
         *  holds here, ends the roamer's registration here (the home is told) and commands re-registration.
         * @param suid Roaming SUID.
         * @param wuid System WUID the FNE gave (0 for none).
         */
        void refreshWuid(const lookups::P25WuidLookup::SUID& suid, uint32_t wuid);
        /**
         * @brief Applies the parts of an admission that follow the answer on air: the emergency-only notice, the radio
         *  inhibit procedure when the profile is inhibited, and the SUID announcement (TIA-102.AABD-B 13.3).
         * @param suid Roaming SUID.
         * @param wuid WUID the SU was admitted under.
         * @param profile Service profile from the home.
         * @param inhibitNow Flag indicating an inhibited profile's command is aired here; a location registration
         *  airs it after its answer instead (TIA-102.AABD-B 6.5.1.2).
         */
        void announceAdmission(const lookups::P25WuidLookup::SUID& suid, uint32_t wuid, const RoamingClient::Profile& profile,
            bool inhibitNow = true);
        /**
         * @brief Airs the radio inhibit of a roamer its home reports inhibited, in the extended format from the FNE
         *  reserved source address of this system (TIA-102.AABD-B 13.3, TIA-102.AABC-E 6.2.6).
         * @param suid Roaming SUID.
         * @param wuid WUID the SU holds here.
         */
        void airInhibit(const lookups::P25WuidLookup::SUID& suid, uint32_t wuid);
        /**
         * @brief Airs the radio inhibit a location registration deferred, once its answer or Unit Registration Command
         *  is on air and while the unit is still registered here.
         * @param loc Location registration that ended.
         */
        void endLocationInhibit(const LocationRegistration& loc);
        /**
         * @brief Denies a roaming SU after a FAILED Serving Registration: optionally releases what this site holds for it
         *  and, when the FNE assigns this site's roaming WUIDs, makes sure the FNE is told the site no longer registers
         *  the SU (ANNC_SUBFUNC_UNIT_DEREG_SUID), so a system WUID the FNE still holds for it behind this site, such as
         *  one reserved while the site was away, is freed. A unit registered here is announced by its deregistration.
         * @param suid Roaming SUID.
         * @param releaseHeld Flag indicating the SU's WUID and registration here are released (release()).
         */
        void releaseDenied(const lookups::P25WuidLookup::SUID& suid, bool releaseHeld);
        /**
         * @brief Starts a location registration (abbreviated LOC_REG_REQ) from a WUID this site does not hold: the unit
         *  is answered ACK_RSP_FNE and the FNE is asked which SU the WUID names; a repeated request while it waits is
         *  answered ACK_RSP_FNE only.
         * @param wuid WUID the request came from.
         * @param wgid Group address of the request.
         * @param grp Flag indicating the group address names a talkgroup.
         */
        void processLocationRegistration(uint32_t wuid, uint32_t wgid, bool grp);
        /**
         * @brief Applies a Serving Registration outcome to the location registration waiting for it: an SU the home
         *  authorized with the WUID the location registration came from is admitted under it and keeps its group;
         *  anything else commands the unit to register.
         * @param suid Roaming SUID.
         * @param outcome Outcome.
         * @param profile Service profile from the home.
         * @param granted Flag indicating the home granted access.
         * @param[out] admitted Set to true when the SU was admitted; otherwise, false.
         * @returns bool True if the outcome belonged to a waiting location registration; otherwise, false.
         */
        bool processLocationOutcome(const network::roaming::SUID& suid, RoamingClient::Outcome outcome, const RoamingClient::Profile& profile,
            bool granted, bool& admitted);
        /**
         * @brief Answers a location registration whose unit is admitted here with its group held (LOC_REG_RSP, standard
         *  MFID, whose acceptance announces the affiliation by the unit's SUID), then airs a radio inhibit the home
         *  reported.
         * @param loc Location registration.
         * @returns bool True if the response accepted the location registration; otherwise, false.
         */
        bool finishLocation(const LocationRegistration& loc);
        /**
         * @brief Ends the location registration waiting for a WUID, if any, and commands the unit to register (U_REG_CMD,
         *  standard MFID).
         * @param wuid WUID the location registration came from.
         * @param reason Reason logged.
         */
        void refuseLocation(uint32_t wuid, const char* reason);
        /**
         * @brief Matches a Radio Check acknowledgement (abbreviated or extended EXT_FNCT_RSP) from a roamer to the
         *  presence check of a Confirmed query running for it, which it ends with the SU present.
         * @param tsbk Inbound response TSBK.
         * @param wuid Responding unit's WUID.
         * @returns bool True if the acknowledgement answered a presence check; otherwise, false.
         */
        bool processPresenceAck(lc::TSBK* tsbk, uint32_t wuid);
    };
} // namespace p25

#endif // __P25_ROAMING_UNIT_CONTROL_H__
