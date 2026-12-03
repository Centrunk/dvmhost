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
     * @brief Implements roaming SU control at a control channel host: the service policy applied to a roaming SU
     *  (an SU homed to another system of this WACN, served under a pool WUID) and to services addressed to one,
     *  the local admission checks and Serving Registration dispatch of its unit registration, the admission
     *  outcome policy (accept, hold, unverified, deny), and the release of its WUID and registration. Every answer
     *  on air is written by ControlSignaling.
     *
     *  Threading: processUnit(), processTarget(), processRegistration() and processDeregistration() run on the
     *  modem RF frame thread (ControlSignaling::process()). processOutcome() runs on the host main loop as the
     *  RoamingClient outcome callback (from the client's roaming message handling and clocking, after the client's
     *  mutex is released), and inline on the RF frame thread from processRegistration() when the client sends
     *  nothing. release() runs on the host main loop from the RoamingClient home deregistration and forced expiry
     *  callbacks, and on either thread from processOutcome(). The class has no mutex and no state of its own
     *  beyond its owner; the WUID table, the affiliation table and the roaming client it uses keep their own
     *  protection, and it takes no lock across any call out.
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
         * @brief Processes a unit registration request from a roaming SU (same WACN, another home System ID):
         *  applies the local admission checks, answering a local denial at once, then requests a Serving
         *  Registration from the home and applies the FAILED policy at once when the client sends nothing.
         * @param suid Roaming SUID from the unit registration request.
         */
        void processRegistration(const lookups::P25WuidLookup::SUID& suid);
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

    private:
        /** @brief Owning P25 control instance. */
        Control* m_p25;

        /**
         * @brief Accepts a roaming SU the home authorized: answers REG_ACCEPT, runs the radio inhibit procedure when
         *  the profile is inhibited, and announces the SUID (TIA-102.AABD-B 13.3).
         * @param suid Roaming SUID.
         * @param profile Service profile from the home.
         * @returns uint32_t WUID, or 0 when the pool is exhausted (nothing is sent on air).
         */
        uint32_t accept(const lookups::P25WuidLookup::SUID& suid, const RoamingClient::Profile& profile);
        /**
         * @brief Assigns (or reuses) a roaming SU's WUID and records its unit registration.
         * @param suid Roaming SUID.
         * @returns uint32_t WUID, or 0 when the pool is exhausted.
         */
        uint32_t admit(const lookups::P25WuidLookup::SUID& suid);
    };
} // namespace p25

#endif // __P25_ROAMING_UNIT_CONTROL_H__
