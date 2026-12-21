// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
/**
 * @file P25IssiGatewayArbiter.h
 * @ingroup fne_network
 * @file P25IssiGatewayArbiter.cpp
 * @ingroup fne_network
 */
#if !defined(__FNE_P25_ISSI_GATEWAY_ARBITER_H__)
#define __FNE_P25_ISSI_GATEWAY_ARBITER_H__

#include "fne/Defines.h"
#include "common/network/roaming/P25Roaming.h"

#include <cstdint>
#include <map>
#include <mutex>
#include <vector>

namespace network
{
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /**
     * @addtogroup fne_network
     * @{
     */

    /** @brief Most ISSI gateways the home FNE admits at once; one of them is active. */
    const uint32_t ROAM_ISSI_GATEWAY_SET_MAX = 4U;
    /** @brief Interval, in milliseconds, at which the home FNE repeats ROAM_ISGW_ROLE to a gateway whose
     *  ROAM_ISGW_STATUS does not yet report the role and epoch it was given. */
    const uint64_t ROAM_ISSI_GATEWAY_ROLE_RETRY_MS = 1000U;

    /** @} */

    /**
     * @brief Result of admitting a peer to the ISSI gateway set.
     * @ingroup fne_network
     */
    namespace IssiGatewayAdmit {
        /** @brief ISSI Gateway Admission Result */
        enum E : uint8_t {
            OK = 0U,                                    //!< Admitted (or its entry replaced) as a standby gateway
            NOT_GATEWAY = 1U,                           //!< The peer list does not mark the peer as an ISSI gateway with a
                                                        //!<  priority of PEER_ISSI_GATEWAY_PRIORITY_MIN - _MAX
            INVALID_SYSTEMS = 2U,                       //!< The login offered no remote system, or more than
                                                        //!<  ROAM_ISGW_MAX_SYSTEMS
            SYSTEM_NOT_PERMITTED = 3U,                  //!< A remote system offered is not listed in
                                                        //!<  system.p25RoamingIssiGatewaySystems
            SET_FULL = 4U                               //!< ROAM_ISSI_GATEWAY_SET_MAX other gateways are already admitted
        };
    }

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Describes one ISSI gateway the home FNE admitted, as the arbiter holds it.
     * @ingroup fne_network
     */
    struct HOST_SW_API IssiGatewayState {
        uint32_t peerId = 0U;                           //!< Gateway peer ID.
        uint8_t priority = 0U;                          //!< Peer list priority (1 is the most preferred).
        std::vector<roaming::RfssIdentity> systems;     //!< Remote systems the gateway offered at login (RFSS ID 0).
        uint8_t version = roaming::ROAM_VERSION;        //!< ROAMING protocol version negotiated at login.
        bool ready = false;                             //!< Flag indicating the last ROAM_ISGW_STATUS reported ROAM_ISGW_READY.
        uint8_t role = roaming::RoamIsgwRole::STANDBY;  //!< Role the arbiter gives the gateway (RoamIsgwRole::E).
        bool reported = false;                          //!< Flag indicating the gateway sent ROAM_ISGW_STATUS since admission.
        uint8_t reportedRole = roaming::RoamIsgwRole::STANDBY; //!< Role the last ROAM_ISGW_STATUS reported holding.
        uint32_t reportedEpoch = 0U;                    //!< Epoch the last ROAM_ISGW_STATUS reported holding.
        bool quiet = true;                              //!< Flag indicating the gateway cannot be serving ISSI traffic: it
                                                        //!<  was never given or never claimed the active role since its
                                                        //!<  last standby report for the current epoch.
        uint64_t admittedMs = 0U;                       //!< Admission time in milliseconds.
        bool roleSent = false;                          //!< Flag indicating ROAM_ISGW_ROLE was sent for the current role and
                                                        //!<  epoch.
        uint64_t roleSentMs = 0U;                       //!< Time ROAM_ISGW_ROLE was last sent in milliseconds.
    };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief A ROAM_ISGW_ROLE the home FNE is to send to one ISSI gateway.
     * @ingroup fne_network
     */
    struct HOST_SW_API IssiGatewayRoleNotice {
        uint32_t peerId = 0U;                           //!< Gateway peer ID.
        uint8_t role = roaming::RoamIsgwRole::STANDBY;  //!< Role given (RoamIsgwRole::E).
        uint32_t epoch = 0U;                            //!< Election epoch the role holds for (never 0).
        uint8_t version = roaming::ROAM_VERSION;        //!< ROAMING protocol version to encode it at (the gateway's).
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Elects the one active ISSI gateway among the up to four gateways peered to the home FNE.
     *
     *  The election is non-preemptive: the active gateway keeps its role until it leaves, stops being ready,
     *  refuses the role or an operator forces a switch. Every change of the active gateway, including to none,
     *  advances a 32-bit epoch, which the gateways echo and which gates every ROAMING message they carry. A
     *  gateway that lost the active role may still be serving until it reports standby for the new epoch, so the
     *  next election waits for that report or for the guard time; for a gateway that left, only the guard time.
     *
     *  The arbiter is a state machine driven by its caller's clock: events record state and clock() elects and
     *  returns the ROAM_ISGW_ROLE messages to send. It sends nothing itself.
     * @ingroup fne_network
     */
    class HOST_SW_API P25IssiGatewayArbiter {
    public:
        /**
         * @brief Initializes an ISSI gateway arbiter that permits no remote system and so admits no gateway.
         */
        P25IssiGatewayArbiter();

        /**
         * @brief Sets the remote systems a gateway may serve and the failover guard time. Gateways already admitted
         *  keep their entries.
         * @param permitted Remote ISSI systems (system.p25RoamingIssiGatewaySystems); the configuration loader has
         *  already refused invalid, reserved, duplicate and own-system entries.
         * @param guardTimeMs Failover guard time in milliseconds (system.p25RoamingIssiGatewayGuardTime).
         */
        void configure(const std::vector<roaming::RfssIdentity>& permitted, uint64_t guardTimeMs);

        /**
         * @brief Admits a peer that offered itself as an ISSI gateway at login, as a standby gateway. A peer already
         *  admitted is first removed, as by remove(), whether or not the new login is admitted, since a new login
         *  means its link to this FNE dropped.
         * @param peerId Gateway peer ID.
         * @param priority Peer list ISSI gateway priority; 0 for a peer the peer list does not mark as a gateway.
         * @param systems Remote systems the login offered.
         * @param version ROAMING protocol version negotiated at login.
         * @param nowMs Current time in milliseconds.
         * @returns IssiGatewayAdmit::E IssiGatewayAdmit::OK if admitted; otherwise, the reason it was not.
         */
        IssiGatewayAdmit::E admit(uint32_t peerId, uint8_t priority, const std::vector<roaming::RfssIdentity>& systems,
            uint8_t version, uint64_t nowMs);
        /**
         * @brief Removes a gateway whose link to this FNE closed or timed out. Removing the active gateway starts the
         *  guard time before another is made active.
         * @param peerId Gateway peer ID.
         * @param nowMs Current time in milliseconds.
         * @returns bool True if the peer was an admitted gateway; otherwise, false.
         */
        bool remove(uint32_t peerId, uint64_t nowMs);
        /**
         * @brief Records a ROAM_ISGW_STATUS. The active gateway that reports it is not ready, or reports standby for
         *  the current epoch, loses the active role (a gateway that declines is passed over until it next reports
         *  ready); any other gateway that claims the active role delays the next
         *  election until it reports standby or the guard time passes.
         * @param peerId Gateway peer ID.
         * @param ready Flag indicating the gateway reported ROAM_ISGW_READY.
         * @param role Role reported held (RoamIsgwRole::E).
         * @param epoch Epoch reported held.
         * @param nowMs Current time in milliseconds.
         * @returns bool True if the peer is an admitted gateway; otherwise, false (the status is ignored).
         */
        bool status(uint32_t peerId, bool ready, uint8_t role, uint32_t epoch, uint64_t nowMs);
        /**
         * @brief Forces a switch of the active role, as an operator requests it. The active gateway, if any, loses
         *  its role at once; the target is made active once the guard rules allow an election.
         * @param peerId Target gateway peer ID; 0 for the most preferred ready gateway other than the active one.
         * @param nowMs Current time in milliseconds.
         * @returns bool True if the switch was started; otherwise, false (the target is not an admitted, ready
         *  gateway, is already the active one, or no other gateway is ready).
         */
        bool forceSwitch(uint32_t peerId, uint64_t nowMs);
        /**
         * @brief Elects an active gateway when there is none and the guard rules allow it, and collects the
         *  ROAM_ISGW_ROLE messages that are due: one to every gateway whose last status does not report its role for
         *  the current epoch, repeated every ROAM_ISSI_GATEWAY_ROLE_RETRY_MS.
         * @param nowMs Current time in milliseconds.
         * @returns std::vector<IssiGatewayRoleNotice> ROAM_ISGW_ROLE messages to send.
         */
        std::vector<IssiGatewayRoleNotice> clock(uint64_t nowMs);

        /**
         * @brief Gets the active gateway once it has reported holding the active role for the current epoch.
         * @returns uint32_t Active gateway peer ID, or 0 when none is confirmed.
         */
        uint32_t activeGateway() const;
        /**
         * @brief Resolves the gateway through which a remote ISSI system is reached.
         * @param netId Remote system WACN ID.
         * @param sysId Remote system System ID.
         * @returns uint32_t Confirmed active gateway peer ID if it offered the system; otherwise, 0.
         */
        uint32_t resolve(uint32_t netId, uint32_t sysId) const;
        /**
         * @brief Resolves, in one step, the gateway, epoch and ROAMING version with which a message for a remote ISSI
         *  system is carried, or with which a message from it must arrive.
         * @param netId Remote system WACN ID.
         * @param sysId Remote system System ID.
         * @param[out] peerId Confirmed active gateway peer ID; written only when the result is true.
         * @param[out] epoch Current epoch; written only when the result is true.
         * @param[out] version ROAMING protocol version the gateway negotiated at login; written only when the result is
         *  true.
         * @returns bool True if a confirmed active gateway offered the system; otherwise, false.
         */
        bool route(uint32_t netId, uint32_t sysId, uint32_t& peerId, uint32_t& epoch, uint8_t& version) const;
        /**
         * @brief Checks whether a gateway may carry ROAMING traffic for an epoch.
         * @param peerId Gateway peer ID.
         * @param epoch Epoch the traffic carries.
         * @returns bool True if the peer is the confirmed active gateway and the epoch is current; otherwise, false.
         */
        bool acceptsTraffic(uint32_t peerId, uint32_t epoch) const;
        /**
         * @brief Checks whether a peer is an admitted gateway.
         * @param peerId Peer ID.
         * @returns bool True if the peer is admitted; otherwise, false.
         */
        bool isGateway(uint32_t peerId) const;
        /**
         * @brief Gets the current election epoch.
         * @returns uint32_t Current epoch (never 0).
         */
        uint32_t epoch() const;
        /**
         * @brief Gets a snapshot of the admitted gateways.
         * @returns std::vector<IssiGatewayState> Admitted gateways in peer ID order.
         */
        std::vector<IssiGatewayState> gateways() const;

    private:
        mutable std::mutex m_mutex;                     //!< Guards every member below.
        std::vector<roaming::RfssIdentity> m_permitted; //!< Remote systems a gateway may serve.
        uint64_t m_guardTimeMs;                         //!< Failover guard time in milliseconds.
        uint32_t m_epoch;                               //!< Current election epoch (never 0).
        std::map<uint32_t, IssiGatewayState> m_gateways; //!< Admitted gateways keyed by peer ID.
        uint32_t m_active;                              //!< Elected active gateway peer ID; 0 for none.
        bool m_activeConfirmed;                         //!< Flag indicating the elected gateway reported holding the active
                                                        //!<  role for the current epoch.
        uint32_t m_forced;                              //!< Gateway an operator chose for the next election; 0 for none.
        uint64_t m_leftGuardUntilMs;                    //!< End, in milliseconds, of the guard time of a gateway that left
                                                        //!<  while it may have been serving; only this time ends the wait.
        uint64_t m_loudGuardUntilMs;                    //!< End, in milliseconds, of the guard time of a connected gateway
                                                        //!<  that may be serving; ends early once every gateway is quiet.

        /**
         * @brief Removes a gateway; the caller holds m_mutex.
         * @param peerId Gateway peer ID.
         * @param nowMs Current time in milliseconds.
         * @returns bool True if the peer was an admitted gateway; otherwise, false.
         */
        bool removeLocked(uint32_t peerId, uint64_t nowMs);
        /**
         * @brief Takes the active role from the elected gateway and advances the epoch; the caller holds m_mutex.
         * @param nowMs Current time in milliseconds.
         * @param reason Reason, for the log.
         */
        void demoteLocked(uint64_t nowMs, const char* reason);
        /**
         * @brief Extends a guard time to at least the guard time from now; the caller holds m_mutex.
         * @param[in,out] untilMs End of the guard time in milliseconds.
         * @param nowMs Current time in milliseconds.
         */
        void guardLocked(uint64_t& untilMs, uint64_t nowMs);
        /**
         * @brief Advances the epoch, skipping 0, and resets every gateway's role delivery; the caller holds m_mutex.
         */
        void advanceEpochLocked();
        /**
         * @brief Finds the most preferred ready gateway (lowest priority, then lowest peer ID); the caller holds
         *  m_mutex.
         * @param exclude Peer ID to pass over; 0 for none.
         * @returns uint32_t Gateway peer ID, or 0 when no gateway is ready.
         */
        uint32_t bestReadyLocked(uint32_t exclude) const;
        /**
         * @brief Checks whether every admitted gateway is quiet; the caller holds m_mutex.
         * @returns bool True if no admitted gateway may be serving; otherwise, false.
         */
        bool allQuietLocked() const;
    };
} // namespace network

#endif // __FNE_P25_ISSI_GATEWAY_ARBITER_H__
