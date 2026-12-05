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
 * @file GroupCallControl.h
 * @ingroup host_p25
 * @file GroupCallControl.cpp
 * @ingroup host_p25
 */
#if !defined(__P25_GROUP_CALL_CONTROL_H__)
#define __P25_GROUP_CALL_CONTROL_H__

#include "Defines.h"
#include "common/network/roaming/P25Roaming.h"

#include <cstdint>
#include <mutex>
#include <unordered_map>
#include <vector>

// ---------------------------------------------------------------------------
//  Class Prototypes
// ---------------------------------------------------------------------------

class HostTestHooks;

namespace p25
{
    // ---------------------------------------------------------------------------
    //  Class Prototypes
    // ---------------------------------------------------------------------------

    class HOST_SW_API Control;

    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /**
     * @addtogroup host_p25
     * @{
     */

    /** @brief Time a control channel host waits for the FNE's answer to a group grant request on a group homed in
     *  another system, in milliseconds. It outlasts the FNE's own call setup and floor wait bounds (5 s each), so the
     *  FNE's grant or denial arrives first whenever the FNE answers at all. */
    const uint32_t GROUP_CALL_ANSWER_TIMEOUT_MS = 12000U;
    /** @brief Most group grant requests on groups homed in other systems a host waits on at once. */
    const uint32_t GROUP_CALL_MAX_PENDING = 64U;
    /** @brief Time after which a control channel host reports its unchanged RF resource state to its FNE again, in
     *  milliseconds (the report is not answered, so a lost one is covered by the next). */
    const uint32_t GROUP_CALL_RF_STATUS_REFRESH_MS = 10000U;

    /** @} */

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Implements the serving end of group calls on groups homed in other systems at a host. A group voice
     *  request on a talkgroup this site serves for such a group is not granted locally: the control channel host
     *  asks its FNE with a GRANT_REQ naming the group by its home identity, and grants a voice channel only when the
     *  FNE answers with a group voice grant for the group; a grant denial, an unreachable FNE or a missing answer
     *  denies the request on air. The host also grants a voice channel to a talk spurt of such a group that the FNE
     *  delivers, and remembers every grant it makes this way so that the grant is named by the group's home identity
     *  toward the voice channel and the network, and never released or announced on the network as the
     *  same-numbered talkgroup of this system.
     *
     *  Threading: processRequest() runs on the modem RF frame thread; processGranted(), processDenied(),
     *  processInboundVoice() and clock() run on the host main loop (network processing and clocking);
     *  grantReleased() runs on whichever thread releases the grant (the RF thread, the main loop on grant expiry,
     *  or the RPC thread on a voice channel's release); foreignGrant() runs on any thread that airs a grant. One
     *  mutex guards the request and grant tables and is taken by every public method. It is never held across an
     *  RF or network write, a grant on air or a call into Control: those run after it is released. Only lookups
     *  of the affiliation table, whose lock is never held while it calls into this class, are made under it.
     *  Lock order: this mutex is outermost and is never held together with the UnitCallControl or
     *  SuppDataControl mutex.
     * @ingroup host_p25
     */
    class HOST_SW_API GroupCallControl {
    public:
        /**
         * @brief Initializes a new instance of the GroupCallControl class.
         * @param p25 Instance of the Control class.
         */
        explicit GroupCallControl(Control* p25);
        /**
         * @brief Copy construction is disabled; the instance owns a mutex and the state it guards.
         * @param other Instance that would be copied.
         */
        GroupCallControl(const GroupCallControl& other) = delete;
        /**
         * @brief Copy assignment is disabled; the instance owns a mutex and the state it guards.
         * @param other Instance that would be copied.
         * @returns GroupCallControl& Not applicable; the operator is deleted.
         */
        GroupCallControl& operator=(const GroupCallControl& other) = delete;

        /**
         * @brief Processes a group voice request from RF on a talkgroup that serves a group homed in another system
         *  (the requester's affiliation to the group is accepted and the group is registered).
         * @param srcId Requesting unit (on-air address).
         * @param wgid Local talkgroup.
         * @param sgid Group homed in another system.
         * @param serviceOptions Service options of the request (emergency $80, protected $40, priority $07).
         */
        void processRequest(uint32_t srcId, uint32_t wgid, const network::roaming::SGID& sgid, uint8_t serviceOptions);
        /**
         * @brief Processes a group voice grant from the FNE for a group homed in another system.
         * @param srcId Talker as aired at this site.
         * @param wgid Local talkgroup the group is served on.
         * @param serviceOptions Service options the FNE granted.
         * @returns bool True if a pending request was granted on air; otherwise, false.
         */
        bool processGranted(uint32_t srcId, uint32_t wgid, uint8_t serviceOptions);
        /**
         * @brief Processes a grant denial from the FNE for a group homed in another system: ends the talker's pending
         *  request and stops the talker's transmission when this host carries it.
         * @param srcId Talker as aired at this site.
         * @param wgid Local talkgroup the group is served on.
         * @param reason Group home's deny reason (network::roaming::GroupPttDeny::E), or 0 when the denial has none.
         */
        void processDenied(uint32_t srcId, uint32_t wgid, uint8_t reason);
        /**
         * @brief Grants a voice channel to a talk spurt of a group homed in another system the FNE delivers, recording
         *  the group's home for the grant (a dedicated control channel grants a voice channel host; a host carrying
         *  its own control channel grants itself).
         * @param srcId Talker as aired at this site.
         * @param wgid Local talkgroup the group is served on.
         * @param sgid Group homed in another system.
         * @param serviceOptions Service options of the talk spurt.
         * @returns bool True if the talkgroup is granted; otherwise, false.
         */
        bool processInboundVoice(uint32_t srcId, uint32_t wgid, const network::roaming::SGID& sgid, uint8_t serviceOptions);
        /**
         * @brief Tells group call control a grant is being released.
         * @param wgid Local talkgroup of the grant.
         * @returns bool True if the grant was made for a group homed in another system; otherwise, false.
         */
        bool grantReleased(uint32_t wgid);
        /**
         * @brief Finds the group homed in another system a local talkgroup is granted for.
         * @param wgid Local talkgroup.
         * @param[out] sgid Group homed in another system.
         * @returns bool True if this host granted the talkgroup for such a group; otherwise, false.
         */
        bool foreignGrant(uint32_t wgid, network::roaming::SGID& sgid) const;
        /**
         * @brief Updates the answer timers by the passed number of milliseconds.
         * @param ms Elapsed time in milliseconds.
         */
        void clock(uint32_t ms);
        /**
         * @brief Processes a group call message the FNE sends this host (GRP_HOST_FLOOR_WAIT): the group home holds the
         *  floor request of a confirmed group call, so the pending request is answered on air with a queued response
         *  and waits for the FNE's grant or denial again.
         * @param subFunc ROAMING sub-function.
         * @param[in] data Message bytes.
         * @param length Message length in bytes.
         */
        void processNetwork(uint8_t subFunc, const uint8_t* data, uint32_t length);

    private:
        friend class ::HostTestHooks;

        /** @brief Owning P25 control instance. */
        Control* m_p25;

        /**
         * @brief Group grant request waiting for the FNE's answer.
         * @ingroup host_p25
         */
        struct Request {
            uint32_t srcId = 0U;                    //!< Requesting unit (on-air address).
            uint32_t wgid = 0U;                     //!< Local talkgroup.
            network::roaming::SGID sgid;            //!< Group homed in another system.
            uint32_t netSrcId = 0U;                 //!< Requester as the GRANT_REQ names it.
            uint8_t roamFlags = 0U;                 //!< GRANT_REQ byte 19 party flags.
            uint8_t serviceOptions = 0U;            //!< Service options of the request.
            uint32_t elapsedMs = 0U;                //!< Time waited for the answer.
        };
        /** @brief Group grant requests waiting for the FNE's answer. */
        std::vector<Request> m_requests;
        /** @brief Groups homed elsewhere holding a grant here, keyed by local talkgroup. */
        std::unordered_map<uint32_t, network::roaming::SGID> m_grants;
        /** @brief Guards m_requests and m_grants; taken by every public method, never across an out-of-class call. */
        mutable std::mutex m_mutex;
        /** @brief Flag indicating the RF resource state was reported to the FNE since the link came up (clock only). */
        bool m_rfSent;
        /** @brief RF resource state last reported to the FNE (clock only). */
        bool m_rfReported;
        /** @brief Time since the RF resource state was last reported, in milliseconds (clock only). */
        uint32_t m_rfElapsedMs;

        /**
         * @brief Finds the pending request of a talker on a talkgroup (caller holds m_mutex).
         * @param srcId Talker (on-air address).
         * @param wgid Local talkgroup.
         * @returns std::vector<Request>::iterator Request, or the end of the table.
         */
        std::vector<Request>::iterator findRequest(uint32_t srcId, uint32_t wgid);
        /**
         * @brief Denies a group voice request on air (caller holds no mutex).
         * @param srcId Requesting unit (on-air address).
         * @param wgid Local talkgroup.
         * @param reason Deny reason code.
         */
        void deny(uint32_t srcId, uint32_t wgid, uint8_t reason);
        /**
         * @brief Reports this control channel host's RF resource state to its FNE when it changed or the refresh time
         *  passed, while the FNE negotiated the confirmed group call procedures (called from clock() without the mutex).
         * @param ms Elapsed time in milliseconds.
         */
        void clockRfStatus(uint32_t ms);
        /**
         * @brief Gets whether this host could grant a new group voice channel now: a free channel in its pool and, for a
         *  control channel host that also carries voice (not dedicated), no RF or network traffic on its one RF
         *  channel.
         * @returns bool True if a voice channel could be granted; otherwise, false.
         */
        bool rfAvailable() const;
    };
} // namespace p25

#endif // __P25_GROUP_CALL_CONTROL_H__
