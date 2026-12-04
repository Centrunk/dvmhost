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
 * @file RoamingGroupControl.h
 * @ingroup host_p25
 * @file RoamingGroupControl.cpp
 * @ingroup host_p25
 */
#if !defined(__P25_ROAMING_GROUP_CONTROL_H__)
#define __P25_ROAMING_GROUP_CONTROL_H__

#include "Defines.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/p25/lc/TSBK.h"

#include <cstdint>

namespace p25
{
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /**
     * @addtogroup host_p25
     * @{
     */

    /** @brief Internal (never on air) result of a group affiliation whose answer waits for the FNE; it is not a
     *  ResponseCode value. */
    const uint8_t GRP_AFF_RSP_PENDING = 0xFFU;

    /** @} */

    // ---------------------------------------------------------------------------
    //  Class Prototypes
    // ---------------------------------------------------------------------------

    class HOST_SW_API Control;

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Implements group mobility control at a control channel host for groups homed in another system: the
     *  mapping of a requested group to its working talkgroup here (roamingGroupMap and roamingStrictGroups), the
     *  report of an affiliation to such a group to the FNE through the RoamingGroupClient and the policy applied to
     *  its answer, the release of an affiliation that is not accepted or whose group registration ended, the group
     *  service profile check of a group voice request, the announcement group of such a group, and the announcement
     *  of a roaming SU's affiliation by its SUID. Every answer on air is written by ControlSignaling.
     *
     *  Threading: processAffiliation(), processForeignAffiliation(), checkService(), processVoiceRequest() and
     *  expectedAnnouncementGroup() run on the modem RF frame thread (ControlSignaling::process() and the group
     *  affiliation response it writes). processOutcome() and processLost() run on the host main loop as the
     *  RoamingGroupClient outcome and lost callbacks (from the client's message handling in the network clock and
     *  from its clocking, after the client's mutex is released). announceAffiliation() and announcementGroup() run
     *  on the RF frame thread and, through processOutcome(), on the host main loop, as do responseAnnouncementGroup()
     *  and awaitsGroupHome(), which ControlSignaling asks while writing a group affiliation response on either
     *  thread. The class has no mutex and no state of its own beyond its owner; the affiliation table, the WUID table
     *  and the roaming clients it uses keep their own protection, and it takes no lock across any call out.
     * @ingroup host_p25
     */
    class HOST_SW_API RoamingGroupControl {
    public:
        /**
         * @brief Initializes a new instance of the RoamingGroupControl class.
         * @param p25 Instance of the Control class.
         */
        explicit RoamingGroupControl(Control* p25);

        /**
         * @brief Maps the group named by a group affiliation request to its working talkgroup here when it is homed in
         *  another system. A group homed in another system is served on the local talkgroup the operator mapped it to;
         *  an unmapped group is denied when roamingStrictGroups is set and otherwise served on the same-numbered local
         *  talkgroup. Without allowRoaming the request is left as it is.
         * @param tsbk Inbound IOSP_GRP_AFF or extended format group affiliation request.
         * @param srcId Source Radio ID.
         * @param extended Flag indicating the request is in the extended format, which names the group by its home WACN
         *  ID, System ID and Group ID; the abbreviated format names a group of this site's WACN by its home System ID.
         * @param groupId Group ID named by the request.
         * @param[in,out] dstId Working talkgroup at this site; set to the mapped talkgroup when the group is mapped.
         * @param[out] grpNetId Home WACN ID of a group homed in another system (left unchanged otherwise).
         * @param[out] grpSysId Home System ID of a group homed in another system (left unchanged otherwise).
         * @returns bool True if the request may continue to the group affiliation response; false if it was denied
         *  here (an extended format REFUSED was written).
         */
        bool processAffiliation(lc::TSBK* tsbk, uint32_t srcId, bool extended, uint32_t groupId, uint32_t& dstId,
            uint32_t& grpNetId, uint32_t& grpSysId);
        /**
         * @brief Reports an affiliation to a group homed in another system that passed this site's checks, and answers it
         *  at once when the group is already registered, refused, or cannot be reported.
         * @param srcId Source Radio ID.
         * @param dstId Working talkgroup at this site.
         * @param grpNetId Home WACN ID of the group.
         * @param grpSysId Home System ID of the group.
         * @param groupId Group ID within the group's home system.
         * @returns uint8_t Response code written, or GRP_AFF_RSP_PENDING when the answer waits for the FNE.
         */
        uint8_t processForeignAffiliation(uint32_t srcId, uint32_t dstId, uint32_t grpNetId, uint32_t grpSysId,
            uint32_t groupId);
        /**
         * @brief Announces an accepted affiliation of a home-registered roaming SU (pool WUID) to the network by its
         *  SUID with the local talkgroup.
         * @param srcId Source Radio ID (pool WUID).
         * @param dstId Working talkgroup at this site.
         */
        void announceAffiliation(uint32_t srcId, uint32_t dstId);
        /**
         * @brief Answers a pending affiliation to a group homed in another system once the FNE gives the group's status.
         * @param wuid Source Radio ID.
         * @param wgid Working talkgroup at this site.
         * @param sgid Group homed in another system.
         * @param status Group status (network::roaming::RoamGroupStatus::E).
         * @param profile Group service profile (all defaults unless REGISTERED).
         * @returns bool True if the affiliation was accepted on air; otherwise, false.
         */
        bool processOutcome(uint32_t wuid, uint32_t wgid, const network::roaming::SGID& sgid, uint8_t status,
            const network::roaming::GroupServiceProfile& profile);
        /**
         * @brief Releases an accepted affiliation to a group homed in another system whose registration ended, and
         *  queries the unit's group affiliation.
         * @param wuid Source Radio ID.
         * @param wgid Working talkgroup at this site.
         * @param sgid Group homed in another system.
         * @param status Group status (network::roaming::RoamGroupStatus::E).
         */
        void processLost(uint32_t wuid, uint32_t wgid, const network::roaming::SGID& sgid, uint8_t status);
        /**
         * @brief Checks a group voice request against the registration and group service profile of a group homed in
         *  another system, and denies it on air when the profile does not allow it.
         * @param srcId Source Radio ID.
         * @param dstId Working talkgroup.
         * @param emergency Flag indicating an emergency request.
         * @param encrypted Flag indicating an encrypted request.
         * @returns bool True if the request may proceed; otherwise, false (a deny was written).
         */
        bool checkService(uint32_t srcId, uint32_t dstId, bool emergency, bool encrypted);
        /**
         * @brief Hands a group voice request on a talkgroup that serves an accepted group homed in another system to
         *  group call control, which grants it only when the FNE grants the group the floor, never locally.
         * @param srcId Source Radio ID.
         * @param dstId Working talkgroup named by the request.
         * @param serviceOptions Service options of the request (emergency $80, protected $40, priority $07).
         * @returns bool True if the request was handed to group call control; false if the requester's affiliation
         *  is not to an accepted group homed elsewhere, and the request is processed as a group of this system.
         */
        bool processVoiceRequest(uint32_t srcId, uint32_t dstId, uint8_t serviceOptions);
        /**
         * @brief Finds the announcement group a unit's group affiliation query response must name. A unit accepted on a
         *  registered group homed elsewhere was given that group's announcement group; while the group is not
         *  registered its profile is unknown and the announcement group is not compared.
         * @param srcId Source Radio ID.
         * @param dstId Working talkgroup named by the query response.
         * @param[in,out] anncId This site's announcement group on entry; the expected announcement group on return.
         * @returns bool True if the announcement group of the query response is to be compared; otherwise, false.
         */
        bool expectedAnnouncementGroup(uint32_t srcId, uint32_t dstId, uint32_t& anncId) const;
        /**
         * @brief Finds the address this site announces as the announcement group of a group homed in another system.
         * @param profile Group service profile from the group home.
         * @param groupWgid Working talkgroup of the group the profile belongs to.
         * @returns uint32_t Working address of the announcement group at this site, or 0 (null) when the group has
         *  none, when no local address may serve it, or when its local address is the group's own or serves another
         *  group homed elsewhere.
         */
        uint32_t announcementGroup(const network::roaming::GroupServiceProfile& profile, uint32_t groupWgid) const;
        /**
         * @brief Finds the announcement group an extended format group affiliation response names: an accepted group
         *  homed elsewhere belongs to the announcement group its home names (announcementGroup()), not to this site's.
         * @param groupProfile Group service profile from the group home, or nullptr while it is not known.
         * @param response Response code of the affiliation response.
         * @param groupWgid Working talkgroup of the group.
         * @param siteAnncId This site's announcement group.
         * @returns uint32_t Announcement group the response names.
         */
        uint32_t responseAnnouncementGroup(const network::roaming::GroupServiceProfile* groupProfile, uint8_t response,
            uint32_t groupWgid, uint32_t siteAnncId) const;
        /**
         * @brief Tests whether an affiliation that passed this site's checks names a group homed in another system
         *  whose answer waits for the FNE's registration with the group home (processForeignAffiliation()), rather
         *  than being answered at once.
         * @param grpNetId Home WACN ID of the group, or 0 for a group of this system.
         * @param grpSysId Home System ID of the group, or 0 for a group of this system.
         * @param groupProfile Group service profile from the group home when the FNE's answer is already known, or
         *  nullptr.
         * @returns bool True if the group is homed in another system and its profile is not yet known; otherwise,
         *  false.
         */
        static bool awaitsGroupHome(uint32_t grpNetId, uint32_t grpSysId, const network::roaming::GroupServiceProfile* groupProfile);

    private:
        /** @brief Owning P25 control instance. */
        Control* m_p25;

        /**
         * @brief Removes a unit's group affiliation (with its network announcement and any report to the FNE), as an
         *  affiliation that is not accepted requires.
         * @param srcId Source Radio ID.
         */
        void release(uint32_t srcId);
    };
} // namespace p25

#endif // __P25_ROAMING_GROUP_CONTROL_H__
