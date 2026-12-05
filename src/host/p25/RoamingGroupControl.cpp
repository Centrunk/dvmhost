// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Modem Host Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "Defines.h"
#include "common/p25/P25Defines.h"
#include "common/Log.h"
#include "p25/RoamingGroupControl.h"
#include "p25/GroupCallControl.h"
#include "p25/RoamingUnitControl.h"
#include "p25/packet/ControlSignaling.h"
#include "p25/lookups/P25AffiliationLookup.h"
#include "p25/Control.h"

using namespace p25;
using namespace p25::defines;

#include <cassert>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the RoamingGroupControl class. */

RoamingGroupControl::RoamingGroupControl(Control* p25) :
    m_p25(p25)
{
    assert(p25 != nullptr);
}

/* Maps the group named by a group affiliation request to its working talkgroup here. */

bool RoamingGroupControl::processAffiliation(lc::TSBK* tsbk, uint32_t srcId, bool extended, uint32_t groupId, uint32_t& dstId,
    uint32_t& grpNetId, uint32_t& grpSysId)
{
    assert(tsbk != nullptr);

    // an extended request names the group by its home WACN ID, System ID and Group ID; the abbreviated request
    // names a group of this site's WACN by its home System ID (TIA-102.AABC-D 6.1.9.1), so a registered
    // roamer's abbreviated request carrying another System ID names a group homed in another system of this
    // WACN.
    const uint32_t reqNetId = extended ? tsbk->getNetId() : m_p25->m_siteData.netId();
    const uint32_t reqSysId = tsbk->getSysId();

    // A group homed in another system is served on the local talkgroup the operator mapped it to. Without allowRoaming
    // the request is handled as it always was, on the same-numbered local talkgroup.
    if (m_p25->m_allowRoaming && (extended || (m_p25->m_wuidLookup->isPoolWuid(srcId) && groupId != 0U)) &&
        (reqNetId != m_p25->m_siteData.netId() || reqSysId != m_p25->m_siteData.sysId())) {
        // a group homed in a WACN of BEE00 - BEEFF is never served or registered here (see AGENTS.md)
        if (reqNetId >= network::roaming::ROAM_WACN_PROTECTED_START && reqNetId <= network::roaming::ROAM_WACN_PROTECTED_END) {
            LogWarning(LOG_RF, P25_TSDU_STR ", %s denial, group $%05X.$%03X.$%04X is homed in the protected WACN range BEE00 - BEEFF, srcId = %u",
                tsbk->toString(true).c_str(), reqNetId, reqSysId, groupId, srcId);
            ::ActivityLogEx(LOG_P25, true, "group affiliation request from %u to %s %u denied", srcId, "TG ", groupId);

            release(srcId);
            m_p25->m_control->writeRF_TSDU_Grp_Aff_Rsp_Ext(srcId, 0U, reqNetId, reqSysId, groupId, ResponseCode::REFUSED);
            return false;
        }

        uint32_t wgid = 0U;
        if (m_p25->resolveRoamingGroup(reqNetId, reqSysId, groupId, wgid)) {
            grpNetId = reqNetId;
            grpSysId = reqSysId;
            dstId = wgid;

            LogInfoEx(LOG_RF, P25_TSDU_STR ", %s, group $%05X.$%03X.$%04X mapped to local talkgroup, srcId = %u, dstId = %u",
                tsbk->toString(true).c_str(), grpNetId, grpSysId, groupId, srcId, dstId);
        }
        else if (m_p25->m_roamingStrictGroups) {
            LogWarning(LOG_RF, P25_TSDU_STR ", %s denial, group $%05X.$%03X.$%04X is not homed here and has no roamingGroupMap entry, srcId = %u",
                tsbk->toString(true).c_str(), reqNetId, reqSysId, groupId, srcId);
            ::ActivityLogEx(LOG_P25, true, "group affiliation request from %u to %s %u denied", srcId, "TG ", groupId);

            // the refused unit holds no group (TIA-102.AABD-B 6.7.2.1, 6.7.2.2 e), here, at the FNE or at a group home
            release(srcId);
            m_p25->m_control->writeRF_TSDU_Grp_Aff_Rsp_Ext(srcId, 0U, reqNetId, reqSysId, groupId, ResponseCode::REFUSED);
            return false;
        }
        else {
            // still registered with the group home under its full SGID before it is accepted
            grpNetId = reqNetId;
            grpSysId = reqSysId;

            LogInfoEx(LOG_RF, P25_TSDU_STR ", %s, group $%05X.$%03X.$%04X is not homed here and has no roamingGroupMap entry, serving it on the same-numbered local talkgroup, srcId = %u, dstId = %u",
                tsbk->toString(true).c_str(), reqNetId, reqSysId, groupId, srcId, dstId);
        }
    }

    return true;
}

/* Reports an affiliation to a group homed in another system and answers it when the answer is known. */

uint8_t RoamingGroupControl::processForeignAffiliation(uint32_t srcId, uint32_t dstId, uint32_t grpNetId, uint32_t grpSysId,
    uint32_t groupId)
{
    const network::roaming::SGID sgid = { grpNetId, grpSysId, groupId };
    network::roaming::SUID suid;

    RoamingGroupClient::AffResult result = RoamingGroupClient::AffResult::NOT_CAPABLE;
    if (m_p25->roamingGroupIdentity(srcId, suid)) {
        result = m_p25->m_roamingGroupClient->affiliate(srcId, suid, sgid, dstId);
    }

    switch (result) {
    case RoamingGroupClient::AffResult::REGISTERED:
    {
        network::roaming::SGID accepted;
        uint8_t status = network::roaming::RoamGroupStatus::REGISTERED;
        network::roaming::GroupServiceProfile profile;
        m_p25->m_roamingGroupClient->acceptedGroup(srcId, dstId, accepted, status, profile);

        const uint8_t response = m_p25->m_control->writeRF_TSDU_Grp_Aff_Rsp(srcId, dstId, grpNetId, grpSysId, groupId, &profile);
        if (response != ResponseCode::ACCEPT) {
            m_p25->m_roamingGroupClient->release(srcId);
        }
        return response;
    }
    case RoamingGroupClient::AffResult::PENDING:
        // quiet SU retries while the group home is asked (TIA-102.AABD-B 6.7)
        if (!m_p25->m_ackTSBKRequests) {
            m_p25->m_control->writeRF_TSDU_ACK_FNE_WUID(srcId, TSBKO::IOSP_GRP_AFF, true);
        }

        LogInfoEx(LOG_RF, P25_TSDU_STR ", IOSP_GRP_AFF (Group Affiliation), group $%05X.$%03X.$%04X registration pending, srcId = %u, dstId = %u",
            grpNetId, grpSysId, groupId, srcId, dstId);
        return GRP_AFF_RSP_PENDING;
    case RoamingGroupClient::AffResult::CONFLICT:
        // the group is valid, but not at this site while another group homed elsewhere holds its local talkgroup
        LogWarning(LOG_RF, P25_TSDU_STR ", IOSP_GRP_AFF (Group Affiliation) denial, group $%05X.$%03X.$%04X, local talkgroup in use by another group homed elsewhere, srcId = %u, dstId = %u",
            grpNetId, grpSysId, groupId, srcId, dstId);
        ::ActivityLogEx(LOG_P25, true, "group affiliation request from %u to %s %u denied", srcId, "TG ", dstId);
        release(srcId);
        m_p25->m_control->writeRF_TSDU_Grp_Aff_Rsp_Ext(srcId, 0U, grpNetId, grpSysId, groupId, ResponseCode::DENY);
        return ResponseCode::DENY;
    default:
        // fail closed: a group whose registration cannot be asked for is not served at this site. AFF_FAIL would have
        //  the SU take the response's group address as its WGID (TIA-102.AABD-B 6.7.2.2 c), and no WGID is served here;
        //  AFF_DENY may carry the null group address (6.7.2.1 d) and lets the SU try again or another site (6.7.2.2 d)
        LogWarning(LOG_RF, P25_TSDU_STR ", IOSP_GRP_AFF (Group Affiliation) denial, group $%05X.$%03X.$%04X cannot be registered (no roaming capable FNE link or no registration identity), srcId = %u, dstId = %u",
            grpNetId, grpSysId, groupId, srcId, dstId);
        ::ActivityLogEx(LOG_P25, true, "group affiliation request from %u to %s %u denied", srcId, "TG ", dstId);
        release(srcId);
        m_p25->m_control->writeRF_TSDU_Grp_Aff_Rsp_Ext(srcId, 0U, grpNetId, grpSysId, groupId, ResponseCode::DENY);
        return ResponseCode::DENY;
    }
}

/* Announces an accepted affiliation of a home-registered roaming SU by its SUID. */

void RoamingGroupControl::announceAffiliation(uint32_t srcId, uint32_t dstId)
{
    // a home-registered roamer's affiliation is announced by SUID with the local talkgroup
    if (m_p25->m_network != nullptr) {
        lookups::P25WuidLookup::SUID suid;
        if (m_p25->m_wuidLookup->findByWuid(srcId, suid)) {
            const network::roaming::SUID roamSuid = { suid.netId, suid.sysId, suid.unitId };
            if (m_p25->m_roamingClient->isRoamer(roamSuid)) {
                m_p25->m_network->announceGroupAffiliationSUID(roamSuid, dstId);
            }
        }
    }
}

/* Answers a pending affiliation to a group homed in another system. */

bool RoamingGroupControl::processOutcome(uint32_t wuid, uint32_t wgid, const network::roaming::SGID& sgid, uint8_t status,
    const network::roaming::GroupServiceProfile& profile)
{
    using namespace network::roaming;

    // the group of a unit that only registered its location here answers that location registration
    bool located = false;
    if (m_p25->m_roamingUnit->processLocationGroup(wuid, wgid, status, located)) {
        if (!located) {
            release(wuid);
        }
        return located;
    }

    if (status == RoamGroupStatus::REGISTERED) {
        // the unit's own checks run again: its registration may have ended while the group home was asked; this runs
        //  off the RF thread, where the last RF MFID belongs to whichever unit transmitted last, so the answer and
        //  anything it draws carry the standard MFID
        const uint8_t response = m_p25->m_control->writeRF_TSDU_Grp_Aff_Rsp(wuid, wgid, sgid.netId, sgid.sysId, sgid.groupId, &profile,
            true);
        if (response == ResponseCode::REFUSED && m_p25->m_demandUnitRegForRefusedAff) {
            m_p25->m_control->writeRF_TSDU_U_Reg_Cmd(wuid, true);
        }
        return response == ResponseCode::ACCEPT;
    }

    // DISALLOWED and UNKNOWN: the group is not valid for this system (REFUSED: the SU need not hunt for it here);
    //  anything else leaves the group not served at this site, which is never an acceptance: AFF_DENY with the null
    //  group address (TIA-102.AABD-B 6.7.2.1 d), as AFF_FAIL would have the SU take that address as its WGID (6.7.2.2 c)
    const uint8_t response = (status == RoamGroupStatus::DISALLOWED || status == RoamGroupStatus::UNKNOWN) ? ResponseCode::REFUSED :
        ResponseCode::DENY;

    LogWarning(LOG_RF, P25_TSDU_STR ", IOSP_GRP_AFF (Group Affiliation) %s, group $%05X.$%03X.$%04X status %u, srcId = %u, dstId = %u",
        (response == ResponseCode::REFUSED) ? "refused" : "denial", sgid.netId, sgid.sysId, sgid.groupId, (uint32_t)status, wuid, wgid);
    ::ActivityLogEx(LOG_P25, true, "group affiliation request from %u to %s %u denied", wuid, "TG ", wgid);

    release(wuid);
    m_p25->m_control->writeRF_TSDU_Grp_Aff_Rsp_Ext(wuid, 0U, sgid.netId, sgid.sysId, sgid.groupId, response);
    return false;
}

/* Releases an accepted affiliation to a group homed in another system whose registration ended. */

void RoamingGroupControl::processLost(uint32_t wuid, uint32_t wgid, const network::roaming::SGID& sgid, uint8_t status)
{
    if (!m_p25->m_affiliations->isGroupAff(wuid, wgid)) {
        return;
    }

    // local policy, not a standard procedure: drop the affiliation and query the unit, whose answer for a group no
    //  longer affiliated here leads it to register and affiliate again; the query runs off the RF thread and carries
    //  the standard MFID
    LogWarning(LOG_RF, P25_TSDU_STR ", group $%05X.$%03X.$%04X registration ended, status %u, releasing affiliation, srcId = %u, dstId = %u",
        sgid.netId, sgid.sysId, sgid.groupId, (uint32_t)status, wuid, wgid);
    release(wuid);
    m_p25->m_control->writeRF_TSDU_Grp_Aff_Q(wuid, true);
}

/* Hands a group voice request on an accepted group homed in another system to group call control. */

bool RoamingGroupControl::processVoiceRequest(uint32_t srcId, uint32_t dstId, uint8_t serviceOptions)
{
    network::roaming::SGID groupSgid;
    uint8_t groupStatus = network::roaming::RoamGroupStatus::REGISTERING;
    network::roaming::GroupServiceProfile groupProfile;
    if (m_p25->m_roamingGroupClient->acceptedGroup(srcId, dstId, groupSgid, groupStatus, groupProfile)) {
        m_p25->m_groupCall->processRequest(srcId, dstId, groupSgid, serviceOptions);
        return true;
    }

    return false;
}

/* Finds the announcement group an extended format group affiliation response names. */

uint32_t RoamingGroupControl::responseAnnouncementGroup(const network::roaming::GroupServiceProfile* groupProfile, uint8_t response,
    uint32_t groupWgid, uint32_t siteAnncId) const
{
    return (groupProfile != nullptr && response == ResponseCode::ACCEPT) ? announcementGroup(*groupProfile, groupWgid) : siteAnncId;
}

/* Tests whether an affiliation names a group homed in another system whose answer waits for the FNE. */

bool RoamingGroupControl::awaitsGroupHome(uint32_t grpNetId, uint32_t grpSysId, const network::roaming::GroupServiceProfile* groupProfile)
{
    return (grpNetId != 0U || grpSysId != 0U) && groupProfile == nullptr;
}

/* Checks a group voice request against a group homed in another system. */

bool RoamingGroupControl::checkService(uint32_t srcId, uint32_t dstId, bool emergency, bool encrypted)
{
    using namespace network::roaming;

    SGID sgid;
    uint8_t status = RoamGroupStatus::REGISTERING;
    GroupServiceProfile profile;
    if (!m_p25->m_roamingGroupClient->acceptedGroup(srcId, dstId, sgid, status, profile)) {
        return true;
    }

    uint8_t reason = 0U;
    if (status != RoamGroupStatus::REGISTERED) {
        reason = ReasonCode::DENY_NO_NET_RSRC_AVAIL;
    }
    else if (!emergency && profile.access == 0U) {
        reason = ReasonCode::DENY_TGT_GROUP_NOT_AUTH;
    }
    else if (emergency && profile.emergencyCapable == 0U) {
        reason = ReasonCode::DENY_CALL_OPTIONS_NOT_VALID;
    }
    else if ((profile.security == ROAM_GSP_SEC_CLEAR && encrypted) || (profile.security == ROAM_GSP_SEC_SECURE && !encrypted)) {
        reason = ReasonCode::DENY_PROTECT_OPTION_NOT_VALID;
    }

    if (reason == 0U) {
        return true;
    }

    LogWarning(LOG_RF, P25_TSDU_STR ", IOSP_GRP_VCH (Group Voice Channel Request) denial, group $%05X.$%03X.$%04X status %u, reason = $%02X, srcId = %u, dstId = %u",
        sgid.netId, sgid.sysId, sgid.groupId, (uint32_t)status, reason, srcId, dstId);
    m_p25->m_control->writeRF_TSDU_Deny(srcId, dstId, reason, TSBKO::IOSP_GRP_VCH, true, true);
    return false;
}

/* Finds the announcement group a unit's group affiliation query response must name. */

bool RoamingGroupControl::expectedAnnouncementGroup(uint32_t srcId, uint32_t dstId, uint32_t& anncId) const
{
    bool checkAnncId = true;

    network::roaming::SGID sgid;
    uint8_t status = network::roaming::RoamGroupStatus::REGISTERING;
    network::roaming::GroupServiceProfile profile;
    if (m_p25->m_roamingGroupClient->acceptedGroup(srcId, dstId, sgid, status, profile)) {
        checkAnncId = (status == network::roaming::RoamGroupStatus::REGISTERED);
        anncId = announcementGroup(profile, dstId);
    }

    return checkAnncId;
}

/* Finds the address this site announces as the announcement group of a group homed in another system. */

uint32_t RoamingGroupControl::announcementGroup(const network::roaming::GroupServiceProfile& profile, uint32_t groupWgid) const
{
    using namespace network::roaming;

    // no g-agroup: the group has no announcement group, announced as null (the SU may use a provisioned one)
    if (!profile.has(ROAM_GSP_AGROUP)) {
        return 0U;
    }

    const SGID& agroup = profile.announcementGroup;
    if (!agroup.valid() || agroup.groupId == 0U) {
        return 0U;
    }

    // the same working address rules as an affiliation: Group ID for a group of this system, the operator's map
    //  for a group homed elsewhere, and the same-numbered talkgroup only when unmapped groups are allowed
    uint32_t wgid = 0U;
    if (!m_p25->resolveRoamingGroup(agroup.netId, agroup.sysId, agroup.groupId, wgid)) {
        if (m_p25->m_roamingStrictGroups) {
            return 0U;
        }

        wgid = agroup.groupId;
    }

    // a working address serving the group itself, or another group homed elsewhere, would make the SU follow grants
    //  of a group that is not the announcement group
    if (wgid == groupWgid || m_p25->m_roamingGroupClient->servesOtherGroup(wgid, agroup)) {
        LogWarning(LOG_RF, P25_TSDU_STR ", announcement group $%05X.$%03X.$%04X not announced, local talkgroup %u serves another group homed elsewhere",
            agroup.netId, agroup.sysId, agroup.groupId, wgid);
        return 0U;
    }

    return wgid;
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Removes a unit's group affiliation. */

void RoamingGroupControl::release(uint32_t srcId)
{
    // AABD 6.7.2.1: an affiliation that is not accepted removes the unit's prior affiliation
    if (m_p25->m_affiliations->groupUnaff(srcId) && m_p25->m_network != nullptr) {
        if (!m_p25->m_wuidLookup->isPoolWuid(srcId)) {
            m_p25->m_network->announceGroupAffiliationRemoval(srcId);
        }
        else {
            // a home-registered roamer is known to the FNE by its SUID; talkgroup 0 leaves it registered with no group,
            //  as the FNE records a unit whose affiliations are gone
            lookups::P25WuidLookup::SUID suid;
            if (m_p25->m_wuidLookup->findByWuid(srcId, suid)) {
                const network::roaming::SUID roamSuid = { suid.netId, suid.sysId, suid.unitId };
                if (m_p25->m_roamingClient->isRoamer(roamSuid)) {
                    m_p25->m_network->announceGroupAffiliationSUID(roamSuid, 0U);
                }
            }
        }
    }

    m_p25->m_roamingGroupClient->release(srcId);
}
