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
#include "common/p25/lc/tsbk/TSBKFactory.h"
#include "common/Log.h"
#include "p25/RoamingUnitControl.h"
#include "p25/RoamingGroupClient.h"
#include "p25/RoamingGroupControl.h"
#include "p25/SuppDataControl.h"
#include "p25/packet/ControlSignaling.h"
#include "p25/lookups/P25AffiliationLookup.h"
#include "p25/Control.h"

using namespace p25;
using namespace p25::defines;

#include <algorithm>
#include <cassert>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the RoamingUnitControl class. */

RoamingUnitControl::RoamingUnitControl(Control* p25) :
    m_p25(p25),
    m_mutex(),
    m_locations()
{
    assert(p25 != nullptr);
}

/* Classifies the source of an inbound TSBK and applies the roaming SU service policy to it and to its target. */

bool RoamingUnitControl::processInbound(lc::TSBK* tsbk, uint32_t srcId, uint32_t dstId, bool extendedUnitTarget, bool& roamingSrc)
{
    assert(tsbk != nullptr);

    // roaming SUs are served locally; U_REG_REQ and U_DE_REG_REQ carry the SUID rather than the WUID
    //  (TIA-102.AABC-D 2.3.28) and are classified by their own processing
    roamingSrc = tsbk->getLCO() != TSBKO::IOSP_U_REG && tsbk->getLCO() != TSBKO::ISP_U_DEREG_REQ &&
        m_p25->m_wuidLookup->isPoolWuid(srcId);
    if (roamingSrc && !processUnit(tsbk, srcId, dstId)) {
        return false;
    }

    // services addressed to a roaming SU would carry its pool WUID to the network as the target; an extended
    //  unit-to-unit request or answer names the other unit by its full identity, not by an address here
    if (!extendedUnitTarget && m_p25->m_wuidLookup->isPoolWuid(dstId) && !processTarget(tsbk, srcId, dstId)) {
        return false;
    }

    return true;
}

/* Applies the roaming SU service policy to an inbound TSBK from a pool WUID. */

bool RoamingUnitControl::processUnit(lc::TSBK* tsbk, uint32_t srcId, uint32_t dstId)
{
    assert(tsbk != nullptr);

    const uint8_t lco = tsbk->getLCO();

    // an unassigned or expired WUID must re-register (TIA-102.AABD-B 6.6.1)
    lookups::P25WuidLookup::SUID suid;
    if (!m_p25->m_wuidLookup->findByWuid(srcId, suid) || !m_p25->m_affiliations->isUnitReg(srcId)) {
        // a unit moving between sites of this system's registration area keeps its WUID and only registers its
        //  location (TIA-102.AABD-B 6.5); when the FNE assigns the WUIDs of every site it knows the unit the WUID names
        if (lco == TSBKO::ISP_LOC_REG_REQ && m_p25->roamingSystemWuid()) {
            processLocationRegistration(srcId, dstId, tsbk->getGroup());
            return false;
        }

        LogWarning(LOG_RF, P25_TSDU_STR ", %s, unassigned roaming WUID, srcId = %u", tsbk->toString(true).c_str(), srcId);
        m_p25->m_control->writeRF_TSDU_U_Reg_Cmd(srcId);
        return false;
    }

    // any request from the SU shows it present: an SU with a service to request sends it in place of the Radio Check
    //  acknowledgement (TIA-102.AABD-B 13.2.2)
    const network::roaming::SUID present = { suid.netId, suid.sysId, suid.unitId };
    m_p25->m_roamingClient->presenceConfirmed(present);

    switch (lco) {
    case TSBKO::IOSP_GRP_AFF:
    case TSBKO::ISP_LOC_REG_REQ:
    {
        m_p25->m_affiliations->touchUnitRegTimer(srcId);

        // the roamer makes its presence known here: an uninhibit this site holds pending for it starts again
        //  (TIA-102.AABD-B 13.4.1)
        const network::roaming::SUID present = { suid.netId, suid.sysId, suid.unitId };
        m_p25->m_suppData->restartUninhibit(present);
        return true;
    }

    case TSBKO::IOSP_GRP_VCH:
    case TSBKO::IOSP_UU_VCH:
    {
        // a roamer its home system authorized is served within its service profile; one admitted without home
        //  authorization has no profile and is served because the operator allowed unverified roamers
        network::roaming::SUID nsuid;
        nsuid.netId = suid.netId;
        nsuid.sysId = suid.sysId;
        nsuid.unitId = suid.unitId;

        RoamingClient::Profile profile;
        if (m_p25->m_roamingClient->roamerProfile(nsuid, profile)) {
            const bool emergencyOnly = profile.access == network::roaming::RoamAccess::EMERGENCY_ONLY;
            if (profile.inhibited || profile.access == network::roaming::RoamAccess::NONE || (emergencyOnly && !tsbk->getEmergency())) {
                LogWarning(LOG_RF, P25_TSDU_STR ", %s denial, roaming unit not authorized by its home system, netId = $%05X, sysId = $%03X, unitId = %u, wuid = %u, dstId = %u, access = %u, inhibited = %u",
                    tsbk->toString(true).c_str(), suid.netId, suid.sysId, suid.unitId, srcId, dstId, profile.access, profile.inhibited);
                m_p25->m_control->writeRF_TSDU_Deny(srcId, WUID_FNE, ReasonCode::DENY_REQ_UNIT_NOT_AUTH, lco, true, false, true);
                return false;
            }

            // the home's u-gcall names the group calls the SU may initiate (BACA 3.8.2.4); a request outside it is the
            //  requesting unit not being authorized for the service (TIA-102.AABC-E Annex B, reason $11)
            if (lco == TSBKO::IOSP_GRP_VCH && !network::roaming::P25Roaming::groupCallPermitted(profile.groupCall, tsbk->getEmergency())) {
                LogWarning(LOG_RF, P25_TSDU_STR ", %s denial, roaming unit's home does not permit this group call, netId = $%05X, sysId = $%03X, unitId = %u, wuid = %u, dstId = %u, emergency = %u, groupCall = %u",
                    tsbk->toString(true).c_str(), suid.netId, suid.sysId, suid.unitId, srcId, dstId, tsbk->getEmergency() ? 1U : 0U, profile.groupCall);
                m_p25->m_control->writeRF_TSDU_Deny(srcId, WUID_FNE, ReasonCode::DENY_REQ_UNIT_NOT_AUTH, lco, true, false, true);
                return false;
            }
        }

        m_p25->m_affiliations->touchUnitRegTimer(srcId);
        return true;
    }

    case TSBKO::IOSP_UU_ANS:
        // answering a call is part of the unit-to-unit service the caller requested
        m_p25->m_affiliations->touchUnitRegTimer(srcId);
        return true;

    case TSBKO::ISP_CAN_SRV_REQ:
        // a roamer may cancel its own unit-to-unit call; the other cancellable services are not served to roamers
        if (tsbk->getService() == TSBKO::IOSP_UU_VCH || tsbk->getService() == TSBKO::IOSP_UU_ANS) {
            m_p25->m_affiliations->touchUnitRegTimer(srcId);
            return true;
        }

        LogWarning(LOG_RF, P25_TSDU_STR ", %s denial, roaming unit service not supported, netId = $%05X, sysId = $%03X, unitId = %u, wuid = %u, service = $%02X",
            tsbk->toString(true).c_str(), suid.netId, suid.sysId, suid.unitId, srcId, tsbk->getService());
        m_p25->m_control->writeRF_TSDU_Deny(srcId, WUID_FNE, ReasonCode::DENY_SYS_UNSUPPORTED_SVC, lco, false, false, true);
        return false;

    case TSBKO::ISP_EMERG_ALRM_REQ:
        // an emergency alarm is served for every registered roamer, whatever its service profile; it reaches the
        // network under the SU's home identity
        m_p25->m_affiliations->touchUnitRegTimer(srcId);
        return true;

    case TSBKO::ISP_GRP_AFF_Q_RSP:
        // the answer to a group affiliation query is compared with the affiliation this site holds for the WUID
        //  (TIA-102.AABD-B 6.7.3.2); the Group Address it carries is the working group this site assigned, so it
        //  is checked as a home unit's answer is, without the RID ACL
        return true;

    case TSBKO::IOSP_ACK_RSP:
    case TSBKO::ISP_STS_Q_RSP:
    case TSBKO::ISP_AUTH_RESP:
        if (m_p25->m_control->m_verbose) {
            LogInfoEx(LOG_RF, P25_TSDU_STR ", %s, roaming unit response ignored, srcId = %u", tsbk->toString(true).c_str(), srcId);
        }
        return false;

    default:
        LogWarning(LOG_RF, P25_TSDU_STR ", %s denial, roaming unit service not supported, netId = $%05X, sysId = $%03X, unitId = %u, wuid = %u, dstId = %u",
            tsbk->toString(true).c_str(), suid.netId, suid.sysId, suid.unitId, srcId, dstId);
        m_p25->m_control->writeRF_TSDU_Deny(srcId, WUID_FNE, ReasonCode::DENY_SYS_UNSUPPORTED_SVC, lco, false, false, true);
        return false;
    }
}

/* Applies the roaming SU service policy to an inbound TSBK addressed to a pool WUID. */

bool RoamingUnitControl::processTarget(lc::TSBK* tsbk, uint32_t srcId, uint32_t dstId)
{
    assert(tsbk != nullptr);

    const uint8_t lco = tsbk->getLCO();

    // a roamer's Radio Check acknowledgement answers the presence check of a Confirmed query (TIA-102.AABD-B 13.2.1)
    if (lco == TSBKO::IOSP_EXT_FNCT && processPresenceAck(tsbk, dstId)) {
        return false;
    }

    switch (lco) {
    // unit-addressed requests other than unit-to-unit voice that supplementary data control did not take (it sends
    //  those it serves to the FNE first); unit-to-unit voice names its units in its own cases
    case TSBKO::IOSP_CALL_ALRT:
    case TSBKO::IOSP_MSG_UPDT:
    case TSBKO::IOSP_STS_UPDT:
    case TSBKO::IOSP_RAD_MON:
        LogWarning(LOG_RF, P25_TSDU_STR ", %s denial, target is a roaming unit, service not supported (not served through the FNE), srcId = %u, dstId = %u",
            tsbk->toString(true).c_str(), srcId, dstId);
        m_p25->m_control->writeRF_TSDU_Deny(srcId, dstId, ReasonCode::DENY_SYS_UNSUPPORTED_SVC, lco, false, false, true);
        return false;

    // responses cannot be denied; they are consumed locally rather than forwarded
    case TSBKO::IOSP_ACK_RSP:
    case TSBKO::ISP_STS_Q_RSP:
    case TSBKO::IOSP_EXT_FNCT:
        LogWarning(LOG_RF, P25_TSDU_STR ", %s, response addressed to a roaming unit not forwarded (matches no delivery from the FNE), srcId = %u, dstId = %u",
            tsbk->toString(true).c_str(), srcId, dstId);
        return false;

    default:
        return true;
    }
}

/* Processes a unit registration request from a roaming SU. */

void RoamingUnitControl::processRegistration(const lookups::P25WuidLookup::SUID& suid)
{
    packet::ControlSignaling* control = m_p25->m_control;
    const uint32_t unitId = suid.unitId;
    const char* reason = nullptr;

    // a registration request from the SU shows it present (TIA-102.AABD-B 13.2.2)
    const network::roaming::SUID present = { suid.netId, suid.sysId, suid.unitId };
    m_p25->m_roamingClient->presenceConfirmed(present);

    // a full registration supersedes a location registration of the same SU still waiting here; its outcome is then
    //  answered as the registration's
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto it = m_locations.begin(); it != m_locations.end();) {
            const network::roaming::SUID& held = it->second.suid;
            const bool same = it->second.stage != LocationStage::BINDING && held.netId == suid.netId && held.sysId == suid.sysId &&
                held.unitId == suid.unitId;
            it = same ? m_locations.erase(it) : std::next(it);
        }
    }

    reason = homeDenial(suid.netId, suid.sysId);
    if (reason == nullptr && !m_p25->roamingSystemWuid() && !m_p25->m_wuidLookup->canAllocate(suid)) {
        // no WUID can be assigned, so REG_FAIL is not possible; REG_DENY lets the SU try another site (when the FNE
        //  assigns the WUIDs it decides, with the home's answer)
        reason = "roaming WUID pool exhausted";
    }

    if (reason != nullptr) {
        // a local denial is answered in this pass, exactly as for any other unit registration request
        control->writeRF_TSDU_U_Reg_Rsp_Roaming(suid, ResponseCode::DENY, 0U, reason,
            control->transactionMFId(unitId, unitId, TSBKO::IOSP_U_REG, control->m_lastMFID));
        return;
    }

    // the local checks passed; the home system authorizes the SU (TIA-102.BACA-B 5.4, AABD 6.4.1.1), so the SU
    //  always gets ACK_RSP_FNE within TRFSS_RSP to cover the wait (TIA-102.AABD-B 4.1.3); with
    //  ackRequests on it was already queued with the request
    if (!m_p25->m_ackTSBKRequests) {
        // address the requesting SUID; the Unit ID alone may name a different, registered Home SU
        control->writeRF_TSDU_ACK_FNE(unitId, TSBKO::IOSP_U_REG, true, true, false, suid.netId, suid.sysId);
    }

    const network::roaming::SUID roamSuid = { suid.netId, suid.sysId, suid.unitId };
    switch (m_p25->m_roamingClient->requestRegistration(roamSuid, true)) {
    case RoamingClient::RequestResult::SENT:
    case RoamingClient::RequestResult::PENDING:
        break;
    case RoamingClient::RequestResult::HELD_OFF:
    case RoamingClient::RequestResult::NOT_CAPABLE:
    default:
        // RetryTime after FAILED, an FNE link without roaming, no network, or an SUID the client cannot encode: the
        //  FAILED policy applies at once; a roamer the home still holds keeps its WUID
        processOutcome(roamSuid, RoamingClient::Outcome::FAILED, RoamingClient::Profile(), true);
        break;
    }
}

/* Processes the roaming part of a unit registration request. */

bool RoamingUnitControl::processRegistrationRequest(uint32_t netId, uint32_t sysId, uint32_t unitId)
{
    // without roaming the request is handled as before and the SUID is not examined
    if (!m_p25->m_allowRoaming) {
        return false;
    }

    return processRegistrationResponse(netId, sysId, unitId);
}

/* Classifies a unit registration request by its SUID and answers every request that is not a plain Home SU registration. */

bool RoamingUnitControl::processRegistrationResponse(uint32_t netId, uint32_t sysId, uint32_t unitId)
{
    const lookups::P25WuidLookup::SUID suid = { netId, sysId, unitId };

    /*
    ** Roaming admission failures answer REG_DENY rather than REG_REFUSED. REG_REFUSED may place the SU
    ** in the "Invalid ID" state awaiting user input (TIA-102.AABD-B 6.4.1.2 e), stranding a roaming SU on
    ** a system that will not serve it; REG_DENY returns it to control channel hunting (6.4.1.2 b).
    */

    // roaming SU -- a home WACN ID or System ID other than this site's (TIA-102.AABD-B 6.2); every answer to an SU of
    //  another WACN takes the extended format (TIA-102.AABC-E 6.2.21.2)
    if (suid.netId != m_p25->m_siteData.netId() || suid.sysId != m_p25->m_siteData.sysId()) {
        // local admission checks and the Serving Registration request toward the home
        processRegistration(suid);
        return true;
    }

    // Home SU -- the WUID is the Unit ID (TIA-102.AABD-B 6.2)

    // a home Unit ID inside the roaming pool would collide with roaming WUIDs
    if (m_p25->m_wuidLookup->isPoolWuid(unitId)) {
        m_p25->m_control->writeRF_TSDU_U_Reg_Rsp_Pool_Conflict(unitId);
        return true;
    }

    return false;
}

/* Processes the roaming part of a unit de-registration request. */

bool RoamingUnitControl::processDeregistration(lc::TSBK* tsbk, uint32_t srcId)
{
    // without roaming every request is a home request and is handled as before
    if (!m_p25->m_allowRoaming) {
        return false;
    }

    packet::ControlSignaling* control = m_p25->m_control;

    // the request carries the SUID (TIA-102.AABC-D 6.1.17); an SU homed to another system is
    // de-registered by its roaming WUID and is not subject to the RID ACL or auto-inhibit
    const bool homeSU = (tsbk->getNetId() == m_p25->m_siteData.netId()) &&
        (tsbk->getSysId() == m_p25->m_siteData.sysId());
    if (!homeSU) {
        lookups::P25WuidLookup::SUID suid = { tsbk->getNetId(), tsbk->getSysId(), srcId };

        if (control->m_verbose) {
            LogInfoEx(LOG_RF, P25_TSDU_STR ", %s, roaming, netId = $%05X, sysId = $%03X, unitId = %u",
                tsbk->toString(true).c_str(), suid.netId, suid.sysId, suid.unitId);
        }

        if (m_p25->m_ackTSBKRequests) {
            control->writeRF_TSDU_ACK_FNE(srcId, TSBKO::ISP_U_DEREG_REQ, true, true, false, suid.netId, suid.sysId);
        }

        uint32_t wuid = 0U;
        if (m_p25->m_wuidLookup->findBySuid(suid, wuid)) {
            control->writeRF_TSDU_U_Dereg_Ack(wuid);
        }
        else {
            LogInfoEx(LOG_RF, P25_TSDU_STR ", %s, unregistered roaming unit, netId = $%05X, sysId = $%03X, unitId = %u",
                tsbk->toString(true).c_str(), suid.netId, suid.sysId, suid.unitId);
        }
        return true;
    }

    // a Home SUID whose Unit ID lies in the roaming pool can never be registered (it is refused), and a
    // roaming SU de-registers with its own SUID; such a request must neither release another SU's WUID
    // nor reach the RID ACL, auto-inhibit or the network
    if (m_p25->m_wuidLookup->isPoolWuid(srcId)) {
        LogWarning(LOG_RF, P25_TSDU_STR ", %s, home unit ID inside roaming WUID pool ignored, srcId = %u",
            tsbk->toString(true).c_str(), srcId);
        return true;
    }

    return false;
}

/* Tests whether a unit registration request is a home request. */

bool RoamingUnitControl::isHomeRegistration(uint32_t netId, uint32_t sysId) const
{
    return !m_p25->m_allowRoaming || ((netId == m_p25->m_siteData.netId()) && (sysId == m_p25->m_siteData.sysId()));
}

/* Tests whether an address at this site is the WUID of a roaming SU. */

bool RoamingUnitControl::isRoamingUnit(uint32_t address) const
{
    return m_p25->m_wuidLookup->isPoolWuid(address);
}

/* Finds the home identity of the roaming SU holding a WUID at this site. */

bool RoamingUnitControl::homeIdentity(uint32_t wuid, lookups::P25WuidLookup::SUID& suid) const
{
    return m_p25->m_wuidLookup->isPoolWuid(wuid) && m_p25->m_wuidLookup->findByWuid(wuid, suid);
}

/* Tests whether packet data service is refused to a logical link. */

bool RoamingUnitControl::isPacketDataRefused(uint32_t llId) const
{
    // packet data is not served to a roaming SU, since no data service names its WUID by its home identity
    return m_p25->m_wuidLookup->isPoolWuid(llId);
}

/* Tests whether a packet data unit from RF is kept off the network because it names a roaming SU. */

bool RoamingUnitControl::isPacketDataLocal(uint32_t llId, bool extendedAddress, uint32_t srcLLId) const
{
    // packet data of a roaming SU does not cross the network, since no data service names its WUID by its home
    // identity; the LLID is the source of an unextended PDU and the destination of an extended-address PDU, whose
    // source is the source LLID
    if (m_p25->m_wuidLookup->isPoolWuid(llId))
        return true;
    if (extendedAddress && m_p25->m_wuidLookup->isPoolWuid(srcLLId))
        return true;

    return false;
}

/* Applies a Serving Registration outcome on air. */

bool RoamingUnitControl::processOutcome(const network::roaming::SUID& roamSuid, RoamingClient::Outcome outcome,
    const RoamingClient::Profile& profile, bool onAir)
{
    /*
    ** Every answer here may be sent long after the request, from the thread that clocks the roaming client;
    ** m_lastMFID then belongs to whichever TSBK was received last, so the answer always uses the standard MFID.
    */
    packet::ControlSignaling* control = m_p25->m_control;
    const lookups::P25WuidLookup::SUID suid = { roamSuid.netId, roamSuid.sysId, roamSuid.unitId };

    // only full and emergency-only access admit the SU; any other value is no access (fail closed)
    const bool granted = (profile.access == network::roaming::RoamAccess::FULL) ||
        (profile.access == network::roaming::RoamAccess::EMERGENCY_ONLY);

    // The FNE cannot give the SU a new system WUID yet (its start-up hold-off): nothing is answered on air, so the SU
    //  keeps the ACK_RSP_FNE it already has and restarts its request on its own timer (TIA-102.AABD-B 6.4.1.2(d),
    //  6.5.1.3(a)). A location registration waiting for this answer is dropped, so the unit's retry asks the FNE again.
    if (outcome == RoamingClient::Outcome::RETRY_LATER) {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto it = m_locations.begin(); it != m_locations.end();) {
                const network::roaming::SUID& held = it->second.suid;
                const bool same = it->second.stage == LocationStage::HOME && held.netId == roamSuid.netId &&
                    held.sysId == roamSuid.sysId && held.unitId == roamSuid.unitId;
                it = same ? m_locations.erase(it) : std::next(it);
            }
        }

        LogInfoEx(LOG_RF, P25_TSDU_STR ", roaming SU left to retry its registration (FNE start-up WUID hold-off), suid = $%05X.$%03X.$%06X",
            suid.netId, suid.sysId, suid.unitId);
        uint32_t wuid = 0U;
        return m_p25->m_wuidLookup->findBySuid(suid, wuid);
    }

    // the Serving Registration of a unit that only registered its location is answered as a location registration
    bool admitted = false;
    if (onAir && processLocationOutcome(roamSuid, outcome, profile, granted, admitted)) {
        return admitted;
    }

    if (outcome == RoamingClient::Outcome::SUCCESS && granted) {
        // a timer refresh changes nothing on air, unless the FNE now assigns the roamer another WUID
        if (!onAir) {
            if (m_p25->roamingSystemWuid() && profile.hasWuid) {
                refreshWuid(suid, profile.wuid);
            }

            return true;
        }

        if (accept(suid, profile) == 0U) {
            control->writeRF_TSDU_U_Reg_Rsp_Roaming(suid, ResponseCode::DENY, 0U, "roaming WUID pool exhausted", MFG_STANDARD);
            return false;
        }

        return true;
    }

    if (outcome == RoamingClient::Outcome::FAILED) {
        // a failed timer refresh keeps the roamer until its WUID expires (TIA-102.BACA-B 5.4 footnote 28)
        if (!onAir) {
            return true;
        }

        // a roamer its home still holds (RetryTime after a failed refresh, or the FNE link is down) keeps its
        //  registration, WUID and stored service profile; the home already authorized it, so it is not denied or
        //  demoted to REG_FAIL
        RoamingClient::Profile held;
        if (m_p25->m_roamingClient->roamerProfile(roamSuid, held) && accept(suid, held) != 0U) {
            return true;
        }

        // deny by default; REG_FAIL with a local WUID only when roamingAllowUnverified (AABD 6.4.1.1c)
        if (m_p25->m_roamingAllowUnverified) {
            const uint32_t wuid = admit(suid);
            if (wuid != 0U) {
                control->writeRF_TSDU_U_Reg_Rsp_Roaming(suid, ResponseCode::FAIL, wuid, nullptr, MFG_STANDARD);
                return true;
            }

            releaseDenied(suid, false);
            control->writeRF_TSDU_U_Reg_Rsp_Roaming(suid, ResponseCode::DENY, 0U, "roaming WUID pool exhausted", MFG_STANDARD);
            return false;
        }

        releaseDenied(suid, true);
        control->writeRF_TSDU_U_Reg_Rsp_Roaming(suid, ResponseCode::DENY, 0U, "home system unreachable", MFG_STANDARD);
        return false;
    }

    // a home failure code, or success with no (or an undefined) access: REG_DENY
    release(suid);
    if (onAir) {
        control->writeRF_TSDU_U_Reg_Rsp_Roaming(suid, ResponseCode::DENY, 0U,
            (outcome == RoamingClient::Outcome::SUCCESS) ? "home granted no access" : "home system denied registration",
            MFG_STANDARD);
    }

    return false;
}

/* Releases a roaming SU's WUID and registration with no on-air or ROAMING message. */

void RoamingUnitControl::release(const lookups::P25WuidLookup::SUID& suid)
{
    // forget first, so the release sends no Serving Deregistration
    const network::roaming::SUID roamSuid = { suid.netId, suid.sysId, suid.unitId };
    m_p25->m_roamingClient->forget(roamSuid);

    uint32_t wuid = 0U;
    if (!m_p25->m_wuidLookup->findBySuid(suid, wuid)) {
        return;
    }

    if (m_p25->m_affiliations->isUnitReg(wuid)) {
        m_p25->m_affiliations->unitDereg(wuid, false);
    }
}

/* Applies the FNE's answer to the WUID binding query of a location registration waiting here. */

void RoamingUnitControl::processWuidBinding(uint32_t wuid, bool bound, const network::roaming::SUID& suid, const network::roaming::SGID& sgid)
{
    LocationRegistration loc;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_locations.find(wuid);
        if (it == m_locations.end() || it->second.stage != LocationStage::BINDING) {
            return;
        }

        loc = it->second;
    }

    // the FNE binds the WUID to no SU (or cannot be asked): the unit holds no registration in this system
    if (!bound) {
        refuseLocation(wuid, "WUID not assigned by the FNE");
        return;
    }

    // the local admission checks of a unit registration apply to the SU the WUID names
    const char* reason = nullptr;
    lookups::P25WuidLookup::SUID holder;
    network::roaming::SGID mapped;
    if (suid.netId == m_p25->m_siteData.netId() && suid.sysId == m_p25->m_siteData.sysId()) {
        reason = "WUID names a unit of this system";
    }
    else if (homeDenial(suid.netId, suid.sysId) != nullptr) {
        reason = homeDenial(suid.netId, suid.sysId);
    }
    else if (!m_p25->m_wuidLookup->isPoolWuid(wuid) || (m_p25->m_wuidLookup->findByWuid(wuid, holder) &&
        !(holder.netId == suid.netId && holder.sysId == suid.sysId && holder.unitId == suid.unitId))) {
        reason = "WUID outside the pool or held here by another unit";
    }
    else if (sgid.netId >= network::roaming::ROAM_WACN_PROTECTED_START && sgid.netId <= network::roaming::ROAM_WACN_PROTECTED_END) {
        reason = "group homed in the protected WACN range BEE00 - BEEFF";
    }
    else if (sgid.groupId == 0U && loc.grp && loc.wgid != 0U && m_p25->mappedRoamingGroup(loc.wgid, mapped)) {
        // the site the unit left reported no group homed elsewhere, yet the unit's WGID names one here: the unit's group
        //  is not known, so it registers and affiliates again rather than being held on the talkgroup as a local group
        reason = "WGID names a group homed elsewhere the site the unit left did not report";
    }
    else if (sgid.groupId != 0U) {
        // the unit keeps its WGID across the move (TIA-102.AABD-B 6.5); this site must serve its group homed elsewhere
        //  on that same working group ID, else the unit registers and affiliates again
        uint32_t wgid = 0U;
        if (!m_p25->resolveRoamingGroup(sgid.netId, sgid.sysId, sgid.groupId, wgid)) {
            wgid = m_p25->m_roamingStrictGroups ? 0U : sgid.groupId;
        }

        if (wgid == 0U || wgid != loc.wgid) {
            reason = "group homed elsewhere not served here on the unit's WGID";
        }
    }

    if (reason != nullptr) {
        refuseLocation(wuid, reason);
        return;
    }

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_locations.find(wuid);
        if (it == m_locations.end() || it->second.stage != LocationStage::BINDING) {
            return;
        }

        it->second.suid = suid;
        it->second.sgid = sgid;
        it->second.stage = LocationStage::HOME;
    }

    LogInfoEx(LOG_RF, P25_TSDU_STR ", ISP_LOC_REG_REQ (Location Registration Request), roaming SU moved here from another site, suid = $%05X.$%03X.$%06X, srcId = %u, dstId = %u",
        suid.netId, suid.sysId, suid.unitId, wuid, loc.wgid);

    // the serving RFSS of the SU changes, so its home is told (TIA-102.BACA-B 2.1.3.1); the success moves the SU's
    //  record, and with it the system WUID, to this site and releases it at the site it left
    switch (m_p25->m_roamingClient->requestRegistration(suid, true)) {
    case RoamingClient::RequestResult::SENT:
    case RoamingClient::RequestResult::PENDING:
        break;
    case RoamingClient::RequestResult::HELD_OFF:
    case RoamingClient::RequestResult::NOT_CAPABLE:
    default:
        refuseLocation(wuid, "Serving Registration not sent");
        break;
    }
}

/* Completes a location registration waiting for the registration of its group homed in another system. */

bool RoamingUnitControl::processLocationGroup(uint32_t wuid, uint32_t wgid, uint8_t status, bool& accepted)
{
    accepted = false;

    LocationRegistration loc;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_locations.find(wuid);
        if (it == m_locations.end() || it->second.stage != LocationStage::GROUP || it->second.wgid != wgid) {
            return false;
        }

        loc = it->second;
        m_locations.erase(it);
    }

    if (status != network::roaming::RoamGroupStatus::REGISTERED) {
        LogWarning(LOG_RF, P25_TSDU_STR ", ISP_LOC_REG_REQ (Location Registration Request), group $%05X.$%03X.$%04X status %u, commanding registration, srcId = %u, dstId = %u",
            loc.sgid.netId, loc.sgid.sysId, loc.sgid.groupId, (uint32_t)status, wuid, wgid);
        m_p25->m_control->writeRF_TSDU_U_Reg_Cmd(wuid, true);
        endLocationInhibit(loc);
        return true;
    }

    accepted = finishLocation(loc);
    return true;
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Applies the local admission checks of a roaming SU's home system. */

const char* RoamingUnitControl::homeDenial(uint32_t netId, uint32_t sysId) const
{
    // a unit of a WACN in BEE00 - BEEFF is never admitted, whatever the configuration holds (see AGENTS.md)
    if (netId >= network::roaming::ROAM_WACN_PROTECTED_START && netId <= network::roaming::ROAM_WACN_PROTECTED_END) {
        return "home WACN in the protected range BEE00 - BEEFF";
    }

    // WACN ID $00000 and System ID $000 are not valid home systems
    if (!network::roaming::SUID::validIdentity(netId, sysId)) {
        return "invalid home WACN ID or System ID";
    }

    // a unit of another WACN is served exactly as a unit of another system of this WACN: the operator's list, then
    //  its home system (TIA-102.BACA-B 2.1.3.1)
    if (!m_p25->isRoamingHomePermitted(netId, sysId)) {
        return "home system not permitted";
    }

    return nullptr;
}

/* Accepts a roaming SU the home authorized and applies its service profile on air. */

uint32_t RoamingUnitControl::accept(const lookups::P25WuidLookup::SUID& suid, const RoamingClient::Profile& profile)
{
    const uint32_t wuid = admit(suid, &profile);
    if (wuid == 0U) {
        return 0U;
    }

    m_p25->m_control->writeRF_TSDU_U_Reg_Rsp_Roaming(suid, ResponseCode::ACCEPT, wuid, nullptr, MFG_STANDARD);
    announceAdmission(suid, wuid, profile);
    return wuid;
}

/* Applies the parts of an admission that follow the answer on air. */

void RoamingUnitControl::announceAdmission(const lookups::P25WuidLookup::SUID& suid, uint32_t wuid, const RoamingClient::Profile& profile,
    bool inhibitNow)
{
    // roamer services stay denied; emergency-only access is recorded by the client
    if (profile.access == network::roaming::RoamAccess::EMERGENCY_ONLY) {
        LogWarning(LOG_RF, P25_TSDU_STR ", roaming SU limited to emergency access by its home, netId = $%05X, sysId = $%03X, unitId = %u, wuid = %u",
            suid.netId, suid.sysId, suid.unitId, wuid);
    }

    // the home reports the radio inhibited: accept, then inhibit the WUID (TIA-102.AABD-B 13.3)
    if (profile.inhibited && inhibitNow) {
        airInhibit(suid, wuid);
    }

    // a roamer appears on the network only by its SUID
    if (m_p25->m_network != nullptr) {
        const network::roaming::SUID roamSuid = { suid.netId, suid.sysId, suid.unitId };
        m_p25->m_network->announceUnitRegistrationSUID(roamSuid);
    }
}

/* Airs the radio inhibit of a roamer its home reports inhibited. */

void RoamingUnitControl::airInhibit(const lookups::P25WuidLookup::SUID& suid, uint32_t wuid)
{
    if (m_p25->m_control->m_verbose) {
        LogInfoEx(LOG_RF, P25_TSDU_STR ", roaming SU inhibited by its home, suid = $%05X.$%03X.$%06X, wuid = %u",
            suid.netId, suid.sysId, suid.unitId, wuid);
    }

    // a roaming SU is away from its home, so the command takes the extended format (TIA-102.AABC-E 6.2.6), from
    //  the FNE reserved source address of this system
    m_p25->m_control->writeRF_TSDU_Ext_Func_Extended(ExtendedFunctions::INHIBIT, WUID_FNE, m_p25->m_siteData.netId(),
        m_p25->m_siteData.sysId(), wuid);
}

/* Airs the radio inhibit a location registration deferred. */

void RoamingUnitControl::endLocationInhibit(const LocationRegistration& loc)
{
    if (loc.inhibit && m_p25->m_affiliations->isUnitReg(loc.wuid)) {
        const lookups::P25WuidLookup::SUID suid = { loc.suid.netId, loc.suid.sysId, loc.suid.unitId };
        airInhibit(suid, loc.wuid);
    }
}

/* Assigns (or reuses) a roaming SU's WUID and records its unit registration. */

uint32_t RoamingUnitControl::admit(const lookups::P25WuidLookup::SUID& suid, const RoamingClient::Profile* profile)
{
    uint32_t wuid = 0U;
    if (m_p25->roamingSystemWuid()) {
        // the FNE assigns the WUID for every site of the system (TIA-102.AABD-B 6.2); without its assignment only a WUID
        //  the SU already holds here is kept, since a WUID taken from this site's pool alone may be held at another site
        uint32_t held = 0U;
        m_p25->m_wuidLookup->findBySuid(suid, held);
        wuid = (profile != nullptr && profile->hasWuid) ? profile->wuid : held;
        if (wuid == 0U) {
            return 0U;
        }

        uint32_t previous = 0U;
        if (!m_p25->m_wuidLookup->assign(suid, wuid, previous)) {
            LogWarning(LOG_RF, P25_TSDU_STR ", system WUID %u not usable here (outside the pool or held by another unit), suid = $%05X.$%03X.$%06X",
                wuid, suid.netId, suid.sysId, suid.unitId);
            return 0U;
        }

        // the SU moved to the WUID the FNE assigned; the WUID it held here is no longer registered
        if (previous != 0U && m_p25->m_affiliations->isUnitReg(previous)) {
            m_p25->m_affiliations->unitDereg(previous, false);
        }
    }
    else {
        wuid = m_p25->m_wuidLookup->allocate(suid);
        if (wuid == 0U) {
            return 0U;
        }
    }

    if (m_p25->m_affiliations->isUnitReg(wuid)) {
        m_p25->m_affiliations->touchUnitRegTimer(wuid);
    }
    else {
        m_p25->m_affiliations->unitReg(wuid);
    }

    return wuid;
}

/* Applies the system WUID the FNE gave with a refresh of a roamer held here. */

void RoamingUnitControl::refreshWuid(const lookups::P25WuidLookup::SUID& suid, uint32_t wuid)
{
    uint32_t held = 0U;
    if (!m_p25->m_wuidLookup->findBySuid(suid, held) || held == wuid) {
        return;
    }

    uint32_t previous = 0U;
    if (wuid != 0U && m_p25->m_wuidLookup->assign(suid, wuid, previous)) {
        // the unit still uses the WUID it was given here; it registers again and is answered with the new one
        LogWarning(LOG_RF, P25_TSDU_STR ", FNE moved roaming SU to system WUID %u, suid = $%05X.$%03X.$%06X, wuid = %u, commanding re-registration",
            wuid, suid.netId, suid.sysId, suid.unitId, held);
        if (m_p25->m_affiliations->isUnitReg(held)) {
            m_p25->m_affiliations->unitDereg(held, false);
        }

        m_p25->m_affiliations->unitReg(wuid);
        if (m_p25->m_enableControl) {
            m_p25->m_control->writeRF_TSDU_U_Reg_Cmd(held, true);
        }
        return;
    }

    // the FNE could not give the unit a WUID no other site holds: its registration here ends, the home is told, and
    //  the unit is commanded to register again
    LogWarning(LOG_RF, P25_TSDU_STR ", FNE gave roaming SU no usable system WUID, suid = $%05X.$%03X.$%06X, wuid = %u, commanding re-registration",
        suid.netId, suid.sysId, suid.unitId, held);
    m_p25->m_affiliations->unitDereg(held, true);
}

/* Denies a roaming SU after a FAILED Serving Registration. */

void RoamingUnitControl::releaseDenied(const lookups::P25WuidLookup::SUID& suid, bool releaseHeld)
{
    // a unit registered here is announced as deregistered by its release; any other is announced here
    uint32_t wuid = 0U;
    const bool registered = m_p25->m_wuidLookup->findBySuid(suid, wuid) && m_p25->m_affiliations->isUnitReg(wuid);
    if (releaseHeld) {
        release(suid);
    }

    if ((!registered || !releaseHeld) && m_p25->roamingSystemWuid() && m_p25->m_network != nullptr) {
        const network::roaming::SUID roamSuid = { suid.netId, suid.sysId, suid.unitId };
        m_p25->m_network->announceUnitDeregistrationSUID(roamSuid);
    }
}

/* Starts a location registration from a WUID this site does not hold. */

void RoamingUnitControl::processLocationRegistration(uint32_t wuid, uint32_t wgid, bool grp)
{
    bool home = false;
    network::roaming::SUID suid;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_locations.find(wuid);
        if (it != m_locations.end()) {
            home = it->second.stage == LocationStage::HOME;
            suid = it->second.suid;
        }
    }

    // a Serving Registration that ended without an outcome (a Forced query expiry) leaves nothing to wait for
    const bool lost = home && !m_p25->m_roamingClient->isPending(suid);

    bool waiting = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_locations.find(wuid);
        if (it != m_locations.end() && lost && it->second.stage == LocationStage::HOME) {
            m_locations.erase(it);
        }
        else if (it != m_locations.end()) {
            waiting = true;
        }

        if (!waiting) {
            LocationRegistration loc;
            loc.wuid = wuid;
            loc.wgid = wgid;
            loc.grp = grp;
            m_locations[wuid] = loc;
        }
    }

    // the unit waits for the FNE's answer (TIA-102.AABD-B 6.5.1.2 a); its retries are answered the same way
    m_p25->m_control->writeRF_TSDU_ACK_FNE(wuid, TSBKO::ISP_LOC_REG_REQ, false, true, false);
    if (waiting) {
        LogInfoEx(LOG_RF, P25_TSDU_STR ", ISP_LOC_REG_REQ (Location Registration Request), WUID not held here, answer pending, srcId = %u, dstId = %u",
            wuid, wgid);
        return;
    }

    LogInfoEx(LOG_RF, P25_TSDU_STR ", ISP_LOC_REG_REQ (Location Registration Request), WUID not held here, asking the FNE, srcId = %u, dstId = %u",
        wuid, wgid);
    if (!m_p25->m_roamingClient->queryWuid(wuid)) {
        refuseLocation(wuid, "FNE cannot be asked");
    }
}

/* Applies a Serving Registration outcome to the location registration waiting for it. */

bool RoamingUnitControl::processLocationOutcome(const network::roaming::SUID& roamSuid, RoamingClient::Outcome outcome,
    const RoamingClient::Profile& profile, bool granted, bool& admitted)
{
    admitted = false;

    LocationRegistration loc;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_locations.begin();
        for (; it != m_locations.end(); ++it) {
            const network::roaming::SUID& held = it->second.suid;
            if (it->second.stage == LocationStage::HOME && held.netId == roamSuid.netId && held.sysId == roamSuid.sysId &&
                held.unitId == roamSuid.unitId) {
                break;
            }
        }

        if (it == m_locations.end()) {
            return false;
        }

        loc = it->second;
        m_locations.erase(it);
    }

    // a location registration cannot give the unit another WUID, so only the one it came from is accepted; any
    //  other outcome leaves the unit to register (TIA-102.AABD-B 6.5.1.2 d)
    const lookups::P25WuidLookup::SUID suid = { roamSuid.netId, roamSuid.sysId, roamSuid.unitId };
    if (outcome != RoamingClient::Outcome::SUCCESS || !granted || !profile.hasWuid || profile.wuid != loc.wuid) {
        LogWarning(LOG_RF, P25_TSDU_STR ", ISP_LOC_REG_REQ (Location Registration Request), Serving Registration outcome %u, access = %u, WUID %u, commanding registration, suid = $%05X.$%03X.$%06X, srcId = %u",
            (uint32_t)outcome, (uint32_t)profile.access, profile.hasWuid ? profile.wuid : 0U, suid.netId, suid.sysId, suid.unitId, loc.wuid);
        m_p25->m_control->writeRF_TSDU_U_Reg_Cmd(loc.wuid, true);
        return true;
    }

    if (admit(suid, &profile) != loc.wuid) {
        LogWarning(LOG_RF, P25_TSDU_STR ", ISP_LOC_REG_REQ (Location Registration Request), WUID not usable here, commanding registration, suid = $%05X.$%03X.$%06X, srcId = %u",
            suid.netId, suid.sysId, suid.unitId, loc.wuid);
        m_p25->m_control->writeRF_TSDU_U_Reg_Cmd(loc.wuid, true);
        return true;
    }

    // the unit waits for LOC_REG_RSP once acknowledged (TIA-102.AABD-B 6.5.1.3), and a radio inhibit is not an answer
    //  to its request (6.5.1.2), so the command follows the answer
    admitted = true;
    loc.inhibit = profile.inhibited;
    announceAdmission(suid, loc.wuid, profile, false);

    // the unit does not affiliate again after a location registration (TIA-102.AABD-B 6.7), so this site takes over
    //  the affiliation it holds; a group of this system is held by the answer alone
    if (loc.sgid.groupId == 0U) {
        finishLocation(loc);
        return true;
    }

    // a group homed in another system is registered for this site before the answer, as for an affiliation
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        loc.stage = LocationStage::GROUP;
        m_locations[loc.wuid] = loc;
    }

    RoamingGroupClient::AffResult result = RoamingGroupClient::AffResult::NOT_CAPABLE;
    network::roaming::SUID identity;
    if (m_p25->roamingGroupIdentity(loc.wuid, identity)) {
        result = m_p25->m_roamingGroupClient->affiliate(loc.wuid, identity, loc.sgid, loc.wgid);
    }

    if (result == RoamingGroupClient::AffResult::PENDING) {
        return true;
    }

    bool ended = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_locations.find(loc.wuid);
        if (it != m_locations.end() && it->second.stage == LocationStage::GROUP) {
            m_locations.erase(it);
            ended = true;
        }
    }

    if (!ended) {
        return true;
    }

    if (result == RoamingGroupClient::AffResult::REGISTERED) {
        if (!finishLocation(loc)) {
            m_p25->m_roamingGroupClient->release(loc.wuid);
        }
        return true;
    }

    LogWarning(LOG_RF, P25_TSDU_STR ", ISP_LOC_REG_REQ (Location Registration Request), group $%05X.$%03X.$%04X cannot be registered here, commanding registration, srcId = %u, dstId = %u",
        loc.sgid.netId, loc.sgid.sysId, loc.sgid.groupId, loc.wuid, loc.wgid);
    m_p25->m_control->writeRF_TSDU_U_Reg_Cmd(loc.wuid, true);
    endLocationInhibit(loc);
    return true;
}

/* Answers a location registration whose unit is admitted here with its group held. */

bool RoamingUnitControl::finishLocation(const LocationRegistration& loc)
{
    // the answer may be written long after the request, off the RF thread, so it carries the standard MFID; an
    //  accepted answer announces the affiliation by SUID
    const bool accepted = m_p25->m_control->writeRF_TSDU_Loc_Reg_Rsp(loc.wuid, loc.wgid, loc.grp, true);
    endLocationInhibit(loc);
    return accepted;
}

/* Ends the location registration waiting for a WUID and commands the unit to register. */

void RoamingUnitControl::refuseLocation(uint32_t wuid, const char* reason)
{
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_locations.erase(wuid);
    }

    LogWarning(LOG_RF, P25_TSDU_STR ", ISP_LOC_REG_REQ (Location Registration Request), %s, commanding registration, srcId = %u", reason, wuid);
    m_p25->m_control->writeRF_TSDU_U_Reg_Cmd(wuid, true);
}

/* Matches a Radio Check acknowledgement from a roamer to the presence check of a Confirmed query. */

bool RoamingUnitControl::processPresenceAck(lc::TSBK* tsbk, uint32_t wuid)
{
    // EXT_FNCT_RSP: the responding unit is in the target address field as decoded (TIA-102.AABC-E 6.1.7)
    uint32_t function = 0U;
    if (lc::tsbk::IOSP_EXT_FNCT* rsp = dynamic_cast<lc::tsbk::IOSP_EXT_FNCT*>(tsbk)) {
        function = rsp->getExtendedFunction();
    }
    else if (lc::tsbk::MBT_IOSP_EXT_FNCT* ext = dynamic_cast<lc::tsbk::MBT_IOSP_EXT_FNCT*>(tsbk)) {
        // the extended response names the system of the unit that sent the command: the FNE of this system
        if (ext->getNetId() != m_p25->m_siteData.netId() || ext->getSysId() != m_p25->m_siteData.sysId()) {
            return false;
        }

        function = ext->getExtendedFunction();
    }
    else {
        return false;
    }

    lookups::P25WuidLookup::SUID suid;
    if (function != ExtendedFunctions::CHECK_ACK || !m_p25->m_wuidLookup->findByWuid(wuid, suid)) {
        return false;
    }

    const network::roaming::SUID roamer = { suid.netId, suid.sysId, suid.unitId };
    if (!m_p25->m_roamingClient->presenceConfirmed(roamer)) {
        return false;
    }

    if (m_p25->m_control->m_verbose) {
        LogInfoEx(LOG_RF, P25_TSDU_STR ", %s, roaming SU answered the presence check, suid = $%05X.$%03X.$%06X, wuid = %u",
            tsbk->toString(true).c_str(), suid.netId, suid.sysId, suid.unitId, wuid);
    }

    return true;
}
