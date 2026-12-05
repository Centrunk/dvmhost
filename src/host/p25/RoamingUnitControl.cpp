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
#include "p25/RoamingUnitControl.h"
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
    m_p25(p25)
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
        LogWarning(LOG_RF, P25_TSDU_STR ", %s, unassigned roaming WUID, srcId = %u", tsbk->toString(true).c_str(), srcId);
        m_p25->m_control->writeRF_TSDU_U_Reg_Cmd(srcId);
        return false;
    }

    switch (lco) {
    case TSBKO::IOSP_GRP_AFF:
    case TSBKO::ISP_LOC_REG_REQ:
        m_p25->m_affiliations->touchUnitRegTimer(srcId);
        return true;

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

    if (suid.sysId == 0U) {
        // System ID $000 is not a valid home system
        reason = "invalid home System ID";
    }
    else if (!m_p25->m_roamingSysIds.empty() &&
        std::find(m_p25->m_roamingSysIds.begin(), m_p25->m_roamingSysIds.end(), suid.sysId) == m_p25->m_roamingSysIds.end()) {
        reason = "home System ID not permitted";
    }
    else if (!m_p25->roamingSystemWuid() && !m_p25->m_wuidLookup->canAllocate(suid)) {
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

    // a SU from another WACN requires the extended format response (TIA-102.AABC-D 6.2.21.2)
    if (suid.netId != m_p25->m_siteData.netId()) {
        m_p25->m_control->writeRF_TSDU_U_Reg_Rsp_Foreign_WACN(suid);
        return true;
    }

    // roaming SU -- same WACN, different home System ID (TIA-102.AABD-B 6.2)
    if (suid.sysId != m_p25->m_siteData.sysId()) {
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

            control->writeRF_TSDU_U_Reg_Rsp_Roaming(suid, ResponseCode::DENY, 0U, "roaming WUID pool exhausted", MFG_STANDARD);
            return false;
        }

        release(suid);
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

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Accepts a roaming SU the home authorized and applies its service profile on air. */

uint32_t RoamingUnitControl::accept(const lookups::P25WuidLookup::SUID& suid, const RoamingClient::Profile& profile)
{
    const uint32_t wuid = admit(suid, &profile);
    if (wuid == 0U) {
        return 0U;
    }

    m_p25->m_control->writeRF_TSDU_U_Reg_Rsp_Roaming(suid, ResponseCode::ACCEPT, wuid, nullptr, MFG_STANDARD);

    // roamer services stay denied; emergency-only access is recorded by the client
    if (profile.access == network::roaming::RoamAccess::EMERGENCY_ONLY) {
        LogWarning(LOG_RF, P25_TSDU_STR ", roaming SU limited to emergency access by its home, netId = $%05X, sysId = $%03X, unitId = %u, wuid = %u",
            suid.netId, suid.sysId, suid.unitId, wuid);
    }

    // the home reports the radio inhibited: accept, then inhibit the WUID (TIA-102.AABD-B 13.3)
    if (profile.inhibited) {
        if (m_p25->m_control->m_verbose) {
            LogInfoEx(LOG_RF, P25_TSDU_STR ", roaming SU inhibited by its home, suid = $%05X.$%03X.$%06X, wuid = %u",
                suid.netId, suid.sysId, suid.unitId, wuid);
        }

        m_p25->m_control->writeRF_TSDU_Ext_Func(ExtendedFunctions::INHIBIT, WUID_FNE, wuid, true);
    }

    // a roamer appears on the network only by its SUID
    if (m_p25->m_network != nullptr) {
        const network::roaming::SUID roamSuid = { suid.netId, suid.sysId, suid.unitId };
        m_p25->m_network->announceUnitRegistrationSUID(roamSuid);
    }

    return wuid;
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
