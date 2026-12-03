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

    case TSBKO::IOSP_ACK_RSP:
    case TSBKO::ISP_STS_Q_RSP:
    case TSBKO::ISP_GRP_AFF_Q_RSP:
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
    else if (!m_p25->m_wuidLookup->canAllocate(suid)) {
        // no WUID can be assigned, so REG_FAIL is not possible; REG_DENY lets the SU try another site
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

/* Processes the roaming part of a unit de-registration request. */

bool RoamingUnitControl::processDeregistration(lc::TSBK* tsbk, uint32_t srcId)
{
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
            LogWarning(LOG_RF, P25_TSDU_STR ", %s, unregistered roaming unit, netId = $%05X, sysId = $%03X, unitId = %u",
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
        // a timer refresh changes nothing on air
        if (!onAir) {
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
    const uint32_t wuid = admit(suid);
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

uint32_t RoamingUnitControl::admit(const lookups::P25WuidLookup::SUID& suid)
{
    const uint32_t wuid = m_p25->m_wuidLookup->allocate(suid);
    if (wuid == 0U) {
        return 0U;
    }

    if (m_p25->m_affiliations->isUnitReg(wuid)) {
        m_p25->m_affiliations->touchUnitRegTimer(wuid);
    }
    else {
        m_p25->m_affiliations->unitReg(wuid);
    }

    return wuid;
}
