// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
/**
 * @file SIPDialog.h
 * @ingroup p25_issi
 * @file SIPDialog.cpp
 * @ingroup p25_issi
 */
#if !defined(__P25_ISSI__SIP_DIALOG_H__)
#define  __P25_ISSI__SIP_DIALOG_H__

#include "common/Defines.h"
#include "common/p25/issi/SIPMessage.h"

#include <string>
#include <vector>

namespace p25
{
    namespace issi
    {
        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Identifies a SIP dialog (RFC 3261 12): the Call-ID, compared byte for byte, and the local and
         *  remote tags, compared case-insensitively as tokens (RFC 3261 7.3.1). A missing tag is the null tag.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPDialogId {
        public:
            /**
             * @brief Initializes a new instance of the SIPDialogId class, with an empty Call-ID and null tags.
             */
            SIPDialogId();
            /**
             * @brief Initializes a new instance of the SIPDialogId class.
             * @param callId Call-ID.
             * @param localTag Local tag; empty for the null tag.
             * @param remoteTag Remote tag; empty for the null tag.
             */
            SIPDialogId(const std::string& callId, const std::string& localTag, const std::string& remoteTag);

            /**
             * @brief Makes the dialog ID of a received request, as the receiver sees it: the To tag is local and
             *  the From tag remote (RFC 3261 12.2.2).
             * @param[in] request Received request.
             * @param[out] id Dialog ID.
             * @returns bool True, if the request has a Call-ID, a From and a To; otherwise false, and id is left
             *  unchanged.
             */
            static bool ofRequest(const SIPMessage& request, SIPDialogId& id);
            /**
             * @brief Makes the dialog ID of a received response, as its requester sees it: the From tag is local
             *  and the To tag remote (RFC 3261 12.1.2).
             * @param[in] response Received response.
             * @param[out] id Dialog ID.
             * @returns bool True, if the response has a Call-ID, a From and a To; otherwise false, and id is left
             *  unchanged.
             */
            static bool ofResponse(const SIPMessage& response, SIPDialogId& id);

            /**
             * @brief Tests whether two IDs name the same dialog.
             * @param[in] id ID to compare with.
             * @returns bool True, if Call-ID and both tags are equal; otherwise false.
             */
            bool operator==(const SIPDialogId& id) const;
            /**
             * @brief Tests whether two IDs name different dialogs.
             * @param[in] id ID to compare with.
             * @returns bool True, if the Call-ID or a tag differs; otherwise false.
             */
            bool operator!=(const SIPDialogId& id) const;
            /**
             * @brief Orders IDs, by Call-ID, then local tag, then remote tag, so they can index an ordered
             *  container.
             * @param[in] id ID to compare with.
             * @returns bool True, if this ID orders before the other; otherwise false.
             */
            bool operator<(const SIPDialogId& id) const;

        public:
            /**
             * @brief Call-ID.
             */
            DECLARE_RO_PROPERTY(std::string, callId, CallId);
            /**
             * @brief Local tag, lower-cased; empty for the null tag.
             */
            DECLARE_RO_PROPERTY(std::string, localTag, LocalTag);
            /**
             * @brief Remote tag, lower-cased; empty for the null tag.
             */
            DECLARE_RO_PROPERTY(std::string, remoteTag, RemoteTag);
        };

        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Holds the state of one SIP dialog (RFC 3261 12) and builds the requests sent within it.
         *
         *  An early dialog is created by a provisional response carrying a To tag, which in the ISSI includes a
         *  100 (Trying) with a tag, since the originating RFSS may then end the setup with BYE (TIA-102.BACA-B
         *  6.4.2). Every request is built with the Request-URI its caller supplies: TIA-102.BACA-B Tables 10 and
         *  11 fix the Request-URI of each request on each call leg, and the Contact names a serving RFSS, which
         *  need not be the next hop (TIA-102.BACA-B Table 14). The remote target is kept for the caller to read.
         *  The route set from Record-Route is carried in Route headers as RFC 3261 12.2.1.1 has it.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPDialog {
        public:
            /**
             * @brief Initializes a new instance of the SIPDialog class, an empty dialog that matches nothing.
             */
            SIPDialog();

            /**
             * @brief Creates the dialog of a UAC from a response to its request (RFC 3261 12.1.2).
             * @param[in] request Request sent, which creates dialogs (an INVITE in the ISSI).
             * @param[in] response 2xx response, a 101-199 response, or a 100 response carrying a To tag.
             * @param[out] dialog Dialog.
             * @returns bool True, if the dialog was created; otherwise false, and dialog is left unchanged.
             */
            static bool forUac(const SIPMessage& request, const SIPMessage& response, SIPDialog& dialog);
            /**
             * @brief Creates the dialog of a UAS from a received request (RFC 3261 12.1.1). It starts early;
             *  confirm() marks it confirmed when its 2xx is sent.
             * @param[in] request Received request, which creates dialogs.
             * @param localTag Tag the UAS puts in the To of its responses; must not be empty.
             * @param[out] dialog Dialog.
             * @returns bool True, if the dialog was created; otherwise false, and dialog is left unchanged.
             */
            static bool forUas(const SIPMessage& request, const std::string& localTag, SIPDialog& dialog);

            /**
             * @brief Updates a UAC dialog from a later response to the request that created it, or to a target
             *  refresh (re-INVITE) within it. A 2xx confirms an early dialog and sets its route set and remote
             *  target again (RFC 3261 12.1.2); a 2xx in a confirmed dialog replaces the remote target only, when
             *  it carries a Contact (RFC 3261 12.2.1.2).
             * @param[in] response Response, already matched to this dialog.
             * @returns bool True, if the dialog changed; otherwise false.
             */
            bool updateFromResponse(const SIPMessage& response);
            /**
             * @brief Marks a UAS dialog confirmed, once its 2xx has been sent.
             */
            void confirm() { m_confirmed = true; }

            /**
             * @brief Processes a request received within the dialog (RFC 3261 12.2.2): a request other than ACK or
             *  CANCEL must not have a CSeq number lower than the last one received, and sets it; an INVITE with a
             *  Contact replaces the remote target and becomes the INVITE that the next ACK acknowledges.
             * @param[in] request Request, already matched to this dialog.
             * @returns bool True, if the request is in order; otherwise false, for a request to reject with 500
             *  (Server Internal Error), and the dialog is left unchanged.
             */
            bool receiveRequest(const SIPMessage& request);
            /**
             * @brief Tests whether a received ACK acknowledges the INVITE that created or last refreshed this
             *  dialog as UAS: its CSeq number is that INVITE's (RFC 3261 13.2.2.4).
             * @param[in] ack ACK, already matched to this dialog.
             * @returns bool True, if the ACK is for that INVITE; otherwise false.
             */
            bool acknowledges(const SIPMessage& ack) const;

            /**
             * @brief Builds a request within the dialog (RFC 3261 12.2.1.1), taking the next local sequence number.
             * @param method Method; not ACK or CANCEL, whose sequence numbers are not the dialog's.
             * @param requestUri Request-URI, from TIA-102.BACA-B Tables 10 and 11.
             * @param via Via header value, with a new branch.
             * @param[out] request Request, with no body.
             * @returns bool True, if the request was built; otherwise false, for an empty dialog, ACK, CANCEL, or a
             *  sequence number that would pass 2^31 - 1, and the dialog and request are left unchanged.
             */
            bool makeRequest(const std::string& method, const std::string& requestUri, const std::string& via,
                SIPMessage& request);
            /**
             * @brief Builds the ACK for a 2xx to an INVITE sent within or creating this dialog (RFC 3261 13.2.2.4).
             * @param requestUri Request-URI, from TIA-102.BACA-B Tables 10 and 11.
             * @param via Via header value, with a new branch.
             * @param inviteCSeq CSeq number of the INVITE being acknowledged.
             * @param[out] ack ACK, with no body.
             * @returns bool True, if the ACK was built; otherwise false, for an empty dialog.
             */
            bool makeAck(const std::string& requestUri, const std::string& via, uint32_t inviteCSeq,
                SIPMessage& ack) const;
            /**
             * @brief Builds the CANCEL for a request sent (RFC 3261 9.1): its Request-URI, Call-ID, From, To, Route
             *  and CSeq number, its top Via alone, and the method CANCEL.
             * @param[in] request Request to cancel.
             * @param[out] cancel CANCEL, with no body.
             * @returns bool True, if the request carries what the CANCEL copies; otherwise false.
             */
            static bool makeCancel(const SIPMessage& request, SIPMessage& cancel);

            /**
             * @brief Splits a From or To value into the value without its tag parameter and the tag. Header
             *  parameters follow the closing bracket of a name-addr, or start at the first semicolon of a bare URI.
             * @param value Header value.
             * @param[out] untagged Value without the tag parameter.
             * @param[out] tag Tag; empty when there is none.
             * @returns bool True, if the value has a tag parameter; otherwise false.
             */
            static bool splitTag(const std::string& value, std::string& untagged, std::string& tag);

            /**
             * @brief Gets the dialog's ID.
             * @returns SIPDialogId Dialog ID.
             */
            SIPDialogId id() const { return SIPDialogId(m_callId, m_localTag, m_remoteTag); }
            /**
             * @brief Gets the route set, in the order Route headers carry it.
             * @returns const std::vector<std::string>& Route set.
             */
            const std::vector<std::string>& routeSet() const { return m_routeSet; }

        public:
            /**
             * @brief Call-ID.
             */
            DECLARE_RO_PROPERTY(std::string, callId, CallId);
            /**
             * @brief Local tag, as written; empty for the null tag.
             */
            DECLARE_RO_PROPERTY(std::string, localTag, LocalTag);
            /**
             * @brief Remote tag, as written; empty for the null tag.
             */
            DECLARE_RO_PROPERTY(std::string, remoteTag, RemoteTag);
            /**
             * @brief Local URI: the From value of our requests, without its tag.
             */
            DECLARE_RO_PROPERTY(std::string, localUri, LocalUri);
            /**
             * @brief Remote URI: the To value of our requests, without its tag.
             */
            DECLARE_RO_PROPERTY(std::string, remoteUri, RemoteUri);
            /**
             * @brief Remote target: the last Contact value received; empty when none was.
             */
            DECLARE_RO_PROPERTY(std::string, remoteTarget, RemoteTarget);
            /**
             * @brief Last local sequence number used; 0 while empty.
             */
            DECLARE_RO_PROPERTY(uint32_t, localCSeq, LocalCSeq);
            /**
             * @brief Last remote sequence number received; 0 while empty.
             */
            DECLARE_RO_PROPERTY(uint32_t, remoteCSeq, RemoteCSeq);
            /**
             * @brief True once the dialog is confirmed; false while early.
             */
            DECLARE_RO_PROPERTY(bool, confirmed, Confirmed);

        private:
            std::vector<std::string> m_routeSet;        //!< Route set, in Route header order
            uint32_t m_inviteCSeq;                      //!< CSeq number of the INVITE received last, as UAS
            bool m_invited;                             //!< True once an INVITE has been received, as UAS
            bool m_created;                             //!< True once forUac() or forUas() has filled the dialog

            /**
             * @brief Adds the headers every request within the dialog carries, after the Via and Max-Forwards.
             * @param[in,out] request Request.
             * @param cseq CSeq header value.
             */
            void addDialogHeaders(SIPMessage& request, const std::string& cseq) const;
        };
    } // namespace issi
} // namespace p25

#endif // __P25_ISSI__SIP_DIALOG_H__
