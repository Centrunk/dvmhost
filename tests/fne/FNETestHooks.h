// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Bryan Biedenkapp, N2PLL
 *
 */
#if !defined(__FNE_TEST_HOOKS_H__)
#define __FNE_TEST_HOOKS_H__

#include "fne/network/MetadataNetwork.h"
#include "fne/network/P25RoamingGroupCallService.h"
#include "fne/network/P25RoamingSuppDataService.h"
#include "fne/network/TrafficNetwork.h"
#include "common/p25/lc/LC.h"
#include "common/p25/lc/TSBK.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

// ---------------------------------------------------------------------------
//  Class Declaration
// ---------------------------------------------------------------------------

/**
 * @brief Test hooks for the FNE network components.
 */
class FNETestHooks {
public:
    /**
     * @brief Registers or removes a non-owning upstream peer for packet-data tests.
     * @param host Host whose upstream map is updated.
     * @param peerId Upstream map key.
     * @param peer Peer kept alive until removal; nullptr removes the entry.
     */
    static void setUpstreamPeer(HostFNE& host, uint32_t peerId, network::PeerNetwork* peer);

    /**
     * @brief Select an isolated provisioning repository, peer ACL, and metadata port for integration tests.
     * @param metadata Metadata server to configure before opening.
     * @param traffic Traffic server whose peer ACL is used; non-owning.
     * @param peers Peer ACL kept alive until the server has stopped; non-owning.
     * @param directory Existing test repository.
     * @param port Local metadata UDP port.
     */
    static void configureProvisioning(network::MetadataNetwork& metadata, network::TrafficNetwork& traffic,
        lookups::PeerListLookup& peers, const std::string& directory, uint16_t port);

    /**
     * @brief Protocol handled by an FNE traffic call handler.
     */
    enum class ParrotProtocol {
        DMR,    //!< DMR traffic.
        P25,    //!< P25 Phase 1 traffic.
        P25P2,  //!< P25 Phase 2 traffic.
        NXDN,   //!< NXDN traffic.
        ANALOG  //!< Analog traffic.
    };

    /**
     * @brief One captured peer write including its payload.
     * @ingroup fne_network
     */
    struct PeerWrite {
        uint32_t peerId = 0U;                   //!< Destination peer ID.
        uint8_t function = 0U;                  //!< Network function.
        uint8_t subFunction = 0U;               //!< Network sub-function.
        std::vector<uint8_t> data;              //!< Payload bytes.
    };

    /**
     * @brief Captures subsequent peer writes with their payloads instead of sending them.
     * @param network The TrafficNetwork instance.
     * @param writes Vector receiving the captured writes.
     */
    static void capturePeerWriteData(network::TrafficNetwork& network, std::vector<PeerWrite>& writes);
    /**
     * @brief Processes a P25 network message through the P25 call handler, as if received from a peer.
     * @param network The TrafficNetwork instance.
     * @param message P25 network message.
     * @param peerId Peer ID identifying the packet origin.
     * @param streamId Call stream ID.
     * @param fromUpstream Flag indicating traffic is from an upstream master.
     * @returns bool True if the frame was processed, otherwise false.
     */
    static bool processP25Frame(network::TrafficNetwork& network, const std::vector<uint8_t>& message, uint32_t peerId,
        uint32_t streamId, bool fromUpstream = false);
    /**
     * @brief Marks a link in the P25 roaming service as up.
     * @param network The TrafficNetwork instance.
     * @param peerId Peer ID of the link.
     * @param upstream Flag indicating the link is an upstream master.
     * @param fne Flag indicating the far end is an FNE.
     * @param netId Far-end WACN ID.
     * @param sysId Far-end System ID.
     * @param unitCall Flag indicating unit call control was negotiated as well.
     */
    static void roamingLinkUp(network::TrafficNetwork& network, uint32_t peerId, bool upstream, bool fne,
        uint32_t netId, uint32_t sysId, bool unitCall = false);
    /**
     * @brief Starts the shared traffic worker pool for ordered-task tests.
     * @param network The TrafficNetwork instance.
     */
    static void startTrafficWorkerPool(network::TrafficNetwork& network);
    /**
     * @brief Stops and joins the shared traffic worker pool after an ordered-task test.
     * @param network The TrafficNetwork instance.
     */
    static void stopTrafficWorkerPool(network::TrafficNetwork& network);
    /**
     * @brief Installs a callback invoked for ordered protocol frames instead of decoding them.
     * @param network The TrafficNetwork instance.
     * @param protocol Protocol handler to exercise.
     * @param handler Callback receiving the complete ordered frame metadata.
     */
    static void setOrderedFrameHandler(network::TrafficNetwork& network, ParrotProtocol protocol,
        std::function<void(const uint8_t*, uint32_t, uint32_t, uint32_t, uint16_t, uint32_t, bool)> handler);
    /**
     * @brief Clears an ordered protocol frame callback.
     * @param network The TrafficNetwork instance.
     * @param protocol Protocol handler to exercise.
     */
    static void clearOrderedFrameHandler(network::TrafficNetwork& network, ParrotProtocol protocol);
    /**
     * @brief Enqueues a synthetic ordered protocol frame.
     * @param network The TrafficNetwork instance.
     * @param protocol Protocol handler to exercise.
     * @param peerId Peer ID identifying the packet origin.
     * @param ssrc RTP synchronization source ID.
     * @param streamId Call stream ID.
     * @param pktSeq RTP packet sequence.
     * @param fromUpstream Flag indicating traffic is from an upstream master.
     * @returns bool True if the frame was queued, otherwise false.
     */
    static bool enqueueOrderedFrame(network::TrafficNetwork& network, ParrotProtocol protocol,
        uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint16_t pktSeq = 1U,
        bool fromUpstream = false);

    /**
     * @brief Determines whether an outbound P25 PDU requires a new LLC send sequence.
     * @param format PDU header format.
     * @param retransmit Flag indicating the PDU is a retransmission.
     * @return True when the PDU requires a new send sequence; otherwise, false.
     */
    static bool p25RequiresSendSequence(uint8_t format, bool retransmit);

    /**
     * @brief Tests whether a P25 frame is classified as telephone interconnect traffic.
     * @param network The TrafficNetwork instance.
     * @param control Link control associated with the frame.
     * @param duid Data unit identifier.
     * @param tsbk Optional trunking signalling block for a TSDU.
     * @return True when the frame is telephone interconnect traffic.
     */
    static bool isP25TelIntTraffic(network::TrafficNetwork& network, p25::lc::LC& control,
        p25::defines::DUID::E duid, const p25::lc::TSBK* tsbk = nullptr);
    /**
     * @brief Tests whether telephone interconnect traffic may be routed between two peers.
     * @param network The TrafficNetwork instance.
     * @param srcPeerId Originating peer ID.
     * @param dstPeerId Destination peer ID.
     * @param dstId Subscriber radio ID carried by the call.
     * @return True when routing to the destination peer is permitted.
     */
    static bool isP25TelIntPeerPermitted(network::TrafficNetwork& network, uint32_t srcPeerId,
        uint32_t dstPeerId, uint32_t dstId);
    /**
     * @brief Adds a P25-tagged unit registration owned by a site peer.
     * @param network The TrafficNetwork instance.
     * @param sitePeerId Site peer that owns the registration.
     * @param unitId Registered subscriber radio ID.
     */
    static void registerP25Unit(network::TrafficNetwork& network, uint32_t sitePeerId, uint32_t unitId);
    /**
     * @brief Adds a talkgroup affiliation owned by a site peer.
     * @param network The TrafficNetwork instance.
     * @param sitePeerId Site peer that owns the affiliation.
     * @param unitId Subscriber radio ID affiliated to the talkgroup.
     * @param talkgroupId Affiliated talkgroup ID.
     */
    static void addGroupAffiliation(network::TrafficNetwork& network, uint32_t sitePeerId,
        uint32_t unitId, uint32_t talkgroupId);
    /**
     * @brief Returns the affiliation lookup owned by a site peer.
     * @param network The TrafficNetwork instance.
     * @param sitePeerId Site peer that owns the lookup.
     * @returns std::shared_ptr<fne_lookups::AffiliationLookup> Peer lookup, or nullptr if the peer has none.
     */
    static std::shared_ptr<fne_lookups::AffiliationLookup> peerAffiliations(network::TrafficNetwork& network,
        uint32_t sitePeerId);
    /**
     * @brief Captures peer IDs selected by subsequent test writes.
     * @param network The TrafficNetwork instance.
     * @param[out] peerIds Destination peer IDs selected for writes.
     */
    static void capturePeerWrites(network::TrafficNetwork& network, std::vector<uint32_t>& peerIds);
    /**
     * @brief Clears the test peer-write capture callback.
     * @param network The TrafficNetwork instance.
     */
    static void clearPeerWriteCapture(network::TrafficNetwork& network);
    /**
     * @brief Captures complete payloads selected by subsequent peer writes.
     * @param network Traffic network instance.
     * @param[out] payload Complete peer payload.
     * @param[out] function Function opcode.
     * @param[out] subFunction Sub-function opcode.
     * @param[out] peerIds Optional destination peer IDs selected for writes.
     */
    static void capturePeerPayloadWrite(network::TrafficNetwork& network,
        std::vector<uint8_t>& payload, uint8_t& function, uint8_t& subFunction,
        std::vector<uint32_t>* peerIds = nullptr);
    /**
     * @brief Clears the peer payload write capture callback.
     * @param network Traffic network instance.
     */
    static void clearPeerPayloadWrite(network::TrafficNetwork& network);
    /**
     * @brief Writes the active talkgroup list to a peer.
     * @param network Traffic network instance.
     * @param peerId Destination peer ID.
     * @param streamId Command stream ID.
     */
    static void writeActiveTalkgroups(network::TrafficNetwork& network, uint32_t peerId,
        uint32_t streamId);
    /**
     * @brief Captures the next metadata response payload and opcodes.
     * @param metadata Metadata network instance.
     * @param[out] payload Complete metadata response payload.
     * @param[out] function Response function opcode.
     * @param[out] subFunction Response sub-function opcode.
     */
    static void captureMetadataWrite(network::MetadataNetwork& metadata, std::vector<uint8_t>& payload,
        uint8_t& function, uint8_t& subFunction);
    /**
     * @brief Clears the metadata response capture callback.
     * @param metadata Metadata network instance.
     */
    static void clearMetadataWriteCapture(network::MetadataNetwork& metadata);
    /**
     * @brief Captures subscriber operation proxy requests written upstream.
     * @param network Traffic network instance.
     * @param[out] payload Complete packed request payload.
     */
    static void captureSubscriberOperationProxyWrite(network::TrafficNetwork& network,
        std::vector<uint8_t>& payload);
    /**
     * @brief Clears the subscriber operation proxy write capture callback.
     * @param network Traffic network instance.
     */
    static void clearSubscriberOperationProxyWrite(network::TrafficNetwork& network);
    /**
     * @brief Marks a peer network as an enabled replica for proxy response tests.
     * @param peer Peer network instance.
     */
    static void enableReplicaPeer(network::PeerNetwork& peer);
    /**
     * @brief Sets the upstream link state a P25 roaming gate test needs: running, and the RPTC ACK outcome.
     * @param peer Peer network instance.
     * @param negotiated Flag indicating P25 roaming was negotiated with the upstream master.
     * @param capable Flag indicating the upstream master's RPTC ACK carried the P25 roaming capability bit.
     */
    static void setUpstreamP25Roaming(network::PeerNetwork& peer, bool negotiated, bool capable);
    /**
     * @brief Writes a message to a downstream peer through TrafficNetwork::writePeer().
     * @param network The TrafficNetwork instance.
     * @param peerId Destination peer ID.
     * @param function Network function.
     * @param subFunction Network sub-function.
     * @param payload Message bytes.
     * @returns bool True, if the message was written; otherwise, false.
     */
    static bool writePeerMessage(network::TrafficNetwork& network, uint32_t peerId, uint8_t function, uint8_t subFunction,
        const std::vector<uint8_t>& payload);
    /**
     * @brief Tests whether an upstream link accepts a message carrying P25 roaming content.
     * @param peer Peer network instance.
     * @param content P25 roaming content.
     * @returns bool True, if the upstream master accepts the content; otherwise, false.
     */
    static bool upstreamAcceptsP25Roaming(network::PeerNetwork& peer, network::P25_ROAMING_CONTENT::ENUM content);
    /**
     * @brief Delivers a packed subscriber operation proxy response.
     * @param network Traffic network instance.
     * @param peer Upstream replica peer.
     * @param payload Complete packed response payload.
     */
    static void deliverSubscriberOperationProxyResponse(network::TrafficNetwork& network,
        network::PeerNetwork& peer, const std::vector<uint8_t>& payload);
    /**
     * @brief Queues and plays one synthetic parrot frame through a protocol handler.
     * @param network The TrafficNetwork instance.
     * @param protocol Protocol handler to exercise.
     * @param sourcePeerId Peer that originated the parrot frame.
     * @param sourceId Source subscriber ID.
     * @param talkgroupId Destination talkgroup ID.
     */
    static void playbackParrotFrame(network::TrafficNetwork& network, ParrotProtocol protocol,
        uint32_t sourcePeerId, uint32_t sourceId, uint32_t talkgroupId);
    /**
     * @brief Queues and plays one recorded P25 parrot message through the P25 call handler.
     * @param network The TrafficNetwork instance.
     * @param sourcePeerId Peer that originated the parrot message.
     * @param message Complete P25 network message (header first) as recorded.
     * @param sourceId Source subscriber ID.
     * @param talkgroupId Destination talkgroup ID.
     */
    static void playbackP25ParrotMessage(network::TrafficNetwork& network, uint32_t sourcePeerId,
        const std::vector<uint8_t>& message, uint32_t sourceId, uint32_t talkgroupId);
    /**
     * @brief Writes a network TSDU from the P25 call handler to every connected and upstream peer.
     * @param network The TrafficNetwork instance.
     * @param tsbk Trunking block to send.
     */
    static void writeP25BroadcastTSDU(network::TrafficNetwork& network, p25::lc::TSBK* tsbk);
    /**
     * @brief Evaluates a call handler's peer-routing policy.
     * @param network The TrafficNetwork instance.
     * @param protocol Protocol handler to exercise.
     * @param peerId Destination peer ID.
     * @param destinationId Destination talkgroup or radio ID.
     * @param group Whether the call is group traffic.
     * @param fromUpstream Whether the traffic arrived from an upstream network.
     * @param slotNo Protocol slot number.
     * @return True when the peer is permitted to receive the traffic.
     */
    static bool isPeerPermitted(network::TrafficNetwork& network, ParrotProtocol protocol,
        uint32_t peerId, uint32_t destinationId, bool group = true,
        bool fromUpstream = false, uint8_t slotNo = 1U);
    /**
     * @brief Evaluates a call handler's group-call validation policy.
     * @param network The TrafficNetwork instance.
     * @param protocol Protocol handler to exercise.
     * @param peerId Originating peer ID.
     * @param sourceId Source subscriber ID.
     * @param talkgroupId Destination talkgroup ID.
     * @param slotNo Protocol slot number.
     * @param encrypted Whether the synthetic call reports encrypted voice.
     * @return True when the call passes validation.
     */
    static bool validateGroupCall(network::TrafficNetwork& network, ParrotProtocol protocol,
        uint32_t peerId, uint32_t sourceId, uint32_t talkgroupId, uint8_t slotNo = 1U,
        bool encrypted = false);
    /**
     * @brief Validates P25 individual traffic whose current LCO is not private.
     * @param network The TrafficNetwork instance.
     * @param peerId Originating peer ID.
     * @param sourceId Source subscriber ID.
     * @param destinationId Target subscriber ID.
     * @return True when the explicit individual-call flag is honored.
     */
    static bool validateP25IndividualCall(network::TrafficNetwork& network, uint32_t peerId,
        uint32_t sourceId, uint32_t destinationId);
    /**
     * @brief Processes a synthetic DMR FNE grant request.
     * @param network The TrafficNetwork instance.
     * @param peerId Originating peer ID.
     * @param sourceId Calling subscriber ID.
     * @param destinationId Called subscriber or talkgroup ID.
     * @param unitToUnit Whether the request is an individual call.
     * @param serviceOptions DMR service-options octet.
     * @return True when the request is accepted.
     */
    static bool processDMRGrantRequest(network::TrafficNetwork& network, uint32_t peerId,
        uint32_t sourceId, uint32_t destinationId, bool unitToUnit, uint8_t serviceOptions = 4U);
    /**
     * @brief Processes a synthetic P25 FNE grant request.
     * @param network The TrafficNetwork instance.
     * @param peerId Originating peer ID.
     * @param sourceId Calling subscriber ID.
     * @param destinationId Called subscriber or talkgroup ID.
     * @param unitToUnit Whether the request is an individual call.
     * @param serviceOptions P25 service-options octet.
     * @return True when the request is accepted.
     */
    static bool processP25GrantRequest(network::TrafficNetwork& network, uint32_t peerId,
        uint32_t sourceId, uint32_t destinationId, bool unitToUnit, uint8_t serviceOptions = 4U);
    /**
     * @brief Processes a synthetic P25 Phase 2 private voice frame.
     * @param network The TrafficNetwork instance.
     * @param peerId Originating peer ID.
     * @param sourceId Calling subscriber ID.
     * @param destinationId Called subscriber ID.
     * @param streamId Call stream ID.
     * @return True when the frame is accepted.
     */
    static bool processP25P2PrivateFrame(network::TrafficNetwork& network, uint32_t peerId,
        uint32_t sourceId, uint32_t destinationId, uint32_t streamId);
    /**
     * @brief Processes a synthetic NXDN FNE grant request.
     * @param network The TrafficNetwork instance.
     * @param peerId Originating peer ID.
     * @param sourceId Calling subscriber ID.
     * @param destinationId Called subscriber or talkgroup ID.
     * @param unitToUnit Whether the request is an individual call.
     * @param serviceOptions NXDN service-options octet.
     * @return True when the request is accepted.
     */
    static bool processNXDNGrantRequest(network::TrafficNetwork& network, uint32_t peerId,
        uint32_t sourceId, uint32_t destinationId, bool unitToUnit, uint8_t serviceOptions = 4U);
    /**
     * @brief Processes a synthetic FNE grant release.
     * @param network The TrafficNetwork instance.
     * @param peerId Peer requesting the release.
     * @param sourceId Calling subscriber ID.
     * @param destinationId Called subscriber or talkgroup ID.
     * @param unitToUnit Whether the grant is an individual call.
     * @param failed Whether the owning site failed to commit the grant locally.
     * @return True if a matching grant was released.
     */
    static bool processGrantRelease(network::TrafficNetwork& network, uint32_t peerId,
        uint32_t sourceId, uint32_t destinationId, bool unitToUnit, bool failed = false);
    /**
     * @brief Sets whether unit-to-unit traffic is globally disabled.
     * @param network The TrafficNetwork instance.
     * @param disabled Whether unit-to-unit traffic is disabled.
     */
    static void disallowU2U(network::TrafficNetwork& network, bool disabled);
    /**
     * @brief Configures private-call route policy for a test.
     * @param network The TrafficNetwork instance.
     * @param enabled Whether private-call routing is enabled.
     * @param unknownDestination Policy for an unregistered destination.
     * @param learnFromTraffic Whether validated traffic may create routes.
     * @param routeLifetimeMs Lifetime of learned routes in milliseconds.
     */
    static void configurePrivateCallRouting(network::TrafficNetwork& network, bool enabled,
        const std::string& unknownDestination, bool learnFromTraffic, uint64_t routeLifetimeMs);
    /**
     * @brief Learns a subscriber route through the production traffic-learning path.
     * @param network The TrafficNetwork instance.
     * @param peerId Immediate next-hop peer ID.
     * @param unitId Subscriber unit ID.
     * @param ssrc Advertised route origin.
     */
    static void learnUnitRoute(network::TrafficNetwork& network, uint32_t peerId,
        uint32_t unitId, uint32_t ssrc);
    /**
     * @brief Resolves the current next-hop peer for a subscriber.
     * @param network The TrafficNetwork instance.
     * @param unitId Subscriber unit ID.
     * @return Current next-hop peer ID, or zero when no route exists.
     */
    static uint32_t findUnitRoute(network::TrafficNetwork& network, uint32_t unitId);
    /**
     * @brief Tests destination availability under the current private-call policy.
     * @param network The TrafficNetwork instance.
     * @param unitId Destination subscriber unit ID.
     * @return True when the destination is routable or flooding is enabled.
     */
    static bool isUnitRouteAvailable(network::TrafficNetwork& network, uint32_t unitId);
    /**
     * @brief Replaces one peer's explicit unit-registration snapshot.
     * @param network The TrafficNetwork instance.
     * @param peerId Immediate next-hop peer ID.
     * @param unitIds Complete registration snapshot.
     * @param ssrc Advertised route origin.
     * @return True when the snapshot was accepted.
     */
    static bool replaceUnitRegistrations(network::TrafficNetwork& network, uint32_t peerId,
        const std::vector<uint32_t>& unitIds, uint32_t ssrc);
    /**
     * @brief Sets whether conventional sites bypass affiliation requirements.
     * @param network The TrafficNetwork instance.
     * @param enabled Whether the conventional-site override is enabled.
     */
    static void allowConventionalAffiliationOverride(network::TrafficNetwork& network, bool enabled);
    /**
     * @brief Sets whether P25 terminators are filtered by destination policy.
     * @param network The TrafficNetwork instance.
     * @param enabled Whether terminator filtering is enabled.
     */
    static void filterTerminators(network::TrafficNetwork& network, bool enabled);
    /**
     * @brief Evaluates P25 TDU peer-routing policy.
     * @param network The TrafficNetwork instance.
     * @param peerId Destination peer ID.
     * @param talkgroupId Destination talkgroup ID.
     * @return True when the peer is permitted to receive the terminator.
     */
    static bool isP25TerminatorPeerPermitted(network::TrafficNetwork& network,
        uint32_t peerId, uint32_t talkgroupId);
    /**
     * @brief Passes a deliberately truncated frame to a protocol handler.
     * @param network The TrafficNetwork instance.
     * @param protocol Protocol handler to exercise.
     * @param peerId Originating peer ID.
     * @return The protocol handler's processing result.
     */
    static bool processTruncatedFrame(network::TrafficNetwork& network,
        ParrotProtocol protocol, uint32_t peerId);
    /**
     * @brief Passes a radio-check response through an FNE protocol handler.
     * @param network The TrafficNetwork instance.
     * @param protocol DMR or P25 protocol handler to exercise.
     * @param peerId Originating site peer ID.
     * @param subscriberId Responding subscriber ID.
     * @returns bool True when the response remains eligible for selective forwarding.
     */
    static bool processRadioCheckResponse(network::TrafficNetwork& network,
        ParrotProtocol protocol, uint32_t peerId, uint32_t subscriberId);
    /**
     * @brief Adds a peer to the specified TrafficNetwork.
     * @param network The TrafficNetwork instance.
     * @param peerId The ID of the peer to add.
     * @param state The connection state of the peer.
     * @param connected Whether the peer is connected.
     * @return Reference to the added FNEPeerConnection.
     */
    static network::FNEPeerConnection& addPeer(network::TrafficNetwork& network, uint32_t peerId,
        network::NET_CONN_STATUS state, bool connected = false);
    /**
     * @brief Checks if the specified peer exists in the TrafficNetwork.
     * @param network The TrafficNetwork instance.
     * @param peerId The ID of the peer to check.
     * @return True if the peer exists, false otherwise.
     */
    static bool hasPeer(const network::TrafficNetwork& network, uint32_t peerId);
    /**
     * @brief Checks whether the specified peer carries the P25 talker SUID field.
     * @param network The TrafficNetwork instance.
     * @param peerId The ID of the peer to check.
     * @return True if the peer exists and carries the field, false otherwise.
     */
    static bool peerCarriesTalkerSuid(const network::TrafficNetwork& network, uint32_t peerId);
    /**
     * @brief Retrieves the number of peers in the TrafficNetwork.
     * @param network The TrafficNetwork instance.
     * @return The number of peers.
     */
    static size_t peerCount(const network::TrafficNetwork& network);
    /**
     * @brief Retrieves the connection state of the specified peer.
     * @param network The TrafficNetwork instance.
     * @param peerId The ID of the peer.
     * @return The connection state of the peer.
     */
    static network::NET_CONN_STATUS peerState(const network::TrafficNetwork& network, uint32_t peerId);
    /**
     * @brief Retains a shared reference to the specified peer connection.
     * @param network The TrafficNetwork instance.
     * @param peerId The ID of the peer to retain.
     * @return Shared peer connection, or nullptr if the peer does not exist.
     */
    static std::shared_ptr<network::FNEPeerConnection> retainPeer(
        const network::TrafficNetwork& network, uint32_t peerId);
    /**
     * @brief Removes a peer from the specified TrafficNetwork.
     * @param network The TrafficNetwork instance.
     * @param peerId The ID of the peer to remove.
     */
    static void removePeer(network::TrafficNetwork& network, uint32_t peerId);
    /**
     * @brief Runs production peer teardown, including route and affiliation cleanup.
     * @param network The TrafficNetwork instance.
     * @param peerId The ID of the peer to tear down.
     */
    static void teardownPeer(network::TrafficNetwork& network, uint32_t peerId);
    /**
     * @brief Runs the ISSI gateway election, role delivery and gateway link update as the roaming clock does.
     * @param network The TrafficNetwork instance.
     * @param nowMs Current time in milliseconds.
     */
    static void issiGatewayClock(network::TrafficNetwork& network, uint64_t nowMs);
    /**
     * @brief Follows an ISSI gateway FNE's link to its home FNE as the roaming clock does: reports the gateway's status
     *  after a login that admitted it, and demotes it when the link is down.
     * @param network The TrafficNetwork instance of the ISSI gateway FNE.
     */
    static void syncIssiGatewayHome(network::TrafficNetwork& network);
    /**
     * @brief Clears all peers from the TrafficNetwork.
     * @param network The TrafficNetwork instance.
     */
    static void clearPeers(network::TrafficNetwork& network);
    /**
     * @brief Replaces a replicated active peer list for testing.
     * @param network The TrafficNetwork instance.
     * @param peerId The replica peer ID.
     * @param peers The active peer list to store.
     */
    static void updateReplicatedPeers(network::TrafficNetwork& network, uint32_t peerId, const json::array& peers);
    /**
     * @brief Gets a snapshot of the replicated active peer lists.
     * @param network The TrafficNetwork instance.
     * @return Map of replica peer IDs to active peer lists.
     */
    static std::unordered_map<uint32_t, json::array> replicatedPeersSnapshot(const network::TrafficNetwork& network);
    /**
     * @brief Removes a replicated active peer list for testing.
     * @param network The TrafficNetwork instance.
     * @param peerId The replica peer ID.
     */
    static void eraseReplicatedPeers(network::TrafficNetwork& network, uint32_t peerId);

    /**
     * @brief Dispatches a traffic packet to the specified peer in the TrafficNetwork.
     * @param network The TrafficNetwork instance.
     * @param function The network function.
     * @param subFunction The network sub-function.
     * @param peerId The ID of the peer.
     * @param packet The packet data.
     */
    static void dispatchTraffic(network::TrafficNetwork& network, network::NET_FUNC::ENUM function,
        network::NET_SUBFUNC::ENUM subFunction, uint32_t peerId, const std::vector<uint8_t>& packet);
    /**
     * @brief Dispatches a metadata packet to the specified peer in the TrafficNetwork.
     * @param network The TrafficNetwork instance.
     * @param metadata The MetadataNetwork instance.
     * @param function The network function.
     * @param subFunction The network sub-function.
     * @param peerId The ID of the peer.
     * @param packet The packet data.
     */
    static void dispatchMetadata(network::TrafficNetwork& network, network::MetadataNetwork& metadata,
        network::NET_FUNC::ENUM function, network::NET_SUBFUNC::ENUM subFunction, uint32_t peerId,
        const std::vector<uint8_t>& packet);

    /**
     * @brief Resolves the peer holding a bare Unit ID route (the production registration lookup).
     * @param network The TrafficNetwork instance.
     * @param unitId Unit ID.
     * @return Peer ID, or 0 when no route exists.
     */
    static uint32_t findPeerUnitReg(network::TrafficNetwork& network, uint32_t unitId);
    /**
     * @brief Looks up a foreign (SUID) registration entry.
     * @param network The TrafficNetwork instance.
     * @param suid Foreign SUID.
     * @param[out] entry Entry when found.
     * @return True if found, false otherwise.
     */
    static bool findSuidRegistration(network::TrafficNetwork& network, const network::roaming::SUID& suid,
        fne_lookups::P25ForeignAffiliationLookup::Entry& entry);
    /**
     * @brief Resolves the next-hop peer of a SUID route.
     * @param network The TrafficNetwork instance.
     * @param suid Subscriber SUID.
     * @return Peer ID, or 0 when no route exists.
     */
    static uint32_t findSuidRoute(network::TrafficNetwork& network, const network::roaming::SUID& suid);
    /**
     * @brief Sets a callback run with the peer ID once a SUID announcement has found its peer, before the SUID tables
     *  are changed (nullptr clears it).
     * @param network The TrafficNetwork instance.
     * @param handler Callback.
     */
    static void setSuidAnnouncementHandler(network::TrafficNetwork& network, std::function<void(uint32_t)> handler);

    /**
     * @brief Registers and affiliates a foreign SU behind a peer.
     * @param network The TrafficNetwork instance.
     * @param peerId Peer ID.
     * @param suid Foreign SUID.
     * @param talkgroup Local talkgroup ID.
     */
    static void addSuidAffiliation(network::TrafficNetwork& network, uint32_t peerId, const network::roaming::SUID& suid, uint32_t talkgroup);
    /**
     * @brief Registers a foreign SU behind a peer and points its SUID route at that peer, as a SUID unit
     *  registration announcement does.
     * @param network The TrafficNetwork instance.
     * @param peerId Peer ID serving the SU.
     * @param suid Foreign SUID.
     */
    static void registerSuidUnit(network::TrafficNetwork& network, uint32_t peerId, const network::roaming::SUID& suid);
    /**
     * @brief Shows an emergency alarm or its cancellation from another system to the FNE's own peers, as supplementary
     *  data does at a group home or an interested serving.
     * @param network The TrafficNetwork instance.
     * @param msg Group-addressed EMERG_ALARM or EMERG_ALARM_CANCEL request.
     * @param hostPeers Host peers holding the group.
     */
    static void showGroupEmergency(network::TrafficNetwork& network, const network::roaming::SuppDataMessage& msg,
        const std::vector<uint32_t>& hostPeers);
    /**
     * @brief Tests whether a destination holds a grant in the global (own-unit keyed) grant table.
     * @param network The TrafficNetwork instance.
     * @param dstId Destination ID.
     * @return True if granted, false otherwise.
     */
    static bool isGranted(network::TrafficNetwork& network, uint32_t dstId);
    /**
     * @brief Names the parties of a P25 network message arriving from a link as the P25 call handler does.
     * @param network The TrafficNetwork instance.
     * @param[in,out] message P25 network message (at least the 24-byte header).
     * @param unitDst Whether the destination is a unit.
     * @param fromNetId WACN ID of the sending system.
     * @param fromSysId System ID of the sending system.
     * @return True if the parties could be named, false when two different foreign systems would be needed.
     */
    static bool nameP25PartiesFromLink(network::TrafficNetwork& network, std::vector<uint8_t>& message, bool unitDst,
        uint32_t fromNetId, uint32_t fromSysId);
    /**
     * @brief Names the parties of a P25 network message leaving toward a link as the P25 call handler does.
     * @param network The TrafficNetwork instance.
     * @param[in,out] message P25 network message (at least the 24-byte header).
     * @param peerId Peer ID of the link.
     * @param upstream Whether the link is an upstream master.
     * @param unitDst Whether the destination is a unit.
     * @return True if the message may be sent, false when the far end could not name its parties.
     */
    static bool nameP25PartiesForLink(network::TrafficNetwork& network, std::vector<uint8_t>& message, uint32_t peerId,
        bool upstream, bool unitDst);

    /**
     * @brief Passes an encoded KMM through the FNE OTAR message dispatcher.
     * @param network The TrafficNetwork that owns the OTAR service.
     * @param packet Encoded KMM bytes.
     * @param llId Logical Link ID associated with the message.
     * @param[out] payloadSize Size of the returned KMM, or zero when no response is required.
     * @return Encoded response, or nullptr when the dispatcher produces no response.
     */
    static std::unique_ptr<uint8_t[]> processOTARKMM(network::TrafficNetwork& network,
        const std::vector<uint8_t>& packet, uint32_t llId, uint32_t& payloadSize,
        uint8_t outerAlgoId = P25DEF::ALGO_UNENCRYPT, uint16_t outerKId = 0U,
        bool dataLinkIndependent = false);
    /**
     * @brief Builds an OTAR rekey command for the specified logical link ID and KMM RSI.
     * @param network The TrafficNetwork instance.
     * @param llId The logical link ID.
     * @param kmmRSI The KMM RSI value.
     * @return A vector of vectors containing the OTAR rekey frames.
     */
    static std::vector<std::vector<uint8_t>> buildOTARRekey(network::TrafficNetwork& network,
        uint32_t llId, uint32_t kmmRSI);
    /**
     * @brief Builds an OTAR Changeover Command without dispatching it.
     * @param network The TrafficNetwork instance.
     * @param llId Logical Link ID used for message-number tracking.
     * @param kmmRSI Destination KMM RSI.
     * @param supersededKeysetId Keyset ID being superseded.
     * @param activeKeysetId Keyset ID becoming active.
     * @return Encoded command, or an empty vector when it cannot be built.
     */
    static std::vector<uint8_t> buildOTARChangeover(network::TrafficNetwork& network,
        uint32_t llId, uint32_t kmmRSI, uint8_t supersededKeysetId, uint8_t activeKeysetId);
    /** 
     * @brief Builds and records an OTAR Warm-Start Command. 
     * @param network The TrafficNetwork instance.
     * @param llId Logical Link ID used for message-number tracking.
     * @param kmmRSI Destination KMM RSI.
     * @return Encoded command, or an empty vector when it cannot be built.
     * 
     */
    static std::vector<uint8_t> buildOTARWarmStart(network::TrafficNetwork& network,
        uint32_t llId, uint32_t kmmRSI);
    /** 
     * @brief Retrieves an active Warm-Start temporary key for transaction tests. 
     * @param network The TrafficNetwork instance.
     * @param rsi The RSI for which to retrieve the temporary key.
     * @param kid Output parameter for the key ID of the temporary key.
     * @param key Output parameter for the temporary key bytes.
     * @return True if an active Warm-Start temporary key exists, false otherwise.
     *
     */
    static bool getOTARWarmStartTEK(network::TrafficNetwork& network, uint32_t rsi,
        uint16_t& kid, std::vector<uint8_t>& key);
    /** 
     * @brief Returns whether an active Warm-Start transaction exists.
     * @param network The TrafficNetwork instance.
     * @param rsi The RSI for which to check the Warm-Start transaction.
     * @return True if an active Warm-Start transaction exists, false otherwise.
     */
    static bool hasOTARWarmStart(network::TrafficNetwork& network, uint32_t rsi);
    /** 
     * @brief Injects and verifies an upstream TEK response in the OTAR cache.
     * @param network The TrafficNetwork instance.
     * @param key The key item to cache.
     * @param algId The algorithm ID of the key.
     * @param keyLength The length of the key in bytes.
     * @return True if the key was successfully cached, false otherwise.
     */
    static bool cacheOTARTEK(network::TrafficNetwork& network,
        const p25::kmm::KeyItem& key, uint8_t algId, uint8_t keyLength);
    /**
     * @brief Injects and verifies an upstream UKEK response in the OTAR cache.
     * @param network The TrafficNetwork instance.
     * @param rsi The RSI for which to cache the UKEK.
     * @param key The key item to cache.
     * @param algId The algorithm ID of the key.
     * @param keyLength The length of the key in bytes.
     * @return True if the key was successfully cached, false otherwise.
     */
    static bool cacheOTARUKEK(network::TrafficNetwork& network, uint32_t rsi,
        const p25::kmm::KeyItem& key, uint8_t algId, uint8_t keyLength);
    /**
     * @brief Resolves the outer security context selected for a generated response.
     * @param network The TrafficNetwork instance.
     * @param packet The OTAR response packet data.
     * @param encrypted Output flag indicating if the packet is encrypted.
     * @param algoId Output parameter for the algorithm ID used for encryption.
     * @param kid Output parameter for the key ID used for encryption.
     * @return True if the security parameters were successfully resolved, false otherwise.
     */
    static bool resolveOTARResponseSecurity(network::TrafficNetwork& network,
        const std::vector<uint8_t>& packet, bool& encrypted, uint8_t& algoId, uint16_t& kid);
    /**
     * @brief Passes a DLD KMM through the public P25 OTAR bearer entry point.
     * @param network The TrafficNetwork that owns the OTAR service.
     * @param packet Encoded DLD bytes.
     * @param llId Logical Link ID associated with the message.
     * @param n Sequence number of the DLD packet.
     * @param encrypted Whether the packet is encrypted.
     * @param algoId The algorithm ID used for encryption.
     * @param kid The key ID used for encryption.
     * @param mi The message integrity value.
     * @return True if the packet was successfully processed, false otherwise.
     */
    static bool processOTARDLD(network::TrafficNetwork& network, const std::vector<uint8_t>& packet,
        uint32_t llId, uint8_t n, bool encrypted = false, uint8_t algoId = P25DEF::ALGO_UNENCRYPT,
        uint16_t kid = 0U, const uint8_t* mi = nullptr);
    /** 
     * @brief Encodes and injects a complete DLD KMM through the P25 PDU assembler path.
     * @param network The TrafficNetwork that owns the OTAR service.
     * @param packet Encoded DLD bytes.
     * @param llId Logical Link ID associated with the message.
     * @param encrypted Whether the packet is encrypted.
     * @param algoId The algorithm ID used for encryption.
     * @param kid The key ID used for encryption.
     * @param mi The message integrity value.
     * @return True if the packet was successfully processed, false otherwise.
     */
    static bool processOTARDLDPDU(network::TrafficNetwork& network, const std::vector<uint8_t>& packet,
        uint32_t llId, bool encrypted = false, uint8_t algoId = P25DEF::ALGO_UNENCRYPT,
        uint16_t kid = 0U, const uint8_t* mi = nullptr);
    /**
     * @brief Injects a one-block PDU response through the FNE packet-data receiver.
     * @param network The TrafficNetwork that owns the packet-data receiver.
     * @param llId Logical Link ID associated with the response.
     * @param responseStatus Response status/N(R) value.
     * @return True if the response was processed successfully.
     */
    static bool processP25PDUResponse(network::TrafficNetwork& network, uint32_t llId,
        uint8_t responseStatus);
    /**
     * @brief Gets the number of PDU blocks the FNE packet-data receiver holds for a peer.
     * @param network The TrafficNetwork that owns the packet-data receiver.
     * @param peerId Peer ID.
     * @return Number of blocks held for the peer; 0 when no receive state exists.
     */
    static uint32_t p25HeldPDUBlocks(network::TrafficNetwork& network, uint32_t peerId);
    /**
     * @brief Passes a complete Version-0 DLI datagram through the network receive task.
     * @param network The TrafficNetwork that owns the OTAR service.
     * @param datagram Encoded DLI bytes.
     */
    static void processOTARDLI(network::TrafficNetwork& network, const std::vector<uint8_t>& datagram);
    /** 
     * @brief Opens the real DLI UDP endpoint for an integration test.
     * @param network The TrafficNetwork that owns the OTAR service.
     * @param address The IP address of the DLI UDP endpoint.
     * @param port The port number of the DLI UDP endpoint.
     * @return True if the endpoint was successfully opened, false otherwise.
     */
    static bool openOTARDLI(network::TrafficNetwork& network, const std::string& address, uint16_t port);
    /** 
     * @brief Polls the real DLI UDP endpoint.
     * @param network The TrafficNetwork that owns the OTAR service.
     * @param ms The number of milliseconds to wait.
     */
    static void clockOTARDLI(network::TrafficNetwork& network, uint32_t ms = 1U);
    /** 
     * @brief Closes the real DLI UDP endpoint.
     * @param network The TrafficNetwork that owns the OTAR service.
     */
    static void closeOTARDLI(network::TrafficNetwork& network);
    /** 
     * @brief Applies the OTAR outer encryption/decryption implementation.
     * @param network The TrafficNetwork that owns the OTAR service.
     * @param algoId The algorithm ID used for encryption/decryption.
     * @param kid The key ID used for encryption/decryption.
     * @param mi The message integrity value.
     * @param packet The packet data to be encrypted/decrypted.
     * @param encrypt True to encrypt, false to decrypt.
     * @return The resulting encrypted/decrypted packet.
     */
    static std::vector<uint8_t> cryptOTARKMM(network::TrafficNetwork& network, uint8_t algoId,
        uint16_t kid, uint8_t* mi, const std::vector<uint8_t>& packet, bool encrypt);
    /**
     * @brief Checks if the specified inbound message number exists for the given RSI.
     * @param network The TrafficNetwork that owns the OTAR service.
     * @param rsi The RSI to check.
     * @param mn The message number to check.
     * @return True if the inbound message number exists and matches, false otherwise.
     */
    static bool hasOTARInboundMessageNumber(network::TrafficNetwork& network, uint32_t rsi, uint16_t mn);
    /**
     * @brief Enables or disables KMF services for the specified TrafficNetwork.
     * @param network The TrafficNetwork that owns the KMF services.
     * @param enabled True to enable KMF services, false to disable.
     */
    static void setKMFServicesEnabled(network::TrafficNetwork& network, bool enabled);
    /**
     * @brief Adds a cryptographic key to the network's crypto lookup.
     * @param network The TrafficNetwork instance.
     * @param key The cryptographic key to add.
     */
    static void addCryptoKey(network::TrafficNetwork& network, const EKCKeyItem& key);
    /** 
     * @brief Adds a UKEK to the test crypto container.
     * @param network The TrafficNetwork instance.
     * @param key The UKEK key item to add.
     */
    static void addCryptoUKEK(network::TrafficNetwork& network, const EKCKeyItem& key);
    /**
     * @brief Gets the number of open or lingering supplementary data transactions of a service.
     * @param sd Supplementary data service.
     * @returns size_t Transaction count.
     */
    static size_t sdTransactionCount(const network::P25RoamingSuppDataService& sd);
    /**
     * @brief Gets a service's Group SD interest registration state for a group homed in another system.
     * @param sd Supplementary data service.
     * @param sgid Group.
     * @param[out] state Registration state (SdInterestState::E); written only when an entry exists.
     * @returns bool True if an entry exists; otherwise, false.
     */
    static bool sdInterestState(const network::P25RoamingSuppDataService& sd, const network::roaming::SGID& sgid, uint8_t& state);
    /**
     * @brief Checks whether a serving RFSS holds a Group SD interest registration at a service for a group homed there.
     * @param sd Supplementary data service.
     * @param sgid Group homed in the service's system.
     * @param serving Serving RFSS.
     * @returns bool True if registered; otherwise, false.
     */
    static bool sdInterestRegistered(const network::P25RoamingSuppDataService& sd, const network::roaming::SGID& sgid,
        const network::roaming::RfssIdentity& serving);
    /**
     * @brief Gets the number of group call segments a service relays as transit FNE.
     * @param calls Group call service.
     * @returns size_t Segments.
     */
    static size_t groupCallTransitSegmentCount(const network::P25RoamingGroupCallService& calls);

    /**
     * @name Socket-free loopback transport
     * @brief Hooks that let real hosts, real upstream peer links and real FNEs exchange their real wire frames in one
     *  process without sockets or worker threads.
     */
    /** @{ */
    /**
     * @brief Replaces the UDP socket (and the frame queue built on it) of a traffic network, so every frame the FNE
     *  writes reaches the given socket and every frame read comes from it.
     * @param network The TrafficNetwork instance.
     * @param socket Replacement socket; the traffic network takes ownership and deletes it.
     */
    static void installLoopbackSocket(network::TrafficNetwork& network, network::udp::Socket* socket);
    /**
     * @brief Sets the traffic and metadata networks of the FNE host owning a traffic network, as HostFNE does when it
     *  creates them, so announcements on the traffic port and upstream peer callbacks reach them.
     * @param network The TrafficNetwork instance.
     * @param metadata The MetadataNetwork instance of the same FNE.
     */
    static void attachFNEHost(network::TrafficNetwork& network, network::MetadataNetwork* metadata);
    /**
     * @brief Reads one frame from the traffic network's socket through its real frame queue and processes it on the
     *  calling thread, as TrafficNetwork::clock() or MetadataNetwork::clock() does with a received frame.
     * @note An encapsulated P25 frame takes the protocol handler's checks and is then handed to the P25 call handler
     *  directly instead of through the ordered frame queue's worker pool (the jitter buffer is not used).
     * @param network The TrafficNetwork instance.
     * @param metadata The MetadataNetwork instance of the same FNE.
     * @param metadataPort Flag indicating the frame was addressed to the metadata port.
     * @returns bool True if a frame was read; otherwise, false.
     */
    static bool processLoopbackFrame(network::TrafficNetwork& network, network::MetadataNetwork* metadata, bool metadataPort);
    /**
     * @brief Sets whether a traffic network logs the calls its validation denies (the master's logDenials setting).
     * @param network Traffic network.
     * @param enabled Flag indicating denials are logged.
     */
    static void setLogDenials(network::TrafficNetwork& network, bool enabled);
    /**
     * @brief Sets whether a traffic network refuses P25 radio monitor blocks (the master's disallowRadioMonitor setting).
     * @param network Traffic network.
     * @param disallowed Flag indicating radio monitor blocks are refused.
     */
    static void setDisallowRadioMonitor(network::TrafficNetwork& network, bool disallowed);
    /**
     * @brief Sets whether the FNE host owning a traffic network accepts P25 traffic from its upstream peer links (the
     *  master's allowP25Traffic setting).
     * @param network Traffic network.
     * @param enabled Flag indicating P25 traffic from upstream links is processed.
     */
    static void setHostP25Enabled(network::TrafficNetwork& network, bool enabled);
    /**
     * @brief Registers an upstream peer link with the FNE host owning a traffic network and installs the P25 and
     *  roaming peer link callbacks HostFNE installs (not the in-call control one); encapsulated P25 frames are handed
     *  to the P25 call handler on the calling thread.
     * @param network The TrafficNetwork instance.
     * @param id Peer ID of the upstream link (the HostFNE peer network key).
     * @param peer Upstream peer link; the caller keeps ownership.
     */
    static void attachUpstreamPeer(network::TrafficNetwork& network, uint32_t id, network::PeerNetwork* peer);
    /**
     * @brief Removes every upstream peer link from the FNE host owning a traffic network, without deleting them.
     * @param network The TrafficNetwork instance.
     */
    static void detachUpstreamPeers(network::TrafficNetwork& network);
    /**
     * @brief Raises or drops the P25 roaming service's upstream links from the upstream peer links' negotiated state,
     *  as TrafficNetwork::clock() does.
     * @param network The TrafficNetwork instance.
     */
    static void updateUpstreamRoamingLinks(network::TrafficNetwork& network);
    /**
     * @brief Clocks every P25 roaming service of a traffic network with an explicit wall clock time.
     * @param network The TrafficNetwork instance.
     * @param now Wall clock time in milliseconds since the epoch.
     */
    static void clockRoamingServices(network::TrafficNetwork& network, uint64_t now);
    /**
     * @brief Enables or disables the peer spanning tree of a traffic network. The spanning tree registry is process
     *  wide, so two FNEs in one process would see each other's root node as an existing connection.
     * @param network The TrafficNetwork instance.
     * @param enabled Flag indicating the spanning tree is enabled.
     */
    static void setSpanningTree(network::TrafficNetwork& network, bool enabled);
    /**
     * @brief Gets the roaming supplementary data service of a traffic network.
     * @param network The TrafficNetwork instance.
     * @returns network::P25RoamingSuppDataService* Supplementary data service (owned by the traffic network).
     */
    static network::P25RoamingSuppDataService* roamingSuppData(network::TrafficNetwork& network);
    /**
     * @brief Names the talker of a P25 network message for a bridge or patch application peer as the P25 call handler
     *  does.
     * @param network The TrafficNetwork instance.
     * @param[in,out] message P25 network message (at least the 24-byte header).
     * @param duid DUID of the message.
     * @returns bool True if the talker was renamed, false when the message was left unchanged.
     */
    static bool nameP25TalkerForLocalPeer(network::TrafficNetwork& network, std::vector<uint8_t>& message, uint8_t duid);
    /** @} */
};

#endif // __FNE_TEST_HOOKS_H__
