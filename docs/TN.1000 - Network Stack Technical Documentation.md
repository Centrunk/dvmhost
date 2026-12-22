# DVM Network Stack Technical Documentation

**Version:** 1.7
**Date:** November 22, 2026
**Author:** AI Assistant (updated based on current source code analysis)

AI WARNING: This document was mainly generated using AI assistance. As such, there is the possibility of some error or inconsistency.

---

## Table of Contents

1. [Overview](#overview)
2. [Architecture](#architecture)
3. [Network Protocol Layers](#network-protocol-layers)
4. [RTP Protocol Implementation](#rtp-protocol-implementation)
5. [Network Functions and Sub-Functions](#network-functions-and-sub-functions)
6. [Connection Management](#connection-management)
7. [Data Transport](#data-transport)
8. [Stream Multiplexing](#stream-multiplexing)
9. [Security](#security)
10. [Quality of Service](#quality-of-service)
11. [Network Diagnostics](#network-diagnostics)
12. [Performance Considerations](#performance-considerations)
13. [Appendix F: FNE/Peer Implementation Reference](#appendix-f-fnepeer-implementation-reference)
14. [Appendix G: Source-Derived Protocol Clarifications](#appendix-g-source-derived-protocol-clarifications)

---

## 1. Overview

The Digital Voice Modem (DVM) network stack is a sophisticated real-time communication system designed to transport digital voice protocols (DMR, P25, NXDN) and analog audio over IP networks. The architecture is based on the Real-time Transport Protocol (RTP) with custom extensions specific to Fixed Network Equipment (FNE) operations.

### Key Features

- **Multi-Protocol Support**: DMR, P25, NXDN, and analog audio
- **RTP-Based Transport**: Standards-compliant RTP with custom extensions
- **Master-Peer Architecture**: Centralized master with distributed peers
- **Stream Multiplexing**: Concurrent call handling via unique stream IDs
- **High Availability**: Failover support with multiple master addresses
- **Encryption**: Optional preshared key encryption for endpoint security
- **Network Replication**: Peer list, talkgroup, and RID list replication
- **Quality of Service**: Packet sequencing, acknowledgments, and retry logic
- **Activity Logging**: Distributed activity and diagnostic log transfer

### Network Topology

The DVM network implements a **spanning tree topology** to prevent routing loops and ensure efficient traffic distribution. The FNE master acts as the root of the tree, with additional FNE nodes forming branches. **Peers (dvmhost, dvmbridge, dvmpatch) are always leaf nodes** and cannot have children of their own.

```
                        ┌─────────────────────┐
                        │   FNE Master (Root) │
                        │    Primary FNE      │
                        └──────────┬──────────┘
                                   │
            ┌──────────────────────┼───────────────────────────┐
            │                      │                           │
    ┌───────▼────────┐      ┌──────▼──────────┐      ┌─────────▼─────────┐
    │  dvmhost #1    │      │  FNE Regional   │      │    dvmbridge      │
    │  (Leaf Peer)   │      │  (Child FNE)    │      │    (Leaf Peer)    │
    └────────────────┘      └──────┬──────────┘      └───────────────────┘
                                   │
                        ┌──────────┼──────────────────┐
                        │          │                  │
                ┌───────▼──────┐   │          ┌───────▼─────────┐
                │  dvmhost #2  │   │          │  FNE District   │
                │ (Leaf Peer)  │   │          │  (Child FNE)    │
                └──────────────┘   │          └───────┬─────────┘
                                   │                  │
                           ┌───────▼──────┐   ┌───────▼─────────┐
                           │  dvmpatch    │   │   dvmhost #3    │
                           │ (Leaf Peer)  │   │  (Leaf Peer)    │
                           └──────────────┘   └─────────────────┘

Key Topology Rules:
┌─────────────────┐
│      FNE        │ ◄─── Can have child FNEs and/or leaf peers
└─────────────────┘

┌─────────────────┐
│  dvmhost (Peer) │ ◄─── Always a leaf node, no children allowed
└─────────────────┘

┌─────────────────┐
│ dvmbridge (Peer)│ ◄─── Always a leaf node, no children allowed
└─────────────────┘

┌─────────────────┐
│ dvmpatch (Peer) │ ◄─── Always a leaf node, no children allowed
└─────────────────┘


Alternative HA Configuration with Replica:

       ┌─────────────────────┐           ┌─────────────────────┐
       │   FNE Master (Root) │◄─────────►│  FNE Replica (HA)   │
       │    Primary FNE      │  Repl.    │   Standby FNE       │
       └──────────┬──────────┘  Sync     └──────────┬──────────┘
                  │                                 │
      ┌───────────┼───────────┬──────────┐   (Takes over on failure)
      │           │           │          │
┌─────▼────┐ ┌────▼────┐ ┌────▼───┐ ┌────▼─────┐
│ dvmhost1 │ │dvmhost2 │ │Regional│ │dvmbridge │
│  (Leaf)  │ │ (Leaf)  │ │  FNE   │ │  (Leaf)  │
└──────────┘ └─────────┘ └────┬───┘ └──────────┘
                              │
                        ┌─────┴─────────┐
                        │               │
                   ┌────▼─────┐   ┌─────▼─────┐
                   │ dvmhost3 │   │ dvmpatch  │
                   │  (Leaf)  │   │  (Leaf)   │
                   └──────────┘   └───────────┘
```

**Spanning Tree Features:**

- **Loop Prevention**: Network tree structure prevents routing loops
- **Hierarchical FNE Structure**: Only FNE nodes can have children (other FNEs or peers)
- **Leaf-Only Peers**: dvmhost, dvmbridge, dvmpatch are always terminal leaf nodes
- **Multi-Level FNE Hierarchy**: FNE nodes can be nested multiple levels deep
- **Root Master**: Primary FNE master serves as spanning tree root
- **Topology Cleanup**: Tree updates reconcile parents/children and remove disconnected peer state
- **Fast Reconnect Policy**: Optional `spanningTreeFastReconnect` handling permits the configured reconnect behavior
- **Mixed Children**: FNE nodes can have both child FNE nodes and leaf peers
- **Topology Exchange**: Neighbor FNE links exchange serialized tree state using `NET_TREE` messages
- **Peer Types**:
  - **dvmhost**: Repeater/hotspot hosts (always leaf)
  - **dvmbridge**: Network bridges connecting to other systems (always leaf)
  - **dvmpatch**: Audio patch/gateway nodes (always leaf)
- **Configuration**: Enabled via `enableSpanningTree` option in FNE configuration

---

## 2. Architecture

### Class Hierarchy

The DVM network stack is organized into a hierarchical class structure with clear separation between **common/core networking classes** (used by all components) and **FNE-specific classes** (used only by the FNE master).

#### Common/Core Network Classes (dvmhost/src/common/network/)

These classes provide the foundational networking functionality used by all DVM components (dvmhost, dvmbridge, dvmpatch, and dvmfne):

```
BaseNetwork (Abstract Base Class)
    │
    ├── Network (Peer Implementation - for dvmhost, dvmbridge, dvmpatch)

Core Supporting Classes:
    ├── FrameQueue (RTP Frame Management)
    │   └── RawFrameQueue (Raw UDP Socket Operations)
    │
    ├── RTPHeader (Standard RTP Header - RFC 3550)
    ├── RTPExtensionHeader (RTP Extension Base)
    │   └── RTPFNEHeader (FNE-Specific Extension Header)
    │
    ├── RTPStreamMultiplex (Multi-Stream Management)
    ├── PacketBuffer (Fragmentation/Reassembly)
    ├── NetRPC / RPCHeader (RPC Transport and Framing Helpers)
    ├── AdaptiveJitterBuffer (Per-Stream Reordering/Jitter Management)
    └── udp::Socket (UDP Transport Layer)
```

#### FNE-Specific Network Classes (dvmhost/src/fne/network/)

These classes extend the core functionality specifically for current FNE runtime operations:

```
TrafficNetwork (Extends BaseNetwork)
    │
    ├── MetadataNetwork (Metadata / Activity / Diagnostic Transfer Listener)
    ├── PeerNetwork (Extends Network for Upstream/Neighbor FNE Links)
    ├── FNEPeerConnection (Per-Peer Session State, RTPStreamMultiplex)
    ├── SpanningTree (Peer Topology State)
    │
    └── Call Handlers (Traffic Routing & Management):
        ├── TagDMRData (DMR Protocol Handler)
        ├── TagP25Data (P25 Protocol Handler)
        ├── TagP25P2Data (P25 Phase 2 Protocol Handler)
        ├── TagNXDNData (NXDN Protocol Handler)
        └── TagAnalogData (Analog Protocol Handler)
```

#### Class Usage by Component:

| Class | dvmhost | dvmbridge | dvmpatch | dvmfne |
|-------|---------|-----------|----------|--------------------|
| BaseNetwork | ✓ | ✓ | ✓ | ✓ |
| Network | ✓ | ✓ | ✓ | ✓ (via `PeerNetwork`) |
| TrafficNetwork | ✗ | ✗ | ✗ | ✓ |
| MetadataNetwork | ✗ | ✗ | ✗ | ✓ |
| PeerNetwork | ✗ | ✗ | ✗ | ✓ |
| FrameQueue | ✓ | ✓ | ✓ | ✓ |
| RTPHeader/FNEHeader | ✓ | ✓ | ✓ | ✓ |
| TagXXXData | ✗ | ✗ | ✗ | ✓ |
| FNEPeerConnection | ✗ | ✗ | ✗ | ✓ |
| SpanningTree | ✗ | ✗ | ✗ | ✓ |

### BaseNetwork Class

The `BaseNetwork` class provides core networking functionality shared by both peer and master implementations:

- **Ring Buffers**: Fixed-size circular buffers (4098 bytes each) for DMR, P25, P25 Phase 2, NXDN, and analog receive data
- **Protocol Writers**: Methods for writing DMR, P25 LDU1/LDU2/TDU/TSDU/TDULC, P25 Phase 2, NXDN, and analog frames
- **Message Builders**: Functions to construct protocol-specific network messages
- **Grant Management**: Grant request and encryption key request handling
- **Announcements**: Unit registration, group affiliation, and peer status announcements

```cpp
class BaseNetwork {
protected:
    uint32_t m_peerId;              // Unique peer identifier
    NET_CONN_STATUS m_status;       // Connection status
    udp::Socket* m_socket;          // UDP socket
    FrameQueue* m_frameQueue;       // RTP frame queue
    
    // Ring buffers for protocol data
    RingBuffer m_rxDMRData;         // DMR receive buffer (4KB)
    RingBuffer m_rxP25Data;         // P25 receive buffer (4KB)
    RingBuffer m_rxP25P2Data;       // P25 Phase 2 receive buffer (4KB)
    RingBuffer m_rxNXDNData;        // NXDN receive buffer (4KB)
    RingBuffer m_rxAnalogData;      // Analog receive buffer (4KB)
    
    // Stream identifiers
    uint32_t* m_dmrStreamId;        // DMR stream IDs (2 slots)
    uint32_t m_p25StreamId;         // P25 stream ID
    uint32_t* m_p25P2StreamId;      // P25 Phase 2 stream IDs (2 slots)
    uint32_t m_nxdnStreamId;        // NXDN stream ID
    uint32_t m_analogStreamId;      // Analog stream ID
};
```

### Network Class (Peer)

The `Network` class implements peer-side functionality for connecting to FNE masters:

- **Connection State Machine**: Login, authorization, configuration, and running states
- **Authentication**: SHA256 digest authentication using FNE-provided per-login salt and shared password
- **Heartbeat**: Regular ping/pong messages to maintain connection
- **Metadata Exchange**: Peer configuration and status reporting
- **High Availability**: Support for multiple master addresses with failover

```cpp
class Network : public BaseNetwork {
private:
    std::string m_address;          // Master IP address
    uint16_t m_port;                // Master port
    std::string m_password;         // Authentication password
    
    NET_CONN_STATUS m_status;       // Connection state
    Timer m_retryTimer;             // Connection retry timer
    Timer m_timeoutTimer;           // Peer timeout timer
    
    uint32_t m_loginStreamId;       // Login sequence stream ID
    PeerMetadata* m_metadata;       // Peer metadata
    RTPStreamMultiplex* m_mux;      // Stream multiplexer
    
    std::vector<std::string> m_haIPs;     // HA master addresses
    uint32_t m_currentHAIP;         // Current HA index
};
```

### TrafficNetwork / MetadataNetwork / PeerNetwork Classes

Current FNE runtime networking is split across multiple classes rather than a single `FNENetwork` implementation:

- **TrafficNetwork**: Primary master-side traffic/control plane. Manages connected peers, routing, affiliations, ACL distribution, spanning tree state, HA state, and protocol call handlers.
- **MetadataNetwork**: Separate metadata/activity/diagnostic/status listener bound to `master.port + 1`, sharing the same peer/runtime context as `TrafficNetwork`.
- **PeerNetwork**: Upstream or neighbor FNE client link implementation used when this FNE also peers to other masters.

Representative current layout:

```cpp
class TrafficNetwork : public BaseNetwork {
private:
    std::unordered_map<uint32_t, PeerConnectionPtr> m_peers;
    concurrent::unordered_map<uint32_t,
        std::shared_ptr<fne_lookups::AffiliationLookup>> m_peerAffiliations;
    concurrent::shared_unordered_map<uint32_t, std::vector<uint32_t>> m_ccPeerMap;

    lookups::RadioIdLookup* m_ridLookup;
    lookups::TalkgroupRulesLookup* m_tidLookup;
    lookups::PeerListLookup* m_peerListLookup;

    SpanningTree* m_treeRoot;
    ThreadPool m_threadPool;
    Timer m_maintainenceTimer;

    bool m_enableSpanningTree;
};

class MetadataNetwork : public BaseNetwork {
private:
    TrafficNetwork* m_trafficNetwork;
    ThreadPool m_threadPool;
};

class PeerNetwork : public Network {
private:
    lookups::PeerListLookup* m_pidLookup;
    ThreadPool m_threadPool;
};
```

At the application level, `HostFNE` owns `m_network` (`TrafficNetwork`), `m_mdNetwork` (`MetadataNetwork`), and `m_peerNetworks` (`PeerNetwork` map). Startup order is `createMasterNetwork()`, then `initializeRESTAPI()`, then `createPeerNetworks()`.

---

## 3. Network Protocol Layers

The DVM network stack implements a layered protocol architecture:

### Layer 1: UDP Transport

- **Socket Operations**: Standard UDP datagram socket (IPv4/IPv6)
- **Socket Operations**: Datagram reads and writes through `udp::Socket`; address resolution supports IPv4 and IPv6
- **Application Processing**: FNE packet work can be dispatched through configured worker pools
- **Encryption**: Optional AES-256-CBC UDP payload wrapping with a preshared key, per-datagram IV, and `0xC0FE` packet leader

### Layer 2: RTP (Real-time Transport Protocol)

Standard RTP header format (RFC 3550):

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|V=2|P|X|  CC   |M|     PT      |       Sequence Number         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                           Timestamp                           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           Synchronization Source (SSRC) identifier            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

**Fields:**
- **V (Version)**: Always 2
- **P (Padding)**: Padding flag (typically 0)
- **X (Extension)**: Extension header present (always 1 for DVM)
- **CC (CSRC Count)**: Contributing source count (typically 0)
- **M (Marker)**: Application-specific marker bit
- **PT (Payload Type)**: `0x56` for DVM writes; the reader accepts `0x56` and `0x57`
- **Sequence Number**: Incrementing packet sequence (0-65535)
- **Timestamp**: RTP timestamp (8000 Hz clock rate)
- **SSRC**: Synchronization source identifier

### Layer 3: RTP Extension (FNE Header)

Custom FNE extension header:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Extension Profile (0x00FE)   | Extension Length (0x0004)     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          CRC-16               | Function      | Sub-Function  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                          Stream ID                            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                           Peer ID                             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Message Length                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

**Fields:**
- **Extension Profile**: 0x00FE (`DVM_FRAME_START`), encoded as a 16-bit big-endian value
- **Extension Length**: Length of the 16-byte FNE body in 32-bit words (4)
- **CRC-16**: Checksum of payload data
- **Function**: Primary operation code (see NET_FUNC)
- **Sub-Function**: Secondary operation code (see NET_SUBFUNC)
- **Stream ID**: Unique identifier for call/session (32-bit)
- **Peer ID**: Source peer identifier
- **Message Length**: Length of payload following headers

### Layer 4: Protocol Payload

Protocol-specific data follows the RTP+FNE headers:

- **DMR**: 55-byte logical network message plus 8 transmitted padding bytes
- **P25**: DVM/DFSI application messages with DUID-specific lengths; these are not copied 242-byte air-interface LDUs
- **P25 Phase 2**: 66-byte logical message plus 8 transmitted padding bytes
- **NXDN**: 74-byte logical message plus 8 transmitted padding bytes
- **Analog**: 344-byte logical message containing 320 opaque audio bytes, plus 8 transmitted padding bytes

### Complete Packet Example

**DMR Voice Frame - Total Size: 95 bytes (UDP payload)**

```
Complete Packet Structure:
┌─────────────┬─────────────┬──────────────┐
│  RTP Header │ RTP Extension/FNE Header │ DMR Application Message │
│   12 bytes  │          20 bytes        │        63 bytes         │
└─────────────┴─────────────┴──────────────┘

Structural hexadecimal representation (95 bytes; symbolic fields are not a known-answer vector):

Offset 0-11 (RTP Header):
90 56 SS SS TT TT TT TT XX XX XX XX

Offset 12-31 (FNE Header):
00 FE 00 04 CC CC 00 00 12 34 56 78 00 00 4E 20 00 00 00 3F

Offset 32-94 (DMR application message):
44 4D 52 44 ...
["DMRD", DMR network fields, raw DMR frame, BER/RSSI, and 8 padding bytes]

Decoded values:
  RTP:
    - Version: 2, Extension: yes, Marker: no
    - Payload Type: 0x56
    - Sequence, timestamp, and SSRC: example-dependent
  
  FNE Header:
    - Extension Profile: 0x00FE
    - Extension Length: 4 words
    - CRC-16: calculated over all 63 application-message bytes
    - Function: 0x00 (PROTOCOL)
    - Sub-Function: 0x00 (DMR)
    - Stream ID: 0x12345678
    - Peer ID: 20000
    - Message Length: 63
  
  DMR Payload:
    - Tag: "DMRD"
    - Sequence, source ID, destination ID, slot/call type, and raw DMR frame
    - BER/RSSI trailer and eight zeroed padding bytes
```

---

## 4. RTP Protocol Implementation

### RTPHeader Class

The `RTPHeader` class encapsulates standard RTP header functionality:

```cpp
class RTPHeader {
private:
    uint8_t m_version;          // RTP version (2)
    bool m_padding;             // Padding flag
    bool m_extension;           // Extension present
    uint8_t m_cc;               // CSRC count
    bool m_marker;              // Marker bit
    uint8_t m_payloadType;      // Payload type
    uint16_t m_seq;             // Sequence number
    uint32_t m_timestamp;       // Timestamp
    uint32_t m_ssrc;            // SSRC identifier
    
public:
    bool decode(const uint8_t* data);
    void encode(uint8_t* data);
    static void resetStartTime();
};
```

**Raw Byte Structure (12 bytes):**

```
Byte Offset | Field              | Size    | Description
------------|--------------------|---------|---------------------------------
0           | V+P+X+CC          | 1 byte  | Version(2b), Padding(1b), Extension(1b), CSRC Count(4b)
1           | M+PT              | 1 byte  | Marker(1b), Payload Type(7b)
2-3         | Sequence Number   | 2 bytes | Packet sequence (big-endian)
4-7         | Timestamp         | 4 bytes | RTP timestamp (big-endian)
8-11        | SSRC              | 4 bytes | Synchronization source ID (big-endian)
```

**Example RTP Header (hexadecimal):**
```
90 56 00 2A 00 00 1F 40 00 00 4E 20
│  │  │  │  │        │  │        │
│  │  │  │  │        │  └────────┴─ SSRC: 0x00004E20 (20000)
│  │  │  │  └────────┴──────────── Timestamp: 0x00001F40 (8000)
│  │  └──┴───────────────────────── Sequence: 0x002A (42)
│  └─────────────────────────────── Payload Type: 0x56 (marker bit clear)
└────────────────────────────────── Version 2, no pad, extension set (0x90)
```

**Key Methods:**

- `decode()`: Parse RTP header from received packet
- `encode()`: Serialize RTP header into buffer for transmission
- `resetStartTime()`: Reset timestamp base for new session

**Timestamp Calculation:**

The RTP timestamp is calculated based on elapsed time since stream start:

```cpp
if (m_timestamp == INVALID_TS) {
    uint64_t timeSinceStart = hrc::diffNow(m_wcStart);
    uint64_t microSeconds = timeSinceStart * RTP_GENERIC_CLOCK_RATE;
    m_timestamp = uint32_t(microSeconds / 1000000);
}
```

Clock rate: 8000 Hz (RTP_GENERIC_CLOCK_RATE)

### RTPFNEHeader Class

The `RTPFNEHeader` extends `RTPExtensionHeader` with DVM-specific fields:

```cpp
class RTPFNEHeader : public RTPExtensionHeader {
private:
    uint16_t m_crc16;           // Payload CRC
    NET_FUNC::ENUM m_func;      // Function code
    NET_SUBFUNC::ENUM m_subFunc;// Sub-function code
    uint32_t m_streamId;        // Stream identifier
    uint32_t m_peerId;          // Peer identifier
    uint32_t m_messageLength;   // Message length
    
public:
    bool decode(const uint8_t* data) override;
    void encode(uint8_t* data) override;
};
```

**Raw Byte Structure (20 bytes total):**

```
Byte Offset | Field              | Size    | Description
------------|--------------------|---------|---------------------------------
0-1         | Extension Profile | 2 bytes | 0x00FE (big-endian)
2-3         | Extension Length  | 2 bytes | 4 words (big-endian)
4-5         | CRC-16            | 2 bytes | Application-message checksum (big-endian)
6           | Function          | 1 byte  | NET_FUNC opcode
7           | Sub-Function      | 1 byte  | NET_SUBFUNC opcode
8-11        | Stream ID         | 4 bytes | Call/session identifier (big-endian)
12-15       | Peer ID           | 4 bytes | Source peer ID (big-endian)
16-19       | Message Length    | 4 bytes | Payload length (big-endian)
```

**Example FNE Header (hexadecimal):**
```
00 FE 00 04 A3 5C 00 00 12 34 56 78 00 00 4E 20 00 00 00 3F
│     │     │     │  │  │           │           │           │
│     │     │     │  │  │           │           └───────────┴─ Message Length: 63
│     │     │     │  │  │           └───────────────────────── Peer ID: 20000
│     │     │     │  │  └───────────────────────────────────── Stream ID: 0x12345678
│     │     │     └──┴──────────────────────────────────────── Function/Subfunction: PROTOCOL/DMR
│     │     └───────────────────────────────────────────────── CRC-16: example value
│     └─────────────────────────────────────────────────────── Extension Length: 4 words
└───────────────────────────────────────────────────────────── Extension Profile: 0x00FE
```

**Encoding Example:**

```cpp
void RTPFNEHeader::encode(uint8_t* data) {
    m_payloadType = DVM_FRAME_START;           // 0xFE
    m_payloadLength = RTP_FNE_HEADER_LENGTH_EXT_LEN; // 4
    RTPExtensionHeader::encode(data);
    
    data[4U] = (m_crc16 >> 8) & 0xFFU;         // CRC-16 MSB
    data[5U] = (m_crc16 >> 0) & 0xFFU;         // CRC-16 LSB
    data[6U] = m_func;                         // Function
    data[7U] = m_subFunc;                      // Sub-Function
    
    SET_UINT32(m_streamId, data, 8U);          // Stream ID
    SET_UINT32(m_peerId, data, 12U);           // Peer ID
    SET_UINT32(m_messageLength, data, 16U);    // Message Length
}
```

### FrameQueue Class

The `FrameQueue` class manages RTP frame creation, queuing, and transmission:

```cpp
class FrameQueue : public RawFrameQueue {
private:
    uint32_t m_peerId;
    static std::vector<Timestamp> m_streamTimestamps;
    
public:
    typedef std::pair<const NET_FUNC::ENUM, const NET_SUBFUNC::ENUM> OpcodePair;
    
    UInt8Array read(int& messageLength, sockaddr_storage& address, 
                    uint32_t& addrLen, frame::RTPHeader* rtpHeader,
                    frame::RTPFNEHeader* fneHeader);
                    
    bool write(const uint8_t* message, uint32_t length, uint32_t streamId,
               uint32_t peerId, uint32_t ssrc, OpcodePair opcode, 
               uint16_t rtpSeq, sockaddr_storage& addr, uint32_t addrLen);
};
```

**Read Operation:**

1. Read raw UDP packet from socket
2. Decode RTP header
3. Decode RTP extension (FNE header)
4. Extract and return payload data

**Write Operation:**

1. Generate RTP header with sequence and timestamp
2. Generate FNE header with function/sub-function
3. Calculate CRC-16 of payload
4. Assemble complete packet
5. Transmit via UDP socket

**Timestamp Management:**

The FrameQueue maintains per-stream timestamps to ensure proper RTP timing:

```cpp
Timestamp* findTimestamp(uint32_t streamId);
void insertTimestamp(uint32_t streamId, uint32_t timestamp);
void updateTimestamp(uint32_t streamId, uint32_t timestamp);
void eraseTimestamp(uint32_t streamId);
```

---

## 5. Network Functions and Sub-Functions

The DVM protocol uses a two-level opcode system for message routing and handling.

### NET_FUNC: Primary Function Codes

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | PROTOCOL | Protocol data (DMR/P25/NXDN/Analog) |
| 0x01 | MASTER | Master control messages |
| 0x60 | RPTL | Repeater/peer login request |
| 0x61 | RPTK | Repeater/peer authorization |
| 0x62 | RPTC | Repeater/peer configuration |
| 0x70 | RPT_DISC | Peer disconnect notification |
| 0x71 | MST_DISC | Master disconnect notification |
| 0x74 | PING | Connection keepalive request |
| 0x75 | PONG | Connection keepalive response |
| 0x79 | GRANT_REL | Channel grant release |
| 0x7A | GRANT_REQ | Channel grant request |
| 0x7B | INCALL_CTRL | In-call control (busy/reject) |
| 0x7C | KEY_REQ | Encryption key request |
| 0x7D | KEY_RSP | Encryption key response |
| 0x7E | ACK | Acknowledgment |
| 0x7F | NAK | Negative acknowledgment |
| 0x80 | KEY_KEK_REQ | Encryption key LLA/UKEK request |
| 0x81 | KEY_KEK_RSP | Encryption key LLA/UKEK response |
| 0x84 | SUBSCRIBER_OP | Subscriber operation query/control |
| 0x85 | RADIO_ALIAS_SYNC | Radio alias synchronization |
| 0x86 | PROVISION | One-shot peer configuration provisioning; see [contract](REMOTE_PROVISIONING.md) |
| 0x8E | KEYS_INVENTORY | Encryption key inventory transfer |
| 0x8F | KEYS_UPDATE | Encryption key container update |
| 0x90 | TRANSFER | Activity/diagnostic/status transfer |
| 0x91 | ANNOUNCE | Affiliation/registration announcements |
| 0x92 | REPL | FNE replication (peer/TG/RID lists) |
| 0x93 | NET_TREE | Network spanning tree management |
| 0x94 | ROAMING | P25 roaming: unit and group mobility, host group reports, unit and group call control, supplementary data (negotiated links only) |

### NAK Reason Codes

When an FNE master sends a NAK (Negative Acknowledgment), it includes a 16-bit reason code to indicate why the operation failed. These reason codes help peers diagnose connection problems and take appropriate action.

**NAK Message Format:**
```
Reserved (6 bytes) + Peer ID (4 bytes) + Reason Code (2 bytes)
```

**Reason Code Enumeration:**

| Code | Name | Severity | Description | Peer Action |
|------|------|----------|-------------|-------------|
| 0 | GENERAL_FAILURE | Warning | Unspecified failure or error | Retry operation |
| 1 | MODE_NOT_ENABLED | Warning | Requested digital mode (DMR/P25/NXDN) not enabled on FNE | Check FNE mode configuration |
| 2 | ILLEGAL_PACKET | Warning | Malformed or unintelligible packet received | Check packet format/encoding |
| 3 | FNE_UNAUTHORIZED | Warning | Peer not authorized or not properly logged in | Verify authentication credentials |
| 4 | BAD_CONN_STATE | Warning | Invalid operation for current connection state | Reset connection state machine |
| 5 | INVALID_CONFIG_DATA | Warning | Configuration data (RPTC) rejected during login | Verify RPTC JSON schema |
| 6 | PEER_RESET | Warning | FNE demands connection reset | Reset connection and re-login |
| 7 | PEER_ACL | **Fatal** | Peer rejected by Access Control List | **Disable network - peer is banned** |
| 8 | FNE_MAX_CONN | Warning | FNE has reached maximum permitted connections | Wait and retry later |
| 9 | FNE_DUPLICATE_CONN | Warning | FNE detected this peer as a duplicate connection | Disconnect, clear remote peer state, and retry with duplicate-connection backoff |

**Severity Levels:**

- **Warning**: Temporary or correctable condition. Peer should retry or adjust configuration.
- **Fatal**: Permanent rejection. Peer should cease all network operations and disable itself.

**Special Handling:**

- `PEER_ACL` (Code 7): This is the only fatal NAK reason. When received, the peer must:
  - Log an error message
  - Transition to `NET_STAT_WAITING_LOGIN` state
  - Set `m_enabled = false` to disable all network operations
  - Stop attempting to reconnect (unless `neverDisableOnACLNAK` configuration flag is set)

- `FNE_MAX_CONN` (Code 8): The FNE has reached its permitted connection count. The peer returns to its configured retry/reconnect behavior.

- `FNE_DUPLICATE_CONN` (Code 9): The peer transitions to `NET_STAT_WAITING_CONNECT`, clears `m_remotePeerId`, sets the duplicate-connection flag, reduces retry count thresholds, and uses the extended duplicate-connection reconnect delay (`DUPLICATE_CONN_RETRY_TIME`) to avoid rapid reconnect storms.

### NET_SUBFUNC: Secondary Function Codes

#### Protocol Sub-Functions (PROTOCOL)

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | PROTOCOL_SUBFUNC_DMR | DMR protocol data |
| 0x01 | PROTOCOL_SUBFUNC_P25 | P25 protocol data |
| 0x02 | PROTOCOL_SUBFUNC_NXDN | NXDN protocol data |
| 0x03 | PROTOCOL_SUBFUNC_P25_P2 | P25 Phase 2 protocol data |
| 0x0F | PROTOCOL_SUBFUNC_ANALOG | Analog audio data |

#### Master Sub-Functions (MASTER)

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | MASTER_SUBFUNC_WL_RID | Whitelist RID update |
| 0x01 | MASTER_SUBFUNC_BL_RID | Blacklist RID update |
| 0x02 | MASTER_SUBFUNC_ACTIVE_TGS | Active talkgroup list |
| 0x03 | MASTER_SUBFUNC_DEACTIVE_TGS | Deactivate talkgroups |
| 0x04 | MASTER_SUBFUNC_TG_ADMIT | Talkgroup RID admission lists |
| 0xA3 | MASTER_HA_PARAMS | High availability parameters |

#### Transfer Sub-Functions (TRANSFER)

| Code | Name | Purpose |
|------|------|---------|
| 0x01 | TRANSFER_SUBFUNC_ACTIVITY | Activity log data |
| 0x02 | TRANSFER_SUBFUNC_DIAG | Diagnostic log data |
| 0x03 | TRANSFER_SUBFUNC_STATUS | Peer status JSON |
| 0x04 | TRANSFER_SUBFUNC_PATCH_STATUS | Console patch status transfer |

#### Subscriber Operation Sub-Functions (SUBSCRIBER_OP)

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | SUBSCRIBER_OP_OPERATION | Subscriber operation result query |
| 0x01 | SUBSCRIBER_OP_P25_STATUS | P25 subscriber status query |
| 0x02 | SUBSCRIBER_OP_START | Start subscriber operation |

#### Announce Sub-Functions (ANNOUNCE)

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | ANNC_SUBFUNC_GRP_AFFIL | Group affiliation |
| 0x01 | ANNC_SUBFUNC_UNIT_REG | Unit registration: Source ID (3), optional protocol (1) |
| 0x02 | ANNC_SUBFUNC_UNIT_DEREG | Unit deregistration: Source ID (3), optional protocol (1) |
| 0x03 | ANNC_SUBFUNC_GRP_UNAFFIL | Group unaffiliation |
| 0x04 | ANNC_SUBFUNC_UNIT_REG_SUID | Foreign unit registration: Unit ID (3), WACN (3), System ID (2) |
| 0x05 | ANNC_SUBFUNC_UNIT_DEREG_SUID | Foreign unit deregistration: Unit ID (3), WACN (3), System ID (2); from a host, also frees a system WUID the FNE holds for the unit behind that host |
| 0x06 | ANNC_SUBFUNC_GRP_AFFIL_SUID | Foreign group affiliation: Unit ID (3), talkgroup (3), WACN (3), System ID (2); talkgroup 0 means registered with no group |
| 0x07 | (reserved, `roaming::ROAM_ANNC_SUBFUNC_RESERVED`) | Reserved, with no enumerator and no message format: classified as roaming content (never written to a link that did not negotiate P25 roaming), but never sent and never handled; an FNE logs a received one as an unsupported announcement |
| 0x90 | ANNC_SUBFUNC_AFFILS | Complete affiliation update |
| 0x91 | ANNC_SUBFUNC_UNIT_REGS | Complete unit registration update |
| 0x92 | ANNC_SUBFUNC_UNIT_REGS_SUID | Complete foreign registration update: count (4), then 8-byte entries |
| 0x93 | ANNC_SUBFUNC_AFFILS_SUID | Complete foreign affiliation update: count (4), then 11-byte entries |
| 0x9A | ANNC_SUBFUNC_SITE_VC | Site voice channel list |

**Unit registration protocol byte.** A host sends `ANNC_SUBFUNC_UNIT_REG` and
`ANNC_SUBFUNC_UNIT_DEREG` as 4 bytes (`MSG_ANNC_UNIT_REG_PROTO`): the Source ID (3 bytes,
big-endian), then the protocol the unit (de)registered on at offset 3, using the
`PROTOCOL_SUBFUNC_*` values (`0x00` DMR, `0x01` P25, `0x02` NXDN). Older hosts send only
the 3-byte Source ID (`MSG_ANNC_UNIT_REG`), meaning "protocol unknown". Older FNEs accept
`length >= 3` and ignore the extra byte. Because DMR is `0x00`, a receiver decides whether the
byte is present by length (`length >= 4`), never by a nonzero value. An FNE relaying a
registration it received in the 3-byte form relays the 3-byte form (it never invents a protocol byte),
and the 4-byte form carries only `0x00`, `0x01` or `0x02`.

The FNE uses the protocol only for P25 roaming: a P25-tagged registration from a host releases
a home unit's registration at a serving RFSS (see `docs/P25 Roaming Registration.md`).
Registrations that are untagged, DMR or NXDN never do, because radios of different protocols
may share a unit number. Deregistration handling ignores the protocol byte: removal works the
same for every protocol. The bulk `ANNC_SUBFUNC_UNIT_REGS` snapshot carries no protocol.

#### Replication Sub-Functions (REPL)

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | REPL_TALKGROUP_LIST | Talkgroup rules replication |
| 0x01 | REPL_RID_LIST | Radio ID replication |
| 0x02 | REPL_PEER_LIST | Peer configuration list |
| 0x03 | REPL_RID_ALIAS_LIST | Radio alias list transfer |
| 0xA2 | REPL_ACT_PEER_LIST | Active peer list |
| 0xA3 | REPL_HA_PARAMS | HA configuration parameters |
| 0xA4 | REPL_PATCH_STATUS | Console patch status transfer |

#### Network Tree Sub-Functions (NET_TREE)

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | NET_TREE_LIST | Spanning-tree topology list transfer |
| 0x01 | NET_TREE_DISC | Spanning-tree disconnect notification |

#### P25 Roaming Sub-Functions (ROAMING)

ROAMING messages and SUID announcements are sent only on links where the peer offered
`"p25Roaming": { "version": 1, "netId", "sysId", "rfssId" }` in its RPTC configuration and the
master answered with RPTC ACK payload byte 0 bit 6 set (bytes 1-3 master WACN ID, bytes 4-5 master
System ID; older peers read only bit 7). A host with a P25 control channel always offers the object,
because the control channel broadcasts that identity; it adds `"roaming": false` unless
`protocols.p25.allowRoaming` is true with a valid roaming configuration, and such an identity-only offer
is used for the master's login identity check and never negotiates roaming (the master leaves the link
not roaming capable and the peer ignores bit 6). A host without a control channel (conventional, DVRS or
voice channel) offers the object only with `allowRoaming` true and a valid roaming configuration
(including the WUID pool); it is then identity-checked like a control channel host. A downstream FNE offers the object only when
`system.systemIdentityEnforcement` is on and its `system.p25NetId` and `system.p25SysId` are set (with
`rfssId` 0). An absent `roaming` member means roaming is offered; a present one must be a boolean. A
missing object, a missing or non-numeric `version`, a `version` of 0 or a malformed member means the peer
offered nothing. Any `version` of 1 or higher is accepted: the link uses the lower of the offered
version and the highest version the master implements (currently 1).

Two further login keys belong to roaming:

- `"unitCall": 1` inside `p25Roaming` offers unit and group call control (sub-functions `0x40`-`0x5F`).
  A control channel host adds it with its roaming offer, and an FNE always adds it toward its upstream
  master. The master sets RPTC ACK payload byte 0 bit 5 (`0x20`) whenever it sets bit 6; a link carries
  call control only when the peer offered `unitCall` and the ACK carries bit 5. An absent member means no
  call control; a present one must be a number (otherwise the whole object is ignored), and any value
  of `1` or higher offers call control.
- `"groupCallConfirmed": 1` inside `p25Roaming` offers the confirmed group call procedures
  (sub-functions `0x57`, `0x5A`-`0x5D` and the confirmed flag of `0x51`). A peer adds it whenever it adds
  `unitCall`. The master sets RPTC ACK payload byte 0 bit 3 (`0x08`) only toward a peer that offered it
  with `unitCall`, and only with bit 5; a link carries the procedures only when both hold. Absent means
  no offer; a present member must be a number (otherwise the whole object is ignored), and `1` or higher
  offers it. A peer of an earlier revision neither sends the member nor reads bit 3, and the master
  never sets bit 3 toward it, so its RPTC ACK is unchanged.
- `"systemWuid": 1, "wuidStart": <first>, "wuidEnd": <last>` inside `p25Roaming` offer to take the
  working unit IDs (WUIDs) of the host's roaming units from the master instead of the host's own pool,
  and state that pool (`protocols.p25.roamingWuidStart`/`roamingWuidEnd`). A control channel host adds
  them with its roaming and `unitCall` offer. The master sets RPTC ACK payload byte 0 bit 4 (`0x10`)
  only toward a host link (never a downstream FNE or an upstream master) that offered them with
  `unitCall`, when the master has a system WUID pool (`system.p25RoamingWuidStart`/`p25RoamingWuidEnd`)
  that lies wholly inside the host's pool; otherwise it leaves bit 4 clear and logs one warning naming
  the peer, and the host keeps assigning from its own pool exactly as before. Bit 4 is meaningful only
  with bits 6 and 5. A link carries the WUID field of `ROAM_SERVING_REG` and `ROAM_SERVING_REG_RSP`
  (below) only when the host offered `systemWuid` and the ACK carries bit 4. Absent members mean no
  offer; present ones must be numbers (otherwise the whole object is ignored), and `systemWuid` of `1` or
  higher with both pool members non-zero offers it. Older peers read neither the members nor bit 4, so
  an older host behind a newer master, and a newer host behind an older master or one without a pool,
  negotiate nothing new.
- `"groupCallPermission": 1` inside `p25Roaming` offers the group call permission bits (u-gcall) of
  `ROAM_SERVING_REG_RSP` flags (bits 6 and 5, below). Every peer that offers roaming adds it (a host
  with its roaming offer, an FNE toward its upstream master); an identity-only offer (`"roaming": false`)
  does not. The master sets RPTC ACK payload byte 0 bit 1 (`0x02`) with bit 6 toward a peer that
  offered it; a link carries the bits only when the peer offered the member and the ACK carries bits 6
  and 1. Absent means no offer; a present member must be a number (otherwise the whole object is
  ignored), and `1` or higher offers it. Example: flags `0xC2` (alt diag port, roaming capable, group
  call permission), `0xFE` with every capability. Older peers neither send the member nor read bit 1,
  and the master never sends them the bits (an FNE relaying a response toward such a link clears
  them), so they keep receiving the octet they did before.
- `"wuidRanges": 1` inside `p25Roaming` asks the master for the roaming WUID ranges of its system
  (`ROAM_HOST_WUID_RANGES`, 0x17, below). A control channel host adds it with its roaming offer; an
  identity-only offer, a host without a control channel and an FNE do not. No RPTC ACK bit answers it:
  a master that knows the member sends 0x17 right after the ACK to a host link that negotiated roaming
  and asked, when it knows at least one range, and again to every such host whenever the ranges change
  while the link is up; a master that does not know it sends nothing, and the host keeps only its own
  configured range. Absent means no request; a present member must be a number (otherwise the whole
  object is ignored), and `1` or higher asks. Older hosts never send the member and are never sent 0x17.
- `"p25HomeIdentity": true` (top level of the RPTC configuration) is sent by every current host. It says
  the host understands parties named by home identity (`NET_CTRL_SRC_SUID`, `NET_CTRL_DST_SUID`, and
  `GRANT_REQ`/`GRANT_REL` bytes 4-8) without negotiating roaming. An FNE with P25 roaming available
  answers a peer that sent `p25Roaming` or `p25HomeIdentity` with the 7-byte ACK payload (flags, master
  WACN ID, master System ID, then at byte 6 the ROAMING version negotiated for the link); every other
  peer, and every peer of an FNE without roaming, gets the 1-byte `0x80` payload. The ACK frame always
  carries 4 zero bytes after the payload, so a peer reads a zero byte 6 (an FNE built before the version
  byte sent a 6-byte roaming payload) as version 1; version 0 is never sent. Both ends store the negotiated version per link and encode every ROAMING message they send on it in
  that version; decoders accept only versions they implement.
- `"p25TalkerSuid": true` (top level of the RPTC configuration) is sent by every current host. It offers
  the talker SUID field (see "Talker SUID field" under the P25 message). An FNE with P25 roaming
  available sets RPTC ACK payload byte 0 bit 2 (`0x04`) with bit 6 for a peer that sent the key; the
  field is exchanged on the link only when the host offered it and the ACK carries bits 6 and 2. It is
  independent of bit 3 (confirmed group calls): a control channel that offers both is answered with
  both (for example flags `0xEC` with unit call control). An
  FNE's own upstream login does not offer it. Older peers ignore the key and bit 3, so an older host
  or FNE keeps receiving a zero packet pad and 24-byte grant requests.
- `"isgw": { "version": 1, "systems": [ { "netId": <WACN ID>, "sysId": <System ID> }, ... ] }` inside
  `p25Roaming` offers the peer as one of its system's ISSI gateways for the remote ISSI systems listed
  (see "ISSI gateway set" in `docs/P25 Roaming Registration.md`). Only an FNE configured as an ISSI
  gateway (`issi.enable`) adds it, only on its link to its home FNE (`issi.homePeerId`), with its roaming
  offer naming the home's own `netId` and `sysId`. A present member must be an object whose `version` is a
  number and whose `systems` is an array of 1 - 64 (`ROAM_ISGW_MAX_SYSTEMS`) objects, each with a numeric
  `netId` and `sysId` naming a valid system that is not the offered system, not in BEE00 - BEEFF and not
  listed twice; anything else makes the whole `p25Roaming` object unreadable, as for the other members. A
  well formed object with a `version` of 0 offers nothing. The master reads the offer only from a
  downstream FNE that offers roaming with the master's own identity (a downstream FNE offering that
  identity without it is refused as a second home), and a host's object is ignored. It admits the peer to the gateway set when the peer list marks the
  peer as an ISSI gateway with a priority of 1 - 4, every listed system is in
  `system.p25RoamingIssiGatewaySystems`, and fewer than 4 gateways (`ROAM_ISSI_GATEWAY_SET_MAX`) are
  admitted; it then sets RPTC ACK payload byte 0 bit 0 (`0x01`, `CONFIG_ACK_ISGW`) with bit 6. A refused
  gateway gets the 1-byte `0x80` payload, and the master logs why. Bit 0 is set only toward a peer that
  offered the object, and a peer reads it only with bit 6. The link of an admitted gateway carries only
  the ISSI gateway messages 0x20, 0x22 and 0x24 in either direction; it is never a roaming link of the
  master or of the gateway, so every other ROAMING message, SUID announcement and party named by home
  identity is dropped on it. Older masters ignore the member and never set bit 0, and an older gateway
  does not exist.

**System identity of a downstream FNE.** The identity a downstream FNE offers is its own claim. A claim
is refused (the login proceeds with the 1-byte `0x80` payload, the link carries no roaming, and one
warning names the peer ID and the identities) when:

- `system.p25RoamingPeerSystems` pins the peer ID to another system, or pins the claimed system to
  other links (an unconfigured FNE pins nothing); or
- another link that is still up already holds the claimed system: the first holder keeps it until it goes
  down. The same peer logging in again replaces its own claim. An upstream master claiming a system
  pinned to other links, one a downstream link holds, or (for an entry with `upstream: true` naming this
  FNE's peer ID on that connection) a system other than the one pinned to it, is likewise recorded as not
  roaming capable.

A refused link, downstream or upstream, carries no roaming content in either direction: no ROAMING
message, SUID announcement or party named by home identity (`NET_CTRL_SRC_SUID`, `NET_CTRL_DST_SUID`,
`GRANT_REQ`/`GRANT_REL` bytes 4-8) is taken from it or written to it. An upstream master stays
negotiated in its `PeerNetwork`, so the `PeerNetwork` asks the mobility service before writing such
content, and writes it only while the service holds the link as roaming capable (not before the service
has recorded the link, and not after it went down).

Further checks bind messages to the links they can legitimately arrive on, because each holds across any
number of transit FNEs: a unit Serving Registration or Deregistration from a site host must name this
system as its serving RFSS, and one from another FNE must not. A Home
Deregistration or Query (unit or group) for a roamer this FNE relayed is accepted only on the link the
accepted Serving Registration was forwarded toward the home on, and is otherwise answered 0x22 (0x21 for
a group). At the serving FNE itself, the group home's Home Deregistration and Query are accepted only on
the link the group home's last successful answer to this FNE's group Serving Registration arrived on (none
before the first such answer) and are otherwise answered 0x21; a group call invitation on any other link
is answered `VCE_SG_UNKNOWN`, and a group supplementary data delivery is accepted only on the link the
successful Group SD interest answer arrived on (otherwise `SDE_GROUP_UNKNOWN`). A response matches only
an open transaction and only on the link its request went out on; a transit FNE relays a group call result
only from the side the setup was relayed to, and a floor grant or denial only from the group home side.
The system a message from another FNE speaks for is bound to the link it arrived on. A link speaks for the
system its far end presented at login (downstream: the RPTC `p25Roaming` identity, checked against any
pin; upstream: the master's identity in the RPTC ACK), and also for the systems
`system.p25RoamingPeerSystems` lists under `behind` in the entry for that link; never for this system, and
a link not yet recorded as roaming capable, or refused, speaks for none. Every FNE that receives such a
message applies the rule on its inbound side, the home and each transit FNE alike, before any record,
route or transaction changes, so a registration relayed across a chain needs a `behind` entry at every hop
whose inbound link is not the serving system's own. On an FNE link the bound identity is the WACN ID and
System ID: the far end fronts every RFSS of its system (and relays for the systems behind it), so the RFSS
ID it names is not bound. A site host link is one RFSS of this system and is also bound to the RFSS ID it
offered in its RPTC `p25Roaming` object: the serving RFSS of its ROAM_SERVING_REG and ROAM_SERVING_DEREG,
the origin of its ROAM_CALL_SETUP (with the call ID, the call's key) and the SD tag RFSS of its ROAM_SD_REQ
must carry that RFSS ID, or the registration is answered 0x18, the deregistration 0x57, the setup
`GEN_PROC_UNSUPPORTED` and the request is dropped, as for a host naming another system, logged once in the
same way with the named RFSS and the link's RFSS ID. A host's other roaming messages name no RFSS of their
own (group affiliation reports, WUID queries, RF status) or name the RFSS of the call or transaction they
answer, and no roaming message carries a Site ID. A refused message is answered and logged once (rate
limited per peer, naming the peer, the claimed system and the link's system):

| Message (receiving role) | System it speaks for | Refusal |
|--------------------------|----------------------|---------|
| ROAM_SERVING_REG (home, transit) | serving RFSS | 0x18 `MME_SU_REG_DISALLOWED` |
| ROAM_SERVING_DEREG (home, transit) | serving RFSS | 0x57 `MME_OBJ_NOT_REG_AT_SERV` |
| ROAM_GRP_SERVING_REG (group home, transit) | serving RFSS | 0x1A `MME_SG_REG_DISALLOWED` |
| ROAM_GRP_SERVING_DEREG (group home, transit) | serving RFSS | 0x57 `MME_OBJ_NOT_REG_AT_SERV` |
| ROAM_CALL_SETUP, calling home role | origin (calling serving RFSS) | result `GEN_PROC_UNSUPPORTED` |
| ROAM_CALL_SETUP, called home role | calling SU's home | result `GEN_PROC_UNSUPPORTED` |
| ROAM_CALL_SETUP, called serving role, or in-call roaming | home of the SU the segment serves | result `GEN_PROC_UNSUPPORTED` |
| ROAM_GRP_CALL_SETUP toward the group home (transit) | serving RFSS | result `VCE_SG_NOT_REG` |
| ROAM_SD_REQ, calling home role (calling home, transit) | calling serving RFSS (the SD tag) | SD_RSP 0x14 `SDE_CALLING_NR` |
| ROAM_SD_REQ, destination home role (destination home, transit) | source SU's home | SD_RSP 0x17 `SDE_CALLED_NOT_AUTH` |
| ROAM_SD_REQ, destination serving role, unit (serving, transit) | destination SU's home | SD_RSP 0x23 `SDE_SU_NR_AT_SERVING` |
| ROAM_SD_REQ, destination serving role, group (serving, transit) | group home | SD_RSP 0x21 `SDE_GROUP_UNKNOWN` |
| ROAM_SD_INTEREST_REG (group home, transit) | serving RFSS | 0x2E `MME_OBJECT_REG_DISALLOWED` |
| ROAM_SD_INTEREST_DEREG (group home, transit) | serving RFSS | 0x57 `MME_OBJ_NOT_REG_AT_SERV` |

The other messages need no such check: a response (including ROAM_SD_RSP, ROAM_SD_SRSP, a Group SD
interest response and a general response rejecting a supplementary data message) is bound to its
transaction and the link its request went out on or arrived on, the home's and group home's requests and
the later call control messages are bound to the link of the registration or segment they belong to
(above), and a call setup or group call setup at the home is accepted only for a registration that itself
passed the rule. A supplementary data request is checked before the radio inhibit policy, which then
applies its own link check to r-inh (0x0B), r-uinh (0x0C), r-det (0x0A), i-rgrp (0x0D), i-rcan (0x0E)
and r-um (0x08); a request for one of them from another system is accepted only when that system is
listed in `p25RoamingInhibitSystems`, and otherwise answered SD_RSP 0x17 `SDE_CALLED_NOT_AUTH` (r-chk, 0x09,
and the other functions are not covered). The same list governs a P25 TSDU from another system's link
carrying a trunking block that commands a radio (an extended function inhibit, uninhibit, Radio Detach
`$007D`, dynamic regroup request, cancel, lock or unlock, or a unit monitor); radio check and
acknowledgements are not covered. A ROAM_SD_REQ whose source is this system's General FNE
address (Unit ID 0xFFFFFC) is an operator's request from a site host: in the calling serving role it is
accepted only from a host link of this system listed in `p25RoamingOperatorPeers` and only for r-inh
(0x0B) and r-uinh (0x0C), and in the calling home role only through this FNE's own calling serving role;
anything else with that source is answered SD_RSP 0x16 `SDE_CALLING_NOT_AUTH`. The hop count binds nothing: the sender sets it and a relay only
lowers it, so it does not tell an originating FNE from a relaying one. The rule is local policy: the
standard binds no serving identity to a link, but lets a home refuse any registration it has not
authorized.

All fields are big-endian; a WACN ID is 3 bytes holding 20 bits and a System ID 2 bytes holding 12
bits. Every message starts with version (1), hop count (originator sets 8, each forwarding FNE
decrements, dropped at 0) and a 4-byte transaction ID echoed in the response (unit and group call
control messages carry a 4-byte segment ID there instead, followed by a 4-byte call ID). Inside ROAMING
messages SUID = WACN (3), System ID (2), Unit ID (3); SGID = WACN (3), System ID (2), Group ID (2);
RFSS = WACN (3), System ID (2), RFSS ID (1). The SUID announcements (`ANNOUNCE` 0x04-0x06, 0x92, 0x93)
use a different order, Unit ID (3) first, then WACN (3) and System ID (2), as listed above. Every length
is exact.

| Code | Name | Direction | Body after the 6-byte header | Total |
|------|------|-----------|------------------------------|-------|
| 0x00 | ROAM_SERVING_REG | serving to home | SUID, serving RFSS, presence; from a host on a link with system WUIDs also the WUID held (3) | 21 or 24 |
| 0x01 | ROAM_SERVING_REG_RSP | home to serving | SUID, result, expires (4, seconds), access, flags (bit 7 inhibited); on a link with call control also u-ucall, u-upri, u-dup, u-sec, u-availcheck, u-prefsetup (1 each); a success toward a host on a link with system WUIDs also the system WUID (3, last) | 21, 24, 27 or 30 |
| 0x02 | ROAM_SERVING_DEREG | serving to home | SUID, serving RFSS | 20 |
| 0x03 | ROAM_SERVING_DEREG_RSP | home to serving | SUID, result | 15 |
| 0x04 | ROAM_HOME_DEREG | home to serving | SUID, qualifier (0 Roamed, 1 Non-Roamed) | 15 |
| 0x05 | ROAM_HOME_DEREG_RSP | serving to home | SUID, result | 15 |
| 0x06 | ROAM_QUERY | home to serving | SUID, type (0 Normal Home, 1 Forced, 2 Confirmed, 3 Serving) | 15 |
| 0x07 | ROAM_QUERY_RSP | serving to home | SUID, result, interested | 16 |
| 0x08 | ROAM_GRP_SERVING_REG | serving to group home | SGID, serving RFSS | 19 |
| 0x09 | ROAM_GRP_SERVING_REG_RSP | group home to serving | SGID, result, expires (4, seconds), group service profile (21) | 39 |
| 0x0A | ROAM_GRP_SERVING_DEREG | serving to group home | SGID, serving RFSS | 19 |
| 0x0B | ROAM_GRP_SERVING_DEREG_RSP | group home to serving | SGID, result | 14 |
| 0x0C | ROAM_GRP_HOME_DEREG | group home to serving | SGID, serving RFSS, qualifier | 20 |
| 0x0D | ROAM_GRP_HOME_DEREG_RSP | serving to group home | SGID, result | 14 |
| 0x0E | ROAM_GRP_QUERY | group home to serving | SGID, serving RFSS, query type | 20 |
| 0x0F | ROAM_GRP_QUERY_RSP | serving to group home | SGID, result | 14 |
| 0x10 | ROAM_HOST_GRP_AFFIL | site host to its FNE | SGID, unit SUID | 21 |
| 0x11 | ROAM_HOST_GRP_AFFIL_RSP | FNE to site host | SGID, group status, group service profile (21) | 35 |
| 0x12 | ROAM_HOST_GRP_UNAFFIL | site host to its FNE (not answered) | SGID, unit SUID | 21 |
| 0x13 | ROAM_HOST_GRP_STATUS | FNE to site host (unsolicited) | SGID, group status, group service profile (21) | 35 |
| 0x14 | ROAM_HOST_WUID_QUERY | site host to its FNE | system WUID | 9 |
| 0x15 | ROAM_HOST_WUID_QUERY_RSP | FNE to site host | system WUID, result, unit SUID, SGID | 25 |
| 0x17 | ROAM_HOST_WUID_RANGES | FNE to site host (unsolicited, not answered) | range count, ranges (first and last WUID) | 7 + 6 per range, at most 103 |
| 0x20 | ROAM_ISGW_ROLE | home FNE to ISSI gateway (unsolicited, not answered) | role, election epoch | 11 |
| 0x22 | ROAM_ISGW_STATUS | ISSI gateway to home FNE (unsolicited, not answered) | flags (ready), role held, epoch held | 12 |
| 0x24 | ROAM_ISGW_ENVELOPE | either direction, home FNE and ISSI gateway | epoch, remote WACN ID and System ID, carried sub-function, carried ROAMING message | 16 + 6-128, at most 144 |
| 0x40 | ROAM_CALL_SETUP | toward the called side | unit call setup | 37 |
| 0x41 | ROAM_CALL_PROGRESS | toward the calling side | unit call progress | 33 |
| 0x43 | ROAM_CALL_RESULT | toward the calling side | unit call result | 35 |
| 0x44 | ROAM_CALL_CONFIRM | toward the called side | unit call confirm | 33 |
| 0x46 | ROAM_CALL_RELEASE | either direction | unit call release | 34 |
| 0x47 | ROAM_CALL_RELEASE_ACK | answers 0x46, one hop | unit call release acknowledgement | 34 |
| 0x50 | ROAM_GRP_CALL_SETUP | serving to group home, or group home to serving | group call segment setup | 31 |
| 0x51 | ROAM_GRP_CALL_RESULT | answers 0x50 | segment setup result | 31 |
| 0x52 | ROAM_GRP_PTT_REQUEST | serving to group home | floor request | 36 |
| 0x53 | ROAM_GRP_PTT_GRANT | group home to serving | floor grant | 35 |
| 0x54 | ROAM_GRP_PTT_START | group home to the other servings | talk spurt start | 36 |
| 0x55 | ROAM_GRP_PTT_DENY | group home to serving | floor denial with reason | 36 |
| 0x56 | ROAM_GRP_PTT_END | either direction | talk spurt end | 35 |
| 0x57 | ROAM_GRP_PTT_WAIT | group home to serving | confirmed call: floor request held | 35 |
| 0x58 | ROAM_GRP_CALL_RELEASE | either direction | segment or call release | 25 |
| 0x59 | ROAM_GRP_CALL_RELEASE_ACK | answers 0x58, one hop | group call release acknowledgement | 25 |
| 0x5A | ROAM_GRP_CALL_MODIFY | serving to group home | confirmed call: RF availability changed | 32 |
| 0x5B | ROAM_GRP_CALL_MODIFY_ACK | answers 0x5A, one hop | modification acknowledgement | 32 |
| 0x5C | ROAM_GRP_HOST_RF_STATUS | host to FNE | confirmed calls: the host's RF resource state | 7 |
| 0x5D | ROAM_GRP_HOST_FLOOR_WAIT | FNE to host | confirmed calls: the host's group grant request is held | 21 |
| 0x60 | ROAM_SD_REQ | toward the destination | supplementary data request | 49 + 0-11 |
| 0x61 | ROAM_SD_RSP | toward the source | supplementary data response | 49 + 0-11 |
| 0x63 | ROAM_SD_SRSP | destination home to destination servings | secondary response | 49 + 0-11 |
| 0x64 | ROAM_SD_INTEREST_REG | serving to group home | Group SD interest registration | 19 |
| 0x65 | ROAM_SD_INTEREST_REG_RSP | group home to serving | its response | 24 |
| 0x66 | ROAM_SD_INTEREST_DEREG | serving to group home | Group SD interest deregistration | 19 |
| 0x67 | ROAM_SD_INTEREST_DEREG_RSP | group home to serving | its response | 20 |
| 0x7F | ROAM_GEN_RSP | answers an unsupported request | rejected sub-function, result | 8 |

**Sub-function numbering.** An even sub-function is a request or an unsolicited message that may be
answered with ROAM_GEN_RSP; an odd one is a response or an indication, which is never answered. A new
sub-function must follow that rule. Unassigned values inside the assigned ranges: 0x21, 0x23, 0x42, 0x45,
0x48-0x4F, 0x5E, 0x5F, 0x62 and 0x68-0x6F. Free ranges: 0x16, 0x18-0x1F, 0x25-0x3F and 0x70-0x7E (0x7F is
ROAM_GEN_RSP), and 0x80-0xFF. The ISSI gateway messages (0x20, 0x22, 0x24) are even, but they are written
only on a link whose RPTC ACK carried bit 0 (`CONFIG_ACK_ISGW`, below), so no peer that predates them
receives one, and they are never answered with ROAM_GEN_RSP: an FNE handles them apart from the roaming
services and drops one it cannot take. Sub-functions 0x40-0x4F, 0x50-0x5F and 0x60-0x6F are handled by
unit call control, group call control and supplementary data respectively. Unit and group call control
are used only on a link that also negotiated call control (`unitCall`), and group call control only on a
link between FNEs, except the two host messages 0x5C and 0x5D; supplementary data needs only P25 roaming. The octet layouts of all of these messages,
of the host group reports and of the service profiles follow in this section ("Octet layouts of the
ROAMING messages"); `docs/P25 Roaming Registration.md` describes how the FNE and host use them.
Host group reports (0x10-0x13), the WUID binding query (0x14, 0x15) and the roaming WUID ranges (0x17) are
used only between a host and its own FNE and never cross an FNE link. 0x16 is not assigned; 0x17 is odd, as
every message no one answers is, so a peer that does not know it drops it rather than answering 0x7F.
Supplementary data messages (at most 60 bytes) and the roaming WUID ranges (0x17, at most 103 bytes, FNE to
host only) are the only ROAMING messages longer than 39 bytes.

Presence is 0 Not Confirmed or 1 Confirmed; access is 0 none, 1 full or 2 emergency only (only 1 and 2
admit a roamer; a decoder rejects an undefined access value or a flags value with bits other than bit 7,
and the encoder refuses either); interested is 1 or 0. A presence, a unit Home Deregistration qualifier or an interested
value other than 0 or 1 is rejected on decode (the message is dropped) and refused on encode. Group status is 0 registering, 1 registered, 2 unreachable,
3 disallowed, 4 unknown, 5 unsupported, 6 home deregistered or 7 rejected.

Results: 0x00 success, 0x18 MME_SU_REG_DISALLOWED, 0x1A MME_SG_REG_DISALLOWED,
0x1B MME_MUST_CONFIRM_SU_PRESENCE, 0x1C GEN_PROC_UNSUPPORTED, 0x21 MME_SG_UNKNOWN, 0x22 MME_SU_UNKNOWN
(also Not Found), 0x2F MME_SU_AUTHEN_REQUIRED, 0x57 MME_OBJ_NOT_REG_AT_SERV, and the DVM-local 0xE0
DVM_RETRY_LATER (an FNE to its own site host only, see System WUID assignment). Call control, group call
control and supplementary data use their own `VCE_*`, `SDE_*` and interest result codes. A mobility
result code (sub-functions 0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F and 0x7F) is not range-checked:
an undefined one reads as a failure. The result of a call result (0x43), a group call result (0x51), a
supplementary data response (0x61, 0x63) or an interest response (0x65, 0x67) is checked against the
codes defined for that message, and a message with another code is dropped. In every range an unknown request (even sub-function) is answered
with ROAM_GEN_RSP and 0x1C and an unknown response is dropped. The same holds for a message whose
version byte names a version the receiver does not implement: a request with a complete 6-byte header is
answered ROAM_GEN_RSP 0x1C (sent in the link's version, naming the rejected sub-function and echoing
bytes 2-5), and a response is dropped. Informational fields read leniently: an undefined unit call
progress reads as 0 (unspecified), an undefined unit call or group call release reason as 0 (normal), and
an undefined group floor denial reason as 0 (unspecified); every field that grants or selects a service
stays strict. Group call release reasons are 0 normal, 1 hang time, 2 no response, 3 link down,
4 deregistered and 5 no members.

Per-link caps bound what one peer can make an FNE hold: 16384 (`ROAM_MAX_LINK_RECORDS`) open forwarded
transactions that arrived on a link, served-roamer records and group transit records behind it, and group
affiliation reports of one host; and 2047 (`FOREIGN_MAX_SUIDS_PER_PEER`, the entries one bulk
UNIT_REGS_SUID snapshot holds) foreign SUs announced by one peer. A request past a cap is treated as one
without a route is (nothing to an FNE or a host, group status 7 rejected to a host group report); a new SU past the announcement cap is dropped. The warning is rate limited per peer. A message whose length does not match its sub-function, or
whose WACN or System ID is out of range, is dropped, as is any ROAMING message that arrives on a link
that did not negotiate roaming. FAILED (timeout, no route) is a local outcome and is never sent: an
FNE with no route toward a home sends nothing to the requesting host (the host's
`roamingHomeTimeout` then produces FAILED), and nothing to a neighboring FNE that relayed the request
either: 0x21 and 0x22 mean that the answering system is not the home, so the originator times out instead
(FAILED for a unit, unreachable for a group). A home answers a unit whose RID ACL entry is disabled with
0x18 (not authorized) and flags 0, and a unit missing from its RID ACL with 0x22; it sets flags bit 7
(radio inhibited) on a success only for a unit it recorded radio inhibited after a Radio Inhibit was sent to
it, until a Radio Uninhibit is sent (held in memory; kept across a restart only with `system.p25RoamingStateFile`). An uninhibit stays pending until the
unit acknowledges it, and the unit is then not flagged; a success to a Serving Registration with presence
Confirmed for a unit with a pending uninhibit is followed by a ROAM_SD_REQ r-uinh from the home FNE as
destination home (source: the home system's General FNE address, Unit ID 0xFFFFFC) toward the serving
system, retransmitted unchanged until answered. A serving host that aired an r-uinh to a roamer without
an acknowledgement airs it again on the roamer's next group affiliation or location registration there,
with no ROAMING message. A Serving query is answered ROAM_QUERY_RSP
with 0x1C. A Confirmed query for a unit the serving host holds is answered first with the provisional result 0x55
(MME_PROCESSING_HOME_QUERY) while the host checks the unit on air, then with 0x00 or 0x22 under the same transaction ID
(see ROAM_QUERY_RSP below); a unit it does not hold is answered 0x22 at once. A DVM home never sends a Confirmed query.

**Home restart.** A home FNE with `system.p25RoamingStateFile` set keeps its home location records and
radio inhibit records across a restart (see "Home state file" in `P25 Roaming Registration.md`); nothing
on the wire changes. A restored location record still makes the home answer a Not Confirmed
ROAM_SERVING_REG from another serving RFSS with 0x1B, but no ROAMING message or traffic is sent toward its
link until that link logs in again as one that may speak for the record's serving RFSS, and no Roamed
ROAM_HOME_DEREG is sent toward a link that has not logged in since the restart.

**Octet layouts of the ROAMING messages.** The tables that follow give the octet layout of every ROAMING
message. They are written from the codec in `src/common/network/roaming` (`P25Roaming`, `P25RoamingCall`,
`P25RoamingGroupCall`, `P25RoamingSuppData`) and checked against its decoders and its exact-byte tests.
Offsets are decimal, counted from the first octet of the ROAMING application payload (the payload after
the RTP and FNE headers), and a range is inclusive. Every multi-octet integer is big-endian (`SET_UINT16`,
`SET_UINT24`, `SET_UINT32`). A decoder checks the length first (exact, see the table below), then the
version, then the fields, and writes its output only when every check passed; a message that fails any
check is dropped. A reserved bit or octet is written as zero and a decoder rejects a message that sets
one: no ROAMING reserved bit is ignored on receive. An encoder refuses to write a message its own decoder
would reject, except where a table below says otherwise.

| Sub-functions | Messages | Capability that gates them | Links | Length rule |
|---------------|----------|----------------------------|-------|-------------|
| 0x00-0x07, 0x7F | unit mobility, general response | P25 roaming (RPTC `p25Roaming` offer answered with RPTC ACK bit 6) | host links and FNE links | exact; 0x01 is 21 or 27 |
| 0x08-0x0F | group mobility | P25 roaming; a peer that predates group mobility answers 0x7F with 0x1C | FNE links only (a group message from a host link is dropped) | exact |
| 0x10-0x13 | host group reports | P25 roaming | host links only: 0x10 and 0x12 toward the FNE, 0x11 and 0x13 toward the host | exact |
| 0x14-0x15 | WUID binding query | P25 roaming and system WUIDs (RPTC ACK bit 4); sent only by a host whose FNE assigns its WUIDs, and an FNE that predates it answers 0x7F with 0x1C | host links only: 0x14 toward the FNE, 0x15 toward the host | exact |
| 0x17 | roaming WUID ranges | P25 roaming and the host's RPTC `"wuidRanges"` request (no ACK bit) | host links only, toward the host; an FNE drops one it receives | 7 + 6 x the count octet, exact |
| 0x20, 0x22, 0x24 | ISSI gateway role, status and envelope | P25 roaming and the ISSI gateway admission (RPTC ACK bits 6 and 0) | only the link between a home FNE and a gateway it admitted: 0x20 toward the gateway, 0x22 toward the home, 0x24 both ways; dropped on any other link | 0x20 and 0x22 exact; 0x24: 16 plus a carried message of 6 - 128 |
| 0x40-0x47 | unit call control | P25 roaming and `unitCall` (RPTC ACK bit 5) | host links and FNE links that negotiated both | exact |
| 0x50-0x56, 0x58, 0x59 | group call control | P25 roaming and `unitCall` (RPTC ACK bit 5) | FNE links only | exact |
| 0x57, 0x5A, 0x5B | confirmed group call control | as 0x50-0x59, and the confirmed group call procedures (RPTC ACK bit 3) | FNE links only | exact |
| 0x5C, 0x5D | confirmed group call host messages | P25 roaming, `unitCall` and the confirmed group call procedures (RPTC ACK bits 5 and 3) | host links only: 0x5C toward the FNE (from a host, never an FNE), 0x5D toward the host | exact |
| 0x60-0x67 | supplementary data and Group SD interest | P25 roaming | host links and FNE links | 0x60, 0x61, 0x63: 49 plus the parameter count in octet 48 (at most 60); 0x64-0x67: exact |

A ROAM_GEN_RSP (0x7F) is handled by the family of the sub-function it rejects (octet 6). Decoders accept
only message version 1; the link's negotiated version is the one every message on it carries. A peer's
write of one ROAMING message to its master is limited to 39 octets (`MSG_ROAM_ANY_MAX_LEN`), and to 60
octets for the supplementary data messages (`MSG_ROAM_SD_MAX_LEN`). An ISSI gateway's write of
ROAM_ISGW_STATUS or ROAM_ISGW_ENVELOPE to its home is limited to 144 octets
(`MSG_ROAM_ISGW_ENVELOPE_MAX_LEN`), and the gateway writes nothing else through that path.

**Common header.** The first 6 octets of every message except the call control, group call control and
supplementary data transaction messages.

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0 | 1 | Version | ROAMING message version, 1 (`ROAM_VERSION`); any other value is rejected (BAD_VERSION) |
| 1 | 1 | Hop Count | the originator writes 8 (`ROAM_DEFAULT_HOP_COUNT`), each forwarding FNE decrements it and drops the message at 0; the codec does not check it |
| 2-5 | 4 | Transaction ID | chosen by the originator of a request and echoed in its response; a retransmitted mobility, call control or supplementary data message repeats the whole message unchanged (in call control messages these octets carry the segment ID) (see "Delivery" in P25 Roaming Registration); no range check |

Call control (0x40-0x47) and group call control (0x50-0x5B) messages replace octets 2-5 with a Segment ID
(the hop segment, chosen by the sender of that segment's setup) and add a Call ID at octets 6-9. The
supplementary data transaction messages (0x60, 0x61, 0x63) carry a hop transaction ID at octets 2-5 and an
SD tag sequence at octets 6-9. Their layouts follow.

**Identity field groups.** Offsets in this table are relative to the first octet of the group. A WACN ID
is 20 bits in a 3-octet field (the top 4 bits are zero) and a System ID is 12 bits in a 2-octet field (the
top 4 bits are zero); a decoder rejects a larger value in any SUID, SGID or RFSS identity (OUT_OF_RANGE).

| Group | Offset | Length | Field | Description |
|-------|--------|--------|-------|-------------|
| SUID (8) | +0-2 | 3 | WACN ID | home system WACN ID of the unit |
| | +3-4 | 2 | System ID | home System ID of the unit |
| | +5-7 | 3 | Unit ID | 24-bit unit ID |
| SGID (7) | +0-2 | 3 | WACN ID | home system WACN ID of the group |
| | +3-4 | 2 | System ID | home System ID of the group |
| | +5-6 | 2 | Group ID | 16-bit group ID |
| RFSS (6) | +0-2 | 3 | WACN ID | WACN ID of the RFSS |
| | +3-4 | 2 | System ID | System ID of the RFSS |
| | +5 | 1 | RFSS ID | RFSS ID; no range check |

The unit and group mobility codec checks only the ranges above and accepts a zero WACN ID, System ID, Unit
ID or Group ID (the FNE applies its own policy). The call control, group call control and supplementary
data codecs additionally require assigned identities: a nonzero WACN ID and System ID in every SUID, SGID,
originating RFSS, serving RFSS and SD tag RFSS (a field that may be all zero is marked below), a nonzero
Unit ID in every named unit, and a nonzero Group ID in every named group. A group call message also needs a
nonzero Segment ID and Call ID.

**Group service profile (21 octets).** Carried at octets 18-38 of ROAM_GRP_SERVING_REG_RSP and at octets
14-34 of ROAM_HOST_GRP_AFFIL_RSP and ROAM_HOST_GRP_STATUS. Offsets are relative to the first octet of the
profile. The presence field says which attributes the sender states. Every other attribute is written as
zero (all zero octets for g-agroup) and a decoder rejects a message in which an attribute that is not
present is nonzero, so a profile with presence 0 is 21 zero octets and means "every default". A present
attribute is range checked (the Description column) and an out-of-range one is rejected. A receiver takes
the default for every attribute that is not present. An FNE sends an all-zero profile to a host when the
group status is not 1 (registered).

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| +0-1 | 2 | Presence | attributes present, bit mask (below); a bit above 0x07FF is rejected |
| +2 | 1 | g-access | 0x0001; 1 non-emergency calls may be placed, 0 they may not (default 1) |
| +3-9 | 7 | g-agroup | 0x0002; announcement group SGID (WACN ID +3-5, System ID +6-7, Group ID +8-9), assigned and with a nonzero Group ID (default none) |
| +10 | 1 | g-pri | 0x0004; group priority 1 (lowest) to 10 (highest); 0 is not valid when present (default 0, not stated: local policy) |
| +11 | 1 | g-ecap | 0x0008; 1 emergency calls allowed, 0 not allowed (default 1) |
| +12 | 1 | g-eprempt | 0x0010; 1 ruthless, 0 non-ruthless emergency preemption (default 0) |
| +13-14 | 2 | g-rfhangt | 0x0020; RF hang time in tenths of a second, 0-32767; 0 is a trunked transmission (default 0) |
| +15-16 | 2 | g-ccsetupT | 0x0040; 0 unconfirmed call; 1-32766 confirmed call with that setup time in tenths of a second; 32767 confirmed, infinite (default 0) |
| +17 | 1 | g-intmode | 0x0080; interrupt mode: 0 never, 1 by SU priority, 2 always (default 0) |
| +18 | 1 | g-sec | 0x0100; 1 clear mode calls only, 2 secure mode calls only, 3 clear and secure (default 3) |
| +19 | 1 | g-ic | 0x0200; 1 PSTN-sourced calls allowed, 0 not allowed (default 0) |
| +20 | 1 | g-icsecstart | 0x0400; 1 interconnect calls start secure, 0 start clear (default 0) |

| Bit Mask | Name | Description |
|----------|------|-------------|
| `0x0001` | `ROAM_GSP_ACCESS` | g-access present |
| `0x0002` | `ROAM_GSP_AGROUP` | g-agroup present |
| `0x0004` | `ROAM_GSP_PRIORITY` | g-pri present |
| `0x0008` | `ROAM_GSP_ECAP` | g-ecap present |
| `0x0010` | `ROAM_GSP_EPREEMPT` | g-eprempt present |
| `0x0020` | `ROAM_GSP_RFHANGT` | g-rfhangt present |
| `0x0040` | `ROAM_GSP_CCSETUPT` | g-ccsetupT present |
| `0x0080` | `ROAM_GSP_INTMODE` | g-intmode present |
| `0x0100` | `ROAM_GSP_SEC` | g-sec present |
| `0x0200` | `ROAM_GSP_IC` | g-ic present |
| `0x0400` | `ROAM_GSP_ICSECSTART` | g-icsecstart present |
| `0xF800` | (reserved) | zero on transmit, message rejected if set |

**Unit service profile (6 octets).** Carried only at octets 21-26 of a ROAM_SERVING_REG_RSP that is 27
octets long. The six octets are always all present (there are no presence bits); a response without the
profile is 21 octets and means u-ucall 0, u-upri 0, u-dup 0, u-sec 0, u-availcheck 3 and u-prefsetup 0. A
27-octet response is valid only with result 0x00, and an FNE sends it only toward a peer that negotiated
unit call control. Offsets are relative to the first octet of the profile; any value outside the range
shown is rejected.

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| +0 | 1 | u-ucall | unit-to-unit call permission: 0 none, 1 may receive, 2 may initiate, 3 both |
| +1 | 1 | u-upri | unit-to-unit priority 1-10; 0 is not stated (serving local policy) |
| +2 | 1 | u-dup | 1 full duplex unit, 0 half duplex; any other value is rejected |
| +3 | 1 | u-sec | 1 capable of secure operation, 0 not; any other value is rejected |
| +4 | 1 | u-availcheck | 1 availability check only, 2 direct call only, 3 both; 0 is rejected |
| +5 | 1 | u-prefsetup | call set-up preference: 0 availability check, 1 direct call |

**Unit mobility, 0x00-0x07.** Octets 0-5 are the common header and octets 6-13 the SUID of the unit (WACN
ID 6-8, System ID 9-10, Unit ID 11-13) in every one of these messages.

ROAM_SERVING_REG (0x00), 21 octets, or 24 octets with the WUID held, serving to home:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, transaction ID |
| 6-13 | 8 | SUID | the roaming unit |
| 14-19 | 6 | Serving RFSS | RFSS that serves the unit (WACN ID 14-16, System ID 17-18, RFSS ID 19) |
| 20 | 1 | Presence | 0 Not Confirmed, 1 Confirmed; any other value is rejected |
| 21-23 | 3 | WUID held | 24-octet form only: the WUID the host holds for the unit, otherwise the WUID it would take from its own pool; 0 none; above $FFFFFB rejected |

The 24-octet form is sent only by a site host to its own FNE on a link that negotiated system WUIDs
(login above). The FNE drops it from any other link, and always forwards the 21-octet form toward the home,
so the WUID never leaves the system that assigned it.

**System WUID assignment.** An FNE with a system WUID pool keeps one table for the whole system: one WUID
per roaming SUID served behind its host links that negotiated system WUIDs, and never one WUID for two
SUIDs (TIA-102.AABD-B 6.2). When it relays a successful ROAM_SERVING_REG_RSP toward such a host it adds
the WUID: the one the SUID already holds (so a unit keeps its WUID from site to site), otherwise the WUID
the host offered when it lies in the pool and no SUID holds it, otherwise the lowest free WUID, otherwise
0 (pool exhausted; the host answers the unit REG_DENY as for its own exhausted pool and sends
ROAM_SERVING_DEREG). The WUID is freed by a ROAM_SERVING_DEREG from the host serving the unit (its
deregistration and its WUID timer, the one expiry authority), by that host's ROAM_HOME_DEREG_RSP, by a
refusal from the home relayed to it (results 0x18, 0x1B, 0x1C, 0x22, 0x2F or a GEN_RSP), by a success
relayed toward a host that assigns its own WUIDs, and by the home recording the unit elsewhere after a
link came up. When a host link goes down or logs in again the WUIDs of its units stay reserved for 4
hours; within that time the host's resynchronisation (which offers the WUIDs it holds) or the unit
registering at any site takes the same WUID back. An FNE that restarts learns the table again from the
WUIDs the hosts offer in their resynchronisation; a host told another WUID in a refresh moves the unit
to it and commands the unit to register again (U_REG_CMD on the old WUID).

A ROAM_SERVING_REG with presence 0 (Not Confirmed: a refresh or a resynchronisation, so the host already
holds the unit) from such a host binds the offered WUID to the SUID as the request arrives, before and
whether or not the home answers, when the SUID holds no WUID yet and the offered WUID lies in the pool and
no SUID holds or reserves it; otherwise nothing is bound until the home's success, as above. The binding
is freed by the same rules (a refusal relayed from the home, a deregistration, the 4 hour hold after the
host link goes down). The request has already passed the serving RFSS and link checks of every
ROAM_SERVING_REG, so a host binds only units it reports as its own, at most one WUID per SUID and only
free pool WUIDs.

**Start-up WUID hold-off.** For `ROAM_WUID_STARTUP_HOLD_MS` (60 s, fixed) from the first time its roaming
service sees (its first clock or message), an FNE with a system WUID pool assigns no new WUID: a
ROAM_SERVING_REG with presence 1 (Confirmed) from a host link with system WUIDs, for a SUID that holds no
WUID (assigned or reserved), is not relayed toward the home and is answered at once with
ROAM_SERVING_REG_RSP result 0xE0 `DVM_RETRY_LATER` in the 21-octet form (expires 0, access 0, flags 0).
Presence 0 requests, units that hold a WUID, hosts without system WUIDs and requests from FNE links are
handled as before. The hold-off ends for good at the first time seen 60 s or more after the start, or
before it (a wall clock stepped back). A host answers 0xE0 for a request its SU caused with nothing on
air (the SU keeps the ACK_RSP_FNE it has and retries on its own timer, TIA-102.AABD-B 6.4.1.2(d) and
6.5.1.3(a)), starts no RetryTime hold-off, and drops a location registration waiting for that answer;
for a refresh it reads 0xE0 as FAILED. A host built before this reads 0xE0 as an undefined result, that
is FAILED: REG_DENY, with RetryTime held off.

What operators see: after an FNE restart, a roamer new to the system waits up to about a minute for its
registration, its radio retrying by itself with no denial; roamers already registered are unaffected, and
an unreachable home still ends in REG_DENY. Two limits remain, accepted as they are: (1) a site that
reconnects only after the hold-off has ended can still hold a WUID the FNE gives a new roamer elsewhere
until that site's resynchronisation arrives, which moves the site's unit to another WUID and commands it
to register again; (2) a site cut off from the FNE for more than 4 hours while serving roamers can share
a WUID with a unit elsewhere until it reconnects, harmless while it is cut off unless one of the two
radios moves to the other's site.

ROAM_SERVING_REG_RSP (0x01), 21 octets, or 27 octets with the unit service profile, or 24 or 30 octets with
the system WUID, home to serving:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, transaction ID of the request |
| 6-13 | 8 | SUID | the roaming unit |
| 14 | 1 | Result | mobility result code (below); not range-checked |
| 15-18 | 4 | Expires | home registration lifetime in seconds; meaningful with result 0x00, not checked by the codec |
| 19 | 1 | Access | 0 none, 1 full, 2 emergency only; any other value is rejected on decode and refused on encode |
| 20 | 1 | Flags | bit 7 (`0x80`, `ROAM_FLAG_RADIO_INHIBITED`) radio inhibited; bit 6 (`0x40`, `ROAM_FLAG_GROUP_CALL_DENIED`) non-emergency group calls not permitted; bit 5 (`0x20`, `ROAM_FLAG_EMERGENCY_GROUP_CALL_DENIED`) emergency group calls not permitted; bits 6 and 5 are sent only on a link that negotiated them (RPTC ACK bit 1) and are clear for u-gcall 3 (both permitted); bits 4-0 are reserved, rejected on decode and refused on encode if set |
| 21-26 | 6 | Unit service profile | 27- and 30-octet forms only; result must be 0x00 |
| 21-23 or 27-29 | 3 | System WUID | 24- and 30-octet forms only (always the last three octets); result must be 0x00: the WUID the FNE assigned the unit for the whole system, 0 when the pool has none free; above $FFFFFB rejected |

The 24- and 30-octet forms are sent only by an FNE to its own site host on a link that negotiated system
WUIDs.

Bits 6 and 5 carry u-gcall (TIA-102.BACA-B 3.8.2.4) as denials, so an absent u-gcall and the value 3
(both) are the same octet: u-gcall 0 none = `0x60`, 1 non-emergency only = `0x20`, 2 emergency only =
`0x40`, 3 both = `0x00`, ORed with bit 7. They travel in the flags octet of every form and are not one
of the six profile octets. Known answer (header `01 08 12 34 56 78`, SUID $DEE00.$911.$0F4240, result
0, expires 18000, access full, u-gcall 1): `01 08 12 34 56 78 | 0D EE 00 09 11 0F 42 40 | 00 | 00 00
46 50 | 01 | 20`.

ROAM_SERVING_DEREG (0x02), 20 octets, serving to home:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, transaction ID |
| 6-13 | 8 | SUID | the unit |
| 14-19 | 6 | Serving RFSS | RFSS that is deregistering the unit |

ROAM_SERVING_DEREG_RSP (0x03) and ROAM_HOME_DEREG_RSP (0x05), 15 octets (0x03 home to serving, 0x05 serving
to home):

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, transaction ID of the request |
| 6-13 | 8 | SUID | the unit |
| 14 | 1 | Result | mobility result code; not range-checked |

ROAM_HOME_DEREG (0x04) and ROAM_QUERY (0x06), 15 octets, both home to serving:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, transaction ID |
| 6-13 | 8 | SUID | the unit |
| 14 | 1 | Qualifier (0x04) or Query Type (0x06) | Qualifier: 0 Roamed, 1 Non-Roamed; any other value is rejected. Query Type: 0 Normal Home, 1 Forced, 2 Confirmed, 3 Serving; a decoder accepts any value and the serving side answers an undefined one 0x1C |

ROAM_QUERY_RSP (0x07), 16 octets, serving to home:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, transaction ID of the query |
| 6-13 | 8 | SUID | the unit |
| 14 | 1 | Result | mobility result code; not range-checked. 0x55 (MME_PROCESSING_HOME_QUERY) is the provisional answer to a Confirmed query, sent with interested 1 |
| 15 | 1 | Interested | 1 the serving side still needs the unit registered, 0 it does not; any other value is rejected |

A provisional answer (result 0x55) never ends the transaction: every FNE relays it toward the home without keeping it
as the answer to a retransmission and keeps the transaction open, and a home that sent the query keeps waiting, all
within the existing transaction times. The final answer (0x00, or 0x22 when the unit did not answer the Radio Checks)
follows within 5 seconds; an FNE that relays a 0x22 answer to a unit query drops its served record of the unit if the
answer came over the link the record names. An FNE built before the provisional answer takes it as final and drops the
final answer; only a Confirmed query draws one.

**Group mobility, 0x08-0x0F.** Octets 0-5 are the common header and octets 6-12 the SGID of the group (WACN
ID 6-8, System ID 9-10, Group ID 11-12) in every one of these messages. A group's serving function in an
FNE system is named as RFSS ID 0.

ROAM_GRP_SERVING_REG (0x08) and ROAM_GRP_SERVING_DEREG (0x0A), 19 octets, serving to group home:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, transaction ID |
| 6-12 | 7 | SGID | the group |
| 13-18 | 6 | Serving RFSS | RFSS that registers or deregisters the group (WACN ID 13-15, System ID 16-17, RFSS ID 18) |

ROAM_GRP_SERVING_REG_RSP (0x09), 39 octets, group home to serving:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, transaction ID of the request |
| 6-12 | 7 | SGID | the group |
| 13 | 1 | Result | mobility result code; not range-checked |
| 14-17 | 4 | Expires | home registration lifetime in seconds; an FNE sends 0 with a result other than 0x00, and the codec does not check it |
| 18-38 | 21 | Group service profile | see Group service profile; an FNE sends it all zero with a result other than 0x00 |

ROAM_GRP_SERVING_DEREG_RSP (0x0B), ROAM_GRP_HOME_DEREG_RSP (0x0D) and ROAM_GRP_QUERY_RSP (0x0F), 14 octets
(0x0B group home to serving, 0x0D and 0x0F serving to group home):

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, transaction ID of the request |
| 6-12 | 7 | SGID | the group |
| 13 | 1 | Result | mobility result code; not range-checked |

ROAM_GRP_HOME_DEREG (0x0C) and ROAM_GRP_QUERY (0x0E), 20 octets, both group home to serving:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, transaction ID |
| 6-12 | 7 | SGID | the group |
| 13-18 | 6 | Serving RFSS | serving RFSS the group home addresses |
| 19 | 1 | Qualifier (0x0C) or Query Type (0x0E) | as for 0x04 and 0x06: Qualifier 0 Roamed, 1 Non-Roamed, any other value rejected; Query Type 0 Normal Home, 1 Forced, 2 Confirmed, 3 Serving, any value accepted by the decoder |

**Host group reports, 0x10-0x13** (between a host and its own FNE; they never cross an FNE link). Octets
0-5 are the common header and octets 6-12 the SGID of the group in every one of these messages.

ROAM_HOST_GRP_AFFIL (0x10) and ROAM_HOST_GRP_UNAFFIL (0x12), 21 octets, host to FNE (0x12 is not
answered):

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, transaction ID |
| 6-12 | 7 | SGID | the group, homed in another system |
| 13-20 | 8 | SUID | registration identity of the unit: the home SUID of a roaming unit, otherwise this system's identity and the unit's address |

ROAM_HOST_GRP_AFFIL_RSP (0x11, answers 0x10) and ROAM_HOST_GRP_STATUS (0x13, unsolicited), 35 octets, FNE to
host:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, transaction ID of the report (0x11); 0 as sent by an FNE (0x13, unsolicited) |
| 6-12 | 7 | SGID | the group |
| 13 | 1 | Group Status | 0-7 (below); any other value is rejected |
| 14-34 | 21 | Group service profile | see Group service profile; all zero unless the status is 1 |

**WUID binding query, 0x14-0x15** (between a host and its own FNE; they never cross an FNE link). A host
whose FNE assigns its roaming WUIDs asks which unit a system WUID names when a radio sends the abbreviated
Location Registration under a WUID the host does not hold. The FNE answers only a host of its own system
whose WUIDs it assigns, and only with a WUID assigned or reserved to a unit; anything else is answered
0x22 MME_SU_UNKNOWN. The query changes nothing at the FNE.

ROAM_HOST_WUID_QUERY (0x14), 9 octets, host to FNE:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, transaction ID |
| 6-8 | 3 | WUID | system WUID asked about, 1-16777211 (0 and 16777212-16777215 rejected) |

ROAM_HOST_WUID_QUERY_RSP (0x15, answers 0x14), 25 octets, FNE to host:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, transaction ID of the query, echoed |
| 6-8 | 3 | WUID | the WUID asked about, as in 0x14 |
| 9 | 1 | Result | 0x00 SUCCESS (the WUID is bound) or 0x22 MME_SU_UNKNOWN; octets 10-24 are zero and not read unless 0x00 |
| 10-17 | 8 | SUID | with 0x00: the unit the WUID names (assigned system, nonzero Unit ID) |
| 18-24 | 7 | SGID | with 0x00: the group homed in another system the unit is affiliated to at the site serving it, from that site's host group report; all zero for none, otherwise an assigned system and a nonzero Group ID |

**Roaming WUID ranges, ROAM_HOST_WUID_RANGES (0x17)** (FNE to its own host; never crosses an FNE link). The
FNE's system WUID pool and the roaming WUID pool each roaming site host logged in to it stated at login,
sorted, joined where they overlap or adjoin, and limited to the lowest 16; a host never inhibits an address
in them automatically. Each message replaces the ranges sent before; a count of 0 withdraws them. The host
keeps them only for the login they arrived on. A malformed message (a length other than 7 + 6 x count, a
count above 16, an unknown version, or any range that is not 1 <= first <= last <= 16777211) is dropped
whole and changes nothing.

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version negotiated for the link, hop count 8, transaction ID 0 (unsolicited) |
| 6 | 1 | Range count | 0-16 |
| 7 + 6n | 3 | First WUID | first WUID of range n, 1-16777211 |
| 10 + 6n | 3 | Last WUID | last WUID of range n, first WUID-16777211 (16777212-16777215 are reserved addresses) |

Example, the system pool 9000000-9000010 and a site pool 9100000-9100010:
`01 08 00 00 00 00 02 89 54 40 89 54 4A 8A DA E0 8A DA EA`.

**General response, ROAM_GEN_RSP (0x7F),** 8 octets, toward the sender of an unsupported request:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, and in octets 2-5 the transaction ID of the rejected request, echoed (a version-reject response carries hop count 8) |
| 6 | 1 | Rejected Sub-function | the sub-function of the request that is rejected; not range-checked |
| 7 | 1 | Result | mobility result code, 0x1C GEN_PROC_UNSUPPORTED when sent; not range-checked |

**Mobility enumerations.** Result codes (octet 14 of 0x01, 0x03, 0x05 and 0x07, octet 13 of 0x09, 0x0B, 0x0D
and 0x0F, octet 9 of 0x15, octet 7 of 0x7F):

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | SUCCESS | success |
| 0x18 | MME_SU_REG_DISALLOWED | the serving system is not permitted to serve the unit, the home's RID ACL entry for the unit is disabled, or the unit or serving RFSS has a WACN ID in BEE00 - BEEFF |
| 0x1A | MME_SG_REG_DISALLOWED | the serving system is not authorized for the group, or the group or serving RFSS has a WACN ID in BEE00 - BEEFF |
| 0x1B | MME_MUST_CONFIRM_SU_PRESENCE | the home requires a confirmed presence (Presence 1) |
| 0x1C | GEN_PROC_UNSUPPORTED | procedure not supported |
| 0x21 | MME_SG_UNKNOWN | the group is not homed at the home, or is of no interest at the serving system |
| 0x22 | MME_SU_UNKNOWN | the unit is unknown at the home (also Not Found) |
| 0x2F | MME_SU_AUTHEN_REQUIRED | unit authentication required |
| 0x57 | MME_OBJ_NOT_REG_AT_SERV | the object is not registered at the named serving RFSS |
| 0xE0 | DVM_RETRY_LATER | DVM-local, not a TIA-102 value: the FNE is inside its start-up WUID hold-off and cannot assign a new system WUID yet (ROAM_SERVING_REG_RSP from an FNE to its own site host only) |

0xE0 lies in $87-$FE, where TIA-102.BACA-B (Tables 24 and 57, and Annex A) assigns no condition code (its
highest codes before 0xFF GEN_MANUF_DISCRETION are the PDE codes 0x82-0x86). It never crosses a link
between FNEs: an FNE sends it only on a host link that negotiated system WUIDs, and drops any response
carrying it, from any link, without relaying it or closing the transaction (which then times out at the
originator as before).

Group status (octet 13 of 0x11 and 0x13):

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | REGISTERING | the FNE's Serving Registration of the group is unanswered |
| 0x01 | REGISTERED | the group home accepted; the group service profile is valid |
| 0x02 | UNREACHABLE | no answer or no link toward the group home, or the registration lapsed; the FNE retries no sooner than RetryTime |
| 0x03 | DISALLOWED | the group home answered MME_SG_REG_DISALLOWED |
| 0x04 | UNKNOWN | the group home answered MME_SG_UNKNOWN |
| 0x05 | UNSUPPORTED | the group home, or a link toward it, has no group mobility |
| 0x06 | HOME_DEREGISTERED | the group home deregistered the group |
| 0x07 | REJECTED | the FNE did not take the report (a group of this system, or an invalid group or unit) |

Presence, qualifier, query type, access and interested are listed with their octets above; the values are
also given in the paragraph on presence at the head of this section.

**Unit call control, 0x40-0x47.** Every message starts with the same 32 octets. A call is named by its Call
ID together with the originating RFSS. A decoder requires an assigned originating RFSS (the RFSS ID has no
range check) and assigned calling and called units with nonzero Unit IDs; unlike group call control it does
not require a nonzero Segment ID or Call ID.

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0 | 1 | Version | 1 |
| 1 | 1 | Hop Count | as in the common header |
| 2-5 | 4 | Segment ID | hop segment, chosen by the sender of the segment's CALL_SETUP |
| 6-9 | 4 | Call ID | chosen by the calling serving RFSS |
| 10-15 | 6 | Originating RFSS | the calling serving RFSS (WACN ID 10-12, System ID 13-14, RFSS ID 15) |
| 16-23 | 8 | Calling SUID | the calling unit |
| 24-31 | 8 | Called SUID | the called unit |

ROAM_CALL_SETUP (0x40), 37 octets, toward the called side:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-31 | 32 | Call identity | as above |
| 32 | 1 | Target Role | role asked of the receiver: 0-3 (below); any other value is rejected |
| 33 | 1 | Flags | setup flags (below); a reserved bit set is rejected |
| 34 | 1 | Priority | unit-to-unit priority 1-10; 0 is not stated; above 10 is rejected |
| 35 | 1 | Service Options | P25 service options of the call request; carried unchanged, any value is accepted |
| 36 | 1 | Initial Transmitter | 0 not chosen, 1 calling, 2 called; 3 and above is rejected |

ROAM_CALL_PROGRESS (0x41), 33 octets, toward the calling side:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-31 | 32 | Call identity | as above |
| 32 | 1 | Progress | 0 unspecified, 1 ringing, 2 no RF at the called serving; an undefined value above 2 is read as 0 (informational) and the encoder refuses it |

ROAM_CALL_RESULT (0x43), 35 octets, toward the calling side:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-31 | 32 | Call identity | as above |
| 32 | 1 | Result | call result code (below); a code not in the table, including 0x50, is rejected |
| 33 | 1 | Flags | result flags (below); a reserved bit set is rejected |
| 34 | 1 | Initial Transmitter | 0, 1 or 2 as in the setup; with result 0x00 it must be 1 or 2 |

With any result other than 0x00 the flags and the initial transmitter must both be 0, otherwise the
message is rejected.

ROAM_CALL_CONFIRM (0x44), 33 octets, toward the called side:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-31 | 32 | Call identity | as above |
| 32 | 1 | Flags | confirm flags (below); a reserved bit set is rejected |

ROAM_CALL_RELEASE (0x46), 34 octets, either direction:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-31 | 32 | Call identity | as above |
| 32 | 1 | Direction | 0 from the calling side toward the called side, 1 from the called side toward the calling side; any other value is rejected |
| 33 | 1 | Reason | release reason 0-6 (below); an undefined value above 6 is read as 0 (informational) and the encoder refuses it |

ROAM_CALL_RELEASE_ACK (0x47), 34 octets, answers 0x46 at one hop: the octets of the release as received,
with the same checks. It is sent back on the link the release came in on, for every copy, and for a
release that names no call held. The sender of the release stops retransmitting when octets 2-33 match
on that link; octets 0-1 are not compared.

A failed ROAM_CALL_RESULT is acknowledged at one hop with a ROAM_CALL_CONFIRM whose call identity names
the same segment and whose flags are 0. The sender of the failure stops retransmitting when octets 2-31
match on that link.

| Bit Mask | Name | Description |
|----------|------|-------------|
| `0x80` | `ROAM_CALL_FLAG_DIRECT` | setup flags: the calling side prefers a direct call, clear prefers an availability check |
| `0x40` | `ROAM_CALL_FLAG_FULL_DUPLEX` | setup and result flags: full duplex, clear is half duplex |
| `0x20` | `ROAM_CALL_FLAG_PROTECTED` | setup and result flags: protected (encrypted) audio |
| `0x10` | `ROAM_CALL_FLAG_EMERGENCY` | setup flags: emergency call |
| `0x08` | `ROAM_CALL_FLAG_IN_CALL_ROAMING` | setup flags: the setup moves an established call to a new serving RFSS |
| `0x07` | (reserved) | setup flags: zero on transmit, message rejected if set |
| `0x80` | `ROAM_CALL_FLAG_RF_AVAILABLE` | result and confirm flags: an RF resource is available |
| `0x1F` | (reserved) | result flags: zero on transmit, message rejected if set |
| `0x7F` | (reserved) | confirm flags: zero on transmit, message rejected if set |

Result flags use bits 7 (RF available), 6 (full duplex) and 5 (protected); a setup uses bits 7 to 3 as
listed. A host carries unit-to-unit calls half duplex only: it never sets bit 6 in a setup or result, and
a setup or result it receives with bit 6 set is carried half duplex (logged), so its confirm and its
answer never state full duplex. An FNE called home sets bit 6 in a result only when the setup asked for
full duplex and the called unit's u-dup is full. The `0x80` of a setup is `ROAM_CALL_FLAG_DIRECT` and the `0x80` of a result or confirm is
`ROAM_CALL_FLAG_RF_AVAILABLE`.

Call enumerations. Target Role (CALL_SETUP octet 32):

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | CALLING_SERVING | host to its FNE: complete the calling serving RFSS |
| 0x01 | CALLING_HOME | home of the calling unit |
| 0x02 | CALLED_HOME | home of the called unit |
| 0x03 | CALLED_SERVING | serving RFSS of the called unit (the FNE, then its host) |

Progress (CALL_PROGRESS octet 32):

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | UNSPECIFIED | the call progresses in a way not stated (also an undefined value) |
| 0x01 | RINGING | the called unit is alerted |
| 0x02 | NO_RF_AT_CALLED_SERV | RF is temporarily unavailable at the called site (the provisional VCE_NO_RF_AT_CALLED_SERV) |

Initial Transmitter (CALL_SETUP octet 36, CALL_RESULT octet 34):

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | NONE | not chosen yet |
| 0x01 | CALLING | the calling unit transmits first |
| 0x02 | CALLED | the called unit transmits first |

Release Direction (CALL_RELEASE octet 32):

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | TOWARD_CALLED | from the calling side toward the called side |
| 0x01 | TOWARD_CALLING | from the called side toward the calling side |

Release Reason (CALL_RELEASE octet 33):

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | NORMAL | a party ended the call (also an undefined value) |
| 0x01 | CANCEL | the calling side cancelled the setup |
| 0x02 | HANG_TIME | Tu2uhangtime expired at the called home |
| 0x03 | NO_RESPONSE | a neighbour did not answer in time |
| 0x04 | LINK_DOWN | connectivity to a neighbour was lost |
| 0x05 | POLICY | released by local policy |
| 0x06 | ROAMED | a party left the serving RFSS the call used |

Call Result (CALL_RESULT octet 32); only these are valid in a result:

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | SUCCESS | success |
| 0x0A | VCE_NO_RTP | no media resource |
| 0x0B | VCE_NO_RF | RF not available within a reasonable time at the called site |
| 0x0C | VCE_VOCODER_MODES_UNACCEPTED | no offered vocoder mode accepted |
| 0x13 | VCE_CALLING_SU_INHIBITED | calling unit radio inhibited |
| 0x14 | VCE_CALLING_SU_NOT_REG | calling unit not registered by the calling serving RFSS |
| 0x15 | VCE_CALLED_SU_NOT_REG | called unit not registered |
| 0x16 | VCE_CALLING_SU_NOT_AUTHOR | calling unit not authorized to make this call |
| 0x17 | VCE_CALLED_SU_NOT_AUTHOR | called unit not authorized to receive this call |
| 0x1C | GEN_PROC_UNSUPPORTED | procedure (or role) not supported |
| 0x1D | VCE_CALLED_SU_INHIBITED | called unit radio inhibited |
| 0x1E | VCE_CALLING_SU_UNKNOWN | calling SUID not known to its home |
| 0x1F | VCE_CALLED_SU_UNKNOWN | called SUID not known to its home |
| 0x20 | VCE_CALLED_HOME_UNKNOWN | called home RFSS unknown or unreachable |
| 0x23 | VCE_SU_NOT_REG_BY_CALLED_SERV | called serving RFSS has not registered the called unit |
| 0x28 | VCE_COLLIDING_CALL | colliding call in the opposite direction lost |
| 0x29 | VCE_CALLED_SU_BUSY | called unit busy or not responding |
| 0x2A | VCE_CALLED_SU_REFUSE_CALL | called unit refused the call |
| 0x2B | VCE_CANNOT_PROTECT_AUDIO | called unit cannot take protected audio |
| 0x2C | VCE_CANNOT_UNPROTECT_AUDIO | called unit cannot take clear audio |
| 0x50 | VCE_NO_RF_AT_CALLED_SERV | provisional: sent as CALL_PROGRESS 2, never as a result; a CALL_RESULT carrying it is rejected |

**Group call control, 0x50-0x5B.** Every message starts with the same 23 octets. A decoder requires a
nonzero Segment ID and Call ID, an assigned SGID with a nonzero Group ID, and an assigned serving RFSS
(RFSS ID not range checked). The serving RFSS is the one at the far end of the segment from the group home.

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0 | 1 | Version | 1 |
| 1 | 1 | Hop Count | as in the common header |
| 2-5 | 4 | Segment ID | chosen by the sender of the segment's GRP_CALL_SETUP; nonzero |
| 6-9 | 4 | Call ID | chosen by the RFSS that originated the call; nonzero |
| 10-16 | 7 | SGID | the group of the call (WACN ID 10-12, System ID 13-14, Group ID 15-16) |
| 17-22 | 6 | Serving RFSS | serving RFSS at the far end of the segment (WACN ID 17-19, System ID 20-21, RFSS ID 22) |

ROAM_GRP_CALL_SETUP (0x50), 31 octets, serving to group home or group home to serving:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-22 | 23 | Group call identity | as above |
| 23-28 | 6 | Originating RFSS | RFSS that originated the call; assigned identity |
| 29 | 1 | Flags | setup flags (below); a reserved bit set is rejected |
| 30 | 1 | Service Options | group service options (below); a reserved bit set is rejected |

ROAM_GRP_CALL_RESULT (0x51), 31 octets, answers 0x50 (the confirmed flag is set only on a link with the
confirmed group call procedures):

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-22 | 23 | Group call identity | as above |
| 23-28 | 6 | Originating RFSS | RFSS that originated the call; assigned identity |
| 29 | 1 | Result | group call result code (below); a code not in the table is rejected |
| 30 | 1 | Flags | result flags (below); a reserved bit set is rejected, and with a result other than 0x00 the flags must be 0 |

ROAM_GRP_PTT_REQUEST (0x52, serving to group home, 36 octets), ROAM_GRP_PTT_GRANT (0x53, group home to
serving, 35), ROAM_GRP_PTT_START (0x54, group home to the other servings, 36), ROAM_GRP_PTT_DENY (0x55,
group home to serving, 36), ROAM_GRP_PTT_END (0x56, either direction, 35) and ROAM_GRP_PTT_WAIT (0x57,
group home to serving, 35, same checks as 0x53):

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-22 | 23 | Group call identity | as above |
| 23-30 | 8 | Talker SUID | the talker (WACN ID 23-25, System ID 26-27, Unit ID 28-30); assigned with a nonzero Unit ID, except that 0x54 and 0x56 may carry all eight octets zero when the talker is not known |
| 31-34 | 4 | Stream ID | stream ID that the talk spurt's voice carries; nonzero |
| 35 | 1 | Service Options (0x52, 0x54) or Reason (0x55) | 0x52 and 0x54: group service options (below), a reserved bit set is rejected. 0x55: floor denial reason 0-5 (below), an undefined value above 5 is read as 0 and the encoder refuses it. 0x53, 0x56 and 0x57 have no octet 35 |

ROAM_GRP_CALL_RELEASE (0x58), 25 octets, either direction:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-22 | 23 | Group call identity | as above |
| 23 | 1 | Scope | 0 only the named segment ends, 1 the group home releases the whole call; any other value is rejected |
| 24 | 1 | Reason | group call release reason 0-5 (below); an undefined value above 5 is read as 0 (informational) and the encoder refuses it |

ROAM_GRP_CALL_RELEASE_ACK (0x59), 25 octets, answers 0x58 at one hop: the octets of the release as
received, with the same checks. It is sent back on the link the release came in on, for every copy, and
for a release that names no segment held. The sender of the release stops retransmitting when octets
2-24 match on that link; octets 0-1 are not compared.

ROAM_GRP_CALL_MODIFY (0x5A), 32 octets, serving to group home, and ROAM_GRP_CALL_MODIFY_ACK (0x5B), 32
octets, answers 0x5A at one hop with the octets of the modification as received (acknowledged and
retransmitted exactly as 0x58 and 0x59):

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-22 | 23 | Group call identity | as above |
| 23-28 | 6 | Originating RFSS | RFSS that originated the call; assigned identity |
| 29 | 1 | Flags | modification flags (below); only `0x40` is defined, any other bit set is rejected |
| 30-31 | 2 | Sequence | big-endian, incremented by the serving for each change on the segment; the group home applies a modification only when the sequence is newer (16-bit serial comparison) |

ROAM_GRP_HOST_RF_STATUS (0x5C), 7 octets, host to its FNE:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0 | 1 | Version | 1 |
| 1 | 1 | Hop Count | 8; not checked |
| 2-5 | 4 | Reserved | zero; not checked |
| 6 | 1 | Flags | `0x80` the host can grant a voice channel; any other bit set is rejected. A dedicated control channel sets it while its pool has a free voice channel; a control channel host that also carries voice sets it only while its RF channel also carries no RF or network traffic |

ROAM_GRP_HOST_FLOOR_WAIT (0x5D), 21 octets, FNE to the host that sent a group grant request:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Header | version 1, hop count, octets 2-5 zero (not checked) |
| 6-12 | 7 | SGID | the group (WACN ID 6-8, System ID 9-10, Group ID 11-12); assigned, nonzero Group ID. A group of the host's own system is a talkgroup its FNE holds as the group home: the request was a plain group grant request, and the host airs the queued response on that talkgroup |
| 13-20 | 8 | Talker SUID | the requester by full SUID (WACN ID 13-15, System ID 16-17, Unit ID 18-20); assigned, nonzero Unit ID. An own unit is named by the host's system, a roamer by its home identity (aired by its WUID) |

| Bit Mask | Name | Description |
|----------|------|-------------|
| `0x80` | `ROAM_GRP_CALL_FLAG_CONFIRMED` | setup flags: confirmed group call (from g-ccsetupT). Over a link with the confirmed procedures it is clear in a setup for an emergency talk spurt that starts the call, which is then unconfirmed (from a serving, or from the group home for every serving); over a link without them it follows g-ccsetupT as before. Result flags: the serving runs the confirmed procedures for this call, sent only on a link with them |
| `0x40` | `ROAM_GRP_CALL_FLAG_RF_AVAILABLE` | setup, result and modification flags: an RF resource is available at the serving RFSS |
| `0x3F` | (reserved) | setup flags: zero on transmit, message rejected if set |
| `0x20` | `ROAM_GRP_CALL_FLAG_PROTECTED` | result flags: the call carries protected audio |
| `0x1F` | (reserved) | result flags: zero on transmit, message rejected if set |
| `0xBF` | (reserved) | modification flags: zero on transmit, message rejected if set |
| `0x80` | `ROAM_GRP_SVC_EMERGENCY` | service options: emergency |
| `0x40` | `ROAM_GRP_SVC_PROTECTED` | service options: protected audio |
| `0x38` | (reserved) | service options (duplex, mode and reserved bits): zero on transmit, message rejected if set |
| `0x07` | `ROAM_GRP_SVC_PRIORITY_MASK` | service options: priority level 0-7 |

Group call enumerations. Group Call Result (GRP_CALL_RESULT octet 29); only these are valid:

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | SUCCESS | segment established |
| 0x0A | VCE_NO_RTP | no media resource |
| 0x19 | VCE_SG_NOT_REG | the serving RFSS is not registered for the SGID |
| 0x1C | GEN_PROC_UNSUPPORTED | procedure not supported |
| 0x21 | VCE_SG_UNKNOWN | unknown target group |
| 0x28 | VCE_COLLIDING_CALL | colliding setup in the opposite direction lost |
| 0x2B | VCE_CANNOT_PROTECT_AUDIO | the group does not take protected audio |
| 0x2C | VCE_CANNOT_UNPROTECT_AUDIO | the group does not take clear audio |

PTT Deny Reason (GRP_PTT_DENY octet 35):

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | UNSPECIFIED | the floor is denied for a reason not stated (also an undefined value) |
| 0x01 | BUSY | another talker holds the floor and may not be interrupted |
| 0x02 | PROTECTION | the protected state of the talk spurt is not allowed (g-sec) |
| 0x03 | NOT_ALLOWED | the group service profile does not allow the talk spurt |
| 0x04 | NO_SEGMENT | no established segment for the request |
| 0x05 | PREEMPTED | a talker of higher precedence took the floor |

Release Scope (GRP_CALL_RELEASE octet 23):

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | SEGMENT | only the named segment ends |
| 0x01 | CALL | the group home releases the whole call |

Group Release Reason (GRP_CALL_RELEASE octet 24):

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | NORMAL | ended normally (also an undefined value) |
| 0x01 | HANG_TIME | Tgchhangtime expired at the group home |
| 0x02 | NO_RESPONSE | a neighbour did not answer in time |
| 0x03 | LINK_DOWN | connectivity to a neighbour was lost |
| 0x04 | DEREGISTERED | the serving RFSS is no longer registered for the group |
| 0x05 | NO_MEMBERS | the serving RFSS holds no affiliation to the group |

**Supplementary data, 0x60-0x67.** ROAM_SD_REQ (0x60, toward the destination), ROAM_SD_RSP (0x61, toward
the source) and ROAM_SD_SRSP (0x63, destination home to the destination servings) share one layout of 49
octets followed by 0-11 parameter octets (at most 60 octets). A decoder needs at least 49 octets, reads the
parameter count at octet 48 (at most 11) and requires a length of exactly 49 plus that count. The tag
RFSS must be an assigned identity, the source an assigned unit with a nonzero Unit ID, the function one of
the 14 below, and the destination addressable by that function (a group for 0x01, 0x02, 0x03, 0x05 and
0x07; a unit for every function except 0x01, 0x02 and 0x03).

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0 | 1 | Version | 1 |
| 1 | 1 | Hop Count | as in the common header |
| 2-5 | 4 | Transaction ID | hop transaction ID, chosen by the sender of the hop's request |
| 6-9 | 4 | SD Tag Sequence | sequence number chosen by the calling serving RFSS |
| 10-15 | 6 | SD Tag RFSS | the calling serving RFSS (WACN ID 10-12, System ID 13-14, RFSS ID 15); with the sequence it identifies the SD transaction |
| 16-23 | 8 | Source SUID | the source unit |
| 24 | 1 | Destination Flags | bit 7 (`0x80`, `ROAM_SD_DEST_GROUP`) the destination is a group, clear a unit; bits 6-0 are reserved, rejected if set |
| 25-32 | 8 | Destination | a unit: SUID (WACN ID 25-27, System ID 28-29, Unit ID 30-32). A group: WACN ID 25-27, System ID 28-29, octet 30 reserved (zero on transmit, rejected if set), Group ID 31-32, assigned and nonzero |
| 33-39 | 7 | Affiliated Group | SGID of the group the source is affiliated to; all zero when it is not (otherwise assigned with a nonzero Group ID) |
| 40 | 1 | Function | supplementary data function 0x01-0x0E (below); any other value is rejected |
| 41 | 1 | Target Role (0x60) or Result (0x61, 0x63) | 0x60: role asked of the receiver, 0-3 (below), any other value is rejected. 0x61, 0x63: SD result code (below); a code not in the table is rejected |
| 42-47 | 6 | Destination Serving RFSS | 0x60: all six octets zero, or an assigned identity (WACN ID 42-44, System ID 45-46, RFSS ID 47); by convention the destination serving RFSS a group-addressed request with Target Role 3 is sent to, and the codec does not tie it to the role or the destination type. 0x61 and 0x63: all six octets must be zero, otherwise rejected |
| 48 | 1 | Parameter Count | number of parameter octets, 0-11 |
| 49-59 | 0-11 | Parameters | parameter octets, copied unchanged at every hop and not interpreted by the codec; the count must suit the function (below) |

Parameter count by function. A request is rejected when its count is not listed. A response with result
0x00 must carry the listed response count; a response with any other result carries 0.

| Function | Request octets | Response octets (result 0x00) |
|----------|----------------|-------------------------------|
| 0x01 EMERG_ALARM | 0 or 2 (special information 1 and 2) | 0 |
| 0x02, 0x03, 0x04, 0x09, 0x0A, 0x0B, 0x0C, 0x0E | 0 | 0 |
| 0x05 SHORT_MESSAGE, 0x07 STATUS_UPDATE | 2 | 0 |
| 0x06 STATUS_QUERY | 0 | 2 |
| 0x08 RADIO_UNIT_MONITOR | 1 (legacy), 2 or 11 (enhanced) | 0 |
| 0x0D INDIV_REGROUP | 6 (fully qualified dynamic talkgroup) | 6 |

ROAM_SD_INTEREST_REG (0x64) and ROAM_SD_INTEREST_DEREG (0x66), 19 octets, serving to group home:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, transaction ID |
| 6-12 | 7 | SGID | the group the interest is in; assigned with a nonzero Group ID |
| 13-18 | 6 | Serving RFSS | the serving RFSS that expresses the interest; assigned identity |

ROAM_SD_INTEREST_REG_RSP (0x65), 24 octets, and ROAM_SD_INTEREST_DEREG_RSP (0x67), 20 octets, group home to
serving:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | version, hop count, transaction ID of the request |
| 6-12 | 7 | SGID | the group |
| 13-18 | 6 | Serving RFSS | the serving RFSS of the request |
| 19 | 1 | Result | interest result code (below) |
| 20-23 | 4 | Expires | 0x65 only: registration lifetime in seconds; nonzero with result 0x00, zero with any other result |

Interest results are checked by message. For 0x65 the valid results are 0x00 and, with Expires 0, 0x1C,
0x2D and 0x2E. For 0x67 they are 0x00, 0x1C and 0x57.

Supplementary data enumerations. Function (SD octet 40), named by the BACD function:

| Code | Name | Purpose |
|------|------|---------|
| 0x01 | EMERG_ALARM | e-alarm, Emergency Alarm (mobile unit to group) |
| 0x02 | EMERG_ALARM_CANCEL | e-acan, Emergency Alarm Cancel (unit to group) |
| 0x03 | GROUP_EMERG_CANCEL | e-gcan, Group Emergency Cancel (unit to group) |
| 0x04 | CALL_ALERT | c-alert, Call Alert (unit to unit) |
| 0x05 | SHORT_MESSAGE | msg, Short Message (unit to unit, or mobile unit to group) |
| 0x06 | STATUS_QUERY | s-qry, Status Query (unit to mobile unit) |
| 0x07 | STATUS_UPDATE | s-up, Status Update (mobile unit to unit or to group) |
| 0x08 | RADIO_UNIT_MONITOR | r-um, Radio Unit Monitor |
| 0x09 | RADIO_CHECK | r-chk, Radio Check |
| 0x0A | RADIO_DETACH | r-det, Radio Detach |
| 0x0B | RADIO_INHIBIT | r-inh, Radio Inhibit |
| 0x0C | RADIO_UNINHIBIT | r-uinh, Radio Un-inhibit |
| 0x0D | INDIV_REGROUP | i-rgrp, Individual Regroup |
| 0x0E | INDIV_REGROUP_CANCEL | i-rcan, Individual Regroup Cancel |

Target Role (SD_REQ octet 41):

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | CALLING_SERVING | host to its FNE: complete the calling serving RFSS |
| 0x01 | CALLING_HOME | home of the source unit |
| 0x02 | CALLED_HOME | home of the destination unit or group |
| 0x03 | CALLED_SERVING | serving RFSS of the destination (the FNE, then its hosts) |

SD Result (SD_RSP and SD_SRSP octet 41); only these are valid. Results 0x00, 0x77 and 0x78 travel inside an
SD response; every other code is a hop-level rejection carried in the same message:

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | SUCCESS | success |
| 0x13 | SDE_CALLING_INHIBITED | calling unit radio inhibited |
| 0x14 | SDE_CALLING_NR | calling unit not registered with its home |
| 0x15 | SDE_CALLED_NR | called unit not registered |
| 0x16 | SDE_CALLING_NOT_AUTH | calling unit not authorized for supplementary data |
| 0x17 | SDE_CALLED_NOT_AUTH | called unit not authorized for supplementary data |
| 0x1D | SDE_CALLED_INHIBITED | called unit radio inhibited |
| 0x1E | SDE_CALLING_UNKNOWN | calling unit unknown to its home |
| 0x1F | SDE_CALLED_UNKNOWN | called unit or General FNE address unknown |
| 0x20 | SDE_HOME_RFSS_UNKNOWN | home of the called unit, group or General FNE unknown |
| 0x21 | SDE_GROUP_UNKNOWN | group unknown at its home, or not registered at the serving |
| 0x23 | SDE_SU_NR_AT_SERVING | serving RFSS has not registered the called unit |
| 0x70 | SDE_REQUEST_UNKNOWN | response matches no request |
| 0x71 | SDE_OBSOLETE_UNKNOWN_ROLE | obsolete; accepted |
| 0x72 | SDE_OBSOLETE_GROUP_UNKNOWN | obsolete (use 0x21); accepted |
| 0x73 | SDE_OBSOLETE_CALLED_UNKNOWN | obsolete (use 0x1F); accepted |
| 0x74 | SDE_NULL_TARGET | no destination serving RFSS has interest |
| 0x75 | SDE_TRANSPORT_FAILURE | no destination serving RFSS took the request |
| 0x76 | SDE_PREVIOUS_RESPONDER | another destination serving RFSS already responded |
| 0x77 | SDE_RESPONSE_TIMEOUT | no response within SD_CalledHome_Timeout |
| 0x78 | SDE_UNSUCCESSFUL_FWD | no endpoint at the destination serving responded |
| 0x79 | SDE_DOWNSTREAM_TIMEOUT | timeout or local-policy failure toward a downstream RFSS |

Interest Result (SD_INTEREST_REG_RSP and SD_INTEREST_DEREG_RSP octet 19):

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | SUCCESS | registered or deregistered |
| 0x1C | GEN_PROC_UNSUPPORTED | procedure not supported |
| 0x2D | MME_OBJECT_UNKNOWN | the group is not homed at the receiving RFSS |
| 0x2E | MME_OBJECT_REG_DISALLOWED | the group home disallows the registration |
| 0x57 | MME_OBJ_NOT_REG_AT_SERV | no interest from the named serving RFSS is registered |

**ISSI gateway, 0x20-0x24.** These messages travel only between a home FNE and an ISSI gateway it
admitted (see "ISSI gateway set" in `docs/P25 Roaming Registration.md`). Octets 0-5 are the common header,
written with Transaction ID 0 and Hop Count 8; the messages cover one hop and are never relayed, and
neither field is read. A home FNE drops all three from a peer that is not an admitted gateway, and drops a
ROAM_ISGW_ROLE from a gateway; a gateway drops all three on every link except its home link while the home
admits it, and drops a ROAM_ISGW_STATUS from its home. A malformed message is dropped with a rate-limited
warning and never answered.

ROAM_ISGW_ROLE (0x20, 11 octets), the role the home gives a gateway for an election epoch:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | |
| 6 | 1 | Role | 0 STANDBY (logged in, serves nothing) or 1 ACTIVE (the one gateway that serves the remote systems); another value is rejected |
| 7-10 | 4 | Epoch | election epoch the role holds for, 1 - 0xFFFFFFFF; 0 is rejected |

ROAM_ISGW_STATUS (0x22, 12 octets), the gateway's readiness and the role it holds, sent when the home
admits it, on every change, and in answer to every ROAM_ISGW_ROLE:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | |
| 6 | 1 | Flags | bit 7 (`0x80`, `ROAM_ISGW_READY`) the gateway is ready to serve; bits 6-0 are written 0 and ignored on receive, the one ROAMING field whose reserved bits are not rejected, so that a later build may define them |
| 7 | 1 | Role Held | 0 STANDBY or 1 ACTIVE; another value is rejected |
| 8-11 | 4 | Epoch Held | epoch of the last role the gateway took; 0 only with STANDBY, before the gateway has taken a role on this login (an ACTIVE status with epoch 0 is rejected) |

ROAM_ISGW_ENVELOPE (0x24, 22 - 144 octets), one ROAMING message for one remote ISSI system:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-5 | 6 | Common header | |
| 6-9 | 4 | Epoch | epoch the sender holds; 0 is rejected |
| 10-12 | 3 | Remote WACN ID | WACN ID of the remote system the message concerns; an unassigned value or one in BEE00 - BEEFF is rejected |
| 13-14 | 2 | Remote System ID | System ID of the remote system; an unassigned value is rejected |
| 15 | 1 | Carried Sub-Function | ROAMING sub-function of the carried message; 0x20, 0x22 and 0x24 are rejected (an envelope never carries another, nor a role or status) |
| 16- | 6 - 128 | Carried Message | the complete ROAMING message, from its own octet 0, with its own version, hop count and transaction ID; copied as received and checked by its own decoder where it is handled (`ROAM_ISGW_INNER_MAX_LEN` is an engineering bound above every ROAMING message) |

The epoch fences a gateway that lost the active role but may still be sending. The home starts at epoch 1
whenever it starts and advances it by one, skipping 0, on every change of the active gateway, including to
none. A gateway starts every login at epoch 0 and takes the epoch of each ROAM_ISGW_ROLE, ignoring (but
answering with its status) one whose epoch is older than the one it holds in serial number order: older
when it differs and the held epoch minus it, modulo 2^32, is below 2^31. A gateway takes ACTIVE only while
it is ready; offered it when not ready, it holds STANDBY at that epoch, which the home reads as a refusal.
The home accepts an envelope only from the gateway that has confirmed the active role at the current epoch,
only at that epoch, and only for a remote system that gateway offered at login. The gateway sends one only
while it holds ACTIVE and is ready, at the epoch it holds, for a remote system it serves, and accepts one
only at exactly the epoch it holds and for a system it serves. A gateway that loses its home link holds
STANDBY at once. Example messages, from the codec's exact-byte tests:

- ROAM_ISGW_ROLE ACTIVE, epoch 0x01020304: `01 08 00 00 00 00 01 01 02 03 04`
- ROAM_ISGW_STATUS ready, ACTIVE, epoch 42: `01 08 00 00 00 00 80 01 00 00 00 2A`
- ROAM_ISGW_ENVELOPE at epoch 7 for `$DEE00.$13B`, carrying a 15-octet message of sub-function 0x06:
  `01 08 00 00 00 00 00 00 00 07 0D EE 00 01 3B 06` followed by the carried message
  `01 08 00 00 00 2A 10 11 12 13 14 15 16 17 18`

**Home identity in the P25 traffic header.** Two control byte flags (offset 14) name a party by its
home identity: `NET_CTRL_SRC_SUID` (`0x04`) for the source and `NET_CTRL_DST_SUID` (`0x02`) for the
destination (a unit of another system, or a group homed in another system). While either is set, the
header System ID (bytes 11-12) and WACN ID (bytes 16-18) are that party's home system, and the source
(bytes 5-7) or destination (bytes 8-10) is its home Unit ID or Group ID. The header holds one system, so
a frame names at most one party of another system. With both flags clear the header is unchanged. A
PDU header carries no control byte and is never flagged. On a grant denial TDU (`NET_CTRL_GRANT_DEMAND |
NET_CTRL_GRANT_DENIAL`) for a group homed elsewhere, header byte 13 carries the group home's floor
denial reason (1 busy, 2 protection, 3 not allowed, 4 no segment, 5 preempted; 0 for any other
denial). Older hosts never read byte 13; it stays reserved on every other frame, including a denial on a
group of the FNE's own system.

Both flags are reserved and must be zero unless P25 roaming capability was established: the FNE's
RPTC ACK carried the P25 roaming capability bit (the host need not have offered roaming itself). A host
logged in to a master that did not answer capable (an older FNE), or not logged in, ignores both flags:
it judges the frame as an older host does, running the RID and talkgroup access checks and reading the
header WACN ID and System ID as this site's. A frame still in flight when the link drops or the host
logs in again is judged the same way. An FNE drops a flagged frame unless P25 roaming is enabled and the
named party is accepted from the sending peer (a site that negotiated P25 roaming, a voice channel it
announced, or an FNE link to another system); the drop warning is logged once per peer per minute with
the count of warnings suppressed since.

A standard peer that logs in without `p25HomeIdentity` and with an RPTC `software` identifier starting
`BRIDGE_R` or `PATCH_R` (every `dvmbridge` and `dvmpatch` build) is served P25 group voice of a talker
named by home identity in local form instead of not at all: in the copy of an LDU1, LDU2, TDU or TDULC
written to that peer, the source becomes `WUID_FNE` (`$FFFFFC`), `NET_CTRL_SRC_SUID` is cleared, the
header System ID and WACN ID become the FNE's own, and for an LDU1 with a standard MFId the link control
source in voice frame 5 and the RS (24,12,13) parity in voice frames 6-8 are rewritten to match. A frame
with `NET_CTRL_DST_SUID` or `NET_CTRL_U2U` set, and every TSDU, is left flagged and so is still not sent
to such a peer. SysView decodes both flags itself and shows a flagged party by its full identity.

**Home identity in `GRANT_REQ` and `GRANT_REL`.** Bytes 4-6 and 7-8 carry a WACN ID and System ID;
zero means the receiver's own system, which is what a request for an own unit carries. Byte 19 holds
the slot, the unit-to-unit flag (`0x80`) and two party flags:

| Byte 19 flag | Name | Meaning |
|------|------|---------|
| `0x40` | `ROAM_GRANT_REQ_DST` | Bytes 4-8 name the destination's system: without the unit-to-unit flag the destination (bytes 15-17) is a 16-bit Group ID of that system (P25 only). |
| `0x20` | `ROAM_GRANT_REQ_SRC_OWN` | Set only with `0x40`: the source is a unit of the requesting system; without it the source is a unit of the system in bytes 4-8. |

Without a party flag, non-zero bytes 4-8 name the source's home system: a host sends this for a
roamer's group voice request on a talkgroup of this system, with the roamer's home Unit ID in bytes
11-13. A host asks for a group homed in another system with `0x40` (and `0x20` for an own unit) and the
group's home in bytes 4-8 (see `docs/P25 Roaming Registration.md`).
Bytes 4-8 and both party flags are reserved and must be zero unless P25 roaming was negotiated on the
link. An FNE drops a request whose party flags appear without bytes 4-8, whose `0x20` appears alone, that
names another system for a non-P25 mode, or that names another system when P25 roaming is not enabled
or not negotiated on the link; the warnings for the party flag and link cases are logged once per peer
per minute with the count of warnings suppressed since.
A unit-to-unit request naming another system is not granted; such calls use unit call control. Bytes
4-8 naming the FNE's own system are treated as zero. A `GRANT_REQ` of 22 or 23 bytes (without bytes
4-8 in full) is processed as an own-system request, as before roaming; one of 24 bytes with an
out-of-range WACN ID or System ID is dropped. `GRANT_REL` uses bytes 4-8 the same way (no party flags)
for a group grant made for a roaming source; see Grant request and release below.

On a link that negotiated the talker SUID field, a group request flagged `0x40` alone may be 32 bytes:
bytes 24-31 name the requester in full (WACN ID 3 bytes, System ID 2, Unit ID 3) when it is a roaming
SU of a third system, neither the FNE's system nor the group's home in bytes 4-8; bytes 11-13 repeat its
Unit ID. The FNE reads bytes 24-31 only from a host that negotiated the field and drops a request whose
field names its own system or the group's home or a different Unit ID; from any other peer the request
is read as its first 24 bytes. Example: roamer `$DEE00.$912` unit 77 (`$00004D`) asks for group `$0FA1`
of `$DEE00.$911`:
`00 00 00 00 0D EE 00 09 11 00 00 00 00 4D 00 00 0F A1 00 40 02 04 00 00 0D EE 00 09 12 00 00 4D`.

#### In-Call Control (INCALL_CTRL)

| Code | Name | Purpose |
|------|------|---------|
| 0x00 | BUSY_DENY | Reject call - channel busy |
| 0x01 | REJECT_TRAFFIC | Reject active traffic |
| 0xD2 | DMR_RC_CEASE_TRANSMIT | DMR reverse channel: cease transmit |
| 0xD3 | DMR_RC_REQUEST_CEASE_TRANSMIT | DMR reverse channel: request cease transmit |
| 0xD4 | DMR_RC_MAXIMUM_POWER | DMR reverse channel: maximum power |
| 0xD5 | DMR_RC_MINIMUM_POWER | DMR reverse channel: minimum power |
| 0xD6 | DMR_RC_POWER_INCREASE_ONE_STEP | DMR reverse channel: increase power one step |
| 0xD7 | DMR_RC_POWER_DECREASE_ONE_STEP | DMR reverse channel: decrease power one step |

---

## 6. Connection Management

### Connection States

The peer connection follows a state machine:

```
NET_STAT_WAITING_CONNECT
    ↓
NET_STAT_WAITING_LOGIN (send RPTL)
    ↓
NET_STAT_WAITING_AUTHORISATION (send RPTK)
    ↓
NET_STAT_WAITING_CONFIG (send RPTC)
    ↓
NET_STAT_RUNNING (operational)
```

### Login Sequence

**Step 1: Login Request (RPTL)**

Peer sends login request with:
- Repeater login tag (`"RPTL"`)
- Peer ID

```cpp
bool Network::writeLogin() {
    uint8_t buffer[8U];
    ::memcpy(buffer + 0U, TAG_REPEATER_LOGIN, 4U);
    SET_UINT32(m_peerId, buffer, 4U);
    
    return writeMaster({ NET_FUNC::RPTL, NET_SUBFUNC::NOP }, 
                       buffer, 8U, pktSeq(true), m_loginStreamId);
}
```

**Raw RPTL Message Structure:**

```
[RTP Header: 12 bytes] + [FNE Header: 20 bytes] + [RPTL Payload: 8 bytes]

RPTL Payload (8 bytes):
Byte Offset | Field              | Size    | Description
------------|--------------------|---------|---------------------------------
0-3         | TAG_REPEATER_LOGIN | 4 bytes | ASCII "RPTL"
4-7         | Peer ID            | 4 bytes | Peer identifier (big-endian)
```

**Example RPTL Payload (hexadecimal):**
```
52 50 54 4C 00 00 4E 20
│        │  │        │
│        │  └────────┴─ Peer ID: 0x00004E20 (20000)
└────────┴──────────── TAG: "RPTL"
```

After receiving `RPTL`, the FNE generates a random 32-bit salt and returns it in the `ACK` payload extension bytes. The peer stores that salt (`m_salt`) and uses it for the digest in Step 2.

**Step 2: Authorization Digest (RPTK)**

Peer responds with SHA256 digest of `salt || password`:

```cpp
bool Network::writeAuthorisation() {
    size_t size = m_password.size();
    uint8_t* in = new uint8_t[size + sizeof(uint32_t)];
    ::memcpy(in, m_salt, sizeof(uint32_t));
    for (size_t i = 0U; i < size; i++)
        in[i + sizeof(uint32_t)] = m_password.at(i);

    uint8_t out[40U];
    ::memcpy(out + 0U, TAG_REPEATER_AUTH, 4U);
    SET_UINT32(m_peerId, out, 4U);

    edac::SHA256 sha256;
    sha256.buffer(in, (uint32_t)(size + sizeof(uint32_t)), out + 8U);
    delete[] in;

    return writeMaster({ NET_FUNC::RPTK, NET_SUBFUNC::NOP }, 
                       out, 40U, pktSeq(), m_loginStreamId);
}
```

**Raw RPTK Message Structure:**

```
[RTP Header: 12 bytes] + [FNE Header: 20 bytes] + [RPTK Payload: 40 bytes]

RPTK Payload (40 bytes):
Byte Offset | Field              | Size    | Description
------------|--------------------|---------|---------------------------------
0-3         | TAG_REPEATER_AUTH  | 4 bytes | ASCII "RPTK"
4-7         | Peer ID            | 4 bytes | Peer identifier (big-endian)
8-39        | SHA256 Hash        | 32 bytes| SHA256(salt + password)
```

**Example RPTK Payload (hexadecimal):**
```
52 50 54 4B 00 00 4E 20 [32 bytes SHA256(salt||password)]
│        │  │        │
│        │  └────────┴─ Peer ID: 20000
└────────┴──────────── TAG: "RPTK"
```

**Step 3: Configuration Exchange (RPTC)**

Peer sends configuration metadata:

```cpp
bool Network::writeConfig() {
    json::object config = json::object();
    
    // Identity and frequencies
    config["identity"].set<std::string>(m_metadata->identity);
    config["rxFrequency"].set<uint32_t>(m_metadata->rxFrequency);
    config["txFrequency"].set<uint32_t>(m_metadata->txFrequency);
    
    json::object sysInfo = json::object();
    sysInfo["latitude"].set<float>(m_metadata->latitude);
    sysInfo["longitude"].set<float>(m_metadata->longitude);
    sysInfo["height"].set<int>(m_metadata->height);
    sysInfo["location"].set<std::string>(m_metadata->location);
    config["info"].set<json::object>(sysInfo);

    json::object channel = json::object();
    channel["txPower"].set<uint32_t>(m_metadata->power);
    channel["txOffsetMhz"].set<float>(m_metadata->txOffsetMhz);
    channel["chBandwidthKhz"].set<float>(m_metadata->chBandwidthKhz);
    channel["channelId"].set<uint8_t>(m_metadata->channelId);
    channel["channelNo"].set<uint32_t>(m_metadata->channelNo);
    config["channel"].set<json::object>(channel);

    json::object rcon = json::object();
    rcon["password"].set<std::string>(m_metadata->restApiPassword);
    rcon["port"].set<uint16_t>(m_metadata->restApiPort);
    config["rcon"].set<json::object>(rcon);

    config["peerClass"].set<uint32_t>(PEER_CONN_CLASS_STANDARD);
    config["conventionalPeer"].set<bool>(m_metadata->isConventional);
    config["software"].set<std::string>(std::string(__NETVER__));
    
    // Serialize to JSON string
    std::string json = json::object(config).serialize();

    DECLARE_CHAR_ARRAY(buffer, json.length() + 9U);
    ::memcpy(buffer + 0U, TAG_REPEATER_CONFIG, 4U);
    ::snprintf(buffer + 8U, json.length() + 1U, "%s", json.c_str());
    
    return writeMaster({ NET_FUNC::RPTC, NET_SUBFUNC::NOP },
                       (uint8_t*)buffer, json.length() + 8U,
                       RTP_END_OF_CALL_SEQ, m_loginStreamId);
}
```

**Raw RPTC Message Structure:**

```
[RTP Header: 12 bytes] + [FNE Header: 20 bytes] + [TAG: 4 bytes] + [Reserved: 4 bytes] + [JSON: variable]

RPTC Payload:
Byte Offset | Field              | Size      | Description
------------|--------------------|-----------|-----------------------------
0-3         | TAG_REPEATER_CONFIG| 4 bytes   | ASCII "RPTC"
4-7         | Reserved           | 4 bytes   | Reserved (zero-initialized)
8+          | JSON Configuration | Variable  | UTF-8 JSON string
```

**Example RPTC Payload (partial hexadecimal + ASCII):**
```
52 50 54 43 00 00 00 00 7B 22 69 64 65 6E 74 69 74 79 22 3A 22 4B 42 ...
│  │  │  │  │        │  │  
│  │  │  │  │        │  └─ JSON starts: {"identity":"KB...
│  │  │  │  └────────┴─── Reserved: 0x00000000
└──┴──┴──┴───────────── TAG: "RPTC"
```

**RPTC Configuration JSON Schema:**

The RPTC configuration uses a nested JSON structure with three main object groups: `info` (system information), `channel` (RF parameters), and `rcon` (remote control/REST API). Current peers also include the top-level `peerClass` field, which is the canonical way to describe the peer connection class.

```json
{
  "identity": "string",          // Peer identity/callsign (required)
  "rxFrequency": 0,              // RX frequency in Hz (required)
  "txFrequency": 0,              // TX frequency in Hz (required)
  
  "info": {                      // System information object (required)
    "latitude": 0.0,             // Latitude in decimal degrees
    "longitude": 0.0,            // Longitude in decimal degrees
    "height": 0,                 // Antenna height in meters
    "location": "string"         // Location description
  },
  
  "channel": {                   // Channel configuration object (required)
    "txPower": 0,                // Transmit power in watts
    "txOffsetMhz": 0.0,          // TX offset in MHz
    "chBandwidthKhz": 0.0,       // Channel bandwidth in kHz
    "channelId": 0,              // Logical channel ID
    "channelNo": 0               // Physical channel number
  },
  
  "rcon": {                      // Remote control object (optional)
    "password": "string",        // REST API password
    "port": 0                    // REST API port
  },
 
  "peerClass": 2,                // Canonical peer connection class enum

  "conventionalPeer": false,     // Conventional (non-trunked) mode (optional)
  "software": "string",          // Software identifier (optional)
  "p25HomeIdentity": true,       // Understands parties named by P25 home identity (optional, every current host)
  "p25TalkerSuid": true,         // Offers the P25 talker SUID field (optional, every current host)
  "p25Roaming": {                // P25 roaming identity (optional, see P25 Roaming Sub-Functions)
    "version": 1,
    "netId": 0, "sysId": 0, "rfssId": 0,
    "roaming": false,            // Present only for an identity-only offer (optional, absent = roaming offered)
    "unitCall": 1                // Call control offered (optional, only with a roaming offer; absent = not offered)
  }
}
```

**PEER_CONN_CLASS Enumeration:**

- **0 (`PEER_CONN_CLASS_UNKNOWN`)**: Unknown class. The FNE normalizes this to `PEER_CONN_CLASS_STANDARD` when processing RPTC.
- **1 (`PEER_CONN_CLASS_NEIGHBOR`)**: Downstream neighbor FNE peer used for FNE-to-FNE interconnects.
- **2 (`PEER_CONN_CLASS_STANDARD`)**: Standard RF site peer. This is the default value emitted by current peer implementations.
- **3 (`PEER_CONN_CLASS_SYSVIEW`)**: SysView monitoring peer.
- **4 (`PEER_CONN_CLASS_CONSOLE`)**: Console client peer.
- **5 (`PEER_CONN_CLASS_INVALID`)**: Sentinel only. Values greater than or equal to this are treated as invalid and normalized to `PEER_CONN_CLASS_STANDARD` by the FNE.

**Example RPTC Configuration:**

```json
{
  "identity": "KB3JFI-R",
  "rxFrequency": 449000000,
  "txFrequency": 444000000,
  
  "info": {
    "latitude": 39.9526,
    "longitude": -75.1652,
    "height": 30,
    "location": "Philadelphia, PA"
  },
  
  "channel": {
    "txPower": 50,
    "txOffsetMhz": 5.0,
    "chBandwidthKhz": 12.5,
    "channelId": 1,
    "channelNo": 1
  },
  
  "rcon": {
    "password": "api_secret",
    "port": 9990
  },
 
  "peerClass": 2,

  "conventionalPeer": false,
  "software": "DVMHOST_R04A00"
}
```

**Configuration Field Details:**

**Top-Level Fields:**
- **identity**: Unique identifier for the peer (callsign, site name, etc.)
- **rxFrequency/txFrequency**: Operating frequencies in Hertz
- **peerClass**: Canonical peer connection class (`PEER_CONN_CLASS_STANDARD` is emitted by current peers)
- **conventionalPeer**: Indicates non-trunked operation mode (affects grant behavior)
- **software**: Software version string (e.g., `DVMHOST_R04A00`) for compatibility checking

**System Information Object (`info`):**
- **latitude/longitude**: Geographic coordinates in decimal degrees for mapping and adjacent site calculations
- **height**: Antenna height above ground level in meters (used for coverage calculations)
- **location**: Human-readable location description

**Channel Configuration Object (`channel`):**
- **txPower**: Transmit power in watts
- **txOffsetMhz**: Transmit frequency offset for repeater systems (duplex offset)
- **chBandwidthKhz**: Channel bandwidth in kHz (6.25, 12.5, or 25 kHz typical)
- **channelId**: Logical channel identifier for trunking systems
- **channelNo**: Physical channel number

**Remote Control Object (`rcon`):**
- **password**: REST API authentication password for remote management
- **port**: REST API listening port number (typically 9990)

**FNE Processing:**
The FNE master stores the complete configuration JSON in the peer connection object (`FNEPeerConnection::config`) and extracts specific fields for connection management:
- `identity` → Used for peer identification in logs and routing tables
- `software` → Logged for version tracking and compatibility checks
- `peerClass` → Primary peer classification used to determine routing and peer behavior
- `conventionalPeer` → Affects talkgroup affiliation and grant behavior (conventional peers don't require grants)

If `peerClass` is absent, the FNE can still fall back to legacy booleans for backward compatibility with older peers. If `peerClass` is `PEER_CONN_CLASS_UNKNOWN` or greater than or equal to `PEER_CONN_CLASS_INVALID`, the FNE normalizes it to `PEER_CONN_CLASS_STANDARD`.

**Step 4: ACK/NAK Response**

Master responds with ACK (success) or NAK (failure):
- **ACK**: Peer transitions to RUNNING state
- **NAK**: Connection rejected (authentication failure, ACL deny, etc.)

### Heartbeat Mechanism

Once connected, peers and master exchange periodic PING/PONG messages:

**Peer → Master: PING**

```cpp
bool Network::writePing() {
    uint8_t buffer[1U];
    ::memset(buffer, 0x00U, 1U);
    
    return writeMaster({ NET_FUNC::PING, NET_SUBFUNC::NOP }, 
                       buffer, 1U, RTP_END_OF_CALL_SEQ,
                       createStreamId());
}
```

**Master → Peer: PONG**

Master responds with PONG, resetting peer timeout timer.

**Timing:**
- Default ping interval: 5 seconds
- Default timeout: 3 missed pings (15 seconds)
- Configurable via `pingTime` parameter

### High Availability (HA)

The peer supports connection to multiple master addresses for failover:

```cpp
m_haIPs.push_back("master1.example.com");
m_haIPs.push_back("master2.example.com");
m_haIPs.push_back("master3.example.com");
```

**Failover Logic:**

1. Initial connection attempt to primary master
2. If connection fails or times out, advance to next HA address
3. Continue rotation through HA list until connection succeeds
4. On successful connection, stay with current master
5. On disconnect, resume HA rotation

**Configuration Parameters:**
- `m_haIPs`: Vector of master addresses
- `m_currentHAIP`: Index of current master
- `MAX_RETRY_HA_RECONNECT`: Retries before failover (2)

### Duplicate Connection Detection

The master detects and handles duplicate peer connections:

- Same peer ID connecting from multiple sources
- Existing connection flagged and optionally disconnected
- New connection rate-limited (60-minute delay)

```cpp
m_flaggedDuplicateConn = true;
m_maxRetryCount = MAX_RETRY_DUP_RECONNECT;
m_retryTimer.setTimeout(DUPLICATE_CONN_RETRY_TIME); // 3600s
```

---

## 7. Data Transport

Code excerpts in this section are abbreviated to emphasize framing and flow.
They are not declaration-accurate substitutes for `BaseNetwork.h`; consult the
current method signatures and message builders when implementing or calling the
API.

### Protocol Message Structure

Each protocol has a specific message format for network transmission.

#### DMR Message Format

DMR uses 33-byte network frames:

```cpp
bool BaseNetwork::writeDMR(const dmr::data::NetData& data, bool noSequence) {
    uint8_t buffer[DMR_FRAME_LENGTH_BYTES + 2U];
    ::memset(buffer, 0x00U, DMR_FRAME_LENGTH_BYTES + 2U);
    
    // Construct DMR message
    createDMR_Message(buffer, data);
    
    uint32_t streamId = data.getStreamId();
    if (!noSequence) {
        m_dmrStreamId[data.getSlotNo() - 1U] = streamId;
    }
    
    return writeMaster({ NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_DMR },
                       buffer, DMR_FRAME_LENGTH_BYTES + 2U,
                       pktSeq, streamId);
}
```

**DMR Packet Structure:**

The DMR network packet uses the TAG_DMR_DATA identifier (`0x444D5244` or ASCII "DMRD") and has a fixed size of 55 bytes as defined by `DMR_PACKET_LENGTH`. The structure is created by `createDMR_Message()` in `BaseNetwork.cpp`.

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-3 | 4 | DMR Tag | "DMRD" (0x444D5244) ASCII identifier |
| 4 | 1 | Sequence Number | Packet sequence number for ordering (0-255) |
| 5-7 | 3 | Source ID | DMR radio ID of originating station |
| 8-10 | 3 | Destination ID | DMR radio ID or talkgroup ID |
| 11-13 | 3 | Reserved | Reserved for future use (0x000000) |
| 14 | 1 | Control Byte | Network control flags |
| 15 | 1 | Slot/FLCO/DataType | Bit 7: Slot (0=Slot 1, 1=Slot 2)<br/>Bits 4-6: FLCO (Full Link Control Opcode)<br/>Bits 0-3: Data Type |
| 16-19 | 4 | Reserved | Reserved for future use (0x00000000) |
| 20-52 | 33 | DMR Frame Data | Raw DMR frame payload (264 bits = `DMR_FRAME_LENGTH_BYTES`) |
| 53 | 1 | BER | Bit Error Rate (0-255) |
| 54 | 1 | RSSI | Received Signal Strength Indicator (0-255) |

**Logical DMR Message Size:** 55 bytes (`DMR_PACKET_LENGTH = 55U`). The current
writer includes the eight `PACKET_PAD` bytes in the FNE message length, so 63
application-message bytes are transmitted.

**Constants:**
- `DMR_PACKET_LENGTH = 55U` (defined in `BaseNetwork.h`)
- `DMR_FRAME_LENGTH_BYTES = 33U` (defined in `DMRDefines.h`)
- `PACKET_PAD = 8U` (padding for buffer allocation)
- Total transmitted application-message size: 55 + 8 = 63 bytes

**Raw DMR Packet Example (hexadecimal):**
```
[RTP Header: 12 bytes] [FNE Header: 20 bytes] [DMR Application Message: 63 bytes]

Complete Packet (95 bytes):
90 56 SS SS TT TT TT TT XX XX XX XX | 00 FE 00 04 CC CC 00 00 II II II II PP PP PP PP 00 00 00 3F | 44 4D 52 44 [DMR fields, frame, BER/RSSI, and padding]
├─────────── RTP (12) ────────────┤   ├─────────────────────── FNE (20) ────────────────────────┤   ├──────────── DMR + padding (63) ────────────────────┤

DMR Payload breakdown:
44 4D 52 44 05 00 AA BB 00 CC DD 00 00 00 01 02 00 00 00 00 [33 bytes DMR frame...] 00 7F
│        │  │  │     │  │     │   │     │  │  │  │       │                          │  │
│        │  │  │     │  │     │   │     │  │  │  └───────┴ Reserved                 │  │
│        │  │  │     │  │     │   │     │  │  └─────────── Slot/FLCO/DataType: 0x02 │  │
│        │  │  │     │  │     │   │     │  └────────────── Control: 0x01            │  │ 
│        │  │  │     │  │     │   └─────┴───────────────── Reserved                 │  │
│        │  │  │     │  └─────┴─────────────────────────── Dest ID: 0x00CCDD (52445)│  │
│        │  │  └─────┴──────────────────────────────────── Src ID: 0x00AABB (43707) │  │
│        │  └───────────────────────────────────────────── Sequence: 5              │  │
└────────┴──────────────────────────────────────────────── Tag: "DMRD" (0x444D5244) │  │
                                                                                    └─── BER: 0x00
                                                                                       └─ RSSI: 0x7F (127)
```

#### P25 Message Formats

P25 supports multiple frame types with different structures. **Important:** P25 network messages use **DFSI (Digital Fixed Station Interface) encoding** for voice frames, not raw P25 frames. The DFSI encoding is implemented in the `p25::dfsi::LC` class and provides a more efficient network transport format.

**LDU1 (Link Data Unit 1) with DFSI Encoding:**

```cpp
bool BaseNetwork::writeP25LDU1(const p25::lc::LC& control, 
                                const p25::data::LowSpeedData& lsd,
                                const uint8_t* data,
                                P25DEF::FrameType::E frameType,
                                uint8_t controlByte) {
    uint8_t buffer[P25_LDU1_PACKET_LENGTH + PACKET_PAD];
    ::memset(buffer, 0x00U, P25_LDU1_PACKET_LENGTH + PACKET_PAD);
    
    createP25_LDU1Message(buffer, control, lsd, data, frameType, controlByte);
    
    return writeMaster({ NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 },
                       buffer, P25_LDU1_PACKET_LENGTH + PACKET_PAD,
                       pktSeq, m_p25StreamId);
}
```

**P25 Message Header Structure (24 bytes):**

**Control Byte (`CONTROL_BYTE`) Flags:**

The Control Byte at offset 14 is a bitmask defined by `enum CONTROL_BYTE` in `BaseNetwork.h`. It is passed as the `controlByte` parameter to `writeP25TDU()` and stored in the TDU packet to signal in-band network control to the receiving endpoint. Multiple flags may be OR'd together. A value of `0x00` means no control operation is requested.

| Bit Mask | Name | Description |
|----------|------|-------------|
| `0x80` | `NET_CTRL_GRANT_DEMAND` | Grant demand — peer is requesting a channel grant for an ongoing call |
| `0x40` | `NET_CTRL_GRANT_DENIAL` | Grant denial — FNE is denying a channel grant request |
| `0x20` | `NET_CTRL_SWITCH_OVER` | Call source RID switch over — the originating radio ID changed mid-call |
| `0x10` | `NET_CTRL_ISP` | Inbound direction — the P25 block is an inbound service packet |
| `0x08` | `NET_CTRL_GRANT_ENCRYPT` | Encrypted grant — the associated channel grant is for an encrypted call |
| `0x04` | `NET_CTRL_SRC_SUID` | P25 source named by its home identity — header System ID, WACN ID and source are the source unit's home system and home Unit ID (see P25 Roaming Sub-Functions). Reserved, must be zero unless the master answered P25 roaming capable |
| `0x02` | `NET_CTRL_DST_SUID` | P25 destination named by its home identity — header System ID, WACN ID and destination are the home system and home Unit ID or Group ID of a unit or group of another system. Reserved, must be zero unless the master answered P25 roaming capable |
| `0x01` | `NET_CTRL_U2U` | Unit-to-unit — this is a unit-to-unit (private) call, not a group call |

**P25 Message Header Structure (24 bytes):**

The message header created by `createP25_MessageHdr()` contains:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-3 | 4 | P25 Tag | "P25D" (0x50323544) |
| 4 | 1 | LCO | Link Control Opcode |
| 5-7 | 3 | Source ID | Calling radio ID |
| 8-10 | 3 | Destination ID | Target talkgroup/radio |
| 11-12 | 2 | System ID | Site system ID; the named party's home System ID when `NET_CTRL_SRC_SUID` or `NET_CTRL_DST_SUID` is set |
| 13 | 1 | Reserved | Reserved (0x00); the group home's floor denial reason on a grant denial for a group homed in another system (see P25 Roaming Sub-Functions) |
| 14 | 1 | Control Byte | Network control flags (`CONTROL_BYTE` bitmask) |
| 15 | 1 | MFId | Manufacturer ID |
| 16-18 | 3 | Network ID | FNE network/WACN ID; the named party's home WACN ID when `NET_CTRL_SRC_SUID` or `NET_CTRL_DST_SUID` is set |
| 19 | 1 | Slot / Reserved | Bit 7: slot number; bits 4–0: P2 DUID (if Phase 2, else 0x00) |
| 20 | 1 | LSD1 | Low Speed Data byte 1 |
| 21 | 1 | LSD2 | Low Speed Data byte 2 |
| 22 | 1 | DUID | Data Unit ID (0x05 LDU1, 0x0A LDU2, 0x03 TDU, 0x07 TSDU, 0x0F TDULC) |
| 23 | 1 | Frame Length | Payload data length in bytes (0x00 for LDU1/LDU2; set for TDU/TSDU/TDULC) |

```
P25 Message Header (first 24 bytes):
50 32 35 44 00 00 AA BB 00 CC DD 00 01 00 00 00 00 00 01 00 00 00 05 00
│        │  │  │     │  │     │  │  │  │  │  │  │     │  │  │  │  │  │
│        │  │  │     │  │     │  │  │  │  │  │  │     │  │  │  │  │  └─────── Frame Length: 0x00
│        │  │  │     │  │     │  │  │  │  │  │  │     │  │  │  │  └────────── DUID: 0x05 (LDU1)
│        │  │  │     │  │     │  │  │  │  │  │  │     │  │  │  └───────────── LSD2: 0x00
│        │  │  │     │  │     │  │  │  │  │  │  │     │  │  └──────────────── LSD1: 0x00
│        │  │  │     │  │     │  │  │  │  │  │  │     │  └─────────────────── Slot/Reserved: 0x00
│        │  │  │     │  │     │  │  │  │  │  │  └─────┴────────────────────── Net ID: 0x000001 (1)
│        │  │  │     │  │     │  │  │  │  │  └─────────────────────────────── MFId: 0x00 (Standard)
│        │  │  │     │  │     │  │  │  │  └────────────────────────────────── Control Byte: 0x00
│        │  │  │     │  │     │  │  │  └───────────────────────────────────── Reserved: 0x00
│        │  │  │     │  │     │  └──┴──────────────────────────────────────── Sys ID: 0x0001 (1)
│        │  │  │     │  └─────┴────────────────────────────────────────────── Dst ID: 0x00CCDD (52445)
│        │  │  └─────┴─────────────────────────────────────────────────────── Src ID: 0x0000AABB (43707)
│        │  └──────────────────────────────────────────────────────────────── LCO: 0x00 (Group Voice)
└────────┴─────────────────────────────────────────────────────────────────── Tag: "P25D" (0x50323544)
```

**P25 LDU1 Packet Structure:**

The P25 LDU1 message uses DFSI encoding to pack 9 IMBE voice frames with link control data. The total size is 193 bytes (`P25_LDU1_PACKET_LENGTH = 193U`), which includes:
- 24-byte message header (`MSG_HDR_SIZE`)
- 9 DFSI-encoded voice frames at specific offsets
- 1-byte frame type field
- 12-byte encryption sync data

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-23 | 24 | Message Header | P25 message header (via `createP25_MessageHdr`) |
| 24-45 | 22 | DFSI Voice 1 | LDU1_VOICE1 (`DFSI_LDU1_VOICE1_FRAME_LENGTH_BYTES = 22U`) |
| 46-59 | 14 | DFSI Voice 2 | LDU1_VOICE2 (`DFSI_LDU1_VOICE2_FRAME_LENGTH_BYTES = 14U`) |
| 60-76 | 17 | DFSI Voice 3 + LC | LDU1_VOICE3 with Link Control (`DFSI_LDU1_VOICE3_FRAME_LENGTH_BYTES = 17U`) |
| 77-93 | 17 | DFSI Voice 4 + LC | LDU1_VOICE4 with Link Control (`DFSI_LDU1_VOICE4_FRAME_LENGTH_BYTES = 17U`) |
| 94-110 | 17 | DFSI Voice 5 + LC | LDU1_VOICE5 with Link Control (`DFSI_LDU1_VOICE5_FRAME_LENGTH_BYTES = 17U`) |
| 111-127 | 17 | DFSI Voice 6 + LC | LDU1_VOICE6 with Link Control (`DFSI_LDU1_VOICE6_FRAME_LENGTH_BYTES = 17U`) |
| 128-144 | 17 | DFSI Voice 7 + LC | LDU1_VOICE7 with Link Control (`DFSI_LDU1_VOICE7_FRAME_LENGTH_BYTES = 17U`) |
| 145-161 | 17 | DFSI Voice 8 + LC | LDU1_VOICE8 with Link Control (`DFSI_LDU1_VOICE8_FRAME_LENGTH_BYTES = 17U`) |
| 162-177 | 16 | DFSI Voice 9 + LSD | LDU1_VOICE9 with Low Speed Data (`DFSI_LDU1_VOICE9_FRAME_LENGTH_BYTES = 16U`) |
| 178-192 | 15 | Additional Data | Frame type and encryption sync |

**Logical P25 LDU1 Size:** 193 bytes (`P25_LDU1_PACKET_LENGTH`); the FNE
message length is 201 bytes after `PACKET_PAD`.

**Talker SUID field.** On a link that negotiated it (RPTC key `p25TalkerSuid`, ACK bit `0x04`), the
eight `PACKET_PAD` bytes that end a P25 message may name a talker in full: WACN ID (3 bytes), System ID
(2 bytes) and Unit ID (3 bytes), the SUID field group of the ROAMING messages. All zero names no talker.
The field starts where the P25 frame ends:

| DUID | Field bytes |
| --- | --- |
| LDU1 | 193-200 |
| LDU2 | 181-188 |
| TDU | 24-31 |
| TSDU | 69-76 |
| TDULC | 78-85 |

It is used only on group traffic flagged `NET_CTRL_DST_SUID` without `NET_CTRL_SRC_SUID` or
`NET_CTRL_U2U`, with source 0 in bytes 5-7, for a talker of a third system (neither the receiver's
system nor the group's home in the header). An FNE writes it only toward a host peer that negotiated
it and reads it only from one; it never reads or relays a field that arrives on an FNE link, and
clears the pad on every other write. A host ignores a field naming its own system or the group's home.
Example: talker `$DEE00.$912` unit 77 (`$00004D`) in an LDU1 on group `$0FA1` of `$DEE00.$911`: header
bytes 5-7 `00 00 00`, byte 14 `0x02`, and bytes 193-200 `0D EE 00 09 12 00 00 4D`. See
`docs/P25 Roaming Registration.md` ("Talker of a third system").

**DFSI Encoding Details:**

The Digital Fixed Station Interface (DFSI) encoding is a TIA-102.BAHA standard for transporting P25 voice over IP. Each IMBE voice frame (11 bytes of raw IMBE data) is encoded using the `p25::dfsi::LC::encodeLDU1()` method with a specific frame type:

- **LDU1_VOICE1** (0x62): First voice frame (22 bytes DFSI)
- **LDU1_VOICE2** (0x63): Second voice frame (14 bytes DFSI)
- **LDU1_VOICE3** (0x64): Voice + Link Control bits (17 bytes DFSI)
- **LDU1_VOICE4** (0x65): Voice + Link Control bits (17 bytes DFSI)
- **LDU1_VOICE5** (0x66): Voice + Link Control bits (17 bytes DFSI)
- **LDU1_VOICE6** (0x67): Voice + Link Control bits (17 bytes DFSI)
- **LDU1_VOICE7** (0x68): Voice + Link Control bits (17 bytes DFSI)
- **LDU1_VOICE8** (0x69): Voice + Link Control bits (17 bytes DFSI)
- **LDU1_VOICE9** (0x6A): Voice + Low Speed Data (16 bytes DFSI)

The DFSI frames embed the Link Control (LC) and Low Speed Data (LSD) information within the voice frames, providing a compact representation suitable for network transport.

**Raw P25 LDU1 Packet Example (partial):**

```
[RTP: 12 bytes] [FNE: 20 bytes] [P25 LDU1 Application Message: 201 bytes]

[P25 Message Header 24 bytes]

DFSI Voice Frames (offsets 24-177):
Offset 24: [22 bytes] LDU1_VOICE1 (DFSI frame type 0x62)
Offset 46: [14 bytes] LDU1_VOICE2 (DFSI frame type 0x63)
Offset 60: [17 bytes] LDU1_VOICE3 + LC bits (DFSI frame type 0x64)
Offset 77: [17 bytes] LDU1_VOICE4 + LC bits (DFSI frame type 0x65)
Offset 94: [17 bytes] LDU1_VOICE5 + LC bits (DFSI frame type 0x66)
Offset 111: [17 bytes] LDU1_VOICE6 + LC bits (DFSI frame type 0x67)
Offset 128: [17 bytes] LDU1_VOICE7 + LC bits (DFSI frame type 0x68)
Offset 145: [17 bytes] LDU1_VOICE8 + LC bits (DFSI frame type 0x69)
Offset 162: [16 bytes] LDU1_VOICE9 + LSD (DFSI frame type 0x6A)

Additional Data (offsets 178-192):
[15 bytes] Frame type and encryption sync information
```

**Constants:**
- `P25_LDU1_PACKET_LENGTH = 193U` (defined in `BaseNetwork.h`)
- `P25_LDU_FRAME_LENGTH_BYTES = 216U` (raw P25 LDU over-the-air frame, not used in network)
- `PACKET_PAD = 8U`
- `MSG_HDR_SIZE = 24U`
- Total transmitted application-message size: 193 + 8 = 201 bytes

**P25 LDU2 Packet Structure:**

LDU2 has a similar structure to LDU1 but uses different DFSI frame types and contains Encryption Sync (ESS) data instead of Link Control in frames 3-8. Its logical size is 181 bytes (`P25_LDU2_PACKET_LENGTH = 181U`) and transmitted FNE message length is 189 bytes.

**DFSI Frame Types for LDU2:**
- **LDU2_VOICE10** (0x6B): First voice frame (22 bytes)
- **LDU2_VOICE11** (0x6C): Second voice frame (14 bytes)
- **LDU2_VOICE12** (0x6D): Voice + Encryption Sync (17 bytes)
- **LDU2_VOICE13** (0x6E): Voice + Encryption Sync (17 bytes)
- **LDU2_VOICE14** (0x6F): Voice + Encryption Sync (17 bytes)
- **LDU2_VOICE15** (0x70): Voice + Encryption Sync (17 bytes)
- **LDU2_VOICE16** (0x71): Voice + Encryption Sync (17 bytes)
- **LDU2_VOICE17** (0x72): Voice + Encryption Sync (17 bytes)
- **LDU2_VOICE18** (0x73): Voice + Low Speed Data (16 bytes)

**Constants:**
- `P25_LDU2_PACKET_LENGTH = 181U`
- Total transmitted application-message size: 181 + 8 = 189 bytes

---

**TDU (Terminator Data Unit):**

The TDU message signals the end of a voice transmission. It is the smallest P25 network message, containing only the 24-byte P25 message header **with no additional payload after the FNE header**. Created by `createP25_TDUMessage()` in `BaseNetwork.cpp`.

**TDU Packet Structure:**

The TDU packet consists of:
- RTP Header (12 bytes)
- FNE Header (20 bytes)
- P25 Message Header (24 bytes)
- **No additional payload**

**Total TDU Payload Size (after FNE):** 24 bytes (`MSG_HDR_SIZE = 24U`)

**Raw TDU Packet Example (hexadecimal):**

```
[RTP: 12 bytes] [FNE: 20 bytes] [P25 TDU Application Message: 32 bytes]

Complete Packet (64 bytes):
90 56 SS SS TT TT TT TT XX XX XX XX | 00 FE 00 04 CC CC 00 01 II II II II PP PP PP PP 00 00 00 20 | 50 32 35 44 [24-byte P25 TDU header and 8 padding bytes]
├─────────── RTP (12) ────────────┤   ├────────────────────── FNE (20) ─────────────────────────┤   ├──────── P25 TDU + padding (32) ────────┤
```

**Constants:**
- `MSG_HDR_SIZE = 24U` (defined in `BaseNetwork.h`)
- `PACKET_PAD = 8U`
- Total allocated size: 24 + 8 = 32 bytes
- DUID value: `0x03` (TDU - Terminator Data Unit)

The unencrypted UDP payload ends at byte 63. There is no DUID-specific payload
after the 24-byte P25 header; the final eight bytes are `PACKET_PAD`.

**Important Note:**

Unlike TSDU and TDULC which include raw P25 frame data after the message header, **TDU contains only the message header**. The 24-byte P25 header is immediately followed by padding bytes in the allocated buffer, but no actual P25 frame payload is present. The `Count` field (0x18 = 24) confirms this by indicating only the header size.

**Usage:**

TDU is sent when:
- Voice transmission ends normally
- PTT (Push-To-Talk) is released
- Trunking system ends the call grant without requiring link control information

---

**TSDU (Trunking System Data Unit):**

The TSDU message carries trunking control signaling in its raw over-the-air format. The payload contains a complete P25 TSDU frame as transmitted on the RF interface. Created by `createP25_TSDUMessage()` in `BaseNetwork.cpp`.

**TSDU Packet Structure:**

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-23 | 24 | Message Header | P25 message header with DUID = 0x07 (TSDU) |
| 24-68 | 45 | TSDU Frame Data | **Raw P25 TSDU frame as transmitted over-the-air** (`P25_TSDU_FRAME_LENGTH_BYTES = 45U`) |

**Total TSDU Size:** 69 bytes (`P25_TSDU_PACKET_LENGTH = 69U`)

**Constants:**
- `P25_TSDU_PACKET_LENGTH = 69U` (defined in `BaseNetwork.h`: 24 byte header + 45 byte TSDU frame)
- `P25_TSDU_FRAME_LENGTH_BYTES = 45U` (defined in `P25Defines.h`)
- `MSG_HDR_SIZE = 24U`
- `PACKET_PAD = 8U`
- Total allocated size: 69 + 8 = 77 bytes
- DUID value: `0x07` (TSDU - Trunking System Data Unit)

**TSDU Payload Format:**

The 45-byte TSDU frame data at offset 24 is **transmitted in its raw over-the-air format**, containing:

**P25 TSDU Over-the-Air Frame Structure (45 bytes):**

| Byte Range | Field | Description |
|------------|-------|-------------|
| 0-5 | Frame Sync | P25 frame synchronization pattern |
| 6-7 | NID | Network Identifier (NAC + DUID) |
| 8-32 | TSBK Data | Trunking System Block (25 bytes, FEC encoded) |
| 33-44 | Status Symbols | Status/padding symbols |

**Raw TSDU Packet Example (hexadecimal):**

```
[RTP: 12 bytes] [FNE: 20 bytes] [P25 TSDU Application Message: 77 bytes]

Complete Packet (109 bytes):
90 56 SS SS TT TT TT TT XX XX XX XX | 00 FE 00 04 CC CC 00 01 II II II II PP PP PP PP 00 00 00 4D | 50 32 35 44 [P25 TSDU header, 45-byte TSDU, and padding]
├─────────── RTP (12) ────────────┤   ├──────────────────────── FNE (20) ───────────────────────┤   ├──────────────────────────── P25 TSDU + padding (77) ────────────────────────────┤

TSDU Frame Data (45 bytes starting at offset 24):
55 75 F7 FF 5D 7F [NID: 2 bytes] [TSBK: 25 bytes FEC encoded] [Status: 12 bytes]
│              │  └────────────┴────────────────────┴──────────────────────── Raw over-the-air P25 TSDU frame
└──────────────┴───────────────────────────────────────────────────────────── Frame Sync pattern
```

**TSDU Content Types:**

The TSBK (Trunking System Block) within the TSDU can contain various trunking messages:
- **IOSP_GRP_VCH:** Group voice channel grant
- **IOSP_UU_VCH:** Unit-to-unit voice channel grant
- **OSP_ADJ_STS_BCAST:** Adjacent site broadcast
- **OSP_RFSS_STS_BCAST:** RFSS status broadcast
- **OSP_NET_STS_BCAST:** Network status broadcast
- **ISP_GRP_AFF_REQ:** Group affiliation request
- **ISP_U_REG_REQ:** Unit registration request
- And many other trunking opcodes defined in TIA-102.AABC

**Important:** The TSDU frame data is **not DFSI-encoded**. It contains the raw P25 frame as it would appear over the air, including frame sync, NID, FEC-encoded TSBK data, and status symbols. This allows the receiving peer to decode or retransmit the exact trunking signaling.

---

**TDULC (Terminator Data Unit with Link Control):**

The TDULC message signals the end of transmission and includes link control information in its raw over-the-air format. The payload contains a complete P25 TDULC frame as transmitted on the RF interface. Created by `createP25_TDULCMessage()` in `BaseNetwork.cpp`.

**TDULC Packet Structure:**

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-23 | 24 | Message Header | P25 message header with DUID = 0x0F (TDULC) |
| 24-77 | 54 | TDULC Frame Data | **Raw P25 TDULC frame as transmitted over-the-air** (`P25_TDULC_FRAME_LENGTH_BYTES = 54U`) |

**Total TDULC Size:** 78 bytes (`P25_TDULC_PACKET_LENGTH = 78U`)

**Constants:**
- `P25_TDULC_PACKET_LENGTH = 78U` (defined in `BaseNetwork.h`: 24 byte header + 54 byte TDULC frame)
- `P25_TDULC_FRAME_LENGTH_BYTES = 54U` (defined in `P25Defines.h`)
- `MSG_HDR_SIZE = 24U`
- `PACKET_PAD = 8U`
- Total allocated size: 78 + 8 = 86 bytes
- DUID value: `0x0F` (TDULC - Terminator Data Unit with Link Control)

**TDULC Payload Format:**

The 54-byte TDULC frame data at offset 24 is **transmitted in its raw over-the-air format**, containing:

**P25 TDULC Over-the-Air Frame Structure (54 bytes):**

| Byte Range | Field | Description |
|------------|-------|-------------|
| 0-5 | Frame Sync | P25 frame synchronization pattern |
| 6-7 | NID | Network Identifier (NAC + DUID) |
| 8-43 | LC Data | Link Control data (36 bytes, FEC encoded) |
| 44-53 | Status Symbols | Status/padding symbols |

**Raw TDULC Packet Example (hexadecimal):**

```
[RTP: 12 bytes] [FNE: 20 bytes] [P25 TDULC Application Message: 86 bytes]

Complete Packet (118 bytes):
90 56 SS SS TT TT TT TT XX XX XX XX | 00 FE 00 04 CC CC 00 01 II II II II PP PP PP PP 00 00 00 56 | 50 32 35 44 [P25 TDULC header, 54-byte TDULC, and padding]
├─────────── RTP (12) ────────────┤   ├──────────────────────── FNE (20) ───────────────────────┤   ├─────────────────────────── P25 TDULC + padding (86) ───────────────────────────┤

TDULC Frame Data (54 bytes starting at offset 24):
55 75 F7 FF 5D 7F [NID: 2 bytes] [LC: 36 bytes FEC encoded] [Status: 10 bytes]
│              │  └────────────┴──────────────────────┴─────────────────────── Raw over-the-air P25 TDULC frame
└──────────────┴────────────────────────────────────────────────────────────── Frame Sync pattern
```

**TDULC Link Control Content:**

The 36-byte FEC-encoded Link Control field contains the same LC information that was embedded in the LDU1 voice frames during the transmission:
- **LCO (Link Control Opcode):** Type of call (group voice, unit-to-unit, etc.)
- **MFId (Manufacturer ID):** Radio vendor identifier
- **Source ID:** Transmitting radio ID
- **Destination ID:** Target talkgroup or radio ID
- **Service Options:** Emergency flag, encrypted flag, priority
- **Additional LC data:** Depends on LCO type

**Important:** Like TSDU, the TDULC frame data is **not DFSI-encoded**. It contains the raw P25 frame as it would appear over the air, including frame sync, NID, FEC-encoded link control data, and status symbols. This allows the receiving peer to:
1. Decode the final call parameters
2. Retransmit the exact termination frame
3. Maintain synchronization with over-the-air P25 systems

**Usage:**

TDULC is sent when:
- Voice transmission ends with link control confirmation
- System needs to provide final call metadata
- Trunked system requires explicit termination with LC

The difference between **TDU** and **TDULC**:
- **TDU:** Simple terminator, no additional payload (24 bytes total)
- **TDULC:** Terminator with embedded link control (78 bytes total), provides complete call metadata at termination

**P25 Phase 2 (TDMA Voice/Data) Network Format:**

P25 Phase 2 traffic is carried under its own network subfunction, `NET_SUBFUNC::PROTOCOL_SUBFUNC_P25_P2 (0x03)`, rather than the classic `PROTOCOL_SUBFUNC_P25` path. `BaseNetwork::writeP25P2()` creates the encapsulated packet and `Network::clock()` handles it in a dedicated receive branch with separate per-slot receive stream tracking.

The encapsulated Phase 2 format is fixed-length:

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-23 | 24 | Message Header | Standard P25 network header created by `createP25_MessageHdr()` |
| 24-63 | 40 | P25 Phase 2 Frame Data | Raw Phase 2 payload (`P25_P2_FRAME_LENGTH_BYTES = 40U`) |
| 64-65 | 2 | Trailer | Reserved logical packet trailer |

**Logical P25 Phase 2 Size:** 66 bytes (`P25_P2_PACKET_LENGTH = 66U`); the
transmitted FNE message length is 74 bytes after padding.

**Constants:**
- `PROTOCOL_SUBFUNC_P25_P2 = 0x03U` (defined in `RTPFNEHeader.h`)
- `P25_P2_PACKET_LENGTH = 66U` (defined in `BaseNetwork.h`)
- `P25_P2_FRAME_LENGTH_BYTES = 40U` (defined in `P25Defines.h`)
- `MSG_HDR_SIZE = 24U`
- `PACKET_PAD = 8U`
- Total transmitted application-message size: 66 + 8 = 74 bytes

**Header Semantics:**

`createP25P2_Message()` starts from the normal P25 message header, then overlays Phase 2-specific metadata:

- The common P25 header is created with `DUID::PDU` and `FrameType::DATA_UNIT`.
- `buffer[14]` carries the DVM control byte.
- `buffer[19]` carries Phase 2 signaling:
    - Bit 7 is the slot marker inspected by the receive path.
    - The low bits carry the `p25::defines::P2_DUID` value.
- `buffer[23]` contains the encapsulated data count, which is `0x40` (64 bytes: 24-byte header + 40-byte Phase 2 payload).

**Receive-Side Behavior in `Network.cpp`:**

- `Network::clock()` routes `PROTOCOL_SUBFUNC_P25_P2` into `m_rxP25P2Data`, separate from classic `m_rxP25Data`.
- The receive path derives the slot from bit 7 of byte 19 and maintains one active receive stream per slot in `m_rxP25P2StreamId[2]`.
- Promiscuous peers validate multiplexed RTP sequencing per stream using `RTPStreamMultiplex::verifyStream()`.
- Non-promiscuous peers lock a slot to the first active Phase 2 stream until an end-of-call RTP sequence is observed.
- Oversized frames are logged when they exceed `P25_P2_PACKET_LENGTH + PACKET_PAD`.

**Raw P25 Phase 2 Packet Example (layout):**

```
[RTP: 12 bytes] [FNE: 20 bytes] [P25 Phase 2 Application Message: 74 bytes]

P25 Phase 2 payload breakdown:
"P25D" | common P25 header fields | controlByte @ 14 | slot/DUID @ 19 | count=0x40 @ 23 | 40 bytes raw P25 Phase 2 payload
```

**Implementation Note:**

P25 Phase 2 is a separate transport lane in DVM documentation because it has its own subfunction code, receive buffer, reset path (`resetP25P2(slotNo)`), and per-slot stream tracking even though it reuses the generic P25 message header builder.

#### NXDN Message Format

NXDN frames use a fixed-length network format created by `createNXDN_Message()`
in `BaseNetwork.cpp`. The logical packet size is 74 bytes as defined by
`NXDN_PACKET_LENGTH = 74U`.

```cpp
bool BaseNetwork::writeNXDN(const nxdn::NXDNData& data) {
    uint8_t buffer[NXDN_PACKET_LENGTH + PACKET_PAD];
    ::memset(buffer, 0x00U, NXDN_PACKET_LENGTH + PACKET_PAD);
    
    createNXDN_Message(buffer, data);
    
    return writeMaster({ NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_NXDN },
                       buffer, NXDN_PACKET_LENGTH + PACKET_PAD,
                       pktSeq, m_nxdnStreamId);
}
```

**NXDN Packet Structure:**

The NXDN network packet uses the TAG_NXDN_DATA identifier and includes the 48-byte NXDN frame plus metadata.

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-3 | 4 | NXDN Tag | "NXDD" (0x4E584444) ASCII identifier |
| 4 | 1 | Message Type | NXDN message type (RTCH/RCCH) |
| 5-7 | 3 | Source ID | NXDN radio ID of originating station |
| 8-10 | 3 | Destination ID | NXDN radio ID or talkgroup ID |
| 11-13 | 3 | Reserved | Reserved for future use (0x000000) |
| 14 | 1 | Control Byte | Network control flags |
| 15 | 1 | Group/Call Type Bits | Bit 6 (`0x40`) indicates private call when set; clear indicates group call |
| 16-22 | 7 | Reserved | Reserved for future use |
| 23 | 1 | Count | Total NXDN data length |
| 24-71 | 48 | NXDN Frame Data | Raw NXDN frame (`NXDN_FRAME_LENGTH_BYTES = 48U`) |

**Logical NXDN Message Size:** 74 bytes (`NXDN_PACKET_LENGTH`). This includes a
24-byte header, 48-byte CAI frame, and two-byte trailer. The writer transmits an
additional eight padding bytes, for an FNE message length of 82 bytes.

**Constants:**
- `NXDN_PACKET_LENGTH = 74U` (defined in `BaseNetwork.h`: 24 byte header + 48 byte frame + 2 byte trailer)
- `NXDN_FRAME_LENGTH_BYTES = 48U` (defined in `NXDNDefines.h`)
- `PACKET_PAD = 8U`
- Total transmitted application-message size: 74 + 8 = 82 bytes

**Raw NXDN Packet Example (hexadecimal):**

```
[RTP Header: 12 bytes] [FNE Header: 20 bytes] [NXDN Application Message: 82 bytes]

Complete Packet (114 bytes):
90 56 SS SS TT TT TT TT XX XX XX XX | 00 FE 00 04 CC CC 00 02 II II II II PP PP PP PP 00 00 00 52 | 4E 58 44 44 [NXDN header, CAI frame, BER/RSSI, and padding]
├─────────── RTP (12) ────────────┤   ├──────────────────────── FNE (20) ───────────────────────┤   ├──────────────────────────── NXDN + trailer + padding (82) ────────────────────────────┤

NXDN Payload breakdown:
4E 58 44 44 02 00 10 00 00 20 00 00 00 00 00 01 00 00 00 00 00 00 00 30 [48 bytes NXDN frame data...]
│        │  │  │     │  │     │  │     │  │  │  │                  │ └──── NXDN Count: 0x30 (48)
│        │  │  │     │  │     │  │     │  │  │  └──────────────────┴────── Reserved
│        │  │  │     │  │     │  │     │  │  └──────────────────────────── Group: 0x01 (group call)
│        │  │  │     │  │     │  │     │  └─────────────────────────────── Control: 0x00
│        │  │  │     │  │     │  └─────┴────────────────────────────────── Reserved
│        │  │  │     │  └─────┴─────────────────────────────────────────── Dest ID: 0x002000 (8192)
│        │  │  └─────┴──────────────────────────────────────────────────── Src ID: 0x001000 (4096)
│        │  └───────────────────────────────────────────────────────────── Msg Type: 0x02 (RTCH)
└────────┴──────────────────────────────────────────────────────────────── Tag: "NXDD" (0x4E584444)
```

**NXDN Message Types:**
- **RTCH (Radio Traffic Channel):** Voice/data channel frames (message type varies based on content)
- **RCCH (Radio Control Channel):** Control signaling frames

The actual NXDN frame data (48 bytes) contains the over-the-air NXDN frame structure with FSW (Frame Sync Word), LICH (Link Information Channel), SACCH (Slow Associated Control Channel), FACCH (Fast Associated Control Channel), or voice data depending on the frame type.

#### Analog Message Format

Analog audio frames are created by `createAnalog_Message()` in `BaseNetwork.cpp`. The current network frame size is 344 bytes as defined by `ANALOG_PACKET_LENGTH = 344U`.

```cpp
bool BaseNetwork::writeAnalog(const analog::AnalogData& data) {
    uint8_t buffer[ANALOG_PACKET_LENGTH + PACKET_PAD];
    ::memset(buffer, 0x00U, ANALOG_PACKET_LENGTH + PACKET_PAD);
    
    createAnalog_Message(buffer, data);
    
    return writeMaster({ NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_ANALOG },
                       buffer, ANALOG_PACKET_LENGTH + PACKET_PAD,
                       pktSeq, m_analogStreamId);
}
```

**Analog Packet Structure:**

The analog audio packet uses the `TAG_ANALOG_DATA` identifier (`"ANOD"`) and contains 320 bytes of audio payload (`AUDIO_SAMPLES_LENGTH_BYTES = 320U`). The inline comments in current analog code describe this as 20 ms of audio at 8 kHz, while `analog::data::NetData` still notes that the audio buffer is expected to be MuLaw encoded. The network builder itself follows the 320-byte payload constant.

| Offset | Length | Field | Description |
|--------|--------|-------|-------------|
| 0-3 | 4 | Analog Tag | "ANOD" (`TAG_ANALOG_DATA`) |
| 4 | 1 | Sequence Number | Packet sequence number for audio ordering (0-255) |
| 5-7 | 3 | Source ID | Radio ID of transmitting station |
| 8-10 | 3 | Destination ID | Target radio ID or conference ID |
| 11-13 | 3 | Reserved | Reserved for future use (0x000000) |
| 14 | 1 | Control Byte | Network control flags |
| 15 | 1 | Frame Type / Group | Bit 6 (`0x40`) indicates private call when set; clear indicates group call.<br/>Remaining bits carry `AudioFrameType` |
| 16-19 | 4 | Reserved | Reserved for future use (0x00000000) |
| 20-339 | 320 | Audio Data | Analog network audio payload (`AUDIO_SAMPLES_LENGTH_BYTES`) |
| 340-343 | 4 | Trailer | Reserved trailer bytes |

**Logical Analog Message Size:** 344 bytes (`ANALOG_PACKET_LENGTH`); the FNE
message length is 352 bytes after `PACKET_PAD`.

**Constants:**
- `ANALOG_PACKET_LENGTH = 344U` (defined in `BaseNetwork.h`: 20 byte header + `AUDIO_SAMPLES_LENGTH_BYTES` + 4 byte trailer)
- `AUDIO_SAMPLES_LENGTH_BYTES = 320U`
- `PACKET_PAD = 8U`
- Total transmitted application-message size: 344 + 8 = 352 bytes

**Audio Encoding Details:**
- **Payload Length:** 320 bytes
- **Sample Rate:** 8 kHz (8000 samples per second)
- **Implementation Note:** `AnalogDefines.h` describes this as 20 ms of 16-bit audio at 8 kHz; `NetData.h` describes the buffer passed into `setAudio()` as MuLaw encoded. The network packetizer currently uses the 320-byte constant and copies that payload verbatim.

**Raw Analog Packet Example (layout):**

```
[RTP Header: 12 bytes] [FNE Header: 20 bytes] [Analog Application Message: 352 bytes]

Complete Packet (384 bytes):
[RTP 12] [FNE 20] ["ANOD" + header bytes + 320 bytes audio + 4 byte trailer + 8 padding bytes]

Analog Payload breakdown:
"ANOD" | Seq | SrcID | DstID | Reserved | Control | FrameType/Group | Reserved | 320 bytes audio | 4 byte trailer

G.711 μ-law Audio Sample Example (first 16 bytes of audio data shown):
FF FE FD FC FB FA F9 F8 F7 F6 F5 F4 F3 F2 F1 F0 ...
│  │  │  │  │  │  │  │  │  │  │  │  │  │  │  │
└──┴──┴──┴──┴──┴──┴──┴──┴──┴──┴──┴──┴──┴──┴──┴─── Each byte is one 8kHz audio sample (μ-law encoded)
```

The current analog network payload is sized for 320 bytes per frame, with the packetizer copying the application-provided buffer directly into the on-wire message.

G.711 μ-law details, if used by the source audio path, remain codec-layer behavior above the network framing described here.

### Ring Buffer Architecture

Each protocol uses a fixed-size ring buffer for received data:

```cpp
RingBuffer m_rxDMRData(NET_RING_BUF_SIZE, "DMR Net Buffer");     // 4098 bytes
RingBuffer m_rxP25Data(NET_RING_BUF_SIZE, "P25 Net Buffer");     // 4098 bytes
RingBuffer m_rxP25P2Data(NET_RING_BUF_SIZE, "P25 Phase 2 Net Buffer"); // 4098 bytes
RingBuffer m_rxNXDNData(NET_RING_BUF_SIZE, "NXDN Net Buffer");   // 4098 bytes
RingBuffer m_rxAnalogData(NET_RING_BUF_SIZE, "Analog Net Buffer"); // 4098 bytes
```

**Operations:**

- `addData(data, length)`: Add received data to buffer
- `dataSize()`: Query current buffer occupancy
- `getData()`: Read data from buffer
- `clear()`: Empty buffer

**Buffer Sizing:**

4098-byte buffers provide protocol-specific buffering based on on-wire packet sizes (plus `PACKET_PAD`):
- DMR (`55 + 8 = 63` bytes): ~65 frames
- P25 LDU1 (`193 + 8 = 201` bytes): ~20 frames
- P25 LDU2 (`181 + 8 = 189` bytes): ~21 frames
- P25 Phase 2 (`66 + 8 = 74` bytes): ~55 frames
- NXDN (`74 + 8 = 82` bytes): ~49 frames
- Analog (`344 + 8 = 352` bytes): ~11 frames

### Packet Fragmentation

`PacketBuffer` transports logical objects that are too large for one ordinary
DVM application message. Current users include replicated lookup files, active
peer and patch-status JSON, radio aliases, FNE topology, talkgroup RID admission
data, and encrypted key-container inventory/update data.

Packet buffering is an application layer above RTP/FNE. Each fragment is a
complete 544-byte DVM application message and receives its own RTP header, FNE
header, CRC-16, function/subfunction, peer ID, and common transfer stream ID:

```text
Logical object
    |
    +-- optional zlib compression
    |
    +-- PacketBuffer fragment 0 (544 bytes) -- RTP/FNE datagram 0
    +-- PacketBuffer fragment 1 (544 bytes) -- RTP/FNE datagram 1
    +-- ...
    +-- PacketBuffer fragment N (544 bytes) -- RTP/FNE datagram N

Unencrypted fragment datagram:
+----------------+----------------------+---------------------------+
| RTP header     | RTP extension/FNE    | PacketBuffer fragment     |
| 12 bytes       | 20 bytes             | 544 bytes                 |
+----------------+----------------------+---------------------------+
                         total UDP payload: 576 bytes
```

The function/subfunction identifies what the reassembled object means. The
PacketBuffer header only describes fragmentation and compression; it does not
contain an application type or transfer ID.

#### PacketBuffer constants and limits

| Constant | Value | Meaning |
|---|---:|---|
| `FRAG_SIZE` | 544 bytes | Fixed transmitted fragment size |
| `FRAG_HDR_SIZE` | 10 bytes | Legacy fragment header |
| `FRAG_BLOCK_SIZE` | 534 bytes | Legacy payload capacity per fragment |
| `EXTENDED_FRAG_HDR_SIZE` | 12 bytes | Extended fragment header |
| `EXTENDED_FRAG_BLOCK_SIZE` | 532 bytes | Extended payload capacity per fragment |
| `MAX_FRAGMENT_SIZE` | 8 MiB | Maximum compressed and uncompressed logical size |
| `MAX_BLOCK_CNT` | 256 | Maximum legacy block count |
| `MAX_EX_BLOCK_CNT` | 65,535 | Maximum extended block count |

The encoder selects the legacy format when compressed length is at most
`256 * 534 = 136,704` bytes. A larger compressed object uses the extended
format. Selection is implicit: the decoder makes the same decision from the
encoded compressed-length field. There is no separate version bit.

#### Legacy fragment format

The legacy format uses 8-bit block fields. Only block zero carries nonzero size
metadata; bytes 0-7 are zero in subsequent blocks.

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 Uncompressed Length (block 0)                 |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  Compressed Length (block 0)                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Block Number  |  Last Block   |                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
|                                                               |
|                    Fragment Payload (534 bytes)               |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
                         544 bytes total
```

`Last Block` is the zero-based final block number, not the number of blocks.
Therefore `blockCount = lastBlock + 1`. For example, a three-fragment transfer
uses block numbers 0, 1, and 2 and encodes `Last Block = 2`.

#### Extended fragment format

The extended format repeats both size fields in every fragment. This allows any
extended block to establish and validate the transfer metadata before block zero
arrives. Its block fields are 16-bit big-endian values.

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Uncompressed Length                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Compressed Length                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Block Number          |          Last Block           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
|                    Fragment Payload (532 bytes)               |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
                         544 bytes total
```

The final fragment is zero-padded to 544 bytes on the wire. `Fragment::blockSize`
records the meaningful bytes generated for that block, but senders transmit
`FRAG_SIZE`; reassembly copies only the bytes remaining in `compressedLength`.

#### Encode operation

`PacketBuffer::encode(data, length)` performs the following operation:

```text
Input object and uncompressed length
              |
              v
       clear old fragment state
              |
              v
   compression enabled for this PacketBuffer?
       | yes                         | no
       v                             v
 zlib-compress                  copy input bytes
       +-------------+---------------+
                     v
 validate nonzero compressed length and both lengths <= 8 MiB
                     |
                     v
 compressed length > 136,704 bytes?
       | yes                         | no
       v                             v
 extended header/532 B          legacy header/534 B
       +-------------+---------------+
                     v
 blockCount = ceil(compressedLength / blockPayloadSize)
                     |
                     v
 allocate and zero one 544-byte Fragment for each block
                     |
                     v
 encode sizes, block number, last-block value, and payload slice
                     |
                     v
 store Fragment objects in `fragments`, indexed by block ID
```

`encode()` returns `true` after building the in-memory fragment map. It does not
send packets. The caller iterates `pkt.fragments`, sends each fragment with the
chosen function/subfunction and one shared stream ID, commonly sleeps 60 ms
between blocks to pace the transfer, and finally calls `clear()`.

All current FNE PacketBuffer call sites construct buffers with compression
enabled. The class also supports uncompressed operation; in that mode the
compressed-length field equals the uncompressed length and decode skips zlib.

#### Decode and reassembly operation

`decode(fragment, &message, &outLength)` returns `true` only when that call
completes the logical object. `false` means either that more blocks are required
or that the fragment was rejected; callers use logging and buffer state to
distinguish those cases.

```text
Receive one 544-byte fragment
              |
              v
read uncompressed/compressed lengths
              |
              v
select legacy or extended format from compressed length
              |
              v
decode block number and last block; calculate blockCount
              |
              v
validate block range, count, sizes, and format consistency
              |
              +-- invalid/duplicate --> log; reject (some errors clear assembly)
              |
              v
copy fixed payload region into a newly owned Fragment
              |
              v
insert by block number (arrival order need not be sequential)
              |
              v
fragments.size() == blockCount?
       | no                          | yes
       v                             v
 return false                 require block zero and size metadata
                                     |
                                     v
                           revalidate expected block count
                                     |
                                     v
                           copy blocks 0..N into compressed buffer
                                     |
                                     v
                           compression enabled?
                             | yes             | no
                             v                 v
                         decompress       require equal lengths
                             +--------+--------+
                                      v
                           verify final uncompressed length
                                      |
                                      v
                         allocate output with `new[]`, clear assembly,
                         set outLength, and return true
```

Validation includes:

- current block must be less than the declared block count;
- legacy count cannot exceed 256 and extended count cannot exceed 65,535;
- compressed and uncompressed sizes must be nonzero and no greater than 8 MiB;
- calculated block count must match `ceil(compressedLength / blockSize)`;
- legacy nonzero blocks must not claim size metadata;
- fragments in one assembly must agree on format and block count;
- extended fragments must also agree on both size fields;
- duplicate block numbers are ignored; and
- every block from zero through the declared final block must exist before copy.

The returned `message` is allocated with `new[]`; the successful caller owns it
and must release it with `delete[]`. `clear()` deletes every retained fragment
payload and fragment object and empties the map. Destruction calls `clear()`.

#### Transfer identity and concurrent receive state

PacketBuffer itself has no stream field. FNE metadata handlers associate an
assembly with both the authenticated peer and the RTP/FNE stream ID:

```text
PacketBufferMap
  key: peerId
  value: PacketBufferEntry
           +-- mutex
           +-- streamId
           +-- unique_ptr<PacketBuffer>
```

`MetadataNetwork` maintains separate maps for key updates, active-peer
replication, patch-status replication, and topology lists. A handler obtains the
entry for the peer, locks its mutex, and compares the incoming stream ID. A
stream mismatch clears or rejects the old assembly according to that operation.
The entry is erased only if the map still refers to the same shared entry, so a
stalled worker cannot erase a replacement transfer.

Peer-side `Network` and FNE `PeerNetwork` receivers instead keep a distinct
long-lived PacketBuffer member for each replicated dataset. The surrounding
packet handler resets that member on stream changes and clears it after success
or fatal validation/application errors.

#### Functions and subfunctions using PacketBuffer

The following table lists current PacketBuffer wire users. `NOP` means the
primary function alone identifies the operation.

| Function | Subfunction | Direction | Reassembled content and consumer |
|---|---|---|---|
| `MASTER` | `MASTER_SUBFUNC_TG_ADMIT` (`0x04`) | FNE -> peer | Binary talkgroup-to-admitted-RID dataset; decoded by the common peer `Master` handler |
| `RADIO_ALIAS_SYNC` | `NOP` | FNE -> requesting peer | Radio alias lookup data; decoded by the common peer radio-alias handler |
| `KEYS_INVENTORY` | `NOP` | FNE -> remote inventory requester | Serialized encrypted-key-container inventory response |
| `KEYS_UPDATE` | `NOP` | Remote requester -> FNE metadata listener | Authenticated encrypted key-container update data phase |
| `REPL` | `REPL_TALKGROUP_LIST` (`0x00`) | FNE -> neighbor `PeerNetwork` | Talkgroup-rules file; installed/reloaded by the receiving FNE peer link |
| `REPL` | `REPL_RID_LIST` (`0x01`) | FNE -> neighbor `PeerNetwork` | RID ACL/lookup file |
| `REPL` | `REPL_PEER_LIST` (`0x02`) | FNE -> neighbor `PeerNetwork` | Peer-list file |
| `REPL` | `REPL_RID_ALIAS_LIST` (`0x03`) | FNE -> neighbor `PeerNetwork` | Radio-alias file |
| `REPL` | `REPL_ACT_PEER_LIST` (`0xA2`) | Child/neighbor `PeerNetwork` -> FNE metadata listener | `REPL`-tagged JSON array of active peers |
| `REPL` | `REPL_PATCH_STATUS` (`0xA4`) | FNE <-> neighbor FNE | `REPL`-tagged JSON patch-status object |
| `NET_TREE` | `NET_TREE_LIST` (`0x00`) | Child/neighbor `PeerNetwork` -> FNE metadata listener | `REPL`-tagged serialized spanning-tree JSON array |

The ordinary RID, talkgroup, peer, and alias replication subfunctions are
decoded in `PeerNetwork` with dataset-specific PacketBuffer members. Active-peer,
patch-status, and tree-list uploads are decoded in `MetadataNetwork` with
per-peer `PacketBufferEntry` maps because worker tasks can process fragments from
multiple neighbor FNEs concurrently.

#### MASTER / TG admission transfer

```text
TrafficNetwork::writePeerTGIDAdmission
  build binary payload:
    repeated talkgroup records and admitted RID values
  -> PacketBuffer(compression=true)
  -> MASTER / MASTER_SUBFUNC_TG_ADMIT fragments
  -> peer Network::PacketHandler::master
  -> m_tgAdmissionPkt.decode()
  -> replace in-memory talkgroup RID admission map
```

All fragments share the generated stream ID. The peer tracks the admission
stream and clears partial state when a different stream supersedes it.

#### REPL lookup-list transfers

```text
FNE TrafficNetwork                        Neighbor FNE PeerNetwork
      |                                             |
      | serialize lookup file/data                  |
      | compress + fragment                         |
      |                                             |
      | REPL/TALKGROUP_LIST fragments ------------> | m_tgidPkt
      | REPL/RID_LIST fragments ------------------> | m_ridPkt
      | REPL/PEER_LIST fragments -----------------> | m_pidPkt
      | REPL/RID_ALIAS_LIST fragments ------------> | m_ridAliasPkt
      |                                             |
      |                                  decode complete object
      |                                  write temporary/target file
      |                                  reload corresponding lookup
```

The receiving `PeerNetwork` can use a randomized temporary filename when it is
not configured to persist the replicated ACL. After a successful reload it marks
the neighbor link replica-capable and invokes the replica callback when present.

#### Active-peer replication

```text
Child FNE PeerNetwork::writePeerLinkPeers
  JSON array -> prepend `REPL` application tag/header
  -> PacketBuffer -> REPL/REPL_ACT_PEER_LIST
  -> upstream MetadataNetwork
  -> validate connected neighbor + replica permission + source address
  -> per-peer/stream reassembly
  -> parse JSON array
  -> update replicated active-peer state
```

#### Patch-status replication

Patch status is bidirectional between eligible FNE neighbors. The sender
serializes a JSON object, prepends the `REPL` tag/header, fragments it, and sends
`REPL_PATCH_STATUS`. The receiver requires at least the eight-byte replication
prefix after reassembly, parses the remaining bytes as a JSON object, and passes
it to the local patch-status processor or callback.

#### Network-tree transfer

```text
PeerNetwork::writeSpanningTree
  SpanningTree::serializeTree(root) -> JSON array
  -> prepend `REPL` tag/header
  -> PacketBuffer
  -> NET_TREE / NET_TREE_LIST fragments on metadata path
  -> MetadataNetwork validates neighbor identity/address/class
  -> per-peer and stream-locked reassembly
  -> parse JSON array
  -> SpanningTree::deserializeTree under tree lock
  -> send NET_TREE_DISC for discovered duplicate peer paths
```

`NET_TREE_DISC` itself is a small control message and does not use PacketBuffer.

#### Radio-alias synchronization

The FNE answers a radio-alias synchronization request by encoding the alias data
with PacketBuffer and returning `RADIO_ALIAS_SYNC/NOP` fragments on one stream.
The peer's `m_radioAliasSyncPkt` reassembles the object, checks that lookup update
is enabled and an alias lookup exists, then installs/reloads the data. The
request/control frame itself is not a PacketBuffer object.

#### Key inventory and key update

Key inventory is a request/fragmented-response operation. The FNE serializes the
inventory, compresses and fragments it, and directly responds to the requester's
address with `KEYS_INVENTORY/NOP`; this special path can serve an authorized
remote requester that is not logged in as a standard peer.

Key update is a two-phase inbound operation:

```text
Remote requester                              FNE MetadataNetwork
       |                                                 |
       | KEYS_UPDATE 80-byte authentication frame        |
       |-----------------------------------------------> |
       |                    verify remote salt/hash      |
       |                    reserve peer/stream entry    |
       |                                                 |
       | KEYS_UPDATE PacketBuffer fragment 0             |
       |-----------------------------------------------> |
       | KEYS_UPDATE PacketBuffer fragment 1..N          |
       |-----------------------------------------------> |
       |                    reassemble/decompress        |
       |                    write temporary container    |
       |                    atomically rename/install    |
       |                    reload crypto lookup         |
```

The 80-byte authentication frame is not a PacketBuffer fragment. Data-phase
frames must be at least `FRAG_SIZE`, must use the authenticated stream ID, and
are rejected if no reserved update entry exists. A concurrent update for the
same peer receives `KEYS_UPDATE/KEYS_UPDATE_STATUS` with busy status. The
current implementation does not send a success-status frame after installation.
Installation uses a peer/stream-specific temporary file and atomic rename before
the crypto lookup is reloaded.

#### Verification coverage

`tests/network/PacketBuffer_Tests.cpp` exercises the wire and state-machine
properties described above. Its focused `[network][packetbuffer]` cases cover:

- uncompressed, compressed, and out-of-order reassembly;
- duplicate-fragment handling and rejection of fragments beyond the declared
  block count;
- rejection of oversized metadata and invalid zlib data;
- legacy encoding through the 256-block limit and transition to extended
  encoding above that threshold; and
- extended-format reassembly when block zero arrives last.

These tests validate PacketBuffer itself. Application handlers separately remain
responsible for authenticating the peer, binding fragments to the expected
stream, validating the reassembled file or JSON schema, applying it atomically
where required, and clearing operation-specific state on failure.

---

## 8. Stream Multiplexing

### Stream Identifiers

Each call/session uses a unique 32-bit stream ID:

```cpp
uint32_t streamId = m_random.next(); // Generate random stream ID
```

**Stream ID Purposes:**

- Distinguish concurrent calls on different talkgroups
- Associate related frames within a single call
- Track RTP timestamps per stream
- Support multiple simultaneous calls

**Special Values:**

- `RTP_END_OF_CALL_SEQ` (65535): End-of-call marker
- `0x00000000`: Invalid/uninitialized

### RTPStreamMultiplex Class

Manages multiple concurrent RTP streams:

```cpp
class RTPStreamMultiplex {
private:
    std::unordered_map<uint32_t, uint16_t> m_streamSeq;
    
public:
    uint16_t getSequence(uint32_t streamId);
    void setSequence(uint32_t streamId, uint16_t seq);
    void eraseSequence(uint32_t streamId);
};
```

**Sequence Tracking:**

Each stream maintains its own RTP sequence counter:

```cpp
uint16_t sequence = m_mux->getSequence(streamId);
sequence = (sequence + 1) % 65536;
m_mux->setSequence(streamId, sequence);
```

### Receive-Side Stream Processing

Incoming packets are validated and routed by stream ID:

On an FNE, accepted DMR, P25 Phase 1, P25 Phase 2, and NXDN traffic is dispatched through the shared inbound worker pool with a per-stream ordering key. Frames for one peer/SSRC, stream, direction, and protocol lane execute FIFO, while unrelated calls can execute concurrently. Dispatch does not wait for a missing sequence number or call header; RTP validation and the protocol late-entry rules continue to handle those cases.

```cpp
MULTIPLEX_RET_CODE Network::verifyStream(uint16_t* lastRxSeq) {
    uint16_t rtpSeq = rtpHeader.getSequence();
    
    // Check for duplicate
    if (rtpSeq == *lastRxSeq) {
        return MULTIPLEX_DUP;
    }
    
    // Check for out-of-order
    if (rtpSeq < *lastRxSeq && ((*lastRxSeq - rtpSeq) < 100U)) {
        return MULTIPLEX_OLDPKT;
    }
    
    // Check for missed packets
    if ((rtpSeq - *lastRxSeq) > 1) {
        return MULTIPLEX_MISSING;
    }
    
    *lastRxSeq = rtpSeq;
    return MULTIPLEX_OK;
}
```

**Return Codes:**

- `MULTIPLEX_OK`: Valid next packet
- `MULTIPLEX_DUP`: Duplicate packet (discard)
- `MULTIPLEX_OLDPKT`: Out-of-order old packet (discard)
- `MULTIPLEX_MISSING`: Gap detected (warn but continue)

### Call Collision Handling

The FNE master detects and resolves call collisions:

```cpp
// Check for existing call on target talkgroup
if (isTargetInCall(dstId)) {
    // Send busy denial
    writeInCallCtrl(peerId, NET_ICC::BUSY_DENY, 
                    NET_SUBFUNC::PROTOCOL_SUBFUNC_DMR, 
                    dstId, slotNo, streamId);
    return;
}
```

**Collision Timeout:**

Configured call-state and hang timers prevent stale call records; the effective
timeout is owned by the current FNE configuration and call handler.

---

## 9. Security

### Authentication

SHA256-based digest authentication:

**Process:**

1. Peer sends `RPTL` login message (`TAG_REPEATER_LOGIN` + peer ID)
2. Master generates random 32-bit salt for that login exchange
3. Master returns the salt in the `ACK` payload for `RPTL`
4. Peer computes: `SHA256(salt || password)`
5. Peer sends digest in `RPTK` (`TAG_REPEATER_AUTH` + peer ID + digest)
6. Master computes the same digest and validates

**Implementation:**

```cpp
size_t size = m_password.size();
uint8_t* in = new uint8_t[size + sizeof(uint32_t)];
::memcpy(in, m_salt, sizeof(uint32_t));
for (size_t i = 0U; i < size; i++)
    in[i + sizeof(uint32_t)] = m_password.at(i);

edac::SHA256 sha256;
sha256.buffer(in, (uint32_t)(size + sizeof(uint32_t)), out + 8U);
```

**Security Properties:**

- Reduces replay risk by using per-login random salt
- Password never transmitted in cleartext
- A captured salt and digest can be used to test password guesses offline; use a strong, unique password

### Encryption

Optional AES-256-CBC encryption is implemented as UDP payload wrapping at the socket layer:

```cpp
void Network::setPresharedKey(const uint8_t* presharedKey) {
    m_socket->setPresharedKey(presharedKey);
}
```

**Key Management:**

- 32-byte preshared key configured out-of-band
- Same key used for all peers (shared secret)
- Encrypts entire UDP payload (RTP + headers + data)

**Encryption Algorithm:**

The implementation uses AES-256-CBC (Cipher Block Chaining mode):
- **Algorithm**: AES-256-CBC
- **Key Size**: 256 bits (32 bytes)
- **Block Size**: 128 bits (16 bytes)
- **IV**: A fresh 16-byte initialization vector is generated for each datagram and appended after the ciphertext
- **Padding**: Zero-padding to the AES block boundary
- **Wire Layout**: Two-byte `0xC0FE` leader, block-aligned ciphertext, then the 16-byte IV

**Runtime Behavior:** When preshared-key wrapping is enabled, receive logic drops datagrams that do not carry the `0xC0FE` leader. This is transport wrapping around the existing RTP/FNE payload, not SRTP.

This wrapper provides transport confidentiality but does not authenticate the ciphertext. Deployments requiring authenticated transport should use an additional protected network layer such as a VPN or IPsec.

### Access Control

Multiple layers of access control:

**Radio ID (RID) Control:**

```cpp
// Whitelist/blacklist updates
NET_FUNC::MASTER + NET_SUBFUNC::MASTER_SUBFUNC_WL_RID
NET_FUNC::MASTER + NET_SUBFUNC::MASTER_SUBFUNC_BL_RID
```

**Talkgroup Control:**

```cpp
// Active/inactive talkgroup lists
NET_FUNC::MASTER + NET_SUBFUNC::MASTER_SUBFUNC_ACTIVE_TGS
NET_FUNC::MASTER + NET_SUBFUNC::MASTER_SUBFUNC_DEACTIVE_TGS
```

**Peer-Level ACL:**

- Peer ID validation
- IP address restrictions
- Shared-password challenge-response authentication for the UDP peer protocol; REST HTTPS certificates are a separate facility

**Configuration and Policy Controls:**

- RID and talkgroup lookup policy controls whether unknown or unauthorized sources are admitted.
- Talkgroup rules control affiliation requirements and peer inclusion/exclusion.
- Unit-to-unit routing is controlled by the current FNE call handlers, talkgroup/RID policy, unit-route registry, and per-peer permissions.
- Per-peer `allowUnitToUnit` policy can further restrict private-call ingress and egress.

---

## 10. Quality of Service

### Packet Sequencing

RTP sequence numbers detect packet loss and reordering:

```cpp
uint16_t m_pktSeq = 0;
m_pktSeq = (m_pktSeq + 1) % 65536;

rtpHeader.setSequence(m_pktSeq);
```

**Monitoring:**

Receiver stream state verifies the active stream ID and RTP sequence behavior.
When enabled, `AdaptiveJitterBuffer` separately records total, reordered,
dropped, and timed-out frames.

### Acknowledgments

Critical messages require acknowledgment:

**ACK/NAK Protocol:**

```cpp
// Send message requiring ACK
writeMaster(opcode, data, length, pktSeq, streamId);

// Wait for response
if (response == NET_FUNC::ACK) {
    // Success
} else if (response == NET_FUNC::NAK) {
    // Failure - handle error
}
```

**NAK Reasons:**

- Authentication failure
- ACL rejection
- Invalid configuration
- Protocol error
- Resource unavailable

### Connection Retry Logic

Failed connections are retried on the configured retry timer. The standard
retry timeout is fixed; duplicate-connection handling temporarily selects the
longer duplicate retry timeout rather than applying exponential backoff:

```cpp
Timer m_retryTimer(1000U, DEFAULT_RETRY_TIME); // 10 seconds
uint32_t m_retryCount = 0U;
const uint32_t MAX_RETRY_BEFORE_RECONNECT = 4U;

if (m_retryTimer.isRunning() && m_retryTimer.hasExpired()) {
    m_retryCount++;
    
    if (m_retryCount >= MAX_RETRY_BEFORE_RECONNECT) {
        // Give up, trigger reconnection
        close();
        open();
        m_retryCount = 0U;
    } else {
        // Retry transmission
        retransmit();
    }
    
    m_retryTimer.start();
}
```

**Retry Limits:**

- Standard: 4 retries before reconnect
- HA mode: 2 retries before failover
- Duplicate connection: 2 retries with 60-minute delay

### Jitter Buffering

The 4098-byte protocol ring buffers are receive queues. RTP reordering is
implemented separately by `AdaptiveJitterBuffer` on enabled FNE peer paths:

- in-order frames use a fast delivery path;
- out-of-order frames can be retained and released in sequence;
- missing-frame gaps are released after a configured wait; and
- total, reordered, dropped, and timed-out frame counters are maintained.

The supported depth range is 2-8 frames and wait range is 10,000-200,000
microseconds. Defaults are four frames and 40,000 microseconds.

**Buffer Management:**

```cpp
// Add received data
m_rxDMRData.addData(data, length);

// Check fill level
if (m_rxDMRData.dataSize() >= DMR_FRAME_LENGTH_BYTES) {
    // Read frame
    UInt8Array frame = readDMR(ret, frameLength);
    // Process frame...
}
```

### Latency Optimization

**Low-Latency Techniques:**

1. **Bounded Copies**: Keep framing and routing copies limited to validated message lengths
2. **Thread Pool**: Asynchronous packet processing
3. **UDP Socket Tuning**: Platform socket buffers should be tuned from observed drops and queue behavior
4. **Stream Separation**: Keep concurrent stream state isolated per peer
5. **Direct Routing**: Minimize master-side processing

**Latency:**

No universal end-to-end latency is asserted. Network path, worker load,
encryption, protocol cadence, jitter-buffer wait, and downstream RF/audio
processing all contribute and should be measured in the target deployment.

---

## 11. Network Diagnostics

### Activity Logging

Peers can transfer activity logs to master:

```cpp
bool BaseNetwork::writeActLog(const char* message) {
    uint32_t len = (uint32_t)::strlen(message);
    
    uint8_t* buffer = new uint8_t[len];
    ::memcpy(buffer, message, len);
    
    bool ret = writeMaster({ NET_FUNC::TRANSFER, 
                            NET_SUBFUNC::TRANSFER_SUBFUNC_ACTIVITY },
                           buffer, len, pktSeq, streamId,
                           m_useAlternatePortForDiagnostics);
    
    delete[] buffer;
    return ret;
}
```

**Activity Log Events:**

- Call start/end
- Affiliation changes
- Registration events
- Grant requests/denials
- Error conditions

### Diagnostic Logging

Detailed diagnostic logs for troubleshooting:

```cpp
bool BaseNetwork::writeDiagLog(const char* message) {
    uint32_t len = (uint32_t)::strlen(message);
    
    uint8_t* buffer = new uint8_t[len];
    ::memcpy(buffer, message, len);
    
    bool ret = writeMaster({ NET_FUNC::TRANSFER,
                            NET_SUBFUNC::TRANSFER_SUBFUNC_DIAG },
                           buffer, len, pktSeq, streamId,
                           m_useAlternatePortForDiagnostics);
    
    delete[] buffer;
    return ret;
}
```

**Diagnostic Information:**

- Packet statistics
- Buffer utilization
- Timing measurements
- Protocol state changes
- Error details

### Status Transfer

Peers report status as JSON:

```cpp
bool BaseNetwork::writePeerStatus(json::object obj) {
    std::string json = json::object(obj).serialize();
    
    return writeMaster({ NET_FUNC::TRANSFER,
                        NET_SUBFUNC::TRANSFER_SUBFUNC_STATUS },
                       (uint8_t*)json.c_str(), json.length(),
                       pktSeq, streamId,
                       m_useAlternatePortForDiagnostics);
}
```

**Illustrative Status Fields:**

The exact JSON object is produced by the calling application. The following is
an example shape, not a mandatory FNE wire schema:

```json
{
    "peerId": 1234567,
    "connected": true,
    "rxFrequency": 449000000,
    "txFrequency": 444000000,
    "dmrEnabled": true,
    "p25Enabled": true,
    "nxdnEnabled": false,
    "callsInProgress": 2,
    "txQueueDepth": 0,
    "rxQueueDepth": 3
}
```

### Metadata Network Port

Current FNE runtime uses a separate `MetadataNetwork` listener for activity log transfer, diagnostic transfer, status transfer, peer announcement and packet-buffered replication metadata:

```cpp
class MetadataNetwork : public BaseNetwork {
private:
    TrafficNetwork* m_trafficNetwork;
    uint16_t m_port;              // Bound to master port + 1
    ThreadPool m_threadPool;

public:
    void processNetwork();        // Process metadata / transfer packets
};
```

`HostFNE::createMasterNetwork()` creates `TrafficNetwork` on the configured master port and `MetadataNetwork` on `master.port + 1`.

**Benefits:**

- Isolate diagnostic traffic from operational traffic
- Different QoS/priority handling
- Optional firewall rules
- Reduced congestion on main traffic port

### Network Statistics

The FNE records subsystem-specific call, grant, activity, and packet-data events
through its metrics logging implementation. Adaptive jitter buffers expose
total, reordered, dropped, and timed-out frame counts. UDP sockets maintain
their implemented counters, and runtime maps expose connected-peer/call state to
the owning services. This does not imply that packet-loss percentage, average
latency, aggregate bandwidth, and every queue depth are universally calculated.

**Monitoring Tools:**

- Real-time web dashboard
- REST API for metrics
- Optional InfluxDB integration in `src/fne/network/influxdb`
- Additional external monitoring may consume logs or REST data, but Prometheus and SNMP exporters are not implemented by this stack

---

## 12. Performance Considerations

### Scalability

**FNE Master Scalability:**

The configured connection limit has a hard maximum of 250 peers. This is a
configuration bound, not a published benchmark result. Supported call count,
throughput, CPU load, and memory depend on hardware, enabled protocols, traffic
mix, logging, encryption, and topology. Numerical capacity claims require a
reproducible benchmark and build revision.

**Scaling Techniques:**

1. **Thread Pool**: Asynchronous packet processing
2. **Concurrent Collections**: Used for selected shared maps and runtime state
3. **Per-Peer State**: Separates sessions and stream multiplexing
4. **Metadata Listener**: Moves eligible auxiliary transfers off the traffic port
5. **Efficient Lookups**: Hash maps are used for peer and stream lookup

### Network Bandwidth

**Per-Call Bandwidth (Approximate):**

| Protocol | Codec | Bandwidth |
|----------|-------|-----------|
| DMR | AMBE+2 | ~7 kbps |
| P25 | IMBE | ~9 kbps |
| NXDN | AMBE+2 | ~7 kbps |
| Analog | Application-selected 8-bit audio | payload rate depends on packet cadence; 320 audio bytes per network message |

**Overhead:**

- RTP header: 12 bytes
- FNE header: 20 bytes
- UDP header: 8 bytes
- IP header: 20 bytes (IPv4) or 40 bytes (IPv6)
- **Total overhead: 60-80 bytes per packet**

**Packet Rates:**

- DMR: ~50 packets/second
- P25: ~50 packets/second
- NXDN: ~25 packets/second
- Analog: 50-100 packets/second

### CPU Optimization

**Hot Paths:**

1. **RTP Encoding/Decoding**: Inline functions, avoid branches
2. **CRC Calculation**: Table-driven algorithm
3. **Buffer Operations**: memcpy optimization, alignment
4. **Hash Functions**: Fast hash for peer lookups
5. **Timestamp Math**: Integer arithmetic, avoid floating point

**Profiling Results:**

No reproducible profiling results are currently included with this note. RTP
encoding, CRC calculation, allocation/copying, worker dispatch, policy lookup,
and protocol routing should be profiled together under a representative workload.

### Memory Management

**Memory Allocation:**

- **Static Buffers**: Ring buffers allocated at initialization
- **Packet Buffers**: Fragmentation/reassembly objects retain fragment state for large logical transfers
- **Smart Pointers**: Automatic cleanup (UInt8Array)
- **Stack Allocation**: Prefer stack for small, temporary buffers

**Memory Footprint:**

No fixed memory-footprint figures are asserted. Object size alone does not
include ring-buffer storage, maps, queued datagrams, fragment buffers, lookup
data, call handlers, worker state, encryption buffers, or allocator overhead.

### Configuration Tuning

**UDP Socket Buffers:**

Socket buffer behavior is platform-dependent. Tune operating-system buffers
from observed drops and queue behavior rather than assuming a universal 512KB
project default.

**Thread Pool Sizing:**

```cpp
ThreadPool m_threadPool(workerCnt, "fne");
// Worker count is configured and clamped by the FNE loader.
```

**Timer Intervals:**

```cpp
Timer m_maintainenceTimer(1000U, pingTime);        // 5s recommended
Timer m_updateLookupTimer(1000U, updateTime * 60U);// 15-30 min
```

**Buffer Sizes:**

```cpp
#define NET_RING_BUF_SIZE 4098U  // 4KB ring buffers
// Increase for high-latency or high-jitter networks
```

### Best Practices

**Deployment:**

1. **Network**: Use dedicated VLANs for voice traffic
2. **QoS**: Mark packets with DSCP EF (Expedited Forwarding)
3. **Firewall**: Stateless rules for UDP (avoid connection tracking)
4. **MTU**: Ensure path MTU ≥ 1500 bytes (avoid fragmentation)
5. **Latency**: Target <50ms round-trip time

**Monitoring:**

1. **Log Levels**: Use ERROR/WARN in production, DEBUG for troubleshooting
2. **Metrics**: Export to time-series database (InfluxDB, Prometheus)
3. **Alerts**: Configure alerts for peer disconnections, high packet loss
4. **Dashboards**: Real-time visualization of key metrics

**Troubleshooting:**

1. **Packet Dumps**: Use `m_debug` flag to enable packet hex dumps
2. **Wireshark**: Capture UDP traffic for deep analysis
3. **Logs**: Correlate timestamps across peer and master logs
4. **Statistics**: Monitor sequence gaps, duplicate packets
5. **Network Tests**: iperf, ping, traceroute to validate network

---

## Appendix A: Message Flow Examples

### Protocol Call Flow Examples

#### Example 1: DMR Call Setup (Standard Mode)

```
Peer A (Initiator)          FNE Master              Peer B (Recipient)
    |                           |                           |
    | DMR PROTOCOL (Voice HDR)  |                           |
    |-------------------------->|-------------------------->|
    |                           | (Route based on TG)       |
    |                           |                           |
    | DMR PROTOCOL (Voice Burst)|                           |
    |-------------------------->|-------------------------->|
    |                           |                           |
    | ... (continued voice) ... |                           |
    |                           |                           |
    | DMR PROTOCOL (Terminator) |                           |
    |-------------------------->|-------------------------->|
    |                           |                           |
```

**DMR Call Flow Notes:**

- **No GRANT_REQ Required**: DMR calls can start directly with the voice header
- **FNE Routing**: The FNE master routes traffic based on destination talkgroup ID
- **Slot Assignment**: DMR supports two time slots for concurrent calls
- **ACL Enforcement**: Access control is enforced by the FNE during frame routing

#### Example 2: DMR Call Setup (FNE Authoritative Mode)

```
Peer A (Initiator)          FNE Master              Peer B (Recipient)
    |                           |                           |
    | GRANT_REQ (Optional)      |                           |
    | SrcID=123456, DstID=9     |                           |
    |-------------------------->|                           |
    |                           | (Check ACL, TG active,    |
    |                           |  channel availability)    |
    |                           |                           |
    |   DMR PROTOCOL (Grant)    |                           |
    |   [CSBK - Grant message]  |                           |
    |<--------------------------|                           |
    |                           |                           |
    | DMR PROTOCOL (Voice HDR)  |                           |
    |-------------------------->|-------------------------->|
    |                           |                           |
    | DMR PROTOCOL (Voice Burst)|                           |
    |-------------------------->|-------------------------->|
    |                           |                           |
    | ... (continued voice) ... |                           |
    |                           |                           |
    | DMR PROTOCOL (Terminator) |                           |
    |-------------------------->|-------------------------->|
    |                           |                           |
```

**FNE Authoritative Mode:**

- **GRANT_REQ**: Used when FNE operates in authoritative/trunking mode
- **Grant Response**: FNE responds with protocol-specific grant message (DMR CSBK, P25 GRANT, NXDN VCALL_ASSGN)
- **Pre-Call Authorization**: FNE validates call before voice traffic starts
- **Channel Management**: FNE can assign specific channels or deny calls with protocol-specific denial messages
- **Busy Detection**: FNE can reject calls if target is already in a call
- **Configuration**: Enabled via FNE master configuration settings

#### Example 3: P25 Voice Call Flow

```
Peer A (Initiator)          FNE Master              Peer B (Recipient)
    |                           |                           |
    | P25 PROTOCOL (LDU1)       |                           |
    | Logical Data Unit 1       |                           |
    | [Voice + LC + LSD + ESS]  |                           |
    |-------------------------->|-------------------------->|
    |                           | (Route based on TG)       |
    |                           |                           |
    | P25 PROTOCOL (LDU2)       |                           |
    | Logical Data Unit 2       |                           |
    | [Voice + ESS + LSD]       |                           |
    |-------------------------->|-------------------------->|
    |                           |                           |
    | P25 PROTOCOL (LDU1)       |                           |
    | (Alternating LDU1/LDU2)   |                           |
    |-------------------------->|-------------------------->|
    |                           |                           |
    | ... (voice continues) ... |                           |
    |                           |                           |
    | P25 PROTOCOL (TDU)        |                           |
    | Terminator Data Unit      |                           |
    | [End of transmission]     |                           |
    |-------------------------->|-------------------------->|
    |                           |                           |
```

**P25 Call Flow Details:**

- **HDU (Header Data Unit)**: Contains call setup information, manufacturer ID, and algorithm ID
- **LDU1/LDU2 Alternation**: P25 alternates between LDU1 and LDU2 frames
  - **LDU1**: Contains Link Control (LC) information and voice IMBE frames
  - **LDU2**: Contains Encryption Sync (ESS) and voice IMBE frames
- **Low Speed Data (LSD)**: Both LDU1 and LDU2 carry low-speed data channel
- **TDU (Terminator)**: Signals end of voice transmission with optional link control
- **Frame Rate**: ~50 packets/second (each LDU = 180ms of audio)
- **GRANT_REQ**: Optional, only used in FNE authoritative mode (not shown above)

#### Example 4: NXDN Voice Call Flow

```
Peer A (Initiator)          FNE Master              Peer B (Recipient)
    |                           |                           |
    | NXDN PROTOCOL (RCCH)      |                           |
    | Radio Control Channel     |                           |
    | [Call setup signaling]    |                           |
    |-------------------------->|-------------------------->|
    |                           | (Route based on TG)       |
    |                           |                           |
    | NXDN PROTOCOL (RTCH)      |                           |
    | Radio Traffic Channel     |                           |
    | [Voice Header + SACCH]    |                           |
    |-------------------------->|-------------------------->|
    |                           |                           |
    | NXDN PROTOCOL (RTCH)      |                           |
    | [Voice Frame + FACCH]     |                           |
    |-------------------------->|-------------------------->|
    |                           |                           |
    | NXDN PROTOCOL (RTCH)      |                           |
    | [Voice Frame + SACCH]     |                           |
    |-------------------------->|-------------------------->|
    |                           |                           |
    | ... (voice continues) ... |                           |
    |                           |                           |
    | NXDN PROTOCOL (RTCH)      |                           |
    | [Voice Frame - Last]      |                           |
    |-------------------------->|-------------------------->|
    |                           |                           |
    | NXDN PROTOCOL (RCCH)      |                           |
    | [Disconnect Message]      |                           |
    |-------------------------->|-------------------------->|
    |                           |                           |
```

**NXDN Call Flow Details:**

- **RCCH (Radio Control Channel)**: Carries control signaling for call setup and teardown
- **RTCH (Radio Traffic Channel)**: Carries voice and associated control data
- **SACCH (Slow Associated Control Channel)**: Embedded control channel in voice frames
- **FACCH (Fast Associated Control Channel)**: Steals voice bits for urgent signaling
- **Frame Structure**: NXDN frames contain 49 bits of encoded voice (AMBE+2)
- **Frame Rate**: ~25-50 packets/second depending on mode (4800 bps or 9600 bps)
- **Message Types**:
  - **CAC (Common Access Channel)**: Site information and idle channel data
  - **UDCH (User Data Channel)**: Short data messages
  - **Voice**: AMBE+2 encoded voice frames with embedded control data
- **GRANT_REQ**: Optional, only used in FNE authoritative mode (not shown above)

#### Example 5: Encryption Key Request and Response (KEY_REQ / KEY_RSP)

The KEY_REQ and KEY_RSP messages are used by peers to request encryption keys for securing call data. These messages flow **upstream from FNE to FNE** in a hierarchical network, allowing encryption key distribution from authoritative key management servers.

**Message Flow:**

```
Peer (dvmhost)           FNE (Child)              FNE (Parent/KMS)
    |                        |                           |
    | KEY_REQ                |                           |
    | KeyID=0x1234           |                           |
    | AlgID=0x84 (AES-256)   |                           |
    | SrcID=123456           |                           |
    |----------------------->|                           |
    |                        | KEY_REQ (forwarded)       |
    |                        | [Same parameters]         |
    |                        |-------------------------->|
    |                        |                           | (Lookup key in KMS)
    |                        |                           | (Verify peer authorization)
    |                        |                           |
    |                        |               KEY_RSP     |
    |                        |     [Encrypted Key Data]  |
    |                        |<--------------------------|
    |            KEY_RSP     |                           |
    | [Encrypted Key Data]   |                           |
    |<-----------------------|                           |
    |                        |                           |
    | (Use key for call)     |                           |
    |                        |                           |
```

**KEY_REQ Message Structure:**

The KEY_REQ message (function code `0x7C`) is sent by a peer when it needs encryption key material to participate in an encrypted call.

**Payload Format:**
```
Offset | Length | Field        | Description
-------|--------|--------------|---------------------------------------------
0-3    | 4      | Peer ID      | Requesting peer identifier
4-7    | 4      | Source ID    | Radio ID requesting the key
8-9    | 2      | Key ID       | Encryption key identifier (KID)
10     | 1      | Algorithm ID | Encryption algorithm (AlgID)
11-14  | 4      | Reserved     | Reserved for future use
```

**Algorithm IDs:**
- `0x80`: Unencrypted (cleartext)
- `0x81`: DES-OFB
- `0x84`: AES-256
- `0xAA`: ARC4
- Other values: Vendor-specific, implementation-specific, or reserved

**KEY_RSP Message Structure:**

The KEY_RSP message (function code `0x7D`) is sent in response to a KEY_REQ, containing the requested encryption key material.

**Payload Format:**
```
Offset | Length | Field         | Description
-------|--------|---------------|--------------------------------------------
0-3    | 4      | Peer ID       | Target peer identifier
4-7    | 4      | Source ID     | Radio ID for this key
8-9    | 2      | Key ID        | Encryption key identifier (KID)
10     | 1      | Algorithm ID  | Encryption algorithm (AlgID)
11     | 1      | Key Length    | Length of encrypted key material
12-N   | Var    | Key Material  | Encrypted key data (algorithm-specific)
```

**Key Distribution Flow:**

1. **Upstream Propagation:**
   - KEY_REQ messages flow **upstream** through the FNE hierarchy
   - Each FNE checks if it has the requested key
   - If not found locally, forwards to parent FNE
   - Continues until reaching a Key Management Server (KMS) or authoritative FNE

2. **Key Response:**
   - KEY_RSP flows back down the same path
   - Each FNE may cache the key for future requests
   - Final KEY_RSP delivered to requesting peer

3. **Key Caching:**
   - FNE nodes may cache keys to reduce upstream requests
   - Cache timeout based on key lifetime policies
   - Revoked keys trigger cache invalidation

**Usage Scenarios:**

- **Encrypted Voice Calls:** Peer requests key before transmitting encrypted voice
- **Trunked System Operation:** FNE distributes keys to authorized peers for talkgroup
- **Over-The-Air Rekeying (OTAR):** Dynamic key updates during operation
- **Multi-Site Systems:** Keys propagate through FNE hierarchy to remote sites

**Important Notes:**

- KEY_REQ/KEY_RSP are for **call data encryption** (voice/data payload), not network transport encryption
- Network transport uses the optional AES-256-CBC UDP wrapper described in Section 9
- Keys are transmitted encrypted over the already-secured network connection
- Only authorized peers (verified during RPTK) can request keys
- Key material format is algorithm-specific (AES keys, DES keys, etc.)

### Network Management Examples

#### Example 6: Peer Login Sequence

```
Peer                        FNE Master
  |                             |
  | RPTL (login request)        |
  |---------------------------->|
  |                             | (Generate login salt)
  |                             |
  |                Salt + ACK   |
  |<----------------------------|
  |                             |
  | RPTK (auth response)        |
  |---------------------------->|
  |                             | (Verify hash)
  |                             |
  |                         ACK |
  |<----------------------------|
  |                             |
  | RPTC (config JSON)          |
  |---------------------------->|
  |                             | (Store peer config)
  |                             |
  |                         ACK |
  |<----------------------------|
  |                             |
  | (Connected - send PINGs)    |
  |<===========================>|
  |                             |
```

#### Example 7: Affiliation Announcement

```
Peer A                      FNE Master              All Other Peers
  |                             |                           |
  | ANNOUNCE (GRP_AFFIL)        |                           |
  | SrcID=123456, DstID=789     |                           |
  |---------------------------->|                           |
  |                             | (Update affiliation DB)   |
  |                             |                           |
  |                             | ANNOUNCE (GRP_AFFIL)      |
  |                             |-------------------------->|
  |                             |                           |
  |                             | (Replicate to all peers)  |
  |                             |                           |
```

---

## Appendix B: Configuration Examples

### Peer Configuration (YAML)

```yaml
network:
    enable: true
    id: 100000
    address: master.example.com
    port: 62031
    password: "SecurePassword123"

    encrypted: false
    presharedKey: "000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F"
    kmfPresharedKey: "000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F"

    jitter: 360
    disallowUnitToUnit: false
    slot1: true
    slot2: true

    updateLookups: false
    saveLookups: false
    allowActivityTransfer: true
    allowDiagnosticTransfer: true
    allowStatusTransfer: true

    packetDump: false
    debug: false
```

Protocol enablement and RF/site metadata are configured in their maintained
sections outside `network`; HA endpoints are learned through the FNE HA exchange,
not configured through `haEnabled` or `haAddresses` keys in this host section.

### Master Configuration (YAML)

```yaml
master:
    peerId: 9000100
    address: 0.0.0.0
    port: 62031           # Traffic port; metadata listener uses port + 1

    # Authentication
    password: "SecurePassword123"

    # Scaling
    workers: 16
    connectionLimit: 100

    # Transport security
    encrypted: false
    presharedKey: "000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F"
  
    # Protocol traffic permissions
    allowDMRTraffic: true
    allowP25Traffic: true
    allowP25P2Traffic: false
    allowNXDNTraffic: true
    allowAnalogTraffic: false

    # High availability advertisements
    ha:
        enable: false
        advertisedWANAddress: 1.2.3.4
        advertisedWANPort: 62031

    # Adaptive jitter defaults
    jitterBuffer:
        enable: false
        defaultMaxSize: 4
        defaultMaxWait: 40000

    # Logging
    reportPeerPing: false
    logDenials: true
    logUpstreamCallStartEnd: true
```

These are illustrative excerpts, not complete configurations. Use
`configs/config.example.yml`, `configs/fne-config.example.yml`, their schemas,
and `tools/dvmcfggen` for complete current configuration.

---

## Appendix C: Troubleshooting Guide

### Common Issues

**Issue: Peer unable to connect to master**

- **Check**: Network connectivity (ping master)
- **Check**: Firewall rules (UDP port 62031)
- **Check**: Password configuration matches
- **Check**: Master accepting new connections
- **Solution**: Review logs for ACK/NAK messages

**Issue: High packet loss**

- **Check**: Network path MTU
- **Check**: UDP buffer sizes
- **Check**: CPU load on peer/master
- **Check**: Network congestion
- **Solution**: Increase buffer sizes, enable QoS

**Issue: Calls not routing between peers**

- **Check**: Talkgroup active on master
- **Check**: Peers have matching protocol enabled
- **Check**: Affiliation status
- **Check**: Access control lists
- **Solution**: Review master routing logic

**Issue: Authentication failures**

- **Check**: Password matches exactly
- **Check**: Clock synchronization (NTP)
- **Check**: RPTL/RPTK exchange timeout (salt ACK not received)
- **Solution**: Verify SHA256 hash calculation

### Debug Techniques

**Enable Packet Dumps:**

```cpp
m_debug = true;  // In Network, TrafficNetwork, or MetadataNetwork constructor/config
```

**Wireshark Capture:**

```bash
tcpdump -i eth0 -w capture.pcap udp port 62031
wireshark capture.pcap
```

**Log Analysis:**

```bash
# Search for specific peer ID
grep "peerId = 1234567" /var/log/dvm/dvmhost.log

# Search for NAK messages
grep "NAK" /var/log/dvm/dvmhost.log

# Monitor in real-time
tail -f /var/log/dvm/dvmhost.log | grep "NET"
```

---

## Appendix D: Glossary

| Term | Definition |
|------|------------|
| **AMBE** | Advanced Multi-Band Excitation (vocoder) |
| **DMR** | Digital Mobile Radio |
| **DSCP** | Differentiated Services Code Point |
| **FNE** | Fixed Network Equipment |
| **IMBE** | Improved Multi-Band Excitation (vocoder) |
| **LDU** | Logical Data Unit (P25) |
| **NAK** | Negative Acknowledgment |
| **NXDN** | Next Generation Digital Narrowband |
| **P25** | Project 25 (APCO-25) |
| **QoS** | Quality of Service |
| **RID** | Radio ID |
| **RTP** | Real-time Transport Protocol |
| **SSRC** | Synchronization Source |
| **TDU** | Terminator Data Unit (P25) |
| **TGID** | Talkgroup ID |
| **TSDU** | Trunking Signaling Data Unit (P25) |

---

## Appendix E: References

- **RTP (RFC 3550)**: https://tools.ietf.org/html/rfc3550
- **DMR Standard**: ETSI TS 102 361
- **P25 Standard**: TIA-102
- **NXDN Standard**: NXDN Technical Specification
- **DVM GitHub**: https://github.com/DVMProject/dvmhost
- **DVM Documentation**: https://docs.dvmproject.org

---

## Appendix F: FNE/Peer Implementation Reference

This appendix supplements the architectural chapters above with implementation-level
contracts. It does not replace the earlier diagrams or examples. Unless a payload is
explicitly described as JSON or text, multibyte integers in DVM network messages are
encoded in network byte order (most-significant byte first) with `GET_UINT*` and
`SET_UINT*` helpers.

### F.1 Control-Message Wire Formats

Every message below is the application payload carried after the 12-byte RTP header
and 20-byte combined RTP-extension/FNE header. Offsets therefore start at application
payload byte zero. The FNE `messageLength` is the exact application-payload length.

#### Common tagged control prefix

Several legacy control messages begin with a four-byte ASCII tag. The following four
bytes contain a peer ID or are reserved for alignment, depending on the operation:

```text
Application offset
  0                 3 4                 7 8
  +-------------------+-------------------+-------------------+
  | ASCII tag (4 B)   | peer ID/reserved  | fields/JSON ...   |
  +-------------------+-------------------+-------------------+
```

The tag is part of the payload and is distinct from the FNE function/subfunction.
Receivers validate both where the handler defines a tag. Other messages, including
`ANNOUNCE`, PacketBuffer fragments, and several metadata operations, begin directly
with their operation-specific fields.

#### Login and connection-control payloads

| Function | Length | Application payload |
|---|---:|---|
| `RPTL` | 8 | Four-byte `RPTL` tag followed by peer ID `uint32`; identity is repeated in the FNE peer-ID field |
| `ACK` to `RPTL` | 14 | Peer ID `uint32` at 0, two reserved bytes, salt `uint32` at 6, and four reserved tail bytes |
| `RPTK` | 40 | Four-byte `RPTK` tag, peer ID `uint32`, and 32-byte SHA-256 digest |
| `ACK` to `RPTK` | 10 | Peer ID `uint32` at 0 followed by six reserved bytes |
| `RPTC` | variable | Four-byte `RPTC` tag, four reserved bytes, and serialized peer JSON at offset 8 |
| `ACK` to `RPTC` | 11 | Peer ID `uint32`, two reserved bytes, metadata-port capability byte at 6, and four reserved tail bytes |
| `RPT_DISC` | 1 | Control byte; receipt removes or closes the authenticated connection |
| `MST_DISC` | 1 | Control byte; receipt causes the peer to leave running state and reconnect |
| `PING` | 1 | Keepalive request payload; identity and stream association are in FNE/RTP fields |
| `PONG` | 8 | Eight-byte keepalive response payload |

The exact ACK body depends on the request being acknowledged. `ACK` is not a generic
reliable-delivery envelope, and sending an arbitrary message through `writeMaster()`
does not automatically create an ACK transaction.

#### ACK and NAK layouts

```text
ACK (10 + operation-data length)
+-------------+----------+----------------------+----------------+
| peer ID     | reserved | operation data       | reserved tail  |
| uint32 BE   | 2 bytes  | begins at offset 6   | 4 bytes        |
+-------------+----------+----------------------+----------------+

NAK (12 bytes)
+------------------------------+---------------------+
| peer/reserved fields (10 B)  | reason (uint16 BE)  |
+------------------------------+---------------------+
 0                              10                   12
```

The common peer handler reads the NAK reason at offset 10. A NAK can be returned to
the source socket before a fully authenticated connection exists, which is required
for login, authentication, ACL, and maximum-connection failures.

#### Grant request and release

Grant messages use the common 24-byte protocol-message header. The fields consumed
by the grant handlers are:

```text
 0          10 11       13 14 15       17 18                 23
+--------------+-----------+--+-----------+---------------------+
| tag/header   | src RID   |R | dst ID    | control/reserved    |
| 11 bytes     | uint24 BE |  | uint24 BE | bytes               |
+--------------+-----------+--+-----------+---------------------+
```

The source RID is at offset 11 and destination ID at offset 15. Protocol and control
bits in the surrounding header determine the mode and whether the operation is a
group or unit-to-unit request. `GRANT_REL` may use `NET_GRANT_RELEASE_FAILED` to
report that the local RF-side grant could not be committed. Bytes 4-8 and the
byte 19 party flags of a P25 `GRANT_REQ` name parties by home identity (see P25
Roaming Sub-Functions); a request of 22 or 23 bytes carries no such fields and is
processed as an own-system request. For a P25 group grant made for a roaming
source, `GRANT_REL` carries the source's home Unit ID at offset 11 and its home
WACN ID and System ID in bytes 4-6 and 7-8, laid out as in `GRANT_REQ` (no party
flags); zero there means the receiver's own system, and older receivers ignore
those bytes. These bytes and party flags are reserved and must be zero unless P25
roaming was negotiated on the link. An FNE drops a release naming another system
when it is unit-to-unit or arrives on a link without P25 roaming, logging the
warning once per peer per minute with the count suppressed since.

#### In-call control

`INCALL_CTRL` uses a 15-byte application payload. The destination is the 24-bit
big-endian value at offset 11. The FNE subfunction identifies DMR, P25, P25 Phase 2,
NXDN, or analog context; the first payload/control byte identifies the command from
`NET_ICC`, including busy denial, traffic rejection, and DMR reverse-channel commands.

```text
INCALL_CTRL
+----------------------+---------------------+------+
| control/header       | destination uint24  | tail |
| offsets 0..10        | offsets 11..13      | 14   |
+----------------------+---------------------+------+
```

#### Announcement payloads

| Subfunction | Fixed/variable layout |
|---|---|
| `GRP_AFFIL` | source RID `uint24` at 0; destination TGID `uint24` at 3 |
| `GRP_UNAFFIL` | source RID `uint24` at 0 |
| `UNIT_REG` | source RID `uint24` at 0 |
| `UNIT_DEREG` | source RID `uint24` at 0 |
| `AFFILS` | count `uint32` at 0; each 8-byte entry contains RID `uint24` at `+0` and TGID `uint24` at `+4` |
| `UNIT_REGS` | count `uint32` at 0; each entry occupies 4 bytes and contains RID `uint24` at `+0` |
| `SITE_VC` | count `uint32` at 0; each entry is a peer ID `uint32` |

Unused alignment bytes in the bulk forms are reserved and are written as zero by
the current sender. Receivers validate the declared count against the received length
before walking entries.

#### Master-list update payloads

Whitelist, blacklist, active-talkgroup, and deactivated-talkgroup updates use a
tagged list form. The receiver obtains the entry count at offset 6 and reads 24-bit
IDs from the operation-specific list region. Talkgroup RID-admission data is the
PacketBuffer format described in Section 7 and has this reassembled object layout:

```text
+---------------------+
| entry count uint32  |
+---------------------+
| TGID uint32         |
| enabled byte        |
| RID count uint32    |
| RID uint32 ...      |
+---------------------+
| next TG entry ...   |
+---------------------+
```

#### Key and subscriber-operation payloads

`KEY_REQ`, `KEY_RSP`, `KEY_KEK_REQ`, and `KEY_KEK_RSP` carry an 11-byte DVM network
prefix followed by a KMM command object. The KMM object's own length and fields are
defined by the common P25 KMM codec; handlers must validate the full command length
before decoding. A response can be returned directly to the requesting peer or
forwarded through an eligible neighbor FNE.

Subscriber operations use a fixed subscriber-operation envelope followed by an
operation-specific body. The subfunction distinguishes result query, P25 subscriber
status, and operation start. The response preserves the request stream ID so the
requester can correlate it with the outstanding operation.

```text
requester             MetadataNetwork             operation store/handler
    | SUBSCRIBER_OP          |                              |
    |----------------------->| validate peer/subfunction    |
    |                        | create/query operation ------>|
    |                        |<------ status/result body     |
    |<-----------------------| same stream ID                |
```

#### Transfer, replication, HA, and topology payloads

- Activity and diagnostic transfers carry the sender's text/log payload and may be
  relayed to configured SysView peers.
- Status and patch-status transfers carry application-produced JSON. Consumers must
  not assume fields beyond the schema used by the producing application.
- Lookup replication and the large active-peer, patch, and topology objects use
  PacketBuffer as documented in Section 7.
- `REPL_HA_PARAMS` and `MASTER_HA_PARAMS` use fixed 20-byte HA parameter entries.
- `NET_TREE_DISC` carries the 32-bit peer ID whose duplicate path is to be removed.

### F.2 Function Dispatch and Authorization Matrix

`TrafficNetwork` handles the real-time/login port. `MetadataNetwork` handles the
configured master port plus one. `Network` is the ordinary peer-side receiver, while
`PeerNetwork` is an outbound neighbor-FNE connection with additional replication and
tree handlers.

| Function family | Normal direction | Listener/receiver | Required context | Response |
|---|---|---|---|---|
| `RPTL/RPTK/RPTC` | peer -> FNE | `TrafficNetwork` | Address/ACL, then challenge state | ACK or NAK |
| `RPT_DISC` | peer -> FNE | `TrafficNetwork` | Known authenticated peer | connection removal |
| `MST_DISC` | FNE -> peer | `Network` | Running peer connection | local reconnect |
| `PING/PONG` | peer <-> FNE | traffic path | Running/known connection | PONG or NAK |
| `PROTOCOL` | bidirectional | traffic path | Running, mode enabled, ACL/policy | routed frame or NAK |
| `GRANT_REQ/REL` | peer -> FNE | `TrafficNetwork` | Running, supported mode | policy result/NAK |
| `INCALL_CTRL` | bidirectional | traffic path | Running and route/call context | routed control |
| `KEY_REQ/KEY_KEK_REQ` | peer -> FNE | `TrafficNetwork` | Running, authorized key path | response, forward, or NAK |
| `MASTER` | FNE -> peer | `Network` | Running peer | local list/state update |
| `TRANSFER` | peer -> FNE | `MetadataNetwork` | Known source or permitted SysView path | consume/relay/NAK |
| `ANNOUNCE` | peer -> FNE | `MetadataNetwork` | Connected peer and enabled policy | state update/NAK |
| `SUBSCRIBER_OP` | requester <-> FNE | `MetadataNetwork` | Authorized peer/console context | correlated response |
| `RADIO_ALIAS_SYNC` | peer request, FNE response | metadata/common peer | Known peer; lookup update enabled to apply | PacketBuffer response |
| `KEYS_INVENTORY` | remote requester <- FNE | `MetadataNetwork` | Remote authentication | PacketBuffer response |
| `KEYS_UPDATE` | remote requester -> FNE | `MetadataNetwork` | Authenticated reserved stream | busy status or install |
| `REPL` | neighbor FNE <-> FNE | metadata/`PeerNetwork` | Neighbor class and replica permission | apply, relay, or NAK |
| `NET_TREE` | neighbor FNE <-> FNE | metadata/`PeerNetwork` | Neighbor identity/address/class | tree update/disconnect |

Unknown functions are not promoted to an application handler. Authorization failures
are distinguished from malformed data: a recognized but unauthorized operation can
produce `FNE_UNAUTHORIZED`; a structurally invalid recognized operation can produce
`ILLEGAL_PACKET` or the operation-specific invalid reason. Some malformed datagrams
are dropped earlier by `FrameQueue` and cannot receive a protocol NAK safely.

### F.3 Receive Validation Pipeline

```text
UDP socket receive
       |
       v
optional AES wrapper required?
       | yes: require C0 FE leader, decrypt CBC, remove wrapper/padding
       v
minimum RTP + extension/FNE header length
       v
RTP decode: version/header form, extension bit, payload type 0x56 or 0x57
       v
RTP extension/FNE decode and nonzero messageLength
       v
verify the datagram contains messageLength application bytes
       v
CRC-16 over application payload, messageLength * 8 bits
       v
listener dispatch: function -> packet handler
       v
peer ID/address/state/class/permission validation
       v
subfunction and operation-length validation
       v
parse -> policy decision -> state mutation/routing
```

The FNE CRC is calculated over the application payload only; it does not include RTP,
the RTP extension, or the FNE header. The receiver compares it before function
dispatch. The current CRC implementation is the project's CCITT-162 routine.

RTP/FNE fields and binary application fields use network byte order. Text and JSON
are byte strings and are not byte-swapped. A receiver must establish the complete
available datagram length before trusting `messageLength`; the logical field alone
does not prove that those bytes were received. At this revision, `FrameQueue::read()`
checks that the datagram contains the fixed headers and that `messageLength` is
nonzero, but does not explicitly compare `messageLength` with the remaining received
datagram bytes before copying. The length-verification box above is therefore a
required validation rule and a documented implementation hardening gap, not a claim
that the current check is already complete.

| Failure stage | Observable behavior |
|---|---|
| AES wrapper/decrypt failure | datagram dropped at socket wrapper |
| Too short for headers | logged and dropped |
| Invalid RTP, missing extension, or wrong payload type | logged and dropped |
| Invalid/zero FNE length | logged and dropped |
| CRC mismatch | logged and dropped before dispatch |
| Unknown function/subfunction | ignored or operation-level NAK according to dispatcher |
| Wrong peer/address/state | authorization/state NAK when a safe return path exists |
| Bad operation length/content | invalid/illegal NAK or logged rejection |

### F.4 Connection, Retry, HA, and Cleanup State Machines

```text
WAITING_CONNECT
      |
      v
WAITING_LOGIN -- RPTL --> WAITING_AUTHORISATION
      ^                         |
      |                         | challenge ACK / RPTK
      |                         v
      +------------------ WAITING_CONFIG
                                |
                                | RPTC accepted
                                v
                             RUNNING
                                |
              timeout / NAK / disconnect / failover
                                |
                                v
                       reconnect or alternate HA IP
```

The FNE-side connection passes through `RPTL_RECEIVED` and `CHALLENGE_SENT` before
becoming master-running. A peer is not eligible for ordinary protocol traffic merely
because an RPTL was received; authentication and configuration must complete.

Normal retry uses the configured fixed retry timer and bounded retry count. Duplicate
connection rejection selects the dedicated longer duplicate-connection delay. HA can
select another configured address after failure; it does not make in-flight UDP or
PacketBuffer operations transactional across endpoints.

Cleanup responsibilities include:

- removing timestamp state when the end-of-call RTP sequence is emitted;
- ending active call/stream ownership on terminator, timeout, or disconnect;
- clearing jitter and ordered-frame state associated with a dead stream;
- erasing PacketBuffer entries only when the map still points to that entry;
- removing active-peer, route, affiliation, and topology state when its owning peer
  is no longer valid; and
- stopping/joining worker activity before destroying its referenced network state.

### F.5 Replication and Spanning-Tree Operation

```text
neighbor login/configuration
          |
          v
classify as NEIGHBOR and evaluate replica permission
          |
          +--> lookup replication: TG / RID / peer / alias
          +--> active-peer and patch-status exchange
          +--> HA parameter propagation
          +--> serialized spanning-tree upload
                                  |
                                  v
                       deserialize under tree lock
                                  |
                    duplicate route to a peer?
                         | yes              | no
                         v                  v
                   NET_TREE_DISC       retain branch
```

Replication is not inferred solely from receipt of a `REPL` opcode. The connection
must be an eligible neighbor and the source address/identity checks must succeed.
Lookup files are reassembled, validated by their owning lookup loader, installed or
held as temporary data according to configuration, and then reloaded. A failed parse
must not replace the current live lookup.

The spanning tree describes neighbor relationships, not RTP streams. Tree updates
are serialized JSON carried by PacketBuffer. Duplicate-path detection can cause a
small `NET_TREE_DISC` control message; that message is not fragmented. Tree and
active-peer state must be reconciled when a neighbor disappears so stale routes are
not treated as reachable.

### F.6 Subscriber Operations and Unit Routing

`SubscriberOperationStore` separates operation creation from status retrieval. An
operation records protocol, kind, state, subscriber identity, timestamps, and result
information. Query and status messages use the original operation identity rather
than treating a repeated request as a new RF action.

`UnitRouteRegistry` records the current route toward a unit RID and the owning peer.
It is consulted for eligible unit-to-unit traffic; talkgroup routing continues to use
talkgroup rules and affiliation/policy state.

```text
source peer/RF
     |
     v
validate RID, mode, U2U permission and call policy
     |
     v
UnitRouteRegistry lookup(destination RID)
     | known and live                 | unknown/stale
     v                                v
route to owning peer             configured fallback/deny
     |
     v
update activity without committing an invalid route
```

Routes have cross-thread lifetime and expiry implications. Removal of a peer must
invalidate routes owned by that peer. A route learned from an unvalidated packet must
not be committed before source identity and semantic checks succeed.

### F.7 Ordered Delivery and FNE Call-Handler Pipeline

```text
TrafficNetwork::PacketHandler::protocol
             |
             +--> optional AdaptiveJitterBuffer per peer/protocol
             |
             +--> OrderedFrameQueue per logical stream
             |
             +--> TagDMRData / TagP25Data / TagP25P2Data
             |    TagNXDNData / TagAnalogData
             |
             +--> source/destination and collision checks
             +--> RID/TG/affiliation/grant policy
             +--> call-state update
             +--> selected downstream peers / parrot / RF path
```

`AdaptiveJitterBuffer` handles short network reordering before protocol processing.
`OrderedFrameQueue` is a separate call-handler mechanism keyed by stream identity; it
orders work delivered to the handler and bounds retained state. Neither mechanism is
the 4098-byte protocol ring buffer, which is a consumer-facing byte queue.

P25 Phase 2 has its own `TagP25P2Data` handler and two-slot stream context. It shares
some P25 policy and identifiers but must not be decoded or scheduled as a Phase 1 LDU.
Collision handling considers active stream ownership, source/destination, slot where
applicable, and terminator/end-of-call behavior before replacing call state.

### F.8 Packet-Data Networking

Packet data is carried inside the applicable DMR or P25 protocol payload and then
processed by dedicated FNE handlers; it is not a new RTP/FNE primary function.

```text
PROTOCOL/DMR or PROTOCOL/P25
          |
          v
TagDMRData / TagP25Data recognizes packet-data unit
          |
          +--> DMRPacketData --------> DMRPacketScheduler
          |
          +--> P25PacketData --------> P25PacketScheduler
                     |
                     +--> PacketDataState / SNDCP context
                     +--> ConventionalDataService
                     +--> IPConvergenceService / SCEP policy
                     +--> DataRouting neighbor/location selection
                     +--> VIFace IP ingress/egress when configured
```

The schedulers separate RF/network timing from parsing. P25 data state tracks data
links, IP bindings, sequence results, pending acknowledgments, and retransmission.
`DataRouting` distinguishes conventional location, known neighbor routes, and the
configured unknown-location policy. IP convergence validates the decoded payload
before injecting it into a virtual interface. These facilities extend the FNE data
plane but do not alter the RTP/FNE outer framing documented in Sections 3 and 4.

### F.9 Secondary Transports, RPC, and Virtual Interfaces

| Component | Role | Relationship to FNE peer RTP |
|---|---|---|
| `RawFrameQueue` | Raw UDP queue/socket ownership used beneath framed queues | Lower-level transport base |
| UDP `Socket` | Datagram I/O, address matching, optional encryption wrapper | Carries RTP/FNE packets |
| TCP client/listener/socket | Stream transport for services that require TCP | Not the ordinary peer RTP data path |
| `SecureTcpClient`/listener | TLS-capable TCP service transport | Separate from UDP preshared-key wrapping |
| `RPCHeader`/`NetRPC` | RPC framing and request/status exchange | Separate protocol; not an RTP extension |
| `VIFace` | Operating-system virtual IP interface and queues | Packet-data ingress/egress, not peer control |

These components share common networking utilities but must not be assumed to use
the FNE RTP header. In particular, TLS on a secure TCP service and the AES-256-CBC
UDP wrapper have different framing, authentication, and deployment properties.

### F.10 Configuration-to-Runtime Mapping

| Configuration concern | Runtime owner/effect | Compatibility or safety note |
|---|---|---|
| Master address/port | peer `Network`; FNE `TrafficNetwork` bind | Metadata convention uses master port + 1 |
| Password | login challenge/response | Strong unique values mitigate offline guessing |
| Preshared key | UDP socket wrapper | All communicating endpoints must agree exactly |
| Peer ID | RTP/FNE identity and ACL lookup | Must be unique among active peers |
| DMR/P25/NXDN/analog enable | protocol dispatcher and handlers | Disabled modes produce mode-not-enabled handling |
| Peer class/identity | `FNEPeerConnection` policy | Neighbor, standard, SysView, and console have different privileges |
| Ping/retry/timeout | `Network` and connection timers | Units must follow the loader; do not infer milliseconds from YAML names |
| HA addresses | peer endpoint selection and HA state | Endpoint changes require new connection validation |
| Jitter depth/wait | per-peer adaptive jitter buffer | Depth 2-8; wait 10,000-200,000 microseconds |
| Lookup update/save | replicated lookup handlers | Controls whether received data is applied/persisted |
| Worker count | FNE thread pool | Loader clamps the configured value |
| U2U and ACL policy | call handlers and unit routes | Applied in addition to protocol enablement |
| Packet-data/VIFace options | packet-data handlers and virtual interface | Requires platform interface privileges/configuration |

Configuration defaults are defined by the loader and example configuration, not by
this table. A configuration change is operationally valid only when the loader,
schema, address/port availability, lookup files, and communicating peer settings all
agree. Most listener, identity, key, and socket changes should be treated as requiring
a connection or process restart unless the owning application explicitly reloads them.

### F.11 Interoperability and Verification Checklist

A change to this wire protocol should be verified at all applicable layers:

1. Encode an exact known byte sequence and compare every field, including reserved
   bytes and byte order.
2. Decode an independently constructed vector, not only output from the same encoder.
3. Verify CRC rejection by changing one protected application byte.
4. Exercise zero/minimum/maximum lengths and truncated headers/payloads.
5. Exercise unknown functions, subfunctions, modes, and NAK reasons.
6. Test login success, wrong password, ACL denial, duplicate peer, timeout, and retry.
7. Test sequence wrap, loss, duplicate, reordering, terminator, and stream replacement.
8. Test PacketBuffer legacy/extended thresholds, duplicate/out-of-order blocks,
   decompression failure, and concurrent peer/stream isolation.
9. Test replication install failure without replacing live lookup state.
10. Test encrypted and unencrypted endpoints, including rejection of mixed modes.
11. Capture a complete UDP packet and confirm RTP, FNE, payload length, and CRC with
    an independent decoder.
12. Test cross-version peers before changing a stable function code, field width,
    reserved-byte interpretation, or configuration key.

Stable interoperability contracts include RTP payload type, extension layout, FNE
function/subfunction values, field widths and byte order, application payload layouts,
CRC coverage, PacketBuffer formats, login state transitions, and public configuration
keys. Changes require an explicit compatibility plan rather than silent reinterpretation.

### F.12 Source-Exact Versus Illustrative Material

The following notation is used when maintaining this TN:

- **Wire format** means byte offsets and values are an interoperability contract
  verified against encoder and decoder source.
- **State diagram** describes implemented transitions but may omit logging and
  application callbacks that do not affect the wire contract.
- **Illustrative pseudocode** explains intent and must not be copied as a literal API.
- **Example JSON** is non-normative unless a field table explicitly defines a schema.
- **Operational recommendation** is deployment guidance, not behavior automatically
  enforced by the software.

The simplified ACK/retry snippets, status JSON, bandwidth estimates, tuning guidance,
and deployment best practices earlier in this document are illustrative. The exact
source behavior, configuration loader, and application-produced schema take precedence.
Performance figures are estimates unless accompanied by a build revision, hardware,
traffic model, test duration, and reproducible measurement method.

---

## Appendix G: Source-Derived Protocol Clarifications

This appendix records additional behavior established by following current encoder,
decoder, dispatcher, and state-owner code together. It is intentionally additive to
the preceding architectural and implementation-reference material.

### G.1 RTP Header Profile Actually Used by DVM

The DVM writer emits a restricted RTP v2 profile:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|V=2|P=0|X=1|CC=0|M=0| PT=0x56 |       sequence number         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                           timestamp                           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             SSRC                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

The receiver accepts payload type `0x56` and the adjacent compatibility value `0x57`;
the current `FrameQueue` writer emits `0x56`. The RTP decoder records padding, marker,
and CSRC-count fields, but `FrameQueue` locates the extension at fixed offset 12 and
does not advance over a CSRC list or remove RTP padding. Interoperable DVM RTP packets
therefore require `CC=0` and no RTP padding. The marker bit is not used to delimit DVM
calls; the reserved sequence value `65535` supplies end-of-call signaling.

Immediately after the fixed RTP header, the extension begins with:

```text
+-------------------------+-------------------------+
| profile/type = 0x00FE   | length = 0x0004 words  |
+-------------------------+-------------------------+
```

The four 32-bit words following that extension prefix are the 16-byte FNE body. A
different extension type or word count causes `RTPFNEHeader::decode()` to reject the
packet.

### G.2 Timestamp and End-of-Call Semantics

`FrameQueue` owns a process-wide timestamp map keyed by nonzero stream ID. For the
first non-terminating packet on a stream, it seeds the timestamp from the current NTP
time representation. Each subsequent generated packet advances the stored timestamp
by integer division `8000 / 133`, which is 60 clock ticks.

```text
new nonzero stream
      |
      +-- ordinary sequence --> seed timestamp and retain map entry
      |
      +-- subsequent packet --> previous timestamp + 60
      |
      +-- sequence 65535 -----> emit terminator and erase map entry
```

A zero stream ID does not receive retained timestamp state. Sequence `65535` is a DVM
sentinel and is not part of the ordinary wrapping sequence space. Packet-sequence
helpers wrap before that value so it remains available for termination/control use.
The 60-tick increment is current implementation behavior; it must not be presented as
a universal media cadence for every encapsulated protocol.

### G.3 FNE Header Validation Boundaries

The FNE extension decoder verifies only the extension profile/type and its four-word
length before extracting the fields below:

| Combined extension offset | Width | Field |
|---:|---:|---|
| 0 | 2 | Extension type `0x00FE` |
| 2 | 2 | Extension length `0x0004` 32-bit words |
| 4 | 2 | Application-payload CRC-16 |
| 6 | 1 | Function |
| 7 | 1 | Subfunction |
| 8 | 4 | Stream ID |
| 12 | 4 | Peer ID |
| 16 | 4 | Application message length |

Function and subfunction membership are checked later by dispatchers, not by
`RTPFNEHeader::decode()`. Likewise, peer identity, SSRC relationships, source socket,
connection state, and operation length are handler-level concerns. This layering is
why successful FNE-header decoding must not be treated as packet authorization.

### G.4 Exact HA Parameter List Encoding

Both `MASTER_HA_PARAMS` and `REPL_HA_PARAMS` use the same list encoding:

```text
 0                   3 4                                      23
+---------------------+-----------------------------------------+
| data length uint32  | HA entry 0 (20 bytes)                   |
+---------------------+-----------------------------------------+
                      | peer ID uint32       offsets +0..+3     |
                      | IPv4 address uint32  offsets +4..+7     |
                      | master port uint16   offsets +8..+9     |
                      | reserved/zero        offsets +10..+19   |
                      +-----------------------------------------+
                      | HA entry 1 ...                           |
```

The first field is the byte length of all entries (`totalLength - 4`), not an entry
count. Each entry consumes 20 bytes although only its first 10 bytes currently carry
defined values. The IPv4 address is the packed 32-bit address used by the HA runtime;
IPv6 is not represented by this list format. Senders zero the complete buffer before
populating defined fields, so reserved bytes are transmitted as zero.

The current neighbor sender notes that this list may eventually require PacketBuffer,
but it is presently sent as one ordinary application message. Implementations must
therefore enforce the normal maximum message capacity rather than assuming automatic
fragmentation.

### G.5 Subscriber-Operation Envelope and Authorization

Subscriber-operation traffic is accepted only from a connected console-class peer
whose source address matches the stored connection address. Requests and responses
reserve the first 11 application bytes and carry a serialized JSON object beginning
at offset 11:

```text
+-----------------------------+-------------------------------+
| reserved envelope (11 B)    | UTF-8 JSON object             |
+-----------------------------+-------------------------------+
 0                            11                              N
```

The request must be longer than 11 bytes and no larger than `DATA_PACKET_LENGTH`.
Responses reuse the request subfunction and stream ID. The complete response,
including the 11-byte envelope, must also fit in `DATA_PACKET_LENGTH`.

#### Start-operation request

```json
{
  "protocol": "p25",
  "operation": "radio-check",
  "targetId": 1234567,
  "peerId": 1001,
  "value": 1
}
```

`protocol`, `operation`, and `targetId` are required. `peerId` is optional; zero or
absence requests route lookup by target RID. P25 supports `radio-check`,
`status-query`, `message-update`, `inhibit`, and `uninhibit`. `message-update`
requires a `uint16` `value` and a known or explicit peer route.

DMR supports `radio-check`, `inhibit`, and `uninhibit` and additionally requires
`slot` equal to 1 or 2. NXDN is named by the common constants but is not accepted by
the current start-operation dispatcher. An equivalent pending operation is rejected
rather than duplicated.

A successful start response includes `found`, `operationId`, `protocol`, `operation`,
`state`, `targetId`, `peerId`, and `requestValue`. Initial state is `pending`.

#### Operation query

An operation query may contain a `uint64` `operationId`. When supplied, the response
describes that operation if found. Every operation-query response also contains up to
the five most recent operations in `operations`. Entries include:

```text
operationId, protocol, operation, state, targetId, peerId,
requestValue, resultValue, createdAt, completedAt
```

If `operationId` is omitted, `found` reports whether any history exists. Supplying an
invalidly typed operation ID returns an error rather than falling back to history-only
semantics.

#### P25 status query

The request requires `subscriberId` as `uint32`. A successful response includes the
route peer ID, 16-bit status value, whether the status was solicited, and its observed
timestamp. A zero or unknown subscriber produces `found: false` without inventing a
status record.

### G.6 ACK Payload Construction Details

`TrafficNetwork::writePeerACK()` always allocates and clears a larger local buffer,
writes the acknowledged peer ID at offsets 0..3, copies optional operation data at
offset 6, and transmits `operationDataLength + 10` bytes. Consequently four cleared
bytes follow the copied operation data on the wire.

```text
0             3 4     5 6                    6+L-1       9+L
+---------------+-------+-------------------------+----------+
| peer ID       | zero  | operation data (L)      | zero (4) |
+---------------+-------+-------------------------+----------+
```

This explains the 14-byte login-challenge ACK (`L=4`), 10-byte authorization ACK
(`L=0`), and 11-byte configuration ACK (`L=1`). The configuration byte uses bit 7 to
advertise the alternate metadata port. The common peer reads that bit at offset 6;
when it is clear, diagnostic and activity transfer are disabled locally.

### G.7 Malformed-Input Disposition

Malformed data is rejected at the earliest layer that has enough context:

| Condition | Current disposition |
|---|---|
| RTP version other than 2 | `RTPHeader::decode()` fails; datagram dropped |
| RTP extension bit clear | dropped before FNE decode |
| RTP payload type outside `0x56/0x57` | dropped |
| Extension type/length not `0x00FE/0x0004` | dropped |
| FNE message length zero | dropped |
| Payload CRC mismatch | dropped before operation dispatch |
| Invalid RPTK or RPTC length | logged and dropped by traffic dispatcher |
| Recognized operation from wrong peer class/address | authorization NAK when safe |
| Unsupported subscriber query | JSON error response on the original stream |
| PacketBuffer incomplete | retained; `decode()` returns false |
| PacketBuffer inconsistent/invalid | logged rejection; selected errors clear state |

Two fixed-header limitations deserve explicit interoperability treatment. CSRC entries
and RTP padding are decoded as flags/counts but are not incorporated into payload
offset calculations. Also, as noted in Appendix F, received application length is not
yet explicitly compared with the datagram remainder before the payload copy. Senders
must use the restricted DVM RTP profile, and receivers should add bounds validation
before this parser is exposed to untrusted networks.

---

## Revision History

| Version | Date | Changes |
|---------|------|---------|
| 1.0 | Dec 3, 2025 | Initial documentation based on source code analysis |
| 1.1 | May 8, 2026 | Update to match current state of the codebase |
| 1.2 | Jul 8, 2026 | Corrected connection/auth flow, opcode tables, RPTC schema, ping payload, bitfields, and buffer/stream details to match current implementation |
| 1.3 | Nov 22, 2026 | Updated UDP encryption to AES-256-CBC and replaced removed private-call policy flags |
| 1.4 | Nov 22, 2026 | Source audit corrected RTP/FNE framing, packet lengths/examples, opcode tables, security statements, configuration excerpts, and unsupported performance claims while preserving the original document structure. |
| 1.5 | Nov 22, 2026 | Added detailed PacketBuffer encode/decode, legacy and extended fragment formats, validation, concurrency, ownership, and function/subfunction usage documentation with transfer diagrams. |
| 1.6 | Nov 22, 2026 | Added the additive FNE/peer implementation reference: control-message formats, dispatch and authorization, validation, state machines, replication, subscriber routing, ordered delivery, packet data, secondary transports, configuration mapping, interoperability verification, and normative-versus-illustrative guidance. |
| 1.7 | Nov 22, 2026 | Added source-derived RTP profile restrictions, timestamp and terminator behavior, FNE validation boundaries, exact HA-list encoding, subscriber-operation JSON contracts, ACK construction, and malformed-input disposition. |

---

**End of Document**
